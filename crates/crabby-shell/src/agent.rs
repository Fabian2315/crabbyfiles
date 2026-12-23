//! Semantic agent API for Crabby Shell: a UI-free facade over
//! the taskbar/launcher, notification center, clipboard
//! history, calculator and screenshot, following the suite
//! pattern (crabby-calculator / crabby-clipboard): explicit
//! permissions, confirmation for state-changing control
//! actions, and an audit entry for every control attempt and
//! sensitive read, allowed or refused.
//!
//! The shell previously had NO agent facade at all: its
//! clipboard rendered raw entry text, notifications had no
//! actions, and screenshot had no permission concept. This
//! module is that missing layer. Library facade only, not a
//! network service and not MCP: nothing here opens a socket.
//! A future suite agent bus / MCP server can expose it once
//! transport + caller authentication exist; `confirmed` is
//! caller-asserted until then, so the bus must obtain real
//! human confirmation before passing `true`.
//!
//! Trust boundary, as in the other suite facades: the fields
//! are public so the host GUI can share state, which means a
//! holder of `AgentApi` in-process can bypass the gates. The
//! permissions bind the *agent caller* the host constructs
//! this for, not arbitrary in-process code.
//!
//! Screenshot honesty: today's capture renders only the
//! shell's own framebuffer (desktop view), not other windows.
//! `can_screenshot` is nevertheless a separate permission,
//! default off, so the gate already exists when real screen
//! capture lands; the host must treat a grant as single-use.

use std::path::PathBuf;

use crate::desktop_icon_layout::{ArrangeMode, IconMeta, SortKey};
use crate::lock_screen_policy::{PreviewMode, RequireSignIn};
use crate::notification_center_model::{HistoryFilter, SnoozePreset};
use crate::notification_digest::{
    plan_notification_digest, validate_digest_policy, DigestClock, DigestPlan, DigestPolicy,
};
use crate::policy_audit::AuditVerdict;
use crate::quick_settings_model::{PanelContext, SliderKind, TileKind};
use crate::session_restore::{
    assess_session_health, plan_session_restore, RestoreEnvironment, SavedSession, SessionHealth,
    SessionRestorePlan, SessionRestorePolicy,
};
use crate::shell_panels::{parse_panel_action, PanelAction, PanelKind, PanelSurface};
use crate::shell_surfaces::{
    AccessibilityAction, AccessibilitySurface, AccountsAction, AccountsSurface,
    AdvancedSystemSurface, AppsAction, AppsSurface, ColourSurface, DesktopAction, DesktopSurface,
    DevicesAction, DevicesSurface, DigestAction, DisplayAction, DisplaySurface, FamilyAction,
    FamilySurface, FocusAction, FocusSurface, FontsTextSurface, GamingAction, GamingSurface,
    GroupAction21, IdleAction2, IdleSurface, InputAction, InputSurface, LayoutAction,
    LayoutSurface, LockAction, LockSurface, MultitaskingAction, MultitaskingSurface, NetworkAction,
    NetworkSurface, NotificationAction2, NotificationSurface, PersonalizationAction,
    PersonalizationSurface, PlanRequest, PlansSurface, PolicyAction, PolicyAuditAction,
    PolicyAuditSurface, PolicySurface, PowerAction, PowerSurface, PrivacyAction, PrivacySurface,
    ProgressAction, ProgressSurface, QuickAction, QuickSurface, RemoteCastingSurface, SearchAction,
    SearchSurface, SessionAction, SessionSurface, SoundAction, SoundSurface, SpeechTypingSurface,
    StartAction, StartSurface, StatusInputs, StorageMaintenanceSurface, SurfaceOutcome,
    SwitcherAction, SwitcherSurface, TaskbarPinAction, TaskbarSurface, TimeLanguageAction,
    TimeLanguageSurface, TraySurface, TraySurfaceAction, UpdateAction, UpdateSurface, WindowAction,
    WindowSurface,
};
use crate::start_menu_model::{GridCell, RecentKind, StartLayout};
use crate::switcher::{SwitcherGrouping, SwitcherOrder, SwitcherScope};
use crate::system_tray_model::AgendaEvent;
use crate::system_tray_model::TrayVisibility;
use crate::taskbar_progress_model::ProgressState;
use crate::workspace_layouts::{
    plan_restore, CurrentWindow, MonitorProfile, Placement, RestoreOptions, RestorePlan,
};
use crate::{
    clipboard_preview, eval_expr, exec_argv, looks_sensitive_clipboard, screenshot_dir, Calculator,
    ClipboardHistory, DesktopApp, NotificationAction, NotificationCenter, Urgency,
};

/// Start menu state as an agent may see it: pin/folder labels
/// and Recommended ids (app inventory class, sensitive read).
#[derive(Clone, Debug, PartialEq)]
pub struct StartStateView {
    pub layout: &'static str,
    pub cells: Vec<String>,
    pub recommended: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TrayStateView {
    pub taskbar: Vec<String>,
    pub overflow: Vec<String>,
    pub hidden: Vec<String>,
    pub attention: usize,
    pub dnd_active: bool,
    pub dnd_rules: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    /// List notifications/apps, masked clipboard, evaluate.
    pub can_read: bool,
    /// Reveal a sensitive clipboard entry via `get_clipboard`.
    /// Separate from `can_read`; every such read is audited.
    pub can_read_sensitive: bool,
    /// Launch apps, dismiss/clear, post notifications, clear
    /// clipboard, activate notification actions.
    pub can_control: bool,
    /// Request a screenshot. Separate from `can_control`:
    /// screen content is more sensitive than shell state.
    pub can_screenshot: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    /// Read-only, masked, no screenshot; grant explicitly.
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_sensitive: false,
            can_control: false,
            can_screenshot: false,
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

#[derive(Clone, Debug, PartialEq)]
pub struct NotificationView {
    pub id: u64,
    pub app: String,
    pub title: String,
    pub body: String,
    pub urgency: &'static str,
    pub read: bool,
    pub actions: Vec<NotificationAction>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClipboardView {
    pub index: usize,
    /// Masked for sensitive entries, always (see module docs
    /// in crabby-clipboard for the same rule).
    pub preview: String,
    pub sensitive: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AppView {
    pub name: String,
    pub comment: String,
    pub categories: String,
    // Deliberately no `exec`: argv can carry private paths and
    // arguments, and the agent launches by name only.
}

/// One standing app-permission grant, as agents may see it.
/// Scope is a folder-area key, never a path.
#[derive(Clone, Debug, PartialEq)]
pub struct AppPermissionView {
    pub app_id: String,
    pub kind: &'static str,
    pub decision: &'static str,
    pub scope: Option<&'static str>,
}

/// One recent permission-access entry (app, kind, outcome,
/// time; area is a scope key, never a path or coordinate).
#[derive(Clone, Debug, PartialEq)]
pub struct AccessView {
    pub at_unix: i64,
    pub app_id: String,
    pub kind: &'static str,
    pub outcome: &'static str,
    pub area: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LayoutView {
    pub id: u64,
    pub name: String,
    pub description: String,
    pub placements: usize,
    pub hotkey: Option<String>,
    pub restore_count: u64,
    pub active: bool,
}

/// Leap-12 Start/search federation plan as an agent may see
/// it: ranked rows the planner returned, suppression counts
/// only for private/opted-out candidates, and the local-only
/// history recording decision. No recents, file names, setting
/// values, or exec strings are ever included.
#[derive(Clone, Debug, PartialEq)]
pub struct StartFederationResultView {
    pub source: String,
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub score: i32,
    pub tier: String,
    pub pinned: bool,
    pub merged_sources: Vec<String>,
    pub accessibility_label: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StartFederationView {
    pub query: String,
    pub query_truncated: bool,
    pub query_stripped: usize,
    pub results: Vec<StartFederationResultView>,
    pub duplicates_removed: usize,
    pub suppressed_private: usize,
    pub suppressed_by_policy: usize,
    pub record_query: bool,
    pub record_selection: bool,
}

/// Clear/forget plan view: step labels only; history
/// contents are never exposed and nothing is deleted.
#[derive(Clone, Debug, PartialEq)]
pub struct StartForgetPlanView {
    pub steps: Vec<String>,
    pub requires_confirmation: bool,
    pub local_only: bool,
    pub reason: String,
}

/// Single-use authorisation for the host to capture + save a
/// screenshot into `dir`. The facade never captures itself.
#[derive(Clone, Debug, PartialEq)]
pub struct ScreenshotGrant {
    pub dir: PathBuf,
}

/// Audit ring cap: a long-lived shell must not grow the log
/// without bound. Dropped entries are counted, not silent.
pub const MAX_AUDIT_ENTRIES: usize = 1000;

/// Outcome of the settings import/rollback apply
/// follow-through (applet resync + core system batch):
/// `suffix` extends the caller-visible summary, `audit` is
/// the counts-only audit detail, `fully_applied` is false
/// when anything stayed stored but not applied (refused
/// resync, non-applied/refused system step, host-disabled
/// resync), and `batch` carries the system report for the
/// apply journal when one ran.
struct ImportFollowThrough {
    suffix: String,
    audit: String,
    fully_applied: bool,
    batch: Option<crate::settings_apply_engine::BatchReport>,
}

/// Dry-run naming of the apply follow-through a confirmed
/// `apply_settings_import` would run for a plan, mirroring
/// what `settings.plan_import` already names: applet modules
/// whose backends would resync (set keys), applet modules
/// whose deleted keys would clear, and the core system-batch
/// steps (with gated/unplannable flags). Module and step ids
/// only — never values. Empty step lists with
/// `resync_enabled: false` mean the host disabled the
/// follow-through and an apply would store only; a blocked
/// plan names nothing, because apply refuses it outright.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsImportFollowThroughPlan {
    pub resync_enabled: bool,
    pub applet_resync_modules: Vec<String>,
    pub applet_clear_modules: Vec<String>,
    pub system_batch_plan: Vec<crate::settings_bundle::ImportSystemStep>,
}

pub struct AgentApi {
    pub notifications: NotificationCenter,
    pub clipboard: ClipboardHistory,
    pub calc: Calculator,
    pub apps: Vec<DesktopApp>,
    /// Privacy & app-permission state the host shares with
    /// Settings. Defaults to the private defaults; the host
    /// replaces it with the loaded settings. Agent verbs over
    /// it can only read or tighten, never grant.
    pub privacy: crate::settings_privacy_security::PrivacySecuritySettings,
    /// Named workspace layouts (shell-next14 shared surface):
    /// persisted atomic 0600 store shared with the GUI
    /// Settings card and CLI, attached with the other
    /// surfaces. Agent saves no longer vanish with the adapter.
    pub layouts: LayoutSurface,
    /// Saved-session snapshot + restore policy (shell-next14
    /// shared surface). State reads are counts/health only;
    /// window titles never reach the agent.
    pub session: SessionSurface,
    /// Settings document + named profiles the host shares with
    /// Settings (Leap-11). Bundle export/plan are reads; import
    /// and rollback are confirmed control actions and keep a
    /// rollback snapshot of the last applied import.
    pub settings_config: foundation::Config,
    pub settings_profiles: crate::settings_profiles::ProfileStore,
    pub settings_rollback: Option<crate::settings_migration::RollbackSnapshot>,
    /// Policy backend roots for the `agent.access` policy gate
    /// on settings-bundle verbs. `None` (default) reads the
    /// live roots; hosts/tests may pin explicit roots. An
    /// explicitly Disabled policy refuses bundle verbs even
    /// when Privacy > Agent access is on. The same roots are
    /// where a settings import/rollback resyncs applet
    /// backends, so pinning them pins both.
    pub policy_roots: Option<crate::settings_applet_backends::BackendRoots>,
    /// Whether a settings import/rollback runs the apply
    /// follow-through after storing the merged document:
    /// applet-backend resync (incl. host executors) plus the
    /// core system batch, mirroring the CLI import and the
    /// agent `settings.import` path. Default on: without it
    /// imported values sit in the document while backends and
    /// the host keep serving pre-import values until restart,
    /// and a plain summary would claim success dishonestly.
    /// Hosts whose settings state is in-process only (never
    /// persisted) must turn this off — resyncing real backends
    /// for a document nobody saved would desync them — and
    /// the summary then says stored-only explicitly.
    pub settings_import_resync: bool,
    /// Shell surfaces (shell-next10): Start pins/folders/
    /// Recommended, tray + DND schedule, notification snooze,
    /// taskbar progress. In-memory until the host attaches the
    /// persisted stores with `attach_surfaces`; every write goes
    /// through the same `shell_surfaces` entry points as the GUI.
    pub start: StartSurface,
    pub tray: TraySurface,
    pub notif_surface: NotificationSurface,
    pub progress: ProgressSurface,
    /// Desktop icons / lock policy / windows (shell-next11):
    /// same shared-entry-point pattern, attached with the rest.
    pub desktop: DesktopSurface,
    pub lock: LockSurface,
    pub windows: WindowSurface,
    /// Taskbar pins/jump lists (shell-next13 shared surface).
    pub taskbar: TaskbarSurface,
    /// Quick Settings / switcher / idle / policy audit
    /// (shell-next15 shared surfaces). Quick toggle/slider
    /// agent writes are stored preferences with a Partial host
    /// leg; idle output is an argv preview, never executed;
    /// policy audit reads are sensitive at the bus.
    pub quick: QuickSurface,
    pub switcher: SwitcherSurface,
    pub idle: IdleSurface,
    pub policy_audit: PolicyAuditSurface,
    /// Family safety / group policy / search privacy / applet
    /// plans (shell-next16 shared surfaces). Agent writes are
    /// tighten-only; plans are preview-only reads; family and
    /// search state are sensitive at the bus.
    pub family: FamilySurface,
    pub policy: PolicySurface,
    pub search_prefs: SearchSurface,
    pub plans: PlansSurface,
    /// Sound / power / notifications-focus / devices
    /// (shell-next17 shared surfaces). Agent writes are
    /// tighten-only on access/privacy dimensions; sound, focus
    /// and devices state are sensitive at the bus; nothing
    /// pairs, plays, sleeps or shuts down.
    pub sound: SoundSurface,
    pub power: PowerSurface,
    pub focus: FocusSurface,
    pub devices: DevicesSurface,
    /// Update-recovery / apps-defaults / display-graphics /
    /// accounts-signin (shell-next18 shared surfaces). Agent
    /// writes are tighten-only; state is sensitive at the bus;
    /// nothing installs, restarts, resets, uninstalls,
    /// reconfigures a display or touches a credential.
    pub update: UpdateSurface,
    pub apps_surface: AppsSurface,
    pub display: DisplaySurface,
    pub accounts: AccountsSurface,
    /// Personalization / network-internet / time-language /
    /// privacy-security (shell-next19 shared surfaces). Agent
    /// writes are tighten-only; state is sensitive at the bus;
    /// nothing connects, sets the clock, enforces a permission
    /// or repaints.
    pub personalization: PersonalizationSurface,
    pub network: NetworkSurface,
    pub time_language: TimeLanguageSurface,
    pub privacy_surface: PrivacySurface,
    /// Gaming / accessibility / multitasking / input
    /// (shell-next20 shared surfaces). Agent writes are
    /// tighten-only; state is sensitive at the bus; nothing
    /// launches, records, magnifies, speaks, moves a window or
    /// reconfigures a device.
    pub gaming: GamingSurface,
    pub accessibility: AccessibilitySurface,
    pub multitasking: MultitaskingSurface,
    pub input_surface: InputSurface,
    /// Remaining applet/registry models grouped (shell-next21):
    /// fonts/text, colour/effects, speech/typing,
    /// remote/casting, storage/maintenance, advanced/system.
    /// Agent writes are tighten-only; state is sensitive at the
    /// bus; nothing installs, speaks, connects, casts, deletes
    /// or runs.
    pub fonts_text: FontsTextSurface,
    pub colour: ColourSurface,
    pub speech_typing: SpeechTypingSurface,
    pub remote_casting: RemoteCastingSurface,
    pub storage_maintenance: StorageMaintenanceSurface,
    pub advanced_system: AdvancedSystemSurface,
    /// Non-Settings shell panels (shell-next22): widgets
    /// board, clipboard history, emoji picker, snipping tool.
    /// Agent writes are tighten-only; clipboard rows are
    /// counts/metadata only; no capture/paste/insert verb.
    pub widgets_board: PanelSurface,
    pub clipboard_panel: PanelSurface,
    pub emoji_picker: PanelSurface,
    pub snip_tool: PanelSurface,
    /// Shell-next23 dedicated panels: task-view overview,
    /// quick-settings tile edit, share sheet, lock greeter.
    /// Agent writes tighten-only; desktop/user/target labels
    /// redacted; no share-send/unlock/credential/PIN/power verb.
    pub taskview_overview: PanelSurface,
    pub quickedit_tiles: PanelSurface,
    pub share_sheet: PanelSurface,
    pub lock_greeter: PanelSurface,
    /// Shell-next24 depth panels: print queue, flyout,
    /// desktop context-menu/arrangement, OOBE first-run.
    /// Agent writes tighten-only; job/device labels redacted;
    /// no print/cancel/power/credential/unlock verb.
    pub print_queue_depth: PanelSurface,
    pub flyout_depth: PanelSurface,
    pub desktop_menu_depth: PanelSurface,
    pub oobe_depth: PanelSurface,
    /// Shell-next25 depth panels: Start recommendations,
    /// taskbar overflow, notification grouping, search
    /// providers. Tighten-only; file/jump/notification/search
    /// contents redacted or never stored; no launch/open-file/
    /// search-execute/credential verb.
    pub start_recommendations_depth: PanelSurface,
    pub tray_overflow_depth: PanelSurface,
    pub notification_grouping_depth: PanelSurface,
    pub search_provider_depth: PanelSurface,
    /// Shell-next26 panels: session/power, window rules,
    /// input methods, layout backup, kiosk, diagnostics,
    /// accessibility shortcuts. Tighten-only; no credential/
    /// unlock/power/sign-out/launch/kiosk-exit verb.
    pub session_power_depth: PanelSurface,
    pub window_rules_depth: PanelSurface,
    pub input_method_depth: PanelSurface,
    pub shell_layout_backup: PanelSurface,
    pub kiosk_assigned_access: PanelSurface,
    pub shell_diagnostics_depth: PanelSurface,
    pub accessibility_shortcuts_depth: PanelSurface,
    /// Shell-next27 panels: extension host, host-leg executor,
    /// state repair, consistency audit, perf budgets, guest
    /// sessions. Tighten-only; no extension/probe/repair/
    /// reset/delete/credential/unlock verb.
    pub shell_extension_host: PanelSurface,
    pub host_leg_executor: PanelSurface,
    pub shell_state_repair: PanelSurface,
    pub shell_consistency_audit: PanelSurface,
    pub shell_perf_budget: PanelSurface,
    pub guest_session_depth: PanelSurface,
    pub permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

/// Canonical boolean spelling for surface key grammars.
fn canon_bool20(value: &str) -> String {
    match value {
        "on" => "true".to_string(),
        "off" => "false".to_string(),
        other => other.to_string(),
    }
}

impl AgentApi {
    pub fn new(
        notifications: NotificationCenter,
        clipboard: ClipboardHistory,
        apps: Vec<DesktopApp>,
        permissions: AgentPermissions,
    ) -> Self {
        Self {
            notifications,
            clipboard,
            calc: Calculator::default(),
            apps,
            layouts: LayoutSurface::in_memory(),
            session: SessionSurface::in_memory(),
            settings_config: foundation::Config::new(),
            settings_profiles: crate::settings_profiles::ProfileStore::new(),
            settings_rollback: None,
            policy_roots: None,
            settings_import_resync: true,
            privacy: crate::settings_privacy_security::PrivacySecuritySettings::default(),
            start: StartSurface::in_memory(),
            tray: TraySurface::in_memory(),
            notif_surface: NotificationSurface::in_memory(),
            progress: ProgressSurface::in_memory(),
            desktop: DesktopSurface::in_memory(),
            lock: LockSurface::in_memory(),
            windows: WindowSurface::in_memory(),
            taskbar: TaskbarSurface::in_memory(&[]),
            quick: QuickSurface::in_memory(),
            switcher: SwitcherSurface::in_memory(),
            idle: IdleSurface::in_memory(),
            policy_audit: PolicyAuditSurface::in_memory(),
            family: FamilySurface::in_memory(),
            policy: PolicySurface::in_memory(),
            search_prefs: SearchSurface::in_memory(),
            plans: PlansSurface::in_memory(),
            sound: SoundSurface::in_memory(),
            power: PowerSurface::in_memory(),
            focus: FocusSurface::in_memory(),
            devices: DevicesSurface::in_memory(),
            update: UpdateSurface::in_memory(),
            apps_surface: AppsSurface::in_memory(),
            display: DisplaySurface::in_memory(),
            accounts: AccountsSurface::in_memory(),
            personalization: PersonalizationSurface::in_memory(),
            network: NetworkSurface::in_memory(),
            time_language: TimeLanguageSurface::in_memory(),
            privacy_surface: PrivacySurface::in_memory(),
            gaming: GamingSurface::in_memory(),
            accessibility: AccessibilitySurface::in_memory(),
            multitasking: MultitaskingSurface::in_memory(),
            input_surface: InputSurface::in_memory(),
            fonts_text: FontsTextSurface::in_memory(),
            colour: ColourSurface::in_memory(),
            speech_typing: SpeechTypingSurface::in_memory(),
            remote_casting: RemoteCastingSurface::in_memory(),
            storage_maintenance: StorageMaintenanceSurface::in_memory(),
            advanced_system: AdvancedSystemSurface::in_memory(),
            widgets_board: PanelSurface::in_memory(PanelKind::Widgets),
            clipboard_panel: PanelSurface::in_memory(PanelKind::Clipboard),
            emoji_picker: PanelSurface::in_memory(PanelKind::Emoji),
            snip_tool: PanelSurface::in_memory(PanelKind::Snip),
            taskview_overview: PanelSurface::in_memory(PanelKind::TaskView),
            quickedit_tiles: PanelSurface::in_memory(PanelKind::QuickEdit),
            share_sheet: PanelSurface::in_memory(PanelKind::Share),
            lock_greeter: PanelSurface::in_memory(PanelKind::Greeter),
            print_queue_depth: PanelSurface::in_memory(PanelKind::PrintQueue),
            flyout_depth: PanelSurface::in_memory(PanelKind::Flyout),
            desktop_menu_depth: PanelSurface::in_memory(PanelKind::DesktopMenu),
            oobe_depth: PanelSurface::in_memory(PanelKind::Oobe),
            start_recommendations_depth: PanelSurface::in_memory(PanelKind::StartRecs),
            tray_overflow_depth: PanelSurface::in_memory(PanelKind::TrayOverflow),
            notification_grouping_depth: PanelSurface::in_memory(PanelKind::NotifGroups),
            search_provider_depth: PanelSurface::in_memory(PanelKind::SearchProviders),
            session_power_depth: PanelSurface::in_memory(PanelKind::SessionPower),
            window_rules_depth: PanelSurface::in_memory(PanelKind::WindowRules),
            input_method_depth: PanelSurface::in_memory(PanelKind::InputMethod),
            shell_layout_backup: PanelSurface::in_memory(PanelKind::LayoutBackup),
            kiosk_assigned_access: PanelSurface::in_memory(PanelKind::Kiosk),
            shell_diagnostics_depth: PanelSurface::in_memory(PanelKind::Diagnostics),
            accessibility_shortcuts_depth: PanelSurface::in_memory(PanelKind::A11yShortcuts),
            shell_extension_host: PanelSurface::in_memory(PanelKind::Extensions),
            host_leg_executor: PanelSurface::in_memory(PanelKind::HostLegs),
            shell_state_repair: PanelSurface::in_memory(PanelKind::StateRepair),
            shell_consistency_audit: PanelSurface::in_memory(PanelKind::Consistency),
            shell_perf_budget: PanelSurface::in_memory(PanelKind::PerfBudget),
            guest_session_depth: PanelSurface::in_memory(PanelKind::GuestSession),
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    /// Attach the persisted shell-surface stores under
    /// `data_dir` (the same files the GUI reads/writes), so
    /// agent writes land in live Start/tray/snooze/progress
    /// state instead of adapter-local copies.
    pub fn attach_surfaces(&mut self, data_dir: &std::path::Path, now: i64) {
        self.start = StartSurface::load(data_dir, &[]);
        self.tray = TraySurface::load(data_dir);
        self.notif_surface = NotificationSurface::load(data_dir);
        self.progress = ProgressSurface::load(data_dir, now);
        self.desktop = DesktopSurface::load(data_dir);
        self.lock = LockSurface::load(data_dir);
        self.windows = WindowSurface::load(data_dir);
        self.taskbar = TaskbarSurface::load(data_dir, &[]);
        self.layouts = LayoutSurface::load(data_dir);
        self.session = SessionSurface::load(data_dir);
        self.quick = QuickSurface::load(data_dir);
        self.switcher = SwitcherSurface::load(data_dir);
        self.idle = IdleSurface::load(data_dir);
        self.policy_audit = PolicyAuditSurface::load();
        self.family = FamilySurface::load();
        self.policy = PolicySurface::load();
        self.search_prefs = SearchSurface::load();
        self.plans = PlansSurface::load();
        self.sound = SoundSurface::load();
        self.power = PowerSurface::load();
        self.focus = FocusSurface::load();
        self.devices = DevicesSurface::load();
        self.update = UpdateSurface::load();
        self.apps_surface = AppsSurface::load();
        self.display = DisplaySurface::load();
        self.accounts = AccountsSurface::load();
        self.personalization = PersonalizationSurface::load();
        self.network = NetworkSurface::load();
        self.time_language = TimeLanguageSurface::load();
        self.privacy_surface = PrivacySurface::load();
        self.gaming = GamingSurface::load();
        self.accessibility = AccessibilitySurface::load();
        self.multitasking = MultitaskingSurface::load();
        self.input_surface = InputSurface::load();
        self.fonts_text = FontsTextSurface::load();
        self.colour = ColourSurface::load();
        self.speech_typing = SpeechTypingSurface::load();
        self.remote_casting = RemoteCastingSurface::load();
        self.storage_maintenance = StorageMaintenanceSurface::load();
        self.advanced_system = AdvancedSystemSurface::load();
        self.widgets_board = PanelSurface::load(PanelKind::Widgets);
        self.clipboard_panel = PanelSurface::load(PanelKind::Clipboard);
        self.emoji_picker = PanelSurface::load(PanelKind::Emoji);
        self.snip_tool = PanelSurface::load(PanelKind::Snip);
        self.taskview_overview = PanelSurface::load(PanelKind::TaskView);
        self.quickedit_tiles = PanelSurface::load(PanelKind::QuickEdit);
        self.share_sheet = PanelSurface::load(PanelKind::Share);
        self.lock_greeter = PanelSurface::load(PanelKind::Greeter);
        self.print_queue_depth = PanelSurface::load(PanelKind::PrintQueue);
        self.flyout_depth = PanelSurface::load(PanelKind::Flyout);
        self.desktop_menu_depth = PanelSurface::load(PanelKind::DesktopMenu);
        self.oobe_depth = PanelSurface::load(PanelKind::Oobe);
        self.start_recommendations_depth = PanelSurface::load(PanelKind::StartRecs);
        self.tray_overflow_depth = PanelSurface::load(PanelKind::TrayOverflow);
        self.notification_grouping_depth = PanelSurface::load(PanelKind::NotifGroups);
        self.search_provider_depth = PanelSurface::load(PanelKind::SearchProviders);
        self.session_power_depth = PanelSurface::load(PanelKind::SessionPower);
        self.window_rules_depth = PanelSurface::load(PanelKind::WindowRules);
        self.input_method_depth = PanelSurface::load(PanelKind::InputMethod);
        self.shell_layout_backup = PanelSurface::load(PanelKind::LayoutBackup);
        self.kiosk_assigned_access = PanelSurface::load(PanelKind::Kiosk);
        self.shell_diagnostics_depth = PanelSurface::load(PanelKind::Diagnostics);
        self.accessibility_shortcuts_depth = PanelSurface::load(PanelKind::A11yShortcuts);
        self.shell_extension_host = PanelSurface::load(PanelKind::Extensions);
        self.host_leg_executor = PanelSurface::load(PanelKind::HostLegs);
        self.shell_state_repair = PanelSurface::load(PanelKind::StateRepair);
        self.shell_consistency_audit = PanelSurface::load(PanelKind::Consistency);
        self.shell_perf_budget = PanelSurface::load(PanelKind::PerfBudget);
        self.guest_session_depth = PanelSurface::load(PanelKind::GuestSession);
    }

    /// True when surfaces are attached to persisted stores
    /// (host wiring), false for the in-memory default.
    pub fn surfaces_attached(&self) -> bool {
        self.desktop.data_dir_attached()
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

    pub fn audit(&self) -> &[AuditEntry] {
        // Audit is a read like any other (proof23).
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }
    pub fn audit_dropped(&self) -> usize {
        if self.permissions.can_read {
            self.audit_dropped
        } else {
            0
        }
    }

    fn gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    fn read_gate(&self, what: &str) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err(format!("permission denied: agent may not read {what}"))
        }
    }

    /// Settings-bundle gate: bundle verbs carry/apply whole
    /// settings values, so beyond read/control they require
    /// Privacy > Agent access on in the shared settings
    /// document and no Disabled `agent.access` policy. The
    /// policy refusal wins even with the privacy switch on.
    fn bundle_gate(&self) -> Result<(), String> {
        if !self
            .settings_config
            .get_bool("privacy.agent_access")
            .unwrap_or(false)
        {
            return Err(
                "agent access is off: enable Privacy > Agent access in Settings first".into(),
            );
        }
        let roots = match &self.policy_roots {
            Some(roots) => roots.clone(),
            None => crate::settings_applet_backends::default_roots(),
        };
        if !crate::settings_applet_consumers::agent_access_allowed(&roots) {
            return Err("agent access is disabled by policy (agent.access): \
                 an administrator policy overrides Privacy > Agent access"
                .into());
        }
        Ok(())
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = &self.permissions;
        let read = |desc: &'static str| ActionInfo {
            name: "",
            description: desc,
            allowed: p.can_read,
            requires_confirmation: false,
            reason: if p.can_read {
                "allowed".into()
            } else {
                "permission denied: agent may not read".into()
            },
        };
        let control = |desc: &'static str| ActionInfo {
            name: "",
            description: desc,
            allowed: p.can_control,
            requires_confirmation: p.require_confirmation,
            reason: if !p.can_control {
                "permission denied: agent has read-only access".into()
            } else if p.require_confirmation {
                "allowed with explicit confirmation".into()
            } else {
                "allowed".into()
            },
        };
        let mut v = vec![
            read("List notifications with their action buttons"),
            read("List clipboard history (sensitive masked)"),
            read("List launchable apps by name (no exec strings)"),
            read("Evaluate an arithmetic expression"),
            read("Unified shell search: grouped apps/settings/actions (labels and links only, no values or recents)"),
            control("Post a notification (app label forced to Agent)"),
            control("Dismiss or clear notifications"),
            control("Activate a notification action (host dispatches the id)"),
            control("Clear clipboard history"),
            control("Launch an app by name (host spawns the returned argv)"),
            read("Privacy overview: global switches, default policies, grant counts"),
            read("List standing app-permission grants (scope keys, no paths)"),
            read("Recent permission access (app/kind/outcome/time; audited)"),
            control("Revoke one app-permission grant (tightening only)"),
            control("Set default policy for new apps to ask or deny (never allow)"),
        ];
        let names = [
            "list_notifications",
            "list_clipboard",
            "list_apps",
            "evaluate",
            "search_overlay",
            "push_notification",
            "dismiss_notification",
            "activate_notification_action",
            "clear_clipboard",
            "launch_app",
            "privacy_overview",
            "list_app_permissions",
            "recent_permission_access",
            "revoke_app_permission",
            "set_default_permission_policy",
        ];
        for (a, n) in v.iter_mut().zip(names) {
            a.name = n;
        }
        // Posting needs control but not confirmation (visible,
        // dismissible); say so honestly.
        v[5].requires_confirmation = false;
        v.push(ActionInfo {
            name: "get_clipboard",
            description: "Read one clipboard entry; sensitive needs extra permission",
            allowed: p.can_read,
            requires_confirmation: false,
            reason: if p.can_read_sensitive {
                "allowed, sensitive reads audited".into()
            } else {
                "allowed for non-sensitive; sensitive refused".into()
            },
        });
        v.push(read("List named workspace layouts"));
        v.last_mut().unwrap().name = "list_workspace_layouts";
        v.push(read("Diff two workspace layouts"));
        v.last_mut().unwrap().name = "diff_workspace_layouts";
        v.push(read("Export workspace layouts as text"));
        v.last_mut().unwrap().name = "export_workspace_layouts";
        for (name, desc) in [
            ("save_workspace_layout", "Save a named workspace layout"),
            ("rename_workspace_layout", "Rename a workspace layout"),
            ("duplicate_workspace_layout", "Duplicate a workspace layout"),
            ("delete_workspace_layout", "Delete a workspace layout"),
            (
                "set_workspace_layout_hotkey",
                "Bind or clear a layout hotkey",
            ),
            (
                "import_workspace_layouts",
                "Import workspace layouts from text",
            ),
            (
                "plan_workspace_layout_restore",
                "Plan restoring a layout (host executes the steps)",
            ),
        ] {
            v.push(control(desc));
            v.last_mut().unwrap().name = name;
        }
        v.push(read(
            "Export a versioned settings bundle (sensitive keys excluded); refuses while Privacy > Agent access is off or agent.access policy is disabled",
        ));
        v.last_mut().unwrap().name = "export_settings_bundle";
        v.push(read(
            "Dry-run plan for importing a settings bundle (no changes), naming the applet resync/clear modules and core system-batch steps a confirmed apply would run (or that resync is disabled by the host and an apply would store only); refuses while Privacy > Agent access is off or agent.access policy is disabled",
        ));
        v.last_mut().unwrap().name = "plan_settings_import";
        v.push(read(
            "Dry-run plan for migrating bundle profiles; refuses while Privacy > Agent access is off or agent.access policy is disabled",
        ));
        v.last_mut().unwrap().name = "plan_profile_migration";
        for (name, desc) in [
            (
                "apply_settings_import",
                "Apply a settings bundle import (rollback snapshot kept), resync touched applet backends, and run the core system batch for core/host-surface keys (refused resyncs and non-applied system steps reported as stored but not applied); host confirmation only, refuses while Privacy > Agent access is off or agent.access policy is disabled",
            ),
            (
                "rollback_settings_import",
                "Roll back the last applied settings import and resync applet backends/host surfaces to the restored values (non-applied steps reported as stored but not applied); host confirmation only, refuses while Privacy > Agent access is off or agent.access policy is disabled",
            ),
            (
                "apply_profile_migration",
                "Apply bundle profile migration; host confirmation only, refuses while Privacy > Agent access is off or agent.access policy is disabled",
            ),
        ] {
            v.push(control(desc));
            v.last_mut().unwrap().name = name;
        }
        v.push(ActionInfo {
            name: "request_screenshot",
            description: "Authorise one screenshot capture by the host",
            allowed: p.can_screenshot,
            requires_confirmation: p.require_confirmation,
            reason: if !p.can_screenshot {
                "permission denied: agent may not take screenshots".into()
            } else if p.require_confirmation {
                "allowed with explicit confirmation".into()
            } else {
                "allowed".into()
            },
        });
        v.push(read(
            "Start/search federation plan: tiered ranking over apps/settings/commands with privacy gates (no recents, files, values, or exec strings)",
        ));
        v.last_mut().unwrap().name = "start_search_federation";
        v.push(read(
            "Plan clearing/forgetting local Start search history (steps only, deletes nothing, exposes no history contents)",
        ));
        v.last_mut().unwrap().name = "plan_start_history_forget";
        v.push(read(
            "Assess a saved login session snapshot (age, crash-loop apps, duplicates; counts only)",
        ));
        v.last_mut().unwrap().name = "assess_session_health";
        v.push(control(
            "Plan restoring the previous login session in paced waves (host executes; crash-loop apps quarantined)",
        ));
        v.last_mut().unwrap().name = "plan_session_restore";
        v.push(read(
            "Leap-14 notification digest plan over the center: due sections, held items with release time, critical/app-rule bypass, exclusion counts (plans only, marks nothing read, bodies never included)",
        ));
        v.last_mut().unwrap().name = "plan_notification_digest";
        v.push(read(
            "Validate a notification digest policy/clock (all problems at once, changes nothing)",
        ));
        v.last_mut().unwrap().name = "validate_digest_policy";
        // Shell surfaces (shell-next10): reads are app-inventory
        // class; writes are control + confirmation through the
        // shared shell_surfaces entry points (progress reporting
        // needs control only, like posting a notification).
        v.push(read(
            "Start menu state: layout, pinned cells/folders, Recommended (app inventory)",
        ));
        v.last_mut().unwrap().name = "start_state";
        v.push(control(
            "Apply a Start menu action: pin/unpin/group/folder/layout/dismiss/block (confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "start_apply";
        v.push(read(
            "System tray state: taskbar/overflow/hidden icons, attention, Do Not Disturb schedule",
        ));
        v.last_mut().unwrap().name = "tray_state";
        v.push(control(
            "Apply a tray/DND action: icon visibility, DND rule add/remove/enable, manual DND (confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "tray_apply";
        v.push(control(
            "Snooze or unsnooze one notification (remind later; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "snooze_notification";
        v.push(read(
            "Notification center groups with summaries, snoozed hidden; optional history search",
        ));
        v.last_mut().unwrap().name = "notification_groups";
        v.push(read("Taskbar progress per app (state, percent, windows)"));
        v.last_mut().unwrap().name = "taskbar_progress";
        v.push(control(
            "Report or clear taskbar progress for one window (control only, audited; stale reports expire)",
        ));
        v.last_mut().unwrap().name = "report_taskbar_progress";
        v.last_mut().unwrap().requires_confirmation = false;
        // Shell-next11 surfaces: desktop icons, lock policy
        // (tighten-only), windows, tray status + agenda.
        v.push(read(
            "Desktop icon state: arrange mode, sort, visibility, saved positions (file names)",
        ));
        v.last_mut().unwrap().name = "desktop_state";
        v.push(control(
            "Apply a desktop icon action: sort/mode/show-hide/rename/reset (confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "desktop_apply";
        v.push(read(
            "Lock/sign-in policy state and warnings (no credential material exists here)",
        ));
        v.last_mut().unwrap().name = "lock_policy_state";
        v.push(control(
            "Tighten lock policy: idle timeout, lock on sleep, sign-in, previews (weakening refused; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "lock_policy_apply";
        v.push(read(
            "Window/workspace state: windows, focus, current workspace (titles are personal content)",
        ));
        v.last_mut().unwrap().name = "window_state";
        v.push(control(
            "Apply a window action: focus/minimize/restore/move/switch/close (close is model-only without a compositor channel; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "window_apply";
        v.push(read(
            "Tray status cluster summary plus today's calendar agenda and next event",
        ));
        v.last_mut().unwrap().name = "tray_status";
        // Shell-next13 surfaces: taskbar pins/jump lists and
        // the notification digest policy (both were model-only
        // beside ad-hoc GUI state).
        v.push(read(
            "Taskbar pins in order with jump-list recents and unread badges (app inventory + recent paths)",
        ));
        v.last_mut().unwrap().name = "taskbar_pins";
        v.push(control(
            "Apply a taskbar pin action: pin/unpin/move/clear recents for a known app (confirmation-gated; never launches)",
        ));
        v.last_mut().unwrap().name = "taskbar_pin_apply";
        v.push(read(
            "Notification digest policy state: enabled, schedules, held count, next release (routine class)",
        ));
        v.last_mut().unwrap().name = "digest_state";
        v.push(control(
            "Apply a digest policy action: enable/disable, schedule, per-app rule, critical bypass, release now (confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "digest_apply";
        // Shell-next14: workspace-layout restore apply +
        // saved-session state/apply over the persisted shared
        // surfaces (layouts/session were model-only / in-memory).
        v.push(control(
            "Restore a named workspace layout onto the window model: moves land, missing-app launches are a Partial host leg, never spawned here (confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "layout_restore_apply";
        v.push(read(
            "Saved-session state: snapshot age, window count, health score, restore policy (counts only, no titles)",
        ));
        v.last_mut().unwrap().name = "session_state";
        v.push(control(
            "Apply a session action: capture snapshot, clear snapshot, restore-minimized/focus toggles, restore placements (launches Partial host leg; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "session_apply";
        // Shell-next15 surfaces: Quick Settings, Alt-Tab
        // switcher, idle/session-services, policy audit.
        v.push(read(
            "Quick Settings state: visible/addable tiles, on/off + availability, sliders, settings health findings",
        ));
        v.last_mut().unwrap().name = "quick_state";
        v.push(control(
            "Apply a Quick Settings action: show/hide/move/reset tiles, toggle a tile or set a slider as a stored preference (host backend leg Partial, never spawned; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "quick_apply";
        v.push(read(
            "Alt-Tab switcher state: persisted prefs and the tiles the strip would show (window titles are personal content; thumbnails descriptor-only)",
        ));
        v.last_mut().unwrap().name = "switcher_state";
        v.push(control(
            "Apply a switcher pref: grouping/scope/order/minimized/wrap/thumbnails/quick-switch/width/reset (confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "switcher_apply";
        v.push(read(
            "Idle/session-services state: display/lock/sleep/hibernate deadlines, allowlisted actuator argv preview (never executed here), loop status counts",
        ));
        v.last_mut().unwrap().name = "idle_state";
        v.push(control(
            "Tighten the idle lock timeout through the lock policy (weakening refused; no unlock verb exists; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "idle_apply";
        v.push(read(
            "Policy audit decisions: verdict counts, per-policy counts, newest filtered entries (sensitive read)",
        ));
        v.last_mut().unwrap().name = "policy_audit_state";
        v.push(control(
            "Prune the policy audit log to the newest N decisions (corrupt log refused, evidence preserved; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "policy_audit_apply";
        // Shell-next16 surfaces: family safety, group policy,
        // search privacy, applet plans (preview-only).
        v.push(read(
            "Family safety state: child profiles, limits, bedtime, blocked categories (sensitive read; enforcement is the family-gate seam)",
        ));
        v.last_mut().unwrap().name = "family_state";
        v.push(control(
            "Apply a family action: add child, screen-time/bedtime limits, block category, web filter, purchase approval (tighten-only for agents; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "family_apply";
        v.push(read(
            "Group policy state: catalog policies with effective state and winning scope, shadowed entries",
        ));
        v.last_mut().unwrap().name = "policy_state";
        v.push(control(
            "Apply a group policy action: set a catalog policy in computer/user scope (tighten-only for agents; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "policy_apply";
        v.push(read(
            "Search privacy/index prefs: allowlisted toggles, index root/exclusion counts, validation (no queries, paths or history content)",
        ));
        v.last_mut().unwrap().name = "search_prefs_state";
        v.push(control(
            "Apply a search pref: allowlisted boolean/number prefs (tighten-only for agents; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "search_prefs_apply";
        v.push(read(
            "Applet plan preview: optimize/pool/remote/dial/speech planning over caller-supplied facts (preview only; nothing spawns or connects)",
        ));
        v.last_mut().unwrap().name = "plans_preview";
        // Shell-next17 surfaces: sound, power, notifications/
        // focus, devices (stored prefs + decision previews;
        // host backend legs owed, nothing executes).
        v.push(read(
            "Sound state: output/input device selection, master/input/per-app volume and mute, spatial, system/alert sounds, mono, microphone privacy (sensitive read; no capture)",
        ));
        v.last_mut().unwrap().name = "sound_state";
        v.push(control(
            "Apply a sound action: volume/mute, device selection, per-app mixer, spatial, alert/mono, mic access/grants (tighten-only for agents; confirmation-gated; no test tone)",
        ));
        v.last_mut().unwrap().name = "sound_apply";
        v.push(read(
            "Power and battery state: live battery/AC readout where present, profiles, AC/battery timeouts, lid/power-button actions, saver/critical/charge-limit settings, energy recommendations",
        ));
        v.last_mut().unwrap().name = "power_state";
        v.push(control(
            "Apply a power action: profile, timeouts, button actions, saver threshold/override, critical/charge limits, sign-in/dynamic lock, per-app policy (tighten-only for agents; confirmation-gated; nothing sleeps or shuts down)",
        ));
        v.last_mut().unwrap().name = "power_apply";
        v.push(read(
            "Notifications and focus state: global banners/sounds/badges/history, per-app priority/banners/breakthrough, focus profiles/session/do-not-disturb (sensitive read; no notification content)",
        ));
        v.last_mut().unwrap().name = "focus_state";
        v.push(control(
            "Apply a notifications/focus action: global and per-app prefs, focus profiles, focus session, manual do-not-disturb (tighten-only for agents; confirmation-gated)",
        ));
        v.last_mut().unwrap().name = "focus_apply";
        v.push(read(
            "Devices state: Bluetooth adapter/radio inventory, USB/printer/scanner/camera/pen counts, default devices, autoplay per media class (sensitive read; sysfs read-only)",
        ));
        v.last_mut().unwrap().name = "devices_state";
        v.push(control(
            "Apply a devices action: Bluetooth/discoverable/scan timeout, autoplay, default printer/scanner/camera/pen, pen/camera prefs, pair/test-page/scan plan preview (tighten-only for agents; confirmation-gated; nothing pairs, connects, prints or scans)",
        ));
        v.last_mut().unwrap().name = "devices_apply";
        // Shell-next18 surfaces: update/recovery, apps/defaults,
        // display/graphics, accounts/sign-in (stored prefs +
        // preview plans; host backend legs owed).
        v.push(read(
            "Update and recovery state: channel, auto check/download, active hours, pause and pending-restart scheduling, delivery optimization, optional/driver list, check history, restore points (sensitive read; nothing is checked or installed)",
        ));
        v.last_mut().unwrap().name = "update_state";
        v.push(control(
            "Apply an update action: channel, auto check/download, interval, active hours, restart policy, pause/resume, delivery, optional selection (tighten-only for agents; confirmation-gated; cannot shorten pause or force restart; check records an honest unavailable attempt)",
        ));
        v.last_mut().unwrap().name = "update_apply";
        v.push(read(
            "Apps and default apps state: installed-apps inventory records with size/source, default handlers and slots, startup entries with impact, execution aliases, offline storage, conflicts (sensitive read)",
        ));
        v.last_mut().unwrap().name = "apps_state";
        v.push(control(
            "Apply an apps action: defaults/slots, startup enable/delay, aliases, offline storage, optional features (tighten-only for agents; confirmation-gated; granting defaults/aliases is user-only; uninstall/modify are preview plans)",
        ));
        v.last_mut().unwrap().name = "apps_apply";
        v.push(read(
            "Display and graphics state: monitor arrangement with mode/refresh/scale/orientation/main display, night light schedule/strength/location mode, HDR and colour profile per display, per-app graphics preference, text size/density (sensitive read)",
        ));
        v.last_mut().unwrap().name = "display_state";
        v.push(control(
            "Apply a display action: arrangement, mode/scale/orientation/position/main, night light, HDR, colour profile, graphics preference, text size/density, sleep/lock (tighten-only for agents; confirmation-gated; compositor leg owed)",
        ));
        v.last_mut().unwrap().name = "display_apply";
        v.push(read(
            "Accounts and sign-in state: current/other users and roles, your-info plan, sign-in method presence flags, require-sign-in and dynamic lock, guest, sync prefs, email and work/school placeholders (sensitive read; no credential material)",
        ));
        v.last_mut().unwrap().name = "accounts_state";
        v.push(control(
            "Apply an accounts action: display name/picture plan, require-sign-in, dynamic lock, guest, auto-login, PIN length preference, sync prefs, presence flags, work/school and email placeholders, family list (tighten-only for agents; confirmation-gated; no credential or unlock action exists)",
        ));
        v.last_mut().unwrap().name = "accounts_apply";
        // Shell-next19 surfaces: personalization, network,
        // time/language, privacy/security (stored prefs +
        // preview plans; host backend legs owed).
        v.push(read(
            "Personalization state: theme/accent with contrast, wallpaper/fit/slideshow/per-monitor, lock screen, Start layout, taskbar alignment/badges/widgets, fonts, effects, saved themes (sensitive read)",
        ));
        v.last_mut().unwrap().name = "personalization_state";
        v.push(control(
            "Apply a personalization action: theme, accent (contrast-checked), wallpaper, lock screen, Start, taskbar, font, cursor, effects, saved themes, app overrides (tighten-only for agents; confirmation-gated; compositor leg owed)",
        ));
        v.last_mut().unwrap().name = "personalization_apply";
        v.push(read(
            "Network and internet state: connection inventory counts, Wi-Fi/ethernet/airplane/mobile flags, known networks, VPN profiles, proxy/DNS/firewall/hotspot prefs, data usage (sensitive read; no passwords or addresses)",
        ));
        v.last_mut().unwrap().name = "network_state";
        v.push(control(
            "Apply a network action: radios, known networks, VPN, proxy, DNS, IP, firewall, hotspot, data limits, metered (tighten-only for agents; confirmation-gated; cannot enable radios/hotspot/proxy or connect; no password op exists)",
        ));
        v.last_mut().unwrap().name = "network_apply";
        v.push(read(
            "Time and language state: named timezone, sync, hour/date formats, region/currency previews, display/input languages, keyboard layouts, speech/typing prefs, additional clocks (sensitive read; no precise location)",
        ));
        v.last_mut().unwrap().name = "time_language_state";
        v.push(control(
            "Apply a time/language action: timezone, sync, formats, region, languages, keyboard layouts, speech/typing, additional clocks (tighten-only for agents; confirmation-gated; clock/layout host legs owed)",
        ));
        v.last_mut().unwrap().name = "time_language_apply";
        v.push(read(
            "Privacy and security state: per-capability masters/defaults/grants (camera, microphone, location, files, contacts, calendar), diagnostics/activity, advertising ID, launch tracking, find-my-device, encryption and firewall/antivirus status (sensitive read; telemetry locked off)",
        ));
        v.last_mut().unwrap().name = "privacy_state";
        v.push(control(
            "Apply a privacy action: permission masters/defaults/decisions, diagnostics, activity, auto-lock, access log, tracking flags (tighten-only for agents; confirmation-gated; granting is user-only; portal enforcement leg owed)",
        ));
        v.last_mut().unwrap().name = "privacy_apply";
        // Shell-next20 surfaces: gaming, accessibility,
        // multitasking, input (stored prefs + preview plans;
        // host backend legs owed).
        v.push(read(
            "Gaming state: game mode/bar, overlay, captures (background, max length, audio, HDR), GPU preference, controller, FPS limiter, per-game profiles, compat profiles, unmeasured latency and anti-cheat notes (sensitive read)",
        ));
        v.last_mut().unwrap().name = "gaming_state";
        v.push(control(
            "Apply a gaming action: set a canonical gaming key, add/remove a game profile, reset (tighten-only for agents; confirmation-gated; cannot enable overlay/capture/recording; no launch or recording op exists)",
        ));
        v.last_mut().unwrap().name = "gaming_apply";
        v.push(read(
            "Accessibility state: vision (contrast, text size, magnifier, colour filters, cursor, text-cursor indicator), hearing (captions, mono, visual alerts), interaction (sticky/filter/toggle keys, on-screen keyboard, eye control, voice access), narrator settings (sensitive read)",
        ));
        v.last_mut().unwrap().name = "accessibility_state";
        v.push(control(
            "Apply an accessibility action: set a canonical accessibility key, apply a preset, reset (tighten-only for agents; confirmation-gated; cannot disable or weaken accessibility features, enable flash alerts or destructive voice commands)",
        ));
        v.last_mut().unwrap().name = "accessibility_apply";
        v.push(read(
            "Multitasking state: snap windows/layouts and snap assist, Alt-Tab scope/order/tab counts, virtual desktops, tiling, shake and title-bar behaviours, timeline and cross-device resume prefs (sensitive read)",
        ));
        v.last_mut().unwrap().name = "multitasking_state";
        v.push(control(
            "Apply a multitasking action: set a canonical multitasking key, rename a desktop, reset (tighten-only for agents; confirmation-gated; cannot enable timeline/resume; no window-move or desktop-switch op exists)",
        ));
        v.last_mut().unwrap().name = "multitasking_apply";
        v.push(read(
            "Input state: keyboard repeat/blink and shortcuts with conflicts, mouse primary button/speed/precision/scroll, touchpad taps/gestures/sensitivity/palm rejection, pen handedness/buttons/pressure curve, touch feedback/gestures (sensitive read)",
        ));
        v.last_mut().unwrap().name = "input_state";
        v.push(control(
            "Apply an input action: set a canonical input key, add/remove a shortcut, reset (tighten-only for agents; confirmation-gated; cannot enable devices or remap shortcuts)",
        ));
        v.last_mut().unwrap().name = "input_apply";
        // Shell-next21 grouped applet/registry surfaces.
        for (name, desc, apply_desc) in [
            ("fonts_text", "Fonts and text state: font faces/preview, character map, UI/mono/serif families, smoothing/hinting, variable-font axes, fallback order (sensitive read)", "Apply a fonts/text action: set a canonical key, add/remove list lines, reset (tighten-only for agents; confirmation-gated; no font install/remove op exists)"),
            ("colour", "Colour and effects state: ICC profiles/assignments/intent, accent history, transparency/animation/visual effects, cursor theme/size (sensitive read)", "Apply a colour action: set a canonical key, add/remove list lines, reset (tighten-only for agents; confirmation-gated; cannot enable transparency/animation)"),
            ("speech", "Speech and typing state: recognizer profiles, dictation/voice commands, recognition/dictation language, TTS voice/rate, typing suggestions/autocorrect, voice typing (sensitive read; recordings never retained)", "Apply a speech/typing action: set a canonical key, add/remove list lines, reset (tighten-only for agents; confirmation-gated; cannot enable speech, dictation or voice typing)"),
            ("remote", "Remote and casting state: remote desktop/assistance, port, network-level auth, allowed users, casting/discoverable/PIN requirement, phone link, dialing locations/modems (sensitive read; no credential or PIN stored)", "Apply a remote/casting action: set a canonical key, add/remove list lines, reset (tighten-only for agents; confirmation-gated; cannot enable remote, casting or phone link; no credential/PIN op exists)"),
            ("storage", "Storage and maintenance state: volumes, storage-sense cleanup rules, save locations, storage spaces pools, optimize schedule/drives (sensitive read)", "Apply a storage action: set a canonical key, add/remove list lines, reset (tighten-only for agents; confirmation-gated; cannot enable cleanup or shorten retention; cleanup never executes)"),
            ("advanced", "Advanced and system state: environment variables and config tree (values redacted), explorer options, scheduler tasks, troubleshooting, power plans, graphics diagnostic report, developer/clipboard/tablet/sensor prefs, about (sensitive read)", "Apply an advanced/system action: set a canonical key, add/remove list lines, reset (tighten-only for agents; confirmation-gated; cannot enable developer mode, discovery, clipboard sync or tasks; env/config values are user-only)"),
        ] {
            v.push(read(desc));
            v.last_mut().unwrap().name = match name {
                "fonts_text" => "fonts_text_state",
                "colour" => "colour_state",
                "speech" => "speech_state",
                "remote" => "remote_state",
                "storage" => "storage_state",
                _ => "advanced_state",
            };
            v.push(control(apply_desc));
            v.last_mut().unwrap().name = match name {
                "fonts_text" => "fonts_text_apply",
                "colour" => "colour_apply",
                "speech" => "speech_apply",
                "remote" => "remote_apply",
                "storage" => "storage_apply",
                _ => "advanced_apply",
            };
        }
        // Shell-next22 non-Settings panels.
        for (name, desc, apply_desc) in [
            ("widgets", "Widgets board state: board order/sizes/refresh, location mode, weather source, news and hover prefs (sensitive read; city redacted, weather/news seeded local data)", "Apply a widgets board action: set a preference or widget size/refresh (tighten-only for agents; confirmation-gated; cannot enable news/location or add widgets)"),
            ("clipboard", "Clipboard history panel state: entry/pinned/masked counts and metadata only, history/sync/masking/caps/retention prefs (sensitive read; contents are never returned)", "Apply a clipboard panel action: set a preference, pin, remove or clear entries (tighten-only for agents; confirmation-gated; cannot enable history/sync, unmask, grow caps or add entries; no paste op exists)"),
            ("emoji", "Emoji picker state: tab, skin tone, recents/favourites, catalogue counts, GIF source and insert mode (sensitive read; GIFs local seeded)", "Apply an emoji picker action: set a preference or favourite (tighten-only for agents; confirmation-gated; cannot grow the recents cap or re-enable GIFs; no insert op exists)"),
            ("snip", "Snipping tool state: mode, delay, annotation tool/colour/thickness, auto-copy/save, cursor, recording fps/audio, capture metadata (sensitive read; folder redacted, no pixels)", "Apply a snipping tool action: set a preference (tighten-only for agents; confirmation-gated; cannot enable recording audio/cursor capture or add captures; no capture op exists)"),
            ("taskview", "Task view overview state: desktop strip, window-thumbnail counts, timeline and wallpaper prefs (sensitive read; desktop names redacted, window contents never returned)", "Apply a task view action: set a preference (tighten-only for agents; confirmation-gated; cannot enable timeline/wallpaper exposure or add desktops)"),
            ("quickedit", "Quick settings tile-edit state: tile grid order/states, brightness/volume sliders, edit-mode prefs (sensitive read)", "Apply a quick tile-edit action: set a preference or tile state (tighten-only for agents; confirmation-gated; cannot turn tiles on, enter edit mode or raise sliders)"),
            ("share", "Share sheet state: target counts/kinds, nearby discoverability, PIN/QR accept and encryption prefs (sensitive read; target labels redacted, nothing sent)", "Apply a share sheet action: set a preference or target state (tighten-only for agents; confirmation-gated; cannot enable nearby/discoverability/targets or drop PIN/QR/encryption; no share-send op exists)"),
            ("printqueue", "Print queue depth state: job counts/statuses/pages/copies/duplex/colour, printer status and supplies warnings (sensitive read; document titles and printer labels redacted, nothing printed)", "Apply a print queue action: set a preference or pause a job (tighten-only for agents; confirmation-gated; cannot enable printer sharing, resume/print or cancel; no print-execute op exists)"),
            ("flyout", "Flyout depth state: per-device battery levels, known-network/airplane/VPN states, output/input and per-app volume (sensitive read; device/network labels redacted)", "Apply a flyout action: set a preference or lower a level (tighten-only for agents; confirmation-gated; cannot enable discoverability/VPN/spatial or raise volume/brightness beyond caps)"),
            ("desktopmenu", "Desktop menu depth state: sort/group/auto-arrange, icon size/spacing, system-icon exposure, context-menu entries (sensitive read; desktop folder redacted)", "Apply a desktop menu action: set a preference or hide an entry (tighten-only for agents; confirmation-gated; cannot expose system locations/hidden files or show entries)"),
            ("oobe", "First-run setup depth state: step states, skip rules, resume/progress, privacy choices, account presence flag (sensitive read; no credential handled)", "Apply a first-run action: set a privacy-tightening preference (tighten-only for agents; confirmation-gated; cannot skip/settle steps, privacy steps are never agent-skippable, no credential op exists)"),
            ("startrecs", "Start recommendations depth state: recent/most-used/pinned counts by type, per-type toggles, layout and retention prefs (sensitive read; file/website/folder names redacted, reasons labelled heuristic, no telemetry)", "Apply a Start recommendations action: set a tightening preference, remove an entry or clear history with confirm-clear (tighten-only for agents; confirmation-gated; cannot enable recommendations/history/websites; no launch/open-file op exists)"),
            ("trayoverflow", "Taskbar overflow depth state: tray always/overflow/hidden counts, sensitive indicators, combine/labels/badges, jump-list counts, alignment and multi-monitor rules (sensitive read; jump-list paths never stored)", "Apply a taskbar overflow action: set a preference or icon visibility (tighten-only for agents; confirmation-gated; cannot always-show sensitive indicators or show labels)"),
            ("notifgroups", "Notification grouping depth state: per-app group counts/priorities/expand/breakthrough, quiet hours, retention and banner-action counts (sensitive read; contents never stored or returned)", "Apply a notification grouping action: set a tightening preference, collapse a group or clear groups (tighten-only for agents; confirmation-gated; cannot enable breakthrough/previews/history)"),
            ("searchproviders", "Search provider depth state: provider registry order/enable/caps, web provider and safe-search, indexing scope, highlights/tips (sensitive read; queries never logged or returned)", "Apply a search provider action: set a tightening preference, disable a provider or lower a cap (tighten-only for agents; confirmation-gated; cannot enable web provider/query logging/history or weaken safe search; no search-execute op exists)"),
            ("sessionpower", "Session and power depth state: power-menu order, confirmations, fast switching, session-restore and user counts (sensitive read; user/restore labels redacted, no credential handled)", "Apply a session/power action: set a tightening preference, hide an entry or clear restore entries (tighten-only for agents; confirmation-gated; cannot drop confirmations, show sensitive restore entries or enable restore; no sign-out/switch/lock/power op exists)"),
            ("windowrules", "Window rules depth state: per-app desktop/always-on-top/opacity/focus rules and conflict counts (sensitive read; app labels redacted, titles never stored)", "Apply a window-rule action: disable a rule, remove a rule or raise opacity toward opaque (tighten-only for agents; confirmation-gated; cannot enable rules/always-on-top or retarget desktops; no launch op exists)"),
            ("inputmethod", "Input method depth state: methods, candidate window, composition, per-app memory and switching shortcut (sensitive read; typed content never stored or logged)", "Apply an input-method action: set a tightening preference or disable a method (tighten-only for agents; confirmation-gated; cannot enable methods, per-app memory or prediction; no keylogging op exists)"),
            ("layoutbackup", "Shell layout backup state: snapshot counts by scope, export format, conflict strategy and retention (sensitive read; snapshot labels redacted, layout contents never returned)", "Apply a layout-backup action: set a tightening preference (tighten-only for agents; confirmation-gated; cannot enable auto-backup, choose replace, verify snapshots or expose contents; no import/export-execute op exists)"),
            ("kiosk", "Kiosk/assigned-access state: enabled/mode, allowed-app counts, lockdown toggles and exit plan (sensitive read; app labels redacted, enforcement modelled only)", "Apply a kiosk action: tighten lockdown or deny an app (tighten-only for agents; confirmation-gated; cannot enable/disable kiosk, weaken lockdown, allow apps or enable kiosk exit)"),
            ("shelldiag", "Shell diagnostics state: component health estimates, state-file findings counts, counter and redacted-export prefs (sensitive read; paths/contents never returned)", "Apply a diagnostics action: set a tightening preference (tighten-only for agents; confirmation-gated; cannot enable counters, unredact exports or fake component health)"),
            ("a11yshortcuts", "Accessibility shortcuts state: magnifier/narrator/contrast/sticky bindings, conflict counts and contrast prefs (sensitive read)", "Apply an accessibility-shortcut action: disable a shortcut or set a tightening preference (tighten-only for agents; confirmation-gated; cannot enable/rebind shortcuts, enable high contrast or disable conflict checks)"),
            ("extensions", "Extension host state: manifest inventory, trust states, declared vs granted capabilities, sandbox defaults (sensitive read; labels redacted, third-party code never executed)", "Apply an extension-host action: disable an extension, clear declared capabilities or remove an extension (tighten-only for agents; confirmation-gated; cannot enable the host or extensions, grant capabilities or change trust; no extension-execute op exists)"),
            ("hostlegs", "Host-leg executor state: leg registry health/fallback/probe kinds, journal prefs and executor journal tail (sensitive read; labels redacted, allowlisted probes execute host-side only)", "Apply a host-leg action: strengthen a leg fallback or tighten journal/timeout prefs (tighten-only for agents; confirmation-gated; cannot fake leg health, weaken fallbacks or execute probes)"),
            ("staterepair", "Shell state repair state: state-file schema/status/planned-action counts, quarantine/backup prefs and executor journal tail (sensitive read; labels redacted, paths/contents never returned)", "Apply a state-repair action: plan a scan or tighten backup/confirm prefs (tighten-only for agents; confirmation-gated; cannot fake integrity, choose quarantine/migrate/reset or execute repairs)"),
            ("consistency", "Cross-surface consistency audit state: seam completeness and finding severity counts (sensitive read; labels redacted, report-only)", "Apply a consistency-audit action: tighten audit scope prefs (tighten-only for agents; confirmation-gated; cannot fake severity/seams or auto-fix findings)"),
            ("perfbudget", "Shell performance budget state: per-surface memory/CPU/startup estimates, budget thresholds and measured-harness journal tail (sensitive read; labels redacted, estimates labelled, measured figures labelled, no telemetry)", "Apply a performance-budget action: lower budgets/thresholds or reduce animation (tighten-only for agents; confirmation-gated; cannot fake estimates or status)"),
            ("guestsession", "Guest/multi-user session state: account kinds, isolation and guest prefs (sensitive read; labels redacted, no credential handled)", "Apply a guest-session action: disable a guest account or tighten isolation/wipe prefs (tighten-only for agents; confirmation-gated; cannot enable guest sessions, weaken isolation or switch users)"),
            ("greeter", "Lock greeter state: user counts/roles, sign-in option presence flags, lock notification/media/widget exposure prefs (sensitive read; user labels redacted, no credential handled)", "Apply a lock greeter action: set a preference (tighten-only for agents; confirmation-gated; cannot expose lock content or enable sign-in options/power menu; no unlock/credential/power op exists)"),
        ] {
            v.push(read(desc));
            v.last_mut().unwrap().name = match name {
                "widgets" => "widgets_state",
                "clipboard" => "clipboard_state",
                "emoji" => "emoji_state",
                "snip" => "snip_state",
                "taskview" => "taskview_state",
                "quickedit" => "quickedit_state",
                "share" => "share_state",
                "greeter" => "greeter_state",
                "printqueue" => "printqueue_state",
                "flyout" => "flyout_state",
                "desktopmenu" => "desktopmenu_state",
                "oobe" => "oobe_state",
                "startrecs" => "startrecs_state",
                "trayoverflow" => "trayoverflow_state",
                "notifgroups" => "notifgroups_state",
                "searchproviders" => "searchproviders_state",
                "sessionpower" => "sessionpower_state",
                "windowrules" => "windowrules_state",
                "inputmethod" => "inputmethod_state",
                "layoutbackup" => "layoutbackup_state",
                "kiosk" => "kiosk_state",
                "shelldiag" => "shelldiag_state",
                "a11yshortcuts" => "a11yshortcuts_state",
                "extensions" => "extensions_state",
                "hostlegs" => "hostlegs_state",
                "staterepair" => "staterepair_state",
                "consistency" => "consistency_state",
                "perfbudget" => "perfbudget_state",
                _ => "guestsession_state",
            };
            v.push(control(apply_desc));
            v.last_mut().unwrap().name = match name {
                "widgets" => "widgets_apply",
                "clipboard" => "clipboard_apply",
                "emoji" => "emoji_apply",
                "snip" => "snip_apply",
                "taskview" => "taskview_apply",
                "quickedit" => "quickedit_apply",
                "share" => "share_apply",
                "greeter" => "greeter_apply",
                "printqueue" => "printqueue_apply",
                "flyout" => "flyout_apply",
                "desktopmenu" => "desktopmenu_apply",
                "oobe" => "oobe_apply",
                "startrecs" => "startrecs_apply",
                "trayoverflow" => "trayoverflow_apply",
                "notifgroups" => "notifgroups_apply",
                "searchproviders" => "searchproviders_apply",
                "sessionpower" => "sessionpower_apply",
                "windowrules" => "windowrules_apply",
                "inputmethod" => "inputmethod_apply",
                "layoutbackup" => "layoutbackup_apply",
                "kiosk" => "kiosk_apply",
                "shelldiag" => "shelldiag_apply",
                "a11yshortcuts" => "a11yshortcuts_apply",
                "extensions" => "extensions_apply",
                "hostlegs" => "hostlegs_apply",
                "staterepair" => "staterepair_apply",
                "consistency" => "consistency_apply",
                "perfbudget" => "perfbudget_apply",
                _ => "guestsession_apply",
            };
        }
        // Shell-next28 host-leg executors: assess-only for
        // agents. State is a sensitive counts/journal-tail
        // read; assess returns plan rows and refuses every
        // execute-shaped op. Probes, repairs, resets, layout
        // applies, guest wipes and capability grants are
        // host-confirmed CLI/panel execution only.
        v.push(read("Host executor state: leg registry counts and executor journal tails for repair/probes/layout/perf/extensions/guest (sensitive read; counts and module names only, contents and paths never returned)"));
        v.last_mut().unwrap().name = "hostexec_state";
        v.push(control("Assess a host-executor leg plan (repair-plan|probe-plan|layout-plan|perf-plan|extension-plan|guest-plan; confirmation-gated, host-confirmation-only; plan/assess only — cannot execute probes, repairs, resets, layout applies, guest wipes or grant capabilities)"));
        v.last_mut().unwrap().name = "hostexec_assess";
        // Shell-next29 legs: same assess-only seam. State is
        // a sensitive counts/journal-tail read; assess returns
        // plan rows and refuses every execute-shaped op
        // (session/power, print/cancel, indexer build/query,
        // IME compose, compositor control, kiosk enable,
        // sandbox/extension run).
        v.push(read("Host legs executor state: journal tails for session/CUPS/indexer/IME/compositor/kiosk/sandbox legs (sensitive read; counts and module names only, contents, paths, names and serials never returned)"));
        v.last_mut().unwrap().name = "hostlegs2_state";
        v.push(control("Assess a shell-next29 host-leg plan (session-plan|cups-plan|indexer-plan|ime-plan|compositor-plan|kiosk-plan|sandbox-plan; confirmation-gated, host-confirmation-only; plan/assess only — cannot run probes, power actions, printing, indexing, composition, compositor control, kiosk lockdown or third-party code)"));
        v.last_mut().unwrap().name = "hostlegs2_assess";
        // Shell-next30 depth legs: same assess-only seam.
        v.push(read("Host depth executor state: journal tails for indexer-deep/D-Bus/IPP/extension-runtime/compositor-deep/session-deep/accessibility-deep legs (sensitive read; counts and module names only, contents, paths, names and serials never returned)"));
        v.last_mut().unwrap().name = "hostlegs3_state";
        v.push(control("Assess a shell-next30 host-depth plan (indexer-deep-plan|dbus-plan|ipp-plan|ext-runtime-plan|compositor-deep-plan|session-deep-plan|a11y-deep-plan; confirmation-gated, host-confirmation-only; plan/assess only — cannot build/query indexes, call bus methods, print, run extensions, control the compositor, lock sessions or inject input)"));
        v.last_mut().unwrap().name = "hostlegs3_assess";
        // Shell-next31 next-depth legs: same assess-only seam.
        v.push(read("Host next-depth executor state: journal tails for indexer-watch/D-Bus-props/Wayland-proto/WASM-deep/IPP-hardened/session-inhibit/accessibility-tree legs (sensitive read; counts and module names only, contents, paths, names and serials never returned)"));
        v.last_mut().unwrap().name = "hostlegs4_state";
        v.push(control("Assess a shell-next31 host next-depth plan (indexer-watch-plan|dbus-props-plan|wayland-proto-plan|wasm-deep-plan|ipp-hardened-plan|session-inhibit-plan|a11y-tree-plan; confirmation-gated, host-confirmation-only; plan/assess only — cannot watch/query indexes, call bus methods, bind compositor globals, run extensions, print, take inhibitor locks, switch sessions or inject input)"));
        v.last_mut().unwrap().name = "hostlegs4_assess";
        // Shell-next32 next2-depth legs: same assess-only seam.
        v.push(read("Host next2-depth executor state: journal tails for indexer-inotify/D-Bus-signals/Wayland-xdg/WASM-interp/IPP-localhost/session-lockseat/accessibility-events/kiosk-gate legs (sensitive read; counts and module names only, contents, paths, names and serials never returned)"));
        v.last_mut().unwrap().name = "hostlegs5_state";
        v.push(control("Assess a shell-next32 host next2-depth plan (indexer-inotify-plan|dbus-signals-plan|wayland-xdg-plan|wasm-interp-plan|ipp-localhost-plan|session-lockseat-plan|a11y-events-plan|kiosk-gate-plan; confirmation-gated, host-confirmation-only; plan/assess only — cannot watch/query indexes, subscribe to signals, ack configures, read the clipboard, execute extension code, print, take inhibitor locks, lock/unlock sessions, perform accessibility actions, launch kiosk apps or inject input)"));
        v.last_mut().unwrap().name = "hostlegs5_assess";
        // Shell-next33 next3-depth legs: same assess-only seam.
        v.push(read("Host next3-depth executor state: journal tails for indexer-recursive/D-Bus-live/Wayland-live/WASM-control/IPP-attrs/session-logind/accessibility-registry/kiosk-IME legs (sensitive read; counts and module names only, contents, paths, names and serials never returned)"));
        v.last_mut().unwrap().name = "hostlegs6_state";
        v.push(control("Assess a shell-next33 host next3-depth plan (indexer-recursive-plan|dbus-live-plan|wayland-live-plan|wasm-control-plan|ipp-attrs-plan|session-logind-plan|a11y-registry-plan|kiosk-ime-plan; confirmation-gated, host-confirmation-only; plan/assess only — cannot watch/query indexes, connect to the bus, bind compositor globals, execute extension code, print/hold/release jobs, take inhibitor locks, switch users, lock/unlock sessions, perform accessibility actions, launch kiosk apps or inject input)"));
        v.last_mut().unwrap().name = "hostlegs6_assess";
        // Shell-next34 next4-depth legs: same assess-only seam.
        v.push(read("Host next4-depth executor state: journal tails for indexer-persist/D-Bus-introspect/Wayland-surface/WASM-bulk/IPP-jobs/logind-inhibit/accessibility-component/kiosk-policy legs (sensitive read; counts and module names only, contents, paths, names and serials never returned)"));
        v.last_mut().unwrap().name = "hostlegs7_state";
        v.push(control("Assess a shell-next34 host next4-depth plan (indexer-persist-plan|dbus-introspect-plan|wayland-surface-plan|wasm-bulk-plan|ipp-jobs-plan|logind-inhibit-plan|a11y-component-plan|kiosk-policy-plan; confirmation-gated, host-confirmation-only; plan/assess only — cannot build/query/delete indexes, connect to the bus, bind compositor globals, execute extension code, print/create jobs, take inhibitor locks, lock/unlock sessions, perform accessibility actions, launch kiosk apps or inject input)"));
        v.last_mut().unwrap().name = "hostlegs7_assess";
        // Shell-next35 next5-depth legs: same assess-only seam.
        v.push(read("Host next5-depth executor state: journal tails for indexer-query/D-Bus-signal/Wayland-DnD/WASM-SIMD/IPP-template/logind-session/accessibility-hyperlink/kiosk-multi legs (sensitive read; counts and module names only, contents, paths, names and serials never returned)"));
        v.last_mut().unwrap().name = "hostlegs8_state";
        v.push(control("Assess a shell-next35 host next5-depth plan (indexer-query-plan|dbus-signal-plan|wayland-dnd-plan|wasm-simd-plan|ipp-template-plan|logind-session-plan|a11y-hyperlink-plan|kiosk-multi-plan; confirmation-gated, host-confirmation-only; plan/assess only — cannot query/build/delete indexes, connect to the bus or emit signals, bind compositor globals or start drags, execute extension code, print/create jobs or subscriptions, create sessions or change power state, follow links or perform accessibility actions, launch kiosk apps or inject input)"));
        v.last_mut().unwrap().name = "hostlegs8_assess";
        // Shell-next36 next6-depth legs: same assess-only seam.
        v.push(read("Host next6-depth executor state: journal tails for indexer-scale/D-Bus-fd/Wayland-output/WASM-vector/IPP-progress/logind-users/accessibility-action/kiosk-watchdog legs (sensitive read; counts and module names only, contents, paths, names and serials never returned)"));
        v.last_mut().unwrap().name = "hostlegs9_state";
        v.push(control("Assess a shell-next36 host next6-depth plan (indexer-scale-plan|dbus-fd-plan|wayland-output-plan|wasm-vector-plan|ipp-progress-plan|logind-users-plan|a11y-action-plan|kiosk-watchdog-plan; confirmation-gated, host-confirmation-only; plan/assess only — cannot query/build/delete indexes, connect to the bus or pass file descriptors, bind compositor globals or change output modes, execute extension code, print/cancel jobs, switch sessions or change power state, perform accessibility actions, launch kiosk apps or inject input)"));
        v.last_mut().unwrap().name = "hostlegs9_assess";
        // Shell-next37 next7-depth legs: same assess-only seam.
        v.push(read("Host next7-depth executor state: journal tails for indexer-rank/D-Bus-variant/Wayland-input/WASM-global/IPP-finish/logind-schedule/accessibility-collection/kiosk-allowlist legs (sensitive read; counts and module names only, contents, paths, names and serials never returned)"));
        v.last_mut().unwrap().name = "hostlegs10_state";
        v.push(control("Assess a shell-next37 host next7-depth plan (indexer-rank-plan|dbus-variant-plan|wayland-input-plan|wasm-global-plan|ipp-finish-plan|logind-schedule-plan|a11y-collection-plan|kiosk-allowlist-plan; confirmation-gated, host-confirmation-only; plan/assess only — cannot query/build/delete indexes, connect to the bus or subscribe, bind compositor globals or inject input, execute extension code, print/cancel jobs, take inhibitors/schedule shutdown or change power state, perform accessibility actions, launch kiosk apps or fetch URLs)"));
        v.last_mut().unwrap().name = "hostlegs10_assess";
        v
    }

    // ----- notifications -----

    pub fn list_notifications(&self) -> Result<Vec<NotificationView>, String> {
        self.read_gate("notifications")?;
        Ok(self
            .notifications
            .items()
            .iter()
            .map(|n| NotificationView {
                id: n.id,
                app: n.app.clone(),
                title: n.title.clone(),
                // Bodies can carry paths; truncate for agents.
                body: n.body.chars().take(200).collect(),
                urgency: match n.urgency {
                    Urgency::Low => "low",
                    Urgency::Normal => "normal",
                    Urgency::Critical => "critical",
                },
                read: n.read,
                actions: n.actions.clone(),
            })
            .collect())
    }

    /// Post a notification. Control permission, audited, no
    /// confirmation (it is visible and dismissible). The app
    /// label is forced to "Agent": a caller must not spoof
    /// another app's identity in the notification center.
    pub fn push_notification(
        &mut self,
        title: &str,
        body: &str,
        urgency: Urgency,
        actions: Vec<NotificationAction>,
        now: i64,
    ) -> Result<u64, String> {
        if !self.permissions.can_control {
            self.log(
                now,
                "push_notification",
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        let id = self
            .notifications
            .push_with_actions("Agent", title, body, urgency, now, actions);
        self.log(
            now,
            "push_notification",
            format!("notification {id} posted"),
            true,
            "dismiss the notification to undo",
        );
        Ok(id)
    }

    pub fn dismiss_notification(
        &mut self,
        id: u64,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("dismiss_notification", confirmed, now)?;
        if self.notifications.dismiss(id) {
            self.log(
                now,
                "dismiss_notification",
                format!("dismissed {id}"),
                true,
                "notification cannot be restored",
            );
            Ok(())
        } else {
            self.log(
                now,
                "dismiss_notification",
                format!("no notification {id}"),
                false,
                "no state changed",
            );
            Err(format!("no notification with id {id}"))
        }
    }

    pub fn clear_notifications(&mut self, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("clear_notifications", confirmed, now)?;
        let n = self.notifications.items().len();
        self.notifications.clear();
        self.log(
            now,
            "clear_notifications",
            format!("cleared {n}"),
            true,
            "notifications cannot be restored",
        );
        Ok(n)
    }

    /// Activate a notification action. Returns the validated
    /// action id for the HOST to dispatch; the facade executes
    /// nothing, and action ids are never commands (see
    /// `NotificationAction`). Control + confirmation, because
    /// the host-side effect is unknown to the facade.
    pub fn activate_notification_action(
        &mut self,
        id: u64,
        action_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("activate_notification_action", confirmed, now)?;
        match self.notifications.activate_action(id, action_id) {
            Some(action) => {
                self.log(
                    now,
                    "activate_notification_action",
                    format!("notification {id} action {action} handed to host"),
                    true,
                    "host-defined; check the app that owns the action",
                );
                Ok(action)
            }
            None => {
                self.log(
                    now,
                    "activate_notification_action",
                    format!("no action {action_id:?} on notification {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no action {action_id:?} on notification {id}"))
            }
        }
    }

    // ----- clipboard -----

    /// Masked list. `query` matches non-sensitive previews
    /// only, so search cannot probe secret contents.
    pub fn list_clipboard(&self, query: &str) -> Result<Vec<ClipboardView>, String> {
        self.read_gate("clipboard history")?;
        let q = query.trim().to_ascii_lowercase();
        Ok(self
            .clipboard
            .entries()
            .iter()
            .enumerate()
            .map(|(index, e)| ClipboardView {
                index,
                preview: clipboard_preview(e),
                sensitive: looks_sensitive_clipboard(e),
            })
            .filter(|v| {
                q.is_empty() || (!v.sensitive && v.preview.to_ascii_lowercase().contains(&q))
            })
            .collect())
    }

    /// Full text of one entry. Sensitive entries need
    /// `can_read_sensitive` and are always audited.
    pub fn get_clipboard(&mut self, index: usize, now: i64) -> Result<String, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "get_clipboard",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read clipboard history".into());
        }
        let Some(entry) = self.clipboard.entries().get(index).cloned() else {
            self.log(
                now,
                "get_clipboard",
                format!("no entry {index}"),
                false,
                "no state changed",
            );
            return Err(format!("no clipboard entry at index {index}"));
        };
        if looks_sensitive_clipboard(&entry) {
            if !self.permissions.can_read_sensitive {
                self.log(
                    now,
                    "get_clipboard",
                    format!("entry {index}: sensitive, permission refused"),
                    false,
                    "no state changed",
                );
                return Err("permission denied: sensitive entry needs can_read_sensitive".into());
            }
            self.log(
                now,
                "get_clipboard",
                format!("entry {index}: sensitive content revealed to agent"),
                true,
                "content was disclosed; rotate the secret if this was unexpected",
            );
        }
        Ok(entry)
    }

    pub fn clear_clipboard(&mut self, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("clear_clipboard", confirmed, now)?;
        let n = self.clipboard.entries().len();
        self.clipboard.clear();
        self.log(
            now,
            "clear_clipboard",
            format!("cleared {n} entries"),
            true,
            "entries cannot be restored",
        );
        Ok(n)
    }

    // ----- launcher / calculator / screenshot -----

    pub fn list_apps(&self) -> Result<Vec<AppView>, String> {
        self.read_gate("the launcher")?;
        Ok(self
            .apps
            .iter()
            .map(|a| AppView {
                name: a.name.clone(),
                comment: a.comment.clone(),
                categories: a.categories.clone(),
            })
            .collect())
    }

    /// Launch by exact app name. Returns argv for the host to
    /// spawn (the facade spawns nothing); internal `@view`
    /// targets come back as a single-element argv. The
    /// `@screenshot` target additionally requires
    /// `can_screenshot`, so the launcher is not a bypass.
    /// Audit records the app name only, never argv.
    pub fn launch_app(
        &mut self,
        name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("launch_app", confirmed, now)?;
        let Some(app) = self.apps.iter().find(|a| a.name == name).cloned() else {
            self.log(
                now,
                "launch_app",
                format!("no app {name:?}"),
                false,
                "no state changed",
            );
            return Err(format!("no app named {name:?}"));
        };
        if app.exec.trim() == "@screenshot" && !self.permissions.can_screenshot {
            self.log(
                now,
                "launch_app",
                "refused: screenshot target needs can_screenshot".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not take screenshots".into());
        }
        let argv = exec_argv(&app.exec);
        if argv.is_empty() {
            self.log(
                now,
                "launch_app",
                format!("app {name:?} has empty exec"),
                false,
                "no state changed",
            );
            return Err(format!("app {name:?} has no executable"));
        }
        self.log(
            now,
            "launch_app",
            format!("launch {name:?} handed to host"),
            true,
            "close the launched app to undo",
        );
        Ok(argv)
    }

    /// Unified shell search (Leap-8 overlay model): grouped
    /// suite/installed apps, registry settings rows, and shell
    /// actions. Labels, ids and `settings://` links only: no
    /// setting values, no recents, no file names, no exec
    /// strings, so this cannot launder `settings.search` or
    /// `search.query`. The bus still classifies it sensitive.
    pub fn search_overlay(
        &self,
        query: &str,
        filter: crate::search_overlay_model::SearchFilter,
        now: i64,
    ) -> Result<Vec<crate::search_overlay_model::ResultGroup>, String> {
        self.read_gate("shell search")?;
        let mut corpus = crate::search_overlay_model::SearchCorpus::builtin();
        corpus.installed_apps = self
            .apps
            .iter()
            .map(|a| crate::search_overlay_model::InstalledApp {
                id: if a.id.is_empty() {
                    a.name.clone()
                } else {
                    a.id.clone()
                },
                name: a.name.clone(),
                keywords: a.categories.clone(),
            })
            .collect();
        Ok(crate::search_overlay_model::search(
            &corpus, query, filter, now,
        ))
    }

    /// Leap-12 Start/search federation plan over the builtin
    /// corpus + installed apps. Read-only; recents and files
    /// are deliberately not supplied, so private history can
    /// never leak through this verb. `private_mode` suppresses
    /// history signals and recording in the returned plan.
    pub fn start_search_federation(
        &self,
        query: &str,
        limit: usize,
        private_mode: bool,
        now: i64,
    ) -> Result<StartFederationView, String> {
        use crate::start_search_federation as fed;
        self.read_gate("start search federation")?;
        if query.chars().count() > 512 {
            return Err("invalid input: query exceeds 512 characters".into());
        }
        let mut corpus = crate::search_overlay_model::SearchCorpus::builtin();
        corpus.installed_apps = self
            .apps
            .iter()
            .map(|a| crate::search_overlay_model::InstalledApp {
                id: if a.id.is_empty() {
                    a.name.clone()
                } else {
                    a.id.clone()
                },
                name: a.name.clone(),
                keywords: a.categories.clone(),
            })
            .collect();
        let candidates = fed::candidates_from_corpus(&corpus, &[], &[]);
        let policy = fed::PrivacyPolicy {
            private_mode,
            ..fed::PrivacyPolicy::default()
        };
        let caps = fed::Caps {
            total: limit.clamp(1, 100),
            ..fed::Caps::default()
        };
        let plan = fed::plan_federation(query, &candidates, &policy, caps, now);
        Ok(StartFederationView {
            query: plan.query.text.clone(),
            query_truncated: plan.query.truncated,
            query_stripped: plan.query.stripped,
            results: plan
                .flat
                .iter()
                .map(|r| StartFederationResultView {
                    source: r.source.id().to_string(),
                    id: r.id.clone(),
                    title: r.title.clone(),
                    subtitle: r.subtitle.clone(),
                    score: r.score,
                    tier: r.tier.label().to_string(),
                    pinned: r.pinned,
                    merged_sources: r
                        .merged_sources
                        .iter()
                        .map(|s| s.id().to_string())
                        .collect(),
                    accessibility_label: r.accessibility_label.clone(),
                })
                .collect(),
            duplicates_removed: plan.duplicates_removed,
            suppressed_private: plan.suppressed_private,
            suppressed_by_policy: plan.suppressed_by_policy,
            record_query: plan.history.record_query,
            record_selection: plan.history.record_selection,
        })
    }

    /// Plan (never execute) clearing/forgetting local Start
    /// search history. `scope` is `all`, `query`, `result`, or
    /// `source` (value = source id).
    pub fn plan_start_history_forget(
        &self,
        scope: &str,
        value: &str,
    ) -> Result<StartForgetPlanView, String> {
        use crate::start_search_federation as fed;
        self.read_gate("start search history planning")?;
        if value.chars().count() > 1_024 {
            return Err("invalid input: forget value too long".into());
        }
        let scope = match scope {
            "all" => fed::ForgetScope::All,
            "query" => fed::ForgetScope::Query(value.to_string()),
            "result" => fed::ForgetScope::Result(value.to_string()),
            "source" => fed::ForgetScope::Source(
                fed::Source::from_id(value)
                    .ok_or_else(|| format!("invalid input: unknown source {value:?}"))?,
            ),
            other => return Err(format!("invalid input: unknown forget scope {other:?}")),
        };
        let plan = fed::plan_forget(&scope);
        Ok(StartForgetPlanView {
            steps: plan.steps.iter().map(|s| s.label().to_string()).collect(),
            requires_confirmation: plan.requires_confirmation,
            local_only: plan.local_only,
            reason: plan.reason.to_string(),
        })
    }

    pub fn evaluate(&mut self, expr: &str, now: i64) -> Result<f64, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "evaluate",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calculator".into());
        }
        if expr.len() > 4096 {
            self.log(
                now,
                "evaluate",
                "expression too large".into(),
                false,
                "no state changed",
            );
            return Err("expression too large".into());
        }
        let result = eval_expr(expr);
        self.log(
            now,
            "evaluate",
            match &result {
                Ok(v) => format!("{expr} = {v}"),
                Err(e) => format!("{expr}: {e}"),
            },
            result.is_ok(),
            "no state changed",
        );
        result
    }

    // ----- workspace layouts (Leap-10) -----

    fn layout_view(&self, layout: &crate::workspace_layouts::WorkspaceLayout) -> LayoutView {
        LayoutView {
            id: layout.id,
            name: layout.name.clone(),
            description: layout.description.clone(),
            placements: layout.placements.len(),
            hotkey: layout.hotkey.as_ref().map(|h| h.canonical()),
            restore_count: layout.restore_count,
            active: self.layouts.store.active().map(|l| l.id) == Some(layout.id),
        }
    }

    pub fn list_workspace_layouts(&mut self) -> Result<Vec<LayoutView>, String> {
        self.read_gate("workspace layouts")?;
        self.layouts.reload();
        Ok(self
            .layouts
            .store
            .list()
            .into_iter()
            .map(|l| self.layout_view(l))
            .collect())
    }

    pub fn export_workspace_layouts(&mut self) -> Result<String, String> {
        self.read_gate("workspace layouts")?;
        self.layouts.reload();
        Ok(self.layouts.store.export_text())
    }

    pub fn diff_workspace_layouts(
        &mut self,
        a_name: &str,
        b_name: &str,
    ) -> Result<crate::workspace_layouts::LayoutDiff, String> {
        self.read_gate("workspace layouts")?;
        self.layouts.reload();
        let a = self
            .layouts
            .store
            .get_by_name(a_name)
            .ok_or_else(|| format!("no layout named {a_name:?}"))?;
        let b = self
            .layouts
            .store
            .get_by_name(b_name)
            .ok_or_else(|| format!("no layout named {b_name:?}"))?;
        Ok(crate::workspace_layouts::diff_layouts(a, b))
    }

    /// One gated layout write through the shared surface
    /// (persisted; GUI/CLI see the same store). Audit detail
    /// is the outcome message; Partial (persist leg failed)
    /// is reported as not-ok, never as success.
    fn layout_write(
        &mut self,
        verb: &str,
        action: LayoutAction,
        confirmed: bool,
        now: i64,
        undo: &str,
    ) -> Result<SurfaceOutcome, String> {
        self.gate(verb, confirmed, now)?;
        self.layouts.reload();
        let known = self.known_app_ids();
        let out = self.layouts.apply(action, None, &known);
        self.log(now, verb, out.message.clone(), out.is_applied(), undo);
        if out.is_applied() {
            Ok(out)
        } else {
            Err(out.message)
        }
    }

    pub fn save_workspace_layout(
        &mut self,
        name: &str,
        description: &str,
        placements: Vec<Placement>,
        confirmed: bool,
        now: i64,
    ) -> Result<u64, String> {
        self.layout_write(
            "save_workspace_layout",
            LayoutAction::Save {
                name: name.into(),
                description: description.into(),
                placements,
                now,
            },
            confirmed,
            now,
            "delete the layout to undo",
        )?;
        self.layouts
            .store
            .get_by_name(name)
            .map(|l| l.id)
            .ok_or_else(|| format!("layout {name:?} missing after save"))
    }

    pub fn rename_workspace_layout(
        &mut self,
        name: &str,
        new_name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.layout_write(
            "rename_workspace_layout",
            LayoutAction::Rename {
                name: name.into(),
                new_name: new_name.into(),
                now,
            },
            confirmed,
            now,
            "rename it back to undo",
        )
        .map(|_| ())
    }

    pub fn duplicate_workspace_layout(
        &mut self,
        name: &str,
        new_name: Option<&str>,
        confirmed: bool,
        now: i64,
    ) -> Result<u64, String> {
        self.layout_write(
            "duplicate_workspace_layout",
            LayoutAction::Duplicate {
                name: name.into(),
                new_name: new_name.map(String::from),
                now,
            },
            confirmed,
            now,
            "delete the copy to undo",
        )?;
        // The copy is the newest layout (highest id).
        self.layouts
            .store
            .list()
            .iter()
            .map(|l| l.id)
            .max()
            .ok_or_else(|| "no layout after duplicate".to_string())
    }

    pub fn delete_workspace_layout(
        &mut self,
        name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.layout_write(
            "delete_workspace_layout",
            LayoutAction::Delete { name: name.into() },
            confirmed,
            now,
            "layout cannot be restored unless exported earlier",
        )
        .map(|_| ())
    }

    /// Bind (`Some("Ctrl+Alt+1")`) or clear (`None`) a hotkey.
    pub fn set_workspace_layout_hotkey(
        &mut self,
        name: &str,
        hotkey: Option<&str>,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.layout_write(
            "set_workspace_layout_hotkey",
            LayoutAction::SetHotkey {
                name: name.into(),
                hotkey: hotkey.map(String::from),
                now,
            },
            confirmed,
            now,
            "clear or rebind the hotkey to undo",
        )
        .map(|_| ())
    }

    pub fn import_workspace_layouts(
        &mut self,
        text: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        let out = self.layout_write(
            "import_workspace_layouts",
            LayoutAction::Import { text: text.into() },
            confirmed,
            now,
            "delete the imported layouts to undo",
        )?;
        Ok(out.message)
    }

    /// Plan a restore; the HOST executes the steps (moves,
    /// launches). Control + confirmation because the plan is
    /// one step from rearranging the user's desktop.
    pub fn plan_workspace_layout_restore(
        &mut self,
        name: &str,
        current: &[CurrentWindow],
        monitors: &[MonitorProfile],
        installed_apps: &std::collections::BTreeSet<String>,
        options: RestoreOptions,
        confirmed: bool,
        now: i64,
    ) -> Result<RestorePlan, String> {
        self.gate("plan_workspace_layout_restore", confirmed, now)?;
        self.layouts.reload();
        let layout = match self.layouts.store.get_by_name(name) {
            Some(l) => l.clone(),
            None => {
                let e = format!("no layout named {name:?}");
                self.log(
                    now,
                    "plan_workspace_layout_restore",
                    e.clone(),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let plan = plan_restore(&layout, current, monitors, installed_apps, options);
        self.log(
            now,
            "plan_workspace_layout_restore",
            plan.summary(),
            true,
            "host has not executed the plan yet",
        );
        Ok(plan)
    }

    /// Restore a layout onto the shared window model
    /// (shell-next14): moves land and persist through
    /// WindowSurface::commit_wm; missing-app launches are a
    /// Partial leg — the surface/agent never spawns, the host
    /// launches through its known-app allowlist.
    pub fn layout_restore_apply(
        &mut self,
        name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("layout_restore_apply", confirmed, now)?;
        self.layouts.reload();
        self.windows.reload();
        let mut wm = self.windows.manager().wm().clone();
        let known = self.known_app_ids();
        let out = self.layouts.apply(
            LayoutAction::Restore {
                name: name.into(),
                now,
            },
            Some(&mut wm),
            &known,
        );
        let commit = if out.status != crate::shell_surfaces::SurfaceStatus::Refused {
            self.windows.commit_wm(wm)
        } else {
            out.clone()
        };
        let message = if commit.is_applied() {
            out.message.clone()
        } else {
            format!("{}; window session: {}", out.message, commit.message)
        };
        self.log(
            now,
            "layout_restore_apply",
            message.clone(),
            out.is_applied() && commit.is_applied(),
            "restore another layout or move windows back to undo",
        );
        Ok(SurfaceOutcome {
            status: out.status,
            message,
            legs: out.legs,
        })
    }

    /// Saved-session state for agents: counts/health/policy
    /// only, never window titles or app lists.
    pub fn session_state(&mut self, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("session state")?;
        self.session.reload();
        let mut out = vec![
            format!("attached:{}", self.session.data_dir_attached()),
            format!(
                "restore_minimized:{}",
                self.session.policy.restore_minimized
            ),
            format!("restore_focus:{}", self.session.policy.restore_focus),
            format!("max_age_secs:{}", self.session.policy.max_age_secs),
        ];
        match (&self.session.snapshot, self.session.health(now)) {
            (Some(s), Some(h)) => {
                out.push("snapshot:present".into());
                out.push(format!("windows:{}", s.windows.len()));
                out.push(format!("saved_at:{}", s.saved_at));
                out.push(format!("clean_shutdown:{}", s.clean_shutdown));
                out.push(format!("health_score:{}", h.score));
                out.push(format!("age_secs:{}", h.age_secs));
                out.push(format!("stale:{}", h.stale));
                out.push(format!("crash_loop_apps:{}", h.crash_loop_apps.len()));
            }
            _ => out.push("snapshot:none".into()),
        }
        if let Some(e) = &self.session.load_error {
            out.push(format!("load_error:{e}"));
        }
        Ok(out)
    }

    /// Session write through the shared surface. Capture and
    /// restore-placements act on the shared window model;
    /// launches stay a Partial host leg.
    pub fn session_apply(
        &mut self,
        action: SessionAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("session_apply", confirmed, now)?;
        self.session.reload();
        self.windows.reload();
        let mut wm = self.windows.manager().wm().clone();
        let known = self.known_app_ids();
        let needs_wm = matches!(
            action,
            SessionAction::CaptureNow { .. } | SessionAction::RestorePlacements { .. }
        );
        let out = self
            .session
            .apply(action, if needs_wm { Some(&mut wm) } else { None }, &known);
        if needs_wm && out.status != crate::shell_surfaces::SurfaceStatus::Refused {
            let commit = self.windows.commit_wm(wm);
            if !commit.is_applied() {
                self.log(
                    now,
                    "session_apply",
                    format!("{}; window session: {}", out.message, commit.message),
                    false,
                    "session snapshot can be cleared to undo",
                );
                return Ok(out);
            }
        }
        self.log(
            now,
            "session_apply",
            out.message.clone(),
            out.is_applied(),
            "session snapshot can be cleared or recaptured to undo",
        );
        Ok(out)
    }

    // ----- session restore (Leap-13) -----

    /// Health of a caller-supplied saved-session snapshot.
    /// Read-only; returns counts/notes, never window titles.
    pub fn assess_session_health(
        &self,
        session: &SavedSession,
        policy: &SessionRestorePolicy,
        now: i64,
    ) -> Result<SessionHealth, String> {
        self.read_gate("session health")?;
        Ok(assess_session_health(session, policy, now))
    }

    /// Plan restoring the previous login session; the HOST
    /// executes the waves (launches/placements) and reports
    /// outcomes. The facade launches/moves nothing. Control
    /// + confirmation because the plan is one step from
    /// relaunching the user's whole desktop. Audit detail is
    /// the plan summary only (no titles).
    pub fn plan_session_restore(
        &mut self,
        session: &SavedSession,
        env: &RestoreEnvironment,
        policy: &SessionRestorePolicy,
        confirmed: bool,
        now: i64,
    ) -> Result<SessionRestorePlan, String> {
        self.gate("plan_session_restore", confirmed, now)?;
        let plan = plan_session_restore(session, env, policy);
        self.log(
            now,
            "plan_session_restore",
            plan.summary(),
            true,
            "host has not executed the plan yet",
        );
        Ok(plan)
    }

    // ----- notification digest (Leap-14) -----

    /// Digest plan over the center's current items. Read-only:
    /// composes/holds nothing in the store, marks nothing
    /// read, arms no timer; the host presents a due digest
    /// and arms one timer for `next_release_in_secs`. The
    /// plan carries ids/apps/truncated titles only, never
    /// bodies.
    pub fn plan_notification_digest(
        &self,
        policy: &DigestPolicy,
        clock: &DigestClock,
    ) -> Result<DigestPlan, String> {
        self.read_gate("notification digest")?;
        Ok(plan_notification_digest(
            self.notifications.items(),
            policy,
            clock,
        ))
    }

    /// Validate a digest policy/clock pair. Read-only.
    pub fn validate_digest_policy(
        &self,
        policy: &DigestPolicy,
        clock: &DigestClock,
    ) -> Result<Vec<String>, String> {
        self.read_gate("notification digest")?;
        Ok(validate_digest_policy(policy, clock))
    }

    // ----- settings bundle migration (Leap-11) -----

    /// Export a v2 bundle. `pages` empty = all pages. Sensitive
    /// keys are excluded by the exporter and never returned.
    pub fn export_settings_bundle(
        &self,
        pages: &[&str],
        include_profiles: bool,
        now: i64,
    ) -> Result<String, String> {
        self.read_gate("settings bundle")?;
        self.bundle_gate()?;
        let selected = if pages.is_empty() {
            None
        } else {
            let mut set = std::collections::BTreeSet::new();
            for id in pages {
                set.insert(
                    crate::settings_migration::SettingsPage::from_id(id)
                        .ok_or_else(|| format!("unknown settings page {id:?}"))?,
                );
            }
            Some(set)
        };
        let options = crate::settings_migration::ExportOptions {
            pages: selected,
            include_profiles,
            created_unix: now,
            source: "agent".into(),
            ..crate::settings_migration::ExportOptions::default()
        };
        Ok(crate::settings_migration::export_bundle(
            &self.settings_config,
            Some(&self.settings_profiles),
            &options,
        )?
        .text)
    }

    /// Dry-run import plan; mutates nothing. The plan carries
    /// old/new values for non-sensitive keys only (sensitive
    /// entries are refused at parse time).
    pub fn plan_settings_import(
        &self,
        text: &str,
        policy: &str,
        allow_deletions: bool,
    ) -> Result<crate::settings_migration::MigrationPlan, String> {
        self.read_gate("settings bundle")?;
        self.bundle_gate()?;
        let policy = crate::settings_migration::MergePolicy::from_id(policy)
            .ok_or_else(|| format!("unknown merge policy {policy:?}"))?;
        let parsed = crate::settings_migration::parse_bundle(text)?;
        let mut options = crate::settings_migration::PlanOptions::new(policy);
        options.allow_deletions = allow_deletions;
        Ok(crate::settings_migration::plan_import(
            &self.settings_config,
            &parsed,
            &options,
        ))
    }

    /// Name the follow-through a confirmed apply of `plan`
    /// (from [`Self::plan_settings_import`] against the current
    /// document) would run, without mutating anything: applet
    /// resync modules for set keys, applet clear modules for
    /// deletions, and core system-batch steps, computed with
    /// the same planners the apply itself uses so the preview
    /// cannot drift from the run. A blocked plan (apply
    /// refuses) and a host-disabled resync (apply stores only)
    /// name no steps; `resync_enabled` distinguishes the two
    /// from a plan that genuinely needs no follow-through.
    /// Planning the system batch reads the live settings
    /// snapshot (like `settings.plan_import`); it executes
    /// nothing and writes nothing.
    pub fn plan_settings_import_follow_through(
        &self,
        plan: &crate::settings_migration::MigrationPlan,
    ) -> SettingsImportFollowThroughPlan {
        let mut out = SettingsImportFollowThroughPlan {
            resync_enabled: self.settings_import_resync,
            ..SettingsImportFollowThroughPlan::default()
        };
        if !self.settings_import_resync || plan.blocked {
            return out;
        }
        use crate::settings_migration::ActionKind;
        let set_keys: Vec<String> = plan
            .actions
            .iter()
            .filter(|a| a.kind == ActionKind::Set)
            .map(|a| a.key.clone())
            .collect();
        let deleted_keys: Vec<String> = plan
            .actions
            .iter()
            .filter(|a| a.kind == ActionKind::Delete)
            .map(|a| a.key.clone())
            .collect();
        if set_keys.is_empty() && deleted_keys.is_empty() {
            return out;
        }
        // The merged document the apply would store; a plan
        // that no longer applies cleanly (stale against the
        // current document) names nothing rather than steps
        // computed from a document nobody will store.
        let Ok((merged, _)) =
            crate::settings_migration::apply_plan(&self.settings_config, plan, 0, "plan")
        else {
            return out;
        };
        out.applet_resync_modules =
            crate::settings_bundle::import_applet_resync_plan(&merged, &set_keys)
                .into_iter()
                .map(|p| p.module)
                .collect();
        out.applet_clear_modules = Self::deleted_applet_modules(&deleted_keys)
            .into_keys()
            .collect();
        let changed: Vec<String> = set_keys
            .iter()
            .chain(deleted_keys.iter())
            .cloned()
            .collect();
        let batch_needed = changed.iter().any(|key| {
            crate::settings_apply_engine::row_id_for_config_key(key).is_some()
                || crate::settings_apply_engine::host_module_for_config_key(key).is_some()
        });
        if batch_needed {
            let snap = crate::settings::snapshot();
            out.system_batch_plan = crate::settings_bundle::import_system_batch_plan(
                &snap,
                &self.settings_config,
                &merged,
                &changed,
            );
        }
        out
    }

    /// Apply a bundle import. Control + confirmation; the
    /// rollback snapshot is kept for `rollback_settings_import`.
    /// After the merged document is stored, the same apply
    /// follow-through as the CLI import and agent
    /// `settings.import` runs (unless the host disabled
    /// `settings_import_resync`): deleted applet keys are
    /// cleared from their backends, set applet keys resync
    /// backend state + host executors, and the core system
    /// batch runs for core/host-surface keys. A refused
    /// resync (corrupt backend state, preserved fail-closed)
    /// or a non-applied system step does not undo the stored
    /// import; the returned summary names it stored but not
    /// applied instead of claiming plain success, and the
    /// audit entry is marked not-ok. Audit records counts
    /// only, never values. This entry point does not persist:
    /// hosts with a settings file must use
    /// [`Self::apply_settings_import_persisting`] so the
    /// document is saved BEFORE any backend/host follow-through
    /// runs. Persisting afterwards would leave a failed save
    /// with applied-but-unstored values and no undo handle.
    pub fn apply_settings_import(
        &mut self,
        text: &str,
        policy: &str,
        allow_deletions: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.apply_settings_import_persisting(
            text,
            policy,
            allow_deletions,
            confirmed,
            now,
            &mut |_| Ok(()),
        )
    }

    /// [`Self::apply_settings_import`] with host persistence
    /// ordered before the follow-through, mirroring the CLI
    /// import and agent `settings.import` (write the merged
    /// document, then resync). `persist` receives the merged
    /// document; if it fails, nothing is stored in memory, no
    /// rollback snapshot is installed, and no applet/host
    /// follow-through runs — the error says so and the audit
    /// entry is not-ok. Only after `persist` succeeds is the
    /// document stored, the snapshot kept, and the resync /
    /// system batch run (whose own refusals are then honestly
    /// stored-but-not-applied, recoverable by rollback).
    pub fn apply_settings_import_persisting(
        &mut self,
        text: &str,
        policy: &str,
        allow_deletions: bool,
        confirmed: bool,
        now: i64,
        persist: &mut dyn FnMut(&foundation::Config) -> Result<(), String>,
    ) -> Result<String, String> {
        let roots = self
            .policy_roots
            .clone()
            .unwrap_or_else(crate::settings_applet_backends::default_roots);
        let runner = crate::settings_backends::SystemRunner {
            timeout: std::time::Duration::from_secs(20),
        };
        let (summary, batch) = self.apply_settings_import_with(
            text,
            policy,
            allow_deletions,
            confirmed,
            now,
            &roots,
            &runner,
            None,
            crate::settings_personalization::OsKind::current(),
            persist,
        )?;
        Self::journal_import_batch(batch.as_ref(), now);
        Ok(summary)
    }

    /// [`Self::apply_settings_import`] against explicit
    /// backend roots, host runner, snapshot and OS (tests
    /// inject all four so no real state or host tool is
    /// touched). `snap: None` reads the live snapshot, and
    /// only when a changed key actually plans a system step.
    /// Returns the summary plus the system batch report, if
    /// one ran, for the caller's apply journal.
    #[allow(clippy::too_many_arguments)]
    fn apply_settings_import_with(
        &mut self,
        text: &str,
        policy: &str,
        allow_deletions: bool,
        confirmed: bool,
        now: i64,
        roots: &crate::settings_applet_backends::BackendRoots,
        runner: &dyn crate::settings_backends::CommandRunner,
        snap: Option<&crate::settings::Snapshot>,
        os: crate::settings_personalization::OsKind,
        persist: &mut dyn FnMut(&foundation::Config) -> Result<(), String>,
    ) -> Result<(String, Option<crate::settings_apply_engine::BatchReport>), String> {
        self.gate("apply_settings_import", confirmed, now)?;
        if let Err(e) = self.bundle_gate() {
            self.log(
                now,
                "apply_settings_import",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let plan = match self.plan_settings_import(text, policy, allow_deletions) {
            Ok(plan) => plan,
            Err(e) => {
                self.log(
                    now,
                    "apply_settings_import",
                    e.clone(),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let current = self.settings_config.clone();
        match crate::settings_migration::apply_plan(&current, &plan, now, "agent import") {
            Ok((config, snapshot)) => {
                use crate::settings_migration::ActionKind;
                let set_keys: Vec<String> = plan
                    .actions
                    .iter()
                    .filter(|a| a.kind == ActionKind::Set)
                    .map(|a| a.key.clone())
                    .collect();
                let deleted_keys: Vec<String> = plan
                    .actions
                    .iter()
                    .filter(|a| a.kind == ActionKind::Delete)
                    .map(|a| a.key.clone())
                    .collect();
                // Persist BEFORE storing/resyncing: a failed
                // save must leave document, backends and host
                // exactly as they were, never applied-but-
                // unstored. Audit detail stays generic (the
                // host error may carry a path); the returned
                // error carries it for the caller.
                if let Err(e) = persist(&config) {
                    self.log(
                        now,
                        "apply_settings_import",
                        "persist failed; no state changed, no follow-through ran".into(),
                        false,
                        "no state changed",
                    );
                    return Err(format!(
                        "settings import not persisted: {e}; no state changed                          and no applet/host follow-through ran"
                    ));
                }
                self.settings_config = config;
                self.settings_rollback = Some(snapshot);
                let follow = self.import_follow_through(
                    roots,
                    runner,
                    snap,
                    os,
                    &current,
                    &set_keys,
                    &deleted_keys,
                );
                let summary = format!("{}{}", plan.summary(), follow.suffix);
                self.log(
                    now,
                    "apply_settings_import",
                    format!("{}; {}", plan.summary(), follow.audit),
                    follow.fully_applied,
                    "rollback_settings_import restores the prior values",
                );
                Ok((summary, follow.batch))
            }
            Err(e) => {
                self.log(
                    now,
                    "apply_settings_import",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Roll back the last applied import, with the same
    /// applet/host follow-through as the import itself:
    /// restored values resync, keys the import added are
    /// cleared from their backends, and non-applied steps
    /// are reported stored but not applied, never as a
    /// plain successful rollback. Does not persist; hosts
    /// with a settings file must use
    /// [`Self::rollback_settings_import_persisting`].
    pub fn rollback_settings_import(
        &mut self,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.rollback_settings_import_persisting(confirmed, now, &mut |_| Ok(()))
    }

    /// [`Self::rollback_settings_import`] with host
    /// persistence ordered before the follow-through, as in
    /// [`Self::apply_settings_import_persisting`]: `persist`
    /// receives the restored document first. If it fails, the
    /// rollback snapshot is kept for retry, the document stays
    /// imported, and no backend/host resync runs — never
    /// restored-but-unstored values with the snapshot consumed.
    /// Hosts with a settings file must use this entry point.
    pub fn rollback_settings_import_persisting(
        &mut self,
        confirmed: bool,
        now: i64,
        persist: &mut dyn FnMut(&foundation::Config) -> Result<(), String>,
    ) -> Result<String, String> {
        let roots = self
            .policy_roots
            .clone()
            .unwrap_or_else(crate::settings_applet_backends::default_roots);
        let runner = crate::settings_backends::SystemRunner {
            timeout: std::time::Duration::from_secs(20),
        };
        let (summary, batch) = self.rollback_settings_import_with(
            confirmed,
            now,
            &roots,
            &runner,
            None,
            crate::settings_personalization::OsKind::current(),
            persist,
        )?;
        Self::journal_import_batch(batch.as_ref(), now);
        Ok(summary)
    }

    /// [`Self::rollback_settings_import`] with injected
    /// roots/runner/snapshot/OS, as in
    /// [`Self::apply_settings_import_with`].
    fn rollback_settings_import_with(
        &mut self,
        confirmed: bool,
        now: i64,
        roots: &crate::settings_applet_backends::BackendRoots,
        runner: &dyn crate::settings_backends::CommandRunner,
        snap: Option<&crate::settings::Snapshot>,
        os: crate::settings_personalization::OsKind,
        persist: &mut dyn FnMut(&foundation::Config) -> Result<(), String>,
    ) -> Result<(String, Option<crate::settings_apply_engine::BatchReport>), String> {
        self.gate("rollback_settings_import", confirmed, now)?;
        if let Err(e) = self.bundle_gate() {
            self.log(
                now,
                "rollback_settings_import",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let Some(snapshot) = self.settings_rollback.take() else {
            let e = "no settings import to roll back".to_string();
            self.log(
                now,
                "rollback_settings_import",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        };
        let current = self.settings_config.clone();
        match crate::settings_migration::rollback(&current, &snapshot) {
            Ok(config) => {
                // Keys restored to a prior value are sets;
                // keys the import added (prior absent) are
                // deletions the backends must clear.
                let set_keys: Vec<String> = snapshot
                    .prior
                    .iter()
                    .filter(|(_, prior)| prior.is_some())
                    .map(|(key, _)| key.clone())
                    .collect();
                let deleted_keys: Vec<String> = snapshot
                    .prior
                    .iter()
                    .filter(|(_, prior)| prior.is_none())
                    .map(|(key, _)| key.clone())
                    .collect();
                // Persist the restored document BEFORE
                // storing/resyncing; on failure keep the
                // snapshot so the rollback can be retried and
                // leave document/backends/host imported.
                if let Err(e) = persist(&config) {
                    self.settings_rollback = Some(snapshot);
                    self.log(
                        now,
                        "rollback_settings_import",
                        "persist failed; no state changed, no follow-through ran".into(),
                        false,
                        "retry rollback_settings_import",
                    );
                    return Err(format!(
                        "settings rollback not persisted: {e}; no state changed,                          no applet/host follow-through ran, and the rollback                          snapshot is kept for retry"
                    ));
                }
                self.settings_config = config;
                let follow = self.import_follow_through(
                    roots,
                    runner,
                    snap,
                    os,
                    &current,
                    &set_keys,
                    &deleted_keys,
                );
                let summary = format!("{}{}", snapshot.summary(), follow.suffix);
                self.log(
                    now,
                    "rollback_settings_import",
                    format!("{}; {}", snapshot.summary(), follow.audit),
                    follow.fully_applied,
                    "import again to redo",
                );
                Ok((summary, follow.batch))
            }
            Err(e) => {
                self.settings_rollback = Some(snapshot);
                self.log(
                    now,
                    "rollback_settings_import",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Record a system batch that actually ran in the apply
    /// journal, like the CLI import and agent
    /// `settings.import`. Best-effort: the summary already
    /// reported the outcome either way.
    fn journal_import_batch(batch: Option<&crate::settings_apply_engine::BatchReport>, now: i64) {
        if let Some(report) = batch {
            if !report.steps.is_empty() {
                let _ = crate::settings_apply_engine::ApplyJournal::record_and_save(
                    &crate::settings_apply_engine::journal_path(&crate::data_dir()),
                    report,
                    now,
                );
            }
        }
    }

    /// The apply follow-through shared by import and
    /// rollback, against the just-stored `self.settings_config`
    /// (the merged/restored document) and the pre-change
    /// `current`. Mirrors the CLI/agent import order: clear
    /// deleted applet keys, resync set applet keys (backend
    /// state, external consumers, host executors; corrupt
    /// state refused fail-closed inside the sync), then the
    /// core system batch best-effort. Nothing here rolls the
    /// stored document back — a failure is reported in the
    /// suffix/audit as stored but not applied.
    #[allow(clippy::too_many_arguments)]
    fn import_follow_through(
        &self,
        roots: &crate::settings_applet_backends::BackendRoots,
        runner: &dyn crate::settings_backends::CommandRunner,
        snap: Option<&crate::settings::Snapshot>,
        os: crate::settings_personalization::OsKind,
        current: &foundation::Config,
        set_keys: &[String],
        deleted_keys: &[String],
    ) -> ImportFollowThrough {
        if set_keys.is_empty() && deleted_keys.is_empty() {
            return ImportFollowThrough {
                suffix: String::new(),
                audit: "no keys changed; nothing to resync".into(),
                fully_applied: true,
                batch: None,
            };
        }
        if !self.settings_import_resync {
            return ImportFollowThrough {
                suffix: "; stored in the settings document only — applet backends \
                         and host surfaces not resynced (disabled by host); values \
                         apply on restart or when the host applies them"
                    .into(),
                audit: "resync disabled by host (stored only)".into(),
                fully_applied: false,
                batch: None,
            };
        }
        let merged = &self.settings_config;
        let mut outcomes = Self::clear_deleted_applets(roots, deleted_keys, runner, os);
        outcomes.extend(crate::settings_bundle::resync_imported_applets_with(
            roots, merged, set_keys, runner, os,
        ));
        let mut parts: Vec<String> = Vec::new();
        let mut audit_parts: Vec<String> = Vec::new();
        let mut fully_applied = outcomes.iter().all(|o| o.ok);
        if !outcomes.is_empty() {
            let failed = outcomes.iter().filter(|o| !o.ok).count();
            parts.push(format!(
                "applet resync: {}",
                outcomes
                    .iter()
                    .map(|o| o.note.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
            audit_parts.push(format!(
                "applet resync {} module(s), {failed} failed",
                outcomes.len()
            ));
        }
        // Core system batch: only when a changed key can plan
        // a step (core backend-plan row or host surface), so
        // stored-preference imports neither probe the live
        // snapshot nor claim a batch that never ran.
        let changed: Vec<String> = set_keys
            .iter()
            .chain(deleted_keys.iter())
            .cloned()
            .collect();
        let batch_needed = changed.iter().any(|key| {
            crate::settings_apply_engine::row_id_for_config_key(key).is_some()
                || crate::settings_apply_engine::host_module_for_config_key(key).is_some()
        });
        let mut batch = None;
        if batch_needed {
            let live_snap;
            let snap = match snap {
                Some(snap) => snap,
                None => {
                    live_snap = crate::settings::snapshot();
                    &live_snap
                }
            };
            let plan =
                crate::settings_bundle::import_system_batch_plan(snap, current, merged, &changed);
            match crate::settings_bundle::run_import_system_batch_with(
                runner, snap, current, merged, &changed,
            ) {
                Ok(report) if !report.steps.is_empty() => {
                    let not_applied = report.steps.iter().filter(|s| !s.outcome.applied()).count();
                    fully_applied &= report.all_applied();
                    parts.push(format!(
                        "system batch: {} ({})",
                        report.summary(),
                        report
                            .steps
                            .iter()
                            .map(|s| format!("{}: {}", s.id, s.outcome.label()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                    audit_parts.push(format!(
                        "system batch {} step(s), {not_applied} not applied",
                        report.steps.len()
                    ));
                    batch = Some(report);
                }
                Ok(_) => {}
                Err(e) => {
                    fully_applied = false;
                    parts.push(format!(
                        "system batch refused: {e}; planned step(s) stored but \
                         not applied: {}",
                        plan.iter().map(|s| s.id).collect::<Vec<_>>().join(", ")
                    ));
                    audit_parts.push(format!(
                        "system batch refused; {} planned step(s) not applied",
                        plan.len()
                    ));
                }
            }
        }
        ImportFollowThrough {
            suffix: parts
                .iter()
                .map(|part| format!("; {part}"))
                .collect::<String>(),
            audit: if audit_parts.is_empty() {
                "no applet or system follow-through needed".into()
            } else {
                audit_parts.join("; ")
            },
            fully_applied,
            batch,
        }
    }

    /// Clear deleted `ext.*` applet keys from their backends
    /// (revert to model defaults + host executor), mirroring
    /// reset/clear resync: the set-key resync overlays on
    /// existing state and would leave a deleted key's line
    /// serving the old value. Corrupt state refuses
    /// fail-closed and is reported, never overwritten.
    /// Non-backend modules plan nothing here — host pages are
    /// the system batch's surface, the rest serve no backend.
    /// Deleted `ext.*` keys grouped by applet backend module
    /// (native key names), the one grouping both the clear
    /// follow-through and the dry-run plan naming use, so the
    /// preview cannot name modules the run would not clear
    /// (or miss ones it would). Sensitive keys and modules
    /// without a backend plan nothing.
    fn deleted_applet_modules(
        deleted_keys: &[String],
    ) -> std::collections::BTreeMap<String, Vec<String>> {
        let mut by_module: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for key in deleted_keys {
            let Some(rest) = key.strip_prefix("ext.") else {
                continue;
            };
            let Some((module, native)) = rest.split_once('.') else {
                continue;
            };
            if native.is_empty()
                || !crate::settings_applet_backends::has_backend(module)
                || crate::settings_bundle::is_sensitive_key(key)
            {
                continue;
            }
            by_module
                .entry(module.to_string())
                .or_default()
                .push(native.to_string());
        }
        by_module
    }

    fn clear_deleted_applets(
        roots: &crate::settings_applet_backends::BackendRoots,
        deleted_keys: &[String],
        runner: &dyn crate::settings_backends::CommandRunner,
        os: crate::settings_personalization::OsKind,
    ) -> Vec<crate::settings_bundle::ImportResyncOutcome> {
        Self::deleted_applet_modules(deleted_keys)
            .into_iter()
            .map(|(module, keys)| {
                match crate::settings_applet_backends::clear_module_keys(roots, &module, &keys) {
                    Ok(report) => {
                        let mut note = format!("{module}: {}", report.suffix());
                        if let Some(out) = crate::settings_applet_backends::applet_host_outcome(
                            roots, &module, runner, os,
                        ) {
                            note.push_str(&format!("; host: {}", out.message));
                        }
                        crate::settings_bundle::ImportResyncOutcome {
                            module,
                            ok: true,
                            note,
                        }
                    }
                    Err(e) => crate::settings_bundle::ImportResyncOutcome {
                        module: module.clone(),
                        ok: false,
                        note: format!(
                            "{module}: backend resync failed: {e}; deleted values are \
                             removed from settings but the applet backend still \
                             serves them"
                        ),
                    },
                }
            })
            .collect()
    }

    pub fn plan_profile_migration(
        &self,
        text: &str,
        policy: &str,
    ) -> Result<crate::settings_migration::ProfileMigrationPlan, String> {
        self.read_gate("settings profiles")?;
        self.bundle_gate()?;
        let policy = crate::settings_migration::ProfileConflictPolicy::from_id(policy)
            .ok_or_else(|| format!("unknown profile conflict policy {policy:?}"))?;
        let parsed = crate::settings_migration::parse_bundle(text)?;
        Ok(crate::settings_migration::plan_profile_migration(
            &self.settings_profiles,
            &parsed,
            policy,
        ))
    }

    pub fn apply_profile_migration(
        &mut self,
        text: &str,
        policy: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("apply_profile_migration", confirmed, now)?;
        if let Err(e) = self.bundle_gate() {
            self.log(
                now,
                "apply_profile_migration",
                e.clone(),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let parsed = match crate::settings_migration::parse_bundle(text) {
            Ok(parsed) => parsed,
            Err(e) => {
                self.log(
                    now,
                    "apply_profile_migration",
                    e.clone(),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        let plan = match self.plan_profile_migration(text, policy) {
            Ok(plan) => plan,
            Err(e) => {
                self.log(
                    now,
                    "apply_profile_migration",
                    e.clone(),
                    false,
                    "no state changed",
                );
                return Err(e);
            }
        };
        match crate::settings_migration::apply_profile_migration(
            &mut self.settings_profiles,
            &parsed,
            &plan,
            now,
        ) {
            Ok(outcomes) => {
                let summary = outcomes.join("; ");
                self.log(
                    now,
                    "apply_profile_migration",
                    summary.clone(),
                    true,
                    "delete imported profiles to undo",
                );
                Ok(summary)
            }
            Err(e) => {
                self.log(
                    now,
                    "apply_profile_migration",
                    e.clone(),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Authorise one screenshot. Requires the separate
    /// `can_screenshot` permission (control alone is not
    /// enough) plus confirmation when configured. Every
    /// attempt is audited.
    pub fn request_screenshot(
        &mut self,
        confirmed: bool,
        now: i64,
    ) -> Result<ScreenshotGrant, String> {
        if !self.permissions.can_screenshot {
            self.log(
                now,
                "request_screenshot",
                "refused: no screenshot permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not take screenshots".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "request_screenshot",
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        let dir = screenshot_dir();
        self.log(
            now,
            "request_screenshot",
            format!("screenshot authorised into {}", dir.display()),
            true,
            "delete the saved PNG to undo",
        );
        Ok(ScreenshotGrant { dir })
    }

    // ----- privacy & app permissions (Leap-9) -----
    //
    // Reads expose grant state and recent-access summaries
    // (app ids, kinds, outcomes, times — never paths or
    // content). Recent-access reads are audited: usage history
    // is sensitive even without content. Control verbs can
    // only tighten: revoke a grant, or set a default policy
    // to ask/deny. There is deliberately no verb to grant an
    // app permission or turn a global switch on — granting is
    // a human action in Settings, never an agent action.

    /// Per-kind permission overview (global switch, default
    /// policy, grant counts, last access).
    pub fn privacy_overview(
        &self,
        now: i64,
    ) -> Result<Vec<crate::settings_privacy_security::KindOverview>, String> {
        self.read_gate("privacy settings")?;
        Ok(self.privacy.permission_overview(now))
    }

    /// Standing per-app grants. Scope is a folder-area key,
    /// never a path.
    pub fn list_app_permissions(&self) -> Result<Vec<AppPermissionView>, String> {
        self.read_gate("app permissions")?;
        Ok(self
            .privacy
            .app_grants()
            .iter()
            .map(|g| AppPermissionView {
                app_id: g.app_id.clone(),
                kind: g.kind.key(),
                decision: g.decision.key(),
                scope: g.scope.map(|s| s.key()),
            })
            .collect())
    }

    /// Recent permission-access entries, newest first, capped
    /// at 100. Audited on every call.
    pub fn recent_permission_access(
        &mut self,
        kind_key: Option<&str>,
        limit: usize,
        now: i64,
    ) -> Result<Vec<AccessView>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "recent_permission_access",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read recent permission access".into());
        }
        let kind = match kind_key {
            Some(k) => Some(
                crate::settings_privacy_security::PermissionKind::from_key(k)
                    .ok_or_else(|| format!("unknown permission kind {k:?}"))?,
            ),
            None => None,
        };
        let views: Vec<AccessView> = self
            .privacy
            .recent_access(kind, None, limit.clamp(1, 100))
            .iter()
            .map(|e| AccessView {
                at_unix: e.at_unix,
                app_id: e.app_id.clone(),
                kind: e.kind.key(),
                outcome: e.outcome.key(),
                area: e.area.clone(),
            })
            .collect();
        self.log(
            now,
            "recent_permission_access",
            format!("{} recent-access entries read", views.len()),
            true,
            "usage history was disclosed to the agent",
        );
        Ok(views)
    }

    /// Revoke one standing grant (tightening only). Control +
    /// confirmation, audited either way.
    pub fn revoke_app_permission(
        &mut self,
        app_id: &str,
        kind_key: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<bool, String> {
        self.gate("revoke_app_permission", confirmed, now)?;
        let kind = crate::settings_privacy_security::PermissionKind::from_key(kind_key)
            .ok_or_else(|| format!("unknown permission kind {kind_key:?}"))?;
        let removed = self.privacy.revoke_app_permission(app_id, kind);
        let temp_removed = self.privacy.revoke_temporary(app_id, kind);
        self.log(
            now,
            "revoke_app_permission",
            format!(
                "{} {} grant {}",
                app_id,
                kind.key(),
                if removed || temp_removed {
                    "revoked"
                } else {
                    "not present"
                }
            ),
            true,
            "re-grant in Settings > Privacy & security to undo",
        );
        Ok(removed || temp_removed)
    }

    /// Set the default policy for new apps to `ask` or `deny`.
    /// `allow` is refused by the model. Control +
    /// confirmation, audited either way.
    pub fn set_default_permission_policy(
        &mut self,
        kind_key: &str,
        policy_key: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_default_permission_policy", confirmed, now)?;
        let kind = crate::settings_privacy_security::PermissionKind::from_key(kind_key)
            .ok_or_else(|| format!("unknown permission kind {kind_key:?}"))?;
        match self.privacy.set_default_policy_key(kind, policy_key) {
            Ok(()) => {
                self.log(
                    now,
                    "set_default_permission_policy",
                    format!("{} default policy set to {}", kind.key(), policy_key),
                    true,
                    "change it back in Settings > Privacy & security",
                );
                Ok(())
            }
            Err(issue) => {
                self.log(
                    now,
                    "set_default_permission_policy",
                    format!("refused: {}", issue.message),
                    false,
                    "no state changed",
                );
                Err(issue.message)
            }
        }
    }
    // ----- shell surfaces (shell-next10) -----

    fn known_app_ids(&self) -> std::collections::BTreeSet<String> {
        self.apps.iter().map(|a| a.exec.clone()).collect()
    }

    pub fn start_state(&self, now: i64) -> Result<StartStateView, String> {
        self.read_gate("Start menu state")?;
        let cells = self
            .start
            .grid()
            .iter()
            .map(|c| match c {
                GridCell::App(pin) => format!("app:{}:{}", pin.app_id, pin.label),
                GridCell::Folder(f) => {
                    format!("folder:{}:{}:{}", f.id, f.name, f.app_ids.join(","))
                }
            })
            .collect();
        let recommended = self
            .start
            .recommended_top(now, 12)
            .iter()
            .map(|r| format!("{}:{}", r.id, r.label))
            .collect();
        Ok(StartStateView {
            layout: self.start.layout().as_str(),
            cells,
            recommended,
        })
    }

    /// One Start write through the shared entry point. Control +
    /// confirmation gated and audited; unknown apps refuse when
    /// the facade knows the catalogue.
    pub fn start_apply(
        &mut self,
        action: StartAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("start_apply", confirmed, now)?;
        let known = self.known_app_ids();
        let out = self.start.apply(action, &known);
        self.log(
            now,
            "start_apply",
            out.message.clone(),
            out.is_applied(),
            "Start state can be changed again from Start or this verb",
        );
        Ok(out)
    }

    pub fn tray_state(&self, now: i64, tz_offset_secs: i64) -> Result<TrayStateView, String> {
        self.read_gate("system tray state")?;
        let (bar, over) = self.tray.layout(4);
        let hidden = self
            .tray
            .store
            .icons()
            .iter()
            .filter(|i| {
                self.tray.store.visibility(&i.id) == TrayVisibility::Hide
                    && !bar.iter().any(|b| b.id == i.id)
            })
            .map(|i| i.id.clone())
            .collect();
        Ok(TrayStateView {
            taskbar: bar.iter().map(|i| i.id.clone()).collect(),
            overflow: over.iter().map(|i| i.id.clone()).collect(),
            hidden,
            attention: self.tray.attention_count(),
            dnd_active: self.tray.dnd_active(now, tz_offset_secs, false),
            dnd_rules: self
                .tray
                .dnd
                .rules
                .iter()
                .map(|r| {
                    format!(
                        "{}:{}-{}:{}",
                        r.name,
                        r.start_minute,
                        r.end_minute,
                        if r.enabled { "on" } else { "off" }
                    )
                })
                .collect(),
        })
    }

    pub fn tray_apply(
        &mut self,
        action: TraySurfaceAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("tray_apply", confirmed, now)?;
        let out = self.tray.apply(action);
        self.log(
            now,
            "tray_apply",
            out.message.clone(),
            out.is_applied(),
            "tray/DND state can be changed again from the tray or this verb",
        );
        Ok(out)
    }

    pub fn snooze_notification(
        &mut self,
        id: u64,
        preset: Option<SnoozePreset>,
        confirmed: bool,
        now: i64,
        tz_offset_secs: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("snooze_notification", confirmed, now)?;
        let live: Vec<u64> = self.notifications.items().iter().map(|n| n.id).collect();
        let action = match preset {
            Some(preset) => NotificationAction2::Snooze {
                id,
                preset,
                now_unix: now,
                tz_offset_secs,
            },
            None => NotificationAction2::Unsnooze { id },
        };
        let out = self.notif_surface.apply(action, &live);
        self.log(
            now,
            "snooze_notification",
            out.message.clone(),
            out.is_applied(),
            "unsnooze restores the notification to the center",
        );
        Ok(out)
    }

    /// Grouped center summaries (no bodies), snoozed hidden;
    /// `query` filters through history search first.
    pub fn notification_groups(&self, query: &str, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("notification groups")?;
        let items = self.notifications.items();
        if query.trim().is_empty() {
            Ok(self
                .notif_surface
                .groups(items, now)
                .iter()
                .map(|g| format!("{}: {}", g.app, g.summary()))
                .collect())
        } else {
            let hits = self
                .notif_surface
                .search(items, query, HistoryFilter::default(), now);
            Ok(hits
                .iter()
                .map(|n| format!("{}:{}:{}", n.id, n.app, n.title))
                .collect())
        }
    }

    pub fn taskbar_progress(&self) -> Result<Vec<String>, String> {
        self.read_gate("taskbar progress")?;
        Ok(self
            .progress
            .all_apps()
            .iter()
            .map(|p| format!("{}:{}:{}", p.app_id, p.state.label(), p.tooltip()))
            .collect())
    }

    /// Report/clear one window's progress. Control only (like
    /// posting a notification: visible, self-expiring), audited.
    pub fn report_taskbar_progress(
        &mut self,
        window_id: u64,
        app_id: &str,
        state: ProgressState,
        fraction: f32,
        caption: Option<String>,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        if !self.permissions.can_control {
            self.log(
                now,
                "report_taskbar_progress",
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        let out = self.progress.apply(ProgressAction::Report {
            window_id,
            app_id: app_id.to_string(),
            state,
            fraction,
            caption,
            now_unix: now,
        });
        self.log(
            now,
            "report_taskbar_progress",
            out.message.clone(),
            out.is_applied(),
            "report state none or let it expire to clear",
        );
        Ok(out)
    }

    pub fn taskbar_pins(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("taskbar pins")?;
        self.taskbar.reload();
        let badges = self.taskbar.badges(self.notifications.items());
        let mut out = Vec::new();
        for (i, pin) in self.taskbar.pins.pins().iter().enumerate() {
            out.push(format!(
                "pin:{}:{}:{}:badge={}",
                i + 1,
                pin.app_id,
                pin.label,
                badges.count(&pin.app_id)
            ));
            if let Some(jump) = self.taskbar.jump.get(&pin.app_id) {
                for recent in &jump.recent {
                    out.push(format!("recent:{}:{}", pin.app_id, recent));
                }
            }
        }
        Ok(out)
    }

    pub fn taskbar_pin_apply(
        &mut self,
        action: TaskbarPinAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("taskbar_pin_apply", confirmed, now)?;
        self.taskbar.reload();
        let mut known = self.known_app_ids();
        for pin in self.taskbar.pins.pins() {
            known.insert(pin.app_id.clone());
        }
        let out = self.taskbar.apply(action, &known);
        self.log(
            now,
            "taskbar_pin_apply",
            out.message.clone(),
            out.is_applied(),
            "taskbar pins can be changed again from the taskbar or this verb",
        );
        Ok(out)
    }

    pub fn digest_state(&mut self, now: i64, tz_offset_secs: i64) -> Result<Vec<String>, String> {
        self.read_gate("notification digest state")?;
        self.notif_surface.reload_digest();
        let plan = self
            .notif_surface
            .digest_plan(self.notifications.items(), now, tz_offset_secs);
        let mut out = vec![
            format!("enabled:{}", self.notif_surface.digest.enabled),
            format!(
                "critical_bypass:{}",
                self.notif_surface.digest.critical_bypass
            ),
            format!("held:{}", self.notif_surface.digest_held.len()),
            format!("summary:{}", plan.summary()),
        ];
        for sc in &self.notif_surface.digest.schedules {
            out.push(format!(
                "schedule:{}:{}:mask={}:{}",
                sc.id,
                sc.label(),
                sc.weekday_mask,
                if sc.enabled { "on" } else { "off" }
            ));
        }
        for rule in &self.notif_surface.digest.app_rules {
            out.push(format!("rule:{}:{}", rule.app, rule.mode.id()));
        }
        Ok(out)
    }

    pub fn digest_apply(
        &mut self,
        action: DigestAction,
        confirmed: bool,
        now: i64,
        tz_offset_secs: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("digest_apply", confirmed, now)?;
        self.notif_surface.reload_digest();
        let out = self.notif_surface.apply_digest(action, now, tz_offset_secs);
        self.log(
            now,
            "digest_apply",
            out.message.clone(),
            out.is_applied(),
            "digest policy can be changed again from Notifications or this verb",
        );
        Ok(out)
    }

    // ----- shell-next11 surfaces -----

    pub fn desktop_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("desktop icon state")?;
        self.desktop.reload();
        let mut out = vec![
            format!("mode:{}", self.desktop.mode.token()),
            format!("sort:{}", self.desktop.sort.token()),
            format!("show_icons:{}", self.desktop.show_icons),
            format!("attached:{}", self.surfaces_attached()),
        ];
        for (id, (col, row)) in &self.desktop.layout.positions {
            out.push(format!("icon:{id}:{col},{row}"));
        }
        Ok(out)
    }

    /// Desktop write through the shared entry point. `metas` is
    /// the host-scanned live entry set (bus adapter scans the
    /// real desktop folder; agents cannot invent entries).
    pub fn desktop_apply(
        &mut self,
        action: DesktopAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("desktop_apply", confirmed, now)?;
        self.desktop.reload();
        let out = self.desktop.apply(action);
        self.log(
            now,
            "desktop_apply",
            out.message.clone(),
            out.is_applied(),
            "desktop layout can be changed again from the desktop or this verb",
        );
        Ok(out)
    }

    pub fn lock_policy_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("lock policy state")?;
        self.lock.reload();
        let p = &self.lock.policy;
        let mut out = vec![
            format!("idle_timeout_secs:{}", p.idle_timeout_secs),
            format!("lock_on_sleep:{}", p.lock_on_sleep),
            format!(
                "require_sign_in_after_sleep:{}",
                p.require_sign_in_after_sleep.as_str()
            ),
            format!("preview_mode:{}", p.preview_mode.as_str()),
            format!("dynamic_lock:{}", p.dynamic_lock),
            format!("media_controls_on_lock:{}", p.media_controls_on_lock),
            format!("widgets_on_lock:{}", p.widgets_on_lock),
            format!(
                "methods:{}",
                p.configured_methods
                    .iter()
                    .map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        ];
        for w in self.lock.warnings() {
            out.push(format!("warning:{w}"));
        }
        Ok(out)
    }

    /// Tighten-only lock policy write (weakening refused by the
    /// surface), control + confirmation gated and audited.
    pub fn lock_policy_apply(
        &mut self,
        action: LockAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("lock_policy_apply", confirmed, now)?;
        self.lock.reload();
        let out = self.lock.apply(action, false);
        self.log(
            now,
            "lock_policy_apply",
            out.message.clone(),
            out.is_applied(),
            "lock policy can be changed by the user in Settings",
        );
        Ok(out)
    }

    pub fn window_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("window state")?;
        // Shared persisted session: wm.* writes are visible here.
        self.windows.reload();
        let m = self.windows.manager();
        let mut out = vec![
            format!("workspaces:{}", m.count()),
            format!("current_workspace:{}", m.current()),
            format!(
                "focused:{}",
                m.focused().map(|id| id.to_string()).unwrap_or_default()
            ),
        ];
        for w in m.windows() {
            out.push(format!(
                "window:{}:{}:{}:{}:{}",
                w.id,
                w.title,
                w.app,
                w.workspace
                    .map(|ws| ws.to_string())
                    .unwrap_or_else(|| "sticky".into()),
                if w.minimized { "minimized" } else { "normal" }
            ));
        }
        Ok(out)
    }

    pub fn window_apply(
        &mut self,
        action: WindowAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("window_apply", confirmed, now)?;
        self.windows.reload();
        // No compositor channel in the agent host: close reports
        // Partial (model leg only), never a fake Applied.
        let out = self.windows.apply(action, false);
        self.log(
            now,
            "window_apply",
            out.message.clone(),
            out.is_applied(),
            "window state can be changed again from the shell or this verb",
        );
        Ok(out)
    }

    /// Status cluster + agenda. `events` come from the host's
    /// real calendar store (bus adapter); the facade merges and
    /// de-duplicates through the tray model for the local day.
    pub fn tray_status(
        &self,
        inputs: &StatusInputs,
        events: &[AgendaEvent],
        now: i64,
        tz_offset_secs: i64,
    ) -> Result<Vec<String>, String> {
        self.read_gate("tray status")?;
        let cluster = self.tray.status_cluster(inputs);
        let local = now + tz_offset_secs;
        let day_start = local.div_euclid(86_400) * 86_400 - tz_offset_secs;
        let agenda = self.tray.agenda(events, day_start, day_start + 86_400);
        let mut out = vec![
            format!("summary:{}", cluster.summary()),
            format!("worst:{:?}", cluster.worst()),
            format!("tz_offset_secs:{tz_offset_secs}"),
        ];
        for e in &agenda {
            out.push(format!(
                "agenda:{}:{}:{}:{}:{}",
                e.id, e.title, e.start_unix, e.end_unix, e.calendar
            ));
        }
        if let Some(next) = self.tray.next_agenda_event(events, now) {
            out.push(format!(
                "next:{}:{}:{}",
                next.id, next.title, next.start_unix
            ));
        }
        Ok(out)
    }

    /// Parse helpers for the bus adapter (desktop/lock/window).

    // ----- shell-next15 surfaces -----

    pub fn quick_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("quick settings state")?;
        self.quick.reload();
        let settings = crate::settings::Settings::load();
        // Hardware not probed on this path: availability rows
        // say so instead of claiming absent hardware.
        Ok(self.quick.state_rows(&settings, &PanelContext::default()))
    }

    pub fn quick_apply(
        &mut self,
        action: QuickAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("quick_apply", confirmed, now)?;
        self.quick.reload();
        let mut settings = crate::settings::Settings::load();
        let out = self
            .quick
            .apply(action, &mut settings, &PanelContext::default(), true);
        self.log(
            now,
            "quick_apply",
            out.message.clone(),
            out.is_applied(),
            "quick tiles/settings can be changed again from Quick Settings or this verb",
        );
        Ok(out)
    }

    pub fn switcher_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("switcher state")?;
        self.switcher.reload();
        self.windows.reload();
        let mgr = self.windows.manager();
        Ok(self
            .switcher
            .state_rows(mgr.windows(), mgr.mru(), mgr.current(), mgr.focused()))
    }

    pub fn switcher_apply(
        &mut self,
        action: SwitcherAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("switcher_apply", confirmed, now)?;
        self.switcher.reload();
        let out = self.switcher.apply(action);
        self.log(
            now,
            "switcher_apply",
            out.message.clone(),
            out.is_applied(),
            "switcher prefs can be changed again from the strip or this verb",
        );
        Ok(out)
    }

    pub fn idle_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("idle state")?;
        self.lock.reload();
        let on_ac = crate::settings::snapshot().ac_online.unwrap_or(true);
        Ok(self.idle.state_rows(
            &self.lock.policy,
            on_ac,
            crate::idle_actuators::detect_session_kind_from_env(),
            false,
        ))
    }

    pub fn idle_apply(
        &mut self,
        action: IdleAction2,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("idle_apply", confirmed, now)?;
        self.lock.reload();
        // Agent path is tighten-only, exactly like
        // lock_policy_apply; no unlock/credential verb exists.
        let out = self.idle.apply(action, &mut self.lock, false);
        self.log(
            now,
            "idle_apply",
            out.message.clone(),
            out.is_applied(),
            "idle lock timeout can only be tightened further by an agent; the user may weaken it in Settings",
        );
        Ok(out)
    }

    pub fn policy_audit_state(
        &mut self,
        verdict: Option<AuditVerdict>,
        policy: Option<&str>,
        actor: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, String> {
        self.read_gate("policy audit")?;
        self.policy_audit.state_rows(verdict, policy, actor, limit)
    }

    pub fn policy_audit_apply(
        &mut self,
        action: PolicyAuditAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("policy_audit_apply", confirmed, now)?;
        let out = self.policy_audit.apply(action);
        self.log(
            now,
            "policy_audit_apply",
            out.message.clone(),
            out.is_applied(),
            "pruned audit decisions cannot be restored",
        );
        Ok(out)
    }

    // ----- shell-next16 surfaces -----

    pub fn family_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("family state")?;
        self.family.reload();
        Ok(self.family.state_rows())
    }

    pub fn family_apply(
        &mut self,
        action: FamilyAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("family_apply", confirmed, now)?;
        self.family.reload();
        // Agent path is tighten-only; loosening a child limit
        // needs the confirmed user in Settings.
        let out = self.family.apply(action, false);
        self.log(
            now,
            "family_apply",
            out.message.clone(),
            out.is_applied(),
            "family limits can be changed again from Settings or this verb (tighten-only)",
        );
        Ok(out)
    }

    pub fn policy_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("policy state")?;
        self.policy.reload();
        Ok(self.policy.state_rows())
    }

    pub fn policy_apply(
        &mut self,
        action: PolicyAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("policy_apply", confirmed, now)?;
        self.policy.reload();
        let out = self.policy.apply(action, false);
        self.log(
            now,
            "policy_apply",
            out.message.clone(),
            out.is_applied(),
            "policy can be changed again from Settings or this verb (tighten-only)",
        );
        Ok(out)
    }

    pub fn search_prefs_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("search prefs state")?;
        self.search_prefs.reload();
        Ok(self.search_prefs.state_rows())
    }

    pub fn search_prefs_apply(
        &mut self,
        action: SearchAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("search_prefs_apply", confirmed, now)?;
        self.search_prefs.reload();
        let out = self.search_prefs.apply(action, false);
        self.log(
            now,
            "search_prefs_apply",
            out.message.clone(),
            out.is_applied(),
            "search prefs can be changed again from Settings or this verb (tighten-only)",
        );
        Ok(out)
    }

    pub fn plans_preview(&mut self, request: PlanRequest) -> Result<Vec<String>, String> {
        self.read_gate("applet plans preview")?;
        Ok(self.plans.preview(&request))
    }

    // ----- shell-next17 surfaces -----

    pub fn sound_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("sound state")?;
        self.sound.reload();
        Ok(self.sound.state_rows())
    }

    pub fn sound_apply(
        &mut self,
        action: SoundAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("sound_apply", confirmed, now)?;
        self.sound.reload();
        // Agent path is tighten-only for mic access/grants.
        let out = self.sound.apply(action, false);
        self.log(
            now,
            "sound_apply",
            out.message.clone(),
            out.is_applied(),
            "sound prefs can be changed again from Settings or this verb (mic loosening is user-only)",
        );
        Ok(out)
    }

    pub fn power_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("power state")?;
        self.power.reload();
        Ok(self.power.state_rows())
    }

    pub fn power_apply(
        &mut self,
        action: PowerAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("power_apply", confirmed, now)?;
        self.power.reload();
        let out = self.power.apply(action, false);
        self.log(
            now,
            "power_apply",
            out.message.clone(),
            out.is_applied(),
            "power prefs can be changed again from Settings or this verb (loosening is user-only; nothing slept or shut down)",
        );
        Ok(out)
    }

    pub fn focus_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("notifications focus state")?;
        self.focus.reload();
        Ok(self.focus.state_rows())
    }

    pub fn focus_apply(
        &mut self,
        action: FocusAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("focus_apply", confirmed, now)?;
        self.focus.reload();
        let out = self.focus.apply(action, false);
        self.log(
            now,
            "focus_apply",
            out.message.clone(),
            out.is_applied(),
            "notification/focus prefs can be changed again from Settings or this verb (exposure loosening is user-only)",
        );
        Ok(out)
    }

    pub fn devices_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("devices state")?;
        self.devices.reload();
        Ok(self.devices.state_rows())
    }

    pub fn devices_apply(
        &mut self,
        action: DevicesAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("devices_apply", confirmed, now)?;
        self.devices.reload();
        let out = self.devices.apply(action, false);
        self.log(
            now,
            "devices_apply",
            out.message.clone(),
            out.is_applied(),
            "device prefs can be changed again from Settings or this verb (discoverable/autoplay loosening is user-only; nothing paired or connected)",
        );
        Ok(out)
    }

    // ----- shell-next18 surfaces -----

    pub fn update_state(&mut self, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("update state")?;
        self.update.reload();
        Ok(self.update.state_rows_at(now))
    }

    pub fn update_apply(
        &mut self,
        action: UpdateAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("update_apply", confirmed, now)?;
        self.update.reload();
        // Agent path cannot shorten pause protection or force
        // a restart.
        let out = self.update.apply(action, false);
        self.log(
            now,
            "update_apply",
            out.message.clone(),
            out.is_applied(),
            "update prefs can be changed again from Settings or this verb (pause shortening and restart scheduling are user-only; nothing was installed or restarted)",
        );
        Ok(out)
    }

    pub fn apps_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("apps state")?;
        self.apps_surface.reload();
        Ok(self.apps_surface.state_rows())
    }

    pub fn apps_apply(
        &mut self,
        action: AppsAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("apps_apply", confirmed, now)?;
        self.apps_surface.reload();
        let out = self.apps_surface.apply(action, false);
        self.log(
            now,
            "apps_apply",
            out.message.clone(),
            out.is_applied(),
            "apps prefs can be changed again from Settings or this verb (granting defaults/aliases is user-only; nothing was installed or uninstalled)",
        );
        Ok(out)
    }

    pub fn display_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("display state")?;
        self.display.reload();
        Ok(self.display.state_rows())
    }

    pub fn display_apply(
        &mut self,
        action: DisplayAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("display_apply", confirmed, now)?;
        self.display.reload();
        let out = self.display.apply(action, false);
        self.log(
            now,
            "display_apply",
            out.message.clone(),
            out.is_applied(),
            "display prefs can be changed again from Settings or this verb (nothing was reconfigured)",
        );
        Ok(out)
    }

    pub fn accounts_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("accounts state")?;
        self.accounts.reload();
        Ok(self.accounts.state_rows())
    }

    pub fn accounts_apply(
        &mut self,
        action: AccountsAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("accounts_apply", confirmed, now)?;
        self.accounts.reload();
        // Agent path is tighten-only; no credential/unlock op
        // exists in the grammar at all.
        let out = self.accounts.apply(action, false);
        self.log(
            now,
            "accounts_apply",
            out.message.clone(),
            out.is_applied(),
            "accounts prefs can be changed again from Settings or this verb (weakening sign-in is user-only; no credential was handled)",
        );
        Ok(out)
    }

    /// Shared op parsing for GUI/CLI/agent (one grammar).
    pub fn parse_update_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
        now_unix: i64,
    ) -> Result<UpdateAction, String> {
        use crate::settings_system_update::{RestartPolicy, UpdateChannel};
        Ok(match op {
            "channel" => UpdateAction::SetChannel {
                channel: UpdateChannel::from_key(value)
                    .ok_or_else(|| format!("channel must be stable, beta or dev, not {value:?}"))?,
            },
            "auto_check" => UpdateAction::SetAutoCheck { on },
            "auto_download" => UpdateAction::SetAutoDownload { on },
            "check_interval" => UpdateAction::SetCheckInterval {
                hours: u32::try_from(number).map_err(|_| "hours too large".to_string())?,
            },
            // number = start hour, value = end hour.
            "active_hours" => UpdateAction::SetActiveHours {
                start: u8::try_from(number).map_err(|_| "hour too large".to_string())?,
                end: value
                    .parse()
                    .map_err(|_| "active hours end must be an hour".to_string())?,
            },
            "restart_policy" => UpdateAction::SetRestartPolicy {
                policy: RestartPolicy::from_key(value).ok_or_else(|| {
                    format!("restart policy must be manual, schedule or notify_only, not {value:?}")
                })?,
            },
            "allow_metered" => UpdateAction::SetAllowMetered { on },
            "pause" => UpdateAction::Pause {
                days: u32::try_from(number).map_err(|_| "days too large".to_string())?,
                now_unix,
            },
            "resume" => UpdateAction::Resume,
            "schedule_restart" => UpdateAction::ScheduleRestart {
                at_unix: i64::try_from(number).map_err(|_| "time too large".to_string())?,
                now_unix,
            },
            "cancel_restart" => UpdateAction::CancelRestart,
            "check_now" => UpdateAction::CheckNow { now_unix },
            // on = enabled, value = lan on/off, number = kbps cap.
            "delivery" => UpdateAction::SetDelivery {
                enabled: on,
                allow_lan: match value {
                    "lan" => true,
                    "no-lan" | "" => false,
                    other => {
                        return Err(format!(
                            "delivery LAN flag must be lan or no-lan, not {other:?}"
                        ))
                    }
                },
                upload_kbps: u32::try_from(number).map_err(|_| "kbps too large".to_string())?,
            },
            // name = id, value = "driver:Title" / "optional:Title".
            "register_optional" => {
                let (kind, title) = value
                    .split_once(':')
                    .ok_or_else(|| "optional value must be driver:Title".to_string())?;
                UpdateAction::RegisterOptional {
                    id: name.to_string(),
                    kind: kind.to_string(),
                    title: title.to_string(),
                }
            }
            "optional_selected" => UpdateAction::SetOptionalSelected {
                id: name.to_string(),
                on,
            },
            other => return Err(format!("unknown update action {other:?}")),
        })
    }

    pub fn parse_apps_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<AppsAction, String> {
        use crate::settings_apps::{InstalledApp, StartupEntry, StartupImpact, StartupSource};
        let csv = |s: &str| -> Vec<String> {
            if s.is_empty() || s == "-" {
                Vec::new()
            } else {
                s.split(',').map(|x| x.trim().to_string()).collect()
            }
        };
        Ok(match op {
            // name = id, value = Name|exec|exts|protocols|mimes
            // (comma lists, "-" for none).
            "register_app" => {
                let f: Vec<&str> = value.split('|').collect();
                if f.len() != 5 {
                    return Err("register_app value must be Name|exec|exts|protocols|mimes".into());
                }
                let mut app = InstalledApp::new(name, f[0], f[1]);
                app.extensions = csv(f[2]);
                app.protocols = csv(f[3]);
                app.mime_types = csv(f[4]);
                AppsAction::RegisterApp { app: Box::new(app) }
            }
            // name = kind (ext/protocol/mime), value = key:app
            "set_default" => {
                let (key, app_id) = value
                    .split_once(':')
                    .ok_or_else(|| "set_default value must be key:app-id".to_string())?;
                AppsAction::SetDefault {
                    kind: name.to_string(),
                    key: key.to_string(),
                    app_id: app_id.to_string(),
                }
            }
            "clear_default" => AppsAction::ClearDefault {
                kind: name.to_string(),
                key: value.to_string(),
            },
            "set_slot" => AppsAction::SetSlot {
                slot: name.to_string(),
                app_id: value.to_string(),
            },
            "clear_slot" => AppsAction::ClearSlot {
                slot: name.to_string(),
            },
            "reset_defaults" => AppsAction::ResetDefaults,
            "startup_enabled" => AppsAction::SetStartupEnabled {
                id: name.to_string(),
                on,
            },
            "startup_delay" => AppsAction::SetStartupDelay {
                id: name.to_string(),
                delay_secs: u32::try_from(number).map_err(|_| "delay too large".to_string())?,
            },
            // name = id, value = Name|command|low|medium|high
            "startup_add" => {
                let f: Vec<&str> = value.split('|').collect();
                if f.len() != 3 {
                    return Err("startup_add value must be Name|command|impact".into());
                }
                AppsAction::AddStartup {
                    entry: Box::new(StartupEntry {
                        id: name.to_string(),
                        name: f[0].to_string(),
                        command: f[1].to_string(),
                        enabled: on,
                        delay_secs: u32::try_from(number)
                            .map_err(|_| "delay too large".to_string())?,
                        impact: match f[2] {
                            "low" => StartupImpact::Low,
                            "medium" => StartupImpact::Medium,
                            "high" => StartupImpact::High,
                            other => {
                                return Err(format!(
                                    "startup impact must be low, medium or high, not {other:?}"
                                ))
                            }
                        },
                        source: StartupSource::CrabbyShell,
                    }),
                }
            }
            "set_alias" => AppsAction::SetAlias {
                alias: name.to_string(),
                app_id: value.to_string(),
            },
            "remove_alias" => AppsAction::RemoveAlias {
                alias: name.to_string(),
            },
            "offline_bytes" => AppsAction::SetOfflineBytes {
                app_id: name.to_string(),
                bytes: number,
            },
            "feature_installed" => AppsAction::SetFeatureInstalled {
                id: name.to_string(),
                on,
            },
            other => return Err(format!("unknown apps action {other:?}")),
        })
    }

    pub fn parse_display_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<DisplayAction, String> {
        use crate::settings_display::{
            ArrangementMode, ColorSpace, HdrMode, NightLightSchedule, Orientation, Resolution,
        };
        let mode = |value: &str| -> Result<(u32, u32, u32), String> {
            // "1920x1080@60"
            let (res, hz) = value
                .split_once('@')
                .ok_or_else(|| "mode must look like 1920x1080@60".to_string())?;
            let res = Resolution::parse(res)
                .ok_or_else(|| "mode must look like 1920x1080@60".to_string())?;
            let hz: u32 = hz.parse().map_err(|_| "refresh must be Hz".to_string())?;
            Ok((res.width, res.height, hz))
        };
        Ok(match op {
            "register_monitor" => {
                let (width, height, refresh_hz) = mode(value)?;
                DisplayAction::RegisterMonitor {
                    id: name.to_string(),
                    width,
                    height,
                    refresh_hz,
                    hdr_supported: on,
                }
            }
            "remove_monitor" => DisplayAction::RemoveMonitor {
                id: name.to_string(),
            },
            "mode" => {
                let (width, height, refresh_hz) = mode(value)?;
                DisplayAction::SetMode {
                    id: name.to_string(),
                    width,
                    height,
                    refresh_hz,
                }
            }
            "scale" => DisplayAction::SetScale {
                id: name.to_string(),
                percent: u16::try_from(number).map_err(|_| "percent too large".to_string())?,
            },
            "orientation" => DisplayAction::SetOrientation {
                id: name.to_string(),
                orientation: Orientation::from_name(value).ok_or_else(|| {
                    format!("orientation must be landscape, portrait, landscape-flipped or portrait-flipped, not {value:?}")
                })?,
            },
            // value = "x,y"
            "position" => {
                let (x, y) = value
                    .split_once(',')
                    .ok_or_else(|| "position must look like x,y".to_string())?;
                DisplayAction::SetPosition {
                    id: name.to_string(),
                    x: x.trim().parse().map_err(|_| "position x must be a number".to_string())?,
                    y: y.trim().parse().map_err(|_| "position y must be a number".to_string())?,
                }
            }
            "primary" => DisplayAction::SetPrimary {
                id: name.to_string(),
            },
            "enabled" => DisplayAction::SetEnabled {
                id: name.to_string(),
                on,
            },
            "arrangement" => DisplayAction::SetArrangement {
                mode: ArrangementMode::from_name(value).ok_or_else(|| {
                    format!(
                        "arrangement must be extend, mirror or primary-only, not {value:?}"
                    )
                })?,
            },
            "night_light" => DisplayAction::SetNightLight {
                on,
                temperature_k: u16::try_from(number)
                    .map_err(|_| "temperature too large".to_string())?,
            },
            "night_schedule" => DisplayAction::SetNightSchedule {
                schedule: match value {
                    "manual" => NightLightSchedule::Manual,
                    "sunset" => NightLightSchedule::SunsetToSunrise,
                    _ => {
                        let rest = value.strip_prefix("custom:").ok_or_else(|| {
                            "night schedule must be manual, sunset or custom:START-END minutes"
                                .to_string()
                        })?;
                        let (start, end) = rest
                            .split_once('-')
                            .ok_or_else(|| "custom schedule must be START-END".to_string())?;
                        NightLightSchedule::Custom {
                            start: start
                                .parse()
                                .map_err(|_| "schedule start must be minutes".to_string())?,
                            end: end
                                .parse()
                                .map_err(|_| "schedule end must be minutes".to_string())?,
                        }
                    }
                },
            },
            "night_location" => DisplayAction::SetNightLocation {
                mode: value.to_string(),
            },
            "hdr" => DisplayAction::SetHdr {
                id: name.to_string(),
                mode: HdrMode::from_name(value).ok_or_else(|| {
                    format!("HDR mode must be off, auto or always, not {value:?}")
                })?,
            },
            // value = space or custom-icc:profile-name
            "color_profile" => {
                let (space, icc) = match value.split_once(':') {
                    Some((space, icc)) => (space, Some(icc.to_string())),
                    None => (value, None),
                };
                DisplayAction::SetColorProfile {
                    id: name.to_string(),
                    space: ColorSpace::from_name(space).ok_or_else(|| {
                        format!("colour space must be srgb, display-p3, adobe-rgb, bt2020 or custom-icc, not {space:?}")
                    })?,
                    icc_profile: icc,
                }
            }
            "graphics" => DisplayAction::SetGraphics {
                app_id: name.to_string(),
                preference: value.to_string(),
            },
            "text_size" => DisplayAction::SetTextSize {
                percent: u16::try_from(number).map_err(|_| "percent too large".to_string())?,
            },
            "density" => DisplayAction::SetDensityPreset {
                preset: value.to_string(),
            },
            // number = minutes, on = lock on sleep
            "sleep" => DisplayAction::SetSleep {
                minutes: u16::try_from(number).map_err(|_| "minutes too large".to_string())?,
                lock_on_sleep: on,
            },
            other => return Err(format!("unknown display action {other:?}")),
        })
    }

    pub fn parse_accounts_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<AccountsAction, String> {
        use crate::settings_accounts::EmailProvider;
        Ok(match op {
            "display_name" => AccountsAction::SetDisplayName {
                name: value.to_string(),
            },
            "picture" => AccountsAction::SetPicture {
                picture: value.to_string(),
            },
            "require_signin" => AccountsAction::SetRequireSignin {
                policy: value.to_string(),
            },
            "dynamic_lock" => AccountsAction::SetDynamicLock {
                on,
                delay_secs: u32::try_from(number).map_err(|_| "delay too large".to_string())?,
            },
            "guest" => AccountsAction::SetGuest { on },
            "auto_login" => AccountsAction::SetAutoLogin { on },
            "require_on_wake" => AccountsAction::SetRequireOnWake { on },
            "pin_length" => AccountsAction::SetPinLengthPref {
                digits: u8::try_from(number).map_err(|_| "digits too large".to_string())?,
            },
            "sync" => AccountsAction::SetSyncPref {
                which: name.to_string(),
                on,
            },
            "presence" => AccountsAction::SetPresence {
                method: name.to_string(),
                present: on,
            },
            "work_school_add" => AccountsAction::AddWorkSchool {
                label: name.to_string(),
                domain: value.to_string(),
            },
            "work_school_remove" => AccountsAction::RemoveWorkSchool {
                label: name.to_string(),
            },
            // name = label, value = address|provider
            "email_add" => {
                let (address, provider) = value
                    .split_once('|')
                    .ok_or_else(|| "email_add value must be address|provider".to_string())?;
                AccountsAction::AddEmail {
                    label: name.to_string(),
                    address: address.to_string(),
                    provider: EmailProvider::from_name(provider).ok_or_else(|| {
                        format!("provider must be imap, gmail, outlook or other, not {provider:?}")
                    })?,
                }
            }
            "email_remove" => AccountsAction::RemoveEmail {
                address: value.to_string(),
            },
            "family_member" => AccountsAction::SetFamilyMember {
                username: name.to_string(),
                on,
            },
            other => {
                return Err(format!(
                    "unknown accounts action {other:?} (no credential or unlock action exists)"
                ))
            }
        })
    }

    /// Shared op parsing for GUI/CLI/agent (one grammar).
    pub fn personalization_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("personalization state")?;
        self.personalization.reload();
        Ok(self.personalization.state_rows())
    }

    pub fn personalization_apply(
        &mut self,
        action: PersonalizationAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("personalization_apply", confirmed, now)?;
        self.personalization.reload();
        let out = self.personalization.apply(action, false);
        self.log(
            now,
            "personalization_apply",
            out.message.clone(),
            out.is_applied(),
            "personalization prefs can be changed again from Settings or this verb (nothing was repainted)",
        );
        Ok(out)
    }

    pub fn network_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("network state")?;
        self.network.reload();
        Ok(self.network.state_rows())
    }

    pub fn network_apply(
        &mut self,
        action: NetworkAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("network_apply", confirmed, now)?;
        self.network.reload();
        // Agent path is tighten-only; no connect/disconnect or
        // password op exists in the grammar at all.
        let out = self.network.apply(action, false);
        self.log(
            now,
            "network_apply",
            out.message.clone(),
            out.is_applied(),
            "network prefs can be changed again from Settings or this verb (enabling radios/hotspot/proxy is user-only; nothing was connected)",
        );
        Ok(out)
    }

    pub fn time_language_state(&mut self, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("time-language state")?;
        self.time_language.reload();
        Ok(self.time_language.state_rows_at(now))
    }

    pub fn time_language_apply(
        &mut self,
        action: TimeLanguageAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("time_language_apply", confirmed, now)?;
        self.time_language.reload();
        let out = self.time_language.apply(action, false);
        self.log(
            now,
            "time_language_apply",
            out.message.clone(),
            out.is_applied(),
            "time/language prefs can be changed again from Settings or this verb (clock and layouts were not changed)",
        );
        Ok(out)
    }

    pub fn privacy_state(&mut self, now: i64) -> Result<Vec<String>, String> {
        self.read_gate("privacy state")?;
        self.privacy_surface.reload();
        Ok(self.privacy_surface.state_rows_at(now))
    }

    pub fn privacy_apply(
        &mut self,
        action: PrivacyAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("privacy_apply", confirmed, now)?;
        self.privacy_surface.reload();
        // Agent path is tighten-only: permissions can only be
        // restricted, never granted or loosened.
        let out = self.privacy_surface.apply(action, false);
        self.log(
            now,
            "privacy_apply",
            out.message.clone(),
            out.is_applied(),
            "privacy prefs can be tightened again from Settings or this verb (granting is user-only; nothing was enforced live)",
        );
        Ok(out)
    }

    pub fn gaming_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("gaming state")?;
        self.gaming.reload();
        Ok(self.gaming.state_rows())
    }

    pub fn gaming_apply(
        &mut self,
        action: GamingAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("gaming_apply", confirmed, now)?;
        self.gaming.reload();
        // Agent path is tighten-only; no launch, recording or
        // credential op exists in the grammar at all.
        let out = self.gaming.apply(action, false);
        self.log(
            now,
            "gaming_apply",
            out.message.clone(),
            out.is_applied(),
            "gaming prefs can be tightened again from Settings or this verb (enabling overlay/capture/recording is user-only; nothing was launched or recorded)",
        );
        Ok(out)
    }

    pub fn accessibility_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("accessibility state")?;
        self.accessibility.reload();
        Ok(self.accessibility.state_rows())
    }

    pub fn accessibility_apply(
        &mut self,
        action: AccessibilityAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("accessibility_apply", confirmed, now)?;
        self.accessibility.reload();
        // Agent path cannot disable or weaken accessibility.
        let out = self.accessibility.apply(action, false);
        self.log(
            now,
            "accessibility_apply",
            out.message.clone(),
            out.is_applied(),
            "accessibility prefs can be strengthened again from Settings or this verb (disabling features is user-only; nothing was magnified, filtered or spoken)",
        );
        Ok(out)
    }

    pub fn multitasking_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("multitasking state")?;
        self.multitasking.reload();
        Ok(self.multitasking.state_rows())
    }

    pub fn multitasking_apply(
        &mut self,
        action: MultitaskingAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("multitasking_apply", confirmed, now)?;
        self.multitasking.reload();
        let out = self.multitasking.apply(action, false);
        self.log(
            now,
            "multitasking_apply",
            out.message.clone(),
            out.is_applied(),
            "multitasking prefs can be changed again from Settings or this verb (enabling timeline/resume is user-only; no window was moved)",
        );
        Ok(out)
    }

    pub fn input_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("input state")?;
        self.input_surface.reload();
        Ok(self.input_surface.state_rows())
    }

    pub fn input_apply(
        &mut self,
        action: InputAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("input_apply", confirmed, now)?;
        self.input_surface.reload();
        // Agent path cannot enable devices or remap shortcuts.
        let out = self.input_surface.apply(action, false);
        self.log(
            now,
            "input_apply",
            out.message.clone(),
            out.is_applied(),
            "input prefs can be changed again from Settings or this verb (enabling devices and remapping shortcuts is user-only; no device was reconfigured)",
        );
        Ok(out)
    }

    // Shell-next21 grouped applet/registry surfaces: state is
    // sensitive, apply is host-confirmation-gated and
    // tighten-only; no credential/unlock/remote-secret/PIN,
    // install, dial, delete or run op exists in the grammar.
    pub fn fonts_text_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("fonts-text state")?;
        self.fonts_text.reload();
        Ok(self.fonts_text.state_rows())
    }
    pub fn fonts_text_apply(
        &mut self,
        action: GroupAction21,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("fonts_text_apply", confirmed, now)?;
        self.fonts_text.reload();
        let out = self.fonts_text.apply(action, false);
        self.log(now, "fonts_text_apply", out.message.clone(), out.is_applied(), "fonts/text prefs can be changed again from Settings or this verb (installing/removing fonts is user-only; nothing was installed)");
        Ok(out)
    }
    pub fn colour_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("colour state")?;
        self.colour.reload();
        Ok(self.colour.state_rows())
    }
    pub fn colour_apply(
        &mut self,
        action: GroupAction21,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("colour_apply", confirmed, now)?;
        self.colour.reload();
        let out = self.colour.apply(action, false);
        self.log(now, "colour_apply", out.message.clone(), out.is_applied(), "colour prefs can be changed again from Settings or this verb (enabling transparency/animation is user-only; nothing was repainted)");
        Ok(out)
    }
    pub fn speech_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("speech state")?;
        self.speech_typing.reload();
        Ok(self.speech_typing.state_rows())
    }
    pub fn speech_apply(
        &mut self,
        action: GroupAction21,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("speech_apply", confirmed, now)?;
        self.speech_typing.reload();
        let out = self.speech_typing.apply(action, false);
        self.log(now, "speech_apply", out.message.clone(), out.is_applied(), "speech prefs can be tightened again from Settings or this verb (enabling speech/dictation/voice typing is user-only; recordings are never retained)");
        Ok(out)
    }
    pub fn remote_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("remote state")?;
        self.remote_casting.reload();
        Ok(self.remote_casting.state_rows())
    }
    pub fn remote_apply(
        &mut self,
        action: GroupAction21,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("remote_apply", confirmed, now)?;
        self.remote_casting.reload();
        let out = self.remote_casting.apply(action, false);
        self.log(now, "remote_apply", out.message.clone(), out.is_applied(), "remote prefs can be tightened again from Settings or this verb (enabling remote/casting/phone link is user-only; nothing connected or cast)");
        Ok(out)
    }
    pub fn storage_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("storage state")?;
        self.storage_maintenance.reload();
        Ok(self.storage_maintenance.state_rows())
    }
    pub fn storage_apply(
        &mut self,
        action: GroupAction21,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("storage_apply", confirmed, now)?;
        self.storage_maintenance.reload();
        let out = self.storage_maintenance.apply(action, false);
        self.log(now, "storage_apply", out.message.clone(), out.is_applied(), "storage prefs can be tightened again from Settings or this verb (enabling cleanup is user-only; cleanup never executes from settings)");
        Ok(out)
    }
    pub fn advanced_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("advanced state")?;
        self.advanced_system.reload();
        Ok(self.advanced_system.state_rows())
    }
    pub fn advanced_apply(
        &mut self,
        action: GroupAction21,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("advanced_apply", confirmed, now)?;
        self.advanced_system.reload();
        let out = self.advanced_system.apply(action, false);
        self.log(now, "advanced_apply", out.message.clone(), out.is_applied(), "advanced prefs can be tightened again from Settings or this verb (developer mode, discovery, clipboard sync, env/config values and tasks are user-only; nothing ran)");
        Ok(out)
    }

    // Shell-next22 panels: state is sensitive, apply is
    // host-confirmation-gated and tighten-only; clipboard
    // contents never cross this seam (counts/metadata only)
    // and no capture/paste/insert/share-send op exists.
    pub fn widgets_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("widgets board state")?;
        self.widgets_board.reload();
        Ok(self.widgets_board.agent_rows())
    }
    pub fn widgets_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("widgets_apply", confirmed, now)?;
        self.widgets_board.reload();
        let out = self.widgets_board.apply(action, false);
        self.log(now, "widgets_apply", out.message.clone(), out.is_applied(), "widgets prefs can be tightened again from the shell panel or this verb (enabling news/location and adding widgets is user-only; nothing was fetched)");
        Ok(out)
    }
    pub fn clipboard_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("clipboard panel state")?;
        self.clipboard_panel.reload();
        Ok(self.clipboard_panel.agent_rows())
    }
    pub fn clipboard_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("clipboard_apply", confirmed, now)?;
        self.clipboard_panel.reload();
        let out = self.clipboard_panel.apply(action, false);
        self.log(now, "clipboard_apply", out.message.clone(), out.is_applied(), "clipboard prefs can be tightened again from the shell panel or this verb (enabling history/sync is user-only; contents were never read or pasted)");
        Ok(out)
    }
    pub fn emoji_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("emoji picker state")?;
        self.emoji_picker.reload();
        Ok(self.emoji_picker.agent_rows())
    }
    pub fn emoji_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("emoji_apply", confirmed, now)?;
        self.emoji_picker.reload();
        let out = self.emoji_picker.apply(action, false);
        self.log(now, "emoji_apply", out.message.clone(), out.is_applied(), "emoji prefs can be changed again from the shell panel or this verb (nothing was typed, pasted or fetched)");
        Ok(out)
    }
    pub fn snip_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("snipping tool state")?;
        self.snip_tool.reload();
        Ok(self.snip_tool.agent_rows())
    }
    pub fn snip_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("snip_apply", confirmed, now)?;
        self.snip_tool.reload();
        let out = self.snip_tool.apply(action, false);
        self.log(now, "snip_apply", out.message.clone(), out.is_applied(), "snip prefs can be tightened again from the shell panel or this verb (enabling recording audio is user-only; nothing was captured)");
        Ok(out)
    }

    // Shell-next23 panels: state sensitive, apply
    // host-confirmation-gated and tighten-only; labels
    // redacted; no share-send/unlock/credential/PIN/power op.
    pub fn taskview_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("task view overview state")?;
        self.taskview_overview.reload();
        Ok(self.taskview_overview.agent_rows())
    }
    pub fn taskview_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("taskview_apply", confirmed, now)?;
        self.taskview_overview.reload();
        let out = self.taskview_overview.apply(action, false);
        self.log(now, "taskview_apply", out.message.clone(), out.is_applied(), "task view prefs can be tightened again from the shell panel or this verb (adding desktops is user-only; no window was switched)");
        Ok(out)
    }
    pub fn quickedit_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("quick tile-edit state")?;
        self.quickedit_tiles.reload();
        Ok(self.quickedit_tiles.agent_rows())
    }
    pub fn quickedit_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("quickedit_apply", confirmed, now)?;
        self.quickedit_tiles.reload();
        let out = self.quickedit_tiles.apply(action, false);
        self.log(now, "quickedit_apply", out.message.clone(), out.is_applied(), "quick tile prefs can be tightened again from the shell panel or this verb (turning tiles on is user-only; no radio or slider changed live)");
        Ok(out)
    }
    pub fn share_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("share sheet state")?;
        self.share_sheet.reload();
        Ok(self.share_sheet.agent_rows())
    }
    pub fn share_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("share_apply", confirmed, now)?;
        self.share_sheet.reload();
        let out = self.share_sheet.apply(action, false);
        self.log(now, "share_apply", out.message.clone(), out.is_applied(), "share prefs can be tightened again from the shell panel or this verb (enabling nearby/discoverability is user-only; nothing was sent)");
        Ok(out)
    }
    pub fn greeter_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("lock greeter state")?;
        self.lock_greeter.reload();
        Ok(self.lock_greeter.agent_rows())
    }
    pub fn greeter_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("greeter_apply", confirmed, now)?;
        self.lock_greeter.reload();
        let out = self.lock_greeter.apply(action, false);
        self.log(now, "greeter_apply", out.message.clone(), out.is_applied(), "greeter prefs can be tightened again from the shell panel or this verb (exposing lock content is user-only; no credential was handled)");
        Ok(out)
    }

    pub fn printqueue_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("print queue depth state")?;
        self.print_queue_depth.reload();
        Ok(self.print_queue_depth.agent_rows())
    }
    pub fn printqueue_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("printqueue_apply", confirmed, now)?;
        self.print_queue_depth.reload();
        let out = self.print_queue_depth.apply(action, false);
        self.log(now, "printqueue_apply", out.message.clone(), out.is_applied(), "print queue prefs can be tightened again from the shell panel or this verb (enabling printer sharing is user-only; nothing was printed or cancelled)");
        Ok(out)
    }

    pub fn flyout_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("flyout depth state")?;
        self.flyout_depth.reload();
        Ok(self.flyout_depth.agent_rows())
    }
    pub fn flyout_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("flyout_apply", confirmed, now)?;
        self.flyout_depth.reload();
        let out = self.flyout_depth.apply(action, false);
        self.log(now, "flyout_apply", out.message.clone(), out.is_applied(), "flyout prefs can be tightened again from the shell panel or this verb (enabling discoverability is user-only; no radio or audio changed live)");
        Ok(out)
    }

    pub fn desktopmenu_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("desktop menu depth state")?;
        self.desktop_menu_depth.reload();
        Ok(self.desktop_menu_depth.agent_rows())
    }
    pub fn desktopmenu_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("desktopmenu_apply", confirmed, now)?;
        self.desktop_menu_depth.reload();
        let out = self.desktop_menu_depth.apply(action, false);
        self.log(now, "desktopmenu_apply", out.message.clone(), out.is_applied(), "desktop menu prefs can be tightened again from the shell panel or this verb (exposing system locations is user-only; no icon moved)");
        Ok(out)
    }

    pub fn oobe_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("first-run setup state")?;
        self.oobe_depth.reload();
        Ok(self.oobe_depth.agent_rows())
    }
    pub fn oobe_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("oobe_apply", confirmed, now)?;
        self.oobe_depth.reload();
        let out = self.oobe_depth.apply(action, false);
        self.log(now, "oobe_apply", out.message.clone(), out.is_applied(), "first-run prefs can be tightened again from the shell panel or this verb (privacy steps are never agent-skippable; no credential was handled)");
        Ok(out)
    }

    pub fn startrecs_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Start recommendations depth state")?;
        self.start_recommendations_depth.reload();
        Ok(self.start_recommendations_depth.agent_rows())
    }
    pub fn startrecs_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("startrecs_apply", confirmed, now)?;
        self.start_recommendations_depth.reload();
        let out = self.start_recommendations_depth.apply(action, false);
        self.log(now, "startrecs_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (enabling recommendations/history is user-only; nothing was launched or opened)");
        Ok(out)
    }

    pub fn trayoverflow_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("taskbar overflow depth state")?;
        self.tray_overflow_depth.reload();
        Ok(self.tray_overflow_depth.agent_rows())
    }
    pub fn trayoverflow_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("trayoverflow_apply", confirmed, now)?;
        self.tray_overflow_depth.reload();
        let out = self.tray_overflow_depth.apply(action, false);
        self.log(now, "trayoverflow_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (always-showing sensitive indicators is user-only; no tray icon changed live)");
        Ok(out)
    }

    pub fn notifgroups_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("notification grouping depth state")?;
        self.notification_grouping_depth.reload();
        Ok(self.notification_grouping_depth.agent_rows())
    }
    pub fn notifgroups_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("notifgroups_apply", confirmed, now)?;
        self.notification_grouping_depth.reload();
        let out = self.notification_grouping_depth.apply(action, false);
        self.log(now, "notifgroups_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (enabling breakthrough/previews is user-only; contents were never read)");
        Ok(out)
    }

    pub fn searchproviders_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("search provider depth state")?;
        self.search_provider_depth.reload();
        Ok(self.search_provider_depth.agent_rows())
    }
    pub fn searchproviders_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("searchproviders_apply", confirmed, now)?;
        self.search_provider_depth.reload();
        let out = self.search_provider_depth.apply(action, false);
        self.log(now, "searchproviders_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (enabling web search/logging is user-only; no query was run or logged)");
        Ok(out)
    }

    pub fn sessionpower_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Session and power depth state")?;
        self.session_power_depth.reload();
        Ok(self.session_power_depth.agent_rows())
    }
    pub fn sessionpower_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("sessionpower_apply", confirmed, now)?;
        self.session_power_depth.reload();
        let out = self.session_power_depth.apply(action, false);
        self.log(now, "sessionpower_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn windowrules_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Window rules depth state")?;
        self.window_rules_depth.reload();
        Ok(self.window_rules_depth.agent_rows())
    }
    pub fn windowrules_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("windowrules_apply", confirmed, now)?;
        self.window_rules_depth.reload();
        let out = self.window_rules_depth.apply(action, false);
        self.log(now, "windowrules_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn inputmethod_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Input methods depth state")?;
        self.input_method_depth.reload();
        Ok(self.input_method_depth.agent_rows())
    }
    pub fn inputmethod_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("inputmethod_apply", confirmed, now)?;
        self.input_method_depth.reload();
        let out = self.input_method_depth.apply(action, false);
        self.log(now, "inputmethod_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn layoutbackup_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Shell layout backup depth state")?;
        self.shell_layout_backup.reload();
        Ok(self.shell_layout_backup.agent_rows())
    }
    pub fn layoutbackup_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("layoutbackup_apply", confirmed, now)?;
        self.shell_layout_backup.reload();
        let out = self.shell_layout_backup.apply(action, false);
        self.log(now, "layoutbackup_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn kiosk_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Kiosk and assigned access depth state")?;
        self.kiosk_assigned_access.reload();
        Ok(self.kiosk_assigned_access.agent_rows())
    }
    pub fn kiosk_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("kiosk_apply", confirmed, now)?;
        self.kiosk_assigned_access.reload();
        let out = self.kiosk_assigned_access.apply(action, false);
        self.log(now, "kiosk_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn shelldiag_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Shell diagnostics depth state")?;
        self.shell_diagnostics_depth.reload();
        Ok(self.shell_diagnostics_depth.agent_rows())
    }
    pub fn shelldiag_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("shelldiag_apply", confirmed, now)?;
        self.shell_diagnostics_depth.reload();
        let out = self.shell_diagnostics_depth.apply(action, false);
        self.log(now, "shelldiag_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn a11yshortcuts_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Accessibility shortcuts depth state")?;
        self.accessibility_shortcuts_depth.reload();
        Ok(self.accessibility_shortcuts_depth.agent_rows())
    }
    pub fn a11yshortcuts_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("a11yshortcuts_apply", confirmed, now)?;
        self.accessibility_shortcuts_depth.reload();
        let out = self.accessibility_shortcuts_depth.apply(action, false);
        self.log(now, "a11yshortcuts_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn extensions_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Extension host depth state")?;
        self.shell_extension_host.reload();
        Ok(self.shell_extension_host.agent_rows())
    }
    pub fn extensions_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("extensions_apply", confirmed, now)?;
        self.shell_extension_host.reload();
        let out = self.shell_extension_host.apply(action, false);
        self.log(now, "extensions_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn hostlegs_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host-leg executor depth state")?;
        self.host_leg_executor.reload();
        Ok(self.host_leg_executor.agent_rows())
    }
    pub fn hostlegs_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("hostlegs_apply", confirmed, now)?;
        self.host_leg_executor.reload();
        let out = self.host_leg_executor.apply(action, false);
        self.log(now, "hostlegs_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn staterepair_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("State repair depth state")?;
        self.shell_state_repair.reload();
        Ok(self.shell_state_repair.agent_rows())
    }
    pub fn staterepair_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("staterepair_apply", confirmed, now)?;
        self.shell_state_repair.reload();
        let out = self.shell_state_repair.apply(action, false);
        self.log(now, "staterepair_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn consistency_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Consistency audit depth state")?;
        self.shell_consistency_audit.reload();
        Ok(self.shell_consistency_audit.agent_rows())
    }
    pub fn consistency_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("consistency_apply", confirmed, now)?;
        self.shell_consistency_audit.reload();
        let out = self.shell_consistency_audit.apply(action, false);
        self.log(now, "consistency_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn perfbudget_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Performance budgets depth state")?;
        self.shell_perf_budget.reload();
        Ok(self.shell_perf_budget.agent_rows())
    }
    pub fn perfbudget_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("perfbudget_apply", confirmed, now)?;
        self.shell_perf_budget.reload();
        let out = self.shell_perf_budget.apply(action, false);
        self.log(now, "perfbudget_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn guestsession_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Guest and multi-user depth state")?;
        self.guest_session_depth.reload();
        Ok(self.guest_session_depth.agent_rows())
    }
    pub fn guestsession_apply(
        &mut self,
        action: PanelAction,
        confirmed: bool,
        now: i64,
    ) -> Result<SurfaceOutcome, String> {
        self.gate("guestsession_apply", confirmed, now)?;
        self.guest_session_depth.reload();
        let out = self.guest_session_depth.apply(action, false);
        self.log(now, "guestsession_apply", out.message.clone(), out.is_applied(), "prefs can be tightened again from the shell panel or this verb (loosening is user-only; execution is a host-leg plan)");
        Ok(out)
    }

    pub fn hostexec_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host executor state")?;
        let dir = crate::settings_applet_backends::default_roots().state_dir;
        let mut rows = vec![format!(
            "hostexec:6 leg(s) execute host-side in a scoped state dir (repair, probes, layout, perf, extensions, guest); agent seam is assess-only"
        )];
        for leg in ["staterepair", "probes", "layout", "perf", "extensions"] {
            match crate::host_exec::journal_tail(&dir, leg) {
                Some(entry) => rows.push(format!("executor:{leg}:last run executed: {entry}")),
                None => rows.push(format!("executor:{leg}:no run recorded yet")),
            }
        }
        match crate::host_exec::journal_tail(&dir.join("users"), "guest") {
            Some(entry) => rows.push(format!("executor:guest:last run executed: {entry}")),
            None => rows.push("executor:guest:no run recorded yet".into()),
        }
        rows.push("privacy:counts and module names only; contents, paths and secrets never cross the agent seam".into());
        Ok(rows)
    }
    pub fn hostexec_assess(
        &mut self,
        op: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("hostexec_assess", confirmed, now)?;
        let rows = crate::host_exec::agent_assess(op)?;
        self.log(now, "hostexec_assess", format!("assessed {op} plan only"), true, "execution is host-confirmed CLI/panel only; no probe, repair, reset, apply, wipe or grant ran");
        Ok(rows)
    }

    pub fn hostlegs2_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host legs executor state")?;
        let dir = crate::settings_applet_backends::default_roots().state_dir;
        let mut rows = vec![
            "hostlegs2:7 leg(s) execute host-side (session/power probes, CUPS probes, scoped indexer, IME/accessibility, compositor probes, kiosk model, extension sandbox proof); agent seam is assess-only, counts only".to_string(),
        ];
        for leg in [
            "session",
            "cups",
            "indexer",
            "ime",
            "compositor",
            "kiosk",
            "sandbox",
        ] {
            match crate::host_exec::journal_tail(&dir, leg) {
                Some(entry) => rows.push(format!("executor:{leg}:last run executed: {entry}")),
                None => rows.push(format!("executor:{leg}:no run recorded yet")),
            }
        }
        rows.extend(crate::host_exec::index_counts(&dir));
        rows.push("privacy:counts and module names only; contents, paths, printer/session names and serials never cross the agent seam".into());
        Ok(rows)
    }
    pub fn hostlegs2_assess(
        &mut self,
        op: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("hostlegs2_assess", confirmed, now)?;
        let rows = crate::host_exec::agent_assess2(op).ok_or_else(|| {
            format!(
                "hostlegs2 assess refused: {op:?} is not an assess op (session-plan|cups-plan|indexer-plan|ime-plan|compositor-plan|kiosk-plan|sandbox-plan); execution verbs do not exist for agents"
            )
        })??;
        self.log(now, "hostlegs2_assess", format!("assessed {op} plan only"), true, "execution is host-confirmed CLI/panel only; no probe, power action, print, index build, composition, compositor control, kiosk lockdown or third-party code ran");
        Ok(rows)
    }

    pub fn hostlegs3_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host depth executor state")?;
        let dir = crate::settings_applet_backends::default_roots().state_dir;
        let mut rows = vec![
            "hostlegs3:7 depth leg(s) execute host-side (indexer depth, D-Bus read-only client, IPP read-only, extension runtime gate, compositor depth, session depth, accessibility depth); agent seam is assess-only, counts only".to_string(),
        ];
        for leg in [
            "indexer-deep",
            "dbus",
            "ipp",
            "ext-runtime",
            "compositor-deep",
            "session-deep",
            "a11y-deep",
        ] {
            match crate::host_exec::journal_tail(&dir, leg) {
                Some(entry) => rows.push(format!("executor:{leg}:last run executed: {entry}")),
                None => rows.push(format!("executor:{leg}:no run recorded yet")),
            }
        }
        rows.extend(crate::host_deep::indexer_deep_counts(&dir));
        rows.push("privacy:counts and module names only; contents, paths, printer/session/bus names and serials never cross the agent seam".into());
        Ok(rows)
    }
    pub fn hostlegs3_assess(
        &mut self,
        op: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("hostlegs3_assess", confirmed, now)?;
        let rows = crate::host_deep::agent_assess3(op).ok_or_else(|| {
            format!(
                "hostlegs3 assess refused: {op:?} is not an assess op (indexer-deep-plan|dbus-plan|ipp-plan|ext-runtime-plan|compositor-deep-plan|session-deep-plan|a11y-deep-plan); execution verbs do not exist for agents"
            )
        })??;
        self.log(now, "hostlegs3_assess", format!("assessed {op} plan only"), true, "execution is host-confirmed CLI/panel only; no index build/query, bus call, print, extension run, compositor control, session lock or input injection ran");
        Ok(rows)
    }

    pub fn hostlegs4_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host next-depth executor state")?;
        let dir = crate::settings_applet_backends::default_roots().state_dir;
        let mut rows = vec![
            "hostlegs4:7 next-depth leg(s) execute host-side (indexer watch, D-Bus properties, Wayland/X11 protocol, WASM validation depth, IPP hardening, session inhibitor/idle, accessibility tree); agent seam is assess-only, counts only".to_string(),
        ];
        for leg in [
            "indexer-watch",
            "dbus-props",
            "wayland-proto",
            "wasm-deep",
            "ipp-hardened",
            "session-inhibit",
            "a11y-tree",
        ] {
            match crate::host_exec::journal_tail(&dir, leg) {
                Some(entry) => rows.push(format!("executor:{leg}:last run executed: {entry}")),
                None => rows.push(format!("executor:{leg}:no run recorded yet")),
            }
        }
        rows.extend(crate::host_next::indexer_watch_counts(&dir));
        rows.push("privacy:counts and module names only; contents, paths, printer/session/bus names and serials never cross the agent seam".into());
        Ok(rows)
    }
    pub fn hostlegs4_assess(
        &mut self,
        op: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("hostlegs4_assess", confirmed, now)?;
        let rows = crate::host_next::agent_assess4(op).ok_or_else(|| {
            format!(
                "hostlegs4 assess refused: {op:?} is not an assess op (indexer-watch-plan|dbus-props-plan|wayland-proto-plan|wasm-deep-plan|ipp-hardened-plan|session-inhibit-plan|a11y-tree-plan); execution verbs do not exist for agents"
            )
        })??;
        self.log(now, "hostlegs4_assess", format!("assessed {op} plan only"), true, "execution is host-confirmed CLI/panel only; no index watch/query, bus call, compositor bind, extension run, print, inhibitor lock, session switch or input injection ran");
        Ok(rows)
    }

    pub fn hostlegs5_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host next2-depth executor state")?;
        let dir = crate::settings_applet_backends::default_roots().state_dir;
        let mut rows = vec![
            "hostlegs5:8 next2-depth leg(s) execute host-side (inotify watch, D-Bus signals, Wayland xdg, WASM interpreter subset, IPP localhost fake server, session lock/seat, accessibility events, kiosk/IME gate); agent seam is assess-only, counts only".to_string(),
        ];
        for leg in [
            "indexer-inotify",
            "dbus-signals",
            "wayland-xdg",
            "wasm-interp",
            "ipp-localhost",
            "session-lockseat",
            "a11y-events",
            "kiosk-gate",
        ] {
            match crate::host_exec::journal_tail(&dir, leg) {
                Some(entry) => rows.push(format!("executor:{leg}:last run executed: {entry}")),
                None => rows.push(format!("executor:{leg}:no run recorded yet")),
            }
        }
        rows.extend(crate::host_next2::inotify_watch_counts(&dir));
        rows.push("privacy:counts and module names only; contents, paths, printer/session/bus names, clipboard contents and serials never cross the agent seam".into());
        Ok(rows)
    }
    pub fn hostlegs5_assess(
        &mut self,
        op: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("hostlegs5_assess", confirmed, now)?;
        let rows = crate::host_next2::agent_assess5(op).ok_or_else(|| {
            format!(
                "hostlegs5 assess refused: {op:?} is not an assess op (indexer-inotify-plan|dbus-signals-plan|wayland-xdg-plan|wasm-interp-plan|ipp-localhost-plan|session-lockseat-plan|a11y-events-plan|kiosk-gate-plan); execution verbs do not exist for agents"
            )
        })??;
        self.log(now, "hostlegs5_assess", format!("assessed {op} plan only"), true, "execution is host-confirmed CLI/panel only; no index watch/query, signal subscription, compositor ack, clipboard read, extension execution, print, inhibitor lock, session lock/unlock, accessibility action, kiosk launch or input injection ran");
        Ok(rows)
    }

    pub fn hostlegs6_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host next3-depth executor state")?;
        let dir = crate::settings_applet_backends::default_roots().state_dir;
        let mut rows = vec![
            "hostlegs6:8 next3-depth leg(s) execute host-side (recursive inotify, D-Bus live-if-present, Wayland live-if-present, WASM typed/control interp, IPP attrs/jobs, logind depth, accessibility registry, kiosk/IME depth); agent seam is assess-only, counts only".to_string(),
        ];
        for leg in [
            "indexer-recursive",
            "dbus-live",
            "wayland-live",
            "wasm-control",
            "ipp-attrs",
            "session-logind",
            "a11y-registry",
            "kiosk-ime",
        ] {
            match crate::host_exec::journal_tail(&dir, leg) {
                Some(entry) => rows.push(format!("executor:{leg}:last run executed: {entry}")),
                None => rows.push(format!("executor:{leg}:no run recorded yet")),
            }
        }
        rows.extend(crate::host_next3::recursive_watch_counts(&dir));
        rows.push("privacy:counts and module names only; contents, paths, printer/session/bus names, clipboard contents and serials never cross the agent seam".into());
        Ok(rows)
    }
    pub fn hostlegs6_assess(
        &mut self,
        op: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("hostlegs6_assess", confirmed, now)?;
        let rows = crate::host_next3::agent_assess6(op).ok_or_else(|| {
            format!(
                "hostlegs6 assess refused: {op:?} is not an assess op (indexer-recursive-plan|dbus-live-plan|wayland-live-plan|wasm-control-plan|ipp-attrs-plan|session-logind-plan|a11y-registry-plan|kiosk-ime-plan); execution verbs do not exist for agents"
            )
        })??;
        self.log(now, "hostlegs6_assess", format!("assessed {op} plan only"), true, "execution is host-confirmed CLI/panel only; no index watch/query, bus connection, compositor binding, extension execution, print/hold/release, inhibitor lock, user switch, session lock/unlock, accessibility action, kiosk launch or input injection ran");
        Ok(rows)
    }

    pub fn hostlegs7_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host next4-depth executor state")?;
        let dir = crate::settings_applet_backends::default_roots().state_dir;
        let mut rows = vec![
            "hostlegs7:8 next4-depth leg(s) execute host-side (indexer persistence, D-Bus introspection, Wayland surface, WASM bulk/multi-value, IPP jobs, logind inhibitors, accessibility component, kiosk policy); agent seam is assess-only, counts only".to_string(),
        ];
        for leg in [
            "indexer-persist",
            "dbus-introspect",
            "wayland-surface",
            "wasm-bulk",
            "ipp-jobs",
            "logind-inhibit",
            "a11y-component",
            "kiosk-policy",
        ] {
            match crate::host_exec::journal_tail(&dir, leg) {
                Some(entry) => rows.push(format!("executor:{leg}:last run executed: {entry}")),
                None => rows.push(format!("executor:{leg}:no run recorded yet")),
            }
        }
        rows.extend(crate::host_next4::indexer_persist_counts(&dir));
        rows.push("privacy:counts and module names only; contents, paths, printer/session/bus names, clipboard contents and serials never cross the agent seam".into());
        Ok(rows)
    }
    pub fn hostlegs7_assess(
        &mut self,
        op: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("hostlegs7_assess", confirmed, now)?;
        let rows = crate::host_next4::agent_assess7(op).ok_or_else(|| {
            format!(
                "hostlegs7 assess refused: {op:?} is not an assess op (indexer-persist-plan|dbus-introspect-plan|wayland-surface-plan|wasm-bulk-plan|ipp-jobs-plan|logind-inhibit-plan|a11y-component-plan|kiosk-policy-plan); execution verbs do not exist for agents"
            )
        })??;
        self.log(now, "hostlegs7_assess", format!("assessed {op} plan only"), true, "execution is host-confirmed CLI/panel only; no index build/query/delete, bus connection, compositor binding, extension execution, print/job creation, inhibitor lock, session lock/unlock, accessibility action, kiosk launch or input injection ran");
        Ok(rows)
    }

    pub fn hostlegs8_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host next5-depth executor state")?;
        let dir = crate::settings_applet_backends::default_roots().state_dir;
        let mut rows = vec![
            "hostlegs8:8 next5-depth leg(s) execute host-side (indexer query, D-Bus signal, Wayland drag-and-drop, WASM SIMD, IPP template, logind session, accessibility hyperlink, kiosk multi-app); agent seam is assess-only, counts only".to_string(),
        ];
        for leg in [
            "indexer-query",
            "dbus-signal",
            "wayland-dnd",
            "wasm-simd",
            "ipp-template",
            "logind-session",
            "a11y-hyperlink",
            "kiosk-multi",
        ] {
            match crate::host_exec::journal_tail(&dir, leg) {
                Some(entry) => rows.push(format!("executor:{leg}:last run executed: {entry}")),
                None => rows.push(format!("executor:{leg}:no run recorded yet")),
            }
        }
        rows.extend(crate::host_next5::indexer_query_counts(&dir));
        rows.push("privacy:counts and module names only; contents, paths, printer/session/bus names, drag contents and serials never cross the agent seam".into());
        Ok(rows)
    }
    pub fn hostlegs8_assess(
        &mut self,
        op: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("hostlegs8_assess", confirmed, now)?;
        let rows = crate::host_next5::agent_assess8(op).ok_or_else(|| {
            format!(
                "hostlegs8 assess refused: {op:?} is not an assess op (indexer-query-plan|dbus-signal-plan|wayland-dnd-plan|wasm-simd-plan|ipp-template-plan|logind-session-plan|a11y-hyperlink-plan|kiosk-multi-plan); execution verbs do not exist for agents"
            )
        })??;
        self.log(now, "hostlegs8_assess", format!("assessed {op} plan only"), true, "execution is host-confirmed CLI/panel only; no index query/build/delete, bus connection or signal emission, compositor binding or drag, extension execution, print/job/subscription creation, session creation or power change, link following or accessibility action, kiosk launch or input injection ran");
        Ok(rows)
    }

    pub fn hostlegs9_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host next6-depth executor state")?;
        let dir = crate::settings_applet_backends::default_roots().state_dir;
        let mut rows = vec![
            "hostlegs9:8 next6-depth leg(s) execute host-side (indexer scale, D-Bus fd-passing model, Wayland output, WASM vector, IPP progress, logind users/seat, accessibility action, kiosk watchdog); agent seam is assess-only, counts only".to_string(),
        ];
        for leg in [
            "indexer-scale",
            "dbus-fd",
            "wayland-output",
            "wasm-vector",
            "ipp-progress",
            "logind-users",
            "a11y-action",
            "kiosk-watchdog",
        ] {
            match crate::host_exec::journal_tail(&dir, leg) {
                Some(entry) => rows.push(format!("executor:{leg}:last run executed: {entry}")),
                None => rows.push(format!("executor:{leg}:no run recorded yet")),
            }
        }
        rows.extend(crate::host_next6::indexer_scale_counts(&dir));
        rows.push("privacy:counts and module names only; contents, paths, printer/session/bus/user names, fd contents and serials never cross the agent seam".into());
        Ok(rows)
    }
    pub fn hostlegs9_assess(
        &mut self,
        op: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("hostlegs9_assess", confirmed, now)?;
        let rows = crate::host_next6::agent_assess9(op).ok_or_else(|| {
            format!(
                "hostlegs9 assess refused: {op:?} is not an assess op (indexer-scale-plan|dbus-fd-plan|wayland-output-plan|wasm-vector-plan|ipp-progress-plan|logind-users-plan|a11y-action-plan|kiosk-watchdog-plan); execution verbs do not exist for agents"
            )
        })??;
        self.log(now, "hostlegs9_assess", format!("assessed {op} plan only"), true, "execution is host-confirmed CLI/panel only; no index query/build/delete, bus connection or fd passing, compositor binding or mode change, extension execution, print/job cancel, session switch or power change, accessibility action, kiosk launch or input injection ran");
        Ok(rows)
    }

    pub fn hostlegs10_state(&mut self) -> Result<Vec<String>, String> {
        self.read_gate("Host next7-depth executor state")?;
        let dir = crate::settings_applet_backends::default_roots().state_dir;
        let mut rows = vec![
            "hostlegs10:8 next7-depth leg(s) execute host-side (indexer ranking, D-Bus variant/match-rule model, Wayland input/layer, WASM globals/memory/table, IPP finishing, logind inhibit/schedule, accessibility collection, kiosk allowlist); agent seam is assess-only, counts only".to_string(),
        ];
        for leg in [
            "indexer-rank",
            "dbus-variant",
            "wayland-input",
            "wasm-global",
            "ipp-finish",
            "logind-schedule",
            "a11y-collection",
            "kiosk-allowlist",
        ] {
            match crate::host_exec::journal_tail(&dir, leg) {
                Some(entry) => rows.push(format!("executor:{leg}:last run executed: {entry}")),
                None => rows.push(format!("executor:{leg}:no run recorded yet")),
            }
        }
        rows.extend(crate::host_next7::indexer_rank_counts(&dir));
        rows.push("privacy:counts and module names only; contents, paths, printer/session/bus/user names, query text and serials never cross the agent seam".into());
        Ok(rows)
    }
    pub fn hostlegs10_assess(
        &mut self,
        op: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("hostlegs10_assess", confirmed, now)?;
        let rows = crate::host_next7::agent_assess10(op).ok_or_else(|| {
            format!(
                "hostlegs10 assess refused: {op:?} is not an assess op (indexer-rank-plan|dbus-variant-plan|wayland-input-plan|wasm-global-plan|ipp-finish-plan|logind-schedule-plan|a11y-collection-plan|kiosk-allowlist-plan); execution verbs do not exist for agents"
            )
        })??;
        self.log(now, "hostlegs10_assess", format!("assessed {op} plan only"), true, "execution is host-confirmed CLI/panel only; no index query/build/delete, bus connection or subscription, compositor binding or input injection, extension execution, print/job cancel, inhibitor take/schedule or power change, accessibility action, kiosk launch or URL fetch ran");
        Ok(rows)
    }

    /// Shared panel op parsing for GUI/CLI/agent (one
    /// grammar). No capture, paste, insert, share-send,
    /// credential, PIN or unlock op exists.
    pub fn parse_panel_action(
        op: &str,
        name: &str,
        value: &str,
        number: i64,
    ) -> Result<PanelAction, String> {
        parse_panel_action(op, name, value, number)
    }

    /// Shared grouped-surface op parsing for GUI/CLI/agent (one
    /// grammar): `set` name=`<module>:<canonical-key>` or
    /// `surface.<extra>`, value=canonical value (on/off accepted
    /// for booleans); `add_lines`/`remove_line` name=module,
    /// value=canonical line(s); `reset`. No credential, unlock,
    /// remote-secret, PIN, install, dial, delete or run op.
    pub fn parse_group21_action(
        group: &str,
        op: &str,
        name: &str,
        value: &str,
    ) -> Result<GroupAction21, String> {
        Ok(match op {
            "set" => GroupAction21::Set {
                key: name.to_string(),
                value: canon_bool20(value),
            },
            "add_lines" => GroupAction21::AddLines {
                module: name.to_string(),
                lines: value.to_string(),
            },
            "remove_line" => GroupAction21::RemoveLine {
                module: name.to_string(),
                line: value.to_string(),
            },
            "reset" => GroupAction21::Reset,
            other => {
                return Err(format!(
                    "unknown {group} action {other:?} (no credential, unlock, remote-secret, PIN, install, dial, delete or run action exists)"
                ))
            }
        })
    }

    /// Shared op parsing for GUI/CLI/agent (one grammar).
    /// `set` takes name=canonical key, value=canonical value
    /// (on/off are accepted for boolean keys). No credential,
    /// unlock, remote-secret, launch or recording op exists.
    pub fn parse_gaming_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<GamingAction, String> {
        let _ = on;
        Ok(match op {
            "set" => GamingAction::Set {
                key: name.to_string(),
                value: canon_bool20(value),
            },
            "add_game" => {
                let f: Vec<&str> = value.split('|').collect();
                if f.len() != 4 {
                    return Err("add_game value must be title|executable|gpu|compat-or--".into());
                }
                GamingAction::AddGame {
                    id: name.to_string(),
                    title: f[0].to_string(),
                    executable: f[1].to_string(),
                    gpu: f[2].to_string(),
                    fps_override: u16::try_from(number).ok().filter(|n| *n > 0),
                    compat_profile_id: (f[3] != "-").then(|| f[3].to_string()),
                    game_mode_override: None,
                }
            }
            "remove_game" => GamingAction::RemoveGame {
                id: name.to_string(),
            },
            "reset" => GamingAction::Reset,
            other => {
                return Err(format!(
                    "unknown gaming action {other:?} (no launch, recording or credential action exists)"
                ))
            }
        })
    }

    pub fn parse_accessibility_action(
        op: &str,
        name: &str,
        value: &str,
        _number: u64,
        _on: bool,
    ) -> Result<AccessibilityAction, String> {
        Ok(match op {
            "set" => AccessibilityAction::Set {
                key: name.to_string(),
                value: canon_bool20(value),
            },
            "preset" => AccessibilityAction::ApplyPreset {
                which: value.to_string(),
            },
            "reset" => AccessibilityAction::Reset,
            other => {
                return Err(format!(
                    "unknown accessibility action {other:?} (no credential or unlock action exists)"
                ))
            }
        })
    }

    pub fn parse_multitasking_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        _on: bool,
    ) -> Result<MultitaskingAction, String> {
        Ok(match op {
            "set" => MultitaskingAction::Set {
                key: name.to_string(),
                value: canon_bool20(value),
            },
            "rename_desktop" => MultitaskingAction::RenameDesktop {
                index: usize::try_from(number)
                    .map_err(|_| "desktop index too large".to_string())?,
                name: if name.is_empty() {
                    value.to_string()
                } else {
                    name.to_string()
                },
            },
            "reset" => MultitaskingAction::Reset,
            other => {
                return Err(format!(
                    "unknown multitasking action {other:?} (no window-move, desktop-switch or credential action exists)"
                ))
            }
        })
    }

    pub fn parse_input_action(
        op: &str,
        name: &str,
        value: &str,
        _number: u64,
        _on: bool,
    ) -> Result<InputAction, String> {
        Ok(match op {
            "set" => InputAction::Set {
                key: name.to_string(),
                value: canon_bool20(value),
            },
            "add_shortcut" => {
                let (chord, action) = value
                    .split_once('|')
                    .ok_or_else(|| "add_shortcut value must be chord|action".to_string())?;
                InputAction::AddShortcut {
                    id: name.to_string(),
                    chord: chord.to_string(),
                    action: action.to_string(),
                }
            }
            "remove_shortcut" => InputAction::RemoveShortcut {
                id: name.to_string(),
            },
            "reset" => InputAction::Reset,
            other => {
                return Err(format!(
                    "unknown input action {other:?} (no credential, unlock or remote-secret action exists)"
                ))
            }
        })
    }

    /// Shared op parsing for GUI/CLI/agent (one grammar).
    pub fn parse_personalization_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<PersonalizationAction, String> {
        use crate::settings_personalization::{
            ColorFilterKind, FontWeight, StartLayout as PersStartLayout, StartMenuStyle,
            TaskbarAlignment, TaskbarPosition, ThemeMode, WallpaperFit,
        };
        let fields = |n: usize| -> Result<Vec<&str>, String> {
            let f: Vec<&str> = value.split('|').collect();
            if f.len() != n {
                return Err(format!("{op} value must have {n} |-separated fields"));
            }
            Ok(f)
        };
        let boolean = |v: &str| -> Result<bool, String> {
            match v {
                "true" | "on" => Ok(true),
                "false" | "off" => Ok(false),
                other => Err(format!("boolean must be on or off, not {other:?}")),
            }
        };
        Ok(match op {
            "theme" => PersonalizationAction::SetTheme {
                mode: ThemeMode::parse(value).ok_or_else(|| {
                    format!("theme must be light, dark, system or glass, not {value:?}")
                })?,
            },
            "accent" => PersonalizationAction::SetAccent {
                accent: value.into(),
            },
            "wallpaper" => PersonalizationAction::SetWallpaper {
                source: value.into(),
            },
            "wallpaper_fit" => PersonalizationAction::SetWallpaperFit {
                fit: WallpaperFit::parse(value)
                    .ok_or_else(|| format!("wallpaper fit {value:?} refused"))?,
            },
            "slideshow" => PersonalizationAction::SetSlideshow {
                secs: u32::try_from(number).map_err(|_| "seconds too large".to_string())?,
                shuffle: on,
            },
            "wallpaper_color" => PersonalizationAction::SetWallpaperColor { hex: value.into() },
            "monitor_wallpaper" => PersonalizationAction::SetMonitorWallpaper {
                monitor: name.into(),
                source: if value.is_empty() || value == "-" {
                    None
                } else {
                    Some(value.into())
                },
            },
            "lock_background" => PersonalizationAction::SetLockBackground {
                background: value.into(),
            },
            "lock_bool" => PersonalizationAction::SetLockBool {
                which: name.into(),
                on,
            },
            "lock_blur_dim" => PersonalizationAction::SetLockBlurDim {
                blur: u8::try_from(number).map_err(|_| "blur too large".to_string())?,
                dim: value
                    .parse()
                    .map_err(|_| "dim must be a percent".to_string())?,
            },
            "lock_status_app" => PersonalizationAction::SetLockStatusApp { name: value.into() },
            "lock_fun_facts" => PersonalizationAction::SetLockFunFacts { on },
            "start_style" => PersonalizationAction::SetStartStyle {
                style: StartMenuStyle::parse(value)
                    .ok_or_else(|| format!("Start style {value:?} refused"))?,
            },
            "start_layout" => PersonalizationAction::SetStartLayout {
                layout: PersStartLayout::parse(value)
                    .ok_or_else(|| format!("Start layout {value:?} refused"))?,
            },
            "start_bool" => PersonalizationAction::SetStartBool {
                which: name.into(),
                on,
            },
            "taskbar_place" => {
                let (pos, align) = value
                    .split_once(':')
                    .ok_or_else(|| "taskbar_place value must be position:alignment".to_string())?;
                PersonalizationAction::SetTaskbarPlace {
                    position: TaskbarPosition::parse(pos)
                        .ok_or_else(|| format!("taskbar position {pos:?} refused"))?,
                    alignment: TaskbarAlignment::parse(align)
                        .ok_or_else(|| format!("taskbar alignment {align:?} refused"))?,
                }
            }
            "taskbar_bool" => PersonalizationAction::SetTaskbarBool {
                which: name.into(),
                on,
            },
            "taskbar_thickness" => PersonalizationAction::SetTaskbarThickness {
                px: u16::try_from(number).map_err(|_| "thickness too large".to_string())?,
            },
            "taskbar_pin" => PersonalizationAction::SetTaskbarPin {
                app_id: name.into(),
                label: value.into(),
                on,
            },
            // value = family|mono|weight|text_scale|ui_scale
            "font" => {
                let f = fields(5)?;
                PersonalizationAction::SetFont {
                    family: f[0].into(),
                    mono: f[1].into(),
                    weight: FontWeight::parse(f[2])
                        .ok_or_else(|| format!("font weight {:?} refused", f[2]))?,
                    text_scale: f[3]
                        .parse()
                        .map_err(|_| "text scale must be a percent".to_string())?,
                    ui_scale: f[4]
                        .parse()
                        .map_err(|_| "ui scale must be a percent".to_string())?,
                }
            }
            // value = theme|size_px|color-or--
            "cursor" => {
                let f = fields(3)?;
                PersonalizationAction::SetCursor {
                    theme: f[0].into(),
                    size_px: f[1]
                        .parse()
                        .map_err(|_| "cursor size must be px".to_string())?,
                    color: if f[2] == "-" { None } else { Some(f[2].into()) },
                }
            }
            // value = transparency|opacity|blur|animations|reduce-motion
            "effects" => {
                let f = fields(5)?;
                PersonalizationAction::SetEffects {
                    transparency: boolean(f[0])?,
                    opacity: f[1]
                        .parse()
                        .map_err(|_| "opacity must be a percent".to_string())?,
                    blur: boolean(f[2])?,
                    animations: boolean(f[3])?,
                    reduce_motion: boolean(f[4])?,
                }
            }
            "color_filter" => {
                let f = fields(2)?;
                PersonalizationAction::SetColorFilter {
                    kind: ColorFilterKind::parse(f[0])
                        .ok_or_else(|| format!("colour filter {:?} refused", f[0]))?,
                    intensity: f[1]
                        .parse()
                        .map_err(|_| "intensity must be a percent".to_string())?,
                }
            }
            "titlebar_accent" => PersonalizationAction::SetTitlebarAccent { on },
            "save_theme" => PersonalizationAction::SaveTheme { name: name.into() },
            "apply_theme" => PersonalizationAction::ApplySavedTheme { name: name.into() },
            "remove_theme" => PersonalizationAction::RemoveSavedTheme { name: name.into() },
            // value = theme-or--:accent-or--
            "app_override" => {
                let (theme, accent) = value
                    .split_once(':')
                    .ok_or_else(|| "app_override value must be theme:accent".to_string())?;
                PersonalizationAction::SetAppOverride {
                    app_id: name.into(),
                    theme: if theme == "-" {
                        None
                    } else {
                        Some(theme.into())
                    },
                    accent: if accent == "-" {
                        None
                    } else {
                        Some(accent.into())
                    },
                }
            }
            "remove_override" => PersonalizationAction::RemoveAppOverride {
                app_id: name.into(),
            },
            "reset_section" => PersonalizationAction::ResetSection {
                section: value.into(),
            },
            other => return Err(format!("unknown personalization action {other:?}")),
        })
    }

    pub fn parse_network_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<NetworkAction, String> {
        use crate::settings_network::{
            DnsMode, FirewallDefault, FirewallProfile, HotspotBand, IpMode, MacRandomization,
            ProxyMode, VpnKind, WifiSecurity,
        };
        let fields = |n: usize| -> Result<Vec<&str>, String> {
            let f: Vec<&str> = value.split('|').collect();
            if f.len() != n {
                return Err(format!("{op} value must have {n} |-separated fields"));
            }
            Ok(f)
        };
        let boolean = |v: &str| -> Result<bool, String> {
            match v {
                "true" | "on" => Ok(true),
                "false" | "off" => Ok(false),
                other => Err(format!("boolean must be on or off, not {other:?}")),
            }
        };
        let opt = |v: &str| -> Option<String> {
            if v.is_empty() || v == "-" {
                None
            } else {
                Some(v.into())
            }
        };
        let csv = |v: &str| -> Vec<String> {
            if v.is_empty() || v == "-" {
                Vec::new()
            } else {
                v.split(',').map(|x| x.trim().to_string()).collect()
            }
        };
        Ok(match op {
            "wifi" => NetworkAction::SetWifiEnabled { on },
            "ethernet" => NetworkAction::SetEthernetEnabled { on },
            "airplane" => NetworkAction::SetAirplane { on },
            "mobile_data" => NetworkAction::SetMobileData { on },
            "wifi_auto_connect" => NetworkAction::SetWifiAutoConnect { on },
            "mac_randomization" => NetworkAction::SetMacRandomization {
                mode: MacRandomization::from_str(value)
                    .ok_or_else(|| format!("MAC randomization {value:?} refused"))?,
            },
            // name = ssid, value = security|auto|metered|hidden
            "add_wifi" => {
                let f = fields(4)?;
                NetworkAction::AddSavedWifi {
                    ssid: name.into(),
                    security: WifiSecurity::from_str(f[0])
                        .ok_or_else(|| format!("Wi-Fi security {:?} refused", f[0]))?,
                    auto_connect: boolean(f[1])?,
                    metered: boolean(f[2])?,
                    hidden: boolean(f[3])?,
                }
            }
            "remove_wifi" => NetworkAction::RemoveSavedWifi { ssid: name.into() },
            "wifi_bool" => NetworkAction::SetSavedWifiBool {
                ssid: name.into(),
                which: value.into(),
                on,
            },
            // name = id, value = name|kind|endpoint
            "add_vpn" => {
                let f = fields(3)?;
                NetworkAction::AddVpn {
                    id: name.into(),
                    name: f[0].into(),
                    kind: VpnKind::from_str(f[1])
                        .ok_or_else(|| format!("VPN kind {:?} refused", f[1]))?,
                    endpoint: f[2].into(),
                }
            }
            "remove_vpn" => NetworkAction::RemoveVpn { id: name.into() },
            "desired_vpn" => NetworkAction::SetDesiredVpn { id: opt(value) },
            "vpn_bool" => NetworkAction::SetVpnBool {
                id: name.into(),
                which: value.into(),
                on,
            },
            "vpn_always_on" => NetworkAction::SetVpnAlwaysOn { on },
            // value = mode|http|https|socks|pac (dash = none)
            "proxy" => {
                let f = fields(5)?;
                NetworkAction::SetProxy {
                    mode: ProxyMode::from_str(f[0])
                        .ok_or_else(|| format!("proxy mode {:?} refused", f[0]))?,
                    http: opt(f[1]),
                    https: opt(f[2]),
                    socks: opt(f[3]),
                    pac_url: opt(f[4]),
                }
            }
            "proxy_bypass" => NetworkAction::SetProxyBypass {
                bypass: csv(value),
                use_for_all: on,
            },
            // value = mode|servers-csv|search-csv|encrypted-url-or--
            "dns" => {
                let f = fields(4)?;
                NetworkAction::SetDns {
                    mode: DnsMode::from_str(f[0])
                        .ok_or_else(|| format!("DNS mode {:?} refused", f[0]))?,
                    servers: csv(f[1]),
                    search_domains: csv(f[2]),
                    encrypted_url: opt(f[3]),
                }
            }
            // value = iface|v4mode|v4addr|v4gw|v6mode|v6addr|v6gw
            "ip" => {
                let f = fields(7)?;
                NetworkAction::SetIp {
                    interface: opt(f[0]),
                    v4_mode: IpMode::from_str(f[1])
                        .ok_or_else(|| format!("IPv4 mode {:?} refused", f[1]))?,
                    v4_address: opt(f[2]),
                    v4_gateway: opt(f[3]),
                    v6_mode: IpMode::from_str(f[4])
                        .ok_or_else(|| format!("IPv6 mode {:?} refused", f[4]))?,
                    v6_address: opt(f[5]),
                    v6_gateway: opt(f[6]),
                }
            }
            // value = enabled|profile|inbound|outbound|notify
            "firewall" => {
                let f = fields(5)?;
                NetworkAction::SetFirewall {
                    enabled: boolean(f[0])?,
                    profile: FirewallProfile::from_str(f[1])
                        .ok_or_else(|| format!("firewall profile {:?} refused", f[1]))?,
                    inbound: FirewallDefault::from_str(f[2])
                        .ok_or_else(|| format!("firewall inbound {:?} refused", f[2]))?,
                    outbound: FirewallDefault::from_str(f[3])
                        .ok_or_else(|| format!("firewall outbound {:?} refused", f[3]))?,
                    notify: boolean(f[4])?,
                }
            }
            // value = enabled|ssid|band|channel-or--|security|max-clients
            "hotspot" => {
                let f = fields(6)?;
                NetworkAction::SetHotspot {
                    enabled: boolean(f[0])?,
                    ssid: f[1].into(),
                    band: HotspotBand::from_str(f[2])
                        .ok_or_else(|| format!("hotspot band {:?} refused", f[2]))?,
                    channel: if f[3] == "-" {
                        None
                    } else {
                        Some(
                            f[3].parse()
                                .map_err(|_| "channel must be a number".to_string())?,
                        )
                    },
                    security: WifiSecurity::from_str(f[4])
                        .ok_or_else(|| format!("hotspot security {:?} refused", f[4]))?,
                    max_clients: f[5]
                        .parse()
                        .map_err(|_| "max clients must be a number".to_string())?,
                }
            }
            // number = limit bytes (on = has limit), value = warn|reset-day
            "data_usage" => {
                let f = fields(2)?;
                NetworkAction::SetDataUsage {
                    limit_bytes: if on { Some(number) } else { None },
                    warn_percent: f[0]
                        .parse()
                        .map_err(|_| "warn must be a percent".to_string())?,
                    reset_day: f[1]
                        .parse()
                        .map_err(|_| "reset day must be a number".to_string())?,
                }
            }
            "data_baseline" => NetworkAction::ResetDataBaseline {
                rx_bytes: number,
                tx_bytes: value
                    .parse()
                    .map_err(|_| "tx bytes must be a number".to_string())?,
            },
            "metered" => NetworkAction::SetMetered {
                interface: if name.is_empty() || name == "default" {
                    None
                } else {
                    Some(name.into())
                },
                on,
            },
            other => return Err(format!("unknown network action {other:?}")),
        })
    }

    pub fn parse_time_language_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<TimeLanguageAction, String> {
        use crate::settings_time_language::{
            ClockSync, DateFormat, HourCycle, ImeEngine, LayoutSwitchShortcut, Locale,
            MeasurementUnits, PaperSize, TemperatureUnit, Weekday as TlWeekday,
        };
        let fields = |n: usize| -> Result<Vec<&str>, String> {
            let f: Vec<&str> = value.split('|').collect();
            if f.len() != n {
                return Err(format!("{op} value must have {n} |-separated fields"));
            }
            Ok(f)
        };
        let locale = |v: &str| -> Result<Locale, String> {
            Locale::from_code(v).ok_or_else(|| format!("locale {v:?} refused"))
        };
        Ok(match op {
            "timezone" => TimeLanguageAction::SetTimezone { tz: value.into() },
            "auto_timezone" => TimeLanguageAction::SetAutoTimezone { on },
            "sync" => TimeLanguageAction::SetSync {
                mode: ClockSync::from_str(value)
                    .ok_or_else(|| format!("sync mode {value:?} refused"))?,
            },
            "ntp_servers" => TimeLanguageAction::SetNtpServers {
                servers: value.split(',').map(|x| x.trim().to_string()).collect(),
            },
            "sync_interval" => TimeLanguageAction::SetSyncInterval {
                mins: u32::try_from(number).map_err(|_| "minutes too large".to_string())?,
                drift_warn_secs: value
                    .parse()
                    .map_err(|_| "drift warn must be seconds".to_string())?,
            },
            "manual_datetime" => TimeLanguageAction::SetManualDateTime {
                text: if value.is_empty() || value == "-" {
                    None
                } else {
                    Some(value.into())
                },
            },
            "hour_cycle" => TimeLanguageAction::SetHourCycle {
                cycle: HourCycle::from_str(value)
                    .ok_or_else(|| format!("hour cycle {value:?} refused: use 12h or 24h"))?,
            },
            "date_format" => TimeLanguageAction::SetDateFormat {
                format: DateFormat::from_str(value)
                    .ok_or_else(|| format!("date format {value:?} refused"))?,
            },
            "first_weekday" => TimeLanguageAction::SetFirstWeekday {
                day: TlWeekday::from_str(value)
                    .ok_or_else(|| format!("weekday {value:?} refused"))?,
            },
            "time_bool" => TimeLanguageAction::SetTimeBool {
                which: name.into(),
                on,
            },
            // value = country|format-locale|currency|units|temperature|paper
            "region" => {
                let f = fields(6)?;
                TimeLanguageAction::SetRegion {
                    country: f[0].into(),
                    format_locale: locale(f[1])?,
                    currency: f[2].into(),
                    units: MeasurementUnits::from_str(f[3])
                        .ok_or_else(|| format!("units {:?} refused", f[3]))?,
                    temperature: TemperatureUnit::from_str(f[4])
                        .ok_or_else(|| format!("temperature {:?} refused", f[4]))?,
                    paper: PaperSize::from_str(f[5])
                        .ok_or_else(|| format!("paper {:?} refused", f[5]))?,
                }
            }
            "add_language" => TimeLanguageAction::AddLanguage {
                locale: locale(value)?,
            },
            "remove_language" => TimeLanguageAction::RemoveLanguage {
                locale: locale(value)?,
            },
            "display_language" => TimeLanguageAction::SetDisplayLanguage {
                locale: locale(value)?,
            },
            // value = locale:delta
            "move_language" => {
                let (loc, delta) = value
                    .split_once(':')
                    .ok_or_else(|| "move_language value must be locale:delta".to_string())?;
                TimeLanguageAction::MoveLanguage {
                    locale: locale(loc)?,
                    delta: delta
                        .parse()
                        .map_err(|_| "delta must be a number".to_string())?,
                }
            }
            "apply_to_login" => TimeLanguageAction::SetApplyToLogin { on },
            "add_layout" => TimeLanguageAction::AddKeyboardLayout { id: value.into() },
            "remove_layout" => TimeLanguageAction::RemoveKeyboardLayout { id: value.into() },
            "active_layout" => TimeLanguageAction::SetActiveLayout { id: value.into() },
            "keyboard_bool" => TimeLanguageAction::SetKeyboardBool {
                which: name.into(),
                on,
            },
            "switch_shortcut" => TimeLanguageAction::SetSwitchShortcut {
                shortcut: LayoutSwitchShortcut::from_str(value)
                    .ok_or_else(|| format!("switch shortcut {value:?} refused"))?,
            },
            "ime" => {
                let f = fields(2)?;
                TimeLanguageAction::SetIme {
                    engine: ImeEngine::from_str(f[0])
                        .ok_or_else(|| format!("IME engine {:?} refused", f[0]))?,
                    page_size: f[1]
                        .parse()
                        .map_err(|_| "page size must be a number".to_string())?,
                }
            }
            "repeat" => TimeLanguageAction::SetRepeat {
                delay_ms: u32::try_from(number).map_err(|_| "delay too large".to_string())?,
                rate_per_sec: value
                    .parse()
                    .map_err(|_| "rate must be a number".to_string())?,
            },
            "speech_bool" => TimeLanguageAction::SetSpeechBool {
                which: name.into(),
                on,
            },
            // value = locale|voice|rate|pitch|volume
            "tts" => {
                let f = fields(5)?;
                TimeLanguageAction::SetTts {
                    locale: locale(f[0])?,
                    voice: f[1].into(),
                    rate: f[2]
                        .parse()
                        .map_err(|_| "rate must be a percent".to_string())?,
                    pitch: f[3]
                        .parse()
                        .map_err(|_| "pitch must be a percent".to_string())?,
                    volume: f[4]
                        .parse()
                        .map_err(|_| "volume must be a percent".to_string())?,
                }
            }
            "dictation" => {
                let f = fields(2)?;
                TimeLanguageAction::SetDictation {
                    locale: locale(f[0])?,
                    shortcut: f[1].into(),
                }
            }
            "typing_suggestions" => TimeLanguageAction::SetTypingSuggestions { on },
            "add_clock" => TimeLanguageAction::AddClock {
                label: name.into(),
                tz: value.into(),
            },
            "remove_clock" => TimeLanguageAction::RemoveClock { label: name.into() },
            other => return Err(format!("unknown time-language action {other:?}")),
        })
    }

    pub fn parse_privacy_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
        now_unix: i64,
    ) -> Result<PrivacyAction, String> {
        let fields = |n: usize| -> Result<Vec<&str>, String> {
            let f: Vec<&str> = value.split('|').collect();
            if f.len() != n {
                return Err(format!("{op} value must have {n} |-separated fields"));
            }
            Ok(f)
        };
        let boolean = |v: &str| -> Result<bool, String> {
            match v {
                "true" | "on" => Ok(true),
                "false" | "off" => Ok(false),
                other => Err(format!("boolean must be on or off, not {other:?}")),
            }
        };
        Ok(match op {
            "master" => PrivacyAction::SetMaster {
                kind: name.into(),
                on,
            },
            "default_policy" => PrivacyAction::SetDefaultPolicy {
                kind: name.into(),
                policy: value.into(),
            },
            // name = app, value = kind:decision[:scope]
            "app_decision" => {
                let f: Vec<&str> = value.split(':').collect();
                if f.len() < 2 || f.len() > 3 {
                    return Err("app_decision value must be kind:decision[:scope]".into());
                }
                PrivacyAction::SetAppDecision {
                    app_id: name.into(),
                    kind: f[0].into(),
                    decision: f[1].into(),
                    scope: f.get(2).map(|s| s.to_string()),
                }
            }
            "remove_decision" => PrivacyAction::RemoveAppDecision {
                app_id: name.into(),
                kind: value.into(),
            },
            "reset_permissions" => PrivacyAction::ResetAppPermissions,
            // value = local-reports|retention-days|level
            "diagnostics" => {
                let f = fields(3)?;
                PrivacyAction::SetDiagnostics {
                    local_reports: boolean(f[0])?,
                    retention_days: f[1]
                        .parse()
                        .map_err(|_| "retention must be days".to_string())?,
                    level: f[2].into(),
                }
            }
            // value = enabled|retention-days|max-entries
            "activity" => {
                let f = fields(3)?;
                PrivacyAction::SetActivity {
                    enabled: boolean(f[0])?,
                    retention_days: f[1]
                        .parse()
                        .map_err(|_| "retention must be days".to_string())?,
                    max_entries: f[2]
                        .parse()
                        .map_err(|_| "max entries must be a number".to_string())?,
                }
            }
            "auto_lock" => PrivacyAction::SetAutoLock {
                minutes: u16::try_from(number).map_err(|_| "minutes too large".to_string())?,
            },
            "password_on_wake" => PrivacyAction::SetRequirePasswordOnWake { on },
            "access_log" => {
                let f = fields(2)?;
                PrivacyAction::SetAccessLog {
                    enabled: boolean(f[0])?,
                    retention_days: f[1]
                        .parse()
                        .map_err(|_| "retention must be days".to_string())?,
                }
            }
            "advertising_id" => PrivacyAction::SetAdvertisingId { on },
            "launch_tracking" => PrivacyAction::SetLaunchTracking { on },
            "find_my_device" => PrivacyAction::SetFindMyDevice { on },
            "grant_temporary" => PrivacyAction::GrantTemporary {
                app_id: name.into(),
                kind: value.into(),
                minutes: i64::try_from(number).map_err(|_| "minutes too large".to_string())?,
                now_unix,
            },
            "revoke_temporary" => PrivacyAction::RevokeTemporary {
                app_id: name.into(),
                kind: value.into(),
            },
            other => return Err(format!("unknown privacy action {other:?}")),
        })
    }

    pub fn parse_sound_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<SoundAction, String> {
        use crate::settings_sound::{AlertSound, MicAccessMode, SpatialMode};
        let pct = u16::try_from(number).map_err(|_| "percent too large".to_string())?;
        Ok(match op {
            "master_volume" => SoundAction::SetMasterVolume { percent: pct },
            "muted" => SoundAction::SetMuted { on },
            "input_volume" => SoundAction::SetInputVolume { percent: pct },
            "input_muted" => SoundAction::SetInputMuted { on },
            "output_device" => SoundAction::SetOutputDevice {
                id: (value != "default" && !value.is_empty()).then(|| value.to_string()),
            },
            "input_device" => SoundAction::SetInputDevice {
                id: (value != "default" && !value.is_empty()).then(|| value.to_string()),
            },
            "app_volume" => SoundAction::SetPerAppVolume {
                app_id: name.to_string(),
                percent: pct,
            },
            "app_muted" => SoundAction::SetPerAppMuted {
                app_id: name.to_string(),
                on,
            },
            "spatial" => SoundAction::SetSpatial {
                mode: SpatialMode::from_name(value)
                    .ok_or_else(|| format!("spatial must be off, spatial or spatial-head-tracking, not {value:?}"))?,
            },
            "system_sounds" => SoundAction::SetSystemSounds { on },
            "alert_sound" => SoundAction::SetAlertSound {
                sound: AlertSound::from_name(value)
                    .ok_or_else(|| format!("unknown alert sound {value:?}"))?,
            },
            "mono_audio" => SoundAction::SetMonoAudio { on },
            "mic_enabled" => SoundAction::SetMicEnabled { on },
            "mic_access" => SoundAction::SetMicAccess {
                mode: MicAccessMode::from_name(value)
                    .ok_or_else(|| format!("mic access must be allow-per-app, ask-each-time or deny-all, not {value:?}"))?,
            },
            "mic_app" => SoundAction::SetMicAppAllowed {
                app_id: name.to_string(),
                allowed: on,
            },
            "capture_indicator" => SoundAction::SetCaptureIndicator { on },
            other => return Err(format!("unknown sound action {other:?}")),
        })
    }

    pub fn parse_power_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<PowerAction, String> {
        use crate::settings_power::{
            BackgroundPolicy, ButtonAction, PowerProfile, PowerSource, SaverOverride,
        };
        let source = || {
            PowerSource::from_name(name)
                .ok_or_else(|| format!("power source must be ac or battery, not {name:?}"))
        };
        let pct = || u8::try_from(number).map_err(|_| "percent too large".to_string());
        Ok(match op {
            "profile" => PowerAction::SetProfile {
                source: source()?,
                profile: PowerProfile::from_name(value).ok_or_else(|| {
                    format!("profile must be saver, balanced or performance, not {value:?}")
                })?,
            },
            // on=true means "never".
            "timeout" => PowerAction::SetTimeout {
                source: source()?,
                field: value.to_string(),
                minutes: if on {
                    None
                } else {
                    Some(u32::try_from(number).map_err(|_| "minutes too large".to_string())?)
                },
            },
            "button" => PowerAction::SetButton {
                which: name.to_string(),
                action: ButtonAction::from_name(value)
                    .ok_or_else(|| format!("unknown button action {value:?}"))?,
            },
            "saver_threshold" => PowerAction::SetSaverThreshold { percent: pct()? },
            "saver_auto" => PowerAction::SetSaverAuto { on },
            "saver_override" => PowerAction::SetSaverOverride {
                value: SaverOverride::from_name(value).ok_or_else(|| {
                    format!("saver override must be auto, on or off, not {value:?}")
                })?,
            },
            // number = low pct, value = critical pct.
            "critical" => PowerAction::SetCritical {
                low_pct: pct()?,
                critical_pct: value
                    .parse()
                    .map_err(|_| "critical percent must be an integer".to_string())?,
            },
            "charge_limit" => PowerAction::SetChargeLimit {
                on,
                percent: pct()?,
            },
            "require_sign_in" => PowerAction::SetRequireSignInOnWake { on },
            "dynamic_lock" => PowerAction::SetDynamicLock { on },
            "app_policy" => PowerAction::SetAppPolicy {
                app_id: name.to_string(),
                policy: BackgroundPolicy::from_name(value).ok_or_else(|| {
                    format!(
                        "app policy must be optimized, restricted or unrestricted, not {value:?}"
                    )
                })?,
            },
            other => return Err(format!("unknown power action {other:?}")),
        })
    }

    pub fn parse_focus_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
        now_unix: i64,
    ) -> Result<FocusAction, String> {
        use crate::settings_notifications::{BannerStyle, FocusKind, PreviewVisibility, Priority};
        Ok(match op {
            "global_enabled" => FocusAction::SetGlobalEnabled { on },
            "banners" => FocusAction::SetBanners { on },
            "sounds" => FocusAction::SetSounds { on },
            "badges" => FocusAction::SetBadges { on },
            "history" => FocusAction::SetHistory {
                on,
                retention_days: u16::try_from(number)
                    .map_err(|_| "retention days too large".to_string())?,
            },
            "group_by_app" => FocusAction::SetGroupByApp { on },
            "allow_critical_dnd" => FocusAction::SetAllowCriticalInDnd { on },
            "new_app_policy" => FocusAction::SetNewAppPolicy {
                deny: match value {
                    "deny" => true,
                    "allow" => false,
                    other => {
                        return Err(format!(
                            "new app policy must be allow or deny, not {other:?}"
                        ))
                    }
                },
            },
            "lock_preview" => FocusAction::SetLockPreview {
                preview: PreviewVisibility::from_name(value).ok_or_else(|| {
                    format!("lock preview must be always, when-unlocked or never, not {value:?}")
                })?,
            },
            "app_enabled" => FocusAction::SetAppEnabled {
                app_id: name.to_string(),
                on,
            },
            "app_banner" => FocusAction::SetAppBanner {
                app_id: name.to_string(),
                style: BannerStyle::from_name(value).ok_or_else(|| {
                    format!("banner style must be none, temporary or persistent, not {value:?}")
                })?,
            },
            "app_breakthrough" => FocusAction::SetAppBreakthrough {
                app_id: name.to_string(),
                on,
            },
            "app_min_priority" => FocusAction::SetAppMinPriority {
                app_id: name.to_string(),
                priority: Priority::from_name(value).ok_or_else(|| {
                    format!("priority must be low, normal, high or critical, not {value:?}")
                })?,
            },
            "add_profile" => FocusAction::AddFocusProfile {
                id: name.to_string(),
                kind: FocusKind::from_name(value)
                    .ok_or_else(|| format!("unknown focus kind {value:?}"))?,
            },
            "focus_allow_critical" => FocusAction::SetFocusAllowCritical {
                id: name.to_string(),
                on,
            },
            "focus_allow_app" => FocusAction::AllowFocusApp {
                id: name.to_string(),
                app_id: value.to_string(),
            },
            "start_session" => FocusAction::StartFocusSession {
                id: name.to_string(),
                minutes: u32::try_from(number).map_err(|_| "minutes too large".to_string())?,
                now_unix,
            },
            "end_session" => FocusAction::EndFocusSession,
            // on=true clears manual do-not-disturb.
            "manual_dnd" => FocusAction::SetManualDnd {
                minutes: if on {
                    None
                } else {
                    Some(u32::try_from(number).map_err(|_| "minutes too large".to_string())?)
                },
                now_unix,
            },
            other => return Err(format!("unknown focus action {other:?}")),
        })
    }

    pub fn parse_devices_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<DevicesAction, String> {
        use crate::settings_devices::{AutoplayAction, AutoplayMedia};
        Ok(match op {
            "bluetooth_enabled" => DevicesAction::SetBluetoothEnabled { on },
            "discoverable" => DevicesAction::SetDiscoverable { on },
            "scan_timeout" => DevicesAction::SetScanTimeout {
                secs: u16::try_from(number).map_err(|_| "seconds too large".to_string())?,
            },
            "autoplay_enabled" => DevicesAction::SetAutoplayEnabled { on },
            "autoplay" => DevicesAction::SetAutoplay {
                media: AutoplayMedia::from_id(name)
                    .ok_or_else(|| format!("unknown autoplay media {name:?}"))?,
                action: AutoplayAction::parse(value)
                    .ok_or_else(|| format!("unknown autoplay action {value:?}"))?,
            },
            "default_device" => DevicesAction::SetDefaultDevice {
                kind: name.to_string(),
                id: (value != "default" && !value.is_empty()).then(|| value.to_string()),
            },
            "system_manage_printer" => DevicesAction::SetLetSystemManagePrinter { on },
            "usb_notifications" => DevicesAction::SetUsbNotifications { on },
            "pen_pressure" => DevicesAction::SetPenPressure { on },
            "pen_left_handed" => DevicesAction::SetPenLeftHanded { on },
            "camera_indicator" => DevicesAction::SetCameraIndicator { on },
            "plan" => DevicesAction::Plan {
                what: name.to_string(),
                id: value.to_string(),
            },
            other => return Err(format!("unknown devices action {other:?}")),
        })
    }

    /// Shared op parsing for GUI/CLI/agent (one grammar).
    pub fn parse_family_action(
        op: &str,
        name: &str,
        value: &str,
        number: u64,
        on: bool,
    ) -> Result<FamilyAction, String> {
        use crate::settings_family::{AgeBand, BedtimeWindow};
        Ok(match op {
            "add_child" => FamilyAction::AddChild {
                name: name.to_string(),
                age_band: AgeBand::from_slug(value)
                    .ok_or_else(|| format!("age band must be under-13 or teen, not {value:?}"))?,
            },
            "remove_child" => FamilyAction::RemoveChild {
                name: name.to_string(),
            },
            "screen_time" => FamilyAction::SetScreenTime {
                name: name.to_string(),
                mins: if value == "unlimited" {
                    None
                } else {
                    Some(
                        u32::try_from(number)
                            .map_err(|_| "screen-time minutes too large".to_string())?,
                    )
                },
            },
            "bedtime" => FamilyAction::SetBedtime {
                name: name.to_string(),
                window: if value == "none" {
                    None
                } else {
                    let (start, end) = value.split_once('-').ok_or_else(|| {
                        format!("bedtime must be START-END hours or none, not {value:?}")
                    })?;
                    Some(
                        BedtimeWindow::new(
                            start
                                .parse()
                                .map_err(|_| "bedtime start hour".to_string())?,
                            end.parse().map_err(|_| "bedtime end hour".to_string())?,
                        )
                        .map_err(|e| format!("{e:?}"))?,
                    )
                },
            },
            "block" => FamilyAction::BlockCategory {
                name: name.to_string(),
                category: value.to_string(),
            },
            "unblock" => FamilyAction::UnblockCategory {
                name: name.to_string(),
                category: value.to_string(),
            },
            "web_filter" => FamilyAction::SetWebFilter {
                name: name.to_string(),
                on,
            },
            "purchase_approval" => FamilyAction::SetPurchaseApproval { on },
            other => return Err(format!("unknown family action {other:?}")),
        })
    }

    pub fn parse_policy_action(
        op: &str,
        scope: &str,
        id: &str,
        value: &str,
    ) -> Result<PolicyAction, String> {
        use crate::settings_policy::{PolicyScope, PolicyState};
        let scope = PolicyScope::from_slug(scope)
            .ok_or_else(|| format!("scope must be computer or user, not {scope:?}"))?;
        Ok(match op {
            "set" => PolicyAction::Set {
                scope,
                id: id.to_string(),
                state: match value {
                    "disabled" => PolicyState::Disabled,
                    "not-configured" => PolicyState::NotConfigured,
                    "enabled" => PolicyState::Enabled(None),
                    // Only the persisted enabled:<value> form
                    // carries a value (proof23): a typo like
                    // "disabeld" must not manufacture an
                    // enabled policy.
                    other => match other.strip_prefix("enabled:") {
                        Some(v) if !v.is_empty() => {
                            PolicyState::Enabled(Some(v.to_string()))
                        }
                        _ => {
                            return Err(format!(
                                "policy value must be disabled, not-configured, enabled or enabled:<value>, not {other:?}"
                            ))
                        }
                    },
                },
            },
            "open_scope" => PolicyAction::SetOpenScope { scope },
            other => return Err(format!("unknown policy action {other:?}")),
        })
    }

    pub fn parse_search_action(
        op: &str,
        key: &str,
        on: bool,
        number: u64,
    ) -> Result<SearchAction, String> {
        Ok(match op {
            "set_bool" => SearchAction::SetBool {
                key: key.to_string(),
                on,
            },
            "set_number" => SearchAction::SetNumber {
                key: key.to_string(),
                value: number,
            },
            other => return Err(format!("unknown search prefs action {other:?}")),
        })
    }

    pub fn parse_plan_request(
        op: &str,
        value: &str,
        extra: &str,
        number: u64,
        number2: u64,
        on: bool,
    ) -> Result<PlanRequest, String> {
        Ok(match op {
            "stored" => PlanRequest::StoredSummary,
            // extra is "filesystem:media" (caller-supplied facts).
            "optimize" => PlanRequest::Optimize {
                mount: value.to_string(),
                filesystem: extra
                    .split_once(':')
                    .map(|(fs, _)| fs.to_string())
                    .unwrap_or_else(|| extra.to_string()),
                media: extra
                    .split_once(':')
                    .map(|(_, m)| m.to_string())
                    .unwrap_or_else(|| "unknown".to_string()),
                size_bytes: number,
                free_bytes: number2,
            },
            "pool" => PlanRequest::Pool {
                resiliency: value.to_string(),
                members: extra
                    .split(',')
                    .filter(|m| !m.is_empty())
                    .map(str::to_string)
                    .collect(),
                acknowledge_erasure: on,
            },
            "remote" => PlanRequest::RemoteSession {
                peer_ip: value.to_string(),
                offered_auth: extra.to_string(),
                active_sessions: u16::try_from(number)
                    .map_err(|_| "active sessions too large".to_string())?,
            },
            "dial" => PlanRequest::Dial {
                number: value.to_string(),
            },
            "speech" => PlanRequest::SpeechCalibration {
                voice_id: value.to_string(),
                rate_wpm: u16::try_from(number).map_err(|_| "rate too large".to_string())?,
                pitch: u16::try_from(number2).map_err(|_| "pitch too large".to_string())?,
            },
            other => return Err(format!("unknown plan preview {other:?}")),
        })
    }

    pub fn parse_quick_action(
        op: &str,
        value: &str,
        pct: u8,
        index: usize,
    ) -> Result<QuickAction, String> {
        let tile =
            || TileKind::from_id(value).ok_or_else(|| format!("unknown quick tile {value:?}"));
        Ok(match op {
            "show" => QuickAction::Show { kind: tile()? },
            "hide" => QuickAction::Hide { kind: tile()? },
            "move" => QuickAction::Move {
                kind: tile()?,
                to_index: index,
            },
            "reset" => QuickAction::ResetLayout,
            "toggle" => QuickAction::Toggle { kind: tile()? },
            "slider" => QuickAction::Slider {
                kind: match value {
                    "volume" => SliderKind::Volume,
                    "brightness" => SliderKind::Brightness,
                    other => return Err(format!("unknown quick slider {other:?}")),
                },
                pct,
            },
            other => return Err(format!("unknown quick action {other:?}")),
        })
    }

    pub fn parse_switcher_action(
        op: &str,
        value: &str,
        on: bool,
        number: u64,
    ) -> Result<SwitcherAction, String> {
        Ok(match op {
            "grouping" => SwitcherAction::SetGrouping {
                grouping: SwitcherGrouping::from_id(value)
                    .ok_or_else(|| format!("grouping must be flat or by-app, not {value:?}"))?,
            },
            "scope" => SwitcherAction::SetScope {
                scope: SwitcherScope::from_id(value)
                    .ok_or_else(|| format!("unknown switcher scope {value:?}"))?,
            },
            "order" => SwitcherAction::SetOrder {
                order: SwitcherOrder::from_id(value)
                    .ok_or_else(|| format!("unknown switcher order {value:?}"))?,
            },
            "include_minimized" => SwitcherAction::SetIncludeMinimized { on },
            "wrap_around" => SwitcherAction::SetWrapAround { on },
            "show_thumbnails" => SwitcherAction::SetShowThumbnails { on },
            "quick_switch_ms" => SwitcherAction::SetQuickSwitchMs { ms: number },
            "thumbnail_width" => SwitcherAction::SetThumbnailWidth {
                px: u32::try_from(number).map_err(|_| "thumbnail width too large".to_string())?,
            },
            "reset" => SwitcherAction::ResetPrefs,
            other => return Err(format!("unknown switcher action {other:?}")),
        })
    }

    pub fn parse_desktop_action(
        op: &str,
        value: &str,
        metas: Vec<IconMeta>,
        cols: u16,
        rows: u16,
    ) -> Result<DesktopAction, String> {
        Ok(match op {
            "sort" => DesktopAction::SortBy {
                key: SortKey::from_token(value)
                    .ok_or("sort must be name, kind, modified, or size")?,
                cols,
                rows,
                metas,
            },
            "set_mode" => DesktopAction::SetMode {
                mode: ArrangeMode::from_token(value).ok_or("mode must be snap, auto, or free")?,
                cols,
                rows,
                metas,
            },
            "show_icons" => DesktopAction::SetShowIcons { show: true },
            "hide_icons" => DesktopAction::SetShowIcons { show: false },
            "reset_positions" => DesktopAction::ResetPositions,
            "reconcile" => DesktopAction::Reconcile { cols, rows, metas },
            other => return Err(format!("unknown desktop action {other:?}")),
        })
    }

    pub fn parse_lock_action(op: &str, value: &str, on: bool) -> Result<LockAction, String> {
        Ok(match op {
            "set_idle_timeout" => LockAction::SetIdleTimeout {
                secs: value
                    .parse()
                    .map_err(|_| "idle timeout must be seconds (integer)".to_string())?,
            },
            "set_lock_on_sleep" => LockAction::SetLockOnSleep { on },
            "set_require_sign_in" => LockAction::SetRequireSignIn {
                mode: RequireSignIn::parse(value)
                    .ok_or("require must be always, if-away, or never")?,
            },
            "set_preview_mode" => LockAction::SetPreviewMode {
                mode: PreviewMode::parse(value).ok_or("preview must be hide, sender, or show")?,
            },
            "set_media_controls" => LockAction::SetMediaControls { on },
            "set_widgets" => LockAction::SetWidgets { on },
            "set_dynamic_lock" => LockAction::SetDynamicLock { on },
            other => return Err(format!("unknown lock policy action {other:?}")),
        })
    }

    pub fn parse_window_action(
        op: &str,
        id: u64,
        workspace: Option<usize>,
    ) -> Result<WindowAction, String> {
        Ok(match op {
            "focus" => WindowAction::Focus { id },
            "minimize" => WindowAction::Minimize { id },
            "restore" => WindowAction::Restore { id },
            "move_to_workspace" => WindowAction::MoveToWorkspace { id, workspace },
            "switch_workspace" => WindowAction::SwitchWorkspace {
                workspace: workspace.ok_or("workspace is required")?,
            },
            "close" => WindowAction::Close { id },
            "set_urgent" => WindowAction::SetUrgent { id },
            other => return Err(format!("unknown window action {other:?}")),
        })
    }

    /// Parse helpers for the bus adapter (stringly args in,
    /// typed surface actions out; unknown ops refuse).
    pub fn parse_start_action(
        op: &str,
        app_id: &str,
        label: &str,
        target: &str,
        now: i64,
    ) -> Result<StartAction, String> {
        Ok(match op {
            "pin" => StartAction::Pin {
                app_id: app_id.into(),
                label: label.into(),
            },
            "unpin" => StartAction::Unpin {
                app_id: app_id.into(),
            },
            "group" => StartAction::Group {
                dragged: app_id.into(),
                target: target.into(),
            },
            "add_to_folder" => StartAction::AddToFolder {
                app_id: app_id.into(),
                folder_id: target.into(),
            },
            "remove_from_folder" => StartAction::RemoveFromFolder {
                app_id: app_id.into(),
            },
            "rename_folder" => StartAction::RenameFolder {
                folder_id: target.into(),
                name: label.into(),
            },
            "ungroup" => StartAction::Ungroup {
                folder_id: target.into(),
            },
            "set_layout" => StartAction::SetLayout(
                StartLayout::parse(label)
                    .ok_or("layout must be more-pins, balanced, or more-recommendations")?,
            ),
            "record_open" => StartAction::RecordOpen {
                id: app_id.into(),
                label: label.into(),
                kind: RecentKind::App,
                now_unix: now,
            },
            "dismiss" => StartAction::DismissRecommended { id: app_id.into() },
            "block" => StartAction::BlockRecommended { id: app_id.into() },
            "unblock" => StartAction::UnblockRecommended { id: app_id.into() },
            other => return Err(format!("unknown Start action {other:?}")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo(perms: AgentPermissions) -> AgentApi {
        let mut clipboard = ClipboardHistory::new(30);
        clipboard.push("https://crabbyfiles.com");
        clipboard.push(&format!(
            "token is {} ok",
            ["ghp", "_1234567890abcdef"].concat()
        ));
        let apps = vec![
            DesktopApp {
                id: String::new(),
                mime_types: String::new(),
                name: "Files".into(),
                exec: "crabbyfiles".into(),
                icon: String::new(),
                comment: "Browse".into(),
                categories: "Utility".into(),
                terminal: false,
            },
            DesktopApp {
                id: String::new(),
                mime_types: String::new(),
                name: "Screenshot".into(),
                exec: "@screenshot".into(),
                icon: String::new(),
                comment: String::new(),
                categories: String::new(),
                terminal: false,
            },
        ];
        AgentApi::new(NotificationCenter::default(), clipboard, apps, perms)
    }

    #[test]
    fn session_restore_verbs_are_gated() {
        use crate::session_restore::{MonitorInfo, SavedWindow};
        use crate::workspace_layouts::RelativeGeo;
        let now = 1_700_000_000;
        let mut session = SavedSession::new(now - 60, true);
        session.windows.push(SavedWindow::new(
            "editor",
            0,
            RelativeGeo::new(0, 0, 500, 500),
        ));
        let env = RestoreEnvironment {
            monitors: vec![MonitorInfo::new(
                "DP-1",
                crabby_wm::model::Geo::new(0, 0, 1920, 1080),
                true,
                1000,
            )],
            workspace_count: 4,
            installed_apps: ["editor".to_string()].into_iter().collect(),
            running_apps: Default::default(),
            now,
        };
        let policy = SessionRestorePolicy::default();
        // Read-only default: health readable, plan refused.
        let mut api = demo(AgentPermissions::default());
        assert!(api.assess_session_health(&session, &policy, now).is_ok());
        assert!(api
            .plan_session_restore(&session, &env, &policy, true, now)
            .is_err());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "plan_session_restore" && !a.allowed));
        // Control + confirmation: plan succeeds and audits.
        let mut api = demo(AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        });
        assert!(api
            .plan_session_restore(&session, &env, &policy, false, now)
            .is_err());
        let plan = api
            .plan_session_restore(&session, &env, &policy, true, now)
            .unwrap();
        assert_eq!(plan.launches(), 1);
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "plan_session_restore" && e.ok));
    }

    #[test]
    fn notification_digest_verbs_are_read_gated_plans() {
        use crate::notification_digest::DigestSchedule;
        use crate::settings_notifications::{Weekday, WEEKDAYS_MASK};
        let now = 1_700_000_000;
        let mut api = demo(AgentPermissions::default());
        api.notifications
            .push("Mail", "Hello", "secret body", Urgency::Normal, now - 60);
        api.notifications
            .push("Bank", "Alert", "secret body", Urgency::Critical, now - 30);
        let policy = DigestPolicy {
            schedules: vec![DigestSchedule::new("morning", 8, 0, WEEKDAYS_MASK)],
            ..DigestPolicy::default()
        };
        let clock = DigestClock {
            now_unix: now,
            weekday: Weekday::Monday,
            minute_of_day: 8 * 60 + 5,
        };
        assert!(api
            .validate_digest_policy(&policy, &clock)
            .unwrap()
            .is_empty());
        let plan = api.plan_notification_digest(&policy, &clock).unwrap();
        assert!(plan.due_now);
        assert_eq!(plan.digest_item_count(), 1);
        assert_eq!(plan.deliver_now.len(), 1, "critical bypasses");
        assert!(!format!("{plan:?}").contains("secret body"));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "plan_notification_digest" && a.allowed));
        // No read permission: refused.
        let denied = demo(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(denied.plan_notification_digest(&policy, &clock).is_err());
        assert!(denied.validate_digest_policy(&policy, &clock).is_err());
    }

    #[test]
    fn read_only_default_masks_and_refuses() {
        let mut api = demo(AgentPermissions::default());
        let list = api.list_clipboard("").unwrap();
        assert_eq!(list.len(), 2);
        let sensitive = list.iter().find(|v| v.sensitive).unwrap();
        assert!(sensitive.preview.contains("hidden"));
        assert!(!sensitive.preview.contains("ghp_"));
        // Search cannot probe the secret.
        assert!(api.list_clipboard("ghp_").unwrap().is_empty());
        // Sensitive reveal, control and screenshot all refused.
        assert!(api.get_clipboard(sensitive.index, 100).is_err());
        assert!(api.clear_clipboard(true, 101).is_err());
        assert!(api.launch_app("Files", true, 102).is_err());
        assert!(api.request_screenshot(true, 103).is_err());
        assert_eq!(api.evaluate("2+3*4", 104).unwrap(), 14.0);
        assert!(api.audit().iter().filter(|e| !e.ok).count() >= 4);
        // Launcher view carries no exec strings.
        assert_eq!(api.list_apps().unwrap()[0].name, "Files");
    }

    #[test]
    fn control_flow_notifications_actions_and_screenshot_gate() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_sensitive: true,
            can_control: true,
            can_screenshot: false,
            require_confirmation: true,
        };
        let mut api = demo(perms);
        // Post with actions; app label cannot be spoofed.
        let id = api
            .push_notification(
                "Build done",
                "CI green",
                Urgency::Normal,
                vec![
                    NotificationAction::new("open", "Open").unwrap(),
                    NotificationAction::new("rm -rf", "Bad").unwrap_or(NotificationAction {
                        id: "rm -rf".into(),
                        label: "Bad".into(),
                    }),
                ],
                200,
            )
            .unwrap();
        let view = &api.list_notifications().unwrap()[0];
        assert_eq!(view.app, "Agent");
        // Invalid action id dropped at push time.
        assert_eq!(view.actions.len(), 1);
        // Activation needs confirmation, returns id for host.
        assert!(api
            .activate_notification_action(id, "open", false, 201)
            .is_err());
        assert_eq!(
            api.activate_notification_action(id, "open", true, 202)
                .unwrap(),
            "open"
        );
        assert!(api.list_notifications().unwrap()[0].read);
        // Sensitive clipboard reveal is audited.
        let idx = api
            .list_clipboard("")
            .unwrap()
            .iter()
            .find(|v| v.sensitive)
            .unwrap()
            .index;
        assert!(api.get_clipboard(idx, 203).unwrap().contains("ghp_"));
        assert!(api.audit().last().unwrap().detail.contains("revealed"));
        // Launch by name; screenshot target is not a bypass.
        assert_eq!(
            api.launch_app("Files", true, 204).unwrap(),
            vec!["crabbyfiles"]
        );
        assert!(api.launch_app("Screenshot", true, 205).is_err());
        assert!(api.request_screenshot(true, 206).is_err());
        // Grant screenshot explicitly: confirmation still needed.
        api.permissions.can_screenshot = true;
        assert!(api.request_screenshot(false, 207).is_err());
        assert!(api.request_screenshot(true, 208).is_ok());
        assert_eq!(
            api.launch_app("Screenshot", true, 209).unwrap(),
            vec!["@screenshot"]
        );
    }

    #[test]
    fn privacy_verbs_read_tighten_never_grant() {
        use crate::settings_privacy_security::{Decision, PermissionKind};
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        api.privacy.set_global(PermissionKind::Camera, true);
        api.privacy
            .set_app_permission(
                "org.example.App",
                PermissionKind::Camera,
                Decision::Allow,
                None,
            )
            .unwrap();
        api.privacy
            .request_access("org.example.App", PermissionKind::Camera, None, 300);
        let overview = api.privacy_overview(301).unwrap();
        assert_eq!(overview.len(), 4);
        assert!(overview[0].global_on);
        assert_eq!(overview[0].allowed_apps, 1);
        let grants = api.list_app_permissions().unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].decision, "allow");
        let recent = api
            .recent_permission_access(Some("camera"), 10, 302)
            .unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].outcome, "allowed");
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "recent_permission_access" && e.ok));
        assert!(api
            .recent_permission_access(Some("bogus"), 10, 303)
            .is_err());
        // Revoke needs confirmation, then tightens.
        assert!(api
            .revoke_app_permission("org.example.App", "camera", false, 304)
            .is_err());
        assert!(api
            .revoke_app_permission("org.example.App", "camera", true, 305)
            .unwrap());
        assert!(api.list_app_permissions().unwrap().is_empty());
        // Default policy: deny ok, allow refused and audited.
        api.set_default_permission_policy("camera", "deny", true, 306)
            .unwrap();
        assert!(api
            .set_default_permission_policy("camera", "allow", true, 307)
            .is_err());
        assert!(api
            .audit()
            .iter()
            .any(|e| { e.action == "set_default_permission_policy" && !e.ok }));
        // Action catalogue advertises the verbs.
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for name in [
            "privacy_overview",
            "list_app_permissions",
            "recent_permission_access",
            "revoke_app_permission",
            "set_default_permission_policy",
        ] {
            assert!(names.contains(&name), "missing action {name}");
        }
    }

    #[test]
    fn privacy_reads_blocked_without_read_permission() {
        let perms = AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        assert!(api.privacy_overview(1).is_err());
        assert!(api.list_app_permissions().is_err());
        assert!(api.recent_permission_access(None, 5, 2).is_err());
        // Audit itself is gated by can_read (proof23); the
        // refusals are still recorded for a reader.
        assert!(api.audit().is_empty());
        api.permissions.can_read = true;
        assert!(api.audit().iter().any(|e| !e.ok));
    }

    #[test]
    fn no_read_permission_blocks_reads() {
        let perms = AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        assert!(api.list_notifications().is_err());
        assert!(api.list_clipboard("").is_err());
        assert!(api.list_apps().is_err());
        assert!(api.evaluate("1+1", 1).is_err());
        assert!(api.get_clipboard(0, 2).is_err());
    }
    #[test]
    fn workspace_layout_verbs_gate_and_audit() {
        use crate::workspace_layouts::{Placement, PlacementGeometry, RelativeGeo};
        let placements = vec![Placement::new(
            "code",
            0,
            PlacementGeometry::Relative(RelativeGeo::new(0, 0, 500, 1000)),
        )];
        // Read-only default: list allowed, save refused + audited.
        let mut api = demo(AgentPermissions::default());
        assert!(api.list_workspace_layouts().unwrap().is_empty());
        assert!(api
            .save_workspace_layout("Work", "", placements.clone(), true, 300)
            .is_err());
        assert!(api
            .audit()
            .iter()
            .any(|e| !e.ok && e.action == "save_workspace_layout"));
        // Control without confirmation refused; with it, works.
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        assert!(api
            .save_workspace_layout("Work", "", placements, false, 301)
            .is_err());
        api.save_workspace_layout(
            "Work",
            "",
            vec![Placement::new(
                "code",
                0,
                PlacementGeometry::Relative(RelativeGeo::new(0, 0, 500, 1000)),
            )],
            true,
            302,
        )
        .unwrap();
        api.set_workspace_layout_hotkey("Work", Some("Ctrl+Alt+1"), true, 303)
            .unwrap();
        assert!(api
            .set_workspace_layout_hotkey("Work", Some("Alt+Tab"), true, 304)
            .is_err());
        api.duplicate_workspace_layout("Work", None, true, 305)
            .unwrap();
        let list = api.list_workspace_layouts().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].hotkey.as_deref(), Some("Ctrl+Alt+1"));
        assert!(api
            .diff_workspace_layouts("Work", "Work copy")
            .unwrap()
            .is_empty());
        let exported = api.export_workspace_layouts().unwrap();
        assert!(exported.contains("crabby-workspace-layouts"));
        api.rename_workspace_layout("Work copy", "Focus", true, 306)
            .unwrap();
        api.delete_workspace_layout("Focus", true, 307).unwrap();
        assert_eq!(api.list_workspace_layouts().unwrap().len(), 1);
        // Plan verb needs confirmation, returns host steps.
        assert!(api
            .plan_workspace_layout_restore(
                "Work",
                &[],
                &[],
                &std::collections::BTreeSet::new(),
                crate::workspace_layouts::RestoreOptions::default(),
                false,
                308,
            )
            .is_err());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "list_workspace_layouts",
            "save_workspace_layout",
            "plan_workspace_layout_restore",
            "import_workspace_layouts",
        ] {
            assert!(names.contains(&verb), "missing action {verb}");
        }
    }

    fn bundle_ready(api: &mut AgentApi) {
        // Bundle verbs require Privacy > Agent access on in
        // the shared document and no Disabled policy; pin
        // empty policy roots so the test is hermetic.
        api.settings_config
            .set("privacy.agent_access", foundation::ConfigValue::Bool(true));
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "crabby-agent-bundle-{}-{nanos}",
            std::process::id()
        ));
        api.policy_roots = Some(crate::settings_applet_backends::BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        });
    }

    #[test]
    fn layout_and_session_surfaces_persist_when_attached() {
        use crate::workspace_layouts::{Placement, PlacementGeometry, RelativeGeo};
        let dir = std::env::temp_dir().join(format!("crabby-agent-layout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        api.attach_surfaces(&dir, 1000);
        api.save_workspace_layout(
            "Work",
            "",
            vec![Placement::new(
                "code",
                0,
                PlacementGeometry::Relative(RelativeGeo::new(0, 0, 500, 1000)),
            )],
            true,
            1000,
        )
        .unwrap();
        // Session capture over the (empty) shared window model.
        let out = api
            .session_apply(
                SessionAction::CaptureNow {
                    now: 1000,
                    clean_shutdown: true,
                },
                true,
                1000,
            )
            .unwrap();
        assert!(out.is_applied(), "{}", out.message);
        let state = api.session_state(1060).unwrap();
        assert!(state.iter().any(|r| r == "snapshot:present"), "{state:?}");
        assert!(
            !state.iter().any(|r| r.contains("title")),
            "no titles to agent"
        );
        // Fresh adapter over same dir sees both stores.
        let mut api2 = demo(perms);
        api2.attach_surfaces(&dir, 1100);
        assert_eq!(api2.list_workspace_layouts().unwrap().len(), 1);
        assert!(api2
            .session_state(1100)
            .unwrap()
            .iter()
            .any(|r| r == "snapshot:present"));
        // Restore apply: missing app is Partial, never spawned.
        let out = api2.layout_restore_apply("Work", true, 1100).unwrap();
        assert_eq!(
            out.status,
            crate::shell_surfaces::SurfaceStatus::Partial,
            "{}",
            out.message
        );
        // Unconfirmed session clear refused + audited.
        assert!(api2
            .session_apply(SessionAction::Clear, false, 1101)
            .is_err());
        let names: Vec<&str> = api2.actions().iter().map(|a| a.name).collect();
        for verb in ["layout_restore_apply", "session_state", "session_apply"] {
            assert!(names.contains(&verb), "missing {verb}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_bundle_verbs_gate_audit_and_rollback() {
        // Agent access off: every bundle verb refuses.
        let mut api = demo(AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        });
        bundle_ready(&mut api);
        api.settings_config
            .set("privacy.agent_access", foundation::ConfigValue::Bool(false));
        assert!(api
            .export_settings_bundle(&[], false, 399)
            .unwrap_err()
            .contains("agent access is off"));
        assert!(api
            .apply_settings_import("x", "prefer-incoming", false, true, 399)
            .unwrap_err()
            .contains("agent access is off"));
        assert!(api
            .rollback_settings_import(true, 399)
            .unwrap_err()
            .contains("agent access is off"));
        assert!(api
            .apply_profile_migration("x", "skip-existing", true, 399)
            .unwrap_err()
            .contains("agent access is off"));

        // Read-only: export/plan allowed, apply refused + audited.
        let mut api = demo(AgentPermissions::default());
        bundle_ready(&mut api);
        api.settings_config.set(
            "display.brightness_pct",
            foundation::ConfigValue::Integer(70),
        );
        api.settings_config
            .set("privacy.location", foundation::ConfigValue::Bool(true));
        let exported = api.export_settings_bundle(&[], false, 400).unwrap();
        assert!(!exported.contains("privacy.location"));
        let plan = api
            .plan_settings_import(&exported, "prefer-incoming", false)
            .unwrap();
        assert!(plan.is_noop());
        assert!(api
            .apply_settings_import(&exported, "prefer-incoming", false, true, 401)
            .is_err());
        assert!(api
            .audit()
            .iter()
            .any(|e| !e.ok && e.action == "apply_settings_import"));

        // Control + confirmation: apply changes, rollback restores.
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        bundle_ready(&mut api);
        api.settings_config.set(
            "display.brightness_pct",
            foundation::ConfigValue::Integer(70),
        );
        let mut incoming = foundation::Config::new();
        incoming.set(
            "display.brightness_pct",
            foundation::ConfigValue::Integer(20),
        );
        let bundle = crate::settings_migration::export_bundle(
            &incoming,
            None,
            &crate::settings_migration::ExportOptions::default(),
        )
        .unwrap()
        .text;
        assert!(api
            .apply_settings_import(&bundle, "prefer-incoming", false, false, 402)
            .is_err());
        api.apply_settings_import(&bundle, "prefer-incoming", false, true, 403)
            .unwrap();
        assert_eq!(
            api.settings_config.get("display.brightness_pct"),
            Some(&foundation::ConfigValue::Integer(20))
        );
        api.rollback_settings_import(true, 404).unwrap();
        assert_eq!(
            api.settings_config.get("display.brightness_pct"),
            Some(&foundation::ConfigValue::Integer(70))
        );
        assert!(api.rollback_settings_import(true, 405).is_err());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "export_settings_bundle",
            "plan_settings_import",
            "apply_settings_import",
            "rollback_settings_import",
            "plan_profile_migration",
            "apply_profile_migration",
        ] {
            assert!(names.contains(&verb), "missing action {verb}");
        }

        // Disabled agent.access policy refuses even with
        // Privacy > Agent access on.
        let roots = api.policy_roots.clone().unwrap();
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        let mut policy = crate::settings_policy::PolicySettings::default();
        policy
            .set
            .set(
                crate::settings_policy::PolicyScope::Computer,
                "agent.access",
                crate::settings_policy::PolicyState::Disabled,
            )
            .unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&roots, "policy"),
            policy.to_text(),
        )
        .unwrap();
        assert!(api
            .export_settings_bundle(&[], false, 406)
            .unwrap_err()
            .contains("disabled by policy"));
        assert!(api
            .apply_settings_import(&bundle, "prefer-incoming", false, true, 406)
            .unwrap_err()
            .contains("disabled by policy"));
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }
    #[test]
    fn settings_import_resyncs_applet_backend_state() {
        // Regression: the facade stored imported ext.* values
        // in the document and reported plain success while the
        // applet backend kept serving pre-import values until
        // restart (the CLI/agent settings.import paths resync;
        // this facade path did not).
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        bundle_ready(&mut api);
        let roots = api.policy_roots.clone().unwrap();
        let mut incoming = foundation::Config::new();
        incoming.set(
            "ext.fonts.fonts.show_hidden",
            foundation::ConfigValue::String("on".into()),
        );
        let bundle = crate::settings_migration::export_bundle(
            &incoming,
            None,
            &crate::settings_migration::ExportOptions::default(),
        )
        .unwrap()
        .text;
        let summary = api
            .apply_settings_import(&bundle, "prefer-incoming", false, true, 500)
            .unwrap();
        let state = std::fs::read_to_string(roots.state_dir.join("fonts.txt"))
            .expect("applet backend state resynced on facade import");
        assert!(state.contains("fonts.show_hidden=true"), "{state}");
        assert!(summary.contains("applet resync"), "{summary}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    fn bundle_of(pairs: &[(&str, foundation::ConfigValue)], tombstones: &[&str]) -> String {
        let mut incoming = foundation::Config::new();
        for (key, value) in pairs {
            incoming.set(key, value.clone());
        }
        let options = crate::settings_migration::ExportOptions {
            tombstones: tombstones.iter().map(|s| s.to_string()).collect(),
            ..crate::settings_migration::ExportOptions::default()
        };
        crate::settings_migration::export_bundle(&incoming, None, &options)
            .unwrap()
            .text
    }

    fn control_api() -> AgentApi {
        let mut api = demo(AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        });
        bundle_ready(&mut api);
        api
    }

    #[test]
    fn settings_import_corrupt_backend_refuses_and_runs_no_host_commands() {
        // advanced has a host executor; corrupt backend state
        // must refuse the resync fail-closed (state preserved,
        // zero host commands) and the summary/audit must say
        // stored but not applied, never plain success.
        let mut api = control_api();
        let roots = api.policy_roots.clone().unwrap();
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        let state_file = roots.state_dir.join("advanced.txt");
        std::fs::write(&state_file, "env.show_system=banana\n").unwrap();
        let bundle = bundle_of(
            &[(
                "ext.advanced.env.show_system",
                foundation::ConfigValue::String("on".into()),
            )],
            &[],
        );
        let runner = crate::settings_backends::MockRunner::new();
        let snap = crate::settings::Snapshot::default();
        let (summary, batch) = api
            .apply_settings_import_with(
                &bundle,
                "prefer-incoming",
                false,
                true,
                501,
                &roots,
                &runner,
                Some(&snap),
                crate::settings_personalization::OsKind::Other,
                &mut |_| Ok(()),
            )
            .unwrap();
        assert!(batch.is_none(), "{summary}");
        assert!(summary.contains("resync failed"), "{summary}");
        assert!(
            summary.contains("stored in settings but not applied"),
            "{summary}"
        );
        assert_eq!(
            std::fs::read_to_string(&state_file).unwrap(),
            "env.show_system=banana\n"
        );
        assert!(runner.calls().is_empty(), "{:?}", runner.calls());
        // The value is stored in the document; only the
        // backend application refused.
        assert_eq!(
            api.settings_config.get("ext.advanced.env.show_system"),
            Some(&foundation::ConfigValue::String("on".into()))
        );
        let audit = api.audit().last().unwrap();
        assert_eq!(audit.action, "apply_settings_import");
        assert!(!audit.ok, "{audit:?}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn settings_import_runs_host_executor_and_system_batch() {
        // Host-executor applet module: backend state written
        // and the executor leg reported. Core/host-surface
        // key with a corrupt override: system batch reports
        // the step stored-only and runs zero commands.
        let mut api = control_api();
        let roots = api.policy_roots.clone().unwrap();
        let bundle = bundle_of(
            &[(
                "ext.advanced.env.show_system",
                foundation::ConfigValue::String("on".into()),
            )],
            &[],
        );
        let runner = crate::settings_backends::MockRunner::new();
        let snap = crate::settings::Snapshot::default();
        let (summary, _) = api
            .apply_settings_import_with(
                &bundle,
                "prefer-incoming",
                false,
                true,
                502,
                &roots,
                &runner,
                Some(&snap),
                crate::settings_personalization::OsKind::Other,
                &mut |_| Ok(()),
            )
            .unwrap();
        assert!(summary.contains("applet resync: advanced:"), "{summary}");
        assert!(summary.contains("host:"), "{summary}");
        let state = std::fs::read_to_string(roots.state_dir.join("advanced.txt")).unwrap();
        assert!(state.contains("env.show_system=true"), "{state}");

        let bundle = bundle_of(
            &[(
                "ext.gaming.gaming.game_mode.enabled",
                foundation::ConfigValue::String("banana".into()),
            )],
            &[],
        );
        let runner = crate::settings_backends::MockRunner::new();
        let (summary, batch) = api
            .apply_settings_import_with(
                &bundle,
                "prefer-incoming",
                false,
                true,
                503,
                &roots,
                &runner,
                Some(&snap),
                crate::settings_personalization::OsKind::Other,
                &mut |_| Ok(()),
            )
            .unwrap();
        assert!(summary.contains("system batch:"), "{summary}");
        assert!(summary.contains("host.gaming: stored only"), "{summary}");
        assert_eq!(batch.unwrap().steps.len(), 1);
        assert!(runner.calls().is_empty(), "{:?}", runner.calls());
        assert!(!api.audit().last().unwrap().ok);
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn settings_import_deletion_and_rollback_resync_backends() {
        // A tombstone deletion clears the backend line back to
        // its default; rollback of a set import does the same
        // for the added key instead of leaving the backend
        // serving the imported value.
        let mut api = control_api();
        let roots = api.policy_roots.clone().unwrap();
        api.settings_config.set(
            "ext.fonts.fonts.show_hidden",
            foundation::ConfigValue::String("on".into()),
        );
        let bundle = bundle_of(&[], &["ext.fonts.fonts.show_hidden"]);
        let runner = crate::settings_backends::MockRunner::new();
        let snap = crate::settings::Snapshot::default();
        let os = crate::settings_personalization::OsKind::Other;
        let (summary, _) = api
            .apply_settings_import_with(
                &bundle,
                "prefer-incoming",
                true,
                true,
                504,
                &roots,
                &runner,
                Some(&snap),
                os,
                &mut |_| Ok(()),
            )
            .unwrap();
        assert!(summary.contains("applet resync: fonts:"), "{summary}");
        assert!(api
            .settings_config
            .get("ext.fonts.fonts.show_hidden")
            .is_none());
        let state = std::fs::read_to_string(roots.state_dir.join("fonts.txt")).unwrap();
        assert!(!state.contains("fonts.show_hidden=true"), "{state}");

        let bundle = bundle_of(
            &[(
                "ext.fonts.fonts.show_hidden",
                foundation::ConfigValue::String("on".into()),
            )],
            &[],
        );
        api.apply_settings_import_with(
            &bundle,
            "prefer-incoming",
            false,
            true,
            505,
            &roots,
            &runner,
            Some(&snap),
            os,
            &mut |_| Ok(()),
        )
        .unwrap();
        let state = std::fs::read_to_string(roots.state_dir.join("fonts.txt")).unwrap();
        assert!(state.contains("fonts.show_hidden=true"), "{state}");
        let (summary, _) = api
            .rollback_settings_import_with(true, 506, &roots, &runner, Some(&snap), os, &mut |_| {
                Ok(())
            })
            .unwrap();
        assert!(summary.contains("applet resync: fonts:"), "{summary}");
        assert!(api
            .settings_config
            .get("ext.fonts.fonts.show_hidden")
            .is_none());
        let state = std::fs::read_to_string(roots.state_dir.join("fonts.txt")).unwrap();
        assert!(!state.contains("fonts.show_hidden=true"), "{state}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn settings_import_resync_disabled_reports_stored_only() {
        // In-process hosts opt out: no backend state is
        // touched and the summary says stored-only instead of
        // claiming the import applied.
        let mut api = control_api();
        api.settings_import_resync = false;
        let roots = api.policy_roots.clone().unwrap();
        let bundle = bundle_of(
            &[(
                "ext.fonts.fonts.show_hidden",
                foundation::ConfigValue::String("on".into()),
            )],
            &[],
        );
        let summary = api
            .apply_settings_import(&bundle, "prefer-incoming", false, true, 507)
            .unwrap();
        assert!(
            summary.contains("stored in the settings document only"),
            "{summary}"
        );
        assert!(!roots.state_dir.join("fonts.txt").exists());
        assert!(!api.audit().last().unwrap().ok);
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn settings_import_persist_failure_applies_nothing() {
        // Regression (persist ordering): the live host used to
        // persist AFTER the facade resynced backends/host, so a
        // persist failure left applied-but-unstored values and
        // no undo token. Persist must run first; on failure
        // nothing is stored in memory, no backend is touched,
        // and no rollback snapshot is installed.
        let mut api = control_api();
        let roots = api.policy_roots.clone().unwrap();
        let bundle = bundle_of(
            &[(
                "ext.fonts.fonts.show_hidden",
                foundation::ConfigValue::String("on".into()),
            )],
            &[],
        );
        let err = api
            .apply_settings_import_persisting(
                &bundle,
                "prefer-incoming",
                false,
                true,
                508,
                &mut |_| Err("disk full".to_string()),
            )
            .unwrap_err();
        assert!(err.contains("not persisted"), "{err}");
        assert!(err.contains("disk full"), "{err}");
        assert!(api
            .settings_config
            .get("ext.fonts.fonts.show_hidden")
            .is_none());
        assert!(api.settings_rollback.is_none());
        assert!(!roots.state_dir.join("fonts.txt").exists());
        let audit = api.audit().last().unwrap();
        assert_eq!(audit.action, "apply_settings_import");
        assert!(!audit.ok, "{audit:?}");

        // Success ordering: the persist callback sees the merged
        // document before the backend state exists; the resync
        // runs only after persist returns Ok.
        let state_file = roots.state_dir.join("fonts.txt");
        let mut backend_at_persist = Some(true);
        let mut persisted_value = None;
        api.apply_settings_import_persisting(
            &bundle,
            "prefer-incoming",
            false,
            true,
            509,
            &mut |config| {
                backend_at_persist = Some(state_file.exists());
                persisted_value = config.get("ext.fonts.fonts.show_hidden").cloned();
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(backend_at_persist, Some(false));
        assert_eq!(
            persisted_value,
            Some(foundation::ConfigValue::String("on".into()))
        );
        let state = std::fs::read_to_string(&state_file).unwrap();
        assert!(state.contains("fonts.show_hidden=true"), "{state}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn settings_rollback_persist_failure_keeps_snapshot_for_retry() {
        // Regression: rollback consumed its snapshot and
        // resynced backends before the host persisted, so a
        // persist failure stranded restored-but-unstored values
        // with no way to retry. Persist first; on failure the
        // snapshot, document and backend all stay imported.
        let mut api = control_api();
        let roots = api.policy_roots.clone().unwrap();
        let bundle = bundle_of(
            &[(
                "ext.fonts.fonts.show_hidden",
                foundation::ConfigValue::String("on".into()),
            )],
            &[],
        );
        api.apply_settings_import(&bundle, "prefer-incoming", false, true, 510)
            .unwrap();
        let state_file = roots.state_dir.join("fonts.txt");
        assert!(std::fs::read_to_string(&state_file)
            .unwrap()
            .contains("fonts.show_hidden=true"));

        let err = api
            .rollback_settings_import_persisting(true, 511, &mut |_| {
                Err("read-only filesystem".to_string())
            })
            .unwrap_err();
        assert!(err.contains("not persisted"), "{err}");
        assert_eq!(
            api.settings_config.get("ext.fonts.fonts.show_hidden"),
            Some(&foundation::ConfigValue::String("on".into()))
        );
        assert!(api.settings_rollback.is_some(), "snapshot kept for retry");
        assert!(std::fs::read_to_string(&state_file)
            .unwrap()
            .contains("fonts.show_hidden=true"));
        assert!(!api.audit().last().unwrap().ok);

        // Retry with a working persist: restored document is
        // persisted before the backend is cleared.
        let mut backend_at_persist = String::new();
        let mut persisted_has_key = Some(true);
        api.rollback_settings_import_persisting(true, 512, &mut |config| {
            backend_at_persist = std::fs::read_to_string(&state_file).unwrap_or_default();
            persisted_has_key = Some(config.get("ext.fonts.fonts.show_hidden").is_some());
            Ok(())
        })
        .unwrap();
        assert!(backend_at_persist.contains("fonts.show_hidden=true"));
        assert_eq!(persisted_has_key, Some(false));
        assert!(api
            .settings_config
            .get("ext.fonts.fonts.show_hidden")
            .is_none());
        assert!(api.settings_rollback.is_none());
        let state = std::fs::read_to_string(&state_file).unwrap();
        assert!(!state.contains("fonts.show_hidden=true"), "{state}");
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }

    #[test]
    fn plan_settings_import_names_follow_through_steps() {
        // Regression: plan output named only document actions,
        // never the applet resync/clear modules or system-batch
        // steps a confirmed apply would run (settings.plan_import
        // already names both). The dry run must name them and
        // mutate nothing.
        let mut api = control_api();
        let roots = api.policy_roots.clone().unwrap();
        api.settings_config.set(
            "ext.advanced.env.show_system",
            foundation::ConfigValue::String("on".into()),
        );
        let bundle = bundle_of(
            &[
                (
                    "ext.fonts.fonts.show_hidden",
                    foundation::ConfigValue::String("on".into()),
                ),
                (
                    "ext.gaming.gaming.game_mode.enabled",
                    foundation::ConfigValue::String("banana".into()),
                ),
            ],
            &["ext.advanced.env.show_system"],
        );
        let plan = api
            .plan_settings_import(&bundle, "prefer-incoming", true)
            .unwrap();
        let follow = api.plan_settings_import_follow_through(&plan);
        assert!(follow.resync_enabled);
        assert_eq!(follow.applet_resync_modules, vec!["fonts".to_string()]);
        assert_eq!(follow.applet_clear_modules, vec!["advanced".to_string()]);
        assert!(
            follow
                .system_batch_plan
                .iter()
                .any(|s| s.id == "host.gaming"),
            "{:?}",
            follow.system_batch_plan
        );
        // Dry run mutated nothing.
        assert!(api
            .settings_config
            .get("ext.fonts.fonts.show_hidden")
            .is_none());
        assert!(!roots.state_dir.join("fonts.txt").exists());

        // Resync disabled by host: the plan says so and names
        // no steps the apply would not run.
        api.settings_import_resync = false;
        let follow = api.plan_settings_import_follow_through(&plan);
        assert!(!follow.resync_enabled);
        assert!(follow.applet_resync_modules.is_empty());
        assert!(follow.applet_clear_modules.is_empty());
        assert!(follow.system_batch_plan.is_empty());

        // Blocked plan: apply refuses, so no follow-through is
        // named as if it would run.
        api.settings_import_resync = true;
        api.settings_config.set(
            "display.brightness_pct",
            foundation::ConfigValue::Integer(70),
        );
        let bundle = bundle_of(
            &[(
                "display.brightness_pct",
                foundation::ConfigValue::Integer(20),
            )],
            &[],
        );
        let plan = api
            .plan_settings_import(&bundle, "fail-on-conflict", false)
            .unwrap();
        assert!(plan.blocked);
        let follow = api.plan_settings_import_follow_through(&plan);
        assert!(follow.applet_resync_modules.is_empty());
        assert!(follow.system_batch_plan.is_empty());
        let _ = std::fs::remove_dir_all(roots.state_dir.parent().unwrap());
    }
    #[test]
    fn start_federation_verb_read_gated_and_private_safe() {
        let api = demo(AgentPermissions::default());
        let view = api
            .start_search_federation("terminal", 10, false, 1_797_372_330)
            .unwrap();
        assert!(view.results.iter().any(|r| r.title == "Terminal"));
        assert!(view
            .results
            .iter()
            .all(|r| r.source != "recent" && r.source != "files"));
        assert!(view.record_query);
        let private = api
            .start_search_federation("ter\u{202e}minal\u{200b}", 10, true, 1_797_372_330)
            .unwrap();
        assert_eq!(private.query, "terminal");
        assert!(private.query_stripped >= 2);
        assert!(!private.record_query && !private.record_selection);
        let forget = api.plan_start_history_forget("all", "").unwrap();
        assert!(forget.local_only && forget.requires_confirmation);
        assert_eq!(forget.steps.len(), 4);
        assert!(api.plan_start_history_forget("bogus", "").is_err());
        assert!(api.plan_start_history_forget("source", "recent").is_ok());
        let denied = demo(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(denied
            .start_search_federation("terminal", 10, false, 0)
            .is_err());
        assert!(denied.plan_start_history_forget("all", "").is_err());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        assert!(names.contains(&"start_search_federation"));
        assert!(names.contains(&"plan_start_history_forget"));
    }
    #[test]
    fn shell_surface_verbs_gate_and_apply() {
        let mut api = AgentApi::new(
            NotificationCenter::default(),
            ClipboardHistory::new(10),
            vec![DesktopApp {
                id: "files".into(),
                name: "Files".into(),
                exec: "crabbyfiles".into(),
                icon: String::new(),
                comment: String::new(),
                categories: String::new(),
                mime_types: String::new(),
                terminal: false,
            }],
            AgentPermissions {
                can_read: true,
                can_read_sensitive: false,
                can_control: true,
                can_screenshot: false,
                require_confirmation: true,
            },
        );
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "start_state",
            "start_apply",
            "tray_state",
            "tray_apply",
            "snooze_notification",
            "notification_groups",
            "taskbar_progress",
            "report_taskbar_progress",
        ] {
            assert!(names.contains(&verb), "missing {verb}");
        }
        // Unconfirmed Start write refuses at the gate.
        assert!(api
            .start_apply(
                StartAction::Pin {
                    app_id: "crabbyfiles".into(),
                    label: "Files".into(),
                },
                false,
                100,
            )
            .is_err());
        let out = api
            .start_apply(
                StartAction::Pin {
                    app_id: "crabbyfiles".into(),
                    label: "Files".into(),
                },
                true,
                100,
            )
            .unwrap();
        assert!(out.is_applied(), "{}", out.message);
        // Ghost app refuses through the shared entry point.
        let out = api
            .start_apply(
                StartAction::Pin {
                    app_id: "ghost".into(),
                    label: "Ghost".into(),
                },
                true,
                100,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        assert_eq!(api.start_state(100).unwrap().cells.len(), 1);
        let out = api
            .tray_apply(TraySurfaceAction::SetManualDnd { on: true }, true, 100)
            .unwrap();
        assert!(out.is_applied());
        assert!(api.tray_state(100, 0).unwrap().dnd_active);
        let out = api
            .report_taskbar_progress(7, "crabbyfiles", ProgressState::Normal, 0.5, None, 100)
            .unwrap();
        assert!(out.is_applied(), "{}", out.message);
        assert_eq!(api.taskbar_progress().unwrap().len(), 1);
        // Snoozing a ghost notification refuses.
        let out = api
            .snooze_notification(99, Some(SnoozePreset::OneHour), true, 100, 0)
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
    }

    #[test]
    fn quick_switcher_idle_audit_verbs_gate_and_persist() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-agent15-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        // Read-only: state reads work, writes refuse + audit.
        let mut api = demo(AgentPermissions::default());
        api.attach_surfaces(&dir, 1000);
        assert!(api
            .quick_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("visible:")));
        assert!(api
            .switcher_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("grouping:")));
        assert!(api
            .idle_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("lock_idle_secs:")));
        assert!(api
            .quick_apply(
                AgentApi::parse_quick_action("show", "game-mode", 0, 0).unwrap(),
                true,
                1000,
            )
            .is_err());
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        api.attach_surfaces(&dir, 1000);
        // Unconfirmed write refuses.
        assert!(api
            .switcher_apply(
                AgentApi::parse_switcher_action("grouping", "by-app", false, 0).unwrap(),
                false,
                1001,
            )
            .is_err());
        let out = api
            .switcher_apply(
                AgentApi::parse_switcher_action("grouping", "by-app", false, 0).unwrap(),
                true,
                1002,
            )
            .unwrap();
        assert!(out.is_applied(), "{}", out.message);
        // Idle tightening lands; weakening refuses; no unlock verb.
        api.lock.policy.idle_timeout_secs = 900;
        let out = api
            .idle_apply(IdleAction2::SetLockIdle { secs: 300 }, true, 1003)
            .unwrap();
        assert!(out.is_applied(), "{}", out.message);
        let out = api
            .idle_apply(IdleAction2::SetLockIdle { secs: 0 }, true, 1004)
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "quick_state",
            "quick_apply",
            "switcher_state",
            "switcher_apply",
            "idle_state",
            "idle_apply",
            "policy_audit_state",
            "policy_audit_apply",
        ] {
            assert!(names.contains(&verb), "missing action {verb}");
        }
        assert!(
            !names
                .iter()
                .any(|n| n.contains("unlock") || n.contains("credential")),
            "no credential/unlock verb may exist"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn family_policy_search_plans_verbs_gate_and_tighten() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-agent16-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        // Isolate from the real settings/applet stores.
        let roots = crate::settings_applet_backends::BackendRoots {
            state_dir: dir.join("applets"),
            config_home: dir.join("config"),
        };
        api.family = FamilySurface::with_roots(roots.clone());
        api.policy = PolicySurface::with_roots(roots.clone());
        api.search_prefs = SearchSurface::with_path(dir.join("settings.toml"));
        api.plans = PlansSurface::with_roots(roots);
        assert!(api
            .family_state()
            .unwrap()
            .iter()
            .any(|r| r == "children:0"));
        assert!(api
            .policy_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("policy:agent.access:")));
        assert!(api
            .search_prefs_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("pref:web.enabled:")));
        assert!(api
            .plans_preview(AgentApi::parse_plan_request("stored", "", "", 0, 0, false).unwrap())
            .unwrap()
            .iter()
            .any(|r| r.starts_with("execution:preview only")));
        // Unconfirmed write refuses.
        assert!(api
            .family_apply(
                AgentApi::parse_family_action("add_child", "Sam", "teen", 0, false).unwrap(),
                false,
                1000,
            )
            .is_err());
        let out = api
            .family_apply(
                AgentApi::parse_family_action("add_child", "Sam", "teen", 0, false).unwrap(),
                true,
                1001,
            )
            .unwrap();
        assert!(out.is_applied(), "{}", out.message);
        // Agent loosening refuses through every surface.
        let out = api
            .policy_apply(
                AgentApi::parse_policy_action("set", "user", "agent.access", "enabled").unwrap(),
                true,
                1002,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let out = api
            .search_prefs_apply(
                AgentApi::parse_search_action("set_bool", "web.enabled", true, 0).unwrap(),
                true,
                1003,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "family_state",
            "family_apply",
            "policy_state",
            "policy_apply",
            "search_prefs_state",
            "search_prefs_apply",
            "plans_preview",
        ] {
            assert!(names.contains(&verb), "missing action {verb}");
        }
        assert!(
            !names
                .iter()
                .any(|n| n.contains("unlock") || n.contains("credential")),
            "no credential/unlock verb may exist"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sound_power_focus_devices_verbs_gate_and_tighten() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-agent17-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        let roots = crate::settings_applet_backends::BackendRoots {
            state_dir: dir.join("applets"),
            config_home: dir.join("config"),
        };
        api.sound = SoundSurface::with_roots(roots.clone());
        api.power = PowerSurface::with_roots(roots.clone());
        api.focus = FocusSurface::with_roots(roots.clone());
        api.devices = DevicesSurface::with_roots(roots);
        assert!(api
            .sound_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("master_volume:")));
        assert!(api
            .power_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("battery:")));
        assert!(api
            .focus_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("global_enabled:")));
        assert!(api
            .devices_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("bluetooth_enabled:")));
        // Unconfirmed write refuses.
        assert!(api
            .sound_apply(
                AgentApi::parse_sound_action("muted", "", "", 0, true).unwrap(),
                false,
                1000,
            )
            .is_err());
        // Tightening applies; loosening refuses per surface.
        let out = api
            .sound_apply(
                AgentApi::parse_sound_action("mic_access", "", "deny-all", 0, false).unwrap(),
                true,
                1001,
            )
            .unwrap();
        assert!(out.is_applied(), "{}", out.message);
        let out = api
            .sound_apply(
                AgentApi::parse_sound_action("mic_app", "mail", "", 0, true).unwrap(),
                true,
                1002,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let out = api
            .power_apply(
                AgentApi::parse_power_action("dynamic_lock", "", "", 0, false).unwrap(),
                true,
                1003,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let out = api
            .focus_apply(
                AgentApi::parse_focus_action("app_breakthrough", "mail", "", 0, true, 1004)
                    .unwrap(),
                true,
                1004,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let out = api
            .devices_apply(
                AgentApi::parse_devices_action("discoverable", "", "", 0, true).unwrap(),
                true,
                1005,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "sound_state",
            "sound_apply",
            "power_state",
            "power_apply",
            "focus_state",
            "focus_apply",
            "devices_state",
            "devices_apply",
        ] {
            assert!(names.contains(&verb), "missing action {verb}");
        }
        assert!(
            !names.iter().any(|n| n.contains("unlock")
                || n.contains("credential")
                || n.contains("pairing_secret")),
            "no credential/unlock/pairing-secret verb may exist"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn update_apps_display_accounts_verbs_gate_and_tighten() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-agent18-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo(perms);
        let roots = crate::settings_applet_backends::BackendRoots {
            state_dir: dir.join("applets"),
            config_home: dir.join("config"),
        };
        api.update = UpdateSurface::with_roots(roots.clone());
        api.apps_surface = AppsSurface::with_roots(roots.clone());
        api.display = DisplaySurface::with_roots(roots.clone());
        api.accounts = AccountsSurface::with_roots(roots);
        assert!(api
            .update_state(1000)
            .unwrap()
            .iter()
            .any(|r| r.starts_with("channel:")));
        assert!(api
            .apps_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("installed_apps:")));
        assert!(api
            .display_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("arrangement:")));
        assert!(api
            .accounts_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("require_signin:")));
        // Unconfirmed write refuses.
        assert!(api
            .update_apply(
                AgentApi::parse_update_action("pause", "", "", 7, false, 1000).unwrap(),
                false,
                1000,
            )
            .is_err());
        // Tightening applies; loosening refuses per surface.
        let out = api
            .update_apply(
                AgentApi::parse_update_action("pause", "", "", 7, false, 1000).unwrap(),
                true,
                1001,
            )
            .unwrap();
        assert!(out.is_applied(), "{}", out.message);
        let out = api
            .update_apply(
                AgentApi::parse_update_action("resume", "", "", 0, false, 1002).unwrap(),
                true,
                1002,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let out = api
            .apps_apply(
                AgentApi::parse_apps_action("set_slot", "browser", "org.example.browser", 0, false)
                    .unwrap(),
                true,
                1003,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let out = api
            .display_apply(
                AgentApi::parse_display_action("sleep", "", "", 0, false).unwrap(),
                true,
                1004,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let out = api
            .accounts_apply(
                AgentApi::parse_accounts_action("require_signin", "", "never", 0, false).unwrap(),
                true,
                1005,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        // No credential grammar exists.
        assert!(AgentApi::parse_accounts_action("set_password", "", "x", 0, false).is_err());
        assert!(AgentApi::parse_gaming_action("record_start", "", "", 0, false).is_err());
        assert!(AgentApi::parse_gaming_action("launch_game", "x", "", 0, false).is_err());
        assert!(AgentApi::parse_input_action("remote_secret", "", "x", 0, false).is_err());
        assert!(AgentApi::parse_multitasking_action("switch_desktop", "", "", 0, false).is_err());
        assert!(AgentApi::parse_accessibility_action("unlock", "", "", 0, false).is_err());
        assert!(AgentApi::parse_update_action("reset_execute", "", "", 0, false, 1006).is_err());
        // Shell-next21 grouped surfaces: no credential/unlock/
        // remote-secret/PIN/install/dial/delete/run grammar.
        for op in [
            "unlock",
            "set_password",
            "remote_secret",
            "set_pin",
            "install_font",
            "dial",
            "delete_cleanup",
            "run_task",
        ] {
            assert!(
                AgentApi::parse_group21_action("remote", op, "", "").is_err(),
                "{op}"
            );
        }
        assert!(api
            .fonts_text_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("ui_font:")));
        assert!(api
            .colour_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("colour_intent:")));
        assert!(api
            .speech_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("recordings_retained:false")));
        assert!(api
            .remote_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("remote_desktop:")));
        assert!(api
            .storage_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("storage_sense:")));
        assert!(api
            .advanced_state()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("developer_mode:")));
        // Unconfirmed grouped write refuses; confirmed agent
        // loosening (enable remote) refuses tighten-only.
        assert!(api
            .remote_apply(
                AgentApi::parse_group21_action(
                    "remote",
                    "set",
                    "remote:remote.desktop.enabled",
                    "true"
                )
                .unwrap(),
                false,
                2000,
            )
            .is_err());
        let out = api
            .remote_apply(
                AgentApi::parse_group21_action(
                    "remote",
                    "set",
                    "remote:remote.desktop.enabled",
                    "true",
                )
                .unwrap(),
                true,
                2001,
            )
            .unwrap();
        assert_eq!(out.status, crate::shell_surfaces::SurfaceStatus::Refused);
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        for verb in [
            "update_state",
            "update_apply",
            "apps_state",
            "apps_apply",
            "display_state",
            "display_apply",
            "accounts_state",
            "accounts_apply",
            "personalization_state",
            "personalization_apply",
            "network_state",
            "network_apply",
            "time_language_state",
            "time_language_apply",
            "privacy_state",
            "privacy_apply",
            "gaming_state",
            "gaming_apply",
            "accessibility_state",
            "accessibility_apply",
            "multitasking_state",
            "multitasking_apply",
            "input_state",
            "input_apply",
            "fonts_text_state",
            "fonts_text_apply",
            "colour_state",
            "colour_apply",
            "speech_state",
            "speech_apply",
            "remote_state",
            "remote_apply",
            "storage_state",
            "storage_apply",
            "advanced_state",
            "advanced_apply",
            "widgets_state",
            "widgets_apply",
            "clipboard_state",
            "clipboard_apply",
            "emoji_state",
            "emoji_apply",
            "snip_state",
            "snip_apply",
            "taskview_state",
            "taskview_apply",
            "quickedit_state",
            "quickedit_apply",
            "share_state",
            "share_apply",
            "greeter_state",
            "greeter_apply",
            "printqueue_state",
            "printqueue_apply",
            "flyout_state",
            "flyout_apply",
            "desktopmenu_state",
            "desktopmenu_apply",
            "oobe_state",
            "oobe_apply",
            "startrecs_state",
            "startrecs_apply",
            "trayoverflow_state",
            "trayoverflow_apply",
            "notifgroups_state",
            "notifgroups_apply",
            "searchproviders_state",
            "searchproviders_apply",
            "sessionpower_state",
            "sessionpower_apply",
            "windowrules_state",
            "windowrules_apply",
            "inputmethod_state",
            "inputmethod_apply",
            "layoutbackup_state",
            "layoutbackup_apply",
            "kiosk_state",
            "kiosk_apply",
            "shelldiag_state",
            "shelldiag_apply",
            "a11yshortcuts_state",
            "a11yshortcuts_apply",
            "extensions_state",
            "extensions_apply",
            "hostlegs_state",
            "hostlegs_apply",
            "staterepair_state",
            "staterepair_apply",
            "consistency_state",
            "consistency_apply",
            "perfbudget_state",
            "perfbudget_apply",
            "guestsession_state",
            "guestsession_apply",
            "hostexec_state",
            "hostexec_assess",
            "hostlegs2_state",
            "hostlegs2_assess",
            "hostlegs3_state",
            "hostlegs3_assess",
            "hostlegs4_state",
            "hostlegs4_assess",
            "hostlegs5_state",
            "hostlegs5_assess",
            "hostlegs6_state",
            "hostlegs6_assess",
            "hostlegs7_state",
            "hostlegs7_assess",
            "hostlegs8_state",
            "hostlegs8_assess",
            "hostlegs9_state",
            "hostlegs9_assess",
            "hostlegs10_state",
            "hostlegs10_assess",
        ] {
            assert!(names.contains(&verb), "missing action {verb}");
        }
        assert!(
            !names.iter().any(|n| n.contains("unlock")
                || n.contains("credential")
                || n.contains("password")
                || n.contains("print_execute")
                || n.contains("cancel_execute")
                || n.contains("power_execute")
                || n.contains("reset_execute")
                || n.contains("probe_execute")
                || n.contains("repair_execute")
                || n.contains("layout_apply_execute")
                || n.contains("guest_wipe_execute")
                || n.contains("extension_execute")),
            "no credential/unlock/print/cancel/power/reset-execute verb may exist"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_audit_reads_gated_by_can_read() {
        let perms = AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(
            NotificationCenter::default(),
            ClipboardHistory::new(4),
            Vec::new(),
            perms,
        );
        let _ = api.dismiss_notification(1, true, 0);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        assert_eq!(api.audit_dropped(), 0);
    }
    #[test]
    fn proof23_policy_value_typo_is_not_enabled() {
        assert!(
            AgentApi::parse_policy_action("set", "user", "agent.access", "disabeld").is_err(),
            "typo manufactured an enabled policy"
        );
        assert!(
            AgentApi::parse_policy_action("set", "user", "agent.access", "enabled:nightly").is_ok()
        );
        assert!(AgentApi::parse_policy_action("set", "user", "agent.access", "disabled").is_ok());
    }
}
