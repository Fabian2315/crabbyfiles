//! Privacy & Security settings model for Crabby Shell.
//!
//! Pure `std`, no dependencies, and deliberately not wired into
//! `lib.rs` yet: this is the self-contained model the shell renders
//! once the parent integration adds `pub mod
//! settings_privacy_security;`. It compiles and tests standalone
//! with `rustc --test`.
//!
//! Defaults are the privacy promise, not a suggestion:
//! - every global app-permission switch (camera, microphone,
//!   location, files) starts **off**, and a per-app grant is
//!   ineffective while its global switch is off;
//! - telemetry is off and locked off (Crabby collects none, matching
//!   `settings.rs`); a hand-edited config asking for it is coerced
//!   back off with a validation issue, never honoured;
//! - diagnostics are local-only, off by default, redacted, and
//!   sharing one always needs per-report consent;
//! - activity history is off by default, local, capped, and pruned
//!   by retention;
//! - default policy for new apps is ask (or deny) per kind and
//!   can never be allow; temporary grants and queued prompts
//!   are runtime-only and never persisted; the recent-access
//!   log records app/kind/outcome/time only (no paths, no
//!   coordinates, no content), is capped, pruned by retention,
//!   and can be disabled and cleared;
//! - agent (AI/automation) capabilities are **deny by default**,
//!   high-risk capabilities can never hold a standing allow, every
//!   authorization decision lands in an audit log, and reversible
//!   agent actions carry an undo entry.
//!
//! Honesty rules, as in `settings.rs`: firewall / antivirus /
//! encryption fields are *status supplied by a probe*, not values
//! this model detects or changes. Their rows are links to the
//! owning settings surface (internal `@settings/...` routes the
//! shell resolves), never external URLs and never a fake toggle
//! that pretends to flip a system service.

use std::fmt;

// ---------- shared validation vocabulary ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    pub severity: Severity,
    /// Stable machine-readable code, e.g. `"telemetry-locked"`.
    pub code: &'static str,
    pub message: String,
}

impl Issue {
    fn new(severity: Severity, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity,
            code,
            message: message.into(),
        }
    }
    fn warn(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Severity::Warning, code, message)
    }
    fn error(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Severity::Error, code, message)
    }
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:?}] {}: {}", self.severity, self.code, self.message)
    }
}

// ---------- app permissions ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PermissionKind {
    Camera,
    Microphone,
    Location,
    Files,
}

impl PermissionKind {
    pub const ALL: [PermissionKind; 4] = [
        PermissionKind::Camera,
        PermissionKind::Microphone,
        PermissionKind::Location,
        PermissionKind::Files,
    ];
    pub fn label(self) -> &'static str {
        match self {
            PermissionKind::Camera => "Camera",
            PermissionKind::Microphone => "Microphone",
            PermissionKind::Location => "Location",
            PermissionKind::Files => "Files",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            PermissionKind::Camera => "camera",
            PermissionKind::Microphone => "microphone",
            PermissionKind::Location => "location",
            PermissionKind::Files => "files",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|k| k.key() == key.trim().to_ascii_lowercase())
    }
}

/// Per-app decision. `Ask` is the implicit state for an app with no
/// grant row; it never grants access by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Deny,
    Ask,
    Allow,
}

impl Decision {
    pub fn key(self) -> &'static str {
        match self {
            Decision::Deny => "deny",
            Decision::Ask => "ask",
            Decision::Allow => "allow",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim().to_ascii_lowercase().as_str() {
            "deny" | "denied" | "off" => Some(Decision::Deny),
            "ask" | "prompt" => Some(Decision::Ask),
            "allow" | "allowed" | "on" => Some(Decision::Allow),
            _ => None,
        }
    }
}

/// How much of the filesystem a Files grant covers. Only meaningful
/// for `PermissionKind::Files`; validation strips it elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileScope {
    Documents,
    Downloads,
    Pictures,
    Home,
    /// Everything the user can read. Allowed, but always warned on.
    FullDisk,
}

impl FileScope {
    pub fn label(self) -> &'static str {
        match self {
            FileScope::Documents => "Documents only",
            FileScope::Downloads => "Downloads only",
            FileScope::Pictures => "Pictures only",
            FileScope::Home => "Home folder",
            FileScope::FullDisk => "Full disk",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            FileScope::Documents => "documents",
            FileScope::Downloads => "downloads",
            FileScope::Pictures => "pictures",
            FileScope::Home => "home",
            FileScope::FullDisk => "full_disk",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim().to_ascii_lowercase().as_str() {
            "documents" => Some(FileScope::Documents),
            "downloads" => Some(FileScope::Downloads),
            "pictures" => Some(FileScope::Pictures),
            "home" => Some(FileScope::Home),
            "full_disk" | "fulldisk" | "full" => Some(FileScope::FullDisk),
            _ => None,
        }
    }
    /// Does this scope cover a path under `area`? `area` is one of
    /// the scope keys; `Home` covers the home sub-areas, `FullDisk`
    /// covers everything. Unknown areas are covered only by
    /// `FullDisk`.
    pub fn covers(self, area: &str) -> bool {
        let area = area.trim().to_ascii_lowercase();
        match self {
            FileScope::FullDisk => true,
            FileScope::Home => matches!(
                area.as_str(),
                "home" | "documents" | "downloads" | "pictures"
            ),
            s => s.key() == area,
        }
    }
}

/// App ids are desktop-entry style (`org.example.App`) or plain
/// slugs (`firefox`). No paths, no whitespace, no `..`, so an id
/// can never double as a filesystem path or config injection.
pub fn valid_app_id(id: &str) -> bool {
    let id = id.trim();
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && !id.ends_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppGrant {
    pub app_id: String,
    pub kind: PermissionKind,
    pub decision: Decision,
    /// Required for an allowed Files grant; `None` otherwise.
    pub scope: Option<FileScope>,
}

/// Result of an effective-access check, with the reason so the UI
/// can explain *why* instead of showing a bare denial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Allowed,
    /// Global switch for this kind is off; grants are inert.
    DeniedGlobalOff,
    /// The user explicitly denied this app.
    DeniedByUser,
    /// No standing grant: prompt the user, do not proceed yet.
    AskFirst,
    /// Files grant exists but does not cover the requested area.
    DeniedOutsideScope,
    /// No grant, and the default policy for this kind is deny.
    DeniedByDefault,
}

impl Access {
    pub fn is_allowed(self) -> bool {
        self == Access::Allowed
    }
    pub fn explain(self, kind: PermissionKind) -> String {
        match self {
            Access::Allowed => format!("{} access allowed", kind.label()),
            Access::DeniedGlobalOff => {
                format!("{} access is off for all apps", kind.label())
            }
            Access::DeniedByUser => format!("{} access denied for this app", kind.label()),
            Access::AskFirst => format!("Ask before allowing {} access", kind.label()),
            Access::DeniedOutsideScope => {
                "This app's file access does not cover that folder".into()
            }
            Access::DeniedByDefault => {
                format!("New apps are denied {} access by default", kind.label())
            }
        }
    }
}

// ---------- default policies, temporary grants, prompts, access log ----------

/// What happens for an app with no standing grant and no live
/// temporary grant. Deliberately has no `Allow` variant: a
/// default-allow policy would silently grant every future app
/// sensor/file access, so it is unrepresentable here and a
/// config asking for it is reported and ignored (see
/// `parse_config`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultPolicy {
    /// Prompt the user the first time each app asks.
    Ask,
    /// Refuse without prompting until the user grants the app
    /// explicitly in Settings.
    Deny,
}

impl DefaultPolicy {
    pub fn label(self) -> &'static str {
        match self {
            DefaultPolicy::Ask => "Ask each new app",
            DefaultPolicy::Deny => "Deny new apps",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            DefaultPolicy::Ask => "ask",
            DefaultPolicy::Deny => "deny",
        }
    }
    /// Strict: only `ask`/`deny` (plus `prompt` as an alias for
    /// ask). `allow` returns `None` on purpose.
    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim().to_ascii_lowercase().as_str() {
            "ask" | "prompt" => Some(DefaultPolicy::Ask),
            "deny" | "denied" => Some(DefaultPolicy::Deny),
            _ => None,
        }
    }
}

impl Default for DefaultPolicy {
    fn default() -> Self {
        DefaultPolicy::Ask
    }
}

/// A short-lived grant: "allow once" from a prompt, or "allow
/// for N minutes" from Settings. Temporary grants are runtime
/// state only and are never written to config text, so a
/// restart can never resurrect one the user forgot about.
/// They are still inert while the global switch is off, and a
/// standing `Deny` always beats them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TempGrant {
    pub app_id: String,
    pub kind: PermissionKind,
    pub scope: Option<FileScope>,
    /// Unix seconds; `None` means bounded only by `uses_left`.
    pub expires_unix: Option<i64>,
    /// Remaining uses; `None` means bounded only by expiry.
    /// At least one of the two bounds must be present.
    pub uses_left: Option<u32>,
    pub granted_unix: i64,
}

impl TempGrant {
    pub fn is_live(&self, now_unix: i64) -> bool {
        self.expires_unix.is_none_or(|e| now_unix < e) && self.uses_left.is_none_or(|u| u > 0)
    }
    /// Seconds until expiry at `now_unix`, if time-bounded.
    pub fn seconds_left(&self, now_unix: i64) -> Option<i64> {
        self.expires_unix.map(|e| (e - now_unix).max(0))
    }
}

/// The four answers a permission prompt offers. `*Once` answers
/// store nothing standing; `*Always` answers write a standing
/// grant the user can later revoke in Settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptChoice {
    AllowOnce,
    AllowAlways,
    DenyOnce,
    DenyAlways,
}

impl PromptChoice {
    pub fn key(self) -> &'static str {
        match self {
            PromptChoice::AllowOnce => "allow_once",
            PromptChoice::AllowAlways => "allow_always",
            PromptChoice::DenyOnce => "deny_once",
            PromptChoice::DenyAlways => "deny_always",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim().to_ascii_lowercase().as_str() {
            "allow_once" | "once" => Some(PromptChoice::AllowOnce),
            "allow_always" | "always" => Some(PromptChoice::AllowAlways),
            "deny_once" => Some(PromptChoice::DenyOnce),
            "deny_always" | "never" => Some(PromptChoice::DenyAlways),
            _ => None,
        }
    }
    pub fn allows(self) -> bool {
        matches!(self, PromptChoice::AllowOnce | PromptChoice::AllowAlways)
    }
}

/// One queued permission prompt. The shell renders it; the
/// model only queues, deduplicates and resolves it. Prompts
/// expire so a stale dialog can never be answered hours later
/// for a request the app has long abandoned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionPrompt {
    pub id: u64,
    pub app_id: String,
    pub kind: PermissionKind,
    /// Files area key the app asked for, if any. Never a path.
    pub area: Option<String>,
    pub requested_unix: i64,
    pub expires_unix: i64,
}

impl PermissionPrompt {
    pub fn question(&self) -> String {
        match self.kind {
            PermissionKind::Files => match &self.area {
                Some(area) => format!("Allow {} to access your {} folder?", self.app_id, area),
                None => format!("Allow {} to access your files?", self.app_id),
            },
            kind => format!(
                "Allow {} to use your {}?",
                self.app_id,
                kind.label().to_ascii_lowercase()
            ),
        }
    }
}

/// How long a queued prompt stays answerable.
pub const PROMPT_TTL_SECS: i64 = 120;
/// Cap on queued prompts; a misbehaving app cannot flood the
/// shell with dialogs (further requests are denied, logged).
pub const MAX_PENDING_PROMPTS: usize = 16;
/// Cap on temporary grants held at once.
pub const MAX_TEMP_GRANTS: usize = 256;
/// Cap on recent-access entries kept in memory.
pub const MAX_ACCESS_ENTRIES: usize = 1000;
/// Longest temporary grant the model will create (24 h).
pub const MAX_TEMP_GRANT_SECS: i64 = 86_400;

/// Outcome recorded for one access attempt. `Prompted` means
/// the user had not answered yet when the attempt was logged;
/// the resolution logs its own entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessOutcome {
    Allowed,
    AllowedTemporary,
    Denied,
    Prompted,
}

impl AccessOutcome {
    pub fn key(self) -> &'static str {
        match self {
            AccessOutcome::Allowed => "allowed",
            AccessOutcome::AllowedTemporary => "allowed_temporary",
            AccessOutcome::Denied => "denied",
            AccessOutcome::Prompted => "prompted",
        }
    }
    pub fn is_allowed(self) -> bool {
        matches!(
            self,
            AccessOutcome::Allowed | AccessOutcome::AllowedTemporary
        )
    }
}

/// One recent-access entry: which app touched (or tried to
/// touch) which permission, when, and what happened. Holds no
/// paths, coordinates, or content — `area` is a scope key such
/// as `"documents"`, never a filesystem path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessEntry {
    pub at_unix: i64,
    pub app_id: String,
    pub kind: PermissionKind,
    pub outcome: AccessOutcome,
    pub area: Option<String>,
}

impl AccessEntry {
    pub fn describe(&self) -> String {
        let what = match self.outcome {
            AccessOutcome::Allowed => "was allowed",
            AccessOutcome::AllowedTemporary => "was allowed once",
            AccessOutcome::Denied => "was denied",
            AccessOutcome::Prompted => "asked for",
        };
        match &self.area {
            Some(area) => format!(
                "{} {} {} access ({})",
                self.app_id,
                what,
                self.kind.label().to_ascii_lowercase(),
                area
            ),
            None => format!(
                "{} {} {} access",
                self.app_id,
                what,
                self.kind.label().to_ascii_lowercase()
            ),
        }
    }
}

/// Result of `request_access`: proceed, refuse, or show the
/// queued prompt and wait for `resolve_prompt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessRequest {
    Allowed,
    Denied(Access),
    Prompt(PermissionPrompt),
}

/// Per-(app, kind) usage roll-up for the "recently used by"
/// lists and the agent facade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageSummary {
    pub app_id: String,
    pub kind: PermissionKind,
    pub allowed: usize,
    pub denied: usize,
    pub prompted: usize,
    pub last_unix: i64,
}

/// Per-kind overview card data for the permissions page header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KindOverview {
    pub kind: PermissionKind,
    pub global_on: bool,
    pub default_policy: DefaultPolicy,
    pub allowed_apps: usize,
    pub denied_apps: usize,
    pub ask_apps: usize,
    pub temp_grants: usize,
    pub pending_prompts: usize,
    pub last_access_unix: Option<i64>,
}

/// One cell of the app x permission matrix the page renders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatrixCell {
    pub kind: PermissionKind,
    /// Standing decision (`Ask` when no grant row exists).
    pub decision: Decision,
    pub scope: Option<FileScope>,
    pub has_temp_grant: bool,
    pub last_access_unix: Option<i64>,
}

/// Settings navigation entry for the privacy surface: stable
/// id, internal route, and the search keywords that should
/// find it. Keywords are plain words; matching is substring
/// over the joined keyword text (see `matches_privacy_query`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivacyNavEntry {
    pub id: &'static str,
    pub label: &'static str,
    pub route: &'static str,
    pub keywords: &'static str,
}

pub const PRIVACY_NAV: [PrivacyNavEntry; 6] = [
    PrivacyNavEntry {
        id: "privacy.permissions",
        label: "App permissions",
        route: "@settings/privacy-security/permissions",
        keywords: "permissions camera microphone mic location files folders grant revoke allow deny ask default policy",
    },
    PrivacyNavEntry {
        id: "privacy.recent-access",
        label: "Recent permission access",
        route: "@settings/privacy-security/recent-access",
        keywords: "recent access usage history who used camera microphone location log",
    },
    PrivacyNavEntry {
        id: "privacy.agent-access",
        label: "Agent permissions",
        route: "@settings/privacy-security/agent",
        keywords: "agent ai automation capabilities audit undo allow once",
    },
    PrivacyNavEntry {
        id: "privacy.activity",
        label: "Activity history",
        route: "@settings/privacy-security/activity",
        keywords: "activity history timeline record clear retention",
    },
    PrivacyNavEntry {
        id: "privacy.diagnostics",
        label: "Diagnostics & telemetry",
        route: "@settings/privacy-security/diagnostics",
        keywords: "telemetry diagnostics crash reports data collection feedback",
    },
    PrivacyNavEntry {
        id: "privacy.security-status",
        label: "Security status",
        route: "@settings/privacy-security/status",
        keywords: "firewall antivirus encryption disk lock screen protection scan",
    },
];

/// Every keyword that should surface the privacy page in
/// settings search, deduplicated, in nav order.
pub fn privacy_search_keywords() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for entry in PRIVACY_NAV {
        for word in entry.keywords.split_whitespace() {
            if !out.contains(&word) {
                out.push(word);
            }
        }
    }
    out
}

/// Nav entries matching a settings-search query. Empty query
/// matches everything; otherwise every whitespace-separated
/// term must appear in the label or keywords.
pub fn matches_privacy_query(query: &str) -> Vec<&'static PrivacyNavEntry> {
    let terms: Vec<String> = query
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    PRIVACY_NAV
        .iter()
        .filter(|e| {
            let hay = format!("{} {}", e.label, e.keywords).to_ascii_lowercase();
            terms.iter().all(|t| hay.contains(t.as_str()))
        })
        .collect()
}

// ---------- telemetry, diagnostics, activity history ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostics {
    /// Local crash/diagnostic reports. Off by default.
    pub local_reports: bool,
    /// Locked `true`: sharing a report always needs consent for
    /// that specific report; there is no standing upload consent.
    pub share_requires_consent: bool,
    /// Locked `true`: paths and user names are redacted from any
    /// report before it is shown or shared.
    pub redact_paths: bool,
    /// Local retention, clamped to 1..=90 days.
    pub retention_days: u16,
}

impl Default for Diagnostics {
    fn default() -> Self {
        Self {
            local_reports: false,
            share_requires_consent: true,
            redact_paths: true,
            retention_days: 30,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityHistory {
    /// Off by default. When off, `record_activity` stores nothing.
    pub enabled: bool,
    /// Clamped to 1..=365 days.
    pub retention_days: u16,
    /// Clamped to 10..=5000 entries; oldest dropped first.
    pub max_entries: usize,
}

impl Default for ActivityHistory {
    fn default() -> Self {
        Self {
            enabled: false,
            retention_days: 30,
            max_entries: 500,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityEntry {
    pub at_unix: i64,
    pub category: String,
    /// Already redacted/truncated by `record_activity`.
    pub summary: String,
}

// ---------- encryption & protection status (probe-supplied) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionState {
    Unknown,
    Encrypted,
    NotEncrypted,
    PartiallyEncrypted,
}

impl EncryptionState {
    pub fn label(self) -> &'static str {
        match self {
            EncryptionState::Unknown => "Unknown",
            EncryptionState::Encrypted => "Encrypted",
            EncryptionState::NotEncrypted => "Not encrypted",
            EncryptionState::PartiallyEncrypted => "Partially encrypted",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionStatus {
    pub disk: EncryptionState,
    pub home_folder: EncryptionState,
    /// e.g. "LUKS2", "FileVault", "BitLocker"; empty if unknown.
    /// Display only; this model never claims an algorithm it was
    /// not told about.
    pub algorithm: String,
    /// Whether the user confirmed a recovery key is backed up
    /// somewhere other than this device.
    pub recovery_key_backed_up: bool,
}

impl Default for EncryptionStatus {
    fn default() -> Self {
        Self {
            disk: EncryptionState::Unknown,
            home_folder: EncryptionState::Unknown,
            algorithm: String::new(),
            recovery_key_backed_up: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    Unknown,
    On,
    Off,
    NotInstalled,
}

impl ServiceState {
    pub fn label(self) -> &'static str {
        match self {
            ServiceState::Unknown => "Unknown",
            ServiceState::On => "On",
            ServiceState::Off => "Off",
            ServiceState::NotInstalled => "Not installed",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim().to_ascii_lowercase().as_str() {
            "unknown" => Some(ServiceState::Unknown),
            "on" | "active" | "running" => Some(ServiceState::On),
            "off" | "inactive" | "stopped" => Some(ServiceState::Off),
            "not_installed" | "missing" | "none" => Some(ServiceState::NotInstalled),
            _ => None,
        }
    }
}

/// Firewall / antivirus status as reported by a system probe.
/// Timestamps are unix seconds; `None` means "probe did not say",
/// which health evaluation treats as unknown, never as fresh.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectionStatus {
    pub firewall: ServiceState,
    pub antivirus: ServiceState,
    pub antivirus_name: String,
    pub last_scan_unix: Option<i64>,
    pub definitions_updated_unix: Option<i64>,
}

impl Default for ServiceState {
    fn default() -> Self {
        ServiceState::Unknown
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Good,
    Warning,
    Critical,
    Unknown,
}

impl Health {
    pub fn label(self) -> &'static str {
        match self {
            Health::Good => "Protected",
            Health::Warning => "Needs attention",
            Health::Critical => "At risk",
            Health::Unknown => "Status unknown",
        }
    }
}

/// A link row target. Internal shell routes only; opening the
/// owning surface is the shell's job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityLink {
    pub id: &'static str,
    pub label: &'static str,
    pub desc: String,
    /// Internal route, e.g. `@settings/privacy-security/firewall`.
    pub target: &'static str,
    pub status: String,
}

// ---------- agent permissions, audit, undo ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AgentCapability {
    ReadFiles,
    WriteFiles,
    DeleteFiles,
    RunCommands,
    NetworkAccess,
    SendMessages,
    SpendMoney,
    ChangeSettings,
    UseCamera,
    UseMicrophone,
    UseLocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    Low,
    Medium,
    High,
    Critical,
}

impl AgentCapability {
    pub const ALL: [AgentCapability; 11] = [
        AgentCapability::ReadFiles,
        AgentCapability::WriteFiles,
        AgentCapability::DeleteFiles,
        AgentCapability::RunCommands,
        AgentCapability::NetworkAccess,
        AgentCapability::SendMessages,
        AgentCapability::SpendMoney,
        AgentCapability::ChangeSettings,
        AgentCapability::UseCamera,
        AgentCapability::UseMicrophone,
        AgentCapability::UseLocation,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AgentCapability::ReadFiles => "Read files",
            AgentCapability::WriteFiles => "Write files",
            AgentCapability::DeleteFiles => "Delete files",
            AgentCapability::RunCommands => "Run commands",
            AgentCapability::NetworkAccess => "Network access",
            AgentCapability::SendMessages => "Send messages",
            AgentCapability::SpendMoney => "Spend money",
            AgentCapability::ChangeSettings => "Change settings",
            AgentCapability::UseCamera => "Use camera",
            AgentCapability::UseMicrophone => "Use microphone",
            AgentCapability::UseLocation => "Use location",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            AgentCapability::ReadFiles => "read_files",
            AgentCapability::WriteFiles => "write_files",
            AgentCapability::DeleteFiles => "delete_files",
            AgentCapability::RunCommands => "run_commands",
            AgentCapability::NetworkAccess => "network",
            AgentCapability::SendMessages => "send_messages",
            AgentCapability::SpendMoney => "spend_money",
            AgentCapability::ChangeSettings => "change_settings",
            AgentCapability::UseCamera => "camera",
            AgentCapability::UseMicrophone => "microphone",
            AgentCapability::UseLocation => "location",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.key() == key.trim().to_ascii_lowercase())
    }
    pub fn risk(self) -> Risk {
        match self {
            AgentCapability::ReadFiles | AgentCapability::UseLocation => Risk::Medium,
            AgentCapability::WriteFiles
            | AgentCapability::NetworkAccess
            | AgentCapability::ChangeSettings
            | AgentCapability::UseCamera
            | AgentCapability::UseMicrophone => Risk::High,
            AgentCapability::DeleteFiles
            | AgentCapability::RunCommands
            | AgentCapability::SendMessages
            | AgentCapability::SpendMoney => Risk::Critical,
        }
    }
    /// Critical capabilities may be allowed once, with explicit
    /// confirmation, but never as a standing grant.
    pub fn standing_allow_forbidden(self) -> bool {
        self.risk() == Risk::Critical
    }
    /// The app-permission kind that must also be globally on for
    /// sensor capabilities, so an agent grant can never bypass the
    /// user's camera/mic/location master switch.
    pub fn gated_by(self) -> Option<PermissionKind> {
        match self {
            AgentCapability::UseCamera => Some(PermissionKind::Camera),
            AgentCapability::UseMicrophone => Some(PermissionKind::Microphone),
            AgentCapability::UseLocation => Some(PermissionKind::Location),
            AgentCapability::ReadFiles
            | AgentCapability::WriteFiles
            | AgentCapability::DeleteFiles => Some(PermissionKind::Files),
            _ => None,
        }
    }
}

/// Standing agent decision. Default for every capability is
/// `Deny`; absence of a grant row means `Deny`, not `Ask`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentDecision {
    Deny,
    Ask,
    /// Standing allow. Forbidden for critical capabilities.
    Allow,
    /// One authorization, then back to `Deny`. Consumed by
    /// `authorize_agent`.
    AllowOnce,
}

impl AgentDecision {
    pub fn key(self) -> &'static str {
        match self {
            AgentDecision::Deny => "deny",
            AgentDecision::Ask => "ask",
            AgentDecision::Allow => "allow",
            AgentDecision::AllowOnce => "allow_once",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        match key.trim().to_ascii_lowercase().as_str() {
            "deny" | "denied" | "off" => Some(AgentDecision::Deny),
            "ask" | "prompt" => Some(AgentDecision::Ask),
            "allow" | "allowed" | "on" => Some(AgentDecision::Allow),
            "allow_once" | "once" => Some(AgentDecision::AllowOnce),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentGrant {
    pub capability: AgentCapability,
    pub decision: AgentDecision,
    /// Optional expiry (unix seconds). An expired grant is `Deny`.
    pub expires_unix: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    Allowed,
    Denied,
    /// Needs the user's confirmation before anything happens.
    PendingConfirmation,
    Completed,
    Failed,
    Undone,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// Monotonic sequence number, never reused even after the log
    /// is capped.
    pub seq: u64,
    pub at_unix: i64,
    pub agent: String,
    pub capability: AgentCapability,
    /// Redacted, truncated description of the target/action.
    pub summary: String,
    pub outcome: AuditOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoEntry {
    pub id: u64,
    pub at_unix: i64,
    pub agent: String,
    pub capability: AgentCapability,
    /// What was done, redacted.
    pub summary: String,
    /// How to reverse it, redacted (e.g. the restore path). The
    /// shell/executor performs the reversal; this model only
    /// tracks that it is available, unexpired, and used once.
    pub inverse: String,
    pub expires_unix: Option<i64>,
    pub undone: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndoError {
    NotFound,
    AlreadyUndone,
    Expired,
}

impl fmt::Display for UndoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UndoError::NotFound => write!(f, "no such undoable action"),
            UndoError::AlreadyUndone => write!(f, "action was already undone"),
            UndoError::Expired => write!(f, "undo window has expired"),
        }
    }
}

impl std::error::Error for UndoError {}

/// Mask credential-looking values and truncate, so audit/activity
/// text can be shown and exported without leaking secrets. Masks
/// the value after `password=`, `token=`, `secret=`, `api_key=`,
/// `authorization:` and similar, plus `Bearer <value>`.
pub fn redact_summary(text: &str) -> String {
    const SECRET_KEYS: [&str; 8] = [
        "password",
        "passwd",
        "token",
        "secret",
        "api_key",
        "apikey",
        "authorization",
        "credential",
    ];
    // Find a secret key in a word (option `--password=`,
    // JSON `{"password":"`, plain `password=`) and the byte
    // index just past its `=`/`:` separator, if any.
    fn secret_sep(word: &str) -> Option<usize> {
        let lower = word.to_ascii_lowercase();
        for key in SECRET_KEYS {
            if let Some(pos) = lower.find(key) {
                let rest = &word[pos + key.len()..];
                let rest = rest.trim_start_matches(['"', '\'']);
                if let Some(sep) = rest.chars().next().filter(|c| *c == '=' || *c == ':') {
                    return Some(word.len() - rest.len() + sep.len_utf8());
                }
            }
        }
        None
    }
    fn is_secret_key_word(word: &str) -> bool {
        let cleaned = word
            .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | '[' | ']' | ',' | '-'))
            .to_ascii_lowercase();
        SECRET_KEYS.contains(&cleaned.as_str())
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < words.len() {
        let word = words[i];
        i += 1;
        if !out.is_empty() {
            out.push(' ');
        }
        if word.eq_ignore_ascii_case("bearer") {
            out.push_str(word);
            if i < words.len() {
                i += 1;
                out.push_str(" [redacted]");
            }
            continue;
        }
        if let Some(sep_end) = secret_sep(word) {
            out.push_str(&word[..sep_end]);
            out.push_str(if sep_end == word.len() {
                " [redacted]"
            } else {
                "[redacted]"
            });
            // `key:` / `key=` with the value as the next word.
            if sep_end == word.len() && i < words.len() {
                if words[i].eq_ignore_ascii_case("bearer") {
                    i += 1;
                }
                i += 1;
            }
            continue;
        }
        if is_secret_key_word(word) && i + 1 < words.len() && matches!(words[i], "=" | ":") {
            // Spaced assignment: `password = hunter2`.
            out.push_str(word);
            out.push_str("=[redacted]");
            i += 2;
            continue;
        }
        out.push_str(word);
        if out.chars().count() >= 160 {
            break;
        }
    }
    if out.chars().count() > 160 {
        out = out.chars().take(157).collect::<String>() + "...";
    }
    out
}

// ---------- the settings aggregate ----------

pub const MAX_AUDIT_ENTRIES: usize = 1000;
pub const MAX_UNDO_ENTRIES: usize = 200;
/// Antivirus scan/definitions older than this are stale.
pub const SCAN_STALE_SECS: i64 = 7 * 86_400;

#[derive(Clone, Debug, PartialEq)]
pub struct PrivacySecuritySettings {
    // Global master switches; all off by default.
    pub camera: bool,
    pub microphone: bool,
    pub location: bool,
    pub files: bool,
    /// Locked off. Present as a field so a config file asking for
    /// telemetry round-trips through validation and is reported,
    /// but `effective_telemetry()` is always `false` and
    /// `sanitize()` forces this back to `false`.
    pub telemetry: bool,
    pub diagnostics: Diagnostics,
    pub activity: ActivityHistory,
    /// Minutes of inactivity before the screen locks; 0 = never
    /// (allowed, but warned on). Clamped to 0..=240.
    pub auto_lock_minutes: u16,
    pub require_password_on_wake: bool,
    // Default policy for apps with no grant, per kind.
    default_camera: DefaultPolicy,
    default_microphone: DefaultPolicy,
    default_location: DefaultPolicy,
    default_files: DefaultPolicy,
    /// Recent-access log switch. On by default so the user can
    /// see which app used a sensor; entries hold no paths,
    /// coordinates or content, and turning it off stops all
    /// recording (clearing is a separate, explicit action).
    pub access_log_enabled: bool,
    /// Clamped to 1..=90 days.
    pub access_log_retention_days: u16,
    // Probe-supplied status; not persisted in the config text.
    pub encryption: EncryptionStatus,
    pub protection: ProtectionStatus,
    app_grants: Vec<AppGrant>,
    agent_grants: Vec<AgentGrant>,
    activity_entries: Vec<ActivityEntry>,
    temp_grants: Vec<TempGrant>,
    prompts: Vec<PermissionPrompt>,
    access_log: Vec<AccessEntry>,
    next_prompt_id: u64,
    audit: Vec<AuditEntry>,
    undo_stack: Vec<UndoEntry>,
    next_seq: u64,
}

impl Default for PrivacySecuritySettings {
    fn default() -> Self {
        Self {
            camera: false,
            microphone: false,
            location: false,
            files: false,
            telemetry: false,
            diagnostics: Diagnostics::default(),
            activity: ActivityHistory::default(),
            auto_lock_minutes: 5,
            require_password_on_wake: true,
            default_camera: DefaultPolicy::Ask,
            default_microphone: DefaultPolicy::Ask,
            default_location: DefaultPolicy::Ask,
            default_files: DefaultPolicy::Ask,
            access_log_enabled: true,
            access_log_retention_days: 7,
            encryption: EncryptionStatus::default(),
            protection: ProtectionStatus::default(),
            app_grants: Vec::new(),
            agent_grants: Vec::new(),
            activity_entries: Vec::new(),
            temp_grants: Vec::new(),
            prompts: Vec::new(),
            access_log: Vec::new(),
            next_prompt_id: 1,
            audit: Vec::new(),
            undo_stack: Vec::new(),
            next_seq: 1,
        }
    }
}

impl PrivacySecuritySettings {
    pub fn global_enabled(&self, kind: PermissionKind) -> bool {
        match kind {
            PermissionKind::Camera => self.camera,
            PermissionKind::Microphone => self.microphone,
            PermissionKind::Location => self.location,
            PermissionKind::Files => self.files,
        }
    }

    pub fn set_global(&mut self, kind: PermissionKind, on: bool) {
        match kind {
            PermissionKind::Camera => self.camera = on,
            PermissionKind::Microphone => self.microphone = on,
            PermissionKind::Location => self.location = on,
            PermissionKind::Files => self.files = on,
        }
        // Turning a master switch off never deletes per-app
        // grants; they simply become inert until it is back on.
    }

    /// Telemetry cannot be turned on. Returns the issue explaining
    /// why, for the UI status line.
    pub fn set_telemetry(&mut self, on: bool) -> Result<(), Issue> {
        self.telemetry = false;
        if on {
            Err(Issue::error(
                "telemetry-locked",
                "Telemetry is always off in Crabby; nothing is collected",
            ))
        } else {
            Ok(())
        }
    }

    pub fn effective_telemetry(&self) -> bool {
        false
    }

    // ----- app grants -----

    pub fn app_grants(&self) -> &[AppGrant] {
        &self.app_grants
    }

    pub fn app_decision(&self, app_id: &str, kind: PermissionKind) -> Decision {
        self.app_grants
            .iter()
            .find(|g| g.app_id == app_id && g.kind == kind)
            .map(|g| g.decision)
            .unwrap_or(Decision::Ask)
    }

    /// Insert or replace one grant, validating the app id and the
    /// Files-scope rules up front (config loading uses the lenient
    /// `sanitize` path instead).
    pub fn set_app_permission(
        &mut self,
        app_id: &str,
        kind: PermissionKind,
        decision: Decision,
        scope: Option<FileScope>,
    ) -> Result<(), Issue> {
        let app_id = app_id.trim();
        if !valid_app_id(app_id) {
            return Err(Issue::error(
                "invalid-app-id",
                format!("{app_id:?} is not a valid app id"),
            ));
        }
        if kind != PermissionKind::Files && scope.is_some() {
            return Err(Issue::error(
                "scope-not-applicable",
                format!("{} grants do not take a file scope", kind.label()),
            ));
        }
        if kind == PermissionKind::Files && decision == Decision::Allow && scope.is_none() {
            return Err(Issue::error(
                "files-scope-required",
                "Allowing file access requires choosing a folder scope",
            ));
        }
        self.app_grants
            .retain(|g| !(g.app_id == app_id && g.kind == kind));
        self.app_grants.push(AppGrant {
            app_id: app_id.to_string(),
            kind,
            decision,
            scope: if kind == PermissionKind::Files {
                scope
            } else {
                None
            },
        });
        self.app_grants
            .sort_by(|a, b| a.app_id.cmp(&b.app_id).then(a.kind.key().cmp(b.kind.key())));
        Ok(())
    }

    pub fn revoke_app_permission(&mut self, app_id: &str, kind: PermissionKind) -> bool {
        let before = self.app_grants.len();
        self.app_grants
            .retain(|g| !(g.app_id == app_id && g.kind == kind));
        self.app_grants.len() != before
    }

    /// Remove every grant for an app (e.g. on uninstall).
    pub fn revoke_all_for_app(&mut self, app_id: &str) -> usize {
        let before = self.app_grants.len();
        self.app_grants.retain(|g| g.app_id != app_id);
        before - self.app_grants.len()
    }

    pub fn apps_with(&self, kind: PermissionKind, decision: Decision) -> Vec<&str> {
        self.app_grants
            .iter()
            .filter(|g| g.kind == kind && g.decision == decision)
            .map(|g| g.app_id.as_str())
            .collect()
    }

    /// Effective access for an app. `area` is only consulted for
    /// Files (a scope key such as `"documents"`); pass `None` for
    /// the other kinds.
    pub fn check_app(&self, app_id: &str, kind: PermissionKind, area: Option<&str>) -> Access {
        if !self.global_enabled(kind) {
            return Access::DeniedGlobalOff;
        }
        match self.app_decision(app_id, kind) {
            Decision::Deny => Access::DeniedByUser,
            Decision::Ask => match self.default_policy(kind) {
                DefaultPolicy::Ask => Access::AskFirst,
                DefaultPolicy::Deny => Access::DeniedByDefault,
            },
            Decision::Allow => {
                if kind == PermissionKind::Files {
                    let scope = self
                        .app_grants
                        .iter()
                        .find(|g| g.app_id == app_id && g.kind == kind)
                        .and_then(|g| g.scope);
                    match (scope, area) {
                        (Some(s), Some(a)) if !s.covers(a) => Access::DeniedOutsideScope,
                        (None, _) => Access::AskFirst,
                        _ => Access::Allowed,
                    }
                } else {
                    Access::Allowed
                }
            }
        }
    }

    // ----- agent grants, audit, undo -----

    pub fn agent_grants(&self) -> &[AgentGrant] {
        &self.agent_grants
    }

    /// Standing decision for a capability at `now_unix`.
    /// Deny-by-default: no grant row, or an expired one, is `Deny`.
    pub fn agent_decision(&self, cap: AgentCapability, now_unix: i64) -> AgentDecision {
        match self.agent_grants.iter().find(|g| g.capability == cap) {
            Some(g) if g.expires_unix.is_some_and(|e| now_unix >= e) => AgentDecision::Deny,
            Some(g) => g.decision,
            None => AgentDecision::Deny,
        }
    }

    pub fn set_agent_permission(
        &mut self,
        cap: AgentCapability,
        decision: AgentDecision,
        expires_unix: Option<i64>,
    ) -> Result<(), Issue> {
        if decision == AgentDecision::Allow && cap.standing_allow_forbidden() {
            return Err(Issue::error(
                "agent-standing-allow-forbidden",
                format!(
                    "{} is high-risk: allow it once or ask each time, never as a standing grant",
                    cap.label()
                ),
            ));
        }
        self.agent_grants.retain(|g| g.capability != cap);
        // Deny is the default, so storing it explicitly is only
        // needed to record an expiry-free explicit denial; keep
        // the row either way so the UI can show the choice.
        self.agent_grants.push(AgentGrant {
            capability: cap,
            decision,
            expires_unix,
        });
        self.agent_grants.sort_by_key(|g| g.capability.key());
        Ok(())
    }

    fn push_audit(
        &mut self,
        now_unix: i64,
        agent: &str,
        cap: AgentCapability,
        summary: &str,
        outcome: AuditOutcome,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.audit.push(AuditEntry {
            seq,
            at_unix: now_unix,
            agent: agent.trim().chars().take(64).collect(),
            capability: cap,
            summary: redact_summary(summary),
            outcome,
        });
        if self.audit.len() > MAX_AUDIT_ENTRIES {
            let excess = self.audit.len() - MAX_AUDIT_ENTRIES;
            self.audit.drain(..excess);
        }
        seq
    }

    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Authorize one agent action. Always writes an audit entry,
    /// including for denials. `AllowOnce` is consumed (back to
    /// deny-by-default) whether or not the caller then succeeds.
    /// Sensor/file capabilities additionally require the matching
    /// global app-permission switch to be on.
    pub fn authorize_agent(
        &mut self,
        agent: &str,
        cap: AgentCapability,
        summary: &str,
        now_unix: i64,
    ) -> AuditOutcome {
        if let Some(kind) = cap.gated_by() {
            if !self.global_enabled(kind) {
                self.push_audit(now_unix, agent, cap, summary, AuditOutcome::Denied);
                return AuditOutcome::Denied;
            }
        }
        let outcome = match self.agent_decision(cap, now_unix) {
            AgentDecision::Allow => AuditOutcome::Allowed,
            AgentDecision::AllowOnce => {
                self.agent_grants.retain(|g| g.capability != cap);
                AuditOutcome::Allowed
            }
            AgentDecision::Ask => AuditOutcome::PendingConfirmation,
            AgentDecision::Deny => AuditOutcome::Denied,
        };
        self.push_audit(now_unix, agent, cap, summary, outcome);
        outcome
    }

    /// Record a finished agent action. When `inverse` is given the
    /// action becomes undoable until `undo_expires_unix` (or
    /// indefinitely); the returned id is the undo id, otherwise
    /// the audit sequence number.
    pub fn record_agent_action(
        &mut self,
        agent: &str,
        cap: AgentCapability,
        summary: &str,
        inverse: Option<&str>,
        success: bool,
        now_unix: i64,
        undo_expires_unix: Option<i64>,
    ) -> u64 {
        let outcome = if success {
            AuditOutcome::Completed
        } else {
            AuditOutcome::Failed
        };
        let seq = self.push_audit(now_unix, agent, cap, summary, outcome);
        if success {
            if let Some(inverse) = inverse {
                self.undo_stack.push(UndoEntry {
                    id: seq,
                    at_unix: now_unix,
                    agent: agent.trim().chars().take(64).collect(),
                    capability: cap,
                    summary: redact_summary(summary),
                    inverse: redact_summary(inverse),
                    expires_unix: undo_expires_unix,
                    undone: false,
                });
                if self.undo_stack.len() > MAX_UNDO_ENTRIES {
                    let excess = self.undo_stack.len() - MAX_UNDO_ENTRIES;
                    self.undo_stack.drain(..excess);
                }
            }
        }
        seq
    }

    pub fn undoable(&self, now_unix: i64) -> Vec<&UndoEntry> {
        self.undo_stack
            .iter()
            .filter(|u| !u.undone && u.expires_unix.is_none_or(|e| now_unix < e))
            .collect()
    }

    /// Mark an action undone (the caller performs the actual
    /// reversal described by `inverse`). One-shot: a second undo,
    /// an unknown id, or an expired window is an error, and the
    /// successful undo is itself audited.
    pub fn undo(&mut self, id: u64, now_unix: i64) -> Result<UndoEntry, UndoError> {
        let entry = self
            .undo_stack
            .iter_mut()
            .find(|u| u.id == id)
            .ok_or(UndoError::NotFound)?;
        if entry.undone {
            return Err(UndoError::AlreadyUndone);
        }
        if entry.expires_unix.is_some_and(|e| now_unix >= e) {
            return Err(UndoError::Expired);
        }
        entry.undone = true;
        let done = entry.clone();
        self.push_audit(
            now_unix,
            &done.agent.clone(),
            done.capability,
            &format!("Undo: {}", done.summary),
            AuditOutcome::Undone,
        );
        Ok(done)
    }

    // ----- activity history -----

    pub fn activity_entries(&self) -> &[ActivityEntry] {
        &self.activity_entries
    }

    /// Record one activity item. Stores nothing (and returns
    /// `false`) while history is disabled, which is the default.
    pub fn record_activity(&mut self, now_unix: i64, category: &str, summary: &str) -> bool {
        if !self.activity.enabled {
            return false;
        }
        self.activity_entries.push(ActivityEntry {
            at_unix: now_unix,
            category: category.trim().chars().take(48).collect(),
            summary: redact_summary(summary),
        });
        self.prune_activity(now_unix);
        true
    }

    /// Drop entries past retention or over the cap. Returns how
    /// many were removed.
    pub fn prune_activity(&mut self, now_unix: i64) -> usize {
        let before = self.activity_entries.len();
        let cutoff = now_unix - i64::from(self.activity.retention_days.max(1)) * 86_400;
        self.activity_entries.retain(|e| e.at_unix >= cutoff);
        let max = self.activity.max_entries.clamp(10, 5000);
        if self.activity_entries.len() > max {
            let excess = self.activity_entries.len() - max;
            self.activity_entries.drain(..excess);
        }
        before - self.activity_entries.len()
    }

    pub fn clear_activity(&mut self) -> usize {
        let n = self.activity_entries.len();
        self.activity_entries.clear();
        n
    }

    // ----- status summaries & links -----

    /// Overall firewall/antivirus/encryption health with the
    /// reasons, worst-first. Unknown probe data yields `Unknown`
    /// (or a warning alongside a known-good half), never `Good`.
    pub fn protection_health(&self, now_unix: i64) -> (Health, Vec<String>) {
        let p = &self.protection;
        let mut health = Health::Good;
        let mut reasons: Vec<String> = Vec::new();
        let mut raise = |h: Health, why: String, health: &mut Health| {
            let rank = |x: Health| match x {
                Health::Good => 0,
                Health::Unknown => 1,
                Health::Warning => 2,
                Health::Critical => 3,
            };
            if rank(h) > rank(*health) {
                *health = h;
            }
            reasons.push(why);
        };
        match p.firewall {
            ServiceState::On => {}
            ServiceState::Off => raise(Health::Critical, "Firewall is off".into(), &mut health),
            ServiceState::NotInstalled => raise(
                Health::Warning,
                "No firewall is installed".into(),
                &mut health,
            ),
            ServiceState::Unknown => raise(
                Health::Unknown,
                "Firewall status unknown".into(),
                &mut health,
            ),
        }
        match p.antivirus {
            ServiceState::On => {
                if p.last_scan_unix
                    .is_none_or(|t| now_unix - t > SCAN_STALE_SECS)
                {
                    raise(
                        Health::Warning,
                        "Antivirus scan is overdue or never ran".into(),
                        &mut health,
                    );
                }
                if p.definitions_updated_unix
                    .is_none_or(|t| now_unix - t > SCAN_STALE_SECS)
                {
                    raise(
                        Health::Warning,
                        "Antivirus definitions are stale or unknown".into(),
                        &mut health,
                    );
                }
            }
            ServiceState::Off => raise(Health::Critical, "Antivirus is off".into(), &mut health),
            ServiceState::NotInstalled => raise(
                Health::Warning,
                "No antivirus is installed".into(),
                &mut health,
            ),
            ServiceState::Unknown => raise(
                Health::Unknown,
                "Antivirus status unknown".into(),
                &mut health,
            ),
        }
        match self.encryption.disk {
            EncryptionState::Encrypted => {
                if !self.encryption.recovery_key_backed_up {
                    raise(
                        Health::Warning,
                        "Disk is encrypted but no recovery-key backup is confirmed".into(),
                        &mut health,
                    );
                }
            }
            EncryptionState::NotEncrypted => {
                raise(Health::Warning, "Disk is not encrypted".into(), &mut health)
            }
            EncryptionState::PartiallyEncrypted => raise(
                Health::Warning,
                "Disk is only partially encrypted".into(),
                &mut health,
            ),
            EncryptionState::Unknown => raise(
                Health::Unknown,
                "Disk encryption status unknown".into(),
                &mut health,
            ),
        }
        if reasons.is_empty() {
            reasons.push("Firewall and antivirus on, disk encrypted".into());
        }
        (health, reasons)
    }

    pub fn encryption_summary(&self) -> String {
        let e = &self.encryption;
        let algo = if e.algorithm.trim().is_empty() {
            String::new()
        } else {
            format!(" ({})", e.algorithm.trim())
        };
        format!(
            "Disk: {}{}; home folder: {}; recovery key backup {}",
            e.disk.label(),
            algo,
            e.home_folder.label(),
            if e.recovery_key_backed_up {
                "confirmed"
            } else {
                "not confirmed"
            }
        )
    }

    /// Status rows that link to the owning surface. The shell
    /// resolves `@settings/...` routes; this model never opens a
    /// browser or a system tool itself.
    pub fn security_links(&self, now_unix: i64) -> Vec<SecurityLink> {
        let (health, _) = self.protection_health(now_unix);
        let p = &self.protection;
        let av_name = if p.antivirus_name.trim().is_empty() {
            "Antivirus".to_string()
        } else {
            p.antivirus_name.trim().to_string()
        };
        vec![
            SecurityLink {
                id: "security.overview",
                label: "Protection overview",
                desc: "Firewall, antivirus and encryption at a glance".into(),
                target: "@settings/privacy-security/overview",
                status: health.label().into(),
            },
            SecurityLink {
                id: "security.firewall",
                label: "Firewall",
                desc: "Managed by the system firewall service".into(),
                target: "@settings/privacy-security/firewall",
                status: p.firewall.label().into(),
            },
            SecurityLink {
                id: "security.antivirus",
                label: "Antivirus",
                desc: format!("{av_name}; scans and definitions"),
                target: "@settings/privacy-security/antivirus",
                status: p.antivirus.label().into(),
            },
            SecurityLink {
                id: "security.encryption",
                label: "Disk encryption",
                desc: self.encryption_summary(),
                target: "@settings/privacy-security/encryption",
                status: self.encryption.disk.label().into(),
            },
            SecurityLink {
                id: "security.agent_audit",
                label: "Agent activity & undo",
                desc: format!(
                    "{} audited decision(s), {} undoable action(s)",
                    self.audit.len(),
                    self.undoable(now_unix).len()
                ),
                target: "@settings/privacy-security/agent-audit",
                status: format!("{} entries", self.audit.len()),
            },
        ]
    }
}

// ---------- default policies, temporary grants, prompts, access log ----------

impl PrivacySecuritySettings {
    fn policy_slot(&mut self, kind: PermissionKind) -> &mut DefaultPolicy {
        match kind {
            PermissionKind::Camera => &mut self.default_camera,
            PermissionKind::Microphone => &mut self.default_microphone,
            PermissionKind::Location => &mut self.default_location,
            PermissionKind::Files => &mut self.default_files,
        }
    }

    pub fn default_policy(&self, kind: PermissionKind) -> DefaultPolicy {
        match kind {
            PermissionKind::Camera => self.default_camera,
            PermissionKind::Microphone => self.default_microphone,
            PermissionKind::Location => self.default_location,
            PermissionKind::Files => self.default_files,
        }
    }

    /// Set the default policy for new apps. There is no allow
    /// variant to pass (see `DefaultPolicy`); the string form
    /// used by config/agent callers goes through
    /// `set_default_policy_key`, which rejects `"allow"`.
    pub fn set_default_policy(&mut self, kind: PermissionKind, policy: DefaultPolicy) {
        *self.policy_slot(kind) = policy;
    }

    pub fn set_default_policy_key(&mut self, kind: PermissionKind, key: &str) -> Result<(), Issue> {
        match DefaultPolicy::from_key(key) {
            Some(policy) => {
                self.set_default_policy(kind, policy);
                Ok(())
            }
            None => Err(Issue::error(
                "default-policy-allow-forbidden",
                format!(
                    "{key:?} is not a default policy; new apps are asked or denied, never allowed by default"
                ),
            )),
        }
    }

    // ----- temporary grants -----

    pub fn temp_grants(&self) -> &[TempGrant] {
        &self.temp_grants
    }

    /// Live temporary grants only, at `now_unix`.
    pub fn live_temp_grants(&self, now_unix: i64) -> Vec<&TempGrant> {
        self.temp_grants
            .iter()
            .filter(|g| g.is_live(now_unix))
            .collect()
    }

    fn validate_temp(
        &self,
        app_id: &str,
        kind: PermissionKind,
        scope: Option<FileScope>,
    ) -> Result<String, Issue> {
        let app_id = app_id.trim();
        if !valid_app_id(app_id) {
            return Err(Issue::error(
                "invalid-app-id",
                format!("{app_id:?} is not a valid app id"),
            ));
        }
        if kind != PermissionKind::Files && scope.is_some() {
            return Err(Issue::error(
                "scope-not-applicable",
                format!("{} grants do not take a file scope", kind.label()),
            ));
        }
        if kind == PermissionKind::Files && scope.is_none() {
            return Err(Issue::error(
                "files-scope-required",
                "Allowing file access requires choosing a folder scope",
            ));
        }
        Ok(app_id.to_string())
    }

    /// Grant `app_id` access for the next `minutes` minutes
    /// (clamped to 1 minute..=24 hours). Replaces any existing
    /// temporary grant for the same app+kind.
    pub fn grant_temporary_minutes(
        &mut self,
        app_id: &str,
        kind: PermissionKind,
        scope: Option<FileScope>,
        minutes: i64,
        now_unix: i64,
    ) -> Result<(), Issue> {
        let app_id = self.validate_temp(app_id, kind, scope)?;
        let secs = (minutes.saturating_mul(60)).clamp(60, MAX_TEMP_GRANT_SECS);
        self.push_temp(TempGrant {
            app_id,
            kind,
            scope: if kind == PermissionKind::Files {
                scope
            } else {
                None
            },
            expires_unix: Some(now_unix.saturating_add(secs)),
            uses_left: None,
            granted_unix: now_unix,
        });
        Ok(())
    }

    /// Grant exactly `uses` accesses (clamped to 1..=100).
    pub fn grant_temporary_uses(
        &mut self,
        app_id: &str,
        kind: PermissionKind,
        scope: Option<FileScope>,
        uses: u32,
        now_unix: i64,
    ) -> Result<(), Issue> {
        let app_id = self.validate_temp(app_id, kind, scope)?;
        self.push_temp(TempGrant {
            app_id,
            kind,
            scope: if kind == PermissionKind::Files {
                scope
            } else {
                None
            },
            expires_unix: None,
            uses_left: Some(uses.clamp(1, 100)),
            granted_unix: now_unix,
        });
        Ok(())
    }

    fn push_temp(&mut self, grant: TempGrant) {
        self.temp_grants
            .retain(|g| !(g.app_id == grant.app_id && g.kind == grant.kind));
        self.temp_grants.push(grant);
        if self.temp_grants.len() > MAX_TEMP_GRANTS {
            let excess = self.temp_grants.len() - MAX_TEMP_GRANTS;
            self.temp_grants.drain(..excess);
        }
    }

    pub fn revoke_temporary(&mut self, app_id: &str, kind: PermissionKind) -> bool {
        let before = self.temp_grants.len();
        self.temp_grants
            .retain(|g| !(g.app_id == app_id && g.kind == kind));
        self.temp_grants.len() != before
    }

    /// Drop expired/exhausted temporary grants and stale
    /// prompts. Returns how many of each were removed.
    pub fn prune_transient(&mut self, now_unix: i64) -> (usize, usize) {
        let before = self.temp_grants.len();
        self.temp_grants.retain(|g| g.is_live(now_unix));
        let grants = before - self.temp_grants.len();
        let before = self.prompts.len();
        self.prompts.retain(|p| now_unix < p.expires_unix);
        (grants, before - self.prompts.len())
    }

    fn live_temp(&self, app_id: &str, kind: PermissionKind, now_unix: i64) -> Option<&TempGrant> {
        self.temp_grants
            .iter()
            .find(|g| g.app_id == app_id && g.kind == kind && g.is_live(now_unix))
    }

    /// Effective access at a point in time, including temporary
    /// grants and the default policy. Order: global switch,
    /// standing deny, standing allow (scope-checked), live
    /// temporary grant (scope-checked), default policy.
    /// Read-only: use `request_access` to consume a use and
    /// log the attempt.
    pub fn check_app_at(
        &self,
        app_id: &str,
        kind: PermissionKind,
        area: Option<&str>,
        now_unix: i64,
    ) -> Access {
        if !self.global_enabled(kind) {
            return Access::DeniedGlobalOff;
        }
        match self.app_decision(app_id, kind) {
            Decision::Deny => return Access::DeniedByUser,
            Decision::Allow => {
                return self.scope_check(kind, self.grant_scope(app_id, kind), area);
            }
            Decision::Ask => {}
        }
        if let Some(temp) = self.live_temp(app_id, kind, now_unix) {
            return self.scope_check(kind, temp.scope, area);
        }
        match self.default_policy(kind) {
            DefaultPolicy::Ask => Access::AskFirst,
            DefaultPolicy::Deny => Access::DeniedByDefault,
        }
    }

    fn grant_scope(&self, app_id: &str, kind: PermissionKind) -> Option<FileScope> {
        self.app_grants
            .iter()
            .find(|g| g.app_id == app_id && g.kind == kind)
            .and_then(|g| g.scope)
    }

    fn scope_check(
        &self,
        kind: PermissionKind,
        scope: Option<FileScope>,
        area: Option<&str>,
    ) -> Access {
        if kind != PermissionKind::Files {
            return Access::Allowed;
        }
        match (scope, area) {
            (Some(s), Some(a)) if !s.covers(a) => Access::DeniedOutsideScope,
            (None, _) => Access::AskFirst,
            _ => Access::Allowed,
        }
    }

    // ----- access requests & prompts -----

    pub fn pending_prompts(&self) -> &[PermissionPrompt] {
        &self.prompts
    }

    /// One app asking for access right now. Allowed/denied
    /// attempts are logged; an `AskFirst` outcome queues (or
    /// reuses) a prompt instead of granting anything. A live
    /// use-bounded temporary grant is consumed here, and only
    /// here, so peeking with `check_app_at` never burns a use.
    pub fn request_access(
        &mut self,
        app_id: &str,
        kind: PermissionKind,
        area: Option<&str>,
        now_unix: i64,
    ) -> AccessRequest {
        let app_id = app_id.trim();
        if !valid_app_id(app_id) {
            self.record_access(now_unix, app_id, kind, AccessOutcome::Denied, area);
            return AccessRequest::Denied(Access::DeniedByUser);
        }
        self.prune_transient(now_unix);
        let access = self.check_app_at(app_id, kind, area, now_unix);
        match access {
            Access::Allowed => {
                let temporary = self.app_decision(app_id, kind) != Decision::Allow;
                if temporary {
                    self.consume_temp_use(app_id, kind);
                }
                self.record_access(
                    now_unix,
                    app_id,
                    kind,
                    if temporary {
                        AccessOutcome::AllowedTemporary
                    } else {
                        AccessOutcome::Allowed
                    },
                    area,
                );
                AccessRequest::Allowed
            }
            Access::AskFirst => {
                if let Some(existing) = self
                    .prompts
                    .iter()
                    .find(|p| p.app_id == app_id && p.kind == kind)
                    .cloned()
                {
                    return AccessRequest::Prompt(existing);
                }
                if self.prompts.len() >= MAX_PENDING_PROMPTS {
                    self.record_access(now_unix, app_id, kind, AccessOutcome::Denied, area);
                    return AccessRequest::Denied(Access::AskFirst);
                }
                let prompt = PermissionPrompt {
                    id: self.next_prompt_id,
                    app_id: app_id.to_string(),
                    kind,
                    area: area.map(|a| a.trim().to_ascii_lowercase()),
                    requested_unix: now_unix,
                    expires_unix: now_unix.saturating_add(PROMPT_TTL_SECS),
                };
                self.next_prompt_id += 1;
                self.prompts.push(prompt.clone());
                self.record_access(now_unix, app_id, kind, AccessOutcome::Prompted, area);
                AccessRequest::Prompt(prompt)
            }
            denied => {
                self.record_access(now_unix, app_id, kind, AccessOutcome::Denied, area);
                AccessRequest::Denied(denied)
            }
        }
    }

    fn consume_temp_use(&mut self, app_id: &str, kind: PermissionKind) {
        if let Some(g) = self
            .temp_grants
            .iter_mut()
            .find(|g| g.app_id == app_id && g.kind == kind)
        {
            if let Some(uses) = g.uses_left.as_mut() {
                *uses = uses.saturating_sub(1);
            }
        }
        self.temp_grants
            .retain(|g| g.uses_left.is_none_or(|u| u > 0));
    }

    /// Answer a queued prompt. `scope` is required to allow
    /// Files (once or always) and rejected for other kinds.
    /// Returns the access the app now has for the area it
    /// asked about; the caller re-runs its request.
    pub fn resolve_prompt(
        &mut self,
        prompt_id: u64,
        choice: PromptChoice,
        scope: Option<FileScope>,
        now_unix: i64,
    ) -> Result<Access, Issue> {
        let Some(pos) = self.prompts.iter().position(|p| p.id == prompt_id) else {
            return Err(Issue::error(
                "prompt-not-found",
                format!("no pending permission prompt {prompt_id}"),
            ));
        };
        let prompt = self.prompts[pos].clone();
        if now_unix >= prompt.expires_unix {
            self.prompts.remove(pos);
            return Err(Issue::error(
                "prompt-expired",
                "this permission prompt expired; the app must ask again",
            ));
        }
        if choice.allows() {
            // Validate before consuming the prompt, so a missing
            // file scope leaves the prompt answerable.
            self.validate_temp(&prompt.app_id, prompt.kind, scope)?;
        }
        self.prompts.remove(pos);
        match choice {
            PromptChoice::AllowOnce => {
                self.grant_temporary_uses(&prompt.app_id, prompt.kind, scope, 1, now_unix)?;
            }
            PromptChoice::AllowAlways => {
                self.set_app_permission(&prompt.app_id, prompt.kind, Decision::Allow, scope)?;
            }
            PromptChoice::DenyOnce => {}
            PromptChoice::DenyAlways => {
                self.set_app_permission(&prompt.app_id, prompt.kind, Decision::Deny, None)?;
            }
        }
        let access = self.check_app_at(
            &prompt.app_id,
            prompt.kind,
            prompt.area.as_deref(),
            now_unix,
        );
        self.record_access(
            now_unix,
            &prompt.app_id,
            prompt.kind,
            if choice.allows() && access.is_allowed() {
                AccessOutcome::Allowed
            } else {
                AccessOutcome::Denied
            },
            prompt.area.as_deref(),
        );
        Ok(access)
    }

    /// Dismiss a prompt without answering (treated as deny
    /// once; nothing is stored).
    pub fn dismiss_prompt(&mut self, prompt_id: u64) -> bool {
        let before = self.prompts.len();
        self.prompts.retain(|p| p.id != prompt_id);
        self.prompts.len() != before
    }

    // ----- recent-access log -----

    pub fn access_log(&self) -> &[AccessEntry] {
        &self.access_log
    }

    /// Record one attempt. Stores nothing while the log is
    /// disabled. Area is normalised to a scope key; anything
    /// path-like is dropped rather than stored.
    pub fn record_access(
        &mut self,
        now_unix: i64,
        app_id: &str,
        kind: PermissionKind,
        outcome: AccessOutcome,
        area: Option<&str>,
    ) -> bool {
        if !self.access_log_enabled {
            return false;
        }
        let area = area.and_then(|a| {
            let a = a.trim().to_ascii_lowercase();
            FileScope::from_key(&a).map(|_| a)
        });
        self.access_log.push(AccessEntry {
            at_unix: now_unix,
            app_id: app_id.trim().chars().take(128).collect(),
            kind,
            outcome,
            area,
        });
        self.prune_access_log(now_unix);
        true
    }

    /// Drop entries past retention or over the cap.
    pub fn prune_access_log(&mut self, now_unix: i64) -> usize {
        let before = self.access_log.len();
        let cutoff = now_unix - i64::from(self.access_log_retention_days.clamp(1, 90)) * 86_400;
        self.access_log.retain(|e| e.at_unix >= cutoff);
        if self.access_log.len() > MAX_ACCESS_ENTRIES {
            let excess = self.access_log.len() - MAX_ACCESS_ENTRIES;
            self.access_log.drain(..excess);
        }
        before - self.access_log.len()
    }

    pub fn clear_access_log(&mut self) -> usize {
        let n = self.access_log.len();
        self.access_log.clear();
        n
    }

    /// Newest-first recent entries, optionally filtered.
    pub fn recent_access(
        &self,
        kind: Option<PermissionKind>,
        app_id: Option<&str>,
        limit: usize,
    ) -> Vec<&AccessEntry> {
        self.access_log
            .iter()
            .rev()
            .filter(|e| kind.is_none_or(|k| e.kind == k))
            .filter(|e| app_id.is_none_or(|a| e.app_id == a))
            .take(limit)
            .collect()
    }

    /// Apps that were allowed `kind` since `since_unix`,
    /// most recent first, deduplicated.
    pub fn apps_recently_using(&self, kind: PermissionKind, since_unix: i64) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for e in self.access_log.iter().rev() {
            if e.kind == kind && e.at_unix >= since_unix && e.outcome.is_allowed() {
                if !out.contains(&e.app_id.as_str()) {
                    out.push(e.app_id.as_str());
                }
            }
        }
        out
    }

    /// Usage roll-up since `since_unix`, busiest first.
    pub fn usage_summary(&self, since_unix: i64) -> Vec<UsageSummary> {
        let mut out: Vec<UsageSummary> = Vec::new();
        for e in self.access_log.iter().filter(|e| e.at_unix >= since_unix) {
            let row = match out
                .iter_mut()
                .find(|u: &&mut UsageSummary| u.app_id == e.app_id && u.kind == e.kind)
            {
                Some(r) => r,
                None => {
                    out.push(UsageSummary {
                        app_id: e.app_id.clone(),
                        kind: e.kind,
                        allowed: 0,
                        denied: 0,
                        prompted: 0,
                        last_unix: e.at_unix,
                    });
                    out.last_mut().expect("just pushed")
                }
            };
            match e.outcome {
                AccessOutcome::Allowed | AccessOutcome::AllowedTemporary => row.allowed += 1,
                AccessOutcome::Denied => row.denied += 1,
                AccessOutcome::Prompted => row.prompted += 1,
            }
            row.last_unix = row.last_unix.max(e.at_unix);
        }
        out.sort_by(|a, b| {
            (b.allowed + b.denied + b.prompted)
                .cmp(&(a.allowed + a.denied + a.prompted))
                .then(b.last_unix.cmp(&a.last_unix))
                .then(a.app_id.cmp(&b.app_id))
        });
        out
    }

    pub fn last_access_unix(&self, app_id: &str, kind: PermissionKind) -> Option<i64> {
        self.access_log
            .iter()
            .rev()
            .find(|e| e.app_id == app_id && e.kind == kind && e.outcome.is_allowed())
            .map(|e| e.at_unix)
    }

    // ----- overviews for the page / facade -----

    pub fn kind_overview(&self, kind: PermissionKind, now_unix: i64) -> KindOverview {
        KindOverview {
            kind,
            global_on: self.global_enabled(kind),
            default_policy: self.default_policy(kind),
            allowed_apps: self.apps_with(kind, Decision::Allow).len(),
            denied_apps: self.apps_with(kind, Decision::Deny).len(),
            ask_apps: self.apps_with(kind, Decision::Ask).len(),
            temp_grants: self
                .temp_grants
                .iter()
                .filter(|g| g.kind == kind && g.is_live(now_unix))
                .count(),
            pending_prompts: self.prompts.iter().filter(|p| p.kind == kind).count(),
            last_access_unix: self
                .access_log
                .iter()
                .rev()
                .find(|e| e.kind == kind && e.outcome.is_allowed())
                .map(|e| e.at_unix),
        }
    }

    pub fn permission_overview(&self, now_unix: i64) -> Vec<KindOverview> {
        PermissionKind::ALL
            .iter()
            .map(|k| self.kind_overview(*k, now_unix))
            .collect()
    }

    /// The app x permission matrix row for one app.
    pub fn app_matrix(&self, app_id: &str, now_unix: i64) -> Vec<MatrixCell> {
        PermissionKind::ALL
            .iter()
            .map(|kind| MatrixCell {
                kind: *kind,
                decision: self.app_decision(app_id, *kind),
                scope: self.grant_scope(app_id, *kind),
                has_temp_grant: self.live_temp(app_id, *kind, now_unix).is_some(),
                last_access_unix: self.last_access_unix(app_id, *kind),
            })
            .collect()
    }

    /// Every app id the page should list: standing grants,
    /// temporary grants and recent access, sorted.
    pub fn known_app_ids(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let push = |id: &str, out: &mut Vec<String>| {
            if valid_app_id(id) && !out.iter().any(|x| x == id) {
                out.push(id.to_string());
            }
        };
        for g in &self.app_grants {
            push(&g.app_id, &mut out);
        }
        for g in &self.temp_grants {
            push(&g.app_id, &mut out);
        }
        for e in &self.access_log {
            push(&e.app_id, &mut out);
        }
        out.sort();
        out
    }

    /// Reset every app permission to the private defaults:
    /// standing and temporary grants gone, prompts dismissed,
    /// default policies back to Ask. Global switches and the
    /// access log are left alone (separate user choices).
    /// Returns (standing removed, temporary removed).
    pub fn reset_app_permissions(&mut self) -> (usize, usize) {
        let standing = self.app_grants.len();
        let temp = self.temp_grants.len();
        self.app_grants.clear();
        self.temp_grants.clear();
        self.prompts.clear();
        for kind in PermissionKind::ALL {
            self.set_default_policy(kind, DefaultPolicy::Ask);
        }
        (standing, temp)
    }
}

// ---------- validation & sanitization ----------

impl PrivacySecuritySettings {
    /// Report every problem with the current state without
    /// changing it. `sanitize` fixes the fixable ones.
    pub fn validate(&self, now_unix: i64) -> Vec<Issue> {
        let mut issues = Vec::new();
        if self.telemetry {
            issues.push(Issue::error(
                "telemetry-locked",
                "Telemetry was requested in config; Crabby collects none and it stays off",
            ));
        }
        if !self.diagnostics.share_requires_consent {
            issues.push(Issue::error(
                "diagnostics-consent-locked",
                "Sharing diagnostics always requires per-report consent",
            ));
        }
        if !self.diagnostics.redact_paths {
            issues.push(Issue::error(
                "diagnostics-redaction-locked",
                "Diagnostics redaction cannot be turned off",
            ));
        }
        if !(1..=90).contains(&self.diagnostics.retention_days) {
            issues.push(Issue::warn(
                "diagnostics-retention-range",
                "Diagnostics retention must be 1..=90 days",
            ));
        }
        if !(1..=365).contains(&self.activity.retention_days) {
            issues.push(Issue::warn(
                "activity-retention-range",
                "Activity retention must be 1..=365 days",
            ));
        }
        if !(10..=5000).contains(&self.activity.max_entries) {
            issues.push(Issue::warn(
                "activity-cap-range",
                "Activity history cap must be 10..=5000 entries",
            ));
        }
        if self.auto_lock_minutes == 0 {
            issues.push(Issue::warn(
                "auto-lock-never",
                "Screen never locks automatically",
            ));
        } else if self.auto_lock_minutes > 240 {
            issues.push(Issue::warn(
                "auto-lock-range",
                "Auto-lock must be 0..=240 minutes",
            ));
        }
        if !self.require_password_on_wake {
            issues.push(Issue::warn(
                "password-on-wake-off",
                "No password is required when the device wakes",
            ));
        }
        let mut seen: Vec<(&str, PermissionKind)> = Vec::new();
        for g in &self.app_grants {
            if !valid_app_id(&g.app_id) {
                issues.push(Issue::error(
                    "invalid-app-id",
                    format!(
                        "{:?} is not a valid app id; grant will be dropped",
                        g.app_id
                    ),
                ));
            }
            if seen.contains(&(g.app_id.as_str(), g.kind)) {
                issues.push(Issue::warn(
                    "duplicate-app-grant",
                    format!(
                        "Duplicate {} grant for {}; the last one wins",
                        g.kind.label(),
                        g.app_id
                    ),
                ));
            } else {
                seen.push((&g.app_id, g.kind));
            }
            if g.kind != PermissionKind::Files && g.scope.is_some() {
                issues.push(Issue::error(
                    "scope-not-applicable",
                    format!(
                        "{} grant for {} carries a file scope",
                        g.kind.label(),
                        g.app_id
                    ),
                ));
            }
            if g.kind == PermissionKind::Files && g.decision == Decision::Allow {
                match g.scope {
                    None => issues.push(Issue::error(
                        "files-scope-required",
                        format!(
                            "{} may read files with no folder scope; downgraded to ask",
                            g.app_id
                        ),
                    )),
                    Some(FileScope::FullDisk) => issues.push(Issue::warn(
                        "files-full-disk",
                        format!("{} can read the full disk", g.app_id),
                    )),
                    _ => {}
                }
            }
            if g.decision == Decision::Allow && !self.global_enabled(g.kind) {
                issues.push(Issue::new(
                    Severity::Info,
                    "grant-inert-global-off",
                    format!(
                        "{} is allowed {} but the global switch is off, so it has no effect",
                        g.app_id,
                        g.kind.label()
                    ),
                ));
            }
        }
        for g in &self.agent_grants {
            if g.decision == AgentDecision::Allow && g.capability.standing_allow_forbidden() {
                issues.push(Issue::error(
                    "agent-standing-allow-forbidden",
                    format!(
                        "Agent capability {} cannot hold a standing allow; downgraded to ask",
                        g.capability.label()
                    ),
                ));
            }
            if g.expires_unix.is_some_and(|e| now_unix >= e) {
                issues.push(Issue::new(
                    Severity::Info,
                    "agent-grant-expired",
                    format!(
                        "Agent grant for {} has expired and denies",
                        g.capability.label()
                    ),
                ));
            }
        }
        if !(1..=90).contains(&self.access_log_retention_days) {
            issues.push(Issue::warn(
                "access-log-retention-range",
                "Recent-access retention must be 1..=90 days",
            ));
        }
        for g in &self.temp_grants {
            if !valid_app_id(&g.app_id) {
                issues.push(Issue::error(
                    "invalid-app-id",
                    format!(
                        "{:?} is not a valid app id; temporary grant will be dropped",
                        g.app_id
                    ),
                ));
            }
            if g.expires_unix.is_none() && g.uses_left.is_none() {
                issues.push(Issue::error(
                    "temp-grant-unbounded",
                    format!(
                        "Temporary {} grant for {} has no expiry and no use limit; dropped",
                        g.kind.label(),
                        g.app_id
                    ),
                ));
            }
            if g.kind == PermissionKind::Files && g.scope.is_none() {
                issues.push(Issue::error(
                    "files-scope-required",
                    format!(
                        "Temporary file grant for {} has no folder scope; dropped",
                        g.app_id
                    ),
                ));
            }
            if !g.is_live(now_unix) {
                issues.push(Issue::new(
                    Severity::Info,
                    "temp-grant-expired",
                    format!(
                        "Temporary {} grant for {} has expired",
                        g.kind.label(),
                        g.app_id
                    ),
                ));
            }
        }
        let (health, reasons) = self.protection_health(now_unix);
        if health == Health::Critical || health == Health::Warning {
            for r in reasons {
                issues.push(Issue::warn("protection-health", r));
            }
        }
        issues
    }

    /// Coerce the state into a safe one, returning the issues that
    /// were found (and, where possible, fixed). Never panics and
    /// never *grants* anything the input did not already grant:
    /// fixes only remove, downgrade, or clamp.
    pub fn sanitize(&mut self, now_unix: i64) -> Vec<Issue> {
        let issues = self.validate(now_unix);
        self.telemetry = false;
        self.diagnostics.share_requires_consent = true;
        self.diagnostics.redact_paths = true;
        self.diagnostics.retention_days = self.diagnostics.retention_days.clamp(1, 90);
        self.activity.retention_days = self.activity.retention_days.clamp(1, 365);
        self.activity.max_entries = self.activity.max_entries.clamp(10, 5000);
        self.auto_lock_minutes = self.auto_lock_minutes.min(240);
        // App grants: drop invalid ids, strip stray scopes,
        // downgrade unscoped file allows to Ask. Duplicates
        // merge most-restrictively: an appended `allow` must
        // never override an earlier `deny` for the same grant.
        fn rank(d: Decision) -> u8 {
            match d {
                Decision::Deny => 0,
                Decision::Ask => 1,
                Decision::Allow => 2,
            }
        }
        let mut kept: Vec<AppGrant> = Vec::new();
        for mut g in std::mem::take(&mut self.app_grants) {
            if !valid_app_id(&g.app_id) {
                continue;
            }
            g.app_id = g.app_id.trim().to_string();
            if g.kind != PermissionKind::Files {
                g.scope = None;
            }
            if g.kind == PermissionKind::Files && g.decision == Decision::Allow && g.scope.is_none()
            {
                g.decision = Decision::Ask;
            }
            if let Some(existing) = kept
                .iter_mut()
                .find(|k| k.app_id == g.app_id && k.kind == g.kind)
            {
                if rank(g.decision) < rank(existing.decision) {
                    *existing = g;
                }
            } else {
                kept.push(g);
            }
        }
        kept.sort_by(|a, b| a.app_id.cmp(&b.app_id).then(a.kind.key().cmp(b.kind.key())));
        self.app_grants = kept;
        // Agent grants: duplicates merge most-restrictively;
        // critical standing allows downgrade to Ask.
        fn agent_rank(d: AgentDecision) -> u8 {
            match d {
                AgentDecision::Deny => 0,
                AgentDecision::Ask => 1,
                AgentDecision::AllowOnce => 2,
                AgentDecision::Allow => 3,
            }
        }
        let mut kept: Vec<AgentGrant> = Vec::new();
        for mut g in std::mem::take(&mut self.agent_grants) {
            if g.decision == AgentDecision::Allow && g.capability.standing_allow_forbidden() {
                g.decision = AgentDecision::Ask;
            }
            if let Some(existing) = kept.iter_mut().find(|k| k.capability == g.capability) {
                if agent_rank(g.decision) < agent_rank(existing.decision) {
                    *existing = g;
                }
            } else {
                kept.push(g);
            }
        }
        kept.sort_by_key(|g| g.capability.key());
        self.agent_grants = kept;
        // Temporary grants: only bounded, scoped, valid, live
        // ones survive; sanitize never extends one.
        self.access_log_retention_days = self.access_log_retention_days.clamp(1, 90);
        self.temp_grants.retain(|g| {
            valid_app_id(&g.app_id)
                && g.is_live(now_unix)
                && (g.expires_unix.is_some() || g.uses_left.is_some())
                && (g.kind != PermissionKind::Files || g.scope.is_some())
                && (g.kind == PermissionKind::Files || g.scope.is_none())
        });
        self.prompts.retain(|p| now_unix < p.expires_unix);
        self.prune_access_log(now_unix);
        issues
    }
}

// ---------- config text (key=value, like ShellConfig) ----------

fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

impl PrivacySecuritySettings {
    /// Parse `key=value` config text. Unknown keys and malformed
    /// values are reported as issues and ignored; the result is
    /// always sanitized, so a hand-edited or corrupt file can
    /// never enable telemetry, a critical standing agent allow,
    /// or an unscoped file grant.
    ///
    /// Grant lines repeat:
    /// `app_permission=<app_id>:<kind>:<decision>[:<scope>]` and
    /// `agent_permission=<capability>:<decision>[:<expires_unix>]`.
    /// Probe status (firewall/antivirus/encryption), activity
    /// entries, audit and undo are runtime state and are not read
    /// from config.
    pub fn parse_config(text: &str, now_unix: i64) -> (Self, Vec<Issue>) {
        let mut s = Self::default();
        let mut issues = Vec::new();
        // First value wins for scalar keys: an appended
        // duplicate must not weaken an earlier strict value.
        let mut seen_scalars: Vec<String> = Vec::new();
        for (lineno, raw) in text.lines().take(8192).enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                issues.push(Issue::warn(
                    "config-malformed-line",
                    format!("line {} is not key=value and was ignored", lineno + 1),
                ));
                continue;
            };
            let (key, value) = (key.trim(), value.trim());
            if key != "app_permission" && key != "agent_permission" {
                if seen_scalars.iter().any(|k| k == key) {
                    issues.push(Issue::warn(
                        "config-duplicate-key",
                        format!("duplicate {key} ignored; first value wins"),
                    ));
                    continue;
                }
                seen_scalars.push(key.to_string());
            }
            let bool_field = |slot: &mut bool, issues: &mut Vec<Issue>| match parse_bool(value) {
                Some(b) => *slot = b,
                None => issues.push(Issue::warn(
                    "config-invalid-bool",
                    format!("{key}={value:?} is not a boolean; keeping the default"),
                )),
            };
            match key {
                "privacy.camera" => bool_field(&mut s.camera, &mut issues),
                "privacy.microphone" => bool_field(&mut s.microphone, &mut issues),
                "privacy.location" => bool_field(&mut s.location, &mut issues),
                "privacy.files" => bool_field(&mut s.files, &mut issues),
                // Recorded so validation can report it; sanitize
                // forces it back off.
                "privacy.telemetry" => bool_field(&mut s.telemetry, &mut issues),
                "diagnostics.local_reports" => {
                    bool_field(&mut s.diagnostics.local_reports, &mut issues)
                }
                "diagnostics.retention_days" => match value.parse::<i64>() {
                    Ok(n) => s.diagnostics.retention_days = n.clamp(0, i64::from(u16::MAX)) as u16,
                    Err(_) => issues.push(Issue::warn(
                        "config-invalid-number",
                        format!("{key}={value:?} is not a number; keeping the default"),
                    )),
                },
                "activity.enabled" => bool_field(&mut s.activity.enabled, &mut issues),
                "activity.retention_days" => match value.parse::<i64>() {
                    Ok(n) => s.activity.retention_days = n.clamp(0, i64::from(u16::MAX)) as u16,
                    Err(_) => issues.push(Issue::warn(
                        "config-invalid-number",
                        format!("{key}={value:?} is not a number; keeping the default"),
                    )),
                },
                "activity.max_entries" => match value.parse::<i64>() {
                    Ok(n) => s.activity.max_entries = n.clamp(0, 1_000_000) as usize,
                    Err(_) => issues.push(Issue::warn(
                        "config-invalid-number",
                        format!("{key}={value:?} is not a number; keeping the default"),
                    )),
                },
                "security.auto_lock_minutes" => match value.parse::<i64>() {
                    Ok(n) => s.auto_lock_minutes = n.clamp(0, i64::from(u16::MAX)) as u16,
                    Err(_) => issues.push(Issue::warn(
                        "config-invalid-number",
                        format!("{key}={value:?} is not a number; keeping the default"),
                    )),
                },
                "security.require_password_on_wake" => {
                    bool_field(&mut s.require_password_on_wake, &mut issues)
                }
                "privacy.default_policy.camera"
                | "privacy.default_policy.microphone"
                | "privacy.default_policy.location"
                | "privacy.default_policy.files" => {
                    let kind =
                        PermissionKind::from_key(key.trim_start_matches("privacy.default_policy."))
                            .expect("static config key");
                    if let Err(issue) = s.set_default_policy_key(kind, value) {
                        issues.push(Issue::warn(
                            "config-invalid-default-policy",
                            format!("{key}={value:?} ignored: {}", issue.message),
                        ));
                    }
                }
                "privacy.access_log.enabled" => bool_field(&mut s.access_log_enabled, &mut issues),
                "privacy.access_log.retention_days" => match value.parse::<i64>() {
                    Ok(n) => s.access_log_retention_days = n.clamp(0, i64::from(u16::MAX)) as u16,
                    Err(_) => issues.push(Issue::warn(
                        "config-invalid-number",
                        format!("{key}={value:?} is not a number; keeping the default"),
                    )),
                },
                "app_permission" => {
                    let parts: Vec<&str> = value.split(':').collect();
                    let parsed = (|| {
                        if parts.len() < 3 || parts.len() > 4 {
                            return None;
                        }
                        let kind = PermissionKind::from_key(parts[1])?;
                        let decision = Decision::from_key(parts[2])?;
                        let scope = match parts.get(3) {
                            Some(sc) => Some(FileScope::from_key(sc)?),
                            None => None,
                        };
                        Some((parts[0].trim().to_string(), kind, decision, scope))
                    })();
                    match parsed {
                        Some((app_id, kind, decision, scope)) => s.app_grants.push(AppGrant {
                            app_id,
                            kind,
                            decision,
                            scope,
                        }),
                        None => issues.push(Issue::warn(
                            "config-invalid-app-permission",
                            format!("app_permission={value:?} was ignored"),
                        )),
                    }
                }
                "agent_permission" => {
                    let parts: Vec<&str> = value.split(':').collect();
                    let parsed = (|| {
                        if parts.len() < 2 || parts.len() > 3 {
                            return None;
                        }
                        let capability = AgentCapability::from_key(parts[0])?;
                        let decision = AgentDecision::from_key(parts[1])?;
                        let expires_unix = match parts.get(2) {
                            Some(e) => Some(e.trim().parse::<i64>().ok()?),
                            None => None,
                        };
                        Some(AgentGrant {
                            capability,
                            decision,
                            expires_unix,
                        })
                    })();
                    match parsed {
                        // A persisted allow_once would resurrect a
                        // one-time grant on every reload; refuse it.
                        Some(g) if g.decision == AgentDecision::AllowOnce => {
                            issues.push(Issue::warn(
                                "config-allow-once-not-persisted",
                                format!("agent_permission={value:?} ignored: allow_once is never persisted"),
                            ));
                        }
                        Some(g) => s.agent_grants.push(g),
                        None => issues.push(Issue::warn(
                            "config-invalid-agent-permission",
                            format!("agent_permission={value:?} was ignored"),
                        )),
                    }
                }
                _ => issues.push(Issue::warn(
                    "config-unknown-key",
                    format!("unknown key {key:?} was ignored"),
                )),
            }
        }
        issues.extend(s.sanitize(now_unix));
        (s, issues)
    }

    /// Serialize preferences and grants. Runtime state (probe
    /// status, activity entries, audit, undo) is intentionally
    /// excluded; telemetry is written as the locked `false` it
    /// always effectively is.
    pub fn to_config_text(&self) -> String {
        let mut out = String::from("# Crabby privacy & security settings\n");
        out.push_str(&format!("privacy.camera={}\n", self.camera));
        out.push_str(&format!("privacy.microphone={}\n", self.microphone));
        out.push_str(&format!("privacy.location={}\n", self.location));
        out.push_str(&format!("privacy.files={}\n", self.files));
        out.push_str("privacy.telemetry=false\n");
        out.push_str(&format!(
            "diagnostics.local_reports={}\n",
            self.diagnostics.local_reports
        ));
        out.push_str(&format!(
            "diagnostics.retention_days={}\n",
            self.diagnostics.retention_days
        ));
        out.push_str(&format!("activity.enabled={}\n", self.activity.enabled));
        out.push_str(&format!(
            "activity.retention_days={}\n",
            self.activity.retention_days
        ));
        out.push_str(&format!(
            "activity.max_entries={}\n",
            self.activity.max_entries
        ));
        out.push_str(&format!(
            "security.auto_lock_minutes={}\n",
            self.auto_lock_minutes
        ));
        for kind in PermissionKind::ALL {
            out.push_str(&format!(
                "privacy.default_policy.{}={}\n",
                kind.key(),
                self.default_policy(kind).key()
            ));
        }
        out.push_str(&format!(
            "privacy.access_log.enabled={}\n",
            self.access_log_enabled
        ));
        out.push_str(&format!(
            "privacy.access_log.retention_days={}\n",
            self.access_log_retention_days
        ));
        out.push_str(&format!(
            "security.require_password_on_wake={}\n",
            self.require_password_on_wake
        ));
        for g in &self.app_grants {
            out.push_str(&format!(
                "app_permission={}:{}:{}",
                g.app_id,
                g.kind.key(),
                g.decision.key()
            ));
            if let Some(scope) = g.scope {
                out.push_str(&format!(":{}", scope.key()));
            }
            out.push('\n');
        }
        for g in &self.agent_grants {
            out.push_str(&format!(
                "agent_permission={}:{}",
                g.capability.key(),
                g.decision.key()
            ));
            if let Some(exp) = g.expires_unix {
                out.push_str(&format!(":{exp}"));
            }
            out.push('\n');
        }
        out
    }
}

// ---------- row model the shell renders ----------

#[derive(Clone, Debug, PartialEq)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    /// Opens an internal `@settings/...` route; `status` is the
    /// probe-supplied state shown on the row.
    Link {
        target: &'static str,
        status: String,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: &'static str,
    pub section: &'static str,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
}

fn toggle_row(
    id: &'static str,
    section: &'static str,
    label: &str,
    desc: String,
    on: bool,
    locked: bool,
) -> Row {
    Row {
        id,
        section,
        label: label.into(),
        desc,
        kind: RowKind::Toggle { on, locked },
    }
}

impl PrivacySecuritySettings {
    pub fn rows(&self, now_unix: i64) -> Vec<Row> {
        let mut rows = Vec::new();
        for kind in PermissionKind::ALL {
            let allowed = self.apps_with(kind, Decision::Allow).len();
            rows.push(toggle_row(
                match kind {
                    PermissionKind::Camera => "privacy.camera",
                    PermissionKind::Microphone => "privacy.microphone",
                    PermissionKind::Location => "privacy.location",
                    PermissionKind::Files => "privacy.files",
                },
                "App permissions",
                &format!("{} access", kind.label()),
                format!("Master switch for all apps; {allowed} app(s) allowed individually"),
                self.global_enabled(kind),
                false,
            ));
        }
        for kind in PermissionKind::ALL {
            let overview = self.kind_overview(kind, now_unix);
            rows.push(Row {
                id: match kind {
                    PermissionKind::Camera => "privacy.default.camera",
                    PermissionKind::Microphone => "privacy.default.microphone",
                    PermissionKind::Location => "privacy.default.location",
                    PermissionKind::Files => "privacy.default.files",
                },
                section: "App permissions",
                label: format!("New apps: {} access", kind.label()),
                desc: format!(
                    "{}; {} allowed, {} denied, {} temporary grant(s), {} pending prompt(s)",
                    overview.default_policy.label(),
                    overview.allowed_apps,
                    overview.denied_apps,
                    overview.temp_grants,
                    overview.pending_prompts
                ),
                kind: RowKind::Info(overview.default_policy.key().into()),
            });
        }
        rows.push(toggle_row(
            "privacy.access_log.enabled",
            "Recent access",
            "Record recent permission access",
            format!(
                "Which app used camera, microphone, location or files; local only, kept {} day(s), no paths or content; {} recorded",
                self.access_log_retention_days,
                self.access_log.len()
            ),
            self.access_log_enabled,
            false,
        ));
        rows.push(Row {
            id: "privacy.access_log.clear",
            section: "Recent access",
            label: "Clear recent access".into(),
            desc: match self.recent_access(None, None, 1).first() {
                Some(e) => format!("Latest: {}", e.describe()),
                None => "Nothing recorded yet".into(),
            },
            kind: RowKind::Info(format!("{} entries", self.access_log.len())),
        });
        rows.push(toggle_row(
            "privacy.telemetry",
            "Telemetry & diagnostics",
            "Telemetry",
            "Crabby collects none. This cannot be turned on.".into(),
            false,
            true,
        ));
        rows.push(toggle_row(
            "diagnostics.local_reports",
            "Telemetry & diagnostics",
            "Local diagnostic reports",
            format!(
                "Stored on this device only, redacted, kept {} day(s); sharing always asks first",
                self.diagnostics.retention_days
            ),
            self.diagnostics.local_reports,
            false,
        ));
        rows.push(toggle_row(
            "activity.enabled",
            "Activity history",
            "Record activity history",
            format!(
                "Local only, kept {} day(s), up to {} entries; {} recorded",
                self.activity.retention_days,
                self.activity.max_entries,
                self.activity_entries.len()
            ),
            self.activity.enabled,
            false,
        ));
        rows.push(Row {
            id: "activity.clear",
            section: "Activity history",
            label: "Clear activity history".into(),
            desc: "Deletes every recorded entry on this device".into(),
            kind: RowKind::Info(format!("{} entries", self.activity_entries.len())),
        });
        for link in self.security_links(now_unix) {
            rows.push(Row {
                id: link.id,
                section: "Security status",
                label: link.label.into(),
                desc: link.desc,
                kind: RowKind::Link {
                    target: link.target,
                    status: link.status,
                },
            });
        }
        rows.push(Row {
            id: "security.auto_lock",
            section: "Security status",
            label: "Lock screen automatically".into(),
            desc: if self.require_password_on_wake {
                "Password required on wake".into()
            } else {
                "No password required on wake".into()
            },
            kind: RowKind::Info(if self.auto_lock_minutes == 0 {
                "Never".into()
            } else {
                format!("After {} min", self.auto_lock_minutes)
            }),
        });
        for cap in AgentCapability::ALL {
            let decision = self.agent_decision(cap, now_unix);
            rows.push(Row {
                id: match cap {
                    AgentCapability::ReadFiles => "agent.read_files",
                    AgentCapability::WriteFiles => "agent.write_files",
                    AgentCapability::DeleteFiles => "agent.delete_files",
                    AgentCapability::RunCommands => "agent.run_commands",
                    AgentCapability::NetworkAccess => "agent.network",
                    AgentCapability::SendMessages => "agent.send_messages",
                    AgentCapability::SpendMoney => "agent.spend_money",
                    AgentCapability::ChangeSettings => "agent.change_settings",
                    AgentCapability::UseCamera => "agent.camera",
                    AgentCapability::UseMicrophone => "agent.microphone",
                    AgentCapability::UseLocation => "agent.location",
                },
                section: "Agent permissions",
                label: cap.label().into(),
                desc: format!(
                    "{:?} risk{}; every decision is audited",
                    cap.risk(),
                    if cap.standing_allow_forbidden() {
                        ", no standing allow"
                    } else {
                        ""
                    }
                ),
                kind: RowKind::Info(match decision {
                    AgentDecision::Deny => "Denied".into(),
                    AgentDecision::Ask => "Ask each time".into(),
                    AgentDecision::Allow => "Allowed".into(),
                    AgentDecision::AllowOnce => "Allowed once".into(),
                }),
            });
        }
        rows
    }

    /// Apply a toggle-row interaction by id. Returns a status
    /// line; locked and non-toggle rows are explanatory no-ops.
    /// The caller persists `to_config_text()` afterwards.
    pub fn apply_toggle(&mut self, id: &str) -> String {
        let on_off = |b: bool| if b { "on" } else { "off" };
        match id {
            "privacy.camera" | "privacy.microphone" | "privacy.location" | "privacy.files" => {
                let kind = PermissionKind::from_key(id.trim_start_matches("privacy."))
                    .expect("static row id");
                let on = !self.global_enabled(kind);
                self.set_global(kind, on);
                format!("{} access {}", kind.label(), on_off(on))
            }
            "privacy.telemetry" => "Telemetry is always off in Crabby".into(),
            "diagnostics.local_reports" => {
                self.diagnostics.local_reports = !self.diagnostics.local_reports;
                format!(
                    "Local diagnostic reports {}",
                    on_off(self.diagnostics.local_reports)
                )
            }
            "activity.enabled" => {
                self.activity.enabled = !self.activity.enabled;
                format!("Activity history {}", on_off(self.activity.enabled))
            }
            "activity.clear" => format!("Cleared {} activity entries", self.clear_activity()),
            "privacy.default.camera"
            | "privacy.default.microphone"
            | "privacy.default.location"
            | "privacy.default.files" => {
                let kind = PermissionKind::from_key(id.trim_start_matches("privacy.default."))
                    .expect("static row id");
                let next = match self.default_policy(kind) {
                    DefaultPolicy::Ask => DefaultPolicy::Deny,
                    DefaultPolicy::Deny => DefaultPolicy::Ask,
                };
                self.set_default_policy(kind, next);
                format!("New apps: {} access - {}", kind.label(), next.label())
            }
            "privacy.access_log.enabled" => {
                self.access_log_enabled = !self.access_log_enabled;
                format!(
                    "Recent permission access recording {}",
                    on_off(self.access_log_enabled)
                )
            }
            "privacy.access_log.clear" => {
                format!("Cleared {} recent-access entries", self.clear_access_log())
            }
            _ => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    #[test]
    fn defaults_are_private() {
        let s = PrivacySecuritySettings::default();
        for kind in PermissionKind::ALL {
            assert!(!s.global_enabled(kind), "{kind:?} must start off");
            assert_eq!(
                s.check_app("org.example.App", kind, None),
                Access::DeniedGlobalOff
            );
        }
        assert!(!s.effective_telemetry());
        assert!(!s.diagnostics.local_reports);
        assert!(s.diagnostics.share_requires_consent && s.diagnostics.redact_paths);
        assert!(!s.activity.enabled);
        assert!(s.require_password_on_wake);
        for cap in AgentCapability::ALL {
            assert_eq!(
                s.agent_decision(cap, NOW),
                AgentDecision::Deny,
                "{cap:?} must deny by default"
            );
        }
    }

    #[test]
    fn app_permissions_global_gate_and_scope() {
        let mut s = PrivacySecuritySettings::default();
        s.set_app_permission(
            "org.example.Camera",
            PermissionKind::Camera,
            Decision::Allow,
            None,
        )
        .unwrap();
        // Grant is inert while the master switch is off.
        assert_eq!(
            s.check_app("org.example.Camera", PermissionKind::Camera, None),
            Access::DeniedGlobalOff
        );
        s.set_global(PermissionKind::Camera, true);
        assert_eq!(
            s.check_app("org.example.Camera", PermissionKind::Camera, None),
            Access::Allowed
        );
        assert_eq!(
            s.check_app("org.other.App", PermissionKind::Camera, None),
            Access::AskFirst
        );
        s.set_app_permission(
            "org.other.App",
            PermissionKind::Camera,
            Decision::Deny,
            None,
        )
        .unwrap();
        assert_eq!(
            s.check_app("org.other.App", PermissionKind::Camera, None),
            Access::DeniedByUser
        );
        // Files: scope required, scope enforced, Home covers sub-areas.
        assert!(s
            .set_app_permission(
                "org.example.Files",
                PermissionKind::Files,
                Decision::Allow,
                None
            )
            .is_err());
        s.set_app_permission(
            "org.example.Files",
            PermissionKind::Files,
            Decision::Allow,
            Some(FileScope::Documents),
        )
        .unwrap();
        s.set_global(PermissionKind::Files, true);
        assert_eq!(
            s.check_app(
                "org.example.Files",
                PermissionKind::Files,
                Some("documents")
            ),
            Access::Allowed
        );
        assert_eq!(
            s.check_app(
                "org.example.Files",
                PermissionKind::Files,
                Some("downloads")
            ),
            Access::DeniedOutsideScope
        );
        assert!(FileScope::Home.covers("pictures") && !FileScope::Home.covers("system"));
        assert!(FileScope::FullDisk.covers("system"));
        // Invalid ids and stray scopes are rejected, revocation works.
        assert!(s
            .set_app_permission("../evil", PermissionKind::Camera, Decision::Allow, None)
            .is_err());
        assert!(s
            .set_app_permission(
                "org.example.Camera",
                PermissionKind::Camera,
                Decision::Allow,
                Some(FileScope::Home)
            )
            .is_err());
        assert_eq!(s.revoke_all_for_app("org.example.Camera"), 1);
        assert!(s.revoke_app_permission("org.other.App", PermissionKind::Camera));
        assert!(!valid_app_id("has space") && !valid_app_id(".hidden") && valid_app_id("firefox"));
    }

    #[test]
    fn telemetry_and_diagnostics_are_locked() {
        let mut s = PrivacySecuritySettings::default();
        assert!(s.set_telemetry(true).is_err());
        assert!(!s.telemetry && !s.effective_telemetry());
        assert!(s.set_telemetry(false).is_ok());
        // Even direct field tampering is coerced by sanitize.
        s.telemetry = true;
        s.diagnostics.share_requires_consent = false;
        s.diagnostics.redact_paths = false;
        let issues = s.sanitize(NOW);
        assert!(!s.telemetry);
        assert!(s.diagnostics.share_requires_consent && s.diagnostics.redact_paths);
        assert!(issues.iter().any(|i| i.code == "telemetry-locked"));
        assert_eq!(
            s.apply_toggle("privacy.telemetry"),
            "Telemetry is always off in Crabby"
        );
    }

    #[test]
    fn activity_history_off_by_default_prunes_and_clears() {
        let mut s = PrivacySecuritySettings::default();
        assert!(!s.record_activity(NOW, "files", "opened report.txt"));
        assert!(s.activity_entries().is_empty());
        s.activity.enabled = true;
        s.activity.retention_days = 1;
        s.activity.max_entries = 10;
        assert!(s.record_activity(NOW - 2 * 86_400, "files", "old entry"));
        // Recording a fresh entry prunes the expired one.
        assert!(s.record_activity(NOW, "files", "token=abc123 opened x"));
        assert_eq!(s.activity_entries().len(), 1);
        assert!(!s.activity_entries()[0].summary.contains("abc123"));
        for i in 0..15 {
            s.record_activity(NOW, "apps", &format!("launch {i}"));
        }
        assert_eq!(s.activity_entries().len(), 10);
        assert_eq!(s.clear_activity(), 10);
        assert!(s.activity_entries().is_empty());
    }

    #[test]
    fn agent_deny_default_audit_allow_once_and_undo() {
        let mut s = PrivacySecuritySettings::default();
        s.set_global(PermissionKind::Files, true);
        // Deny by default, and the denial is audited.
        assert_eq!(
            s.authorize_agent(
                "agent-a",
                AgentCapability::WriteFiles,
                "write notes.txt",
                NOW
            ),
            AuditOutcome::Denied
        );
        assert_eq!(s.audit_log().len(), 1);
        assert_eq!(s.audit_log()[0].outcome, AuditOutcome::Denied);
        // Critical capabilities cannot hold a standing allow.
        assert!(s
            .set_agent_permission(AgentCapability::DeleteFiles, AgentDecision::Allow, None)
            .is_err());
        assert!(s
            .set_agent_permission(AgentCapability::SpendMoney, AgentDecision::Allow, None)
            .is_err());
        // Ask -> pending; AllowOnce -> allowed exactly once.
        s.set_agent_permission(AgentCapability::DeleteFiles, AgentDecision::Ask, None)
            .unwrap();
        assert_eq!(
            s.authorize_agent("agent-a", AgentCapability::DeleteFiles, "delete tmp", NOW),
            AuditOutcome::PendingConfirmation
        );
        s.set_agent_permission(AgentCapability::DeleteFiles, AgentDecision::AllowOnce, None)
            .unwrap();
        assert_eq!(
            s.authorize_agent("agent-a", AgentCapability::DeleteFiles, "delete tmp", NOW),
            AuditOutcome::Allowed
        );
        assert_eq!(
            s.authorize_agent("agent-a", AgentCapability::DeleteFiles, "delete tmp", NOW),
            AuditOutcome::Denied
        );
        // Sensor capability is gated by the global master switch
        // even with a standing allow.
        s.set_agent_permission(AgentCapability::UseCamera, AgentDecision::Allow, None)
            .unwrap();
        assert_eq!(
            s.authorize_agent("agent-a", AgentCapability::UseCamera, "photo", NOW),
            AuditOutcome::Denied
        );
        s.set_global(PermissionKind::Camera, true);
        assert_eq!(
            s.authorize_agent("agent-a", AgentCapability::UseCamera, "photo", NOW),
            AuditOutcome::Allowed
        );
        // Expired grants deny.
        s.set_agent_permission(
            AgentCapability::NetworkAccess,
            AgentDecision::Allow,
            Some(NOW - 1),
        )
        .unwrap();
        assert_eq!(
            s.agent_decision(AgentCapability::NetworkAccess, NOW),
            AgentDecision::Deny
        );
        // Undo: one-shot, expiry-aware, audited.
        let id = s.record_agent_action(
            "agent-a",
            AgentCapability::WriteFiles,
            "renamed a.txt to b.txt password=hunter2",
            Some("rename b.txt back to a.txt"),
            true,
            NOW,
            Some(NOW + 3600),
        );
        assert_eq!(s.undoable(NOW).len(), 1);
        assert!(!s.undoable(NOW)[0].summary.contains("hunter2"));
        let undone = s.undo(id, NOW + 10).unwrap();
        assert!(undone.undone);
        assert_eq!(s.undo(id, NOW + 20), Err(UndoError::AlreadyUndone));
        assert_eq!(s.undo(999_999, NOW), Err(UndoError::NotFound));
        let id2 = s.record_agent_action(
            "agent-a",
            AgentCapability::WriteFiles,
            "moved c.txt",
            Some("move c.txt back"),
            true,
            NOW,
            Some(NOW + 60),
        );
        assert_eq!(s.undo(id2, NOW + 61), Err(UndoError::Expired));
        // Failed actions are audited but never undoable.
        s.record_agent_action(
            "agent-a",
            AgentCapability::WriteFiles,
            "write failed",
            Some("nothing"),
            false,
            NOW,
            None,
        );
        assert!(s.undoable(NOW + 61).is_empty());
        assert!(s
            .audit_log()
            .iter()
            .any(|e| e.outcome == AuditOutcome::Undone));
        // Sequence numbers are monotonic.
        assert!(s.audit_log().windows(2).all(|w| w[0].seq < w[1].seq));
    }

    #[test]
    fn protection_health_and_links() {
        let mut s = PrivacySecuritySettings::default();
        let (health, _) = s.protection_health(NOW);
        assert_eq!(health, Health::Unknown);
        s.protection.firewall = ServiceState::Off;
        assert_eq!(s.protection_health(NOW).0, Health::Critical);
        s.protection.firewall = ServiceState::On;
        s.protection.antivirus = ServiceState::On;
        s.protection.antivirus_name = "ClamAV".into();
        // On but never scanned: warning, not good.
        assert_eq!(s.protection_health(NOW).0, Health::Warning);
        s.protection.last_scan_unix = Some(NOW - 3600);
        s.protection.definitions_updated_unix = Some(NOW - 3600);
        s.encryption.disk = EncryptionState::Encrypted;
        s.encryption.algorithm = "LUKS2".into();
        // Encrypted without confirmed recovery backup: warning.
        assert_eq!(s.protection_health(NOW).0, Health::Warning);
        s.encryption.recovery_key_backed_up = true;
        assert_eq!(s.protection_health(NOW).0, Health::Good);
        assert!(s.encryption_summary().contains("LUKS2"));
        // Stale scan drops back to warning.
        s.protection.last_scan_unix = Some(NOW - SCAN_STALE_SECS - 1);
        assert_eq!(s.protection_health(NOW).0, Health::Warning);
        let links = s.security_links(NOW);
        assert_eq!(links.len(), 5);
        assert!(links.iter().all(|l| l.target.starts_with("@settings/")));
        assert!(links
            .iter()
            .any(|l| l.id == "security.firewall" && l.status == "On"));
        assert!(links
            .iter()
            .any(|l| l.id == "security.antivirus" && l.desc.contains("ClamAV")));
    }

    #[test]
    fn config_round_trip() {
        let mut s = PrivacySecuritySettings::default();
        s.camera = true;
        s.files = true;
        s.diagnostics.local_reports = true;
        s.activity.enabled = true;
        s.activity.retention_days = 90;
        s.auto_lock_minutes = 15;
        s.set_app_permission(
            "org.example.Files",
            PermissionKind::Files,
            Decision::Allow,
            Some(FileScope::Documents),
        )
        .unwrap();
        s.set_app_permission(
            "org.example.Cam",
            PermissionKind::Camera,
            Decision::Deny,
            None,
        )
        .unwrap();
        s.set_agent_permission(AgentCapability::ReadFiles, AgentDecision::Ask, None)
            .unwrap();
        s.set_agent_permission(
            AgentCapability::NetworkAccess,
            AgentDecision::Allow,
            Some(NOW + 86_400),
        )
        .unwrap();
        let (back, issues) = PrivacySecuritySettings::parse_config(&s.to_config_text(), NOW);
        assert!(
            issues.iter().all(|i| i.severity == Severity::Info),
            "unexpected issues: {issues:?}"
        );
        assert_eq!(back.to_config_text(), s.to_config_text());
        assert_eq!(back.app_grants(), s.app_grants());
        assert_eq!(back.agent_grants(), s.agent_grants());
    }

    #[test]
    fn config_validation_coerces_unsafe_input() {
        let text = "\
privacy.telemetry=true
privacy.camera=maybe
diagnostics.retention_days=9999
activity.retention_days=-3
activity.max_entries=2
security.auto_lock_minutes=99999
app_permission=../evil:camera:allow
app_permission=org.example.Files:files:allow
app_permission=org.example.Files:files:allow:full_disk
app_permission=org.example.Cam:camera:allow:home
app_permission=garbage
agent_permission=delete_files:allow
agent_permission=spend_money:allow_once
agent_permission=bogus:allow
unknown.key=1
not a config line
";
        let (s, issues) = PrivacySecuritySettings::parse_config(text, NOW);
        assert!(!s.telemetry && !s.effective_telemetry());
        assert!(!s.camera, "invalid bool keeps the off default");
        assert_eq!(s.diagnostics.retention_days, 90);
        assert_eq!(s.activity.retention_days, 1);
        assert_eq!(s.activity.max_entries, 10);
        assert_eq!(s.auto_lock_minutes, 240);
        // Invalid app dropped; duplicate grants merge
        // most-restrictively (proof12: appended full_disk
        // cannot widen the first grant); stray scope stripped.
        assert_eq!(s.app_grants().len(), 2);
        let files = s
            .app_grants()
            .iter()
            .find(|g| g.app_id == "org.example.Files")
            .unwrap();
        assert_eq!(files.scope, None);
        let cam = s
            .app_grants()
            .iter()
            .find(|g| g.app_id == "org.example.Cam")
            .unwrap();
        assert_eq!(cam.scope, None);
        // Critical standing allow downgraded to ask; persisted
        // allow_once refused (proof12), so spend asks.
        assert_eq!(
            s.agent_decision(AgentCapability::DeleteFiles, NOW),
            AgentDecision::Ask
        );
        assert_eq!(
            s.agent_decision(AgentCapability::SpendMoney, NOW),
            AgentDecision::Deny
        );
        for code in [
            "telemetry-locked",
            "config-invalid-bool",
            "invalid-app-id",
            "files-full-disk",
            "config-allow-once-not-persisted",
            "agent-standing-allow-forbidden",
            "config-unknown-key",
            "config-malformed-line",
        ] {
            assert!(
                issues.iter().any(|i| i.code == code),
                "missing issue {code}: {issues:?}"
            );
        }
    }

    #[test]
    fn rows_cover_every_area_and_toggles_apply() {
        let mut s = PrivacySecuritySettings::default();
        let rows = s.rows(NOW);
        for section in [
            "App permissions",
            "Telemetry & diagnostics",
            "Activity history",
            "Security status",
            "Agent permissions",
        ] {
            assert!(
                rows.iter().any(|r| r.section == section),
                "missing {section}"
            );
        }
        let telemetry = rows.iter().find(|r| r.id == "privacy.telemetry").unwrap();
        assert_eq!(
            telemetry.kind,
            RowKind::Toggle {
                on: false,
                locked: true
            }
        );
        assert_eq!(
            rows.iter()
                .filter(|r| r.section == "Agent permissions")
                .count(),
            AgentCapability::ALL.len()
        );
        assert!(rows
            .iter()
            .any(|r| matches!(&r.kind, RowKind::Link { target, .. } if *target == "@settings/privacy-security/firewall")));
        assert_eq!(s.apply_toggle("privacy.camera"), "Camera access on");
        assert!(s.camera);
        assert_eq!(s.apply_toggle("privacy.camera"), "Camera access off");
        assert_eq!(s.apply_toggle("activity.enabled"), "Activity history on");
        assert_eq!(s.apply_toggle("bogus.id"), "");
    }

    #[test]
    fn redaction_masks_secrets_and_truncates() {
        assert_eq!(
            redact_summary("login password=hunter2 ok"),
            "login password=[redacted] ok"
        );
        assert_eq!(
            redact_summary("Authorization: Bearer abc.def"),
            "Authorization: [redacted]"
        );
        assert_eq!(
            redact_summary("token: abc123 done"),
            "token: [redacted] done"
        );
        assert!(!redact_summary(&"x ".repeat(200)).chars().count() > 160);
        assert_eq!(redact_summary("plain summary"), "plain summary");
    }

    // ----- Leap-9: default policies, temp grants, prompts, access log -----

    fn cam_on() -> PrivacySecuritySettings {
        let mut s = PrivacySecuritySettings::default();
        s.set_global(PermissionKind::Camera, true);
        s
    }

    #[test]
    fn default_policy_ask_then_deny_never_allow() {
        let mut s = cam_on();
        assert_eq!(s.default_policy(PermissionKind::Camera), DefaultPolicy::Ask);
        assert_eq!(
            s.check_app("org.example.App", PermissionKind::Camera, None),
            Access::AskFirst
        );
        s.set_default_policy(PermissionKind::Camera, DefaultPolicy::Deny);
        assert_eq!(
            s.check_app("org.example.App", PermissionKind::Camera, None),
            Access::DeniedByDefault
        );
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW),
            Access::DeniedByDefault
        );
        // "allow" is not a default policy, by key or by config.
        assert!(s
            .set_default_policy_key(PermissionKind::Camera, "allow")
            .is_err());
        assert_eq!(
            s.default_policy(PermissionKind::Camera),
            DefaultPolicy::Deny
        );
        let (parsed, issues) =
            PrivacySecuritySettings::parse_config("privacy.default_policy.camera=allow\n", NOW);
        assert_eq!(
            parsed.default_policy(PermissionKind::Camera),
            DefaultPolicy::Ask
        );
        assert!(issues
            .iter()
            .any(|i| i.code == "config-invalid-default-policy"));
        // A standing grant still wins over a deny default.
        s.set_app_permission(
            "org.example.App",
            PermissionKind::Camera,
            Decision::Allow,
            None,
        )
        .unwrap();
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW),
            Access::Allowed
        );
    }

    #[test]
    fn temporary_minutes_grant_expires_and_is_inert_when_global_off() {
        let mut s = cam_on();
        s.grant_temporary_minutes("org.example.App", PermissionKind::Camera, None, 15, NOW)
            .unwrap();
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW + 60),
            Access::Allowed
        );
        assert_eq!(
            s.check_app_at(
                "org.example.App",
                PermissionKind::Camera,
                None,
                NOW + 15 * 60
            ),
            Access::AskFirst
        );
        // Global off beats a live temporary grant.
        s.set_global(PermissionKind::Camera, false);
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW + 60),
            Access::DeniedGlobalOff
        );
        // Standing deny beats a live temporary grant.
        s.set_global(PermissionKind::Camera, true);
        s.set_app_permission(
            "org.example.App",
            PermissionKind::Camera,
            Decision::Deny,
            None,
        )
        .unwrap();
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW + 60),
            Access::DeniedByUser
        );
        assert!(s.revoke_temporary("org.example.App", PermissionKind::Camera));
        assert!(!s.revoke_temporary("org.example.App", PermissionKind::Camera));
    }

    #[test]
    fn temporary_grant_bounds_are_clamped_and_validated() {
        let mut s = cam_on();
        s.grant_temporary_minutes(
            "org.example.App",
            PermissionKind::Camera,
            None,
            100_000,
            NOW,
        )
        .unwrap();
        assert_eq!(
            s.temp_grants()[0].seconds_left(NOW),
            Some(MAX_TEMP_GRANT_SECS)
        );
        assert!(s
            .grant_temporary_minutes("../evil", PermissionKind::Camera, None, 5, NOW)
            .is_err());
        assert!(s
            .grant_temporary_uses("org.example.App", PermissionKind::Files, None, 1, NOW)
            .is_err());
        assert!(s
            .grant_temporary_uses(
                "org.example.App",
                PermissionKind::Camera,
                Some(FileScope::Home),
                1,
                NOW
            )
            .is_err());
    }

    #[test]
    fn request_access_prompts_dedupes_and_logs() {
        let mut s = cam_on();
        let first = s.request_access("org.example.App", PermissionKind::Camera, None, NOW);
        let AccessRequest::Prompt(prompt) = first else {
            panic!("expected prompt, got {first:?}");
        };
        assert!(prompt.question().contains("camera"));
        // Same app asking again reuses the queued prompt.
        let again = s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 1);
        assert_eq!(again, AccessRequest::Prompt(prompt.clone()));
        assert_eq!(s.pending_prompts().len(), 1);
        assert_eq!(s.access_log().len(), 1);
        assert_eq!(s.access_log()[0].outcome, AccessOutcome::Prompted);
        // Deny once: prompt consumed, nothing stored, asks again.
        assert_eq!(
            s.resolve_prompt(prompt.id, PromptChoice::DenyOnce, None, NOW + 2)
                .unwrap(),
            Access::AskFirst
        );
        assert!(s.app_grants().is_empty() && s.temp_grants().is_empty());
        assert!(matches!(
            s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 3),
            AccessRequest::Prompt(_)
        ));
    }

    #[test]
    fn resolve_allow_once_consumes_exactly_one_use() {
        let mut s = cam_on();
        let AccessRequest::Prompt(prompt) =
            s.request_access("org.example.App", PermissionKind::Camera, None, NOW)
        else {
            panic!("expected prompt");
        };
        assert_eq!(
            s.resolve_prompt(prompt.id, PromptChoice::AllowOnce, None, NOW + 1)
                .unwrap(),
            Access::Allowed
        );
        // Peeking does not burn the use.
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW + 2),
            Access::Allowed
        );
        assert_eq!(
            s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 3),
            AccessRequest::Allowed
        );
        // The one use is spent: back to prompting.
        assert!(matches!(
            s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 4),
            AccessRequest::Prompt(_)
        ));
        let outcomes: Vec<AccessOutcome> = s.access_log().iter().map(|e| e.outcome).collect();
        assert!(outcomes.contains(&AccessOutcome::AllowedTemporary));
    }

    #[test]
    fn resolve_always_writes_standing_grant_and_deny_always_sticks() {
        let mut s = cam_on();
        let AccessRequest::Prompt(p) =
            s.request_access("org.example.App", PermissionKind::Camera, None, NOW)
        else {
            panic!("expected prompt");
        };
        s.resolve_prompt(p.id, PromptChoice::AllowAlways, None, NOW)
            .unwrap();
        assert_eq!(
            s.app_decision("org.example.App", PermissionKind::Camera),
            Decision::Allow
        );
        let AccessRequest::Prompt(p) =
            s.request_access("org.other.App", PermissionKind::Camera, None, NOW)
        else {
            panic!("expected prompt");
        };
        s.resolve_prompt(p.id, PromptChoice::DenyAlways, None, NOW)
            .unwrap();
        assert_eq!(
            s.request_access("org.other.App", PermissionKind::Camera, None, NOW + 1),
            AccessRequest::Denied(Access::DeniedByUser)
        );
    }

    #[test]
    fn prompt_expiry_and_missing_scope_keep_prompt_answerable() {
        let mut s = PrivacySecuritySettings::default();
        s.set_global(PermissionKind::Files, true);
        let AccessRequest::Prompt(p) = s.request_access(
            "org.example.App",
            PermissionKind::Files,
            Some("documents"),
            NOW,
        ) else {
            panic!("expected prompt");
        };
        // Allowing files without a scope fails and keeps the prompt.
        assert!(s
            .resolve_prompt(p.id, PromptChoice::AllowAlways, None, NOW + 1)
            .is_err());
        assert_eq!(s.pending_prompts().len(), 1);
        assert_eq!(
            s.resolve_prompt(
                p.id,
                PromptChoice::AllowAlways,
                Some(FileScope::Documents),
                NOW + 2
            )
            .unwrap(),
            Access::Allowed
        );
        // Expired prompts cannot be answered.
        let AccessRequest::Prompt(p) =
            s.request_access("org.other.App", PermissionKind::Files, Some("home"), NOW)
        else {
            panic!("expected prompt");
        };
        let err = s
            .resolve_prompt(
                p.id,
                PromptChoice::AllowOnce,
                Some(FileScope::Home),
                NOW + PROMPT_TTL_SECS,
            )
            .unwrap_err();
        assert_eq!(err.code, "prompt-expired");
        assert!(s.pending_prompts().is_empty());
        assert_eq!(
            s.resolve_prompt(9999, PromptChoice::DenyOnce, None, NOW)
                .unwrap_err()
                .code,
            "prompt-not-found"
        );
    }

    #[test]
    fn prompt_flood_is_capped() {
        let mut s = cam_on();
        for i in 0..MAX_PENDING_PROMPTS {
            let app = format!("org.example.App{i}");
            assert!(matches!(
                s.request_access(&app, PermissionKind::Camera, None, NOW),
                AccessRequest::Prompt(_)
            ));
        }
        assert_eq!(
            s.request_access("org.example.OneMore", PermissionKind::Camera, None, NOW),
            AccessRequest::Denied(Access::AskFirst)
        );
        assert_eq!(s.pending_prompts().len(), MAX_PENDING_PROMPTS);
    }

    #[test]
    fn access_log_records_no_paths_and_respects_switch() {
        let mut s = cam_on();
        s.set_app_permission(
            "org.example.App",
            PermissionKind::Camera,
            Decision::Allow,
            None,
        )
        .unwrap();
        assert_eq!(
            s.request_access(
                "org.example.App",
                PermissionKind::Camera,
                Some("/home/user/secret"),
                NOW
            ),
            AccessRequest::Allowed
        );
        assert_eq!(s.access_log()[0].area, None);
        s.access_log_enabled = false;
        s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 1);
        assert_eq!(s.access_log().len(), 1);
        assert_eq!(s.clear_access_log(), 1);
        assert!(s.access_log().is_empty());
    }

    #[test]
    fn access_log_prunes_by_retention_and_cap() {
        let mut s = cam_on();
        s.access_log_retention_days = 7;
        s.record_access(
            NOW - 8 * 86_400,
            "org.old.App",
            PermissionKind::Camera,
            AccessOutcome::Allowed,
            None,
        );
        assert_eq!(s.prune_access_log(NOW), 1);
        assert!(s.access_log().is_empty());
        for i in 0..(MAX_ACCESS_ENTRIES + 5) {
            s.record_access(
                NOW + i as i64,
                "org.example.App",
                PermissionKind::Camera,
                AccessOutcome::Allowed,
                None,
            );
        }
        assert_eq!(s.access_log().len(), MAX_ACCESS_ENTRIES);
    }

    #[test]
    fn recent_access_usage_and_overview_rollups() {
        let mut s = cam_on();
        s.set_global(PermissionKind::Microphone, true);
        s.set_app_permission(
            "org.example.App",
            PermissionKind::Camera,
            Decision::Allow,
            None,
        )
        .unwrap();
        s.request_access("org.example.App", PermissionKind::Camera, None, NOW);
        s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 10);
        s.request_access("org.other.App", PermissionKind::Microphone, None, NOW + 20);
        assert_eq!(
            s.apps_recently_using(PermissionKind::Camera, NOW),
            vec!["org.example.App"]
        );
        assert!(s
            .apps_recently_using(PermissionKind::Microphone, NOW)
            .is_empty());
        let usage = s.usage_summary(NOW);
        assert_eq!(usage[0].app_id, "org.example.App");
        assert_eq!(usage[0].allowed, 2);
        assert_eq!(usage[0].last_unix, NOW + 10);
        assert_eq!(s.recent_access(None, None, 1)[0].app_id, "org.other.App");
        assert_eq!(
            s.recent_access(Some(PermissionKind::Camera), None, 10)
                .len(),
            2
        );
        let overview = s.kind_overview(PermissionKind::Camera, NOW + 30);
        assert!(overview.global_on);
        assert_eq!(overview.allowed_apps, 1);
        assert_eq!(overview.last_access_unix, Some(NOW + 10));
        assert_eq!(s.permission_overview(NOW).len(), 4);
        let matrix = s.app_matrix("org.example.App", NOW + 30);
        assert_eq!(matrix.len(), 4);
        assert_eq!(matrix[0].decision, Decision::Allow);
        assert_eq!(s.known_app_ids(), vec!["org.example.App", "org.other.App"]);
    }

    #[test]
    fn config_round_trip_policies_and_access_log_not_transient_state() {
        let mut s = cam_on();
        s.set_default_policy(PermissionKind::Location, DefaultPolicy::Deny);
        s.access_log_enabled = false;
        s.access_log_retention_days = 30;
        s.grant_temporary_minutes("org.example.App", PermissionKind::Camera, None, 15, NOW)
            .unwrap();
        s.record_access(
            NOW,
            "org.example.App",
            PermissionKind::Camera,
            AccessOutcome::Allowed,
            None,
        );
        let text = s.to_config_text();
        assert!(text.contains("privacy.default_policy.location=deny"));
        assert!(text.contains("privacy.access_log.enabled=false"));
        // Temporary grants and the access log never persist.
        assert!(!text.contains("temporary"));
        let (parsed, issues) = PrivacySecuritySettings::parse_config(&text, NOW);
        assert!(
            issues.iter().all(|i| i.severity != Severity::Error),
            "{issues:?}"
        );
        assert_eq!(
            parsed.default_policy(PermissionKind::Location),
            DefaultPolicy::Deny
        );
        assert!(!parsed.access_log_enabled);
        assert_eq!(parsed.access_log_retention_days, 30);
        assert!(parsed.temp_grants().is_empty());
        assert!(parsed.access_log().is_empty());
        // Strict parsing: bad values are reported, defaults kept.
        let (parsed, issues) = PrivacySecuritySettings::parse_config(
            "privacy.access_log.retention_days=banana\nprivacy.default_policy.files=maybe\n",
            NOW,
        );
        assert_eq!(parsed.access_log_retention_days, 7);
        assert_eq!(
            parsed.default_policy(PermissionKind::Files),
            DefaultPolicy::Ask
        );
        assert_eq!(
            issues
                .iter()
                .filter(|i| i.code.starts_with("config-"))
                .count(),
            2
        );
    }

    #[test]
    fn sanitize_drops_unbounded_and_expired_temp_grants() {
        let mut s = cam_on();
        s.temp_grants.push(TempGrant {
            app_id: "org.example.App".into(),
            kind: PermissionKind::Camera,
            scope: None,
            expires_unix: None,
            uses_left: None,
            granted_unix: NOW,
        });
        s.grant_temporary_minutes("org.other.App", PermissionKind::Camera, None, 5, NOW - 3600)
            .unwrap();
        let issues = s.sanitize(NOW);
        assert!(issues.iter().any(|i| i.code == "temp-grant-unbounded"));
        assert!(s.temp_grants().is_empty());
    }

    #[test]
    fn reset_app_permissions_restores_private_defaults() {
        let mut s = cam_on();
        s.set_default_policy(PermissionKind::Camera, DefaultPolicy::Deny);
        s.set_app_permission(
            "org.example.App",
            PermissionKind::Camera,
            Decision::Allow,
            None,
        )
        .unwrap();
        s.grant_temporary_minutes("org.other.App", PermissionKind::Camera, None, 5, NOW)
            .unwrap();
        assert_eq!(s.reset_app_permissions(), (1, 1));
        assert_eq!(s.default_policy(PermissionKind::Camera), DefaultPolicy::Ask);
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW),
            Access::AskFirst
        );
        // Global switch untouched by the reset.
        assert!(s.camera);
    }

    #[test]
    fn rows_and_toggles_cover_policies_and_access_log() {
        let mut s = cam_on();
        s.request_access("org.example.App", PermissionKind::Camera, None, NOW);
        let rows = s.rows(NOW);
        for id in [
            "privacy.default.camera",
            "privacy.default.files",
            "privacy.access_log.enabled",
            "privacy.access_log.clear",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing row {id}");
        }
        assert!(s
            .apply_toggle("privacy.default.camera")
            .contains("Deny new apps"));
        assert_eq!(
            s.default_policy(PermissionKind::Camera),
            DefaultPolicy::Deny
        );
        assert!(s
            .apply_toggle("privacy.default.camera")
            .contains("Ask each new app"));
        assert_eq!(
            s.apply_toggle("privacy.access_log.enabled"),
            "Recent permission access recording off"
        );
        assert!(!s.access_log_enabled);
        assert!(s
            .apply_toggle("privacy.access_log.clear")
            .contains("Cleared 1"));
        assert!(s.access_log().is_empty());
    }

    #[test]
    fn privacy_nav_search_keywords_match() {
        assert_eq!(matches_privacy_query("").len(), PRIVACY_NAV.len());
        let hits = matches_privacy_query("recent camera");
        assert!(hits.iter().any(|e| e.id == "privacy.recent-access"));
        assert!(matches_privacy_query("telemetry")
            .iter()
            .any(|e| e.id == "privacy.diagnostics"));
        assert!(matches_privacy_query("nonexistentterm").is_empty());
        let keywords = privacy_search_keywords();
        for word in ["camera", "microphone", "location", "revoke", "telemetry"] {
            assert!(keywords.contains(&word), "missing keyword {word}");
        }
        for entry in PRIVACY_NAV {
            assert!(entry.route.starts_with("@settings/"), "{}", entry.id);
        }
    }

    #[test]
    fn prompt_choice_keys_round_trip() {
        for choice in [
            PromptChoice::AllowOnce,
            PromptChoice::AllowAlways,
            PromptChoice::DenyOnce,
            PromptChoice::DenyAlways,
        ] {
            assert_eq!(PromptChoice::from_key(choice.key()), Some(choice));
        }
        assert_eq!(PromptChoice::from_key("sometimes"), None);
        assert!(PromptChoice::AllowOnce.allows());
        assert!(!PromptChoice::DenyAlways.allows());
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply privacy & security settings to the host
// ---------------------------------------------------------------------
//
// Linux: GNOME privacy/screensaver/session/location gsettings
// with read-back, including the locked-off telemetry leg
// (`send-software-usage-stats false` is really written).
// Windows: CapabilityAccessManager ConsentStore Allow/Deny for
// camera/microphone/location + screensaver lock values; diagnostics
// is HKLM and refused. macOS: screensaver lock defaults + recent
// documents limit; camera/mic/location are TCC-protected and are
// refused by name, never scripted around.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_privacy_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &PrivacySecuritySettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            let priv_ = "org.gnome.desktop.privacy";
            a.gsettings_bool(runner, "camera", priv_, "disable-camera", !s.camera);
            a.gsettings_bool(
                runner,
                "microphone",
                priv_,
                "disable-microphone",
                !s.microphone,
            );
            a.gsettings_bool(
                runner,
                "activity history",
                priv_,
                "remember-recent-files",
                s.activity.enabled,
            );
            a.gsettings(
                runner,
                "recent files max age",
                priv_,
                "recent-files-max-age",
                &s.activity.retention_days.to_string(),
            );
            a.gsettings_bool(
                runner,
                "technical problem reports",
                priv_,
                "report-technical-problems",
                s.diagnostics.local_reports,
            );
            // Telemetry is locked off in the model; write that fact
            // to the host too instead of merely claiming it.
            a.gsettings_bool(
                runner,
                "software usage stats (telemetry locked off)",
                priv_,
                "send-software-usage-stats",
                false,
            );
            a.gsettings_bool(
                runner,
                "location services",
                "org.gnome.system.location",
                "enabled",
                s.location,
            );
            let saver = "org.gnome.desktop.screensaver";
            a.gsettings_bool(
                runner,
                "screen lock",
                saver,
                "lock-enabled",
                s.auto_lock_minutes > 0,
            );
            a.gsettings_bool(
                runner,
                "idle activation",
                saver,
                "idle-activation-enabled",
                s.auto_lock_minutes > 0,
            );
            a.gsettings(
                runner,
                "idle delay",
                "org.gnome.desktop.session",
                "idle-delay",
                &(u32::from(s.auto_lock_minutes) * 60).to_string(),
            );
            a.leg_refused(
                "files permission",
                "GNOME has no global files kill-switch; per-app portals decide",
            );
            a.leg_refused(
                "require password on wake",
                "GNOME lock always requires the password when lock is enabled",
            );
        }
        OsKind::Windows => {
            let consent = r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
            for (label, sub, on) in [
                ("camera", "webcam", s.camera),
                ("microphone", "microphone", s.microphone),
                ("location", "location", s.location),
            ] {
                let key = format!(r"{consent}\{sub}");
                a.reg_string(
                    runner,
                    label,
                    &key,
                    "Value",
                    if on { "Allow" } else { "Deny" },
                );
            }
            let desk = r"HKCU\Control Panel\Desktop";
            a.reg_string(
                runner,
                "screensaver timeout",
                desk,
                "ScreenSaveTimeOut",
                &(u32::from(s.auto_lock_minutes) * 60).to_string(),
            );
            a.reg_string(
                runner,
                "require password on wake",
                desk,
                "ScreenSaverIsSecure",
                if s.require_password_on_wake { "1" } else { "0" },
            );
            a.reg_dword(
                runner,
                "activity history (track programs)",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                "Start_TrackProgs",
                u32::from(s.activity.enabled),
            );
            a.leg_refused(
                "diagnostics / telemetry level",
                "Windows diagnostic data level is HKLM/policy (administrator)",
            );
            a.leg_refused(
                "files permission",
                "Windows has no global files ConsentStore switch Crabby can verify",
            );
        }
        OsKind::MacOs => {
            let saver = "com.apple.screensaver";
            a.defaults(
                runner,
                "screensaver idle time",
                saver,
                "idleTime",
                "-int",
                &(u32::from(s.auto_lock_minutes) * 60).to_string(),
            );
            a.defaults_bool(
                runner,
                "require password on wake",
                saver,
                "askForPassword",
                s.require_password_on_wake,
            );
            a.defaults(
                runner,
                "password delay",
                saver,
                "askForPasswordDelay",
                "-int",
                "0",
            );
            a.defaults(
                runner,
                "recent documents limit",
                "NSGlobalDomain",
                "NSRecentDocumentsLimit",
                "-int",
                &if s.activity.enabled {
                    s.activity.max_entries.min(50).to_string()
                } else {
                    "0".to_string()
                },
            );
            a.leg_refused(
                "camera / microphone / location",
                "TCC-protected on macOS; only System Settings can change them",
            );
            a.leg_refused(
                "diagnostics / telemetry",
                "macOS analytics sharing is System-Settings controlled",
            );
            a.leg_refused(
                "files permission",
                "macOS files access is per-app TCC; no global switch",
            );
        }
        OsKind::Other => {
            a.leg_refused("privacy & security", "no host backend known for this OS");
        }
    }
    a.finish("Privacy & security")
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_privacy_writes_locked_off_telemetry() {
        let s = PrivacySecuritySettings::default();
        let probe = apply_privacy_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(probe.attempted.iter().any(|a| a
            == &vec![
                "gsettings",
                "set",
                "org.gnome.desktop.privacy",
                "send-software-usage-stats",
                "false"
            ]));
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_privacy_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 10, "{}", out.message);
    }

    #[test]
    fn windows_consent_store_and_mac_tcc_refusals() {
        let mut s = PrivacySecuritySettings::default();
        s.camera = true;
        let mock = MockRunner::new().on(
            &["reg", "add",
              r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam",
              "/v", "Value", "/t", "REG_SZ", "/d", "Allow", "/f"],
            CommandOutput::ok(""),
        );
        let out = apply_privacy_with(&mock, OsKind::Windows, &s);
        assert_eq!(out.applied_legs, 1, "{}", out.message);
        assert!(out.message.contains("diagnostics"), "{}", out.message);

        let out = apply_privacy_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("TCC-protected"), "{}", out.message);

        let out = apply_privacy_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_duplicate_grants_most_restrictive_and_allow_once_not_persisted() {
        let text = "security.require_password_on_wake=true\nsecurity.require_password_on_wake=false\napp_permission=org.example.Cam:camera:deny\napp_permission=org.example.Cam:camera:allow\nagent_permission=network:deny\nagent_permission=network:allow\nagent_permission=spend_money:allow_once\n";
        let (s, _) = PrivacySecuritySettings::parse_config(text, 1_700_000_000);
        assert!(
            s.require_password_on_wake,
            "appended scalar weakened policy"
        );
        let cam = s
            .app_grants()
            .iter()
            .find(|g| g.app_id == "org.example.Cam")
            .unwrap();
        assert_eq!(cam.decision, Decision::Deny, "appended grant overrode deny");
        assert_eq!(
            s.agent_decision(AgentCapability::NetworkAccess, 1_700_000_000),
            AgentDecision::Deny
        );
        assert_ne!(
            s.agent_decision(AgentCapability::SpendMoney, 1_700_000_000),
            AgentDecision::AllowOnce,
            "persisted allow_once resurrected"
        );
    }
    #[test]
    fn proof12_redact_summary_spaced_json_option_forms() {
        for text in [
            "password = hunter2",
            "{\"password\":\"hunter2\"}",
            "--password=hunter2",
            "token: hunter2",
        ] {
            let out = redact_summary(text);
            assert!(!out.contains("hunter2"), "{text:?} leaked as {out:?}");
        }
    }
}
