//! Crabby Settings: System / Update model (About, Update, Recovery,
//! Remote Desktop, Clipboard, Multitasking, Agent).
//!
//! Pure `std`, no new dependencies, and deliberately not wired into
//! `lib.rs` yet: the shell integration is a separate, shared edit.
//! This module is the model the shell will render generically, in
//! the same spirit as `settings.rs`.
//!
//! Honesty rules, enforced by the types and tests below:
//! - About reads the real Linux system (`/etc/os-release`,
//!   `/proc/cpuinfo`, `/proc/meminfo`, DMI product strings). Serial
//!   numbers and machine UUIDs are never read or shown.
//! - There is no Crabby update server; the check backend at the
//!   bottom of this file queries the system package managers
//!   (apt/dnf/pacman/zypper + flatpak/snap, read-only) and only
//!   then reports [`CheckOutcome::Checked`]. The model-only entry
//!   point still reports Unavailable. It never fabricates
//!   "up to date" or an available version.
//! - Recovery produces a *plan* with confirmation gates; executing
//!   a system reset from this model is refused outright. Restore
//!   points and advanced startup are listed as unavailable with
//!   reasons, not as working buttons.
//! - Remote desktop has no server yet. The config is stored, the
//!   defaults are deny-by-default, and the only live readout is
//!   whether something already listens on the configured port
//!   (`/proc/net/tcp`), which is reported as exactly that.
//! - Clipboard sync has no backend; history policy (size, sensitive
//!   content, retention) is real model logic the shell can enforce.
//! - Agent permissions are guardrailed: spending money and deleting
//!   files can never be set to "allow without asking", destructive
//!   actions always escalate to asking, and audit logging cannot be
//!   turned off while the agent is enabled. Audit summaries are
//!   secret-redacted before they are stored.

use std::collections::BTreeMap;

// ---------- sections ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Section {
    About,
    Update,
    Recovery,
    RemoteDesktop,
    Clipboard,
    Multitasking,
    Agent,
}

impl Section {
    pub const ALL: [Section; 7] = [
        Section::About,
        Section::Update,
        Section::Recovery,
        Section::RemoteDesktop,
        Section::Clipboard,
        Section::Multitasking,
        Section::Agent,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Section::About => "About",
            Section::Update => "Update",
            Section::Recovery => "Recovery",
            Section::RemoteDesktop => "Remote Desktop",
            Section::Clipboard => "Clipboard",
            Section::Multitasking => "Multitasking",
            Section::Agent => "Agent",
        }
    }
    pub fn from_name(name: &str) -> Option<Section> {
        Section::ALL
            .iter()
            .copied()
            .find(|s| s.label().eq_ignore_ascii_case(name.trim()))
    }
    pub fn index(self) -> usize {
        Section::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
    pub fn shifted(self, delta: i32) -> Section {
        let n = Section::ALL.len() as i32;
        Section::ALL[(self.index() as i32 + delta).rem_euclid(n) as usize]
    }
}

// ---------- validation ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    pub field: &'static str,
    pub message: String,
}

impl ValidationError {
    fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

// ---------- About: device specs (real Linux readout) ----------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DeviceSpecs {
    pub hostname: String,
    /// e.g. "Debian GNU/Linux 13 (trixie)" from /etc/os-release.
    pub os_name: Option<String>,
    pub os_id: Option<String>,
    pub os_version_id: Option<String>,
    pub kernel: Option<String>,
    pub arch: String,
    pub cpu_model: Option<String>,
    pub cpu_cores: usize,
    pub mem_total_kb: u64,
    pub mem_avail_kb: u64,
    /// DMI vendor / product (never serial or UUID).
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub bios_version: Option<String>,
    pub uptime_secs: u64,
}

/// Parse `/etc/os-release` `KEY=value` lines (values may be quoted).
pub fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(v);
        // os-release escapes \" \\ \$ \` inside double quotes.
        let v = v.replace("\\\"", "\"").replace("\\\\", "\\");
        if !k.trim().is_empty() && !v.is_empty() {
            out.insert(k.trim().to_string(), v);
        }
    }
    out
}

/// First CPU model string in `/proc/cpuinfo` (x86 and ARM spellings).
pub fn parse_cpu_model(text: &str) -> Option<String> {
    const KEYS: [&str; 4] = ["model name", "cpu model", "Hardware", "Model"];
    for key in KEYS {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim() == key && !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

pub fn parse_cpu_cores(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            l.split_once(':')
                .is_some_and(|(k, _)| k.trim() == "processor")
        })
        .count()
}

/// (MemTotal, MemAvailable) in KiB from `/proc/meminfo`.
pub fn parse_meminfo(text: &str) -> (u64, u64) {
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    (get("MemTotal:"), get("MemAvailable:"))
}

/// First field of `/proc/uptime`, whole seconds.
pub fn parse_uptime_secs(text: &str) -> u64 {
    text.split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .map(|v| if v > 0.0 { v as u64 } else { 0 })
        .unwrap_or(0)
}

pub fn human_kib(kb: u64) -> String {
    if kb >= 1_048_576 {
        format!("{:.1} GiB", kb as f64 / 1_048_576.0)
    } else if kb >= 1024 {
        format!("{:.0} MiB", kb as f64 / 1024.0)
    } else if kb > 0 {
        format!("{kb} KiB")
    } else {
        "unknown".into()
    }
}

pub fn format_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, (secs % 86_400) / 3600, (secs % 3600) / 60);
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Read the real system. Every field degrades to `None`/"unknown"
/// on non-Linux or in containers; nothing is invented.
pub fn read_device_specs() -> DeviceSpecs {
    let os = std::fs::read_to_string("/etc/os-release")
        .map(|t| parse_os_release(&t))
        .unwrap_or_default();
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let (mem_total_kb, mem_avail_kb) = std::fs::read_to_string("/proc/meminfo")
        .map(|t| parse_meminfo(&t))
        .unwrap_or((0, 0));
    let cores = parse_cpu_cores(&cpuinfo);
    DeviceSpecs {
        hostname: read_trimmed("/proc/sys/kernel/hostname")
            .or_else(|| read_trimmed("/etc/hostname"))
            .unwrap_or_else(|| "unknown".into()),
        os_name: os
            .get("PRETTY_NAME")
            .cloned()
            .or_else(|| os.get("NAME").cloned()),
        os_id: os.get("ID").cloned(),
        os_version_id: os.get("VERSION_ID").cloned(),
        kernel: read_trimmed("/proc/sys/kernel/osrelease"),
        arch: std::env::consts::ARCH.to_string(),
        cpu_model: parse_cpu_model(&cpuinfo),
        cpu_cores: if cores > 0 {
            cores
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        },
        mem_total_kb,
        mem_avail_kb,
        vendor: read_trimmed("/sys/devices/virtual/dmi/id/sys_vendor"),
        product: read_trimmed("/sys/devices/virtual/dmi/id/product_name"),
        bios_version: read_trimmed("/sys/devices/virtual/dmi/id/bios_version"),
        uptime_secs: std::fs::read_to_string("/proc/uptime")
            .map(|t| parse_uptime_secs(&t))
            .unwrap_or(0),
    }
}

impl DeviceSpecs {
    /// (label, value) lines for the About page, unknowns labelled.
    pub fn summary_lines(&self) -> Vec<(&'static str, String)> {
        let unknown = || "unknown".to_string();
        let device = match (&self.vendor, &self.product) {
            (Some(v), Some(p)) => format!("{v} {p}"),
            (None, Some(p)) => p.clone(),
            (Some(v), None) => v.clone(),
            (None, None) => unknown(),
        };
        vec![
            ("Device name", self.hostname.clone()),
            ("Device", device),
            (
                "Processor",
                match &self.cpu_model {
                    Some(m) => format!("{m} ({} cores)", self.cpu_cores),
                    None => format!("unknown ({} cores)", self.cpu_cores),
                },
            ),
            (
                "Installed RAM",
                if self.mem_total_kb > 0 {
                    format!(
                        "{} ({} available)",
                        human_kib(self.mem_total_kb),
                        human_kib(self.mem_avail_kb)
                    )
                } else {
                    unknown()
                },
            ),
            (
                "Operating system",
                self.os_name.clone().unwrap_or_else(unknown),
            ),
            ("Kernel", self.kernel.clone().unwrap_or_else(unknown)),
            ("Architecture", self.arch.clone()),
            (
                "Firmware",
                self.bios_version.clone().unwrap_or_else(unknown),
            ),
            ("Uptime", format_uptime(self.uptime_secs)),
        ]
    }
}

// ---------- Update: channels, check (honest stub), restart ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UpdateChannel {
    Stable,
    Beta,
    Dev,
}

impl UpdateChannel {
    pub const ALL: [UpdateChannel; 3] = [
        UpdateChannel::Stable,
        UpdateChannel::Beta,
        UpdateChannel::Dev,
    ];
    pub fn label(self) -> &'static str {
        match self {
            UpdateChannel::Stable => "Stable",
            UpdateChannel::Beta => "Beta",
            UpdateChannel::Dev => "Dev",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            UpdateChannel::Stable => "stable",
            UpdateChannel::Beta => "beta",
            UpdateChannel::Dev => "dev",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.key() == s.trim())
    }
    pub fn description(self) -> &'static str {
        match self {
            UpdateChannel::Stable => "Tested releases only",
            UpdateChannel::Beta => "Pre-releases; expect rough edges",
            UpdateChannel::Dev => "Nightly builds; may break, for testing",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RestartPolicy {
    /// Never restart for updates without an explicit click.
    Manual,
    /// Notify, then restart at the scheduled time.
    Schedule,
    /// Notify only; the user restarts whenever.
    NotifyOnly,
}

impl RestartPolicy {
    pub const ALL: [RestartPolicy; 3] = [
        RestartPolicy::Manual,
        RestartPolicy::Schedule,
        RestartPolicy::NotifyOnly,
    ];
    pub fn label(self) -> &'static str {
        match self {
            RestartPolicy::Manual => "Manual",
            RestartPolicy::Schedule => "Scheduled",
            RestartPolicy::NotifyOnly => "Notify only",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            RestartPolicy::Manual => "manual",
            RestartPolicy::Schedule => "schedule",
            RestartPolicy::NotifyOnly => "notify_only",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.key() == s.trim())
    }
}

/// A check outcome. `Unavailable` is what the model-only entry
/// point produces; `Checked` only ever comes from the real
/// backend executor (`check_for_updates_with`) after a package
/// manager actually answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    Unavailable {
        reason: String,
        attempted_at: i64,
    },
    Checked {
        sources: Vec<UpdateSourceResult>,
        total_updates: usize,
        attempted_at: i64,
    },
}

pub const UPDATE_UNAVAILABLE_REASON: &str =
    "No update server or package-manager integration yet; nothing was checked";

#[derive(Clone, Debug, PartialEq)]
pub struct UpdateConfig {
    pub channel: UpdateChannel,
    /// Stored preferences until an update backend exists.
    pub auto_check: bool,
    pub auto_download: bool,
    pub check_interval_hours: u32,
    /// Local hours (0-23) during which no restart may happen.
    /// May wrap past midnight (e.g. 22 to 6).
    pub active_hours_start: u8,
    pub active_hours_end: u8,
    pub restart_policy: RestartPolicy,
    /// Unix seconds; only meaningful with `RestartPolicy::Schedule`.
    pub restart_at: Option<i64>,
    /// Unix seconds; checks/downloads paused until then.
    pub pause_until: Option<i64>,
    pub allow_on_metered: bool,
    pub last_check_attempt: Option<i64>,
    /// Never set by the stub: only a real backend may set this.
    pub last_successful_check: Option<i64>,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            channel: UpdateChannel::Stable,
            auto_check: true,
            auto_download: false,
            check_interval_hours: 24,
            active_hours_start: 8,
            active_hours_end: 22,
            restart_policy: RestartPolicy::NotifyOnly,
            restart_at: None,
            pause_until: None,
            allow_on_metered: false,
            last_check_attempt: None,
            last_successful_check: None,
        }
    }
}

impl UpdateConfig {
    pub fn active_hours_len(&self) -> u32 {
        (self.active_hours_end as i32 - self.active_hours_start as i32).rem_euclid(24) as u32
    }
    pub fn in_active_hours(&self, hour: u8) -> bool {
        let (s, e, h) = (
            self.active_hours_start % 24,
            self.active_hours_end % 24,
            hour % 24,
        );
        if s == e {
            false
        } else if s < e {
            (s..e).contains(&h)
        } else {
            h >= s || h < e
        }
    }
    pub fn validate(&self, now: i64) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        if self.active_hours_start > 23 || self.active_hours_end > 23 {
            errs.push(ValidationError::new(
                "update.active_hours",
                "active hours must be 0-23",
            ));
        } else if self.active_hours_len() == 0 || self.active_hours_len() > 18 {
            errs.push(ValidationError::new(
                "update.active_hours",
                "active hours must span 1-18 hours, leaving time to restart",
            ));
        }
        if !(1..=168).contains(&self.check_interval_hours) {
            errs.push(ValidationError::new(
                "update.check_interval_hours",
                "check interval must be 1-168 hours",
            ));
        }
        if self.auto_download && !self.auto_check {
            errs.push(ValidationError::new(
                "update.auto_download",
                "automatic download requires automatic checking",
            ));
        }
        if let Some(at) = self.restart_at {
            if self.restart_policy != RestartPolicy::Schedule {
                errs.push(ValidationError::new(
                    "update.restart_at",
                    "a restart time is set but the policy is not Scheduled",
                ));
            }
            if at <= now {
                errs.push(ValidationError::new(
                    "update.restart_at",
                    "scheduled restart must be in the future",
                ));
            } else if at > now + 7 * 86_400 {
                errs.push(ValidationError::new(
                    "update.restart_at",
                    "scheduled restart must be within 7 days",
                ));
            }
        }
        if let Some(until) = self.pause_until {
            if until > now + 35 * 86_400 {
                errs.push(ValidationError::new(
                    "update.pause_until",
                    "updates can be paused for at most 35 days",
                ));
            }
        }
        errs
    }

    /// Honest stub: records the attempt, reports unavailable, and
    /// never claims the system is up to date.
    pub fn check_for_updates(&mut self, now: i64) -> CheckOutcome {
        self.last_check_attempt = Some(now);
        CheckOutcome::Unavailable {
            reason: UPDATE_UNAVAILABLE_REASON.into(),
            attempted_at: now,
        }
    }
    pub fn status_line(&self) -> String {
        match (self.last_successful_check, self.last_check_attempt) {
            (Some(_), _) => {
                "Last check completed via the system package manager(s); see the check result for counts.".into()
            }
            (None, None) => "Never checked yet. Check now queries the system package manager(s).".into(),
            (None, Some(_)) => {
                format!("Last check attempt: {UPDATE_UNAVAILABLE_REASON}.")
            }
        }
    }
    pub fn pause_active(&self, now: i64) -> bool {
        self.pause_until.is_some_and(|u| u > now)
    }
    pub fn pause_updates(&mut self, now: i64, days: u32) -> Result<(), String> {
        if days == 0 || days > 35 {
            return Err("pause must be 1-35 days".into());
        }
        self.pause_until = Some(now + days as i64 * 86_400);
        Ok(())
    }
    pub fn resume_updates(&mut self) {
        self.pause_until = None;
    }
    pub fn schedule_restart(&mut self, now: i64, at: i64) -> Result<(), String> {
        if at <= now {
            return Err("restart time must be in the future".into());
        }
        if at > now + 7 * 86_400 {
            return Err("restart must be scheduled within 7 days".into());
        }
        self.restart_policy = RestartPolicy::Schedule;
        self.restart_at = Some(at);
        Ok(())
    }
    pub fn cancel_restart(&mut self) {
        self.restart_at = None;
        if self.restart_policy == RestartPolicy::Schedule {
            self.restart_policy = RestartPolicy::NotifyOnly;
        }
    }
    pub fn restart_due(&self, now: i64) -> bool {
        self.restart_policy == RestartPolicy::Schedule
            && self.restart_at.is_some_and(|at| at <= now)
    }
    /// When the next automatic check would be due, if enabled and
    /// not paused. `None` means "not scheduled", not "checked".
    pub fn next_auto_check_due(&self, now: i64) -> Option<i64> {
        if !self.auto_check || self.pause_active(now) {
            return None;
        }
        let interval = self.check_interval_hours.max(1) as i64 * 3600;
        Some(match self.last_check_attempt {
            None => now,
            Some(last) => (last + interval).max(now),
        })
    }
}

// ---------- Recovery / reset plan ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResetScope {
    /// Only Crabby settings/config; the shell can apply this.
    CrabbySettings,
    /// Whole-system reset; no backend, plan only.
    System,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResetMode {
    KeepFiles,
    RemoveEverything,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RecoveryOptions {
    pub backup_confirmed: bool,
    /// Explicit "I accept losing data" instead of a backup.
    pub backup_waived: bool,
    /// Must be exactly `RESET` for RemoveEverything.
    pub confirm_phrase: String,
    pub plugged_in: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PlanStep {
    pub title: String,
    pub detail: String,
    pub destructive: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryPlan {
    pub scope: ResetScope,
    pub mode: ResetMode,
    pub steps: Vec<PlanStep>,
    pub warnings: Vec<String>,
    /// Why this plan cannot simply be run from the model, if so.
    pub execution_blocker: Option<String>,
}

fn step(title: &str, detail: &str, destructive: bool) -> PlanStep {
    PlanStep {
        title: title.into(),
        detail: detail.into(),
        destructive,
    }
}

/// Build a gated reset plan. Fails with every unmet gate listed;
/// never performs anything.
pub fn build_recovery_plan(
    scope: ResetScope,
    mode: ResetMode,
    opts: &RecoveryOptions,
) -> Result<RecoveryPlan, Vec<String>> {
    let mut gates = Vec::new();
    if scope == ResetScope::System {
        if !opts.backup_confirmed && !opts.backup_waived {
            gates.push(
                "confirm a backup exists, or explicitly waive it and accept data loss".into(),
            );
        }
        if !opts.plugged_in {
            gates.push("plug in power before a system reset".into());
        }
        if mode == ResetMode::RemoveEverything && opts.confirm_phrase != "RESET" {
            gates.push("type RESET to confirm removing everything".into());
        }
    }
    if !gates.is_empty() {
        return Err(gates);
    }
    let (steps, warnings, blocker) = match (scope, mode) {
        (ResetScope::CrabbySettings, _) => (
            vec![
                step(
                    "Back up Crabby settings",
                    "Copy ~/.config/crabby aside with a timestamp",
                    false,
                ),
                step(
                    "Reset Crabby settings",
                    "Remove settings files; defaults return on next start",
                    true,
                ),
                step("Restart the shell", "Pick up the default settings", false),
            ],
            vec!["Only Crabby settings are affected; files and apps stay.".into()],
            None,
        ),
        (ResetScope::System, ResetMode::KeepFiles) => (
            vec![
                step("Verify backup", "Check the backup can be read", false),
                step(
                    "Reinstall the system",
                    "Fresh system image; user files are kept",
                    true,
                ),
                step(
                    "Reinstall apps",
                    "Apps and their settings do not survive",
                    true,
                ),
                step(
                    "Restore settings",
                    "Sign in and re-apply preferences",
                    false,
                ),
            ],
            vec![
                "Keeping files does not keep apps or app settings.".into(),
                "Encrypted home folders need their passphrase after reinstall.".into(),
            ],
            Some("No system reinstall backend yet; this is a plan, not an action".into()),
        ),
        (ResetScope::System, ResetMode::RemoveEverything) => (
            vec![
                step("Verify backup", "Check the backup can be read", false),
                step(
                    "Erase the disk",
                    "All files, apps and accounts are removed",
                    true,
                ),
                step("Reinstall the system", "Fresh system image", true),
                step(
                    "First-run setup",
                    "Create an account as on a new device",
                    false,
                ),
            ],
            vec![
                "This cannot be undone. Anything not backed up is gone.".into(),
                "Sign out of accounts first if the device changes hands.".into(),
            ],
            Some("No system reinstall backend yet; this is a plan, not an action".into()),
        ),
    };
    Ok(RecoveryPlan {
        scope,
        mode,
        steps,
        warnings,
        execution_blocker: blocker,
    })
}

impl RecoveryPlan {
    /// The model never wipes anything. Even the settings-only plan
    /// is handed back to the shell, which owns the files.
    pub fn execute(&self) -> Result<(), String> {
        Err(match &self.execution_blocker {
            Some(b) => b.clone(),
            None => "Settings reset is applied by the shell, not the model".into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct StartupOption {
    pub id: &'static str,
    pub label: &'static str,
    pub available: bool,
    pub reason: &'static str,
}

pub fn advanced_startup_options() -> Vec<StartupOption> {
    vec![
        StartupOption {
            id: "recovery.uefi",
            label: "UEFI firmware settings",
            available: false,
            reason: "Needs a privileged reboot helper; not wired yet",
        },
        StartupOption {
            id: "recovery.safe_mode",
            label: "Safe mode",
            available: false,
            reason: "No minimal-session boot target yet",
        },
        StartupOption {
            id: "recovery.restore_point",
            label: "System restore point",
            available: false,
            reason: "No snapshot backend yet; nothing is being snapshotted",
        },
    ]
}

/// Model-only entry point (no runner). The real backend is
/// `create_restore_point_with` (snapper/timeshift).
pub fn create_restore_point(_name: &str) -> Result<(), String> {
    Err("No snapshot backend in the model; no restore point was created".into())
}

// ---------- Remote desktop ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RemoteAuth {
    /// A person at the device must approve each session.
    Approval,
    Password,
    KeyOnly,
}

impl RemoteAuth {
    pub const ALL: [RemoteAuth; 3] = [
        RemoteAuth::Approval,
        RemoteAuth::Password,
        RemoteAuth::KeyOnly,
    ];
    pub fn label(self) -> &'static str {
        match self {
            RemoteAuth::Approval => "Ask me first",
            RemoteAuth::Password => "Password",
            RemoteAuth::KeyOnly => "Key only",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            RemoteAuth::Approval => "approval",
            RemoteAuth::Password => "password",
            RemoteAuth::KeyOnly => "key_only",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.key() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteDesktopConfig {
    /// Stored preference only: no remote desktop server exists yet.
    pub enabled: bool,
    pub auth: RemoteAuth,
    pub require_approval: bool,
    pub allow_clipboard: bool,
    pub allow_file_transfer: bool,
    pub port: u16,
    pub session_timeout_mins: u32,
    pub allowed_users: Vec<String>,
}

impl Default for RemoteDesktopConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auth: RemoteAuth::Approval,
            require_approval: true,
            allow_clipboard: false,
            allow_file_transfer: false,
            port: 3389,
            session_timeout_mins: 30,
            allowed_users: Vec::new(),
        }
    }
}

pub fn valid_username(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c == '_' => {}
        _ => return false,
    }
    name.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

impl RemoteDesktopConfig {
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        if self.port < 1024 {
            errs.push(ValidationError::new(
                "remote.port",
                "port must be 1024-65535 (privileged ports are not allowed)",
            ));
        }
        if !(1..=480).contains(&self.session_timeout_mins) {
            errs.push(ValidationError::new(
                "remote.session_timeout_mins",
                "session timeout must be 1-480 minutes",
            ));
        }
        if self.enabled && self.allowed_users.is_empty() {
            errs.push(ValidationError::new(
                "remote.allowed_users",
                "name at least one allowed user before enabling remote desktop",
            ));
        }
        if self.enabled && !self.require_approval && self.allow_file_transfer {
            errs.push(ValidationError::new(
                "remote.allow_file_transfer",
                "unattended sessions may not transfer files; require approval first",
            ));
        }
        if self.auth == RemoteAuth::Approval && !self.require_approval {
            errs.push(ValidationError::new(
                "remote.require_approval",
                "\"Ask me first\" authentication requires approval to stay on",
            ));
        }
        for user in &self.allowed_users {
            if !valid_username(user) {
                errs.push(ValidationError::new(
                    "remote.allowed_users",
                    format!("invalid username: {user}"),
                ));
            }
        }
        if self.allowed_users.len() > 16 {
            errs.push(ValidationError::new(
                "remote.allowed_users",
                "at most 16 allowed users",
            ));
        }
        errs
    }
    pub fn status_line(&self, something_listening: bool) -> String {
        if something_listening {
            format!(
                "Something already listens on port {} (not Crabby: no server yet)",
                self.port
            )
        } else if self.enabled {
            "Preference stored; no remote desktop server yet, so nothing is reachable".into()
        } else {
            "Off".into()
        }
    }
}

/// Is `port` in LISTEN state (0A) in `/proc/net/tcp{,6}` text?
pub fn parse_tcp_listening(text: &str, port: u16) -> bool {
    let want = format!(":{port:04X}");
    text.lines().skip(1).any(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        f.len() >= 4 && f[1].ends_with(&want) && f[3] == "0A"
    })
}

pub fn port_listening(port: u16) -> bool {
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .any(|p| std::fs::read_to_string(p).is_ok_and(|t| parse_tcp_listening(&t, port)))
}

// ---------- Clipboard ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClipboardSync {
    Off,
    Manual,
    Automatic,
}

impl ClipboardSync {
    pub const ALL: [ClipboardSync; 3] = [
        ClipboardSync::Off,
        ClipboardSync::Manual,
        ClipboardSync::Automatic,
    ];
    pub fn label(self) -> &'static str {
        match self {
            ClipboardSync::Off => "Off",
            ClipboardSync::Manual => "Manual",
            ClipboardSync::Automatic => "Automatic",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            ClipboardSync::Off => "off",
            ClipboardSync::Manual => "manual",
            ClipboardSync::Automatic => "automatic",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|m| m.key() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClipboardConfig {
    pub history_enabled: bool,
    /// Stored preference: no sync backend exists yet.
    pub sync: ClipboardSync,
    pub max_items: usize,
    pub max_item_kb: usize,
    /// 0 = keep until the item cap evicts; otherwise days.
    pub retention_days: u32,
    pub clear_on_lock: bool,
    /// Heuristic filter; see `looks_sensitive`. Not a guarantee.
    pub exclude_sensitive: bool,
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            history_enabled: true,
            sync: ClipboardSync::Off,
            max_items: 30,
            max_item_kb: 64,
            retention_days: 0,
            clear_on_lock: false,
            exclude_sensitive: true,
        }
    }
}

/// Conservative heuristic for content that should not sit in a
/// clipboard history. Deliberately narrow (private keys, bearer
/// tokens, password assignments) to avoid eating normal text.
pub fn looks_sensitive(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("-----begin") && lower.contains("private key-----")
        || lower.contains("bearer ")
        || ["password=", "password:", "api_key=", "api-key=", "secret="]
            .iter()
            .any(|k| lower.contains(k))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreDecision {
    Store,
    Reject(&'static str),
}

impl ClipboardConfig {
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        if !(1..=200).contains(&self.max_items) {
            errs.push(ValidationError::new(
                "clipboard.max_items",
                "history must keep 1-200 items",
            ));
        }
        if !(1..=1024).contains(&self.max_item_kb) {
            errs.push(ValidationError::new(
                "clipboard.max_item_kb",
                "item size cap must be 1-1024 KiB",
            ));
        }
        if self.retention_days > 365 {
            errs.push(ValidationError::new(
                "clipboard.retention_days",
                "retention must be 0 (until evicted) to 365 days",
            ));
        }
        if !self.history_enabled && self.sync == ClipboardSync::Automatic {
            errs.push(ValidationError::new(
                "clipboard.sync",
                "automatic sync needs clipboard history on",
            ));
        }
        errs
    }
    pub fn should_store(&self, text: &str) -> StoreDecision {
        if !self.history_enabled {
            return StoreDecision::Reject("history is off");
        }
        if text.trim().is_empty() {
            return StoreDecision::Reject("empty");
        }
        if text.len() > self.max_item_kb * 1024 {
            return StoreDecision::Reject("larger than the item size cap");
        }
        if self.exclude_sensitive && looks_sensitive(text) {
            return StoreDecision::Reject("looks like a secret");
        }
        StoreDecision::Store
    }
}

// ---------- Multitasking ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AltTabScope {
    AllDesktops,
    CurrentDesktop,
}

impl AltTabScope {
    pub const ALL: [AltTabScope; 2] = [AltTabScope::AllDesktops, AltTabScope::CurrentDesktop];
    pub fn label(self) -> &'static str {
        match self {
            AltTabScope::AllDesktops => "All desktops",
            AltTabScope::CurrentDesktop => "Current desktop",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            AltTabScope::AllDesktops => "all",
            AltTabScope::CurrentDesktop => "current",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.key() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MultitaskingConfig {
    /// Stored preferences until the compositor applies them.
    pub snap_windows: bool,
    pub snap_assist: bool,
    pub alt_tab_scope: AltTabScope,
    pub virtual_desktops: u32,
    pub show_task_view: bool,
    pub titlebar_shake_minimize: bool,
}

impl Default for MultitaskingConfig {
    fn default() -> Self {
        Self {
            snap_windows: true,
            snap_assist: true,
            alt_tab_scope: AltTabScope::AllDesktops,
            virtual_desktops: 4,
            show_task_view: true,
            titlebar_shake_minimize: false,
        }
    }
}

impl MultitaskingConfig {
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        if !(1..=16).contains(&self.virtual_desktops) {
            errs.push(ValidationError::new(
                "multitasking.virtual_desktops",
                "virtual desktops must be 1-16",
            ));
        }
        if self.snap_assist && !self.snap_windows {
            errs.push(ValidationError::new(
                "multitasking.snap_assist",
                "snap assist needs window snapping on",
            ));
        }
        errs
    }
}

/// Cross-links from Multitasking to the pages that own the rest of
/// the behaviour. Ids match the existing settings row ids where
/// they exist, so the shell can navigate without a mapping table.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SettingsLink {
    pub id: &'static str,
    pub label: &'static str,
    pub desc: &'static str,
    pub target_section: &'static str,
}

pub fn multitasking_links() -> Vec<SettingsLink> {
    vec![
        SettingsLink {
            id: "multitasking.link.display",
            label: "Display scaling and resolution",
            desc: "Snap layouts follow the display scale",
            target_section: "Display",
        },
        SettingsLink {
            id: "multitasking.link.notifications",
            label: "Notifications",
            desc: "Banners while you switch between windows",
            target_section: "Notifications",
        },
        SettingsLink {
            id: "multitasking.link.focus",
            label: "Focus",
            desc: "Quiet hours across virtual desktops",
            target_section: "Focus",
        },
        SettingsLink {
            id: "multitasking.link.accessibility",
            label: "Accessibility",
            desc: "Keyboard alternatives to drag-to-snap",
            target_section: "Accessibility",
        },
    ]
}

// ---------- Agent actions, permissions, audit ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ActionCategory {
    ReadFiles,
    WriteFiles,
    DeleteFiles,
    RunCommands,
    Network,
    SendMessages,
    SpendMoney,
    ChangeSettings,
    InstallSoftware,
}

impl ActionCategory {
    pub const ALL: [ActionCategory; 9] = [
        ActionCategory::ReadFiles,
        ActionCategory::WriteFiles,
        ActionCategory::DeleteFiles,
        ActionCategory::RunCommands,
        ActionCategory::Network,
        ActionCategory::SendMessages,
        ActionCategory::SpendMoney,
        ActionCategory::ChangeSettings,
        ActionCategory::InstallSoftware,
    ];
    pub fn label(self) -> &'static str {
        match self {
            ActionCategory::ReadFiles => "Read files",
            ActionCategory::WriteFiles => "Write files",
            ActionCategory::DeleteFiles => "Delete files",
            ActionCategory::RunCommands => "Run commands",
            ActionCategory::Network => "Network access",
            ActionCategory::SendMessages => "Send messages",
            ActionCategory::SpendMoney => "Spend money",
            ActionCategory::ChangeSettings => "Change settings",
            ActionCategory::InstallSoftware => "Install software",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            ActionCategory::ReadFiles => "read_files",
            ActionCategory::WriteFiles => "write_files",
            ActionCategory::DeleteFiles => "delete_files",
            ActionCategory::RunCommands => "run_commands",
            ActionCategory::Network => "network",
            ActionCategory::SendMessages => "send_messages",
            ActionCategory::SpendMoney => "spend_money",
            ActionCategory::ChangeSettings => "change_settings",
            ActionCategory::InstallSoftware => "install_software",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.key() == s.trim())
    }
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|c| *c == self).unwrap_or(0)
    }
    /// Categories that may never run without asking, whatever the
    /// stored config says.
    pub fn always_ask(self) -> bool {
        matches!(
            self,
            ActionCategory::SpendMoney | ActionCategory::DeleteFiles
        )
    }
    fn default_permission(self) -> Permission {
        match self {
            ActionCategory::ReadFiles => Permission::Allow,
            ActionCategory::Network => Permission::Ask,
            _ => Permission::Ask,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Permission {
    Deny,
    Ask,
    Allow,
}

impl Permission {
    pub const ALL: [Permission; 3] = [Permission::Deny, Permission::Ask, Permission::Allow];
    pub fn label(self) -> &'static str {
        match self {
            Permission::Deny => "Deny",
            Permission::Ask => "Ask first",
            Permission::Allow => "Allow",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Permission::Deny => "deny",
            Permission::Ask => "ask",
            Permission::Allow => "allow",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|p| p.key() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgentConfig {
    pub enabled: bool,
    permissions: [Permission; 9],
}

impl Default for AgentConfig {
    fn default() -> Self {
        let mut permissions = [Permission::Ask; 9];
        for cat in ActionCategory::ALL {
            permissions[cat.index()] = cat.default_permission();
        }
        Self {
            enabled: false,
            permissions,
        }
    }
}

impl AgentConfig {
    pub fn permission(&self, cat: ActionCategory) -> Permission {
        self.permissions[cat.index()]
    }
    /// Guardrail: always-ask categories refuse `Allow`.
    pub fn set_permission(&mut self, cat: ActionCategory, perm: Permission) -> Result<(), String> {
        if perm == Permission::Allow && cat.always_ask() {
            return Err(format!(
                "{} always asks first; it cannot be set to Allow",
                cat.label()
            ));
        }
        self.permissions[cat.index()] = perm;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditConfig {
    pub enabled: bool,
    pub retention_days: u32,
    pub max_entries: usize,
    /// Locked on: audit text is secret-redacted before storage.
    pub redact_secrets: bool,
    /// Prompt text is more sensitive than action summaries; off by
    /// default and never required for the audit trail to work.
    pub log_prompts: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 90,
            max_entries: 10_000,
            redact_secrets: true,
            log_prompts: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AgentSettings {
    pub agent: AgentConfig,
    pub audit: AuditConfig,
}

impl AgentSettings {
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        for cat in ActionCategory::ALL {
            if cat.always_ask() && self.agent.permission(cat) == Permission::Allow {
                errs.push(ValidationError::new(
                    "agent.permissions",
                    format!("{} cannot be Allow; it always asks first", cat.label()),
                ));
            }
        }
        if self.agent.enabled && !self.audit.enabled {
            errs.push(ValidationError::new(
                "audit.enabled",
                "audit logging cannot be off while the agent is enabled",
            ));
        }
        if !self.audit.redact_secrets {
            errs.push(ValidationError::new(
                "audit.redact_secrets",
                "secret redaction is always on",
            ));
        }
        if !(7..=3650).contains(&self.audit.retention_days) {
            errs.push(ValidationError::new(
                "audit.retention_days",
                "audit retention must be 7-3650 days",
            ));
        }
        if !(100..=1_000_000).contains(&self.audit.max_entries) {
            errs.push(ValidationError::new(
                "audit.max_entries",
                "audit log must keep 100-1000000 entries",
            ));
        }
        if self.agent.permission(ActionCategory::RunCommands) == Permission::Allow
            && !self.audit.enabled
        {
            errs.push(ValidationError::new(
                "agent.permissions",
                "unattended command execution requires audit logging",
            ));
        }
        errs
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Allow,
    AskUser,
    Deny,
}

/// The one place permission policy is decided. Master switch off
/// denies everything; destructive actions escalate Allow to Ask;
/// always-ask categories ask even if config was hand-edited.
pub fn decide(settings: &AgentSettings, cat: ActionCategory, destructive: bool) -> Decision {
    if !settings.agent.enabled {
        return Decision::Deny;
    }
    match settings.agent.permission(cat) {
        Permission::Deny => Decision::Deny,
        Permission::Ask => Decision::AskUser,
        Permission::Allow => {
            if destructive || cat.always_ask() {
                Decision::AskUser
            } else {
                Decision::Allow
            }
        }
    }
}

/// Mask credential-looking values in free text before it is stored
/// or shown: `key=value`, `key: value`, and `Bearer <token>`.
pub fn redact_secrets(text: &str) -> String {
    const KEYS: [&str; 7] = [
        "password",
        "passwd",
        "token",
        "api_key",
        "api-key",
        "secret",
        "authorization",
    ];
    #[derive(PartialEq)]
    enum Next {
        Normal,
        /// Placeholder already emitted; drop the value word.
        Drop,
        /// After "Bearer": replace the value word.
        Mask,
    }
    let mut out = String::with_capacity(text.len());
    let mut next = Next::Normal;
    for word in text.split_inclusive(char::is_whitespace) {
        let trimmed = word.trim_end();
        let suffix = &word[trimmed.len()..];
        if trimmed.is_empty() {
            out.push_str(word);
            continue;
        }
        if next == Next::Drop {
            next = Next::Normal;
            if trimmed.eq_ignore_ascii_case("bearer") {
                out.push_str("Bearer");
                out.push_str(suffix);
                next = Next::Mask;
            }
            continue;
        }
        if next == Next::Mask {
            next = Next::Normal;
            out.push_str("[redacted]");
            out.push_str(suffix);
            continue;
        }
        if trimmed.eq_ignore_ascii_case("bearer") {
            out.push_str("Bearer");
            out.push_str(suffix);
            next = Next::Mask;
            continue;
        }
        // ASCII-only lowering preserves byte offsets; Unicode
        // lowering (İ -> i̇) shifted them and sliced inside
        // the next character.
        let lower = trimmed.to_ascii_lowercase();
        let mut handled = false;
        for k in KEYS {
            if let Some(pos) = lower.find(k) {
                let rest = trimmed[pos + k.len()..].trim_start_matches(['"', '\'']);
                if rest == "=" || rest == ":" {
                    out.push_str(&format!("{}=[redacted]", &trimmed[..pos + k.len()]));
                    out.push_str(suffix);
                    next = Next::Drop;
                    handled = true;
                    break;
                }
                if (rest.starts_with('=') || rest.starts_with(':')) && rest.len() > 1 {
                    out.push_str(&format!("{}=[redacted]", &trimmed[..pos + k.len()]));
                    out.push_str(suffix);
                    handled = true;
                    break;
                }
            }
        }
        if !handled {
            out.push_str(trimmed);
            out.push_str(suffix);
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub unix: i64,
    pub category: ActionCategory,
    pub summary: String,
    pub decision: Decision,
    pub outcome: String,
}

#[derive(Clone, Debug, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    /// Record an action. The summary is redacted unconditionally;
    /// the log is capped oldest-first at `max_entries`.
    pub fn record(
        &mut self,
        unix: i64,
        category: ActionCategory,
        summary: &str,
        decision: Decision,
        outcome: &str,
        max_entries: usize,
    ) {
        self.entries.push(AuditEntry {
            unix,
            category,
            summary: redact_secrets(summary),
            decision,
            outcome: redact_secrets(outcome),
        });
        let cap = max_entries.max(1);
        if self.entries.len() > cap {
            let drop = self.entries.len() - cap;
            self.entries.drain(..drop);
        }
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    /// Drop entries older than the retention window. Returns count.
    pub fn prune(&mut self, now: i64, retention_days: u32) -> usize {
        let cutoff = now - retention_days as i64 * 86_400;
        let before = self.entries.len();
        self.entries.retain(|e| e.unix >= cutoff);
        before - self.entries.len()
    }
    pub fn to_text(&self) -> String {
        self.entries
            .iter()
            .map(|e| {
                format!(
                    "{} {:?} {:?} {} -> {}",
                    e.unix, e.category, e.decision, e.summary, e.outcome
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

// ---------- aggregate settings + config text ----------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SystemUpdateSettings {
    pub update: UpdateConfig,
    pub remote: RemoteDesktopConfig,
    pub clipboard: ClipboardConfig,
    pub multitasking: MultitaskingConfig,
    pub agent: AgentSettings,
}

impl SystemUpdateSettings {
    pub fn validate(&self, now: i64) -> Vec<ValidationError> {
        let mut errs = self.update.validate(now);
        errs.extend(self.remote.validate());
        errs.extend(self.clipboard.validate());
        errs.extend(self.multitasking.validate());
        errs.extend(self.agent.validate());
        errs
    }

    /// Repair hand-edited values into a safe state (used on load):
    /// clamp ranges, dedupe users, force the guardrails back on.
    pub fn sanitized(mut self) -> Self {
        self.update.active_hours_start %= 24;
        self.update.active_hours_end %= 24;
        if self.update.active_hours_len() == 0 || self.update.active_hours_len() > 18 {
            self.update.active_hours_start = 8;
            self.update.active_hours_end = 22;
        }
        self.update.check_interval_hours = self.update.check_interval_hours.clamp(1, 168);
        if !self.update.auto_check {
            self.update.auto_download = false;
        }
        self.remote.port = self.remote.port.max(1024);
        self.remote.session_timeout_mins = self.remote.session_timeout_mins.clamp(1, 480);
        self.remote.allowed_users.retain(|u| valid_username(u));
        self.remote.allowed_users.sort();
        self.remote.allowed_users.dedup();
        self.remote.allowed_users.truncate(16);
        if self.remote.allowed_users.is_empty() {
            self.remote.enabled = false;
        }
        if self.remote.auth == RemoteAuth::Approval {
            self.remote.require_approval = true;
        }
        if !self.remote.require_approval {
            self.remote.allow_file_transfer = false;
        }
        self.clipboard.max_items = self.clipboard.max_items.clamp(1, 200);
        self.clipboard.max_item_kb = self.clipboard.max_item_kb.clamp(1, 1024);
        self.clipboard.retention_days = self.clipboard.retention_days.min(365);
        if !self.clipboard.history_enabled && self.clipboard.sync == ClipboardSync::Automatic {
            self.clipboard.sync = ClipboardSync::Manual;
        }
        self.multitasking.virtual_desktops = self.multitasking.virtual_desktops.clamp(1, 16);
        if !self.multitasking.snap_windows {
            self.multitasking.snap_assist = false;
        }
        for cat in ActionCategory::ALL {
            if cat.always_ask() && self.agent.agent.permission(cat) == Permission::Allow {
                let _ = self.agent.agent.set_permission(cat, Permission::Ask);
            }
        }
        if self.agent.agent.enabled {
            self.agent.audit.enabled = true;
        }
        self.agent.audit.redact_secrets = true;
        self.agent.audit.retention_days = self.agent.audit.retention_days.clamp(7, 3650);
        self.agent.audit.max_entries = self.agent.audit.max_entries.clamp(100, 1_000_000);
        self
    }

    pub fn to_config_text(&self) -> String {
        let u = &self.update;
        let r = &self.remote;
        let c = &self.clipboard;
        let m = &self.multitasking;
        let mut s = format!(
            "# Crabby System/Update settings (stored preferences; see module docs)\n\
             update.channel={}\nupdate.auto_check={}\nupdate.auto_download={}\n\
             update.check_interval_hours={}\nupdate.active_hours_start={}\n\
             update.active_hours_end={}\nupdate.restart_policy={}\n\
             update.allow_on_metered={}\n\
             remote.enabled={}\nremote.auth={}\nremote.require_approval={}\n\
             remote.allow_clipboard={}\nremote.allow_file_transfer={}\n\
             remote.port={}\nremote.session_timeout_mins={}\nremote.allowed_users={}\n\
             clipboard.history_enabled={}\nclipboard.sync={}\nclipboard.max_items={}\n\
             clipboard.max_item_kb={}\nclipboard.retention_days={}\n\
             clipboard.clear_on_lock={}\nclipboard.exclude_sensitive={}\n\
             multitasking.snap_windows={}\nmultitasking.snap_assist={}\n\
             multitasking.alt_tab_scope={}\nmultitasking.virtual_desktops={}\n\
             multitasking.show_task_view={}\nmultitasking.titlebar_shake_minimize={}\n\
             agent.enabled={}\naudit.enabled={}\naudit.retention_days={}\n\
             audit.max_entries={}\naudit.log_prompts={}\n",
            u.channel.key(),
            u.auto_check,
            u.auto_download,
            u.check_interval_hours,
            u.active_hours_start,
            u.active_hours_end,
            u.restart_policy.key(),
            u.allow_on_metered,
            r.enabled,
            r.auth.key(),
            r.require_approval,
            r.allow_clipboard,
            r.allow_file_transfer,
            r.port,
            r.session_timeout_mins,
            r.allowed_users.join(","),
            c.history_enabled,
            c.sync.key(),
            c.max_items,
            c.max_item_kb,
            c.retention_days,
            c.clear_on_lock,
            c.exclude_sensitive,
            m.snap_windows,
            m.snap_assist,
            m.alt_tab_scope.key(),
            m.virtual_desktops,
            m.show_task_view,
            m.titlebar_shake_minimize,
            self.agent.agent.enabled,
            self.agent.audit.enabled,
            self.agent.audit.retention_days,
            self.agent.audit.max_entries,
            self.agent.audit.log_prompts,
        );
        // Runtime scheduling state (restart_at / pause_until /
        // last checks) is intentionally not persisted here.
        for cat in ActionCategory::ALL {
            s.push_str(&format!(
                "agent.perm.{}={}\n",
                cat.key(),
                self.agent.agent.permission(cat).key()
            ));
        }
        s
    }

    /// Parse config text. Unknown keys and bad values become
    /// warnings and keep defaults; the result is sanitized, so a
    /// corrupt file can never enable anything unsafe.
    pub fn from_config_text(text: &str) -> (Self, Vec<String>) {
        let mut s = Self::default();
        let mut warnings = Vec::new();
        for (lineno, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                warnings.push(format!("line {}: not key=value", lineno + 1));
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            let bad = |warnings: &mut Vec<String>| {
                warnings.push(format!("line {}: bad value for {k}: {v}", lineno + 1));
            };
            macro_rules! set_bool {
                ($field:expr) => {
                    match v {
                        "true" => $field = true,
                        "false" => $field = false,
                        _ => bad(&mut warnings),
                    }
                };
            }
            macro_rules! set_num {
                ($field:expr, $ty:ty) => {
                    match v.parse::<$ty>() {
                        Ok(n) => $field = n,
                        Err(_) => bad(&mut warnings),
                    }
                };
            }
            match k {
                "update.channel" => match UpdateChannel::from_key(v) {
                    Some(c) => s.update.channel = c,
                    None => bad(&mut warnings),
                },
                "update.auto_check" => set_bool!(s.update.auto_check),
                "update.auto_download" => set_bool!(s.update.auto_download),
                "update.check_interval_hours" => set_num!(s.update.check_interval_hours, u32),
                "update.active_hours_start" => set_num!(s.update.active_hours_start, u8),
                "update.active_hours_end" => set_num!(s.update.active_hours_end, u8),
                "update.restart_policy" => match RestartPolicy::from_key(v) {
                    Some(p) => s.update.restart_policy = p,
                    None => bad(&mut warnings),
                },
                "update.allow_on_metered" => set_bool!(s.update.allow_on_metered),
                "remote.enabled" => set_bool!(s.remote.enabled),
                "remote.auth" => match RemoteAuth::from_key(v) {
                    Some(a) => s.remote.auth = a,
                    None => bad(&mut warnings),
                },
                "remote.require_approval" => set_bool!(s.remote.require_approval),
                "remote.allow_clipboard" => set_bool!(s.remote.allow_clipboard),
                "remote.allow_file_transfer" => set_bool!(s.remote.allow_file_transfer),
                "remote.port" => set_num!(s.remote.port, u16),
                "remote.session_timeout_mins" => set_num!(s.remote.session_timeout_mins, u32),
                "remote.allowed_users" => {
                    s.remote.allowed_users = v
                        .split(',')
                        .map(|u| u.trim().to_string())
                        .filter(|u| !u.is_empty())
                        .collect();
                }
                "clipboard.history_enabled" => set_bool!(s.clipboard.history_enabled),
                "clipboard.sync" => match ClipboardSync::from_key(v) {
                    Some(m) => s.clipboard.sync = m,
                    None => bad(&mut warnings),
                },
                "clipboard.max_items" => set_num!(s.clipboard.max_items, usize),
                "clipboard.max_item_kb" => set_num!(s.clipboard.max_item_kb, usize),
                "clipboard.retention_days" => set_num!(s.clipboard.retention_days, u32),
                "clipboard.clear_on_lock" => set_bool!(s.clipboard.clear_on_lock),
                "clipboard.exclude_sensitive" => set_bool!(s.clipboard.exclude_sensitive),
                "multitasking.snap_windows" => set_bool!(s.multitasking.snap_windows),
                "multitasking.snap_assist" => set_bool!(s.multitasking.snap_assist),
                "multitasking.alt_tab_scope" => match AltTabScope::from_key(v) {
                    Some(a) => s.multitasking.alt_tab_scope = a,
                    None => bad(&mut warnings),
                },
                "multitasking.virtual_desktops" => {
                    set_num!(s.multitasking.virtual_desktops, u32)
                }
                "multitasking.show_task_view" => set_bool!(s.multitasking.show_task_view),
                "multitasking.titlebar_shake_minimize" => {
                    set_bool!(s.multitasking.titlebar_shake_minimize)
                }
                "agent.enabled" => set_bool!(s.agent.agent.enabled),
                "audit.enabled" => set_bool!(s.agent.audit.enabled),
                "audit.retention_days" => set_num!(s.agent.audit.retention_days, u32),
                "audit.max_entries" => set_num!(s.agent.audit.max_entries, usize),
                "audit.log_prompts" => set_bool!(s.agent.audit.log_prompts),
                _ => {
                    if let Some(cat_key) = k.strip_prefix("agent.perm.") {
                        match (ActionCategory::from_key(cat_key), Permission::from_key(v)) {
                            (Some(cat), Some(perm)) => {
                                if let Err(e) = s.agent.agent.set_permission(cat, perm) {
                                    warnings.push(format!("line {}: {e}", lineno + 1));
                                }
                            }
                            _ => bad(&mut warnings),
                        }
                    } else {
                        warnings.push(format!("line {}: unknown key {k}", lineno + 1));
                    }
                }
            }
        }
        (s.sanitized(), warnings)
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
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    /// A button; `label` is its caption.
    Action {
        label: String,
    },
    Link {
        target_section: &'static str,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: &'static str,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
}

fn info(id: &'static str, label: &str, desc: &str, value: String) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Info(value),
    }
}
fn toggle(id: &'static str, label: &str, desc: &str, on: bool) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Toggle { on, locked: false },
    }
}
fn choice(id: &'static str, label: &str, desc: &str, options: &[&str], selected: usize) -> Row {
    Row {
        id,
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Choice {
            options: options.iter().map(|s| s.to_string()).collect(),
            selected: selected.min(options.len().saturating_sub(1)),
        },
    }
}

pub fn rows(section: Section, s: &SystemUpdateSettings, specs: &DeviceSpecs) -> Vec<Row> {
    match section {
        Section::About => specs
            .summary_lines()
            .into_iter()
            .map(|(label, value)| {
                info(
                    "about.spec",
                    label,
                    "Read from this device; serial numbers are never shown",
                    value,
                )
            })
            .collect(),
        Section::Update => vec![
            info(
                "update.status",
                "Update status",
                "Status from the last real package-manager check",
                s.update.status_line(),
            ),
            Row {
                id: "update.check",
                label: "Check for updates".into(),
                desc: "Queries apt/dnf/pacman/zypper + flatpak/snap (read-only)".into(),
                kind: RowKind::Action {
                    label: "Check now".into(),
                },
            },
            choice(
                "update.channel",
                "Update channel",
                s.update.channel.description(),
                &["Stable", "Beta", "Dev"],
                UpdateChannel::ALL
                    .iter()
                    .position(|c| *c == s.update.channel)
                    .unwrap_or(0),
            ),
            toggle(
                "update.auto_check",
                "Check automatically",
                "Stored; automatic checks use the package-manager backend",
                s.update.auto_check,
            ),
            toggle(
                "update.auto_download",
                "Download automatically",
                "Stored; needs automatic checking",
                s.update.auto_download,
            ),
            info(
                "update.active_hours",
                "Active hours",
                "No restart during these hours (stored)",
                format!(
                    "{:02}:00 to {:02}:00",
                    s.update.active_hours_start, s.update.active_hours_end
                ),
            ),
            choice(
                "update.restart_policy",
                "Restart for updates",
                "Stored preference",
                &["Manual", "Scheduled", "Notify only"],
                RestartPolicy::ALL
                    .iter()
                    .position(|p| *p == s.update.restart_policy)
                    .unwrap_or(0),
            ),
            toggle(
                "update.allow_on_metered",
                "Download on metered connections",
                "Stored preference",
                s.update.allow_on_metered,
            ),
        ],
        Section::Recovery => {
            let mut v = vec![
                Row {
                    id: "recovery.reset_settings",
                    label: "Reset Crabby settings".into(),
                    desc: "Settings only; files and apps stay".into(),
                    kind: RowKind::Action {
                        label: "Plan reset".into(),
                    },
                },
                Row {
                    id: "recovery.reset_system",
                    label: "Reset this device".into(),
                    desc: "Plan only; no reinstall backend yet".into(),
                    kind: RowKind::Action {
                        label: "Plan reset".into(),
                    },
                },
            ];
            for opt in advanced_startup_options() {
                v.push(info(opt.id, opt.label, opt.reason, "Unavailable".into()));
            }
            v
        }
        Section::RemoteDesktop => vec![
            info(
                "remote.status",
                "Status",
                "No remote desktop server yet",
                s.remote.status_line(port_listening(s.remote.port)),
            ),
            toggle(
                "remote.enabled",
                "Remote desktop",
                "Stored; nothing becomes reachable until a server exists",
                s.remote.enabled,
            ),
            choice(
                "remote.auth",
                "Sign-in",
                "How a remote session proves itself",
                &["Ask me first", "Password", "Key only"],
                RemoteAuth::ALL
                    .iter()
                    .position(|a| *a == s.remote.auth)
                    .unwrap_or(0),
            ),
            toggle(
                "remote.require_approval",
                "Require my approval",
                "Approve each session at this device",
                s.remote.require_approval,
            ),
            toggle(
                "remote.allow_clipboard",
                "Share clipboard",
                "Stored preference",
                s.remote.allow_clipboard,
            ),
            toggle(
                "remote.allow_file_transfer",
                "Allow file transfer",
                "Needs approval to stay on",
                s.remote.allow_file_transfer,
            ),
            info(
                "remote.allowed_users",
                "Allowed users",
                "Only these accounts may connect",
                if s.remote.allowed_users.is_empty() {
                    "None named yet".into()
                } else {
                    s.remote.allowed_users.join(", ")
                },
            ),
        ],
        Section::Clipboard => vec![
            toggle(
                "clipboard.history_enabled",
                "Clipboard history",
                "Keep recent copies on this device",
                s.clipboard.history_enabled,
            ),
            choice(
                "clipboard.sync",
                "Sync across devices",
                "Stored; no sync backend yet",
                &["Off", "Manual", "Automatic"],
                ClipboardSync::ALL
                    .iter()
                    .position(|m| *m == s.clipboard.sync)
                    .unwrap_or(0),
            ),
            toggle(
                "clipboard.exclude_sensitive",
                "Skip secrets",
                "Heuristic: keys and tokens stay out of history",
                s.clipboard.exclude_sensitive,
            ),
            toggle(
                "clipboard.clear_on_lock",
                "Clear on lock",
                "Empty history when the screen locks",
                s.clipboard.clear_on_lock,
            ),
            info(
                "clipboard.limits",
                "History limits",
                "Item cap and size cap",
                format!(
                    "{} items, {} KiB each",
                    s.clipboard.max_items, s.clipboard.max_item_kb
                ),
            ),
        ],
        Section::Multitasking => {
            let mut v = vec![
                toggle(
                    "multitasking.snap_windows",
                    "Snap windows",
                    "Stored; compositor applies it as it lands",
                    s.multitasking.snap_windows,
                ),
                toggle(
                    "multitasking.snap_assist",
                    "Snap assist",
                    "Suggest windows for the empty half",
                    s.multitasking.snap_assist,
                ),
                choice(
                    "multitasking.alt_tab_scope",
                    "Alt+Tab shows",
                    "Stored preference",
                    &["All desktops", "Current desktop"],
                    AltTabScope::ALL
                        .iter()
                        .position(|a| *a == s.multitasking.alt_tab_scope)
                        .unwrap_or(0),
                ),
                info(
                    "multitasking.virtual_desktops",
                    "Virtual desktops",
                    "Stored preference",
                    s.multitasking.virtual_desktops.to_string(),
                ),
                toggle(
                    "multitasking.show_task_view",
                    "Task view button",
                    "Stored preference",
                    s.multitasking.show_task_view,
                ),
            ];
            for link in multitasking_links() {
                v.push(Row {
                    id: link.id,
                    label: link.label.into(),
                    desc: link.desc.into(),
                    kind: RowKind::Link {
                        target_section: link.target_section,
                    },
                });
            }
            v
        }
        Section::Agent => {
            let mut v = vec![
                toggle(
                    "agent.enabled",
                    "Agent actions",
                    "Off denies every agent action below",
                    s.agent.agent.enabled,
                ),
                Row {
                    id: "audit.enabled",
                    label: "Audit log".into(),
                    desc: "Cannot be off while the agent is enabled".into(),
                    kind: RowKind::Toggle {
                        on: s.agent.audit.enabled,
                        locked: s.agent.agent.enabled,
                    },
                },
                Row {
                    id: "audit.redact_secrets",
                    label: "Redact secrets in audit log".into(),
                    desc: "Always on".into(),
                    kind: RowKind::Toggle {
                        on: true,
                        locked: true,
                    },
                },
                toggle(
                    "audit.log_prompts",
                    "Log prompt text",
                    "Off keeps only action summaries",
                    s.agent.audit.log_prompts,
                ),
                info(
                    "audit.retention",
                    "Audit retention",
                    "Older entries are pruned",
                    format!("{} days", s.agent.audit.retention_days),
                ),
            ];
            for cat in ActionCategory::ALL {
                let perm = s.agent.agent.permission(cat);
                v.push(choice(
                    match cat {
                        ActionCategory::ReadFiles => "agent.perm.read_files",
                        ActionCategory::WriteFiles => "agent.perm.write_files",
                        ActionCategory::DeleteFiles => "agent.perm.delete_files",
                        ActionCategory::RunCommands => "agent.perm.run_commands",
                        ActionCategory::Network => "agent.perm.network",
                        ActionCategory::SendMessages => "agent.perm.send_messages",
                        ActionCategory::SpendMoney => "agent.perm.spend_money",
                        ActionCategory::ChangeSettings => "agent.perm.change_settings",
                        ActionCategory::InstallSoftware => "agent.perm.install_software",
                    },
                    cat.label(),
                    if cat.always_ask() {
                        "Always asks first; Allow is not available"
                    } else {
                        "What the agent may do without asking"
                    },
                    &["Deny", "Ask first", "Allow"],
                    Permission::ALL.iter().position(|p| *p == perm).unwrap_or(1),
                ));
            }
            v
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    Toggle,
    /// Advance a choice row to its next option (wrapping).
    CycleChoice,
    Activate,
}

/// Side effect the shell must perform after `apply` (beyond saving).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Effect {
    None,
    /// Preference saved; no backend applies it yet.
    StoredOnly,
    OpenLink(&'static str),
    /// The thing asked for does not exist yet; status explains.
    Unavailable,
}

/// Apply one interaction. Returns the effect + a status line.
/// Locked and unavailable rows never pretend to have worked.
pub fn apply(s: &mut SystemUpdateSettings, id: &str, action: Action, now: i64) -> (Effect, String) {
    match (id, action) {
        ("update.check", Action::Activate) => {
            // Model-only path (no runner): the shell registry
            // intercepts this button and runs the real backend.
            let outcome = s.update.check_for_updates(now);
            (Effect::Unavailable, outcome.summary())
        }
        ("update.channel", Action::CycleChoice) => {
            let i = UpdateChannel::ALL
                .iter()
                .position(|c| *c == s.update.channel)
                .unwrap_or(0);
            s.update.channel = UpdateChannel::ALL[(i + 1) % UpdateChannel::ALL.len()];
            (
                Effect::StoredOnly,
                format!("Update channel: {} (stored)", s.update.channel.label()),
            )
        }
        ("update.auto_check", Action::Toggle) => {
            s.update.auto_check = !s.update.auto_check;
            if !s.update.auto_check {
                s.update.auto_download = false;
            }
            (
                Effect::StoredOnly,
                format!(
                    "Automatic checking {} (stored)",
                    on_off(s.update.auto_check)
                ),
            )
        }
        ("update.auto_download", Action::Toggle) => {
            if !s.update.auto_check && !s.update.auto_download {
                return (
                    Effect::None,
                    "Turn on automatic checking before automatic download".into(),
                );
            }
            s.update.auto_download = !s.update.auto_download;
            (
                Effect::StoredOnly,
                format!(
                    "Automatic download {} (stored)",
                    on_off(s.update.auto_download)
                ),
            )
        }
        ("update.restart_policy", Action::CycleChoice) => {
            let i = RestartPolicy::ALL
                .iter()
                .position(|p| *p == s.update.restart_policy)
                .unwrap_or(0);
            s.update.restart_policy = RestartPolicy::ALL[(i + 1) % RestartPolicy::ALL.len()];
            if s.update.restart_policy != RestartPolicy::Schedule {
                s.update.restart_at = None;
            }
            (
                Effect::StoredOnly,
                format!(
                    "Restart policy: {} (stored)",
                    s.update.restart_policy.label()
                ),
            )
        }
        ("update.allow_on_metered", Action::Toggle) => {
            s.update.allow_on_metered = !s.update.allow_on_metered;
            (
                Effect::StoredOnly,
                format!(
                    "Metered downloads {} (stored)",
                    on_off(s.update.allow_on_metered)
                ),
            )
        }
        ("recovery.reset_settings", Action::Activate) => (
            Effect::None,
            "Settings reset plan ready; the shell applies it after confirmation".into(),
        ),
        ("recovery.reset_system", Action::Activate) => (
            Effect::Unavailable,
            "No system reinstall backend yet; a gated plan is as far as this goes".into(),
        ),
        ("remote.enabled", Action::Toggle) => {
            if !s.remote.enabled && s.remote.allowed_users.is_empty() {
                return (
                    Effect::None,
                    "Name at least one allowed user before enabling remote desktop".into(),
                );
            }
            s.remote.enabled = !s.remote.enabled;
            (
                Effect::StoredOnly,
                format!(
                    "Remote desktop {} (stored; no server yet)",
                    on_off(s.remote.enabled)
                ),
            )
        }
        ("remote.auth", Action::CycleChoice) => {
            let i = RemoteAuth::ALL
                .iter()
                .position(|a| *a == s.remote.auth)
                .unwrap_or(0);
            s.remote.auth = RemoteAuth::ALL[(i + 1) % RemoteAuth::ALL.len()];
            if s.remote.auth == RemoteAuth::Approval {
                s.remote.require_approval = true;
            }
            (
                Effect::StoredOnly,
                format!("Remote sign-in: {} (stored)", s.remote.auth.label()),
            )
        }
        ("remote.require_approval", Action::Toggle) => {
            if s.remote.require_approval && s.remote.auth == RemoteAuth::Approval {
                return (
                    Effect::None,
                    "\"Ask me first\" sign-in needs approval to stay on".into(),
                );
            }
            s.remote.require_approval = !s.remote.require_approval;
            if !s.remote.require_approval {
                s.remote.allow_file_transfer = false;
            }
            (
                Effect::StoredOnly,
                format!(
                    "Session approval {} (stored)",
                    on_off(s.remote.require_approval)
                ),
            )
        }
        ("remote.allow_clipboard", Action::Toggle) => {
            s.remote.allow_clipboard = !s.remote.allow_clipboard;
            (
                Effect::StoredOnly,
                format!(
                    "Remote clipboard {} (stored)",
                    on_off(s.remote.allow_clipboard)
                ),
            )
        }
        ("remote.allow_file_transfer", Action::Toggle) => {
            if !s.remote.allow_file_transfer && !s.remote.require_approval {
                return (
                    Effect::None,
                    "File transfer needs session approval to stay on".into(),
                );
            }
            s.remote.allow_file_transfer = !s.remote.allow_file_transfer;
            (
                Effect::StoredOnly,
                format!(
                    "Remote file transfer {} (stored)",
                    on_off(s.remote.allow_file_transfer)
                ),
            )
        }
        ("clipboard.history_enabled", Action::Toggle) => {
            s.clipboard.history_enabled = !s.clipboard.history_enabled;
            if !s.clipboard.history_enabled && s.clipboard.sync == ClipboardSync::Automatic {
                s.clipboard.sync = ClipboardSync::Manual;
            }
            (
                Effect::None,
                format!("Clipboard history {}", on_off(s.clipboard.history_enabled)),
            )
        }
        ("clipboard.sync", Action::CycleChoice) => {
            let i = ClipboardSync::ALL
                .iter()
                .position(|m| *m == s.clipboard.sync)
                .unwrap_or(0);
            let next = ClipboardSync::ALL[(i + 1) % ClipboardSync::ALL.len()];
            if next == ClipboardSync::Automatic && !s.clipboard.history_enabled {
                return (
                    Effect::None,
                    "Automatic sync needs clipboard history on".into(),
                );
            }
            s.clipboard.sync = next;
            (
                Effect::StoredOnly,
                format!(
                    "Clipboard sync: {} (stored; no sync backend yet)",
                    next.label()
                ),
            )
        }
        ("clipboard.exclude_sensitive", Action::Toggle) => {
            s.clipboard.exclude_sensitive = !s.clipboard.exclude_sensitive;
            (
                Effect::None,
                format!("Skip secrets {}", on_off(s.clipboard.exclude_sensitive)),
            )
        }
        ("clipboard.clear_on_lock", Action::Toggle) => {
            s.clipboard.clear_on_lock = !s.clipboard.clear_on_lock;
            (
                Effect::None,
                format!("Clear on lock {}", on_off(s.clipboard.clear_on_lock)),
            )
        }
        ("multitasking.snap_windows", Action::Toggle) => {
            s.multitasking.snap_windows = !s.multitasking.snap_windows;
            if !s.multitasking.snap_windows {
                s.multitasking.snap_assist = false;
            }
            (
                Effect::StoredOnly,
                format!(
                    "Snap windows {} (stored)",
                    on_off(s.multitasking.snap_windows)
                ),
            )
        }
        ("multitasking.snap_assist", Action::Toggle) => {
            if !s.multitasking.snap_assist && !s.multitasking.snap_windows {
                return (Effect::None, "Snap assist needs window snapping on".into());
            }
            s.multitasking.snap_assist = !s.multitasking.snap_assist;
            (
                Effect::StoredOnly,
                format!(
                    "Snap assist {} (stored)",
                    on_off(s.multitasking.snap_assist)
                ),
            )
        }
        ("multitasking.alt_tab_scope", Action::CycleChoice) => {
            let i = AltTabScope::ALL
                .iter()
                .position(|a| *a == s.multitasking.alt_tab_scope)
                .unwrap_or(0);
            s.multitasking.alt_tab_scope = AltTabScope::ALL[(i + 1) % AltTabScope::ALL.len()];
            (
                Effect::StoredOnly,
                format!(
                    "Alt+Tab shows: {} (stored)",
                    s.multitasking.alt_tab_scope.label()
                ),
            )
        }
        ("multitasking.show_task_view", Action::Toggle) => {
            s.multitasking.show_task_view = !s.multitasking.show_task_view;
            (
                Effect::StoredOnly,
                format!(
                    "Task view button {} (stored)",
                    on_off(s.multitasking.show_task_view)
                ),
            )
        }
        ("agent.enabled", Action::Toggle) => {
            s.agent.agent.enabled = !s.agent.agent.enabled;
            if s.agent.agent.enabled {
                s.agent.audit.enabled = true;
            }
            (
                Effect::None,
                if s.agent.agent.enabled {
                    "Agent actions on; audit log on".into()
                } else {
                    "Agent actions off; everything is denied".into()
                },
            )
        }
        ("audit.enabled", Action::Toggle) => {
            if s.agent.agent.enabled {
                return (
                    Effect::None,
                    "Audit log cannot be off while the agent is enabled".into(),
                );
            }
            s.agent.audit.enabled = !s.agent.audit.enabled;
            (
                Effect::None,
                format!("Audit log {}", on_off(s.agent.audit.enabled)),
            )
        }
        ("audit.redact_secrets", _) => (Effect::None, "Secret redaction is always on".into()),
        ("audit.log_prompts", Action::Toggle) => {
            s.agent.audit.log_prompts = !s.agent.audit.log_prompts;
            (
                Effect::None,
                format!("Log prompt text {}", on_off(s.agent.audit.log_prompts)),
            )
        }
        _ => {
            if let Some(cat_key) = id.strip_prefix("agent.perm.") {
                if action == Action::CycleChoice {
                    if let Some(cat) = ActionCategory::from_key(cat_key) {
                        let cur = s.agent.agent.permission(cat);
                        let i = Permission::ALL.iter().position(|p| *p == cur).unwrap_or(1);
                        // Cycle, skipping Allow where the guardrail
                        // forbids it instead of landing on an error.
                        for step in 1..=Permission::ALL.len() {
                            let next = Permission::ALL[(i + step) % Permission::ALL.len()];
                            if s.agent.agent.set_permission(cat, next).is_ok() {
                                return (
                                    Effect::None,
                                    format!("{}: {}", cat.label(), next.label()),
                                );
                            }
                        }
                    }
                }
            }
            if action == Action::Activate {
                if let Some(link) = multitasking_links().into_iter().find(|l| l.id == id) {
                    return (
                        Effect::OpenLink(link.target_section),
                        format!("Open {}", link.target_section),
                    );
                }
            }
            (Effect::None, String::new())
        }
    }
}

// ---------------------------------------------------------------------
// Real backend executor. The model check (`check_for_updates`)
// still reports Unavailable without a runner; `check_for_updates_with`
// here queries the actual package managers present (apt / dnf /
// pacman / zypper for the system, flatpak / snap alongside),
// read-only: it never installs, never refreshes metadata with
// privileges, and only sets `last_successful_check` when a real
// source answered. Restore points go through snapper/timeshift
// when present (their privilege failure is reported, never
// sudo'd around), Crabby-settings reset backs up then removes
// the settings files for real, and UEFI setup reboot is the one
// advanced-startup option systemd can actually do.
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSourceResult {
    pub source: String,
    pub updates: Vec<String>,
}

impl CheckOutcome {
    pub fn summary(&self) -> String {
        match self {
            CheckOutcome::Unavailable { reason, .. } => reason.clone(),
            CheckOutcome::Checked {
                sources,
                total_updates,
                ..
            } => {
                if *total_updates == 0 {
                    format!(
                        "Checked {}: everything is up to date",
                        sources
                            .iter()
                            .map(|s| s.source.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                } else {
                    let detail: Vec<String> = sources
                        .iter()
                        .filter(|s| !s.updates.is_empty())
                        .map(|s| {
                            format!(
                                "{}: {} ({})",
                                s.source,
                                s.updates.len(),
                                s.updates
                                    .iter()
                                    .take(5)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        })
                        .collect();
                    format!(
                        "{total_updates} update(s) available — {}",
                        detail.join("; ")
                    )
                }
            }
        }
    }
}

pub const UPDATE_BACKEND_PROGRAMS: &[&str] = &[
    "apt",
    "dnf",
    "pacman",
    "zypper",
    "flatpak",
    "snap",
    "snapper",
    "timeshift",
    "systemctl",
];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(UPDATE_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(owned.clone());
    runner.run(&owned)
}

/// Distro family from /etc/os-release text (ID + ID_LIKE).
pub fn distro_family(os_release: &str) -> &'static str {
    let mut id = String::new();
    let mut like = String::new();
    for line in os_release.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches('"').to_ascii_lowercase();
        } else if let Some(v) = line.strip_prefix("ID_LIKE=") {
            like = v.trim_matches('"').to_ascii_lowercase();
        }
    }
    let all = format!("{id} {like}");
    if all.contains("debian") || all.contains("ubuntu") {
        "debian"
    } else if all.contains("fedora") || all.contains("rhel") || all.contains("centos") {
        "fedora"
    } else if all.contains("arch") || all.contains("manjaro") {
        "arch"
    } else if all.contains("suse") {
        "suse"
    } else {
        "unknown"
    }
}

/// `apt list --upgradable`: `name/suite version arch [upgradable from: x]`.
pub fn parse_apt_upgradable(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter(|l| l.contains("[upgradable from:"))
        .filter_map(|l| l.split('/').next().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .take(200)
        .collect()
}

/// `dnf check-update`: package lines `name.arch  version  repo`
/// after any metadata chatter; exit 100 means updates exist.
pub fn parse_dnf_check_update(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            let name = parts.next()?;
            let _version = parts.next()?;
            let _repo = parts.next()?;
            // Package names carry an arch suffix or are plain
            // lowercase; reject metadata sentences.
            let base = name.rsplit_once('.').map(|(b, _)| b).unwrap_or(name);
            (base.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'-' | b'_' | b'+' | b'.')
            }) && !base.is_empty()
                && l.split_whitespace().count() == 3)
                .then(|| base.to_string())
        })
        .take(200)
        .collect()
}

/// `pacman -Qu`: `name old -> new`.
pub fn parse_pacman_qu(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            let name = parts.next()?;
            (parts.next().is_some() && l.contains("->")).then(|| name.to_string())
        })
        .take(200)
        .collect()
}

/// `zypper --non-interactive list-updates`: table rows after the
/// `---+---` separator; name is the 3rd `|` column.
pub fn parse_zypper_updates(stdout: &str) -> Vec<String> {
    let mut seen_separator = false;
    let mut out = Vec::new();
    for line in stdout.lines() {
        if line.contains("---+") {
            seen_separator = true;
            continue;
        }
        if seen_separator && line.contains('|') {
            let cols: Vec<&str> = line.split('|').map(|c| c.trim()).collect();
            if cols.len() >= 3 && !cols[2].is_empty() {
                out.push(cols[2].to_string());
            }
        }
    }
    out.truncate(200);
    out
}

/// `flatpak remote-ls --updates --columns=application`: one app
/// id per line.
pub fn parse_flatpak_updates(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(|l| l.trim().split_whitespace().next().unwrap_or(""))
        .filter(|s| s.contains('.') && !s.starts_with('-'))
        .map(|s| s.to_string())
        .take(200)
        .collect()
}

/// `snap refresh --list`: table with a Name header, or
/// "All snaps up to date.".
pub fn parse_snap_updates(stdout: &str) -> Vec<String> {
    if stdout.contains("up to date") {
        return Vec::new();
    }
    stdout
        .lines()
        .skip_while(|l| !l.trim_start().starts_with("Name"))
        .skip(1)
        .filter_map(|l| l.split_whitespace().next().map(|s| s.to_string()))
        .take(200)
        .collect()
}

impl UpdateConfig {
    /// Real check. System manager is chosen by distro family
    /// (falling back to probing each), flatpak/snap are checked
    /// alongside when present. A source that is absent is skipped;
    /// a source that errors is reported in the summary only via
    /// exclusion — if *no* source answered, the outcome is
    /// Unavailable and `last_successful_check` stays untouched.
    pub fn check_for_updates_with(
        &mut self,
        now: i64,
        runner: Runner<'_>,
        os_release: &str,
    ) -> CheckOutcome {
        self.last_check_attempt = Some(now);
        let mut attempted: Vec<Vec<String>> = Vec::new();
        let family = distro_family(os_release);
        let system: Vec<(&str, Vec<&str>, fn(&str) -> Vec<String>)> = match family {
            "debian" => vec![(
                "apt",
                vec!["apt", "list", "--upgradable"],
                parse_apt_upgradable,
            )],
            "fedora" => vec![("dnf", vec!["dnf", "check-update"], parse_dnf_check_update)],
            "arch" => vec![("pacman", vec!["pacman", "-Qu"], parse_pacman_qu)],
            "suse" => vec![(
                "zypper",
                vec!["zypper", "--non-interactive", "list-updates"],
                parse_zypper_updates,
            )],
            _ => vec![
                (
                    "apt",
                    vec!["apt", "list", "--upgradable"],
                    parse_apt_upgradable,
                ),
                ("dnf", vec!["dnf", "check-update"], parse_dnf_check_update),
                ("pacman", vec!["pacman", "-Qu"], parse_pacman_qu),
                (
                    "zypper",
                    vec!["zypper", "--non-interactive", "list-updates"],
                    parse_zypper_updates,
                ),
            ],
        };
        let mut sources: Vec<UpdateSourceResult> = Vec::new();
        for (name, argv, parse) in &system {
            match run_argv(runner, &mut attempted, argv) {
                Ok(out) => {
                    // dnf exits 100 when updates exist; pacman -Qu
                    // exits 1 when none. Output shape decides.
                    let updates = parse(&out.stdout);
                    let answered = out.success
                        || !updates.is_empty()
                        || (*name == "pacman" && out.stdout.trim().is_empty())
                        || (*name == "dnf" && out.stdout.contains("Last metadata"));
                    if answered {
                        sources.push(UpdateSourceResult {
                            source: (*name).to_string(),
                            updates,
                        });
                        break;
                    }
                }
                Err(_) => continue,
            }
        }
        for (name, argv, parse) in [
            (
                "flatpak",
                vec!["flatpak", "remote-ls", "--updates", "--columns=application"],
                parse_flatpak_updates as fn(&str) -> Vec<String>,
            ),
            (
                "snap",
                vec!["snap", "refresh", "--list"],
                parse_snap_updates as fn(&str) -> Vec<String>,
            ),
        ] {
            if let Ok(out) = run_argv(runner, &mut attempted, &argv) {
                if out.success {
                    sources.push(UpdateSourceResult {
                        source: name.to_string(),
                        updates: parse(&out.stdout),
                    });
                }
            }
        }
        if sources.is_empty() {
            return CheckOutcome::Unavailable {
                reason: format!(
                    "No package manager answered (tried {}); nothing was checked",
                    attempted
                        .iter()
                        .map(|a| a[0].clone())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                attempted_at: now,
            };
        }
        let total = sources.iter().map(|s| s.updates.len()).sum();
        self.last_successful_check = Some(now);
        CheckOutcome::Checked {
            sources,
            total_updates: total,
            attempted_at: now,
        }
    }
}

/// Real restore point via snapper, then timeshift. Name is
/// validated; privilege failures are reported verbatim (these
/// tools usually need admin — Crabby never sudo's).
pub fn create_restore_point_with(name: &str, runner: Runner<'_>) -> Result<String, String> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || name.chars().any(|c| c.is_control())
    {
        return Err("restore point name failed validation; nothing created".into());
    }
    let mut attempted: Vec<Vec<String>> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for argv in [
        vec![
            "snapper",
            "-c",
            "root",
            "create",
            "--type",
            "single",
            "--description",
            name,
        ],
        vec!["timeshift", "--create", "--comments", name, "--tags", "O"],
    ] {
        match run_argv(runner, &mut attempted, &argv) {
            Ok(out) if out.success => {
                let detail = out
                    .stdout
                    .trim()
                    .lines()
                    .last()
                    .unwrap_or("created")
                    .to_string();
                return Ok(format!(
                    "Restore point {name:?} created via {} ({detail})",
                    argv[0]
                ));
            }
            Ok(out) => failures.push(format!(
                "{}: {}",
                argv[0],
                out.stderr
                    .trim()
                    .lines()
                    .last()
                    .filter(|l| !l.is_empty())
                    .or_else(|| out.stdout.trim().lines().last())
                    .unwrap_or("failed")
            )),
            Err(e) => failures.push(format!("{}: {e}", argv[0])),
        }
    }
    Err(format!(
        "No restore point created ({})",
        failures.join("; ")
    ))
}

/// Execute the Crabby-settings reset plan for real: copy
/// `config_dir` (must be a `.../crabby` directory) to a
/// timestamped sibling backup, then remove its top-level
/// `*.toml` settings files and verify they are gone. Files and
/// apps outside the config dir are untouched.
pub fn reset_crabby_settings(
    config_dir: &std::path::Path,
    now_unix: i64,
) -> Result<String, String> {
    if config_dir
        .file_name()
        .map(|n| n != "crabby")
        .unwrap_or(true)
    {
        return Err(format!(
            "refusing to reset {}: not a crabby config directory",
            config_dir.display()
        ));
    }
    if !config_dir.is_dir() {
        return Ok(format!(
            "No Crabby settings directory at {}; defaults already apply",
            config_dir.display()
        ));
    }
    let parent = config_dir
        .parent()
        .ok_or("config directory has no parent for the backup")?;
    let backup = parent.join(format!("crabby-backup-{now_unix}"));
    if backup.exists() {
        return Err(format!(
            "backup {} already exists; refusing to overwrite",
            backup.display()
        ));
    }
    copy_dir_capped(config_dir, &backup, 512).map_err(|e| {
        format!(
            "backup to {} failed: {e}; nothing removed",
            backup.display()
        )
    })?;
    let mut removed = 0usize;
    let entries = std::fs::read_dir(config_dir).map_err(|e| e.to_string())?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.extension().map(|x| x == "toml").unwrap_or(false) {
            std::fs::remove_file(&path)
                .map_err(|e| format!("could not remove {}: {e}", path.display()))?;
            removed += 1;
        }
    }
    // Verify.
    let remaining = std::fs::read_dir(config_dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    e.path().is_file() && e.path().extension().map(|x| x == "toml").unwrap_or(false)
                })
                .count()
        })
        .unwrap_or(0);
    if remaining > 0 {
        return Err(format!(
            "{remaining} settings file(s) still present after reset; backup is at {}",
            backup.display()
        ));
    }
    Ok(format!(
        "Crabby settings reset: {removed} file(s) removed, backup at {} (defaults return on next start)",
        backup.display()
    ))
}

fn copy_dir_capped(
    src: &std::path::Path,
    dst: &std::path::Path,
    cap: usize,
) -> std::io::Result<usize> {
    let mut count = 0usize;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((from, to)) = stack.pop() {
        std::fs::create_dir_all(&to)?;
        for entry in std::fs::read_dir(&from)?.flatten() {
            let path = entry.path();
            let target = to.join(entry.file_name());
            if path.is_dir() {
                stack.push((path, target));
            } else if path.is_file() {
                count += 1;
                if count > cap {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("more than {cap} files; refusing unbounded backup"),
                    ));
                }
                std::fs::copy(&path, &target)?;
            }
        }
    }
    Ok(count)
}

/// Reboot into UEFI firmware setup via systemd. Destructive:
/// requires the typed phrase, like restart.
pub fn reboot_to_firmware_with(typed: Option<&str>, runner: Runner<'_>) -> Result<String, String> {
    if typed.map(str::trim) != Some("RESTART") {
        return Err("type RESTART exactly to reboot into UEFI firmware settings".into());
    }
    let mut attempted = Vec::new();
    match run_argv(
        runner,
        &mut attempted,
        &["systemctl", "reboot", "--firmware-setup"],
    ) {
        Ok(out) if out.success => Ok("Rebooting into UEFI firmware settings (systemctl)".into()),
        Ok(out) => Err(format!(
            "firmware reboot failed: {}",
            out.stderr
                .trim()
                .lines()
                .last()
                .unwrap_or("firmware setup may not be supported on this machine")
        )),
        Err(e) => Err(format!("systemctl unavailable: {e}; nothing rebooted")),
    }
}

// ---------------------------------------------------------------------
// Host executor round 2: System & Update settings -> host
// ---------------------------------------------------------------------
// Update checking/downloading, restore points and firmware reboot
// already have executors. This applies the stored preferences:
// GNOME Software update behaviour and Windows clipboard-history /
// update active-hours-adjacent user values where a documented
// unprivileged writer exists, and refuses the rest by name
// (channel switching, restart scheduling, remote desktop server,
// clipboard sync: admin/policy or no service behind them).

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_system_update_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &SystemUpdateSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            let software = "org.gnome.software";
            a.gsettings_bool(
                runner,
                "automatic update downloads",
                software,
                "download-updates",
                s.update.auto_download,
            );
            a.gsettings_bool(
                runner,
                "update notifications",
                software,
                "allow-updates",
                s.update.auto_check,
            );
            a.gsettings_bool(
                runner,
                "updates on metered connections",
                software,
                "download-updates-notify",
                s.update.allow_on_metered,
            );
            a.leg_refused("update channel and check interval",
                "channel/interval belong to the distro package manager, not a GNOME Software setting");
            a.leg_refused(
                "clipboard history",
                "GNOME has no stock clipboard-history setting; Crabby Clipboard owns its store",
            );
        }
        OsKind::Windows => {
            a.reg_dword(
                runner,
                "clipboard history",
                r"HKCU\Software\Microsoft\Clipboard",
                "EnableClipboardHistory",
                u32::from(s.clipboard.history_enabled),
            );
            a.reg_dword(
                runner,
                "clipboard sync across devices",
                r"HKCU\Software\Microsoft\Clipboard",
                "CloudClipboardAutomaticUpload",
                u32::from(s.clipboard.sync != ClipboardSync::Off),
            );
            a.leg_refused(
                "automatic updates, active hours and restart policy",
                "Windows Update policy values are HKLM/admin; refused, not elevated",
            );
            a.leg_refused(
                "update channel",
                "channel switching is an admin/Insider enrolment change; refused",
            );
        }
        OsKind::MacOs => {
            a.leg_refused("automatic updates",
                "softwareupdate --schedule writes system prefs and needs administrator; refused, not sudo'd");
            a.leg_refused("clipboard history and sync",
                "macOS has no stock clipboard-history setting; Crabby Clipboard owns its store, Universal Clipboard is an iCloud account setting");
        }
        OsKind::Other => {
            a.leg_refused(
                "system/update settings",
                "no host update backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        if s.remote.enabled {
            a.leg_refused("remote desktop server",
                "no Crabby remote-desktop server exists and host RDP/VNC enablement is admin; preference stays stored");
        }
        if s.update.restart_policy == RestartPolicy::Schedule {
            a.leg_refused("scheduled update restart",
                "restart scheduling belongs to the update backend that owns the pending update; not armed from Settings alone");
        }
        if s.update.channel != UpdateChannel::Stable {
            a.leg_refused("non-stable update channel",
                "beta/dev channel enrolment is a distro/vendor admin change; stored preference only");
        }
        a.leg_refused(
            "clipboard retention/caps/clear-on-lock",
            "Crabby Clipboard store policy with no host equivalent",
        );
    }
    a.finish("System & Update")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_gnome_software_and_windows_clipboard() {
        let s = SystemUpdateSettings::default();
        let probe = apply_system_update_host_with(&MockRunner::new(), OsKind::Linux, &s);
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
        let out = apply_system_update_host_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.applied_legs, 3, "{}", out.message);
        let out = apply_system_update_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("HKLM"), "{}", out.message);
    }

    #[test]
    fn mac_other_and_remote_refusals() {
        let mut s = SystemUpdateSettings::default();
        s.remote.enabled = true;
        s.remote.allowed_users = vec!["roshan".into()];
        let out = apply_system_update_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.message.contains("remote desktop"), "{}", out.message);
        let out = apply_system_update_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn about_parsers() {
        let os = parse_os_release(
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n# comment\nEMPTY=\n",
        );
        assert_eq!(os["PRETTY_NAME"], "Debian GNU/Linux 13 (trixie)");
        assert_eq!(os["ID"], "debian");
        assert!(!os.contains_key("EMPTY"));
        let cpu = "processor\t: 0\nmodel name\t: AMD Ryzen 7\nprocessor\t: 1\nmodel name\t: AMD Ryzen 7\n";
        assert_eq!(parse_cpu_model(cpu).as_deref(), Some("AMD Ryzen 7"));
        assert_eq!(parse_cpu_cores(cpu), 2);
        assert_eq!(
            parse_cpu_model("Hardware\t: BCM2711\n").as_deref(),
            Some("BCM2711")
        );
        assert_eq!(
            parse_meminfo("MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\n"),
            (16_384_000, 8_192_000)
        );
        assert_eq!(parse_uptime_secs("90061.25 123456.7\n"), 90_061);
        assert_eq!(format_uptime(90_061), "1d 1h 1m");
        assert_eq!(human_kib(16_777_216), "16.0 GiB");
        assert_eq!(human_kib(0), "unknown");
        // Live readout never panics and always labels unknowns.
        let specs = read_device_specs();
        assert_eq!(specs.summary_lines().len(), 9);
        assert!(!specs.hostname.is_empty());
        assert!(specs.cpu_cores >= 1);
    }

    #[test]
    fn update_check_stub_is_honest() {
        let mut u = UpdateConfig::default();
        let outcome = u.check_for_updates(1_000);
        assert!(matches!(outcome, CheckOutcome::Unavailable { .. }));
        assert_eq!(u.last_check_attempt, Some(1_000));
        // The stub must never claim a successful check.
        assert_eq!(u.last_successful_check, None);
        assert!(u.status_line().contains("nothing was checked"));
    }

    #[test]
    fn update_scheduling_and_validation() {
        let now = 1_700_000_000;
        let mut u = UpdateConfig::default();
        assert!(u.validate(now).is_empty());
        assert!(u.in_active_hours(9));
        assert!(!u.in_active_hours(23));
        // Wrapping active hours (night shift).
        u.active_hours_start = 22;
        u.active_hours_end = 6;
        assert_eq!(u.active_hours_len(), 8);
        assert!(u.in_active_hours(2) && u.in_active_hours(23) && !u.in_active_hours(12));
        u.active_hours_start = 8;
        u.active_hours_end = 22;
        // Pause / resume / next check.
        u.pause_updates(now, 7).unwrap();
        assert!(u.pause_active(now + 86_400));
        assert_eq!(u.next_auto_check_due(now), None);
        assert!(u.pause_updates(now, 36).is_err());
        u.resume_updates();
        assert_eq!(u.next_auto_check_due(now), Some(now));
        // Restart scheduling gates.
        assert!(u.schedule_restart(now, now - 1).is_err());
        assert!(u.schedule_restart(now, now + 8 * 86_400).is_err());
        u.schedule_restart(now, now + 3600).unwrap();
        assert!(!u.restart_due(now));
        assert!(u.restart_due(now + 3600));
        assert!(u.validate(now).is_empty());
        u.cancel_restart();
        assert_eq!(u.restart_policy, RestartPolicy::NotifyOnly);
        // Invalid combos are reported, not silently accepted.
        u.auto_check = false;
        u.auto_download = true;
        u.active_hours_start = 0;
        u.active_hours_end = 23;
        let errs = u.validate(now);
        assert!(errs.iter().any(|e| e.field == "update.auto_download"));
        assert!(errs.iter().any(|e| e.field == "update.active_hours"));
    }

    #[test]
    fn recovery_plan_gates_and_refuses_execution() {
        // Settings-only reset needs no gates but still is not run
        // by the model.
        let plan = build_recovery_plan(
            ResetScope::CrabbySettings,
            ResetMode::KeepFiles,
            &RecoveryOptions::default(),
        )
        .unwrap();
        assert!(plan.execution_blocker.is_none());
        assert!(plan.execute().is_err());
        // System remove-everything: every gate reported at once.
        let err = build_recovery_plan(
            ResetScope::System,
            ResetMode::RemoveEverything,
            &RecoveryOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.len(), 3);
        let opts = RecoveryOptions {
            backup_confirmed: true,
            backup_waived: false,
            confirm_phrase: "RESET".into(),
            plugged_in: true,
        };
        let plan =
            build_recovery_plan(ResetScope::System, ResetMode::RemoveEverything, &opts).unwrap();
        assert!(plan.steps.iter().any(|s| s.destructive));
        assert!(plan.execution_blocker.is_some());
        assert!(plan.execute().is_err());
        // Wrong phrase (case-sensitive) still blocks.
        let mut bad = opts.clone();
        bad.confirm_phrase = "reset".into();
        assert!(
            build_recovery_plan(ResetScope::System, ResetMode::RemoveEverything, &bad).is_err()
        );
        // Keep-files warns apps do not survive.
        let plan = build_recovery_plan(ResetScope::System, ResetMode::KeepFiles, &opts).unwrap();
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("does not keep apps")));
        // Advanced startup / restore points are honestly unavailable.
        assert!(advanced_startup_options().iter().all(|o| !o.available));
        assert!(create_restore_point("before update").is_err());
    }

    #[test]
    fn remote_desktop_validation_and_listen_parse() {
        let mut r = RemoteDesktopConfig::default();
        assert!(r.validate().is_empty());
        r.enabled = true; // no allowed users yet
        assert!(r
            .validate()
            .iter()
            .any(|e| e.field == "remote.allowed_users"));
        r.allowed_users = vec!["roshan".into(), "Bad User!".into()];
        assert!(r
            .validate()
            .iter()
            .any(|e| e.message.contains("invalid username")));
        r.allowed_users = vec!["roshan".into()];
        r.require_approval = false; // auth is Approval: inconsistent
        r.allow_file_transfer = true; // unattended + files: forbidden
        let errs = r.validate();
        assert!(errs.iter().any(|e| e.field == "remote.require_approval"));
        assert!(errs.iter().any(|e| e.field == "remote.allow_file_transfer"));
        r.port = 80;
        assert!(r.validate().iter().any(|e| e.field == "remote.port"));
        assert!(valid_username("_svc-1") && !valid_username("1root") && !valid_username(""));
        // /proc/net/tcp: local_address hex port, state 0A = LISTEN.
        let tcp = "  sl  local_address rem_address   st\n   0: 00000000:0D3D 00000000:0000 0A\n   1: 0100007F:0016 00000000:0000 01\n";
        assert!(parse_tcp_listening(tcp, 3389)); // 0x0D3D
        assert!(!parse_tcp_listening(tcp, 22)); // present but not listening
        assert!(r.status_line(true).contains("not Crabby"));
    }

    #[test]
    fn clipboard_policy() {
        let c = ClipboardConfig::default();
        assert_eq!(c.should_store("hello"), StoreDecision::Store);
        assert!(matches!(c.should_store("  "), StoreDecision::Reject(_)));
        assert!(matches!(
            c.should_store("-----BEGIN OPENSSH PRIVATE KEY-----"),
            StoreDecision::Reject(_)
        ));
        assert!(matches!(
            c.should_store("Authorization: Bearer abc123"),
            StoreDecision::Reject(_)
        ));
        assert!(matches!(
            c.should_store(&"x".repeat(65 * 1024)),
            StoreDecision::Reject(_)
        ));
        let mut off = c.clone();
        off.history_enabled = false;
        off.sync = ClipboardSync::Automatic;
        assert!(off.validate().iter().any(|e| e.field == "clipboard.sync"));
        assert!(matches!(
            off.should_store("hello"),
            StoreDecision::Reject(_)
        ));
        // Normal prose mentioning passwords is not eaten.
        assert_eq!(
            c.should_store("the password field is on the left"),
            StoreDecision::Store
        );
    }

    #[test]
    fn multitasking_validation_and_links() {
        let mut m = MultitaskingConfig::default();
        assert!(m.validate().is_empty());
        m.snap_windows = false; // snap_assist still on
        m.virtual_desktops = 99;
        let errs = m.validate();
        assert_eq!(errs.len(), 2);
        let links = multitasking_links();
        assert!(links.len() >= 4);
        assert!(links.iter().all(|l| !l.target_section.is_empty()));
        // Links are activatable through apply().
        let mut s = SystemUpdateSettings::default();
        let (fx, _) = apply(&mut s, links[0].id, Action::Activate, 0);
        assert_eq!(fx, Effect::OpenLink("Display"));
    }

    #[test]
    fn agent_permissions_guardrails_and_decisions() {
        let mut a = AgentSettings::default();
        // Master switch off denies everything, even reads.
        assert_eq!(decide(&a, ActionCategory::ReadFiles, false), Decision::Deny);
        a.agent.enabled = true;
        assert_eq!(
            decide(&a, ActionCategory::ReadFiles, false),
            Decision::Allow
        );
        assert_eq!(
            decide(&a, ActionCategory::WriteFiles, false),
            Decision::AskUser
        );
        // Destructive escalates Allow to Ask.
        assert_eq!(
            decide(&a, ActionCategory::ReadFiles, true),
            Decision::AskUser
        );
        // Spend/delete can never be Allow.
        assert!(a
            .agent
            .set_permission(ActionCategory::SpendMoney, Permission::Allow)
            .is_err());
        assert!(a
            .agent
            .set_permission(ActionCategory::DeleteFiles, Permission::Allow)
            .is_err());
        a.agent
            .set_permission(ActionCategory::WriteFiles, Permission::Allow)
            .unwrap();
        assert_eq!(
            decide(&a, ActionCategory::WriteFiles, false),
            Decision::Allow
        );
        assert_eq!(
            decide(&a, ActionCategory::WriteFiles, true),
            Decision::AskUser
        );
        // Audit cannot be off while enabled; redaction locked.
        a.audit.enabled = false;
        a.audit.redact_secrets = false;
        let errs = a.validate();
        assert!(errs.iter().any(|e| e.field == "audit.enabled"));
        assert!(errs.iter().any(|e| e.field == "audit.redact_secrets"));
    }

    #[test]
    fn audit_redaction_prune_and_cap() {
        assert_eq!(
            redact_secrets("deploy token=abc123 password: hunter2 done"),
            "deploy token=[redacted] password=[redacted] done"
        );
        assert_eq!(
            redact_secrets("Authorization: Bearer abc123 ok"),
            "Authorization=[redacted] Bearer [redacted] ok"
        );
        assert_eq!(redact_secrets("wrote 3 files"), "wrote 3 files");
        let mut log = AuditLog::default();
        log.record(
            100,
            ActionCategory::RunCommands,
            "ran deploy api_key=xyz",
            Decision::AskUser,
            "ok",
            2,
        );
        assert!(!log.entries()[0].summary.contains("xyz"));
        log.record(
            200,
            ActionCategory::ReadFiles,
            "read a",
            Decision::Allow,
            "ok",
            2,
        );
        log.record(
            300,
            ActionCategory::ReadFiles,
            "read b",
            Decision::Allow,
            "ok",
            2,
        );
        assert_eq!(log.entries().len(), 2); // capped, oldest dropped
        assert_eq!(log.prune(300 + 91 * 86_400, 90), 2);
        assert!(log.entries().is_empty());
    }

    #[test]
    fn config_round_trip_and_hostile_input() {
        let mut s = SystemUpdateSettings::default();
        s.update.channel = UpdateChannel::Beta;
        s.remote.allowed_users = vec!["roshan".into()];
        s.remote.enabled = true;
        s.agent.agent.enabled = true;
        s.agent
            .agent
            .set_permission(ActionCategory::Network, Permission::Allow)
            .unwrap();
        let (back, warnings) = SystemUpdateSettings::from_config_text(&s.to_config_text());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back, s);
        // Hostile / corrupt config: guardrails survive, warnings fly.
        let hostile = "\
            agent.enabled=true\n\
            agent.perm.spend_money=allow\n\
            agent.perm.delete_files=allow\n\
            audit.enabled=false\n\
            remote.enabled=true\n\
            remote.port=22\n\
            clipboard.max_items=99999\n\
            update.channel=nightly\n\
            bogus.key=1\n\
            not a config line\n";
        let (s, warnings) = SystemUpdateSettings::from_config_text(hostile);
        assert!(warnings.len() >= 4, "{warnings:?}");
        assert_eq!(
            s.agent.agent.permission(ActionCategory::SpendMoney),
            Permission::Ask
        );
        assert_eq!(
            s.agent.agent.permission(ActionCategory::DeleteFiles),
            Permission::Ask
        );
        assert!(s.agent.audit.enabled); // forced back on
        assert!(s.agent.audit.redact_secrets);
        assert!(!s.remote.enabled); // no allowed users named
        assert_eq!(s.remote.port, 1024); // clamped off privileged
        assert_eq!(s.clipboard.max_items, 200);
        assert_eq!(s.update.channel, UpdateChannel::Stable); // bad value kept default
        assert!(s.validate(1_700_000_000).is_empty());
    }

    #[test]
    fn rows_cover_sections_and_apply_respects_locks() {
        let specs = DeviceSpecs {
            hostname: "crabby".into(),
            cpu_cores: 8,
            ..Default::default()
        };
        let mut s = SystemUpdateSettings::default();
        for section in Section::ALL {
            let r = rows(section, &s, &specs);
            assert!(r.len() >= 5, "{} has {} rows", section.label(), r.len());
            assert_eq!(Section::from_name(section.label()), Some(section));
        }
        assert_eq!(Section::About.shifted(-1), Section::Agent);
        // Check button reports unavailable and records only attempt.
        let (fx, msg) = apply(&mut s, "update.check", Action::Activate, 500);
        assert_eq!(fx, Effect::Unavailable);
        assert!(msg.contains("nothing was checked"));
        assert_eq!(s.update.last_successful_check, None);
        // Remote enable is gated on naming a user.
        let (fx, _) = apply(&mut s, "remote.enabled", Action::Toggle, 0);
        assert_eq!(fx, Effect::None);
        assert!(!s.remote.enabled);
        s.remote.allowed_users = vec!["roshan".into()];
        apply(&mut s, "remote.enabled", Action::Toggle, 0);
        assert!(s.remote.enabled);
        // Agent on forces audit on and locks it; redaction locked.
        apply(&mut s, "agent.enabled", Action::Toggle, 0);
        assert!(s.agent.audit.enabled);
        apply(&mut s, "audit.enabled", Action::Toggle, 0);
        assert!(s.agent.audit.enabled);
        let (_, msg) = apply(&mut s, "audit.redact_secrets", Action::Toggle, 0);
        assert!(msg.contains("always on"));
        // Permission cycling skips Allow for spend money:
        // Ask -> Deny -> Ask, never Allow.
        for _ in 0..4 {
            apply(&mut s, "agent.perm.spend_money", Action::CycleChoice, 0);
            assert_ne!(
                s.agent.agent.permission(ActionCategory::SpendMoney),
                Permission::Allow
            );
        }
        // Ordinary permission cycles through all three.
        let start = s.agent.agent.permission(ActionCategory::Network);
        for _ in 0..3 {
            apply(&mut s, "agent.perm.network", Action::CycleChoice, 0);
        }
        assert_eq!(s.agent.agent.permission(ActionCategory::Network), start);
        // Whole default state validates clean.
        assert!(SystemUpdateSettings::default()
            .validate(1_700_000_000)
            .is_empty());
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn parsers_for_every_manager() {
        assert_eq!(
            parse_apt_upgradable(
                "Listing... Done\ncurl/jammy-updates 7.81 amd64 [upgradable from: 7.80]\nlibssl3/jammy 3.0 amd64 [upgradable from: 2.9]\n"
            ),
            vec!["curl", "libssl3"]
        );
        assert_eq!(
            parse_dnf_check_update(
                "Last metadata expiration check: 0:01:00 ago.\n\ncurl.x86_64  7.81.0  updates\nkernel.x86_64 6.8.1 updates\n"
            ),
            vec!["curl", "kernel"]
        );
        assert_eq!(
            parse_pacman_qu("linux 6.8.1-1 -> 6.8.2-1\nmesa 24.0-1 -> 24.0-2\n"),
            vec!["linux", "mesa"]
        );
        assert_eq!(
            parse_zypper_updates(
                "S | Repository | Name | Current | Available | Arch\n--+---+---+---+---+---\nv | repo | curl | 7.8 | 7.9 | x86_64\n"
            ),
            vec!["curl"]
        );
        assert_eq!(
            parse_flatpak_updates("org.mozilla.firefox\norg.gimp.GIMP\n"),
            vec!["org.mozilla.firefox", "org.gimp.GIMP"]
        );
        assert_eq!(
            parse_snap_updates("All snaps up to date.\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_snap_updates(
                "Name  Version  Rev  Size  Publisher  Notes\ncore22  1  2  3  canonical  base\n"
            ),
            vec!["core22"]
        );
        assert_eq!(distro_family("ID=ubuntu\nID_LIKE=debian\n"), "debian");
        assert_eq!(distro_family("ID=arch\n"), "arch");
        assert_eq!(distro_family("ID=fedora\n"), "fedora");
    }

    #[test]
    fn real_check_aggregates_and_only_then_claims_success() {
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new()
            .on(
                &["apt", "list", "--upgradable"],
                CommandOutput::ok("curl/jammy 7.81 amd64 [upgradable from: 7.80]\n"),
            )
            .on(
                &["flatpak", "remote-ls", "--updates", "--columns=application"],
                CommandOutput::ok("org.mozilla.firefox\n"),
            );
        let outcome = u.check_for_updates_with(5000, &runner, "ID=ubuntu\n");
        match &outcome {
            CheckOutcome::Checked {
                total_updates,
                sources,
                ..
            } => {
                assert_eq!(*total_updates, 2);
                assert_eq!(sources.len(), 2);
            }
            other => panic!("expected Checked, got {other:?}"),
        }
        assert_eq!(u.last_successful_check, Some(5000));
        assert!(outcome.summary().contains("2 update(s)"));
        assert!(outcome.summary().contains("curl"));

        // No manager answers -> Unavailable, success untouched.
        let mut u = UpdateConfig::default();
        let outcome = u.check_for_updates_with(6000, &MockRunner::new(), "ID=ubuntu\n");
        assert!(matches!(outcome, CheckOutcome::Unavailable { .. }));
        assert_eq!(u.last_successful_check, None);

        // dnf exit-100 shape: failure status, updates in stdout.
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new().on(
            &["dnf", "check-update"],
            CommandOutput {
                success: false,
                stdout: "curl.x86_64 7.81 updates\n".into(),
                stderr: String::new(),
            },
        );
        let outcome = u.check_for_updates_with(7000, &runner, "ID=fedora\n");
        assert!(matches!(
            outcome,
            CheckOutcome::Checked {
                total_updates: 1,
                ..
            }
        ));
    }

    #[test]
    fn restore_point_and_firmware_gates() {
        let runner = MockRunner::new().on(
            &[
                "snapper",
                "-c",
                "root",
                "create",
                "--type",
                "single",
                "--description",
                "before update",
            ],
            CommandOutput::ok("created snapshot 42\n"),
        );
        assert!(create_restore_point_with("before update", &runner)
            .unwrap()
            .contains("snapper"));
        assert!(create_restore_point_with("--help", &MockRunner::new()).is_err());
        assert!(create_restore_point_with("x", &MockRunner::new()).is_err());
        assert!(reboot_to_firmware_with(None, &MockRunner::new()).is_err());
        let runner = MockRunner::new().on(
            &["systemctl", "reboot", "--firmware-setup"],
            CommandOutput::ok(""),
        );
        assert!(reboot_to_firmware_with(Some("RESTART"), &runner).is_ok());
    }

    #[test]
    fn crabby_settings_reset_backs_up_then_removes() {
        let base = std::env::temp_dir().join(format!("crabby-reset-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cfg = base.join("crabby");
        std::fs::create_dir_all(cfg.join("sub")).unwrap();
        std::fs::write(cfg.join("settings.toml"), "theme=\"dark\"\n").unwrap();
        std::fs::write(cfg.join("keep.txt"), "keep\n").unwrap();
        std::fs::write(cfg.join("sub/nested.toml"), "x=1\n").unwrap();
        let msg = reset_crabby_settings(&cfg, 12345).unwrap();
        assert!(msg.contains("1 file(s) removed"), "{msg}");
        assert!(!cfg.join("settings.toml").exists());
        assert!(cfg.join("keep.txt").exists());
        let backup = base.join("crabby-backup-12345");
        assert_eq!(
            std::fs::read_to_string(backup.join("settings.toml")).unwrap(),
            "theme=\"dark\"\n"
        );
        // Refuses non-crabby dirs and double backup.
        assert!(reset_crabby_settings(&base, 999).is_err());
        std::fs::write(cfg.join("settings.toml"), "x=1\n").unwrap();
        assert!(reset_crabby_settings(&cfg, 12345).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_redact_secrets_unicode_offset_no_panic_no_leak() {
        // No separator: not an assignment, but must not panic
        // slicing at Unicode-lowered offsets.
        let out = redact_secrets("\u{130}password\u{e9} hunter2");
        assert!(out.contains("password"), "{out:?}");
        for text in ["--password=hunter2", "{\"password\":\"hunter2\"}"] {
            assert!(!redact_secrets(text).contains("hunter2"), "{text} leaked");
        }
        let out = redact_secrets("\u{130}password=hunter2");
        assert!(!out.contains("hunter2"), "secret leaked: {out:?}");
    }
}
