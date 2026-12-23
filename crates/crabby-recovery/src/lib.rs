//! Crabby Recovery — model, honest detection, gated actions and the
//! semantic agent API. Pure Rust, zero external dependencies; the GUI
//! binary draws on the Crabby UI engine (foundation/platform/render/
//! text/ui path crates).
//!
//! Safety posture (P0/P1): this tool *reads* what it can verify and
//! *plans* what it cannot safely do. It never escalates privileges,
//! never runs Timeshift/snapper/btrfs/VSS/tmutil commands, and every
//! destructive path (restore, reset, recovery-drive write) is
//! disabled by construction — the model says so, the GUI shows so,
//! and the agent API denies it and writes an audit entry. Creating a
//! restore point is gated (label + available provider + admin
//! acknowledgement + typed phrase for agents) and, even then, stops
//! at a reviewed plan: execution needs a privileged helper that does
//! not exist yet, so claiming otherwise would be dishonest.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub mod boot_mode;
pub mod i18n;
pub mod prefs;
pub mod snapshot_plan;
mod winmac;
pub use boot_mode::{
    boot_status_from_cmdline, boot_status_unknown, parse_cmdline, BootMode, BootStatus,
};
pub use i18n::{tr, Key as I18nKey, Locale};
pub use prefs::Prefs;
pub use snapshot_plan::{
    diff_manifests, plan_restore, plan_retention, sha256_hex, verify_manifest, Manifest,
    ManifestDiff, ManifestEntry, RestorePlan, RetentionDecision, RetentionPolicy, VerifyReport,
};
pub use winmac::{
    parse_reagentc_info, parse_tmutil_destinationinfo, parse_tmutil_listbackups,
    parse_tmutil_status, parse_vss_creation_time, parse_vssadmin_shadows, ReagentcInfo,
    TmDestination, TmStatus,
};

// ------------------------------------------------------------------
// Core model
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformKind {
    Linux,
    Windows,
    MacOs,
    Other,
}

impl PlatformKind {
    pub fn current() -> Self {
        if cfg!(target_os = "linux") {
            PlatformKind::Linux
        } else if cfg!(windows) {
            PlatformKind::Windows
        } else if cfg!(target_os = "macos") {
            PlatformKind::MacOs
        } else {
            PlatformKind::Other
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PlatformKind::Linux => "Linux",
            PlatformKind::Windows => "Windows",
            PlatformKind::MacOs => "macOS",
            PlatformKind::Other => "Unknown OS",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderKind {
    Timeshift,
    Snapper,
    Btrfs,
    WindowsRestore,
    TimeMachine,
}

impl ProviderKind {
    pub fn id(self) -> &'static str {
        match self {
            ProviderKind::Timeshift => "timeshift",
            ProviderKind::Snapper => "snapper",
            ProviderKind::Btrfs => "btrfs",
            ProviderKind::WindowsRestore => "windows-restore",
            ProviderKind::TimeMachine => "time-machine",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ProviderKind::Timeshift => "Timeshift",
            ProviderKind::Snapper => "Snapper (Btrfs)",
            ProviderKind::Btrfs => "Btrfs subvolumes",
            ProviderKind::WindowsRestore => "Windows System Restore",
            ProviderKind::TimeMachine => "Time Machine",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderStatus {
    Available,
    NotConfigured,
    NotInstalled,
    Stub,
    PermissionDenied,
    UnsupportedPlatform,
}

impl ProviderStatus {
    pub fn label(self) -> &'static str {
        match self {
            ProviderStatus::Available => "Available",
            ProviderStatus::NotConfigured => "Not configured",
            ProviderStatus::NotInstalled => "Not detected",
            ProviderStatus::Stub => "Stub",
            ProviderStatus::PermissionDenied => "No access",
            ProviderStatus::UnsupportedPlatform => "Unsupported",
        }
    }
    pub fn is_usable(self) -> bool {
        matches!(self, ProviderStatus::Available)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Provider {
    pub kind: ProviderKind,
    pub status: ProviderStatus,
    pub detail: String,
    pub executable: Option<String>,
    pub store_path: Option<String>,
}

impl Provider {
    pub fn id(&self) -> &'static str {
        self.kind.id()
    }
    pub fn name(&self) -> &'static str {
        self.kind.name()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotKind {
    Manual,
    Scheduled,
    PreUpdate,
    System,
    Unknown,
}

impl SnapshotKind {
    pub fn label(self) -> &'static str {
        match self {
            SnapshotKind::Manual => "Manual",
            SnapshotKind::Scheduled => "Scheduled",
            SnapshotKind::PreUpdate => "Pre-update",
            SnapshotKind::System => "System",
            SnapshotKind::Unknown => "Snapshot",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RestorePoint {
    pub id: String,
    pub provider_id: String,
    pub label: String,
    pub created_unix: Option<i64>,
    pub created_label: String,
    pub kind: SnapshotKind,
    pub size_bytes: Option<u64>,
    pub description: String,
    pub verified: bool,
    pub tags: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupState {
    Healthy,
    Stale,
    NeverRun,
    NotConfigured,
    Unknown,
}

impl BackupState {
    pub fn label(self) -> &'static str {
        match self {
            BackupState::Healthy => "Up to date",
            BackupState::Stale => "Stale",
            BackupState::NeverRun => "No backups yet",
            BackupState::NotConfigured => "Not configured",
            BackupState::Unknown => "Unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BackupStatus {
    pub provider_id: String,
    pub state: BackupState,
    pub last_backup_unix: Option<i64>,
    pub destination: Option<String>,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    InfoOnly,
    NeedsReboot,
    DisabledDangerous,
    Unsupported,
}

impl Availability {
    pub fn label(self) -> &'static str {
        match self {
            Availability::InfoOnly => "Info only",
            Availability::NeedsReboot => "Needs reboot",
            Availability::DisabledDangerous => "Disabled",
            Availability::Unsupported => "Unsupported",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BootOption {
    pub id: String,
    pub title: String,
    pub detail: String,
    pub availability: Availability,
    pub reference: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DangerLevel {
    Moderate,
    High,
    Critical,
}

impl DangerLevel {
    pub fn label(self) -> &'static str {
        match self {
            DangerLevel::Moderate => "Moderate risk",
            DangerLevel::High => "High risk",
            DangerLevel::Critical => "Critical risk",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResetOption {
    pub id: String,
    pub title: String,
    pub detail: String,
    pub danger: DangerLevel,
    pub keeps_files: bool,
    pub enabled: bool,
    pub gate_reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryState {
    pub platform: PlatformKind,
    pub providers: Vec<Provider>,
    pub points: Vec<RestorePoint>,
    pub backups: Vec<BackupStatus>,
    pub boot_options: Vec<BootOption>,
    pub reset_options: Vec<ResetOption>,
    pub scanned_unix: i64,
    pub sample_data: bool,
    pub notes: Vec<String>,
}

impl RecoveryState {
    pub fn provider(&self, id: &str) -> Option<&Provider> {
        self.providers.iter().find(|p| p.id() == id)
    }
    pub fn point(&self, id: &str) -> Option<&RestorePoint> {
        self.points.iter().find(|p| p.id == id)
    }
    pub fn usable_providers(&self) -> usize {
        self.providers
            .iter()
            .filter(|p| p.status.is_usable())
            .count()
    }
    pub fn latest_point(&self) -> Option<&RestorePoint> {
        self.points
            .iter()
            .filter(|p| p.created_unix.is_some())
            .max_by_key(|p| p.created_unix.unwrap())
            .or_else(|| self.points.first())
    }
    pub fn points_for(&self, provider_id: &str) -> usize {
        self.points
            .iter()
            .filter(|p| p.provider_id == provider_id)
            .count()
    }

    pub fn readiness(&self, now_unix: i64) -> (u32, Vec<String>) {
        // Sample data is fabricated: it scores nothing, however
        // available/verified its invented providers look.
        if self.sample_data {
            return (
                0,
                vec!["Sample data (--demo): readiness is not measured on this machine".into()],
            );
        }
        let mut score = 0u32;
        let mut reasons = Vec::new();
        if self.usable_providers() > 0 {
            score += 30;
            reasons.push(format!("{} provider(s) available", self.usable_providers()));
        } else {
            reasons.push("No usable snapshot provider detected".into());
        }
        // Only verified points score: an unverified date-named
        // directory (or sample data) is listed, never counted as
        // protection. Freshness likewise needs a verified, sane,
        // non-future point.
        let verified_points = self.points.iter().filter(|p| p.verified).count();
        let unverified_points = self.points.len() - verified_points;
        let latest = self
            .points
            .iter()
            .filter(|p| p.verified)
            .filter_map(|p| p.created_unix)
            .filter(|t| sane_point_time(*t, now_unix))
            .max();
        if verified_points > 0 {
            score += 30;
            reasons.push(format!("{verified_points} verified restore point(s) found"));
            if let Some(latest) = latest {
                let age_days = now_unix.saturating_sub(latest).max(0) / 86_400;
                if age_days <= 7 {
                    score += 25;
                    reasons.push(format!("Latest verified point is {age_days} day(s) old"));
                } else if age_days <= 30 {
                    score += 12;
                    reasons.push(format!("Latest verified point is {age_days} days old"));
                } else {
                    reasons.push(format!(
                        "Latest verified point is {age_days} days old (stale)"
                    ));
                }
            }
        } else {
            reasons.push("No verified restore points found".into());
        }
        if unverified_points > 0 {
            reasons.push(format!(
                "{unverified_points} unverified restore point(s) do not count toward readiness"
            ));
        }
        if self
            .points
            .iter()
            .filter_map(|p| p.created_unix)
            .any(|t| t > now_unix.saturating_add(86_400))
        {
            reasons.push("A restore point is future-dated and does not count as fresh".into());
        }
        // A Healthy backup only scores when a verified fresh
        // point backs it; a bare state value proves nothing.
        let fresh_verified = latest
            .map(|t| now_unix.saturating_sub(t) <= 7 * 86_400)
            .unwrap_or(false);
        if fresh_verified && self.backups.iter().any(|b| b.state == BackupState::Healthy) {
            score += 15;
            reasons.push("A backup is up to date".into());
        } else {
            reasons.push("No up-to-date backup confirmed".into());
        }
        (score.min(100), reasons)
    }

    pub fn readiness_label(score: u32) -> &'static str {
        match score.min(100) {
            85..=100 => "Well covered",
            55..=84 => "Partially covered",
            25..=54 => "Thin coverage",
            _ => "Not protected",
        }
    }
}

// ------------------------------------------------------------------
// Platform catalogues: boot + reset options (info / disabled only)
// ------------------------------------------------------------------

pub fn boot_options(platform: PlatformKind) -> Vec<BootOption> {
    let opt = |id: &str, title: &str, detail: &str, a: Availability, r: Option<&str>| BootOption {
        id: id.into(),
        title: title.into(),
        detail: detail.into(),
        availability: a,
        reference: r.map(str::to_string),
    };
    match platform {
        PlatformKind::Linux => vec![
            opt("boot-menu", "Boot menu / previous kernel",
                "Hold Shift (BIOS) or tap Esc (UEFI) during boot to pick an older kernel or a snapshot entry if your bootloader offers one.",
                Availability::NeedsReboot, None),
            opt("recovery-mode", "Recovery mode (single-user)",
                "The GRUB \"Advanced options\" recovery entry boots to a root maintenance shell for fsck, password and network repair.",
                Availability::NeedsReboot, None),
            opt("uefi-firmware", "UEFI firmware settings",
                "Reboot into firmware setup to change boot order or Secure Boot. Crabby Recovery never writes firmware variables.",
                Availability::NeedsReboot, Some("systemctl reboot --firmware-setup")),
            opt("live-usb", "Live USB rescue",
                "Boot a Linux live image to repair the bootloader, chroot into the install, or restore a Timeshift/Snapper snapshot offline.",
                Availability::InfoOnly, None),
            opt("memory-test", "Memory diagnostic",
                "Memtest86+ from the boot menu checks RAM when crashes look like hardware faults rather than software.",
                Availability::NeedsReboot, None),
        ],
        PlatformKind::Windows => vec![
            opt("startup-repair", "Startup Repair",
                "Windows Recovery Environment (WinRE) repairs boot configuration automatically. Reach it via Settings > Recovery > Advanced startup.",
                Availability::NeedsReboot, Some("shutdown /r /o /t 0")),
            opt("safe-mode", "Safe Mode",
                "WinRE > Troubleshoot > Advanced options > Startup Settings boots with minimal drivers for driver/rollback work.",
                Availability::NeedsReboot, None),
            opt("uefi-firmware", "UEFI firmware settings",
                "WinRE > Troubleshoot > Advanced options > UEFI Firmware Settings.",
                Availability::NeedsReboot, None),
            opt("system-restore-winre", "System Restore from WinRE",
                "Restore points can be applied from WinRE even when Windows will not start. Enumeration here reads vssadmin shadow copies; WinRE is authoritative for applying.",
                Availability::NeedsReboot, None),
        ],
        PlatformKind::MacOs => vec![
            opt("macos-recovery", "macOS Recovery",
                "Hold Command-R (Intel) or press-and-hold power (Apple silicon) for Disk Utility, reinstall and Time Machine restore.",
                Availability::NeedsReboot, None),
            opt("safe-mode", "Safe Mode",
                "Hold Shift at startup (Intel) or via startup options (Apple silicon) to load only essential extensions.",
                Availability::NeedsReboot, None),
            opt("time-machine-restore", "Restore from Time Machine",
                "Available from macOS Recovery or Migration Assistant. Enumeration here reads tmutil; the backup disk is authoritative.",
                Availability::NeedsReboot, None),
        ],
        PlatformKind::Other => vec![opt(
            "unknown",
            "No boot options catalogued",
            "This OS is not covered yet; use its vendor recovery environment.",
            Availability::Unsupported,
            None,
        )],
    }
}

pub fn reset_options(platform: PlatformKind) -> Vec<ResetOption> {
    let reason = "Disabled in Crabby Recovery: destructive reset is not implemented and will not run from here. Use the OS vendor flow after a verified backup.";
    let opt = |id: &str, title: &str, detail: &str, d: DangerLevel, keeps: bool| ResetOption {
        id: id.into(),
        title: title.into(),
        detail: detail.into(),
        danger: d,
        keeps_files: keeps,
        enabled: false,
        gate_reason: reason.into(),
    };
    match platform {
        PlatformKind::Windows => vec![
            opt("reset-keep-files", "Reset this PC (keep my files)",
                "Reinstalls Windows, keeps personal files, removes apps and settings. Vendor flow: Settings > Recovery > Reset this PC.",
                DangerLevel::High, true),
            opt("reset-remove-everything", "Reset this PC (remove everything)",
                "Reinstalls Windows and removes files, apps and settings; optional drive cleaning makes recovery impractical.",
                DangerLevel::Critical, false),
            opt("cloud-download", "Cloud download reinstall",
                "Downloads a fresh Windows image instead of using local files; needs network and several GB.",
                DangerLevel::High, true),
        ],
        PlatformKind::MacOs => vec![
            opt("erase-all-content", "Erase All Content and Settings",
                "Returns the Mac to factory state while keeping the OS. Vendor flow: System Settings > General > Transfer or Reset.",
                DangerLevel::Critical, false),
            opt("reinstall-macos", "Reinstall macOS (keep data)",
                "Reinstalls the OS from macOS Recovery; normally preserves user data, but a verified Time Machine backup comes first.",
                DangerLevel::High, true),
        ],
        PlatformKind::Linux => vec![
            opt("restore-snapshot", "Roll back to a snapshot",
                "Timeshift/Snapper rollback replaces system files with the snapshot state. Personal files depend on provider settings; verify before any rollback.",
                DangerLevel::High, true),
            opt("reinstall-keep-home", "Reinstall, keep /home",
                "Reinstall the distribution without formatting the home partition. Partition choices are destructive if misread.",
                DangerLevel::Critical, true),
            opt("clean-install", "Clean install (erase disk)",
                "Erases the target disk and installs fresh. Everything not backed up elsewhere is lost.",
                DangerLevel::Critical, false),
        ],
        PlatformKind::Other => vec![opt(
            "reset-unknown",
            "Factory reset",
            "Not catalogued for this OS; use the vendor recovery flow.",
            DangerLevel::Critical,
            false,
        )],
    }
}

// ------------------------------------------------------------------
// Honest detection
// ------------------------------------------------------------------

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Escape control/ANSI characters for plain-text output: scan
/// data (labels, root= values, provider details) must not be
/// able to inject terminal escape sequences or fake lines into
/// a report a human or agent reads.
pub(crate) fn is_format_char(c: char) -> bool {
    // Canonical extended identity-format set (proof161 parity
    // with firewall/agent helpers): Mongolian separators,
    // Egyptian format controls, noncharacters and specials
    // spoof an identity here exactly as they do there.
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff0}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{13430}'..='\u{1343f}'
        | '\u{fdd0}'..='\u{fdef}'
        | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
}

pub fn sanitize_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_format_char(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

/// A timestamp is sane for a restore point when it is after
/// 2000-01-01 and not more than a day in the future (clock
/// skew allowance). Future-dated points are never "fresh".
pub fn sane_point_time(t: i64, now: i64) -> bool {
    t >= 946_684_800 && t <= now.saturating_add(86_400)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            // Empty/relative PATH entries resolve under the launch
            // cwd: a planted ./timeshift must not count as an
            // installed provider.
            if !dir.is_absolute() {
                continue;
            }
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    for cand in [
        format!("/usr/bin/{name}"),
        format!("/usr/sbin/{name}"),
        format!("/bin/{name}"),
    ] {
        let p = PathBuf::from(&cand);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn root_fstype_from_mounts(mounts: &str) -> Option<String> {
    // Last root mount wins: a later overmount of / is the
    // effective root filesystem, not the first line in the table.
    // A malformed root line (missing/invalid fstype) clears any
    // earlier verdict: the effective root is then unknown, not
    // whatever an earlier, overmounted line claimed. Fstype is
    // a kernel token ([a-z0-9._-]); anything else (control or
    // escape bytes, uppercase inventions) is not a fstype.
    let mut found = None;
    for line in mounts.lines() {
        let mut f = line.split_whitespace();
        let (Some(_dev), Some(mount)) = (f.next(), f.next()) else {
            continue;
        };
        if mount == "/" {
            found = f
                .next()
                .filter(|t| {
                    !t.is_empty()
                        && t.len() <= 64
                        && t.bytes().all(|b| {
                            b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || matches!(b, b'.' | b'_' | b'-')
                        })
                })
                .map(str::to_string);
        }
    }
    found
}

/// Read a kernel-generated text file (`/proc/...`, `/sys/...`)
/// bounded and lossily. A non-UTF8 mountpoint/device elsewhere in
/// `/proc/mounts` must not fail the whole read and leave the root
/// filesystem "unreadable"; lossy conversion keeps every parseable
/// line. No regular-file requirement: kernel files report size 0
/// and are not all regular. Mirrors the installer helper (#518),
/// including fail-closed oversize: a table cut at the cap could
/// hide the root line, so oversize errors (root fstype then
/// reports unknown) instead of parsing a truncated prefix.
fn read_kernel_text(path: &Path, cap: u64) -> std::io::Result<String> {
    use std::io::Read;
    if cap == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "kernel-text cap must be positive",
        ));
    }
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds {cap}-byte kernel-text cap", path.display()),
        ));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Strict JSON object field extraction. The whole document must
/// be one well-formed JSON object (no trailing garbage, no
/// duplicate top-level keys, strict string escapes, no raw
/// control characters, bounded nesting) and the field must be a
/// top-level string. A `"comments"` buried in a nested object, a
/// string value, or a malformed document proves nothing about a
/// snapshot, so it must not verify one.
/// Presence-aware field state: a present-but-non-string field
/// is not the same evidence as an absent one (a `created`
/// number/null/object cannot agree with a directory date).
enum JsonField {
    Malformed,
    Absent,
    NonString,
    Str(String),
}

pub fn json_string_field(json: &str, key: &str) -> Option<String> {
    match json_field(json, key) {
        JsonField::Str(v) => Some(v),
        _ => None,
    }
}

fn json_field(json: &str, key: &str) -> JsonField {
    match json_field_inner(json, key) {
        None => JsonField::Malformed,
        Some(None) => JsonField::Absent,
        Some(Some(None)) => JsonField::NonString,
        Some(Some(Some(v))) => JsonField::Str(v),
    }
}

/// `None` = malformed document, `Some(None)` = key absent,
/// `Some(Some(None))` = present but not a string,
/// `Some(Some(Some(v)))` = present string value.
fn json_field_inner(json: &str, key: &str) -> Option<Option<Option<String>>> {
    struct P<'a> {
        b: &'a [u8],
        i: usize,
    }
    impl P<'_> {
        fn ws(&mut self) {
            while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
                self.i += 1;
            }
        }
        fn peek(&mut self) -> Option<u8> {
            self.ws();
            self.b.get(self.i).copied()
        }
        fn eat(&mut self, c: u8) -> Option<()> {
            if self.peek() == Some(c) {
                self.i += 1;
                Some(())
            } else {
                None
            }
        }
        fn string(&mut self) -> Option<String> {
            self.eat(b'"')?;
            let mut out = String::new();
            loop {
                let c = *self.b.get(self.i)?;
                self.i += 1;
                match c {
                    b'"' => return Some(out),
                    b'\\' => {
                        let e = *self.b.get(self.i)?;
                        self.i += 1;
                        match e {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\u{8}'),
                            b'f' => out.push('\u{c}'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                let hex = |p: &mut Self| -> Option<u32> {
                                    let mut v = 0u32;
                                    for _ in 0..4 {
                                        let d = *p.b.get(p.i)? as char;
                                        p.i += 1;
                                        v = v * 16 + d.to_digit(16)?;
                                    }
                                    Some(v)
                                };
                                let mut cp = hex(self)?;
                                if (0xd800..0xdc00).contains(&cp) {
                                    // High surrogate needs its pair.
                                    if self.b.get(self.i) != Some(&b'\\')
                                        || self.b.get(self.i + 1) != Some(&b'u')
                                    {
                                        return None;
                                    }
                                    self.i += 2;
                                    let lo = hex(self)?;
                                    if !(0xdc00..0xe000).contains(&lo) {
                                        return None;
                                    }
                                    cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                                } else if (0xdc00..0xe000).contains(&cp) {
                                    return None;
                                }
                                out.push(char::from_u32(cp)?);
                            }
                            _ => return None,
                        }
                    }
                    0x00..=0x1f => return None,
                    _ => {
                        // Copy one UTF-8 scalar (input is &str, so
                        // sequences are well-formed; step by its
                        // leading-byte length).
                        let len = if c < 0x80 {
                            1
                        } else if c >= 0xf0 {
                            4
                        } else if c >= 0xe0 {
                            3
                        } else {
                            2
                        };
                        let end = self.i - 1 + len;
                        out.push_str(std::str::from_utf8(self.b.get(self.i - 1..end)?).ok()?);
                        self.i = end;
                    }
                }
            }
        }
        fn value(&mut self, depth: usize) -> Option<Option<String>> {
            if depth > 32 {
                return None;
            }
            match self.peek()? {
                b'"' => self.string().map(Some),
                b'{' => {
                    self.i += 1;
                    let mut seen: Vec<String> = Vec::new();
                    if self.eat(b'}').is_some() {
                        return Some(None);
                    }
                    loop {
                        let k = self.string()?;
                        if seen.contains(&k) {
                            return None;
                        }
                        seen.push(k);
                        self.eat(b':')?;
                        self.value(depth + 1)?;
                        if self.eat(b',').is_some() {
                            continue;
                        }
                        self.eat(b'}')?;
                        return Some(None);
                    }
                }
                b'[' => {
                    self.i += 1;
                    if self.eat(b']').is_some() {
                        return Some(None);
                    }
                    loop {
                        self.value(depth + 1)?;
                        if self.eat(b',').is_some() {
                            continue;
                        }
                        self.eat(b']')?;
                        return Some(None);
                    }
                }
                b't' => self.lit("true"),
                b'f' => self.lit("false"),
                b'n' => self.lit("null"),
                b'-' | b'0'..=b'9' => self.number(),
                _ => None,
            }
        }
        fn lit(&mut self, word: &str) -> Option<Option<String>> {
            if self.b[self.i..].starts_with(word.as_bytes()) {
                self.i += word.len();
                Some(None)
            } else {
                None
            }
        }
        fn number(&mut self) -> Option<Option<String>> {
            let start = self.i;
            if self.b.get(self.i) == Some(&b'-') {
                self.i += 1;
            }
            match self.b.get(self.i) {
                Some(b'0') => self.i += 1,
                Some(b'1'..=b'9') => {
                    while self
                        .b
                        .get(self.i)
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                    {
                        self.i += 1;
                    }
                }
                _ => return None,
            }
            if self.b.get(self.i) == Some(&b'.') {
                self.i += 1;
                if !self
                    .b
                    .get(self.i)
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                {
                    return None;
                }
                while self
                    .b
                    .get(self.i)
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                {
                    self.i += 1;
                }
            }
            if matches!(self.b.get(self.i), Some(b'e') | Some(b'E')) {
                self.i += 1;
                if matches!(self.b.get(self.i), Some(b'+') | Some(b'-')) {
                    self.i += 1;
                }
                if !self
                    .b
                    .get(self.i)
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                {
                    return None;
                }
                while self
                    .b
                    .get(self.i)
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
                {
                    self.i += 1;
                }
            }
            if self.i == start {
                return None;
            }
            Some(None)
        }
    }
    let mut p = P {
        b: json.as_bytes(),
        i: 0,
    };
    p.eat(b'{')?;
    let mut seen: Vec<String> = Vec::new();
    let mut found: Option<Option<String>> = None;
    if p.eat(b'}').is_none() {
        loop {
            let k = p.string()?;
            if seen.contains(&k) {
                return None;
            }
            seen.push(k.clone());
            p.eat(b':')?;
            let v = p.value(0)?;
            if k == key {
                // Present (string or not): record which, and
                // still validate the rest of the document.
                found = Some(v);
            }
            if p.eat(b',').is_some() {
                continue;
            }
            p.eat(b'}')?;
            break;
        }
    }
    p.ws();
    if p.i != p.b.len() {
        return None;
    }
    Some(found)
}

/// Strict-enough XML field extraction for snapper `info.xml`:
/// comments/CDATA/processing instructions are skipped (a field
/// inside a comment is not a field), duplicate fields are
/// ambiguous and refuse, nested markup inside the field refuses,
/// and entities are decoded (invalid entities refuse). Text is
/// exact: snapper writes field values unpadded, so a value with
/// leading/trailing whitespace (ASCII, NBSP/Unicode space, an
/// entity spelling, or a whitespace format char) is refused
/// instead of trim-repaired into the identity it names; empty
/// is `None`.
///
/// The scan is tag-aware, not substring search: a field spelled
/// inside another element's attribute value
/// (`<x note="<date>...</date>">`) is not an element and must
/// never verify a restore point. Unbalanced/malformed markup
/// refuses whole.
pub fn xml_field(xml: &str, tag: &str) -> Option<String> {
    xml_field_scan(xml, tag, false)
}

/// Like [`xml_field`], but only a direct child of the fragment
/// counts: snapper fields nested inside a wrapper element are
/// not the `<snapshot>` children snapper itself would read.
fn xml_direct_child_field(xml: &str, tag: &str) -> Option<String> {
    xml_field_scan(xml, tag, true)
}

fn xml_field_scan(xml: &str, tag: &str, direct_only: bool) -> Option<String> {
    if tag.is_empty()
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let bytes = xml.as_bytes();
    let name_ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':');
    let mut stack: Vec<&str> = Vec::new();
    let mut occurrences = 0usize;
    let mut result: Option<String> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(rel) = xml[i..].find('<') else { break };
        let lt = i + rel;
        // Comments/CDATA/PIs at tag position are skipped whole;
        // the same spellings inside an attribute value never
        // reach here (opening tags are scanned quote-aware).
        let mut skipped = false;
        for (open, close) in [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")] {
            if xml[lt..].starts_with(open) {
                let after = lt + open.len();
                i = after + xml[after..].find(close)? + close.len();
                skipped = true;
                break;
            }
        }
        if skipped {
            continue;
        }
        if xml[lt..].starts_with("<!") {
            // DOCTYPE/ENTITY can define entities or carry fake
            // fields in an internal subset; never needed here.
            return None;
        }
        if xml[lt..].starts_with("</") {
            let name_start = lt + 2;
            let mut j = name_start;
            while j < bytes.len() && name_ok(bytes[j]) {
                j += 1;
            }
            if j == name_start {
                return None;
            }
            let name = &xml[name_start..j];
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if bytes.get(j) != Some(&b'>') || stack.pop() != Some(name) {
                return None; // malformed or unbalanced close
            }
            i = j + 1;
            continue;
        }
        // Opening tag: name, then quote-aware scan to '>'.
        let name_start = lt + 1;
        if !bytes
            .get(name_start)
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            return None; // bare '<' in text is not XML
        }
        let mut j = name_start;
        while j < bytes.len() && name_ok(bytes[j]) {
            j += 1;
        }
        let name = &xml[name_start..j];
        let mut quote: Option<u8> = None;
        let mut gt = None;
        for k in j..bytes.len() {
            match (quote, bytes[k]) {
                (Some(q), b) if b == q => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => quote = Some(bytes[k]),
                (None, b'>') => {
                    gt = Some(k);
                    break;
                }
                (None, b'<') => return None,
                (None, _) => {}
            }
        }
        let gt = gt?;
        let self_closing = xml[lt..gt].trim_end().ends_with('/');
        if name != tag {
            if !self_closing {
                stack.push(name);
            }
            i = gt + 1;
            continue;
        }
        occurrences += 1;
        if occurrences > 1 {
            return None; // duplicate field: ambiguous
        }
        if direct_only && !stack.is_empty() {
            // Nested occurrence: not a direct child, and a
            // second (direct) one would be ambiguous above.
            if !self_closing {
                stack.push(name);
            }
            i = gt + 1;
            continue;
        }
        if self_closing {
            i = gt + 1; // empty field: result stays None
            continue;
        }
        // Capture text up to the matching close; any other '<'
        // is nested markup, not a text field.
        let content = gt + 1;
        let close_lt = content + xml[content..].find('<')?;
        if !xml[close_lt..].starts_with(&format!("</{tag}")) {
            return None;
        }
        let mut j = close_lt + 2 + tag.len();
        while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
            j += 1;
        }
        if bytes.get(j) != Some(&b'>') {
            return None;
        }
        let text = decode_xml_entities(&xml[content..close_lt])?;
        if text.trim() != text.as_str() || text.chars().any(|c| c.is_control() || is_format_char(c))
        {
            return None;
        }
        result = if text.is_empty() { None } else { Some(text) };
        i = j + 1;
    }
    if !stack.is_empty() {
        return None; // unclosed elements: malformed document
    }
    result
}

fn decode_xml_entities(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let semi = rest[i..].find(';')? + i;
        let ent = &rest[i + 1..semi];
        let ch = match ent {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let cp = if let Some(hex) = ent.strip_prefix("#x").or(ent.strip_prefix("#X")) {
                    if hex.is_empty() || hex.len() > 6 {
                        return None;
                    }
                    u32::from_str_radix(hex, 16).ok()?
                } else if let Some(dec) = ent.strip_prefix('#') {
                    if dec.is_empty() || dec.len() > 7 || !dec.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    dec.parse().ok()?
                } else {
                    return None;
                };
                char::from_u32(cp).filter(|c| !c.is_control() && !is_format_char(*c))?
            }
        };
        out.push(ch);
        rest = &rest[semi + 1..];
    }
    out.push_str(rest);
    Some(out)
}

pub fn unix_from_ymd_hms(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
    // Real calendar validation: days-in-month with leap years,
    // a bounded year range, and checked arithmetic throughout,
    // so hostile fields (2026-02-30, year 10^18) refuse instead
    // of rolling over or overflowing.
    if !(1900..=9999).contains(&y) || !(1..=12).contains(&mo) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in_month = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        _ => 28,
    };
    if d == 0 || d > days_in_month {
        return None;
    }
    let y_adj = if mo <= 2 { y.checked_sub(1)? } else { y };
    let era = if y_adj >= 0 {
        y_adj
    } else {
        y_adj.checked_sub(399)?
    } / 400;
    let yoe = y_adj.checked_sub(era.checked_mul(400)?)?;
    let mp = ((mo + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)?;
    days.checked_mul(86_400)?
        .checked_add(h as i64 * 3600 + mi as i64 * 60 + s as i64)
}

/// Strict unsigned decimal field of an exact width: digits only
/// (no sign, spaces or leading `+` that `parse` would otherwise
/// accept), and exactly `width` of them, so a 10-digit field can
/// never wrap through an `as u32` cast into a valid month/hour.
fn parse_digits_width(s: &str, width: usize) -> Option<i64> {
    if s.len() != width || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub fn parse_timeshift_dir_name(name: &str) -> Option<i64> {
    let (date, time) = name.split_once('_')?;
    let d: Vec<&str> = date.split('-').collect();
    let t: Vec<&str> = time.split('-').collect();
    if d.len() != 3 || t.len() != 3 {
        return None;
    }
    unix_from_ymd_hms(
        parse_digits_width(d[0], 4)?,
        parse_digits_width(d[1], 2)? as u32,
        parse_digits_width(d[2], 2)? as u32,
        parse_digits_width(t[0], 2)? as u32,
        parse_digits_width(t[1], 2)? as u32,
        parse_digits_width(t[2], 2)? as u32,
    )
}

pub fn parse_snapper_date(s: &str) -> Option<i64> {
    // Exact writer spelling `YYYY-MM-DD HH:MM:SS`: no trim
    // repair of padded text, one ASCII-space separator (the
    // exact field widths below refuse any other spacing).
    let (date, time) = s.split_once(' ')?;
    let d: Vec<&str> = date.split('-').collect();
    let t: Vec<&str> = time.split(':').collect();
    if d.len() != 3 || t.len() != 3 {
        return None;
    }
    unix_from_ymd_hms(
        parse_digits_width(d[0], 4)?,
        parse_digits_width(d[1], 2)? as u32,
        parse_digits_width(d[2], 2)? as u32,
        parse_digits_width(t[0], 2)? as u32,
        parse_digits_width(t[1], 2)? as u32,
        parse_digits_width(t[2], 2)? as u32,
    )
}

/// Cap for snapshot metadata text (`info.json` / `info.xml`): a
/// planted multi-GB or fifo file in a snapshot store must not be
/// loaded whole (or block detection) before field extraction.
const MAX_SNAPSHOT_INFO_BYTES: u64 = 65_536;

fn read_snapshot_info(path: &Path) -> String {
    use std::io::Read;
    // O_NONBLOCK + fstat, not stat-then-open: a fifo swapped in
    // after a metadata check would block a plain open forever
    // before any regular-file check could refuse it.
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK: a symlinked info/config file
        // must not fabricate a verified point (or a valid config)
        // from outside the store, and a fifo must not block.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const FLAGS: i32 = 0o400000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const FLAGS: i32 = 0x0100 | 0x0004;
        opts.custom_flags(FLAGS);
    }
    #[cfg(not(unix))]
    {
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
        {
            return String::new();
        }
    }
    let Ok(file) = opts.open(path) else {
        return String::new();
    };
    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return String::new();
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_SNAPSHOT_INFO_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_SNAPSHOT_INFO_BYTES
    {
        return String::new();
    }
    String::from_utf8(buf).unwrap_or_default()
}

/// Bounds for snapshot-store listings: a planted huge directory
/// must not exhaust memory or stall detection by sheer entry
/// count. Real timeshift/snapper stores hold far fewer entries.
const MAX_STORE_ENTRIES_SCANNED: usize = 8192;
const MAX_STORE_SUBDIRS: usize = 1024;
const MAX_SNAPPER_CONFIGS: usize = 256;

fn list_subdirs(path: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    list_subdirs_capped(path, MAX_STORE_ENTRIES_SCANNED, MAX_STORE_SUBDIRS)
}

fn list_subdirs_capped(
    path: &Path,
    max_scanned: usize,
    max_collected: usize,
) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut out = Vec::new();
    // Cap during iteration, not after collecting: collecting
    // first is exactly the unbounded allocation being refused.
    for entry in std::fs::read_dir(path)?.take(max_scanned) {
        // One unreadable entry must not hide every other point.
        let Ok(entry) = entry else { continue };
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            out.push(entry.path());
            if out.len() >= max_collected {
                break;
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Snapper config names, bounded the same way: only the first
/// `MAX_SNAPPER_CONFIGS` names are kept for the status detail.
fn snapper_config_names(dir: &Path) -> Vec<String> {
    if has_symlink_component(dir) {
        return Vec::new();
    }
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.take(MAX_STORE_ENTRIES_SCANNED)
                .filter_map(|e| e.ok())
                // Regular files only: a directory or symlink in
                // the configs dir is not a snapper config.
                .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
                .map(|e| e.file_name().to_string_lossy().to_string())
                // Config names are joined into the provider detail:
                // a planted name carrying control/format chars (or
                // path punctuation) must not spoof that detail.
                // Snapper config names are plain identifiers.
                .filter(|n| {
                    !n.is_empty()
                        && n.len() <= 64
                        && n.chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                        && !n.starts_with('.')
                })
                .take(MAX_SNAPPER_CONFIGS)
                .collect()
        })
        .unwrap_or_default()
}

/// Minimal timeshift.json validity: a JSON object carrying a
/// backup-device choice. A garbage or empty file is not a
/// configuration, however it got there.
pub fn timeshift_config_valid(text: &str) -> bool {
    // Shape, not mere presence: a planted "x" uuid or a relative
    // / traversing device path is not a backup-device choice,
    // however valid the JSON around it. UUID spellings timeshift
    // records: filesystem GUID, FAT XXXX-XXXX, NTFS 16-hex.
    // No trim-repair: timeshift records the device choice
    // unpadded; a padded string is not that evidence.
    let uuid_ok = |v: &str| {
        let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
        let parts: Vec<&str> = v.split('-').collect();
        match parts.len() {
            5 => [8, 4, 4, 4, 12]
                .iter()
                .zip(&parts)
                .all(|(w, p)| p.len() == *w && hex(p)),
            2 => parts.iter().all(|p| p.len() == 4 && hex(p)),
            1 => v.len() == 16 && hex(v),
            _ => false,
        }
    };
    let path_ok = |v: &str| {
        v.starts_with('/')
            && v.len() <= 512
            && !v
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || is_format_char(c))
            && v.split('/')
                .skip(1)
                .all(|p| !p.is_empty() && p != "." && p != "..")
    };
    json_string_field(text, "backup_device_uuid")
        .map(|v| uuid_ok(&v))
        .unwrap_or(false)
        || json_string_field(text, "backup_device_path")
            .map(|v| path_ok(&v))
            .unwrap_or(false)
}

/// Build a Timeshift point from a store directory name + its
/// info.json text. `verified` only when the metadata parses
/// (JSON object with a known field) and the date is sane; a
/// bare directory with a date-shaped name is listed honestly
/// as unverified, never claimed as a proven restore point.
fn timeshift_point(name: &str, info: &str, now: i64) -> Option<RestorePoint> {
    let created = parse_timeshift_dir_name(name)?;
    // Cap retained text: a planted store must not pin megabytes
    // of label/tags per point in memory (and every export).
    let comment: String = json_string_field(info, "comments")
        .unwrap_or_default()
        .chars()
        .take(256)
        .collect();
    let tags_raw = json_string_field(info, "tags").unwrap_or_default();
    let tags: Vec<String> = tags_raw
        .split_whitespace()
        .take(16)
        .map(|t| t.chars().take(64).collect())
        .collect();
    let kind = if tags.iter().any(|t| t == "ondemand") {
        SnapshotKind::Manual
    } else if tags.is_empty() {
        SnapshotKind::Unknown
    } else {
        SnapshotKind::Scheduled
    };
    // json_string_field validates the whole document; a present
    // `created` must also agree with the directory date, so
    // metadata copied from another snapshot verifies nothing.
    let created_field = json_field(info, "created");
    let created_agrees = match &created_field {
        // Absent is the only non-string state that can agree:
        // a present number/null/object/array/bool (or a
        // malformed document) proves nothing about this
        // snapshot's date.
        JsonField::Absent => true,
        JsonField::Str(c) => {
            // Exact agreement only: a padded created string
            // is not the metadata timeshift writes.
            c.as_str() == name.replace('_', " ")
                || (c.len() <= 19
                    && !c.is_empty()
                    && !(c.len() > 1 && c.starts_with('0'))
                    && c.bytes().all(|b| b.is_ascii_digit())
                    && c.parse::<i64>().map(|t| t == created).unwrap_or(false))
        }
        JsonField::NonString | JsonField::Malformed => false,
    };
    // Present-but-empty fields prove nothing: {"comments":""}
    // is a planted shell, not metadata.
    let nonempty = |k: &str| json_string_field(info, k).is_some_and(|v| !v.trim().is_empty());
    let metadata_ok = created_agrees
        && (nonempty("comments") || nonempty("tags") || matches!(created_field, JsonField::Str(_)));
    let verified = metadata_ok && sane_point_time(created, now);
    Some(RestorePoint {
        id: format!("timeshift:{name}"),
        provider_id: "timeshift".into(),
        label: if comment.is_empty() {
            format!("Timeshift {name}")
        } else {
            comment.clone()
        },
        created_unix: Some(created),
        created_label: name.replace('_', " "),
        kind,
        size_bytes: None,
        description: if verified {
            "Read from the Timeshift snapshot store on disk. Size is not computed (would need a privileged scan).".into()
        } else {
            "Directory in the Timeshift store, but its info.json metadata is missing/unparseable or its date is not sane: unverified, not a proven restore point.".into()
        },
        verified,
        tags,
    })
}

/// The `<snapshot>` body of a snapper `info.xml`, or `None`
/// when the document is not the shape snapper writes: XML
/// whitespace (space/tab/CR/LF only -- NBSP/BOM padding is not
/// trimmed into a document) around one `<snapshot>` element,
/// optionally preceded by a real XML declaration
/// (`version="1.0"`, optional UTF-8 encoding / standalone).
/// A declaration lookalike (`<?xmlfoo?>`, `<?xml?>`, a foreign
/// encoding the UTF-8 read would misdecode) verifies nothing.
fn snapper_info_inner(info: &str) -> Option<&str> {
    let xml_ws = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
    let t = info.trim_matches(xml_ws);
    let t = if let Some(rest) = t.strip_prefix("<?xml") {
        // Declaration grammar: whitespace, then version, then
        // optional encoding, then optional standalone, in
        // order, each `name="value"` (either quote).
        fn attr<'a>(rest: &'a str, name: &str, values: &[&str]) -> Option<&'a str> {
            let rest = rest.strip_prefix(name)?.strip_prefix('=')?;
            let (quote, rest) = rest.split_at_checked(1)?;
            if quote != "\"" && quote != "'" {
                return None;
            }
            let (value, rest) = rest.split_once(quote)?;
            values.contains(&value).then_some(rest)
        }
        let mut rest = rest;
        let mut seen_ws = false;
        while let Some(r) = rest.strip_prefix(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n')) {
            seen_ws = true;
            rest = r;
        }
        if !seen_ws {
            return None;
        }
        rest = attr(rest, "version", &["1.0"])?;
        for (name, values) in [
            ("encoding", &["UTF-8"][..]),
            ("standalone", &["yes", "no"][..]),
        ] {
            let mut r = rest;
            let mut ws = false;
            while let Some(x) = r.strip_prefix(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n')) {
                ws = true;
                r = x;
            }
            if ws {
                if let Some(x) = attr(r, name, values) {
                    rest = x;
                }
            }
        }
        let rest = rest.trim_start_matches(xml_ws);
        rest.strip_prefix("?>")?.trim_start_matches(xml_ws)
    } else {
        t
    };
    let body = t.strip_prefix("<snapshot>")?.strip_suffix("</snapshot>")?;
    if body.contains("<snapshot>") || body.contains("</snapshot>") {
        return None;
    }
    Some(body)
}

/// Build a snapper point from a numeric store directory + its
/// info.xml text. `verified` only when the metadata parses
/// (snapshot element, known type, sane date).
fn snapper_point(num: &str, info: &str, now: i64) -> Option<RestorePoint> {
    // Canonical number only: "01" and "1" are one snapshot,
    // not two points; unbounded digit strings are not ids.
    if num.is_empty()
        || num.len() > 10
        || !num.bytes().all(|b| b.is_ascii_digit())
        || (num.len() > 1 && num.starts_with('0'))
    {
        return None;
    }
    // Fields count only inside the single <snapshot> element
    // of an exact-shape document: a date/type after
    // </snapshot> (or in a second element) verifies nothing.
    let document = snapper_info_inner(info);
    let inner = document.unwrap_or("");
    let date_label = xml_direct_child_field(inner, "date").unwrap_or_default();
    let desc: String = xml_direct_child_field(inner, "description")
        .unwrap_or_default()
        .chars()
        .take(256)
        .collect();
    let typ = xml_direct_child_field(inner, "type").unwrap_or_default();
    let kind = match typ.as_str() {
        "single" => SnapshotKind::Manual,
        "pre" | "post" => SnapshotKind::PreUpdate,
        _ => SnapshotKind::Unknown,
    };
    // A present <num> must name this directory: metadata
    // copied from another snapshot (or a duplicate/empty/
    // non-canonical num) verifies nothing. Absent keeps the
    // historical behaviour.
    let num_agrees = match xml_direct_child_field(inner, "num") {
        Some(v) => v == num,
        None => !inner.match_indices("<num").any(|(i, _)| {
            matches!(
                inner.as_bytes().get(i + 4),
                Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
            )
        }),
    };
    let created = parse_snapper_date(&date_label);
    let verified = num_agrees
        && document.is_some()
        && matches!(typ.as_str(), "single" | "pre" | "post")
        && created.map(|t| sane_point_time(t, now)).unwrap_or(false);
    Some(RestorePoint {
        id: format!("snapper:{num}"),
        provider_id: "snapper".into(),
        label: if desc.is_empty() {
            format!("Snapper #{num}")
        } else {
            desc.clone()
        },
        created_unix: created,
        created_label: if date_label.is_empty() {
            format!("snapshot {num}")
        } else {
            date_label
        },
        kind,
        size_bytes: None,
        description: if verified {
            "Read from /.snapshots info.xml. Size is not computed (needs a privileged btrfs scan)."
                .into()
        } else {
            "Directory in /.snapshots, but its info.xml metadata is missing/unparseable or its date is not sane: unverified, not a proven restore point.".into()
        },
        verified,
        tags: if typ.is_empty() {
            Vec::new()
        } else {
            vec![typ]
        },
    })
}

/// True when any existing component of `path` (including
/// itself) is a symlink: a linked parent (/timeshift -> /tmp/x)
/// makes the store under it prove nothing, even when the leaf
/// directory itself is real.
fn has_symlink_component(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if std::fs::symlink_metadata(&cur)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

fn detect_timeshift(points: &mut Vec<RestorePoint>) -> Provider {
    let exe = find_in_path("timeshift");
    let stores = [
        "/timeshift/snapshots",
        "/run/timeshift/backup/timeshift/snapshots",
    ];
    let mut store_found: Option<PathBuf> = None;
    let mut denied = false;
    for store in stores {
        let p = Path::new(store);
        // A symlinked store root points outside the expected
        // store; its contents prove nothing about Timeshift.
        if has_symlink_component(p) || !p.is_dir() {
            continue;
        }
        match list_subdirs(p) {
            Ok(dirs) => {
                store_found = Some(p.to_path_buf());
                for dir in dirs {
                    let name = dir
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string();
                    let info = read_snapshot_info(&dir.join("info.json"));
                    if let Some(point) = timeshift_point(&name, &info, now_unix()) {
                        points.push(point);
                    }
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => denied = true,
            Err(_) => {}
        }
    }
    let config = timeshift_config_valid(&read_snapshot_info(Path::new(
        "/etc/timeshift/timeshift.json",
    )));
    // Available requires proof: a valid config plus the binary,
    // or at least one verified point in the readable store. An
    // empty/garbage store directory alone proves nothing.
    let verified_points = points
        .iter()
        .filter(|pt| pt.provider_id == "timeshift" && pt.verified)
        .count();
    let (status, detail) = if let Some(store) = &store_found {
        if (config && exe.is_some()) || verified_points > 0 {
            (
                ProviderStatus::Available,
                format!("Snapshot store readable at {}.", store.display()),
            )
        } else {
            (
                ProviderStatus::NotConfigured,
                format!(
                    "Snapshot store at {} is readable but holds no verified point and Timeshift is not fully configured (valid config + binary required).",
                    store.display()
                ),
            )
        }
    } else if denied {
        (
            ProviderStatus::PermissionDenied,
            "Snapshot store exists but is not readable without admin rights; no points are claimed.".into(),
        )
    } else if exe.is_some() || config {
        (
            ProviderStatus::NotConfigured,
            "Timeshift is installed but no readable snapshot store was found (not set up yet, or stored on an unmounted device).".into(),
        )
    } else {
        (
            ProviderStatus::NotInstalled,
            "No timeshift binary, config or snapshot store found.".into(),
        )
    };
    Provider {
        kind: ProviderKind::Timeshift,
        status,
        detail,
        executable: exe.map(|p| p.display().to_string()),
        store_path: store_found.map(|p| p.display().to_string()),
    }
}

fn detect_snapper(points: &mut Vec<RestorePoint>) -> Provider {
    let exe = find_in_path("snapper");
    let config_names = snapper_config_names(Path::new("/etc/snapper/configs"));
    let store = Path::new("/.snapshots");
    let mut denied = false;
    let mut readable = false;
    if store.is_dir() && !has_symlink_component(store) {
        match list_subdirs(store) {
            Ok(dirs) => {
                readable = true;
                for dir in dirs {
                    let num = dir
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string();
                    let info = read_snapshot_info(&dir.join("info.xml"));
                    if let Some(point) = snapper_point(&num, &info, now_unix()) {
                        points.push(point);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => denied = true,
            Err(_) => {}
        }
    }
    let verified_points = points
        .iter()
        .filter(|pt| pt.provider_id == "snapper" && pt.verified)
        .count();
    let (status, detail) = if readable {
        if (!config_names.is_empty() && exe.is_some()) || verified_points > 0 {
            (
                ProviderStatus::Available,
                format!(
                    "/.snapshots is readable{}.",
                    if config_names.is_empty() {
                        String::new()
                    } else {
                        format!("; config(s): {}", config_names.join(", "))
                    }
                ),
            )
        } else {
            (
                ProviderStatus::NotConfigured,
                "/.snapshots is readable but holds no verified point and snapper is not fully configured (config + binary required).".into(),
            )
        }
    } else if denied {
        (
            ProviderStatus::PermissionDenied,
            "/.snapshots exists but is not readable without admin rights; no points are claimed."
                .into(),
        )
    } else if exe.is_some() || !config_names.is_empty() {
        (
            ProviderStatus::NotConfigured,
            "Snapper is installed but no readable /.snapshots store was found.".into(),
        )
    } else {
        (
            ProviderStatus::NotInstalled,
            "No snapper binary, config or /.snapshots store found.".into(),
        )
    };
    Provider {
        kind: ProviderKind::Snapper,
        status,
        detail,
        executable: exe.map(|p| p.display().to_string()),
        store_path: if readable {
            Some("/.snapshots".into())
        } else {
            None
        },
    }
}

fn detect_btrfs() -> Provider {
    let exe = find_in_path("btrfs");
    let fstype = read_kernel_text(Path::new("/proc/mounts"), 4 * 1024 * 1024)
        .ok()
        .and_then(|m| root_fstype_from_mounts(&m));
    let (status, detail) = match (fstype.as_deref(), exe.is_some()) {
        (Some("btrfs"), true) => (
            ProviderStatus::NotConfigured,
            "Root filesystem is Btrfs and btrfs tools are present. Subvolume listing needs admin rights, so no snapshots are claimed here; Snapper/Timeshift entries above are the readable view.".into(),
        ),
        (Some("btrfs"), false) => (
            ProviderStatus::NotConfigured,
            "Root filesystem is Btrfs but btrfs tools were not found in PATH.".into(),
        ),
        (Some(other), _) => (
            ProviderStatus::NotInstalled,
            format!("Root filesystem is {other}, not Btrfs; subvolume snapshots do not apply."),
        ),
        (None, _) => (
            ProviderStatus::NotInstalled,
            "Could not read /proc/mounts to determine the root filesystem.".into(),
        ),
    };
    Provider {
        kind: ProviderKind::Btrfs,
        status,
        detail,
        executable: exe.map(|p| p.display().to_string()),
        store_path: None,
    }
}

pub fn stub_providers(platform: PlatformKind) -> Vec<Provider> {
    match platform {
        PlatformKind::Windows => vec![Provider {
            kind: ProviderKind::WindowsRestore,
            status: ProviderStatus::Stub,
            detail: "Not scanned on this platform: on Windows, restore points are enumerated via vssadmin (needs elevation). No points are claimed here.".into(),
            executable: None,
            store_path: None,
        }],
        PlatformKind::MacOs => vec![Provider {
            kind: ProviderKind::TimeMachine,
            status: ProviderStatus::Stub,
            detail: "Not scanned on this platform: on macOS, backups are enumerated via tmutil. No backups are claimed here.".into(),
            executable: None,
            store_path: None,
        }],
        _ => Vec::new(),
    }
}

fn derive_backups(providers: &[Provider], points: &[RestorePoint], now: i64) -> Vec<BackupStatus> {
    providers
        .iter()
        .map(|p| {
            // Freshness from sane, non-future points only; a
            // future-dated point is reported, never counted fresh.
            let last = points
                .iter()
                .filter(|pt| pt.provider_id == p.id() && pt.verified)
                .filter_map(|pt| pt.created_unix)
                .filter(|t| sane_point_time(*t, now))
                .max();
            let has_unverified = points
                .iter()
                .any(|pt| pt.provider_id == p.id() && !pt.verified);
            let has_future = points
                .iter()
                .filter(|pt| pt.provider_id == p.id())
                .filter_map(|pt| pt.created_unix)
                .any(|t| t > now.saturating_add(86_400));
            let (state, detail) = match p.status {
                ProviderStatus::Available => match last {
                    Some(t) if now.saturating_sub(t) <= 7 * 86_400 => (
                        BackupState::Healthy,
                        format!("Latest {} point is within 7 days.", p.name()),
                    ),
                    Some(_) => (
                        BackupState::Stale,
                        format!("Latest {} point is older than 7 days.", p.name()),
                    ),
                    None if has_future => (
                        BackupState::Unknown,
                        format!(
                            "{} points are future-dated; freshness cannot be trusted.",
                            p.name()
                        ),
                    ),
                    None if has_unverified => (
                        BackupState::Unknown,
                        format!(
                            "{} has only unverified points; no backup is confirmed.",
                            p.name()
                        ),
                    ),
                    None => (
                        BackupState::NeverRun,
                        format!("{} is available but no points exist yet.", p.name()),
                    ),
                },
                ProviderStatus::Stub => (
                    BackupState::Unknown,
                    format!("{} was not scanned on this platform.", p.name()),
                ),
                ProviderStatus::PermissionDenied => (
                    BackupState::Unknown,
                    format!("{} store is not readable without admin rights.", p.name()),
                ),
                ProviderStatus::NotConfigured => (
                    BackupState::NotConfigured,
                    format!("{} is present but not set up.", p.name()),
                ),
                _ => (
                    BackupState::NotConfigured,
                    format!("{} was not detected on this machine.", p.name()),
                ),
            };
            BackupStatus {
                provider_id: p.id().into(),
                state,
                last_backup_unix: last,
                destination: p.store_path.clone(),
                detail,
            }
        })
        .collect()
}

pub fn scan_system() -> RecoveryState {
    let platform = PlatformKind::current();
    let now = now_unix();
    let mut points = Vec::new();
    let providers = match platform {
        PlatformKind::Linux => vec![
            detect_timeshift(&mut points),
            detect_snapper(&mut points),
            detect_btrfs(),
        ],
        #[cfg(windows)]
        PlatformKind::Windows => vec![winmac::detect_windows_restore(&mut points)],
        #[cfg(target_os = "macos")]
        PlatformKind::MacOs => vec![winmac::detect_time_machine(&mut points)],
        #[cfg(not(windows))]
        PlatformKind::Windows => stub_providers(platform),
        #[cfg(not(target_os = "macos"))]
        PlatformKind::MacOs => stub_providers(platform),
        PlatformKind::Other => Vec::new(),
    };
    points.sort_by_key(|p| std::cmp::Reverse(p.created_unix.unwrap_or(i64::MIN)));
    let backups = derive_backups(&providers, &points, now);
    let mut notes = vec![
        "Read-only scan: no snapshot commands were run and no privileges were requested.".into(),
    ];
    match platform {
        PlatformKind::Windows => notes.push(
            "Windows enumeration reads vssadmin/reagentc (unverified on hardware); applying a restore point stays in WinRE.".into(),
        ),
        PlatformKind::MacOs => notes.push(
            "macOS enumeration reads tmutil (unverified on hardware); restoring stays in macOS Recovery / Migration Assistant.".into(),
        ),
        _ => {}
    }
    RecoveryState {
        platform,
        providers,
        points,
        backups,
        boot_options: boot_options(platform),
        reset_options: reset_options(platform),
        scanned_unix: now,
        sample_data: false,
        notes,
    }
}

pub fn sample_state(now: i64) -> RecoveryState {
    let day = 86_400i64;
    let providers = vec![
        Provider {
            kind: ProviderKind::Timeshift,
            status: ProviderStatus::Available,
            detail: "Sample data: snapshot store readable at /timeshift/snapshots.".into(),
            executable: Some("/usr/bin/timeshift".into()),
            store_path: Some("/timeshift/snapshots".into()),
        },
        Provider {
            kind: ProviderKind::Snapper,
            status: ProviderStatus::NotInstalled,
            detail: "Sample data: no snapper binary, config or /.snapshots store found.".into(),
            executable: None,
            store_path: None,
        },
        Provider {
            kind: ProviderKind::Btrfs,
            status: ProviderStatus::NotInstalled,
            detail: "Sample data: root filesystem is ext4, not Btrfs.".into(),
            executable: None,
            store_path: None,
        },
    ];
    let mk =
        |id: &str, label: &str, age_days: i64, kind: SnapshotKind, size: u64, tags: &[&str]| {
            let created = now.saturating_sub(age_days * day + 3600);
            RestorePoint {
                id: format!("timeshift:sample-{id}"),
                provider_id: "timeshift".into(),
                label: label.into(),
                created_unix: Some(created),
                created_label: format_unix_utc(created),
                kind,
                size_bytes: Some(size),
                description: "Sample restore point for layout QA. Not read from this machine."
                    .into(),
                verified: false,
                tags: tags.iter().map(|s| s.to_string()).collect(),
            }
        };
    let points = vec![
        mk(
            "1",
            "Before kernel 6.12 update",
            1,
            SnapshotKind::PreUpdate,
            2_415_919_104,
            &["ondemand"],
        ),
        mk(
            "2",
            "Weekly scheduled snapshot",
            3,
            SnapshotKind::Scheduled,
            2_308_456_448,
            &["weekly"],
        ),
        mk(
            "3",
            "Before GPU driver change",
            6,
            SnapshotKind::Manual,
            2_201_993_216,
            &["ondemand"],
        ),
        mk(
            "4",
            "Weekly scheduled snapshot",
            10,
            SnapshotKind::Scheduled,
            2_147_483_648,
            &["weekly"],
        ),
        mk(
            "5",
            "Monthly baseline",
            24,
            SnapshotKind::Scheduled,
            2_040_109_056,
            &["monthly"],
        ),
    ];
    let backups = derive_backups(&providers, &points, now);
    RecoveryState {
        platform: PlatformKind::Linux,
        providers,
        points,
        backups,
        boot_options: boot_options(PlatformKind::Linux),
        reset_options: reset_options(PlatformKind::Linux),
        scanned_unix: now,
        sample_data: true,
        notes: vec!["Sample data (--demo): not read from this machine.".into()],
    }
}

// ------------------------------------------------------------------
// Formatting helpers
// ------------------------------------------------------------------

pub fn format_unix_utc(unix: i64) -> String {
    // i128 throughout: hostile i64 extremes must not overflow.
    let unix = unix as i128;
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        (secs % 3600) / 60
    )
}

pub fn format_age(now: i64, then: i64) -> String {
    if then > now {
        return "in the future".into();
    }
    let diff = now.saturating_sub(then).max(0);
    match diff {
        0..=3599 => format!("{} min ago", (diff / 60).max(1)),
        3600..=86_399 => format!("{} h ago", diff / 3600),
        _ => {
            let d = diff / 86_400;
            if d == 1 {
                "1 day ago".into()
            } else {
                format!("{d} days ago")
            }
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

// ------------------------------------------------------------------
// Gated actions: plans only, destructive paths disabled
// ------------------------------------------------------------------

pub const CREATE_PHRASE: &str = "CREATE RESTORE POINT";

#[derive(Clone, Debug, PartialEq)]
pub struct GateCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CreatePlan {
    pub provider_id: String,
    pub label: String,
    pub command_preview: String,
    pub checks: Vec<GateCheck>,
    pub executable: bool,
    pub blocked_reason: String,
}

impl CreatePlan {
    pub fn gates_passed(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }
}

/// Control or invisible format characters (bidi controls,
/// zero-width, soft hyphen, word joiner, BOM, ...): the same
/// set `sanitize_text` escapes. A label carrying them does not
/// display as the identity it claims.
fn has_format_or_control(c: char) -> bool {
    c.is_control() || is_format_char(c)
}

pub fn validate_label(label: &str) -> Result<String, String> {
    let label = label.trim();
    if label.is_empty() {
        return Err("Label must not be empty.".into());
    }
    if label.chars().count() > 80 {
        return Err("Label must be 80 characters or fewer.".into());
    }
    if label.chars().any(has_format_or_control) {
        return Err("Label must not contain control characters.".into());
    }
    // The label lands in a command preview a user may paste into
    // an admin shell, so shell metacharacters are refused
    // outright (previews additionally quote-escape: belt and
    // braces). A leading '-' would read as a flag.
    if label.starts_with('-')
        || label.chars().any(|c| {
            matches!(
                c,
                '\'' | '"'
                    | '`'
                    | '$'
                    | '\\'
                    | ';'
                    | '&'
                    | '|'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '['
                    | ']'
                    | '!'
                    | '#'
                    | '~'
                    | '*'
                    | '?'
                    | '\n'
                    | '\r'
            )
        })
    {
        return Err("Label must not contain shell metacharacters or start with '-'.".into());
    }
    Ok(label.to_string())
}

/// POSIX single-quote a string for a command preview:
/// `a'b` becomes `'a'\''b'`, inert in any POSIX shell.
pub fn shell_quote_posix(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// PowerShell single-quote a string: embedded quotes double.
pub fn shell_quote_powershell(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub fn plan_create_point(
    state: &RecoveryState,
    provider_id: &str,
    label: &str,
    admin_acknowledged: bool,
    typed_phrase: Option<&str>,
) -> CreatePlan {
    let mut checks = Vec::new();
    let label_ok = validate_label(label);
    checks.push(GateCheck {
        name: "Label".into(),
        passed: label_ok.is_ok(),
        detail: match &label_ok {
            Ok(l) => format!("\"{l}\""),
            Err(e) => e.clone(),
        },
    });
    let provider = state.provider(provider_id);
    let provider_ok = provider.map(|p| p.status.is_usable()).unwrap_or(false);
    checks.push(GateCheck {
        name: "Provider available".into(),
        passed: provider_ok,
        detail: match provider {
            Some(p) => format!("{}: {}", p.name(), p.status.label()),
            None => format!(
                "Unknown provider \"{}\"",
                sanitize_text(&provider_id.chars().take(128).collect::<String>())
            ),
        },
    });
    checks.push(GateCheck {
        name: "Admin acknowledgement".into(),
        passed: admin_acknowledged,
        detail: if admin_acknowledged {
            "Caller acknowledged admin rights are required.".into()
        } else {
            "Not acknowledged: creating a point needs admin rights.".into()
        },
    });
    // Always gated: omitting the phrase fails, it never skips the
    // check (an agent caller must not bypass typed confirmation by
    // simply not sending one).
    checks.push(GateCheck {
        name: "Typed confirmation".into(),
        passed: typed_phrase == Some(CREATE_PHRASE),
        detail: if typed_phrase == Some(CREATE_PHRASE) {
            "Phrase matches.".into()
        } else {
            format!("Type \"{CREATE_PHRASE}\" exactly.")
        },
    });
    checks.push(GateCheck {
        name: "Not sample data".into(),
        passed: !state.sample_data,
        detail: if state.sample_data {
            "Sample data (--demo) can never create a real point.".into()
        } else {
            "Live scan.".into()
        },
    });
    // Cap retained label/provider text: a rejected multi-MB label
    // is still copied into the plan and preview otherwise.
    let label: String = label_ok
        .unwrap_or_else(|_| label.trim().to_string())
        .chars()
        .take(128)
        .collect();
    let provider_id_owned: String = provider_id.chars().take(128).collect();
    let provider_id = provider_id_owned.as_str();
    // Preview is quoted even for a rejected label, so copying it
    // can never turn label text into shell syntax.
    let command_preview = match provider_id {
        "timeshift" => format!(
            "timeshift --create --comments {} --tags O",
            shell_quote_posix(&label)
        ),
        "snapper" => format!(
            "snapper -c root create --description {}",
            shell_quote_posix(&label)
        ),
        "windows-restore" => format!(
            "Checkpoint-Computer -Description {}",
            shell_quote_powershell(&label)
        ),
        "time-machine" => "tmutil snapshot".to_string(),
        _ => "(no command: provider not supported)".to_string(),
    };
    let all_passed = checks.iter().all(|c| c.passed);
    CreatePlan {
        provider_id: provider_id.into(),
        label,
        command_preview,
        checks,
        executable: false,
        blocked_reason: if all_passed {
            "All gates passed, but execution is disabled in this build: no privileged helper exists yet, so Crabby Recovery will not claim to have created a point. Run the previewed command in an admin terminal, or use the provider's own UI.".into()
        } else {
            "One or more gates failed; see checks.".into()
        },
    }
}

pub fn gate_restore(state: &RecoveryState, point_id: &str) -> Result<(), String> {
    if state.point(point_id).is_none() {
        return Err(format!(
            "Unknown restore point \"{}\".",
            sanitize_text(&point_id.chars().take(128).collect::<String>())
        ));
    }
    Err("Restore is disabled in Crabby Recovery: rolling back replaces system files and needs a privileged, reboot-aware helper that does not exist yet. Use the provider's own restore flow (Timeshift/Snapper/WinRE/macOS Recovery).".into())
}

pub fn gate_reset(state: &RecoveryState, reset_id: &str) -> Result<(), String> {
    match state.reset_options.iter().find(|r| r.id == reset_id) {
        None => Err(format!(
            "Unknown reset option \"{}\".",
            sanitize_text(&reset_id.chars().take(128).collect::<String>())
        )),
        Some(r) if !r.enabled => Err(r.gate_reason.clone()),
        Some(_) => Err("Reset is disabled.".into()),
    }
}

// ------------------------------------------------------------------
// Recovery-drive creator model (plan + validation, no writes)
// ------------------------------------------------------------------

pub const RECOVERY_DRIVE_MIN_BYTES: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub struct DriveCandidate {
    pub label: String,
    pub size_bytes: u64,
    pub removable: bool,
    pub is_system_disk: bool,
    pub filesystem: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryDrivePlan {
    pub candidate_label: String,
    pub required_bytes: u64,
    pub target_filesystem: String,
    pub steps: Vec<String>,
    pub blockers: Vec<String>,
    pub ready: bool,
    pub writable: bool,
    pub blocked_reason: String,
}

pub fn plan_recovery_drive(candidate: &DriveCandidate) -> RecoveryDrivePlan {
    let mut blockers = Vec::new();
    if candidate.is_system_disk {
        blockers.push(
            "Target is the system disk. A recovery drive must be separate removable media.".into(),
        );
    }
    if !candidate.removable {
        blockers.push("Target is not removable media.".into());
    }
    if candidate.size_bytes < RECOVERY_DRIVE_MIN_BYTES {
        blockers.push(format!(
            "Target is {} but at least {} is required.",
            format_bytes(candidate.size_bytes),
            format_bytes(RECOVERY_DRIVE_MIN_BYTES)
        ));
    }
    if candidate.label.trim().is_empty() {
        blockers
            .push("Target has no label; refusing to plan against an unidentified device.".into());
    }
    if candidate.label.chars().count() > 128 || candidate.label.chars().any(has_format_or_control) {
        blockers.push(
            "Target label is oversized or contains control/format characters; refusing to plan against an unidentified device."
                .into(),
        );
    }
    RecoveryDrivePlan {
        candidate_label: candidate.label.chars().take(128).collect(),
        required_bytes: RECOVERY_DRIVE_MIN_BYTES,
        target_filesystem: "FAT32 (UEFI-bootable)".into(),
        steps: vec![
            "Verify the target device identity and that its contents are disposable.".into(),
            "Partition as GPT with a FAT32 EFI system partition.".into(),
            "Copy the recovery environment and bootloader; mark the partition bootable.".into(),
            "Verify checksums, then test-boot the drive before relying on it.".into(),
        ],
        ready: blockers.is_empty(),
        blockers,
        writable: false,
        blocked_reason: "Writing a recovery drive is disabled in this build: raw device writes need a privileged helper with device-identity checks that does not exist yet. This plan is for review only.".into(),
    }
}

// ------------------------------------------------------------------
// Semantic agent API: list / get / actions, permissions, audit
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Permission {
    Read,
    Plan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    Human,
    Agent,
    System,
}

impl Actor {
    pub fn label(self) -> &'static str {
        match self {
            Actor::Human => "human",
            Actor::Agent => "agent",
            Actor::System => "system",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub unix: i64,
    pub actor: Actor,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Length-prefixed canonical form, so field boundaries can never be
/// shifted by embedding a separator in a target/detail string.
fn audit_hash(e: &AuditEntry) -> String {
    let mut canonical = String::from("crabby-recovery-audit-v1");
    for field in [
        e.seq.to_string(),
        e.unix.to_string(),
        e.actor.label().to_string(),
        e.action.clone(),
        e.target.clone(),
        e.outcome.clone(),
        e.detail.clone(),
        e.prev_hash.clone(),
    ] {
        canonical.push_str(&format!("|{}:{}", field.len(), field));
    }
    foundation::crypto::sha256(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    pub fn record(
        &mut self,
        actor: Actor,
        action: &str,
        target: &str,
        outcome: &str,
        detail: &str,
    ) -> &AuditEntry {
        let seq = self.entries.len() as u64 + 1;
        // Cap stored fields: a hostile caller must not pin
        // unbounded strings in the log (or its hash input).
        let cap = |v: &str| -> String {
            if v.chars().count() > 512 {
                let mut t: String = v.chars().take(512).collect();
                t.push_str("...[truncated]");
                t
            } else {
                v.to_string()
            }
        };
        let mut entry = AuditEntry {
            seq,
            unix: now_unix(),
            actor,
            action: cap(action),
            target: cap(target),
            outcome: cap(outcome),
            detail: cap(detail),
            prev_hash: self
                .entries
                .last()
                .map(|e| e.hash.clone())
                .unwrap_or_else(|| "genesis".into()),
            hash: String::new(),
        };
        entry.hash = audit_hash(&entry);
        self.entries.push(entry);
        self.entries.last().unwrap()
    }
    /// Verify the hash chain: editing, deleting, or reordering an
    /// entry breaks it. (Tail truncation needs an externally
    /// anchored head hash; the log is in-memory until a host
    /// persists it.)
    pub fn verify(&self) -> Result<(), String> {
        let mut prev = "genesis".to_string();
        for (i, e) in self.entries.iter().enumerate() {
            if e.seq != i as u64 + 1 {
                return Err(format!("audit seq gap at entry {}", i + 1));
            }
            if e.prev_hash != prev {
                return Err(format!("audit chain broken at seq {}", e.seq));
            }
            if audit_hash(e) != e.hash {
                return Err(format!("audit entry seq {} was modified", e.seq));
            }
            prev = e.hash.clone();
        }
        Ok(())
    }
    pub fn to_json_lines(&self) -> String {
        self.entries
            .iter()
            .map(|e| {
                Json::obj(vec![
                    ("seq", Json::UNum(e.seq)),
                    ("unix", Json::num(e.unix)),
                    ("actor", Json::str(e.actor.label())),
                    ("action", Json::str(&e.action)),
                    ("target", Json::str(&e.target)),
                    ("outcome", Json::str(&e.outcome)),
                    ("detail", Json::str(&e.detail)),
                    ("prev_hash", Json::str(&e.prev_hash)),
                    ("hash", Json::str(&e.hash)),
                ])
                .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(i64),
    UNum(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn str(s: &str) -> Json {
        Json::Str(s.to_string())
    }
    pub fn num(n: i64) -> Json {
        Json::Num(n)
    }
    pub fn obj(fields: Vec<(&str, Json)>) -> Json {
        Json::Obj(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }
    pub fn to_string(&self) -> String {
        // Iterative serializer: deeply nested Json (pub enum)
        // must not overflow the stack.
        enum Work<'a> {
            Val(&'a Json),
            Raw(&'static str),
            Key(&'a str),
        }
        let mut out = String::new();
        let mut stack = vec![Work::Val(self)];
        while let Some(work) = stack.pop() {
            match work {
                Work::Raw(r) => out.push_str(r),
                Work::Key(k) => {
                    out.push('"');
                    out.push_str(&escape_json(k));
                    out.push_str("\":");
                }
                Work::Val(v) => match v {
                    Json::Null => out.push_str("null"),
                    Json::Bool(b) => out.push_str(&b.to_string()),
                    Json::Num(n) => out.push_str(&n.to_string()),
                    Json::UNum(n) => out.push_str(&n.to_string()),
                    Json::Str(s) => {
                        out.push('"');
                        out.push_str(&escape_json(s));
                        out.push('"');
                    }
                    Json::Arr(items) => {
                        out.push('[');
                        stack.push(Work::Raw("]"));
                        for (i, item) in items.iter().enumerate().rev() {
                            stack.push(Work::Val(item));
                            if i > 0 {
                                stack.push(Work::Raw(","));
                            }
                        }
                    }
                    Json::Obj(fields) => {
                        out.push('{');
                        stack.push(Work::Raw("}"));
                        for (i, (k, val)) in fields.iter().enumerate().rev() {
                            stack.push(Work::Val(val));
                            stack.push(Work::Key(k));
                            if i > 0 {
                                stack.push(Work::Raw(","));
                            }
                        }
                    }
                },
            }
        }
        out
    }
}

pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20
                || (0x7f..=0x9f).contains(&(c as u32))
                || matches!(c, '\u{2028}' | '\u{2029}') =>
            {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgentRequest {
    pub action: String,
    pub target: String,
    pub label: String,
    pub admin_acknowledged: bool,
    pub typed_phrase: Option<String>,
}

impl AgentRequest {
    pub fn new(action: &str) -> Self {
        Self {
            action: action.into(),
            target: String::new(),
            label: String::new(),
            admin_acknowledged: false,
            typed_phrase: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgentResponse {
    pub ok: bool,
    pub code: String,
    pub message: String,
    pub data: Json,
}

fn provider_json(p: &Provider) -> Json {
    Json::obj(vec![
        ("id", Json::str(&format!("provider:{}", p.id()))),
        ("name", Json::str(p.name())),
        ("status", Json::str(p.status.label())),
        ("usable", Json::Bool(p.status.is_usable())),
        ("detail", Json::str(&p.detail)),
        (
            "executable",
            p.executable.as_deref().map(Json::str).unwrap_or(Json::Null),
        ),
        (
            "store_path",
            p.store_path.as_deref().map(Json::str).unwrap_or(Json::Null),
        ),
    ])
}

fn point_json(p: &RestorePoint) -> Json {
    Json::obj(vec![
        ("id", Json::str(&p.id)),
        ("provider_id", Json::str(&p.provider_id)),
        ("label", Json::str(&p.label)),
        (
            "created_unix",
            p.created_unix.map(Json::num).unwrap_or(Json::Null),
        ),
        ("created_label", Json::str(&p.created_label)),
        ("kind", Json::str(p.kind.label())),
        (
            "size_bytes",
            p.size_bytes.map(Json::UNum).unwrap_or(Json::Null),
        ),
        ("verified", Json::Bool(p.verified)),
        (
            "tags",
            Json::Arr(p.tags.iter().map(|t| Json::str(t)).collect()),
        ),
    ])
}

fn summary_json(state: &RecoveryState) -> Json {
    let (score, reasons) = state.readiness(now_unix());
    Json::obj(vec![
        ("platform", Json::str(state.platform.label())),
        ("sample_data", Json::Bool(state.sample_data)),
        ("readiness_score", Json::num(score as i64)),
        (
            "readiness_label",
            Json::str(RecoveryState::readiness_label(score)),
        ),
        (
            "readiness_reasons",
            Json::Arr(reasons.iter().map(|r| Json::str(r)).collect()),
        ),
        (
            "providers",
            Json::Arr(state.providers.iter().map(provider_json).collect()),
        ),
        ("restore_points", Json::num(state.points.len() as i64)),
        (
            "backups",
            Json::Arr(
                state
                    .backups
                    .iter()
                    .map(|b| {
                        Json::obj(vec![
                            ("id", Json::str(&format!("backup:{}", b.provider_id))),
                            ("state", Json::str(b.state.label())),
                            ("detail", Json::str(&b.detail)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("destructive_actions_enabled", Json::Bool(false)),
    ])
}

/// Evidence-based next steps. Every item names what was (not)
/// found; nothing here claims protection that was not verified.
pub fn recommendations(state: &RecoveryState, now_unix: i64) -> Vec<String> {
    let mut out = Vec::new();
    if state.sample_data {
        out.push("Sample data: run a real scan before trusting any of this.".into());
    }
    if state.usable_providers() == 0 {
        out.push(
            "No usable snapshot provider detected: install/enable Timeshift, snapper, \
             btrfs snapshots, VSS or Time Machine, then rescan."
                .into(),
        );
    }
    let verified_latest = state
        .points
        .iter()
        .filter(|p| p.verified)
        .filter_map(|p| p.created_unix)
        .filter(|t| sane_point_time(*t, now_unix))
        .max();
    if state.points.is_empty() {
        out.push("No restore points found: create one before the next system change.".into());
    } else if verified_latest.is_none() {
        out.push(
            "No verified restore point with a sane date: existing points are unproven.".into(),
        );
    } else if let Some(latest) = verified_latest {
        let age_days = now_unix.saturating_sub(latest).max(0) / 86_400;
        if age_days > 30 {
            out.push(format!(
                "Latest verified restore point is {age_days} days old: create a fresh one."
            ));
        }
    }
    let unverified = state.points.iter().filter(|p| !p.verified).count();
    if unverified > 0 {
        out.push(format!(
            "{unverified} restore point(s) are unverified: integrity is unproven."
        ));
    }
    if state
        .points
        .iter()
        .filter_map(|p| p.created_unix)
        .any(|t| t > now_unix.saturating_add(86_400))
    {
        out.push(
            "A restore point is future-dated: check the system clock and provider metadata.".into(),
        );
    }
    if !state
        .backups
        .iter()
        .any(|b| b.state == BackupState::Healthy)
    {
        out.push("No up-to-date backup confirmed: snapshots are not a backup.".into());
    }
    if out.is_empty() {
        out.push("Coverage looks current; keep the cadence and test a restore.".into());
    }
    out
}

fn csv_field(raw: &str) -> String {
    // Control/ANSI characters are escaped first: a scan-derived
    // label must not smuggle terminal escapes into an export.
    let sanitized = sanitize_text(raw);
    let s = &sanitized;
    // Spreadsheet formula-injection guard: provider/point labels
    // are scan data, so a leading = + - @ (or tab/CR) is quoted
    // with a leading apostrophe before any CSV quoting.
    let guarded;
    // Spreadsheets trim leading spaces/BOM before evaluating a
    // formula, so the guard must look past them too.
    let probe = s.trim_start_matches(|c: char| c == ' ' || c == '\u{feff}' || c.is_whitespace());
    let s = if probe.starts_with(['=', '+', '-', '@', '\t', '\r', '|', '%']) {
        guarded = format!("'{s}");
        &guarded
    } else {
        s
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Inventory export: providers, points, backups. Read-only data,
/// safe to share; sample data is labelled in the first row.
pub fn export_inventory_csv(state: &RecoveryState) -> String {
    let mut out = String::from("kind,id,provider,label,created_unix,state_or_kind,detail\n");
    if state.sample_data {
        out.push_str("meta,sample_data,,,,sample,Not read from this machine\n");
    }
    for p in &state.providers {
        out.push_str(&format!(
            "provider,{},{},{},,{},{}\n",
            csv_field(p.id()),
            csv_field(p.id()),
            csv_field(p.name()),
            csv_field(p.status.label()),
            csv_field(&p.detail)
        ));
    }
    for p in &state.points {
        out.push_str(&format!(
            "point,{},{},{},{},{},{}\n",
            csv_field(&p.id),
            csv_field(&p.provider_id),
            csv_field(&p.label),
            p.created_unix.map(|n| n.to_string()).unwrap_or_default(),
            csv_field(p.kind.label()),
            csv_field(&p.description)
        ));
    }
    for b in &state.backups {
        out.push_str(&format!(
            "backup,{},{},,{},{},{}\n",
            csv_field(&format!("backup:{}", b.provider_id)),
            csv_field(&b.provider_id),
            b.last_backup_unix
                .map(|n| n.to_string())
                .unwrap_or_default(),
            csv_field(b.state.label()),
            csv_field(&b.detail)
        ));
    }
    out
}

fn health_json(state: &RecoveryState) -> Json {
    let now = now_unix();
    let (score, reasons) = state.readiness(now);
    Json::obj(vec![
        ("readiness_score", Json::num(score as i64)),
        (
            "readiness_label",
            Json::str(RecoveryState::readiness_label(score)),
        ),
        (
            "readiness_reasons",
            Json::Arr(reasons.iter().map(|r| Json::str(r)).collect()),
        ),
        (
            "recommendations",
            Json::Arr(
                recommendations(state, now)
                    .iter()
                    .map(|r| Json::str(r))
                    .collect(),
            ),
        ),
        ("sample_data", Json::Bool(state.sample_data)),
        ("destructive_actions_enabled", Json::Bool(false)),
    ])
}

pub fn agent_dispatch(
    state: &RecoveryState,
    actor: Actor,
    permissions: &BTreeSet<Permission>,
    req: &AgentRequest,
    audit: &mut AuditLog,
) -> AgentResponse {
    let respond = |audit: &mut AuditLog, ok: bool, code: &str, message: String, data: Json| {
        audit.record(actor, &req.action, &req.target, code, &message);
        AgentResponse {
            ok,
            code: code.into(),
            message,
            data,
        }
    };
    let need = |perm: Permission| permissions.contains(&perm);

    match req.action.as_str() {
        "recovery.summary" | "recovery.list" => {
            if !need(Permission::Read) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.list/summary requires the Read permission.".into(),
                    Json::Null,
                );
            }
            if req.action == "recovery.summary" {
                respond(audit, true, "ok", "Recovery summary.".into(), summary_json(state))
            } else {
                let data = Json::obj(vec![
                    (
                        "providers",
                        Json::Arr(state.providers.iter().map(provider_json).collect()),
                    ),
                    (
                        "points",
                        Json::Arr(state.points.iter().map(point_json).collect()),
                    ),
                    (
                        "boot_options",
                        Json::Arr(
                            state
                                .boot_options
                                .iter()
                                .map(|b| {
                                    Json::obj(vec![
                                        ("id", Json::str(&format!("boot:{}", b.id))),
                                        ("title", Json::str(&b.title)),
                                        ("availability", Json::str(b.availability.label())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "reset_options",
                        Json::Arr(
                            state
                                .reset_options
                                .iter()
                                .map(|r| {
                                    Json::obj(vec![
                                        ("id", Json::str(&format!("reset:{}", r.id))),
                                        ("title", Json::str(&r.title)),
                                        ("danger", Json::str(r.danger.label())),
                                        ("enabled", Json::Bool(r.enabled)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]);
                respond(audit, true, "ok", "Recovery inventory.".into(), data)
            }
        }
        "recovery.get" => {
            if !need(Permission::Read) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.get requires the Read permission.".into(),
                    Json::Null,
                );
            }
            let target = req.target.as_str();
            let found: Option<Json> = if let Some(id) = target.strip_prefix("provider:") {
                state.provider(id).map(provider_json)
            } else if let Some(id) = target.strip_prefix("boot:") {
                state.boot_options.iter().find(|b| b.id == id).map(|b| {
                    Json::obj(vec![
                        ("id", Json::str(&format!("boot:{}", b.id))),
                        ("title", Json::str(&b.title)),
                        ("detail", Json::str(&b.detail)),
                        ("availability", Json::str(b.availability.label())),
                        (
                            "reference",
                            b.reference.as_deref().map(Json::str).unwrap_or(Json::Null),
                        ),
                    ])
                })
            } else if let Some(id) = target.strip_prefix("reset:") {
                state.reset_options.iter().find(|r| r.id == id).map(|r| {
                    Json::obj(vec![
                        ("id", Json::str(&format!("reset:{}", r.id))),
                        ("title", Json::str(&r.title)),
                        ("detail", Json::str(&r.detail)),
                        ("danger", Json::str(r.danger.label())),
                        ("keeps_files", Json::Bool(r.keeps_files)),
                        ("enabled", Json::Bool(r.enabled)),
                        ("gate_reason", Json::str(&r.gate_reason)),
                    ])
                })
            } else if let Some(id) = target.strip_prefix("backup:") {
                state.backups.iter().find(|b| b.provider_id == id).map(|b| {
                    Json::obj(vec![
                        ("id", Json::str(&format!("backup:{}", b.provider_id))),
                        ("state", Json::str(b.state.label())),
                        (
                            "last_backup_unix",
                            b.last_backup_unix.map(Json::num).unwrap_or(Json::Null),
                        ),
                        (
                            "destination",
                            b.destination.as_deref().map(Json::str).unwrap_or(Json::Null),
                        ),
                        ("detail", Json::str(&b.detail)),
                    ])
                })
            } else {
                state.point(target).map(point_json)
            };
            match found {
                Some(data) => respond(
                    audit,
                    true,
                    "ok",
                    format!("Found {}.", sanitize_text(target)),
                    data,
                ),
                None => respond(
                    audit,
                    false,
                    "not_found",
                    format!("No recovery object with id \"{}\".", sanitize_text(target)),
                    Json::Null,
                ),
            }
        }
        "recovery.health" => {
            if !need(Permission::Read) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.health requires the Read permission.".into(),
                    Json::Null,
                );
            }
            respond(
                audit,
                true,
                "ok",
                "Recovery health and recommendations.".into(),
                health_json(state),
            )
        }
        "recovery.export" => {
            if !need(Permission::Read) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.export requires the Read permission.".into(),
                    Json::Null,
                );
            }
            respond(
                audit,
                true,
                "ok",
                "Recovery inventory CSV.".into(),
                Json::obj(vec![
                    ("format", Json::str("csv")),
                    ("csv", Json::str(&export_inventory_csv(state))),
                ]),
            )
        }
        "recovery.plan_retention" => {
            if !need(Permission::Plan) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.plan_retention requires the Plan permission.".into(),
                    Json::Null,
                );
            }
            // Strict: a malformed keep_last is an error, never a
            // silently substituted default the caller did not ask
            // for. Empty means the documented default of 3.
            let label = req.label.trim();
            let keep_last = if label.is_empty() {
                3
            } else if label.len() <= 3
                && label.bytes().all(|b| b.is_ascii_digit())
                && label.parse::<usize>().map(|n| (1..=100).contains(&n)).unwrap_or(false)
            {
                label.parse().unwrap()
            } else {
                return respond(
                    audit,
                    false,
                    "invalid_argument",
                    "recovery.plan_retention label must be empty (default 3) or an integer 1..=100."
                        .into(),
                    Json::Null,
                );
            };
            let policy = RetentionPolicy {
                keep_last,
                ..RetentionPolicy::default()
            };
            let decisions = plan_retention(&state.points, &policy, now_unix());
            let prune = decisions.iter().filter(|d| !d.keep).count();
            let data = Json::obj(vec![
                ("keep_last", Json::num(keep_last as i64)),
                ("prune_candidates", Json::num(prune as i64)),
                ("executable", Json::Bool(false)),
                (
                    "decisions",
                    Json::Arr(
                        decisions
                            .iter()
                            .map(|d| {
                                Json::obj(vec![
                                    ("point_id", Json::str(&d.point_id)),
                                    ("keep", Json::Bool(d.keep)),
                                    ("reason", Json::str(&d.reason)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]);
            respond(
                audit,
                false,
                "planned_not_executed",
                "Retention is plan-only: pruning needs the provider's own tool or a privileged helper that does not exist yet.".into(),
                data,
            )
        }
        "recovery.plan_create" => {
            if !need(Permission::Plan) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.plan_create requires the Plan permission.".into(),
                    Json::Null,
                );
            }
            let provider_id = req.target.strip_prefix("provider:").unwrap_or(&req.target);
            let plan = plan_create_point(
                state,
                provider_id,
                &req.label,
                req.admin_acknowledged,
                req.typed_phrase.as_deref(),
            );
            let data = Json::obj(vec![
                ("provider_id", Json::str(&plan.provider_id)),
                ("label", Json::str(&plan.label)),
                ("command_preview", Json::str(&plan.command_preview)),
                ("gates_passed", Json::Bool(plan.gates_passed())),
                ("executable", Json::Bool(plan.executable)),
                ("blocked_reason", Json::str(&plan.blocked_reason)),
                (
                    "checks",
                    Json::Arr(
                        plan.checks
                            .iter()
                            .map(|c| {
                                Json::obj(vec![
                                    ("name", Json::str(&c.name)),
                                    ("passed", Json::Bool(c.passed)),
                                    ("detail", Json::str(&c.detail)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]);
            let ok = plan.gates_passed();
            respond(
                audit,
                ok,
                if ok { "planned_not_executed" } else { "gate_failed" },
                plan.blocked_reason.clone(),
                data,
            )
        }
        "recovery.plan_drive" => {
            if !need(Permission::Plan) {
                return respond(
                    audit,
                    false,
                    "permission_denied",
                    "recovery.plan_drive requires the Plan permission.".into(),
                    Json::Null,
                );
            }
            let candidate = DriveCandidate {
                label: req.label.clone(),
                size_bytes: 0,
                removable: false,
                is_system_disk: false,
                filesystem: String::new(),
            };
            let plan = plan_recovery_drive(&candidate);
            let data = Json::obj(vec![
                ("ready", Json::Bool(plan.ready)),
                ("writable", Json::Bool(plan.writable)),
                ("required_bytes", Json::num(plan.required_bytes as i64)),
                ("target_filesystem", Json::str(&plan.target_filesystem)),
                (
                    "blockers",
                    Json::Arr(plan.blockers.iter().map(|b| Json::str(b)).collect()),
                ),
                (
                    "steps",
                    Json::Arr(plan.steps.iter().map(|s| Json::str(s)).collect()),
                ),
                ("blocked_reason", Json::str(&plan.blocked_reason)),
            ]);
            respond(
                audit,
                false,
                "planned_not_executed",
                plan.blocked_reason.clone(),
                data,
            )
        }
        "recovery.execute_create" => respond(
            audit,
            false,
            "disabled",
            "Executing restore-point creation is disabled: no privileged helper exists yet. Use recovery.plan_create and run the previewed command in an admin terminal.".into(),
            Json::Null,
        ),
        "recovery.restore" => {
            let msg = gate_restore(state, &req.target).unwrap_err();
            respond(audit, false, "disabled", msg, Json::Null)
        }
        "recovery.reset" => {
            let id = req.target.strip_prefix("reset:").unwrap_or(&req.target);
            let msg = gate_reset(state, id).unwrap_err();
            respond(audit, false, "disabled", msg, Json::Null)
        }
        "recovery.write_drive" => respond(
            audit,
            false,
            "disabled",
            "Writing a recovery drive is disabled: raw device writes need a privileged helper that does not exist yet.".into(),
            Json::Null,
        ),
        other => respond(
            audit,
            false,
            "unknown_action",
            format!("Unknown action \"{}\". Known: recovery.summary, recovery.list, recovery.get, recovery.health, recovery.export, recovery.plan_retention, recovery.plan_create, recovery.plan_drive, recovery.execute_create, recovery.restore, recovery.reset, recovery.write_drive.", sanitize_text(other)),
            Json::Null,
        ),
    }
}

// ------------------------------------------------------------------
// CLI args
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Points,
    Backup,
    Startup,
    Reset,
    Drive,
}

impl Section {
    pub fn label(self) -> &'static str {
        match self {
            Section::Points => "Restore points",
            Section::Backup => "Backup status",
            Section::Startup => "Startup repair",
            Section::Reset => "System reset",
            Section::Drive => "Recovery drive",
        }
    }
    pub fn parse(s: &str) -> Option<Section> {
        match s.to_ascii_lowercase().as_str() {
            "points" | "restore" => Some(Section::Points),
            "backup" => Some(Section::Backup),
            "startup" | "boot" => Some(Section::Startup),
            "reset" => Some(Section::Reset),
            "drive" => Some(Section::Drive),
            _ => None,
        }
    }
    pub const ALL: [Section; 5] = [
        Section::Points,
        Section::Backup,
        Section::Startup,
        Section::Reset,
        Section::Drive,
    ];
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub section: Option<Section>,
    pub dialog: Option<String>,
    pub once: bool,
    pub json: bool,
    pub locale: Option<Locale>,
    pub export_csv: bool,
    pub boot_status: bool,
    pub boot_status_json: bool,
    pub cmdline_file: Option<String>,
    pub demo: bool,
    pub help: bool,
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

fn parse_dialog(v: &str) -> Result<String, String> {
    if matches!(v, "create" | "drive" | "reset") {
        Ok(v.to_string())
    } else {
        Err(format!("unknown dialog {v:?} (create|drive|reset)"))
    }
}

pub fn parse_args<I: Iterator<Item = String>>(mut it: I) -> Result<Args, String> {
    // Strict: a repeated flag, a flag-shaped or empty value, or two
    // output modes at once is a usage error instead of silently
    // last-winning / being prioritized away in main's dispatch
    // (--boot-status --json used to run boot-status, --once
    // --render x never rendered, --render --demo wrote a PNG
    // literally named "--demo").
    fn once(seen: &mut Vec<&'static str>, name: &'static str) -> Result<(), String> {
        if seen.contains(&name) {
            return Err(format!("{name} given more than once (try --help)"));
        }
        seen.push(name);
        Ok(())
    }
    fn value<I: Iterator<Item = String>>(
        it: &mut I,
        name: &str,
        needs: &str,
    ) -> Result<String, String> {
        let v = it.next().ok_or(format!("{name} needs {needs}"))?;
        if v.is_empty() || v.starts_with('-') {
            return Err(format!(
                "{name} needs {needs}, not {v:?} (use {name}=<value> for a value starting with '-')"
            ));
        }
        Ok(v)
    }
    fn eq_value<'a>(arg: &'a str, name: &str) -> Result<&'a str, String> {
        let v = &arg[name.len() + 1..];
        if v.is_empty() {
            return Err(format!("{name}= needs a non-empty value (try --help)"));
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                once(&mut seen, "--help")?;
                a.help = true;
            }
            "--once" => {
                once(&mut seen, "--once")?;
                a.once = true;
            }
            "--json" => {
                once(&mut seen, "--json")?;
                a.json = true;
            }
            "--demo" => {
                once(&mut seen, "--demo")?;
                a.demo = true;
            }
            "--export-csv" => {
                once(&mut seen, "--export-csv")?;
                a.export_csv = true;
            }
            "--boot-status" => {
                once(&mut seen, "--boot-status")?;
                a.boot_status = true;
            }
            "--boot-status-json" => {
                once(&mut seen, "--boot-status")?; // --boot-status-json is the same mode
                a.boot_status = true;
                a.boot_status_json = true;
            }
            "--cmdline-file" => {
                once(&mut seen, "--cmdline-file")?;
                a.cmdline_file = Some(value(&mut it, "--cmdline-file", "a path")?);
            }
            "--locale" => {
                once(&mut seen, "--locale")?;
                let v = value(&mut it, "--locale", "en|fr|de|es")?;
                a.locale = Some(Locale::parse(&v).ok_or(format!("unknown locale {v:?}"))?);
            }
            "--theme" => {
                once(&mut seen, "--theme")?;
                let v = value(&mut it, "--theme", "light|dark|glass")?;
                a.theme = Some(parse_theme(&v).ok_or(format!("unknown theme {v:?}"))?);
            }
            "--render" => {
                once(&mut seen, "--render")?;
                a.render = Some(value(&mut it, "--render", "a .png path")?);
            }
            "--section" => {
                once(&mut seen, "--section")?;
                let v = value(&mut it, "--section", "points|backup|startup|reset|drive")?;
                a.section = Some(Section::parse(&v).ok_or(format!("unknown section {v:?}"))?);
            }
            "--dialog" => {
                once(&mut seen, "--dialog")?;
                let v = value(&mut it, "--dialog", "create|drive|reset")?;
                a.dialog = Some(parse_dialog(&v)?);
            }
            other if other.starts_with("--theme=") => {
                once(&mut seen, "--theme")?;
                let v = eq_value(other, "--theme")?;
                a.theme = Some(parse_theme(v).ok_or(format!("unknown theme {v:?}"))?);
            }
            other if other.starts_with("--render=") => {
                once(&mut seen, "--render")?;
                a.render = Some(eq_value(other, "--render")?.to_string());
            }
            other if other.starts_with("--section=") => {
                once(&mut seen, "--section")?;
                let v = eq_value(other, "--section")?;
                a.section = Some(Section::parse(v).ok_or(format!("unknown section {v:?}"))?);
            }
            other if other.starts_with("--dialog=") => {
                once(&mut seen, "--dialog")?;
                a.dialog = Some(parse_dialog(eq_value(other, "--dialog")?)?);
            }
            other if other.starts_with("--cmdline-file=") => {
                once(&mut seen, "--cmdline-file")?;
                a.cmdline_file = Some(eq_value(other, "--cmdline-file")?.to_string());
            }
            other if other.starts_with("--locale=") => {
                once(&mut seen, "--locale")?;
                let v = eq_value(other, "--locale")?;
                a.locale = Some(Locale::parse(v).ok_or(format!("unknown locale {v:?}"))?);
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    // One output mode per run: main dispatches help, boot-status,
    // export-csv, once/json, then render/GUI in that order, so a
    // second mode would be silently dropped.
    let modes: Vec<&str> = [
        (a.help, "--help"),
        (a.boot_status, "--boot-status"),
        (a.export_csv, "--export-csv"),
        (a.once, "--once"),
        (a.json, "--json"),
        (a.render.is_some(), "--render"),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, name)| name)
    .collect();
    if modes.len() > 1 {
        return Err(format!(
            "{} cannot be combined (try --help)",
            modes.join(" and ")
        ));
    }
    if a.cmdline_file.is_some() && !a.boot_status {
        return Err("--cmdline-file only applies with --boot-status/--boot-status-json".into());
    }
    // --help stands alone and --boot-status takes only
    // --cmdline-file: GUI/demo flags beside them would be
    // silently ignored by main's dispatch.
    if a.help
        && (a.theme.is_some()
            || a.section.is_some()
            || a.dialog.is_some()
            || a.locale.is_some()
            || a.demo
            || a.cmdline_file.is_some())
    {
        return Err("--help cannot be combined with other flags (try --help)".into());
    }
    if a.boot_status
        && (a.theme.is_some()
            || a.section.is_some()
            || a.dialog.is_some()
            || a.locale.is_some()
            || a.demo)
    {
        return Err("--boot-status only combines with --cmdline-file (try --help)".into());
    }
    if a.dialog.is_some() && (a.once || a.json || a.export_csv || a.boot_status) {
        return Err("--dialog only applies to the GUI/--render (try --help)".into());
    }
    // One-shot modes ignore GUI presentation flags in main's
    // dispatch; refuse instead of silently dropping them.
    if (a.once || a.json || a.export_csv)
        && (a.theme.is_some() || a.section.is_some() || a.locale.is_some())
    {
        return Err(
            "--theme/--section/--locale only apply to the GUI/--render (try --help)".into(),
        );
    }
    Ok(a)
}

pub const HELP: &str = "\
Crabby Recovery — restore points, backup status and gated recovery options

Usage: crabby-recovery [--theme light|dark|glass] [--section points|backup|startup|reset|drive]
                       [--render out.png] [--dialog create|drive|reset] [--once] [--json] [--demo]

  --theme <name>    Start in Light, Dark or Glass (default: glass;
                    env CRABBY_RECOVERY_THEME works too)
  --section <name>  Open on a section (default: points)
  --render <path>   Render one frame headlessly to a PNG and exit
                    (env CRABBY_RECOVERY_RENDER works too)
  --dialog <name>   Open a dialog at start (create|drive|reset; for QA)
  --locale <name>   UI language en|fr|de|es (default: persisted pref,
                    else env CRABBY_RECOVERY_LOCALE/LC_ALL/LANG, else en)
  --once            Print a one-shot recovery report to stdout and exit
  --json            Print the agent-API summary as JSON and exit
  --export-csv      Print the inventory CSV (providers/points/backups)
                    to stdout and exit
  --boot-status     Classify this boot from the kernel command line
                    (crabby.recovery=1) and print the safe recovery
                    plan + refusals; exit 3 if inconsistent/unknown
  --boot-status-json  Same as --boot-status, as JSON
  --cmdline-file <path>  Read the command line from <path> instead of
                    /proc/cmdline (env CRABBY_CMDLINE_FILE; for tests)
  --demo            Use clearly-labelled sample data (layout QA only)
  --help            This text

Safety: scanning is read-only. Restore, reset and recovery-drive
writes are disabled in this build; creating a restore point stops
at a gated, reviewed plan. Nothing here escalates privileges.
";

// ------------------------------------------------------------------
// PNG writer (fixed-Huffman DEFLATE, no dependencies)
// ------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    nbits: u32,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            acc: 0,
            nbits: 0,
        }
    }
    fn bits(&mut self, value: u32, n: u32) {
        self.acc |= value << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }
    fn code(&mut self, code: u32, n: u32) {
        let mut rev = 0u32;
        for i in 0..n {
            if code & (1 << (n - 1 - i)) != 0 {
                rev |= 1 << i;
            }
        }
        self.bits(rev, n);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.acc & 0xff) as u8);
        }
        self.out
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new();
    w.bits(1, 1);
    w.bits(0b01, 2);
    let lit = |w: &mut BitWriter, sym: u16| match sym {
        0..=143 => w.code(0x30 + sym as u32, 8),
        144..=255 => w.code(0x190 + (sym as u32 - 144), 9),
        256..=279 => w.code(sym as u32 - 256, 7),
        _ => w.code(0xc0 + (sym as u32 - 280), 8),
    };
    let mut table = vec![usize::MAX; 1 << 15];
    let hash = |i: usize| -> usize {
        let v = (data[i] as usize) << 16 | (data[i + 1] as usize) << 8 | data[i + 2] as usize;
        (v.wrapping_mul(0x9e37_79b1) >> 17) & ((1 << 15) - 1)
    };
    let mut i = 0usize;
    while i < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= data.len() {
            let h = hash(i);
            let cand = table[h];
            table[h] = i;
            if cand != usize::MAX && cand < i && i - cand <= 32_768 {
                let max_len = (data.len() - i).min(258);
                let mut len = 0;
                while len < max_len && data[cand + len] == data[i + len] {
                    len += 1;
                }
                if len >= 3 {
                    best_len = len;
                    best_dist = i - cand;
                }
            }
        }
        if best_len >= 3 {
            let li = (0..29)
                .rev()
                .find(|&k| LENGTH_BASE[k] as usize <= best_len)
                .unwrap();
            lit(&mut w, 257 + li as u16);
            if LENGTH_EXTRA[li] > 0 {
                w.bits(
                    (best_len - LENGTH_BASE[li] as usize) as u32,
                    LENGTH_EXTRA[li],
                );
            }
            let di = (0..30)
                .rev()
                .find(|&k| DIST_BASE[k] as usize <= best_dist)
                .unwrap();
            w.code(di as u32, 5);
            if DIST_EXTRA[di] > 0 {
                w.bits((best_dist - DIST_BASE[di] as usize) as u32, DIST_EXTRA[di]);
            }
            let end = i + best_len;
            let mut j = i + 1;
            while j + 3 <= data.len() && j < end {
                table[hash(j)] = j;
                j += 4;
            }
            i = end;
        } else {
            lit(&mut w, data[i] as u16);
            i += 1;
        }
    }
    lit(&mut w, 256);
    w.finish()
}

/// Encode ARGB pixels as a PNG. Returns an empty vec for
/// zero/oversized dimensions or a pixel-count mismatch instead
/// of overflowing, aborting on a huge allocation, or emitting
/// an invalid PNG that looks like success.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let Some(stride) = w.checked_mul(3) else {
        return Vec::new();
    };
    let Some(raw_len) = h.checked_mul(stride + 1) else {
        return Vec::new();
    };
    if w == 0 || h == 0 || raw_len > 64 * 1024 * 1024 || pixels.len() != w * h {
        return Vec::new();
    }
    let mut raw = Vec::with_capacity(raw_len);
    let mut prev = vec![0u8; stride];
    for y in 0..h {
        let mut row = vec![0u8; stride];
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            row[x * 3] = ((px >> 16) & 0xff) as u8;
            row[x * 3 + 1] = ((px >> 8) & 0xff) as u8;
            row[x * 3 + 2] = (px & 0xff) as u8;
        }
        let cost = |f: &[u8]| {
            f.iter()
                .map(|b| (*b as i8).unsigned_abs() as u64)
                .sum::<u64>()
        };
        let sub: Vec<u8> = (0..stride)
            .map(|i| row[i].wrapping_sub(if i >= 3 { row[i - 3] } else { 0 }))
            .collect();
        let up: Vec<u8> = (0..stride).map(|i| row[i].wrapping_sub(prev[i])).collect();
        let (kind, data) = [(0u8, &row), (1, &sub), (2, &up)]
            .into_iter()
            .min_by_key(|(_, f)| cost(f))
            .unwrap();
        raw.push(kind);
        raw.extend_from_slice(data);
        prev = row;
    }
    let mut zlib = vec![0x78, 0x9c];
    zlib.extend_from_slice(&deflate_fixed(&raw));
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// ------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[test]
    fn snapshot_info_read_is_bounded() {
        let dir = std::env::temp_dir().join(format!("crabby-snapinfo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let small = dir.join("info.json");
        std::fs::write(&small, "{\"comments\":\"x\"}").unwrap();
        assert!(super::read_snapshot_info(&small).contains("comments"));
        let big = dir.join("big.json");
        std::fs::write(
            &big,
            vec![b'x'; (super::MAX_SNAPSHOT_INFO_BYTES + 1) as usize],
        )
        .unwrap();
        assert_eq!(super::read_snapshot_info(&big), "");
        assert_eq!(super::read_snapshot_info(&dir), "");
        // A fifo must read as empty, never block detection.
        #[cfg(unix)]
        {
            let fifo = dir.join("fifo.json");
            assert!(std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success());
            assert_eq!(super::read_snapshot_info(&fifo), "");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_listings_are_bounded_during_iteration() {
        let dir = std::env::temp_dir().join(format!("crabby-listbounds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..20 {
            std::fs::create_dir_all(dir.join(format!("snap{i:02}"))).unwrap();
            std::fs::write(dir.join(format!("file{i:02}")), "x").unwrap();
        }
        // Collected cap honoured; result still sorted.
        let capped = super::list_subdirs_capped(&dir, 8192, 5).unwrap();
        assert_eq!(capped.len(), 5);
        let mut sorted = capped.clone();
        sorted.sort();
        assert_eq!(capped, sorted);
        // Scanned cap honoured: scanning 3 entries can collect
        // at most 3 subdirs however many exist.
        assert!(super::list_subdirs_capped(&dir, 3, 4096).unwrap().len() <= 3);
        // Uncapped-shape call still lists every subdir, no files.
        assert_eq!(super::list_subdirs(&dir).unwrap().len(), 20);
        // Snapper config names are capped too.
        let names = super::snapper_config_names(&dir);
        assert_eq!(names.len(), 20, "only regular files count as configs");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;

    fn perms(list: &[Permission]) -> BTreeSet<Permission> {
        list.iter().copied().collect()
    }

    #[test]
    fn timestamp_parsers_and_formatting() {
        let t = parse_timeshift_dir_name("2026-12-14_09-30-00").unwrap();
        assert_eq!(format_unix_utc(t), "2026-12-14 09:30 UTC");
        assert_eq!(parse_snapper_date("2026-12-14 09:30:00"), Some(t));
        assert_eq!(parse_timeshift_dir_name("not-a-snapshot"), None);
        assert_eq!(parse_timeshift_dir_name("2026-13-14_09-30-00"), None);
        assert_eq!(parse_snapper_date("2026-12-14"), None);
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_age(t + 3600, t), "1 h ago");
        assert_eq!(format_age(t + 2 * 86_400, t), "2 days ago");
        assert_eq!(format_bytes(2_415_919_104), "2.2 GiB");
        // Calendar validation: Feb 30, non-leap Feb 29, Apr 31.
        assert_eq!(parse_snapper_date("2026-02-30 09:30:00"), None);
        assert_eq!(parse_snapper_date("2025-02-29 09:30:00"), None);
        assert!(parse_snapper_date("2024-02-29 09:30:00").is_some());
        assert_eq!(parse_snapper_date("2026-04-31 09:30:00"), None);
        assert_eq!(parse_timeshift_dir_name("2026-02-30_09-30-00"), None);
        // Hostile years refuse, never overflow-panic.
        assert_eq!(unix_from_ymd_hms(i64::MAX, 1, 1, 0, 0, 0), None);
        assert_eq!(unix_from_ymd_hms(i64::MIN, 1, 1, 0, 0, 0), None);
        assert_eq!(unix_from_ymd_hms(10000, 1, 1, 0, 0, 0), None);
        // i64 extremes format without panic.
        let _ = format_unix_utc(i64::MAX);
        let _ = format_unix_utc(i64::MIN);
        assert_eq!(format_age(i64::MAX, i64::MIN).contains("days ago"), true);
        assert_eq!(format_age(i64::MIN, i64::MAX), "in the future");
        assert_eq!(format_age(t, t + 3600), "in the future");
    }

    #[test]
    fn verified_requires_metadata_and_sane_date() {
        let now = 1_800_000_000;
        let good = super::timeshift_point(
            "2026-12-14_09-30-00",
            "{\"comments\":\"x\",\"tags\":\"ondemand\"}",
            now,
        )
        .unwrap();
        assert!(good.verified);
        for info in ["", "garbage", "{}", "{\"unrelated\":\"y\"}"] {
            let pt = super::timeshift_point("2026-12-14_09-30-00", info, now).unwrap();
            assert!(!pt.verified, "{info}");
        }
        // Future-dated metadata point is not verified/fresh.
        let future =
            super::timeshift_point("2099-12-14_09-30-00", "{\"comments\":\"x\"}", now).unwrap();
        assert!(!future.verified);
        let xml = "<snapshot><type>pre</type><date>2026-12-14 09:30:00</date><description>u</description></snapshot>";
        assert!(super::snapper_point("3", xml, now).unwrap().verified);
        for bad in ["", "garbage", "<snapshot><type>pre</type></snapshot>"] {
            assert!(
                !super::snapper_point("3", bad, now).unwrap().verified,
                "{bad}"
            );
        }
        assert!(super::snapper_point("x", xml, now).is_none());
        assert!(super::timeshift_config_valid(
            "{\"backup_device_uuid\":\"12345678-1234-1234-1234-1234567890ab\"}"
        ));
        assert!(!super::timeshift_config_valid("garbage"));
        assert!(!super::timeshift_config_valid("{}"));
        assert!(!super::timeshift_config_valid(
            "{\"backup_device_uuid\":\"\"}"
        ));
    }

    #[test]
    fn future_points_not_fresh() {
        let now = 1_800_000_000;
        let mut state = sample_state(now);
        state.sample_data = false;
        for pt in &mut state.points {
            pt.created_unix = Some(now + 365 * 86_400);
        }
        state.backups = super::derive_backups(&state.providers, &state.points, now);
        assert!(state
            .backups
            .iter()
            .all(|b| b.state != BackupState::Healthy));
        let (score, reasons) = state.readiness(now);
        assert!(score < 100, "{score} {reasons:?}");
        assert!(reasons.iter().any(|r| r.contains("future-dated")));
    }

    #[test]
    fn flat_format_extractors() {
        let info = r#"{"created" : "1765704600", "comments" : "Before \"big\" update", "tags" : "ondemand"}"#;
        assert_eq!(
            json_string_field(info, "comments").as_deref(),
            Some("Before \"big\" update")
        );
        assert_eq!(json_string_field(info, "tags").as_deref(), Some("ondemand"));
        assert_eq!(json_string_field(info, "missing"), None);
        assert_eq!(json_string_field("garbage", "tags"), None);
        let xml = "<snapshot><type>pre</type><date>2026-12-14 09:30:00</date><description>dnf update</description></snapshot>";
        assert_eq!(xml_field(xml, "type").as_deref(), Some("pre"));
        assert_eq!(xml_field(xml, "description").as_deref(), Some("dnf update"));
        assert_eq!(xml_field(xml, "nope"), None);
        let mounts = "proc /proc proc rw 0 0\n/dev/sda2 / btrfs rw,subvol=/@ 0 0\n";
        assert_eq!(root_fstype_from_mounts(mounts).as_deref(), Some("btrfs"));
        assert_eq!(root_fstype_from_mounts("proc /proc proc rw 0 0\n"), None);
        // A malformed/short line before the root line is skipped,
        // not fatal to the whole table.
        let mounts = "garbage\n\n/dev/sda2 / ext4 rw 0 0\n";
        assert_eq!(root_fstype_from_mounts(mounts).as_deref(), Some("ext4"));
    }

    #[test]
    fn kernel_text_read_is_bounded_and_lossy() {
        let dir = std::env::temp_dir().join(format!("crabby-kerneltext-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Non-UTF8 mountpoint elsewhere in the table: read_to_string
        // would fail whole and root would report unreadable.
        let mounts = dir.join("mounts");
        let mut bytes = b"/dev/sdb1 /mnt/\xff\xfe ext4 rw 0 0\n".to_vec();
        bytes.extend_from_slice(b"/dev/sda2 / btrfs rw,subvol=/@ 0 0\n");
        std::fs::write(&mounts, &bytes).unwrap();
        assert!(std::fs::read_to_string(&mounts).is_err());
        let text = super::read_kernel_text(&mounts, 4 * 1024 * 1024).unwrap();
        assert_eq!(root_fstype_from_mounts(&text).as_deref(), Some("btrfs"));
        // Oversize errors, never a truncated prefix that could
        // hide the root line; exactly-at-cap still reads.
        let big = dir.join("big");
        std::fs::write(&big, vec![b'x'; 8192]).unwrap();
        assert!(super::read_kernel_text(&big, 1024).is_err());
        let exact = dir.join("exact");
        std::fs::write(&exact, vec![b'x'; 1024]).unwrap();
        assert_eq!(super::read_kernel_text(&exact, 1024).unwrap().len(), 1024);
        assert!(super::read_kernel_text(&dir.join("missing"), 1024).is_err());
        assert!(super::read_kernel_text(&exact, 0).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalogues_are_disabled_and_platform_specific() {
        for platform in [
            PlatformKind::Linux,
            PlatformKind::Windows,
            PlatformKind::MacOs,
        ] {
            let resets = reset_options(platform);
            assert!(!resets.is_empty());
            assert!(
                resets.iter().all(|r| !r.enabled),
                "reset must stay disabled"
            );
            assert!(resets.iter().all(|r| !r.gate_reason.is_empty()));
            let boots = boot_options(platform);
            assert!(!boots.is_empty());
            assert!(boots
                .iter()
                .all(|b| b.availability != Availability::DisabledDangerous));
        }
        assert!(reset_options(PlatformKind::Windows)
            .iter()
            .any(|r| r.danger == DangerLevel::Critical && !r.keeps_files));
    }

    #[test]
    fn stub_providers_claim_nothing() {
        for platform in [PlatformKind::Windows, PlatformKind::MacOs] {
            let providers = stub_providers(platform);
            assert_eq!(providers.len(), 1);
            assert_eq!(providers[0].status, ProviderStatus::Stub);
            assert!(!providers[0].status.is_usable());
        }
        assert!(stub_providers(PlatformKind::Linux).is_empty());
    }

    #[test]
    fn readiness_scores_only_verifiable_facts() {
        let now = 1_800_000_000;
        let empty = RecoveryState {
            platform: PlatformKind::Linux,
            providers: stub_providers(PlatformKind::Windows),
            points: Vec::new(),
            backups: Vec::new(),
            boot_options: Vec::new(),
            reset_options: Vec::new(),
            scanned_unix: now,
            sample_data: false,
            notes: Vec::new(),
        };
        let (score, reasons) = empty.readiness(now);
        assert_eq!(score, 0);
        assert_eq!(RecoveryState::readiness_label(score), "Not protected");
        assert!(reasons.len() >= 3);

        // Sample data scores nothing at all: fabricated
        // providers/points must never read as coverage.
        let demo = sample_state(now);
        let (score, _) = demo.readiness(now);
        assert_eq!(score, 0);
        assert_eq!(demo.points.len(), 5);
        assert!(demo.sample_data);
        assert!(demo.points.iter().all(|p| !p.verified));
    }

    #[test]
    fn create_plan_gates() {
        let now = 1_800_000_000;
        let mut state = sample_state(now);
        let plan = plan_create_point(
            &state,
            "timeshift",
            "Manual point",
            true,
            Some(CREATE_PHRASE),
        );
        assert!(!plan.gates_passed());
        assert!(!plan.executable);

        state.sample_data = false;
        let plan = plan_create_point(
            &state,
            "timeshift",
            "Manual point",
            true,
            Some(CREATE_PHRASE),
        );
        assert!(plan.gates_passed(), "{:?}", plan.checks);
        assert!(!plan.executable);
        assert!(plan.command_preview.contains("timeshift --create"));
        assert!(plan.blocked_reason.contains("execution is disabled"));

        assert!(
            !plan_create_point(&state, "timeshift", "  ", true, Some(CREATE_PHRASE)).gates_passed()
        );
        assert!(
            !plan_create_point(&state, "snapper", "x", true, Some(CREATE_PHRASE)).gates_passed()
        );
        assert!(
            !plan_create_point(&state, "timeshift", "x", false, Some(CREATE_PHRASE)).gates_passed()
        );
        assert!(
            !plan_create_point(&state, "timeshift", "x", true, Some("create please"))
                .gates_passed()
        );
        // Omitting the phrase must fail the gate, not skip it.
        assert!(!plan_create_point(&state, "timeshift", "x", true, None).gates_passed());
        assert!(validate_label(&"x".repeat(81)).is_err());
        // Hostile labels: shell metacharacters refused, and the
        // preview stays inert even when a plan is built anyway.
        for hostile in [
            "x\"; rm -rf /; echo \"",
            "$(reboot)",
            "`reboot`",
            "a'b",
            "x && reboot",
            "-rf",
            "a|b",
        ] {
            assert!(validate_label(hostile).is_err(), "{hostile}");
            let plan = plan_create_point(&state, "timeshift", hostile, true, Some(CREATE_PHRASE));
            assert!(!plan.gates_passed(), "{hostile}");
            assert!(
                plan.command_preview.contains(&shell_quote_posix(hostile)),
                "{}",
                plan.command_preview
            );
            let plan = plan_create_point(
                &state,
                "windows-restore",
                hostile,
                true,
                Some(CREATE_PHRASE),
            );
            assert!(
                plan.command_preview
                    .contains(&shell_quote_powershell(hostile)),
                "{}",
                plan.command_preview
            );
        }
        assert_eq!(shell_quote_posix("a'b"), "'a'\\''b'");
        assert_eq!(shell_quote_powershell("a'b"), "'a''b'");
        assert!(validate_label("Before kernel 6.12 update").is_ok());
    }

    #[test]
    fn destructive_gates_always_deny() {
        let state = sample_state(1_800_000_000);
        let point_id = state.points[0].id.clone();
        assert!(gate_restore(&state, &point_id)
            .unwrap_err()
            .contains("disabled"));
        assert!(gate_restore(&state, "timeshift:nope").is_err());
        for r in &state.reset_options {
            assert!(gate_reset(&state, &r.id).is_err());
        }
        assert!(gate_reset(&state, "nope").is_err());
    }

    #[test]
    fn recovery_drive_model_validation() {
        let good = DriveCandidate {
            label: "USB 32GB".into(),
            size_bytes: 32 * 1024 * 1024 * 1024,
            removable: true,
            is_system_disk: false,
            filesystem: "exFAT".into(),
        };
        let plan = plan_recovery_drive(&good);
        assert!(plan.ready);
        assert!(!plan.writable);
        assert!(plan.blockers.is_empty());

        let bad = DriveCandidate {
            label: String::new(),
            size_bytes: 1024,
            removable: false,
            is_system_disk: true,
            filesystem: String::new(),
        };
        let plan = plan_recovery_drive(&bad);
        assert!(!plan.ready);
        assert_eq!(plan.blockers.len(), 4);
    }

    #[test]
    fn agent_api_permissions_audit_and_denials() {
        let mut state = sample_state(1_800_000_000);
        state.sample_data = false;
        let mut audit = AuditLog::new();
        let read = perms(&[Permission::Read]);
        let read_plan = perms(&[Permission::Read, Permission::Plan]);
        let none = perms(&[]);

        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &none,
            &AgentRequest::new("recovery.list"),
            &mut audit,
        );
        assert!(!r.ok && r.code == "permission_denied");

        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &read,
            &AgentRequest::new("recovery.list"),
            &mut audit,
        );
        assert!(r.ok);
        assert!(r.data.to_string().contains("provider:timeshift"));
        let mut get = AgentRequest::new("recovery.get");
        get.target = state.points[0].id.clone();
        let r = agent_dispatch(&state, Actor::Agent, &read, &get, &mut audit);
        assert!(r.ok && r.data.to_string().contains("Before kernel"));
        let mut get = AgentRequest::new("recovery.get");
        get.target = "reset:clean-install".into();
        let r = agent_dispatch(&state, Actor::Agent, &read, &get, &mut audit);
        assert!(r.ok && r.data.to_string().contains("\"enabled\":false"));
        let mut get = AgentRequest::new("recovery.get");
        get.target = "provider:nope".into();
        let r = agent_dispatch(&state, Actor::Agent, &read, &get, &mut audit);
        assert!(!r.ok && r.code == "not_found");

        let mut plan = AgentRequest::new("recovery.plan_create");
        plan.target = "provider:timeshift".into();
        plan.label = "Agent point".into();
        plan.admin_acknowledged = true;
        plan.typed_phrase = Some(CREATE_PHRASE.into());
        let r = agent_dispatch(&state, Actor::Agent, &read, &plan, &mut audit);
        assert!(!r.ok && r.code == "permission_denied");
        let r = agent_dispatch(&state, Actor::Agent, &read_plan, &plan, &mut audit);
        assert!(r.ok && r.code == "planned_not_executed");
        assert!(r.data.to_string().contains("\"executable\":false"));

        for action in [
            "recovery.execute_create",
            "recovery.restore",
            "recovery.reset",
            "recovery.write_drive",
        ] {
            let mut req = AgentRequest::new(action);
            req.target = state.points[0].id.clone();
            if action == "recovery.reset" {
                req.target = "reset:clean-install".into();
            }
            let r = agent_dispatch(&state, Actor::Agent, &read_plan, &req, &mut audit);
            assert!(!r.ok && r.code == "disabled", "{action}: {}", r.message);
        }

        let r = agent_dispatch(
            &state,
            Actor::Agent,
            &read,
            &AgentRequest::new("recovery.explode"),
            &mut audit,
        );
        assert!(!r.ok && r.code == "unknown_action");

        assert_eq!(audit.entries().len(), 12);
        assert_eq!(audit.entries()[0].seq, 1);
        assert!(audit.verify().is_ok());
        let mut tampered = audit.clone();
        tampered.entries[0].detail = "edited".into();
        assert!(tampered.verify().is_err());
        // Agent plan_create without the typed phrase fails its gates
        // (still planned_not_executed territory: never executable).
        let mut no_phrase = AgentRequest::new("recovery.plan_create");
        no_phrase.target = "provider:timeshift".into();
        no_phrase.label = "Agent point".into();
        no_phrase.admin_acknowledged = true;
        let r = agent_dispatch(&state, Actor::Agent, &read_plan, &no_phrase, &mut audit);
        assert!(!r.ok && r.code == "gate_failed");
        let jsonl = audit.to_json_lines();
        assert_eq!(jsonl.lines().count(), 13);
        assert!(jsonl.contains("\"outcome\":\"disabled\""));
    }

    #[test]
    fn json_escaping() {
        let j = Json::obj(vec![("k\"y", Json::str("a\"b\\c\nd\u{1}"))]);
        assert_eq!(j.to_string(), "{\"k\\\"y\":\"a\\\"b\\\\c\\nd\\u0001\"}");
    }

    #[test]
    fn args_parsing() {
        let a = parse_args(
            [
                "--theme",
                "dark",
                "--section=reset",
                "--demo",
                "--dialog",
                "create",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert_eq!(a.section, Some(Section::Reset));
        assert!(a.demo);
        assert_eq!(a.dialog.as_deref(), Some("create"));
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--theme", "neon"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--dialog", "explode"].into_iter().map(String::from)).is_err());
        // Strict: repeats, conflicting modes, flag-shaped/empty
        // values, and orphaned --cmdline-file are usage errors,
        // not silent last-wins/prioritization.
        for bad in [
            vec!["--theme", "light", "--theme", "dark"],
            vec!["--theme=light", "--theme", "dark"],
            vec!["--demo", "--demo"],
            vec!["--boot-status", "--boot-status-json"],
            vec!["--boot-status", "--json"],
            vec!["--once", "--render", "x.png"],
            vec!["--once", "--json"],
            vec!["--export-csv", "--once"],
            vec!["--help", "--once"],
            vec!["--render", "--demo"],
            vec!["--render="],
            vec!["--cmdline-file="],
            vec!["--cmdline-file", "/tmp/cmdline"],
            vec!["--once", "--dialog", "create"],
            vec!["--locale"],
            vec!["--help", "--theme", "dark"],
            vec!["--help", "--demo"],
            vec!["--boot-status", "--theme", "dark"],
            vec!["--boot-status", "--demo"],
            vec!["--boot-status-json", "--section", "points"],
            vec!["--boot-status", "--locale", "fr"],
        ] {
            assert!(
                parse_args(bad.iter().copied().map(String::from)).is_err(),
                "{bad:?} must be refused"
            );
        }
        // Valid combinations still parse.
        let a = parse_args(
            ["--boot-status-json", "--cmdline-file=/tmp/cmdline"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert!(a.boot_status && a.boot_status_json);
        let a = parse_args(
            ["--locale=fr", "--render", "x.png"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.locale, Some(Locale::Fr));
        assert!(a.render.is_some());
        assert!(parse_args(["--locale=fr", "--once"].into_iter().map(String::from)).is_err());
    }

    #[test]
    fn png_encoder_structure_and_compression() {
        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xff12_3456], 2, 2);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        let mut px = vec![0xff16_2c47u32; 400 * 300];
        for (i, p) in px.iter_mut().enumerate() {
            if i % 400 < 8 || (i / 400) % 30 == 0 {
                *p = 0xfff0_6423;
            }
        }
        let big = encode_png_argb(&px, 400, 300);
        assert!(big.len() < 20_000, "flat png was {} bytes", big.len());
        let decoded = render::decode_image(&big).expect("decode own png");
        assert_eq!((decoded.width, decoded.height), (400, 300));
        assert_eq!(decoded.pixels, px);
    }

    #[test]
    fn health_export_retention_agent_verbs() {
        let state = sample_state(1_800_000_000);
        let perms: BTreeSet<Permission> =
            [Permission::Read, Permission::Plan].into_iter().collect();
        let mut audit = AuditLog::new();
        let health = agent_dispatch(
            &state,
            Actor::Agent,
            &perms,
            &AgentRequest::new("recovery.health"),
            &mut audit,
        );
        assert!(health.ok);
        assert!(health.data.to_string().contains("recommendations"));
        assert!(!recommendations(&state, 1_800_000_000).is_empty());
        let csv = export_inventory_csv(&state);
        assert!(csv.starts_with("kind,id,provider"));
        assert!(csv.contains("sample_data"));
        // Formula-injection guard + CR quoting on scan-derived text.
        assert_eq!(csv_field("=2+5"), "'=2+5");
        assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_field("a\rb"), "a\\rb");
        assert_eq!(csv_field("a\u{1b}[31mb"), "a\\u{1b}[31mb");
        assert_eq!(csv_field("plain"), "plain");
        let mut req = AgentRequest::new("recovery.plan_retention");
        req.label = "2".into();
        let plan = agent_dispatch(&state, Actor::Agent, &perms, &req, &mut audit);
        assert_eq!(plan.code, "planned_not_executed");
        assert!(plan.data.to_string().contains("\"executable\":false"));
        let denied = agent_dispatch(
            &state,
            Actor::Agent,
            &BTreeSet::new(),
            &AgentRequest::new("recovery.health"),
            &mut audit,
        );
        assert_eq!(denied.code, "permission_denied");
        // --locale only applies to GUI/--render; with --export-csv
        // it is refused rather than silently ignored.
        assert!(parse_args(
            ["--locale", "fr", "--export-csv"]
                .into_iter()
                .map(String::from),
        )
        .is_err());
        let args = parse_args(
            ["--locale", "fr", "--render", "x.png"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(args.locale, Some(Locale::Fr));
    }

    #[test]
    fn live_scan_is_honest_on_this_machine() {
        let state = scan_system();
        for point in &state.points {
            let provider = state
                .provider(&point.provider_id)
                .expect("point provider exists");
            assert!(
                provider.status.is_usable(),
                "point claimed for unusable provider"
            );
            // Points may be listed unverified (metadata absent);
            // what must never happen is claiming a point for an
            // unusable provider (asserted above).
        }
        assert!(state.reset_options.iter().all(|r| !r.enabled));
        assert!(!state.sample_data);
        assert_eq!(state.backups.len(), state.providers.len());
    }
}

#[cfg(test)]
mod hostile_audit_tests {
    use super::*;

    #[test]
    fn strict_json_and_xml_metadata() {
        // Malformed / nested / duplicate / trailing-garbage JSON
        // must not extract (and therefore not verify) a field.
        for bad in [
            "{\"comments\":\"x\" GARBAGE}",
            "{\"x\":{\"comments\":\"hi\"}}",
            "{\"comments\":\"a\",\"comments\":\"b\"}",
            "{\"comments\":\"x\",}",
            "{\"comments\":\"\\x\"}",
            "{\"comments\":\"a\u{1b}b\"}",
            "{\"comments\":123}",
            "garbage {\"comments\":\"x\"}",
        ] {
            assert_eq!(json_string_field(bad, "comments"), None, "{bad}");
        }
        assert_eq!(
            json_string_field("{\"comments\":\"a\\u0041\\n\"}", "comments").as_deref(),
            Some("aA\n")
        );
        assert!(!timeshift_config_valid("{\"backup_device_uuid\":\"x\",}"));
        assert!(!timeshift_config_valid(
            "{\"x\":{\"backup_device_uuid\":\"u\"}}"
        ));
        assert!(timeshift_config_valid(
            "{\"backup_device_uuid\":\"12345678-1234-1234-1234-1234567890ab\",\"n\":[1,true,null]}"
        ));
        // XML: comment-hidden, duplicate and nested fields refuse;
        // entities decode.
        assert_eq!(xml_field("<!-- <type>single</type> -->", "type"), None);
        assert_eq!(
            xml_field("<type>single</type><type>pre</type>", "type"),
            None
        );
        assert_eq!(xml_field("<type><b>single</b></type>", "type"), None);
        assert_eq!(
            xml_field("<description>a &amp; b</description>", "description").as_deref(),
            Some("a & b")
        );
        assert_eq!(
            xml_field("<description>a &bogus; b</description>", "description"),
            None
        );
        // A field spelled inside another element's attribute value
        // is not an element, and fields nested inside a wrapper
        // are not snapper's direct <snapshot> children: neither
        // may verify a restore point.
        assert_eq!(
            xml_field("<x note=\"<type>single</type>\"></x>", "type"),
            None
        );
        let now = 1_800_000_000;
        for bad in [
            "<snapshot><x note=\"<date>2026-12-14 09:30:00</date>\">\
             </x><type>single</type></snapshot>",
            "<snapshot><description><date>2026-12-14 09:30:00</date>\
             <type>single</type></description></snapshot>",
        ] {
            assert!(
                !super::snapper_point("3", bad, now).unwrap().verified,
                "{bad}"
            );
        }
    }

    #[test]
    fn date_fields_do_not_wrap() {
        assert_eq!(
            parse_timeshift_dir_name("2026-4294967297-15_10-00-00"),
            None
        );
        assert_eq!(
            parse_timeshift_dir_name("2026-01-15_4294967306-00-00"),
            None
        );
        assert_eq!(parse_timeshift_dir_name("2026-1-15_10-00-00"), None);
        assert_eq!(parse_snapper_date("2026-4294967297-15 10:00:00"), None);
        assert!(parse_timeshift_dir_name("2026-01-15_10-00-00").is_some());
    }

    #[test]
    fn unverified_points_do_not_score_or_healthy() {
        let now = 1_800_000_000;
        let mut state = sample_state(now);
        state.sample_data = false;
        state.backups = derive_backups(&state.providers, &state.points, now);
        assert!(state
            .backups
            .iter()
            .all(|b| b.state != BackupState::Healthy));
        let (score, reasons) = state.readiness(now);
        assert!(score < 85, "{score} {reasons:?}");
        assert!(reasons.iter().any(|r| r.contains("unverified")));
        // Verified fresh point + healthy backup reaches 100.
        for p in &mut state.points {
            p.verified = true;
        }
        state.backups = derive_backups(&state.providers, &state.points, now);
        assert_eq!(state.readiness(now).0, 100);
    }

    #[test]
    fn csv_and_sanitize_hostile() {
        assert!(sanitize_text("a\u{202e}b\u{2028}c").contains("\\u{202e}"));
        assert!(escape_json("a\u{85}b").contains("\\u0085"));
        let mut state = sample_state(1_800_000_000);
        state.backups[0].provider_id = "x,\"=cmd\n".into();
        state.points[0].label = " =2+2".into();
        let csv = export_inventory_csv(&state);
        assert!(csv.contains("' =2+2"), "{csv}");
        assert!(csv.contains("\"backup:x,\"\"=cmd"), "{csv}");
    }

    #[test]
    fn png_and_format_extremes() {
        assert!(encode_png_argb(&[], 0, 0).is_empty());
        assert!(encode_png_argb(&[0], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0, 0], 1, 1).is_empty());
        assert!(!encode_png_argb(&[0xff000000], 1, 1).is_empty());
        let _ = format_unix_utc(i64::MIN);
        let _ = format_unix_utc(i64::MAX);
        let _ = sample_state(i64::MIN);
    }

    #[test]
    fn audit_fields_capped_and_json_deep() {
        let mut audit = AuditLog::new();
        audit.record(Actor::Agent, &"a".repeat(5000), "t", "ok", "d");
        assert!(audit.entries()[0].action.len() < 600);
        assert!(audit.verify().is_ok());
        let mut v = Json::Num(1);
        for _ in 0..500 {
            v = Json::Arr(vec![v]);
        }
        assert!(v.to_string().starts_with("[[["));
        // Avoid recursive drop of the deep value in the test.
        std::mem::forget(v);
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_snapper_num_must_agree_with_directory() {
        let now = 1_800_000_000;
        let mk = |num_field: &str| {
            format!(
                "<snapshot>{num_field}<type>single</type><date>2026-12-14 09:30:00</date></snapshot>"
            )
        };
        // Matching or absent <num> keeps existing behaviour.
        assert!(
            snapper_point("3", &mk("<num>3</num>"), now)
                .unwrap()
                .verified
        );
        assert!(snapper_point("3", &mk(""), now).unwrap().verified);
        // Metadata copied from another snapshot, a duplicate or
        // non-canonical/empty num: identity unproven.
        for bad in [
            "<num>4</num>",
            "<num>3</num><num>3</num>",
            "<num>03</num>",
            "<num></num>",
            "<num/>",
            "<num>three</num>",
        ] {
            assert!(
                !snapper_point("3", &mk(bad), now).unwrap().verified,
                "{bad}"
            );
        }
    }

    #[test]
    fn proof49_timeshift_created_present_non_string_unverified() {
        let now = 1_800_000_000;
        let name = "2026-12-14_09-30-00";
        let epoch = parse_timeshift_dir_name(name).unwrap();
        // Agreeing string forms verify.
        for good in [
            format!("{{\"comments\":\"x\",\"created\":\"2026-12-14 09-30-00\"}}"),
            format!("{{\"comments\":\"x\",\"created\":\"{epoch}\"}}"),
        ] {
            assert!(
                timeshift_point(name, &good, now).unwrap().verified,
                "{good}"
            );
        }
        // A present-but-non-string created is not "absent": it
        // cannot agree with the directory date, so a comments
        // field alone must not verify the point. A leading-zero
        // epoch is non-canonical evidence too.
        for bad in [
            "{\"comments\":\"x\",\"created\":123}".to_string(),
            "{\"comments\":\"x\",\"created\":null}".to_string(),
            "{\"comments\":\"x\",\"created\":{}}".to_string(),
            "{\"comments\":\"x\",\"created\":[]}".to_string(),
            "{\"comments\":\"x\",\"created\":true}".to_string(),
            format!("{{\"comments\":\"x\",\"created\":\"0{epoch}\"}}"),
        ] {
            assert!(!timeshift_point(name, &bad, now).unwrap().verified, "{bad}");
        }
    }

    #[test]
    fn proof49_label_and_drive_format_chars_refused() {
        for bad in [
            "a\u{ad}b",
            "a\u{34f}b",
            "a\u{61c}b",
            "a\u{180e}b",
            "a\u{2060}b",
            "a\u{206a}b",
        ] {
            assert!(validate_label(bad).is_err(), "{bad:?}");
            let plan = plan_recovery_drive(&DriveCandidate {
                label: bad.to_string(),
                size_bytes: RECOVERY_DRIVE_MIN_BYTES,
                removable: true,
                is_system_disk: false,
                filesystem: "FAT32".into(),
            });
            assert!(!plan.ready, "{bad:?}");
        }
        // Bidi override in a drive label is not a plain identity.
        let plan = plan_recovery_drive(&DriveCandidate {
            label: "USB\u{202e}gpj".into(),
            size_bytes: RECOVERY_DRIVE_MIN_BYTES,
            removable: true,
            is_system_disk: false,
            filesystem: "FAT32".into(),
        });
        assert!(!plan.ready);
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_xml_format_chars_refused() {
        for bad in [
            "<snapshot><description>a\u{202e}b</description></snapshot>",
            "<snapshot><description>a&#x202e;b</description></snapshot>",
            "<snapshot><description>a\u{34f}b</description></snapshot>",
            "<snapshot><description>a&#xe0020;b</description></snapshot>",
        ] {
            assert_eq!(xml_field(bad, "description"), None, "{bad:?}");
        }
        assert_eq!(
            xml_field(
                "<snapshot><description>ok</description></snapshot>",
                "description"
            ),
            Some("ok".to_string())
        );
    }
    #[test]
    fn proof81_timeshift_config_shape() {
        for bad in [
            r#"{"backup_device_uuid":"x"}"#,
            r#"{"backup_device_uuid":"not-a-uuid-at-all"}"#,
            r#"{"backup_device_path":"relative/path"}"#,
            r#"{"backup_device_path":"/dev/../etc/passwd"}"#,
            "{\"backup_device_path\":\"/dev/sda1\\u202e\"}",
        ] {
            assert!(!timeshift_config_valid(bad), "{bad}");
        }
        for good in [
            r#"{"backup_device_uuid":"12345678-1234-1234-1234-1234567890ab"}"#,
            r#"{"backup_device_uuid":"ABCD-1234"}"#,
            r#"{"backup_device_path":"/dev/sda1"}"#,
        ] {
            assert!(timeshift_config_valid(good), "{good}");
        }
    }
    #[test]
    fn proof81_snapper_config_names_sanitised() {
        let dir = std::env::temp_dir().join(format!("crabby-proof81-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("root"), b"x").unwrap();
        std::fs::write(dir.join("evil\u{202e}name"), b"x").unwrap();
        std::fs::write(dir.join("bad\nname"), b"x").unwrap();
        let names = snapper_config_names(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(names, vec!["root".to_string()], "{names:?}");
    }
}

#[cfg(test)]
mod proof158_tests {
    use super::*;

    #[test]
    fn proof158_timeshift_config_padded_device_not_valid() {
        // Timeshift records the device uuid/path unpadded;
        // trim-repairing a padded JSON string into a valid
        // backup-device choice is false-ready evidence.
        for bad in [
            r#"{"backup_device_uuid":" 12345678-1234-1234-1234-1234567890ab"}"#,
            r#"{"backup_device_uuid":"12345678-1234-1234-1234-1234567890ab "}"#,
            r#"{"backup_device_path":" /dev/sda1"}"#,
            r#"{"backup_device_path":"/dev/sda1 "}"#,
            r#"{"backup_device_path":"/dev/ sda1"}"#,
        ] {
            assert!(!timeshift_config_valid(bad), "{bad}");
        }
        assert!(timeshift_config_valid(
            r#"{"backup_device_uuid":"12345678-1234-1234-1234-1234567890ab"}"#
        ));
        assert!(timeshift_config_valid(
            r#"{"backup_device_path":"/dev/sda1"}"#
        ));
    }

    #[test]
    fn proof158_timeshift_created_padded_not_verified() {
        // A present `created` must agree exactly with the
        // directory date; padded spellings are not the
        // metadata timeshift writes and verify nothing.
        let now = 1_800_000_000;
        let name = "2026-12-14_09-30-00";
        let epoch = parse_timeshift_dir_name(name).unwrap();
        for bad in [
            format!("{{\"comments\":\"x\",\"created\":\" 2026-12-14 09-30-00\"}}"),
            format!("{{\"comments\":\"x\",\"created\":\"2026-12-14 09-30-00 \"}}"),
            format!("{{\"comments\":\"x\",\"created\":\" {epoch}\"}}"),
            format!("{{\"comments\":\"x\",\"created\":\"{epoch} \"}}"),
        ] {
            assert!(!timeshift_point(name, &bad, now).unwrap().verified, "{bad}");
        }
        let good = format!("{{\"comments\":\"x\",\"created\":\"{epoch}\"}}");
        assert!(timeshift_point(name, &good, now).unwrap().verified);
    }
}

#[cfg(test)]
mod proof161_tests {
    use super::*;

    #[test]
    fn proof161_snapper_xml_field_padding_not_trim_repaired() {
        // Snapper writes field text unpadded. Trimming a padded
        // <type>/<num>/<date> into the identity it names verifies
        // a point on metadata snapper never wrote, whether the
        // padding is ASCII, NBSP/Unicode space, an entity, or a
        // format char that is also whitespace (U+2028).
        let now = 1_800_000_000;
        let good = "<snapshot><type>single</type><num>3</num>\
                    <date>2026-12-14 09:30:00</date></snapshot>";
        assert!(snapper_point("3", good, now).unwrap().verified);
        for bad in [
            "<snapshot><type> single</type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>single </type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>\u{a0}single</type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>&#32;single</type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>&#xa0;single</type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>\u{2028}single</type><num>3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>single</type><num> 3</num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>single</type><num>3 </num><date>2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>single</type><num>3</num><date> 2026-12-14 09:30:00</date></snapshot>",
            "<snapshot><type>single</type><num>3</num><date>2026-12-14 09:30:00\n</date></snapshot>",
        ] {
            assert!(!snapper_point("3", bad, now).unwrap().verified, "{bad:?}");
        }
        assert_eq!(xml_field("<type> single</type>", "type"), None);
        assert_eq!(
            xml_field("<type>single</type>", "type").as_deref(),
            Some("single")
        );
        // Internal spaces in a description are writer text, kept.
        assert_eq!(
            xml_field("<description>dnf update</description>", "description").as_deref(),
            Some("dnf update")
        );
    }

    #[test]
    fn proof161_snapper_date_and_document_exact_grammar() {
        // parse_snapper_date is the exact writer spelling; outer
        // padding (ASCII or Unicode) is not repaired, and the
        // date/time separator is one ASCII space.
        assert!(parse_snapper_date("2026-12-14 09:30:00").is_some());
        for bad in [
            " 2026-12-14 09:30:00",
            "2026-12-14 09:30:00 ",
            "\u{a0}2026-12-14 09:30:00",
            "2026-12-14  09:30:00",
            "2026-12-14\t09:30:00",
            "2026-12-14\u{a0}09:30:00",
        ] {
            assert_eq!(parse_snapper_date(bad), None, "{bad:?}");
        }
        // Document level: XML whitespace around the root and a
        // real XML declaration are writer shape; NBSP padding and
        // a declaration lookalike (`<?xmlfoo?>`, no version, a
        // foreign encoding) are not.
        let now = 1_800_000_000;
        let body = "<snapshot><type>single</type><num>3</num>\
                    <date>2026-12-14 09:30:00</date></snapshot>";
        for good in [
            body.to_string(),
            format!("{body}\n"),
            format!("<?xml version=\"1.0\"?>\n{body}\n"),
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{body}"),
        ] {
            assert!(snapper_point("3", &good, now).unwrap().verified, "{good:?}");
        }
        for bad in [
            format!("\u{a0}{body}"),
            format!("{body}\u{a0}"),
            format!("\u{feff}{body}"),
            format!("<?xmlfoo?>{body}"),
            format!("<?xml?>{body}"),
            format!("<?xml evil?>{body}"),
            format!("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>{body}"),
            format!("<?xml version=\"2.0\"?>{body}"),
        ] {
            assert!(!snapper_point("3", &bad, now).unwrap().verified, "{bad:?}");
        }
    }

    #[test]
    fn proof161_recovery_format_char_parity() {
        // The canonical identity-format set (firewall/agent
        // parity): Mongolian vowel separators, Egyptian format
        // controls, noncharacters and specials must not spoof a
        // snapper description or a restore-point label here
        // while being refused everywhere else.
        for c in [
            '\u{180b}',
            '\u{180d}',
            '\u{fffc}',
            '\u{e0000}',
            '\u{13430}',
            '\u{fdd0}',
            '\u{fff0}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
        ] {
            let xml = format!("<description>a{c}b</description>");
            assert_eq!(xml_field(&xml, "description"), None, "{c:?}");
            assert!(validate_label(&format!("a{c}b")).is_err(), "{c:?}");
        }
        assert!(validate_label("before update").is_ok());
    }
}
