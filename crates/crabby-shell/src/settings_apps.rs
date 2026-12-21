//! Crabby Settings > Apps: a pure model (no I/O, no new dependencies)
//! covering installed apps, default apps by extension/protocol/MIME
//! type, startup apps, optional features, per-app permissions,
//! uninstall planning with typed confirmation, per-app storage,
//! agent action policy + audit configuration validation, and a
//! Linux `.desktop` entry parser richer than the launcher's.
//!
//! Honesty rules: this module decides and validates; it never
//! touches the filesystem, package manager, or registry itself.
//! Callers apply a confirmed [`UninstallPlan`] / feature change
//! through the platform layer and report the real result. Sizes
//! are whatever the caller measured; unknown install dates are 0.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

// ---------------------------------------------------------------- errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppsError {
    InvalidAppId(String),
    EmptyName,
    EmptyExec(String),
    DuplicateApp(String),
    AppNotFound(String),
    InvalidExtension(String),
    InvalidProtocol(String),
    InvalidMimeType(String),
    /// App does not declare it can handle this extension/protocol/MIME.
    NotCapable {
        app: String,
        capability: String,
    },
    DuplicateStartupEntry(String),
    StartupNotFound(String),
    InvalidDelay(u32),
    DuplicateFeature(String),
    FeatureNotFound(String),
    MissingDependency {
        feature: String,
        dependency: String,
    },
    DependencyCycle(String),
    /// Disabling is blocked by installed features that depend on it.
    FeatureInUse {
        feature: String,
        dependents: Vec<String>,
    },
    SystemAppProtected(String),
    ConfirmationMismatch,
    PlanNotConfirmed,
    PlanAlreadyResolved,
    InvalidAgentConfig(Vec<String>),
}

impl fmt::Display for AppsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppsError::InvalidAppId(id) => write!(f, "invalid app id: {id:?}"),
            AppsError::EmptyName => write!(f, "app name must not be empty"),
            AppsError::EmptyExec(id) => write!(f, "app {id} has no exec command"),
            AppsError::DuplicateApp(id) => write!(f, "app already installed: {id}"),
            AppsError::AppNotFound(id) => write!(f, "app not found: {id}"),
            AppsError::InvalidExtension(e) => write!(f, "invalid file extension: {e:?}"),
            AppsError::InvalidProtocol(p) => write!(f, "invalid protocol scheme: {p:?}"),
            AppsError::InvalidMimeType(m) => write!(f, "invalid MIME type: {m:?}"),
            AppsError::NotCapable { app, capability } => {
                write!(f, "{app} does not declare handling {capability}")
            }
            AppsError::DuplicateStartupEntry(id) => {
                write!(f, "startup entry already exists: {id}")
            }
            AppsError::StartupNotFound(id) => write!(f, "startup entry not found: {id}"),
            AppsError::InvalidDelay(d) => write!(f, "startup delay too large: {d}s"),
            AppsError::DuplicateFeature(id) => write!(f, "feature already known: {id}"),
            AppsError::FeatureNotFound(id) => write!(f, "feature not found: {id}"),
            AppsError::MissingDependency {
                feature,
                dependency,
            } => write!(f, "feature {feature} depends on unknown {dependency}"),
            AppsError::DependencyCycle(id) => write!(f, "dependency cycle involving {id}"),
            AppsError::FeatureInUse {
                feature,
                dependents,
            } => write!(
                f,
                "feature {feature} is required by installed: {}",
                dependents.join(", ")
            ),
            AppsError::SystemAppProtected(id) => {
                write!(f, "system app cannot be uninstalled: {id}")
            }
            AppsError::ConfirmationMismatch => {
                write!(f, "typed confirmation does not match the app name")
            }
            AppsError::PlanNotConfirmed => write!(f, "uninstall plan is not confirmed"),
            AppsError::PlanAlreadyResolved => {
                write!(f, "uninstall plan was already confirmed/cancelled/executed")
            }
            AppsError::InvalidAgentConfig(errs) => {
                write!(f, "invalid agent configuration: {}", errs.join("; "))
            }
        }
    }
}

impl std::error::Error for AppsError {}

pub type AppsResult<T> = Result<T, AppsError>;

// ------------------------------------------------------------ normalizers

/// App ids are reverse-DNS-ish or plain slugs: ASCII alphanumerics,
/// `.`, `-`, `_`; no leading/trailing dot, no `..`, max 128 chars.
pub fn validate_app_id(id: &str) -> AppsResult<()> {
    let ok = !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && !id.ends_with('.')
        && !id.contains("..")
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if ok {
        Ok(())
    } else {
        Err(AppsError::InvalidAppId(id.to_string()))
    }
}

/// `.PDF`, `pdf`, ` PDF ` all normalize to `pdf`. Compound
/// extensions (`tar.gz`) are rejected: defaults key on the final
/// extension, matching Explorer/freedesktop behaviour.
pub fn normalize_extension(raw: &str) -> AppsResult<String> {
    let e = raw.trim().trim_start_matches('.').to_ascii_lowercase();
    let ok = !e.is_empty()
        && e.len() <= 16
        && e.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if ok {
        Ok(e)
    } else {
        Err(AppsError::InvalidExtension(raw.to_string()))
    }
}

/// `HTTPS://`, `mailto:` and `mailto` all normalize to the bare
/// scheme. Schemes start with a letter, then letters/digits/`+`/`-`/`.`.
pub fn normalize_protocol(raw: &str) -> AppsResult<String> {
    let mut p = raw.trim().to_ascii_lowercase();
    if let Some(stripped) = p.strip_suffix("://") {
        p = stripped.to_string();
    } else if let Some(stripped) = p.strip_suffix(':') {
        p = stripped.to_string();
    }
    let mut chars = p.chars();
    let ok = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && p.len() <= 32
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if ok {
        Ok(p)
    } else {
        Err(AppsError::InvalidProtocol(raw.to_string()))
    }
}

pub fn normalize_mime(raw: &str) -> AppsResult<String> {
    let m = raw.trim().to_ascii_lowercase();
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+' | '_'))
    };
    match m.split_once('/') {
        Some((top, sub)) if valid_part(top) && valid_part(sub) && !sub.contains('/') => Ok(m),
        _ => Err(AppsError::InvalidMimeType(raw.to_string())),
    }
}

fn normalize_list(raw: &[String], f: fn(&str) -> AppsResult<String>) -> AppsResult<Vec<String>> {
    let mut out = BTreeSet::new();
    for item in raw {
        out.insert(f(item)?);
    }
    Ok(out.into_iter().collect())
}

/// Human-readable byte size, binary units, one decimal past bytes.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Compare dotted numeric versions (`1.10.0` > `1.9.9`); non-numeric
/// suffixes compare lexically per component. Returns -1/0/1.
pub fn compare_versions(a: &str, b: &str) -> i32 {
    let parts = |v: &str| -> Vec<(u64, String)> {
        v.trim_start_matches('v')
            .split('.')
            .map(|p| {
                let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
                (digits.parse().unwrap_or(0), p[digits.len()..].to_string())
            })
            .collect()
    };
    let (pa, pb) = (parts(a), parts(b));
    for i in 0..pa.len().max(pb.len()) {
        let (na, sa) = pa.get(i).cloned().unwrap_or_default();
        let (nb, sb) = pb.get(i).cloned().unwrap_or_default();
        if na != nb {
            return if na < nb { -1 } else { 1 };
        }
        // A bare release outranks a suffixed pre-release (1.0 > 1.0rc1).
        match (sa.is_empty(), sb.is_empty()) {
            (true, false) => return 1,
            (false, true) => return -1,
            _ if sa != sb => return if sa < sb { -1 } else { 1 },
            _ => {}
        }
    }
    0
}

// ---------------------------------------------------------- installed apps

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallSource {
    System,
    User,
    CrabbyStore,
    Flatpak,
    Sideloaded,
    Portable,
}

impl InstallSource {
    pub fn label(self) -> &'static str {
        match self {
            InstallSource::System => "System",
            InstallSource::User => "Installed for this user",
            InstallSource::CrabbyStore => "Crabby Store",
            InstallSource::Flatpak => "Flatpak",
            InstallSource::Sideloaded => "Sideloaded",
            InstallSource::Portable => "Portable",
        }
    }
    /// System-source installs need admin rights to remove.
    pub fn requires_admin(self) -> bool {
        matches!(self, InstallSource::System)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub source: InstallSource,
    /// Program files, user data, and reclaimable cache, as measured
    /// by the caller.
    pub size_bytes: u64,
    pub data_bytes: u64,
    pub cache_bytes: u64,
    /// Unix seconds; 0 = unknown.
    pub installed_unix: i64,
    pub exec: String,
    pub icon: String,
    pub categories: Vec<String>,
    pub mime_types: Vec<String>,
    pub protocols: Vec<String>,
    pub extensions: Vec<String>,
    /// Ships with the OS; protected from uninstall.
    pub system: bool,
    pub update_version: Option<String>,
}

impl InstalledApp {
    pub fn new(id: &str, name: &str, exec: &str) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            publisher: String::new(),
            version: String::new(),
            source: InstallSource::User,
            size_bytes: 0,
            data_bytes: 0,
            cache_bytes: 0,
            installed_unix: 0,
            exec: exec.to_string(),
            icon: String::new(),
            categories: Vec::new(),
            mime_types: Vec::new(),
            protocols: Vec::new(),
            extensions: Vec::new(),
            system: false,
            update_version: None,
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.size_bytes
            .saturating_add(self.data_bytes)
            .saturating_add(self.cache_bytes)
    }

    pub fn uninstallable(&self) -> bool {
        !self.system
    }

    pub fn update_available(&self) -> bool {
        match &self.update_version {
            Some(v) => compare_versions(v, &self.version) > 0,
            None => false,
        }
    }

    /// Validate and normalize capability lists in place.
    pub fn validate(&mut self) -> AppsResult<()> {
        validate_app_id(&self.id)?;
        if self.name.trim().is_empty() {
            return Err(AppsError::EmptyName);
        }
        if self.exec.trim().is_empty() {
            return Err(AppsError::EmptyExec(self.id.clone()));
        }
        self.extensions = normalize_list(&self.extensions, normalize_extension)?;
        self.protocols = normalize_list(&self.protocols, normalize_protocol)?;
        self.mime_types = normalize_list(&self.mime_types, normalize_mime)?;
        self.categories.sort();
        self.categories.dedup();
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppSort {
    Name,
    SizeDesc,
    RecentlyInstalled,
    Publisher,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct InstalledApps {
    apps: Vec<InstalledApp>,
}

impl InstalledApps {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, mut app: InstalledApp) -> AppsResult<()> {
        app.validate()?;
        if self.get(&app.id).is_some() {
            return Err(AppsError::DuplicateApp(app.id));
        }
        self.apps.push(app);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&InstalledApp> {
        self.apps.iter().find(|a| a.id == id)
    }

    pub fn remove(&mut self, id: &str) -> AppsResult<InstalledApp> {
        let pos = self
            .apps
            .iter()
            .position(|a| a.id == id)
            .ok_or_else(|| AppsError::AppNotFound(id.to_string()))?;
        Ok(self.apps.remove(pos))
    }

    pub fn len(&self) -> usize {
        self.apps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &InstalledApp> {
        self.apps.iter()
    }

    /// Case-insensitive substring search over name/publisher/categories.
    pub fn search(&self, query: &str) -> Vec<&InstalledApp> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.apps.iter().collect();
        }
        self.apps
            .iter()
            .filter(|a| {
                a.name.to_ascii_lowercase().contains(&q)
                    || a.publisher.to_ascii_lowercase().contains(&q)
                    || a.categories
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(&q))
            })
            .collect()
    }

    pub fn sorted(&self, sort: AppSort) -> Vec<&InstalledApp> {
        let mut out: Vec<&InstalledApp> = self.apps.iter().collect();
        match sort {
            AppSort::Name => out.sort_by(|a, b| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            }),
            AppSort::SizeDesc => out.sort_by_key(|a| std::cmp::Reverse(a.total_bytes())),
            AppSort::RecentlyInstalled => out.sort_by_key(|a| std::cmp::Reverse(a.installed_unix)),
            AppSort::Publisher => out.sort_by(|a, b| {
                a.publisher
                    .to_ascii_lowercase()
                    .cmp(&b.publisher.to_ascii_lowercase())
                    .then(
                        a.name
                            .to_ascii_lowercase()
                            .cmp(&b.name.to_ascii_lowercase()),
                    )
            }),
        }
        out
    }

    pub fn apps_for_extension(&self, ext: &str) -> AppsResult<Vec<&InstalledApp>> {
        let ext = normalize_extension(ext)?;
        Ok(self
            .apps
            .iter()
            .filter(|a| a.extensions.contains(&ext))
            .collect())
    }

    pub fn apps_for_protocol(&self, protocol: &str) -> AppsResult<Vec<&InstalledApp>> {
        let p = normalize_protocol(protocol)?;
        Ok(self
            .apps
            .iter()
            .filter(|a| a.protocols.contains(&p))
            .collect())
    }

    pub fn updates_available(&self) -> Vec<&InstalledApp> {
        self.apps.iter().filter(|a| a.update_available()).collect()
    }
}

// ------------------------------------------------------------- storage

#[derive(Clone, Debug, PartialEq)]
pub struct StorageBreakdown {
    pub app_id: String,
    pub app_name: String,
    pub program_bytes: u64,
    pub data_bytes: u64,
    pub cache_bytes: u64,
    pub total_bytes: u64,
    /// Share of all apps' storage, 0.0..=100.0.
    pub percent_of_total: f64,
}

impl InstalledApps {
    pub fn total_storage_bytes(&self) -> u64 {
        self.apps.iter().map(|a| a.total_bytes()).sum()
    }

    /// Per-app storage, largest first — the "Storage" settings list.
    pub fn storage_breakdown(&self) -> Vec<StorageBreakdown> {
        let total = self.total_storage_bytes();
        let mut out: Vec<StorageBreakdown> = self
            .apps
            .iter()
            .map(|a| StorageBreakdown {
                app_id: a.id.clone(),
                app_name: a.name.clone(),
                program_bytes: a.size_bytes,
                data_bytes: a.data_bytes,
                cache_bytes: a.cache_bytes,
                total_bytes: a.total_bytes(),
                percent_of_total: if total == 0 {
                    0.0
                } else {
                    a.total_bytes() as f64 * 100.0 / total as f64
                },
            })
            .collect();
        out.sort_by_key(|s| std::cmp::Reverse(s.total_bytes));
        out
    }

    /// Bytes a "clear cache" action would reclaim for one app.
    pub fn clearable_cache_bytes(&self, id: &str) -> AppsResult<u64> {
        self.get(id)
            .map(|a| a.cache_bytes)
            .ok_or_else(|| AppsError::AppNotFound(id.to_string()))
    }
}

// ------------------------------------------------------------- defaults

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultKind {
    Extension,
    Protocol,
    MimeType,
}

impl DefaultKind {
    pub fn label(self) -> &'static str {
        match self {
            DefaultKind::Extension => "file extension",
            DefaultKind::Protocol => "protocol",
            DefaultKind::MimeType => "MIME type",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultAssignment {
    pub kind: DefaultKind,
    pub key: String,
    pub app_id: String,
}

/// Default handler per extension / protocol / MIME type. A default
/// may only point at an installed app that declares the capability,
/// so the settings UI can never create a dangling handler silently.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DefaultApps {
    by_extension: BTreeMap<String, String>,
    by_protocol: BTreeMap<String, String>,
    by_mime: BTreeMap<String, String>,
}

impl DefaultApps {
    pub fn new() -> Self {
        Self::default()
    }

    fn set(
        map: &mut BTreeMap<String, String>,
        apps: &InstalledApps,
        key: String,
        app_id: &str,
        capable: fn(&InstalledApp, &str) -> bool,
    ) -> AppsResult<Option<String>> {
        let app = apps
            .get(app_id)
            .ok_or_else(|| AppsError::AppNotFound(app_id.to_string()))?;
        if !capable(app, &key) {
            return Err(AppsError::NotCapable {
                app: app_id.to_string(),
                capability: key,
            });
        }
        Ok(map.insert(key, app_id.to_string()))
    }

    /// Returns the previous default app id, if any.
    pub fn set_for_extension(
        &mut self,
        apps: &InstalledApps,
        ext: &str,
        app_id: &str,
    ) -> AppsResult<Option<String>> {
        let key = normalize_extension(ext)?;
        Self::set(&mut self.by_extension, apps, key, app_id, |a, k| {
            a.extensions.iter().any(|e| e == k)
        })
    }

    pub fn set_for_protocol(
        &mut self,
        apps: &InstalledApps,
        protocol: &str,
        app_id: &str,
    ) -> AppsResult<Option<String>> {
        let key = normalize_protocol(protocol)?;
        Self::set(&mut self.by_protocol, apps, key, app_id, |a, k| {
            a.protocols.iter().any(|p| p == k)
        })
    }

    pub fn set_for_mime(
        &mut self,
        apps: &InstalledApps,
        mime: &str,
        app_id: &str,
    ) -> AppsResult<Option<String>> {
        let key = normalize_mime(mime)?;
        Self::set(&mut self.by_mime, apps, key, app_id, |a, k| {
            a.mime_types.iter().any(|m| m == k)
        })
    }

    pub fn for_extension(&self, ext: &str) -> Option<&str> {
        let key = normalize_extension(ext).ok()?;
        self.by_extension.get(&key).map(|s| s.as_str())
    }

    pub fn for_protocol(&self, protocol: &str) -> Option<&str> {
        let key = normalize_protocol(protocol).ok()?;
        self.by_protocol.get(&key).map(|s| s.as_str())
    }

    pub fn for_mime(&self, mime: &str) -> Option<&str> {
        let key = normalize_mime(mime).ok()?;
        self.by_mime.get(&key).map(|s| s.as_str())
    }

    /// Resolve a filename to its default app via the final extension.
    pub fn for_filename(&self, filename: &str) -> Option<&str> {
        let ext = filename.rsplit_once('.')?.1;
        if ext.is_empty() || ext.contains('/') {
            return None;
        }
        self.for_extension(ext)
    }

    pub fn assignments(&self) -> Vec<DefaultAssignment> {
        let mut out = Vec::new();
        for (kind, map) in [
            (DefaultKind::Extension, &self.by_extension),
            (DefaultKind::Protocol, &self.by_protocol),
            (DefaultKind::MimeType, &self.by_mime),
        ] {
            for (key, app_id) in map {
                out.push(DefaultAssignment {
                    kind,
                    key: key.clone(),
                    app_id: app_id.clone(),
                });
            }
        }
        out
    }

    pub fn owned_by(&self, app_id: &str) -> Vec<DefaultAssignment> {
        self.assignments()
            .into_iter()
            .filter(|a| a.app_id == app_id)
            .collect()
    }

    /// Defaults pointing at apps that are no longer installed.
    pub fn orphans(&self, apps: &InstalledApps) -> Vec<DefaultAssignment> {
        self.assignments()
            .into_iter()
            .filter(|a| apps.get(&a.app_id).is_none())
            .collect()
    }

    /// Drop every default owned by `app_id`; returns how many.
    pub fn remove_owned_by(&mut self, app_id: &str) -> usize {
        let mut removed = 0;
        for map in [
            &mut self.by_extension,
            &mut self.by_protocol,
            &mut self.by_mime,
        ] {
            let before = map.len();
            map.retain(|_, v| v != app_id);
            removed += before - map.len();
        }
        removed
    }

    pub fn prune_orphans(&mut self, apps: &InstalledApps) -> usize {
        let orphan_ids: BTreeSet<String> =
            self.orphans(apps).into_iter().map(|a| a.app_id).collect();
        orphan_ids.iter().map(|id| self.remove_owned_by(id)).sum()
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

// ------------------------------------------------------------- startup

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StartupImpact {
    Low,
    Medium,
    High,
}

impl StartupImpact {
    pub fn label(self) -> &'static str {
        match self {
            StartupImpact::Low => "Low impact",
            StartupImpact::Medium => "Medium impact",
            StartupImpact::High => "High impact",
        }
    }
    pub fn weight(self) -> u32 {
        match self {
            StartupImpact::Low => 1,
            StartupImpact::Medium => 3,
            StartupImpact::High => 7,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupSource {
    XdgAutostart,
    SystemdUser,
    CrabbyShell,
    RegistryRun,
}

impl StartupSource {
    pub fn label(self) -> &'static str {
        match self {
            StartupSource::XdgAutostart => "Autostart (.desktop)",
            StartupSource::SystemdUser => "systemd user service",
            StartupSource::CrabbyShell => "Crabby Shell",
            StartupSource::RegistryRun => "Run key",
        }
    }
}

pub const MAX_STARTUP_DELAY_SECS: u32 = 600;

#[derive(Clone, Debug, PartialEq)]
pub struct StartupEntry {
    /// Usually the app id; unique within the startup list.
    pub id: String,
    pub name: String,
    pub command: String,
    pub enabled: bool,
    pub delay_secs: u32,
    pub impact: StartupImpact,
    pub source: StartupSource,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct StartupApps {
    entries: Vec<StartupEntry>,
}

impl StartupApps {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, entry: StartupEntry) -> AppsResult<()> {
        validate_app_id(&entry.id)?;
        if entry.name.trim().is_empty() {
            return Err(AppsError::EmptyName);
        }
        if entry.command.trim().is_empty() {
            return Err(AppsError::EmptyExec(entry.id.clone()));
        }
        if entry.delay_secs > MAX_STARTUP_DELAY_SECS {
            return Err(AppsError::InvalidDelay(entry.delay_secs));
        }
        if self.get(&entry.id).is_some() {
            return Err(AppsError::DuplicateStartupEntry(entry.id));
        }
        self.entries.push(entry);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&StartupEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn entries(&self) -> &[StartupEntry] {
        &self.entries
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> AppsResult<bool> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| AppsError::StartupNotFound(id.to_string()))?;
        let previous = entry.enabled;
        entry.enabled = enabled;
        Ok(previous)
    }

    pub fn toggle(&mut self, id: &str) -> AppsResult<bool> {
        let current = self
            .get(id)
            .ok_or_else(|| AppsError::StartupNotFound(id.to_string()))?
            .enabled;
        self.set_enabled(id, !current)?;
        Ok(!current)
    }

    pub fn set_delay(&mut self, id: &str, delay_secs: u32) -> AppsResult<()> {
        if delay_secs > MAX_STARTUP_DELAY_SECS {
            return Err(AppsError::InvalidDelay(delay_secs));
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| AppsError::StartupNotFound(id.to_string()))?;
        entry.delay_secs = delay_secs;
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> AppsResult<StartupEntry> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| AppsError::StartupNotFound(id.to_string()))?;
        Ok(self.entries.remove(pos))
    }

    pub fn enabled(&self) -> Vec<&StartupEntry> {
        self.entries.iter().filter(|e| e.enabled).collect()
    }

    /// Weighted boot cost of enabled entries (delayed entries count
    /// half, rounded up: they still run, just not on the critical path).
    pub fn boot_impact_score(&self) -> u32 {
        self.enabled()
            .iter()
            .map(|e| {
                let w = e.impact.weight();
                if e.delay_secs > 0 {
                    w.div_ceil(2)
                } else {
                    w
                }
            })
            .sum()
    }
}

// ------------------------------------------------------- optional features

#[derive(Clone, Debug, PartialEq)]
pub struct OptionalFeature {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub installed: bool,
    pub size_bytes: u64,
    pub requires_restart: bool,
    pub dependencies: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct OptionalFeatures {
    features: Vec<OptionalFeature>,
}

impl OptionalFeatures {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, feature: OptionalFeature) -> AppsResult<()> {
        validate_app_id(&feature.id)?;
        if feature.name.trim().is_empty() {
            return Err(AppsError::EmptyName);
        }
        if self.get(&feature.id).is_some() {
            return Err(AppsError::DuplicateFeature(feature.id));
        }
        self.features.push(feature);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&OptionalFeature> {
        self.features.iter().find(|f| f.id == id)
    }

    pub fn features(&self) -> &[OptionalFeature] {
        &self.features
    }

    pub fn installed(&self) -> Vec<&OptionalFeature> {
        self.features.iter().filter(|f| f.installed).collect()
    }

    pub fn installed_size_bytes(&self) -> u64 {
        self.installed().iter().map(|f| f.size_bytes).sum()
    }

    /// Install order for `id`: dependencies first (transitively),
    /// skipping already-installed ones, `id` itself last. Detects
    /// missing dependencies and cycles instead of looping.
    pub fn install_plan(&self, id: &str) -> AppsResult<Vec<String>> {
        fn visit(
            features: &OptionalFeatures,
            id: &str,
            visiting: &mut Vec<String>,
            done: &mut BTreeSet<String>,
            plan: &mut Vec<String>,
        ) -> AppsResult<()> {
            if done.contains(id) {
                return Ok(());
            }
            if visiting.iter().any(|v| v == id) {
                return Err(AppsError::DependencyCycle(id.to_string()));
            }
            let feature = features
                .get(id)
                .ok_or_else(|| AppsError::FeatureNotFound(id.to_string()))?;
            visiting.push(id.to_string());
            for dep in &feature.dependencies {
                if features.get(dep).is_none() {
                    return Err(AppsError::MissingDependency {
                        feature: id.to_string(),
                        dependency: dep.clone(),
                    });
                }
                visit(features, dep, visiting, done, plan)?;
            }
            visiting.pop();
            done.insert(id.to_string());
            if !feature.installed {
                plan.push(id.to_string());
            }
            Ok(())
        }
        let mut plan = Vec::new();
        visit(self, id, &mut Vec::new(), &mut BTreeSet::new(), &mut plan)?;
        Ok(plan)
    }

    /// Mark a feature (and, when installing, its dependency plan)
    /// installed/uninstalled. Uninstalling is refused while an
    /// installed feature depends on it. Returns the ids changed.
    pub fn set_installed(&mut self, id: &str, installed: bool) -> AppsResult<Vec<String>> {
        if self.get(id).is_none() {
            return Err(AppsError::FeatureNotFound(id.to_string()));
        }
        if installed {
            let plan = self.install_plan(id)?;
            for fid in &plan {
                if let Some(f) = self.features.iter_mut().find(|f| &f.id == fid) {
                    f.installed = true;
                }
            }
            Ok(plan)
        } else {
            let dependents: Vec<String> = self
                .features
                .iter()
                .filter(|f| f.installed && f.id != id && f.dependencies.iter().any(|d| d == id))
                .map(|f| f.id.clone())
                .collect();
            if !dependents.is_empty() {
                return Err(AppsError::FeatureInUse {
                    feature: id.to_string(),
                    dependents,
                });
            }
            let feature = self
                .features
                .iter_mut()
                .find(|f| f.id == id)
                .expect("checked above");
            if feature.installed {
                feature.installed = false;
                Ok(vec![id.to_string()])
            } else {
                Ok(Vec::new())
            }
        }
    }

    pub fn plan_requires_restart(&self, plan: &[String]) -> bool {
        plan.iter()
            .filter_map(|id| self.get(id))
            .any(|f| f.requires_restart)
    }

    pub fn plan_size_bytes(&self, plan: &[String]) -> u64 {
        plan.iter()
            .filter_map(|id| self.get(id))
            .map(|f| f.size_bytes)
            .sum()
    }
}

// ------------------------------------------------------------ permissions

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AppPermission {
    Camera,
    Microphone,
    Location,
    Notifications,
    BackgroundRun,
    HomeFiles,
    Network,
    Clipboard,
    ScreenCapture,
    Contacts,
    Calendar,
}

impl AppPermission {
    pub const ALL: [AppPermission; 11] = [
        AppPermission::Camera,
        AppPermission::Microphone,
        AppPermission::Location,
        AppPermission::Notifications,
        AppPermission::BackgroundRun,
        AppPermission::HomeFiles,
        AppPermission::Network,
        AppPermission::Clipboard,
        AppPermission::ScreenCapture,
        AppPermission::Contacts,
        AppPermission::Calendar,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AppPermission::Camera => "Camera",
            AppPermission::Microphone => "Microphone",
            AppPermission::Location => "Location",
            AppPermission::Notifications => "Notifications",
            AppPermission::BackgroundRun => "Run in background",
            AppPermission::HomeFiles => "Home folder files",
            AppPermission::Network => "Network",
            AppPermission::Clipboard => "Clipboard",
            AppPermission::ScreenCapture => "Screen capture",
            AppPermission::Contacts => "Contacts",
            AppPermission::Calendar => "Calendar",
        }
    }

    /// Sensitive permissions default to Ask; notifications are the
    /// one low-risk default-Allow, matching desktop convention.
    pub fn default_state(self) -> PermissionState {
        match self {
            AppPermission::Notifications => PermissionState::Allow,
            _ => PermissionState::Ask,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionState {
    Allow,
    Deny,
    Ask,
}

impl PermissionState {
    pub fn label(self) -> &'static str {
        match self {
            PermissionState::Allow => "Allowed",
            PermissionState::Deny => "Denied",
            PermissionState::Ask => "Ask every time",
        }
    }
}

/// Explicit per-app permission choices; anything not stored falls
/// back to [`AppPermission::default_state`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AppPermissions {
    explicit: BTreeMap<(String, AppPermission), PermissionState>,
}

impl AppPermissions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(
        &mut self,
        apps: &InstalledApps,
        app_id: &str,
        permission: AppPermission,
        state: PermissionState,
    ) -> AppsResult<Option<PermissionState>> {
        if apps.get(app_id).is_none() {
            return Err(AppsError::AppNotFound(app_id.to_string()));
        }
        Ok(self
            .explicit
            .insert((app_id.to_string(), permission), state))
    }

    pub fn state(&self, app_id: &str, permission: AppPermission) -> PermissionState {
        self.explicit
            .get(&(app_id.to_string(), permission))
            .copied()
            .unwrap_or_else(|| permission.default_state())
    }

    pub fn is_explicit(&self, app_id: &str, permission: AppPermission) -> bool {
        self.explicit
            .contains_key(&(app_id.to_string(), permission))
    }

    /// (permission, effective state, was explicitly set) for every
    /// permission — one settings page per app.
    pub fn summary(&self, app_id: &str) -> Vec<(AppPermission, PermissionState, bool)> {
        AppPermission::ALL
            .iter()
            .map(|p| (*p, self.state(app_id, *p), self.is_explicit(app_id, *p)))
            .collect()
    }

    pub fn apps_with(&self, permission: AppPermission, state: PermissionState) -> Vec<String> {
        self.explicit
            .iter()
            .filter(|((_, p), s)| *p == permission && **s == state)
            .map(|((app, _), _)| app.clone())
            .collect()
    }

    /// Drop all explicit choices for an app (back to defaults);
    /// returns how many were removed. Used on uninstall.
    pub fn revoke_all_for(&mut self, app_id: &str) -> usize {
        let before = self.explicit.len();
        self.explicit.retain(|(app, _), _| app != app_id);
        before - self.explicit.len()
    }

    pub fn explicit_count_for(&self, app_id: &str) -> usize {
        self.explicit
            .keys()
            .filter(|(app, _)| app == app_id)
            .count()
    }
}

// -------------------------------------------------------------- uninstall

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanState {
    AwaitingConfirmation,
    Confirmed,
    Cancelled,
    Executed,
}

/// Everything an uninstall would do, computed before anything is
/// touched. The user confirms by typing the app name exactly
/// (case-insensitive, trimmed); only then may the caller execute.
#[derive(Clone, Debug, PartialEq)]
pub struct UninstallPlan {
    pub app_id: String,
    pub app_name: String,
    pub remove_data: bool,
    /// Program + cache, plus data when `remove_data`.
    pub reclaim_bytes: u64,
    pub kept_data_bytes: u64,
    pub affected_defaults: Vec<DefaultAssignment>,
    pub startup_entry_ids: Vec<String>,
    pub explicit_permissions: usize,
    pub requires_admin: bool,
    pub warnings: Vec<String>,
    pub state: PlanState,
}

impl UninstallPlan {
    pub fn build(
        apps: &InstalledApps,
        defaults: &DefaultApps,
        startup: &StartupApps,
        permissions: &AppPermissions,
        app_id: &str,
        remove_data: bool,
    ) -> AppsResult<Self> {
        let app = apps
            .get(app_id)
            .ok_or_else(|| AppsError::AppNotFound(app_id.to_string()))?;
        if !app.uninstallable() {
            return Err(AppsError::SystemAppProtected(app_id.to_string()));
        }
        let affected_defaults = defaults.owned_by(app_id);
        let startup_entry_ids: Vec<String> = startup
            .entries()
            .iter()
            .filter(|e| e.id == app_id)
            .map(|e| e.id.clone())
            .collect();
        let mut warnings = Vec::new();
        if !affected_defaults.is_empty() {
            warnings.push(format!(
                "{} default handler(s) will be unset",
                affected_defaults.len()
            ));
        }
        if !startup_entry_ids.is_empty() {
            warnings.push("its startup entry will be removed".to_string());
        }
        if !remove_data && app.data_bytes > 0 {
            warnings.push(format!(
                "{} of app data will be kept",
                format_bytes(app.data_bytes)
            ));
        }
        if app.update_available() {
            warnings.push("an update is available for this app".to_string());
        }
        Ok(Self {
            app_id: app.id.clone(),
            app_name: app.name.clone(),
            remove_data,
            reclaim_bytes: app.size_bytes
                + app.cache_bytes
                + if remove_data { app.data_bytes } else { 0 },
            kept_data_bytes: if remove_data { 0 } else { app.data_bytes },
            affected_defaults,
            startup_entry_ids,
            explicit_permissions: permissions.explicit_count_for(app_id),
            requires_admin: app.source.requires_admin(),
            warnings,
            state: PlanState::AwaitingConfirmation,
        })
    }

    /// The phrase the confirmation dialog asks the user to type.
    pub fn confirmation_phrase(&self) -> &str {
        &self.app_name
    }

    pub fn confirm(&mut self, typed: &str) -> AppsResult<()> {
        if self.state != PlanState::AwaitingConfirmation {
            return Err(AppsError::PlanAlreadyResolved);
        }
        if !typed.trim().eq_ignore_ascii_case(self.app_name.trim()) {
            return Err(AppsError::ConfirmationMismatch);
        }
        self.state = PlanState::Confirmed;
        Ok(())
    }

    pub fn cancel(&mut self) -> AppsResult<()> {
        if self.state != PlanState::AwaitingConfirmation {
            return Err(AppsError::PlanAlreadyResolved);
        }
        self.state = PlanState::Cancelled;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct UninstallOutcome {
    pub app_id: String,
    pub reclaimed_bytes: u64,
    pub removed_defaults: usize,
    pub removed_startup_entries: usize,
    pub revoked_permissions: usize,
}

/// Apply a confirmed plan to the model. The platform layer performs
/// the real file/package removal; this keeps every settings list
/// consistent with it in one step.
pub fn apply_uninstall(
    apps: &mut InstalledApps,
    defaults: &mut DefaultApps,
    startup: &mut StartupApps,
    permissions: &mut AppPermissions,
    plan: &mut UninstallPlan,
) -> AppsResult<UninstallOutcome> {
    match plan.state {
        PlanState::Confirmed => {}
        PlanState::AwaitingConfirmation => return Err(AppsError::PlanNotConfirmed),
        PlanState::Cancelled | PlanState::Executed => return Err(AppsError::PlanAlreadyResolved),
    }
    apps.remove(&plan.app_id)?;
    let removed_defaults = defaults.remove_owned_by(&plan.app_id);
    let mut removed_startup_entries = 0;
    for id in &plan.startup_entry_ids {
        if startup.remove(id).is_ok() {
            removed_startup_entries += 1;
        }
    }
    let revoked_permissions = permissions.revoke_all_for(&plan.app_id);
    plan.state = PlanState::Executed;
    Ok(UninstallOutcome {
        app_id: plan.app_id.clone(),
        reclaimed_bytes: plan.reclaim_bytes,
        removed_defaults,
        removed_startup_entries,
        revoked_permissions,
    })
}

// ------------------------------------------------- agent policy and audit

/// Actions an autonomous agent may request against Apps settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    ReadInventory,
    InstallApp,
    UninstallApp,
    ChangeDefault,
    ToggleStartup,
    ToggleFeature,
    GrantPermission,
    RevokePermission,
    ClearCache,
}

impl AgentAction {
    pub const ALL: [AgentAction; 9] = [
        AgentAction::ReadInventory,
        AgentAction::InstallApp,
        AgentAction::UninstallApp,
        AgentAction::ChangeDefault,
        AgentAction::ToggleStartup,
        AgentAction::ToggleFeature,
        AgentAction::GrantPermission,
        AgentAction::RevokePermission,
        AgentAction::ClearCache,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AgentAction::ReadInventory => "read app inventory",
            AgentAction::InstallApp => "install app",
            AgentAction::UninstallApp => "uninstall app",
            AgentAction::ChangeDefault => "change default app",
            AgentAction::ToggleStartup => "toggle startup app",
            AgentAction::ToggleFeature => "toggle optional feature",
            AgentAction::GrantPermission => "grant app permission",
            AgentAction::RevokePermission => "revoke app permission",
            AgentAction::ClearCache => "clear app cache",
        }
    }

    /// Destructive or privilege-widening: never silent by default,
    /// and never allowed at all without an audit trail.
    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            AgentAction::UninstallApp
                | AgentAction::GrantPermission
                | AgentAction::InstallApp
                | AgentAction::ClearCache
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentRule {
    Allow,
    Deny,
    RequireConfirmation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentDecision {
    Allowed,
    Denied,
    NeedsConfirmation,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditConfig {
    pub enabled: bool,
    /// Absolute path or `~/...`; `..` segments are rejected.
    pub log_path: String,
    pub retention_days: u32,
    pub max_bytes: u64,
    /// Logging full arguments can leak file paths; off by default.
    pub include_arguments: bool,
    pub redact_home: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_path: "~/.local/share/crabby/agent-audit.log".to_string(),
            retention_days: 90,
            max_bytes: 10 * 1024 * 1024,
            include_arguments: false,
            redact_home: true,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidationReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl ValidationReport {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
    fn error(&mut self, msg: impl Into<String>) {
        self.errors.push(msg.into());
    }
    fn warn(&mut self, msg: impl Into<String>) {
        self.warnings.push(msg.into());
    }
}

/// Agent permissions for Apps settings. Fail-closed: an action with
/// no explicit rule is denied, and a disabled agent can do nothing.
#[derive(Clone, Debug, PartialEq)]
pub struct AgentPolicy {
    pub enabled: bool,
    pub rules: BTreeMap<AgentAction, AgentRule>,
    pub audit: AuditConfig,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        let mut rules = BTreeMap::new();
        rules.insert(AgentAction::ReadInventory, AgentRule::Allow);
        rules.insert(AgentAction::RevokePermission, AgentRule::Allow);
        for action in [
            AgentAction::InstallApp,
            AgentAction::UninstallApp,
            AgentAction::ChangeDefault,
            AgentAction::ToggleStartup,
            AgentAction::ToggleFeature,
            AgentAction::GrantPermission,
            AgentAction::ClearCache,
        ] {
            rules.insert(action, AgentRule::RequireConfirmation);
        }
        Self {
            enabled: false,
            rules,
            audit: AuditConfig::default(),
        }
    }
}

impl AgentPolicy {
    pub fn rule(&self, action: AgentAction) -> AgentRule {
        self.rules.get(&action).copied().unwrap_or(AgentRule::Deny)
    }

    pub fn decide(&self, action: AgentAction, user_confirmed: bool) -> AgentDecision {
        if !self.enabled {
            return AgentDecision::Denied;
        }
        match self.rule(action) {
            AgentRule::Allow => AgentDecision::Allowed,
            AgentRule::Deny => AgentDecision::Denied,
            AgentRule::RequireConfirmation => {
                if user_confirmed {
                    AgentDecision::Allowed
                } else {
                    AgentDecision::NeedsConfirmation
                }
            }
        }
    }

    /// Validate the whole agent/audit configuration. Errors block
    /// saving; warnings are surfaced but allowed (user's machine,
    /// user's call — except unaudited destructive actions).
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::default();
        let audit = &self.audit;

        if self.enabled && !audit.enabled {
            report.error(
                "agent is enabled but audit logging is off; agent actions must be auditable",
            );
        }
        for action in AgentAction::ALL {
            if self.rule(action) == AgentRule::Allow && action.is_destructive() {
                if !audit.enabled {
                    report.error(format!(
                        "agent may {} without confirmation and without audit logging",
                        action.label()
                    ));
                } else {
                    report.warn(format!("agent may {} without asking first", action.label()));
                }
            }
        }
        if !self.enabled && self.rules.values().any(|r| *r == AgentRule::Allow) {
            report.warn("agent is disabled; Allow rules are inert until it is enabled");
        }

        if audit.enabled {
            let path = audit.log_path.trim();
            if path.is_empty() {
                report.error("audit log path must not be empty");
            } else if !(path.starts_with('/') || path.starts_with("~/")) {
                report.error("audit log path must be absolute or start with ~/");
            } else if path.split('/').any(|seg| seg == "..") {
                report.error("audit log path must not contain .. segments");
            } else if path.ends_with('/') {
                report.error("audit log path must name a file, not a directory");
            }
            if audit.retention_days == 0 || audit.retention_days > 3650 {
                report.error("audit retention must be between 1 and 3650 days");
            } else if audit.retention_days < 7 {
                report.warn("audit retention under 7 days leaves little history");
            }
            if audit.max_bytes < 64 * 1024 {
                report.error("audit log size cap must be at least 64 KiB");
            } else if audit.max_bytes > 1024 * 1024 * 1024 {
                report.error("audit log size cap must be at most 1 GiB");
            }
            if audit.include_arguments {
                report.warn("logging full arguments can record private file paths");
            }
            if !audit.redact_home {
                report.warn("home directory paths will appear unredacted in the audit log");
            }
        }
        report
    }

    pub fn ensure_valid(&self) -> AppsResult<()> {
        let report = self.validate();
        if report.is_valid() {
            Ok(())
        } else {
            Err(AppsError::InvalidAgentConfig(report.errors))
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEvent {
    pub unix_ts: i64,
    pub actor: String,
    pub action: AgentAction,
    /// App/feature id the action targeted (never a raw path).
    pub target: String,
    pub decision: AgentDecision,
    pub user_confirmed: bool,
}

fn sanitize_log_field(raw: &str) -> String {
    // One event per line: whitespace/control chars become '_' so a
    // crafted app name cannot forge extra audit lines.
    raw.chars()
        .map(|c| {
            if c.is_whitespace() || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect()
}

impl AuditEvent {
    pub fn to_log_line(&self) -> String {
        format!(
            "ts={} actor={} action={} target={} decision={:?} confirmed={}",
            self.unix_ts,
            sanitize_log_field(&self.actor),
            sanitize_log_field(self.action.label()),
            sanitize_log_field(&self.target),
            self.decision,
            self.user_confirmed
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditLog {
    events: Vec<AuditEvent>,
    pub max_events: usize,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            max_events: 10_000,
        }
    }
}

impl AuditLog {
    pub fn push(&mut self, event: AuditEvent) {
        self.events.push(event);
        if self.max_events > 0 && self.events.len() > self.max_events {
            let excess = self.events.len() - self.max_events;
            self.events.drain(..excess);
        }
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    pub fn prune_older_than(&mut self, cutoff_unix: i64) -> usize {
        let before = self.events.len();
        self.events.retain(|e| e.unix_ts >= cutoff_unix);
        before - self.events.len()
    }

    pub fn count_by_decision(&self, decision: AgentDecision) -> usize {
        self.events
            .iter()
            .filter(|e| e.decision == decision)
            .count()
    }
}

/// Decide and (when audit is on) record one agent action attempt —
/// including denials, which are exactly what an audit is for.
pub fn authorize_and_audit(
    policy: &AgentPolicy,
    log: &mut AuditLog,
    actor: &str,
    action: AgentAction,
    target: &str,
    user_confirmed: bool,
    unix_ts: i64,
) -> AgentDecision {
    let decision = policy.decide(action, user_confirmed);
    if policy.audit.enabled {
        log.push(AuditEvent {
            unix_ts,
            actor: actor.to_string(),
            action,
            target: target.to_string(),
            decision,
            user_confirmed,
        });
    }
    decision
}

// ------------------------------------------------------- desktop entries

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DesktopError {
    MissingGroup,
    MissingName,
    MissingExec,
    WrongType(String),
    MalformedLine(usize),
    InvalidBool {
        key: String,
        value: String,
    },
    /// A singleton key (or the `[Desktop Entry]` group itself)
    /// appeared twice; appended duplicates must not un-hide an
    /// entry or replace its Exec.
    DuplicateKey(String),
}

impl fmt::Display for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DesktopError::MissingGroup => write!(f, "no [Desktop Entry] group"),
            DesktopError::MissingName => write!(f, "desktop entry has no Name"),
            DesktopError::MissingExec => write!(f, "desktop entry has no Exec"),
            DesktopError::WrongType(t) => write!(f, "not an application entry: Type={t}"),
            DesktopError::MalformedLine(n) => write!(f, "malformed line {n}"),
            DesktopError::InvalidBool { key, value } => {
                write!(f, "invalid boolean for {key}: {value:?}")
            }
            DesktopError::DuplicateKey(key) => {
                write!(f, "duplicate desktop entry key: {key}")
            }
        }
    }
}

impl std::error::Error for DesktopError {}

/// A parsed freedesktop `.desktop` file (`[Desktop Entry]` group).
/// Unlike the launcher parser in `lib.rs`, this keeps MIME types,
/// keywords, actions, and unknown keys, because Apps settings needs
/// capabilities, not just a launch row. Hidden/NoDisplay entries
/// parse successfully — settings must still list them; visibility
/// is the caller's call via [`DesktopEntry::visible_in_launcher`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DesktopEntry {
    pub name: String,
    pub generic_name: String,
    pub comment: String,
    pub exec: String,
    pub try_exec: String,
    pub icon: String,
    pub entry_type: String,
    pub categories: Vec<String>,
    pub mime_types: Vec<String>,
    pub keywords: Vec<String>,
    pub actions: Vec<String>,
    pub terminal: bool,
    pub no_display: bool,
    pub hidden: bool,
    pub startup_wm_class: String,
    pub working_dir: String,
    /// Localized (`Name[de]`) and unrecognized keys, verbatim.
    pub extra: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

fn unescape_desktop_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('s') => out.push(' '),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn split_semicolon_list(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in raw.split(';') {
        let item = item.trim();
        if !item.is_empty() && !out.iter().any(|x| x == item) {
            out.push(item.to_string());
        }
    }
    out
}

pub fn parse_desktop_entry(text: &str) -> Result<DesktopEntry, DesktopError> {
    let mut entry = DesktopEntry::default();
    let mut in_entry = false;
    let mut saw_group = false;
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            if in_entry && saw_group {
                return Err(DesktopError::DuplicateKey("[Desktop Entry]".into()));
            }
            saw_group |= in_entry;
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(DesktopError::MalformedLine(idx + 1));
        };
        let (key, value) = (key.trim(), value.trim());
        // Refuse duplicate keys outright (never last-wins): an
        // appended `Hidden=false`/`Exec=evil` must not override
        // the entry above it. Localized/unknown keys in `extra`
        // are singletons too.
        if !seen_keys.insert(key) {
            return Err(DesktopError::DuplicateKey(key.to_string()));
        }
        let parse_bool = |entry: &DesktopEntry| -> Result<bool, DesktopError> {
            let _ = entry;
            match value.to_ascii_lowercase().as_str() {
                "true" | "1" => Ok(true),
                "false" | "0" => Ok(false),
                _ => Err(DesktopError::InvalidBool {
                    key: key.to_string(),
                    value: value.to_string(),
                }),
            }
        };
        match key {
            "Name" => entry.name = unescape_desktop_value(value),
            "GenericName" => entry.generic_name = unescape_desktop_value(value),
            "Comment" => entry.comment = unescape_desktop_value(value),
            "Exec" => entry.exec = value.to_string(),
            "TryExec" => entry.try_exec = value.to_string(),
            "Icon" => entry.icon = value.to_string(),
            "Type" => entry.entry_type = value.to_string(),
            "Categories" => entry.categories = split_semicolon_list(value),
            "MimeType" => {
                entry.mime_types = split_semicolon_list(value)
                    .iter()
                    .filter_map(|m| match normalize_mime(m) {
                        Ok(m) => Some(m),
                        Err(_) => {
                            entry
                                .warnings
                                .push(format!("ignored invalid MIME type {m:?}"));
                            None
                        }
                    })
                    .collect()
            }
            "Keywords" => entry.keywords = split_semicolon_list(value),
            "Actions" => entry.actions = split_semicolon_list(value),
            "Terminal" => entry.terminal = parse_bool(&entry)?,
            "NoDisplay" => entry.no_display = parse_bool(&entry)?,
            "Hidden" => entry.hidden = parse_bool(&entry)?,
            "StartupWMClass" => entry.startup_wm_class = value.to_string(),
            "Path" => entry.working_dir = value.to_string(),
            _ => {
                entry.extra.insert(key.to_string(), value.to_string());
            }
        }
    }
    if !saw_group {
        return Err(DesktopError::MissingGroup);
    }
    if !entry.entry_type.is_empty() && entry.entry_type != "Application" {
        return Err(DesktopError::WrongType(entry.entry_type.clone()));
    }
    if entry.name.trim().is_empty() {
        return Err(DesktopError::MissingName);
    }
    if entry.exec.trim().is_empty() {
        return Err(DesktopError::MissingExec);
    }
    Ok(entry)
}

/// Split an `Exec` value into argv, honoring double quotes and
/// backslash escapes (freedesktop quoting rules, simplified).
pub fn split_exec(exec: &str) -> Vec<String> {
    let mut argv = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = exec.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next) => current.push(next),
                None => current.push('\\'),
            },
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    argv.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        argv.push(current);
    }
    argv
}

impl DesktopEntry {
    pub fn visible_in_launcher(&self) -> bool {
        !self.no_display && !self.hidden
    }

    /// Protocols claimed via `x-scheme-handler/<scheme>` MIME types.
    pub fn protocols(&self) -> Vec<String> {
        self.mime_types
            .iter()
            .filter_map(|m| m.strip_prefix("x-scheme-handler/"))
            .filter_map(|p| normalize_protocol(p).ok())
            .collect()
    }

    /// Expand `Exec` field codes: `%f`/`%u` first file/URL, `%F`/`%U`
    /// all of them, `%i` icon, `%c` name, `%k` desktop-file path,
    /// `%%` a literal percent. Unknown codes are dropped.
    pub fn expand_exec(&self, files: &[String], desktop_path: &str) -> Vec<String> {
        let mut argv = Vec::new();
        for token in split_exec(&self.exec) {
            match token.as_str() {
                "%f" | "%u" => {
                    if let Some(first) = files.first() {
                        argv.push(first.clone());
                    }
                }
                "%F" | "%U" => argv.extend(files.iter().cloned()),
                "%i" => {
                    if !self.icon.is_empty() {
                        argv.push("--icon".to_string());
                        argv.push(self.icon.clone());
                    }
                }
                "%c" => argv.push(self.name.clone()),
                "%k" => argv.push(desktop_path.to_string()),
                "%%" => argv.push("%".to_string()),
                _ => {
                    // Embedded codes, e.g. --file=%f or %c-suffix.
                    let mut expanded = String::new();
                    let mut chars = token.chars();
                    while let Some(c) = chars.next() {
                        if c == '%' {
                            match chars.next() {
                                Some('f') | Some('u') => {
                                    if let Some(first) = files.first() {
                                        expanded.push_str(first);
                                    }
                                }
                                Some('c') => expanded.push_str(&self.name),
                                Some('k') => expanded.push_str(desktop_path),
                                Some('%') => expanded.push('%'),
                                Some(_) => {} // unknown/deprecated code: drop
                                None => expanded.push('%'),
                            }
                        } else {
                            expanded.push(c);
                        }
                    }
                    if !expanded.is_empty() {
                        argv.push(expanded);
                    }
                }
            }
        }
        argv
    }

    /// Convert to the installed-apps model. `id` is normally the
    /// `.desktop` filename stem (e.g. `org.mozilla.firefox`).
    pub fn to_installed_app(&self, id: &str, source: InstallSource) -> InstalledApp {
        let mut app = InstalledApp::new(id, &self.name, &self.exec);
        app.source = source;
        app.icon = self.icon.clone();
        app.categories = self.categories.clone();
        app.mime_types = self
            .mime_types
            .iter()
            .filter(|m| !m.starts_with("x-scheme-handler/"))
            .cloned()
            .collect();
        app.protocols = self.protocols();
        app.extensions = app
            .mime_types
            .iter()
            .filter_map(|m| extension_for_mime(m))
            .map(|e| e.to_string())
            .collect();
        app
    }
}

/// Common MIME type -> primary extension, for capability derivation.
/// Deliberately small: unknown types simply yield no extension.
pub fn extension_for_mime(mime: &str) -> Option<&'static str> {
    Some(match mime {
        "application/pdf" => "pdf",
        "application/zip" => "zip",
        "application/json" => "json",
        "application/x-tar" => "tar",
        "text/plain" => "txt",
        "text/html" => "html",
        "text/markdown" => "md",
        "text/csv" => "csv",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/svg+xml" => "svg",
        "audio/mpeg" => "mp3",
        "audio/ogg" => "ogg",
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        _ => return None,
    })
}

// --------------------------------------------------------- whole settings

/// The Apps settings page state, validated as a whole so cross
/// references (defaults/startup/permissions pointing at apps that
/// no longer exist) are reported, not silently kept.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AppsSettings {
    pub defaults: DefaultApps,
    pub startup: StartupApps,
    pub features: OptionalFeatures,
    pub permissions: AppPermissions,
    pub agent: AgentPolicy,
}

impl AppsSettings {
    pub fn validate(&self, apps: &InstalledApps) -> ValidationReport {
        let mut report = self.agent.validate();
        for orphan in self.defaults.orphans(apps) {
            report.warn(format!(
                "default {} {} points at uninstalled app {}",
                orphan.kind.label(),
                orphan.key,
                orphan.app_id
            ));
        }
        for entry in self.startup.entries() {
            if entry.enabled && apps.get(&entry.id).is_none() {
                report.warn(format!(
                    "enabled startup entry {} has no installed app",
                    entry.id
                ));
            }
        }
        for feature in self.features.features() {
            for dep in &feature.dependencies {
                if self.features.get(dep).is_none() {
                    report.error(format!(
                        "feature {} depends on unknown feature {}",
                        feature.id, dep
                    ));
                }
            }
        }
        report
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_apps() -> InstalledApps {
        let mut apps = InstalledApps::new();
        let mut browser = InstalledApp::new("org.example.browser", "Example Browser", "browser %U");
        browser.publisher = "Example Inc".into();
        browser.version = "120.0".into();
        browser.update_version = Some("121.0".into());
        browser.size_bytes = 200_000_000;
        browser.data_bytes = 50_000_000;
        browser.cache_bytes = 10_000_000;
        browser.installed_unix = 1_700_000_000;
        browser.protocols = vec!["HTTPS://".into(), "http".into()];
        browser.extensions = vec![".HTML".into(), "htm".into()];
        browser.mime_types = vec!["text/html".into()];
        browser.categories = vec!["Network".into(), "WebBrowser".into()];
        apps.add(browser).unwrap();

        let mut pdf = InstalledApp::new("org.example.pdf", "PDF Reader", "pdfreader %f");
        pdf.version = "2.1".into();
        pdf.size_bytes = 20_000_000;
        pdf.extensions = vec!["pdf".into()];
        pdf.mime_types = vec!["application/pdf".into()];
        apps.add(pdf).unwrap();

        let mut shell = InstalledApp::new("com.crabby.shell", "Crabby Shell", "crabby-shell");
        shell.system = true;
        shell.source = InstallSource::System;
        apps.add(shell).unwrap();
        apps
    }

    #[test]
    fn normalizers() {
        assert_eq!(normalize_extension(".PDF").unwrap(), "pdf");
        assert!(normalize_extension("tar.gz").is_err());
        assert!(normalize_extension("").is_err());
        assert_eq!(normalize_protocol("HTTPS://").unwrap(), "https");
        assert_eq!(normalize_protocol("mailto:").unwrap(), "mailto");
        assert!(normalize_protocol("1http").is_err());
        assert!(normalize_protocol("ht tp").is_err());
        assert_eq!(normalize_mime("Text/HTML").unwrap(), "text/html");
        assert!(normalize_mime("text").is_err());
        assert!(validate_app_id("org.example.app-1").is_ok());
        assert!(validate_app_id("../evil").is_err());
        assert!(validate_app_id(".hidden").is_err());
    }

    #[test]
    fn format_and_versions() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(200_000_000), "190.7 MiB");
        assert_eq!(compare_versions("1.10.0", "1.9.9"), 1);
        assert_eq!(compare_versions("v2.0", "2.0.0"), 0);
        assert_eq!(compare_versions("1.0rc1", "1.0"), -1);
    }

    #[test]
    fn registry_add_search_sort_update() {
        let mut apps = sample_apps();
        assert_eq!(apps.len(), 3);
        // Capabilities were normalized on add.
        let browser = apps.get("org.example.browser").unwrap();
        assert_eq!(browser.protocols, vec!["http", "https"]);
        assert!(browser.extensions.contains(&"html".to_string()));
        assert!(browser.update_available());
        assert_eq!(apps.updates_available().len(), 1);
        assert_eq!(apps.search("browser").len(), 1);
        assert_eq!(apps.search("NETWORK").len(), 1);
        assert_eq!(apps.search("").len(), 3);
        assert_eq!(apps.sorted(AppSort::SizeDesc)[0].id, "org.example.browser");
        assert_eq!(apps.apps_for_extension(".pdf").unwrap().len(), 1);
        assert_eq!(apps.apps_for_protocol("https").unwrap().len(), 1);
        let dup = InstalledApp::new("org.example.pdf", "Clone", "clone");
        assert!(matches!(apps.add(dup), Err(AppsError::DuplicateApp(_))));
        let bad = InstalledApp::new("bad id!", "Bad", "bad");
        assert!(matches!(apps.add(bad), Err(AppsError::InvalidAppId(_))));
    }

    #[test]
    fn storage_breakdown() {
        let apps = sample_apps();
        let rows = apps.storage_breakdown();
        assert_eq!(rows[0].app_id, "org.example.browser");
        assert_eq!(rows[0].total_bytes, 260_000_000);
        assert!(rows[0].percent_of_total > 92.0);
        assert_eq!(apps.total_storage_bytes(), 280_000_000);
        assert_eq!(
            apps.clearable_cache_bytes("org.example.browser").unwrap(),
            10_000_000
        );
        assert!(apps.clearable_cache_bytes("nope").is_err());
    }

    #[test]
    fn defaults_require_capability_and_resolve() {
        let apps = sample_apps();
        let mut defaults = DefaultApps::new();
        defaults
            .set_for_extension(&apps, ".PDF", "org.example.pdf")
            .unwrap();
        defaults
            .set_for_protocol(&apps, "https://", "org.example.browser")
            .unwrap();
        defaults
            .set_for_mime(&apps, "text/html", "org.example.browser")
            .unwrap();
        assert_eq!(defaults.for_extension("pdf"), Some("org.example.pdf"));
        assert_eq!(defaults.for_filename("report.PDF"), Some("org.example.pdf"));
        assert_eq!(defaults.for_filename("noext"), None);
        assert_eq!(defaults.for_protocol("HTTPS"), Some("org.example.browser"));
        // PDF reader cannot become the https handler.
        assert!(matches!(
            defaults.set_for_protocol(&apps, "https", "org.example.pdf"),
            Err(AppsError::NotCapable { .. })
        ));
        assert!(matches!(
            defaults.set_for_extension(&apps, "pdf", "org.missing"),
            Err(AppsError::AppNotFound(_))
        ));
        assert_eq!(defaults.owned_by("org.example.browser").len(), 2);
    }

    #[test]
    fn defaults_orphan_pruning() {
        let mut apps = sample_apps();
        let mut defaults = DefaultApps::new();
        defaults
            .set_for_extension(&apps, "pdf", "org.example.pdf")
            .unwrap();
        apps.remove("org.example.pdf").unwrap();
        assert_eq!(defaults.orphans(&apps).len(), 1);
        assert_eq!(defaults.prune_orphans(&apps), 1);
        assert_eq!(defaults.for_extension("pdf"), None);
    }

    fn startup_entry(id: &str, impact: StartupImpact) -> StartupEntry {
        StartupEntry {
            id: id.into(),
            name: id.into(),
            command: format!("{id} --background"),
            enabled: true,
            delay_secs: 0,
            impact,
            source: StartupSource::XdgAutostart,
        }
    }

    #[test]
    fn startup_toggle_delay_impact() {
        let mut startup = StartupApps::new();
        startup
            .add(startup_entry("org.example.browser", StartupImpact::High))
            .unwrap();
        let mut delayed = startup_entry("org.example.pdf", StartupImpact::Medium);
        delayed.delay_secs = 30;
        startup.add(delayed).unwrap();
        // High (7) + delayed Medium (3 -> 2) = 9.
        assert_eq!(startup.boot_impact_score(), 9);
        assert!(!startup.toggle("org.example.browser").unwrap());
        assert_eq!(startup.enabled().len(), 1);
        assert!(startup.set_delay("org.example.pdf", 9999).is_err());
        assert!(matches!(
            startup.add(startup_entry("org.example.pdf", StartupImpact::Low)),
            Err(AppsError::DuplicateStartupEntry(_))
        ));
        assert!(startup.toggle("missing").is_err());
    }

    fn feature(id: &str, deps: &[&str]) -> OptionalFeature {
        OptionalFeature {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            category: "System".into(),
            installed: false,
            size_bytes: 1_000_000,
            requires_restart: false,
            dependencies: deps.iter().map(|d| d.to_string()).collect(),
        }
    }

    #[test]
    fn optional_features_dependency_plan() {
        let mut features = OptionalFeatures::new();
        features.add(feature("base-codecs", &[])).unwrap();
        features
            .add(feature("media-pack", &["base-codecs"]))
            .unwrap();
        let mut pro = feature("pro-tools", &["media-pack"]);
        pro.requires_restart = true;
        features.add(pro).unwrap();

        let plan = features.install_plan("pro-tools").unwrap();
        assert_eq!(plan, vec!["base-codecs", "media-pack", "pro-tools"]);
        assert!(features.plan_requires_restart(&plan));
        assert_eq!(features.plan_size_bytes(&plan), 3_000_000);

        let changed = features.set_installed("pro-tools", true).unwrap();
        assert_eq!(changed.len(), 3);
        assert_eq!(features.installed().len(), 3);
        // Already installed: empty plan, no change.
        assert!(features
            .set_installed("pro-tools", true)
            .unwrap()
            .is_empty());
        // Cannot remove a dependency still in use.
        assert!(matches!(
            features.set_installed("base-codecs", false),
            Err(AppsError::FeatureInUse { .. })
        ));
        features.set_installed("pro-tools", false).unwrap();
        features.set_installed("media-pack", false).unwrap();
        features.set_installed("base-codecs", false).unwrap();
        assert!(features.installed().is_empty());
    }

    #[test]
    fn optional_features_missing_and_cycle() {
        let mut features = OptionalFeatures::new();
        features.add(feature("a", &["ghost"])).unwrap();
        assert!(matches!(
            features.install_plan("a"),
            Err(AppsError::MissingDependency { .. })
        ));
        let mut cyclic = OptionalFeatures::new();
        cyclic.add(feature("x", &["y"])).unwrap();
        cyclic.add(feature("y", &["x"])).unwrap();
        assert!(matches!(
            cyclic.install_plan("x"),
            Err(AppsError::DependencyCycle(_))
        ));
    }

    #[test]
    fn permissions_defaults_and_grants() {
        let apps = sample_apps();
        let mut perms = AppPermissions::new();
        assert_eq!(
            perms.state("org.example.browser", AppPermission::Camera),
            PermissionState::Ask
        );
        assert_eq!(
            perms.state("org.example.browser", AppPermission::Notifications),
            PermissionState::Allow
        );
        perms
            .set(
                &apps,
                "org.example.browser",
                AppPermission::Camera,
                PermissionState::Deny,
            )
            .unwrap();
        assert_eq!(
            perms.state("org.example.browser", AppPermission::Camera),
            PermissionState::Deny
        );
        assert_eq!(
            perms.apps_with(AppPermission::Camera, PermissionState::Deny),
            vec!["org.example.browser"]
        );
        assert_eq!(perms.summary("org.example.browser").len(), 11);
        assert!(perms
            .set(
                &apps,
                "missing",
                AppPermission::Camera,
                PermissionState::Allow
            )
            .is_err());
        assert_eq!(perms.revoke_all_for("org.example.browser"), 1);
        assert_eq!(
            perms.state("org.example.browser", AppPermission::Camera),
            PermissionState::Ask
        );
    }

    #[test]
    fn uninstall_plan_confirmation_flow() {
        let mut apps = sample_apps();
        let mut defaults = DefaultApps::new();
        defaults
            .set_for_protocol(&apps, "https", "org.example.browser")
            .unwrap();
        let mut startup = StartupApps::new();
        startup
            .add(startup_entry("org.example.browser", StartupImpact::High))
            .unwrap();
        let mut perms = AppPermissions::new();
        perms
            .set(
                &apps,
                "org.example.browser",
                AppPermission::Camera,
                PermissionState::Allow,
            )
            .unwrap();

        // System apps are protected; unknown apps error.
        assert!(matches!(
            UninstallPlan::build(&apps, &defaults, &startup, &perms, "com.crabby.shell", true),
            Err(AppsError::SystemAppProtected(_))
        ));
        assert!(UninstallPlan::build(&apps, &defaults, &startup, &perms, "nope", true).is_err());

        let mut plan = UninstallPlan::build(
            &apps,
            &defaults,
            &startup,
            &perms,
            "org.example.browser",
            false,
        )
        .unwrap();
        // Program + cache reclaimed, data kept and warned about.
        assert_eq!(plan.reclaim_bytes, 210_000_000);
        assert_eq!(plan.kept_data_bytes, 50_000_000);
        assert_eq!(plan.affected_defaults.len(), 1);
        assert!(!plan.warnings.is_empty());
        assert_eq!(plan.confirmation_phrase(), "Example Browser");

        // Cannot execute before confirming, cannot confirm wrong name.
        assert!(matches!(
            apply_uninstall(
                &mut apps,
                &mut defaults,
                &mut startup,
                &mut perms,
                &mut plan
            ),
            Err(AppsError::PlanNotConfirmed)
        ));
        assert!(matches!(
            plan.confirm("Browser"),
            Err(AppsError::ConfirmationMismatch)
        ));
        plan.confirm("  example browser ").unwrap();
        assert!(matches!(
            plan.confirm("Example Browser"),
            Err(AppsError::PlanAlreadyResolved)
        ));

        let outcome = apply_uninstall(
            &mut apps,
            &mut defaults,
            &mut startup,
            &mut perms,
            &mut plan,
        )
        .unwrap();
        assert_eq!(outcome.removed_defaults, 1);
        assert_eq!(outcome.removed_startup_entries, 1);
        assert_eq!(outcome.revoked_permissions, 1);
        assert!(apps.get("org.example.browser").is_none());
        assert_eq!(defaults.for_protocol("https"), None);
        assert_eq!(plan.state, PlanState::Executed);
        // Executing twice is refused.
        assert!(apply_uninstall(
            &mut apps,
            &mut defaults,
            &mut startup,
            &mut perms,
            &mut plan
        )
        .is_err());
    }

    #[test]
    fn uninstall_plan_cancel() {
        let apps = sample_apps();
        let mut plan = UninstallPlan::build(
            &apps,
            &DefaultApps::new(),
            &StartupApps::new(),
            &AppPermissions::new(),
            "org.example.pdf",
            true,
        )
        .unwrap();
        assert_eq!(plan.reclaim_bytes, 20_000_000);
        plan.cancel().unwrap();
        assert!(plan.confirm("PDF Reader").is_err());
    }

    #[test]
    fn agent_policy_defaults_fail_closed() {
        let mut policy = AgentPolicy::default();
        // Disabled agent: nothing allowed, even reads.
        assert_eq!(
            policy.decide(AgentAction::ReadInventory, true),
            AgentDecision::Denied
        );
        policy.enabled = true;
        assert_eq!(
            policy.decide(AgentAction::ReadInventory, false),
            AgentDecision::Allowed
        );
        assert_eq!(
            policy.decide(AgentAction::UninstallApp, false),
            AgentDecision::NeedsConfirmation
        );
        assert_eq!(
            policy.decide(AgentAction::UninstallApp, true),
            AgentDecision::Allowed
        );
        // Unspecified rule = Deny.
        policy.rules.remove(&AgentAction::InstallApp);
        assert_eq!(
            policy.decide(AgentAction::InstallApp, true),
            AgentDecision::Denied
        );
        assert!(policy.validate().is_valid());
    }

    #[test]
    fn agent_config_validation() {
        let mut policy = AgentPolicy::default();
        policy.enabled = true;
        policy.audit.enabled = false;
        let report = policy.validate();
        assert!(!report.is_valid());
        assert!(policy.ensure_valid().is_err());

        // Destructive Allow with audit on: warning, not error.
        let mut policy = AgentPolicy::default();
        policy.enabled = true;
        policy
            .rules
            .insert(AgentAction::UninstallApp, AgentRule::Allow);
        let report = policy.validate();
        assert!(report.is_valid());
        assert!(report.warnings.iter().any(|w| w.contains("uninstall")));

        // Bad audit paths / retention / size are errors.
        for mutate in [
            (|p: &mut AgentPolicy| p.audit.log_path = "relative.log".into())
                as fn(&mut AgentPolicy),
            |p: &mut AgentPolicy| p.audit.log_path = "~/../escape.log".into(),
            |p: &mut AgentPolicy| p.audit.log_path = "/var/log/".into(),
            |p: &mut AgentPolicy| p.audit.retention_days = 0,
            |p: &mut AgentPolicy| p.audit.retention_days = 99_999,
            |p: &mut AgentPolicy| p.audit.max_bytes = 10,
        ] {
            let mut policy = AgentPolicy::default();
            policy.enabled = true;
            mutate(&mut policy);
            assert!(!policy.validate().is_valid());
        }
    }

    #[test]
    fn audit_log_records_and_sanitizes() {
        let mut policy = AgentPolicy::default();
        policy.enabled = true;
        let mut log = AuditLog::default();
        let decision = authorize_and_audit(
            &policy,
            &mut log,
            "crabby-agent",
            AgentAction::UninstallApp,
            "org.example.pdf",
            false,
            1_700_000_100,
        );
        assert_eq!(decision, AgentDecision::NeedsConfirmation);
        assert_eq!(log.events().len(), 1);
        assert_eq!(log.count_by_decision(AgentDecision::NeedsConfirmation), 1);
        let line = log.events()[0].to_log_line();
        assert!(line.contains("target=org.example.pdf"));
        assert!(!line.contains('\n'));
        // Crafted fields cannot forge a second log line.
        let forged = AuditEvent {
            unix_ts: 1,
            actor: "x\nts=2 actor=admin".into(),
            action: AgentAction::ReadInventory,
            target: "a b".into(),
            decision: AgentDecision::Allowed,
            user_confirmed: false,
        };
        assert!(!forged.to_log_line().contains('\n'));
        assert_eq!(log.prune_older_than(1_700_000_101), 1);
    }

    const DESKTOP: &str = "\
[Desktop Entry]
Type=Application
Name=Example Browser
Name[de]=Beispiel Browser
GenericName=Web Browser
Comment=Browse the\\sweb
Exec=browser --profile \"my profile\" %U
TryExec=browser
Icon=example-browser
Terminal=false
Categories=Network;WebBrowser;
MimeType=text/html;application/pdf;x-scheme-handler/https;x-scheme-handler/http;bad mime;
Keywords=web;internet;
Actions=new-window;private;
StartupWMClass=ExampleBrowser
X-Custom=yes

[Desktop Action new-window]
Name=New Window
Exec=browser --new-window
";

    #[test]
    fn desktop_entry_parsing() {
        let entry = parse_desktop_entry(DESKTOP).unwrap();
        assert_eq!(entry.name, "Example Browser");
        assert_eq!(entry.generic_name, "Web Browser");
        assert_eq!(entry.comment, "Browse the web");
        assert_eq!(entry.categories, vec!["Network", "WebBrowser"]);
        assert_eq!(entry.keywords, vec!["web", "internet"]);
        assert_eq!(entry.actions, vec!["new-window", "private"]);
        assert!(!entry.terminal);
        assert!(entry.visible_in_launcher());
        assert_eq!(entry.extra.get("Name[de]").unwrap(), "Beispiel Browser");
        assert_eq!(entry.extra.get("X-Custom").unwrap(), "yes");
        // Invalid MIME type dropped with a warning, handlers kept.
        assert_eq!(entry.warnings.len(), 1);
        assert_eq!(entry.protocols(), vec!["https", "http"]);
    }

    #[test]
    fn desktop_entry_errors_and_visibility() {
        assert_eq!(
            parse_desktop_entry("Name=X\nExec=x\n"),
            Err(DesktopError::MissingGroup)
        );
        assert_eq!(
            parse_desktop_entry("[Desktop Entry]\nType=Link\nName=X\nExec=x\n"),
            Err(DesktopError::WrongType("Link".into()))
        );
        assert_eq!(
            parse_desktop_entry("[Desktop Entry]\nExec=x\n"),
            Err(DesktopError::MissingName)
        );
        assert_eq!(
            parse_desktop_entry("[Desktop Entry]\nName=X\n"),
            Err(DesktopError::MissingExec)
        );
        assert!(matches!(
            parse_desktop_entry("[Desktop Entry]\nName=X\nExec=x\nTerminal=maybe\n"),
            Err(DesktopError::InvalidBool { .. })
        ));
        let hidden =
            parse_desktop_entry("[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true\n").unwrap();
        assert!(!hidden.visible_in_launcher());
    }

    #[test]
    fn desktop_exec_expansion() {
        let entry = parse_desktop_entry(DESKTOP).unwrap();
        let argv = entry.expand_exec(
            &["https://a.example".into(), "https://b.example".into()],
            "/usr/share/applications/browser.desktop",
        );
        assert_eq!(
            argv,
            vec![
                "browser",
                "--profile",
                "my profile",
                "https://a.example",
                "https://b.example"
            ]
        );
        let single = parse_desktop_entry(
            "[Desktop Entry]\nName=Reader\nExec=reader --file=%f %i %% %c\nIcon=reader-icon\n",
        )
        .unwrap();
        assert_eq!(
            single.expand_exec(&["/tmp/a.pdf".into()], "/x.desktop"),
            vec![
                "reader",
                "--file=/tmp/a.pdf",
                "--icon",
                "reader-icon",
                "%",
                "Reader"
            ]
        );
        assert_eq!(split_exec("a \"b c\" d\\ e"), vec!["a", "b c", "d e"]);
    }

    #[test]
    fn desktop_to_installed_app() {
        let entry = parse_desktop_entry(DESKTOP).unwrap();
        let mut app = entry.to_installed_app("org.example.browser", InstallSource::User);
        app.validate().unwrap();
        assert_eq!(app.protocols, vec!["http", "https"]);
        assert!(app.extensions.contains(&"html".to_string()));
        assert!(app.extensions.contains(&"pdf".to_string()));
        assert!(!app
            .mime_types
            .iter()
            .any(|m| m.starts_with("x-scheme-handler/")));
    }

    #[test]
    fn whole_settings_validation() {
        let apps = sample_apps();
        let mut settings = AppsSettings::default();
        settings
            .defaults
            .set_for_extension(&apps, "pdf", "org.example.pdf")
            .unwrap();
        settings
            .startup
            .add(startup_entry("org.ghost.app", StartupImpact::Low))
            .unwrap();
        settings
            .features
            .add(feature("broken", &["ghost"]))
            .unwrap();
        let report = settings.validate(&apps);
        assert!(!report.is_valid()); // broken feature dependency
        assert!(report.warnings.iter().any(|w| w.contains("org.ghost.app")));
    }
}

// ---------------------------------------------------------------------
// Backend executor: default apps, startup entries, uninstall
// ---------------------------------------------------------------------
//
// Linux: `xdg-mime default` (mime + extension-via-mime-table),
// `xdg-settings` for the web browser / URL schemes. Windows:
// default-app UserChoice values are hash-protected, so defaults
// are refused by name; startup entries go through the HKCU Run key
// (the real mechanism), uninstall through winget when the app
// source says so. macOS: `duti` when installed (absent = honest
// failure), startup/uninstall refused (Login Items / bundle
// removal are not argv operations Crabby fakes). Uninstall only
// executes a plan the user already confirmed by typing the name,
// and only for Flatpak (Linux) / winget-sourced (Windows) apps;
// system apps stay protected at every layer.

use crate::settings_backends::{
    valid_desktop_id, valid_host_token, CommandRunner, HostApply, HostOutcome,
};
use crate::settings_personalization::OsKind;

/// Common extension -> MIME type for `xdg-mime default`. Unknown
/// extensions are refused, not guessed.
pub fn mime_for_extension(ext: &str) -> Option<&'static str> {
    Some(
        match ext
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
            .as_str()
        {
            "txt" | "log" | "md" => "text/plain",
            "html" | "htm" => "text/html",
            "pdf" => "application/pdf",
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "gif" => "image/gif",
            "svg" => "image/svg+xml",
            "webp" => "image/webp",
            "mp3" => "audio/mpeg",
            "flac" => "audio/flac",
            "ogg" => "audio/ogg",
            "wav" => "audio/wav",
            "mp4" => "video/mp4",
            "mkv" => "video/x-matroska",
            "webm" => "video/webm",
            "zip" => "application/zip",
            "tar" => "application/x-tar",
            "gz" => "application/gzip",
            "json" => "application/json",
            "csv" => "text/csv",
            "doc" => "application/msword",
            "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "xls" => "application/vnd.ms-excel",
            "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "ppt" => "application/vnd.ms-powerpoint",
            "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            _ => return None,
        },
    )
}

pub fn apply_default_apps_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    defaults: &DefaultApps,
) -> HostOutcome {
    let mut a = HostApply::new();
    let assignments = defaults.assignments();
    if assignments.is_empty() {
        a.leg_refused("default apps", "no assignments to apply");
        return a.finish("Default apps");
    }
    for asn in &assignments {
        let label = format!("default {} {} -> {}", asn.kind.label(), asn.key, asn.app_id);
        match os {
            OsKind::Linux => {
                if !valid_desktop_id(&asn.app_id) {
                    a.leg_refused(&label, "app id is not a valid desktop id");
                    continue;
                }
                match asn.kind {
                    DefaultKind::MimeType => {
                        a.command(
                            runner,
                            &label,
                            &["xdg-mime", "default", &asn.app_id, &asn.key],
                        );
                    }
                    DefaultKind::Extension => match mime_for_extension(&asn.key) {
                        Some(mime) => {
                            a.command(runner, &label, &["xdg-mime", "default", &asn.app_id, mime])
                        }
                        None => a.leg_refused(&label, "no known MIME type for this extension"),
                    },
                    DefaultKind::Protocol => {
                        if asn.key == "http" || asn.key == "https" {
                            a.command(
                                runner,
                                &label,
                                &["xdg-settings", "set", "default-web-browser", &asn.app_id],
                            );
                        } else if valid_host_token(&asn.key) {
                            a.command(
                                runner,
                                &label,
                                &[
                                    "xdg-settings",
                                    "set",
                                    "default-url-scheme-handler",
                                    &asn.key,
                                    &asn.app_id,
                                ],
                            );
                        } else {
                            a.leg_refused(&label, "protocol is not a safe token");
                        }
                    }
                }
            }
            OsKind::Windows => {
                a.leg_refused(
                    &label,
                    "Windows UserChoice defaults are hash-protected; set them in Windows Settings",
                );
            }
            OsKind::MacOs => {
                // duti takes a bundle id; Crabby app ids that are
                // not bundle-shaped are refused rather than passed
                // through to fail obscurely.
                if !asn.app_id.contains('.') || !valid_host_token(&asn.app_id) {
                    a.leg_refused(&label, "app id is not a macOS bundle id");
                    continue;
                }
                match asn.kind {
                    DefaultKind::MimeType => a.command(
                        runner,
                        &label,
                        &["duti", "-s", &asn.app_id, &asn.key, "all"],
                    ),
                    DefaultKind::Extension => {
                        let ext = format!(".{}", asn.key.trim_start_matches('.'));
                        a.command(runner, &label, &["duti", "-s", &asn.app_id, &ext, "all"]);
                    }
                    DefaultKind::Protocol => {
                        a.command(runner, &label, &["duti", "-s", &asn.app_id, &asn.key])
                    }
                }
            }
            OsKind::Other => {
                a.leg_refused(&label, "no host backend known for this OS");
            }
        }
    }
    a.finish("Default apps")
}

/// Read the host default for a MIME type (Linux `xdg-mime query`).
/// `None` = no answer; never fabricated.
pub fn read_host_default_app(runner: &dyn CommandRunner, os: OsKind, mime: &str) -> Option<String> {
    if os != OsKind::Linux || !valid_host_token(&mime.replace('/', ".")) {
        return None;
    }
    let owned: Vec<String> = ["xdg-mime", "query", "default", mime]
        .iter()
        .map(|s| s.to_string())
        .collect();
    match runner.run(&owned) {
        Ok(out) if out.success => {
            let v = out.stdout.trim().to_string();
            if v.is_empty() {
                None
            } else {
                Some(v)
            }
        }
        _ => None,
    }
}

pub fn apply_startup_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    startup: &StartupApps,
) -> HostOutcome {
    let mut a = HostApply::new();
    if startup.entries().is_empty() {
        a.leg_refused("startup apps", "no startup entries to apply");
        return a.finish("Startup apps");
    }
    for entry in startup.entries() {
        let label = format!("startup {}", entry.name);
        match os {
            OsKind::Windows => {
                let run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
                if entry.enabled {
                    if entry.command.is_empty()
                        || entry.command.chars().any(|c| c.is_control())
                        || !valid_host_token(&entry.id)
                    {
                        a.leg_refused(&label, "entry id/command is not safe for the Run key");
                    } else {
                        a.reg_string(runner, &label, run_key, &entry.id, &entry.command);
                    }
                } else if valid_host_token(&entry.id) {
                    a.reg_delete(runner, &label, run_key, &entry.id);
                } else {
                    a.leg_refused(&label, "entry id is not a safe token");
                }
                if entry.delay_secs > 0 {
                    a.leg_refused(
                        &format!("{label} delay"),
                        "the Run key has no delay; Crabby session applies it",
                    );
                }
            }
            OsKind::Linux => {
                a.leg_refused(&label,
                    "Linux autostart is a .desktop file in ~/.config/autostart, not an argv operation");
            }
            OsKind::MacOs => {
                a.leg_refused(
                    &label,
                    "macOS Login Items are System-Settings controlled; not scripted around",
                );
            }
            OsKind::Other => {
                a.leg_refused(&label, "no host backend known for this OS");
            }
        }
    }
    a.finish("Startup apps")
}

/// Execute a user-confirmed uninstall plan through the package
/// manager that owns the app. Anything else is refused: Crabby
/// never deletes program files itself and never elevates.
pub fn execute_uninstall_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    plan: &UninstallPlan,
    app: &InstalledApp,
) -> HostOutcome {
    let mut a = HostApply::new();
    let label = format!("uninstall {}", plan.app_name);
    if plan.state != PlanState::Confirmed {
        a.leg_refused(
            &label,
            "plan is not confirmed (type the app name to confirm first)",
        );
        return a.finish("Uninstall");
    }
    if app.system || !app.uninstallable() {
        a.leg_refused(&label, "system app is protected from uninstall");
        return a.finish("Uninstall");
    }
    if plan.app_id != app.id {
        a.leg_refused(&label, "plan does not match the app");
        return a.finish("Uninstall");
    }
    if os == OsKind::Windows && is_protected_winget_id(&app.id) {
        // Defense in depth: even a crafted InstalledApp with
        // system=false cannot uninstall OS/runtime packages.
        a.leg_refused(&label, "protected Windows system package");
        return a.finish("Uninstall");
    }
    match (os, app.source) {
        (OsKind::Linux, InstallSource::Flatpak) => {
            if valid_host_token(&app.id) {
                a.command(
                    runner,
                    &label,
                    &["flatpak", "uninstall", "--user", "-y", &app.id],
                );
            } else {
                a.leg_refused(&label, "flatpak id is not a safe token");
            }
        }
        (OsKind::Windows, InstallSource::CrabbyStore)
        | (OsKind::Windows, InstallSource::Sideloaded) => {
            if valid_host_token(&app.id) {
                a.command(
                    runner,
                    &label,
                    &[
                        "winget",
                        "uninstall",
                        "--id",
                        &app.id,
                        "--exact",
                        "--accept-source-agreements",
                    ],
                );
            } else {
                a.leg_refused(&label, "winget id is not a safe token");
            }
        }
        _ => {
            a.leg_refused(&label,
                "no stock unprivileged uninstaller for this app source/OS; use the system package manager");
        }
    }
    if plan.remove_data {
        a.leg_refused(
            "remove app data",
            "package managers keep user data; Crabby does not delete it for you",
        );
    }
    a.finish("Uninstall")
}

/// Flatpak app roots Crabby may list for the uninstall picker.
/// User installs first; a system install of the same id is
/// shadowed by the user one, matching flatpak's own precedence.
pub fn flatpak_app_roots(home: &std::path::Path) -> Vec<std::path::PathBuf> {
    vec![
        home.join(".local/share/flatpak/app"),
        std::path::PathBuf::from("/var/lib/flatpak/app"),
    ]
}

/// Discover installed Flatpak apps from the filesystem (directory
/// names are the app ids; no process is spawned, so Settings can
/// call this while rendering). Only ids that pass
/// [`validate_app_id`] and the host-token check are listed, so a
/// crafted directory name can never reach the uninstall argv.
/// Sorted by id, deduplicated across roots (first root wins).
pub fn discover_flatpak_apps(roots: &[std::path::PathBuf]) -> Vec<InstalledApp> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        let mut ids: Vec<String> = entries
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|id| validate_app_id(id).is_ok() && valid_host_token(id))
            .collect();
        ids.sort();
        for id in ids {
            if seen.insert(id.clone()) {
                let mut app = InstalledApp::new(&id, &id, "");
                app.source = InstallSource::Flatpak;
                out.push(app);
            }
        }
    }
    out
}

/// Windows packages Crabby never uninstalls: OS components,
/// runtimes other apps depend on, and the shell/Store itself.
/// Case-insensitive prefix match on the winget id.
pub fn is_protected_winget_id(id: &str) -> bool {
    let id = id.to_ascii_lowercase();
    const PROTECTED_PREFIXES: &[&str] = &[
        "microsoft.windows",
        "microsoft.vclibs",
        "microsoft.ui.xaml",
        "microsoft.net",
        "microsoft.dotnet",
        "microsoft.edge",
        "microsoft.store",
        "microsoft.winget",
        "microsoft.appinstaller",
        "microsoft.powershell",
        "microsoft.terminal",
        "microsoft.win32webviewhost",
        "microsoft.webview2",
    ];
    PROTECTED_PREFIXES.iter().any(|p| id.starts_with(p))
}

/// WinGet package roots Crabby may list for the uninstall picker.
/// Portable packages land under `%LOCALAPPDATA%\Microsoft\WinGet\
/// Packages\<Id>_<source>`; that directory listing is the Windows
/// filesystem equivalent of the Flatpak app roots, so discovery
/// needs no process spawn while rendering (the previous in-row
/// refusal claimed no equivalent existed — it does).
pub fn winget_package_roots(local_app_data: &std::path::Path) -> Vec<std::path::PathBuf> {
    vec![local_app_data
        .join("Microsoft")
        .join("WinGet")
        .join("Packages")]
}

/// Package id from a WinGet Packages directory name
/// (`Git.Git_Microsoft.Winget.Source_8wekyb3d8bbwe` -> `Git.Git`).
/// Only the documented source suffix is stripped; anything else
/// must already be a valid dotted id, so a crafted directory name
/// can never reach the uninstall argv.
pub fn parse_winget_package_dir(name: &str) -> Option<String> {
    let id = match name.split_once("_Microsoft.Winget.Source_") {
        Some((id, _hash)) => id,
        None => name,
    };
    let ok = id.contains('.')
        && validate_app_id(id).is_ok()
        && valid_host_token(id)
        && !id.starts_with('-');
    ok.then(|| id.to_string())
}

/// Discover winget-installed portable packages from the
/// filesystem (no spawn, render-safe), sorted and deduplicated.
/// Protected system packages are listed with `system = true` so
/// the picker can show why they refuse; the executor re-checks.
pub fn discover_winget_apps(roots: &[std::path::PathBuf]) -> Vec<InstalledApp> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        let mut ids: Vec<String> = entries
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter_map(|name| parse_winget_package_dir(&name))
            .collect();
        ids.sort();
        for id in ids {
            if seen.insert(id.clone()) {
                let mut app = InstalledApp::new(&id, &id, "");
                app.source = InstallSource::Sideloaded;
                app.system = is_protected_winget_id(&id);
                out.push(app);
            }
        }
    }
    out
}

/// The uninstall picker's single discovery entry point, shared
/// by the Settings row and the confirmed executor so they can
/// never disagree about what is installed: Flatpak on Linux,
/// winget portable packages on Windows, honestly empty elsewhere
/// (macOS bundle removal is not an argv operation Crabby fakes).
pub fn discover_uninstallable_apps(
    os: OsKind,
    home: &std::path::Path,
    local_app_data: &std::path::Path,
) -> Vec<InstalledApp> {
    match os {
        OsKind::Linux => discover_flatpak_apps(&flatpak_app_roots(home)),
        OsKind::Windows => discover_winget_apps(&winget_package_roots(local_app_data)),
        OsKind::MacOs | OsKind::Other => Vec::new(),
    }
}

/// `%LOCALAPPDATA%`, falling back to the profile layout.
pub fn local_app_data_dir(home: &std::path::Path) -> std::path::PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| home.join("AppData").join("Local"))
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    fn app(id: &str, source: InstallSource) -> InstalledApp {
        InstalledApp {
            id: id.into(),
            name: "Demo".into(),
            publisher: "Demo Co".into(),
            version: "1.0".into(),
            source,
            size_bytes: 10,
            data_bytes: 5,
            cache_bytes: 1,
            installed_unix: 0,
            exec: "demo".into(),
            icon: String::new(),
            categories: Vec::new(),
            mime_types: vec!["application/pdf".into()],
            protocols: vec!["https".into()],
            extensions: vec!["pdf".into()],
            system: false,
            update_version: None,
        }
    }

    #[test]
    fn linux_default_apps_via_xdg() {
        let mut apps = InstalledApps::default();
        apps.add(app("demo.desktop", InstallSource::User)).unwrap();
        let mut defaults = DefaultApps::new();
        defaults
            .set_for_mime(&apps, "application/pdf", "demo.desktop")
            .unwrap();
        defaults
            .set_for_extension(&apps, "pdf", "demo.desktop")
            .unwrap();
        defaults
            .set_for_protocol(&apps, "https", "demo.desktop")
            .unwrap();
        let mock = MockRunner::new()
            .on(
                &["xdg-mime", "default", "demo.desktop", "application/pdf"],
                CommandOutput::ok(""),
            )
            .on(
                &["xdg-settings", "set", "default-web-browser", "demo.desktop"],
                CommandOutput::ok(""),
            );
        let out = apply_default_apps_with(&mock, OsKind::Linux, &defaults);
        assert_eq!(out.status, HostStatus::Applied, "{}", out.message);
        assert_eq!(out.applied_legs, 3);

        let out = apply_default_apps_with(&MockRunner::new(), OsKind::Windows, &defaults);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.message.contains("hash-protected"), "{}", out.message);

        assert_eq!(mime_for_extension(".PDF"), Some("application/pdf"));
        assert_eq!(mime_for_extension("xyzzy"), None);
        let mock = MockRunner::new().on(
            &["xdg-mime", "query", "default", "application/pdf"],
            CommandOutput::ok("demo.desktop\n"),
        );
        assert_eq!(
            read_host_default_app(&mock, OsKind::Linux, "application/pdf").as_deref(),
            Some("demo.desktop")
        );
        assert_eq!(
            read_host_default_app(&mock, OsKind::MacOs, "application/pdf"),
            None
        );
    }

    #[test]
    fn startup_and_uninstall_gates() {
        let mut startup = StartupApps::new();
        startup
            .add(StartupEntry {
                id: "demo".into(),
                name: "Demo".into(),
                command: "C:\\Demo\\demo.exe".into(),
                enabled: true,
                delay_secs: 0,
                impact: StartupImpact::Low,
                source: StartupSource::RegistryRun,
            })
            .unwrap();
        let mock = MockRunner::new().on(
            &[
                "reg",
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "demo",
                "/t",
                "REG_SZ",
                "/d",
                r"C:\Demo\demo.exe",
                "/f",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_startup_with(&mock, OsKind::Windows, &startup);
        assert_eq!(out.status, HostStatus::Applied, "{}", out.message);
        let out = apply_startup_with(&MockRunner::new(), OsKind::Linux, &startup);
        assert_eq!(out.status, HostStatus::Refused);

        // Uninstall: unconfirmed plan never spawns anything.
        let flat = app("org.demo.App", InstallSource::Flatpak);
        let mut apps = InstalledApps::default();
        apps.add(flat.clone()).unwrap();
        let mut plan = UninstallPlan::build(
            &apps,
            &DefaultApps::new(),
            &StartupApps::new(),
            &AppPermissions::default(),
            "org.demo.App",
            false,
        )
        .unwrap();
        let out = execute_uninstall_with(&MockRunner::new(), OsKind::Linux, &plan, &flat);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
        plan.confirm("Demo").unwrap();
        let mock = MockRunner::new().on(
            &["flatpak", "uninstall", "--user", "-y", "org.demo.App"],
            CommandOutput::ok(""),
        );
        let out = execute_uninstall_with(&mock, OsKind::Linux, &plan, &flat);
        assert_eq!(out.status, HostStatus::Applied, "{}", out.message);
        // Same confirmed plan on the wrong OS/source refuses.
        let out = execute_uninstall_with(&MockRunner::new(), OsKind::MacOs, &plan, &flat);
        assert_eq!(out.status, HostStatus::Refused);
    }

    #[test]
    fn discover_flatpak_apps_lists_safe_ids_only() {
        let base =
            std::env::temp_dir().join(format!("crabby-flatpak-discovery-{}", std::process::id()));
        let user = base.join("user");
        let system = base.join("system");
        for dir in [
            user.join("org.example.Browser"),
            user.join("not a valid id"),
            user.join("-leading-dash"),
            system.join("org.example.Browser"),
            system.join("org.example.Mail"),
        ] {
            std::fs::create_dir_all(&dir).unwrap();
        }
        std::fs::write(user.join("org.example.File"), "").unwrap();
        let apps = discover_flatpak_apps(&[user, system]);
        let ids: Vec<&str> = apps.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["org.example.Browser", "org.example.Mail"]);
        assert!(apps.iter().all(|a| a.source == InstallSource::Flatpak));
        assert!(apps.iter().all(|a| !a.system && a.uninstallable()));
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn discover_winget_apps_lists_safe_ids_and_protects_system() {
        let base =
            std::env::temp_dir().join(format!("crabby-winget-discovery-{}", std::process::id()));
        let root = base.join("Microsoft").join("WinGet").join("Packages");
        for dir in [
            "Git.Git_Microsoft.Winget.Source_8wekyb3d8bbwe",
            "Microsoft.WindowsTerminal_Microsoft.Winget.Source_8wekyb3d8bbwe",
            "Microsoft.VCLibs.140.00_Microsoft.Winget.Source_8wekyb3d8bbwe",
            "not a valid id_Microsoft.Winget.Source_8wekyb3d8bbwe",
            "-leading.dash_Microsoft.Winget.Source_8wekyb3d8bbwe",
            "nodot_Microsoft.Winget.Source_8wekyb3d8bbwe",
        ] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("File.App_Microsoft.Winget.Source_x"), "").unwrap();
        let apps = discover_winget_apps(&winget_package_roots(&base));
        let ids: Vec<&str> = apps.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "Git.Git",
                "Microsoft.VCLibs.140.00",
                "Microsoft.WindowsTerminal"
            ]
        );
        assert!(apps.iter().all(|a| a.source == InstallSource::Sideloaded));
        let git = apps.iter().find(|a| a.id == "Git.Git").unwrap();
        assert!(!git.system && git.uninstallable());
        assert!(apps
            .iter()
            .filter(|a| a.id != "Git.Git")
            .all(|a| a.system && !a.uninstallable()));
        assert!(is_protected_winget_id("microsoft.edge"));
        assert!(!is_protected_winget_id("Git.Git"));
        assert_eq!(
            parse_winget_package_dir("Python.Python.3.12_Microsoft.Winget.Source_8wekyb3d8bbwe")
                .as_deref(),
            Some("Python.Python.3.12")
        );
        // Protected id refuses in the executor even when crafted
        // as a non-system app with a confirmed plan.
        let crafted = app("Microsoft.WindowsTerminal", InstallSource::Sideloaded);
        let plan = UninstallPlan {
            app_id: crafted.id.clone(),
            app_name: crafted.name.clone(),
            remove_data: false,
            reclaim_bytes: 0,
            kept_data_bytes: 0,
            affected_defaults: Vec::new(),
            startup_entry_ids: Vec::new(),
            explicit_permissions: 0,
            requires_admin: false,
            warnings: Vec::new(),
            state: PlanState::Confirmed,
        };
        let out = execute_uninstall_with(&MockRunner::new(), OsKind::Windows, &plan, &crafted);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
        // Unprotected winget app uninstalls through winget argv.
        let git_app = app("Git.Git", InstallSource::Sideloaded);
        let plan = UninstallPlan {
            app_id: git_app.id.clone(),
            ..plan.clone()
        };
        let mock = MockRunner::new().on(
            &[
                "winget",
                "uninstall",
                "--id",
                "Git.Git",
                "--exact",
                "--accept-source-agreements",
            ],
            CommandOutput::ok(""),
        );
        let out = execute_uninstall_with(&mock, OsKind::Windows, &plan, &git_app);
        assert_eq!(out.status, HostStatus::Applied, "{}", out.message);
        let _ = std::fs::remove_dir_all(&base);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_desktop_entry_duplicate_singletons_refused() {
        let text = "[Desktop Entry]\nType=Application\nName=Safe\nExec=safe\nHidden=true\nHidden=false\nExec=evil\n";
        assert!(
            parse_desktop_entry(text).is_err(),
            "appended duplicate Hidden/Exec silently un-hid and replaced the program"
        );
    }
}
