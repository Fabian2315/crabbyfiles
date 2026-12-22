//! Per-app storage usage + clear-cache plan (Leap-34):
//! the model behind the Store storage dialog, the
//! `--storage` CLI and the `storage_usage_list` /
//! `storage_clear_cache_plan` agent verbs.
//!
//! Usage is reported by category with a safe/unsafe clear
//! classification: cache and logs are safe to clear, app
//! data and documents are not (clearing them loses user
//! state) and are never in a clear plan. The plan names
//! exact apps, categories and byte counts and is two-step:
//! plan first, confirm second. Live measurement walks the
//! canonical per-app roots under the store home
//! (`install/<app>` for the app category,
//! `app-storage/<app>/<category>` for the rest) with
//! entry/depth bounds, never following symlinks. The safe
//! executor clears ONLY cache/logs contents under those
//! roots: it preflights every target before deleting
//! anything and refuses symlinked or escaping roots,
//! symlinks/special files inside, and out-of-bounds trees,
//! so app data, documents, downloads and the app binary
//! are never touched. Recorded snapshots keep strict
//! atomic owner-only 0600 persistence (symlink / corrupt /
//! oversized refused). No telemetry: sizes stay local.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const USAGE_FILE: &str = "storage-usage.txt";
pub const MAX_USAGE_ENTRIES: usize = 512;
pub const MAX_USAGE_BYTES: usize = 512 * 1024;
pub const MAX_CATEGORY_BYTES: u64 = 1 << 40; // 1 TiB per category

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsageCategory {
    AppBinary,
    Cache,
    Logs,
    AppData,
    Documents,
    Downloads,
}

impl UsageCategory {
    pub const ALL: [UsageCategory; 6] = [
        UsageCategory::AppBinary,
        UsageCategory::Cache,
        UsageCategory::Logs,
        UsageCategory::AppData,
        UsageCategory::Documents,
        UsageCategory::Downloads,
    ];
    pub fn token(&self) -> &'static str {
        match self {
            UsageCategory::AppBinary => "app",
            UsageCategory::Cache => "cache",
            UsageCategory::Logs => "logs",
            UsageCategory::AppData => "data",
            UsageCategory::Documents => "documents",
            UsageCategory::Downloads => "downloads",
        }
    }
    pub fn parse(text: &str) -> Result<UsageCategory, String> {
        UsageCategory::ALL
            .into_iter()
            .find(|c| c.token() == text)
            .ok_or_else(|| {
                format!(
                    "unknown storage category {text:?} (app|cache|logs|data|documents|downloads)"
                )
            })
    }
    /// Safe to clear without losing user state. Everything
    /// else is unsafe and never enters a clear plan.
    pub fn safe_to_clear(&self) -> bool {
        matches!(self, UsageCategory::Cache | UsageCategory::Logs)
    }
    pub fn clear_note(&self) -> &'static str {
        match self {
            UsageCategory::Cache => "safe: rebuilt on demand",
            UsageCategory::Logs => "safe: diagnostics only",
            UsageCategory::AppBinary => "unsafe: uninstall instead",
            UsageCategory::AppData => "unsafe: settings and state would be lost",
            UsageCategory::Documents => "unsafe: user files",
            UsageCategory::Downloads => "unsafe: may hold the only copy",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppUsage {
    pub app_id: String,
    pub sizes: Vec<(UsageCategory, u64)>,
    pub measured_unix: u64,
}

impl AppUsage {
    pub fn total(&self) -> u64 {
        self.sizes.iter().map(|(_, n)| *n).sum()
    }
    pub fn clearable(&self) -> u64 {
        self.sizes
            .iter()
            .filter(|(c, _)| c.safe_to_clear())
            .map(|(_, n)| *n)
            .sum()
    }
    pub fn label(&self) -> String {
        format!(
            "{}: {} total, {} clearable (cache+logs)",
            self.app_id,
            human_bytes(self.total()),
            human_bytes(self.clearable())
        )
    }
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageUsage {
    pub entries: Vec<AppUsage>,
}

impl StorageUsage {
    /// Record (replace) one app's measured sizes. Bounds
    /// refuse; duplicate categories refuse.
    pub fn record(
        &mut self,
        app_id: &str,
        sizes: Vec<(UsageCategory, u64)>,
        measured_unix: u64,
    ) -> Result<AppUsage, String> {
        if !crate::state::valid_app_id(app_id) {
            return Err(format!("invalid app id {app_id:?}"));
        }
        if sizes.is_empty() {
            return Err("storage usage needs at least one category".into());
        }
        for (category, bytes) in &sizes {
            if *bytes > MAX_CATEGORY_BYTES {
                return Err(format!(
                    "{} {} bytes exceeds the per-category bound; refusing, not clamping",
                    category.token(),
                    bytes
                ));
            }
            if sizes.iter().filter(|(c, _)| c == category).count() > 1 {
                return Err(format!("category {} recorded twice", category.token()));
            }
        }
        let usage = AppUsage {
            app_id: app_id.to_string(),
            sizes,
            measured_unix,
        };
        if let Some(existing) = self.entries.iter_mut().find(|e| e.app_id == app_id) {
            *existing = usage.clone();
        } else {
            if self.entries.len() >= MAX_USAGE_ENTRIES {
                return Err(format!(
                    "storage usage file is full ({MAX_USAGE_ENTRIES}); refusing"
                ));
            }
            self.entries.push(usage.clone());
        }
        Ok(usage)
    }

    pub fn summary(&self) -> String {
        let total: u64 = self.entries.iter().map(|e| e.total()).sum();
        let clearable: u64 = self.entries.iter().map(|e| e.clearable()).sum();
        format!(
            "{} app(s), {} total, {} clearable (cache+logs only)",
            self.entries.len(),
            human_bytes(total),
            human_bytes(clearable)
        )
    }

    pub fn lines(&self, app_id: Option<&str>, max: usize) -> Vec<String> {
        let mut out = vec![self.summary()];
        let shown: Vec<&AppUsage> = self
            .entries
            .iter()
            .filter(|e| app_id.is_none_or(|id| e.app_id == id))
            .collect();
        if shown.is_empty() {
            out.push("No recorded storage usage yet.".into());
        }
        for usage in shown.iter().take(max) {
            out.push(usage.label());
            for (category, bytes) in &usage.sizes {
                out.push(format!(
                    "  {}: {} ({})",
                    category.token(),
                    human_bytes(*bytes),
                    category.clear_note()
                ));
            }
        }
        if shown.len() > max {
            out.push(format!("... and {} more app(s)", shown.len() - max));
        }
        out.push(
            "Recorded snapshot: viewing or planning deletes nothing; live measurement and the confirmed cache/logs executor are separate explicit steps."
                .into(),
        );
        out
    }

    /// Two-step clear-cache plan: exact targets named,
    /// safe categories only. Planning itself deletes
    /// nothing; execution is the separate confirmed
    /// [`execute_clear_cache`] step.
    pub fn clear_cache_plan(
        &self,
        app_id: Option<&str>,
        confirmed: bool,
    ) -> Result<ClearCachePlan, String> {
        let mut targets = Vec::new();
        let mut total = 0u64;
        for usage in self
            .entries
            .iter()
            .filter(|e| app_id.is_none_or(|id| e.app_id == id))
        {
            for (category, bytes) in &usage.sizes {
                if category.safe_to_clear() && *bytes > 0 {
                    targets.push(ClearTarget {
                        app_id: usage.app_id.clone(),
                        category: *category,
                        bytes: *bytes,
                    });
                    total = total.saturating_add(*bytes);
                }
            }
        }
        if targets.is_empty() {
            return Err(
                "nothing clearable: no cache/log bytes recorded for the selected app(s)".into(),
            );
        }
        Ok(ClearCachePlan {
            targets,
            total_bytes: total,
            confirmed,
        })
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-storage-usage v1\n");
        for e in &self.entries {
            let sizes = e
                .sizes
                .iter()
                .map(|(c, n)| format!("{}={n}", c.token()))
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&format!(
                "usage: {}|{}|{}\n",
                esc(&e.app_id),
                sizes,
                e.measured_unix
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<StorageUsage, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-storage-usage v1") {
            return Err("storage-usage file has an unknown header".into());
        }
        let mut usage = StorageUsage::default();
        for line in lines {
            let rest = line
                .strip_prefix("usage: ")
                .ok_or_else(|| format!("storage-usage file has an unknown record {line:?}"))?;
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 3 {
                return Err(format!("storage usage record {line:?} is malformed"));
            }
            let mut sizes = Vec::new();
            for pair in parts[1].split(',') {
                let (token, bytes) = pair
                    .split_once('=')
                    .ok_or_else(|| format!("storage usage record {line:?} is malformed"))?;
                sizes.push((
                    UsageCategory::parse(token)?,
                    crate::parse_canonical_u64(bytes)
                        .ok_or_else(|| format!("storage usage record {line:?} has bad bytes"))?,
                ));
            }
            // Re-validate through record(): hand-edited
            // files cannot smuggle out-of-bounds sizes in.
            usage.record(
                &unesc(parts[0])?,
                sizes,
                crate::parse_canonical_u64(parts[2])
                    .ok_or_else(|| format!("storage usage record {line:?} has a bad time"))?,
            )?;
        }
        Ok(usage)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearTarget {
    pub app_id: String,
    pub category: UsageCategory,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearCachePlan {
    pub targets: Vec<ClearTarget>,
    pub total_bytes: u64,
    pub confirmed: bool,
}

impl ClearCachePlan {
    pub fn summary(&self) -> String {
        format!(
            "clear-cache plan: {} target(s), {} to reclaim, {}",
            self.targets.len(),
            human_bytes(self.total_bytes),
            if self.confirmed {
                "confirmed plan (planning deletes nothing; execution is a separate step)"
            } else {
                "not confirmed"
            }
        )
    }
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![self.summary()];
        for target in &self.targets {
            out.push(format!(
                "  clear {} {} ({})",
                target.app_id,
                target.category.token(),
                human_bytes(target.bytes)
            ));
        }
        out.push(
            "Only cache/logs are ever planned. App data, documents and downloads are never cleared."
                .into(),
        );
        out
    }
}

/// Parse a CLI/agent size spec: `cache=1048576,logs=2048`.
pub fn parse_sizes(spec: &str) -> Result<Vec<(UsageCategory, u64)>, String> {
    if spec.trim().is_empty() {
        return Err("size spec is empty (want cache=BYTES,logs=BYTES,...)".into());
    }
    let mut sizes = Vec::new();
    for pair in spec.split(',') {
        let (token, bytes) = pair
            .split_once('=')
            .ok_or_else(|| format!("size {pair:?} is not category=bytes"))?;
        sizes.push((
            UsageCategory::parse(token.trim())?,
            crate::parse_canonical_u64(bytes)
                .ok_or_else(|| format!("size {pair:?} has bad bytes"))?,
        ));
    }
    Ok(sizes)
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, false)
}

pub fn usage_path(home: &Path) -> PathBuf {
    home.join(USAGE_FILE)
}

pub fn load_usage(home: &Path) -> Result<Option<StorageUsage>, String> {
    let path = usage_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "storage usage {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = fs::File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_USAGE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_USAGE_BYTES {
        return Err(format!(
            "storage-usage file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("storage-usage file {} is not UTF-8", path.display()))?;
    StorageUsage::decode(&text).map(Some)
}

pub fn save_usage(home: &Path, usage: &StorageUsage) -> Result<PathBuf, String> {
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = usage_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "storage usage {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".storage-usage.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(usage.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(dir) = fs::File::open(home) {
                let _ = dir.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

// ---- Live measurement + safe clear-cache/logs executor ----

/// Bounds for live walks: refuse (never clamp or partially
/// measure/clear) trees beyond these.
pub const MAX_MEASURE_ENTRIES: usize = 100_000;
pub const MAX_MEASURE_DEPTH: usize = 32;

/// Canonical on-disk root for one app category under the
/// store home. The app binary reuses the install layout
/// (`install/<app-id>/...`); every other category lives
/// under `app-storage/<app-id>/<token>`. App ids are the
/// strict directory-safe form, so no root can escape.
pub fn category_root(
    home: &Path,
    app_id: &str,
    category: UsageCategory,
) -> Result<PathBuf, String> {
    if !crate::state::valid_app_id(app_id) {
        return Err(format!("invalid app id {app_id:?}"));
    }
    Ok(match category {
        UsageCategory::AppBinary => home.join("install").join(app_id),
        other => home.join("app-storage").join(app_id).join(other.token()),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeasuredCategory {
    pub category: UsageCategory,
    pub present: bool,
    pub bytes: u64,
    pub files: u64,
    pub dirs: u64,
    /// Symlinks and special files seen but never followed
    /// or counted toward bytes.
    pub skipped: u64,
}

impl MeasuredCategory {
    pub fn line(&self, app_id: &str) -> String {
        if self.present {
            format!(
                "  {} {}: {} ({} file(s), {} dir(s), {} skipped; {})",
                app_id,
                self.category.token(),
                human_bytes(self.bytes),
                self.files,
                self.dirs,
                self.skipped,
                self.category.clear_note()
            )
        } else {
            format!("  {} {}: not present", app_id, self.category.token())
        }
    }
}

/// Check every component of `root` below `home`: an existing
/// component must be a real (non-symlink) directory.
/// Returns false when some component is missing (root
/// absent), true when the root itself exists as a real dir.
fn check_root(home: &Path, root: &Path) -> Result<bool, String> {
    let rel = root
        .strip_prefix(home)
        .map_err(|_| format!("storage root {} escapes the store home", root.display()))?;
    let mut cur = home.to_path_buf();
    for part in rel.components() {
        cur.push(part.as_os_str());
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "storage root component {} is not a real directory; refusing (symlink/escape guard)",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("cannot inspect {}: {e}", cur.display())),
        }
    }
    // Canonical containment as a second, independent guard
    // (the home itself may legitimately be a symlink, e.g.
    // a temp dir; components below it may not).
    let canon_home = fs::canonicalize(home)
        .map_err(|e| format!("cannot resolve store home {}: {e}", home.display()))?;
    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("cannot resolve storage root {}: {e}", root.display()))?;
    if !canon_root.starts_with(&canon_home) {
        return Err(format!(
            "storage root {} escapes the store home; refusing",
            root.display()
        ));
    }
    Ok(true)
}

struct WalkEntry {
    path: PathBuf,
    is_dir: bool,
    bytes: u64,
}

/// Bounded iterative walk of a checked root. Symlinks are
/// never followed: measurement counts them skipped, the
/// executor refuses them outright (`refuse_links`).
fn walk_root(root: &Path, refuse_links: bool) -> Result<(Vec<WalkEntry>, u64), String> {
    let mut entries: Vec<WalkEntry> = Vec::new();
    let mut skipped = 0u64;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_MEASURE_DEPTH {
            return Err(format!(
                "storage tree {} is deeper than {MAX_MEASURE_DEPTH}; refusing, not truncating",
                root.display()
            ));
        }
        let read = fs::read_dir(&dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
        for entry in read {
            let entry = entry.map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
            if entries.len() + skipped as usize >= MAX_MEASURE_ENTRIES {
                return Err(format!(
                    "storage tree {} exceeds {MAX_MEASURE_ENTRIES} entries; refusing, not truncating",
                    root.display()
                ));
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
            let kind = meta.file_type();
            if kind.is_symlink() {
                if refuse_links {
                    return Err(format!(
                        "refusing to clear: {} is a symlink (escape guard); nothing deleted",
                        path.display()
                    ));
                }
                skipped += 1;
            } else if kind.is_dir() {
                entries.push(WalkEntry {
                    path: path.clone(),
                    is_dir: true,
                    bytes: 0,
                });
                stack.push((path, depth + 1));
            } else if kind.is_file() {
                entries.push(WalkEntry {
                    path,
                    is_dir: false,
                    bytes: meta.len(),
                });
            } else if refuse_links {
                return Err(format!(
                    "refusing to clear: {} is not a regular file or directory; nothing deleted",
                    path.display()
                ));
            } else {
                skipped += 1;
            }
        }
    }
    Ok((entries, skipped))
}

/// Live-measure every category root for one app. Missing
/// roots report `present: false` (never invented sizes);
/// symlinked roots/components refuse.
pub fn measure_app_storage(home: &Path, app_id: &str) -> Result<Vec<MeasuredCategory>, String> {
    let mut out = Vec::new();
    for category in UsageCategory::ALL {
        let root = category_root(home, app_id, category)?;
        if !check_root(home, &root)? {
            out.push(MeasuredCategory {
                category,
                present: false,
                bytes: 0,
                files: 0,
                dirs: 0,
                skipped: 0,
            });
            continue;
        }
        let (entries, skipped) = walk_root(&root, false)?;
        let mut bytes = 0u64;
        let mut files = 0u64;
        let mut dirs = 0u64;
        for entry in &entries {
            if entry.is_dir {
                dirs += 1;
            } else {
                files += 1;
                bytes = bytes.checked_add(entry.bytes).ok_or_else(|| {
                    format!("{} {} size overflow; refusing", app_id, category.token())
                })?;
            }
        }
        out.push(MeasuredCategory {
            category,
            present: true,
            bytes,
            files,
            dirs,
            skipped,
        });
    }
    Ok(out)
}

/// Measure live and record the present categories into the
/// snapshot (the recorded-size path, now fed by real
/// measurement instead of caller-supplied numbers).
pub fn measure_and_record(
    usage: &mut StorageUsage,
    home: &Path,
    app_id: &str,
    measured_unix: u64,
) -> Result<(AppUsage, Vec<MeasuredCategory>), String> {
    let measured = measure_app_storage(home, app_id)?;
    let sizes: Vec<(UsageCategory, u64)> = measured
        .iter()
        .filter(|m| m.present)
        .map(|m| (m.category, m.bytes))
        .collect();
    if sizes.is_empty() {
        return Err(format!(
            "no storage roots present for {app_id} under {}; nothing recorded",
            home.display()
        ));
    }
    let recorded = usage.record(app_id, sizes, measured_unix)?;
    Ok((recorded, measured))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearedCategory {
    pub app_id: String,
    pub category: UsageCategory,
    pub bytes_removed: u64,
    pub files_removed: u64,
    pub dirs_removed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearReport {
    pub cleared: Vec<ClearedCategory>,
    pub total_bytes: u64,
}

impl ClearReport {
    pub fn summary(&self) -> String {
        format!(
            "cleared cache/logs: {} target(s), {} removed ({} file(s), {} dir(s)); app data, documents, downloads and app binaries untouched",
            self.cleared.len(),
            human_bytes(self.total_bytes),
            self.cleared.iter().map(|c| c.files_removed).sum::<u64>(),
            self.cleared.iter().map(|c| c.dirs_removed).sum::<u64>(),
        )
    }
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![self.summary()];
        for c in &self.cleared {
            out.push(format!(
                "  cleared {} {} ({}, {} file(s), {} dir(s))",
                c.app_id,
                c.category.token(),
                human_bytes(c.bytes_removed),
                c.files_removed,
                c.dirs_removed
            ));
        }
        out
    }
}

fn discover_storage_apps(home: &Path) -> Result<Vec<String>, String> {
    let base = home.join("app-storage");
    if !check_root(home, &base)? {
        return Ok(Vec::new());
    }
    let mut apps = Vec::new();
    for entry in fs::read_dir(&base).map_err(|e| format!("cannot list {}: {e}", base.display()))? {
        let entry = entry.map_err(|e| format!("cannot list {}: {e}", base.display()))?;
        if apps.len() >= MAX_USAGE_ENTRIES {
            return Err(format!(
                "more than {MAX_USAGE_ENTRIES} app storage roots; refusing"
            ));
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| format!("cannot inspect {}: {e}", entry.path().display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() || !crate::state::valid_app_id(&name) {
            return Err(format!(
                "app storage entry {} is not a real app directory; refusing to clear anything",
                entry.path().display()
            ));
        }
        apps.push(name);
    }
    apps.sort();
    Ok(apps)
}

/// Safe clear-cache/logs executor. Only the contents of
/// the canonical cache/logs roots are removed (roots
/// themselves are kept, empty). Every target is
/// preflighted before anything is deleted: symlinked or
/// escaping roots, symlinks/special files inside, and
/// out-of-bounds trees refuse with nothing deleted.
/// `confirmed` must be true; planning/dry-run stays with
/// [`StorageUsage::clear_cache_plan`].
pub fn execute_clear_cache(
    home: &Path,
    app_id: Option<&str>,
    confirmed: bool,
) -> Result<ClearReport, String> {
    if !confirmed {
        return Err(
            "clear-cache execution is not confirmed; plan first, then confirm (nothing deleted)"
                .into(),
        );
    }
    let apps = match app_id {
        Some(id) => {
            if !crate::state::valid_app_id(id) {
                return Err(format!("invalid app id {id:?}"));
            }
            vec![id.to_string()]
        }
        None => discover_storage_apps(home)?,
    };
    // Preflight all targets before deleting anything.
    struct Target {
        app_id: String,
        category: UsageCategory,
        entries: Vec<WalkEntry>,
    }
    let mut targets: Vec<Target> = Vec::new();
    for app in &apps {
        for category in [UsageCategory::Cache, UsageCategory::Logs] {
            let root = category_root(home, app, category)?;
            if !check_root(home, &root)? {
                continue;
            }
            let (mut entries, _) = walk_root(&root, true)?;
            let bytes: u64 = entries.iter().map(|e| e.bytes).sum();
            if bytes > MAX_CATEGORY_BYTES {
                return Err(format!(
                    "{app} {} is {} bytes, over the per-category bound; refusing, nothing deleted",
                    category.token(),
                    bytes
                ));
            }
            // Deepest first so directories are empty when
            // their turn comes.
            entries.sort_by_key(|e| std::cmp::Reverse(e.path.components().count()));
            targets.push(Target {
                app_id: app.clone(),
                category,
                entries,
            });
        }
    }
    if targets.is_empty() {
        return Err(
            "nothing clearable: no cache/log storage roots present for the selected app(s); nothing deleted"
                .into(),
        );
    }
    let mut report = ClearReport {
        cleared: Vec::new(),
        total_bytes: 0,
    };
    for target in targets {
        let mut cleared = ClearedCategory {
            app_id: target.app_id,
            category: target.category,
            bytes_removed: 0,
            files_removed: 0,
            dirs_removed: 0,
        };
        for entry in &target.entries {
            // Re-check immediately before removal: a path
            // swapped for a symlink since preflight must
            // not be followed or removed through.
            match fs::symlink_metadata(&entry.path) {
                Ok(meta) if !meta.file_type().is_symlink() => {}
                Ok(_) => {
                    return Err(format!(
                        "refusing to continue: {} became a symlink during clearing ({} removed so far)",
                        entry.path.display(),
                        human_bytes(report.total_bytes + cleared.bytes_removed)
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(format!(
                        "cannot inspect {} during clearing: {e} ({} removed so far)",
                        entry.path.display(),
                        human_bytes(report.total_bytes + cleared.bytes_removed)
                    ));
                }
            }
            let result = if entry.is_dir {
                fs::remove_dir(&entry.path)
            } else {
                fs::remove_file(&entry.path)
            };
            match result {
                Ok(()) => {
                    if entry.is_dir {
                        cleared.dirs_removed += 1;
                    } else {
                        cleared.files_removed += 1;
                        cleared.bytes_removed += entry.bytes;
                    }
                }
                Err(e) => {
                    return Err(format!(
                        "failed removing {}: {e} ({} removed so far; cache/logs only)",
                        entry.path.display(),
                        human_bytes(report.total_bytes + cleared.bytes_removed)
                    ));
                }
            }
        }
        report.total_bytes += cleared.bytes_removed;
        report.cleared.push(cleared);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage() -> StorageUsage {
        let mut usage = StorageUsage::default();
        usage
            .record(
                "com.crabbyfiles.notes",
                parse_sizes("app=10485760,cache=2097152,logs=1024,data=524288,documents=4096")
                    .unwrap(),
                100,
            )
            .unwrap();
        usage
    }

    #[test]
    fn classification_and_plan_safe_only() {
        let usage = usage();
        assert!(UsageCategory::Cache.safe_to_clear());
        assert!(!UsageCategory::AppData.safe_to_clear());
        assert!(!UsageCategory::Documents.safe_to_clear());
        let plan = usage.clear_cache_plan(None, false).unwrap();
        assert_eq!(plan.targets.len(), 2);
        assert_eq!(plan.total_bytes, 2_097_152 + 1_024);
        assert!(!plan.confirmed);
        assert!(usage
            .clear_cache_plan(Some("com.crabbyfiles.mail"), false)
            .is_err());
        assert_eq!(human_bytes(1536), "1.5 KiB");
    }

    #[test]
    fn bounds_refuse_not_clamp() {
        let mut usage = StorageUsage::default();
        assert!(usage
            .record("bad id!", parse_sizes("cache=1").unwrap(), 1)
            .is_err());
        assert!(usage
            .record(
                "com.crabbyfiles.notes",
                vec![(UsageCategory::Cache, MAX_CATEGORY_BYTES + 1)],
                1
            )
            .is_err());
        assert!(parse_sizes("cache=1,cache=2").is_ok());
        assert!(usage
            .record(
                "com.crabbyfiles.notes",
                parse_sizes("cache=1,cache=2").unwrap(),
                1
            )
            .is_err());
        assert!(parse_sizes("bogus=1").is_err());
        assert!(parse_sizes("").is_err());
    }

    #[test]
    fn persistence_strict_0600_and_symlink_refused() {
        let usage = usage();
        assert_eq!(StorageUsage::decode(&usage.encode()).unwrap(), usage);
        assert!(StorageUsage::decode("nope\n").is_err());
        let home = std::env::temp_dir().join(format!("crabby-store-usage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        assert_eq!(load_usage(&home).unwrap(), None);
        save_usage(&home, &usage).unwrap();
        assert_eq!(load_usage(&home).unwrap(), Some(usage.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(usage_path(&home))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = home.join("elsewhere.txt");
            fs::write(&target, usage.encode()).unwrap();
            fs::remove_file(usage_path(&home)).unwrap();
            std::os::unix::fs::symlink(&target, usage_path(&home)).unwrap();
            assert!(load_usage(&home).is_err());
            assert!(save_usage(&home, &usage).is_err());
        }
        let _ = fs::remove_dir_all(&home);
    }

    fn live_home(tag: &str) -> PathBuf {
        let home =
            std::env::temp_dir().join(format!("crabby-store-live-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        home
    }

    fn seed_live(home: &Path, app: &str) {
        for (cat, files) in [
            ("cache", vec![("a.bin", 100usize), ("sub/b.bin", 50)]),
            ("logs", vec![("x.log", 10)]),
            ("data", vec![("state.txt", 7)]),
            ("documents", vec![("doc.txt", 9)]),
            ("downloads", vec![("dl.bin", 11)]),
        ] {
            for (name, n) in files {
                let path = home.join("app-storage").join(app).join(cat).join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, vec![b'x'; n]).unwrap();
            }
        }
        let bin = home.join("install").join(app).join("1.0.0/app.bin");
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, vec![b'x'; 1000]).unwrap();
    }

    #[test]
    fn live_measure_records_real_sizes() {
        let home = live_home("measure");
        seed_live(&home, "com.crabbyfiles.notes");
        let measured = measure_app_storage(&home, "com.crabbyfiles.notes").unwrap();
        let get = |c: UsageCategory| measured.iter().find(|m| m.category == c).unwrap().clone();
        assert_eq!(get(UsageCategory::Cache).bytes, 150);
        assert_eq!(get(UsageCategory::Cache).files, 2);
        assert_eq!(get(UsageCategory::Logs).bytes, 10);
        assert_eq!(get(UsageCategory::AppBinary).bytes, 1000);
        assert_eq!(get(UsageCategory::Documents).bytes, 9);
        let mut usage = StorageUsage::default();
        let (recorded, _) =
            measure_and_record(&mut usage, &home, "com.crabbyfiles.notes", 42).unwrap();
        assert_eq!(recorded.clearable(), 160);
        assert_eq!(recorded.measured_unix, 42);
        // Missing app: honest absence, nothing recorded.
        assert!(measure_and_record(&mut usage, &home, "com.crabbyfiles.mail", 43).is_err());
        assert!(measure_app_storage(&home, "../escape").is_err());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn executor_clears_only_cache_and_logs() {
        let home = live_home("clear");
        seed_live(&home, "com.crabbyfiles.notes");
        // Unconfirmed: dry-run/planning deletes nothing.
        assert!(execute_clear_cache(&home, Some("com.crabbyfiles.notes"), false).is_err());
        assert!(home
            .join("app-storage/com.crabbyfiles.notes/cache/a.bin")
            .exists());
        let report = execute_clear_cache(&home, Some("com.crabbyfiles.notes"), true).unwrap();
        assert_eq!(report.total_bytes, 160);
        assert_eq!(report.cleared.len(), 2);
        let base = home.join("app-storage/com.crabbyfiles.notes");
        assert!(
            base.join("cache").is_dir() && base.join("logs").is_dir(),
            "roots kept"
        );
        assert!(!base.join("cache/a.bin").exists());
        assert!(!base.join("cache/sub").exists());
        assert!(!base.join("logs/x.log").exists());
        // User data and binary untouched.
        assert_eq!(fs::read(base.join("data/state.txt")).unwrap().len(), 7);
        assert_eq!(fs::read(base.join("documents/doc.txt")).unwrap().len(), 9);
        assert_eq!(fs::read(base.join("downloads/dl.bin")).unwrap().len(), 11);
        assert!(home
            .join("install/com.crabbyfiles.notes/1.0.0/app.bin")
            .exists());
        // Idempotent second run over empty roots.
        let again = execute_clear_cache(&home, Some("com.crabbyfiles.notes"), true).unwrap();
        assert_eq!(again.total_bytes, 0);
        // All-apps discovery + nothing-present refusal.
        seed_live(&home, "com.crabbyfiles.mail");
        let all = execute_clear_cache(&home, None, true).unwrap();
        assert_eq!(all.total_bytes, 160);
        let empty = live_home("empty");
        assert!(execute_clear_cache(&empty, None, true).is_err());
        assert!(execute_clear_cache(&empty, Some("com.crabbyfiles.notes"), true).is_err());
        let _ = fs::remove_dir_all(&home);
        let _ = fs::remove_dir_all(&empty);
    }

    #[cfg(unix)]
    #[test]
    fn executor_refuses_symlinks_and_escapes() {
        let home = live_home("links");
        seed_live(&home, "com.crabbyfiles.notes");
        let outside = home.join("outside.txt");
        fs::write(&outside, b"keep me").unwrap();
        // Symlink inside cache: preflight refuses, nothing
        // in cache OR logs is deleted, target untouched.
        std::os::unix::fs::symlink(
            &outside,
            home.join("app-storage/com.crabbyfiles.notes/cache/link"),
        )
        .unwrap();
        let err = execute_clear_cache(&home, Some("com.crabbyfiles.notes"), true).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(home
            .join("app-storage/com.crabbyfiles.notes/cache/a.bin")
            .exists());
        assert!(home
            .join("app-storage/com.crabbyfiles.notes/logs/x.log")
            .exists());
        assert_eq!(fs::read(&outside).unwrap(), b"keep me");
        // Measurement counts the link skipped, never follows.
        let measured = measure_app_storage(&home, "com.crabbyfiles.notes").unwrap();
        let cache = measured
            .iter()
            .find(|m| m.category == UsageCategory::Cache)
            .unwrap();
        assert_eq!((cache.bytes, cache.skipped), (150, 1));
        // Symlinked category root refuses both paths.
        fs::remove_file(home.join("app-storage/com.crabbyfiles.notes/cache/link")).unwrap();
        fs::remove_dir_all(home.join("app-storage/com.crabbyfiles.notes/logs")).unwrap();
        std::os::unix::fs::symlink(
            home.join("app-storage/com.crabbyfiles.notes/data"),
            home.join("app-storage/com.crabbyfiles.notes/logs"),
        )
        .unwrap();
        assert!(execute_clear_cache(&home, Some("com.crabbyfiles.notes"), true).is_err());
        assert!(measure_app_storage(&home, "com.crabbyfiles.notes").is_err());
        assert!(home
            .join("app-storage/com.crabbyfiles.notes/data/state.txt")
            .exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn live_walk_depth_bound_refuses() {
        let home = live_home("depth");
        let mut deep = home.join("app-storage/com.crabbyfiles.notes/cache");
        for i in 0..(MAX_MEASURE_DEPTH + 2) {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("f.bin"), b"x").unwrap();
        assert!(measure_app_storage(&home, "com.crabbyfiles.notes").is_err());
        assert!(execute_clear_cache(&home, Some("com.crabbyfiles.notes"), true).is_err());
        assert!(deep.join("f.bin").exists(), "refusal deletes nothing");
        let _ = fs::remove_dir_all(&home);
    }
}
