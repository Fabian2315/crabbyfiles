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
//! plan first, confirm second. Honest scope: this module
//! measures nothing on disk and deletes nothing — sizes
//! come from a recorded usage snapshot (strict atomic
//! owner-only 0600 persistence, symlink / corrupt /
//! oversized refused) and clearing executes only through
//! a future verified executor, which the plan says. No
//! telemetry: sizes stay in the local store home.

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
            "Local snapshot only: sizes are recorded, not measured live; nothing is deleted by viewing or planning."
                .into(),
        );
        out
    }

    /// Two-step clear-cache plan: exact targets named,
    /// safe categories only. `confirmed` must be true to
    /// produce an executable-shaped plan, and even then
    /// this module deletes nothing (no executor yet).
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
                "confirmed (plan only: no executor deletes yet)"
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
}
