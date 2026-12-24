//! Crabby Settings: Storage page model (volumes, cleanup, Storage
//! Sense, save locations, disk links, agent permissions/audit).
//!
//! Pure std, no new dependencies, and deliberately *not* wired into
//! `lib.rs` yet: the shell renders this model generically once the
//! Storage category lands in `settings.rs`. It compiles and tests
//! standalone (`rustc --test settings_storage.rs`).
//!
//! Honesty / safety rules baked into the model:
//! - Volume usage comes from `/proc/mounts` plus `statvfs(2)` on
//!   Linux (direct FFI, same oversized-buffer approach as
//!   `crabby-diskmgr`); other platforms report "unknown", never a
//!   guessed number.
//! - Cleanup recommendations are advisory. Nothing here deletes
//!   anything; it only plans, and plans exclude symlinks, recent
//!   files, temp-directory roots themselves, and anything outside
//!   a recognised temp/cache/trash location.
//! - An agent may scan and recommend freely, may delete temp/trash
//!   only within its permission + byte cap, and may *never* format
//!   or repartition a disk, even if a hand-edited config says
//!   "allow" (validation flags it, `sanitized()` downgrades it,
//!   and `authorize()` still refuses).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// Binary units, labelled honestly (GiB, not GB).
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

fn pct_of(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 * 100.0 / whole as f64) as f32
    }
}

// ---------- /proc/mounts parsing ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountEntry {
    pub source: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: Vec<String>,
    pub dump: u32,
    pub pass: u32,
}

/// Kernel filesystems that are not storage a user manages.
pub const PSEUDO_FS: [&str; 20] = [
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "mqueue",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "configfs",
    "fusectl",
    "hugetlbfs",
    "autofs",
    "binfmt_misc",
    "nsfs",
    "ramfs",
    "rpc_pipefs",
];

const NETWORK_FS: [&str; 8] = [
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "sshfs",
    "fuse.sshfs",
    "9p",
    "ceph",
];

impl MountEntry {
    pub fn read_only(&self) -> bool {
        self.options.iter().any(|o| o == "ro")
    }
    pub fn is_pseudo(&self) -> bool {
        PSEUDO_FS.contains(&self.fs_type.as_str())
    }
    pub fn is_network(&self) -> bool {
        NETWORK_FS.contains(&self.fs_type.as_str())
    }
    /// tmpfs is real (RAM-backed) storage but not a disk volume.
    pub fn is_tmpfs(&self) -> bool {
        self.fs_type == "tmpfs"
    }
    /// Heuristic only: udisks mounts removable media here.
    pub fn is_removable_hint(&self) -> bool {
        ["/media/", "/run/media/", "/mnt/"]
            .iter()
            .any(|p| self.mount_point.starts_with(p))
    }
    pub fn is_system_mount(&self) -> bool {
        self.is_pseudo()
            || matches!(
                self.mount_point.as_str(),
                "/dev" | "/proc" | "/sys" | "/run" | "/dev/pts" | "/dev/shm"
            )
    }
    pub fn display_name(&self) -> String {
        if self.mount_point == "/" {
            format!("System ({})", self.source)
        } else if let Some(name) = Path::new(&self.mount_point)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
        {
            name.to_string()
        } else {
            self.mount_point.clone()
        }
    }
}

/// `/proc/mounts` escapes space/tab/newline/backslash as octal
/// (`\040` etc.). Invalid escapes are left as-is.
pub fn unescape_mount_field(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let v = (bytes[i + 1] - b'0') as u32 * 64
                + (bytes[i + 2] - b'0') as u32 * 8
                + (bytes[i + 3] - b'0') as u32;
            out.push(v as u8);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse `/proc/mounts`: `source target fstype options dump pass`.
/// Malformed lines are skipped, never a panic.
pub fn parse_proc_mounts(text: &str) -> Vec<MountEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        out.push(MountEntry {
            source: unescape_mount_field(f[0]),
            mount_point: unescape_mount_field(f[1]),
            fs_type: f[2].to_string(),
            options: f[3].split(',').map(str::to_string).collect(),
            dump: f.get(4).and_then(|v| v.parse().ok()).unwrap_or(0),
            pass: f.get(5).and_then(|v| v.parse().ok()).unwrap_or(0),
        });
    }
    out
}

/// Volumes worth showing on a Storage page: no pseudo filesystems,
/// overmounts collapse to the last entry for a mount point (that is
/// the one actually visible), root first then by mount point.
/// Bind mounts of one source at several points are kept (each is a
/// real place files can go) unless `dedupe_source` is set.
pub fn visible_volumes(mounts: &[MountEntry], include_tmpfs: bool) -> Vec<MountEntry> {
    let mut by_point: BTreeMap<&str, &MountEntry> = BTreeMap::new();
    for m in mounts {
        if m.is_pseudo() || (m.is_tmpfs() && !include_tmpfs) {
            continue;
        }
        by_point.insert(m.mount_point.as_str(), m); // last wins
    }
    let mut out: Vec<MountEntry> = by_point.into_values().cloned().collect();
    out.sort_by(|a, b| {
        (a.mount_point != "/")
            .cmp(&(b.mount_point != "/"))
            .then(a.mount_point.cmp(&b.mount_point))
    });
    out
}

/// Longest-prefix mount containing `path` (component-wise, so
/// `/home2` is not under `/home`).
pub fn mount_for_path<'a>(mounts: &'a [MountEntry], path: &Path) -> Option<&'a MountEntry> {
    mounts
        .iter()
        .filter(|m| path.starts_with(&m.mount_point))
        .max_by_key(|m| m.mount_point.len())
}

// ---------- statvfs-like usage ----------

/// The `statvfs(2)` fields the Storage page needs, in block units.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatVfsRaw {
    pub block_size: u64,       // f_bsize
    pub fragment_size: u64,    // f_frsize (unit for block counts)
    pub blocks: u64,           // f_blocks
    pub blocks_free: u64,      // f_bfree (incl. reserved)
    pub blocks_available: u64, // f_bavail (unprivileged)
    pub files: u64,            // f_files (inodes)
    pub files_free: u64,       // f_ffree
    pub files_available: u64,  // f_favail
    pub name_max: u64,         // f_namemax
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpacePressure {
    Ok,
    Watch,    // < 20% available
    Low,      // < 10% available
    Critical, // < 2% available
}

impl SpacePressure {
    pub fn label(self) -> &'static str {
        match self {
            SpacePressure::Ok => "OK",
            SpacePressure::Watch => "Getting full",
            SpacePressure::Low => "Low space",
            SpacePressure::Critical => "Critically low",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VolumeUsage {
    pub total_bytes: u64,
    /// Free including root-reserved blocks.
    pub free_bytes: u64,
    /// Free an unprivileged user can actually use.
    pub available_bytes: u64,
    pub used_bytes: u64,
    /// free - available (ext4 root reserve etc.).
    pub reserved_bytes: u64,
    pub inodes_total: u64,
    pub inodes_available: u64,
}

impl VolumeUsage {
    /// `None` for a degenerate report (zero fragment size / blocks)
    /// rather than inventing a 0-byte volume.
    pub fn from_statvfs(raw: &StatVfsRaw) -> Option<VolumeUsage> {
        let unit = if raw.fragment_size > 0 {
            raw.fragment_size
        } else {
            raw.block_size
        };
        if unit == 0 || raw.blocks == 0 {
            return None;
        }
        let total = raw.blocks.saturating_mul(unit);
        let free = raw.blocks_free.min(raw.blocks).saturating_mul(unit);
        let avail = raw
            .blocks_available
            .min(raw.blocks_free)
            .saturating_mul(unit);
        Some(VolumeUsage {
            total_bytes: total,
            free_bytes: free,
            available_bytes: avail,
            used_bytes: total.saturating_sub(free),
            reserved_bytes: free.saturating_sub(avail),
            inodes_total: raw.files,
            inodes_available: raw.files_available.min(raw.files),
        })
    }
    pub fn used_pct(&self) -> f32 {
        pct_of(self.used_bytes, self.total_bytes)
    }
    pub fn available_pct(&self) -> f32 {
        pct_of(self.available_bytes, self.total_bytes)
    }
    pub fn pressure(&self) -> SpacePressure {
        let p = self.available_pct();
        if self.total_bytes == 0 || p < 2.0 {
            SpacePressure::Critical
        } else if p < 10.0 {
            SpacePressure::Low
        } else if p < 20.0 {
            SpacePressure::Watch
        } else {
            SpacePressure::Ok
        }
    }
    /// Inode exhaustion looks like a full disk with bytes to spare.
    pub fn inode_pressure(&self) -> Option<SpacePressure> {
        if self.inodes_total == 0 {
            return None;
        }
        let p = pct_of(self.inodes_available, self.inodes_total);
        Some(if p < 2.0 {
            SpacePressure::Critical
        } else if p < 10.0 {
            SpacePressure::Low
        } else if p < 20.0 {
            SpacePressure::Watch
        } else {
            SpacePressure::Ok
        })
    }
    pub fn summary(&self) -> String {
        format!(
            "{} used of {} ({} available)",
            human_bytes(self.used_bytes),
            human_bytes(self.total_bytes),
            human_bytes(self.available_bytes)
        )
    }
}

/// Live `statvfs(2)` for a path. Linux/64-bit only; `None`
/// elsewhere or on error, so callers show "unknown".
pub fn probe_statvfs(path: &Path) -> Option<StatVfsRaw> {
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        // glibc/musl `struct statvfs` begins with unsigned-long
        // fields f_bsize, f_frsize, f_blocks, f_bfree, f_bavail,
        // f_files, f_ffree, f_favail, f_fsid, f_flag, f_namemax.
        // Only those are read; the buffer is oversized so either
        // libc's full struct fits. (Same approach as diskmgr.)
        #[repr(C)]
        struct Statvfs {
            fields: [u64; 16],
        }
        extern "C" {
            fn statvfs(path: *const std::os::raw::c_char, buf: *mut Statvfs) -> i32;
        }
        let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut buf = Statvfs { fields: [0; 16] };
        if unsafe { statvfs(cpath.as_ptr(), &mut buf) } != 0 {
            return None;
        }
        let f = buf.fields;
        // Sanity: a layout mismatch must read as "unknown".
        if f[0] == 0 || f[2] == 0 || f[3] > f[2] {
            return None;
        }
        Some(StatVfsRaw {
            block_size: f[0],
            fragment_size: f[1],
            blocks: f[2],
            blocks_free: f[3],
            blocks_available: f[4],
            files: f[5],
            files_free: f[6],
            files_available: f[7],
            name_max: f[10],
        })
    }
    #[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
    {
        let _ = path;
        None
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Volume {
    pub mount: MountEntry,
    pub usage: Option<VolumeUsage>,
}

impl Volume {
    pub fn label(&self) -> String {
        format!(
            "{} · {} · {}",
            self.mount.display_name(),
            self.mount.mount_point,
            self.mount.fs_type
        )
    }
}

/// Read the live system: `/proc/mounts` + statvfs per visible
/// volume. Empty (not guessed) where `/proc/mounts` is absent.
pub fn sample_volumes(include_tmpfs: bool) -> Vec<Volume> {
    let Ok(text) = std::fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    visible_volumes(&parse_proc_mounts(&text), include_tmpfs)
        .into_iter()
        .map(|mount| {
            let usage = probe_statvfs(Path::new(&mount.mount_point))
                .and_then(|raw| VolumeUsage::from_statvfs(&raw));
            Volume { mount, usage }
        })
        .collect()
}

// ---------- usage by category ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UsageCategory {
    Apps,
    Documents,
    Pictures,
    Videos,
    Music,
    Downloads,
    Desktop,
    TempAndCache,
    Trash,
    System,
    Other,
}

impl UsageCategory {
    pub const ALL: [UsageCategory; 11] = [
        UsageCategory::Apps,
        UsageCategory::Documents,
        UsageCategory::Pictures,
        UsageCategory::Videos,
        UsageCategory::Music,
        UsageCategory::Downloads,
        UsageCategory::Desktop,
        UsageCategory::TempAndCache,
        UsageCategory::Trash,
        UsageCategory::System,
        UsageCategory::Other,
    ];
    pub fn label(self) -> &'static str {
        match self {
            UsageCategory::Apps => "Installed apps",
            UsageCategory::Documents => "Documents",
            UsageCategory::Pictures => "Pictures",
            UsageCategory::Videos => "Videos",
            UsageCategory::Music => "Music",
            UsageCategory::Downloads => "Downloads",
            UsageCategory::Desktop => "Desktop",
            UsageCategory::TempAndCache => "Temporary files & cache",
            UsageCategory::Trash => "Trash",
            UsageCategory::System => "System",
            UsageCategory::Other => "Other",
        }
    }
    /// User content must never be auto-cleaned, only reported.
    pub fn is_user_content(self) -> bool {
        matches!(
            self,
            UsageCategory::Documents
                | UsageCategory::Pictures
                | UsageCategory::Videos
                | UsageCategory::Music
                | UsageCategory::Downloads
                | UsageCategory::Desktop
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CategoryUsage {
    pub category: UsageCategory,
    pub bytes: u64,
    pub file_count: u64,
}

impl Default for UsageCategory {
    fn default() -> Self {
        UsageCategory::Other
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CategoryBreakdown {
    /// Non-zero categories, largest first.
    pub entries: Vec<CategoryUsage>,
    pub accounted_bytes: u64,
    /// Volume used bytes no category claimed (may be 0).
    pub unaccounted_bytes: u64,
}

pub fn summarize_categories(
    usage: &[CategoryUsage],
    volume: Option<&VolumeUsage>,
) -> CategoryBreakdown {
    let mut merged: BTreeMap<UsageCategory, CategoryUsage> = BTreeMap::new();
    for u in usage {
        let e = merged.entry(u.category).or_insert(CategoryUsage {
            category: u.category,
            ..Default::default()
        });
        e.bytes = e.bytes.saturating_add(u.bytes);
        e.file_count = e.file_count.saturating_add(u.file_count);
    }
    let mut entries: Vec<CategoryUsage> = merged.into_values().filter(|e| e.bytes > 0).collect();
    entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.category.cmp(&b.category)));
    let accounted: u64 = entries.iter().map(|e| e.bytes).sum();
    CategoryBreakdown {
        unaccounted_bytes: volume
            .map(|v| v.used_bytes.saturating_sub(accounted))
            .unwrap_or(0),
        entries,
        accounted_bytes: accounted,
    }
}

impl CategoryBreakdown {
    pub fn share_pct(&self, e: &CategoryUsage) -> f32 {
        pct_of(e.bytes, self.accounted_bytes)
    }
}

// ---------- temporary files ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TempKind {
    SystemTemp,   // /tmp, /var/tmp
    UserCache,    // ~/.cache (general)
    BrowserCache, // ~/.cache/<browser>
    ThumbnailCache,
    Trash,        // ~/.local/share/Trash
    Logs,         // /var/log, ~/.local/state/*/log
    CrashDumps,   // /var/crash, coredump dirs
    PackageCache, // /var/cache/apt|pacman|dnf, ~/.cache/pip etc.
    Other,
}

impl TempKind {
    pub fn label(self) -> &'static str {
        match self {
            TempKind::SystemTemp => "System temporary files",
            TempKind::UserCache => "App cache",
            TempKind::BrowserCache => "Browser cache",
            TempKind::ThumbnailCache => "Thumbnail cache",
            TempKind::Trash => "Trash",
            TempKind::Logs => "Log files",
            TempKind::CrashDumps => "Crash dumps",
            TempKind::PackageCache => "Package cache",
            TempKind::Other => "Other temporary files",
        }
    }
    /// Safe to clear without asking about each file (age still applies).
    pub fn is_regenerable(self) -> bool {
        matches!(
            self,
            TempKind::SystemTemp
                | TempKind::UserCache
                | TempKind::BrowserCache
                | TempKind::ThumbnailCache
                | TempKind::PackageCache
                | TempKind::CrashDumps
        )
    }
}

/// Classify a path as a known temp/cache/trash location, or `None`
/// (not ours to clean). `home` enables the per-user locations.
pub fn classify_temp_path(path: &Path, home: Option<&Path>) -> Option<TempKind> {
    let p = path.to_string_lossy().replace('\\', "/");
    let under = |root: &str| p == root || p.starts_with(&format!("{root}/"));
    if under("/var/cache/apt") || under("/var/cache/pacman") || under("/var/cache/dnf") {
        return Some(TempKind::PackageCache);
    }
    if under("/var/crash") || under("/var/lib/systemd/coredump") {
        return Some(TempKind::CrashDumps);
    }
    if under("/var/log") {
        return Some(TempKind::Logs);
    }
    if under("/tmp") || under("/var/tmp") {
        return Some(TempKind::SystemTemp);
    }
    if let Some(home) = home {
        let h = home.to_string_lossy().replace('\\', "/");
        let h = h.trim_end_matches('/');
        let rel = p.strip_prefix(h)?.strip_prefix('/')?;
        let seg: Vec<&str> = rel.split('/').collect();
        return match seg.as_slice() {
            [".local", "share", "Trash", ..] => Some(TempKind::Trash),
            [".cache", "thumbnails", ..] => Some(TempKind::ThumbnailCache),
            [".cache", app, ..]
                if matches!(
                    *app,
                    "mozilla"
                        | "chromium"
                        | "google-chrome"
                        | "BraveSoftware"
                        | "vivaldi"
                        | "microsoft-edge"
                ) =>
            {
                Some(TempKind::BrowserCache)
            }
            [".cache", app, ..] if matches!(*app, "pip" | "yarn" | "pnpm" | "cargo") => {
                Some(TempKind::PackageCache)
            }
            [".cache", ..] => Some(TempKind::UserCache),
            [".local", "state", _, "log", ..] => Some(TempKind::Logs),
            _ => None,
        };
    }
    None
}

#[derive(Clone, Debug, PartialEq)]
pub struct TempEntry {
    pub path: PathBuf,
    pub bytes: u64,
    /// Unix seconds; `None` = unknown age (never auto-deleted).
    pub modified_unix: Option<i64>,
    pub is_symlink: bool,
    pub is_dir: bool,
    pub kind: TempKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TempPolicy {
    pub min_age_secs: i64,
    /// Directories are planned only when the caller scanned them
    /// recursively and vouches for the contents.
    pub allow_dirs: bool,
}

impl Default for TempPolicy {
    fn default() -> Self {
        TempPolicy {
            min_age_secs: 7 * 86_400,
            allow_dirs: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    TooRecent,
    Symlink,
    UnknownAge,
    FutureTimestamp,
    Directory,
    /// The temp root itself (`/tmp`, `~/.cache`) or `/`.
    RootItself,
    NotTempLocation,
}

impl SkipReason {
    pub fn label(self) -> &'static str {
        match self {
            SkipReason::TooRecent => "too recent",
            SkipReason::Symlink => "symlink (not followed)",
            SkipReason::UnknownAge => "unknown age",
            SkipReason::FutureTimestamp => "timestamp in the future",
            SkipReason::Directory => "directory (not scanned)",
            SkipReason::RootItself => "temp root itself",
            SkipReason::NotTempLocation => "not a temp location",
        }
    }
}

fn is_temp_root(path: &Path, home: Option<&Path>) -> bool {
    let p = path.to_string_lossy();
    if matches!(
        p.as_ref(),
        "/" | "/tmp" | "/var/tmp" | "/var/log" | "/var/cache"
    ) {
        return true;
    }
    if let Some(h) = home {
        return [".cache", ".local/share/Trash", ".cache/thumbnails"]
            .iter()
            .any(|r| path == h.join(r));
    }
    false
}

/// Why an entry may not be auto-cleaned, or `Ok(())` if it may.
/// This is a plan check only; deletion itself is the caller's job
/// and must re-check (TOCTOU) before unlinking.
pub fn temp_eligible(
    e: &TempEntry,
    now_unix: i64,
    policy: &TempPolicy,
    home: Option<&Path>,
) -> Result<(), SkipReason> {
    if e.path.components().count() <= 1 || is_temp_root(&e.path, home) {
        return Err(SkipReason::RootItself);
    }
    if classify_temp_path(&e.path, home).is_none() {
        return Err(SkipReason::NotTempLocation);
    }
    if e.is_symlink {
        return Err(SkipReason::Symlink);
    }
    if e.is_dir && !policy.allow_dirs {
        return Err(SkipReason::Directory);
    }
    match e.modified_unix {
        None => Err(SkipReason::UnknownAge),
        Some(m) if m > now_unix => Err(SkipReason::FutureTimestamp),
        Some(m) if now_unix - m < policy.min_age_secs.max(0) => Err(SkipReason::TooRecent),
        Some(_) => Ok(()),
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TempPlan {
    pub eligible: Vec<TempEntry>,
    pub reclaimable_bytes: u64,
    /// (reason, count, bytes) for everything held back.
    pub skipped: Vec<(SkipReason, u64, u64)>,
    pub by_kind: Vec<(TempKind, u64, u64)>, // kind, count, bytes (eligible)
}

pub fn plan_temp_cleanup(
    entries: &[TempEntry],
    now_unix: i64,
    policy: &TempPolicy,
    home: Option<&Path>,
) -> TempPlan {
    let mut plan = TempPlan::default();
    let mut skipped: BTreeMap<&'static str, (SkipReason, u64, u64)> = BTreeMap::new();
    let mut kinds: BTreeMap<&'static str, (TempKind, u64, u64)> = BTreeMap::new();
    for e in entries {
        match temp_eligible(e, now_unix, policy, home) {
            Ok(()) => {
                plan.reclaimable_bytes = plan.reclaimable_bytes.saturating_add(e.bytes);
                let k = kinds.entry(e.kind.label()).or_insert((e.kind, 0, 0));
                k.1 += 1;
                k.2 = k.2.saturating_add(e.bytes);
                plan.eligible.push(e.clone());
            }
            Err(reason) => {
                let s = skipped.entry(reason.label()).or_insert((reason, 0, 0));
                s.1 += 1;
                s.2 = s.2.saturating_add(e.bytes);
            }
        }
    }
    plan.eligible.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    plan.skipped = skipped.into_values().collect();
    plan.by_kind = kinds.into_values().collect();
    plan.by_kind.sort_by(|a, b| b.2.cmp(&a.2));
    plan
}

// ---------- cleanup recommendations ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    /// Regenerable; clearing loses nothing.
    Safe,
    /// Probably fine, but a human should glance first.
    Review,
    /// User content; never auto-delete.
    Caution,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::Safe => "Safe",
            Risk::Review => "Review first",
            Risk::Caution => "Your files",
        }
    }
}

/// What a scan found. All byte counts are measured by the caller;
/// this model only turns them into recommendations.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CleanupScan {
    pub temp_bytes: u64,
    pub cache_bytes: u64,
    pub thumbnail_bytes: u64,
    pub trash_bytes: u64,
    pub log_bytes: u64,
    pub crash_dump_bytes: u64,
    pub package_cache_bytes: u64,
    pub old_downloads_bytes: u64,
    pub old_downloads_count: u64,
    pub large_files_bytes: u64,
    pub large_files_count: u64,
    pub duplicate_bytes: u64,
    pub duplicate_count: u64,
    pub volume: Option<VolumeUsage>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Recommendation {
    pub id: &'static str,
    pub title: String,
    pub detail: String,
    pub reclaimable_bytes: u64,
    pub risk: Risk,
    pub action: AgentAction,
    /// Higher = do first (bytes, boosted when space is critical).
    pub priority: u64,
}

impl Recommendation {
    pub fn requires_confirmation(&self) -> bool {
        self.risk != Risk::Safe || self.action.always_requires_confirmation()
    }
}

pub const DEFAULT_MIN_RECOMMEND_BYTES: u64 = 100 * 1024 * 1024;

/// Recommendations at or above `min_bytes`, largest first. User
/// content (old downloads, large files, duplicates) is only ever
/// *reported* with `Risk::Caution`; it is never marked safe.
pub fn cleanup_recommendations(scan: &CleanupScan, min_bytes: u64) -> Vec<Recommendation> {
    let critical = scan
        .volume
        .map(|v| v.pressure() == SpacePressure::Critical)
        .unwrap_or(false);
    // When the disk is critical, surface smaller wins too.
    let floor = if critical { min_bytes / 10 } else { min_bytes };
    let mut out = Vec::new();
    let mut push = |id, title: &str, detail: String, bytes: u64, risk, action| {
        if bytes >= floor && bytes > 0 {
            out.push(Recommendation {
                id,
                title: title.to_string(),
                detail,
                reclaimable_bytes: bytes,
                risk,
                action,
                priority: if critical {
                    bytes.saturating_mul(2)
                } else {
                    bytes
                },
            });
        }
    };
    push(
        "cleanup.temp",
        "Temporary files",
        "Files in /tmp and app temp folders; apps recreate them.".into(),
        scan.temp_bytes,
        Risk::Safe,
        AgentAction::DeleteTempFiles,
    );
    push(
        "cleanup.cache",
        "App & browser cache",
        "Cached data apps can rebuild; first launch may be slower.".into(),
        scan.cache_bytes,
        Risk::Safe,
        AgentAction::DeleteTempFiles,
    );
    push(
        "cleanup.thumbnails",
        "Thumbnail cache",
        "Preview images; regenerated as you browse folders.".into(),
        scan.thumbnail_bytes,
        Risk::Safe,
        AgentAction::DeleteTempFiles,
    );
    push(
        "cleanup.trash",
        "Empty the Trash",
        "Files already deleted once; emptying is permanent.".into(),
        scan.trash_bytes,
        Risk::Review,
        AgentAction::EmptyTrash,
    );
    push(
        "cleanup.logs",
        "Old log files",
        "System and app logs beyond the retention window.".into(),
        scan.log_bytes,
        Risk::Review,
        AgentAction::DeleteTempFiles,
    );
    push(
        "cleanup.crash_dumps",
        "Crash dumps",
        "Core dumps from crashed apps; only useful for debugging.".into(),
        scan.crash_dump_bytes,
        Risk::Safe,
        AgentAction::DeleteTempFiles,
    );
    push(
        "cleanup.package_cache",
        "Package cache",
        "Downloaded package files; re-downloaded if reinstalled.".into(),
        scan.package_cache_bytes,
        Risk::Safe,
        AgentAction::ClearPackageCache,
    );
    push(
        "cleanup.old_downloads",
        "Old downloads",
        format!(
            "{} file(s) in Downloads untouched for a long time. \
             These are your files; review before deleting.",
            scan.old_downloads_count
        ),
        scan.old_downloads_bytes,
        Risk::Caution,
        AgentAction::DeleteDownloads,
    );
    push(
        "cleanup.large_files",
        "Large files",
        format!(
            "{} very large file(s). Review each one; nothing is \
             deleted automatically.",
            scan.large_files_count
        ),
        scan.large_files_bytes,
        Risk::Caution,
        AgentAction::DeleteLargeFiles,
    );
    push(
        "cleanup.duplicates",
        "Duplicate files",
        format!(
            "{} duplicate copy/copies. Keep at least one of each; \
             review before deleting.",
            scan.duplicate_count
        ),
        scan.duplicate_bytes,
        Risk::Caution,
        AgentAction::DeleteDuplicates,
    );
    out.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.id.cmp(b.id)));
    out
}

/// (safe-to-clear bytes, needs-review bytes) across recommendations.
pub fn reclaimable_totals(recs: &[Recommendation]) -> (u64, u64) {
    let mut safe = 0u64;
    let mut review = 0u64;
    for r in recs {
        if r.requires_confirmation() {
            review = review.saturating_add(r.reclaimable_bytes);
        } else {
            safe = safe.saturating_add(r.reclaimable_bytes);
        }
    }
    (safe, review)
}

// ---------- Storage Sense (automatic cleanup) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cadence {
    Daily,
    Weekly,
    Monthly,
    LowSpaceOnly,
}

impl Cadence {
    pub fn label(self) -> &'static str {
        match self {
            Cadence::Daily => "Every day",
            Cadence::Weekly => "Every week",
            Cadence::Monthly => "Every month",
            Cadence::LowSpaceOnly => "Only when space is low",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Cadence::Daily => "daily",
            Cadence::Weekly => "weekly",
            Cadence::Monthly => "monthly",
            Cadence::LowSpaceOnly => "low-space",
        }
    }
    pub fn from_str(s: &str) -> Option<Cadence> {
        match s.trim().to_ascii_lowercase().as_str() {
            "daily" => Some(Cadence::Daily),
            "weekly" => Some(Cadence::Weekly),
            "monthly" => Some(Cadence::Monthly),
            "low-space" | "lowspace" | "low_space" => Some(Cadence::LowSpaceOnly),
            _ => None,
        }
    }
    fn interval_secs(self) -> Option<i64> {
        match self {
            Cadence::Daily => Some(86_400),
            Cadence::Weekly => Some(7 * 86_400),
            Cadence::Monthly => Some(30 * 86_400),
            Cadence::LowSpaceOnly => None,
        }
    }
}

/// Automatic cleanup preferences. `None` day counts mean "never".
/// Downloads default to never: they are user files.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StorageSense {
    pub enabled: bool,
    pub cadence: Cadence,
    pub delete_temp_after_days: Option<u32>,
    pub empty_trash_after_days: Option<u32>,
    pub delete_downloads_after_days: Option<u32>,
    pub clean_package_cache: bool,
    /// Notify (and wait) before a scheduled run deletes anything.
    pub notify_before: bool,
    /// Available-space % at/below which a run triggers early.
    pub low_space_threshold_pct: u8,
}

impl Default for StorageSense {
    fn default() -> Self {
        StorageSense {
            enabled: false,
            cadence: Cadence::Weekly,
            delete_temp_after_days: Some(30),
            empty_trash_after_days: Some(30),
            delete_downloads_after_days: None,
            clean_package_cache: false,
            notify_before: true,
            low_space_threshold_pct: 10,
        }
    }
}

impl StorageSense {
    pub fn any_action_enabled(&self) -> bool {
        self.delete_temp_after_days.is_some()
            || self.empty_trash_after_days.is_some()
            || self.delete_downloads_after_days.is_some()
            || self.clean_package_cache
    }
    /// Due? Low space overrides the schedule; a clock that went
    /// backwards never triggers a run.
    pub fn should_run(
        &self,
        now_unix: i64,
        last_run_unix: Option<i64>,
        available_pct: Option<f32>,
    ) -> bool {
        if !self.enabled || !self.any_action_enabled() {
            return false;
        }
        if let Some(p) = available_pct {
            if p <= self.low_space_threshold_pct as f32 {
                return true;
            }
        }
        match (self.cadence.interval_secs(), last_run_unix) {
            (None, _) => false, // low-space only, and space is fine
            (Some(_), None) => true,
            (Some(interval), Some(last)) => now_unix >= last && now_unix - last >= interval,
        }
    }
    pub fn temp_policy(&self) -> Option<TempPolicy> {
        self.delete_temp_after_days.map(|d| TempPolicy {
            min_age_secs: d as i64 * 86_400,
            allow_dirs: false,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlannedAction {
    pub action: AgentAction,
    pub bytes: u64,
    pub requires_confirmation: bool,
}

/// What a Storage Sense run would do, given a scan. Downloads are
/// always confirmation-gated even when a day count is set.
pub fn storage_sense_plan(sense: &StorageSense, scan: &CleanupScan) -> Vec<PlannedAction> {
    let mut out = Vec::new();
    if !sense.enabled {
        return out;
    }
    let confirm = sense.notify_before;
    if sense.delete_temp_after_days.is_some() {
        let bytes = scan
            .temp_bytes
            .saturating_add(scan.cache_bytes)
            .saturating_add(scan.thumbnail_bytes)
            .saturating_add(scan.crash_dump_bytes);
        if bytes > 0 {
            out.push(PlannedAction {
                action: AgentAction::DeleteTempFiles,
                bytes,
                requires_confirmation: confirm,
            });
        }
    }
    if sense.empty_trash_after_days.is_some() && scan.trash_bytes > 0 {
        out.push(PlannedAction {
            action: AgentAction::EmptyTrash,
            bytes: scan.trash_bytes,
            requires_confirmation: confirm,
        });
    }
    if sense.clean_package_cache && scan.package_cache_bytes > 0 {
        out.push(PlannedAction {
            action: AgentAction::ClearPackageCache,
            bytes: scan.package_cache_bytes,
            requires_confirmation: confirm,
        });
    }
    if sense.delete_downloads_after_days.is_some() && scan.old_downloads_bytes > 0 {
        out.push(PlannedAction {
            action: AgentAction::DeleteDownloads,
            bytes: scan.old_downloads_bytes,
            requires_confirmation: true, // user files: always
        });
    }
    out
}

// ---------- save locations ("where new content is saved") ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SaveKind {
    Apps,
    Documents,
    Pictures,
    Music,
    Videos,
    Downloads,
    Screenshots,
    OfflineContent,
}

impl SaveKind {
    pub const ALL: [SaveKind; 8] = [
        SaveKind::Apps,
        SaveKind::Documents,
        SaveKind::Pictures,
        SaveKind::Music,
        SaveKind::Videos,
        SaveKind::Downloads,
        SaveKind::Screenshots,
        SaveKind::OfflineContent,
    ];
    pub fn label(self) -> &'static str {
        match self {
            SaveKind::Apps => "New apps",
            SaveKind::Documents => "New documents",
            SaveKind::Pictures => "New pictures",
            SaveKind::Music => "New music",
            SaveKind::Videos => "New videos",
            SaveKind::Downloads => "New downloads",
            SaveKind::Screenshots => "Screenshots",
            SaveKind::OfflineContent => "Offline content",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            SaveKind::Apps => "apps",
            SaveKind::Documents => "documents",
            SaveKind::Pictures => "pictures",
            SaveKind::Music => "music",
            SaveKind::Videos => "videos",
            SaveKind::Downloads => "downloads",
            SaveKind::Screenshots => "screenshots",
            SaveKind::OfflineContent => "offline",
        }
    }
    pub fn from_key(s: &str) -> Option<SaveKind> {
        SaveKind::ALL.iter().copied().find(|k| k.key() == s.trim())
    }
    fn default_subdir(self) -> &'static str {
        match self {
            SaveKind::Apps => ".local/share/applications-data",
            SaveKind::Documents => "Documents",
            SaveKind::Pictures => "Pictures",
            SaveKind::Music => "Music",
            SaveKind::Videos => "Videos",
            SaveKind::Downloads => "Downloads",
            SaveKind::Screenshots => "Pictures/Screenshots",
            SaveKind::OfflineContent => ".local/share/offline",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SaveLocations {
    assignments: BTreeMap<SaveKind, PathBuf>,
}

impl SaveLocations {
    pub fn defaults_for_home(home: &Path) -> SaveLocations {
        SaveLocations {
            assignments: SaveKind::ALL
                .iter()
                .map(|k| (*k, home.join(k.default_subdir())))
                .collect(),
        }
    }
    pub fn get(&self, kind: SaveKind) -> Option<&Path> {
        self.assignments.get(&kind).map(PathBuf::as_path)
    }
    /// Set after validation; on error the old value is kept.
    pub fn set(&mut self, kind: SaveKind, base: PathBuf, volumes: &[Volume]) -> Result<(), String> {
        validate_save_path(&base, volumes)?;
        self.assignments.insert(kind, base);
        Ok(())
    }
    pub fn iter(&self) -> impl Iterator<Item = (SaveKind, &Path)> {
        self.assignments.iter().map(|(k, v)| (*k, v.as_path()))
    }
}

const SYSTEM_DIRS: [&str; 10] = [
    "/etc", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys", "/dev", "/run", "/var/lib",
];

/// A save location must be absolute, free of `..`, outside system
/// directories, and on a known writable non-pseudo volume with at
/// least some space available. (Existence/creatability is checked
/// by the caller at apply time; this is the model-level gate.)
pub fn validate_save_path(base: &Path, volumes: &[Volume]) -> Result<(), String> {
    if !base.is_absolute() {
        return Err(format!("{} is not an absolute path", base.display()));
    }
    if base.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{} contains '..'", base.display()));
    }
    if SYSTEM_DIRS.iter().any(|d| base.starts_with(d)) {
        return Err(format!("{} is a system directory", base.display()));
    }
    let mounts: Vec<MountEntry> = volumes.iter().map(|v| v.mount.clone()).collect();
    let Some(mount) = mount_for_path(&mounts, base) else {
        return Err(format!("no known volume contains {}", base.display()));
    };
    if mount.is_pseudo() {
        return Err(format!("{} is on a system filesystem", base.display()));
    }
    if mount.read_only() {
        return Err(format!(
            "{} is on read-only volume {}",
            base.display(),
            mount.mount_point
        ));
    }
    if let Some(v) = volumes
        .iter()
        .find(|v| v.mount.mount_point == mount.mount_point)
    {
        if let Some(u) = &v.usage {
            if u.available_bytes == 0 {
                return Err(format!("volume {} is full", mount.mount_point));
            }
        }
    }
    Ok(())
}

// ---------- disks links / external tools ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskLinkKind {
    OpenInFiles,
    DiskUtility,
    PartitionManager,
    SmartHealth,
    Format,
    Eject,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DiskLink {
    pub kind: DiskLinkKind,
    pub label: String,
    pub description: String,
    /// External program to launch, if any (never a shell string).
    pub command: Option<String>,
    pub mount_point: String,
    pub requires_admin: bool,
    pub destructive: bool,
}

/// Command names we will ever suggest launching: bare names only,
/// no paths, flags, or shell metacharacters.
pub fn is_safe_command_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Links for one volume, given which external tools are installed.
/// Format is only ever a link into a disk utility (with admin +
/// destructive flags for the UI to warn on); Crabby never builds a
/// `mkfs` command itself.
pub fn disk_links(volume: &Volume, available_tools: &[&str]) -> Vec<DiskLink> {
    let mp = volume.mount.mount_point.clone();
    let has = |t: &str| available_tools.contains(&t) && is_safe_command_name(t);
    let mut out = vec![DiskLink {
        kind: DiskLinkKind::OpenInFiles,
        label: "Open in Files".into(),
        description: format!("Browse {mp}"),
        command: Some("crabbyfiles".into()),
        mount_point: mp.clone(),
        requires_admin: false,
        destructive: false,
    }];
    if has("gnome-disks") {
        out.push(DiskLink {
            kind: DiskLinkKind::DiskUtility,
            label: "Disk utility".into(),
            description: "Volumes, SMART data, benchmarks (GNOME Disks)".into(),
            command: Some("gnome-disks".into()),
            mount_point: mp.clone(),
            requires_admin: false,
            destructive: false,
        });
        out.push(DiskLink {
            kind: DiskLinkKind::SmartHealth,
            label: "Drive health (SMART)".into(),
            description: "Self-test and attributes in GNOME Disks".into(),
            command: Some("gnome-disks".into()),
            mount_point: mp.clone(),
            requires_admin: false,
            destructive: false,
        });
        out.push(DiskLink {
            kind: DiskLinkKind::Format,
            label: "Format…".into(),
            description: "Erases the volume. Opens GNOME Disks; \
                          Crabby does not format directly."
                .into(),
            command: Some("gnome-disks".into()),
            mount_point: mp.clone(),
            requires_admin: true,
            destructive: true,
        });
    } else if has("partitionmanager") {
        out.push(DiskLink {
            kind: DiskLinkKind::PartitionManager,
            label: "Partition manager".into(),
            description: "Partitions and filesystems (KDE Partition Manager)".into(),
            command: Some("partitionmanager".into()),
            mount_point: mp.clone(),
            requires_admin: true,
            destructive: false,
        });
        out.push(DiskLink {
            kind: DiskLinkKind::Format,
            label: "Format…".into(),
            description: "Erases the volume. Opens KDE Partition \
                          Manager; Crabby does not format directly."
                .into(),
            command: Some("partitionmanager".into()),
            mount_point: mp.clone(),
            requires_admin: true,
            destructive: true,
        });
    }
    if has("smartctl") && !has("gnome-disks") {
        out.push(DiskLink {
            kind: DiskLinkKind::SmartHealth,
            label: "Drive health (SMART)".into(),
            description: "smartctl health summary".into(),
            command: Some("smartctl".into()),
            mount_point: mp.clone(),
            requires_admin: true,
            destructive: false,
        });
    }
    if volume.mount.is_removable_hint() && !volume.mount.read_only() {
        out.push(DiskLink {
            kind: DiskLinkKind::Eject,
            label: "Eject".into(),
            description: "Safely remove this volume".into(),
            command: has("udisksctl").then(|| "udisksctl".to_string()),
            mount_point: mp,
            requires_admin: false,
            destructive: false,
        });
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmartStatus {
    Passed,
    Failed,
    Unknown,
}

/// Parse the health line of `smartctl -H` output. Anything
/// unrecognised is `Unknown`, never assumed healthy.
pub fn parse_smart_health(text: &str) -> SmartStatus {
    for line in text.lines() {
        let l = line.to_ascii_lowercase();
        if l.contains("overall-health") || l.contains("smart health status") {
            // Whole-word result tokens only, failure first: a
            // substring scan read "FAILED! … has not passed" as
            // Passed because "passed" was checked first.
            let words: Vec<&str> = l
                .split(|c: char| !c.is_ascii_alphabetic())
                .filter(|w| !w.is_empty())
                .collect();
            if words.iter().any(|w| matches!(*w, "failed" | "failing")) {
                return SmartStatus::Failed;
            }
            let negated = words
                .windows(2)
                .any(|w| matches!(w[0], "not" | "never") && matches!(w[1], "passed" | "ok"));
            if !negated && words.iter().any(|w| matches!(*w, "passed" | "ok")) {
                return SmartStatus::Passed;
            }
            return SmartStatus::Unknown;
        }
    }
    SmartStatus::Unknown
}

// ---------- agent actions, permissions, audit ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    ScanVolumes,
    RecommendCleanup,
    DeleteTempFiles,
    EmptyTrash,
    ClearPackageCache,
    DeleteDownloads,
    DeleteLargeFiles,
    DeleteDuplicates,
    ChangeSaveLocation,
    EjectVolume,
    FormatVolume,
    PartitionDisk,
}

impl AgentAction {
    pub const ALL: [AgentAction; 12] = [
        AgentAction::ScanVolumes,
        AgentAction::RecommendCleanup,
        AgentAction::DeleteTempFiles,
        AgentAction::EmptyTrash,
        AgentAction::ClearPackageCache,
        AgentAction::DeleteDownloads,
        AgentAction::DeleteLargeFiles,
        AgentAction::DeleteDuplicates,
        AgentAction::ChangeSaveLocation,
        AgentAction::EjectVolume,
        AgentAction::FormatVolume,
        AgentAction::PartitionDisk,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AgentAction::ScanVolumes => "Scan volumes",
            AgentAction::RecommendCleanup => "Recommend cleanup",
            AgentAction::DeleteTempFiles => "Delete temporary files",
            AgentAction::EmptyTrash => "Empty Trash",
            AgentAction::ClearPackageCache => "Clear package cache",
            AgentAction::DeleteDownloads => "Delete old downloads",
            AgentAction::DeleteLargeFiles => "Delete large files",
            AgentAction::DeleteDuplicates => "Delete duplicates",
            AgentAction::ChangeSaveLocation => "Change save location",
            AgentAction::EjectVolume => "Eject volume",
            AgentAction::FormatVolume => "Format volume",
            AgentAction::PartitionDisk => "Partition disk",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            AgentAction::ScanVolumes => "scan",
            AgentAction::RecommendCleanup => "recommend",
            AgentAction::DeleteTempFiles => "delete_temp",
            AgentAction::EmptyTrash => "empty_trash",
            AgentAction::DeleteDownloads => "delete_downloads",
            AgentAction::DeleteLargeFiles => "delete_large",
            AgentAction::DeleteDuplicates => "delete_duplicates",
            AgentAction::ChangeSaveLocation => "change_save_location",
            AgentAction::EjectVolume => "eject",
            AgentAction::FormatVolume => "format",
            AgentAction::PartitionDisk => "partition",
            AgentAction::ClearPackageCache => "clear_package_cache",
        }
    }
    pub fn from_key(s: &str) -> Option<AgentAction> {
        AgentAction::ALL
            .iter()
            .copied()
            .find(|a| a.key() == s.trim())
    }
    pub fn risk(self) -> Risk {
        match self {
            AgentAction::ScanVolumes
            | AgentAction::RecommendCleanup
            | AgentAction::DeleteTempFiles
            | AgentAction::ClearPackageCache => Risk::Safe,
            AgentAction::EmptyTrash
            | AgentAction::ChangeSaveLocation
            | AgentAction::EjectVolume => Risk::Review,
            AgentAction::DeleteDownloads
            | AgentAction::DeleteLargeFiles
            | AgentAction::DeleteDuplicates
            | AgentAction::FormatVolume
            | AgentAction::PartitionDisk => Risk::Caution,
        }
    }
    /// Deletes user content or is irreversible.
    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            AgentAction::DeleteDownloads
                | AgentAction::DeleteLargeFiles
                | AgentAction::DeleteDuplicates
                | AgentAction::FormatVolume
                | AgentAction::PartitionDisk
        )
    }
    /// An agent may never do this, whatever the config says.
    pub fn agent_forbidden(self) -> bool {
        matches!(self, AgentAction::FormatVolume | AgentAction::PartitionDisk)
    }
    pub fn always_requires_confirmation(self) -> bool {
        self.is_destructive()
            || matches!(
                self,
                AgentAction::EmptyTrash | AgentAction::ChangeSaveLocation
            )
    }
    pub fn deletes_bytes(self) -> bool {
        matches!(
            self,
            AgentAction::DeleteTempFiles
                | AgentAction::EmptyTrash
                | AgentAction::ClearPackageCache
                | AgentAction::DeleteDownloads
                | AgentAction::DeleteLargeFiles
                | AgentAction::DeleteDuplicates
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Deny,
    Ask,
    Allow,
}

impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Deny => "deny",
            Permission::Ask => "ask",
            Permission::Allow => "allow",
        }
    }
    pub fn from_str(s: &str) -> Option<Permission> {
        match s.trim().to_ascii_lowercase().as_str() {
            "deny" => Some(Permission::Deny),
            "ask" => Some(Permission::Ask),
            "allow" => Some(Permission::Allow),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgentPolicy {
    permissions: BTreeMap<AgentAction, Permission>,
    /// Cap on bytes one unattended (Allow) deletion may reclaim.
    pub max_auto_delete_bytes: u64,
    pub require_audit: bool,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        let mut permissions = BTreeMap::new();
        for a in AgentAction::ALL {
            permissions.insert(
                a,
                match a {
                    AgentAction::ScanVolumes | AgentAction::RecommendCleanup => Permission::Allow,
                    AgentAction::FormatVolume | AgentAction::PartitionDisk => Permission::Deny,
                    _ => Permission::Ask,
                },
            );
        }
        AgentPolicy {
            permissions,
            max_auto_delete_bytes: 1024 * 1024 * 1024,
            require_audit: true,
        }
    }
}

impl AgentPolicy {
    pub fn permission(&self, action: AgentAction) -> Permission {
        self.permissions
            .get(&action)
            .copied()
            .unwrap_or(Permission::Ask)
    }
    pub fn set_permission(&mut self, action: AgentAction, p: Permission) {
        self.permissions.insert(action, p);
    }
    pub fn iter(&self) -> impl Iterator<Item = (AgentAction, Permission)> + '_ {
        AgentAction::ALL.iter().map(|a| (*a, self.permission(*a)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionOutcome {
    Allowed,
    NeedsConfirmation,
    Denied,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub outcome: DecisionOutcome,
    pub reason: String,
}

/// Gate one agent action. `user_confirmed` means the user approved
/// this specific action (with its byte count) in the UI.
/// Rules, in order: forbidden actions are always denied to an
/// agent; Deny blocks the agent (user does it manually); Allow is
/// downgraded to Ask for destructive/always-confirm actions and
/// when the byte cap is exceeded; Ask needs confirmation.
pub fn authorize(
    policy: &AgentPolicy,
    action: AgentAction,
    bytes: u64,
    user_confirmed: bool,
) -> Decision {
    let deny = |reason: &str| Decision {
        outcome: DecisionOutcome::Denied,
        reason: reason.to_string(),
    };
    if action.agent_forbidden() {
        return deny("agents may never format or partition disks; use a disk utility manually");
    }
    match policy.permission(action) {
        Permission::Deny => deny("permission is deny; the user must do this manually"),
        Permission::Ask => {
            if user_confirmed {
                Decision {
                    outcome: DecisionOutcome::Allowed,
                    reason: "user confirmed".into(),
                }
            } else {
                Decision {
                    outcome: DecisionOutcome::NeedsConfirmation,
                    reason: "permission is ask".into(),
                }
            }
        }
        Permission::Allow => {
            if action.always_requires_confirmation() && !user_confirmed {
                Decision {
                    outcome: DecisionOutcome::NeedsConfirmation,
                    reason: "this action always requires confirmation".into(),
                }
            } else if action.deletes_bytes()
                && bytes > policy.max_auto_delete_bytes
                && !user_confirmed
            {
                Decision {
                    outcome: DecisionOutcome::NeedsConfirmation,
                    reason: format!(
                        "{} exceeds the {} unattended-deletion cap",
                        human_bytes(bytes),
                        human_bytes(policy.max_auto_delete_bytes)
                    ),
                }
            } else {
                Decision {
                    outcome: DecisionOutcome::Allowed,
                    reason: "permission is allow".into(),
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub unix: i64,
    pub actor: String,
    pub action: AgentAction,
    pub target: String,
    pub bytes: u64,
    pub outcome: DecisionOutcome,
    pub detail: String,
}

fn audit_clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() || c == '\t' { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(256)
        .collect()
}

impl AuditEntry {
    /// One TSV line: unix, actor, action-key, target, bytes,
    /// outcome, detail. Control characters are neutralised so a
    /// crafted path cannot forge extra audit lines.
    pub fn to_line(&self) -> String {
        let outcome = match self.outcome {
            DecisionOutcome::Allowed => "allowed",
            DecisionOutcome::NeedsConfirmation => "needs-confirmation",
            DecisionOutcome::Denied => "denied",
        };
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.unix,
            audit_clean(&self.actor),
            self.action.key(),
            audit_clean(&self.target),
            self.bytes,
            outcome,
            audit_clean(&self.detail)
        )
    }
    pub fn parse_line(line: &str) -> Option<AuditEntry> {
        let f: Vec<&str> = line.trim_end_matches(['\n', '\r']).split('\t').collect();
        if f.len() != 7 {
            return None;
        }
        Some(AuditEntry {
            unix: f[0].parse().ok()?,
            actor: f[1].to_string(),
            action: AgentAction::from_key(f[2])?,
            target: f[3].to_string(),
            bytes: f[4].parse().ok()?,
            outcome: match f[5] {
                "allowed" => DecisionOutcome::Allowed,
                "needs-confirmation" => DecisionOutcome::NeedsConfirmation,
                "denied" => DecisionOutcome::Denied,
                _ => return None,
            },
            detail: f[6].to_string(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    pub max: usize,
}

impl Default for AuditLog {
    fn default() -> Self {
        AuditLog {
            entries: Vec::new(),
            max: 500,
        }
    }
}

impl AuditLog {
    pub fn record(&mut self, entry: AuditEntry) {
        self.entries.push(entry);
        let max = self.max.max(1);
        if self.entries.len() > max {
            self.entries.drain(..self.entries.len() - max);
        }
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    /// (allowed, needs-confirmation, denied, bytes reclaimed allowed)
    pub fn summary(&self) -> (u64, u64, u64, u64) {
        let (mut a, mut n, mut d, mut bytes) = (0, 0, 0, 0u64);
        for e in &self.entries {
            match e.outcome {
                DecisionOutcome::Allowed => {
                    a += 1;
                    if e.action.deletes_bytes() {
                        bytes = bytes.saturating_add(e.bytes);
                    }
                }
                DecisionOutcome::NeedsConfirmation => n += 1,
                DecisionOutcome::Denied => d += 1,
            }
        }
        (a, n, d, bytes)
    }
    pub fn to_text(&self) -> String {
        self.entries
            .iter()
            .map(|e| e.to_line())
            .collect::<Vec<_>>()
            .join("\n")
    }
    pub fn parse_text(text: &str) -> AuditLog {
        let mut log = AuditLog::default();
        for line in text.lines() {
            if let Some(e) = AuditEntry::parse_line(line) {
                log.record(e);
            }
        }
        log
    }
}

// ---------- persisted config + validation ----------

#[derive(Clone, Debug, PartialEq)]
pub struct StorageSettings {
    pub sense: StorageSense,
    pub save_locations: SaveLocations,
    pub agent: AgentPolicy,
    pub low_space_warn_pct: u8,
    pub cleanup_min_recommend_bytes: u64,
    pub show_system_volumes: bool,
}

impl StorageSettings {
    pub fn defaults_for_home(home: &Path) -> StorageSettings {
        StorageSettings {
            sense: StorageSense::default(),
            save_locations: SaveLocations::defaults_for_home(home),
            agent: AgentPolicy::default(),
            low_space_warn_pct: 10,
            cleanup_min_recommend_bytes: DEFAULT_MIN_RECOMMEND_BYTES,
            show_system_volumes: false,
        }
    }

    /// Plain `key=value` text (same style as ShellConfig). Unknown
    /// keys and invalid values are ignored/fall back, never fatal.
    /// Day counts: `0` or `never` means never.
    pub fn parse(text: &str, home: &Path) -> StorageSettings {
        let mut s = StorageSettings::defaults_for_home(home);
        let days = |v: &str| -> Option<Option<u32>> {
            if v.eq_ignore_ascii_case("never") {
                return Some(None);
            }
            v.parse::<u32>().ok().map(|n| (n > 0).then_some(n))
        };
        let boolean = |v: &str| match v.to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" => Some(true),
            "false" | "no" | "off" => Some(false),
            _ => None,
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "storage_sense.enabled" => {
                    if let Some(b) = boolean(v) {
                        s.sense.enabled = b;
                    }
                }
                "storage_sense.cadence" => {
                    if let Some(c) = Cadence::from_str(v) {
                        s.sense.cadence = c;
                    }
                }
                "storage_sense.temp_days" => {
                    if let Some(d) = days(v) {
                        s.sense.delete_temp_after_days = d;
                    }
                }
                "storage_sense.trash_days" => {
                    if let Some(d) = days(v) {
                        s.sense.empty_trash_after_days = d;
                    }
                }
                "storage_sense.downloads_days" => {
                    if let Some(d) = days(v) {
                        s.sense.delete_downloads_after_days = d;
                    }
                }
                "storage_sense.package_cache" => {
                    if let Some(b) = boolean(v) {
                        s.sense.clean_package_cache = b;
                    }
                }
                "storage_sense.notify_before" => {
                    if let Some(b) = boolean(v) {
                        s.sense.notify_before = b;
                    }
                }
                "storage_sense.low_space_pct" => {
                    if let Ok(n) = v.parse::<u8>() {
                        s.sense.low_space_threshold_pct = n;
                    }
                }
                "storage.low_space_warn_pct" => {
                    if let Ok(n) = v.parse::<u8>() {
                        s.low_space_warn_pct = n;
                    }
                }
                "cleanup.min_recommend_bytes" => {
                    if let Ok(n) = v.parse::<u64>() {
                        s.cleanup_min_recommend_bytes = n;
                    }
                }
                "ui.show_system_volumes" => {
                    if let Some(b) = boolean(v) {
                        s.show_system_volumes = b;
                    }
                }
                "agent.max_auto_delete_bytes" => {
                    if let Ok(n) = v.parse::<u64>() {
                        s.agent.max_auto_delete_bytes = n;
                    }
                }
                "agent.require_audit" => {
                    if let Some(b) = boolean(v) {
                        s.agent.require_audit = b;
                    }
                }
                _ => {
                    if let Some(key) = k.strip_prefix("save.") {
                        if let Some(kind) = SaveKind::from_key(key) {
                            if !v.is_empty() {
                                // Stored as-is; validate() reports
                                // bad paths instead of dropping them.
                                s.save_locations.assignments.insert(kind, PathBuf::from(v));
                            }
                        }
                    } else if let Some(key) = k.strip_prefix("agent.") {
                        if let (Some(action), Some(p)) =
                            (AgentAction::from_key(key), Permission::from_str(v))
                        {
                            s.agent.set_permission(action, p);
                        }
                    }
                }
            }
        }
        s
    }

    pub fn to_text(&self) -> String {
        let days = |d: Option<u32>| d.map(|n| n.to_string()).unwrap_or_else(|| "never".into());
        let mut out = format!(
            "# Crabby storage settings\n\
             storage_sense.enabled={}\n\
             storage_sense.cadence={}\n\
             storage_sense.temp_days={}\n\
             storage_sense.trash_days={}\n\
             storage_sense.downloads_days={}\n\
             storage_sense.package_cache={}\n\
             storage_sense.notify_before={}\n\
             storage_sense.low_space_pct={}\n\
             storage.low_space_warn_pct={}\n\
             cleanup.min_recommend_bytes={}\n\
             ui.show_system_volumes={}\n\
             agent.max_auto_delete_bytes={}\n\
             agent.require_audit={}\n",
            self.sense.enabled,
            self.sense.cadence.as_str(),
            days(self.sense.delete_temp_after_days),
            days(self.sense.empty_trash_after_days),
            days(self.sense.delete_downloads_after_days),
            self.sense.clean_package_cache,
            self.sense.notify_before,
            self.sense.low_space_threshold_pct,
            self.low_space_warn_pct,
            self.cleanup_min_recommend_bytes,
            self.show_system_volumes,
            self.agent.max_auto_delete_bytes,
            self.agent.require_audit,
        );
        for (kind, path) in self.save_locations.iter() {
            out.push_str(&format!("save.{}={}\n", kind.key(), path.display()));
        }
        for (action, p) in self.agent.iter() {
            out.push_str(&format!("agent.{}={}\n", action.key(), p.as_str()));
        }
        out
    }

    /// Problems a human should see. Errors are unsafe/invalid
    /// values; warnings are legal but probably unintended.
    pub fn validate(&self, volumes: &[Volume]) -> Vec<ConfigIssue> {
        let mut issues: Vec<ConfigIssue> = Vec::new();
        macro_rules! err {
            ($key:expr, $msg:expr $(,)?) => {
                issues.push(ConfigIssue {
                    key: $key.to_string(),
                    severity: Severity::Error,
                    message: $msg,
                })
            };
        }
        macro_rules! warn {
            ($key:expr, $msg:expr $(,)?) => {
                issues.push(ConfigIssue {
                    key: $key.to_string(),
                    severity: Severity::Warning,
                    message: $msg,
                })
            };
        }
        for (action, p) in self.agent.iter() {
            if p == Permission::Allow && action.agent_forbidden() {
                err!(
                    &format!("agent.{}", action.key()),
                    format!("{} cannot be 'allow': agents never do this", action.label()),
                );
            } else if p == Permission::Allow && action.is_destructive() {
                err!(
                    &format!("agent.{}", action.key()),
                    format!(
                        "{} deletes user files and cannot be unattended 'allow'",
                        action.label()
                    ),
                );
            }
        }
        if !self.agent.require_audit {
            warn!(
                "agent.require_audit",
                "agent storage actions will not be audited".into(),
            );
        }
        if self.agent.max_auto_delete_bytes == 0
            && self
                .agent
                .iter()
                .any(|(a, p)| p == Permission::Allow && a.deletes_bytes())
        {
            warn!(
                "agent.max_auto_delete_bytes",
                "cap is 0, so every allowed deletion will ask first".into(),
            );
        }
        if self.agent.max_auto_delete_bytes > 100 * 1024 * 1024 * 1024 {
            warn!(
                "agent.max_auto_delete_bytes",
                format!(
                    "unattended-deletion cap is very large ({})",
                    human_bytes(self.agent.max_auto_delete_bytes)
                ),
            );
        }
        let day_ranges = [
            ("storage_sense.temp_days", self.sense.delete_temp_after_days),
            (
                "storage_sense.trash_days",
                self.sense.empty_trash_after_days,
            ),
            (
                "storage_sense.downloads_days",
                self.sense.delete_downloads_after_days,
            ),
        ];
        for (key, d) in day_ranges {
            if let Some(n) = d {
                if n > 3650 {
                    err!(key, format!("{n} days is out of range (1..=3650)"));
                }
            }
        }
        if let Some(n) = self.sense.delete_downloads_after_days {
            warn!(
                "storage_sense.downloads_days",
                format!(
                    "downloads older than {n} day(s) will be offered \
                     for deletion; they are your files"
                ),
            );
        }
        if self.sense.enabled && !self.sense.any_action_enabled() {
            warn!(
                "storage_sense.enabled",
                "Storage Sense is on but every cleanup action is off".into(),
            );
        }
        if !(1..=50).contains(&self.sense.low_space_threshold_pct) {
            err!("storage_sense.low_space_pct", "must be 1..=50".into());
        }
        if !(1..=50).contains(&self.low_space_warn_pct) {
            err!("storage.low_space_warn_pct", "must be 1..=50".into());
        }
        if self.cleanup_min_recommend_bytes > 10 * 1024 * 1024 * 1024 {
            warn!(
                "cleanup.min_recommend_bytes",
                "recommendation floor is over 10 GiB; most wins will be hidden".into(),
            );
        }
        for (kind, path) in self.save_locations.iter() {
            if let Err(e) = validate_save_path(path, volumes) {
                err!(&format!("save.{}", kind.key()), e);
            }
        }
        issues
    }

    /// Clamp/downgrade anything unsafe so a hand-edited config can
    /// never put the shell in a dangerous state. Save paths are
    /// left alone (validation reports them; silently moving a
    /// user's Documents folder would be worse).
    pub fn sanitized(mut self) -> StorageSettings {
        for (action, p) in self.agent.iter().collect::<Vec<_>>() {
            if p == Permission::Allow && (action.agent_forbidden() || action.is_destructive()) {
                self.agent.set_permission(
                    action,
                    if action.agent_forbidden() {
                        Permission::Deny
                    } else {
                        Permission::Ask
                    },
                );
            }
        }
        self.sense.low_space_threshold_pct = self.sense.low_space_threshold_pct.clamp(1, 50);
        self.low_space_warn_pct = self.low_space_warn_pct.clamp(1, 50);
        let clamp_days = |d: Option<u32>| d.map(|n| n.clamp(1, 3650));
        self.sense.delete_temp_after_days = clamp_days(self.sense.delete_temp_after_days);
        self.sense.empty_trash_after_days = clamp_days(self.sense.empty_trash_after_days);
        self.sense.delete_downloads_after_days = clamp_days(self.sense.delete_downloads_after_days);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ConfigIssue {
    pub key: String,
    pub severity: Severity,
    pub message: String,
}

// ---------- row model the shell renders ----------

#[derive(Clone, Debug, PartialEq)]
pub struct StorageRow {
    pub id: String,
    pub label: String,
    pub desc: String,
    pub value: String,
    /// 0..=1 usage bar fraction, when meaningful.
    pub frac: Option<f32>,
}

pub fn storage_rows(
    volumes: &[Volume],
    settings: &StorageSettings,
    scan: Option<&CleanupScan>,
) -> Vec<StorageRow> {
    let mut rows = Vec::new();
    for v in volumes {
        let (value, frac) = match &v.usage {
            Some(u) => (
                format!("{} · {}", u.summary(), u.pressure().label()),
                Some((u.used_pct() / 100.0).clamp(0.0, 1.0)),
            ),
            None => ("Usage unknown".to_string(), None),
        };
        rows.push(StorageRow {
            id: format!("storage.volume.{}", v.mount.mount_point),
            label: v.label(),
            desc: if v.mount.read_only() {
                "Read-only volume".into()
            } else if v.mount.is_network() {
                "Network volume".into()
            } else if v.mount.is_removable_hint() {
                "Removable volume".into()
            } else {
                "Local volume".into()
            },
            value,
            frac,
        });
    }
    if let Some(scan) = scan {
        let recs = cleanup_recommendations(scan, settings.cleanup_min_recommend_bytes);
        let (safe, review) = reclaimable_totals(&recs);
        rows.push(StorageRow {
            id: "storage.cleanup".into(),
            label: "Cleanup recommendations".into(),
            desc: format!("{} recommendation(s)", recs.len()),
            value: format!(
                "{} safe to clear · {} needs review",
                human_bytes(safe),
                human_bytes(review)
            ),
            frac: None,
        });
        rows.push(StorageRow {
            id: "storage.temp".into(),
            label: "Temporary files".into(),
            desc: "Temp, cache, thumbnails and crash dumps".into(),
            value: human_bytes(
                scan.temp_bytes
                    .saturating_add(scan.cache_bytes)
                    .saturating_add(scan.thumbnail_bytes)
                    .saturating_add(scan.crash_dump_bytes),
            ),
            frac: None,
        });
    }
    rows.push(StorageRow {
        id: "storage.sense".into(),
        label: "Storage Sense".into(),
        desc: if settings.sense.enabled {
            format!(
                "{} · temp {} · trash {} · downloads {}",
                settings.sense.cadence.label(),
                settings
                    .sense
                    .delete_temp_after_days
                    .map(|d| format!("{d}d"))
                    .unwrap_or_else(|| "never".into()),
                settings
                    .sense
                    .empty_trash_after_days
                    .map(|d| format!("{d}d"))
                    .unwrap_or_else(|| "never".into()),
                settings
                    .sense
                    .delete_downloads_after_days
                    .map(|d| format!("{d}d"))
                    .unwrap_or_else(|| "never".into()),
            )
        } else {
            "Automatic cleanup is off".into()
        },
        value: if settings.sense.enabled { "On" } else { "Off" }.into(),
        frac: None,
    });
    for (kind, path) in settings.save_locations.iter() {
        rows.push(StorageRow {
            id: format!("storage.save.{}", kind.key()),
            label: kind.label().into(),
            desc: "Where new content is saved".into(),
            value: path.display().to_string(),
            frac: None,
        });
    }
    let allowed = settings
        .agent
        .iter()
        .filter(|(_, p)| *p == Permission::Allow)
        .count();
    let denied = settings
        .agent
        .iter()
        .filter(|(_, p)| *p == Permission::Deny)
        .count();
    rows.push(StorageRow {
        id: "storage.agent".into(),
        label: "Agent storage permissions".into(),
        desc: format!(
            "Unattended deletion cap {} · audit {}",
            human_bytes(settings.agent.max_auto_delete_bytes),
            if settings.agent.require_audit {
                "on"
            } else {
                "off"
            }
        ),
        value: format!("{allowed} allowed · {denied} denied · rest ask"),
        frac: None,
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vol(mp: &str, fs: &str, opts: &str) -> Volume {
        Volume {
            mount: MountEntry {
                source: "/dev/sda1".into(),
                mount_point: mp.into(),
                fs_type: fs.into(),
                options: opts.split(',').map(str::to_string).collect(),
                dump: 0,
                pass: 0,
            },
            usage: VolumeUsage::from_statvfs(&StatVfsRaw {
                block_size: 4096,
                fragment_size: 4096,
                blocks: 1_000_000,
                blocks_free: 400_000,
                blocks_available: 350_000,
                files: 100_000,
                files_free: 60_000,
                files_available: 60_000,
                name_max: 255,
            }),
        }
    }

    #[test]
    fn mounts_parse_unescape_and_filter() {
        let text = "\
proc /proc proc rw,nosuid 0 0
/dev/sda2 / ext4 rw,relatime 0 1
/dev/sdb1 /media/roshan/My\\040Drive vfat rw 0 0
tmpfs /run tmpfs rw,nosuid 0 0
server:/share /mnt/share nfs4 rw 0 0
/dev/sda2 / ext4 ro 0 1
garbage line
";
        let mounts = parse_proc_mounts(text);
        assert_eq!(mounts.len(), 6);
        assert_eq!(mounts[2].mount_point, "/media/roshan/My Drive");
        assert!(mounts[2].is_removable_hint());
        assert!(mounts[4].is_network());
        let vis = visible_volumes(&mounts, false);
        // proc + tmpfs dropped, overmounted / collapses to last (ro).
        assert_eq!(vis.len(), 3);
        assert_eq!(vis[0].mount_point, "/");
        assert!(vis[0].read_only());
        assert_eq!(visible_volumes(&mounts, true).len(), 4);
        // Component-wise prefix: /home2 is not under /home.
        let home = vec![vol("/home", "ext4", "rw").mount];
        assert!(mount_for_path(&home, Path::new("/home2/x")).is_none());
        assert!(mount_for_path(&home, Path::new("/home/roshan")).is_some());
    }

    #[test]
    fn statvfs_usage_math_and_pressure() {
        let u = vol("/", "ext4", "rw").usage.unwrap();
        assert_eq!(u.total_bytes, 1_000_000 * 4096);
        assert_eq!(u.used_bytes, 600_000 * 4096);
        assert_eq!(u.reserved_bytes, 50_000 * 4096);
        assert!((u.used_pct() - 60.0).abs() < 0.01);
        assert_eq!(u.pressure(), SpacePressure::Ok);
        assert_eq!(u.inode_pressure(), Some(SpacePressure::Ok));
        let full = VolumeUsage::from_statvfs(&StatVfsRaw {
            fragment_size: 4096,
            blocks: 100,
            blocks_free: 1,
            blocks_available: 1,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(full.pressure(), SpacePressure::Critical);
        assert!(VolumeUsage::from_statvfs(&StatVfsRaw::default()).is_none());
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        // Live probe: on Linux CI / must resolve; elsewhere None.
        #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
        {
            let raw = probe_statvfs(Path::new("/")).expect("statvfs /");
            assert!(VolumeUsage::from_statvfs(&raw).unwrap().total_bytes > 0);
            assert!(probe_statvfs(Path::new("/nonexistent-crabby-xyz")).is_none());
        }
    }

    #[test]
    fn categories_merge_sort_unaccounted() {
        let usage = vec![
            CategoryUsage {
                category: UsageCategory::Documents,
                bytes: 300,
                file_count: 3,
            },
            CategoryUsage {
                category: UsageCategory::Documents,
                bytes: 100,
                file_count: 1,
            },
            CategoryUsage {
                category: UsageCategory::Videos,
                bytes: 600,
                file_count: 2,
            },
            CategoryUsage {
                category: UsageCategory::Music,
                bytes: 0,
                file_count: 0,
            },
        ];
        let volume = VolumeUsage {
            used_bytes: 1500,
            ..Default::default()
        };
        let b = summarize_categories(&usage, Some(&volume));
        assert_eq!(b.entries.len(), 2);
        assert_eq!(b.entries[0].category, UsageCategory::Videos);
        assert_eq!(b.accounted_bytes, 1000);
        assert_eq!(b.unaccounted_bytes, 500);
        assert!((b.share_pct(&b.entries[0]) - 60.0).abs() < 0.01);
        assert!(UsageCategory::Documents.is_user_content());
        assert!(!UsageCategory::TempAndCache.is_user_content());
    }

    #[test]
    fn temp_classify_and_plan_safety() {
        let home = Path::new("/home/roshan");
        assert_eq!(
            classify_temp_path(Path::new("/tmp/x"), Some(home)),
            Some(TempKind::SystemTemp)
        );
        assert_eq!(
            classify_temp_path(Path::new("/home/roshan/.cache/mozilla/a"), Some(home)),
            Some(TempKind::BrowserCache)
        );
        assert_eq!(
            classify_temp_path(
                Path::new("/home/roshan/.local/share/Trash/files/a"),
                Some(home)
            ),
            Some(TempKind::Trash)
        );
        assert_eq!(
            classify_temp_path(Path::new("/home/roshan/Documents/a"), Some(home)),
            None
        );
        assert_eq!(
            classify_temp_path(Path::new("/etc/passwd"), Some(home)),
            None
        );

        let now = 1_000_000_000;
        let old = Some(now - 30 * 86_400);
        let mk = |p: &str, bytes, mtime, symlink, dir| TempEntry {
            path: PathBuf::from(p),
            bytes,
            modified_unix: mtime,
            is_symlink: symlink,
            is_dir: dir,
            kind: classify_temp_path(Path::new(p), Some(home)).unwrap_or(TempKind::Other),
        };
        let entries = vec![
            mk("/tmp/old.bin", 1000, old, false, false),
            mk("/tmp/recent.bin", 500, Some(now - 60), false, false),
            mk("/tmp/link", 9999, old, true, false),
            mk("/tmp", 9999, old, false, true),
            mk("/home/roshan/Documents/keep", 9999, old, false, false),
            mk("/home/roshan/.cache/app/blob", 2000, None, false, false),
            mk("/var/log/app.log", 3000, old, false, false),
        ];
        let plan = plan_temp_cleanup(&entries, now, &TempPolicy::default(), Some(home));
        assert_eq!(plan.reclaimable_bytes, 4000);
        assert_eq!(plan.eligible.len(), 2);
        let reasons: Vec<SkipReason> = plan.skipped.iter().map(|s| s.0).collect();
        for r in [
            SkipReason::TooRecent,
            SkipReason::Symlink,
            SkipReason::RootItself,
            SkipReason::NotTempLocation,
            SkipReason::UnknownAge,
        ] {
            assert!(reasons.contains(&r), "missing {r:?}");
        }
    }

    #[test]
    fn recommendations_risk_and_floor() {
        let scan = CleanupScan {
            temp_bytes: 500 * 1024 * 1024,
            trash_bytes: 300 * 1024 * 1024,
            old_downloads_bytes: 900 * 1024 * 1024,
            old_downloads_count: 4,
            thumbnail_bytes: 10 * 1024 * 1024, // below floor
            ..Default::default()
        };
        let recs = cleanup_recommendations(&scan, DEFAULT_MIN_RECOMMEND_BYTES);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].id, "cleanup.old_downloads");
        assert_eq!(recs[0].risk, Risk::Caution);
        assert!(recs[0].requires_confirmation());
        let (safe, review) = reclaimable_totals(&recs);
        assert_eq!(safe, 500 * 1024 * 1024);
        assert_eq!(review, 1200 * 1024 * 1024);
        // Critical volume lowers the floor so thumbnails appear.
        let mut crit = scan;
        crit.volume = VolumeUsage::from_statvfs(&StatVfsRaw {
            fragment_size: 4096,
            blocks: 100,
            blocks_free: 1,
            blocks_available: 1,
            ..Default::default()
        });
        assert_eq!(
            cleanup_recommendations(&crit, DEFAULT_MIN_RECOMMEND_BYTES).len(),
            4
        );
    }

    #[test]
    fn storage_sense_schedule_and_plan() {
        let mut sense = StorageSense {
            enabled: true,
            ..Default::default()
        };
        let now = 1_000_000_000;
        assert!(sense.should_run(now, None, Some(50.0)));
        assert!(!sense.should_run(now, Some(now - 86_400), Some(50.0))); // weekly
        assert!(sense.should_run(now, Some(now - 8 * 86_400), Some(50.0)));
        assert!(sense.should_run(now, Some(now), Some(5.0))); // low space overrides
        assert!(!sense.should_run(now, Some(now + 9999), Some(50.0))); // clock skew
        sense.cadence = Cadence::LowSpaceOnly;
        assert!(!sense.should_run(now, None, Some(50.0)));
        assert!(sense.should_run(now, None, Some(10.0)));
        sense.enabled = false;
        assert!(!sense.should_run(now, None, Some(1.0)));

        sense.enabled = true;
        sense.delete_downloads_after_days = Some(90);
        let scan = CleanupScan {
            temp_bytes: 100,
            trash_bytes: 50,
            old_downloads_bytes: 999,
            ..Default::default()
        };
        let plan = storage_sense_plan(&sense, &scan);
        assert_eq!(plan.len(), 3);
        let dl = plan
            .iter()
            .find(|p| p.action == AgentAction::DeleteDownloads)
            .unwrap();
        assert!(dl.requires_confirmation);
    }

    // Unix absolute-path model (/data, /home/...).
    #[cfg(unix)]
    #[test]
    fn save_locations_validation() {
        let volumes = vec![vol("/", "ext4", "rw"), vol("/media/usb", "vfat", "ro")];
        let home = Path::new("/home/roshan");
        let mut locs = SaveLocations::defaults_for_home(home);
        assert_eq!(
            locs.get(SaveKind::Documents),
            Some(Path::new("/home/roshan/Documents"))
        );
        assert!(locs
            .set(SaveKind::Videos, PathBuf::from("/data/Videos"), &volumes)
            .is_ok());
        for bad in [
            "relative/path",
            "/home/roshan/../etc",
            "/etc/crabby",
            "/media/usb/Videos", // read-only volume
            "/proc/x",
        ] {
            assert!(
                locs.set(SaveKind::Videos, PathBuf::from(bad), &volumes)
                    .is_err(),
                "{bad} should be rejected"
            );
        }
        // Failed sets keep the previous value.
        assert_eq!(locs.get(SaveKind::Videos), Some(Path::new("/data/Videos")));
    }

    #[test]
    fn disk_links_and_smart() {
        let usb = vol("/media/roshan/USB", "vfat", "rw");
        let links = disk_links(&usb, &["gnome-disks", "udisksctl", "evil;rm"]);
        let kinds: Vec<DiskLinkKind> = links.iter().map(|l| l.kind).collect();
        assert!(kinds.contains(&DiskLinkKind::OpenInFiles));
        assert!(kinds.contains(&DiskLinkKind::SmartHealth));
        assert!(kinds.contains(&DiskLinkKind::Eject));
        let fmt = links
            .iter()
            .find(|l| l.kind == DiskLinkKind::Format)
            .unwrap();
        assert!(fmt.destructive && fmt.requires_admin);
        assert_eq!(fmt.command.as_deref(), Some("gnome-disks"));
        // No tools installed: only Open in Files (+ eject w/o command).
        let bare = disk_links(&usb, &[]);
        assert!(bare.iter().all(|l| l.kind != DiskLinkKind::Format));
        assert!(!is_safe_command_name("gnome-disks; rm -rf /"));
        assert!(!is_safe_command_name("/usr/bin/gnome-disks"));
        assert!(is_safe_command_name("gnome-disks"));

        assert_eq!(
            parse_smart_health("SMART overall-health self-assessment test result: PASSED\n"),
            SmartStatus::Passed
        );
        assert_eq!(
            parse_smart_health("SMART Health Status: OK\n"),
            SmartStatus::Passed
        );
        assert_eq!(
            parse_smart_health("SMART overall-health self-assessment test result: FAILED!\n"),
            SmartStatus::Failed
        );
        assert_eq!(parse_smart_health("no health line\n"), SmartStatus::Unknown);
    }

    #[test]
    fn agent_permissions_and_audit() {
        let mut policy = AgentPolicy::default();
        assert_eq!(
            authorize(&policy, AgentAction::ScanVolumes, 0, false).outcome,
            DecisionOutcome::Allowed
        );
        assert_eq!(
            authorize(&policy, AgentAction::DeleteTempFiles, 100, false).outcome,
            DecisionOutcome::NeedsConfirmation
        );
        assert_eq!(
            authorize(&policy, AgentAction::DeleteTempFiles, 100, true).outcome,
            DecisionOutcome::Allowed
        );
        // Forbidden even if config + user say yes.
        policy.set_permission(AgentAction::FormatVolume, Permission::Allow);
        assert_eq!(
            authorize(&policy, AgentAction::FormatVolume, 0, true).outcome,
            DecisionOutcome::Denied
        );
        // Allow + over cap -> ask; Allow + destructive -> ask.
        policy.set_permission(AgentAction::DeleteTempFiles, Permission::Allow);
        policy.max_auto_delete_bytes = 1000;
        assert_eq!(
            authorize(&policy, AgentAction::DeleteTempFiles, 2000, false).outcome,
            DecisionOutcome::NeedsConfirmation
        );
        policy.set_permission(AgentAction::DeleteDownloads, Permission::Allow);
        assert_eq!(
            authorize(&policy, AgentAction::DeleteDownloads, 10, false).outcome,
            DecisionOutcome::NeedsConfirmation
        );
        policy.set_permission(AgentAction::EmptyTrash, Permission::Deny);
        assert_eq!(
            authorize(&policy, AgentAction::EmptyTrash, 10, true).outcome,
            DecisionOutcome::Denied
        );

        let mut log = AuditLog {
            max: 2,
            ..Default::default()
        };
        let entry = |action, outcome, bytes, target: &str| AuditEntry {
            unix: 42,
            actor: "agent".into(),
            action,
            target: target.into(),
            bytes,
            outcome,
            detail: "test".into(),
        };
        log.record(entry(
            AgentAction::DeleteTempFiles,
            DecisionOutcome::Allowed,
            100,
            "/tmp/a\nforged\tline",
        ));
        let line = log.entries()[0].to_line();
        assert_eq!(line.lines().count(), 1);
        assert_eq!(AuditEntry::parse_line(&line).unwrap().bytes, 100);
        log.record(entry(
            AgentAction::FormatVolume,
            DecisionOutcome::Denied,
            0,
            "/dev/sda",
        ));
        log.record(entry(
            AgentAction::EmptyTrash,
            DecisionOutcome::Allowed,
            50,
            "trash",
        ));
        assert_eq!(log.entries().len(), 2); // capped, oldest dropped
        assert_eq!(log.summary(), (1, 0, 1, 50));
        assert_eq!(AuditLog::parse_text(&log.to_text()).entries().len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn config_round_trip_validate_sanitize() {
        let home = Path::new("/home/roshan");
        let volumes = vec![vol("/", "ext4", "rw")];
        let mut s = StorageSettings::defaults_for_home(home);
        s.sense.enabled = true;
        s.sense.delete_downloads_after_days = Some(90);
        s.agent
            .set_permission(AgentAction::DeleteTempFiles, Permission::Allow);
        let back = StorageSettings::parse(&s.to_text(), home);
        assert_eq!(back, s);
        // Downloads auto-delete is a warning, not an error.
        let issues = s.validate(&volumes);
        assert!(issues
            .iter()
            .any(|i| i.key == "storage_sense.downloads_days" && i.severity == Severity::Warning));
        assert!(!issues.iter().any(|i| i.severity == Severity::Error));

        // Hostile hand-edited config: flagged, then sanitized.
        let bad = StorageSettings::parse(
            "agent.format=allow\nagent.delete_downloads=allow\n\
             agent.require_audit=false\nstorage_sense.low_space_pct=99\n\
             storage_sense.temp_days=99999\nsave.documents=relative/path\n\
             bogus.key=1\nstorage_sense.cadence=hourly\n",
            home,
        );
        let issues = bad.validate(&volumes);
        for key in ["agent.format", "agent.delete_downloads", "save.documents"] {
            assert!(
                issues
                    .iter()
                    .any(|i| i.key == key && i.severity == Severity::Error),
                "missing error for {key}: {issues:?}"
            );
        }
        let clean = bad.sanitized();
        assert_eq!(
            clean.agent.permission(AgentAction::FormatVolume),
            Permission::Deny
        );
        assert_eq!(
            clean.agent.permission(AgentAction::DeleteDownloads),
            Permission::Ask
        );
        assert_eq!(clean.sense.low_space_threshold_pct, 50);
        assert_eq!(clean.sense.delete_temp_after_days, Some(3650));
        assert_eq!(clean.sense.cadence, Cadence::Weekly); // invalid -> default
    }

    #[test]
    fn rows_cover_volumes_sense_save_agent() {
        let home = Path::new("/home/roshan");
        let settings = StorageSettings::defaults_for_home(home);
        let scan = CleanupScan {
            temp_bytes: 200 * 1024 * 1024,
            ..Default::default()
        };
        let rows = storage_rows(&[vol("/", "ext4", "rw")], &settings, Some(&scan));
        assert!(rows
            .iter()
            .any(|r| r.id == "storage.volume./" && r.frac.is_some()));
        assert!(rows.iter().any(|r| r.id == "storage.cleanup"));
        assert!(rows
            .iter()
            .any(|r| r.id == "storage.sense" && r.value == "Off"));
        assert_eq!(
            rows.iter()
                .filter(|r| r.id.starts_with("storage.save."))
                .count(),
            SaveKind::ALL.len()
        );
        assert!(rows.iter().any(|r| r.id == "storage.agent"));
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply storage settings + read host volumes
// ---------------------------------------------------------------------
//
// Linux: GNOME privacy old-trash/old-temp gsettings with read-back
// (the host's own Storage-Sense equivalent) and
// `xdg-user-dirs-update --set` for save locations. macOS: Finder
// remove-old-trash-items (fixed 30 days; other cadences are
// refused, not approximated). Windows Storage Sense policy values
// are undocumented bitfields and are refused rather than guessed.
// Volume readout is a real `df -kP` / `fsutil volume diskfree`
// parse, never fabricated numbers.

use crate::settings_backends::{valid_host_path, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

fn xdg_user_dir(kind: SaveKind) -> Option<&'static str> {
    Some(match kind {
        SaveKind::Documents => "DOCUMENTS",
        SaveKind::Pictures => "PICTURES",
        SaveKind::Music => "MUSIC",
        SaveKind::Videos => "VIDEOS",
        SaveKind::Downloads => "DOWNLOAD",
        SaveKind::Apps | SaveKind::Screenshots | SaveKind::OfflineContent => return None,
    })
}

pub fn apply_storage_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &StorageSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            let priv_ = "org.gnome.desktop.privacy";
            a.gsettings_bool(
                runner,
                "remove old trash files",
                priv_,
                "remove-old-trash-files",
                s.sense.enabled && s.sense.empty_trash_after_days.is_some(),
            );
            a.gsettings_bool(
                runner,
                "remove old temp files",
                priv_,
                "remove-old-temp-files",
                s.sense.enabled && s.sense.delete_temp_after_days.is_some(),
            );
            if let Some(days) = s
                .sense
                .empty_trash_after_days
                .or(s.sense.delete_temp_after_days)
            {
                a.gsettings(
                    runner,
                    "old files age (days)",
                    priv_,
                    "old-files-age",
                    &days.to_string(),
                );
            }
            for (kind, path) in s.save_locations.iter() {
                let label = format!("save location {kind:?}");
                match xdg_user_dir(kind) {
                    Some(dir) => {
                        let p = path.to_string_lossy().into_owned();
                        if valid_host_path(&p) {
                            a.command(runner, &label, &["xdg-user-dirs-update", "--set", dir, &p]);
                        } else {
                            a.leg_refused(&label, "path is not absolute/safe");
                        }
                    }
                    None => a.leg_refused(
                        &label,
                        "no XDG user-dir for this kind; Crabby-only location",
                    ),
                }
            }
            a.leg_refused(
                "storage sense cadence / package cache",
                "GNOME cleanup is age-based only; cadence/cache are Crabby scheduler features",
            );
            if s.sense.delete_downloads_after_days.is_some() {
                a.leg_refused(
                    "delete downloads after days",
                    "GNOME has no downloads-age cleanup; Crabby scheduler feature",
                );
            }
        }
        OsKind::Windows => {
            a.leg_refused(
                "storage sense",
                "StoragePolicy registry values are undocumented bitfields; not guessed",
            );
            a.leg_refused(
                "save locations",
                "Windows known-folder relocation has no stock unprivileged command",
            );
        }
        OsKind::MacOs => {
            match s.sense.empty_trash_after_days {
                Some(30) if s.sense.enabled => a.defaults_bool(
                    runner,
                    "remove old trash items (30 days)",
                    "com.apple.finder",
                    "FXRemoveOldTrashItems",
                    true,
                ),
                Some(_) if s.sense.enabled => a.leg_refused(
                    "empty trash after days",
                    "Finder only offers a fixed 30 days; other values not approximated",
                ),
                _ => a.defaults_bool(
                    runner,
                    "remove old trash items",
                    "com.apple.finder",
                    "FXRemoveOldTrashItems",
                    false,
                ),
            }
            a.leg_refused(
                "save locations",
                "macOS save locations are per-app; no global defaults key",
            );
            a.leg_refused(
                "storage sense cadence / temp cleanup",
                "no macOS equivalent; Crabby scheduler feature",
            );
        }
        OsKind::Other => {
            a.leg_refused("storage settings", "no host backend known for this OS");
        }
    }
    a.finish("Storage")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostVolume {
    pub filesystem: String,
    pub mount_point: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// Parse `df -kP` (POSIX, 1K blocks, one line per filesystem).
pub fn parse_df_kp(text: &str) -> Vec<HostVolume> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let (Ok(total_k), Ok(avail_k)) = (cols[1].parse::<u64>(), cols[3].parse::<u64>()) else {
            continue;
        };
        out.push(HostVolume {
            filesystem: cols[0].to_string(),
            // Mount point may contain spaces: everything from col 5.
            mount_point: cols[5..].join(" "),
            total_bytes: total_k.saturating_mul(1024),
            available_bytes: avail_k.saturating_mul(1024),
        });
    }
    out
}

/// Parse `fsutil volume diskfree C:` output (labelled byte counts).
pub fn parse_fsutil_diskfree(text: &str, drive: &str) -> Option<HostVolume> {
    let grab = |label: &str| -> Option<u64> {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case(label) {
                v.trim().replace(',', "").parse().ok()
            } else {
                None
            }
        })
    };
    Some(HostVolume {
        filesystem: drive.to_string(),
        mount_point: drive.to_string(),
        total_bytes: grab("Total # of bytes")?,
        available_bytes: grab("Total # of free bytes")?,
    })
}

/// Real volume readout; empty when the tool does not answer.
pub fn read_host_volumes(runner: &dyn CommandRunner, os: OsKind) -> Vec<HostVolume> {
    let run = |argv: &[&str]| -> Option<String> {
        let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        match runner.run(&owned) {
            Ok(out) if out.success => Some(out.stdout),
            _ => None,
        }
    };
    match os {
        OsKind::Linux | OsKind::MacOs => run(&["df", "-kP"])
            .map(|t| parse_df_kp(&t))
            .unwrap_or_default(),
        OsKind::Windows => run(&["fsutil", "volume", "diskfree", "C:"])
            .and_then(|t| parse_fsutil_diskfree(&t, "C:"))
            .into_iter()
            .collect(),
        OsKind::Other => Vec::new(),
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};
    use std::path::Path;

    #[test]
    fn linux_storage_legs() {
        let mut s = StorageSettings::defaults_for_home(Path::new("/home/ros"));
        s.sense.enabled = true;
        s.sense.empty_trash_after_days = Some(30);
        let probe = apply_storage_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(probe
            .attempted
            .iter()
            .any(|a| a[0] == "xdg-user-dirs-update"));
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[0] == "gsettings" && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            } else {
                let refs: Vec<&str> = argv.iter().map(|x| x.as_str()).collect();
                mock = mock.on(&refs, CommandOutput::ok(""));
            }
        }
        let out = apply_storage_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 8, "{}", out.message);
    }

    #[test]
    fn windows_mac_storage_honesty() {
        let mut s = StorageSettings::defaults_for_home(Path::new("/Users/ros"));
        s.sense.enabled = true;
        s.sense.empty_trash_after_days = Some(7);
        let out = apply_storage_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.message.contains("fixed 30 days"), "{}", out.message);
        s.sense.empty_trash_after_days = Some(30);
        let mock = MockRunner::new().on(
            &[
                "defaults",
                "write",
                "com.apple.finder",
                "FXRemoveOldTrashItems",
                "-bool",
                "true",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_storage_with(&mock, OsKind::MacOs, &s);
        assert_eq!(out.applied_legs, 1, "{}", out.message);

        let out = apply_storage_with(&MockRunner::new(), OsKind::Windows, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }

    #[test]
    fn volume_parsers() {
        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                  /dev/sda1 1000000 400000 600000 40% /\n\
                  tmpfs 200000 0 200000 0% /run/user/1000\n\
                  /dev/sdb1 500 100 400 20% /media/My Passport\n";
        let vols = parse_df_kp(df);
        assert_eq!(vols.len(), 3);
        assert_eq!(vols[0].total_bytes, 1_000_000 * 1024);
        assert_eq!(vols[2].mount_point, "/media/My Passport");
        let mock = MockRunner::new().on(&["df", "-kP"], CommandOutput::ok(df));
        assert_eq!(read_host_volumes(&mock, OsKind::Linux).len(), 3);
        assert!(read_host_volumes(&MockRunner::new(), OsKind::Linux).is_empty());

        let fs = "Total # of free bytes        : 123,456\n\
                  Total # of bytes             : 987,654\n\
                  Total # of avail free bytes  : 123,456\n";
        let v = parse_fsutil_diskfree(fs, "C:").unwrap();
        assert_eq!((v.total_bytes, v.available_bytes), (987_654, 123_456));
        assert_eq!(parse_fsutil_diskfree("nope", "C:"), None);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_smart_not_passed_is_not_passed() {
        let text =
            "SMART overall-health self-assessment test result: FAILED! Disk has not passed\n";
        assert_eq!(parse_smart_health(text), SmartStatus::Failed);
    }
}
