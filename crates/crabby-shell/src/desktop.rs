//! Real desktop surface model: `~/Desktop` entries, sorting,
//! context-menu model + layout, calendar math, and live system
//! snapshot parsers (`/proc/stat`, uptime, battery). Pure std and
//! unit-tested; `main.rs` renders it with the Crabby UI engine.
//! No telemetry: every value is read locally on demand.

use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

// ---------- desktop entries ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Folder,
    App, // .desktop launcher
    Image,
    Media,
    Pdf,
    Archive,
    Text,
    Code,
    Document,
    Link, // symlink (target kind unknown without following twice)
    File,
}

impl EntryKind {
    pub fn label(self) -> &'static str {
        match self {
            EntryKind::Folder => "Folder",
            EntryKind::App => "Application",
            EntryKind::Image => "Image",
            EntryKind::Media => "Media",
            EntryKind::Pdf => "PDF document",
            EntryKind::Archive => "Archive",
            EntryKind::Text => "Text file",
            EntryKind::Code => "Source file",
            EntryKind::Document => "Document",
            EntryKind::Link => "Link",
            EntryKind::File => "File",
        }
    }
    /// Tile colour (0xRRGGBB) matching the suite tile palette.
    pub fn tile_rgb(self) -> u32 {
        match self {
            EntryKind::Folder => 0xf06423,
            EntryKind::App => 0x7c3aed,
            EntryKind::Image => 0xdb2777,
            EntryKind::Media => 0x9333ea,
            EntryKind::Pdf => 0xdc2626,
            EntryKind::Archive => 0xb45309,
            EntryKind::Text => 0x2563eb,
            EntryKind::Code => 0x0f766e,
            EntryKind::Document => 0x1d4ed8,
            EntryKind::Link => 0x0891b2,
            EntryKind::File => 0x64748b,
        }
    }
}

pub fn classify(name: &str, is_dir: bool, is_link: bool) -> EntryKind {
    if is_dir {
        return EntryKind::Folder;
    }
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    let kind = match ext {
        "desktop" => EntryKind::App,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "svg" | "ico" | "avif" => {
            EntryKind::Image
        }
        "mp3" | "wav" | "flac" | "ogg" | "opus" | "mp4" | "mkv" | "webm" | "mov" | "avi" => {
            EntryKind::Media
        }
        "pdf" => EntryKind::Pdf,
        "zip" | "tar" | "gz" | "xz" | "bz2" | "zst" | "7z" | "rar" => EntryKind::Archive,
        "txt" | "md" | "log" | "csv" | "tsv" => EntryKind::Text,
        "rs" | "py" | "js" | "ts" | "tsx" | "jsx" | "c" | "h" | "cpp" | "go" | "java" | "sh"
        | "toml" | "json" | "yaml" | "yml" | "html" | "css" => EntryKind::Code,
        "doc" | "docx" | "odt" | "xls" | "xlsx" | "ods" | "ppt" | "pptx" | "odp" | "rtf" => {
            EntryKind::Document
        }
        _ => EntryKind::File,
    };
    if is_link && kind == EntryKind::File {
        EntryKind::Link
    } else {
        kind
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DesktopEntry {
    pub name: String,
    pub path: PathBuf,
    pub kind: EntryKind,
    pub size: u64,
    /// Modified time, unix seconds (0 when unknown).
    pub modified: i64,
}

impl DesktopEntry {
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Folder
    }
    /// Short extension badge ("PDF", "PNG"), empty for folders and
    /// extensionless files.
    pub fn ext_badge(&self) -> String {
        if self.is_dir() {
            return String::new();
        }
        match self.name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && ext.len() <= 5 => ext.to_ascii_uppercase(),
            _ => String::new(),
        }
    }
    pub fn detail_label(&self) -> String {
        if self.is_dir() {
            self.kind.label().to_string()
        } else {
            format!("{} · {}", self.kind.label(), human_bytes(self.size))
        }
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SortMode {
    #[default]
    Name,
    Type,
    Date,
    Size,
}

impl SortMode {
    pub const ALL: [SortMode; 4] = [
        SortMode::Name,
        SortMode::Type,
        SortMode::Date,
        SortMode::Size,
    ];
    pub fn label(self) -> &'static str {
        match self {
            SortMode::Name => "Sort by name",
            SortMode::Type => "Sort by type",
            SortMode::Date => "Sort by date modified",
            SortMode::Size => "Sort by size",
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            SortMode::Name => "sort:name",
            SortMode::Type => "sort:type",
            SortMode::Date => "sort:date",
            SortMode::Size => "sort:size",
        }
    }
    pub fn from_id(id: &str) -> Option<SortMode> {
        SortMode::ALL.into_iter().find(|m| m.id() == id)
    }
}

pub fn sort_entries(entries: &mut [DesktopEntry], mode: SortMode) {
    let name_key = |e: &DesktopEntry| e.name.to_ascii_lowercase();
    entries.sort_by(|a, b| {
        // Folders first in every mode (familiar OS behaviour).
        let folder = b.is_dir().cmp(&a.is_dir());
        if folder != std::cmp::Ordering::Equal {
            return folder;
        }
        let primary = match mode {
            SortMode::Name => name_key(a).cmp(&name_key(b)),
            SortMode::Type => a
                .kind
                .label()
                .cmp(b.kind.label())
                .then_with(|| name_key(a).cmp(&name_key(b))),
            SortMode::Date => b.modified.cmp(&a.modified),
            SortMode::Size => b.size.cmp(&a.size),
        };
        primary.then_with(|| name_key(a).cmp(&name_key(b)))
    });
}

/// Scan a desktop directory. Hidden files (dotfiles) are skipped,
/// like every established desktop. Missing dir -> empty, not error.
pub fn scan_desktop(dir: &Path, mode: SortMode) -> Vec<DesktopEntry> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let ft = e.file_type().ok();
        let is_link = ft.map(|t| t.is_symlink()).unwrap_or(false);
        let meta = e.metadata().ok(); // follows symlinks
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let modified = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        out.push(DesktopEntry {
            kind: classify(&name, is_dir, is_link),
            name,
            path: e.path(),
            size,
            modified,
        });
    }
    sort_entries(&mut out, mode);
    out.truncate(120);
    out
}

/// Parse `XDG_DESKTOP_DIR` out of `user-dirs.dirs` content,
/// expanding a leading `$HOME`.
pub fn parse_user_dirs_desktop(text: &str, home: &Path) -> Option<PathBuf> {
    // Exact user-dirs grammar: one quoted value, `$HOME` only as
    // a whole leading component, no traversal/dot/empty
    // components. A malformed first line does not hide a later
    // valid one; the first valid value wins over later dupes.
    if !home.is_absolute() {
        return None;
    }
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("XDG_DESKTOP_DIR=") else {
            continue;
        };
        let Some(value) = rest.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
            continue;
        };
        if value.is_empty() || value.contains('"') || value.chars().any(|c| c.is_control()) {
            continue;
        }
        let path = if value == "$HOME" {
            home.to_path_buf()
        } else if let Some(tail) = value.strip_prefix("$HOME/") {
            if tail.is_empty() {
                continue;
            }
            home.join(tail)
        } else if value.starts_with('/') && !value.contains('$') {
            PathBuf::from(value)
        } else {
            continue;
        };
        let rel = if value.starts_with("$HOME") {
            value.strip_prefix("$HOME").unwrap_or("")
        } else {
            value
        };
        if rel.split('/').any(|c| {
            c == ".." || c == "." || (c.is_empty() && rel.len() > 1 && !rel.starts_with('/'))
        }) || rel.contains("//")
            || (rel.len() > 1 && rel.ends_with('/'))
        {
            continue;
        }
        return Some(path);
    }
    None
}

/// Resolve the desktop directory: `CRABBY_DESKTOP_DIR` override
/// (QA + distro sessions), then XDG user-dirs, then `~/Desktop`.
pub fn desktop_dir() -> PathBuf {
    if let Ok(p) = std::env::var("CRABBY_DESKTOP_DIR") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let config = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    let text = crate::core::read_text_bounded(&config.join("user-dirs.dirs"), 64 * 1024);
    if !text.is_empty() {
        if let Some(dir) = parse_user_dirs_desktop(&text, &home) {
            return dir;
        }
    }
    home.join("Desktop")
}

/// First free name for a new item: `New folder`, `New folder 2`, …
/// (with `ext` appended after the number for files).
pub fn unique_new_name(existing: &[String], base: &str, ext: &str) -> String {
    let taken = |n: &str| existing.iter().any(|e| e.eq_ignore_ascii_case(n));
    let first = format!("{base}{ext}");
    if !taken(&first) {
        return first;
    }
    // Search past 1000: returning a taken name let the
    // caller overwrite the existing file. The existing list
    // is finite, so a free suffix always exists.
    let mut i = 2usize;
    loop {
        let candidate = format!("{base} {i}{ext}");
        if !taken(&candidate) {
            return candidate;
        }
        i += 1;
    }
}

/// Freedesktop trash target for `path` inside `trash_files_dir`,
/// de-duplicated (`name`, `name.2`, …) like gio/Nautilus.
pub fn trash_target(trash_files_dir: &Path, file_name: &str) -> PathBuf {
    // A single plain component only: a traversal or absolute
    // name must never resolve outside the trash directory.
    let file_name = if file_name.is_empty()
        || matches!(file_name, "." | "..")
        || file_name.contains(['/', '\\'])
        || file_name.chars().any(|c| c.is_control())
    {
        "unnamed"
    } else {
        file_name
    };
    let first = trash_files_dir.join(file_name);
    if !first.exists() {
        return first;
    }
    // Search past 1000: returning the taken `.1000` target
    // overwrote an existing trashed file and its trashinfo.
    let mut i = 2usize;
    loop {
        let candidate = trash_files_dir.join(format!("{file_name}.{i}"));
        if !candidate.exists() {
            return candidate;
        }
        i += 1;
    }
}

pub fn trash_dir() -> PathBuf {
    if let Ok(p) = std::env::var("XDG_DATA_HOME") {
        if !p.is_empty() {
            return PathBuf::from(p).join("Trash");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/Trash")
}

/// Percent-encode a path for the trashinfo `Path=` field
/// (freedesktop spec): a newline or other special in the
/// original path must not inject extra trashinfo fields.
pub fn trashinfo_path_value(path: &Path) -> String {
    let mut out = String::new();
    for byte in path.to_string_lossy().bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'~' | b'-') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Move `path` to the freedesktop trash (files + .trashinfo).
/// Returns the trashed path. Never permanently deletes.
pub fn move_to_trash(path: &Path, now_unix: i64, tz_offset: i64) -> Result<PathBuf, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or("no file name")?;
    let trash = trash_dir();
    let files = trash.join("files");
    let info = trash.join("info");
    std::fs::create_dir_all(&files).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&info).map_err(|e| e.to_string())?;
    let target = trash_target(&files, &name);
    let target_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.clone());
    let (y, mo, d, hh, mm, ss) = crate::civil_from_unix(now_unix, tz_offset);
    let info_text = format!(
        "[Trash Info]\nPath={}\nDeletionDate={y:04}-{mo:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}\n",
        trashinfo_path_value(path)
    );
    std::fs::write(info.join(format!("{target_name}.trashinfo")), info_text)
        .map_err(|e| e.to_string())?;
    match std::fs::rename(path, &target) {
        Ok(()) => Ok(target),
        Err(_) => {
            // Cross-device: copy then remove the original.
            if path.is_dir() {
                let _ = std::fs::remove_file(info.join(format!("{target_name}.trashinfo")));
                return Err("folder is on another filesystem; move it with Files".into());
            }
            std::fs::copy(path, &target).map_err(|e| e.to_string())?;
            std::fs::remove_file(path).map_err(|e| e.to_string())?;
            Ok(target)
        }
    }
}

// ---------- grid + double-click ----------

/// Rows that fit in `avail_h` at `cell_h` pitch (at least 1).
pub fn grid_rows(avail_h: f32, cell_h: f32) -> usize {
    ((avail_h / cell_h).floor() as i32).clamp(1, 24) as usize
}

/// Column-major desktop grid position (icons fill top-to-bottom,
/// then the next column — Windows/GNOME/KDE behaviour).
pub fn grid_pos(index: usize, rows: usize) -> (usize, usize) {
    let rows = rows.max(1);
    (index / rows, index % rows)
}

/// Double-click test on monotonic milliseconds + target identity.
pub fn is_double_click(prev: Option<(u64, &str)>, now_ms: u64, target: &str) -> bool {
    match prev {
        Some((t, id)) => id == target && now_ms.saturating_sub(t) <= 450,
        None => false,
    }
}

// ---------- context menu model ----------

#[derive(Clone, Debug, PartialEq)]
pub struct MenuItem {
    pub id: &'static str,
    pub label: String,
    pub shortcut: &'static str,
    pub checked: bool,
    pub separator: bool,
    pub danger: bool,
}

impl MenuItem {
    pub fn new(id: &'static str, label: impl Into<String>) -> Self {
        Self {
            id,
            label: label.into(),
            shortcut: "",
            checked: false,
            separator: false,
            danger: false,
        }
    }
    pub fn shortcut(mut self, s: &'static str) -> Self {
        self.shortcut = s;
        self
    }
    pub fn checked(mut self, on: bool) -> Self {
        self.checked = on;
        self
    }
    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }
    pub fn separator() -> Self {
        Self {
            id: "",
            label: String::new(),
            shortcut: "",
            checked: false,
            separator: true,
            danger: false,
        }
    }
}

pub fn empty_desktop_menu(sort: SortMode, widgets_on: bool) -> Vec<MenuItem> {
    let mut items = vec![
        MenuItem::new("new_folder", "New folder"),
        MenuItem::new("new_text", "New text file"),
        MenuItem::separator(),
    ];
    for mode in SortMode::ALL {
        items.push(MenuItem::new(mode.id(), mode.label()).checked(mode == sort));
    }
    items.push(MenuItem::separator());
    items.push(MenuItem::new("refresh", "Refresh").shortcut("F5"));
    items.push(MenuItem::new("widgets", "Show widgets").checked(widgets_on));
    items.push(MenuItem::separator());
    items.push(MenuItem::new("personalize", "Personalize"));
    items.push(MenuItem::new("display", "Display settings"));
    items.push(MenuItem::new("open_files", "Open Desktop in Files"));
    items
}

pub fn entry_menu(entry: &DesktopEntry) -> Vec<MenuItem> {
    let mut items = vec![
        MenuItem::new("open", "Open").shortcut("Enter"),
        MenuItem::new("open_parent", "Open containing folder"),
        MenuItem::separator(),
        MenuItem::new("copy_path", "Copy path"),
        MenuItem::new("properties", "Properties"),
        MenuItem::separator(),
        MenuItem::new("trash", "Move to Trash")
            .shortcut("Del")
            .danger(),
    ];
    if entry.kind == EntryKind::App {
        items.insert(1, MenuItem::new("pin", "Pin to taskbar"));
    }
    items
}

pub fn suite_icon_menu(name: &str, pinned: bool) -> Vec<MenuItem> {
    vec![
        MenuItem::new("open", format!("Open {name}")).shortcut("Enter"),
        MenuItem::new(
            if pinned { "unpin" } else { "pin" },
            if pinned {
                "Unpin from taskbar"
            } else {
                "Pin to taskbar"
            },
        ),
        MenuItem::separator(),
        MenuItem::new("launcher", "All apps"),
    ]
}

pub fn pinned_menu(name: &str, running: bool) -> Vec<MenuItem> {
    vec![
        MenuItem::new("open", format!("Open {name}")),
        MenuItem::new("unpin", "Unpin from taskbar"),
        MenuItem::separator(),
        MenuItem::new("tasks", "Task Manager").checked(running),
    ]
}

pub fn clock_menu() -> Vec<MenuItem> {
    vec![
        MenuItem::new("calendar", "Open calendar"),
        MenuItem::new("notifications", "Notifications"),
        MenuItem::new("quick", "Quick settings"),
        MenuItem::separator(),
        MenuItem::new("time_settings", "Date and time settings"),
    ]
}

pub fn start_menu_items() -> Vec<MenuItem> {
    vec![
        MenuItem::new("launcher", "All apps"),
        MenuItem::new("search", "Search"),
        MenuItem::separator(),
        MenuItem::new("tasks", "Task Manager"),
        MenuItem::new("settings", "Settings"),
        MenuItem::new("personalize", "Personalize"),
        MenuItem::separator(),
        MenuItem::new("power", "Power"),
    ]
}

/// Menu height for `items` at `row_h` (separators are 9px).
pub fn menu_height(items: &[MenuItem], row_h: f32) -> f32 {
    items
        .iter()
        .map(|i| if i.separator { 9.0 } else { row_h })
        .sum::<f32>()
        + 12.0
}

/// Place a menu at `anchor`, flipping/clamping so it never leaves
/// the screen (above the taskbar). Returns (x, y).
pub fn menu_place(
    anchor: (f32, f32),
    menu_w: f32,
    menu_h: f32,
    screen_w: f32,
    screen_h: f32,
    bar_h: f32,
) -> (f32, f32) {
    let mut x = anchor.0;
    let mut y = anchor.1;
    if x + menu_w > screen_w - 8.0 {
        x = (anchor.0 - menu_w).max(8.0);
    }
    if y + menu_h > screen_h - bar_h - 8.0 {
        y = (screen_h - bar_h - menu_h - 8.0).max(8.0);
    }
    (x.max(8.0), y.max(8.0))
}

/// Row rects (y, height) per item inside a menu at `menu_y`.
pub fn menu_rows(items: &[MenuItem], menu_y: f32, row_h: f32) -> Vec<(f32, f32)> {
    let mut y = menu_y + 6.0;
    items
        .iter()
        .map(|i| {
            let h = if i.separator { 9.0 } else { row_h };
            let row = (y, h);
            y += h;
            row
        })
        .collect()
}

// ---------- calendar ----------

pub const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
pub const WEEKDAY_SHORT: [&str; 7] = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];

pub fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

pub fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

/// Weekday of a date, Monday = 0 … Sunday = 6 (days-from-civil).
pub fn weekday(year: i64, month: u32, day: u32) -> usize {
    // Howard Hinnant days_from_civil; epoch 1970-01-01 = Thursday.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    // days=0 -> Thursday (Mon=0 => 3).
    (days + 3).rem_euclid(7) as usize
}

/// 42-cell Monday-first month grid; `None` = padding.
pub fn month_grid(year: i64, month: u32) -> Vec<Option<u32>> {
    let lead = weekday(year, month, 1);
    let days = days_in_month(year, month);
    (0..42)
        .map(|i| {
            if i < lead || i >= lead + days as usize {
                None
            } else {
                Some((i - lead + 1) as u32)
            }
        })
        .collect()
}

pub fn shift_month(year: i64, month: u32, delta: i32) -> (i64, u32) {
    let total = year * 12 + (month as i64 - 1) + delta as i64;
    (total.div_euclid(12), (total.rem_euclid(12) + 1) as u32)
}

// ---------- live system snapshot ----------

/// Parse the aggregate `cpu` line of /proc/stat -> (total, idle).
pub fn parse_proc_stat_cpu(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    let vals: Vec<u64> = line[4..]
        .split_whitespace()
        .filter_map(|v| v.parse().ok())
        .collect();
    if vals.len() < 5 {
        return None;
    }
    let total: u64 = vals.iter().sum();
    let idle = vals[3] + vals[4]; // idle + iowait
    Some((total, idle))
}

pub fn cpu_pct(prev: (u64, u64), cur: (u64, u64)) -> f32 {
    let dt = cur.0.saturating_sub(prev.0);
    let di = cur.1.saturating_sub(prev.1);
    if dt == 0 {
        return 0.0;
    }
    ((dt - di.min(dt)) as f32 / dt as f32 * 100.0).clamp(0.0, 100.0)
}

pub fn parse_uptime_secs(text: &str) -> Option<u64> {
    text.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .map(|v| v as u64)
}

pub fn format_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, (secs % 86_400) / 3600, (secs % 3600) / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

/// Battery from /sys/class/power_supply contents already read:
/// (capacity %, charging). `None` capacity = no battery.
pub fn battery_label(capacity: Option<u8>, status: &str) -> Option<String> {
    let pct = capacity?;
    Some(match status.trim() {
        "Charging" => format!("{pct}% charging"),
        "Full" => format!("{pct}% full"),
        _ => format!("{pct}% battery"),
    })
}

pub fn read_battery() -> Option<(u8, String)> {
    let rd = std::fs::read_dir("/sys/class/power_supply").ok()?;
    for e in rd.flatten() {
        let kind = std::fs::read_to_string(e.path().join("type")).unwrap_or_default();
        if kind.trim() != "Battery" {
            continue;
        }
        let cap: u8 = std::fs::read_to_string(e.path().join("capacity"))
            .ok()?
            .trim()
            .parse()
            .ok()?;
        let status = std::fs::read_to_string(e.path().join("status")).unwrap_or_default();
        return Some((cap.min(100), status.trim().to_string()));
    }
    None
}

#[derive(Clone, Debug, Default)]
pub struct SysSnapshot {
    pub cpu_pct: f32,
    pub mem_pct: f32,
    pub mem_label: String,
    pub battery: Option<String>,
    pub battery_pct: Option<u8>,
    pub uptime: String,
    pub load1: f32,
    pub cpu_count: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, kind: EntryKind, size: u64, modified: i64) -> DesktopEntry {
        DesktopEntry {
            name: name.into(),
            path: PathBuf::from(format!("/home/u/Desktop/{name}")),
            kind,
            size,
            modified,
        }
    }

    #[test]
    fn classify_by_extension_and_folder() {
        assert_eq!(classify("Photos", true, false), EntryKind::Folder);
        assert_eq!(classify("a.PNG", false, false), EntryKind::Image);
        assert_eq!(classify("app.desktop", false, false), EntryKind::App);
        assert_eq!(classify("x.tar.gz", false, false), EntryKind::Archive);
        assert_eq!(classify("main.rs", false, false), EntryKind::Code);
        assert_eq!(classify("noext", false, true), EntryKind::Link);
        assert_eq!(
            entry("report.pdf", EntryKind::Pdf, 2048, 0).ext_badge(),
            "PDF"
        );
        assert_eq!(entry("Photos", EntryKind::Folder, 0, 0).ext_badge(), "");
    }

    #[test]
    fn sort_modes_keep_folders_first() {
        let mut v = vec![
            entry("b.txt", EntryKind::Text, 10, 100),
            entry("Zoo", EntryKind::Folder, 0, 50),
            entry("a.png", EntryKind::Image, 999, 200),
        ];
        sort_entries(&mut v, SortMode::Name);
        assert_eq!(v[0].name, "Zoo");
        assert_eq!(v[1].name, "a.png");
        sort_entries(&mut v, SortMode::Size);
        assert_eq!(v[1].name, "a.png");
        sort_entries(&mut v, SortMode::Date);
        assert_eq!(v[1].name, "a.png");
        assert_eq!(SortMode::from_id("sort:date"), Some(SortMode::Date));
    }

    #[test]
    fn scan_skips_hidden_and_sorts() {
        let dir = std::env::temp_dir().join(format!("crabby-desk-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Projects")).unwrap();
        std::fs::write(dir.join("notes.md"), "hi").unwrap();
        std::fs::write(dir.join(".hidden"), "x").unwrap();
        let entries = scan_desktop(&dir, SortMode::Name);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "Projects");
        assert_eq!(entries[1].kind, EntryKind::Text);
        assert!(scan_desktop(Path::new("/nonexistent-xyz"), SortMode::Name).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_dirs_and_unique_names() {
        let home = Path::new("/home/u");
        assert_eq!(
            parse_user_dirs_desktop("XDG_DESKTOP_DIR=\"$HOME/Desktop\"\n", home),
            Some(PathBuf::from("/home/u/Desktop"))
        );
        assert_eq!(
            parse_user_dirs_desktop("XDG_DESKTOP_DIR=\"/data/desk\"\n", home),
            Some(PathBuf::from("/data/desk"))
        );
        assert_eq!(parse_user_dirs_desktop("", home), None);
        let existing = vec!["New folder".to_string(), "New folder 2".to_string()];
        assert_eq!(unique_new_name(&existing, "New folder", ""), "New folder 3");
        assert_eq!(unique_new_name(&[], "Untitled", ".txt"), "Untitled.txt");
    }

    #[test]
    fn grid_is_column_major_and_double_click_window() {
        assert_eq!(grid_rows(744.0, 98.0), 7);
        assert_eq!(grid_pos(0, 7), (0, 0));
        assert_eq!(grid_pos(7, 7), (1, 0));
        assert_eq!(grid_pos(8, 7), (1, 1));
        assert!(is_double_click(Some((1000, "a")), 1300, "a"));
        assert!(!is_double_click(Some((1000, "a")), 1600, "a"));
        assert!(!is_double_click(Some((1000, "a")), 1100, "b"));
        assert!(!is_double_click(None, 1100, "a"));
    }

    #[test]
    fn menus_have_checked_sort_and_danger_trash() {
        let menu = empty_desktop_menu(SortMode::Date, true);
        assert!(menu.iter().any(|i| i.id == "sort:date" && i.checked));
        assert!(menu.iter().any(|i| i.id == "widgets" && i.checked));
        let e = entry("a.txt", EntryKind::Text, 1, 0);
        let menu = entry_menu(&e);
        assert!(menu.iter().any(|i| i.id == "trash" && i.danger));
        // Menu placement flips at the right/bottom edges.
        let (x, y) = menu_place((1200.0, 700.0), 280.0, 300.0, 1280.0, 800.0, 56.0);
        assert!(x + 280.0 <= 1280.0 && y + 300.0 <= 800.0 - 56.0);
        let rows = menu_rows(&menu, 100.0, 36.0);
        assert_eq!(rows.len(), menu.len());
        assert!(menu_height(&menu, 36.0) > 200.0);
    }

    #[test]
    fn calendar_math_known_dates() {
        // 2026-12-16 is a Wednesday (Mon=0 -> 2); Dec 2026 starts Tuesday.
        assert_eq!(weekday(2026, 12, 16), 2);
        assert_eq!(weekday(2026, 12, 1), 1);
        assert_eq!(weekday(1970, 1, 1), 3); // Thursday
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2026, 2), 28);
        let grid = month_grid(2026, 12);
        assert_eq!(grid.len(), 42);
        assert_eq!(grid[0], None);
        assert_eq!(grid[1], Some(1));
        assert_eq!(grid[31], Some(31));
        assert_eq!(shift_month(2026, 12, 1), (2027, 1));
        assert_eq!(shift_month(2026, 1, -1), (2025, 12));
    }

    #[test]
    fn system_parsers() {
        let a = parse_proc_stat_cpu("cpu  100 0 100 800 0 0 0 0\ncpu0 1 2 3\n").unwrap();
        let b = parse_proc_stat_cpu("cpu  200 0 200 1400 0 0 0 0\n").unwrap();
        assert!((cpu_pct(a, b) - 25.0).abs() < 0.1);
        assert_eq!(parse_uptime_secs("90061.5 123.4"), Some(90061));
        assert_eq!(format_uptime(90061), "1d 1h");
        assert_eq!(format_uptime(3660), "1h 1m");
        assert_eq!(
            battery_label(Some(82), "Charging").as_deref(),
            Some("82% charging")
        );
        assert_eq!(battery_label(None, "Discharging"), None);
        assert_eq!(human_bytes(1536), "1.5 KiB");
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_trash_suffix_exhaustion_never_returns_taken_name() {
        let dir = std::env::temp_dir().join(format!("crabby-proof7-trash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("name"), "x").unwrap();
        for i in 2..=1000 {
            std::fs::write(dir.join(format!("name.{i}")), "x").unwrap();
        }
        let target = trash_target(&dir, "name");
        assert!(!target.exists(), "returned taken target {target:?}");
        let existing: Vec<String> = std::iter::once("New".to_string())
            .chain((2..=1000).map(|i| format!("New {i}")))
            .collect();
        let name = unique_new_name(&existing, "New", "");
        assert!(!existing.iter().any(|e| e.eq_ignore_ascii_case(&name)));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof7_trashinfo_path_percent_encoded() {
        let encoded = trashinfo_path_value(Path::new("/home/u/a\nDeletionDate=evil b.txt"));
        assert!(
            !encoded.contains('\n') && !encoded.contains(' '),
            "{encoded}"
        );
        assert!(encoded.contains("%0A"), "{encoded}");
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    #[test]
    fn proof10_user_dirs_home_prefix_and_traversal() {
        let home = Path::new("/home/alice");
        assert_eq!(
            parse_user_dirs_desktop("XDG_DESKTOP_DIR=\"$HOME/Desktop\"\n", home),
            Some(PathBuf::from("/home/alice/Desktop"))
        );
        assert_eq!(
            parse_user_dirs_desktop("XDG_DESKTOP_DIR=\"$HOME/../../etc\"\n", home),
            None
        );
        assert_eq!(
            parse_user_dirs_desktop("XDG_DESKTOP_DIR=\"$HOMEevil\"\n", home),
            None
        );
        assert_eq!(
            parse_user_dirs_desktop("XDG_DESKTOP_DIR=\"\"\"$HOME/Desktop\"\"\"\n", home),
            None
        );
        // Empty/malformed first line must not hide a later valid one,
        // and a duplicate later line must not override the first valid.
        assert_eq!(
            parse_user_dirs_desktop(
                "XDG_DESKTOP_DIR=\"\"\nXDG_DESKTOP_DIR=\"$HOME/Desktop\"\n",
                home
            ),
            Some(PathBuf::from("/home/alice/Desktop"))
        );
        assert_eq!(
            parse_user_dirs_desktop(
                "XDG_DESKTOP_DIR=\"$HOME/Desktop\"\nXDG_DESKTOP_DIR=\"/etc\"\n",
                home
            ),
            Some(PathBuf::from("/home/alice/Desktop"))
        );
        // Relative value is not an absolute desktop dir.
        assert_eq!(
            parse_user_dirs_desktop("XDG_DESKTOP_DIR=\"Desktop\"\n", home),
            None
        );
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_trash_target_cannot_escape() {
        let dir = std::env::temp_dir().join(format!("crabby-proof12-trash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["../../etc/passwd", "/etc/passwd", "..", "a/b"] {
            let target = trash_target(&dir, name);
            assert_eq!(
                target.parent(),
                Some(dir.as_path()),
                "{name:?} escaped to {target:?}"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
