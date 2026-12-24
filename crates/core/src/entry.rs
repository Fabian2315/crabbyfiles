//! Directory enumeration, entry metadata, sorting, standard places,
//! and folder-size calculation.

use std::cmp::Ordering;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Coarse file classification used for icons, grouping, and type sorting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Folder,
    Image,
    Video,
    Audio,
    Document,
    Spreadsheet,
    Presentation,
    Archive,
    Code,
    Text,
    Executable,
    Link,
    Other,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Folder => "Folder",
            Kind::Image => "Image",
            Kind::Video => "Video",
            Kind::Audio => "Audio",
            Kind::Document => "Document",
            Kind::Spreadsheet => "Spreadsheet",
            Kind::Presentation => "Presentation",
            Kind::Archive => "Archive",
            Kind::Code => "Code",
            Kind::Text => "Text",
            Kind::Executable => "Executable",
            Kind::Link => "Link",
            Kind::Other => "File",
        }
    }

    pub fn from_extension(ext: &str) -> Kind {
        // Lowercase into a stack buffer: this runs per directory entry,
        // and extensions are short. Longer inputs cannot match anyway.
        let mut buf = [0u8; 16];
        if ext.len() > buf.len() || !ext.is_ascii() {
            return Kind::Other;
        }
        buf[..ext.len()].copy_from_slice(ext.as_bytes());
        buf[..ext.len()].make_ascii_lowercase();
        match std::str::from_utf8(&buf[..ext.len()]).unwrap_or("") {
            "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp" | "svg" | "ico" | "tif" | "tiff"
            | "avif" | "heic" | "heif" | "jxl" | "qoi" | "tga" | "psd" | "xcf" => Kind::Image,
            "mp4" | "mkv" | "avi" | "mov" | "webm" | "wmv" | "flv" | "m4v" | "mpg" | "mpeg"
            | "3gp" | "mts" => Kind::Video,
            "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" | "opus" | "m4b" | "aiff" | "wma"
            | "mid" | "midi" => Kind::Audio,
            "pdf" | "doc" | "docx" | "docm" | "odt" | "rtf" | "epub" | "mobi" | "azw3" | "tex"
            | "pages" => Kind::Document,
            "xls" | "xlsx" | "xlsm" | "xlsb" | "ods" | "csv" | "tsv" | "numbers" => {
                Kind::Spreadsheet
            }
            "ppt" | "pptx" | "pptm" | "odp" | "key" => Kind::Presentation,
            "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "zst" | "iso" | "lz4" | "cab"
            | "cpio" | "ar" | "dmg" | "img" | "tgz" | "tbz2" | "txz" | "tzst" => Kind::Archive,
            "rs" | "c" | "h" | "cpp" | "hpp" | "py" | "js" | "mjs" | "cjs" | "ts" | "tsx"
            | "jsx" | "go" | "java" | "kt" | "kts" | "swift" | "rb" | "php" | "html" | "htm"
            | "css" | "scss" | "sass" | "less" | "sh" | "bash" | "zsh" | "fish" | "ps1" | "bat"
            | "cmd" | "toml" | "yaml" | "yml" | "json" | "jsonc" | "xml" | "sql" | "lua" | "pl"
            | "r" | "scala" | "hs" | "ml" | "clj" | "ex" | "exs" | "erl" | "dart" | "vue"
            | "svelte" | "ipynb" | "lock" => Kind::Code,
            "txt" | "md" | "markdown" | "log" | "ini" | "cfg" | "conf" | "env" | "gitignore"
            | "license" | "rst" | "org" => Kind::Text,
            "exe" | "msi" | "dll" | "so" | "dylib" | "appimage" | "deb" | "rpm" | "apk" | "com"
            | "scr" | "flatpak" => Kind::Executable,
            "lnk" | "url" => Kind::Link,
            _ => Kind::Other,
        }
    }
}

/// One file or folder in a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub is_hidden: bool,
    /// File size in bytes; 0 for folders (use [`folder_size`] explicitly).
    pub size: u64,
    /// Modification time as Unix seconds; 0 if unavailable.
    pub modified_unix: i64,
    pub kind: Kind,
    /// Lowercase extension without the dot; empty when none.
    pub extension: String,
}

impl Entry {
    pub fn from_path(path: &Path) -> io::Result<Entry> {
        let meta = fs::symlink_metadata(path)?;
        Ok(Entry::from_metadata(path.to_path_buf(), &meta))
    }

    pub fn from_metadata(path: PathBuf, meta: &fs::Metadata) -> Entry {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        Entry::from_parts(path, name, meta)
    }

    pub(crate) fn from_parts(path: PathBuf, name: String, meta: &fs::Metadata) -> Entry {
        let is_symlink = meta.file_type().is_symlink();
        // For symlinks, report the target's dir-ness when resolvable.
        let is_dir = if is_symlink {
            fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false)
        } else {
            meta.is_dir()
        };
        let extension = match name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_ascii_lowercase(),
            _ => String::new(),
        };
        let kind = if is_dir {
            Kind::Folder
        } else if is_symlink && extension.is_empty() {
            Kind::Link
        } else {
            Kind::from_extension(&extension)
        };
        // Signed: pre-1970 files (archives, scans, preserved
        // timestamps) sort and display by their real date, not
        // as 1970.
        let modified_unix = meta
            .modified()
            .ok()
            .map(|t| match t.duration_since(UNIX_EPOCH) {
                Ok(d) => d.as_secs() as i64,
                Err(e) => -(e.duration().as_secs() as i64),
            })
            .unwrap_or(0);
        Entry {
            is_hidden: is_hidden(&path, &name, meta),
            name,
            path,
            is_dir,
            is_symlink,
            size: if is_dir { 0 } else { meta.len() },
            modified_unix,
            kind,
            extension,
        }
    }

    pub fn size_label(&self) -> String {
        if self.is_dir {
            "—".to_string()
        } else {
            format_size(self.size)
        }
    }
}

fn is_hidden(path: &Path, name: &str, _meta: &fs::Metadata) -> bool {
    if name.starts_with('.') && name.len() > 1 {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
        if _meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0 {
            return true;
        }
    }
    let _ = path;
    false
}

/// A directory listing: entries plus navigation context.
#[derive(Debug, Clone)]
pub struct Listing {
    pub path: PathBuf,
    pub parent: Option<PathBuf>,
    pub entries: Vec<Entry>,
    /// Entries that could not be stat'ed and were skipped.
    pub skipped: usize,
}

impl Listing {
    pub fn total_count(&self) -> usize {
        self.entries.len()
    }

    pub fn visible(&self, show_hidden: bool) -> Vec<&Entry> {
        self.entries
            .iter()
            .filter(|e| show_hidden || !e.is_hidden)
            .collect()
    }
}

/// Enumerate a directory. Unreadable entries are counted in `skipped`
/// rather than failing the whole listing.
pub fn list_directory(path: &Path) -> io::Result<Listing> {
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    for item in fs::read_dir(path)? {
        match item {
            Ok(dir_entry) => match dir_entry.metadata() {
                // DirEntry::metadata does not traverse symlinks.
                Ok(meta) => {
                    let name = dir_entry.file_name().to_string_lossy().into_owned();
                    entries.push(Entry::from_parts(dir_entry.path(), name, &meta));
                }
                Err(_) => skipped += 1,
            },
            Err(_) => skipped += 1,
        }
    }
    Ok(Listing {
        parent: path.parent().map(|p| p.to_path_buf()),
        path: path.to_path_buf(),
        entries,
        skipped,
    })
}

/// Sort keys for listings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    Name,
    Type,
    Size,
    Modified,
    Extension,
}

impl SortKey {
    pub fn from_str(s: &str) -> Option<SortKey> {
        match s.to_ascii_lowercase().as_str() {
            "name" => Some(SortKey::Name),
            "type" | "kind" => Some(SortKey::Type),
            "size" => Some(SortKey::Size),
            "modified" | "date" => Some(SortKey::Modified),
            "extension" | "ext" => Some(SortKey::Extension),
            _ => None,
        }
    }
}

/// Compare complete names in natural order (`file2` < `file10`).
///
/// ASCII digit runs compare by numeric value at any length, ignoring leading
/// zeros. Other characters compare by the first scalar of their Unicode
/// lowercase mappings. That primary order can tie distinct names (`a01` vs
/// `a1`, `A` vs `a`); such ties are broken by comparing the original full
/// names, so only identical names compare equal and every caller gets a
/// total, deterministic order without adding its own tie-break. The raw
/// fallback is deferred until the whole primary order ties, so a later
/// numeric or suffix difference still wins over an earlier case or padding
/// difference (the listing order [`sort_entries`] has always produced).
/// This intentionally differs from `path_input::natural_cmp`, which breaks
/// case/padding ties immediately at the differing position for completion
/// candidates.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    // Allocation-free: this is the sort comparator, so it runs
    // O(n log n) times on large folders.
    let (original_a, original_b) = (a, b);
    let (mut a, mut b) = (a, b);
    loop {
        let (Some(ca), Some(cb)) = (a.chars().next(), b.chars().next()) else {
            break;
        };
        if ca.is_ascii_digit() && cb.is_ascii_digit() {
            let run_a = a.bytes().take_while(u8::is_ascii_digit).count();
            let run_b = b.bytes().take_while(u8::is_ascii_digit).count();
            let trim_a = a[..run_a].trim_start_matches('0');
            let trim_b = b[..run_b].trim_start_matches('0');
            match trim_a
                .len()
                .cmp(&trim_b.len())
                .then_with(|| trim_a.cmp(trim_b))
            {
                Ordering::Equal => {
                    a = &a[run_a..];
                    b = &b[run_b..];
                    continue;
                }
                ord => return ord,
            }
        }
        let la = ca.to_lowercase().next().unwrap_or(ca);
        let lb = cb.to_lowercase().next().unwrap_or(cb);
        match la.cmp(&lb) {
            Ordering::Equal => {
                a = &a[ca.len_utf8()..];
                b = &b[cb.len_utf8()..];
            }
            ord => return ord,
        }
    }
    match a.chars().count().cmp(&b.chars().count()) {
        // Primary order tied (both names exhausted): fall back to the raw
        // names so distinct names never compare equal (#945).
        Ordering::Equal => original_a.cmp(original_b),
        ord => ord,
    }
}

/// Sort entries in place. Folders always come first, regardless of key or
/// direction (matching Explorer's "folders on top" expectation).
pub fn sort_entries(entries: &mut [Entry], key: SortKey, ascending: bool) {
    // `natural_cmp` is a total order, so every key's name fallback is
    // deterministic for unique names in a folder. Unstable sorting avoids
    // scratch space on huge folders.
    entries.sort_unstable_by(|a, b| {
        match (a.is_dir, b.is_dir) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        let ord = match key {
            SortKey::Name => natural_cmp(&a.name, &b.name),
            SortKey::Type => a
                .kind
                .label()
                .cmp(b.kind.label())
                .then_with(|| natural_cmp(&a.name, &b.name)),
            SortKey::Size => a
                .size
                .cmp(&b.size)
                .then_with(|| natural_cmp(&a.name, &b.name)),
            SortKey::Modified => a
                .modified_unix
                .cmp(&b.modified_unix)
                .then_with(|| natural_cmp(&a.name, &b.name)),
            SortKey::Extension => {
                natural_cmp(&a.extension, &b.extension).then_with(|| natural_cmp(&a.name, &b.name))
            }
        };
        if ascending {
            ord
        } else {
            ord.reverse()
        }
    });
}

/// A standard location shown in the sidebar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub label: String,
    pub path: PathBuf,
    pub icon: &'static str,
}

pub fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// One XDG user directory (`XDG_DOCUMENTS_DIR` etc.) from the
/// environment or `~/.config/user-dirs.dirs`, expanding `$HOME`.
/// Localized/relocated folders (e.g. `~/Dokumente`) are found
/// this way; the English subfolder name is only a fallback.
#[cfg(not(windows))]
fn xdg_user_dir(home: &Path, key: &str) -> Option<PathBuf> {
    let env_value = std::env::var(key).ok();
    let config_home = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    xdg_user_dir_with(home, key, env_value.as_deref(), config_home.as_deref())
}

/// Pure core of [`xdg_user_dir`]: the environment value for
/// `key` and `XDG_CONFIG_HOME` are injected so tests never
/// depend on (or mutate) the process environment — a CI
/// machine with `XDG_CONFIG_HOME` set must not change what
/// the file-parsing test observes. A relative
/// `XDG_CONFIG_HOME` is ignored per the basedir spec.
#[cfg(not(windows))]
fn xdg_user_dir_with(
    home: &Path,
    key: &str,
    env_value: Option<&str>,
    config_home: Option<&Path>,
) -> Option<PathBuf> {
    let expand = |value: &str| -> Option<PathBuf> {
        let value = value.trim().trim_matches('"');
        if value.is_empty() {
            return None;
        }
        let expanded = value
            .replace("$HOME", &home.to_string_lossy())
            .replace("${HOME}", &home.to_string_lossy());
        let path = PathBuf::from(expanded);
        // A user dir pointing at home itself means "unset" in
        // xdg-user-dirs convention; ignore it.
        (path != home).then_some(path)
    };
    if let Some(value) = env_value {
        if let Some(path) = expand(value) {
            return Some(path);
        }
    }
    let config = config_home
        .filter(|p| p.is_absolute())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(".config"));
    // Bounded read: user-dirs.dirs is a few lines; a huge or
    // special file there must not be loaded whole at startup.
    let text = {
        use std::io::Read;
        let mut bytes = Vec::new();
        fs::File::open(config.join("user-dirs.dirs"))
            .ok()?
            .take(64 * 1024 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > 64 * 1024 {
            return None;
        }
        String::from_utf8_lossy(&bytes).into_owned()
    };
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if let Some((name, value)) = line.split_once('=') {
            if name.trim() == key {
                return expand(value);
            }
        }
    }
    None
}

/// Standard places: Home, Documents, Downloads, Pictures, Music, Videos,
/// Desktop, and the filesystem root / system drive. Only places that exist
/// are returned (root always does). On Linux the XDG user directories
/// win over the English folder names.
pub fn places() -> Vec<Place> {
    let mut out = Vec::new();
    if let Some(home) = home_dir() {
        out.push(Place {
            label: "Home".into(),
            path: home.clone(),
            icon: "home",
        });
        for (label, sub, icon, xdg_key) in [
            ("Desktop", "Desktop", "desktop", "XDG_DESKTOP_DIR"),
            ("Documents", "Documents", "documents", "XDG_DOCUMENTS_DIR"),
            ("Downloads", "Downloads", "downloads", "XDG_DOWNLOAD_DIR"),
            ("Pictures", "Pictures", "pictures", "XDG_PICTURES_DIR"),
            ("Music", "Music", "music", "XDG_MUSIC_DIR"),
            ("Videos", "Videos", "videos", "XDG_VIDEOS_DIR"),
        ] {
            #[cfg(not(windows))]
            let path = xdg_user_dir(&home, xdg_key)
                .filter(|p| p.is_dir())
                .unwrap_or_else(|| home.join(sub));
            #[cfg(windows)]
            let path = {
                let _ = xdg_key;
                home.join(sub)
            };
            if path.is_dir() {
                out.push(Place {
                    label: label.into(),
                    path,
                    icon,
                });
            }
        }
    }
    #[cfg(windows)]
    {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        out.push(Place {
            label: format!("Local Disk ({drive})"),
            path: PathBuf::from(format!("{drive}\\")),
            icon: "drive",
        });
    }
    #[cfg(not(windows))]
    {
        out.push(Place {
            label: "Computer (/)".into(),
            path: PathBuf::from("/"),
            icon: "drive",
        });
    }
    out
}

/// Recursive folder size in bytes. Symlinks are not followed (their own
/// size is counted), unreadable entries are skipped.
pub fn folder_size(path: &Path) -> u64 {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    if !meta.is_dir() {
        return meta.len();
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(read) = fs::read_dir(&dir) {
            for item in read.flatten() {
                if let Ok(m) = item.metadata() {
                    if m.is_dir() && !m.file_type().is_symlink() {
                        stack.push(item.path());
                    } else {
                        total = total.saturating_add(m.len());
                    }
                }
            }
        }
    }
    total
}

/// Count files and folders recursively: (files, folders).
pub fn folder_counts(path: &Path) -> (u64, u64) {
    let (mut files, mut folders) = (0u64, 0u64);
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(read) = fs::read_dir(&dir) {
            for item in read.flatten() {
                if let Ok(m) = item.metadata() {
                    if m.is_dir() && !m.file_type().is_symlink() {
                        folders += 1;
                        stack.push(item.path());
                    } else {
                        files += 1;
                    }
                }
            }
        }
    }
    (files, folders)
}

/// Recursive usage totals for one tree, with the honesty fields a
/// Properties/usage surface needs: hard-link-aware unique bytes,
/// skipped (unreadable) entries, and whether caps cut the walk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageReport {
    pub files: u64,
    pub folders: u64,
    pub symlinks: u64,
    /// Sum of file lengths counting every hard link.
    pub logical_bytes: u64,
    /// Sum counting each inode once (Unix; equals logical where
    /// inode identity is unavailable).
    pub unique_bytes: u64,
    /// Entries that could not be stat'ed/read and were skipped.
    pub skipped: u64,
    /// True when `max_entries` or cancellation stopped the walk:
    /// totals are a floor, not the whole tree.
    pub truncated: bool,
}

/// Walk `path` (symlinked dirs never descended) collecting
/// [`UsageReport`], stopping after `max_entries` visited entries
/// or when `cancel` is set. Unlike [`folder_size`] this reports
/// what it could not see instead of silently undercounting.
pub fn usage_report(
    path: &Path,
    max_entries: u64,
    cancel: &std::sync::atomic::AtomicBool,
) -> UsageReport {
    use std::sync::atomic::Ordering;
    let mut report = UsageReport::default();
    #[cfg(unix)]
    let mut seen_inodes: std::collections::HashSet<(u64, u64)> = std::collections::HashSet::new();
    let mut visited: u64 = 0;
    let mut stack = vec![path.to_path_buf()];
    while let Some(current) = stack.pop() {
        if cancel.load(Ordering::SeqCst) || visited >= max_entries {
            report.truncated = true;
            break;
        }
        visited += 1;
        let meta = match fs::symlink_metadata(&current) {
            Ok(m) => m,
            Err(_) => {
                report.skipped += 1;
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            report.symlinks += 1;
            report.logical_bytes = report.logical_bytes.saturating_add(meta.len());
            report.unique_bytes = report.unique_bytes.saturating_add(meta.len());
            continue;
        }
        if meta.is_dir() {
            // The root itself is not counted as a folder inside
            // itself; nested folders are.
            if current != path {
                report.folders += 1;
            }
            match fs::read_dir(&current) {
                Ok(read) => {
                    for item in read {
                        match item {
                            Ok(item) => stack.push(item.path()),
                            Err(_) => report.skipped += 1,
                        }
                    }
                }
                Err(_) => report.skipped += 1,
            }
        } else {
            report.files += 1;
            report.logical_bytes = report.logical_bytes.saturating_add(meta.len());
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if seen_inodes.insert((meta.dev(), meta.ino())) {
                    report.unique_bytes = report.unique_bytes.saturating_add(meta.len());
                }
            }
            #[cfg(not(unix))]
            {
                report.unique_bytes = report.unique_bytes.saturating_add(meta.len());
            }
        }
    }
    report
}

pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Format Unix seconds as UTC `YYYY-MM-DD` without a date crate.
/// (Production UI layers local timezone/locale on top.)
pub fn format_date_utc(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    // Civil-from-days algorithm (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
pub(crate) mod testutil {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Unique temp directory, removed on drop.
    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new(tag: &str) -> TempDir {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir()
                .join(format!("crabby-core-test-{}-{tag}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
        pub fn path(&self) -> &std::path::Path {
            &self.0
        }
        pub fn write(&self, rel: &str, contents: &[u8]) -> PathBuf {
            let path = self.0.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, contents).unwrap();
            path
        }
        pub fn mkdir(&self, rel: &str) -> PathBuf {
            let path = self.0.join(rel);
            fs::create_dir_all(&path).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::TempDir;
    use super::*;

    #[test]
    fn lists_entries_with_metadata() {
        let dir = TempDir::new("list");
        dir.write("photo.png", b"12345");
        dir.write("notes.txt", b"hi");
        dir.mkdir("Subfolder");
        dir.write(".hidden", b"x");

        let listing = list_directory(dir.path()).unwrap();
        assert_eq!(listing.total_count(), 4);
        assert_eq!(listing.visible(false).len(), 3);
        assert_eq!(listing.parent.as_deref(), dir.path().parent());

        let photo = listing
            .entries
            .iter()
            .find(|e| e.name == "photo.png")
            .unwrap();
        assert_eq!(photo.size, 5);
        assert_eq!(photo.kind, Kind::Image);
        assert_eq!(photo.extension, "png");
        assert!(!photo.is_dir && !photo.is_hidden);
        assert!(photo.modified_unix > 0);

        let sub = listing
            .entries
            .iter()
            .find(|e| e.name == "Subfolder")
            .unwrap();
        assert!(sub.is_dir);
        assert_eq!(sub.kind, Kind::Folder);
        assert_eq!(sub.size_label(), "—");

        let hidden = listing
            .entries
            .iter()
            .find(|e| e.name == ".hidden")
            .unwrap();
        assert!(hidden.is_hidden);
    }

    #[test]
    fn list_missing_dir_errors() {
        assert!(list_directory(Path::new("/definitely/not/here/crabby")).is_err());
    }

    #[test]
    fn sorting_folders_first_and_natural_names() {
        let dir = TempDir::new("sort");
        for name in ["file10.txt", "file2.txt", "File1.txt", "aaa.zip"] {
            dir.write(name, b"x");
        }
        dir.mkdir("zzz-folder");
        dir.mkdir("aaa-folder");

        let mut listing = list_directory(dir.path()).unwrap();
        sort_entries(&mut listing.entries, SortKey::Name, true);
        let names: Vec<&str> = listing.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "aaa-folder",
                "zzz-folder",
                "aaa.zip",
                "File1.txt",
                "file2.txt",
                "file10.txt"
            ]
        );

        sort_entries(&mut listing.entries, SortKey::Name, false);
        let names: Vec<&str> = listing.entries.iter().map(|e| e.name.as_str()).collect();
        // Folders still first even descending.
        assert_eq!(&names[..2], ["zzz-folder", "aaa-folder"]);
        assert_eq!(names[2], "file10.txt");
    }

    #[test]
    fn natural_listing_sort_breaks_primary_ties_by_original_name() {
        // Case and numeric padding only affect the raw-name fallback. The numeric
        // value and the remaining suffix both take priority over that fallback.
        let expected = [
            "File02.TXT",
            "file02.txt",
            "file2.TXT",
            "file2.txt",
            "file02.zip",
            "File10.txt",
        ];
        for name in &expected[1..4] {
            // Primary order ties; the raw-name fallback inside
            // `natural_cmp` itself orders them (#945).
            assert_eq!(natural_cmp(expected[0], name), Ordering::Less);
        }

        let mut entries: Vec<_> = expected
            .iter()
            .rev()
            .map(|&name| Entry {
                name: name.into(),
                path: name.into(),
                is_dir: false,
                is_symlink: false,
                is_hidden: false,
                size: 0,
                modified_unix: 0,
                kind: Kind::Other,
                extension: String::new(),
            })
            .collect();
        sort_entries(&mut entries, SortKey::Name, true);
        let names: Vec<_> = entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, expected);
    }

    #[test]
    fn natural_cmp_is_a_total_order_for_case_and_leading_zeros() {
        // Regression test for #945: distinct names must never compare
        // equal. The raw-name fallback orders primary ties, matching the
        // long-standing `sort_entries` Name order: padding/case only break
        // ties after the numeric values and the whole suffix compare equal.
        assert_eq!(natural_cmp("a01", "a1"), Ordering::Less);
        assert_eq!(natural_cmp("a1", "a01"), Ordering::Greater);
        assert_eq!(natural_cmp("A", "a"), Ordering::Less);
        assert_eq!(natural_cmp("a", "A"), Ordering::Greater);
        assert_eq!(natural_cmp("file2", "file02"), Ordering::Greater);
        assert_eq!(natural_cmp("same2", "same2"), Ordering::Equal);
        // The fallback is deferred: a later numeric/suffix difference wins
        // over an earlier case or padding difference.
        assert_eq!(natural_cmp("A10", "a2"), Ordering::Greater);
        assert_eq!(natural_cmp("a02b", "a2a"), Ordering::Greater);
        assert_eq!(natural_cmp("File02.TXT", "file2.txt"), Ordering::Less);
    }

    #[test]
    fn natural_cmp_digit_runs_compare_by_value_at_any_length() {
        assert_eq!(natural_cmp("file2", "file10"), Ordering::Less);
        assert_eq!(natural_cmp("file10", "file2"), Ordering::Greater);
        assert_eq!(natural_cmp("a9b2", "a9b10"), Ordering::Less);
        assert_eq!(natural_cmp("a09b02", "a9b2"), Ordering::Less);
        // Beyond u64/u128: value is decided by trimmed length, then digits.
        assert_eq!(
            natural_cmp(
                "report99999999999999999999999999999999999999",
                "report100000000000000000000000000000000000000"
            ),
            Ordering::Less
        );
        assert_eq!(natural_cmp("x0", "x00"), Ordering::Less);
        assert_eq!(natural_cmp("x", "x0"), Ordering::Less);
        assert_eq!(natural_cmp("", ""), Ordering::Equal);
        assert_eq!(natural_cmp("", "a"), Ordering::Less);
    }

    #[test]
    fn natural_cmp_total_order_properties_over_corpus() {
        let corpus = [
            "",
            "0",
            "00",
            "1",
            "01",
            "001",
            "2",
            "02",
            "10",
            "a",
            "A",
            "a1",
            "a01",
            "A1",
            "a001",
            "a2",
            "a02b",
            "a2a",
            "a10",
            "A10",
            "file2",
            "File02",
            "file02",
            "file10",
            "file2.txt",
            "file02.TXT",
            "a!",
            "a-",
            "a_",
            "é2",
            "É2",
            "é10",
            "i2",
            "İ2",
            "chapter2-part02",
            "chapter02-part1",
            "chapter10-part1",
        ];
        for a in corpus {
            assert_eq!(natural_cmp(a, a), Ordering::Equal, "reflexivity {a:?}");
            for b in corpus {
                let ab = natural_cmp(a, b);
                assert_eq!(
                    ab,
                    natural_cmp(b, a).reverse(),
                    "antisymmetry ({a:?}, {b:?})"
                );
                if a != b {
                    assert_ne!(ab, Ordering::Equal, "distinct names ({a:?}, {b:?})");
                }
                for c in corpus {
                    let bc = natural_cmp(b, c);
                    let ac = natural_cmp(a, c);
                    if ab == Ordering::Less && bc == Ordering::Less {
                        assert_eq!(ac, Ordering::Less, "transitivity ({a:?}, {b:?}, {c:?})");
                    }
                    if ab == Ordering::Equal {
                        assert_eq!(ac, bc, "equal substitution ({a:?}, {b:?}, {c:?})");
                    }
                }
            }
        }
        // Sorting is deterministic regardless of input order.
        let mut forward = corpus;
        forward.sort_by(|a, b| natural_cmp(a, b));
        let mut reversed = corpus;
        reversed.reverse();
        reversed.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(forward, reversed);
    }

    #[test]
    fn sorting_by_size_type_modified() {
        let dir = TempDir::new("sort2");
        dir.write("big.bin", &[0u8; 100]);
        dir.write("small.txt", b"x");
        dir.write("mid.png", &[0u8; 50]);
        let mut listing = list_directory(dir.path()).unwrap();

        sort_entries(&mut listing.entries, SortKey::Size, true);
        let names: Vec<&str> = listing.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["small.txt", "mid.png", "big.bin"]);

        sort_entries(&mut listing.entries, SortKey::Type, true);
        let kinds: Vec<&str> = listing.entries.iter().map(|e| e.kind.label()).collect();
        assert_eq!(kinds, ["File", "Image", "Text"]); // alphabetical by label

        sort_entries(&mut listing.entries, SortKey::Modified, true);
        assert_eq!(listing.entries.len(), 3);
        assert_eq!(SortKey::from_str("date"), Some(SortKey::Modified));
        assert_eq!(SortKey::from_str("bogus"), None);
    }

    #[test]
    fn folder_size_and_counts_recursive() {
        let dir = TempDir::new("size");
        dir.write("a.txt", &[0u8; 10]);
        dir.write("sub/b.txt", &[0u8; 20]);
        dir.write("sub/deep/c.txt", &[0u8; 30]);
        assert_eq!(folder_size(dir.path()), 60);
        assert_eq!(folder_counts(dir.path()), (3, 2));
        assert_eq!(folder_size(&dir.path().join("a.txt")), 10);
        assert_eq!(folder_size(Path::new("/nope/crabby")), 0);
    }

    #[test]
    fn places_include_root_and_home() {
        let all = places();
        assert!(!all.is_empty());
        assert!(all.iter().any(|p| p.icon == "drive"));
        if home_dir().is_some() {
            assert!(all.iter().any(|p| p.label == "Home"));
        }
    }

    #[test]
    fn formatting_helpers() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(1024), "1.0 KB");
        assert_eq!(format_size(1536), "1.5 KB");
        assert_eq!(format_size(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_date_utc(0), "1970-01-01");
        assert_eq!(format_date_utc(1_700_000_000), "2023-11-14");
        assert_eq!(Kind::from_extension("JPG"), Kind::Image);
        assert_eq!(Kind::from_extension("unknownext"), Kind::Other);
    }

    #[test]
    fn kind_modern_extensions_and_signed_mtime() {
        assert_eq!(Kind::from_extension("HEIC"), Kind::Image);
        assert_eq!(Kind::from_extension("docx"), Kind::Document);
        assert_eq!(Kind::from_extension("xlsm"), Kind::Spreadsheet);
        assert_eq!(Kind::from_extension("mjs"), Kind::Code);
        assert_eq!(Kind::from_extension("opus"), Kind::Audio);
        let dir = testutil::TempDir::new("entry-mtime");
        let file = dir.write("old.txt", b"x");
        let when = UNIX_EPOCH - std::time::Duration::from_secs(86_400 * 365);
        // Write access: Windows refuses set_modified on a
        // read-only handle (PermissionDenied).
        fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(when)
            .unwrap();
        let entry = Entry::from_path(&file).unwrap();
        assert_eq!(entry.modified_unix, -86_400 * 365);
    }

    #[cfg(not(windows))]
    #[test]
    fn xdg_user_dir_expands_home_and_ignores_unset() {
        let dir = testutil::TempDir::new("entry-xdg");
        let home = dir.path();
        std::fs::create_dir_all(home.join(".config")).unwrap();
        std::fs::write(
            home.join(".config/user-dirs.dirs"),
            "# comment\nXDG_DOCUMENTS_DIR=\"$HOME/Dokumente\"\nXDG_MUSIC_DIR=\"$HOME/\"\n",
        )
        .unwrap();
        // Injected env/config: the result must not depend on
        // XDG_* variables on the test machine (CI may set
        // XDG_CONFIG_HOME, which used to redirect the file
        // lookup away from the fixture and return None).
        assert_eq!(
            xdg_user_dir_with(home, "XDG_DOCUMENTS_DIR", None, None),
            Some(home.join("Dokumente"))
        );
        assert_eq!(xdg_user_dir_with(home, "XDG_MUSIC_DIR", None, None), None);
        // An environment value wins over the file, and a
        // relative XDG_CONFIG_HOME is ignored (basedir spec),
        // so the fixture file is still found.
        assert_eq!(
            xdg_user_dir_with(
                home,
                "XDG_DOCUMENTS_DIR",
                Some("$HOME/EnvDocs"),
                Some(Path::new("relative/config")),
            ),
            Some(home.join("EnvDocs"))
        );
        assert_eq!(
            xdg_user_dir_with(
                home,
                "XDG_DOCUMENTS_DIR",
                None,
                Some(Path::new("relative/config")),
            ),
            Some(home.join("Dokumente"))
        );
        // An absolute XDG_CONFIG_HOME redirects the lookup.
        let other = testutil::TempDir::new("entry-xdg-other");
        assert_eq!(
            xdg_user_dir_with(home, "XDG_DOCUMENTS_DIR", None, Some(other.path())),
            None
        );
    }
    #[test]
    fn usage_report_counts_and_caps() {
        let dir = testutil::TempDir::new("usage");
        dir.write("a.txt", b"12345");
        dir.write("sub/b.txt", b"123");
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let report = usage_report(dir.path(), u64::MAX, &cancel);
        assert_eq!(report.files, 2);
        assert_eq!(report.folders, 1);
        assert_eq!(report.logical_bytes, 8);
        assert_eq!(report.unique_bytes, 8);
        assert!(!report.truncated);
        // Cap of 1 visited entry truncates honestly.
        let capped = usage_report(dir.path(), 1, &cancel);
        assert!(capped.truncated);
        // Pre-set cancellation truncates with no totals claimed.
        let cancelled = usage_report(
            dir.path(),
            u64::MAX,
            &std::sync::atomic::AtomicBool::new(true),
        );
        assert!(cancelled.truncated);
        assert_eq!(cancelled.files, 0);
    }

    #[cfg(unix)]
    #[test]
    fn usage_report_hard_links_unique_bytes() {
        let dir = testutil::TempDir::new("usagehard");
        let a = dir.write("a.txt", b"1234567890");
        fs::hard_link(&a, dir.path().join("b.txt")).unwrap();
        std::os::unix::fs::symlink(&a, dir.path().join("link.txt")).unwrap();
        let report = usage_report(
            dir.path(),
            u64::MAX,
            &std::sync::atomic::AtomicBool::new(false),
        );
        assert_eq!(report.files, 2);
        assert_eq!(report.symlinks, 1);
        assert_eq!(report.logical_bytes, 20 + a.to_string_lossy().len() as u64);
        assert_eq!(report.unique_bytes, 10 + a.to_string_lossy().len() as u64);
    }
}

/// Format Unix seconds as `YYYY-MM-DD` (UTC). Civil-date conversion after
/// Howard Hinnant's algorithm; no date/time dependency.
pub fn format_date(unix_seconds: i64) -> String {
    // 0 is the unavailable sentinel; negative is a real
    // pre-1970 date and displays as one.
    if unix_seconds == 0 {
        return "—".to_string();
    }
    let days = unix_seconds.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}
