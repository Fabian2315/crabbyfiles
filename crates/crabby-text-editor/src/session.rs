//! Editor session persistence: settings, open tabs, recent files
//! and unsaved-buffer recovery, in one small versioned text file
//! (same pattern as crabby-terminal's session file).
//!
//! Format (v1), one record per line, tab-separated, with `\\`,
//! `\t`, `\n`, `\r` and `\xNN` (other control characters, and
//! non-UTF-8 path bytes on Unix) escaping in string fields:
//! ```text
//! crabby-text-editor-session 1
//! theme\tlight|dark|glass
//! font\t<points, one decimal>
//! outline\t0|1
//! active\t<index>
//! find\t<open 0|1>\t<case 0|1>\t<whole-word 0|1>\t<match start byte or ->\t<escaped query>\t<escaped replace>
//! tab\t<path or empty for untitled>\t<cursor byte>\t<scroll line>
//! folds\t<tab index>\t<line:fingerprint-hex,...>  (collapsed folds)
//! cursors\t<tab index>\t<primary index>\t<anchor:head,...>  (selection set)
//! recovery\t<tab index>\t<escaped unsaved buffer text>
//! filefolds\t<path>\t<line:fingerprint-hex,...>  (closed files)
//! recent\t<path>
//! ```
//! Honest scope: recovery stores the unsaved *text* of dirty tabs
//! (capped, see [`MAX_RECOVERY_BYTES`]) so a crash or accidental
//! quit does not lose work; it is not autosave — the file on disk
//! is only written when the user saves. Collapsed folds are
//! restored per tab and remembered per file path (capped) so
//! reopening a file brings its folds back. Multi-cursor
//! selection sets restore too (capped; offsets clamp to the
//! restored text, so a file changed between sessions cannot
//! leave a cursor outside the document); undo history is
//! not restored. The global find-bar
//! state (open, query, replacement, case/whole-word options
//! and the current match start when it is still valid) is
//! restored: that puts the search query and replacement text
//! on disk in this per-user session file, where they can
//! outlive the tab they were searched in — the same file
//! already holds unsaved buffer text and file paths, and
//! `CRABBY_EDIT_SESSION=off` disables all persistence. The
//! `folds`/`filefolds`/`find` records are additive within v1:
//! older builds skip them as unknown lines. A file with
//! a foreign header, an unsupported version, or a size over
//! [`MAX_SESSION_BYTES`] is refused whole (caller starts
//! fresh) rather than half-applied; malformed individual
//! lines are skipped. Tabs, total recovery text, paths and
//! fold entries are all capped (see the `MAX_*` constants)
//! in both directions, so a crafted or runaway session file
//! cannot make restore allocate or respawn without bound, and
//! [`SessionState::serialize`] never emits a file [`parse`]
//! would refuse for size. Singleton records (theme/font/
//! outline/active) are first-valid-wins, so records appended
//! by corruption cannot override the real ones; the find
//! record keeps its documented last-valid-wins rule.
//!
//! [`parse`]: SessionState::parse

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Per-tab cap on stored unsaved text. Larger dirty buffers are
/// still listed as tabs; only their recovery copy is skipped (the
/// GUI says so in the status bar instead of pretending).
pub const MAX_RECOVERY_BYTES: usize = 2 * 1024 * 1024;
/// Recent-files list length kept.
pub const MAX_RECENT: usize = 12;
/// Files whose collapsed folds are remembered after closing.
pub const MAX_FILE_FOLDS: usize = 64;
/// Collapsed folds kept per file (a pathological file cannot
/// bloat the session).
pub const MAX_FOLDS_PER_FILE: usize = 4096;
/// Per-field cap on persisted find query/replacement text.
/// Oversize text is skipped whole, never truncated (a silently
/// truncated query would search for the wrong text).
pub const MAX_FIND_TEXT_BYTES: usize = 1024;
/// Tabs restored (each can reopen a file on launch, so an
/// unbounded list is a restore-time fork/file bomb).
pub const MAX_TABS: usize = 128;
/// Total unsaved recovery text across all tabs. The per-tab
/// cap alone allowed `MAX_TABS * MAX_RECOVERY_BYTES`.
pub const MAX_TOTAL_RECOVERY_BYTES: usize = 16 * 1024 * 1024;
/// Whole session file cap. Recovery is budgeted on its
/// escaped length in `serialize` (control characters expand
/// 4x), so a serialized session always fits under this and
/// `parse` never refuses what `serialize` wrote.
pub const MAX_SESSION_BYTES: usize = 40 * 1024 * 1024;
/// Per-path cap (bytes). Longer paths are dropped (recent /
/// file-folds) or degrade their tab to untitled, never
/// truncated into a different file.
pub const MAX_PATH_BYTES: usize = 8192;
/// Total collapsed-fold entries across tab and per-file
/// records (the per-file cap alone allowed ~64x4096 plus
/// 128x4096 entries).
pub const MAX_TOTAL_FOLDS: usize = 32_768;
/// Selections restored per tab. A set over the cap is skipped
/// whole (the primary caret still restores from the tab
/// record) rather than truncated into a different set.
pub const MAX_CURSORS_PER_TAB: usize = 1024;
/// Total restored selections across all tabs.
pub const MAX_TOTAL_CURSORS: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

impl ThemeChoice {
    pub fn key(self) -> &'static str {
        match self {
            ThemeChoice::Light => "light",
            ThemeChoice::Dark => "dark",
            ThemeChoice::Glass => "glass",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "light" => Some(ThemeChoice::Light),
            "dark" => Some(ThemeChoice::Dark),
            "glass" => Some(ThemeChoice::Glass),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TabState {
    /// `None` for an untitled tab.
    pub path: Option<PathBuf>,
    pub cursor: usize,
    pub scroll_line: usize,
    /// Unsaved buffer text when the tab was dirty at save time.
    pub recovery: Option<String>,
    /// Collapsed folds as `(start_line, start_line_fingerprint)`
    /// (see `folding.rs`); re-anchored by fingerprint on restore.
    pub folds: Vec<(usize, u64)>,
    /// Selection set as `(anchor, head)` byte offsets, empty
    /// when only the primary caret (in `cursor`) matters.
    pub selections: Vec<(usize, usize)>,
    /// Index of the primary selection within `selections`.
    pub primary_selection: usize,
}

/// Global find-bar state (app-wide, not per tab, matching the
/// GUI). `current_match_start` is a byte offset into the
/// then-active document, not a match index: an index is
/// meaningless if the file changed between sessions, and the
/// offset is re-validated against fresh matches on restore
/// (see [`validated_match_start`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindState {
    pub open: bool,
    pub query: String,
    pub replace: String,
    pub case_sensitive: bool,
    pub whole_word: bool,
    /// Regex find mode (additive field; absent in older files).
    pub regex: bool,
    pub current_match_start: Option<usize>,
}

impl FindState {
    /// All-default state serializes as no record at all, so
    /// sessions that never touched find stay byte-identical
    /// to pre-find v1 files.
    fn is_default(&self) -> bool {
        *self == FindState::default()
    }
    fn within_caps(&self) -> bool {
        self.query.len() <= MAX_FIND_TEXT_BYTES && self.replace.len() <= MAX_FIND_TEXT_BYTES
    }
}

/// The saved match range, only if `saved` is still exactly a
/// match start in the restored document. A stale offset (file
/// changed between sessions) yields `None`: restore must not
/// jump, scroll, or select text that is no longer a match.
pub fn validated_match_start(
    matches: &[(usize, usize)],
    saved: Option<usize>,
) -> Option<(usize, usize)> {
    let start = saved?;
    matches.iter().copied().find(|&(s, _)| s == start)
}

#[derive(Clone, Debug, PartialEq)]
pub struct SessionState {
    pub theme: ThemeChoice,
    pub font_size: f32,
    pub outline_open: bool,
    /// Soft word wrap (additive; absent in older files = off).
    pub wrap: bool,
    pub tabs: Vec<TabState>,
    pub active: usize,
    /// Most recent first.
    pub recent: Vec<PathBuf>,
    /// Collapsed folds remembered per file path, most recent
    /// first, so reopening a closed file restores its folds.
    pub file_folds: Vec<(PathBuf, Vec<(usize, u64)>)>,
    /// Global find-bar state; default when absent (old files).
    pub find: FindState,
}

impl Default for SessionState {
    fn default() -> Self {
        Self {
            theme: ThemeChoice::Dark,
            font_size: 14.0,
            outline_open: true,
            wrap: false,
            tabs: Vec::new(),
            active: 0,
            recent: Vec::new(),
            file_folds: Vec::new(),
            find: FindState::default(),
        }
    }
}

impl SessionState {
    /// Note a file as most-recently used (deduped, capped).
    pub fn note_recent(&mut self, path: PathBuf) {
        if path.as_os_str().is_empty() || path_len(&path) > MAX_PATH_BYTES {
            return;
        }
        self.recent.retain(|p| p != &path);
        // A hand-built list may hold other duplicates; the
        // invariant is a deduped most-recent-first list.
        // HashSet, not a Vec scan: a hand-built list with many
        // long paths made this quadratic.
        let mut seen: HashSet<PathBuf> = HashSet::new();
        self.recent.retain(|p| {
            if p.as_os_str().is_empty() || path_len(p) > MAX_PATH_BYTES {
                false
            } else {
                seen.insert(p.clone())
            }
        });
        self.recent.insert(0, path);
        self.recent.truncate(MAX_RECENT);
    }

    pub fn serialize(&self) -> String {
        let tabs = &self.tabs[..self.tabs.len().min(MAX_TABS)];
        let mut out = String::from(
            "crabby-text-editor-session 1
",
        );
        out.push_str(&format!(
            "theme	{}
",
            self.theme.key()
        ));
        // A hand-built NaN/inf/out-of-range size must not write
        // a record restore would clamp differently (or, for
        // NaN, propagate into the GUI).
        let font = if self.font_size.is_finite() {
            self.font_size.clamp(10.0, 28.0)
        } else {
            14.0
        };
        out.push_str(&format!(
            "font	{font:.1}
"
        ));
        out.push_str(&format!(
            "outline	{}
",
            u8::from(self.outline_open)
        ));
        if self.wrap {
            out.push_str("wrap\t1\n");
        }
        let active = if tabs.is_empty() {
            0
        } else {
            self.active.min(tabs.len() - 1)
        };
        out.push_str(&format!(
            "active	{active}
"
        ));
        if !self.find.is_default() && self.find.within_caps() {
            out.push_str(&format!(
                "find	{}	{}	{}	{}	{}	{}	{}
",
                u8::from(self.find.open),
                u8::from(self.find.case_sensitive),
                u8::from(self.find.whole_word),
                u8::from(self.find.regex),
                self.find
                    .current_match_start
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into()),
                escape(&self.find.query),
                escape(&self.find.replace),
            ));
        }
        for tab in tabs {
            // An over-cap path degrades to untitled (keeping
            // the tab, its index and any recovery copy)
            // rather than truncating into a different file.
            let path = match &tab.path {
                Some(path) if path_len(path) <= MAX_PATH_BYTES => escape_path(path),
                _ => String::new(),
            };
            out.push_str(&format!(
                "tab	{}	{}	{}
",
                path, tab.cursor, tab.scroll_line,
            ));
        }
        let mut fold_budget = MAX_TOTAL_FOLDS;
        for (i, tab) in tabs.iter().enumerate() {
            if !tab.folds.is_empty() && fold_budget > 0 {
                let (encoded, used) = encode_folds(&tab.folds, fold_budget);
                fold_budget -= used;
                if used > 0 {
                    out.push_str(&format!(
                        "folds	{i}	{encoded}
"
                    ));
                }
            }
        }
        let mut cursor_budget = MAX_TOTAL_CURSORS;
        for (i, tab) in tabs.iter().enumerate() {
            // Single non-caret selections persist too
            // (proof20: length-1 sets were skipped and the
            // anchor silently lost on round-trip).
            if !tab.selections.is_empty()
                && tab.selections.len() <= MAX_CURSORS_PER_TAB
                && tab.selections.len() <= cursor_budget
            {
                cursor_budget -= tab.selections.len();
                let encoded: Vec<String> = tab
                    .selections
                    .iter()
                    .map(|(anchor, head)| format!("{anchor}:{head}"))
                    .collect();
                out.push_str(&format!(
                    "cursors\t{i}\t{}\t{}\n",
                    tab.primary_selection.min(tab.selections.len() - 1),
                    encoded.join(",")
                ));
            }
        }
        let mut recovery_budget = MAX_TOTAL_RECOVERY_BYTES;
        // Escaped-length budget: control characters expand 4x
        // under escape(), so budgeting raw bytes alone could
        // serialize past MAX_SESSION_BYTES and the next launch
        // would refuse (and lose) the whole session. 24 MiB
        // escaped recovery + capped paths/folds/find stays
        // under the 40 MiB file cap.
        let mut recovery_escaped_budget = 24 * 1024 * 1024usize;
        for (i, tab) in tabs.iter().enumerate() {
            if let Some(text) = &tab.recovery {
                // Check the raw caps/budget before escaping:
                // escaping first allocated a 4x copy of a forged
                // 64 MiB recovery just to reject it (proof19).
                // The escaped length is also measured (without
                // allocating) before `escape` runs, so it only
                // runs for text that will actually be emitted.
                if text.len() <= MAX_RECOVERY_BYTES && text.len() <= recovery_budget {
                    if let Some(escaped_len) = escaped_len_capped(text, recovery_escaped_budget) {
                        let escaped = escape(text);
                        debug_assert_eq!(escaped.len(), escaped_len);
                        recovery_budget -= text.len();
                        recovery_escaped_budget -= escaped_len;
                        out.push_str(&format!("recovery\t{i}\t{escaped}\n"));
                    }
                }
            }
        }
        let mut seen_files: HashSet<&PathBuf> = HashSet::new();
        let mut file_count = 0usize;
        for (path, folds) in &self.file_folds {
            if file_count >= MAX_FILE_FOLDS || fold_budget == 0 {
                break;
            }
            if folds.is_empty()
                || path.as_os_str().is_empty()
                || path_len(path) > MAX_PATH_BYTES
                || seen_files.contains(path)
            {
                continue;
            }
            seen_files.insert(path);
            let (encoded, used) = encode_folds(folds, fold_budget);
            fold_budget -= used;
            if used > 0 {
                file_count += 1;
                out.push_str(&format!(
                    "filefolds	{}	{}
",
                    escape_path(path),
                    encoded
                ));
            }
        }
        let mut seen_recent: HashSet<&PathBuf> = HashSet::new();
        for path in &self.recent {
            if seen_recent.len() >= MAX_RECENT {
                break;
            }
            if path.as_os_str().is_empty()
                || path_len(path) > MAX_PATH_BYTES
                || seen_recent.contains(path)
            {
                continue;
            }
            seen_recent.insert(path);
            out.push_str(&format!(
                "recent	{}
",
                escape_path(path)
            ));
        }
        debug_assert!(out.len() <= MAX_SESSION_BYTES);
        out
    }

    /// Atomically write the session to `path`, owner-only on
    /// Unix (the file holds unsaved buffer text, find
    /// query/replacement and file paths): a `create_new` temp
    /// file in the same directory (never following a planted
    /// symlink), synced, then renamed over the destination,
    /// with a best-effort directory sync and temp cleanup on
    /// failure. A failed save leaves the previous session
    /// untouched. Note the rename replaces a symlinked
    /// destination itself rather than writing through it.
    /// The GUI writes through this (`App::save_session`), so
    /// the 0600/capped-read guarantees hold end to end.
    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        if path.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty session path",
            ));
        }
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(parent) = parent {
            let existed = parent.exists();
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            if !existed {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        // Refuse destinations rename would silently destroy
        // or split (FIFO/device/socket, hardlinked file,
        // read-only file), as save.rs does. A symlinked
        // destination is replaced itself (documented above),
        // so only non-symlink destinations are checked.
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink() {
                if !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "session path exists and is not a regular file",
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.nlink() > 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "session file has multiple hard links; atomic replace would split them",
                        ));
                    }
                }
                if meta.permissions().readonly() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "session file is read-only",
                    ));
                }
            }
        }
        let dir = parent.unwrap_or_else(|| Path::new("."));
        let text = self.serialize();
        // Temp names come from a counter seeded once with
        // pid + time (proof24): the old names were the same
        // 64 predictable `tmp-{pid}-{attempt}` names on
        // every call, so planting those 64 files made every
        // save fail until restart. Each attempt still uses
        // create_new + 0600, so a planted name or symlink
        // is never followed — it just costs one attempt.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        let seed = *SEED.get_or_init(|| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            nanos ^ (u64::from(std::process::id()) << 32) ^ 0x9e37_79b9_7f4a_7c15
        });
        let mut last_err = None;
        for _ in 0..64u32 {
            let n = seed.wrapping_add(COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            let tmp = dir.join(format!(
                ".crabby-text-editor-session.tmp-{}-{n}",
                std::process::id()
            ));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = match opts.open(&tmp) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => return Err(e),
            };
            let result = (|| -> io::Result<()> {
                file.write_all(text.as_bytes())?;
                file.sync_all()?;
                drop(file);
                std::fs::rename(&tmp, path)?;
                #[cfg(unix)]
                if let Ok(dir_file) = std::fs::File::open(dir) {
                    let _ = dir_file.sync_all();
                }
                Ok(())
            })();
            if result.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            return result;
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AlreadyExists, "session temp file exists")
        }))
    }

    /// Read and parse a session file, reading at most
    /// [`MAX_SESSION_BYTES`]+1 bytes so a crafted/growing file
    /// cannot exhaust memory before the size check.
    pub fn load_from(path: &Path) -> io::Result<SessionState> {
        // Refuse non-regular files without blocking on them
        // (proof24): opening a FIFO (or a symlink to one)
        // for reading blocks until a writer appears. On
        // Unix open with O_NONBLOCK first — harmless for a
        // regular file, and it makes the FIFO open return
        // immediately so the type check below can refuse
        // it; a symlink to a regular file still loads. The
        // flag value differs per OS, so name the ones known
        // and fall back to a plain open elsewhere on Unix.
        // Non-Unix gets a metadata pre-check instead.
        #[cfg(not(unix))]
        {
            let meta = std::fs::metadata(path)?;
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "session path is not a regular file",
                ));
            }
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "watchos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "dragonfly"
            ))]
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            opts.custom_flags(0o4000); // O_NONBLOCK
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "watchos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "dragonfly"
            ))]
            opts.custom_flags(0x4); // O_NONBLOCK
        }
        let file = opts.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "session path is not a regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_SESSION_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_SESSION_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("session file exceeds {MAX_SESSION_BYTES} bytes"),
            ));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "session file is not UTF-8"))?;
        SessionState::parse(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn parse(text: &str) -> Result<SessionState, String> {
        if text.len() > MAX_SESSION_BYTES {
            return Err(format!("session file exceeds {MAX_SESSION_BYTES} bytes"));
        }
        // Tolerate a UTF-8 BOM (an editor may have added one);
        // it is not part of the header.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut lines = text.lines();
        // Canonical header only (proof9): `01`, padded or
        // double-spaced versions are aliases the writer never
        // emits, and aliasing a version is how a future format
        // gets misread as this one.
        let header = lines.next().unwrap_or("");
        let version_str = header
            .strip_prefix("crabby-text-editor-session ")
            .filter(|v| canonical_digits(v))
            .ok_or_else(|| "not a crabby-text-editor session file".to_string())?;
        // A huge digit string is a future version, not foreign.
        let version: u64 = version_str.parse().unwrap_or(u64::MAX);
        if version != 1 {
            return Err(if version > 1 {
                format!("session file version {version} is newer than supported (1)")
            } else {
                "unsupported session file version 0".to_string()
            });
        }
        let mut state = SessionState::default();
        // Singleton records: first valid wins, so appended
        // corruption cannot override the real settings. (The
        // find record keeps last-valid-wins, per its tests.)
        let mut seen_theme = false;
        let mut seen_font = false;
        let mut seen_outline = false;
        let mut seen_active = false;
        let mut seen_wrap = false;
        // Hash sets for duplicate detection: comparing each
        // incoming long path against every stored one made a
        // crafted file (thousands of duplicate 8 KiB paths)
        // quadratic in path bytes.
        let mut seen_recent: HashSet<PathBuf> = HashSet::new();
        let mut seen_file_folds: HashSet<PathBuf> = HashSet::new();
        let mut recoveries: Vec<(usize, String)> = Vec::new();
        let mut recovery_total = 0usize;
        let mut tab_folds: Vec<(usize, Vec<(usize, u64)>)> = Vec::new();
        let mut fold_total = 0usize;
        let mut tab_cursors: Vec<(usize, usize, Vec<(usize, usize)>)> = Vec::new();
        let mut cursor_total = 0usize;
        // Tab records may follow the records that refer to
        // them, so count them up front: recovery/folds/
        // cursors for a tab index that will never exist
        // must not consume the total budgets and starve
        // real tabs (proof23 batch 2).
        let tab_count = lines
            .clone()
            .filter(|line| {
                let mut fields = line.split('\t');
                fields.next() == Some("tab") && fields.count() == 3
            })
            .count()
            .min(MAX_TABS);
        for line in lines {
            // At most 8 fields are ever valid; collecting all
            // fields of a tab-flooded line allocated a vector
            // proportional to its tab count.
            let fields: Vec<&str> = line.split('\t').take(9).collect();
            if fields.len() > 8 {
                continue;
            }
            match fields.as_slice() {
                ["theme", key] => {
                    if !seen_theme {
                        if let Some(theme) = ThemeChoice::parse(key) {
                            state.theme = theme;
                            seen_theme = true;
                        }
                    }
                }
                ["font", size] => {
                    if !seen_font {
                        // NaN/inf parse as f32 but are not a
                        // font size; keep the default rather
                        // than clamping NaN into the GUI.
                        // Canonical decimal only: `2.8e1`,
                        // `+14.0`, `014.00`, `-0` are aliases
                        // (proof9), NaN/inf are not sizes.
                        if let Some(size) = canonical_font(size) {
                            state.font_size = size.clamp(10.0, 28.0);
                            seen_font = true;
                        }
                    }
                }
                ["outline", flag] => {
                    if !seen_outline {
                        match *flag {
                            "0" => {
                                state.outline_open = false;
                                seen_outline = true;
                            }
                            "1" => {
                                state.outline_open = true;
                                seen_outline = true;
                            }
                            _ => {}
                        }
                    }
                }
                ["wrap", flag] => {
                    // Singleton: first valid wins, like the
                    // other settings records.
                    if !seen_wrap {
                        match *flag {
                            "0" => {
                                state.wrap = false;
                                seen_wrap = true;
                            }
                            "1" => {
                                state.wrap = true;
                                seen_wrap = true;
                            }
                            _ => {}
                        }
                    }
                }
                ["active", idx] => {
                    if !seen_active {
                        if let Some(idx) = canonical_usize(idx) {
                            state.active = idx;
                            seen_active = true;
                        }
                    }
                }
                ["tab", path, cursor, scroll] => {
                    // Every tab line pushes (garbage numbers
                    // degrade to 0) so recovery/folds indices
                    // keep referring to the same tab; only the
                    // count is capped.
                    if state.tabs.len() < MAX_TABS {
                        // Escaping expands at most 4x, so a raw
                        // field past 4x the cap cannot decode
                        // to a within-cap path; skip unescaping
                        // a multi-megabyte field just to drop it.
                        let path = if path.len() <= 4 * MAX_PATH_BYTES {
                            unescape_path(path)
                        } else {
                            PathBuf::new()
                        };
                        state.tabs.push(TabState {
                            path: if path.as_os_str().is_empty() || path_len(&path) > MAX_PATH_BYTES
                            {
                                None
                            } else {
                                Some(path)
                            },
                            cursor: canonical_usize(cursor).unwrap_or(0),
                            scroll_line: canonical_usize(scroll).unwrap_or(0),
                            recovery: None,
                            folds: Vec::new(),
                            selections: Vec::new(),
                            primary_selection: 0,
                        });
                    }
                }
                ["recovery", idx, text] => {
                    if let Some(idx) = canonical_usize(idx) {
                        if idx < tab_count && text.len() <= 4 * MAX_RECOVERY_BYTES {
                            // Strict UTF-8 (proof24): lossy
                            // decoding put U+FFFD into the
                            // unsaved buffer and still returned
                            // Ok. A corrupt record is skipped,
                            // keeping any earlier valid one.
                            if let Some(text) =
                                unescape_strict(text).filter(|t| t.len() <= MAX_RECOVERY_BYTES)
                            {
                                // Duplicate index: last wins,
                                // with the total budget adjusted
                                // rather than double-counted.
                                let old_len = recoveries
                                    .iter()
                                    .find(|(i, _)| *i == idx)
                                    .map(|(_, t)| t.len())
                                    .unwrap_or(0);
                                if recovery_total - old_len + text.len() <= MAX_TOTAL_RECOVERY_BYTES
                                {
                                    recovery_total = recovery_total - old_len + text.len();
                                    recoveries.retain(|(i, _)| *i != idx);
                                    recoveries.push((idx, text));
                                }
                            }
                        }
                    }
                }
                ["folds", idx, entries] => {
                    if let Some(idx) = canonical_usize(idx) {
                        if idx < tab_count {
                            // Duplicate index: credit the old
                            // set against the total budget, as
                            // recovery/cursors already do
                            // (proof24). Without the credit a
                            // replacement near the cap truncated
                            // to the remaining sliver. Decoding
                            // with budget+1 detects a set that
                            // does not fit net; that keeps the
                            // old set whole instead of swapping
                            // in a truncated one.
                            let old_len = tab_folds
                                .iter()
                                .find(|(i, _)| *i == idx)
                                .map(|(_, f)| f.len())
                                .unwrap_or(0);
                            let budget = MAX_TOTAL_FOLDS - (fold_total - old_len);
                            if budget > 0 || old_len > 0 {
                                let folds = decode_folds(entries, budget + 1);
                                if folds.len() <= budget {
                                    fold_total = fold_total - old_len + folds.len();
                                    tab_folds.retain(|(i, _)| *i != idx);
                                    tab_folds.push((idx, folds));
                                }
                            }
                        }
                    }
                }
                ["cursors", idx, primary, entries] => {
                    if let (Some(idx), Some(primary)) =
                        (canonical_usize(idx), canonical_usize(primary))
                    {
                        if idx < tab_count {
                            // Strict: any malformed pair skips
                            // the whole set. Dropping pairs
                            // silently shifted the primary
                            // index onto a different selection.
                            let selections = parse_cursor_set(entries);
                            if let Some(selections) = selections.filter(|s| !s.is_empty()) {
                                let old_len = tab_cursors
                                    .iter()
                                    .find(|(i, _, _)| *i == idx)
                                    .map(|(_, _, s)| s.len())
                                    .unwrap_or(0);
                                if cursor_total - old_len + selections.len() <= MAX_TOTAL_CURSORS {
                                    cursor_total = cursor_total - old_len + selections.len();
                                    tab_cursors.retain(|(i, _, _)| *i != idx);
                                    tab_cursors.push((
                                        idx,
                                        primary.min(selections.len() - 1),
                                        selections,
                                    ));
                                }
                            }
                        }
                    }
                }
                ["filefolds", path, entries] => {
                    if state.file_folds.len() < MAX_FILE_FOLDS
                        && fold_total < MAX_TOTAL_FOLDS
                        && path.len() <= 4 * MAX_PATH_BYTES
                    {
                        let path = unescape_path(path);
                        if !path.as_os_str().is_empty()
                            && path_len(&path) <= MAX_PATH_BYTES
                            && !seen_file_folds.contains(&path)
                        {
                            let folds = decode_folds(entries, MAX_TOTAL_FOLDS - fold_total);
                            if !folds.is_empty() {
                                seen_file_folds.insert(path.clone());
                                fold_total += folds.len();
                                state.file_folds.push((path, folds));
                            }
                        }
                    }
                }
                ["find", open, case, whole, start, query, replace]
                | ["find", open, case, whole, _, start, query, replace] => {
                    // The 8-field form carries the regex flag
                    // after whole-word; the 7-field form is the
                    // pre-regex record (regex off). Fields are
                    // re-split below to tell them apart.
                    // Malformed flags or oversize text skip the
                    // line (keeping any earlier valid record);
                    // a garbage/`-` match start degrades to
                    // None without dropping query/options.
                    // Duplicate valid lines: last wins.
                    let flag = |f: &str| match f {
                        "0" => Some(false),
                        "1" => Some(true),
                        _ => None,
                    };
                    let regex = if fields.len() == 8 {
                        flag(fields[4])
                    } else {
                        Some(false)
                    };
                    if query.len() > 4 * MAX_FIND_TEXT_BYTES
                        || replace.len() > 4 * MAX_FIND_TEXT_BYTES
                    {
                        // Cannot decode within the find caps.
                    } else if let (
                        Some(open),
                        Some(case),
                        Some(whole),
                        Some(regex),
                        // Strict UTF-8, as recovery: a lossy
                        // query would search for text the user
                        // never typed. Invalid skips the
                        // record, keeping any earlier valid one.
                        Some(query),
                        Some(replace),
                    ) = (
                        flag(open),
                        flag(case),
                        flag(whole),
                        regex,
                        unescape_strict(query),
                        unescape_strict(replace),
                    ) {
                        let find = FindState {
                            open,
                            query,
                            replace,
                            case_sensitive: case,
                            whole_word: whole,
                            regex,
                            current_match_start: canonical_usize(start),
                        };
                        if find.within_caps() {
                            state.find = find;
                        }
                    }
                }
                ["recent", path] => {
                    if state.recent.len() < MAX_RECENT && path.len() <= 4 * MAX_PATH_BYTES {
                        let path = unescape_path(path);
                        if !path.as_os_str().is_empty()
                            && path_len(&path) <= MAX_PATH_BYTES
                            && seen_recent.insert(path.clone())
                        {
                            state.recent.push(path);
                        }
                    }
                }
                _ => {} // skip malformed/unknown lines
            }
        }
        for (idx, text) in recoveries {
            if let Some(tab) = state.tabs.get_mut(idx) {
                tab.recovery = Some(text);
            }
        }
        for (idx, folds) in tab_folds {
            if let Some(tab) = state.tabs.get_mut(idx) {
                tab.folds = folds;
            }
        }
        for (idx, primary, selections) in tab_cursors {
            if let Some(tab) = state.tabs.get_mut(idx) {
                tab.primary_selection = primary;
                tab.selections = selections;
            }
        }
        if state.active >= state.tabs.len() {
            state.active = state.tabs.len().saturating_sub(1);
        }
        Ok(state)
    }
}

/// Default session-file location (per-OS config dir). The GUI
/// honours `CRABBY_EDIT_SESSION` over this, and
/// `CRABBY_EDIT_SESSION=off` disables persistence entirely.
pub fn default_session_path() -> Option<PathBuf> {
    // Only absolute roots are honoured: a relative
    // XDG_CONFIG_HOME (the XDG spec says ignore it) or an
    // empty/relative HOME/APPDATA would otherwise put the
    // session — unsaved text included — relative to whatever
    // directory the editor was launched from.
    fn absolute(var: &str) -> Option<PathBuf> {
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    }
    if let Some(xdg) = absolute("XDG_CONFIG_HOME") {
        return Some(xdg.join("crabby-text-editor/session.txt"));
    }
    #[cfg(target_os = "windows")]
    {
        absolute("APPDATA").map(|d| d.join("CrabbyTextEditor/session.txt"))
    }
    #[cfg(target_os = "macos")]
    {
        absolute("HOME").map(|h| h.join("Library/Application Support/CrabbyTextEditor/session.txt"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        absolute("HOME").map(|h| h.join(".config/crabby-text-editor/session.txt"))
    }
}

/// Plain decimal as the writer emits it: digits only, no
/// sign, no leading zeros (except `0` itself), bounded length.
/// Every numeric field decodes through here (proof9) — Rust's
/// `parse` also accepts `+5`/`0005`, aliasing records the
/// strict cursor-set decoder already rejected.
fn canonical_digits(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 20
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text.len() == 1 || !text.starts_with('0'))
}

fn canonical_usize(text: &str) -> Option<usize> {
    canonical_digits(text).then(|| text.parse().ok())?
}

fn canonical_hex(text: &str) -> Option<u64> {
    let ok = !text.is_empty()
        && text.len() <= 16
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && (text.len() == 1 || !text.starts_with('0'));
    ok.then(|| u64::from_str_radix(text, 16).ok())?
}

/// Font size as written (`{:.1}`, hand-edited integers stay
/// legal): canonical digits with an optional fractional part.
fn canonical_font(text: &str) -> Option<f32> {
    let (int, frac_ok) = match text.split_once('.') {
        Some((int, frac)) => (
            int,
            !frac.is_empty() && frac.len() <= 3 && frac.bytes().all(|b| b.is_ascii_digit()),
        ),
        None => (text, true),
    };
    if !canonical_digits(int) || !frac_ok {
        return None;
    }
    text.parse::<f32>().ok().filter(|v| v.is_finite())
}

/// Strict `anchor:head,...` cursor set: every pair must be
/// two plain decimal offsets (no sign, spaces, extra colons
/// or absurd digit counts), and the count must fit the
/// per-tab cap. `None` skips the record whole.
fn parse_cursor_set(entries: &str) -> Option<Vec<(usize, usize)>> {
    fn offset(text: &str) -> Option<usize> {
        canonical_usize(text)
    }
    let mut selections = Vec::new();
    for pair in entries.split(',') {
        if selections.len() >= MAX_CURSORS_PER_TAB {
            return None;
        }
        let (anchor, head) = pair.split_once(':')?;
        if head.contains(':') {
            return None;
        }
        selections.push((offset(anchor)?, offset(head)?));
    }
    Some(selections)
}

/// Normalized (sorted by line, first fingerprint wins per
/// line, per-file and total-budget capped) so serializing a
/// hand-built state is idempotent under parse. Returns the
/// encoding and how many entries it used.
fn encode_folds(folds: &[(usize, u64)], budget: usize) -> (String, usize) {
    // Bounded scan, mirroring decode_folds' collection cap
    // (proof23): cloning and sorting a hand-built
    // multi-million-entry vec to keep 4096 was unbounded
    // work. Real collapsed sets arrive sorted by line, so
    // the smallest lines are inside the scanned prefix.
    let scan = folds.len().min(MAX_FOLDS_PER_FILE.saturating_mul(4));
    let mut sorted: Vec<(usize, u64)> = folds[..scan].to_vec();
    sorted.sort_by_key(|e| e.0);
    sorted.dedup_by_key(|e| e.0);
    sorted.truncate(MAX_FOLDS_PER_FILE.min(budget));
    let used = sorted.len();
    (
        sorted
            .iter()
            .map(|(line, fp)| format!("{line}:{fp:x}"))
            .collect::<Vec<_>>()
            .join(","),
        used,
    )
}

/// Malformed entries are skipped; result is sorted/deduped and
/// capped per-file and by the caller's remaining total budget.
/// Collection itself is bounded (a hostile line cannot make
/// this allocate per entry without limit); past the collection
/// bound, later entries are ignored. A bare `line` (no
/// fingerprint) decodes with fingerprint 0.
fn decode_folds(s: &str, budget: usize) -> Vec<(usize, u64)> {
    let collect_cap = MAX_FOLDS_PER_FILE.saturating_mul(4);
    let mut out: Vec<(usize, u64)> = Vec::new();
    // Bound entries scanned, not just entries collected: a
    // line of millions of malformed entries otherwise parses
    // every one. Digit counts are bounded for the same reason.
    for entry in s.split(',').take(collect_cap.saturating_mul(4)) {
        if out.len() >= collect_cap {
            break;
        }
        if entry.len() > 48 {
            continue;
        }
        let parsed = match entry.split_once(':') {
            // Fingerprints are lowercase hex, no sign, no
            // leading zeros (the writer's `{fp:x}` form).
            Some((line, fp)) => {
                canonical_hex(fp).and_then(|fp| canonical_usize(line).map(|line| (line, fp)))
            }
            None => canonical_usize(entry).map(|line| (line, 0)),
        };
        if let Some(entry) = parsed {
            out.push(entry);
        }
    }
    // Stable by line only: for duplicate lines the first entry
    // in the file wins the dedup.
    out.sort_by_key(|e| e.0);
    out.dedup_by_key(|e| e.0);
    out.truncate(MAX_FOLDS_PER_FILE.min(budget));
    out
}

fn path_len(path: &Path) -> usize {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().len()
    }
    #[cfg(not(unix))]
    {
        path.as_os_str().to_string_lossy().len()
    }
}

/// Escape a path losslessly: valid UTF-8 paths stay readable
/// (with control characters `\xNN`-escaped); on Unix a
/// non-UTF-8 path is byte-escaped instead of being mangled
/// by `to_string_lossy` into a different file on restore.
/// On other platforms unpaired-surrogate paths remain lossy
/// (a text-format limit).
fn escape_path(path: &Path) -> String {
    if let Some(s) = path.to_str() {
        return escape(s);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut out = String::new();
        for &b in path.as_os_str().as_bytes() {
            match b {
                b'\\' => out.push_str("\\\\"),
                b'\t' => out.push_str("\\t"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                0x20..=0x7e => out.push(b as char),
                _ => out.push_str(&format!("\\x{b:02x}")),
            }
        }
        out
    }
    #[cfg(not(unix))]
    {
        escape(&path.to_string_lossy())
    }
}

fn unescape_path(s: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(unescape_bytes(s)))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(unescape(s))
    }
}

/// Byte-level inverse of `escape`/`escape_path`. Unknown
/// escapes keep both characters (pre-`\xNN` files, and a
/// literal `\x` in an old path was stored as `\\x`, so there
/// is no collision).
fn unescape_bytes(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'x' if i + 3 < bytes.len()
                    && bytes[i + 2].is_ascii_hexdigit()
                    && bytes[i + 3].is_ascii_hexdigit() =>
                {
                    let hex = std::str::from_utf8(&bytes[i + 2..i + 4]).unwrap_or("0");
                    out.push(u8::from_str_radix(hex, 16).unwrap_or(b'x'));
                    i += 4;
                }
                _ => {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

/// Length `escape(s)` would produce, or `None` as soon as it
/// exceeds `cap` — measured without allocating the escaped
/// copy, so over-budget text is rejected before `escape`
/// runs. Must mirror `escape`'s expansion exactly.
fn escaped_len_capped(s: &str, cap: usize) -> Option<usize> {
    let mut total = 0usize;
    for c in s.chars() {
        let piece = match c {
            '\\' | '\t' | '\n' | '\r' => 2,
            c if (c as u32) < 0x20 || c as u32 == 0x7f => 4,
            c => c.len_utf8(),
        };
        total = total.checked_add(piece)?;
        if total > cap {
            return None;
        }
    }
    Some(total)
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            // Other C0 controls and DEL (ESC above all, from
            // pasted terminal output) must not sit raw in a
            // file people may cat or log.
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Lossy unescape, retained only for non-Unix paths (where
/// unpaired-surrogate paths are already documented lossy).
/// Text records (recovery, find) must use
/// [`unescape_strict`]: a `\xNN` escape sequence that is not
/// valid UTF-8 is corruption, and lossy-decoding it put
/// U+FFFD into the user's buffer/query (proof24). Unix
/// paths stay byte-lossless via `unescape_bytes` directly.
#[cfg(not(unix))]
fn unescape(s: &str) -> String {
    String::from_utf8_lossy(&unescape_bytes(s)).into_owned()
}

fn unescape_strict(s: &str) -> Option<String> {
    String::from_utf8(unescape_bytes(s)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SessionState {
        SessionState {
            theme: ThemeChoice::Glass,
            font_size: 16.0,
            outline_open: false,
            wrap: true,
            tabs: vec![
                TabState {
                    path: Some(PathBuf::from("/home/u/dev/main.rs")),
                    cursor: 42,
                    scroll_line: 3,
                    recovery: None,
                    folds: vec![(3, 0xabc), (17, 0)],
                    selections: Vec::new(),
                    primary_selection: 0,
                },
                TabState {
                    path: None,
                    cursor: 5,
                    scroll_line: 0,
                    recovery: Some("draft\twith\\escapes\nand lines\r\n".into()),
                    folds: Vec::new(),
                    selections: Vec::new(),
                    primary_selection: 0,
                },
            ],
            active: 1,
            recent: vec![PathBuf::from("/home/u/dev/main.rs")],
            file_folds: vec![(
                PathBuf::from("/home/u/dev/lib.rs"),
                vec![(0, 0x1234), (40, 0x5678)],
            )],
            find: FindState {
                open: true,
                query: "a\tb\\c\nd\r".into(),
                replace: "x\ty".into(),
                case_sensitive: true,
                whole_word: true,
                regex: true,
                current_match_start: Some(42),
            },
        }
    }

    #[test]
    fn round_trip() {
        let state = sample();
        assert_eq!(SessionState::parse(&state.serialize()).unwrap(), state);
    }

    #[test]
    fn foreign_and_future_files_refused() {
        assert!(SessionState::parse("hello\n").is_err());
        assert!(SessionState::parse("crabby-text-editor-session 99\n").is_err());
    }

    #[test]
    fn malformed_lines_skipped_and_active_clamped() {
        let text =
            "crabby-text-editor-session 1\nactive\t9\nbogus line\ntab\t/a.txt\t1\t0\nfont\t99\n";
        let state = SessionState::parse(text).unwrap();
        assert_eq!(state.tabs.len(), 1);
        assert_eq!(state.active, 0);
        assert_eq!(state.font_size, 28.0);
    }

    #[test]
    fn recent_dedupes_and_caps() {
        let mut state = SessionState::default();
        for i in 0..20 {
            state.note_recent(PathBuf::from(format!("/f{i}.txt")));
        }
        state.note_recent(PathBuf::from("/f5.txt"));
        assert_eq!(state.recent.len(), MAX_RECENT);
        assert_eq!(state.recent[0], PathBuf::from("/f5.txt"));
        assert_eq!(
            state
                .recent
                .iter()
                .filter(|p| **p == PathBuf::from("/f5.txt"))
                .count(),
            1
        );
    }

    #[test]
    fn folds_old_format_and_malformed_entries() {
        // A pre-folds v1 file parses with empty folds.
        let old = "crabby-text-editor-session 1\ntab\t/a.rs\t1\t0\nrecent\t/a.rs\n";
        let parsed = SessionState::parse(old).unwrap();
        assert!(parsed.tabs[0].folds.is_empty());
        assert!(parsed.file_folds.is_empty());
        // Malformed fold entries are skipped, bare lines keep fp 0,
        // duplicates collapse.
        let text = "crabby-text-editor-session 1\ntab\t/a.rs\t1\t0\n\
                    folds\t0\t5:ff,bogus,9,5:aa,3:zz\n\
                    filefolds\t/b.rs\t2:10\n";
        let parsed = SessionState::parse(text).unwrap();
        assert_eq!(parsed.tabs[0].folds, vec![(5, 0xff), (9, 0)]);
        assert_eq!(
            parsed.file_folds,
            vec![(PathBuf::from("/b.rs"), vec![(2, 0x10)])]
        );
    }

    #[test]
    fn find_old_format_defaults_empty() {
        let old = "crabby-text-editor-session 1\ntheme\tdark\ntab\t/a.rs\t1\t0\n";
        let parsed = SessionState::parse(old).unwrap();
        assert_eq!(parsed.find, FindState::default());
        assert_eq!(parsed.tabs.len(), 1);
    }

    #[test]
    fn find_empty_state_omitted_options_only_emits() {
        let state = SessionState::default();
        assert!(!state.serialize().contains("\nfind\t"));
        assert_eq!(
            SessionState::parse(&state.serialize()).unwrap().find,
            FindState::default()
        );
        // Options alone are worth restoring.
        let mut state = SessionState::default();
        state.find.case_sensitive = true;
        let parsed = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(parsed.find, state.find);
    }

    #[test]
    fn find_malformed_lines_skipped_duplicate_last_wins() {
        let text = "crabby-text-editor-session 1\n\
                    find\t1\t0\t0\t7\tfirst\t\n\
                    find\tx\t0\t0\t7\tbadflag\t\n\
                    find\t0\t1\t0\tgarbage\tsecond\trepl\n\
                    tab\t/a.rs\t1\t0\n";
        let parsed = SessionState::parse(text).unwrap();
        assert_eq!(parsed.find.query, "second");
        assert_eq!(parsed.find.replace, "repl");
        assert!(parsed.find.case_sensitive);
        assert!(!parsed.find.open);
        // Garbage match start degrades to None, rest survives.
        assert_eq!(parsed.find.current_match_start, None);
        assert_eq!(parsed.tabs.len(), 1);
        // `-` start parses as None; an oversize later line is
        // skipped whole, keeping the earlier valid record.
        let big = "x".repeat(MAX_FIND_TEXT_BYTES + 1);
        let text = format!(
            "crabby-text-editor-session 1\nfind\t1\t0\t0\t-\tok\t\nfind\t1\t0\t0\t3\t{big}\t\n"
        );
        let parsed = SessionState::parse(&text).unwrap();
        assert_eq!(parsed.find.query, "ok");
        assert_eq!(parsed.find.current_match_start, None);
    }

    #[test]
    fn find_oversize_not_serialized() {
        let mut state = SessionState::default();
        state.find.open = true;
        state.find.query = "x".repeat(MAX_FIND_TEXT_BYTES + 1);
        let parsed = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(parsed.find, FindState::default());
        // At the cap it does persist.
        state.find.query = "x".repeat(MAX_FIND_TEXT_BYTES);
        let parsed = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(parsed.find.query.len(), MAX_FIND_TEXT_BYTES);
    }

    #[test]
    fn validated_match_start_rejects_stale_offset() {
        let matches = [(3, 7), (10, 14)];
        assert_eq!(validated_match_start(&matches, Some(10)), Some((10, 14)));
        assert_eq!(validated_match_start(&matches, Some(4)), None);
        assert_eq!(validated_match_start(&matches, Some(999)), None);
        assert_eq!(validated_match_start(&matches, None), None);
        assert_eq!(validated_match_start(&[], Some(3)), None);
    }

    #[test]
    fn oversize_recovery_not_serialized() {
        let mut state = sample();
        state.tabs[1].recovery = Some("x".repeat(MAX_RECOVERY_BYTES + 1));
        let parsed = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(parsed.tabs[1].recovery, None);
    }

    #[test]
    fn control_char_recovery_serializes_within_file_cap() {
        // Regression: recovery budgeted on raw bytes could
        // serialize past MAX_SESSION_BYTES because control
        // characters escape 4x, and parse then refused the
        // whole session. 8 tabs x 2 MiB of \x01 must fit and
        // round-trip (later tabs dropped whole, never a
        // refused file).
        let mut state = SessionState::default();
        for _ in 0..8 {
            state.tabs.push(TabState {
                path: None,
                cursor: 0,
                scroll_line: 0,
                recovery: Some("\u{1}".repeat(MAX_RECOVERY_BYTES)),
                folds: Vec::new(),
                selections: Vec::new(),
                primary_selection: 0,
            });
        }
        let text = state.serialize();
        assert!(text.len() <= MAX_SESSION_BYTES, "{}", text.len());
        let parsed = SessionState::parse(&text).unwrap();
        let kept = parsed.tabs.iter().filter(|t| t.recovery.is_some()).count();
        assert!(kept >= 1 && kept < 8, "kept {kept}");
        assert_eq!(
            parsed.tabs[0].recovery.as_deref(),
            Some("\u{1}".repeat(MAX_RECOVERY_BYTES).as_str())
        );
    }

    #[test]
    fn caps_tabs_total_recovery_and_file_size() {
        // Serialize: tab count and total recovery are capped,
        // later smaller recovery copies still fit the budget.
        let mut state = SessionState::default();
        for i in 0..(MAX_TABS + 10) {
            state.tabs.push(TabState {
                path: Some(PathBuf::from(format!("/f{i}.txt"))),
                cursor: 0,
                scroll_line: 0,
                recovery: Some("x".repeat(MAX_RECOVERY_BYTES)),
                folds: Vec::new(),
                selections: Vec::new(),
                primary_selection: 0,
            });
        }
        state.active = 999;
        let text = state.serialize();
        assert!(text.len() <= MAX_SESSION_BYTES);
        let parsed = SessionState::parse(&text).unwrap();
        assert_eq!(parsed.tabs.len(), MAX_TABS);
        assert_eq!(parsed.active, MAX_TABS - 1);
        let total: usize = parsed
            .tabs
            .iter()
            .filter_map(|t| t.recovery.as_ref().map(|r| r.len()))
            .sum();
        assert_eq!(total, MAX_TOTAL_RECOVERY_BYTES);
        // Parse: a crafted file over the size cap is refused
        // whole; duplicate recovery indices share one budget.
        let big = format!(
            "crabby-text-editor-session 1\n{}",
            "x".repeat(MAX_SESSION_BYTES)
        );
        assert!(SessionState::parse(&big).is_err());
        let dup = format!(
            "crabby-text-editor-session 1\ntab\t/a\t0\t0\nrecovery\t0\t{}\nrecovery\t0\tshort\n",
            "y".repeat(MAX_RECOVERY_BYTES)
        );
        let parsed = SessionState::parse(&dup).unwrap();
        assert_eq!(parsed.tabs[0].recovery.as_deref(), Some("short"));
    }

    #[test]
    fn singleton_records_first_valid_wins_and_font_sanitized() {
        let text = "crabby-text-editor-session 1\n\
                    theme\tlight\ntheme\tglass\n\
                    font\tNaN\nfont\t18\nfont\t99\n\
                    outline\tjunk\noutline\t0\noutline\t1\n\
                    active\tgarbage\nactive\t1\nactive\t0\n\
                    tab\t/a\t0\t0\ntab\t/b\t0\t0\n";
        let parsed = SessionState::parse(text).unwrap();
        assert_eq!(parsed.theme, ThemeChoice::Light);
        assert_eq!(parsed.font_size, 18.0);
        assert!(!parsed.outline_open);
        assert_eq!(parsed.active, 1);
        // Hand-built non-finite font serializes as the default.
        let mut state = SessionState::default();
        state.font_size = f32::NAN;
        assert_eq!(
            SessionState::parse(&state.serialize()).unwrap().font_size,
            14.0
        );
        state.font_size = f32::INFINITY;
        assert_eq!(
            SessionState::parse(&state.serialize()).unwrap().font_size,
            14.0
        );
    }

    #[test]
    fn bom_tolerated_and_version_zero_not_newer() {
        let parsed =
            SessionState::parse("\u{feff}crabby-text-editor-session 1\ntab\t/a\t0\t0\n").unwrap();
        assert_eq!(parsed.tabs.len(), 1);
        let err = SessionState::parse("crabby-text-editor-session 0\n").unwrap_err();
        assert!(err.contains("unsupported"), "{err}");
        assert!(SessionState::parse("crabby-text-editor-session +1\n").is_err());
        assert!(
            SessionState::parse("crabby-text-editor-session 99999999999999999999\n")
                .unwrap_err()
                .contains("newer")
        );
    }

    #[test]
    fn control_chars_escaped_and_paths_round_trip() {
        let mut state = sample();
        state.tabs[0].path = Some(PathBuf::from("/tmp/esc\u{1b}[31m.txt"));
        state.tabs[1].recovery = Some("a\u{1b}[31mb\u{0}c\u{7f}".into());
        state.recent = vec![
            PathBuf::from("/tmp/esc\u{1b}[31m.txt"),
            PathBuf::from(""),
            PathBuf::from("/tmp/esc\u{1b}[31m.txt"),
        ];
        let text = state.serialize();
        assert!(!text.contains('\u{1b}'), "raw ESC in session file");
        assert!(!text.contains('\u{0}'));
        let parsed = SessionState::parse(&text).unwrap();
        assert_eq!(parsed.tabs[0].path, state.tabs[0].path);
        assert_eq!(parsed.tabs[1].recovery, state.tabs[1].recovery);
        // Empty/duplicate recents are normalized away.
        assert_eq!(parsed.recent, vec![state.tabs[0].path.clone().unwrap()]);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let weird = PathBuf::from(std::ffi::OsString::from_vec(
                b"/tmp/bad-\xff\xfe-name.txt".to_vec(),
            ));
            let mut state = SessionState::default();
            state.recent = vec![weird.clone()];
            state.tabs.push(TabState {
                path: Some(weird.clone()),
                cursor: 0,
                scroll_line: 0,
                recovery: None,
                folds: Vec::new(),
                selections: Vec::new(),
                primary_selection: 0,
            });
            let parsed = SessionState::parse(&state.serialize()).unwrap();
            assert_eq!(parsed.recent, vec![weird.clone()]);
            assert_eq!(parsed.tabs[0].path, Some(weird));
        }
    }

    #[test]
    fn overlong_path_degrades_tab_and_folds_normalize() {
        let mut state = SessionState::default();
        state.tabs.push(TabState {
            path: Some(PathBuf::from(format!("/{}", "a".repeat(MAX_PATH_BYTES)))),
            cursor: 1,
            scroll_line: 0,
            recovery: Some("keep me".into()),
            folds: vec![(9, 0xaa), (3, 0xbb), (9, 0xcc)],
            selections: Vec::new(),
            primary_selection: 0,
        });
        let text = state.serialize();
        let parsed = SessionState::parse(&text).unwrap();
        assert_eq!(parsed.tabs[0].path, None);
        assert_eq!(parsed.tabs[0].recovery.as_deref(), Some("keep me"));
        assert_eq!(parsed.tabs[0].folds, vec![(3, 0xbb), (9, 0xaa)]);
        // Serializing the parsed state is byte-identical.
        assert_eq!(parsed.serialize(), text);
    }

    #[test]
    fn save_to_load_from_atomic_private_and_capped() {
        let dir =
            std::env::temp_dir().join(format!("crabby-editor-session-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested/session.txt");
        let state = sample();
        state.save_to(&path).unwrap();
        assert_eq!(SessionState::load_from(&path).unwrap(), state);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // No temp file is left behind, and a second save
        // replaces the first.
        let mut changed = sample();
        changed.active = 0;
        changed.save_to(&path).unwrap();
        assert_eq!(SessionState::load_from(&path).unwrap().active, 0);
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        // Oversize and non-UTF-8 files are refused on load.
        std::fs::write(&path, vec![b'x'; MAX_SESSION_BYTES + 1]).unwrap();
        assert!(SessionState::load_from(&path).is_err());
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(SessionState::load_from(&path).is_err());
        assert!(state.save_to(Path::new("")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cursor_sets_round_trip_and_caps_skip_whole() {
        let mut state = SessionState::default();
        state.tabs.push(TabState {
            path: Some(PathBuf::from("/a.rs")),
            cursor: 9,
            scroll_line: 0,
            recovery: None,
            folds: Vec::new(),
            selections: vec![(0, 3), (5, 9), (12, 12)],
            primary_selection: 1,
        });
        state.tabs.push(TabState {
            path: None,
            cursor: 0,
            scroll_line: 0,
            recovery: None,
            folds: Vec::new(),
            // Over the per-tab cap: skipped whole, not truncated.
            selections: vec![(0, 0); MAX_CURSORS_PER_TAB + 1],
            primary_selection: 0,
        });
        let parsed = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(parsed.tabs[0].selections, vec![(0, 3), (5, 9), (12, 12)]);
        assert_eq!(parsed.tabs[0].primary_selection, 1);
        assert!(parsed.tabs[1].selections.is_empty());
        // Hostile cursors records: garbage pairs drop, a set
        // malformed pairs drop the whole set.
        let text =
            "crabby-text-editor-session 1\ntab\t/a.rs\t0\t0\ncursors\t0\t9\t1:2,garbage,3:x\n";
        let parsed = SessionState::parse(text).unwrap();
        assert!(parsed.tabs[0].selections.is_empty());
        // Primary index clamps into the set.
        let text = "crabby-text-editor-session 1\ntab\t/a.rs\t0\t0\ncursors\t0\t99\t0:1,2:3\n";
        let parsed = SessionState::parse(text).unwrap();
        assert_eq!(parsed.tabs[0].primary_selection, 1);
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    fn parse_ok(text: &str) -> SessionState {
        SessionState::parse(text).unwrap()
    }

    #[test]
    fn proof_cursors_malformed_pair_skips_whole_set() {
        // Dropping a malformed pair silently shifts the
        // primary index onto a different selection; the set
        // must be skipped whole (like an over-cap set).
        for entries in [
            "0:1,garbage,2:3",
            "0:1,2:3:4",
            "0:1,,2:3",
            "0:1,2",
            "0:1,:3",
            "0:1,2:",
            "0:1,+2:3",
            "0:1, 2:3",
            "0:1,99999999999999999999999999:3",
            ",",
            "",
        ] {
            let text = format!(
                "crabby-text-editor-session 1\ntab\t/a.rs\t0\t0\ncursors\t0\t1\t{entries}\n"
            );
            let parsed = parse_ok(&text);
            assert!(
                parsed.tabs[0].selections.is_empty(),
                "entries {entries:?} partially accepted: {:?}",
                parsed.tabs[0].selections
            );
        }
        // A clean set still restores with its primary.
        let parsed = parse_ok(
            "crabby-text-editor-session 1\ntab\t/a.rs\t0\t0\ncursors\t0\t1\t0:1,2:3,9:9\n",
        );
        assert_eq!(parsed.tabs[0].selections, vec![(0, 1), (2, 3), (9, 9)]);
        assert_eq!(parsed.tabs[0].primary_selection, 1);
    }

    #[test]
    fn proof_cursors_total_budget_across_tabs() {
        let mut text = String::from("crabby-text-editor-session 1\n");
        for i in 0..9 {
            text.push_str(&format!("tab\t/{i}.rs\t0\t0\n"));
        }
        let entries = vec!["0:0"; MAX_CURSORS_PER_TAB].join(",");
        for i in 0..9 {
            text.push_str(&format!("cursors\t{i}\t0\t{entries}\n"));
        }
        let parsed = parse_ok(&text);
        let total: usize = parsed.tabs.iter().map(|t| t.selections.len()).sum();
        assert_eq!(total, MAX_TOTAL_CURSORS);
        assert!(parsed.tabs[8].selections.is_empty());
    }

    #[test]
    fn proof_field_flood_line_is_skipped() {
        // A line with a million tabs must not allocate a
        // million-entry field vector; it is skipped and later
        // records still parse.
        let mut text = String::from("crabby-text-editor-session 1\n");
        text.push_str(&"\t".repeat(1_000_000));
        text.push_str("\ntab\t/a.rs\t3\t0\nrecent\t/a.rs\n");
        let parsed = parse_ok(&text);
        assert_eq!(parsed.tabs.len(), 1);
        assert_eq!(parsed.tabs[0].cursor, 3);
        assert_eq!(parsed.recent.len(), 1);
    }

    #[test]
    fn proof_wrap_record_first_valid_wins() {
        // Singleton records are first-valid-wins so appended
        // corruption cannot override settings; wrap included.
        let parsed = parse_ok("crabby-text-editor-session 1\nwrap\t1\nwrap\t0\n");
        assert!(parsed.wrap);
        let parsed = parse_ok("crabby-text-editor-session 1\nwrap\t0\nwrap\t1\n");
        assert!(!parsed.wrap);
    }

    #[test]
    fn proof_duplicate_recent_and_filefolds_stay_capped() {
        let mut text = String::from("crabby-text-editor-session 1\n");
        let long = format!("/{}", "a".repeat(4000));
        for _ in 0..2000 {
            text.push_str(&format!("recent\t{long}\n"));
            text.push_str(&format!("filefolds\t{long}\t1:ab\n"));
        }
        text.push_str("recent\t/other.rs\n");
        let parsed = parse_ok(&text);
        assert_eq!(parsed.recent.len(), 2);
        assert_eq!(parsed.file_folds.len(), 1);
    }

    #[test]
    fn proof_seeded_serialize_parse_idempotent() {
        let pieces = [
            "a",
            "é",
            "🦀",
            "\t",
            "\n",
            "\r",
            "\\",
            "\\x41",
            "\u{1}",
            "\u{1b}[31m",
            " ",
            "/",
            "e\u{301}",
            "\u{202e}",
        ];
        let mut rng = Rng(0x5E55_10A);
        for _round in 0..120 {
            let mut state = SessionState::default();
            state.wrap = rng.below(2) == 0;
            state.font_size = 10.0 + rng.below(18) as f32;
            let tabs = rng.below(5);
            for i in 0..tabs {
                let recovery = if rng.below(2) == 0 {
                    let mut s = String::new();
                    for _ in 0..rng.below(40) {
                        s.push_str(pieces[rng.below(pieces.len())]);
                    }
                    Some(s)
                } else {
                    None
                };
                let selections: Vec<(usize, usize)> = if rng.below(2) == 0 {
                    (0..2 + rng.below(5))
                        .map(|_| (rng.below(10_000), rng.below(10_000)))
                        .collect()
                } else {
                    Vec::new()
                };
                state.tabs.push(TabState {
                    path: if rng.below(3) == 0 {
                        None
                    } else {
                        Some(PathBuf::from(format!("/tmp/t{i}-é.rs")))
                    },
                    cursor: rng.below(10_000),
                    scroll_line: rng.below(1000),
                    recovery,
                    folds: (0..rng.below(6))
                        .map(|_| (rng.below(100), rng.next()))
                        .collect(),
                    primary_selection: rng.below(8),
                    selections,
                });
            }
            state.active = rng.below(8);
            for i in 0..rng.below(6) {
                state.recent.push(PathBuf::from(format!("/tmp/r{i}.rs")));
            }
            if rng.below(2) == 0 {
                state.find = FindState {
                    open: true,
                    query: "é\\x".into(),
                    replace: "🦀\t".into(),
                    case_sensitive: rng.below(2) == 0,
                    whole_word: rng.below(2) == 0,
                    regex: rng.below(2) == 0,
                    current_match_start: Some(rng.below(500)),
                };
            }
            let once = state.serialize();
            assert!(once.len() <= MAX_SESSION_BYTES);
            let parsed = parse_ok(&once);
            let twice = parsed.serialize();
            assert_eq!(once, twice, "serialize not idempotent");
            let reparsed = parse_ok(&twice);
            assert_eq!(parsed, reparsed);
        }
    }

    #[test]
    fn proof_seeded_hostile_lines_never_panic() {
        let pieces = [
            "tab",
            "cursors",
            "folds",
            "recovery",
            "recent",
            "filefolds",
            "find",
            "theme",
            "font",
            "active",
            "wrap",
            "outline",
            "\t",
            "0",
            "1",
            "999999999999999999999",
            ":",
            ",",
            "/a.rs",
            "é",
            "\\xzz",
            "\\",
            "-",
            "NaN",
            "inf",
            "1e9",
            " ",
            "garbage",
        ];
        let mut rng = Rng(0xBAD5_EED);
        for _round in 0..200 {
            let mut text = String::from("crabby-text-editor-session 1\n");
            for _ in 0..rng.below(40) {
                for _ in 0..rng.below(10) {
                    text.push_str(pieces[rng.below(pieces.len())]);
                }
                text.push('\n');
            }
            let parsed = parse_ok(&text);
            assert!(parsed.tabs.len() <= MAX_TABS);
            assert!(parsed.recent.len() <= MAX_RECENT);
            assert!(parsed.file_folds.len() <= MAX_FILE_FOLDS);
            let total_cursors: usize = parsed.tabs.iter().map(|t| t.selections.len()).sum();
            assert!(total_cursors <= MAX_TOTAL_CURSORS);
            for tab in &parsed.tabs {
                assert!(tab.selections.len() <= MAX_CURSORS_PER_TAB);
                if !tab.selections.is_empty() {
                    assert!(tab.primary_selection < tab.selections.len());
                }
                if let Some(recovery) = &tab.recovery {
                    assert!(recovery.len() <= MAX_RECOVERY_BYTES);
                }
            }
            // Whatever parsed re-serializes within the cap and
            // re-parses.
            let serialized = parsed.serialize();
            assert!(serialized.len() <= MAX_SESSION_BYTES);
            let _ = parse_ok(&serialized);
        }
    }
    #[test]
    fn proof9_noncanonical_numeric_fields_do_not_alias() {
        // The writer emits plain decimal (font: one decimal
        // place, fingerprints: lowercase hex). Aliases the
        // strict cursor-set decoder already rejects must not
        // decode through the sibling fields either.
        assert!(SessionState::parse("crabby-text-editor-session 01\n").is_err());
        let text = "crabby-text-editor-session 1\n\
                    font\t2.8e1\n\
                    tab\t\t+0005\t0002\n\
                    folds\t+0\t3:abc\n\
                    recovery\t00\tevil\n\
                    find\t1\t0\t0\t0\t+5\tq\tr\n";
        let state = SessionState::parse(text).unwrap();
        assert_eq!(state.font_size, 14.0);
        assert_eq!(state.tabs[0].cursor, 0);
        assert_eq!(state.tabs[0].scroll_line, 0);
        assert!(state.tabs[0].folds.is_empty());
        assert!(state.tabs[0].recovery.is_none());
        assert_eq!(state.find.current_match_start, None);
        // Canonical forms still decode.
        let ok = "crabby-text-editor-session 1\nfont\t16.5\ntab\t\t5\t2\nfolds\t0\t3:abc\n";
        let state = SessionState::parse(ok).unwrap();
        assert_eq!(state.font_size, 16.5);
        assert_eq!(state.tabs[0].cursor, 5);
        assert_eq!(state.tabs[0].folds, vec![(3, 0xabc)]);
    }

    #[cfg(unix)]
    #[test]
    fn proof10_save_to_refuses_fifo_hardlink_readonly() {
        // save_to renamed over the destination with no metadata
        // check: a FIFO was destroyed, a hardlink silently
        // split, a read-only file replaced (save.rs refuses all
        // three for the same rename).
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let dir =
            std::env::temp_dir().join(format!("crabby-session-proof10-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = SessionState::default();

        let fifo = dir.join("fifo.txt");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        assert!(state.save_to(&fifo).is_err());
        assert!(std::fs::symlink_metadata(&fifo)
            .unwrap()
            .file_type()
            .is_fifo());

        let a = dir.join("a.txt");
        let b = dir.join("b.txt");
        std::fs::write(&a, b"old").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        assert!(state.save_to(&a).is_err());
        assert_eq!(std::fs::read(&b).unwrap(), b"old");

        let ro = dir.join("ro.txt");
        std::fs::write(&ro, b"keep").unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert!(state.save_to(&ro).is_err());
        assert_eq!(std::fs::read(&ro).unwrap(), b"keep");
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
