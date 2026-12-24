//! Pane/tab layout persistence: save the window shape (tabs,
//! profiles, working directories, split orientation/ratio/focus,
//! active tab) to a small versioned text file and restore it.
//!
//! Format (v1), one record per line, tab-separated, with `\\`,
//! `\t`, `\n` escaping in string fields:
//! ```text
//! crabby-terminal-session 1
//! active <index>
//! font-size <points>
//! theme <light|dark|glass>
//! tab <profile> <cwd> <title>
//! split <right|down> <ratio-milli> <primary|secondary> <profile> <cwd>
//! custom-title <tab-index> <title>   (Leap-2, optional)
//! split-custom-title <title>         (Leap-2, optional)
//! ```
//! Custom (renamed) titles ride in their own records so older
//! builds, which skip unknown lines, still restore every tab
//! (with the display title from the `tab` line) instead of
//! dropping a tab whose record grew a field.
//! Honest scope: this restores layout and respawns shells in the
//! saved directories — it does not resurrect running processes or
//! scrollback (no terminal can, across a restart). Unknown lines
//! and future-version files are refused/ignored explicitly rather
//! than half-applied: a version we do not understand returns Err
//! so the caller starts fresh instead of guessing.
//!
//! The file is untrusted input on restore (hand-edited, synced,
//! or written by a shell that set a hostile OSC title), and it
//! contains working directories and tab titles in plain text.
//! Restore therefore caps the file size, tab count, cwd length
//! and title length, strips control characters from titles, and
//! [`SessionState::save_to`] writes atomically with owner-only
//! permissions on Unix so a crash cannot truncate the previous
//! session and other local users cannot read the directories.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::panes::{PaneFocus, SplitLayout, SplitOrientation};
use crate::profiles::ProfileKind;

/// Font-zoom bounds (points), shared by the Ctrl+=/-/0 keys and
/// session restore so a hand-edited session file cannot put the
/// grid at an unusable size.
pub const MIN_FONT_SIZE: f32 = 9.0;
pub const MAX_FONT_SIZE: f32 = 28.0;

/// Restore caps. Every restored tab respawns a shell, so an
/// uncapped session file is a fork bomb with a text editor;
/// 128 tabs is far beyond usable tab-strip geometry. Titles
/// come from OSC sequences (untrusted shell output) and cwds
/// from shell integration, so both are length-capped too.
pub const MAX_TABS: usize = 128;
pub const MAX_TITLE_CHARS: usize = 256;
pub const MAX_CWD_BYTES: usize = 4096;
/// Whole-file cap, enforced by both `parse` and `load_from`
/// (which reads at most this many bytes plus one). A maximal
/// legitimate file (128 tabs, capped fields) is well under it.
pub const MAX_SESSION_BYTES: usize = 1024 * 1024;

/// Clamp a font size to the zoom bounds; non-finite values
/// (a corrupt/hand-edited session line) fall back to the
/// default size instead of propagating NaN into layout math.
pub fn clamp_font_size(size: f32) -> f32 {
    if size.is_finite() {
        size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE)
    } else {
        crate::FONT_SIZE
    }
}

/// Chrome theme persisted with the session. Own enum (not the
/// UI crate's) so the library stays UI-free; main maps it to
/// the renderer's theme kind. Legacy files without a `theme`
/// line restore as Dark, the standalone default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ChromeTheme {
    Light,
    #[default]
    Dark,
    Glass,
}

impl ChromeTheme {
    pub fn key(self) -> &'static str {
        match self {
            ChromeTheme::Light => "light",
            ChromeTheme::Dark => "dark",
            ChromeTheme::Glass => "glass",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "light" => Some(ChromeTheme::Light),
            "dark" => Some(ChromeTheme::Dark),
            "glass" => Some(ChromeTheme::Glass),
            _ => None,
        }
    }
    /// Ctrl+Shift+L cycle order: Dark -> Glass -> Light -> Dark.
    pub fn next(self) -> Self {
        match self {
            ChromeTheme::Dark => ChromeTheme::Glass,
            ChromeTheme::Glass => ChromeTheme::Light,
            ChromeTheme::Light => ChromeTheme::Dark,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TabState {
    pub profile: ProfileKind,
    pub cwd: PathBuf,
    /// Last OSC title; restored as the tab label until the shell
    /// sets a new one. Empty = profile label.
    pub title: String,
    /// True when `title` is a user-renamed (custom) title: it
    /// restores as a custom title that OSC titles do not
    /// override, instead of a mere initial label.
    pub custom_title: bool,
}

#[derive(Clone, PartialEq)]
pub struct SplitState {
    pub layout: SplitLayout,
    pub secondary: TabState,
}

#[derive(Clone, PartialEq)]
pub struct SessionState {
    pub tabs: Vec<TabState>,
    pub active: usize,
    pub split: Option<SplitState>,
    /// Terminal font size in points (Ctrl+=/-/0 zoom), restored
    /// on start. Files saved before this field existed parse to
    /// the default size.
    pub font_size: f32,
    /// Chrome theme (Ctrl+Shift+L / settings panel), restored
    /// on start unless the QA env override names one. Files
    /// saved before this field existed parse to Dark.
    pub theme: ChromeTheme,
    /// Cursor blink (settings panel). Files saved before this
    /// field existed parse to blinking.
    pub cursor_blink: bool,
    /// Desktop notifications from program output (OSC 9/777/
    /// 99, settings panel). Legacy files parse to enabled.
    pub notifications: bool,
}

// Debug carries counts/lengths only: cwd and title are
// user paths/text (proof 17).
impl std::fmt::Debug for TabState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TabState")
            .field("profile", &self.profile)
            .field("cwd_len", &self.cwd.as_os_str().len())
            .field("title_len", &self.title.len())
            .field("custom_title", &self.custom_title)
            .finish()
    }
}

impl std::fmt::Debug for SplitState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplitState")
            .field("layout", &self.layout)
            .field("secondary", &self.secondary)
            .finish()
    }
}

impl std::fmt::Debug for SessionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionState")
            .field("tabs", &self.tabs.len().min(MAX_TABS + 1))
            .field("active", &self.active)
            .field("has_split", &self.split.is_some())
            .field("font_size", &self.font_size)
            .field("theme", &self.theme)
            .finish_non_exhaustive()
    }
}

impl SessionState {
    pub fn new(tabs: Vec<TabState>, active: usize) -> SessionState {
        SessionState {
            tabs,
            active,
            split: None,
            font_size: crate::FONT_SIZE,
            theme: ChromeTheme::default(),
            cursor_blink: true,
            notifications: true,
        }
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-terminal-session 1\n");
        let tabs = &self.tabs[..self.tabs.len().min(MAX_TABS)];
        let active = if tabs.is_empty() {
            0
        } else {
            self.active.min(tabs.len() - 1)
        };
        out.push_str(&format!("active {active}\n"));
        out.push_str(&format!(
            "font-size {}\n",
            format_points(clamp_font_size(self.font_size))
        ));
        out.push_str(&format!("theme {}\n", self.theme.key()));
        // Written only when off, so a default file stays
        // byte-for-byte what older builds wrote (and an older
        // build skips the unknown lines, keeping the rest).
        if !self.cursor_blink {
            out.push_str("cursor-blink off\n");
        }
        if !self.notifications {
            out.push_str("notifications off\n");
        }
        for tab in tabs {
            out.push_str(&format!(
                "tab\t{}\t{}\t{}\n",
                profile_key(tab.profile),
                escape_cwd(&tab.cwd),
                escape(&sanitize_title(&tab.title)),
            ));
        }
        for (index, tab) in tabs.iter().enumerate() {
            let title = sanitize_title(&tab.title);
            if tab.custom_title && !title.is_empty() {
                out.push_str(&format!("custom-title\t{index}\t{}\n", escape(&title)));
            }
        }
        if let Some(split) = &self.split {
            // A non-finite ratio (corrupt in-memory layout) must
            // not serialize as 0 and restore at the minimum.
            let ratio = if split.layout.ratio.is_finite() {
                split
                    .layout
                    .ratio
                    .clamp(crate::panes::MIN_RATIO, crate::panes::MAX_RATIO)
            } else {
                0.5
            };
            out.push_str(&format!(
                "split\t{}\t{}\t{}\t{}\t{}",
                match split.layout.orientation {
                    SplitOrientation::SideBySide => "right",
                    SplitOrientation::Stacked => "down",
                },
                (ratio * 1000.0).round() as i32,
                match split.layout.focus {
                    PaneFocus::Primary => "primary",
                    PaneFocus::Secondary => "secondary",
                },
                profile_key(split.secondary.profile),
                escape_cwd(&split.secondary.cwd),
            ));
            // The secondary title used to be dropped on save.
            // It rides as an optional seventh field, written only
            // when non-empty so the common file stays byte-for-
            // byte what older builds wrote (and can still read;
            // an older build skips a seven-field split line and
            // restores the tabs without the split).
            let title = sanitize_title(&split.secondary.title);
            if !title.is_empty() {
                out.push('\t');
                out.push_str(&escape(&title));
            }
            out.push('\n');
            if split.secondary.custom_title && !title.is_empty() {
                out.push_str(&format!("split-custom-title\t{}\n", escape(&title)));
            }
        }
        out
    }

    /// Atomically save to `path`: write a fresh temp file in the
    /// same directory (owner-only 0600 on Unix from creation,
    /// since the file lists working directories and titles),
    /// sync it, then rename over the destination and best-effort
    /// sync the directory. A failure at any point leaves the
    /// previous session file untouched and removes the temp.
    /// An empty tab set is refused without touching anything,
    /// so closing the last tab cannot overwrite a restorable
    /// session with an invalid one.
    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if self.tabs.is_empty() {
            return Err("refusing to save a session with no tabs".to_string());
        }
        // Serialize truncates at MAX_TABS; saving past it
        // silently dropped tabs while returning Ok
        // (proof 17). Refuse, leaving the prior file alone.
        if self.tabs.len() > MAX_TABS {
            return Err(format!(
                "refusing to save {} tabs (cap {MAX_TABS})",
                self.tabs.len()
            ));
        }
        // serialize() clamps/resets/empties the rest of the
        // state silently: an out-of-range active index, a
        // non-finite or out-of-domain font size, an
        // out-of-domain split ratio, and an over-cap cwd
        // (written empty = a different directory) all saved
        // as Ok with different values than the caller held
        // (proof 18). Refuse, leaving the prior file alone.
        if self.active >= self.tabs.len() {
            return Err("refusing to save: active tab out of range".to_string());
        }
        if !self.font_size.is_finite() || !(MIN_FONT_SIZE..=MAX_FONT_SIZE).contains(&self.font_size)
        {
            return Err("refusing to save: font size out of range".to_string());
        }
        // The writer emits font size at 2dp and ratio in
        // milli-units: in-domain values it cannot represent
        // exactly would reload different (proof 19).
        if format_points(self.font_size).parse::<f32>() != Ok(self.font_size) {
            return Err("refusing to save: font size not representable".to_string());
        }
        let check_tab = |tab: &TabState| -> Result<(), String> {
            if tab.cwd.as_os_str().len() > MAX_CWD_BYTES
                || (!tab.cwd.as_os_str().is_empty() && escape_cwd(&tab.cwd).is_empty())
            {
                return Err("refusing to save: cwd over the session cap".to_string());
            }
            // proof21: a title carrying controls/spoof
            // characters saved Ok as a different (sanitised)
            // title, and a NUL cwd reloaded as empty.
            if tab
                .title
                .chars()
                .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
            {
                return Err("refusing to save: title contains control characters".to_string());
            }
            #[cfg(unix)]
            if std::os::unix::ffi::OsStrExt::as_bytes(tab.cwd.as_os_str()).contains(&0) {
                return Err("refusing to save: cwd contains NUL".to_string());
            }
            #[cfg(not(unix))]
            if tab.cwd.to_string_lossy().contains('\0') {
                return Err("refusing to save: cwd contains NUL".to_string());
            }
            if tab.custom_title && sanitize_title(&tab.title).trim().is_empty() {
                return Err("refusing to save: custom title is empty".to_string());
            }
            // A title past the cap would truncate silently
            // on save (proof 19). Counted bounded, after
            // the same sanitising serialize applies.
            let sanitised_len = tab
                .title
                .chars()
                .filter(|c| !crate::proof3::is_spoof_format(*c))
                .take(MAX_TITLE_CHARS + 1)
                .count();
            if sanitised_len > MAX_TITLE_CHARS {
                return Err("refusing to save: title over the session cap".to_string());
            }
            Ok(())
        };
        for tab in &self.tabs {
            check_tab(tab)?;
        }
        if let Some(split) = &self.split {
            if !split.layout.ratio.is_finite()
                || !(crate::panes::MIN_RATIO..=crate::panes::MAX_RATIO)
                    .contains(&split.layout.ratio)
            {
                return Err("refusing to save: split ratio out of range".to_string());
            }
            if (split.layout.ratio * 1000.0).round() / 1000.0 != split.layout.ratio {
                return Err("refusing to save: split ratio not representable".to_string());
            }
            check_tab(&split.secondary)?;
        }
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        // The session file lists directories/titles; a config
        // dir we create is owner-only on Unix. An existing
        // directory keeps its permissions (user's choice).
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "session.txt".to_string());
        // create_new with a pid+counter suffix: never follow a
        // pre-planted symlink or clobber another save's temp.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut tmp = None;
        for _ in 0..16 {
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let candidate = parent.join(format!(".{name}.tmp-{}-{n}", std::process::id()));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(file) => {
                    tmp = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!("cannot create {}: {e}", candidate.display()));
                }
            }
        }
        let Some((tmp_path, mut file)) = tmp else {
            return Err("cannot allocate a session temp file".to_string());
        };
        let result = (|| -> Result<(), String> {
            use std::io::Write;
            file.write_all(self.serialize().as_bytes())
                .map_err(|e| format!("cannot write {}: {e}", tmp_path.display()))?;
            file.sync_all()
                .map_err(|e| format!("cannot sync {}: {e}", tmp_path.display()))?;
            drop(file);
            std::fs::rename(&tmp_path, path)
                .map_err(|e| format!("cannot rename to {}: {e}", path.display()))?;
            #[cfg(unix)]
            if let Ok(dir) = std::fs::File::open(&parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        result
    }

    /// Load and parse a session file, reading at most
    /// [`MAX_SESSION_BYTES`] + 1 bytes so a huge or hostile file
    /// is refused without being read into memory whole.
    /// Invalid UTF-8 is its own error, not a silent fresh start
    /// indistinguishable from a missing file.
    pub fn load_from(path: &Path) -> Result<SessionState, String> {
        // Refuse non-regular files before opening: a FIFO at
        // the session path would block the open forever, and a
        // device is never a session. (A symlink to a regular
        // file is the user's own arrangement and still loads;
        // saves replace the link itself via rename.)
        let meta =
            std::fs::metadata(path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        let file = std::fs::File::open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        file.take(MAX_SESSION_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if bytes.len() > MAX_SESSION_BYTES {
            return Err(format!(
                "session file is larger than {MAX_SESSION_BYTES} bytes"
            ));
        }
        let text =
            String::from_utf8(bytes).map_err(|_| "session file is not valid UTF-8".to_string())?;
        SessionState::parse(&text)
    }

    /// Parse a saved session. Err on a missing/foreign header, a
    /// newer version, or an over-cap file; malformed individual
    /// lines are skipped so one bad tab does not lose the rest.
    /// Singleton records (`active`, `font-size`, `theme`, `split`) are
    /// first-wins: a duplicated or appended record cannot
    /// override the one the writer emitted.
    pub fn parse(text: &str) -> Result<SessionState, String> {
        if text.len() > MAX_SESSION_BYTES {
            return Err(format!(
                "session file is larger than {MAX_SESSION_BYTES} bytes"
            ));
        }
        // A BOM from a Windows editor must not refuse the file.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut lines = text.lines();
        // Exactly the writer's spelling: `+1`, `01`, and
        // surrounding spaces are not headers this format ever
        // emitted, and accepting alternate spellings is how a
        // crafted file smuggles a record past a stricter
        // reader (proof round 7).
        let header = lines.next().unwrap_or("");
        let version: u32 = header
            .strip_prefix("crabby-terminal-session ")
            .filter(|v| canonical_decimal(v))
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| "not a crabby-terminal session file".to_string())?;
        if version == 0 {
            return Err("session file version 0 is not supported".to_string());
        }
        if version != 1 {
            return Err(format!(
                "session file version {version} is newer than supported (1)"
            ));
        }
        let mut state = SessionState {
            tabs: Vec::new(),
            active: 0,
            split: None,
            font_size: crate::FONT_SIZE,
            theme: ChromeTheme::default(),
            cursor_blink: true,
            notifications: true,
        };
        let (mut seen_active, mut seen_font, mut seen_theme, mut seen_split) =
            (false, false, false, false);
        let (mut seen_blink, mut seen_notifications) = (false, false);
        // Leap-2 custom-title records, applied after the whole
        // file is read (record order in a hand-edited file must
        // not matter). First record per index wins, like the
        // other singleton records; counts are capped with the
        // tab cap so a hostile file cannot grow this unbounded.
        let mut custom_titles: Vec<(usize, String)> = Vec::new();
        let mut split_custom_title: Option<String> = None;
        for line in lines {
            if let Some(rest) = line.strip_prefix("active ") {
                if !seen_active && canonical_decimal(rest) {
                    // Exactly the writer's decimal spelling:
                    // `+1`/`01`/extra spaces are malformed
                    // (skipped, slot not consumed), not a reset
                    // to 0. An out-of-domain index (the writer
                    // emits < MAX_TABS) is a clamped fallback
                    // only: it must not claim the slot and
                    // block a later in-domain record (proof 9).
                    let value = rest
                        .parse::<u64>()
                        .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
                        .unwrap_or(usize::MAX);
                    state.active = value;
                    seen_active = value < MAX_TABS;
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("font-size ") {
                if !seen_font {
                    // Only the writer's points spelling
                    // (`13`, `14.5`): `NaN`/`inf`/`1e2` used
                    // to parse, claim the singleton slot, and
                    // block the real record after them.
                    if let Some(size) = parse_points(rest) {
                        // Out-of-domain sizes clamp as a
                        // fallback but do not claim the slot:
                        // `font-size 100` before the writer's
                        // `font-size 16` must not win (proof 9).
                        state.font_size = clamp_font_size(size);
                        seen_font = (MIN_FONT_SIZE..=MAX_FONT_SIZE).contains(&size);
                    }
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("theme ") {
                if !seen_theme {
                    if let Some(theme) = ChromeTheme::parse(rest) {
                        state.theme = theme;
                        seen_theme = true;
                    }
                }
                continue;
            }
            // Boolean settings: exactly `on`/`off`, first
            // record wins, anything else is a malformed line
            // (skipped, never guessed).
            for (prefix, seen, slot) in [
                ("cursor-blink ", &mut seen_blink, &mut state.cursor_blink),
                (
                    "notifications ",
                    &mut seen_notifications,
                    &mut state.notifications,
                ),
            ] {
                if let Some(rest) = line.strip_prefix(prefix) {
                    if !*seen {
                        match rest {
                            "on" => {
                                *slot = true;
                                *seen = true;
                            }
                            "off" => {
                                *slot = false;
                                *seen = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
            if line.starts_with("cursor-blink ") || line.starts_with("notifications ") {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["tab", profile, cwd, title] => {
                    if state.tabs.len() >= MAX_TABS {
                        continue;
                    }
                    // Non-canonical escapes (unknown `\q`,
                    // `\x41` for 'A', a raw ESC in the cwd)
                    // are spellings the writer never emits:
                    // the record is malformed, not a second
                    // spelling of the same value (proof 18).
                    if let (Some(kind), Some(cwd), Some(title)) = (
                        parse_profile_key(profile),
                        parse_cwd(cwd),
                        parse_title(title),
                    ) {
                        state.tabs.push(TabState {
                            profile: kind,
                            cwd,
                            title,
                            custom_title: false,
                        });
                    }
                }
                ["custom-title", index, title] => {
                    // Empty titles and out-of-range indices do
                    // not claim a slot/cap entry: they blocked
                    // the real title after them (proof 9).
                    let Some(title) = parse_title(title) else {
                        continue;
                    };
                    if custom_titles.len() < MAX_TABS
                        && canonical_decimal(index)
                        && !title.trim().is_empty()
                    {
                        if let Ok(index) = index.parse::<usize>() {
                            if index < MAX_TABS && !custom_titles.iter().any(|(i, _)| *i == index) {
                                custom_titles.push((index, title));
                            }
                        }
                    }
                }
                ["split-custom-title", title] => {
                    let Some(title) = parse_title(title) else {
                        continue;
                    };
                    if split_custom_title.is_none() && !title.trim().is_empty() {
                        split_custom_title = Some(title);
                    }
                }
                ["split", orient, ratio, focus, profile, cwd]
                | ["split", orient, ratio, focus, profile, cwd, _]
                    if !seen_split =>
                {
                    let title = fields.get(6).copied().unwrap_or("");
                    let orientation = match *orient {
                        "right" => Some(SplitOrientation::SideBySide),
                        "down" => Some(SplitOrientation::Stacked),
                        _ => None,
                    };
                    // Focus and ratio must be exactly what the
                    // writer emits; a typo'd focus used to mean
                    // Secondary and a bad ratio silently reset.
                    let focus = match *focus {
                        "primary" => Some(PaneFocus::Primary),
                        "secondary" => Some(PaneFocus::Secondary),
                        _ => None,
                    };
                    if let (
                        Some(orientation),
                        Some(focus),
                        Some(kind),
                        Ok(milli),
                        Some(cwd),
                        Some(title),
                    ) = (
                        orientation,
                        focus,
                        parse_profile_key(profile),
                        parse_canonical_i32(ratio),
                        parse_cwd(cwd),
                        parse_title(title),
                    ) {
                        let mut layout = SplitLayout::new(orientation);
                        layout.ratio = (milli as f32 / 1000.0)
                            .clamp(crate::panes::MIN_RATIO, crate::panes::MAX_RATIO);
                        layout.focus = focus;
                        state.split = Some(SplitState {
                            layout,
                            secondary: TabState {
                                profile: kind,
                                cwd,
                                title,
                                custom_title: false,
                            },
                        });
                        // Out-of-domain ratio clamps as a
                        // fallback without claiming the slot.
                        seen_split = (200..=800).contains(&milli);
                    }
                }
                _ => {} // unknown/malformed line: skip, keep the rest
            }
        }
        if state.tabs.is_empty() {
            return Err("session file has no tabs".to_string());
        }
        for (index, title) in custom_titles {
            if let Some(tab) = state.tabs.get_mut(index) {
                if !title.trim().is_empty() {
                    tab.title = title;
                    tab.custom_title = true;
                }
            }
        }
        if let (Some(split), Some(title)) = (&mut state.split, split_custom_title) {
            if !title.trim().is_empty() {
                split.secondary.title = title;
                split.secondary.custom_title = true;
            }
        }
        state.active = state.active.min(state.tabs.len() - 1);
        Ok(state)
    }

    /// Drop tabs whose saved directory no longer exists, remapping
    /// them to `fallback` instead of failing the restore (the tab
    /// and profile are still worth keeping). Returns how many were
    /// remapped. Split pane likewise.
    pub fn repair_cwds(&mut self, fallback: &std::path::Path) -> usize {
        // Never claim a repair to a fallback that is not a
        // directory either: the tabs keep their saved cwd and
        // the count stays honest (proof round 7).
        if !fallback.is_dir() {
            return 0;
        }
        let mut remapped = 0;
        // Bounded: a forged tab vec made this an unbounded
        // stat() loop (proof 17).
        for tab in self.tabs.iter_mut().take(MAX_TABS) {
            if !tab.cwd.is_dir() {
                tab.cwd = fallback.to_path_buf();
                remapped += 1;
            }
        }
        if let Some(split) = &mut self.split {
            if !split.secondary.cwd.is_dir() {
                split.secondary.cwd = fallback.to_path_buf();
                remapped += 1;
            }
        }
        remapped
    }
}

/// Default session-file location (per-OS config dir, same
/// pattern as crabby-text-editor). The GUI honours
/// `CRABBY_TERMINAL_SESSION=<path>` over this, and
/// `CRABBY_TERMINAL_SESSION=off` disables persistence entirely.
pub fn default_session_path() -> Option<PathBuf> {
    // Only absolute config roots are honoured: a relative
    // XDG_CONFIG_HOME is invalid per spec, and an empty HOME /
    // APPDATA used to produce a session path relative to
    // wherever the terminal happened to be launched from.
    fn absolute(value: Option<std::ffi::OsString>) -> Option<PathBuf> {
        value.map(PathBuf::from).filter(|p| p.is_absolute())
    }
    if let Some(xdg) = absolute(std::env::var_os("XDG_CONFIG_HOME")) {
        return Some(xdg.join("crabby-terminal/session.txt"));
    }
    #[cfg(target_os = "windows")]
    {
        absolute(std::env::var_os("APPDATA")).map(|d| d.join("CrabbyTerminal/session.txt"))
    }
    #[cfg(target_os = "macos")]
    {
        absolute(std::env::var_os("HOME"))
            .map(|h| h.join("Library/Application Support/CrabbyTerminal/session.txt"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        absolute(std::env::var_os("HOME")).map(|h| h.join(".config/crabby-terminal/session.txt"))
    }
}

/// Points without a trailing `.0` for whole sizes (13, 14.5).
fn format_points(size: f32) -> String {
    let s = format!("{size:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

fn profile_key(kind: ProfileKind) -> &'static str {
    match kind {
        ProfileKind::PowerShell => "powershell",
        ProfileKind::Bash => "bash",
    }
}

/// Inverse of [`profile_key`], exactly: the session file only
/// ever contains `bash`/`powershell`, so an alias (`sh`,
/// `pwsh.exe`, `BASH`) is a crafted record that would respawn
/// a different shell than the record names — not a spelling
/// to honour. (`ProfileKind::parse` stays alias-friendly for
/// CLI/config input, where a human typed it.)
fn parse_profile_key(s: &str) -> Option<ProfileKind> {
    match s {
        "bash" => Some(ProfileKind::Bash),
        "powershell" => Some(ProfileKind::PowerShell),
        _ => None,
    }
}

/// The writer's integer spelling: ASCII digits, no sign, no
/// leading zero unless the value is exactly `0`, no spaces.
fn canonical_decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}

fn parse_canonical_i32(s: &str) -> Result<i32, std::num::ParseIntError> {
    if canonical_decimal(s) {
        s.parse()
    } else {
        // A guaranteed parse error of the right type; the
        // caller only distinguishes Ok/Err.
        "x".parse()
    }
}

/// The writer's font-points spelling ([`format_points`]):
/// canonical integer part, optional fraction of one or two
/// digits. `NaN`, `inf`, `1e2`, `+13`, `13.` and `.5` are
/// malformed records, not sizes.
fn parse_points(s: &str) -> Option<f32> {
    let (int, frac) = match s.split_once('.') {
        Some((int, frac)) => (int, Some(frac)),
        None => (s, None),
    };
    if !canonical_decimal(int) {
        return None;
    }
    if let Some(frac) = frac {
        // No trailing zero: format_points emits `13.5`, so
        // `13.50`/`13.00` are not writer spellings and must
        // not claim the singleton slot (proof 18).
        if frac.is_empty()
            || frac.len() > 2
            || !frac.bytes().all(|b| b.is_ascii_digit())
            || frac.ends_with('0')
        {
            return None;
        }
    }
    s.parse().ok()
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Inverse of [`escape`], exactly: an unknown escape or a
/// trailing backslash is a spelling the writer never emits
/// (`\q` parsed to the same value as the writer's `\\q`),
/// so the field is malformed (proof 18). Raw control
/// characters still sanitise away in titles, as before.
fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// A title field as the writer emits it: bounded escaped
/// length, canonical escapes, sanitised value.
fn parse_title(field: &str) -> Option<String> {
    if field.len() > 4096 {
        return None;
    }
    Some(sanitize_title(&unescape(field)?))
}

/// Titles are untrusted OSC output. Control characters (ESC
/// above all) must not persist into a restored tab label, so
/// they become spaces on both save and load; tab is kept, as
/// labels render it harmlessly. Capped at [`MAX_TITLE_CHARS`].
fn sanitize_title(title: &str) -> String {
    title
        .chars()
        .filter(|c| !crate::proof3::is_spoof_format(*c))
        .map(|c| {
            if c != '\t' && (c.is_control() || ('\u{7f}'..='\u{9f}').contains(&c)) {
                ' '
            } else {
                c
            }
        })
        .take(MAX_TITLE_CHARS)
        .collect()
}

/// Escape a cwd for the tab-separated format. A cwd longer
/// than [`MAX_CWD_BYTES`] is written empty (restore repairs it
/// to the fallback directory) rather than truncated into a
/// different, possibly existing, directory. On Unix a
/// non-UTF-8 cwd byte-escapes as `\xNN` instead of being
/// lossy-mangled into a directory that does not exist.
/// Control and spoof-format characters in a UTF-8 cwd
/// byte-escape the same way (proof round 7): ESC is legal in
/// a Unix directory name, and writing it raw meant
/// `cat session.txt` in a terminal executed the escape, and
/// a bidi override made the recorded directory render as a
/// different one. Both round-trip exactly.
fn escape_cwd(cwd: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = cwd.as_os_str().as_bytes();
        if bytes.len() > MAX_CWD_BYTES {
            return String::new();
        }
        if let Some(s) = cwd.to_str() {
            let escaped = escape_cwd_str(s);
            // Budget the escaped form, not just the raw
            // path: byte-escaping expands up to 4x, and a
            // maximal file must stay under the whole-file
            // cap its own parser enforces (proof 14).
            return if escaped.len() > MAX_CWD_BYTES {
                String::new()
            } else {
                escaped
            };
        }
        let mut out = String::new();
        for &b in bytes {
            match b {
                b'\\' => out.push_str("\\\\"),
                b'\t' => out.push_str("\\t"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                0x20..=0x7e => out.push(b as char),
                _ => out.push_str(&format!("\\x{b:02x}")),
            }
        }
        if out.len() > MAX_CWD_BYTES {
            String::new()
        } else {
            out
        }
    }
    #[cfg(not(unix))]
    {
        // Windows paths with unpaired surrogates cannot be
        // represented in this text format; lossy conversion is
        // the documented limit there.
        let s = cwd.to_string_lossy();
        if s.len() > MAX_CWD_BYTES {
            String::new()
        } else {
            let escaped = escape_cwd_str(&s);
            if escaped.len() > MAX_CWD_BYTES {
                String::new()
            } else {
                escaped
            }
        }
    }
}

/// [`escape`] plus `\xNN` byte-escaping of control and
/// spoof-format characters (tab/newline/CR keep their named
/// escapes). Ordinary Unicode path text stays readable.
fn escape_cwd_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() || crate::proof3::is_spoof_format(c) => {
                let mut buf = [0u8; 4];
                for &b in c.encode_utf8(&mut buf).as_bytes() {
                    out.push_str(&format!("\\x{b:02x}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Inverse of [`escape_cwd`]. An over-cap field becomes the
/// empty path (repaired to the fallback on restore), never a
/// truncated directory.
fn parse_cwd(field: &str) -> Option<PathBuf> {
    let bytes = unescape_bytes(field)?;
    // A NUL can never appear in a real path: a crafted field
    // carrying one becomes the empty (repair-to-fallback)
    // path, not a NUL-bearing path no spawn can chdir to.
    if bytes.len() > MAX_CWD_BYTES || bytes.contains(&0) {
        return Some(PathBuf::new());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        Some(PathBuf::from(String::from_utf8_lossy(&bytes).into_owned()))
    }
}

/// Byte-level inverse of the field escaping, including the
/// `\xNN` form [`escape_cwd`] emits for non-UTF-8 Unix paths.
/// A literal backslash-x in a real path was written `\\x`, so
/// the two never collide. Unknown escapes, `\xNN` for a
/// printable ASCII byte (`\x41` = 'A'), and raw control/spoof
/// characters are spellings the writer never emits: the
/// field is malformed (proof 18).
fn unescape_bytes(s: &str) -> Option<Vec<u8>> {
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
                b'x' if i + 3 < bytes.len() => {
                    let hex = |b: u8| -> Option<u8> {
                        match b {
                            b'0'..=b'9' => Some(b - b'0'),
                            // Lowercase only: the writer's
                            // spelling.
                            b'a'..=b'f' => Some(b - b'a' + 10),
                            _ => None,
                        }
                    };
                    match (hex(bytes[i + 2]), hex(bytes[i + 3])) {
                        (Some(hi), Some(lo)) => {
                            let byte = hi * 16 + lo;
                            // Only control / non-ASCII bytes
                            // are byte-escaped by the writer.
                            // \t \n \r have named escapes;
                            // \x09/\x0a/\x0d are non-canonical
                            // alternate spellings (proof23).
                            if (0x20..0x7f).contains(&byte) || matches!(byte, b'\t' | b'\n' | b'\r')
                            {
                                return None;
                            }
                            out.push(byte);
                            i += 4;
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    // Raw control/spoof characters never appear in a
    // written field (they are byte-escaped).
    if s.chars()
        .any(|c| (c.is_control() && c != '\t') || crate::proof3::is_spoof_format(c))
    {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SessionState {
        let mut layout = SplitLayout::new(SplitOrientation::Stacked);
        layout.ratio = 0.35;
        layout.focus = PaneFocus::Primary;
        SessionState {
            tabs: vec![
                TabState {
                    profile: ProfileKind::PowerShell,
                    cwd: PathBuf::from(r"C:\Users\roshan\dev"),
                    title: "pwsh — dev".to_string(),
                    custom_title: false,
                },
                TabState {
                    profile: ProfileKind::Bash,
                    cwd: PathBuf::from("/home/roshan/my dir"),
                    title: String::new(),
                    custom_title: false,
                },
            ],
            active: 1,
            font_size: 16.0,
            theme: ChromeTheme::Glass,
            cursor_blink: false,
            notifications: false,
            split: Some(SplitState {
                layout,
                secondary: TabState {
                    profile: ProfileKind::Bash,
                    cwd: PathBuf::from("/tmp"),
                    title: String::new(),
                    custom_title: false,
                },
            }),
        }
    }

    #[test]
    fn round_trip() {
        let state = sample();
        let text = state.serialize();
        let back = SessionState::parse(&text).unwrap();
        assert_eq!(back.tabs.len(), 2);
        assert_eq!(back.active, 1);
        assert_eq!(back.font_size, 16.0);
        assert_eq!(back.theme, ChromeTheme::Glass);
        assert!(!back.cursor_blink);
        assert!(!back.notifications);
        assert_eq!(back.tabs[0], state.tabs[0]);
        assert_eq!(back.tabs[1].cwd, PathBuf::from("/home/roshan/my dir"));
        let split = back.split.unwrap();
        assert_eq!(split.layout.orientation, SplitOrientation::Stacked);
        assert!((split.layout.ratio - 0.35).abs() < 0.001);
        assert_eq!(split.layout.focus, PaneFocus::Primary);
        assert_eq!(split.secondary.cwd, PathBuf::from("/tmp"));
    }

    #[test]
    fn escapes_and_malformed_lines() {
        let mut state = sample();
        state.tabs[0].title = "weird\t title\nline".to_string();
        state.split = None;
        let mut text = state.serialize();
        text.push_str("garbage line\ntab\tunknown-profile\t/x\t\n");
        let back = SessionState::parse(&text).unwrap();
        assert_eq!(back.tabs.len(), 2);
        assert_eq!(back.tabs[0].title, "weird\t title line");
    }

    #[test]
    fn boolean_settings_legacy_and_malformed() {
        // Legacy file: both default on; default file writes
        // neither line (older builds read it unchanged).
        let legacy =
            SessionState::parse("crabby-terminal-session 1\nactive 0\ntab\tbash\t/tmp\t\n")
                .unwrap();
        assert!(legacy.cursor_blink && legacy.notifications);
        assert!(!legacy.serialize().contains("cursor-blink"));
        // Malformed values are skipped, first valid wins.
        let s = SessionState::parse(
            "crabby-terminal-session 1\ncursor-blink banana\ncursor-blink off\ncursor-blink on\nnotifications off extra\ntab\tbash\t/tmp\t\n",
        )
        .unwrap();
        assert!(!s.cursor_blink);
        assert!(s.notifications, "trailing junk is not a value");
    }

    #[test]
    fn version_and_header_refused() {
        assert!(SessionState::parse("hello\n").is_err());
        assert!(SessionState::parse("crabby-terminal-session 99\ntab\tbash\t/tmp\t\n").is_err());
        assert!(SessionState::parse("crabby-terminal-session 1\nactive 0\n").is_err());
        // Active index clamped.
        let s = SessionState::parse("crabby-terminal-session 1\nactive 9\ntab\tbash\t/tmp\t\n")
            .unwrap();
        assert_eq!(s.active, 0);
    }

    #[test]
    fn font_size_round_trip_clamp_and_legacy_default() {
        // Round-trip, including a fractional size.
        let mut state = sample();
        state.font_size = 14.5;
        let back = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(back.font_size, 14.5);
        // Legacy file without the line: default size.
        let legacy =
            SessionState::parse("crabby-terminal-session 1\nactive 0\ntab\tbash\t/tmp\t\n")
                .unwrap();
        assert_eq!(legacy.font_size, crate::FONT_SIZE);
        // Out-of-range and non-finite values are clamped/defaulted
        // on parse, and clamp_font_size agrees for the zoom keys.
        for (line, want) in [
            ("font-size 100", MAX_FONT_SIZE),
            ("font-size 2", MIN_FONT_SIZE),
            ("font-size NaN", crate::FONT_SIZE),
            ("font-size inf", crate::FONT_SIZE),
            ("font-size banana", crate::FONT_SIZE),
        ] {
            let text = format!("crabby-terminal-session 1\nactive 0\n{line}\ntab\tbash\t/tmp\t\n");
            assert_eq!(
                SessionState::parse(&text).unwrap().font_size,
                want,
                "{line}"
            );
        }
        assert_eq!(clamp_font_size(9.0), 9.0);
        assert_eq!(clamp_font_size(28.0), 28.0);
        assert_eq!(clamp_font_size(f32::NAN), crate::FONT_SIZE);
        // Serializing an out-of-range in-memory size clamps too.
        state.font_size = 99.0;
        assert!(state.serialize().contains("font-size 28\n"));
    }

    #[test]
    fn theme_round_trip_legacy_and_first_wins() {
        for theme in [ChromeTheme::Light, ChromeTheme::Dark, ChromeTheme::Glass] {
            let mut state = sample();
            state.theme = theme;
            let back = SessionState::parse(&state.serialize()).unwrap();
            assert_eq!(back.theme, theme);
        }
        // Legacy file without the line: Dark default.
        let legacy =
            SessionState::parse("crabby-terminal-session 1\nactive 0\ntab\tbash\t/tmp\t\n")
                .unwrap();
        assert_eq!(legacy.theme, ChromeTheme::Dark);
        // First valid record wins; malformed/unknown values are
        // skipped, not a reset, and do not consume the slot.
        let text = "crabby-terminal-session 1\ntheme banana\ntheme light junk\ntheme glass\ntheme light\ntab\tbash\t/tmp\t\n";
        assert_eq!(SessionState::parse(text).unwrap().theme, ChromeTheme::Glass);
        // Cycle order matches Ctrl+Shift+L.
        assert_eq!(ChromeTheme::Dark.next(), ChromeTheme::Glass);
        assert_eq!(ChromeTheme::Glass.next(), ChromeTheme::Light);
        assert_eq!(ChromeTheme::Light.next(), ChromeTheme::Dark);
    }

    #[test]
    fn caps_and_title_sanitizing() {
        // Tab flood: parse and serialize both stop at MAX_TABS
        // (restore respawns a shell per tab).
        let mut text = String::from("crabby-terminal-session 1\nactive 999\n");
        for _ in 0..(MAX_TABS + 50) {
            text.push_str("tab\tbash\t/tmp\t\n");
        }
        let back = SessionState::parse(&text).unwrap();
        assert_eq!(back.tabs.len(), MAX_TABS);
        assert_eq!(back.active, MAX_TABS - 1);
        let mut state = sample();
        state.tabs = (0..MAX_TABS + 10)
            .map(|_| TabState {
                profile: ProfileKind::Bash,
                cwd: PathBuf::from("/tmp"),
                title: String::new(),
                custom_title: false,
            })
            .collect();
        state.active = usize::MAX;
        let back = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(back.tabs.len(), MAX_TABS);
        assert_eq!(back.active, MAX_TABS - 1);
        // Hostile OSC title: ESC/control stripped, length capped,
        // on both serialize and parse.
        state.tabs.truncate(1);
        state.active = 0;
        state.split = None;
        state.tabs[0].title = format!("\u{1b}]0;pwned\u{7}{}", "x".repeat(400));
        let back = SessionState::parse(&state.serialize()).unwrap();
        assert!(!back.tabs[0].title.contains('\u{1b}'));
        assert_eq!(back.tabs[0].title.chars().count(), MAX_TITLE_CHARS);
        let crafted = "crabby-terminal-session 1\ntab\tbash\t/tmp\t\u{1b}[31mred\n";
        let back = SessionState::parse(crafted).unwrap();
        assert_eq!(back.tabs[0].title, " [31mred");
        // Over-cap cwd becomes empty (repaired later), never a
        // truncated different directory.
        state.tabs[0].cwd = PathBuf::from(format!("/{}", "a".repeat(MAX_CWD_BYTES)));
        let back = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(back.tabs[0].cwd, PathBuf::new());
        // Whole-file cap.
        let huge = format!(
            "crabby-terminal-session 1\n{}",
            "x".repeat(MAX_SESSION_BYTES)
        );
        assert!(SessionState::parse(&huge).is_err());
    }

    #[test]
    fn singletons_first_wins_and_malformed_skipped() {
        let text = "\u{feff}crabby-terminal-session 1\n\
                    active 1 junk\nactive 1\nactive 0\n\
                    font-size 20 junk\nfont-size 20\nfont-size 10\n\
                    tab\tbash\t/tmp\t\ntab\tbash\t/tmp\t\n\
                    split\tright\t500\tbogus\tbash\t/tmp\n\
                    split\tright\tNaN\tprimary\tbash\t/tmp\n\
                    split\tdown\t350\tprimary\tbash\t/tmp\tsecond title\n\
                    split\tright\t500\tsecondary\tbash\t/\n";
        let back = SessionState::parse(text).unwrap();
        assert_eq!(back.active, 1);
        assert_eq!(back.font_size, 20.0);
        let split = back.split.unwrap();
        assert_eq!(split.layout.orientation, SplitOrientation::Stacked);
        assert_eq!(split.secondary.title, "second title");
        // Overflowing active saturates, then clamps.
        let text = "crabby-terminal-session 1\nactive 99999999999999999999999\ntab\tbash\t/tmp\t\n";
        assert_eq!(SessionState::parse(text).unwrap().active, 0);
        // Version 0 is not "newer".
        let err =
            SessionState::parse("crabby-terminal-session 0\ntab\tbash\t/tmp\t\n").unwrap_err();
        assert!(err.contains("version 0"), "{err}");
        // Split title round-trips; empty title keeps the legacy
        // six-field line older builds can read.
        let mut state = sample();
        state.split.as_mut().unwrap().secondary.title = "pane two".to_string();
        let back = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(back.split.unwrap().secondary.title, "pane two");
        state.split.as_mut().unwrap().secondary.title = String::new();
        let text = state.serialize();
        let split_line = text.lines().find(|l| l.starts_with("split\t")).unwrap();
        assert_eq!(split_line.split('\t').count(), 6);
        // Non-finite ratio serializes as an even split.
        state.split.as_mut().unwrap().layout.ratio = f32::NAN;
        let back = SessionState::parse(&state.serialize()).unwrap();
        assert!((back.split.unwrap().layout.ratio - 0.5).abs() < 0.001);
    }

    #[test]
    fn save_load_atomic_and_refusals() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-terminal-persist-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested/session.txt");
        let state = sample();
        state.save_to(&path).unwrap();
        let back = SessionState::load_from(&path).unwrap();
        assert_eq!(back.tabs.len(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // No temp file left behind.
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        // Empty tab set refuses and leaves the file untouched.
        let before = std::fs::read_to_string(&path).unwrap();
        let empty = SessionState::new(Vec::new(), 0);
        assert!(empty.save_to(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // A directory at the session path is refused, not read.
        let err = SessionState::load_from(path.parent().unwrap()).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        // Invalid UTF-8 and oversized files are distinct errors.
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        let err = SessionState::load_from(&path).unwrap_err();
        assert!(err.contains("UTF-8"), "{err}");
        std::fs::write(&path, vec![b'x'; MAX_SESSION_BYTES + 1]).unwrap();
        let err = SessionState::load_from(&path).unwrap_err();
        assert!(err.contains("larger"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_cwd_round_trips() {
        use std::os::unix::ffi::OsStringExt;
        let cwd = PathBuf::from(std::ffi::OsString::from_vec(
            b"/tmp/bad-\xff-dir\\x41".to_vec(),
        ));
        let mut state = sample();
        state.tabs.truncate(1);
        state.active = 0;
        state.split = None;
        state.tabs[0].cwd = cwd.clone();
        let back = SessionState::parse(&state.serialize()).unwrap();
        assert_eq!(back.tabs[0].cwd, cwd);
    }

    #[test]
    fn repair_missing_cwds() {
        let mut state = sample();
        let fallback = std::env::temp_dir();
        let n = state.repair_cwds(&fallback);
        // C:\… and /home/roshan/my dir and /tmp: at least the
        // first two remap on this machine; /tmp exists.
        assert!(n >= 2);
        assert!(state.tabs.iter().all(|t| t.cwd.is_dir()));
    }
    #[test]
    fn custom_titles_round_trip_and_legacy_files_have_none() {
        let mut state = SessionState::new(
            vec![
                TabState {
                    profile: ProfileKind::Bash,
                    cwd: PathBuf::from("/tmp"),
                    title: "build watch".to_string(),
                    custom_title: true,
                },
                TabState {
                    profile: ProfileKind::Bash,
                    cwd: PathBuf::from("/tmp"),
                    title: "vim".to_string(),
                    custom_title: false,
                },
            ],
            0,
        );
        state.split = Some(SplitState {
            layout: SplitLayout::new(SplitOrientation::SideBySide),
            secondary: TabState {
                profile: ProfileKind::Bash,
                cwd: PathBuf::from("/tmp"),
                title: "logs".to_string(),
                custom_title: true,
            },
        });
        let text = state.serialize();
        // Own records, so older builds skip them and still
        // restore every tab from the plain tab lines.
        assert!(text.contains("custom-title\t0\tbuild watch\n"), "{text}");
        assert!(text.contains("split-custom-title\tlogs\n"), "{text}");
        assert!(!text.contains("custom-title\t1\t"), "{text}");
        let back = SessionState::parse(&text).unwrap();
        assert_eq!(back.tabs[0].title, "build watch");
        assert!(back.tabs[0].custom_title);
        assert_eq!(back.tabs[1].title, "vim");
        assert!(!back.tabs[1].custom_title);
        let split = back.split.expect("split restored");
        assert_eq!(split.secondary.title, "logs");
        assert!(split.secondary.custom_title);
        // Legacy file: no custom records, nothing custom.
        let legacy =
            SessionState::parse("crabby-terminal-session 1\nactive 0\ntab\tbash\t/tmp\tvim\n")
                .unwrap();
        assert!(!legacy.tabs[0].custom_title);
        // Hostile/odd records: out-of-range index ignored,
        // first record per index wins, blank title ignored,
        // control characters sanitized.
        let odd = SessionState::parse(
            "crabby-terminal-session 1\nactive 0\ntab\tbash\t/tmp\tvim\n\
             custom-title\t9\tghost\ncustom-title\t0\tfirst\ncustom-title\t0\tsecond\n",
        )
        .unwrap();
        assert_eq!(odd.tabs[0].title, "first");
        assert!(odd.tabs[0].custom_title);
        let blank = SessionState::parse(
            "crabby-terminal-session 1\nactive 0\ntab\tbash\t/tmp\tvim\ncustom-title\t0\t  \n",
        )
        .unwrap();
        assert_eq!(blank.tabs[0].title, "vim");
        assert!(!blank.tabs[0].custom_title);
    }
}
