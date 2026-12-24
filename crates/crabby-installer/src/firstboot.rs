//! First-boot wizard (OOBE) model: the setup a fresh Crabby
//! Linux home lands on, once per home.
//!
//! Replaces the old behaviour of opening the CrabbyFiles
//! migration wizard as the whole first-boot experience: this is
//! the OS-level wizard (appearance, default apps, privacy,
//! updates), and the file-manager migration stays available
//! inside CrabbyFiles. Pure model: choices in, a settings
//! snippet + apply plan out. The hook
//! (`packaging/distro/.../crabby-first-boot`) owns the
//! once-per-home marker and the `CRABBY_FIRST_BOOT=0` opt-out;
//! [`should_run`] is the same decision as testable code.
//!
//! Finishing the wizard really applies: [`FirstBootState::apply`]
//! merges the choices into `crabby/settings.toml` under the
//! config home (existing keys/sections/comments kept, write is
//! atomic, symlinked targets refused) and only then writes the
//! done marker. A failure returns the error and writes no
//! marker, so the wizard stays open and the next login retries
//! instead of silently discarding the choices. The Browser/Mail
//! default choices are applied to `mimeapps.list` under the
//! config home (merged, atomically, same symlink refusals).
//! System locale/keymap application is still not wired (it
//! needs the privileged helper); the settings file records
//! those choices and the plan text says so.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstBootStep {
    Welcome,
    Locale,
    Appearance,
    Defaults,
    Privacy,
    Updates,
    Done,
}

impl FirstBootStep {
    pub const ALL: [FirstBootStep; 7] = [
        FirstBootStep::Welcome,
        FirstBootStep::Locale,
        FirstBootStep::Appearance,
        FirstBootStep::Defaults,
        FirstBootStep::Privacy,
        FirstBootStep::Updates,
        FirstBootStep::Done,
    ];
    pub fn title(self) -> &'static str {
        match self {
            FirstBootStep::Welcome => "Welcome",
            FirstBootStep::Locale => "Language & region",
            FirstBootStep::Appearance => "Appearance",
            FirstBootStep::Defaults => "Default apps",
            FirstBootStep::Privacy => "Privacy",
            FirstBootStep::Updates => "Updates",
            FirstBootStep::Done => "Done",
        }
    }
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
    pub fn next(self) -> Option<Self> {
        Self::ALL.get(self.index() + 1).copied()
    }
    pub fn prev(self) -> Option<Self> {
        self.index().checked_sub(1).map(|i| Self::ALL[i])
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|s| {
                s.title().eq_ignore_ascii_case(name) || format!("{s:?}").eq_ignore_ascii_case(name)
            })
            .copied()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

impl ThemeChoice {
    pub const ALL: [ThemeChoice; 3] = [ThemeChoice::Light, ThemeChoice::Dark, ThemeChoice::Glass];
    pub fn label(self) -> &'static str {
        match self {
            ThemeChoice::Light => "Light",
            ThemeChoice::Dark => "Dark",
            ThemeChoice::Glass => "Glass",
        }
    }
    pub fn settings_value(self) -> &'static str {
        match self {
            ThemeChoice::Light => "light",
            ThemeChoice::Dark => "dark",
            ThemeChoice::Glass => "glass",
        }
    }
}

/// Accent choices (name, hex). Crab orange is the brand default.
pub const ACCENTS: [(&str, &str); 5] = [
    ("Crab orange", "#e85d26"),
    ("Ocean blue", "#2563eb"),
    ("Forest green", "#1f7a4d"),
    ("Plum", "#7c3aed"),
    ("Slate", "#475569"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateChannel {
    Stable,
    /// Ask before downloading; still no silent installs.
    Manual,
}

impl UpdateChannel {
    pub fn label(self) -> &'static str {
        match self {
            UpdateChannel::Stable => "Stable (notify, install on my say-so)",
            UpdateChannel::Manual => "Manual only (never check in the background)",
        }
    }
    pub fn settings_value(self) -> &'static str {
        match self {
            UpdateChannel::Stable => "stable",
            UpdateChannel::Manual => "manual",
        }
    }
}

/// Marker path relative to `$XDG_CONFIG_HOME` (or `~/.config`).
/// Under `crabby/` so a persistent home keeps it and the wizard
/// runs once, as PERSISTENCE.md requires.
pub const DONE_MARKER: &str = "crabby/first-boot-done";

/// The hook's decision, as code: run unless the done marker
/// exists or the user opted out; `force` (manual re-run) wins
/// over the marker but never over an explicit opt-out.
pub fn should_run(done_marker_exists: bool, opt_out: bool, force: bool) -> bool {
    if opt_out {
        return false;
    }
    force || !done_marker_exists
}

#[derive(Debug, Clone, PartialEq)]
pub struct FirstBootState {
    pub step: FirstBootStep,
    /// Indices into model::LANGUAGES / KEYBOARDS / TIMEZONES.
    /// Out-of-range values fall back to entry 0, never panic.
    pub language: usize,
    pub keyboard: usize,
    pub timezone: usize,
    pub theme: ThemeChoice,
    pub accent: usize,
    /// Default-app choices are suite apps; the wizard confirms
    /// the shipped mimeapps defaults rather than inventing new
    /// handlers. Toggles let the user drop Browser/Mail defaults
    /// (both are honestly-labelled shells/stubs today).
    pub browser_default: bool,
    pub mail_default: bool,
    pub open_files_on_finish: bool,
    /// Privacy: telemetry is locked off (Crabby collects none);
    /// these are the real, user-scoped choices.
    pub recent_files: bool,
    pub clipboard_history: bool,
    pub agent_access: bool,
    pub updates: UpdateChannel,
}

impl Default for FirstBootState {
    fn default() -> Self {
        Self {
            step: FirstBootStep::Welcome,
            language: 0,
            keyboard: 0,
            timezone: 0,
            theme: ThemeChoice::Light,
            accent: 0,
            browser_default: true,
            mail_default: true,
            open_files_on_finish: true,
            recent_files: true,
            clipboard_history: true,
            // Agent access is deny-by-default; the wizard must
            // not quietly turn it on.
            agent_access: false,
            updates: UpdateChannel::Stable,
        }
    }
}

impl FirstBootState {
    pub fn advance(&mut self) -> bool {
        match self.step.next() {
            Some(s) => {
                self.step = s;
                true
            }
            None => false,
        }
    }
    pub fn back(&mut self) -> bool {
        match self.step.prev() {
            Some(s) => {
                self.step = s;
                true
            }
            None => false,
        }
    }
    pub fn language_choice(&self) -> (&'static str, &'static str) {
        crate::model::LANGUAGES
            .get(self.language)
            .copied()
            .unwrap_or(crate::model::LANGUAGES[0])
    }
    pub fn keyboard_choice(&self) -> (&'static str, &'static str) {
        crate::model::KEYBOARDS
            .get(self.keyboard)
            .copied()
            .unwrap_or(crate::model::KEYBOARDS[0])
    }
    pub fn timezone_choice(&self) -> (&'static str, &'static str) {
        crate::model::TIMEZONES
            .get(self.timezone)
            .copied()
            .unwrap_or(crate::model::TIMEZONES[0])
    }
    /// Cycle one locale group to its next entry (GUI rows).
    pub fn cycle_locale(&mut self, group: &str) {
        match group {
            // wrapping_add: a hostile out-of-range index
            // (usize::MAX) cycles to 0, never overflows.
            "language" => {
                self.language = self.language.wrapping_add(1) % crate::model::LANGUAGES.len()
            }
            "keyboard" => {
                self.keyboard = self.keyboard.wrapping_add(1) % crate::model::KEYBOARDS.len()
            }
            "timezone" => {
                self.timezone = self.timezone.wrapping_add(1) % crate::model::TIMEZONES.len()
            }
            _ => {}
        }
    }

    pub fn accent_hex(&self) -> &'static str {
        ACCENTS
            .get(self.accent)
            .map(|a| a.1)
            .unwrap_or(ACCENTS[0].1)
    }

    /// The `~/.config/crabby/settings.toml` snippet applying
    /// these choices (unknown keys are ignored by readers, so
    /// this stays forward/backward tolerant).
    pub fn settings_toml(&self) -> String {
        format!(
            "# Written by the Crabby Linux first-boot wizard.\n\
             [locale]\nlanguage = \"{}\"\nkeyboard = \"{}\"\ntimezone = \"{}\"\n\n\
             [appearance]\ntheme = \"{}\"\naccent = \"{}\"\n\n\
             [defaults]\nbrowser = {}\nmail = {}\n\n\
             [privacy]\ntelemetry = false # locked off: Crabby collects none\nrecent_files = {}\nclipboard_history = {}\nagent_access = {}\n\n\
             [updates]\nchannel = \"{}\"\n",
            self.language_choice().1,
            self.keyboard_choice().1,
            self.timezone_choice().1,
            self.theme.settings_value(),
            self.accent_hex(),
            self.browser_default,
            self.mail_default,
            self.recent_files,
            self.clipboard_history,
            self.agent_access,
            self.updates.settings_value(),
        )
    }

    /// Human-readable apply plan (what finishing would do).
    pub fn apply_plan(&self) -> Vec<String> {
        let mut plan = vec![
            format!(
                "language {}, keyboard {}, time zone {} (user settings; system locale/keymap apply is not wired yet)",
                self.language_choice().0,
                self.keyboard_choice().0,
                self.timezone_choice().0
            ),
            format!(
                "apply {} theme with {} accent",
                self.theme.label(),
                ACCENTS
                    .get(self.accent)
                    .map(|a| a.0)
                    .unwrap_or("Crab orange")
            ),
            "keep CrabbyFiles/Text Editor/Image Viewer/PDF suite defaults".into(),
        ];
        plan.push(if self.browser_default {
            "make Crabby Browser the text/html + http/https default in mimeapps.list".into()
        } else {
            "remove Crabby Browser as text/html + http/https default in mimeapps.list \
             (other handlers keep their order; no replacement is invented)"
                .into()
        });
        plan.push(if self.mail_default {
            "make Crabby Mail the mailto default in mimeapps.list".into()
        } else {
            "remove Crabby Mail as mailto default in mimeapps.list \
             (other handlers keep their order; no replacement is invented)"
                .into()
        });
        plan.push(format!(
            "privacy: telemetry off (locked), recent files {}, clipboard history {}, agent access {}",
            on_off(self.recent_files),
            on_off(self.clipboard_history),
            on_off(self.agent_access)
        ));
        plan.push(format!("updates: {}", self.updates.label()));
        plan.push(
            "write these choices to crabby/settings.toml under the config home \
             (merged into any existing file, atomically)"
                .into(),
        );
        plan.push(format!(
            "only after that succeeds, write the done marker ({DONE_MARKER}) so this runs once"
        ));
        if self.open_files_on_finish {
            plan.push("open CrabbyFiles on your home folder".into());
        }
        plan
    }
}

/// Settings file relative to the config home.
pub const SETTINGS_FILE: &str = "crabby/settings.toml";

/// What a successful [`FirstBootState::apply`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstBootApplyReport {
    pub settings_path: PathBuf,
    pub marker_path: PathBuf,
    /// True when an existing settings file was merged into
    /// rather than created fresh.
    pub merged_existing: bool,
    /// `mimeapps.list` under the config home, when this apply
    /// wrote it. `None` only when both defaults are off and no
    /// file existed to remove the Crabby handlers from.
    pub mimeapps_path: Option<PathBuf>,
}

/// Default-handler file relative to the config home.
pub const MIMEAPPS_FILE: &str = "mimeapps.list";
const BROWSER_DESKTOP: &str = "crabby-browser.desktop";
const MAIL_DESKTOP: &str = "crabby-mail.desktop";
/// `(mime type, desktop id, wanted)` rows apply manages in
/// `[Default Applications]`, matching the shipped skel
/// `mimeapps.list`. Nothing else in that file is touched.
fn managed_defaults(state: &FirstBootState) -> [(&'static str, &'static str, bool); 4] {
    [
        ("text/html", BROWSER_DESKTOP, state.browser_default),
        (
            "x-scheme-handler/http",
            BROWSER_DESKTOP,
            state.browser_default,
        ),
        (
            "x-scheme-handler/https",
            BROWSER_DESKTOP,
            state.browser_default,
        ),
        ("x-scheme-handler/mailto", MAIL_DESKTOP, state.mail_default),
    ]
}

/// Merge the Browser/Mail choices into `mimeapps.list` text.
/// Only `[Default Applications]` is managed: a wanted handler
/// becomes the first entry for its type (existing handlers stay
/// as fallbacks, in order, deduplicated); an unwanted Crabby
/// handler is removed from the list (the line goes away only
/// when nothing remains — no replacement is invented). Later
/// duplicates of a managed key in the section are dropped,
/// other sections (`[Added Associations]` included), keys and
/// comments are kept verbatim.
pub fn merge_mimeapps(existing: &str, state: &FirstBootState) -> String {
    let bom = existing.starts_with('\u{feff}');
    let existing = existing.strip_prefix('\u{feff}').unwrap_or(existing);
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();
    for (mime, desktop, wanted) in managed_defaults(state) {
        let mut current: Option<String> = None;
        let mut done = false;
        let mut i = 0;
        while i < lines.len() {
            if let Some(sec) = section_of(&lines[i]) {
                current = Some(sec);
            } else if current.as_deref() == Some("Default Applications") {
                if let Some((key, value)) = lines[i].split_once('=') {
                    if key.trim().eq_ignore_ascii_case(mime) {
                        if done {
                            lines.remove(i);
                            continue;
                        }
                        done = true;
                        let mut handlers: Vec<&str> = value
                            .split(';')
                            .map(str::trim)
                            .filter(|h| !h.is_empty() && *h != desktop)
                            .collect();
                        let mut seen: Vec<&str> = Vec::new();
                        handlers.retain(|h| {
                            if seen.contains(h) {
                                false
                            } else {
                                seen.push(h);
                                true
                            }
                        });
                        if wanted {
                            handlers.insert(0, desktop);
                        }
                        if handlers.is_empty() {
                            lines.remove(i);
                            continue;
                        }
                        lines[i] = format!("{mime}={};", handlers.join(";"));
                    }
                }
            }
            i += 1;
        }
        if done || !wanted {
            continue;
        }
        // Wanted but absent: insert at the end of the section,
        // or append the section.
        let rendered = format!("{mime}={desktop};");
        match lines
            .iter()
            .position(|l| section_of(l).as_deref() == Some("Default Applications"))
        {
            Some(h) => {
                let mut end = h + 1;
                while end < lines.len() && section_of(&lines[end]).is_none() {
                    end += 1;
                }
                let mut insert_at = end;
                while insert_at > h + 1 && lines[insert_at - 1].trim().is_empty() {
                    insert_at -= 1;
                }
                lines.insert(insert_at, rendered);
            }
            None => {
                if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                    lines.push(String::new());
                }
                lines.push("[Default Applications]".into());
                lines.push(rendered);
            }
        }
    }
    let mut out = String::new();
    if bom {
        out.push('\u{feff}');
    }
    out.push_str(&lines.join("\n"));
    if !lines.is_empty() {
        out.push('\n');
    }
    out
}

/// Resolve the config home the way the hook does:
/// `$XDG_CONFIG_HOME` when set and absolute (per the XDG
/// basedir spec a relative value is invalid and ignored, since
/// it would make the write depend on the cwd), else
/// `$HOME/.config`. No absolute base is an error: guessing a
/// home would write the user's choices somewhere they will
/// never be read from.
pub fn config_home_from_env() -> Result<PathBuf, String> {
    config_home_from(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

/// Clean absolute path: not root itself, no `//`, `.`/`..`
/// components, trailing slash, or control/format characters.
/// Anything else can redirect the settings write somewhere the
/// user never chose (or nowhere it will be read back from).
fn clean_abs_path(p: &Path) -> bool {
    let Some(text) = p.to_str() else { return false };
    text.len() > 1
        && text.starts_with('/')
        && !text.starts_with("//")
        && !text.ends_with('/')
        && text
            .split('/')
            .skip(1)
            .all(|c| !c.is_empty() && c != "." && c != "..")
        && !text
            .chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c))
}

fn config_home_from(xdg: Option<PathBuf>, home: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(xdg) = xdg {
        if clean_abs_path(&xdg) {
            return Ok(xdg);
        }
        // Empty/relative/unclean XDG_CONFIG_HOME is ignored
        // (XDG spec, same as the hook), falling back to HOME.
    }
    match home {
        Some(home) if clean_abs_path(&home) => Ok(home.join(".config")),
        _ => Err("neither XDG_CONFIG_HOME nor HOME is set; cannot locate settings".into()),
    }
}

/// The managed `(section, key, rendered value)` entries, in
/// `settings_toml` order. These are the only keys apply ever
/// writes; everything else in an existing file is preserved.
fn managed_entries(state: &FirstBootState) -> Vec<(&'static str, &'static str, String)> {
    let q = |v: &str| format!("\"{v}\"");
    vec![
        ("locale", "language", q(state.language_choice().1)),
        ("locale", "keyboard", q(state.keyboard_choice().1)),
        ("locale", "timezone", q(state.timezone_choice().1)),
        ("appearance", "theme", q(state.theme.settings_value())),
        ("appearance", "accent", q(state.accent_hex())),
        ("defaults", "browser", state.browser_default.to_string()),
        ("defaults", "mail", state.mail_default.to_string()),
        (
            "privacy",
            "telemetry",
            "false # locked off: Crabby collects none".into(),
        ),
        ("privacy", "recent_files", state.recent_files.to_string()),
        (
            "privacy",
            "clipboard_history",
            state.clipboard_history.to_string(),
        ),
        ("privacy", "agent_access", state.agent_access.to_string()),
        ("updates", "channel", q(state.updates.settings_value())),
    ]
}

fn section_of(line: &str) -> Option<String> {
    section_of_kind(line, false)
}

/// `toml_quoted`: settings.toml table names may be quoted
/// (`["appearance"]` is the same table as `[appearance]`, and
/// appending the plain form beside it is invalid TOML);
/// mimeapps.list group names are never quoted, so a quoted
/// header there is not the group glib would read.
fn section_of_kind(line: &str, toml_quoted: bool) -> Option<String> {
    // A BOM (Windows-edited file) or a trailing comment
    // (`[locale] # mine`, valid TOML / desktop-file style)
    // must not hide the header: missing it would append a
    // duplicate section, which is invalid TOML.
    let t = line.trim().trim_start_matches('\u{feff}').trim_start();
    if !t.starts_with('[') || t.starts_with("[[") {
        return None;
    }
    let close = t.find(']')?;
    let rest = t[close + 1..].trim();
    if !rest.is_empty() && !rest.starts_with('#') {
        return None;
    }
    let name = t[1..close].trim();
    let name = if toml_quoted
        && name.len() >= 2
        && ((name.starts_with('"') && name.ends_with('"'))
            || (name.starts_with('\'') && name.ends_with('\'')))
    {
        &name[1..name.len() - 1]
    } else {
        name
    };
    if name.is_empty()
        || name.contains('[')
        || name
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\'')
    {
        return None;
    }
    Some(name.to_string())
}

fn key_of(line: &str) -> Option<String> {
    let t = line.trim_start();
    if t.starts_with('#') {
        return None;
    }
    let (key, _) = t.split_once('=')?;
    // Quoted TOML keys (`"theme" = ...`) are the same key.
    let key = key.trim().trim_matches(|c| c == '"' || c == '\'');
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(key.to_string())
    } else {
        None
    }
}

/// Lines inside (or opening) a TOML multiline string: a
/// `[section]` or `key =` line there is string content, never
/// structure, and must survive the merge verbatim.
fn protected_lines(lines: &[String]) -> Vec<bool> {
    let mut out = Vec::with_capacity(lines.len());
    let mut delim: Option<&str> = None;
    for line in lines {
        match delim {
            Some(d) => {
                out.push(true);
                if line.contains(d) {
                    delim = None;
                }
            }
            None => {
                let open = ["\"\"\"", "'''"]
                    .iter()
                    .filter_map(|d| line.find(d).map(|i| (i, *d)))
                    .min();
                match open {
                    Some((i, d)) if !line[i + 3..].contains(d) => {
                        delim = Some(d);
                        out.push(true);
                    }
                    _ => out.push(false),
                }
            }
        }
    }
    out
}

fn is_array_header(line: &str) -> bool {
    let t = line.trim();
    t.starts_with("[[") && t.contains("]]")
}

/// Merge the wizard choices into existing `settings.toml` text:
/// managed keys are replaced in place (first occurrence; later
/// duplicates of a managed key are dropped, since duplicate
/// keys are invalid TOML), missing keys are inserted at the end
/// of their section, missing sections are appended, and every
/// other line — unrelated sections, keys and comments — is kept
/// verbatim. This is a line-level merge over the TOML subset
/// the suite writes, not a general TOML parser: a hand-written
/// file using dotted keys or inline tables for a managed
/// section keeps those lines and gains the plain keys alongside.
pub fn merge_settings_toml(existing: &str, state: &FirstBootState) -> String {
    if existing.trim().is_empty() {
        return state.settings_toml();
    }
    let bom = existing.starts_with('\u{feff}');
    let existing = existing.strip_prefix('\u{feff}').unwrap_or(existing);
    let mut lines: Vec<String> = existing.lines().map(|l| l.to_string()).collect();
    for (section, key, value) in managed_entries(state) {
        let rendered = format!("{key} = {value}");
        // Replace first occurrence in the section, drop dupes.
        let mut protected = protected_lines(&lines);
        let mut current: Option<String> = None;
        let mut replaced = false;
        let mut i = 0;
        while i < lines.len() {
            if protected[i] {
                // Multiline-string content is not structure.
            } else if is_array_header(&lines[i]) {
                // [[section]] is a different table: its keys are
                // not the managed [section] keys.
                current = Some("\u{0}array".into());
            } else if let Some(sec) = section_of_kind(&lines[i], true) {
                current = Some(sec);
            } else if current.as_deref() == Some(section)
                && key_of(&lines[i]).as_deref() == Some(key)
            {
                if replaced {
                    lines.remove(i);
                    protected.remove(i);
                    continue;
                }
                lines[i] = rendered.clone();
                replaced = true;
            }
            i += 1;
        }
        if replaced {
            continue;
        }
        // Insert at the end of the section (before trailing
        // blank separator lines), or append the section.
        let protected = protected_lines(&lines);
        let header = lines.iter().enumerate().position(|(i, l)| {
            !protected[i] && section_of_kind(l, true).as_deref() == Some(section)
        });
        match header {
            Some(h) => {
                let mut end = h + 1;
                while end < lines.len()
                    && (protected[end]
                        || (!is_array_header(&lines[end])
                            && section_of_kind(&lines[end], true).is_none()))
                {
                    end += 1;
                }
                let mut insert_at = end;
                while insert_at > h + 1 && lines[insert_at - 1].trim().is_empty() {
                    insert_at -= 1;
                }
                lines.insert(insert_at, rendered);
            }
            None => {
                if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                    lines.push(String::new());
                }
                lines.push(format!("[{section}]"));
                lines.push(rendered);
            }
        }
    }
    let mut out = String::new();
    if bom {
        out.push('\u{feff}');
    }
    out.push_str(&lines.join("\n"));
    out.push('\n');
    out
}

/// True when `p` exists (lstat) but is a symlink or not the
/// expected kind. The config home itself may legitimately be a
/// link (dotfiles setups); the `crabby/` directory and the
/// files inside it may not — following a planted link there
/// would write settings/marker outside the config home.
fn symlink_or_wrong_kind(p: &Path, want_dir: bool) -> bool {
    match std::fs::symlink_metadata(p) {
        Ok(m) => m.file_type().is_symlink() || if want_dir { !m.is_dir() } else { !m.is_file() },
        Err(_) => false,
    }
}

/// Atomic replace: write a fresh temp file in the same
/// directory (`create_new`, so a planted symlink at the temp
/// name refuses instead of being followed), sync, rename over
/// the target (rename replaces a symlink itself, never its
/// target), sync the directory. Mode is set on the temp file
/// before the rename so the target never exists wider.
fn write_atomic(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Unique temp per attempt: a pre-existing file at a
    // predictable temp name is not ours to delete on failure
    // (the old cleanup removed it) nor a reason to fail.
    let mut attempt = 0u32;
    let tmp = loop {
        let cand = dir.join(format!(".{name}.tmp-{}-{attempt}", std::process::id()));
        match std::fs::symlink_metadata(&cand) {
            Err(_) => break cand,
            Ok(_) if attempt < 100 => attempt += 1,
            Ok(_) => return Err(format!("no free temp name beside {}", path.display())),
        }
    };
    let write = |tmp: &Path| -> Result<(), String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut f = opts
            .open(tmp)
            .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        // Exact mode regardless of umask.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
        }
        f.write_all(text.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write {}: {e}", tmp.display()))
    };
    if let Err(e) = write(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("replace {}: {e}", path.display()));
    }
    #[cfg(unix)]
    {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Read an existing settings/mimeapps file for merging: regular file
/// only, opened `O_NOFOLLOW|O_NONBLOCK` so a planted symlink or
/// fifo refuses instead of being followed/blocked on, capped
/// at 1 MiB (anything larger is not a settings file this suite
/// wrote, and it is left untouched rather than clobbered).
fn existing_mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match std::fs::symlink_metadata(path) {
            Ok(m) => m.mode() & 0o777,
            Err(_) => 0o644,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0o644
    }
}

fn read_existing_text(path: &Path) -> Result<Option<String>, String> {
    if symlink_or_wrong_kind(path, false) {
        return Err(format!(
            "{} is a symlink or not a regular file; refusing to write through it",
            path.display()
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "macos")]
        const FLAGS: i32 = 0x0004 | 0x0100; // O_NONBLOCK | O_NOFOLLOW
        #[cfg(not(target_os = "macos"))]
        const FLAGS: i32 = 0o4000 | 0o400000; // O_NONBLOCK | O_NOFOLLOW
        opts.custom_flags(FLAGS);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    if !file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .is_file()
    {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut buf = Vec::new();
    file.take(1_048_577)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() > 1_048_576 {
        return Err(format!(
            "{} is larger than 1 MiB; refusing to merge into it",
            path.display()
        ));
    }
    String::from_utf8(buf).map(Some).map_err(|_| {
        format!(
            "{} is not valid UTF-8; refusing to overwrite it",
            path.display()
        )
    })
}

impl FirstBootState {
    /// Apply the wizard choices under `config_home`: merge into
    /// `crabby/settings.toml` (creating `crabby/` if needed) and
    /// `mimeapps.list`, then — only after both writes succeed —
    /// write the done marker. Any failure returns the error with no
    /// marker written, so finishing can be retried and the
    /// wizard does not silently discard the choices. Re-applying
    /// is idempotent (the merge replaces the same keys).
    pub fn apply(&self, config_home: &Path) -> Result<FirstBootApplyReport, String> {
        if !clean_abs_path(config_home) {
            return Err(format!(
                "config home {} is not a clean absolute path; refusing to guess",
                config_home.display()
            ));
        }
        let crabby_dir = config_home.join("crabby");
        if symlink_or_wrong_kind(&crabby_dir, true) {
            return Err(format!(
                "{} is a symlink or not a directory; refusing",
                crabby_dir.display()
            ));
        }
        std::fs::create_dir_all(&crabby_dir)
            .map_err(|e| format!("create {}: {e}", crabby_dir.display()))?;
        // Re-check after creation: a link swapped in during
        // create_dir_all must not redirect the writes.
        if symlink_or_wrong_kind(&crabby_dir, true) {
            return Err(format!(
                "{} is a symlink or not a directory; refusing",
                crabby_dir.display()
            ));
        }
        let settings_path = config_home.join(SETTINGS_FILE);
        let existing = read_existing_text(&settings_path)?;
        let merged_existing = existing.is_some();
        let text = match &existing {
            Some(text) => merge_settings_toml(text, self),
            None => self.settings_toml(),
        };
        // Read/validate mimeapps.list before writing anything:
        // a symlinked or oversized one must fail the apply with
        // settings untouched and no marker, not half-apply.
        let mimeapps_path = config_home.join(MIMEAPPS_FILE);
        let mimeapps_existing = read_existing_text(&mimeapps_path)?;
        let mimeapps_text = match &mimeapps_existing {
            Some(text) => Some(merge_mimeapps(text, self)),
            // No file: create one only to record a wanted
            // default. Both off needs no file at all.
            None if self.browser_default || self.mail_default => Some(merge_mimeapps("", self)),
            None => None,
        };
        // Preserve an existing file's permissions (masked to
        // plain rwx bits: no setuid/sticky carry-over); a fresh
        // file is 0644.
        write_atomic(&settings_path, &text, existing_mode(&settings_path))?;
        let mimeapps_written = match &mimeapps_text {
            Some(text) => {
                write_atomic(&mimeapps_path, text, existing_mode(&mimeapps_path)).map_err(|e| {
                    format!(
                        "settings written to {}, but mimeapps.list failed: {e}",
                        settings_path.display()
                    )
                })?;
                Some(mimeapps_path)
            }
            None => None,
        };
        // Marker last, only after settings are durably in place.
        let marker_path = config_home.join(DONE_MARKER);
        if symlink_or_wrong_kind(&marker_path, false) {
            return Err(format!(
                "settings written to {}, but done marker {} is a symlink or not a \
                 regular file; refusing to write through it",
                settings_path.display(),
                marker_path.display()
            ));
        }
        write_atomic(&marker_path, "done\n", 0o644).map_err(|e| {
            format!(
                "settings written to {}, but done marker failed: {e}",
                settings_path.display()
            )
        })?;
        Ok(FirstBootApplyReport {
            settings_path,
            marker_path,
            merged_existing,
            mimeapps_path: mimeapps_written,
        })
    }
}

fn on_off(v: bool) -> &'static str {
    if v {
        "on"
    } else {
        "off"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_once_per_home_and_opt_out_wins() {
        assert!(should_run(false, false, false), "fresh home runs");
        assert!(!should_run(true, false, false), "done marker suppresses");
        assert!(!should_run(false, true, false), "opt-out suppresses");
        assert!(should_run(true, false, true), "manual re-run forces");
        assert!(!should_run(true, true, true), "opt-out beats force");
    }

    #[test]
    fn steps_walk_and_stop_at_ends() {
        let mut s = FirstBootState::default();
        assert!(!s.back());
        for _ in 0..6 {
            assert!(s.advance());
        }
        assert_eq!(s.step, FirstBootStep::Done);
        assert!(!s.advance());
        assert_eq!(
            FirstBootStep::from_name("privacy"),
            Some(FirstBootStep::Privacy)
        );
    }

    #[test]
    fn defaults_are_honest_and_deny_by_default() {
        let s = FirstBootState::default();
        assert!(!s.agent_access, "agent access must not default on");
        let toml = s.settings_toml();
        assert!(toml.contains("telemetry = false"));
        assert!(toml.contains("theme = \"light\""));
        assert!(toml.contains("accent = \"#e85d26\""));
        assert!(s.apply_plan().iter().any(|l| l.contains("once")));
    }

    #[test]
    fn locale_choices_cycle_fallback_and_flow_into_settings() {
        let mut s = FirstBootState::default();
        assert_eq!(s.language_choice().1, "en_US.UTF-8");
        s.cycle_locale("language");
        s.cycle_locale("keyboard");
        s.cycle_locale("timezone");
        s.cycle_locale("bogus"); // ignored, never panics
        assert_eq!(s.language_choice().1, "en_GB.UTF-8");
        assert_eq!(s.keyboard_choice().1, "gb");
        assert_eq!(s.timezone_choice().1, "America/Chicago");
        let toml = s.settings_toml();
        assert!(toml.contains("[locale]"));
        assert!(toml.contains("language = \"en_GB.UTF-8\""));
        assert!(toml.contains("keyboard = \"gb\""));
        assert!(toml.contains("timezone = \"America/Chicago\""));
        assert!(s
            .apply_plan()
            .iter()
            .any(|l| l.contains("system locale/keymap apply is not wired yet")));
        // Wrap-around and out-of-range fallback.
        s.language = crate::model::LANGUAGES.len() - 1;
        s.cycle_locale("language");
        assert_eq!(s.language, 0);
        s.keyboard = 999;
        assert_eq!(s.keyboard_choice().1, "us");
        assert_eq!(
            FirstBootStep::from_name("locale"),
            Some(FirstBootStep::Locale)
        );
        assert_eq!(
            FirstBootStep::from_name("Language & region"),
            Some(FirstBootStep::Locale)
        );
    }

    #[test]
    fn choices_flow_into_settings_and_plan() {
        let mut s = FirstBootState {
            theme: ThemeChoice::Glass,
            accent: 1,
            browser_default: false,
            updates: UpdateChannel::Manual,
            ..Default::default()
        };
        s.accent = 99; // out of range falls back, never panics
        assert_eq!(s.accent_hex(), "#e85d26");
        s.accent = 1;
        let toml = s.settings_toml();
        assert!(toml.contains("theme = \"glass\""));
        assert!(toml.contains("browser = false"));
        assert!(toml.contains("channel = \"manual\""));
        assert!(s
            .apply_plan()
            .iter()
            .any(|l| l.contains("remove Crabby Browser")));
    }

    fn temp_config(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-firstboot-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn apply_writes_settings_then_marker_and_is_idempotent() {
        let config = temp_config("fresh");
        let mut state = FirstBootState {
            theme: ThemeChoice::Dark,
            browser_default: false,
            updates: UpdateChannel::Manual,
            ..Default::default()
        };
        state.cycle_locale("language");
        let report = state.apply(&config).unwrap();
        assert!(!report.merged_existing);
        assert_eq!(report.settings_path, config.join("crabby/settings.toml"));
        assert_eq!(report.marker_path, config.join(DONE_MARKER));
        let text = std::fs::read_to_string(&report.settings_path).unwrap();
        assert!(text.contains("theme = \"dark\""), "{text}");
        assert!(text.contains("language = \"en_GB.UTF-8\""), "{text}");
        assert!(text.contains("browser = false"), "{text}");
        assert!(text.contains("channel = \"manual\""), "{text}");
        assert!(text.contains("telemetry = false"), "{text}");
        assert!(report.marker_path.exists(), "marker after settings");
        // Re-apply (manual re-run) merges into its own file and
        // produces identical bytes.
        let report2 = state.apply(&config).unwrap();
        assert!(report2.merged_existing);
        assert_eq!(
            std::fs::read_to_string(&report2.settings_path).unwrap(),
            text
        );
        let _ = std::fs::remove_dir_all(&config);
    }

    #[test]
    fn apply_merges_not_clobbers_existing_settings() {
        let config = temp_config("merge");
        let crabby = config.join("crabby");
        std::fs::create_dir_all(&crabby).unwrap();
        std::fs::write(
            crabby.join("settings.toml"),
            "# my settings\n[appearance]\ntheme = \"light\"\nwallpaper = \"peak.png\"\n\n[sound]\nvolume_pct = 40\n\n[privacy]\ntelemetry = true\nrecent_files = true\nrecent_files = true\n",
        )
        .unwrap();
        let state = FirstBootState {
            theme: ThemeChoice::Glass,
            recent_files: false,
            ..Default::default()
        };
        let report = state.apply(&config).unwrap();
        assert!(report.merged_existing);
        let text = std::fs::read_to_string(&report.settings_path).unwrap();
        // Managed keys replaced (telemetry forced off, dupe dropped).
        assert!(text.contains("theme = \"glass\""), "{text}");
        assert!(text.contains("telemetry = false"), "{text}");
        assert!(!text.contains("telemetry = true"), "{text}");
        assert_eq!(text.matches("recent_files").count(), 1, "{text}");
        assert!(text.contains("recent_files = false"), "{text}");
        // Unrelated content preserved verbatim.
        assert!(text.contains("# my settings"), "{text}");
        assert!(text.contains("wallpaper = \"peak.png\""), "{text}");
        assert!(text.contains("[sound]\nvolume_pct = 40"), "{text}");
        // Missing sections/keys appended.
        assert!(text.contains("[locale]"), "{text}");
        assert!(text.contains("[updates]"), "{text}");
        assert!(text.contains("accent = \"#e85d26\""), "{text}");
        assert!(report.marker_path.exists());
        let _ = std::fs::remove_dir_all(&config);
    }

    #[cfg(unix)]
    #[test]
    fn apply_refuses_symlinks_and_writes_no_marker_on_failure() {
        let config = temp_config("links");
        let victim = temp_config("victim");
        std::fs::write(victim.join("keep.txt"), "keep").unwrap();
        // Symlinked crabby/ dir: nothing written through it.
        std::os::unix::fs::symlink(&victim, config.join("crabby")).unwrap();
        assert!(FirstBootState::default().apply(&config).is_err());
        assert!(!victim.join("settings.toml").exists());
        assert!(!victim.join("first-boot-done").exists());
        std::fs::remove_file(config.join("crabby")).unwrap();
        // Symlinked settings.toml: refused, victim untouched,
        // and no done marker (failure must not mark done).
        std::fs::create_dir_all(config.join("crabby")).unwrap();
        std::os::unix::fs::symlink(victim.join("keep.txt"), config.join("crabby/settings.toml"))
            .unwrap();
        assert!(FirstBootState::default().apply(&config).is_err());
        assert_eq!(
            std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
            "keep"
        );
        assert!(!config.join(DONE_MARKER).exists(), "no marker on failure");
        // Non-UTF8 existing settings: refused, not clobbered.
        std::fs::remove_file(config.join("crabby/settings.toml")).unwrap();
        std::fs::write(config.join("crabby/settings.toml"), [0xff, 0xfe]).unwrap();
        assert!(FirstBootState::default().apply(&config).is_err());
        assert_eq!(
            std::fs::read(config.join("crabby/settings.toml")).unwrap(),
            vec![0xff, 0xfe]
        );
        assert!(!config.join(DONE_MARKER).exists());
        let _ = std::fs::remove_dir_all(&config);
        let _ = std::fs::remove_dir_all(&victim);
    }

    #[test]
    fn config_home_resolution_is_strict() {
        assert_eq!(
            config_home_from(Some(PathBuf::from("/xdg")), Some(PathBuf::from("/home/u"))),
            Ok(PathBuf::from("/xdg"))
        );
        assert_eq!(
            config_home_from(None, Some(PathBuf::from("/home/u"))),
            Ok(PathBuf::from("/home/u/.config"))
        );
        assert_eq!(
            config_home_from(Some(PathBuf::new()), Some(PathBuf::from("/home/u"))),
            Ok(PathBuf::from("/home/u/.config")),
            "empty XDG means unset"
        );
        assert_eq!(
            config_home_from(
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("/home/u"))
            ),
            Ok(PathBuf::from("/home/u/.config")),
            "relative XDG ignored per spec, like the hook"
        );
        assert!(config_home_from(Some(PathBuf::from("relative")), None).is_err());
        assert!(config_home_from(None, None).is_err());
        assert!(config_home_from(None, Some(PathBuf::from("relative"))).is_err());
        // Relative config home refuses at apply time too.
        assert!(FirstBootState::default()
            .apply(Path::new("relative/config"))
            .is_err());
    }

    #[test]
    fn proof78_config_home_and_merge_cannot_be_redirected_or_corrupted() {
        // Unclean absolute bases are not a config home: root,
        // dot-dot, doubled separators, format chars. Invalid XDG
        // falls back to a clean HOME; invalid HOME refuses.
        for bad in ["/", "/tmp/../etc", "//etc", "/home//u", "/home/u\u{202e}"] {
            assert_eq!(
                config_home_from(Some(PathBuf::from(bad)), Some(PathBuf::from("/home/u"))),
                Ok(PathBuf::from("/home/u/.config")),
                "XDG {bad:?}"
            );
            assert!(
                config_home_from(None, Some(PathBuf::from(bad))).is_err(),
                "HOME {bad:?}"
            );
        }
        // Array-of-tables and multiline strings are not the
        // managed [appearance] table: their theme lines survive.
        let existing = "[appearance]\ntheme = \"dark\"\n\n[[appearance]]\ntheme = \"array\"\n\n[notes]\nbody = \"\"\"\n[appearance]\ntheme = \"inside-string\"\n\"\"\"\n";
        let merged = merge_settings_toml(existing, &FirstBootState::default());
        assert!(merged.contains("theme = \"array\""), "{merged}");
        assert!(merged.contains("theme = \"inside-string\""), "{merged}");
        assert_eq!(
            merged.lines().filter(|l| *l == "[appearance]").count(),
            2,
            "{merged}"
        );
    }

    #[test]
    fn mimeapps_merge_sets_removes_and_preserves() {
        let both_on = FirstBootState::default();
        let text = merge_mimeapps(
            "# mine\n[Default Applications]\ntext/html=firefox.desktop;\nx-scheme-handler/http=crabby-browser.desktop;firefox.desktop;crabby-browser.desktop;\ninode/directory=crabbyfiles.desktop\n\n[Added Associations]\ntext/html=firefox.desktop;\n",
            &both_on,
        );
        // Wanted handler first, fallbacks kept once, other keys
        // and sections verbatim.
        assert!(
            text.contains("text/html=crabby-browser.desktop;firefox.desktop;"),
            "{text}"
        );
        assert_eq!(text.matches("x-scheme-handler/http=").count(), 1, "{text}");
        assert!(
            text.contains("x-scheme-handler/https=crabby-browser.desktop;"),
            "{text}"
        );
        assert!(
            text.contains("x-scheme-handler/mailto=crabby-mail.desktop;"),
            "{text}"
        );
        assert!(
            text.contains("inode/directory=crabbyfiles.desktop"),
            "{text}"
        );
        assert!(
            text.contains("[Added Associations]\ntext/html=firefox.desktop;"),
            "{text}"
        );
        // Idempotent.
        assert_eq!(merge_mimeapps(&text, &both_on), text);
        // Both off: Crabby handlers removed, others keep order,
        // a line with nothing left disappears, no invention.
        let both_off = FirstBootState {
            browser_default: false,
            mail_default: false,
            ..Default::default()
        };
        let text = merge_mimeapps(&text, &both_off);
        assert!(text.contains("text/html=firefox.desktop;"), "{text}");
        assert!(!text.contains("x-scheme-handler/https="), "{text}");
        assert!(!text.contains("x-scheme-handler/mailto="), "{text}");
        assert!(!text.contains("crabby-browser.desktop"), "{text}");
        assert!(!text.contains("crabby-mail.desktop"), "{text}");
        // Fresh file, both on / both off.
        let fresh = merge_mimeapps("", &both_on);
        assert!(fresh.starts_with("[Default Applications]\n"), "{fresh}");
        assert_eq!(merge_mimeapps("", &both_off), "");
    }

    #[test]
    fn apply_writes_mimeapps_before_marker_and_refuses_link() {
        let config = temp_config("mimeapps");
        // Both off + no file: no mimeapps.list is created.
        let off = FirstBootState {
            browser_default: false,
            mail_default: false,
            ..Default::default()
        };
        let report = off.apply(&config).unwrap();
        assert_eq!(report.mimeapps_path, None);
        assert!(!config.join(MIMEAPPS_FILE).exists());
        // Default (both on): created with the shipped handlers.
        let report = FirstBootState::default().apply(&config).unwrap();
        let mime = std::fs::read_to_string(report.mimeapps_path.unwrap()).unwrap();
        assert!(
            mime.contains("x-scheme-handler/https=crabby-browser.desktop;"),
            "{mime}"
        );
        assert!(
            mime.contains("x-scheme-handler/mailto=crabby-mail.desktop;"),
            "{mime}"
        );
        let _ = std::fs::remove_dir_all(&config);
        #[cfg(unix)]
        {
            // Symlinked mimeapps.list: refused before settings
            // or marker are written, victim untouched.
            let config = temp_config("mimeapps-link");
            let victim = temp_config("mimeapps-victim");
            std::fs::write(victim.join("keep.txt"), "keep").unwrap();
            std::os::unix::fs::symlink(victim.join("keep.txt"), config.join(MIMEAPPS_FILE))
                .unwrap();
            assert!(FirstBootState::default().apply(&config).is_err());
            assert_eq!(
                std::fs::read_to_string(victim.join("keep.txt")).unwrap(),
                "keep"
            );
            assert!(!config.join(SETTINGS_FILE).exists(), "nothing half-applied");
            assert!(!config.join(DONE_MARKER).exists(), "no marker on failure");
            let _ = std::fs::remove_dir_all(&config);
            let _ = std::fs::remove_dir_all(&victim);
        }
    }

    #[test]
    fn merge_settings_bom_and_commented_headers_do_not_duplicate_sections() {
        let existing = "\u{feff}[locale] # mine\n\"language\" = \"fr_FR.UTF-8\"\n\n[appearance] # look\ntheme = \"dark\"\n";
        let text = merge_settings_toml(existing, &FirstBootState::default());
        assert!(text.starts_with('\u{feff}'), "{text:?}");
        assert_eq!(text.matches("[locale]").count(), 1, "{text}");
        assert_eq!(text.matches("[appearance]").count(), 1, "{text}");
        assert_eq!(text.matches("language =").count(), 1, "{text}");
        assert!(text.contains("language = \"en_US.UTF-8\""), "{text}");
        assert!(text.contains("theme = \"light\""), "{text}");
    }

    #[test]
    fn cycle_locale_hostile_index_does_not_overflow() {
        // Quoted TOML table names are the same table: appending
        // a plain [appearance] beside ["appearance"] is invalid.
        let text = merge_settings_toml(
            "[\"appearance\"]\ntheme = \"dark\"\n",
            &FirstBootState::default(),
        );
        assert_eq!(text.matches("appearance").count(), 1, "{text}");
        assert!(text.contains("theme = \"light\""), "{text}");
        // MIME types are case-insensitive: a Text/HTML row is
        // the managed key, not a second logical default.
        let off = FirstBootState {
            browser_default: false,
            mail_default: false,
            ..Default::default()
        };
        let text = merge_mimeapps(
            "[Default Applications]\nText/HTML=crabby-browser.desktop;firefox.desktop;\n",
            &off,
        );
        assert!(!text.contains("crabby-browser.desktop"), "{text}");
        assert!(text.contains("text/html=firefox.desktop;"), "{text}");
        #[cfg(unix)]
        {
            // A pre-existing file at the predictable temp name is
            // not ours: apply must neither delete it nor fail.
            let config = temp_config("planted-tmp");
            std::fs::create_dir_all(config.join("crabby")).unwrap();
            let planted = config
                .join("crabby")
                .join(format!(".settings.toml.tmp-{}-0", std::process::id()));
            std::fs::write(&planted, "precious").unwrap();
            FirstBootState::default().apply(&config).unwrap();
            assert_eq!(std::fs::read_to_string(&planted).unwrap(), "precious");
            let _ = std::fs::remove_dir_all(&config);
        }
        let mut s = FirstBootState::default();
        s.language = usize::MAX;
        s.keyboard = usize::MAX;
        s.timezone = usize::MAX;
        s.cycle_locale("language");
        s.cycle_locale("keyboard");
        s.cycle_locale("timezone");
        assert_eq!((s.language, s.keyboard, s.timezone), (0, 0, 0));
    }
}
