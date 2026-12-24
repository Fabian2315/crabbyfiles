//! Settings complete-OS depth: File Explorer Options —
//! folder options model.
//!
//! The classic Folder Options dialog controls hidden and
//! system file visibility, extensions, click behaviour,
//! panes, search scope, Quick Access contents, the default
//! open location, and per-folder view memory. This module is
//! the pure model: the option set with safe defaults, a
//! bounded most-recently-used folder view memory, validation,
//! and bounded text serialization. It performs no I/O and
//! never lists a directory — the file manager backend
//! supplies real paths and honours these options; the model
//! never invents folders or file state.

pub const MAX_FOLDER_VIEWS: usize = 128;
pub const MAX_PATH_LEN: usize = 1024;
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultOpenLocation {
    QuickAccess,
    ThisPc,
}

impl DefaultOpenLocation {
    pub fn slug(self) -> &'static str {
        match self {
            DefaultOpenLocation::QuickAccess => "quick-access",
            DefaultOpenLocation::ThisPc => "this-pc",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            DefaultOpenLocation::QuickAccess => "Quick Access",
            DefaultOpenLocation::ThisPc => "This PC",
        }
    }
    pub fn from_slug(s: &str) -> Option<DefaultOpenLocation> {
        match s {
            "quick-access" => Some(DefaultOpenLocation::QuickAccess),
            "this-pc" => Some(DefaultOpenLocation::ThisPc),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderViewMode {
    Icons,
    List,
    Details,
    Tiles,
}

impl FolderViewMode {
    pub fn slug(self) -> &'static str {
        match self {
            FolderViewMode::Icons => "icons",
            FolderViewMode::List => "list",
            FolderViewMode::Details => "details",
            FolderViewMode::Tiles => "tiles",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            FolderViewMode::Icons => "Icons",
            FolderViewMode::List => "List",
            FolderViewMode::Details => "Details",
            FolderViewMode::Tiles => "Tiles",
        }
    }
    pub fn from_slug(s: &str) -> Option<FolderViewMode> {
        match s {
            "icons" => Some(FolderViewMode::Icons),
            "list" => Some(FolderViewMode::List),
            "details" => Some(FolderViewMode::Details),
            "tiles" => Some(FolderViewMode::Tiles),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Name,
    DateModified,
    Size,
    Type,
}

impl SortKey {
    pub fn slug(self) -> &'static str {
        match self {
            SortKey::Name => "name",
            SortKey::DateModified => "date-modified",
            SortKey::Size => "size",
            SortKey::Type => "type",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            SortKey::Name => "Name",
            SortKey::DateModified => "Date modified",
            SortKey::Size => "Size",
            SortKey::Type => "Type",
        }
    }
    pub fn from_slug(s: &str) -> Option<SortKey> {
        match s {
            "name" => Some(SortKey::Name),
            "date-modified" => Some(SortKey::DateModified),
            "size" => Some(SortKey::Size),
            "type" => Some(SortKey::Type),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExplorerError {
    InvalidPath(String),
    DuplicatePath(String),
    TextTooLong(usize),
}

impl std::fmt::Display for ExplorerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExplorerError::InvalidPath(p) => {
                write!(
                    f,
                    "invalid folder path: {p:?} (1..={MAX_PATH_LEN} bytes, no control characters)"
                )
            }
            ExplorerError::DuplicatePath(p) => {
                write!(f, "duplicate folder-view path: {p:?}")
            }
            ExplorerError::TextTooLong(n) => {
                write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})")
            }
        }
    }
}
impl std::error::Error for ExplorerError {}

fn valid_path(path: &str) -> bool {
    !path.is_empty() && path.len() <= MAX_PATH_LEN && path.chars().all(|c| !c.is_control())
}

/// The Folder Options toggles. Defaults match the classic
/// dialog's safe posture: hidden and protected system files
/// stay hidden, extensions are shown (so a file cannot
/// disguise its type), and search stays out of system files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorerOptions {
    pub show_hidden_files: bool,
    pub show_file_extensions: bool,
    pub hide_protected_system_files: bool,
    pub single_click_open: bool,
    pub show_nav_pane: bool,
    pub show_preview_pane: bool,
    pub show_details_pane: bool,
    pub launch_folder_windows_separate_process: bool,
    pub restore_previous_folders: bool,
    pub search_include_subfolders: bool,
    pub search_system_files: bool,
    pub recent_files_in_quick_access: bool,
    pub frequent_folders_in_quick_access: bool,
    pub default_open_location: DefaultOpenLocation,
}

impl Default for ExplorerOptions {
    fn default() -> Self {
        ExplorerOptions {
            show_hidden_files: false,
            show_file_extensions: true,
            hide_protected_system_files: true,
            single_click_open: false,
            show_nav_pane: true,
            show_preview_pane: false,
            show_details_pane: false,
            launch_folder_windows_separate_process: false,
            restore_previous_folders: false,
            search_include_subfolders: true,
            search_system_files: false,
            recent_files_in_quick_access: true,
            frequent_folders_in_quick_access: true,
            default_open_location: DefaultOpenLocation::QuickAccess,
        }
    }
}

impl ExplorerOptions {
    /// The classic dialog's "Restore Defaults" for the
    /// option toggles; folder view memory is kept.
    pub fn restore_defaults(&mut self) {
        *self = ExplorerOptions::default();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderViewEntry {
    pub path: String,
    pub view_mode: FolderViewMode,
    pub sort_key: SortKey,
    pub ascending: bool,
}

/// Per-folder view memory, oldest entry first. Remembering a
/// folder that is already known updates it and makes it the
/// newest; remembering past the cap evicts the oldest entry,
/// so the memory stays bounded without refusing new folders.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderViewMemory {
    pub entries: Vec<FolderViewEntry>,
}

impl FolderViewMemory {
    pub fn validate(&self) -> Result<(), ExplorerError> {
        for (i, entry) in self.entries.iter().enumerate() {
            if !valid_path(&entry.path) {
                return Err(ExplorerError::InvalidPath(entry.path.clone()));
            }
            // Duplicate paths are ambiguous: recall serves the
            // first while serialization emits both.
            if self.entries[..i].iter().any(|e| e.path == entry.path) {
                return Err(ExplorerError::DuplicatePath(entry.path.clone()));
            }
        }
        Ok(())
    }

    pub fn remember(
        &mut self,
        path: &str,
        view_mode: FolderViewMode,
        sort_key: SortKey,
        ascending: bool,
    ) -> Result<(), ExplorerError> {
        if !valid_path(path) {
            return Err(ExplorerError::InvalidPath(path.into()));
        }
        self.entries.retain(|e| e.path != path);
        while self.entries.len() >= MAX_FOLDER_VIEWS {
            self.entries.remove(0);
        }
        self.entries.push(FolderViewEntry {
            path: path.to_string(),
            view_mode,
            sort_key,
            ascending,
        });
        Ok(())
    }

    pub fn recall(&self, path: &str) -> Option<&FolderViewEntry> {
        self.entries.iter().find(|e| e.path == path)
    }

    /// Forget one folder's view; `true` if it was remembered.
    pub fn forget(&mut self, path: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.path != path);
        self.entries.len() != before
    }
}

/// Page preferences rendered as the File Explorer Options
/// rows: the option toggles plus folder view memory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExplorerSettings {
    pub options: ExplorerOptions,
    pub folder_views: FolderViewMemory,
}

impl ExplorerSettings {
    pub fn validate(&self) -> Result<(), ExplorerError> {
        self.folder_views.validate()
    }

    /// Bounded by the caps above: the largest valid settings
    /// serialize well under `MAX_TEXT_BYTES`.
    pub fn to_text(&self) -> String {
        let o = &self.options;
        let mut lines = vec![
            format!("explorer.show_hidden_files={}", o.show_hidden_files),
            format!("explorer.show_file_extensions={}", o.show_file_extensions),
            format!(
                "explorer.hide_protected_system_files={}",
                o.hide_protected_system_files
            ),
            format!("explorer.single_click_open={}", o.single_click_open),
            format!("explorer.show_nav_pane={}", o.show_nav_pane),
            format!("explorer.show_preview_pane={}", o.show_preview_pane),
            format!("explorer.show_details_pane={}", o.show_details_pane),
            format!(
                "explorer.launch_folder_windows_separate_process={}",
                o.launch_folder_windows_separate_process
            ),
            format!(
                "explorer.restore_previous_folders={}",
                o.restore_previous_folders
            ),
            format!(
                "explorer.search_include_subfolders={}",
                o.search_include_subfolders
            ),
            format!("explorer.search_system_files={}", o.search_system_files),
            format!(
                "explorer.recent_files_in_quick_access={}",
                o.recent_files_in_quick_access
            ),
            format!(
                "explorer.frequent_folders_in_quick_access={}",
                o.frequent_folders_in_quick_access
            ),
            format!(
                "explorer.default_open_location={}",
                o.default_open_location.slug()
            ),
        ];
        // Canonical export (proof24): valid paths only,
        // first twin wins, capped.
        let mut seen_paths: Vec<&str> = Vec::new();
        for entry in self.folder_views.entries.iter().filter(|e| {
            if seen_paths.len() >= MAX_FOLDER_VIEWS
                || !valid_path(&e.path)
                || seen_paths.contains(&e.path.as_str())
            {
                return false;
            }
            seen_paths.push(&e.path);
            true
        }) {
            lines.push(format!(
                "explorer.folder_view={}:{}:{}:{}",
                esc(&entry.path),
                entry.view_mode.slug(),
                entry.sort_key.slug(),
                entry.ascending
            ));
        }
        lines.join("\n")
    }

    pub fn from_text(text: &str) -> Result<(ExplorerSettings, usize), ExplorerError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(ExplorerError::TextTooLong(text.len()));
        }
        let mut settings = ExplorerSettings::default();
        let mut skipped = 0usize;
        // Duplicate scalars: the first occurrence claims the
        // key, even if its value then fails to parse, so a
        // later duplicate can never override it (proof14
        // fail-safe). HashSet: unknown keys are claimed too,
        // and a Vec scan was quadratic over ~65k short lines.
        let mut seen_scalars: std::collections::HashSet<&str> = std::collections::HashSet::new();
        // Duplicate folder_view paths: first valid wins and
        // later copies are counted, instead of remember()
        // silently overwriting the earlier persisted view.
        // Tracked across the whole parse so eviction past the
        // cap cannot resurrect a duplicate either (proof17).
        let mut seen_folder_views: Vec<String> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let ok = (|| {
                let (key, value) = line.split_once('=')?;
                if key != "explorer.folder_view" {
                    if !seen_scalars.insert(key) {
                        return None;
                    }
                }
                let o = &mut settings.options;
                match key {
                    "explorer.show_hidden_files" => o.show_hidden_files = parse_bool(value)?,
                    "explorer.show_file_extensions" => o.show_file_extensions = parse_bool(value)?,
                    "explorer.hide_protected_system_files" => {
                        o.hide_protected_system_files = parse_bool(value)?
                    }
                    "explorer.single_click_open" => o.single_click_open = parse_bool(value)?,
                    "explorer.show_nav_pane" => o.show_nav_pane = parse_bool(value)?,
                    "explorer.show_preview_pane" => o.show_preview_pane = parse_bool(value)?,
                    "explorer.show_details_pane" => o.show_details_pane = parse_bool(value)?,
                    "explorer.launch_folder_windows_separate_process" => {
                        o.launch_folder_windows_separate_process = parse_bool(value)?
                    }
                    "explorer.restore_previous_folders" => {
                        o.restore_previous_folders = parse_bool(value)?
                    }
                    "explorer.search_include_subfolders" => {
                        o.search_include_subfolders = parse_bool(value)?
                    }
                    "explorer.search_system_files" => o.search_system_files = parse_bool(value)?,
                    "explorer.recent_files_in_quick_access" => {
                        o.recent_files_in_quick_access = parse_bool(value)?
                    }
                    "explorer.frequent_folders_in_quick_access" => {
                        o.frequent_folders_in_quick_access = parse_bool(value)?
                    }
                    "explorer.default_open_location" => {
                        o.default_open_location = DefaultOpenLocation::from_slug(value)?
                    }
                    "explorer.folder_view" => {
                        // Malformed first row claims its path
                        // (proof24): a later valid twin must
                        // not surrender-claim it.
                        let path = unesc(value.split(':').next().unwrap_or(""));
                        if seen_folder_views.contains(&path) {
                            return None;
                        }
                        seen_folder_views.push(path.clone());
                        let parts: Vec<&str> = value.split(':').collect();
                        if parts.len() != 4 {
                            return None;
                        }
                        let view_mode = FolderViewMode::from_slug(parts[1])?;
                        let sort_key = SortKey::from_slug(parts[2])?;
                        let ascending = parse_bool(parts[3])?;
                        settings
                            .folder_views
                            .remember(&path, view_mode, sort_key, ascending)
                            .ok()?;
                    }
                    _ => return None,
                }
                Some(())
            })();
            if ok.is_none() {
                skipped += 1;
            }
        }
        Ok((settings, skipped))
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n")
        .replace("%3D", "=")
        .replace("%3A", ":")
        .replace("%25", "%")
}

// ---------------------------------------------------------------------
// Host executor round 2: Explorer Options -> host
// ---------------------------------------------------------------------
// The model was pure; this applies it to the host file manager.
// Windows: HKCU Explorer Advanced values Explorer reads. Linux:
// GNOME Nautilus + GTK file-chooser preferences (read back).
// macOS: Finder defaults. Panes, Quick Access contents, search
// scope and per-folder view memory are CrabbyFiles behaviour with
// no host equivalent and are refused by name.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_explorer_options_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    o: &ExplorerOptions,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            a.gsettings_bool(
                runner,
                "show hidden files (Nautilus)",
                "org.gnome.nautilus.preferences",
                "show-hidden-files",
                o.show_hidden_files,
            );
            a.gsettings_bool(
                runner,
                "show hidden files (file chooser)",
                "org.gtk.Settings.FileChooser",
                "show-hidden",
                o.show_hidden_files,
            );
            a.gsettings(
                runner,
                "click policy",
                "org.gnome.nautilus.preferences",
                "click-policy",
                if o.single_click_open {
                    "single"
                } else {
                    "double"
                },
            );
            a.gsettings_bool(
                runner,
                "restore previous folders",
                "org.gnome.nautilus.preferences",
                "restore-session",
                o.restore_previous_folders,
            );
            a.leg_refused(
                "show file extensions",
                "Nautilus/GTK always show extensions; no host toggle exists",
            );
            a.leg_refused("protected system files",
                "Linux has no protected-system-file visibility class; hidden-file policy above is the equivalent");
        }
        OsKind::Windows => {
            let advanced = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
            a.reg_dword(
                runner,
                "show hidden files",
                advanced,
                "Hidden",
                if o.show_hidden_files { 1 } else { 2 },
            );
            a.reg_dword(
                runner,
                "hide file extensions",
                advanced,
                "HideFileExt",
                u32::from(!o.show_file_extensions),
            );
            a.reg_dword(
                runner,
                "show protected system files",
                advanced,
                "ShowSuperHidden",
                u32::from(!o.hide_protected_system_files),
            );
            a.reg_dword(
                runner,
                "launch folder windows in separate process",
                advanced,
                "SeparateProcess",
                u32::from(o.launch_folder_windows_separate_process),
            );
            a.reg_dword(
                runner,
                "restore previous folders",
                advanced,
                "PersistBrowsers",
                u32::from(o.restore_previous_folders),
            );
            a.reg_dword(
                runner,
                "recent files in Quick Access",
                advanced,
                "Start_TrackDocs",
                u32::from(o.recent_files_in_quick_access),
            );
            a.reg_dword(
                runner,
                "frequent folders in Quick Access",
                advanced,
                "Start_TrackProgs",
                u32::from(o.frequent_folders_in_quick_access),
            );
            a.reg_dword(
                runner,
                "default open location",
                advanced,
                "LaunchTo",
                match o.default_open_location {
                    DefaultOpenLocation::QuickAccess => 2,
                    DefaultOpenLocation::ThisPc => 1,
                },
            );
            a.leg_refused(
                "single-click open",
                "stored in the binary ShellState value; not rewriting an undocumented binary blob",
            );
        }
        OsKind::MacOs => {
            a.defaults_bool(
                runner,
                "show hidden files",
                "com.apple.finder",
                "AppleShowAllFiles",
                o.show_hidden_files,
            );
            a.defaults_bool(
                runner,
                "show all file extensions",
                "NSGlobalDomain",
                "AppleShowAllExtensions",
                o.show_file_extensions,
            );
            a.defaults_bool(
                runner,
                "recent files in Finder sidebar",
                "com.apple.finder",
                "ShowRecentTags",
                o.recent_files_in_quick_access,
            );
            a.leg_refused(
                "single-click open and protected system files",
                "Finder has no single-click-open or protected-file visibility setting",
            );
            a.leg_refused(
                "default open location",
                "Finder new-window target is a path value this layer does not guess",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "explorer options",
                "no host file-manager backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        a.leg_refused(
            "navigation/preview/details panes",
            "CrabbyFiles pane layout with no host equivalent",
        );
        a.leg_refused(
            "search scope (subfolders/system files)",
            "CrabbyFiles search policy; host search indexing is a Search-settings leg",
        );
        a.leg_refused(
            "per-folder view memory",
            "CrabbyFiles-owned state; host folder-view stores are binary/proprietary",
        );
    }
    a.finish("Explorer Options")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn explorer_options_all_oses() {
        let o = ExplorerOptions::default();
        let probe = apply_explorer_options_host_with(&MockRunner::new(), OsKind::Linux, &o);
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_explorer_options_host_with(&mock, OsKind::Linux, &o);
        assert_eq!(out.applied_legs, 4, "{}", out.message);
        let out = apply_explorer_options_host_with(&MockRunner::new(), OsKind::Windows, &o);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"HideFileExt".to_string())));
        let out = apply_explorer_options_host_with(&MockRunner::new(), OsKind::MacOs, &o);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        let out = apply_explorer_options_host_with(&MockRunner::new(), OsKind::Other, &o);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_classic_safe_posture() {
        let o = ExplorerOptions::default();
        assert!(!o.show_hidden_files);
        assert!(o.show_file_extensions);
        assert!(o.hide_protected_system_files);
        assert!(!o.single_click_open);
        assert!(o.show_nav_pane);
        assert!(!o.show_preview_pane);
        assert!(!o.show_details_pane);
        assert!(!o.launch_folder_windows_separate_process);
        assert!(!o.restore_previous_folders);
        assert!(o.search_include_subfolders);
        assert!(!o.search_system_files);
        assert!(o.recent_files_in_quick_access);
        assert!(o.frequent_folders_in_quick_access);
        assert_eq!(o.default_open_location, DefaultOpenLocation::QuickAccess);
        assert_eq!(
            DefaultOpenLocation::from_slug("this-pc"),
            Some(DefaultOpenLocation::ThisPc)
        );
        assert_eq!(
            FolderViewMode::from_slug("details"),
            Some(FolderViewMode::Details)
        );
        assert_eq!(SortKey::from_slug("bogus"), None);
        let mut changed = o.clone();
        changed.show_hidden_files = true;
        changed.restore_defaults();
        assert_eq!(changed, o);
    }

    #[test]
    fn path_validation_refusals() {
        let mut memory = FolderViewMemory::default();
        assert!(matches!(
            memory.remember("", FolderViewMode::Icons, SortKey::Name, true),
            Err(ExplorerError::InvalidPath(_))
        ));
        assert!(matches!(
            memory.remember(
                &"x".repeat(MAX_PATH_LEN + 1),
                FolderViewMode::Icons,
                SortKey::Name,
                true
            ),
            Err(ExplorerError::InvalidPath(_))
        ));
        assert!(matches!(
            memory.remember("/tmp/a\nb", FolderViewMode::Icons, SortKey::Name, true),
            Err(ExplorerError::InvalidPath(_))
        ));
        assert!(memory.entries.is_empty());
        assert_eq!(memory.recall("/nowhere"), None);
        assert!(!memory.forget("/nowhere"));
    }

    #[test]
    fn remember_recall_updates_and_evicts_oldest() {
        let mut memory = FolderViewMemory::default();
        for i in 0..MAX_FOLDER_VIEWS {
            memory
                .remember(
                    &format!("/folder{i}"),
                    FolderViewMode::Icons,
                    SortKey::Name,
                    true,
                )
                .unwrap();
        }
        // Re-remembering the oldest folder updates it and
        // makes it newest, so the next eviction takes the
        // folder after it.
        memory
            .remember("/folder0", FolderViewMode::Details, SortKey::Size, false)
            .unwrap();
        assert_eq!(memory.entries.len(), MAX_FOLDER_VIEWS);
        let recalled = memory.recall("/folder0").unwrap();
        assert_eq!(recalled.view_mode, FolderViewMode::Details);
        assert_eq!(recalled.sort_key, SortKey::Size);
        assert!(!recalled.ascending);
        memory
            .remember("/new", FolderViewMode::Tiles, SortKey::Type, true)
            .unwrap();
        assert_eq!(memory.entries.len(), MAX_FOLDER_VIEWS);
        assert!(memory.recall("/folder0").is_some());
        assert!(memory.recall("/folder1").is_none());
        assert!(memory.recall("/new").is_some());
        assert!(memory.forget("/new"));
        assert!(memory.recall("/new").is_none());
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut settings = ExplorerSettings::default();
        settings.options.show_hidden_files = true;
        settings.options.default_open_location = DefaultOpenLocation::ThisPc;
        settings
            .folder_views
            .remember(
                "C:\\Users\\sam\\a=b",
                FolderViewMode::List,
                SortKey::DateModified,
                false,
            )
            .unwrap();
        let (parsed, skipped) = ExplorerSettings::from_text(&settings.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(parsed, settings);
        let (parsed, skipped) = ExplorerSettings::from_text(
            "explorer.show_hidden_files=true\nexplorer.bogus=true\ngarbage",
        )
        .unwrap();
        assert!(parsed.options.show_hidden_files);
        assert_eq!(skipped, 2);
        assert!(ExplorerSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl ExplorerSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys so stored overrides keep applying.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_choice, row_info, row_toggle};
        let o = &self.options;
        vec![
            row_toggle(
                "explorer.show_hidden_files",
                "Show hidden files",
                "Show files and folders marked hidden; stored preference",
                o.show_hidden_files,
            ),
            row_toggle(
                "explorer.show_file_extensions",
                "Show file extensions",
                "Always show extensions for known file types; stored preference",
                o.show_file_extensions,
            ),
            row_toggle(
                "explorer.hide_protected_system_files",
                "Hide protected system files",
                "Keep protected operating-system files hidden (recommended)",
                o.hide_protected_system_files,
            ),
            row_toggle(
                "explorer.single_click_open",
                "Single-click to open",
                "Open items with a single click instead of double; stored preference",
                o.single_click_open,
            ),
            row_toggle(
                "explorer.show_nav_pane",
                "Navigation pane",
                "Show the folder tree pane; stored preference",
                o.show_nav_pane,
            ),
            row_toggle(
                "explorer.show_preview_pane",
                "Preview pane",
                "Show a preview of the selected file; stored preference",
                o.show_preview_pane,
            ),
            row_toggle(
                "explorer.show_details_pane",
                "Details pane",
                "Show file details beside the list; stored preference",
                o.show_details_pane,
            ),
            row_toggle(
                "explorer.launch_folder_windows_separate_process",
                "Separate process per folder window",
                "Isolate folder windows so one crash cannot take the others; stored preference",
                o.launch_folder_windows_separate_process,
            ),
            row_toggle(
                "explorer.restore_previous_folders",
                "Restore previous folders",
                "Reopen folders that were open at sign-out; stored preference",
                o.restore_previous_folders,
            ),
            row_toggle(
                "explorer.recent_files_in_quick_access",
                "Recent files in Quick Access",
                "Show recently used files in Quick Access; stored preference",
                o.recent_files_in_quick_access,
            ),
            row_toggle(
                "explorer.frequent_folders_in_quick_access",
                "Frequent folders in Quick Access",
                "Show frequently used folders in Quick Access; stored preference",
                o.frequent_folders_in_quick_access,
            ),
            row_toggle(
                "explorer.search_include_subfolders",
                "Search subfolders",
                "Include subfolders when searching from a folder; stored preference",
                o.search_include_subfolders,
            ),
            row_toggle(
                "explorer.search_system_files",
                "Search system files",
                "Include system files and folders in search; stored preference",
                o.search_system_files,
            ),
            row_choice(
                "explorer.default_open_location",
                "File Explorer opens to",
                "Start page for new Explorer windows; stored preference",
                &[("quick-access", "Quick Access"), ("this-pc", "This PC")],
                o.default_open_location.slug(),
            ),
            row_info(
                "explorer.folder_view_count",
                "Remembered folder views",
                "Per-folder view settings kept within a bounded memory",
                format!("{} folders", self.folder_views.entries.len()),
            ),
        ]
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_keys() {
        let rows = ExplorerSettings::default().rows();
        for id in [
            "explorer.show_hidden_files",
            "explorer.show_file_extensions",
            "explorer.default_open_location",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing {id}");
        }
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_duplicate_scalars_cannot_expose_protected_files() {
        let (s, skipped) = ExplorerSettings::from_text("explorer.show_hidden_files=false\nexplorer.hide_protected_system_files=true\nexplorer.search_system_files=false\nexplorer.show_hidden_files=true\nexplorer.hide_protected_system_files=false\nexplorer.search_system_files=true\n").unwrap();
        let o = &s.options;
        assert!(
            !o.show_hidden_files && o.hide_protected_system_files && !o.search_system_files,
            "{o:?}"
        );
        assert!(skipped >= 3, "duplicates not counted: {skipped}");
    }

    #[test]
    fn proof15_invalid_first_scalar_still_claims_key() {
        // Fail-safe pin: a malformed first value claims the
        // key, so the later well-formed duplicate that would
        // expose protected files is still refused and the
        // protective default stands.
        let (s, skipped) = ExplorerSettings::from_text(
            "explorer.hide_protected_system_files=junk\nexplorer.hide_protected_system_files=false\n",
        )
        .unwrap();
        assert!(s.options.hide_protected_system_files, "{:?}", s.options);
        assert!(skipped >= 2, "both lines not counted: {skipped}");
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_duplicate_folder_view_first_wins_and_validate_refuses_dupes() {
        // Duplicate persisted folder_view lines for one path:
        // first wins and the later copy is counted, instead of
        // remember() silently overwriting the earlier view.
        let (s, skipped) = ExplorerSettings::from_text(
            "explorer.folder_view=/docs:details:name:true\n\
             explorer.folder_view=/docs:icons:size:false\n",
        )
        .unwrap();
        let entry = s.folder_views.recall("/docs").expect("folder view kept");
        assert_eq!(
            entry.view_mode,
            FolderViewMode::Details,
            "duplicate last-won"
        );
        assert!(entry.ascending, "duplicate last-won");
        assert!(skipped >= 1, "duplicate folder_view not counted: {skipped}");
        // Forged pub-field memory with duplicate paths is not
        // a valid memory (recall would serve the first while
        // serialization emits both).
        let forged = FolderViewMemory {
            entries: vec![
                FolderViewEntry {
                    path: "/docs".into(),
                    view_mode: FolderViewMode::Details,
                    sort_key: SortKey::Name,
                    ascending: true,
                },
                FolderViewEntry {
                    path: "/docs".into(),
                    view_mode: FolderViewMode::Icons,
                    sort_key: SortKey::Size,
                    ascending: false,
                },
            ],
        };
        assert!(forged.validate().is_err(), "duplicate entries validated");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_malformed_folder_view_claims_path_and_to_text_canonical() {
        let text = "explorer.folder_view=/home/u:garbage:name:true\n\
                    explorer.folder_view=/home/u:icons:name:true\n";
        let (s, skipped) = ExplorerSettings::from_text(text).unwrap();
        assert!(
            s.folder_views.recall("/home/u").is_none(),
            "malformed twin surrendered path"
        );
        assert_eq!(skipped, 2);
        let mut s = ExplorerSettings::default();
        for _ in 0..2 {
            s.folder_views.entries.push(FolderViewEntry {
                path: "/docs".into(),
                view_mode: FolderViewMode::Icons,
                sort_key: SortKey::Name,
                ascending: true,
            });
        }
        s.folder_views.entries.push(FolderViewEntry {
            path: "/bad\u{7}path".into(),
            view_mode: FolderViewMode::Icons,
            sort_key: SortKey::Name,
            ascending: true,
        });
        let (back, skipped) = ExplorerSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(back.folder_views.entries.len(), 1);
        assert_eq!(skipped, 0, "to_text emitted duplicate/control folder views");
    }
}
