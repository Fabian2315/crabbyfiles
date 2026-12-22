//! Providers: apps, files, settings, actions, calculator,
//! clipboard. Each declares its honest [`SourceStatus`]:
//!
//! - Files can be a **live scan** of a bounded home subset
//!   (real names/sizes/mtimes) or a labelled demo fixture.
//! - Suite apps/settings/actions are **catalogs**: the entries
//!   are real Crabby suite destinations; executing returns a
//!   validated host plan the overlay spawns/opens (sibling or
//!   PATH binary, crabby-shell settings page, system argv
//!   chains), reporting honestly when nothing is installed. OS
//!   installed apps are enumerated read-only beside the
//!   catalog (`crate::installed_apps`) and launched by the host.
//! - Calculator is fully real (own evaluator, copy works).
//! - Clipboard reads the real Crabby Clipboard store when
//!   one is supplied (`--clipboard-store`); without it, it is
//!   honestly not wired. Demo/injected entries are labelled
//!   as such. Sensitive-looking entries are excluded at the
//!   provider boundary and never become search items.

use std::path::{Path, PathBuf};

use crate::calc;
use crate::model::{
    human_size, relative_time, Category, ItemAction, Preview, Provider, SearchItem, SourceStatus,
};
use crate::unit_convert;

fn item(
    id: String,
    title: &str,
    subtitle: String,
    category: Category,
    keywords: &[&str],
    provider: &str,
    status: SourceStatus,
    action: ItemAction,
    preview: Preview,
) -> SearchItem {
    SearchItem {
        id,
        title: title.to_string(),
        subtitle,
        category,
        keywords: keywords.iter().map(|s| s.to_string()).collect(),
        provider: provider.to_string(),
        status,
        action,
        preview,
        sensitive: false,
        rank_hint: None,
    }
}

fn preview(heading: &str, body: &[&str], meta: &[(&str, String)]) -> Preview {
    Preview {
        heading: heading.to_string(),
        body: body.iter().map(|s| s.to_string()).collect(),
        meta: meta
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    }
}

// ---------- apps (catalog) ----------

pub struct AppsProvider;

const APPS: &[(&str, &str, &str, &[&str])] = &[
    (
        "files",
        "CrabbyFiles",
        "File explorer",
        &["explorer", "folders", "finder"],
    ),
    (
        "terminal",
        "Crabby Terminal",
        "Shell and command line",
        &["shell", "console", "cli", "prompt"],
    ),
    (
        "text-editor",
        "Crabby Text Editor",
        "Plain-text editing",
        &["notepad", "edit", "write"],
    ),
    (
        "calculator",
        "Crabby Calculator",
        "Standard, scientific, converter",
        &["math", "calc", "convert"],
    ),
    (
        "clipboard",
        "Crabby Clipboard",
        "Clipboard history with masking",
        &["copy", "paste", "history"],
    ),
    ("notes", "Crabby Notes", "Quick notes", &["memo", "jot"]),
    (
        "calendar",
        "Crabby Calendar",
        "Events and reminders",
        &["schedule", "agenda"],
    ),
    (
        "clock",
        "Crabby Clock",
        "World clock, timers, alarms",
        &["timer", "alarm", "stopwatch"],
    ),
    (
        "paint",
        "Crabby Paint",
        "Draw and annotate",
        &["draw", "image", "sketch"],
    ),
    (
        "image-viewer",
        "Crabby Image Viewer",
        "Photos and pictures",
        &["photo", "picture", "gallery"],
    ),
    (
        "media",
        "Crabby Media",
        "Music and video player",
        &["music", "video", "player"],
    ),
    (
        "browser",
        "Crabby Browser",
        "Web browser",
        &["web", "internet"],
    ),
    ("mail", "Crabby Mail", "Email", &["email", "inbox"]),
    ("pdf", "Crabby PDF", "PDF reader", &["document", "reader"]),
    (
        "archive",
        "Crabby Archive",
        "Zip and archive manager",
        &["zip", "compress", "extract"],
    ),
    (
        "backup",
        "Crabby Backup",
        "Backups and restore points",
        &["restore", "snapshot"],
    ),
    (
        "task-manager",
        "Crabby Task Manager",
        "Processes and performance",
        &["processes", "cpu", "memory"],
    ),
    (
        "store",
        "Crabby Store",
        "Apps and updates",
        &["install", "download", "updates"],
    ),
    (
        "security",
        "Crabby Security",
        "Protection centre",
        &["antivirus", "firewall", "privacy"],
    ),
    (
        "shell",
        "Crabby Shell",
        "Launcher, taskbar and desktop",
        &["desktop", "launcher", "taskbar"],
    ),
];

impl Provider for AppsProvider {
    fn id(&self) -> &'static str {
        "apps"
    }
    fn label(&self) -> &'static str {
        "Apps"
    }
    fn category(&self) -> Category {
        Category::App
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Catalog
    }
    fn note(&self) -> String {
        "Crabby suite catalog; Enter launches the sibling/PATH crabby-<app> binary (OS installed apps are enumerated separately)".into()
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        APPS.iter()
            .map(|(id, name, desc, kw)| {
                item(
                    format!("apps:{id}"),
                    name,
                    desc.to_string(),
                    Category::App,
                    kw,
                    "Apps",
                    SourceStatus::Catalog,
                    ItemAction::LaunchApp(id.to_string()),
                    preview(
                        name,
                        &[desc, "Enter launches this app (sibling binary next to crabby-search, else PATH); if it is not installed the overlay says so."],
                        &[("Category", "App".into()), ("Source", "Catalog only".into()), ("Binary", format!("crabby-{id}"))],
                    ),
                )
            })
            .collect()
    }
}

// ---------- settings (catalog) ----------

pub struct SettingsProvider;

const SETTINGS: &[(&str, &str, &str, &[&str])] = &[
    (
        "appearance",
        "Appearance",
        "Theme: Light, Dark or Glass",
        &["theme", "dark mode", "glass", "colour", "color"],
    ),
    (
        "wallpaper",
        "Wallpaper",
        "Desktop background",
        &["background", "desktop picture"],
    ),
    (
        "display",
        "Display",
        "Resolution, scaling, night light",
        &["monitor", "screen", "brightness"],
    ),
    (
        "network",
        "Network and Wi-Fi",
        "Connections and VPN",
        &["wifi", "internet", "ethernet", "vpn"],
    ),
    (
        "bluetooth",
        "Bluetooth and Devices",
        "Paired devices",
        &["pair", "headphones", "keyboard", "mouse"],
    ),
    (
        "sound",
        "Sound",
        "Output, input and volume",
        &["audio", "speakers", "microphone", "volume"],
    ),
    (
        "notifications",
        "Notifications",
        "Alerts and do not disturb",
        &["alerts", "dnd", "focus"],
    ),
    (
        "privacy",
        "Privacy and Security",
        "Permissions, camera, microphone",
        &["permissions", "camera", "location"],
    ),
    (
        "accounts",
        "Accounts",
        "Users and sign-in",
        &["user", "login", "password"],
    ),
    (
        "accessibility",
        "Accessibility",
        "Text size, contrast, keyboard",
        &["a11y", "magnifier", "contrast"],
    ),
    (
        "keyboard",
        "Keyboard and Shortcuts",
        "Layouts and hotkeys",
        &["hotkey", "shortcut", "layout"],
    ),
    (
        "search",
        "Search Indexing",
        "What Crabby Search indexes",
        &["index", "spotlight", "overlay"],
    ),
    (
        "about",
        "About This Device",
        "Version and hardware",
        &["version", "system info"],
    ),
    (
        "power",
        "Power and Battery",
        "Sleep, battery saver, power plans",
        &["battery", "sleep", "energy", "power plan"],
    ),
    (
        "storage",
        "Storage",
        "Disks, cleanup, storage spaces",
        &["disk", "space", "cleanup", "drive"],
    ),
    (
        "printers",
        "Printers and Scanners",
        "Print queues and scanners",
        &["print", "scanner"],
    ),
    (
        "default-apps",
        "Default Apps",
        "Browser, mail and file-type defaults",
        &["default browser", "file association", "open with"],
    ),
    (
        "startup",
        "Startup Apps",
        "Apps that launch at sign-in",
        &["autostart", "login items", "boot"],
    ),
    (
        "gaming",
        "Gaming",
        "Game mode, captures, controller",
        &["game mode", "controller", "xbox"],
    ),
    (
        "time-language",
        "Time and Language",
        "Clock, region, keyboard language",
        &["timezone", "clock", "region", "locale", "date"],
    ),
    (
        "update",
        "System Update",
        "Updates and restart scheduling",
        &["upgrade", "patch", "restart"],
    ),
];

impl Provider for SettingsProvider {
    fn id(&self) -> &'static str {
        "settings"
    }
    fn label(&self) -> &'static str {
        "Settings"
    }
    fn category(&self) -> Category {
        Category::Setting
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Catalog
    }
    fn note(&self) -> String {
        "Settings catalog with crabby-settings:// deep links; Enter spawns crabby-shell on that page".into()
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        SETTINGS.iter()
            .map(|(id, name, desc, kw)| {
                item(
                    format!("settings:{id}"),
                    name,
                    format!("Settings · {desc}"),
                    Category::Setting,
                    kw,
                    "Settings",
                    SourceStatus::Catalog,
                    ItemAction::OpenSetting(id.to_string()),
                    preview(
                        name,
                        &[desc, "Deep link: crabby-settings://PAGE (the shell resolves it to this settings page; see crabby-shell settings_deeplink). Enter spawns crabby-shell --open-settings=crabby-settings://PAGE."],
                        &[("Category", "Setting".into()), ("Source", "Catalog only".into()), ("Deep link", format!("crabby-settings://{id}"))],
                    ),
                )
            })
            .collect()
    }
}

// ---------- actions ----------

pub struct ActionsProvider;

const ACTIONS: &[(&str, &str, &str, &[&str], bool)] = &[
    // (id, title, subtitle, keywords, wired-inside-overlay)
    (
        "theme-light",
        "Switch to Light theme",
        "Action · applies immediately",
        &["appearance", "bright"],
        true,
    ),
    (
        "theme-dark",
        "Switch to Dark theme",
        "Action · applies immediately",
        &["appearance", "night"],
        true,
    ),
    (
        "theme-glass",
        "Switch to Glass theme",
        "Action · applies immediately",
        &["appearance", "translucent"],
        true,
    ),
    (
        "clear-recents",
        "Clear search recents",
        "Action · undoable",
        &["history", "frequents", "reset"],
        true,
    ),
    (
        "lock-screen",
        "Lock screen",
        "Action · host backend",
        &["lock", "sign out"],
        true,
    ),
    (
        "sleep",
        "Sleep",
        "Action · host backend",
        &["suspend", "power"],
        true,
    ),
    (
        "restart",
        "Restart",
        "Action · host backend",
        &["reboot", "power"],
        true,
    ),
    (
        "shut-down",
        "Shut down",
        "Action · host backend",
        &["power off"],
        true,
    ),
    (
        "empty-trash",
        "Empty trash",
        "Action · host backend",
        &["recycle bin", "delete"],
        true,
    ),
    (
        "screenshot",
        "Take a screenshot",
        "Action · host backend",
        &["capture", "snip"],
        true,
    ),
    (
        "new-folder",
        "New folder in CrabbyFiles",
        "Action · host backend",
        &["create", "directory"],
        true,
    ),
    (
        "open-terminal-here",
        "Open terminal in home folder",
        "Action · host backend",
        &["shell", "console"],
        true,
    ),
];

impl Provider for ActionsProvider {
    fn id(&self) -> &'static str {
        "actions"
    }
    fn label(&self) -> &'static str {
        "Actions"
    }
    fn category(&self) -> Category {
        Category::Action
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Catalog
    }
    fn note(&self) -> String {
        "Theme/clear-recents run in the overlay; system actions run via the host backend (loginctl/systemctl, confirmed when destructive)".into()
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        ACTIONS.iter()
            .map(|(id, name, desc, kw, wired)| {
                let body = if *wired {
                    "This action runs inside the overlay right away."
                } else {
                    "Enter runs this via the host backend (allowlisted argv chain); a missing tool is reported, never faked."
                };
                item(
                    format!("actions:{id}"),
                    name,
                    desc.to_string(),
                    Category::Action,
                    kw,
                    "Actions",
                    if *wired { SourceStatus::Live } else { SourceStatus::Catalog },
                    ItemAction::RunAction(id.to_string()),
                    preview(
                        name,
                        &[body],
                        &[
                            ("Category", "Action".into()),
                            ("Source", if *wired { "Works now".into() } else { "Catalog only".into() }),
                        ],
                    ),
                )
            })
            .collect()
    }
}

// ---------- calculator (real) ----------

pub struct CalculatorProvider;

impl Provider for CalculatorProvider {
    fn id(&self) -> &'static str {
        "calculator"
    }
    fn label(&self) -> &'static str {
        "Calculator"
    }
    fn category(&self) -> Category {
        Category::Calculator
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Live
    }
    fn note(&self) -> String {
        "Real evaluator; Enter copies the result".into()
    }
    fn items(&self, query: &str) -> Vec<SearchItem> {
        if !calc::looks_like_math(query) {
            return Vec::new();
        }
        calculator_item(query).into_iter().collect()
    }
}

pub fn calculator_item(query: &str) -> Option<SearchItem> {
    let value = calc::evaluate(query)?;
    let result = calc::format_result(value);
    let expr = query.trim().trim_start_matches('=').trim().to_string();
    Some(item(
        format!("calculator:{expr}"),
        &format!("{expr} = {result}"),
        "Calculator · Enter copies the result".into(),
        Category::Calculator,
        &["math", "equals"],
        "Calculator",
        SourceStatus::Live,
        ItemAction::CopyText(result.clone()),
        preview(
            &result,
            &[&format!("{expr} = {result}"), "Enter copies the result to the clipboard. Open Crabby Calculator for units, history and scientific mode."],
            &[("Category", "Calculator".into()), ("Source", "Live".into())],
        ),
    ))
}

/// Rebuild a calculator item from its id (agent execute path).
pub fn calculator_item_from_id(id: &str) -> Option<SearchItem> {
    id.strip_prefix("calculator:").and_then(calculator_item)
}

// ---------- unit conversion (real) ----------

/// Quick-answer provider for `5 km in miles` style queries
/// (see [`crate::unit_convert`]). Same Calculator category and
/// copy-on-Enter contract as arithmetic; currency and
/// cross-dimension queries never produce an item, so ordinary
/// search is never hijacked by a fabricated rate.
pub struct UnitConversionProvider;

impl Provider for UnitConversionProvider {
    fn id(&self) -> &'static str {
        "unit-convert"
    }
    fn label(&self) -> &'static str {
        "Unit Conversion"
    }
    fn category(&self) -> Category {
        Category::Calculator
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Live
    }
    fn note(&self) -> String {
        "Real converter (no currency: rates need a live source); Enter copies the answer".into()
    }
    fn items(&self, query: &str) -> Vec<SearchItem> {
        conversion_item(query).into_iter().collect()
    }
}

pub fn conversion_item(query: &str) -> Option<SearchItem> {
    let conv = unit_convert::parse_conversion(query)?;
    let answer = conv.answer_line();
    let copy = conv.copy_text();
    let mut body = vec![conv.answer_long(), conv.factor_line()];
    if let Some(inv) = conv.inverse() {
        body.push(format!("Inverse: {}", inv.answer_line()));
    }
    let related = conv.related(4);
    if !related.is_empty() {
        body.push(format!(
            "Also: {}",
            related
                .iter()
                .map(|r| r.copy_text())
                .collect::<Vec<_>>()
                .join(" · ")
        ));
    }
    body.push(
        "Enter copies the answer with its unit. Open Crabby Calculator for the full converter."
            .into(),
    );
    let body_refs: Vec<&str> = body.iter().map(|b| b.as_str()).collect();
    let mut it = item(
        format!("convert:{}", query.trim()),
        &answer,
        "Unit conversion · Enter copies the answer".into(),
        Category::Calculator,
        &["convert", "units", conv.from.name, conv.to.name],
        "Unit Conversion",
        SourceStatus::Live,
        ItemAction::CopyText(copy.clone()),
        preview(
            &copy,
            &body_refs,
            &[
                ("Category", "Calculator".into()),
                ("Source", "Live".into()),
                ("Dimension", conv.from.dimension.label().into()),
            ],
        ),
    );
    // A fully-parsed conversion is an exact quick answer: rank
    // it with arithmetic, above fuzzy file/app matches. The
    // engine clamps hints, so this cannot overflow scoring.
    it.rank_hint = Some(2_900);
    Some(it)
}

/// Rebuild a conversion item from its id (agent execute path).
pub fn conversion_item_from_id(id: &str) -> Option<SearchItem> {
    id.strip_prefix("convert:").and_then(conversion_item)
}

// ---------- clipboard (real store / demo / injected) ----------

/// One non-sensitive clipboard entry, snapshotted once at
/// provider construction. Sensitive entries never enter the
/// snapshot, so no `SearchItem` field (title, subtitle,
/// keywords, preview, action, id) can carry a secret, and a
/// query equal to a secret substring matches nothing: there
/// is no match oracle. Deliberately no `Debug` derive: entry
/// text must not reach logs through formatting.
struct ClipboardEntrySnapshot {
    id: u64,
    text: String,
    title: String,
    kind: crabby_clipboard::EntryKind,
    pinned: bool,
    created_unix: Option<i64>,
    source_label: Option<&'static str>,
}

/// Defence in depth at the provider boundary: the store
/// never persists sensitive entries and drops them on load,
/// but a hand-built history or injected strings bypass that,
/// so re-check with the real detector plus the local shapes.
fn clipboard_entry_is_sensitive(entry: &crabby_clipboard::Entry) -> bool {
    entry.sensitive
        || crabby_clipboard::looks_sensitive(&entry.text)
        || looks_sensitive(&entry.text)
}

fn snapshot_entry(entry: &crabby_clipboard::Entry) -> Option<ClipboardEntrySnapshot> {
    if clipboard_entry_is_sensitive(entry) {
        return None;
    }
    Some(ClipboardEntrySnapshot {
        id: entry.id,
        text: entry.text.clone(),
        title: entry.preview(),
        kind: entry.kind,
        pinned: entry.pinned,
        created_unix: Some(entry.created_unix),
        source_label: Some(entry.source.label()),
    })
}

pub struct ClipboardProvider {
    entries: Vec<ClipboardEntrySnapshot>,
    pub status: SourceStatus,
    note: String,
    now_unix: i64,
}

/// Snapshot cap: a hostile or corrupted store must not make
/// the overlay clone an unbounded history at startup.
pub const MAX_CLIPBOARD_SNAPSHOT: usize = 1_000;
/// Body-match scan cap per entry (chars): title/keyword
/// fuzzy still applies past it.
const CLIPBOARD_BODY_SCAN_CHARS: usize = 65_536;

impl ClipboardProvider {
    fn from_snapshot(
        entries: Vec<ClipboardEntrySnapshot>,
        status: SourceStatus,
        note: String,
        now_unix: i64,
    ) -> Self {
        Self {
            entries,
            status,
            note,
            now_unix,
        }
    }

    /// Sanitise plain strings (demo/injected) through the
    /// same boundary as real entries. Returns the snapshot
    /// plus how many strings were hidden as sensitive.
    fn sanitise_strings(
        texts: Vec<String>,
        source_label: Option<&'static str>,
    ) -> (Vec<ClipboardEntrySnapshot>, usize) {
        let mut hidden = 0;
        let mut entries = Vec::new();
        for (i, text) in texts.into_iter().take(MAX_CLIPBOARD_SNAPSHOT).enumerate() {
            let entry = crabby_clipboard::Entry {
                id: i as u64,
                kind: crabby_clipboard::classify(&text),
                text,
                pinned: false,
                created_unix: 0,
                source: crabby_clipboard::Source::Demo,
                sensitive: false,
                copy_count: 0,
            };
            match snapshot_entry(&entry) {
                Some(mut snap) => {
                    snap.created_unix = None;
                    snap.source_label = source_label;
                    entries.push(snap);
                }
                None => hidden += 1,
            }
        }
        (entries, hidden)
    }

    pub fn demo() -> Self {
        let (entries, hidden) = Self::sanitise_strings(
            vec![
                "https://crabbyfiles.com/download".into(),
                "cargo test --manifest-path crates/crabby-search/Cargo.toml".into(),
                "Meeting notes: ship the search overlay, then wire the shell hotkey.".into(),
                "#f06423".into(),
                "Quarterly report draft - final numbers pending review".into(),
            ],
            Some("Demo"),
        );
        let mut note = "Demo entries; not your real clipboard".to_string();
        if hidden > 0 {
            note.push_str(&format!(" · {hidden} sensitive entries hidden"));
        }
        Self::from_snapshot(entries, SourceStatus::Demo, note, 0)
    }

    pub fn not_wired() -> Self {
        Self::from_snapshot(
            Vec::new(),
            SourceStatus::NotWired,
            "Not wired to Crabby Clipboard store yet; no entries shown \
             (pass --clipboard-store PATH)"
                .into(),
            0,
        )
    }

    pub fn injected(entries: Vec<String>) -> Self {
        let (entries, hidden) = Self::sanitise_strings(entries, None);
        let mut note = format!(
            "Entries supplied by the host app · {} entries",
            entries.len()
        );
        if hidden > 0 {
            note.push_str(&format!(" · {hidden} sensitive entries hidden"));
        }
        Self::from_snapshot(entries, SourceStatus::Live, note, 0)
    }

    /// Snapshot a loaded Crabby Clipboard history. Store
    /// order (newest first, as the model maintains it) is
    /// preserved; sensitive entries are excluded entirely.
    pub fn from_history(history: crabby_clipboard::History, now_unix: i64) -> Self {
        Self::from_history_with_counts(history, now_unix, 0, 0, 0)
    }

    fn from_history_with_counts(
        history: crabby_clipboard::History,
        now_unix: i64,
        skipped: usize,
        sensitive_dropped: usize,
        duplicates_dropped: usize,
    ) -> Self {
        // Count sensitive entries actually examined; entries
        // past the snapshot cap are neither shown nor counted
        // as hidden-sensitive.
        let mut entries: Vec<ClipboardEntrySnapshot> = Vec::new();
        let mut hidden = sensitive_dropped;
        for entry in &history.entries {
            if entries.len() >= MAX_CLIPBOARD_SNAPSHOT {
                break;
            }
            match snapshot_entry(entry) {
                Some(snap) => entries.push(snap),
                None => hidden += 1,
            }
        }
        let mut note = format!(
            "Live Crabby Clipboard store · {} entries · loaded once at startup",
            entries.len()
        );
        if hidden > 0 {
            note.push_str(&format!(" · {hidden} sensitive entries hidden"));
        }
        if skipped > 0 {
            note.push_str(&format!(" · {skipped} corrupt lines skipped"));
        }
        if duplicates_dropped > 0 {
            note.push_str(&format!(" · {duplicates_dropped} duplicates dropped"));
        }
        Self::from_snapshot(entries, SourceStatus::Live, note, now_unix)
    }

    /// Load a Crabby Clipboard store file once, read-only.
    /// Never saves: rewriting would drop corrupt lines and
    /// race the Clipboard app. A missing file is an honest
    /// live-but-empty provider; an unreadable/corrupt store
    /// is not-wired with no entries. Notes carry counts
    /// only — never entry text, raw errors, or paths.
    pub fn from_store(path: &Path, now_unix: i64) -> Self {
        if !path.exists() {
            return Self::from_snapshot(
                Vec::new(),
                SourceStatus::Live,
                "Crabby Clipboard store not found; no entries shown".into(),
                now_unix,
            );
        }
        match crabby_clipboard::load_history_with_report(path) {
            Ok(report) => Self::from_history_with_counts(
                report.history,
                now_unix,
                report.skipped_total,
                report.sensitive_dropped,
                report.duplicates_dropped,
            ),
            Err(_) => Self::from_snapshot(
                Vec::new(),
                SourceStatus::NotWired,
                "Crabby Clipboard store could not be read; no entries shown".into(),
                now_unix,
            ),
        }
    }
}

/// Preview body cap: a 256 KiB entry must not be cloned
/// whole into every result's preview (the copy action still
/// carries the full text).
const CLIPBOARD_PREVIEW_MAX_LINES: usize = 20;
const CLIPBOARD_PREVIEW_MAX_CHARS: usize = 2000;

fn clipboard_preview_body(text: &str) -> String {
    let mut body = String::new();
    let mut truncated = false;
    for (i, line) in text.lines().enumerate() {
        if i >= CLIPBOARD_PREVIEW_MAX_LINES {
            truncated = true;
            break;
        }
        if i > 0 {
            body.push('\n');
        }
        body.push_str(line);
        if body.chars().count() > CLIPBOARD_PREVIEW_MAX_CHARS {
            body = body.chars().take(CLIPBOARD_PREVIEW_MAX_CHARS).collect();
            truncated = true;
            break;
        }
    }
    if truncated {
        body.push_str("\n… (preview truncated; Enter copies the full entry)");
    }
    body
}

impl ClipboardProvider {
    fn entry_item(&self, entry: &ClipboardEntrySnapshot) -> SearchItem {
        let chars = entry.text.chars().count();
        let mut subtitle = format!("Clipboard · {}", entry.kind.label());
        if entry.pinned {
            subtitle.push_str(" · Pinned");
        }
        if let Some(created) = entry.created_unix {
            subtitle.push_str(&format!(" · {}", relative_time(self.now_unix, created)));
        }
        subtitle.push_str(&format!(" · {chars} chars · Enter copies"));
        let mut keywords = vec![
            "copy".to_string(),
            "paste".to_string(),
            entry.kind.label().to_ascii_lowercase(),
        ];
        if entry.pinned {
            keywords.push("pinned".to_string());
        }
        let mut meta = vec![
            ("Category".to_string(), "Clipboard".into()),
            ("Source".to_string(), self.status.label().into()),
            ("Kind".to_string(), entry.kind.label().into()),
            ("Size".to_string(), format!("{chars} chars")),
            (
                "Pinned".to_string(),
                if entry.pinned {
                    "Yes".into()
                } else {
                    "No".into()
                },
            ),
        ];
        if let Some(source) = entry.source_label {
            meta.push(("Origin".to_string(), source.into()));
        }
        SearchItem {
            id: format!("clipboard:{}", entry.id),
            title: entry.title.clone(),
            subtitle,
            category: Category::Clipboard,
            keywords,
            provider: "Clipboard".into(),
            status: self.status,
            action: ItemAction::CopyText(entry.text.clone()),
            preview: Preview {
                heading: "Clipboard entry".into(),
                body: vec![
                    clipboard_preview_body(&entry.text),
                    "Enter copies this entry back to the clipboard.".into(),
                ],
                meta,
            },
            sensitive: false,
            rank_hint: None,
        }
    }
}

impl Provider for ClipboardProvider {
    fn id(&self) -> &'static str {
        "clipboard"
    }
    fn label(&self) -> &'static str {
        "Clipboard"
    }
    fn category(&self) -> Category {
        Category::Clipboard
    }
    fn status(&self) -> SourceStatus {
        self.status
    }
    fn note(&self) -> String {
        self.note.clone()
    }
    fn items(&self, query: &str) -> Vec<SearchItem> {
        let tokens: Vec<String> = query
            .split_whitespace()
            .take(crate::model::MAX_QUERY_TOKENS)
            .map(|t| t.to_lowercase())
            .collect();
        if tokens.is_empty() {
            return self
                .entries
                .iter()
                .take(50)
                .map(|e| self.entry_item(e))
                .collect();
        }
        let mut out = Vec::new();
        for entry in &self.entries {
            if out.len() >= 100 {
                break;
            }
            // Body matching: every query token must appear in
            // the entry text (Clipboard's own search matches
            // content; title-only fuzzy would miss line 3 of
            // a multi-line clip). Sensitive entries are not
            // in the snapshot, so this is never an oracle.
            let lower: String = entry
                .text
                .chars()
                .take(CLIPBOARD_BODY_SCAN_CHARS)
                .collect::<String>()
                .to_lowercase();
            let body_match = tokens.iter().all(|t| lower.contains(t.as_str()));
            let mut it = self.entry_item(entry);
            if body_match {
                // Trust the provider match when the generic
                // scorer cannot see it (token only in body);
                // when title/keywords also match, keep normal
                // scoring and highlighting.
                if crate::model::score_item(query, &it).is_none() {
                    it.rank_hint = Some(350);
                }
                out.push(it);
            } else if crate::model::score_item(query, &it).is_some() {
                // Preserve fuzzy title/keyword matching.
                out.push(it);
            }
        }
        out
    }
}

/// Lightweight secret shape check, kept as a second net
/// alongside Crabby Clipboard's full detector (see
/// `clipboard_entry_is_sensitive`).
pub fn looks_sensitive(text: &str) -> bool {
    let t = text.trim();
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "github_pat_",
        "sk-",
        "AKIA",
        "xoxb-",
        "-----BEGIN",
    ];
    // Embedded, not only at the start: "token: ghp_…" pasted
    // from a log line is still a credential.
    if PREFIXES.iter().any(|p| t.contains(p)) {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    if lower.contains("private key-----") {
        return true;
    }
    // `Bearer <long token>` authorization headers.
    if let Some(pos) = lower.find("bearer ") {
        // First token after Bearer, even with log text after it.
        let token = t[pos + 7..].trim_start();
        let token = token.split_whitespace().next().unwrap_or("");
        if token.len() >= 16 {
            return true;
        }
    }
    if (lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("password")
        || lower.contains("secret")
        || lower.contains("access_token"))
        && (t.contains('=') || t.contains(':'))
    {
        return true;
    }
    // `api_key <value>` / `password is <value>` shapes: a
    // credential keyword followed by a long value token.
    for keyword in ["api_key", "apikey", "password", "secret", "access_token"] {
        if let Some(pos) = lower.find(keyword) {
            let rest = t[pos + keyword.len()..].trim_start_matches([' ', '\t', ':', '=']);
            let rest = rest.strip_prefix("is ").unwrap_or(rest);
            let value = rest.split_whitespace().next().unwrap_or("");
            if value.len() >= 12 {
                return true;
            }
        }
    }
    false
}

// ---------- files: live bounded scan or demo fixture ----------

#[derive(Clone, Debug)]
pub struct FileEntry {
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: i64,
}

pub struct FilesProvider {
    pub entries: Vec<FileEntry>,
    pub status: SourceStatus,
    pub root_label: String,
    pub now_unix: i64,
}

impl FilesProvider {
    /// Real scan: bounded walk (depth, count) of `roots`,
    /// skipping hidden entries and build/VCS noise. Reads
    /// names and metadata only, never file contents.
    pub fn scan(roots: &[PathBuf], max_depth: usize, max_entries: usize, now_unix: i64) -> Self {
        Self::scan_scoped(roots, &[], max_depth, max_entries, now_unix)
    }

    /// Like [`FilesProvider::scan`], plus deny carve-outs:
    /// anything at or under a `deny_roots` path (compared
    /// canonically) is excluded, so an agent host can scope
    /// search to its granted roots without leaking a nested
    /// `Deny` subtree's file names. The walk itself also skips
    /// credential-named entries (`crabby_agent_types`) and
    /// never follows symlinks, so a planted link cannot widen
    /// the scan beyond the roots.
    pub fn scan_scoped(
        roots: &[PathBuf],
        deny_roots: &[PathBuf],
        max_depth: usize,
        max_entries: usize,
        now_unix: i64,
    ) -> Self {
        // Caller-supplied bounds are clamped: an unbounded
        // depth would recurse until the stack gives out on a
        // deep tree, and an unbounded count defeats the
        // bounded-scan promise.
        let max_depth = max_depth.min(32);
        let max_entries = max_entries.min(50_000);
        let deny: Vec<PathBuf> = deny_roots
            .iter()
            .filter_map(|d| std::fs::canonicalize(d).ok())
            .collect();
        let mut entries = Vec::new();
        for root in roots {
            walk(root, 0, max_depth, max_entries, &deny, &mut entries);
            if entries.len() >= max_entries {
                break;
            }
        }
        let root_label = roots
            .iter()
            .map(|r| r.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        Self {
            entries,
            status: SourceStatus::Live,
            root_label,
            now_unix,
        }
    }

    /// Default live roots: home plus the usual document
    /// folders when they exist (subset, not a full-disk index).
    pub fn scan_home(now_unix: i64) -> Self {
        Self::scan(&home_document_roots(), 3, 4000, now_unix)
    }

    pub fn demo(now_unix: i64) -> Self {
        let day = 86_400;
        let mk = |path: &str, is_dir: bool, size: u64, age_days: i64| FileEntry {
            path: PathBuf::from(path),
            is_dir,
            size,
            modified_unix: now_unix - age_days * day,
        };
        Self {
            entries: vec![
                mk("~/Documents/Quarterly report.pdf", false, 2_400_000, 1),
                mk("~/Documents/Search overlay spec.md", false, 18_240, 0),
                mk("~/Documents/Budget 2026.xlsx", false, 96_000, 3),
                mk("~/Downloads/crabbyfiles-setup.zip", false, 14_800_000, 2),
                mk("~/Pictures/Terminal screenshot.png", false, 840_000, 5),
                mk("~/Projects/crabby-search", true, 0, 0),
                mk("~/Projects/terminal-notes.txt", false, 4_096, 7),
                mk("~/Documents/Resume - Roshan.pdf", false, 210_000, 12),
                mk("~/Music/Focus playlist.m3u", false, 2_048, 20),
                mk("~/Documents/Travel itinerary.pdf", false, 320_000, 9),
            ],
            status: SourceStatus::Demo,
            root_label: "demo fixture".into(),
            now_unix,
        }
    }
}

fn walk(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    max_entries: usize,
    deny: &[PathBuf],
    out: &mut Vec<FileEntry>,
) {
    if depth > max_depth || out.len() >= max_entries {
        return;
    }
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = read.filter_map(|e| e.ok().map(|e| e.path())).collect();
    children.sort();
    for path in children {
        if out.len() >= max_entries {
            return;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.starts_with('.')
            || matches!(name.as_str(), "target" | "node_modules" | "__pycache__")
            || crabby_agent_types::is_sensitive_file_name(&name)
        {
            continue;
        }
        // Symlinks are never listed or descended: following one
        // could escape the scan roots (or cycle), and listing
        // its name would leak an out-of-root target's existence
        // through an agent query.
        let Ok(link_meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if link_meta.file_type().is_symlink() {
            continue;
        }
        if !deny.is_empty() {
            match std::fs::canonicalize(&path) {
                Ok(canon) if deny.iter().any(|d| canon.starts_with(d)) => continue,
                Ok(_) => {}
                Err(_) => continue,
            }
        }
        let meta = link_meta;
        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        out.push(FileEntry {
            path: path.clone(),
            is_dir: meta.is_dir(),
            size: meta.len(),
            modified_unix,
        });
        if meta.is_dir() {
            walk(&path, depth + 1, max_depth, max_entries, deny, out);
        }
    }
}

impl Provider for FilesProvider {
    fn id(&self) -> &'static str {
        "files"
    }
    fn label(&self) -> &'static str {
        "Files"
    }
    fn category(&self) -> Category {
        Category::File
    }
    fn status(&self) -> SourceStatus {
        self.status
    }
    fn note(&self) -> String {
        match self.status {
            SourceStatus::Live => format!(
                "Live scan of {} ({} entries, names + metadata only)",
                self.root_label,
                self.entries.len()
            ),
            _ => "Demo fixture files; run without --demo for a live home scan".into(),
        }
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        self.entries
            .iter()
            .take(10_000)
            .map(|e| {
                let name = e
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| e.path.display().to_string());
                let parent = e
                    .path
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let kind = if e.is_dir {
                    "Folder".to_string()
                } else {
                    e.path
                        .extension()
                        .map(|x| format!("{} file", x.to_string_lossy().to_uppercase()))
                        .unwrap_or_else(|| "File".into())
                };
                let modified = if e.modified_unix > 0 {
                    relative_time(self.now_unix, e.modified_unix)
                } else {
                    "unknown".into()
                };
                item(
                    format!("files:{}", e.path.display()),
                    &name,
                    format!("{kind} · {parent}"),
                    Category::File,
                    &[if e.is_dir { "folder directory" } else { "document" }],
                    "Files",
                    self.status,
                    ItemAction::OpenPath(e.path.display().to_string()),
                    preview(
                        &name,
                        &[
                            &e.path.display().to_string(),
                            "Enter opens this (folders in CrabbyFiles; files in their default app).",
                        ],
                        &[
                            ("Category", "File".into()),
                            ("Source", self.status.label().into()),
                            ("Kind", kind),
                            ("Size", if e.is_dir { "-".into() } else { human_size(e.size) }),
                            ("Modified", modified),
                        ],
                    ),
                )
            })
            .collect()
    }
}

// ---------- assembly ----------

/// Demo engine providers: fixture files + demo clipboard,
/// labelled everywhere. Catalogs and calculator are the same
/// as live (they are catalogs by nature).
pub fn demo_providers(now_unix: i64) -> Vec<Box<dyn Provider>> {
    vec![
        Box::new(AppsProvider),
        Box::new(FilesProvider::demo(now_unix)),
        Box::new(SettingsProvider),
        Box::new(ActionsProvider),
        Box::new(CalculatorProvider),
        Box::new(UnitConversionProvider),
        Box::new(ClipboardProvider::demo()),
    ]
}

/// Default live file roots: home `Documents`/`Downloads`/
/// `Desktop` when they exist, else home itself, else none.
pub fn home_document_roots() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let mut roots = Vec::new();
    if let Some(home) = home {
        for sub in ["Documents", "Downloads", "Desktop"] {
            let p = home.join(sub);
            if p.is_dir() {
                roots.push(p);
            }
        }
        if roots.is_empty() {
            roots.push(home);
        }
    }
    roots
}

fn clipboard_provider(store: Option<PathBuf>, now_unix: i64) -> ClipboardProvider {
    match store {
        Some(path) => ClipboardProvider::from_store(&path, now_unix),
        None => ClipboardProvider::not_wired(),
    }
}

/// Live providers: real bounded home scan for files;
/// clipboard honestly not wired without a store path;
/// catalogs as labelled.
pub fn live_providers(now_unix: i64, scan_root: Option<PathBuf>) -> Vec<Box<dyn Provider>> {
    live_providers_with_clipboard(now_unix, scan_root, None)
}

/// Live providers with the clipboard provider wired to a
/// Crabby Clipboard store file (loaded once, read-only;
/// sensitive entries excluded). `None` keeps clipboard
/// honestly not wired: Crabby Clipboard has no canonical
/// default store path, so this is opt-in.
pub fn live_providers_with_clipboard(
    now_unix: i64,
    scan_root: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
) -> Vec<Box<dyn Provider>> {
    let files = match scan_root {
        Some(root) => FilesProvider::scan(&[root], 3, 4000, now_unix),
        None => FilesProvider::scan_home(now_unix),
    };
    vec![
        Box::new(AppsProvider),
        Box::new(crate::installed_apps::InstalledAppsProvider::system()),
        Box::new(files),
        Box::new(SettingsProvider),
        Box::new(ActionsProvider),
        Box::new(CalculatorProvider),
        Box::new(UnitConversionProvider),
        Box::new(clipboard_provider(clipboard_store, now_unix)),
    ]
}

/// Live providers with the persistent CrabbyFiles index for
/// files (operator + content search, ranked; see
/// `crate::file_search`). With `cache_path`, the index is
/// loaded and incrementally updated instead of re-crawled.
/// Indexing is synchronous here; progress/cancellation are
/// available on `IndexedFilesProvider` directly.
pub fn live_providers_indexed(
    scan_root: Option<PathBuf>,
    cache_path: Option<PathBuf>,
) -> Result<Vec<Box<dyn Provider>>, crabby_core::IndexError> {
    live_providers_indexed_with_clipboard(crate::now_unix(), scan_root, cache_path, None)
}

/// Indexed live providers with clipboard wired to a Crabby
/// Clipboard store file (see `live_providers_with_clipboard`).
pub fn live_providers_indexed_with_clipboard(
    now_unix: i64,
    scan_root: Option<PathBuf>,
    cache_path: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
) -> Result<Vec<Box<dyn Provider>>, crabby_core::IndexError> {
    let roots = match scan_root {
        Some(root) => vec![root],
        None => home_document_roots(),
    };
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let files = match cache_path {
        Some(cache) => {
            crate::file_search::IndexedFilesProvider::open_or_build(roots, cache, &|_| {}, &cancel)?
        }
        None => crate::file_search::IndexedFilesProvider::build(roots, &|_| {}, &cancel)?,
    };
    Ok(vec![
        Box::new(AppsProvider),
        Box::new(crate::installed_apps::InstalledAppsProvider::system()),
        Box::new(files),
        Box::new(SettingsProvider),
        Box::new(ActionsProvider),
        Box::new(CalculatorProvider),
        Box::new(UnitConversionProvider),
        Box::new(clipboard_provider(clipboard_store, now_unix)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Engine;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn ranking_across_providers() {
        let engine = Engine::new(demo_providers(NOW));
        let results = engine.search("terminal", None, 10, NOW);
        assert_eq!(results[0].item.id, "apps:terminal");
        // Calculator beats everything for math.
        let results = engine.search("128*46", None, 10, NOW);
        assert_eq!(results[0].item.category, Category::Calculator);
        assert!(results[0].item.title.contains("5888"));
        // Prefix scopes.
        let results = engine.search("file:report", None, 10, NOW);
        assert!(results.iter().all(|r| r.item.category == Category::File));
        assert!(results[0].item.title.contains("report"));
        let results = engine.search(">theme", None, 10, NOW);
        assert!(results.iter().all(|r| r.item.category == Category::Action));
        // Keyword match: "wifi" finds the network setting.
        let results = engine.search("wifi", None, 10, NOW);
        assert_eq!(results[0].item.id, "settings:network");
        // Multi-token AND.
        let results = engine.search("crabby terminal", None, 10, NOW);
        assert_eq!(results[0].item.id, "apps:terminal");
        assert!(engine.search("zzzzqq", None, 10, NOW).is_empty());
    }

    #[test]
    fn empty_query_recents_first() {
        let mut engine = Engine::new(demo_providers(NOW));
        engine.history.record("apps:calculator", NOW - 60);
        engine.history.record("apps:terminal", NOW - 3600);
        let results = engine.search("", None, 8, NOW);
        assert_eq!(results[0].item.id, "apps:calculator");
        assert_eq!(results[1].item.id, "apps:terminal");
        // Frecency reorders a near-tie query.
        let mut engine = Engine::new(demo_providers(NOW));
        for _ in 0..8 {
            engine.history.record("settings:search", NOW - 60);
        }
        let results = engine.search("search", None, 10, NOW);
        assert_eq!(results[0].item.id, "settings:search");
    }

    #[test]
    fn live_scan_reads_real_files() {
        let dir = std::env::temp_dir().join(format!("crabby-search-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("alpha-report.txt"), b"hello").unwrap();
        std::fs::write(dir.join("sub/beta.md"), b"# hi").unwrap();
        std::fs::write(dir.join(".hidden"), b"x").unwrap();
        let provider = FilesProvider::scan(&[dir.clone()], 3, 100, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        let titles: Vec<String> = provider.items("").iter().map(|i| i.title.clone()).collect();
        assert!(titles.contains(&"alpha-report.txt".to_string()));
        assert!(titles.contains(&"beta.md".to_string()));
        assert!(!titles.contains(&".hidden".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn honest_statuses() {
        let live = live_providers(NOW, Some(PathBuf::from("/nonexistent-crabby-search")));
        let notes: Vec<_> = live.iter().map(|p| (p.id(), p.status())).collect();
        assert!(notes.contains(&("files", SourceStatus::Live)));
        assert!(notes.contains(&("clipboard", SourceStatus::NotWired)));
        assert!(notes.contains(&("apps", SourceStatus::Catalog)));
        assert!(notes.contains(&("calculator", SourceStatus::Live)));
    }

    // ---------- clipboard store wiring ----------

    fn clip_entry(id: u64, text: &str, pinned: bool, created_unix: i64) -> crabby_clipboard::Entry {
        crabby_clipboard::Entry {
            id,
            kind: crabby_clipboard::classify(text),
            text: text.to_string(),
            pinned,
            created_unix,
            source: crabby_clipboard::Source::Captured,
            sensitive: false,
            copy_count: 0,
        }
    }

    fn history_of(entries: Vec<crabby_clipboard::Entry>) -> crabby_clipboard::History {
        let mut history = crabby_clipboard::History::default();
        history.entries = entries;
        history
    }

    fn fake_secret() -> String {
        ["ghp", "_1234567890abcdefghij"].concat()
    }

    #[test]
    fn clipboard_from_history_maps_real_entries() {
        let provider = ClipboardProvider::from_history(
            history_of(vec![
                clip_entry(42, "https://example.com/docs", true, NOW - 3600),
                clip_entry(7, "plain meeting note", false, NOW - 60),
            ]),
            NOW,
        );
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(provider.note().contains("2 entries"), "{}", provider.note());
        assert!(!provider.note().contains("example"));
        let items = provider.items("");
        assert_eq!(items.len(), 2);
        let url = &items[0];
        assert_eq!(url.id, "clipboard:42");
        assert_eq!(url.title, "https://example.com/docs");
        assert!(url.subtitle.contains("URL"), "{}", url.subtitle);
        assert!(url.subtitle.contains("Pinned"), "{}", url.subtitle);
        assert!(url.subtitle.contains("1 h ago"), "{}", url.subtitle);
        assert!(url.keywords.iter().any(|k| k == "url"));
        assert!(url.keywords.iter().any(|k| k == "pinned"));
        assert!(!url.keywords.iter().any(|k| k.contains("example")));
        assert_eq!(
            url.action,
            ItemAction::CopyText("https://example.com/docs".into())
        );
        assert!(!url.sensitive);
        assert!(url
            .preview
            .meta
            .contains(&("Origin".to_string(), "Captured".into())));
        assert_eq!(items[1].id, "clipboard:7");
    }

    #[test]
    fn clipboard_sensitive_entry_never_appears() {
        let secret = fake_secret();
        let mut flagged = clip_entry(9, &secret, false, NOW);
        flagged.sensitive = true;
        let provider = ClipboardProvider::from_history(
            history_of(vec![flagged, clip_entry(3, "ordinary note", false, NOW)]),
            NOW,
        );
        assert!(
            provider.note().contains("1 sensitive"),
            "{}",
            provider.note()
        );
        assert!(!provider.note().contains(&secret));
        for query in ["", "ghp", "ghp_1234", secret.as_str()] {
            let items = provider.items(query);
            assert!(
                items.iter().all(|i| i.id != "clipboard:9"),
                "query {query:?} leaked the sensitive entry"
            );
            assert!(
                !format!("{items:?}").contains(&secret),
                "query {query:?} leaked secret text"
            );
        }
        assert_eq!(provider.items("").len(), 1);
        // Engine/agent path: scoped query is not an oracle.
        let engine = Engine::new(vec![Box::new(provider)]);
        let results = engine.search("clip:ghp", None, 10, NOW);
        assert!(results
            .iter()
            .all(|r| r.item.category != Category::Clipboard));
    }

    #[test]
    fn clipboard_unflagged_secret_is_still_excluded() {
        // Bearer shape: the local minimal check misses it, the
        // real Crabby Clipboard detector catches it. The entry
        // is pushed unflagged, bypassing model insert checks.
        let bearer = ["Bearer ", "abcdef1234567890ABCDEF"].concat();
        assert!(looks_sensitive(&bearer));
        assert!(crabby_clipboard::looks_sensitive(&bearer));
        let provider = ClipboardProvider::from_history(
            history_of(vec![
                clip_entry(5, &bearer, false, NOW),
                clip_entry(6, "visible note", false, NOW),
            ]),
            NOW,
        );
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:6");
        assert!(!format!("{items:?}").contains("abcdef1234567890"));
    }

    #[test]
    fn clipboard_query_matches_body_with_rank_hint() {
        let provider = ClipboardProvider::from_history(
            history_of(vec![clip_entry(
                11,
                "alpha line\nbeta line\ngamma-token here",
                false,
                NOW,
            )]),
            NOW,
        );
        let items = provider.items("gamma-token");
        assert_eq!(items.len(), 1);
        assert!(items[0].rank_hint.is_some());
        // Multi-token AND across lines.
        assert_eq!(provider.items("alpha gamma-token").len(), 1);
        assert!(provider.items("alpha missing-token").is_empty());
        assert!(provider.items("zzzzqq").is_empty());
        // Title fuzzy still works without a body substring.
        assert_eq!(provider.items("alpa").len(), 1);
    }

    #[test]
    fn clipboard_empty_query_is_capped_and_ordered() {
        let entries: Vec<_> = (1..=120u64)
            .map(|i| clip_entry(i, &format!("unique entry {i}"), false, NOW - i as i64))
            .collect();
        let provider = ClipboardProvider::from_history(history_of(entries), NOW);
        let items = provider.items("");
        assert_eq!(items.len(), 50);
        assert_eq!(items[0].id, "clipboard:1");
        assert_eq!(items[49].id, "clipboard:50");
        let queried = provider.items("unique");
        assert_eq!(queried.len(), 100);
        assert_eq!(queried[0].id, "clipboard:1");
        assert_eq!(queried[99].id, "clipboard:100");
    }

    #[test]
    fn clipboard_preview_is_capped() {
        let text = (0..30)
            .map(|i| format!("line {i} {}", "x".repeat(100)))
            .collect::<Vec<_>>()
            .join("\n");
        let provider = ClipboardProvider::from_history(
            history_of(vec![clip_entry(21, &text, false, NOW)]),
            NOW,
        );
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert!(items[0].preview.body[0].contains("preview truncated"));
        assert!(items[0].preview.body[0].chars().count() <= 2100);
        assert_eq!(items[0].action, ItemAction::CopyText(text));
        assert!(items[0].title.chars().count() <= 91);
    }

    fn clip_temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-search-clip-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn clipboard_from_store_missing_file_is_honest() {
        let dir = clip_temp_dir("missing");
        let path = dir.join("no-such-store.crabby");
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(provider.items("").is_empty());
        assert!(provider.note().contains("not found"), "{}", provider.note());
        assert!(!provider.note().contains(&dir.display().to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_from_store_corrupt_and_sensitive_lines_reported_by_count() {
        let dir = clip_temp_dir("corrupt");
        let path = dir.join("clipboard.crabby");
        let secret = fake_secret();
        let content = format!(
            "crabby-clipboard-history 2\n\
             entry 31 {NOW} 0 0 captured stored note text\n\
             this line is corrupt\n\
             entry 32 {NOW} 0 0 captured {secret}\n"
        );
        std::fs::write(&path, &content).unwrap();
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:31");
        assert!(provider.note().contains("1 corrupt"), "{}", provider.note());
        assert!(
            provider.note().contains("1 sensitive"),
            "{}",
            provider.note()
        );
        assert!(!provider.note().contains(&secret));
        assert!(!format!("{items:?}").contains(&secret));
        // Read-only: Search never rewrites the store.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_from_store_unreadable_is_not_wired() {
        let dir = clip_temp_dir("badheader");
        let path = dir.join("clipboard.crabby");
        std::fs::write(&path, "not a clipboard store\n").unwrap();
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::NotWired);
        assert!(provider.items("").is_empty());
        assert!(!provider.note().contains(&dir.display().to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_providers_with_clipboard_store_is_live() {
        let dir = clip_temp_dir("live");
        let path = dir.join("clipboard.crabby");
        std::fs::write(
            &path,
            format!("crabby-clipboard-history 2\nentry 41 {NOW} 1 0 manual wired entry\n"),
        )
        .unwrap();
        let providers = live_providers_with_clipboard(
            NOW,
            Some(PathBuf::from("/nonexistent-crabby-search")),
            Some(path),
        );
        let clipboard = providers.iter().find(|p| p.id() == "clipboard").unwrap();
        assert_eq!(clipboard.status(), SourceStatus::Live);
        let items = clipboard.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:41");
        // Without a store path it stays honestly not wired
        // (also covered by honest_statuses).
        let providers = live_providers_with_clipboard(
            NOW,
            Some(PathBuf::from("/nonexistent-crabby-search")),
            None,
        );
        let clipboard = providers.iter().find(|p| p.id() == "clipboard").unwrap();
        assert_eq!(clipboard.status(), SourceStatus::NotWired);
        assert!(clipboard.items("").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn demo_and_injected_clipboard_unchanged_except_sanitised() {
        let demo = ClipboardProvider::demo();
        assert_eq!(demo.status(), SourceStatus::Demo);
        assert_eq!(demo.items("").len(), 5);
        let secret = fake_secret();
        let injected =
            ClipboardProvider::injected(vec!["host supplied note".into(), secret.clone()]);
        assert_eq!(injected.status(), SourceStatus::Live);
        let items = injected.items("");
        assert_eq!(items.len(), 1);
        assert!(!format!("{items:?}").contains(&secret));
        assert!(
            injected.note().contains("1 sensitive"),
            "{}",
            injected.note()
        );
    }

    #[test]
    fn file_scan_skips_sensitive_symlinks_and_deny_roots() {
        let base =
            std::env::temp_dir().join(format!("crabby-search-scan-test-{}", std::process::id()));
        let root = base.join("root");
        let vault = root.join("vault");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::write(root.join("report.txt"), "x").unwrap();
        std::fs::write(root.join("credentials.json"), "{}").unwrap();
        std::fs::write(root.join("key.pem"), "x").unwrap();
        std::fs::write(vault.join("inside.txt"), "x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc", root.join("escape")).unwrap();
            std::os::unix::fs::symlink(root.join("report.txt"), root.join("alias.txt")).unwrap();
        }
        let provider = FilesProvider::scan_scoped(
            std::slice::from_ref(&root),
            std::slice::from_ref(&vault),
            3,
            4000,
            NOW,
        );
        let names: Vec<String> = provider
            .entries
            .iter()
            .map(|e| e.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().any(|n| n == "report.txt"), "{names:?}");
        for banned in [
            "credentials.json",
            "key.pem",
            "inside.txt",
            "escape",
            "alias.txt",
        ] {
            assert!(
                !names.iter().any(|n| n == banned),
                "{banned} leaked: {names:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn sensitive_shapes_embedded_and_bearer() {
        assert!(looks_sensitive("token: ghp_0123456789abcdef"));
        assert!(looks_sensitive("Authorization: Bearer abcdef0123456789xyz"));
        assert!(looks_sensitive("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(looks_sensitive("access_token: abc"));
        assert!(!looks_sensitive("the bearer of good news"));
        assert!(!looks_sensitive("quarterly report draft"));
        // Embedded secrets never become clipboard items.
        let provider = ClipboardProvider::injected(vec![
            "ordinary note".into(),
            "see ghp_0123456789abcdef in the log".into(),
        ]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "ordinary note");
    }

    #[test]
    fn scan_bounds_are_clamped() {
        // Absurd caller bounds do not hang or crash; the scan
        // still returns the bounded fixture entries.
        let dir =
            std::env::temp_dir().join(format!("crabby-search-scan-clamp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a/b/c")).unwrap();
        std::fs::write(dir.join("a/b/c/deep.txt"), b"x").unwrap();
        let provider = FilesProvider::scan(&[dir.clone()], usize::MAX, usize::MAX, NOW);
        assert!(provider.entries.len() <= 50_000);
        assert!(provider
            .entries
            .iter()
            .any(|e| e.path.ends_with("deep.txt")));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn unit_conversion_is_a_live_quick_answer() {
        let engine = Engine::new(demo_providers(NOW));
        let results = engine.search("5 km in miles", None, 10, NOW);
        assert_eq!(results[0].item.id, "convert:5 km in miles");
        assert_eq!(results[0].item.category, Category::Calculator);
        assert!(results[0].item.title.contains("3.10686 mi"));
        assert!(matches!(
            &results[0].item.action,
            ItemAction::CopyText(t) if t == "3.10686 mi"
        ));
        // Scoped form and fraction form.
        let results = engine.search("convert:1/2 inch in mm", None, 10, NOW);
        assert!(results[0].item.title.contains("12.7 mm"));
        // Currency / cross-dimension never fabricate an answer.
        assert!(conversion_item("5 usd in eur").is_none());
        assert!(conversion_item("5 km in kg").is_none());
        // Agent execute rebuild path.
        let rebuilt = conversion_item_from_id("convert:100 f to c").unwrap();
        assert!(rebuilt.title.contains("37.777"));
        // Settings catalog covers the shell categories with links.
        let settings = SettingsProvider.items("");
        assert!(settings.len() >= 21);
        assert!(settings.iter().any(|i| i.id == "settings:power"));
        assert!(settings.iter().all(|i| i
            .preview
            .meta
            .iter()
            .any(|(k, v)| k == "Deep link" && v.starts_with("crabby-settings://"))));
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_sensitive_shapes_embedded() {
        // Bearer token followed by more log text is still a
        // credential shape.
        assert!(looks_sensitive(
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789 (retry 2)"
        ));
        assert!(looks_sensitive("api_key abcdefghijklmnopqrstuvwxyz"));
        assert!(looks_sensitive("password is correcthorsebatterystaple"));
        assert!(!looks_sensitive("the password field is empty"));
        assert!(!looks_sensitive("Bearer of good news"));
    }
}
