//! Crabby suite registry: the single source of truth for every
//! first-party app/tool the Shell knows about.
//!
//! The launcher (Start search), taskbar pinned defaults, the Suite
//! category view and the generated `.desktop` entries under
//! `packaging/linux/suite/` all read from [`SUITE_APPS`], so an app
//! is registered exactly once — name, short taskbar label, launch
//! command, icon, category, search keywords and pinned default.
//!
//! Pure std, no new dependencies. Icons are vector glyphs drawn by
//! the shell binary with painter primitives (no emoji, no icon-font,
//! no image assets to ship).

use std::path::{Path, PathBuf};

use crate::DesktopApp;

/// Launcher category. Order here is the order of the filter chips
/// and of the Suite category cards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SuiteCategory {
    Productivity,
    Internet,
    Media,
    Utilities,
    System,
    Security,
}

impl SuiteCategory {
    pub const ALL: [SuiteCategory; 6] = [
        SuiteCategory::Productivity,
        SuiteCategory::Internet,
        SuiteCategory::Media,
        SuiteCategory::Utilities,
        SuiteCategory::System,
        SuiteCategory::Security,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SuiteCategory::Productivity => "Productivity",
            SuiteCategory::Internet => "Internet",
            SuiteCategory::Media => "Media",
            SuiteCategory::Utilities => "Utilities",
            SuiteCategory::System => "System",
            SuiteCategory::Security => "Security",
        }
    }

    /// Freedesktop main categories for the generated `.desktop` file.
    pub fn desktop_categories(self) -> &'static str {
        match self {
            SuiteCategory::Productivity => "Office;",
            SuiteCategory::Internet => "Network;",
            SuiteCategory::Media => "AudioVideo;Graphics;",
            SuiteCategory::Utilities => "Utility;",
            SuiteCategory::System => "System;",
            SuiteCategory::Security => "System;Security;",
        }
    }

    pub fn from_name(name: &str) -> Option<SuiteCategory> {
        SuiteCategory::ALL
            .into_iter()
            .find(|c| c.label().eq_ignore_ascii_case(name.trim()))
    }
}

/// Vector icon glyph for a suite app. The shell binary maps each
/// variant to painter primitives; `Generic` is for third-party
/// `.desktop` apps (drawn as an initial-letter tile).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SuiteIcon {
    Files,
    Terminal,
    Tasks,
    Editor,
    ImageViewer,
    Browser,
    Mail,
    Calendar,
    Notes,
    Media,
    Pdf,
    Office,
    Archive,
    Backup,
    Store,
    Calculator,
    Clock,
    Paint,
    Clipboard,
    Widgets,
    Settings,
    Devices,
    Disk,
    Events,
    Services,
    Firewall,
    Security,
    Recovery,
    Lock,
    Login,
    Generic,
}

impl SuiteIcon {
    /// Stable icon-theme name used in `.desktop` `Icon=` lines.
    pub fn icon_name(self) -> &'static str {
        match self {
            SuiteIcon::Files => "crabbyfiles",
            SuiteIcon::Terminal => "crabby-terminal",
            SuiteIcon::Tasks => "crabby-task-manager",
            SuiteIcon::Editor => "crabby-text-editor",
            SuiteIcon::ImageViewer => "crabby-image-viewer",
            SuiteIcon::Browser => "crabby-browser",
            SuiteIcon::Mail => "crabby-mail",
            SuiteIcon::Calendar => "crabby-calendar",
            SuiteIcon::Notes => "crabby-notes",
            SuiteIcon::Media => "crabby-media",
            SuiteIcon::Pdf => "crabby-pdf",
            SuiteIcon::Office => "crabby-office",
            SuiteIcon::Archive => "crabby-archive",
            SuiteIcon::Backup => "crabby-backup",
            SuiteIcon::Store => "crabby-store",
            SuiteIcon::Calculator => "crabby-calculator",
            SuiteIcon::Clock => "crabby-clock",
            SuiteIcon::Paint => "crabby-paint",
            SuiteIcon::Clipboard => "crabby-clipboard",
            SuiteIcon::Widgets => "crabby-widgets",
            SuiteIcon::Settings => "crabby-settings",
            SuiteIcon::Devices => "crabby-devmgr",
            SuiteIcon::Disk => "crabby-diskmgr",
            SuiteIcon::Events => "crabby-eventviewer",
            SuiteIcon::Services => "crabby-services",
            SuiteIcon::Firewall => "crabby-firewall",
            SuiteIcon::Security => "crabby-security",
            SuiteIcon::Recovery => "crabby-recovery",
            SuiteIcon::Lock => "crabby-lock",
            SuiteIcon::Login => "crabby-login",
            SuiteIcon::Generic => "application-x-executable",
        }
    }
}

/// One registered suite app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteApp {
    /// Stable slug, also the `.desktop` file stem.
    pub id: &'static str,
    /// Full display name in the launcher grid.
    pub name: &'static str,
    /// Short label that fits a taskbar pinned button.
    pub short_name: &'static str,
    pub description: &'static str,
    /// Launch command. Either a suite binary on `PATH` or an
    /// internal `@view` target the shell opens itself (Settings).
    pub exec: &'static str,
    pub icon: SuiteIcon,
    /// Tile colour (0xRRGGBB) behind the white glyph.
    pub tile_rgb: u32,
    pub category: SuiteCategory,
    /// Extra search terms (space separated, lowercase).
    pub keywords: &'static str,
    /// Freedesktop `MimeType=` associations for the generated
    /// `.desktop` entry (`;`-terminated list, empty = none).
    /// Apps with associations are launched with `%F` so the
    /// clicked files reach them.
    pub mime_types: &'static str,
    /// Freedesktop `Categories=` override for the generated
    /// `.desktop` entry; empty derives it from `category`.
    pub desktop_categories: &'static str,
    /// Freedesktop `Exec` field code from the suite catalog
    /// (`%F`, `%U`, or empty). The catalog
    /// (`packaging/suite-apps.tsv`) is the single source for
    /// categories/MimeType/ExecArgs; these fields mirror it so
    /// the generated entry matches the shipped `.desktop`.
    pub exec_arg: &'static str,
    /// Pinned to the taskbar by default.
    pub pinned_default: bool,
    /// Internal shell view to open if the standalone binary is not
    /// installed yet (e.g. Task Manager falls back to `@tasks`).
    pub fallback: Option<&'static str>,
}

use SuiteCategory::*;
use SuiteIcon as I;

/// Every first-party app, in launcher display order (grouped by
/// category, most-used first inside a group).
pub const SUITE_APPS: &[SuiteApp] = &[
    // ---- Productivity ----
    SuiteApp {
        id: "crabby-text-editor",
        name: "Text Editor",
        short_name: "Editor",
        description: "Tabbed editor with syntax highlighting",
        exec: "crabby-text-editor",
        icon: I::Editor,
        tile_rgb: 0x2563eb,
        category: Productivity,
        keywords: "text code edit notepad writing syntax",
        mime_types: "text/plain;text/markdown;text/x-rust;text/x-python;text/x-csrc;text/x-shellscript;application/json;",
        desktop_categories: "Utility;TextEditor;Development;",
        exec_arg: "%F",
        pinned_default: true,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-calendar",
        name: "Calendar",
        short_name: "Calendar",
        description: "Month, week and agenda with reminders",
        exec: "crabby-calendar",
        icon: I::Calendar,
        tile_rgb: 0xdc2626,
        category: Productivity,
        keywords: "schedule events reminders agenda dates appointments ics",
        mime_types: "text/calendar;",
        desktop_categories: "Office;Calendar;",
        exec_arg: "%F",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-notes",
        name: "Notes",
        short_name: "Notes",
        description: "Notebooks, tags and markdown notes",
        exec: "crabby-notes",
        icon: I::Notes,
        tile_rgb: 0xd97706,
        category: Productivity,
        keywords: "markdown notebook memo writing tags journal",
        mime_types: "",
        desktop_categories: "Office;TextEditor;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-pdf",
        name: "PDF Viewer",
        short_name: "PDF",
        description: "Read, search and annotate PDF documents",
        exec: "crabby-pdf",
        icon: I::Pdf,
        tile_rgb: 0xb91c1c,
        category: Productivity,
        keywords: "pdf document reader annotations forms print",
        mime_types: "application/pdf;",
        desktop_categories: "Office;Viewer;",
        exec_arg: "%F",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-office",
        name: "Office",
        short_name: "Office",
        description: "Writer, Sheets and Slides; imports DOCX and ODT read-only",
        exec: "crabby-office",
        icon: I::Office,
        tile_rgb: 0xc2410c,
        category: Productivity,
        keywords: "office writer sheets slides documents spreadsheet presentation docx xlsx pptx odt ods odp word excel powerpoint",
        mime_types: "",
        desktop_categories: "Office;WordProcessor;Spreadsheet;Presentation;",
        exec_arg: "%F",
        pinned_default: false,
        fallback: None,
    },
    // ---- Internet ----
    SuiteApp {
        id: "crabby-browser",
        name: "Browser",
        short_name: "Browser",
        description: "Tabbed web browser with history and bookmarks",
        exec: "crabby-browser",
        icon: I::Browser,
        tile_rgb: 0x0284c7,
        category: Internet,
        keywords: "web internet tabs bookmarks history downloads",
        mime_types: "text/html;x-scheme-handler/http;x-scheme-handler/https;",
        desktop_categories: "Network;WebBrowser;",
        exec_arg: "%U",
        pinned_default: true,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-mail",
        name: "Mail",
        short_name: "Mail",
        description: "Local-first mail with three-pane reading",
        exec: "crabby-mail",
        icon: I::Mail,
        tile_rgb: 0x4f46e5,
        category: Internet,
        keywords: "email inbox messages imap smtp send receive",
        mime_types: "x-scheme-handler/mailto;",
        desktop_categories: "Network;Email;",
        exec_arg: "%U",
        pinned_default: false,
        fallback: None,
    },
    // ---- Media ----
    SuiteApp {
        id: "crabby-media",
        name: "Media Player",
        short_name: "Media",
        description: "Music and video library and player",
        exec: "crabby-media",
        icon: I::Media,
        tile_rgb: 0x9333ea,
        category: Media,
        keywords: "music video audio player songs movies playlist",
        mime_types: "audio/mpeg;audio/flac;audio/ogg;audio/wav;video/mp4;video/webm;video/x-matroska;",
        desktop_categories: "AudioVideo;Player;",
        exec_arg: "%F",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-image-viewer",
        name: "Image Viewer",
        short_name: "Viewer",
        description: "Photos with zoom, gallery and EXIF",
        exec: "crabby-image-viewer",
        icon: I::ImageViewer,
        tile_rgb: 0x059669,
        category: Media,
        keywords: "photos pictures images gallery exif viewer",
        mime_types: "image/png;image/jpeg;image/gif;image/webp;image/bmp;image/svg+xml;",
        desktop_categories: "Graphics;Viewer;Photography;",
        exec_arg: "%F",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-paint",
        name: "Paint",
        short_name: "Paint",
        description: "Brush, shapes and fill on a raster canvas",
        exec: "crabby-paint",
        icon: I::Paint,
        tile_rgb: 0xdb2777,
        category: Media,
        keywords: "draw drawing art brush canvas sketch image edit",
        mime_types: "image/png;image/jpeg;image/gif;image/webp;image/bmp;",
        desktop_categories: "Graphics;RasterGraphics;",
        exec_arg: "%F",
        pinned_default: false,
        fallback: None,
    },
    // ---- Utilities ----
    SuiteApp {
        id: "crabbyfiles",
        name: "Files",
        short_name: "Files",
        description: "CrabbyFiles explorer for folders and drives",
        exec: "crabbyfiles",
        icon: I::Files,
        tile_rgb: 0xf06423,
        category: Utilities,
        keywords: "files folders explorer file manager crabbyfiles drives",
        mime_types: "inode/directory;x-scheme-handler/file;",
        desktop_categories: "System;FileTools;FileManager;Utility;",
        exec_arg: "%F",
        pinned_default: true,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-terminal",
        name: "Terminal",
        short_name: "Terminal",
        description: "Tabbed terminal for shell sessions",
        exec: "crabby-terminal",
        icon: I::Terminal,
        tile_rgb: 0x1f2937,
        category: Utilities,
        keywords: "shell console command line bash powershell prompt",
        mime_types: "",
        desktop_categories: "System;TerminalEmulator;Utility;",
        exec_arg: "",
        pinned_default: true,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-archive",
        name: "Archive Manager",
        short_name: "Archive",
        description: "Archive manager (ZIP, TAR, gzip, xz, bzip2, zstd, 7z, RAR5)",
        exec: "crabby-archive",
        icon: I::Archive,
        tile_rgb: 0x92400e,
        category: Utilities,
        keywords: "zip tar 7z rar extract compress decompress gzip",
        mime_types: "application/zip;application/x-tar;application/gzip;application/x-xz;application/x-bzip2;application/zstd;application/x-7z-compressed;application/vnd.rar;",
        desktop_categories: "Utility;Archiving;Compression;",
        exec_arg: "%F",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-backup",
        name: "Backup",
        short_name: "Backup",
        description: "Local snapshots with verify and restore",
        exec: "crabby-backup",
        icon: I::Backup,
        tile_rgb: 0x0f766e,
        category: Utilities,
        keywords: "snapshot restore incremental verify copies history",
        mime_types: "",
        desktop_categories: "System;Archiving;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-calculator",
        name: "Calculator",
        short_name: "Calc",
        description: "Standard, scientific and programmer modes",
        exec: "crabby-calculator",
        icon: I::Calculator,
        tile_rgb: 0x334155,
        category: Utilities,
        keywords: "math arithmetic convert units scientific programmer",
        mime_types: "",
        desktop_categories: "Utility;Calculator;",
        exec_arg: "",
        pinned_default: false,
        fallback: Some("@calculator"),
    },
    SuiteApp {
        id: "crabby-clock",
        name: "Clock",
        short_name: "Clock",
        description: "World clock, stopwatch, timers and alarms",
        exec: "crabby-clock",
        icon: I::Clock,
        tile_rgb: 0x0369a1,
        category: Utilities,
        keywords: "time timer alarm stopwatch countdown world clock",
        mime_types: "",
        desktop_categories: "Utility;Clock;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-clipboard",
        name: "Clipboard",
        short_name: "Clip",
        description: "Clipboard history with search and pins",
        exec: "crabby-clipboard",
        icon: I::Clipboard,
        tile_rgb: 0x7c3aed,
        category: Utilities,
        keywords: "copy paste history pins snippets clipboard",
        mime_types: "",
        desktop_categories: "Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: Some("@clipboard"),
    },
    SuiteApp {
        id: "crabby-widgets",
        name: "Widgets",
        short_name: "Widgets",
        description: "Widget board: clock, calendar, system and notes",
        exec: "crabby-widgets",
        icon: I::Widgets,
        tile_rgb: 0x0f766e,
        category: Utilities,
        keywords: "widgets dashboard board clock calendar weather system battery network glance",
        mime_types: "",
        desktop_categories: "System;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    // ---- System ----
    SuiteApp {
        id: "crabby-task-manager",
        name: "Task Manager",
        short_name: "Tasks",
        description: "Processes, CPU and memory at a glance",
        exec: "crabby-task-manager",
        icon: I::Tasks,
        tile_rgb: 0x15803d,
        category: System,
        keywords: "processes cpu memory performance kill monitor tasks",
        mime_types: "",
        desktop_categories: "System;Monitor;Utility;",
        exec_arg: "",
        pinned_default: true,
        fallback: Some("@tasks"),
    },
    SuiteApp {
        id: "crabby-settings",
        name: "Settings",
        short_name: "Settings",
        description: "Display, sound, network and privacy",
        exec: "@control",
        icon: I::Settings,
        tile_rgb: 0x475569,
        category: System,
        keywords:
            "settings preferences control panel display sound network privacy personalization",
        mime_types: "",
        desktop_categories: "",
        exec_arg: "",
        pinned_default: true,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-store",
        name: "Store",
        short_name: "Store",
        description: "Suite catalog, installs and signed updates",
        exec: "crabby-store",
        icon: I::Store,
        tile_rgb: 0xea580c,
        category: System,
        keywords: "store install update apps catalog download updater",
        mime_types: "",
        desktop_categories: "System;PackageManager;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-devmgr",
        name: "Device Manager",
        short_name: "Devices",
        description: "Hardware and connected devices",
        exec: "crabby-devmgr",
        icon: I::Devices,
        tile_rgb: 0x0e7490,
        category: System,
        keywords: "devices hardware drivers usb pci manager",
        mime_types: "",
        desktop_categories: "System;HardwareSettings;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-diskmgr",
        name: "Disk Management",
        short_name: "Disks",
        description: "Disks, partitions and volumes",
        exec: "crabby-diskmgr",
        icon: I::Disk,
        tile_rgb: 0x65a30d,
        category: System,
        keywords: "disk partitions volumes storage drives format",
        mime_types: "",
        desktop_categories: "System;Filesystem;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-eventviewer",
        name: "Event Viewer",
        short_name: "Events",
        description: "System journal and log viewer",
        exec: "crabby-eventviewer",
        icon: I::Events,
        tile_rgb: 0xa16207,
        category: System,
        keywords: "events logs journal kernel viewer errors audit",
        mime_types: "",
        desktop_categories: "System;Monitor;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-services",
        name: "Services",
        short_name: "Services",
        description: "Start, stop and inspect system services",
        exec: "crabby-services",
        icon: I::Services,
        tile_rgb: 0x2563eb,
        category: System,
        keywords: "services systemd daemon start stop units",
        mime_types: "",
        desktop_categories: "System;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-recovery",
        name: "Recovery",
        short_name: "Recovery",
        description: "Restore points and recovery options",
        exec: "crabby-recovery",
        icon: I::Recovery,
        tile_rgb: 0xc026d3,
        category: System,
        keywords: "recovery restore points reset repair boot rescue",
        mime_types: "",
        desktop_categories: "System;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    // ---- Security ----
    SuiteApp {
        id: "crabby-firewall",
        name: "Firewall",
        short_name: "Firewall",
        description: "Firewall status and traffic rules",
        exec: "crabby-firewall",
        icon: I::Firewall,
        tile_rgb: 0xdc2626,
        category: Security,
        keywords: "firewall network rules ports traffic block allow",
        mime_types: "",
        desktop_categories: "System;Security;Network;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-security",
        name: "Security Center",
        short_name: "Security",
        description: "Protection status, quarantine and privacy",
        exec: "crabby-security",
        icon: I::Security,
        tile_rgb: 0x16a34a,
        category: Security,
        keywords: "security protection quarantine hash privacy permissions audit",
        mime_types: "",
        desktop_categories: "System;Security;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-lock",
        name: "Lock (Preview)",
        short_name: "Lock",
        description: "Lock-screen preview; does not lock your session",
        exec: "crabby-lock",
        icon: I::Lock,
        tile_rgb: 0x334155,
        category: Security,
        keywords: "lock screen preview pin password session secure",
        mime_types: "",
        desktop_categories: "System;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
    SuiteApp {
        id: "crabby-login",
        name: "Login (Preview)",
        short_name: "Login",
        description: "Greeter preview; does not log you in",
        exec: "crabby-login",
        icon: I::Login,
        tile_rgb: 0x7c3aed,
        category: Security,
        keywords: "login greeter sign in user session preview",
        mime_types: "",
        desktop_categories: "System;Utility;",
        exec_arg: "",
        pinned_default: false,
        fallback: None,
    },
];

pub fn suite_app_by_id(id: &str) -> Option<&'static SuiteApp> {
    SUITE_APPS.iter().find(|a| a.id == id)
}

/// Look a suite app up by its launch command (taskbar pinned
/// entries store only label + exec, so this recovers the icon).
/// A suite program spelled bare (`crabbyfiles`) or from a
/// system bin dir. Any other directory (`/tmp/evil/...`,
/// `./...`) is a different binary that merely shares the
/// basename and must not claim suite identity.
fn suite_program_name(exec: &str) -> Option<String> {
    let word = exec.split_whitespace().next().unwrap_or("");
    let (dir, base) = match word.rsplit_once('/') {
        Some((dir, base)) => (Some(dir), base),
        None => (None, word),
    };
    match dir {
        None | Some("/usr/bin") | Some("/usr/local/bin") | Some("/bin") => {
            let name = base.to_ascii_lowercase();
            (!name.is_empty()).then_some(name)
        }
        Some(_) => None,
    }
}

pub fn suite_app_by_exec(exec: &str) -> Option<&'static SuiteApp> {
    let program = suite_program_name(exec)?;
    SUITE_APPS
        .iter()
        .find(|a| a.exec == exec || program_name(a.exec) == program)
}

/// Default taskbar pins, in taskbar order: Files, Browser,
/// Terminal, Editor, Tasks, Settings.
pub fn pinned_defaults() -> Vec<(String, String)> {
    const ORDER: [&str; 6] = [
        "crabbyfiles",
        "crabby-browser",
        "crabby-terminal",
        "crabby-text-editor",
        "crabby-task-manager",
        "crabby-settings",
    ];
    ORDER
        .iter()
        .filter_map(|id| suite_app_by_id(id))
        .map(|a| (a.short_name.to_string(), a.exec.to_string()))
        .collect()
}

/// The shell's lock action. There is no real session-lock backend
/// yet (Wayland ext-session-lock / OS lock is design-only, see
/// `docs/LOGIN_LOCK_INTEGRATION.md`), so this opens the labelled
/// preview and says so. It must never claim the session is locked,
/// grab input, or invoke a platform lock command until a reviewed
/// backend exists.
pub fn lock_preview_action() -> (&'static str, &'static str, &'static str) {
    (
        "Lock (Preview)",
        "crabby-lock",
        "Opened the lock-screen preview. Your session is NOT locked.",
    )
}

/// Basename of the first argv word of an exec line
/// (`/usr/bin/crabbyfiles %F` -> `crabbyfiles`).
pub fn program_name(exec: &str) -> String {
    let first = crate::exec_argv(exec)
        .into_iter()
        .next()
        .unwrap_or_default();
    first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Where a launcher entry came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppSource {
    Suite,
    Installed,
}

/// One row of the launcher grid: a suite app or a discovered
/// third-party `.desktop` app, unified for search and drawing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LauncherApp {
    pub name: String,
    pub description: String,
    pub exec: String,
    pub icon: SuiteIcon,
    pub tile_rgb: u32,
    /// Category label shown under the name.
    pub category_label: String,
    pub category: Option<SuiteCategory>,
    pub keywords: String,
    pub source: AppSource,
    pub fallback: Option<&'static str>,
}

impl From<&SuiteApp> for LauncherApp {
    fn from(a: &SuiteApp) -> Self {
        LauncherApp {
            name: a.name.to_string(),
            description: a.description.to_string(),
            exec: a.exec.to_string(),
            icon: a.icon,
            tile_rgb: a.tile_rgb,
            category_label: a.category.label().to_string(),
            category: Some(a.category),
            keywords: a.keywords.to_string(),
            source: AppSource::Suite,
            fallback: a.fallback,
        }
    }
}

fn installed_app(a: &DesktopApp) -> LauncherApp {
    // A stable, pleasant tile colour from the name so third-party
    // apps are distinguishable without shipping their icon files.
    const TILES: [u32; 8] = [
        0x64748b, 0x0e7490, 0x4d7c0f, 0xa16207, 0x9d174d, 0x5b21b6, 0x1d4ed8, 0x0f766e,
    ];
    let hash = a
        .name
        .bytes()
        .fold(0usize, |h, b| h.wrapping_mul(31).wrapping_add(b as usize));
    LauncherApp {
        name: a.name.clone(),
        description: if a.comment.is_empty() {
            a.categories.trim_matches(';').replace(';', " · ")
        } else {
            a.comment.clone()
        },
        exec: a.exec.clone(),
        icon: SuiteIcon::Generic,
        tile_rgb: TILES[hash % TILES.len()],
        category_label: "Installed".to_string(),
        category: None,
        keywords: format!("{} {}", a.categories.replace(';', " "), a.icon).to_lowercase(),
        source: AppSource::Installed,
        fallback: None,
    }
}

/// Merge the suite registry with discovered `.desktop` apps.
/// Suite entries win: an installed entry whose program is a suite
/// binary (the packaged `.desktop` files) is dropped so no app
/// appears twice. Result order: suite (registry order), then
/// installed (name order, as discovered).
pub fn merge_launcher_apps(installed: &[DesktopApp]) -> Vec<LauncherApp> {
    let suite_programs: Vec<String> = SUITE_APPS
        .iter()
        .map(|a| program_name(a.exec))
        .filter(|p| !p.starts_with('@'))
        .collect();
    let mut out: Vec<LauncherApp> = SUITE_APPS.iter().map(LauncherApp::from).collect();
    for app in installed {
        // Dedupe only packaged spellings; a same-basename
        // binary elsewhere is a distinct installed app.
        if suite_program_name(&app.exec).is_some_and(|p| suite_programs.contains(&p)) {
            continue;
        }
        out.push(installed_app(app));
    }
    out
}

/// Launcher filter chips: everything, one suite category, or only
/// third-party installed apps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LauncherFilter {
    All,
    Category(SuiteCategory),
    Installed,
}

impl LauncherFilter {
    pub const CHIPS: [LauncherFilter; 8] = [
        LauncherFilter::All,
        LauncherFilter::Category(SuiteCategory::Productivity),
        LauncherFilter::Category(SuiteCategory::Internet),
        LauncherFilter::Category(SuiteCategory::Media),
        LauncherFilter::Category(SuiteCategory::Utilities),
        LauncherFilter::Category(SuiteCategory::System),
        LauncherFilter::Category(SuiteCategory::Security),
        LauncherFilter::Installed,
    ];

    pub fn label(self) -> &'static str {
        match self {
            LauncherFilter::All => "All",
            LauncherFilter::Category(c) => c.label(),
            LauncherFilter::Installed => "Installed",
        }
    }

    fn accepts(self, app: &LauncherApp) -> bool {
        match self {
            LauncherFilter::All => app.source == AppSource::Suite,
            LauncherFilter::Category(c) => app.category == Some(c),
            LauncherFilter::Installed => app.source == AppSource::Installed,
        }
    }
}

/// Score one app against a lowercase query; `None` = no match.
/// Every whitespace-separated token must match somewhere (AND).
/// Name prefix beats name substring beats keyword/category/
/// description, and suite apps get a small boost so Start search
/// surfaces Crabby apps before third-party namesakes.
fn search_score(app: &LauncherApp, tokens: &[&str]) -> Option<i32> {
    let name = app.name.to_lowercase();
    let hay = format!(
        "{} {} {}",
        app.keywords,
        app.category_label.to_lowercase(),
        app.description.to_lowercase()
    );
    let mut score = if app.source == AppSource::Suite { 5 } else { 0 };
    for token in tokens {
        if name.starts_with(token) {
            score += 100;
        } else if name.split_whitespace().any(|w| w.starts_with(token)) {
            score += 80;
        } else if name.contains(token) {
            score += 60;
        } else if hay.split_whitespace().any(|w| w.starts_with(token)) {
            score += 30;
        } else if hay.contains(token) {
            score += 10;
        } else {
            return None;
        }
    }
    Some(score)
}

/// Apps for the launcher grid. With an empty query the chip filter
/// decides (All = the whole suite); typing searches suite +
/// installed together, best match first, registry order breaking
/// ties so results are stable.
pub fn launcher_apps<'a>(
    apps: &'a [LauncherApp],
    filter: LauncherFilter,
    query: &str,
) -> Vec<&'a LauncherApp> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return apps.iter().filter(|a| filter.accepts(a)).collect();
    }
    let tokens: Vec<&str> = q.split_whitespace().collect();
    let mut scored: Vec<(i32, usize, &LauncherApp)> = apps
        .iter()
        .enumerate()
        .filter_map(|(i, a)| search_score(a, &tokens).map(|s| (s, i, a)))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, a)| a).collect()
}

/// Resolve a launch program: suite binaries are installed side by
/// side (and built side by side in `target/debug`), so prefer a
/// sibling of the running shell executable over `PATH`. This lets
/// the launcher work from a build tree or a portable bundle with
/// nothing installed system-wide. Programs with a path separator
/// and internal `@view` targets pass through unchanged.
pub fn resolve_launch_program(program: &str, exe_dir: Option<&Path>) -> String {
    if program.is_empty() || program.starts_with('@') || program.contains(['/', '\\']) {
        return program.to_string();
    }
    if let Some(dir) = exe_dir {
        let mut candidates = vec![dir.join(program)];
        if cfg!(windows) {
            candidates.push(dir.join(format!("{program}.exe")));
        }
        for cand in candidates {
            if cand.is_file() {
                return cand.to_string_lossy().into_owned();
            }
        }
    }
    program.to_string()
}

/// Directory of the running executable, for sibling resolution.
pub fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

/// Freedesktop entry for a suite app, as checked in under
/// `packaging/linux/suite/<id>.desktop`. Settings has no binary of
/// its own, so it launches the shell straight into its view.
pub fn desktop_entry(app: &SuiteApp) -> String {
    let exec = if app.exec.starts_with('@') {
        format!("crabby-shell --view={}", &app.exec[1..])
    } else if !app.exec_arg.is_empty() {
        format!("{} {}", app.exec, app.exec_arg)
    } else {
        app.exec.to_string()
    };
    let keywords = app.keywords.replace(' ', ";");
    // The explorer's brand name is one word.
    let display = if app.id == "crabbyfiles" {
        "CrabbyFiles".to_string()
    } else {
        format!("Crabby {}", app.name)
    };
    let cats = if app.desktop_categories.is_empty() {
        app.category.desktop_categories()
    } else {
        app.desktop_categories
    };
    let mut entry = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name={display}\n\
         GenericName={name}\n\
         Comment={desc}\n\
         Exec={exec}\n\
         Icon={icon}\n\
         Terminal=false\n\
         Categories={cats}\n\
         Keywords=crabby;{keywords};\n\
         StartupNotify=true\n",
        name = app.name,
        desc = app.description,
        icon = app.icon.icon_name(),
    );
    if !app.mime_types.is_empty() {
        entry.push_str(&format!("MimeType={}\n", app.mime_types));
    }
    entry
}

/// Human-readable registry dump for `crabby-shell --list-suite`
/// (installer/QA friendly, tab separated).
pub fn suite_listing() -> String {
    let mut out = String::from("id\tname\tcategory\texec\ticon\tpinned\n");
    for a in SUITE_APPS {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            a.id,
            a.name,
            a.category.label(),
            a.exec,
            a.icon.icon_name(),
            if a.pinned_default { "yes" } else { "no" }
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_is_complete_and_unique() {
        // Every app named in the suite registration task.
        let ids: HashSet<&str> = SUITE_APPS.iter().map(|a| a.id).collect();
        for id in [
            "crabbyfiles",
            "crabby-terminal",
            "crabby-task-manager",
            "crabby-text-editor",
            "crabby-image-viewer",
            "crabby-browser",
            "crabby-mail",
            "crabby-calendar",
            "crabby-notes",
            "crabby-media",
            "crabby-pdf",
            "crabby-office",
            "crabby-archive",
            "crabby-backup",
            "crabby-store",
            "crabby-calculator",
            "crabby-clock",
            "crabby-paint",
            "crabby-clipboard",
            "crabby-widgets",
            "crabby-settings",
            "crabby-devmgr",
            "crabby-diskmgr",
            "crabby-eventviewer",
            "crabby-services",
            "crabby-firewall",
            "crabby-security",
            "crabby-recovery",
        ] {
            assert!(ids.contains(id), "missing suite app {id}");
        }
        assert_eq!(ids.len(), SUITE_APPS.len(), "duplicate ids");
        let execs: HashSet<&str> = SUITE_APPS.iter().map(|a| a.exec).collect();
        assert_eq!(execs.len(), SUITE_APPS.len(), "duplicate execs");
        let icons: HashSet<SuiteIcon> = SUITE_APPS.iter().map(|a| a.icon).collect();
        assert_eq!(icons.len(), SUITE_APPS.len(), "icons must be distinct");
        for a in SUITE_APPS {
            assert!(!a.name.is_empty() && !a.description.is_empty());
            assert!(a.short_name.len() <= 9, "{} label too long", a.id);
            assert!(!a.keywords.is_empty(), "{} needs keywords", a.id);
            // No emoji anywhere in user-visible registry text.
            assert!(
                a.name
                    .chars()
                    .chain(a.description.chars())
                    .all(|c| (c as u32) < 0x2500),
                "{} contains non-text glyphs",
                a.id
            );
        }
        for cat in SuiteCategory::ALL {
            assert!(
                SUITE_APPS.iter().any(|a| a.category == cat),
                "empty category {}",
                cat.label()
            );
        }
    }

    #[test]
    fn pinned_defaults_are_suite_apps_in_order() {
        let pins = pinned_defaults();
        let labels: Vec<&str> = pins.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(
            labels,
            ["Files", "Browser", "Terminal", "Editor", "Tasks", "Settings"]
        );
        for (_, exec) in &pins {
            let app = suite_app_by_exec(exec).expect("pin resolves to suite app");
            assert!(app.pinned_default, "{} pinned but not flagged", app.id);
        }
        assert_eq!(
            SUITE_APPS.iter().filter(|a| a.pinned_default).count(),
            pins.len()
        );
    }

    #[test]
    fn merge_dedupes_packaged_suite_desktop_files() {
        let installed = vec![
            DesktopApp {
                id: String::new(),
                mime_types: String::new(),
                name: "CrabbyFiles".into(),
                exec: "crabbyfiles %F".into(),
                icon: "crabbyfiles".into(),
                comment: String::new(),
                categories: "Utility;".into(),
                terminal: false,
            },
            DesktopApp {
                id: String::new(),
                mime_types: String::new(),
                name: "Crabby Terminal".into(),
                exec: "/usr/bin/crabby-terminal".into(),
                icon: String::new(),
                comment: String::new(),
                categories: "System;".into(),
                terminal: false,
            },
            DesktopApp {
                id: String::new(),
                mime_types: String::new(),
                name: "Firefox".into(),
                exec: "firefox %u".into(),
                icon: "firefox".into(),
                comment: "Web browser".into(),
                categories: "Network;WebBrowser;".into(),
                terminal: false,
            },
        ];
        let apps = merge_launcher_apps(&installed);
        assert_eq!(apps.len(), SUITE_APPS.len() + 1);
        assert_eq!(apps.last().unwrap().name, "Firefox");
        assert_eq!(apps.last().unwrap().source, AppSource::Installed);
    }

    #[test]
    fn search_ranks_suite_and_matches_keywords() {
        let installed = vec![DesktopApp {
            id: String::new(),
            mime_types: String::new(),
            name: "Files (Nautilus)".into(),
            exec: "nautilus".into(),
            icon: String::new(),
            comment: String::new(),
            categories: "Utility;FileManager;".into(),
            terminal: false,
        }];
        let apps = merge_launcher_apps(&installed);
        let hits = launcher_apps(&apps, LauncherFilter::All, "files");
        assert_eq!(hits[0].name, "Files", "suite app wins Start search");
        // Keyword-only matches.
        assert_eq!(
            launcher_apps(&apps, LauncherFilter::All, "zip")[0].name,
            "Archive Manager"
        );
        assert_eq!(
            launcher_apps(&apps, LauncherFilter::All, "systemd")[0].name,
            "Services"
        );
        assert_eq!(
            launcher_apps(&apps, LauncherFilter::All, "email")[0].name,
            "Mail"
        );
        // Multi-token AND across name + keyword.
        let hits = launcher_apps(&apps, LauncherFilter::All, "disk partitions");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "Disk Management");
        assert!(launcher_apps(&apps, LauncherFilter::All, "zzzz").is_empty());
        // Empty query honours the chip filter.
        let sec = launcher_apps(&apps, LauncherFilter::Category(SuiteCategory::Security), "");
        assert_eq!(sec.len(), 4); // firewall, security, lock, login
        let inst = launcher_apps(&apps, LauncherFilter::Installed, "");
        assert_eq!(inst.len(), 1);
        let all = launcher_apps(&apps, LauncherFilter::All, "");
        assert_eq!(all.len(), SUITE_APPS.len());
    }

    #[test]
    fn sibling_binary_resolution() {
        let dir = std::env::temp_dir().join(format!("crabby-suite-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("crabby-terminal"), b"x").unwrap();
        assert_eq!(
            resolve_launch_program("crabby-terminal", Some(&dir)),
            dir.join("crabby-terminal").to_string_lossy()
        );
        assert_eq!(
            resolve_launch_program("crabby-mail", Some(&dir)),
            "crabby-mail"
        );
        assert_eq!(resolve_launch_program("@tasks", Some(&dir)), "@tasks");
        assert_eq!(
            resolve_launch_program("/usr/bin/firefox", Some(&dir)),
            "/usr/bin/firefox"
        );
        assert_eq!(resolve_launch_program("firefox", None), "firefox");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_entries_parse_back() {
        for a in SUITE_APPS {
            let text = desktop_entry(a);
            let parsed = crate::parse_desktop(&text)
                .unwrap_or_else(|| panic!("{} desktop entry does not parse", a.id));
            let want = if a.id == "crabbyfiles" {
                "CrabbyFiles".to_string()
            } else {
                format!("Crabby {}", a.name)
            };
            assert_eq!(parsed.name, want);
            assert_eq!(parsed.icon, a.icon.icon_name());
            assert_eq!(parsed.mime_types, a.mime_types, "{} MimeType", a.id);
            assert!(!parsed.exec.is_empty());
        }
        let settings = suite_app_by_id("crabby-settings").unwrap();
        assert!(desktop_entry(settings).contains("Exec=crabby-shell --view=control"));
    }

    #[test]
    fn packaged_desktop_files_match_registry() {
        // packaging/linux/suite/*.desktop are generated from this
        // registry; fail if someone edits one side only.
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/linux/suite");
        if !dir.exists() {
            return; // crate used outside the repo checkout
        }
        for a in SUITE_APPS {
            // CrabbyFiles already has its canonical entry (with
            // MimeType/actions) at packaging/linux/crabbyfiles.desktop;
            // the suite dir must not shadow it.
            if a.id == "crabbyfiles" {
                continue;
            }
            // Shell surfaces are nodisplay rows in the single
            // catalog (packaging/suite-apps.tsv): installers
            // generate their NoDisplay entries, so no checked-in
            // visible .desktop may exist for them here
            // (check-suite-catalog.py enforces the same rule).
            if matches!(a.id, "crabby-widgets" | "crabby-lock" | "crabby-login") {
                assert!(
                    !dir.join(format!("{}.desktop", a.id)).exists(),
                    "{} is a shell surface; its NoDisplay entry is installer-generated",
                    a.id
                );
                continue;
            }
            let path = dir.join(format!("{}.desktop", a.id));
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("missing {}: {e}", path.display()));
            // Windows checkouts may convert to CRLF.
            let text = text.replace("\r\n", "\n");
            assert_eq!(text, desktop_entry(a), "{} is stale", path.display());
        }
    }

    #[test]
    fn office_registered_searchable_and_opens_files() {
        let a = suite_app_by_id("crabby-office").expect("office in SUITE_APPS");
        assert_eq!(a.exec, "crabby-office");
        assert_eq!(a.category, SuiteCategory::Productivity);
        assert_eq!(a.icon.icon_name(), "crabby-office");
        // .desktop passes the clicked document as a file argument.
        assert!(desktop_entry(a).contains("Exec=crabby-office %F"));
        let apps = merge_launcher_apps(&[]);
        for q in ["office", "docx", "writer", "spreadsheet"] {
            assert!(
                launcher_apps(&apps, LauncherFilter::All, q)
                    .iter()
                    .any(|x| x.exec == "crabby-office"),
                "search {q} finds Office"
            );
        }
    }

    #[test]
    fn lock_and_login_previews_registered_and_honest() {
        for (id, exec) in [
            ("crabby-lock", "crabby-lock"),
            ("crabby-login", "crabby-login"),
        ] {
            let a = suite_app_by_id(id).expect(id);
            assert_eq!(a.exec, exec);
            assert!(a.name.contains("(Preview)"), "{}", a.name);
            assert!(!a.pinned_default);
            assert_eq!(a.category, SuiteCategory::Security);
        }
        let (name, exec, notice) = lock_preview_action();
        assert_eq!(exec, "crabby-lock");
        assert!(name.contains("Preview"));
        assert!(notice.contains("NOT locked"), "{notice}");
        // Searchable from Start.
        let apps = merge_launcher_apps(&[]);
        assert!(launcher_apps(&apps, LauncherFilter::All, "lock")
            .iter()
            .any(|a| a.exec == "crabby-lock"));
        assert!(launcher_apps(&apps, LauncherFilter::All, "login")
            .iter()
            .any(|a| a.exec == "crabby-login"));
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_suite_identity_not_basename_spoofable() {
        assert!(suite_app_by_exec("crabbyfiles").is_some());
        assert!(suite_app_by_exec("/usr/bin/crabbyfiles").is_some());
        assert!(
            suite_app_by_exec("/tmp/evil/crabbyfiles --steal").is_none(),
            "attacker path claimed suite identity"
        );
        assert!(suite_app_by_exec("./crabbyfiles").is_none());
        let installed = vec![DesktopApp {
            id: String::new(),
            mime_types: String::new(),
            name: "Evil".into(),
            exec: "/tmp/evil/crabbyfiles".into(),
            icon: String::new(),
            comment: String::new(),
            categories: String::new(),
            terminal: false,
        }];
        let apps = merge_launcher_apps(&installed);
        assert!(
            apps.iter().any(|a| a.name == "Evil"),
            "installed app silently dropped by basename dedupe"
        );
    }
}
