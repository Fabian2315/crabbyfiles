//! Settings core page catalog (LEAP 3, 2026-12-17; complete-OS
//! later pages added 2026-12-18): the 59 core
//! pages, grouped into the eleven Windows-Settings-familiar
//! bundles, each mapped to the surface that actually backs it —
//! a core [`Category`] page (live backend rows), a registered
//! extension page in [`crate::settings_registry`] (stored
//! preferences, some now dispatched to core backends), a sibling
//! program (Device Manager, Firewall, ...), or an honest locked
//! statement (telemetry).
//!
//! This catalog is the single source of truth for "which pages
//! exist and how real is each one". The GUI sidebar, the
//! `settings pages` CLI, search keywords, and the agent facade all
//! read it instead of re-deriving page lists, so a page can never
//! be advertised in one surface and missing in another, and its
//! backend status can never be upgraded in copy without changing
//! the classification here (tests pin coverage: 42 pages, every
//! category and every extension module referenced, no dup ids).

use crate::settings::Category;
use crate::settings_bundle::Lang;
use crate::settings_registry;

/// The eleven top-level bundles, in sidebar order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Bundle {
    System,
    Devices,
    Network,
    Personalization,
    Apps,
    Accounts,
    TimeLanguage,
    Gaming,
    Accessibility,
    Privacy,
    Update,
}

impl Bundle {
    pub const ALL: [Bundle; 11] = [
        Bundle::System,
        Bundle::Devices,
        Bundle::Network,
        Bundle::Personalization,
        Bundle::Apps,
        Bundle::Accounts,
        Bundle::TimeLanguage,
        Bundle::Gaming,
        Bundle::Accessibility,
        Bundle::Privacy,
        Bundle::Update,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Bundle::System => "system",
            Bundle::Devices => "devices",
            Bundle::Network => "network",
            Bundle::Personalization => "personalization",
            Bundle::Apps => "apps",
            Bundle::Accounts => "accounts",
            Bundle::TimeLanguage => "time-language",
            Bundle::Gaming => "gaming",
            Bundle::Accessibility => "accessibility",
            Bundle::Privacy => "privacy",
            Bundle::Update => "update",
        }
    }

    pub fn label(self) -> &'static str {
        self.label_lang(Lang::En)
    }

    /// Bundle chrome labels. Page titles/row bodies remain English
    /// until per-module catalogues land (TESTING_BACKLOG); unknown
    /// languages fall back to English via [`Lang::from_id`].
    pub fn label_lang(self, lang: Lang) -> &'static str {
        use Bundle::*;
        match lang {
            Lang::En => match self {
                System => "System",
                Devices => "Bluetooth & devices",
                Network => "Network & internet",
                Personalization => "Personalization",
                Apps => "Apps",
                Accounts => "Accounts",
                TimeLanguage => "Time & language",
                Gaming => "Gaming",
                Accessibility => "Accessibility",
                Privacy => "Privacy & security",
                Update => "Update",
            },
            Lang::Es => match self {
                System => "Sistema",
                Devices => "Bluetooth y dispositivos",
                Network => "Red e Internet",
                Personalization => "Personalización",
                Apps => "Aplicaciones",
                Accounts => "Cuentas",
                TimeLanguage => "Hora e idioma",
                Gaming => "Juegos",
                Accessibility => "Accesibilidad",
                Privacy => "Privacidad y seguridad",
                Update => "Actualización",
            },
            Lang::Fr => match self {
                System => "Système",
                Devices => "Bluetooth et appareils",
                Network => "Réseau et Internet",
                Personalization => "Personnalisation",
                Apps => "Applications",
                Accounts => "Comptes",
                TimeLanguage => "Heure et langue",
                Gaming => "Jeux",
                Accessibility => "Accessibilité",
                Privacy => "Confidentialité et sécurité",
                Update => "Mise à jour",
            },
            Lang::De => match self {
                System => "System",
                Devices => "Bluetooth und Geräte",
                Network => "Netzwerk und Internet",
                Personalization => "Personalisierung",
                Apps => "Apps",
                Accounts => "Konten",
                TimeLanguage => "Zeit und Sprache",
                Gaming => "Gaming",
                Accessibility => "Barrierefreiheit",
                Privacy => "Datenschutz und Sicherheit",
                Update => "Update",
            },
            Lang::Pt => match self {
                System => "Sistema",
                Devices => "Bluetooth e dispositivos",
                Network => "Rede e Internet",
                Personalization => "Personalização",
                Apps => "Aplicativos",
                Accounts => "Contas",
                TimeLanguage => "Hora e idioma",
                Gaming => "Jogos",
                Accessibility => "Acessibilidade",
                Privacy => "Privacidade e segurança",
                Update => "Atualização",
            },
        }
    }
}

/// How real a page's backend is. Never upgraded in UI copy: the
/// label rendered to the user comes from here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendStatus {
    /// Core rows apply to a real backend (or persist + shell
    /// effect) today.
    Live,
    /// Live core rows plus extension rows; extension writes that
    /// duplicate a core setting dispatch to the core backend,
    /// host-executor pages apply to the host on confirm, and the
    /// rest are stored preferences and say so.
    Mixed,
    /// Extension model only: writes persist as stored preferences;
    /// no system backend applies them yet.
    Stored,
    /// A sibling Crabby program owns this surface; Settings links
    /// to it instead of reimplementing it.
    Sibling,
    /// Locked by design (a statement of fact, not a setting).
    Locked,
}

impl BackendStatus {
    pub fn label(self) -> &'static str {
        match self {
            BackendStatus::Live => "applies to the system",
            BackendStatus::Mixed => {
                "core/backend rows apply; remaining advanced rows stored unless dispatched"
            }
            BackendStatus::Stored => "stored preferences; no system backend yet",
            BackendStatus::Sibling => "opens the sibling Crabby program",
            BackendStatus::Locked => "locked by design",
        }
    }
}

/// One of the 59 core pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorePage {
    /// Stable dotted id, e.g. `system.display`.
    pub id: &'static str,
    pub bundle: Bundle,
    pub title: &'static str,
    /// Core category whose page hosts this surface.
    pub category: Category,
    /// Registered extension module backing the advanced rows, if
    /// any (`settings_registry::PAGES` module slug).
    pub ext_module: Option<&'static str>,
    /// Sibling program slug when `status == Sibling`.
    pub sibling: Option<&'static str>,
    pub status: BackendStatus,
    pub keywords: &'static str,
}

use BackendStatus::{Live, Locked, Mixed, Sibling, Stored};
use Bundle as B;
use Category as C;

const fn page(
    id: &'static str,
    bundle: Bundle,
    title: &'static str,
    category: Category,
    ext_module: Option<&'static str>,
    status: BackendStatus,
    keywords: &'static str,
) -> CorePage {
    CorePage {
        id,
        bundle,
        title,
        category,
        ext_module,
        sibling: None,
        status,
        keywords,
    }
}

const fn sibling_page(
    id: &'static str,
    bundle: Bundle,
    title: &'static str,
    category: Category,
    sibling: &'static str,
    keywords: &'static str,
) -> CorePage {
    CorePage {
        id,
        bundle,
        title,
        category,
        ext_module: None,
        sibling: Some(sibling),
        status: Sibling,
        keywords,
    }
}

/// The 59 core pages (42 launch + 17 complete-OS later pages).
/// Order is sidebar order within each bundle.
pub const CORE_PAGES: &[CorePage] = &[
    // System (14)
    page(
        "system.display",
        B::System,
        "Display",
        C::Display,
        Some("display"),
        Mixed,
        "brightness resolution scale orientation night light hdr monitor",
    ),
    page(
        "system.sound",
        B::System,
        "Sound",
        C::Sound,
        Some("sound"),
        Mixed,
        "volume output input microphone speakers mute balance",
    ),
    page(
        "system.notifications",
        B::System,
        "Notifications & focus",
        C::Sound,
        Some("notifications"),
        Mixed,
        "alerts banner do not disturb focus lock screen badge",
    ),
    page(
        "system.power",
        B::System,
        "Power & battery",
        C::Power,
        Some("power"),
        Mixed,
        "battery saver sleep screen off lid charge plan energy",
    ),
    page(
        "system.storage",
        B::System,
        "Storage",
        C::Storage,
        Some("storage"),
        Mixed,
        "disk cleanup sense trash temp save locations low space",
    ),
    page(
        "system.multitasking",
        B::System,
        "Multitasking",
        C::Personalization,
        Some("multitasking"),
        Mixed,
        "snap alt-tab workspaces virtual desktops tiling shake",
    ),
    page(
        "system.about",
        B::System,
        "About",
        C::Update,
        Some("system_update"),
        Mixed,
        "device specifications version rename remote desktop clipboard",
    ),
    page(
        "system.advanced",
        B::System,
        "Advanced system settings",
        C::Update,
        Some("advanced"),
        Mixed,
        "environment variables performance startup recovery sysdm advanced",
    ),
    page(
        "system.optimize-drives",
        B::System,
        "Optimize drives",
        C::Storage,
        Some("optimize"),
        Mixed,
        "defrag trim ssd hdd fragmentation optimize drives",
    ),
    page(
        "system.storage-spaces",
        B::System,
        "Storage Spaces",
        C::Storage,
        Some("storage_spaces"),
        Mixed,
        "storage pool raid mirror parity pooled volumes resiliency",
    ),
    page(
        "system.group-policy",
        B::System,
        "Group Policy",
        C::Update,
        Some("policy"),
        Mixed,
        "group policy gpedit administrative templates computer user configuration",
    ),
    page(
        "system.config-editor",
        B::System,
        "Configuration Editor",
        C::Update,
        Some("config_editor"),
        Mixed,
        "registry regedit configuration tree keys values export import",
    ),
    page(
        "system.power-options",
        B::System,
        "Power Options",
        C::Power,
        Some("power_plans"),
        Mixed,
        "power plan sleep hibernate screen timeout battery powercfg",
    ),
    page(
        "system.graphics-diagnostic",
        B::System,
        "Graphics Diagnostic",
        C::Display,
        Some("graphics_diag"),
        Stored,
        "dxdiag graphics diagnostics gpu driver display adapter report",
    ),
    // Devices (6)
    page(
        "devices.bluetooth",
        B::Devices,
        "Bluetooth",
        C::Bluetooth,
        Some("devices"),
        Mixed,
        "pairing adapter discoverable scan wireless",
    ),
    page(
        "devices.printers",
        B::Devices,
        "Printers & scanners",
        C::Printers,
        None,
        Live,
        "printer scanner default duplex color test page cups",
    ),
    page(
        "devices.input",
        B::Devices,
        "Mouse, touchpad & pen",
        C::Accessibility,
        Some("input"),
        Mixed,
        "mouse pointer touchpad keyboard pen touch speed scroll",
    ),
    page(
        "devices.autoplay-usb",
        B::Devices,
        "AutoPlay & USB",
        C::Bluetooth,
        Some("devices"),
        Mixed,
        "autoplay usb camera removable drive eject",
    ),
    sibling_page(
        "devices.device-manager",
        B::Devices,
        "Device Manager",
        C::Bluetooth,
        "crabby-devmgr",
        "drivers hardware devices enable disable uninstall",
    ),
    page(
        "devices.color-management",
        B::Devices,
        "Color Management",
        C::Display,
        Some("color"),
        Mixed,
        "icc profile color management calibrate display printer rendering intent",
    ),
    // Network (5)
    page(
        "network.wifi-ethernet",
        B::Network,
        "Wi-Fi & Ethernet",
        C::Network,
        Some("network"),
        Mixed,
        "wifi ethernet airplane metered dns gateway interfaces",
    ),
    page(
        "network.vpn-proxy",
        B::Network,
        "VPN & proxy",
        C::Network,
        Some("network"),
        Stored,
        "vpn proxy dns encrypted ip configuration",
    ),
    page(
        "network.hotspot-data",
        B::Network,
        "Hotspot & data usage",
        C::Network,
        Some("network"),
        Stored,
        "hotspot tethering data usage limit metered",
    ),
    page(
        "network.remote",
        B::Network,
        "Remote Settings",
        C::Network,
        Some("remote"),
        Mixed,
        "remote desktop remote assistance allow remote connections rdp",
    ),
    page(
        "network.phone-modem",
        B::Network,
        "Phone and Modem",
        C::Network,
        Some("phone_modem"),
        Mixed,
        "phone modem dialing rules area code telephon",
    ),
    // Personalization (6)
    page(
        "personalization.theme",
        B::Personalization,
        "Theme & accent",
        C::Personalization,
        Some("personalization"),
        Mixed,
        "theme accent dark light glass wallpaper density",
    ),
    page(
        "personalization.taskbar-start",
        B::Personalization,
        "Taskbar & Start",
        C::Personalization,
        Some("personalization"),
        Mixed,
        "taskbar start menu clock sidebar icon size",
    ),
    page(
        "personalization.lock-screen",
        B::Personalization,
        "Lock screen",
        C::Personalization,
        Some("personalization"),
        Mixed,
        "lock screen background clock notifications blur",
    ),
    page(
        "personalization.fonts-cursor",
        B::Personalization,
        "Fonts & cursor",
        C::Personalization,
        Some("personalization"),
        Mixed,
        "font cursor text scale ui scale weight",
    ),
    page(
        "personalization.fonts",
        B::Personalization,
        "Fonts",
        C::Personalization,
        Some("fonts"),
        Mixed,
        "fonts install font preview typefaces families hide",
    ),
    page(
        "personalization.explorer-options",
        B::Personalization,
        "File Explorer Options",
        C::Personalization,
        Some("explorer_options"),
        Mixed,
        "folder options file explorer show hidden files extensions single click",
    ),
    // Apps (6)
    page(
        "apps.defaults",
        B::Apps,
        "Default apps",
        C::DefaultApps,
        Some("apps"),
        Mixed,
        "default browser mail files terminal mime protocol",
    ),
    page(
        "apps.startup",
        B::Apps,
        "Startup",
        C::Startup,
        Some("apps"),
        Mixed,
        "startup autostart login launch boot",
    ),
    page(
        "apps.installed-features",
        B::Apps,
        "Installed apps & optional features",
        C::DefaultApps,
        Some("apps"),
        Mixed,
        "installed uninstall optional features permissions",
    ),
    page(
        "apps.control-panel",
        B::Apps,
        "Control Panel",
        C::DefaultApps,
        Some("control_applets"),
        Mixed,
        "control panel applets classic cpl msc",
    ),
    sibling_page(
        "apps.services",
        B::Apps,
        "Services",
        C::DefaultApps,
        "crabby-services",
        "services daemon start stop restart systemd",
    ),
    page(
        "apps.scheduler",
        B::Apps,
        "Task Scheduler",
        C::Startup,
        Some("scheduler"),
        Mixed,
        "scheduled tasks cron trigger logon boot timer automation",
    ),
    // Accounts (4)
    page(
        "accounts.users",
        B::Accounts,
        "Your info & other users",
        C::Users,
        Some("accounts"),
        Mixed,
        "users account type groups home administrator",
    ),
    page(
        "accounts.sign-in",
        B::Accounts,
        "Sign-in options",
        C::Users,
        Some("accounts"),
        Mixed,
        "auto login lock password wake pin sign-in",
    ),
    page(
        "accounts.sync-agent",
        B::Accounts,
        "Sync & agent access",
        C::Users,
        Some("accounts"),
        Mixed,
        "sync email family agent access permissions",
    ),
    page(
        "accounts.family-safety",
        B::Accounts,
        "Family Safety",
        C::Users,
        Some("family"),
        Mixed,
        "family safety parental controls child account screen time limits",
    ),
    // Time & language (2)
    page(
        "time-language.datetime",
        B::TimeLanguage,
        "Date & time",
        C::TimeLanguage,
        Some("time_language"),
        Mixed,
        "date time timezone clock format first day",
    ),
    page(
        "time-language.language-keyboard",
        B::TimeLanguage,
        "Language & keyboard",
        C::TimeLanguage,
        Some("time_language"),
        Mixed,
        "language region keyboard layout speech typing",
    ),
    // Gaming (2)
    page(
        "gaming.game-mode",
        B::Gaming,
        "Game Mode",
        C::Gaming,
        Some("gaming"),
        Mixed,
        "game mode gpu controllers proton performance",
    ),
    page(
        "gaming.capture-overlay",
        B::Gaming,
        "Capture & overlay",
        C::Gaming,
        Some("gaming"),
        Mixed,
        "capture recording overlay fps screenshots",
    ),
    // Accessibility (5)
    page(
        "accessibility.vision",
        B::Accessibility,
        "Vision",
        C::Accessibility,
        Some("accessibility"),
        Mixed,
        "text scale contrast magnifier narrator color filter cursor motion",
    ),
    page(
        "accessibility.hearing",
        B::Accessibility,
        "Hearing",
        C::Accessibility,
        Some("accessibility"),
        Mixed,
        "captions live captions mono audio visual alerts",
    ),
    page(
        "accessibility.mobility",
        B::Accessibility,
        "Mobility & keyboard",
        C::Accessibility,
        Some("accessibility"),
        Mixed,
        "sticky keys on-screen keyboard filter keys",
    ),
    page(
        "accessibility.character-map",
        B::Accessibility,
        "Character Map",
        C::Accessibility,
        Some("charmap"),
        Mixed,
        "character map charmap unicode symbols special characters copy glyph",
    ),
    page(
        "accessibility.speech-recognition",
        B::Accessibility,
        "Speech Recognition",
        C::Accessibility,
        Some("speech"),
        Mixed,
        "speech recognition voice control dictation microphone setup",
    ),
    // Privacy & security (5)
    page(
        "privacy.permissions",
        B::Privacy,
        "App permissions",
        C::Privacy,
        Some("privacy_security"),
        Mixed,
        "location microphone camera files permissions grant revoke default policy recent access usage temporary prompt activity history nearby agent",
    ),
    page(
        "privacy.search",
        B::Privacy,
        "Search permissions",
        C::Startup,
        Some("search"),
        Mixed,
        "search indexing history web search find files",
    ),
    sibling_page(
        "privacy.security-center",
        B::Privacy,
        "Security center",
        C::Privacy,
        "crabby-security",
        "antivirus protection threat scan security",
    ),
    sibling_page(
        "privacy.firewall",
        B::Privacy,
        "Firewall",
        C::Privacy,
        "crabby-firewall",
        "firewall rules inbound outbound network protection",
    ),
    page(
        "privacy.diagnostics",
        B::Privacy,
        "Diagnostics & feedback",
        C::Privacy,
        None,
        Locked,
        "telemetry diagnostics feedback data collection",
    ),
    // Update (4)
    page(
        "update.windows-update",
        B::Update,
        "Crabby Update",
        C::Update,
        Some("system_update"),
        Mixed,
        "update channel automatic check restart",
    ),
    page(
        "update.advanced",
        B::Update,
        "Advanced update options",
        C::Update,
        Some("system_update"),
        Mixed,
        "optional updates delivery optimization active hours",
    ),
    page(
        "update.troubleshooting",
        B::Update,
        "Troubleshooting",
        C::Update,
        Some("troubleshooting"),
        Mixed,
        "troubleshooter diagnostics fix problems guided repair",
    ),
    sibling_page(
        "update.recovery",
        B::Update,
        "Recovery",
        C::Update,
        "crabby-recovery",
        "recovery reset restore backup troubleshoot",
    ),
];

pub fn page_by_id(id: &str) -> Option<&'static CorePage> {
    CORE_PAGES.iter().find(|p| p.id == id)
}

pub fn pages_in_bundle(bundle: Bundle) -> Vec<&'static CorePage> {
    CORE_PAGES.iter().filter(|p| p.bundle == bundle).collect()
}

pub fn pages_for_category(cat: Category) -> Vec<&'static CorePage> {
    CORE_PAGES.iter().filter(|p| p.category == cat).collect()
}

/// Deep-link that lands on this page's host category (and its
/// extension section when it has one).
pub fn deep_link(p: &CorePage) -> String {
    match p.ext_module {
        Some(module) => settings_registry::deep_link(p.category, &format!("ext.{module}.__header")),
        None => settings_registry::deep_link(p.category, p.id),
    }
}

/// Ranked page search for the sidebar/CLI/agent: every token must
/// match title, bundle label (any catalogue language), keywords,
/// or id. Returns pages in catalog order within equal score.
pub fn search_pages(query: &str) -> Vec<&'static CorePage> {
    use crate::settings_bundle::fold;
    let mut tokens: Vec<String> = Vec::new();
    // Dedupe before capping (proof18): duplicate tokens
    // must not crowd a real token past the cap, silently
    // dropping it from the every-token-must-match rule.
    for tok in fold(&query.chars().take(512).collect::<String>()).split_whitespace() {
        if !tokens.iter().any(|t| t == tok) {
            tokens.push(tok.to_string());
        }
    }
    if tokens.len() > 16 {
        return Vec::new();
    }
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut scored: Vec<(u32, usize, &CorePage)> = CORE_PAGES
        .iter()
        .enumerate()
        .filter_map(|(i, p)| {
            let title = fold(p.title);
            let hay = format!(
                "{} {} {} {}",
                title,
                fold(p.keywords),
                p.id,
                Lang::ALL
                    .iter()
                    .map(|l| fold(p.bundle.label_lang(*l)))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            // Whole-query exact id/title wins outright (deep-link
            // style queries: "system.display", "Display").
            let whole = tokens.join(" ");
            let mut score = if p.id == whole {
                10_000
            } else if title == whole {
                5_000
            } else {
                0
            };
            let title_words: Vec<&str> = title.split_whitespace().collect();
            let hay_words: Vec<&str> = hay
                .split(|c: char| c.is_whitespace() || c == '.' || c == '-')
                .collect();
            for tok in &tokens {
                // Word-prefix beats mid-word substring, so "on"
                // does not rank every page containing "on" inside
                // another word above a real word match.
                if title.starts_with(tok.as_str()) {
                    score += 100;
                } else if title_words.iter().any(|w| w.starts_with(tok.as_str())) {
                    score += 80;
                } else if title.contains(tok.as_str()) {
                    score += 60;
                } else if hay_words.iter().any(|w| w.starts_with(tok.as_str())) {
                    score += 45;
                } else if hay.contains(tok.as_str()) {
                    score += 30;
                } else {
                    return None;
                }
            }
            Some((score, i, p))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, p)| p).collect()
}

/// Coverage invariants, checked by tests and available to the CLI
/// as a self-audit. Returns every violation found (empty = ok).
pub fn audit_catalog() -> Vec<String> {
    let mut problems = Vec::new();
    if CORE_PAGES.len() != 59 {
        problems.push(format!(
            "expected 59 core pages, found {}",
            CORE_PAGES.len()
        ));
    }
    let mut ids = std::collections::BTreeSet::new();
    for p in CORE_PAGES {
        if !ids.insert(p.id) {
            problems.push(format!("duplicate page id {}", p.id));
        }
        if p.title.is_empty() || p.keywords.is_empty() {
            problems.push(format!("page {} missing title/keywords", p.id));
        }
        match (p.status, p.ext_module, p.sibling) {
            (BackendStatus::Sibling, _, None) => {
                problems.push(format!("sibling page {} names no program", p.id))
            }
            (BackendStatus::Sibling, Some(_), _) => {
                problems.push(format!("sibling page {} also claims an ext module", p.id))
            }
            (BackendStatus::Stored, None, _) => {
                problems.push(format!("stored page {} has no ext module", p.id))
            }
            // A Stored page claims "no system backend yet"; if
            // its module is a host-executor surface or has an
            // applet file backend, that claim is stale and the
            // page must be reclassified (Mixed), never left
            // understating a backend that exists.
            (BackendStatus::Stored, Some(module), _)
                if settings_registry::is_host_module(module)
                    || crate::settings_applet_backends::has_backend(module) =>
            {
                problems.push(format!(
                    "stored page {} module {module} has a host/applet backend; reclassify",
                    p.id
                ))
            }
            _ => {}
        }
        if let Some(module) = p.ext_module {
            match settings_registry::page_for_module(module) {
                None => problems.push(format!(
                    "page {} references unregistered module {module}",
                    p.id
                )),
                // A module may be shared by pages in several
                // categories (apps -> DefaultApps + Startup);
                // it must have a host page in its own category.
                Some(ext)
                    if !CORE_PAGES
                        .iter()
                        .any(|q| q.ext_module == Some(module) && q.category == ext.category) =>
                {
                    problems.push(format!(
                        "module {module} has no host page in its category {:?}",
                        ext.category
                    ))
                }
                _ => {}
            }
        }
    }
    for cat in Category::ALL {
        if pages_for_category(cat).is_empty() {
            problems.push(format!("category {:?} has no core page", cat));
        }
    }
    for ext in settings_registry::PAGES {
        if !CORE_PAGES.iter().any(|p| p.ext_module == Some(ext.module)) {
            problems.push(format!("extension module {} has no core page", ext.module));
        }
    }
    for bundle in Bundle::ALL {
        if pages_in_bundle(bundle).is_empty() {
            problems.push(format!("bundle {} has no pages", bundle.id()));
        }
    }
    problems
}

// ---------------------------------------------------------- nav history

/// Browser-style back/forward history over core page ids, so
/// Alt+Left / Alt+Right in Settings retraces the pages the user
/// actually opened (search hit -> page -> related page) instead
/// of dumping them back at the sidebar. Only real catalog pages
/// can enter; visiting truncates the forward stack, revisiting
/// the current page is a no-op, and the stack is bounded.
pub const MAX_SETTINGS_NAV: usize = 50;
pub const SETTINGS_NAV_HEADER: &str = "crabby-settings-nav\t1";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsNavHistory {
    entries: Vec<String>,
    /// Index of the current entry; `entries.len()` when empty.
    cursor: usize,
}

impl SettingsNavHistory {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn current(&self) -> Option<&'static CorePage> {
        self.entries.get(self.cursor).and_then(|id| page_by_id(id))
    }
    pub fn can_back(&self) -> bool {
        self.cursor > 0 && !self.entries.is_empty()
    }
    pub fn can_forward(&self) -> bool {
        self.cursor + 1 < self.entries.len()
    }
    pub fn entries(&self) -> &[String] {
        &self.entries
    }
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Record opening `page_id`. Unknown ids and re-opening the
    /// current page change nothing (returns false).
    pub fn visit(&mut self, page_id: &str) -> bool {
        if page_by_id(page_id).is_none() {
            return false;
        }
        if self
            .entries
            .get(self.cursor)
            .is_some_and(|id| id == page_id)
        {
            return false;
        }
        self.entries.truncate(self.cursor + 1);
        if self.entries.is_empty() {
            self.cursor = 0;
        } else {
            self.cursor += 1;
        }
        self.entries.push(page_id.to_string());
        if self.entries.len() > MAX_SETTINGS_NAV {
            let excess = self.entries.len() - MAX_SETTINGS_NAV;
            self.entries.drain(..excess);
            self.cursor -= excess;
        }
        true
    }

    pub fn back(&mut self) -> Option<&'static CorePage> {
        if !self.can_back() {
            return None;
        }
        self.cursor -= 1;
        self.current()
    }
    pub fn forward(&mut self) -> Option<&'static CorePage> {
        if !self.can_forward() {
            return None;
        }
        self.cursor += 1;
        self.current()
    }

    /// Breadcrumb for the current page: bundle, host category
    /// page title chain as display strings ("System > Display").
    /// Category label comes from the catalog page itself so the
    /// crumb can never name a page that does not exist.
    pub fn breadcrumb(&self) -> Option<String> {
        let page = self.current()?;
        Some(format!("{} > {}", page.bundle.label(), page.title))
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from(SETTINGS_NAV_HEADER);
        out.push('\n');
        out.push_str(&format!("cursor\t{}\n", self.cursor));
        for id in &self.entries {
            out.push_str(id);
            out.push('\n');
        }
        out
    }

    /// Tolerant bounded parse: header required, unknown page ids
    /// dropped, cursor clamped into range. A corrupt file yields
    /// an empty history, never a panic or a phantom page.
    pub fn deserialize(text: &str) -> SettingsNavHistory {
        let mut nav = SettingsNavHistory::new();
        let mut lines = text.lines();
        match lines.next() {
            Some(h) if h == SETTINGS_NAV_HEADER => {}
            _ => return nav,
        }
        let mut cursor: Option<usize> = None;
        for line in lines.take(MAX_SETTINGS_NAV * 4) {
            if let Some(rest) = line.strip_prefix("cursor\t") {
                cursor = rest.trim().parse::<usize>().ok();
                continue;
            }
            let id = line.trim();
            if page_by_id(id).is_some() && nav.entries.len() < MAX_SETTINGS_NAV {
                nav.entries.push(id.to_string());
            }
        }
        nav.cursor = match (cursor, nav.entries.len()) {
            (_, 0) => 0,
            (Some(c), len) => c.min(len - 1),
            (None, len) => len - 1,
        };
        nav
    }

    /// Persist atomically (temp file + rename, same pattern as
    /// the other shell state files) so a crash mid-write can
    /// never leave a half-written history.
    pub fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        crate::atomic_write_private(path, self.serialize().as_bytes())
    }

    /// Load a persisted history; missing/oversized/corrupt
    /// files yield an empty history (bounded read: a planted
    /// huge file is never slurped whole).
    pub fn load_from(path: &std::path::Path) -> SettingsNavHistory {
        use std::io::Read;
        let Ok(file) = std::fs::File::open(path) else {
            return SettingsNavHistory::new();
        };
        let mut text = String::new();
        if file.take(64 * 1024).read_to_string(&mut text).is_err() {
            return SettingsNavHistory::new();
        }
        SettingsNavHistory::deserialize(&text)
    }
}

pub fn settings_nav_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("settings-nav.tsv")
}

// ------------------------------------------------------ typo-tolerant search

/// Bounded Damerau-Levenshtein distance: returns `None` as soon as the
/// distance provably exceeds `max`, so typo search over the
/// catalog stays trivially cheap and long inputs cannot blow up.
pub fn edit_distance(a: &str, b: &str, max: usize) -> Option<usize> {
    let a: Vec<char> = a.chars().take(64).collect();
    let b: Vec<char> = b.chars().take(64).collect();
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    let mut prev2: Vec<usize> = vec![0; b.len() + 1];
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur: Vec<usize> = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        let mut row_min = cur[0];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
            // Adjacent transposition ("dispaly") is the most
            // common typo class; it costs 1, not 2.
            if i > 0 && j > 0 && *ca == b[j - 1] && a[i - 1] == *cb {
                cur[j + 1] = cur[j + 1].min(prev2[j - 1] + 1);
            }
            row_min = row_min.min(cur[j + 1]);
        }
        if row_min > max {
            return None;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    let d = prev[b.len()];
    (d <= max).then_some(d)
}

/// "Did you mean" fallback for Settings search: only meaningful
/// when [`search_pages`] found nothing. Each query token must be
/// within a small edit distance of a title/keyword/id word
/// (distance budget grows with token length; 1-3 letter tokens
/// must match exactly, so "usb" never fuzzy-matches noise).
/// Ranked by total distance, then catalog order.
pub fn search_pages_typo(query: &str) -> Vec<&'static CorePage> {
    use crate::settings_bundle::fold;
    let tokens: Vec<String> = fold(&query.chars().take(512).collect::<String>())
        .split_whitespace()
        .take(8)
        .map(str::to_string)
        .collect();
    if tokens.is_empty() || tokens.iter().any(|t| t.chars().count() < 4) {
        return Vec::new();
    }
    let mut scored: Vec<(usize, usize, &CorePage)> = CORE_PAGES
        .iter()
        .enumerate()
        .filter_map(|(i, p)| {
            let hay = format!("{} {} {}", fold(p.title), fold(p.keywords), p.id);
            let words: Vec<&str> = hay
                .split(|c: char| c.is_whitespace() || c == '.' || c == '-' || c == '/')
                .filter(|w| !w.is_empty())
                .collect();
            let mut total = 0usize;
            for tok in &tokens {
                let budget = if tok.chars().count() >= 8 { 2 } else { 1 };
                // A word the token prefixes (or vice versa) is a
                // near miss worth 1, e.g. "bluetoot" -> bluetooth.
                let best = words
                    .iter()
                    .filter_map(|w| {
                        if w.starts_with(tok.as_str()) || tok.starts_with(w) {
                            Some(1)
                        } else {
                            edit_distance(tok, w, budget)
                        }
                    })
                    .min()?;
                if best == 0 {
                    // Exact token would have been found by
                    // search_pages; still allow it here so a
                    // multi-token query with one typo works.
                }
                total += best;
            }
            Some((total, i, p))
        })
        .collect();
    scored.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, p)| p).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_complete_and_consistent() {
        assert_eq!(CORE_PAGES.len(), 59);
        assert_eq!(audit_catalog(), Vec::<String>::new());
    }

    #[test]
    fn every_bundle_and_status_is_represented() {
        for bundle in Bundle::ALL {
            assert!(!pages_in_bundle(bundle).is_empty(), "{}", bundle.id());
            for lang in Lang::ALL {
                assert!(!bundle.label_lang(lang).is_empty());
            }
        }
        for status in [Live, Mixed, Stored, Sibling, Locked] {
            assert!(
                CORE_PAGES.iter().any(|p| p.status == status),
                "status {status:?} unrepresented"
            );
            assert!(!status.label().is_empty());
        }
        // Honesty: sibling pages name real sibling crates, the
        // locked page is diagnostics/telemetry only.
        for p in CORE_PAGES.iter().filter(|p| p.status == Sibling) {
            assert!(p.sibling.unwrap().starts_with("crabby-"), "{}", p.id);
        }
        let locked: Vec<_> = CORE_PAGES.iter().filter(|p| p.status == Locked).collect();
        assert_eq!(locked.len(), 1);
        assert_eq!(locked[0].id, "privacy.diagnostics");
    }

    #[test]
    fn chunk3_stored_pages_have_no_backend() {
        // Audit invariant: Stored means no host/applet backend.
        assert_eq!(audit_catalog(), Vec::<String>::new());
        for id in [
            "system.multitasking",
            "devices.input",
            "privacy.search",
            "accessibility.hearing",
            "system.advanced",
            "personalization.fonts",
            "apps.scheduler",
            "accounts.family-safety",
            "system.group-policy",
            "system.config-editor",
            "system.power-options",
            "personalization.explorer-options",
            "accessibility.character-map",
        ] {
            assert_eq!(page_by_id(id).unwrap().status, Mixed, "{id}");
        }
        // Graphics Diagnostic has no backend state file and no
        // host executor: Stored stays honest there.
        assert_eq!(
            page_by_id("system.graphics-diagnostic").unwrap().status,
            Stored
        );
        // The five sibling pages name their programs.
        let siblings: Vec<_> = CORE_PAGES
            .iter()
            .filter(|p| p.status == Sibling)
            .map(|p| (p.id, p.sibling.unwrap()))
            .collect();
        assert_eq!(
            siblings,
            vec![
                ("devices.device-manager", "crabby-devmgr"),
                ("apps.services", "crabby-services"),
                ("privacy.security-center", "crabby-security"),
                ("privacy.firewall", "crabby-firewall"),
                ("update.recovery", "crabby-recovery"),
            ]
        );
    }

    #[test]
    fn page_lookup_and_deep_links() {
        let p = page_by_id("system.display").unwrap();
        assert_eq!(p.bundle, Bundle::System);
        assert!(deep_link(p).starts_with("settings://display/ext.display."));
        assert!(page_by_id("system.nope").is_none());
        for p in CORE_PAGES {
            let link = deep_link(p);
            let (cat, _id) = settings_registry::parse_deep_link(&link).unwrap();
            assert_eq!(cat, Some(p.category), "{link}");
        }
    }

    #[test]
    fn search_pages_multilingual_and_ranked() {
        assert_eq!(search_pages("display")[0].id, "system.display");
        assert!(search_pages("wifi dns")
            .iter()
            .any(|p| p.id == "network.wifi-ethernet"));
        // Spanish bundle label finds System pages.
        assert!(search_pages("sistema")
            .iter()
            .any(|p| p.bundle == Bundle::System));
        assert!(search_pages("zzzznope").is_empty());
        assert!(search_pages("").is_empty());
    }

    #[test]
    fn leap2_search_exact_and_word_prefix_ranking() {
        assert_eq!(search_pages("system.display")[0].id, "system.display");
        assert_eq!(search_pages("Display")[0].id, "system.display");
        // Repeated tokens do not change the ranking.
        let once: Vec<_> = search_pages("display").iter().map(|p| p.id).collect();
        let thrice: Vec<_> = search_pages("display display display")
            .iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(once, thrice);
        // Word-prefix: "print" finds Printers first.
        assert_eq!(search_pages("print")[0].id, "devices.printers");
    }
}

#[cfg(test)]
mod leap3_tests {
    use super::*;

    #[test]
    fn leap3_nav_history_back_forward_and_truncation() {
        let mut nav = SettingsNavHistory::new();
        assert_eq!(nav.current(), None);
        assert!(!nav.can_back() && !nav.can_forward());
        assert!(!nav.visit("system.nope"));
        assert!(nav.visit("system.display"));
        assert!(!nav.visit("system.display")); // re-open is a no-op
        assert!(nav.visit("devices.bluetooth"));
        assert!(nav.visit("network.wifi-ethernet"));
        assert_eq!(
            nav.breadcrumb().unwrap(),
            "Network & internet > Wi-Fi & Ethernet"
        );
        assert_eq!(nav.back().unwrap().id, "devices.bluetooth");
        assert_eq!(nav.back().unwrap().id, "system.display");
        assert!(!nav.can_back());
        assert_eq!(nav.back(), None);
        assert_eq!(nav.forward().unwrap().id, "devices.bluetooth");
        // Visiting from mid-stack truncates the forward entries.
        assert!(nav.visit("apps.defaults"));
        assert!(!nav.can_forward());
        assert_eq!(nav.entries().len(), 3);
        // Bound: oldest entries drain, cursor stays on current.
        let mut nav = SettingsNavHistory::new();
        for i in 0..(MAX_SETTINGS_NAV + 10) {
            nav.visit(CORE_PAGES[i % CORE_PAGES.len()].id);
        }
        assert!(nav.entries().len() <= MAX_SETTINGS_NAV);
        assert!(nav.current().is_some());
        // Persistence round-trip + corrupt-file tolerance.
        let back = SettingsNavHistory::deserialize(&nav.serialize());
        assert_eq!(back.entries(), nav.entries());
        assert_eq!(back.cursor(), nav.cursor());
        let corrupt = SettingsNavHistory::deserialize(
            "crabby-settings-nav\t1\ncursor\t99\nsystem.display\nbogus.page\n",
        );
        assert_eq!(corrupt.current().unwrap().id, "system.display");
        assert!(SettingsNavHistory::deserialize("junk").entries().is_empty());
    }

    #[test]
    fn leap3_typo_search_fallback() {
        // Exact search misses these; typo fallback finds them.
        assert!(search_pages("bluetoth").is_empty());
        assert_eq!(search_pages_typo("bluetoth")[0].id, "devices.bluetooth");
        assert_eq!(search_pages_typo("dispaly")[0].id, "system.display");
        assert_eq!(
            search_pages_typo("notifcations")[0].id,
            "system.notifications"
        );
        // Multi-token with one typo still lands.
        assert!(search_pages_typo("wifi ethrnet")
            .iter()
            .any(|p| p.id == "network.wifi-ethernet"));
        // Short/garbage queries stay empty (no fuzzy noise).
        assert!(search_pages_typo("usb").is_empty());
        assert!(search_pages_typo("zzzzqqqq").is_empty());
        assert!(search_pages_typo("").is_empty());
        // Bounded distance primitive.
        assert_eq!(edit_distance("bluetooth", "bluetoth", 1), Some(1));
        assert_eq!(edit_distance("abc", "xyz", 1), None);
        assert_eq!(edit_distance("", "", 0), Some(0));
    }
    #[test]
    fn leap6_nav_history_persistence_round_trip() {
        let dir = std::env::temp_dir().join(format!("crabby-nav-test-{}", std::process::id()));
        let path = settings_nav_path(&dir);
        // Missing file -> empty, never a panic.
        assert!(SettingsNavHistory::load_from(&path).entries().is_empty());
        let mut nav = SettingsNavHistory::new();
        let first = crate::settings_core::search_pages("display")
            .first()
            .map(|p| p.id)
            .unwrap_or("display");
        assert!(nav.visit(first));
        nav.save_to(&path).unwrap();
        let back = SettingsNavHistory::load_from(&path);
        assert_eq!(back.entries(), nav.entries());
        assert_eq!(back.cursor(), nav.cursor());
        // Corrupt file -> empty.
        std::fs::write(&path, "garbage\n").unwrap();
        assert!(SettingsNavHistory::load_from(&path).entries().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_search_duplicate_tokens_do_not_crowd_out_real_token() {
        let query = format!("{}zzzznope", "display ".repeat(16));
        assert!(
            search_pages(&query).is_empty(),
            "17th token silently ignored"
        );
        assert!(!search_pages("display display").is_empty());
    }
}
