//! Settings catalog: every Shell Settings core page, mirrored
//! for Search.
//!
//! Shell Settings owns 59 core pages
//! (`crabby-shell` `settings_core::CORE_PAGES`: 42 launch + 17
//! complete-OS later pages) and its deep-link resolver
//! (`settings_deeplink`) already accepts every core page id
//! (`crabby-settings://system.group-policy`) beside the legacy
//! category slugs. Search's settings provider used to list only
//! those 21 legacy slugs, so most real pages were unfindable
//! from the overlay. This module mirrors the 59 pages — id,
//! title, bundle, backend status, keywords — so the provider
//! emits the full catalog and Enter lands on the exact page.
//!
//! Honest limits: this is a hand mirror, not a shared crate
//! (crabby-search must not depend on crabby-shell; the shell
//! spawns from Search, not the reverse). When Shell adds or
//! renames a core page, this table must follow — the count and
//! bundle census are pinned by tests below so drift is a
//! deliberate edit, and an id Shell does not know is refused by
//! its resolver rather than guessed. Backend status is copied
//! verbatim from `BackendStatus::label` and never upgraded:
//! stored/sibling/locked pages say so in the preview. Legacy
//! alias keywords (`appearance`, `wallpaper`, `keyboard`,
//! `about`, ...) are merged onto their core page so old queries
//! keep landing; legacy slugs stay openable through the host
//! plan for frecency/agent ids recorded before this catalog.

/// How real a page's backend is, mirroring
/// `crabby-shell` `settings_core::BackendStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsBackend {
    /// Core rows apply to a real backend today.
    Live,
    /// Live core rows plus extension rows; the rest are stored
    /// preferences and say so.
    Mixed,
    /// Extension model only: writes persist as stored
    /// preferences; no system backend applies them yet.
    Stored,
    /// A sibling Crabby program owns this surface.
    Sibling,
    /// Locked by design (a statement of fact, not a setting).
    Locked,
}

impl SettingsBackend {
    /// Verbatim `BackendStatus::label` wording from Shell.
    pub fn label(self) -> &'static str {
        match self {
            SettingsBackend::Live => "applies to the system",
            SettingsBackend::Mixed => {
                "core/backend rows apply; remaining advanced rows stored unless dispatched"
            }
            SettingsBackend::Stored => "stored preferences; no system backend yet",
            SettingsBackend::Sibling => "opens the sibling Crabby program",
            SettingsBackend::Locked => "locked by design",
        }
    }

    /// Short tag for the result subtitle.
    pub fn short(self) -> &'static str {
        match self {
            SettingsBackend::Live => "live",
            SettingsBackend::Mixed => "mixed backend",
            SettingsBackend::Stored => "stored only",
            SettingsBackend::Sibling => "sibling app",
            SettingsBackend::Locked => "locked",
        }
    }
}

/// One mirrored Shell Settings core page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingsPage {
    /// Stable dotted core id, e.g. `system.group-policy`.
    /// The deep link is `crabby-settings://<id>`.
    pub id: &'static str,
    pub title: &'static str,
    /// English bundle label (Shell `Bundle::label`).
    pub bundle: &'static str,
    pub backend: SettingsBackend,
    /// Sibling program slug when `backend == Sibling`.
    pub sibling: Option<&'static str>,
    /// Space-separated search keywords (Shell's own, verbatim).
    pub keywords: &'static str,
    /// Extra keywords from the legacy 21-slug catalog, merged
    /// onto the core page each slug used to name.
    pub alias_keywords: &'static [&'static str],
}

use SettingsBackend::{Live, Locked, Mixed, Sibling, Stored};

const fn page(
    id: &'static str,
    title: &'static str,
    bundle: &'static str,
    backend: SettingsBackend,
    sibling: Option<&'static str>,
    keywords: &'static str,
    alias_keywords: &'static [&'static str],
) -> SettingsPage {
    SettingsPage {
        id,
        title,
        bundle,
        backend,
        sibling,
        keywords,
        alias_keywords,
    }
}

/// All 59 Shell Settings core pages, in Shell sidebar order.
pub const SETTINGS_PAGES: &[SettingsPage] = &[
    page("system.display", "Display", "System", Mixed, None, "brightness resolution scale orientation night light hdr monitor", &["monitor", "screen"]),
    page("system.sound", "Sound", "System", Mixed, None, "volume output input microphone speakers mute balance", &["audio"]),
    page("system.notifications", "Notifications & focus", "System", Mixed, None, "alerts banner do not disturb focus lock screen badge", &["dnd"]),
    page("system.power", "Power & battery", "System", Mixed, None, "battery saver sleep screen off lid charge plan energy", &["energy"]),
    page("system.storage", "Storage", "System", Mixed, None, "disk cleanup sense trash temp save locations low space", &["space", "drive"]),
    page("system.multitasking", "Multitasking", "System", Mixed, None, "snap alt-tab workspaces virtual desktops tiling shake", &[]),
    page("system.about", "About", "System", Mixed, None, "device specifications version rename remote desktop clipboard", &["about", "about this device", "system info", "hardware"]),
    page("system.advanced", "Advanced system settings", "System", Mixed, None, "environment variables performance startup recovery sysdm advanced", &[]),
    page("system.optimize-drives", "Optimize drives", "System", Mixed, None, "defrag trim ssd hdd fragmentation optimize drives", &[]),
    page("system.storage-spaces", "Storage Spaces", "System", Mixed, None, "storage pool raid mirror parity pooled volumes resiliency", &[]),
    page("system.group-policy", "Group Policy", "System", Mixed, None, "group policy gpedit administrative templates computer user configuration", &[]),
    page("system.config-editor", "Configuration Editor", "System", Mixed, None, "registry regedit configuration tree keys values export import", &[]),
    page("system.power-options", "Power Options", "System", Mixed, None, "power plan sleep hibernate screen timeout battery powercfg", &[]),
    page("system.graphics-diagnostic", "Graphics Diagnostic", "System", Stored, None, "dxdiag graphics diagnostics gpu driver display adapter report", &[]),
    page("devices.bluetooth", "Bluetooth", "Bluetooth & devices", Mixed, None, "pairing adapter discoverable scan wireless", &["headphones", "mouse"]),
    page("devices.printers", "Printers & scanners", "Bluetooth & devices", Live, None, "printer scanner default duplex color test page cups", &["printers", "scanners"]),
    page("devices.input", "Mouse, touchpad & pen", "Bluetooth & devices", Mixed, None, "mouse pointer touchpad keyboard pen touch speed scroll", &[]),
    page("devices.autoplay-usb", "AutoPlay & USB", "Bluetooth & devices", Mixed, None, "autoplay usb camera removable drive eject", &[]),
    page("devices.device-manager", "Device Manager", "Bluetooth & devices", Sibling, Some("crabby-devmgr"), "drivers hardware devices enable disable uninstall", &[]),
    page("devices.color-management", "Color Management", "Bluetooth & devices", Mixed, None, "icc profile color management calibrate display printer rendering intent", &[]),
    page("network.wifi-ethernet", "Wi-Fi & Ethernet", "Network & internet", Mixed, None, "wifi ethernet airplane metered dns gateway interfaces", &["network", "internet", "connections"]),
    page("network.vpn-proxy", "VPN & proxy", "Network & internet", Stored, None, "vpn proxy dns encrypted ip configuration", &[]),
    page("network.hotspot-data", "Hotspot & data usage", "Network & internet", Stored, None, "hotspot tethering data usage limit metered", &[]),
    page("network.remote", "Remote Settings", "Network & internet", Mixed, None, "remote desktop remote assistance allow remote connections rdp", &[]),
    page("network.phone-modem", "Phone and Modem", "Network & internet", Mixed, None, "phone modem dialing rules area code telephon", &[]),
    page("personalization.theme", "Theme & accent", "Personalization", Mixed, None, "theme accent dark light glass wallpaper density", &["appearance", "dark mode", "colour", "color", "wallpaper", "background", "desktop picture"]),
    page("personalization.taskbar-start", "Taskbar & Start", "Personalization", Mixed, None, "taskbar start menu clock sidebar icon size", &[]),
    page("personalization.lock-screen", "Lock screen", "Personalization", Mixed, None, "lock screen background clock notifications blur", &[]),
    page("personalization.fonts-cursor", "Fonts & cursor", "Personalization", Mixed, None, "font cursor text scale ui scale weight", &[]),
    page("personalization.fonts", "Fonts", "Personalization", Mixed, None, "fonts install font preview typefaces families hide", &[]),
    page("personalization.explorer-options", "File Explorer Options", "Personalization", Mixed, None, "folder options file explorer show hidden files extensions single click", &[]),
    page("apps.defaults", "Default apps", "Apps", Mixed, None, "default browser mail files terminal mime protocol", &["default browser", "file association", "open with"]),
    page("apps.startup", "Startup", "Apps", Mixed, None, "startup autostart login launch boot", &["login items"]),
    page("apps.installed-features", "Installed apps & optional features", "Apps", Mixed, None, "installed uninstall optional features permissions", &[]),
    page("apps.control-panel", "Control Panel", "Apps", Mixed, None, "control panel applets classic cpl msc", &[]),
    page("apps.services", "Services", "Apps", Sibling, Some("crabby-services"), "services daemon start stop restart systemd", &[]),
    page("apps.scheduler", "Task Scheduler", "Apps", Mixed, None, "scheduled tasks cron trigger logon boot timer automation", &[]),
    page("accounts.users", "Your info & other users", "Accounts", Mixed, None, "users account type groups home administrator", &["login", "password"]),
    page("accounts.sign-in", "Sign-in options", "Accounts", Mixed, None, "auto login lock password wake pin sign-in", &[]),
    page("accounts.sync-agent", "Sync & agent access", "Accounts", Mixed, None, "sync email family agent access permissions", &[]),
    page("accounts.family-safety", "Family Safety", "Accounts", Mixed, None, "family safety parental controls child account screen time limits", &[]),
    page("time-language.datetime", "Date & time", "Time & language", Mixed, None, "date time timezone clock format first day", &["region", "locale", "date"]),
    page("time-language.language-keyboard", "Language & keyboard", "Time & language", Mixed, None, "language region keyboard layout speech typing", &["keyboard", "hotkey", "shortcut", "layout"]),
    page("gaming.game-mode", "Game Mode", "Gaming", Mixed, None, "game mode gpu controllers proton performance", &["gaming", "controller", "xbox"]),
    page("gaming.capture-overlay", "Capture & overlay", "Gaming", Mixed, None, "capture recording overlay fps screenshots", &[]),
    page("accessibility.vision", "Vision", "Accessibility", Mixed, None, "text scale contrast magnifier narrator color filter cursor motion", &["accessibility", "a11y", "text size"]),
    page("accessibility.hearing", "Hearing", "Accessibility", Mixed, None, "captions live captions mono audio visual alerts", &[]),
    page("accessibility.mobility", "Mobility & keyboard", "Accessibility", Mixed, None, "sticky keys on-screen keyboard filter keys", &[]),
    page("accessibility.character-map", "Character Map", "Accessibility", Mixed, None, "character map charmap unicode symbols special characters copy glyph", &[]),
    page("accessibility.speech-recognition", "Speech Recognition", "Accessibility", Mixed, None, "speech recognition voice control dictation microphone setup", &[]),
    page("privacy.permissions", "App permissions", "Privacy & security", Mixed, None, "location microphone camera files permissions grant revoke default policy recent access usage temporary prompt activity history nearby agent", &["privacy", "security"]),
    page("privacy.search", "Search permissions", "Privacy & security", Mixed, None, "search indexing history web search find files", &["indexing", "spotlight", "overlay"]),
    page("privacy.security-center", "Security center", "Privacy & security", Sibling, Some("crabby-security"), "antivirus protection threat scan security", &[]),
    page("privacy.firewall", "Firewall", "Privacy & security", Sibling, Some("crabby-firewall"), "firewall rules inbound outbound network protection", &[]),
    page("privacy.diagnostics", "Diagnostics & feedback", "Privacy & security", Locked, None, "telemetry diagnostics feedback data collection", &[]),
    page("update.windows-update", "Crabby Update", "Update", Mixed, None, "update channel automatic check restart", &["upgrade", "patch", "restart scheduling"]),
    page("update.advanced", "Advanced update options", "Update", Mixed, None, "optional updates delivery optimization active hours", &[]),
    page("update.troubleshooting", "Troubleshooting", "Update", Mixed, None, "troubleshooter diagnostics fix problems guided repair", &[]),
    page("update.recovery", "Recovery", "Update", Sibling, Some("crabby-recovery"), "recovery reset restore backup troubleshoot", &[]),
];

/// The 21 legacy category slugs the pre-parity catalog emitted.
/// They stay openable (frecency history and agent callers may
/// still carry them) and Shell's resolver aliases each one to
/// a real page; new results always carry the core id.
pub const LEGACY_SETTINGS_SLUGS: &[&str] = &[
    "appearance",
    "wallpaper",
    "display",
    "network",
    "bluetooth",
    "sound",
    "notifications",
    "privacy",
    "accounts",
    "accessibility",
    "keyboard",
    "search",
    "about",
    "power",
    "storage",
    "printers",
    "default-apps",
    "startup",
    "gaming",
    "time-language",
    "update",
];

/// Look up a mirrored core page by id.
pub fn settings_page(id: &str) -> Option<&'static SettingsPage> {
    SETTINGS_PAGES.iter().find(|p| p.id == id)
}

/// Whether Search may ask Shell to open this page: a mirrored
/// core id or a legacy slug. Anything else — unknown dotted
/// ids, path-shaped or hostile strings — is refused here so it
/// never reaches argv; Shell's resolver re-validates anyway.
pub fn is_openable_settings_page(id: &str) -> bool {
    settings_page(id).is_some() || LEGACY_SETTINGS_SLUGS.contains(&id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_mirrors_all_59_core_pages() {
        assert_eq!(SETTINGS_PAGES.len(), 59);
        // Bundle census matches settings_core (14/6/5/6/6/4/2/2/5/5/4).
        for (bundle, want) in [
            ("System", 14),
            ("Bluetooth & devices", 6),
            ("Network & internet", 5),
            ("Personalization", 6),
            ("Apps", 6),
            ("Accounts", 4),
            ("Time & language", 2),
            ("Gaming", 2),
            ("Accessibility", 5),
            ("Privacy & security", 5),
            ("Update", 4),
        ] {
            assert_eq!(
                SETTINGS_PAGES.iter().filter(|p| p.bundle == bundle).count(),
                want,
                "{bundle}"
            );
        }
        // Backend census: 1 live, 49 mixed, 3 stored, 5 sibling, 1 locked.
        for (backend, want) in [
            (Live, 1),
            (Mixed, 49),
            (Stored, 3),
            (Sibling, 5),
            (Locked, 1),
        ] {
            assert_eq!(
                SETTINGS_PAGES
                    .iter()
                    .filter(|p| p.backend == backend)
                    .count(),
                want,
                "{backend:?}"
            );
        }
    }

    #[test]
    fn ids_unique_well_formed_and_siblings_named() {
        let mut ids: Vec<&str> = SETTINGS_PAGES.iter().map(|p| p.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), SETTINGS_PAGES.len(), "duplicate page id");
        for p in SETTINGS_PAGES {
            assert!(
                p.id.split('.').count() == 2
                    && p.id.chars().all(|c| c.is_ascii_lowercase()
                        || c.is_ascii_digit()
                        || matches!(c, '.' | '-')),
                "malformed id {}",
                p.id
            );
            assert!(!p.title.is_empty() && !p.keywords.is_empty(), "{}", p.id);
            assert_eq!(
                p.backend == Sibling,
                p.sibling.is_some(),
                "{} sibling naming",
                p.id
            );
        }
    }

    #[test]
    fn previously_unfindable_pages_are_catalogued() {
        for id in [
            "system.group-policy",
            "system.storage-spaces",
            "system.config-editor",
            "apps.scheduler",
            "accounts.family-safety",
            "accessibility.character-map",
            "accessibility.speech-recognition",
            "privacy.firewall",
            "update.recovery",
            "devices.device-manager",
        ] {
            assert!(settings_page(id).is_some(), "{id}");
            assert!(is_openable_settings_page(id), "{id}");
        }
        // Honest labels never upgrade stored/sibling/locked pages.
        assert_eq!(
            settings_page("network.vpn-proxy").unwrap().backend.label(),
            "stored preferences; no system backend yet"
        );
        assert_eq!(
            settings_page("privacy.diagnostics").unwrap().backend,
            Locked
        );
        assert_eq!(
            settings_page("update.recovery").unwrap().sibling,
            Some("crabby-recovery")
        );
    }

    #[test]
    fn legacy_slugs_stay_openable_unknown_refused() {
        assert_eq!(LEGACY_SETTINGS_SLUGS.len(), 21);
        for slug in LEGACY_SETTINGS_SLUGS {
            assert!(is_openable_settings_page(slug), "{slug}");
        }
        for bad in [
            "",
            "not-a-page",
            "system.unknown",
            "system.display/../etc",
            "../etc",
            "system.display/row",
            "SYSTEM.DISPLAY",
            "crabby-settings://system.display",
        ] {
            assert!(!is_openable_settings_page(bad), "{bad:?} must refuse");
        }
    }
}
