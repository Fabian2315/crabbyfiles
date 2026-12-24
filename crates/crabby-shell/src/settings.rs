//! Crabby Settings / Control Center: sixteen categories covering the
//! usual Control Panel areas (Display, Sound, Network, Power,
//! Storage, Bluetooth, Printers, Default Apps, Startup,
//! Personalization, Gaming, Users, Time & Language, Update, Privacy,
//! Accessibility) as a pure model the shell renders generically.
//!
//! Honesty rules: rows that read the real system say so (backlight,
//! `/proc/asound`, `/sys/class/net`, `/etc/passwd`, resolv.conf,
//! power_supply, statvfs, CUPS config, mimeapps.list, autostart
//! entries); rows that only persist a preference say "stored" in
//! their description until a backend applies them. On Windows/macOS
//! the platform backends in `settings_backends_platform` provide
//! the readouts/writes stock OS tools allow (osascript/netsh/
//! tzutil/pmset/...); what no stock tool can do stays stored with
//! the reason in the status suffix, never a fake success. Telemetry is not a preference: Crabby collects none,
//! so the row is locked off. Consequential writes (empty trash,
//! radio toggle, default app/printer, startup toggle, power plan,
//! enabling agent access, reset) require confirmation first — see
//! [`confirmation_for`]. Preferences persist to
//! `/proc/asound`, `/sys/class/net`, `/etc/passwd`, resolv.conf);
//! rows that only persist a preference say "stored" in their
//! description until a compositor/audio backend applies them.
//! Telemetry is not a preference: Crabby collects none, so the row
//! is locked off.
//!
//! Agent posture: [`apply`] is a human-GUI entry point only and
//! must not be exposed to an agent or MCP tool as-is. The semantic
//! agent API is [`AgentApi`]: list/get/plan/set/reset over the same
//! row ids the UI uses, gated by Privacy > Agent access, with an
//! audit trail. Rows flagged by [`is_sensitive`] (auto-login,
//! location, microphone, camera) additionally require a plan plus
//! explicit host confirmation on every set/reset, even when the
//! host disabled confirmation for ordinary settings; secret-like
//! values are never returned (see [`is_secret_id`]). Preferences
//! persist to `~/.config/crabby/settings.toml` (foundation Config
//! TOML subset); `CRABBY_SETTINGS_FILE` overrides the path.

use std::path::{Path, PathBuf};

use foundation::{Config, ConfigValue};

use crate::settings_display::{MonitorInfo, Orientation, Resolution};
use crate::settings_time_language;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Category {
    Display,
    Sound,
    Network,
    Power,
    Storage,
    Bluetooth,
    Printers,
    DefaultApps,
    Startup,
    Personalization,
    Gaming,
    Users,
    TimeLanguage,
    Update,
    Privacy,
    Accessibility,
}

impl Category {
    pub const ALL: [Category; 16] = [
        Category::Display,
        Category::Sound,
        Category::Network,
        Category::Power,
        Category::Storage,
        Category::Bluetooth,
        Category::Printers,
        Category::DefaultApps,
        Category::Startup,
        Category::Personalization,
        Category::Gaming,
        Category::Users,
        Category::TimeLanguage,
        Category::Update,
        Category::Privacy,
        Category::Accessibility,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Category::Display => "Display",
            Category::Sound => "Sound",
            Category::Network => "Network",
            Category::Power => "Power",
            Category::Storage => "Storage",
            Category::Bluetooth => "Bluetooth",
            Category::Printers => "Printers",
            Category::DefaultApps => "Default Apps",
            Category::Startup => "Startup",
            Category::Personalization => "Personalization",
            Category::Gaming => "Gaming",
            Category::Users => "Users",
            Category::TimeLanguage => "Time & Language",
            Category::Update => "Update",
            Category::Privacy => "Privacy",
            Category::Accessibility => "Accessibility",
        }
    }
    /// Accepts labels and common aliases/slugs: `accounts`,
    /// `default-apps`, `time`, `language`, `apps`, ...
    pub fn from_name(name: &str) -> Option<Category> {
        let key: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        let alias = match key.as_str() {
            "accounts" | "account" | "user" => "users",
            "apps" | "defaultapp" | "defaults" => "defaultapps",
            "time" | "language" | "timelanguage" | "datetime" | "region" => "timelanguage",
            "updates" | "windowsupdate" | "systemupdate" => "update",
            "printer" | "devices" => "printers",
            "autostart" | "loginitems" => "startup",
            "battery" => "power",
            "disk" | "disks" => "storage",
            other => other,
        };
        Category::ALL.iter().copied().find(|c| {
            c.label()
                .chars()
                .filter(|ch| ch.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase()
                == alias
        })
    }
    pub fn index(self) -> usize {
        Category::ALL.iter().position(|c| *c == self).unwrap_or(0)
    }
    pub fn shifted(self, delta: i32) -> Category {
        let n = Category::ALL.len() as i32;
        Category::ALL[(self.index() as i32 + delta).rem_euclid(n) as usize]
    }
}

/// Persisted preferences. Every field has a sane default and is
/// clamped/validated on load, so a hand-edited or corrupt file can
/// never put the shell in a broken state.
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub brightness_pct: u8,
    pub night_light: bool,
    pub display_scale_pct: u16,
    /// Preferred mode "1920x1080"; empty = monitor preferred.
    pub display_resolution: String,
    /// `landscape` | `portrait` | `landscape-flipped` | `portrait-flipped`
    pub display_orientation: String,
    pub volume_pct: u8,
    pub muted: bool,
    pub system_sounds: bool,
    pub wifi: bool,
    pub airplane_mode: bool,
    pub metered_connection: bool,
    pub power_plan: String,
    pub battery_saver: bool,
    pub screen_off_min: u16,
    pub sleep_min: u16,
    pub lid_action: String,
    pub storage_sense: bool,
    pub cleanup_schedule: String,
    pub bluetooth_enabled: bool,
    pub bluetooth_discoverable: bool,
    pub bluetooth_auto_connect: bool,
    pub default_printer: String,
    pub printer_duplex: bool,
    pub printer_color: String,
    pub default_browser: String,
    pub default_mail: String,
    pub default_files: String,
    pub default_terminal: String,
    pub theme: String,
    pub accent: String,
    pub wallpaper: String,
    pub show_taskbar_clock: bool,
    pub game_mode: bool,
    pub fps_overlay: bool,
    pub game_capture: bool,
    pub capture_quality: String,
    pub auto_login: bool,
    pub lock_after_min: u16,
    pub require_password_on_wake: bool,
    pub timezone: String,
    pub language: String,
    pub keyboard_layout: String,
    pub time_format: String,
    pub date_format: String,
    pub first_day: String,
    pub update_channel: String,
    pub auto_updates: bool,
    pub location: bool,
    pub microphone: bool,
    pub camera: bool,
    pub activity_history: bool,
    pub nearby_discoverable: bool,
    pub agent_access: bool,
    pub text_scale_pct: u16,
    /// Customizable size/density sliders (appearance.* keys,
    /// shared with suite apps + explorer via crabby-suite-ui).
    pub ui_scale_pct: u16,
    pub padding_pct: u16,
    pub icon_scale_pct: u16,
    pub radius_pct: u16,
    pub taskbar_pct: u16,
    pub sidebar_pct: u16,
    pub density_preset: String,
    pub high_contrast: bool,
    pub reduce_motion: bool,
    pub large_cursor: bool,
    pub sticky_keys: bool,
    pub screen_reader: bool,
    pub do_not_disturb: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            brightness_pct: 80,
            night_light: false,
            display_scale_pct: 100,
            display_resolution: String::new(),
            display_orientation: "landscape".into(),
            volume_pct: 60,
            muted: false,
            system_sounds: true,
            wifi: true,
            airplane_mode: false,
            metered_connection: false,
            power_plan: "balanced".into(),
            battery_saver: false,
            screen_off_min: 10,
            sleep_min: 30,
            lid_action: "sleep".into(),
            storage_sense: false,
            cleanup_schedule: "never".into(),
            bluetooth_enabled: true,
            bluetooth_discoverable: false,
            bluetooth_auto_connect: true,
            default_printer: String::new(),
            printer_duplex: false,
            printer_color: "color".into(),
            default_browser: String::new(),
            default_mail: String::new(),
            default_files: String::new(),
            default_terminal: String::new(),
            theme: "glass".into(),
            accent: "orange".into(),
            wallpaper: "deep-sea".into(),
            show_taskbar_clock: true,
            game_mode: false,
            fps_overlay: false,
            game_capture: false,
            capture_quality: "1080p".into(),
            auto_login: false,
            lock_after_min: 15,
            require_password_on_wake: true,
            timezone: String::new(),
            language: "en-us".into(),
            keyboard_layout: "us".into(),
            time_format: "24h".into(),
            date_format: "long".into(),
            first_day: "monday".into(),
            update_channel: "stable".into(),
            auto_updates: true,
            location: false,
            microphone: false,
            camera: false,
            activity_history: false,
            nearby_discoverable: false,
            agent_access: false,
            text_scale_pct: 100,
            ui_scale_pct: 100,
            padding_pct: 100,
            icon_scale_pct: 100,
            radius_pct: 100,
            taskbar_pct: 100,
            sidebar_pct: 100,
            density_preset: "default".into(),
            high_contrast: false,
            reduce_motion: false,
            large_cursor: false,
            sticky_keys: false,
            screen_reader: false,
            do_not_disturb: false,
        }
    }
}

pub const THEMES: [&str; 3] = ["light", "dark", "glass"];
pub const ACCENTS: [&str; 4] = ["orange", "blue", "green", "purple"];
pub const WALLPAPERS: [&str; 4] = ["deep-sea", "sunset", "forest", "mono"];
pub const DISPLAY_SCALES: [u16; 6] = [75, 100, 125, 150, 175, 200];
pub const TEXT_SCALES: [u16; 6] = [80, 100, 115, 130, 160, 225];
pub const DENSITY_PRESETS: [&str; 5] = ["compact", "default", "spacious", "large", "custom"];

/// Clamp+snap a slider percent to its supported range/step.
pub fn slider_clamp(v: i64, lo: u16, hi: u16, step: u16) -> u16 {
    // Total: a zero step or inverted bounds from a future caller
    // must clamp, never divide by zero or panic in `clamp`.
    let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
    let step = step.max(1) as i64;
    let v = v.clamp(lo as i64, hi as i64);
    let snapped = ((v - lo as i64 + step / 2) / step) * step + lo as i64;
    snapped.clamp(lo as i64, hi as i64) as u16
}
pub const POWER_PLANS: [&str; 3] = ["power-saver", "balanced", "performance"];
pub const SCREEN_OFF_MINS: [u16; 6] = [0, 1, 5, 10, 15, 30];
pub const SLEEP_MINS: [u16; 5] = [0, 15, 30, 60, 120];
pub const LID_ACTIONS: [&str; 4] = ["sleep", "lock", "hibernate", "nothing"];
pub const CLEANUP_SCHEDULES: [&str; 3] = ["never", "monthly", "weekly"];
pub const PRINTER_COLORS: [&str; 2] = ["color", "grayscale"];
pub const CAPTURE_QUALITIES: [&str; 3] = ["720p", "1080p", "1440p"];
pub const LOCK_AFTER_MINS: [u16; 5] = [0, 1, 5, 15, 30];
/// Display languages offered in Time & Language, mirroring the
/// `settings_time_language::LOCALES` catalog (17). Existing ids
/// (`en-us`, `es`, ...) are kept for config compatibility.
pub const LANGUAGES: [(&str, &str); 17] = [
    ("en-us", "English"),
    ("es", "Spanish"),
    ("fr", "French"),
    ("de", "German"),
    ("hi", "Hindi"),
    ("ja", "Japanese"),
    ("ar", "Arabic"),
    ("ru", "Russian"),
    ("pt-br", "Portuguese"),
    ("zh-cn", "Chinese"),
    ("ko", "Korean"),
    ("it", "Italian"),
    ("nl", "Dutch"),
    ("pl", "Polish"),
    ("tr", "Turkish"),
    ("uk", "Ukrainian"),
    ("id", "Indonesian"),
];
pub const KEYBOARD_LAYOUTS: [(&str, &str); 15] = [
    ("us", "US"),
    ("uk", "UK"),
    ("de", "German"),
    ("fr", "French"),
    ("in", "Indian"),
    ("ru", "Russian"),
    ("br", "Brazilian"),
    ("cn", "Chinese"),
    ("kr", "Korean"),
    ("it", "Italian"),
    ("nl", "Dutch"),
    ("pl", "Polish"),
    ("tr", "Turkish"),
    ("ua", "Ukrainian"),
    ("id", "Indonesian"),
];
pub const TIME_FORMATS: [(&str, &str); 2] = [("24h", "24-hour"), ("12h", "12-hour")];
pub const DATE_FORMATS: [(&str, &str); 3] = [
    ("long", "15 Dec 2026"),
    ("iso", "2026-12-15"),
    ("short", "12/15/2026"),
];
pub const FIRST_DAYS: [&str; 2] = ["monday", "sunday"];
pub const UPDATE_CHANNELS: [&str; 2] = ["stable", "beta"];
/// Zones offered in the UI: the curated catalog in
/// `settings_time_language` (single source; do not fork a second
/// list here). Applying a system timezone goes through
/// `timedatectl` after confirmation (see `timedatectl_args`); a
/// failed/absent backend leaves an honestly-labelled stored
/// preference. `Etc/GMT+n`/`Etc/GMT-n` fixed offsets are also accepted by
/// `apply_choice_value` via the same catalog validator.
pub fn timezone_ids() -> Vec<&'static str> {
    settings_time_language::TIMEZONES
        .iter()
        .map(|z| z.id)
        .collect()
}

/// A desktop-entry id safe to write into mimeapps.list: a plain
/// file stem, never a path. Rejects `/`, `\\`, `..`, whitespace
/// and control characters so a preference can never become a path.
pub fn valid_desktop_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        // First char alphanumeric: a leading `-` is option-shaped
        // if a caller ever passes the id as argv, a leading `.`
        // is a hidden-file/path shape. Neither is a desktop id.
        && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && !id.contains("..")
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

fn clean_desktop_id(value: Option<&str>) -> String {
    let v = clean_free(value);
    if valid_desktop_id(&v) {
        v
    } else {
        String::new()
    }
}

fn pick<'a>(value: Option<&str>, allowed: &[&'a str], fallback: &'a str) -> String {
    match value {
        Some(v) if allowed.contains(&v) => v.to_string(),
        _ => fallback.to_string(),
    }
}
fn pick_pair(value: Option<&str>, allowed: &[(&str, &str)], fallback: &str) -> String {
    match value {
        Some(v) if allowed.iter().any(|(k, _)| *k == v) => v.to_string(),
        _ => fallback.to_string(),
    }
}
fn pick_int(value: Option<i64>, allowed: &[u16], fallback: u16) -> u16 {
    match value {
        Some(v) if (0..=u16::MAX as i64).contains(&v) && allowed.contains(&(v as u16)) => v as u16,
        _ => fallback,
    }
}
fn pct(value: Option<i64>, fallback: u8) -> u8 {
    value.map(|v| v.clamp(0, 100) as u8).unwrap_or(fallback)
}
/// Free-form stored strings (desktop ids, printer names, timezone):
/// trimmed, length-capped, no control characters or `..` that could
/// turn a preference into a path.
fn clean_free(value: Option<&str>) -> String {
    value
        .map(|v| {
            v.trim()
                .chars()
                // `is_control` misses Unicode format chars: bidi
                // overrides/isolates and zero-width marks can make
                // a stored printer/app name render as a different
                // name than the one that will be acted on.
                .filter(|c| {
                    !c.is_control()
                        && !matches!(c,
                            '\u{200b}'..='\u{200f}'
                            | '\u{202a}'..='\u{202e}'
                            | '\u{2060}'..='\u{2064}'
                            | '\u{2066}'..='\u{2069}'
                            | '\u{feff}')
                })
                .take(128)
                .collect::<String>()
        })
        .filter(|v| !v.contains(".."))
        .unwrap_or_default()
}

pub fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn platform_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        "this platform"
    }
}

impl Settings {
    pub fn from_config(cfg: &Config) -> Self {
        let d = Settings::default();
        let b = |k: &str, f: bool| cfg.get_bool(k).unwrap_or(f);
        Self {
            brightness_pct: pct(cfg.get_int("display.brightness_pct"), d.brightness_pct),
            night_light: b("display.night_light", d.night_light),
            display_scale_pct: cfg
                .get_int("display.scale_pct")
                .map(|v| slider_clamp(v, 75, 200, 5))
                .unwrap_or(d.display_scale_pct),
            display_resolution: cfg
                .get_string("display.resolution")
                .and_then(Resolution::parse)
                .filter(|r| r.is_valid())
                .map(|r| r.to_string())
                .unwrap_or_default(),
            display_orientation: Orientation::from_name(
                cfg.get_string("display.orientation").unwrap_or("landscape"),
            )
            .map(|o| o.name().to_string())
            .unwrap_or_else(|| "landscape".into()),
            volume_pct: pct(cfg.get_int("sound.volume_pct"), d.volume_pct),
            muted: b("sound.muted", d.muted),
            system_sounds: b("sound.system_sounds", d.system_sounds),
            wifi: b("network.wifi", d.wifi),
            airplane_mode: b("network.airplane_mode", d.airplane_mode),
            metered_connection: b("network.metered", d.metered_connection),
            power_plan: pick(cfg.get_string("power.plan"), &POWER_PLANS, "balanced"),
            battery_saver: b("power.battery_saver", d.battery_saver),
            screen_off_min: pick_int(
                cfg.get_int("power.screen_off_min"),
                &SCREEN_OFF_MINS,
                d.screen_off_min,
            ),
            sleep_min: pick_int(cfg.get_int("power.sleep_min"), &SLEEP_MINS, d.sleep_min),
            lid_action: pick(cfg.get_string("power.lid_action"), &LID_ACTIONS, "sleep"),
            storage_sense: b("storage.sense", d.storage_sense),
            cleanup_schedule: pick(
                cfg.get_string("storage.cleanup_schedule"),
                &CLEANUP_SCHEDULES,
                "never",
            ),
            bluetooth_enabled: b("bluetooth.enabled", d.bluetooth_enabled),
            bluetooth_discoverable: b("bluetooth.discoverable", d.bluetooth_discoverable),
            bluetooth_auto_connect: b("bluetooth.auto_connect", d.bluetooth_auto_connect),
            default_printer: clean_free(cfg.get_string("printers.default")),
            printer_duplex: b("printers.duplex", d.printer_duplex),
            printer_color: pick(cfg.get_string("printers.color"), &PRINTER_COLORS, "color"),
            default_browser: clean_desktop_id(cfg.get_string("default_apps.browser")),
            default_mail: clean_desktop_id(cfg.get_string("default_apps.mail")),
            default_files: clean_desktop_id(cfg.get_string("default_apps.files")),
            default_terminal: clean_desktop_id(cfg.get_string("default_apps.terminal")),
            theme: pick(cfg.get_string("personalization.theme"), &THEMES, "glass"),
            accent: pick(cfg.get_string("personalization.accent"), &ACCENTS, "orange"),
            wallpaper: pick(
                cfg.get_string("personalization.wallpaper"),
                &WALLPAPERS,
                "deep-sea",
            ),
            show_taskbar_clock: b("personalization.taskbar_clock", d.show_taskbar_clock),
            game_mode: b("gaming.game_mode", d.game_mode),
            fps_overlay: b("gaming.fps_overlay", d.fps_overlay),
            game_capture: b("gaming.capture", d.game_capture),
            capture_quality: pick(
                cfg.get_string("gaming.capture_quality"),
                &CAPTURE_QUALITIES,
                "1080p",
            ),
            auto_login: b("accounts.auto_login", d.auto_login),
            lock_after_min: pick_int(
                cfg.get_int("accounts.lock_after_min"),
                &LOCK_AFTER_MINS,
                d.lock_after_min,
            ),
            require_password_on_wake: b(
                "accounts.require_password_on_wake",
                d.require_password_on_wake,
            ),
            timezone: cfg
                .get_string("time.timezone")
                .map(str::trim)
                .filter(|z| settings_time_language::valid_timezone(z))
                .map(str::to_string)
                .unwrap_or_default(),
            language: pick_pair(cfg.get_string("time.language"), &LANGUAGES, "en-us"),
            keyboard_layout: pick_pair(
                cfg.get_string("time.keyboard_layout"),
                &KEYBOARD_LAYOUTS,
                "us",
            ),
            time_format: pick_pair(cfg.get_string("time.time_format"), &TIME_FORMATS, "24h"),
            date_format: pick_pair(cfg.get_string("time.date_format"), &DATE_FORMATS, "long"),
            first_day: pick(cfg.get_string("time.first_day"), &FIRST_DAYS, "monday"),
            update_channel: pick(cfg.get_string("update.channel"), &UPDATE_CHANNELS, "stable"),
            auto_updates: b("update.auto", d.auto_updates),
            location: b("privacy.location", d.location),
            microphone: b("privacy.microphone", d.microphone),
            camera: b("privacy.camera", d.camera),
            activity_history: b("privacy.activity_history", d.activity_history),
            nearby_discoverable: b("privacy.nearby_discoverable", d.nearby_discoverable),
            agent_access: b("privacy.agent_access", d.agent_access),
            text_scale_pct: cfg
                .get_int("appearance.text_scale_pct")
                .or_else(|| cfg.get_int("accessibility.text_scale_pct"))
                .map(|v| slider_clamp(v, 80, 225, 5))
                .unwrap_or(d.text_scale_pct),
            ui_scale_pct: cfg
                .get_int("appearance.ui_scale_pct")
                .map(|v| slider_clamp(v, 75, 200, 5))
                .unwrap_or(d.ui_scale_pct),
            padding_pct: cfg
                .get_int("appearance.padding_pct")
                .map(|v| slider_clamp(v, 60, 160, 5))
                .unwrap_or(d.padding_pct),
            icon_scale_pct: cfg
                .get_int("appearance.icon_scale_pct")
                .map(|v| slider_clamp(v, 75, 200, 5))
                .unwrap_or(d.icon_scale_pct),
            radius_pct: cfg
                .get_int("appearance.radius_pct")
                .map(|v| slider_clamp(v, 0, 200, 10))
                .unwrap_or(d.radius_pct),
            taskbar_pct: cfg
                .get_int("appearance.taskbar_pct")
                .map(|v| slider_clamp(v, 75, 150, 5))
                .unwrap_or(d.taskbar_pct),
            sidebar_pct: cfg
                .get_int("appearance.sidebar_pct")
                .map(|v| slider_clamp(v, 75, 150, 5))
                .unwrap_or(d.sidebar_pct),
            density_preset: pick(
                cfg.get_string("appearance.density_preset"),
                &DENSITY_PRESETS,
                "default",
            ),
            high_contrast: b("accessibility.high_contrast", d.high_contrast),
            reduce_motion: b("accessibility.reduce_motion", d.reduce_motion),
            large_cursor: b("accessibility.large_cursor", d.large_cursor),
            sticky_keys: b("accessibility.sticky_keys", d.sticky_keys),
            screen_reader: b("accessibility.screen_reader", d.screen_reader),
            do_not_disturb: b("notifications.do_not_disturb", d.do_not_disturb),
        }
    }

    pub fn to_config(&self) -> Config {
        let mut c = Config::new();
        let mut set = |k: &str, v: ConfigValue| c.set(k, v);
        let i = |v: u16| ConfigValue::Integer(v as i64);
        let s = |v: &str| ConfigValue::String(v.to_string());
        set("display.brightness_pct", i(self.brightness_pct as u16));
        set("display.night_light", ConfigValue::Bool(self.night_light));
        set("display.scale_pct", i(self.display_scale_pct));
        set("display.resolution", s(&self.display_resolution));
        set("display.orientation", s(&self.display_orientation));
        set("sound.volume_pct", i(self.volume_pct as u16));
        set("sound.muted", ConfigValue::Bool(self.muted));
        set("sound.system_sounds", ConfigValue::Bool(self.system_sounds));
        set("network.wifi", ConfigValue::Bool(self.wifi));
        set(
            "network.airplane_mode",
            ConfigValue::Bool(self.airplane_mode),
        );
        set(
            "network.metered",
            ConfigValue::Bool(self.metered_connection),
        );
        set("power.plan", s(&self.power_plan));
        set("power.battery_saver", ConfigValue::Bool(self.battery_saver));
        set("power.screen_off_min", i(self.screen_off_min));
        set("power.sleep_min", i(self.sleep_min));
        set("power.lid_action", s(&self.lid_action));
        set("storage.sense", ConfigValue::Bool(self.storage_sense));
        set("storage.cleanup_schedule", s(&self.cleanup_schedule));
        set(
            "bluetooth.enabled",
            ConfigValue::Bool(self.bluetooth_enabled),
        );
        set(
            "bluetooth.discoverable",
            ConfigValue::Bool(self.bluetooth_discoverable),
        );
        set(
            "bluetooth.auto_connect",
            ConfigValue::Bool(self.bluetooth_auto_connect),
        );
        set("printers.default", s(&self.default_printer));
        set("printers.duplex", ConfigValue::Bool(self.printer_duplex));
        set("printers.color", s(&self.printer_color));
        set("default_apps.browser", s(&self.default_browser));
        set("default_apps.mail", s(&self.default_mail));
        set("default_apps.files", s(&self.default_files));
        set("default_apps.terminal", s(&self.default_terminal));
        set("personalization.theme", s(&self.theme));
        set("personalization.accent", s(&self.accent));
        set("personalization.wallpaper", s(&self.wallpaper));
        set(
            "personalization.taskbar_clock",
            ConfigValue::Bool(self.show_taskbar_clock),
        );
        set("gaming.game_mode", ConfigValue::Bool(self.game_mode));
        set("gaming.fps_overlay", ConfigValue::Bool(self.fps_overlay));
        set("gaming.capture", ConfigValue::Bool(self.game_capture));
        set("gaming.capture_quality", s(&self.capture_quality));
        set("accounts.auto_login", ConfigValue::Bool(self.auto_login));
        set("accounts.lock_after_min", i(self.lock_after_min));
        set(
            "accounts.require_password_on_wake",
            ConfigValue::Bool(self.require_password_on_wake),
        );
        set("time.timezone", s(&self.timezone));
        set("time.language", s(&self.language));
        set("time.keyboard_layout", s(&self.keyboard_layout));
        set("time.time_format", s(&self.time_format));
        set("time.date_format", s(&self.date_format));
        set("time.first_day", s(&self.first_day));
        set("update.channel", s(&self.update_channel));
        set("update.auto", ConfigValue::Bool(self.auto_updates));
        set("privacy.location", ConfigValue::Bool(self.location));
        set("privacy.microphone", ConfigValue::Bool(self.microphone));
        set("privacy.camera", ConfigValue::Bool(self.camera));
        set(
            "privacy.activity_history",
            ConfigValue::Bool(self.activity_history),
        );
        set(
            "privacy.nearby_discoverable",
            ConfigValue::Bool(self.nearby_discoverable),
        );
        set("privacy.agent_access", ConfigValue::Bool(self.agent_access));
        set("accessibility.text_scale_pct", i(self.text_scale_pct));
        set("appearance.text_scale_pct", i(self.text_scale_pct));
        set("appearance.ui_scale_pct", i(self.ui_scale_pct));
        set("appearance.padding_pct", i(self.padding_pct));
        set("appearance.icon_scale_pct", i(self.icon_scale_pct));
        set("appearance.radius_pct", i(self.radius_pct));
        set("appearance.taskbar_pct", i(self.taskbar_pct));
        set("appearance.sidebar_pct", i(self.sidebar_pct));
        set("appearance.density_preset", s(&self.density_preset));
        // Mirror to Explorer's preset key (shared file).
        set(
            "appearance.density",
            s(match self.density_preset.as_str() {
                "compact" => "compact",
                "spacious" | "large" => "spacious",
                _ => "comfortable",
            }),
        );
        set(
            "accessibility.high_contrast",
            ConfigValue::Bool(self.high_contrast),
        );
        set(
            "accessibility.reduce_motion",
            ConfigValue::Bool(self.reduce_motion),
        );
        set(
            "accessibility.large_cursor",
            ConfigValue::Bool(self.large_cursor),
        );
        set(
            "accessibility.sticky_keys",
            ConfigValue::Bool(self.sticky_keys),
        );
        set(
            "accessibility.screen_reader",
            ConfigValue::Bool(self.screen_reader),
        );
        set(
            "notifications.do_not_disturb",
            ConfigValue::Bool(self.do_not_disturb),
        );
        c
    }

    pub fn file_path() -> PathBuf {
        if let Ok(p) = std::env::var("CRABBY_SETTINGS_FILE") {
            if !p.trim().is_empty() {
                return PathBuf::from(p);
            }
        }
        home_dir().join(".config/crabby/settings.toml")
    }

    /// Missing/corrupt file -> defaults (never a startup failure).
    pub fn load() -> Self {
        Self::from_config(&load_config_file())
    }

    /// Merge-save: overlay only the keys this struct owns onto
    /// whatever is already on disk. The file is shared — the
    /// explorer writes `appearance.*`/`behavior.*` and the
    /// extension settings modules write `ext.*` into the same
    /// `CRABBY_SETTINGS_FILE` — so truncating it here (the old
    /// behaviour) silently wiped their preferences on every shell
    /// save. The write itself is atomic (temp file + rename), so a
    /// crash mid-save cannot leave a half-written file either.
    pub fn save(&self) -> std::io::Result<()> {
        write_config_merged(&self.to_config())
    }

    /// Current size/density tokens; also published to suite-ui so
    /// shared chrome in this process rescales live.
    pub fn density(&self) -> crabby_suite_ui::UiDensity {
        crabby_suite_ui::UiDensity {
            ui_scale_pct: self.ui_scale_pct,
            text_scale_pct: self.text_scale_pct,
            padding_pct: self.padding_pct,
            icon_scale_pct: self.icon_scale_pct,
            radius_pct: self.radius_pct,
            taskbar_pct: self.taskbar_pct,
            sidebar_pct: self.sidebar_pct,
        }
        .clamped()
    }
    pub fn publish_density(&self) {
        crabby_suite_ui::set_density(self.density());
    }
}

/// Hard bound for the settings document, shared by the plain
/// and checked loaders: a hostile/oversized file must never be
/// read into memory whole, and must never be treated as an
/// empty document a following write may replace.
pub const MAX_SETTINGS_BYTES: u64 = 2 * 1024 * 1024;

/// The on-disk settings document, or an empty config when the file
/// is missing/corrupt/oversized (never a startup failure). The
/// read is bounded exactly like the checked loader; callers that
/// write afterwards must use [`load_config_file_checked`] (or
/// [`write_config_merged`], which does) so a corrupt original is
/// refused, not silently replaced by the empty fallback.
pub fn load_config_file() -> Config {
    load_config_file_at(&Settings::file_path())
}

fn load_config_file_at(path: &Path) -> Config {
    load_config_file_checked_at(path).unwrap_or_default()
}

/// Checked variant for whole-document operations (import,
/// reset-all, clear-override, export): a missing file is an empty
/// document, but a present-yet-corrupt or oversized file is an
/// error — never silently treated as empty, which would let the
/// following whole-document write destroy the recoverable
/// original. Bounded read for the same reason.
pub fn load_config_file_checked() -> Result<Config, String> {
    load_config_file_checked_at(&Settings::file_path())
}

fn load_config_file_checked_at(path: &Path) -> Result<Config, String> {
    use std::io::Read;
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::new()),
        Err(e) => return Err(format!("could not read {}: {e}", path.display())),
    };
    let mut buf = Vec::new();
    f.by_ref()
        .take(MAX_SETTINGS_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_SETTINGS_BYTES {
        return Err(format!(
            "{} exceeds {MAX_SETTINGS_BYTES} bytes; refusing whole-document operation",
            path.display()
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        format!(
            "{} is not valid UTF-8; refusing to overwrite it",
            path.display()
        )
    })?;
    Config::parse(&text).map_err(|e| {
        format!(
            "{} is corrupt ({e}); refusing to overwrite it",
            path.display()
        )
    })
}

/// Overlay `owned` onto the on-disk document and write it back
/// atomically, preserving every key the caller does not own.
/// The disk document is loaded with the checked (bounded)
/// loader: a corrupt/oversized file is refused with the
/// original left byte-for-byte intact for recovery, never
/// overwritten with the owned keys over an empty fallback —
/// that was silent data loss for every other writer's keys.
pub fn write_config_merged(owned: &Config) -> std::io::Result<()> {
    write_config_merged_at(&Settings::file_path(), owned)
}

fn write_config_merged_at(path: &Path, owned: &Config) -> std::io::Result<()> {
    let mut disk = load_config_file_checked_at(path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    disk.merge(owned);
    write_config_atomic(path, &disk)
}

/// Replace the whole settings document atomically. Only for
/// operations that already loaded and diffed the full document
/// (import, reset-all); ordinary writers use the merge-save so
/// they cannot clobber keys they do not own.
pub fn write_config_document(cfg: &Config) -> std::io::Result<()> {
    write_config_atomic(&Settings::file_path(), cfg)
}

pub(crate) fn write_config_atomic(path: &Path, cfg: &Config) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    // Temp file beside the target so rename stays on one
    // filesystem. Unique create_new name: a predictable temp would
    // let a pre-planted symlink redirect the write onto another
    // file before the rename.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("toml.tmp-{}-{nonce}", std::process::id()));
    let bytes = cfg.serialize();
    // Privacy preferences: owner-only on unix (0600), matching the
    // quarantine/audit handling elsewhere in the suite.
    let write_tmp = |tmp: &Path| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(tmp)?;
        f.write_all(bytes.as_bytes())?;
        f.sync_all()
    };
    if let Err(e) = write_tmp(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

// ---------- live system snapshot (read-only, honest) ----------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct StartupEntry {
    pub name: String,
    /// `.desktop` file name inside the autostart dir.
    pub file: String,
    pub exec: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DefaultAppRole {
    /// `browser` | `mail` | `files` | `terminal`
    pub role: &'static str,
    pub label: &'static str,
    /// Primary mimeapps.list key, empty for terminal (no
    /// freedesktop standard). Kept for callers that need one key;
    /// writes use `mimes` (every key the role owns).
    pub mime: &'static str,
    /// Every mimeapps.list key this role owns, e.g. browser owns
    /// http + https + text/html: setting only http left https
    /// links opening the old browser.
    pub mimes: &'static [&'static str],
    /// Current default desktop id for the primary key, if set.
    pub current: Option<String>,
    /// Per-key current defaults; divergence between keys (http
    /// set, https not) is shown in the row description instead of
    /// pretending the role has one clean default.
    pub current_by_mime: Vec<(String, Option<String>)>,
    /// Installed candidate desktop ids.
    pub candidates: Vec<String>,
}

/// Every mimeapps.list key a default-app role owns (single source
/// for snapshot, row text, writes and reset).
pub fn default_app_mimes(role: &str) -> &'static [&'static str] {
    match role {
        "browser" => &[
            "x-scheme-handler/http",
            "x-scheme-handler/https",
            "text/html",
        ],
        "mail" => &["x-scheme-handler/mailto"],
        "files" => &["inode/directory"],
        _ => &[],
    }
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub platform: &'static str,
    pub os_name: String,
    pub kernel: String,
    pub uptime_secs: u64,
    /// e.g. "1920x1080 (card0-HDMI-A-1)"; empty when no DRM connector.
    pub displays: Vec<String>,
    /// Connected monitors from the display model (DRM sysfs on
    /// Linux; empty elsewhere). Drives resolution/orientation rows.
    pub monitors: Vec<MonitorInfo>,
    /// (percent, device name) when a backlight exists.
    pub backlight: Option<(u8, String)>,
    pub audio_cards: Vec<String>,
    pub interfaces: Vec<(String, String)>,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
    pub hostname: String,
    pub current_user: String,
    pub accounts: Vec<Account>,
    pub groups: Vec<String>,
    pub is_admin: bool,
    pub guest_present: bool,
    pub mem_avail_kb: u64,
    pub mem_total_kb: u64,
    pub cpu_count: usize,
    /// (name, charge percent, status) for the first battery.
    pub battery: Option<(String, u8, String)>,
    pub ac_online: Option<bool>,
    pub cpu_governor: Option<String>,
    /// (mount path, total bytes, available bytes) for `/` and home.
    pub mounts: Vec<(String, u64, u64)>,
    pub trash_bytes: u64,
    pub trash_items: u64,
    pub thumbnail_cache_bytes: u64,
    pub temp_bytes: u64,
    pub temp_truncated: bool,
    pub bluetooth_adapters: Vec<String>,
    pub bluetooth_soft_blocked: Option<bool>,
    pub paired_devices: Vec<String>,
    pub printers: Vec<String>,
    pub system_default_printer: Option<String>,
    pub cups_present: bool,
    pub autostart: Vec<StartupEntry>,
    pub autostart_system_count: usize,
    pub default_apps: Vec<DefaultAppRole>,
    pub timezone: Option<String>,
    pub locale: Option<String>,
    pub keymap: Option<String>,
    pub gpu: Option<String>,
    pub controllers: Vec<String>,
    pub reboot_required: bool,
    /// e.g. "apt lists synced 2026-12-14"; None when unknown.
    pub package_sync: Option<String>,
    /// Live backend readouts (settings_backends); None when the
    /// platform tool is absent or did not answer. Rows must say
    /// "stored" rather than invent a value when these are None.
    pub audio_live: Option<String>,
    pub radio_live: Option<String>,
    pub display_modes_live: Option<String>,
    pub battery_detail: Option<String>,
    pub time_locale_live: Option<String>,
}

impl Snapshot {
    pub fn is_linux(&self) -> bool {
        self.platform == "Linux"
    }
    /// Honest stub text for a readout this platform cannot provide.
    pub fn unavailable(&self) -> String {
        format!("Not available on {} yet", self.platform)
    }
}

/// First mode line of a DRM connector's `modes` file is preferred.
pub fn parse_display_mode(modes: &str) -> Option<String> {
    modes
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
}

pub fn backlight_pct(brightness: u64, max: u64) -> Option<u8> {
    // Brightness past max is incoherent, not 100%
    // (proof19): refuse rather than clamp a forged or
    // broken readout into full brightness.
    if max == 0 || brightness > max {
        return None;
    }
    Some(((brightness as u128 * 100 + max as u128 / 2) / max as u128) as u8)
}

/// `/proc/asound/cards`: lines like ` 0 [PCH ]: HDA-Intel - HDA Intel PCH`.
pub fn parse_asound_cards(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((_, rest)) = line.split_once("]:") else {
            continue;
        };
        let name = rest
            .trim()
            .split(" - ")
            .last()
            .unwrap_or(rest.trim())
            .trim();
        if !name.is_empty() {
            out.push(name.to_string());
        }
    }
    out
}

pub fn parse_resolv(text: &str) -> Vec<String> {
    // Exact keyword + a single parseable IP (proof19):
    // "nameserverXYZ" and "999.1.1.1" are not DNS servers.
    // Deduped and capped.
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("nameserver") else {
            continue;
        };
        if !rest.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let mut tokens = rest.split_whitespace();
        let (Some(ip), None) = (tokens.next(), tokens.next()) else {
            continue;
        };
        if ip.parse::<std::net::IpAddr>().is_ok() && !out.iter().any(|v| v == ip) {
            out.push(ip.to_string());
            if out.len() >= 16 {
                break;
            }
        }
    }
    out
}

/// Default gateway from `/proc/net/route` (little-endian hex IPv4).
pub fn parse_default_gateway(text: &str) -> Option<String> {
    // Mask and metric matter (proof19): destination 0 with
    // a non-zero mask is not a default route, and the
    // kernel picks the lowest metric, not the first line.
    // Equal-metric defaults via different gateways are
    // ambiguous and claim neither.
    let mut best: Option<(u32, String)> = None;
    let mut ambiguous = false;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[0] == "Iface" {
            continue;
        }
        if f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        if f[2].len() != 8 || !f[2].bytes().all(|b| b.is_ascii_hexdigit()) || f[2] == "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(f[3], 16) else {
            continue;
        };
        if flags & 0x1 == 0 {
            continue;
        }
        let metric_ok = !f[6].is_empty()
            && f[6].bytes().all(|b| b.is_ascii_digit())
            && !(f[6].len() > 1 && f[6].starts_with('0'));
        if !metric_ok {
            continue;
        }
        let Ok(metric) = f[6].parse::<u32>() else {
            continue;
        };
        let v = u32::from_str_radix(f[2], 16).ok()?;
        let gateway = format!(
            "{}.{}.{}.{}",
            v & 0xff,
            (v >> 8) & 0xff,
            (v >> 16) & 0xff,
            (v >> 24) & 0xff
        );
        match &best {
            None => best = Some((metric, gateway)),
            Some((m, _)) if metric < *m => {
                best = Some((metric, gateway));
                ambiguous = false;
            }
            Some((m, g)) if metric == *m && *g != gateway => ambiguous = true,
            _ => {}
        }
    }
    if ambiguous {
        None
    } else {
        best.map(|(_, g)| g)
    }
}

/// Human accounts from `/etc/passwd` (uid 1000..60000, real shell).
pub fn parse_passwd(text: &str) -> Vec<Account> {
    // Exactly seven fields and canonical ids (proof19):
    // a garbage gid must not become root group 0, and a
    // duplicate name/uid claims its identity first.
    let canonical = |v: &str| -> Option<u32> {
        if v.is_empty()
            || v.len() > 10
            || !v.bytes().all(|b| b.is_ascii_digit())
            || (v.len() > 1 && v.starts_with('0'))
        {
            return None;
        }
        v.parse().ok()
    };
    let mut out = Vec::new();
    let mut claimed_names: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut claimed_uids: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 4 {
            continue;
        }
        let name_claimed = !claimed_names.insert(f[0]);
        let ids = match (canonical(f[2]), canonical(f[3])) {
            (Some(uid), Some(gid)) => Some((uid, gid)),
            _ => None,
        };
        let uid_claimed = match ids {
            Some((uid, _)) => !claimed_uids.insert(uid),
            None => false,
        };
        if f.len() != 7 || name_claimed || uid_claimed {
            continue;
        }
        let Some((uid, gid)) = ids else {
            continue;
        };
        let shell = f[6];
        if f[0].is_empty()
            || f[0].chars().any(|c| c.is_control() || c.is_whitespace())
            || !(1000..60000).contains(&uid)
            || shell.is_empty()
            || shell.chars().any(|c| c.is_control() || c.is_whitespace())
            || shell.ends_with("nologin")
            || shell.ends_with("/false")
        {
            continue;
        }
        out.push(Account {
            name: f[0].to_string(),
            uid,
            gid,
            gecos: f[4].split(',').next().unwrap_or("").trim().to_string(),
            home: f[5].to_string(),
            shell: shell.to_string(),
        });
    }
    out.sort_by_key(|a| a.uid);
    out.truncate(512);
    out
}

/// Groups a user belongs to from `/etc/group`, plus admin membership
/// (sudo/wheel/admin). Primary group is resolved by the caller.
pub fn parse_groups(text: &str, user: &str) -> (Vec<String>, bool) {
    // An empty user is nobody (proof19): "".split(',')
    // yielded [""] and reported sudo membership. Exactly
    // four fields, canonical gid, and a duplicated admin
    // group poisons the admin claim instead of unioning.
    if user.is_empty() || user.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return (Vec::new(), false);
    }
    let mut groups: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut admin = false;
    let mut admin_poisoned = false;
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 4
            || f[0].is_empty()
            || f[0].chars().any(|c| c.is_control() || c.is_whitespace())
            || f[2].is_empty()
            || !f[2].bytes().all(|b| b.is_ascii_digit())
            || (f[2].len() > 1 && f[2].starts_with('0'))
        {
            continue;
        }
        let is_admin_group = matches!(f[0], "sudo" | "wheel" | "admin");
        if !seen.insert(f[0]) {
            if is_admin_group {
                admin_poisoned = true;
            }
            continue;
        }
        if f[3].split(',').any(|m| m == user) {
            groups.push(f[0].to_string());
            if is_admin_group {
                admin = true;
            }
        }
    }
    groups.sort();
    (groups, admin && !admin_poisoned)
}

pub fn parse_os_release(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        l.strip_prefix("PRETTY_NAME=")
            .map(|v| v.trim().trim_matches('"').to_string())
            .filter(|v| !v.is_empty())
    })
}

pub fn parse_uptime(text: &str) -> u64 {
    // Canonical /proc decimal only (proof19): "inf"
    // saturated to u64::MAX and "-5" read as a reading.
    let Some(first) = text.split_whitespace().next() else {
        return 0;
    };
    let (whole, frac) = match first.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (first, None),
    };
    let plain = !whole.is_empty()
        && whole.bytes().all(|b| b.is_ascii_digit())
        && !(whole.len() > 1 && whole.starts_with('0'))
        && frac.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
    if !plain {
        return 0;
    }
    match first.parse::<f64>() {
        // Beyond a century is corrupt, not uptime.
        Ok(v) if v.is_finite() && (0.0..=100.0 * 365.25 * 86_400.0).contains(&v) => v as u64,
        _ => 0,
    }
}

pub fn format_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, (secs % 86400) / 3600, (secs % 3600) / 60);
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

/// Printer names from CUPS `printers.conf` (`<Printer name>` blocks).
pub fn parse_cups_printers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line
            .strip_prefix("<Printer ")
            .or_else(|| line.strip_prefix("<DefaultPrinter "))
        {
            if let Some(name) = rest.strip_suffix('>') {
                let name = name.trim();
                if !name.is_empty() && !out.iter().any(|n: &String| n == name) {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}

/// `Default <name>` line from an `lpoptions` file.
pub fn parse_lpoptions_default(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        l.trim()
            .strip_prefix("Default ")
            .map(|v| v.split_whitespace().next().unwrap_or("").to_string())
            .filter(|v| !v.is_empty())
    })
}

/// `[Default Applications]` entries of mimeapps.list as (mime, id).
/// The first id in a `;`-separated list is the effective default.
pub fn parse_mimeapps(text: &str) -> Vec<(String, String)> {
    let mut in_defaults = false;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_defaults = line == "[Default Applications]";
            continue;
        }
        if !in_defaults || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let id = v
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .trim_end_matches(".desktop");
            if !k.trim().is_empty() && !id.is_empty() {
                out.push((k.trim().to_string(), id.to_string()));
            }
        }
    }
    out
}

/// Set (or with `None`, remove) one mimeapps.list default, preserving
/// every other line. Creates the section when missing.
pub fn mimeapps_set(text: &str, mime: &str, desktop_id: Option<&str>) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut in_defaults = false;
    let mut done = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if in_defaults && !done {
                if let Some(id) = desktop_id {
                    out.push(format!("{mime}={id}.desktop"));
                }
                done = true;
            }
            in_defaults = trimmed == "[Default Applications]";
            out.push(line.to_string());
            continue;
        }
        if in_defaults {
            if let Some((k, _)) = trimmed.split_once('=') {
                if k.trim() == mime {
                    if !done {
                        if let Some(id) = desktop_id {
                            out.push(format!("{mime}={id}.desktop"));
                        }
                        done = true;
                    }
                    continue; // drop the old entry (and duplicates)
                }
            }
        }
        out.push(line.to_string());
    }
    if !done {
        if let Some(id) = desktop_id {
            if !in_defaults {
                out.push("[Default Applications]".to_string());
            }
            out.push(format!("{mime}={id}.desktop"));
        }
    }
    let mut s = out.join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    s
}

/// One autostart `.desktop` file. Enabled unless Hidden=true or
/// X-GNOME-Autostart-enabled=false (freedesktop conventions).
pub fn parse_autostart(text: &str, file: &str) -> Option<StartupEntry> {
    // Fail closed (proof19): booleans are recognised
    // case-insensitively and anything else refuses the
    // entry (Hidden=TRUE used to stay enabled); Type must
    // be exactly Application and Exec non-empty, or the
    // entry is not startable; duplicate singleton keys or
    // a repeated [Desktop Entry] group refuse.
    let mut in_entry = false;
    let mut seen_entry = false;
    let (mut name, mut exec, mut typ) = (String::new(), String::new(), String::new());
    let mut seen: Vec<&str> = Vec::new();
    let mut enabled = true;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            if line == "[Desktop Entry]" {
                if seen_entry {
                    return None;
                }
                seen_entry = true;
            }
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return None;
        };
        let (k, v) = (k.trim(), v.trim());
        if matches!(
            k,
            "Name" | "Exec" | "Type" | "Hidden" | "X-GNOME-Autostart-enabled"
        ) {
            if seen.contains(&k) {
                return None;
            }
            seen.push(k);
        }
        match k {
            "Name" => name = v.to_string(),
            "Exec" => exec = v.to_string(),
            "Type" => typ = v.to_string(),
            "Hidden" => match v.to_ascii_lowercase().as_str() {
                "true" => enabled = false,
                "false" => {}
                _ => return None,
            },
            "X-GNOME-Autostart-enabled" => match v.to_ascii_lowercase().as_str() {
                "false" => enabled = false,
                "true" => {}
                _ => return None,
            },
            _ => {}
        }
    }
    if name.is_empty()
        || name.chars().any(|c| c.is_control())
        || typ != "Application"
        || exec.is_empty()
        || exec.chars().any(|c| c.is_control())
    {
        return None;
    }
    Some(StartupEntry {
        name,
        file: file.to_string(),
        exec,
        enabled,
    })
}

/// Flip an autostart entry by rewriting Hidden /
/// X-GNOME-Autostart-enabled, preserving other lines.
pub fn autostart_set_enabled(text: &str, enabled: bool) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut in_entry = false;
    let mut wrote = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if in_entry && !wrote {
                out.push(format!("Hidden={}", !enabled));
                wrote = true;
            }
            in_entry = trimmed == "[Desktop Entry]";
            out.push(line.to_string());
            continue;
        }
        if in_entry {
            if let Some((k, _)) = trimmed.split_once('=') {
                match k.trim() {
                    "Hidden" => {
                        if !wrote {
                            out.push(format!("Hidden={}", !enabled));
                            wrote = true;
                        }
                        continue;
                    }
                    "X-GNOME-Autostart-enabled" => {
                        out.push(format!("X-GNOME-Autostart-enabled={enabled}"));
                        continue;
                    }
                    _ => {}
                }
            }
        }
        out.push(line.to_string());
    }
    if !wrote {
        out.push(format!("Hidden={}", !enabled));
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// Game controllers from `/proc/bus/input/devices` Name lines.
pub fn parse_controllers(text: &str) -> Vec<String> {
    const KEYS: [&str; 8] = [
        "controller",
        "gamepad",
        "xbox",
        "playstation",
        "dualshock",
        "dualsense",
        "joystick",
        "8bitdo",
    ];
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("N: Name=") {
            let name = rest.trim().trim_matches('"');
            let lower = name.to_ascii_lowercase();
            if KEYS.iter().any(|k| lower.contains(k)) && !out.iter().any(|n: &String| n == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

/// `.../zoneinfo/Europe/Berlin` -> `Europe/Berlin`.
pub fn timezone_from_link(target: &str) -> Option<String> {
    target
        .split("zoneinfo/")
        .nth(1)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Bounded recursive size: never follows symlinks, stops after
/// `cap` entries (third return value flags truncation so callers
/// can say "at least").
pub fn dir_size_bounded(path: &Path, cap: usize) -> (u64, u64, bool) {
    let mut stack = vec![path.to_path_buf()];
    let (mut bytes, mut items, mut seen) = (0u64, 0u64, 0usize);
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            seen += 1;
            if seen > cap {
                return (bytes, items, true);
            }
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                items += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    (bytes, items, false)
}

pub fn autostart_dir() -> PathBuf {
    std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"))
        .join("autostart")
}

pub fn mimeapps_path() -> PathBuf {
    std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"))
        .join("mimeapps.list")
}

pub fn trash_dir() -> PathBuf {
    std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local/share"))
        .join("Trash")
}

pub fn thumbnail_cache_dir() -> PathBuf {
    std::env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".cache"))
        .join("thumbnails")
}

fn read_trim(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn sorted_dir_names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// Usage of a mounted path via statvfs(2). Linux only; other
/// platforms return `None` until their enumerators land (same
/// approach as crabby-diskmgr; std has no statvfs wrapper).
pub fn statvfs_usage(path: &str) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        // glibc/musl `struct statvfs` begins with unsigned-long
        // fields: f_bsize, f_frsize, f_blocks, f_bfree, f_bavail.
        // Only those are read; the buffer is oversized so either
        // libc's full struct fits.
        #[repr(C)]
        struct Statvfs {
            fields: [u64; 16],
        }
        extern "C" {
            fn statvfs(path: *const std::os::raw::c_char, buf: *mut Statvfs) -> i32;
        }
        let cpath = CString::new(path).ok()?;
        let mut buf = Statvfs { fields: [0; 16] };
        let rc = unsafe { statvfs(cpath.as_ptr(), &mut buf) };
        if rc != 0 {
            return None;
        }
        let frsize = if buf.fields[1] > 0 {
            buf.fields[1]
        } else {
            buf.fields[0]
        };
        if frsize == 0 {
            return None;
        }
        Some((
            buf.fields[2].saturating_mul(frsize),
            buf.fields[4].saturating_mul(frsize),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

pub fn snapshot() -> Snapshot {
    let platform = platform_name();
    // Connected monitors via the display model (DRM sysfs: modes,
    // EDID name/manufacturer). `displays` is the legacy string
    // readout derived from the same data, kept for other rows.
    let monitors: Vec<MonitorInfo> = crate::settings_display::read_system_monitors()
        .into_iter()
        .filter(|m| m.connected)
        .collect();
    let displays: Vec<String> = monitors
        .iter()
        .filter_map(|m| {
            m.preferred_mode()
                .map(|mode| format!("{} ({})", mode.resolution, m.id))
        })
        .collect();
    let mut backlight = None;
    if let Ok(rd) = std::fs::read_dir("/sys/class/backlight") {
        for e in rd.flatten() {
            let read = |f: &str| {
                std::fs::read_to_string(e.path().join(f))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
            };
            if let (Some(cur), Some(max)) = (read("brightness"), read("max_brightness")) {
                if let Some(p) = backlight_pct(cur, max) {
                    backlight = Some((p, e.file_name().to_string_lossy().into_owned()));
                    break;
                }
            }
        }
    }
    // Battery / AC from power_supply.
    let (mut battery, mut ac_online) = (None, None);
    for name in sorted_dir_names(Path::new("/sys/class/power_supply")) {
        let dir = Path::new("/sys/class/power_supply").join(&name);
        match read_trim(&dir.join("type")).as_deref() {
            Some("Battery") if battery.is_none() => {
                let pct = read_trim(&dir.join("capacity"))
                    .and_then(|v| v.parse::<u8>().ok())
                    .unwrap_or(0);
                let status = read_trim(&dir.join("status")).unwrap_or_else(|| "Unknown".into());
                let model = read_trim(&dir.join("model_name")).unwrap_or_else(|| name.clone());
                battery = Some((model, pct.min(100), status));
            }
            Some("Mains") if ac_online.is_none() => {
                ac_online = read_trim(&dir.join("online")).map(|v| v == "1");
            }
            _ => {}
        }
    }
    // Storage: root + home mounts, trash, thumbnail cache, temp.
    let home = home_dir();
    let mut mounts = Vec::new();
    for path in ["/".to_string(), home.to_string_lossy().into_owned()] {
        if mounts.iter().any(|(p, _, _)| *p == path) {
            continue;
        }
        if let Some((total, avail)) = statvfs_usage(&path) {
            mounts.push((path, total, avail));
        }
    }
    let (trash_bytes, trash_items, _) = dir_size_bounded(&trash_dir().join("files"), 20_000);
    let (thumbnail_cache_bytes, _, _) = dir_size_bounded(&thumbnail_cache_dir(), 20_000);
    let temp_path = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
    let (temp_bytes, _, temp_truncated) = dir_size_bounded(Path::new(&temp_path), 5_000);
    // Bluetooth adapters + rfkill soft-block + paired names (the
    // paired store is usually root-only; unreadable means empty).
    let bluetooth_adapters = sorted_dir_names(Path::new("/sys/class/bluetooth"));
    let mut bluetooth_soft_blocked = None;
    for name in sorted_dir_names(Path::new("/sys/class/rfkill")) {
        let dir = Path::new("/sys/class/rfkill").join(&name);
        if read_trim(&dir.join("type")).as_deref() == Some("bluetooth") {
            bluetooth_soft_blocked = read_trim(&dir.join("soft")).map(|v| v == "1");
            break;
        }
    }
    let mut paired_devices = Vec::new();
    for adapter in sorted_dir_names(Path::new("/var/lib/bluetooth")) {
        let base = Path::new("/var/lib/bluetooth").join(&adapter);
        for dev in sorted_dir_names(&base) {
            if let Ok(info) = std::fs::read_to_string(base.join(&dev).join("info")) {
                if let Some(n) = info.lines().find_map(|l| l.trim().strip_prefix("Name=")) {
                    paired_devices.push(n.trim().to_string());
                }
            }
        }
    }
    // Printers (CUPS).
    let cups_conf = std::fs::read_to_string("/etc/cups/printers.conf").unwrap_or_default();
    let printers = parse_cups_printers(&cups_conf);
    let system_default_printer = [
        home.join(".cups/lpoptions"),
        PathBuf::from("/etc/cups/lpoptions"),
    ]
    .iter()
    .find_map(|p| {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|t| parse_lpoptions_default(&t))
    });
    // Startup entries (user autostart; system count for context).
    let mut autostart = Vec::new();
    for file in sorted_dir_names(&autostart_dir()) {
        if !file.ends_with(".desktop") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(autostart_dir().join(&file)) {
            if let Some(entry) = parse_autostart(&text, &file) {
                autostart.push(entry);
            }
        }
    }
    autostart.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    let autostart_system_count = sorted_dir_names(Path::new("/etc/xdg/autostart"))
        .iter()
        .filter(|f| f.ends_with(".desktop"))
        .count();
    // Default apps: current from mimeapps.list, candidates from
    // installed .desktop apps (MimeType / Categories).
    let mime_defaults = std::fs::read_to_string(mimeapps_path())
        .map(|t| parse_mimeapps(&t))
        .unwrap_or_default();
    let apps = crate::discover_apps();
    let candidates = |mimes: &[&str], category: &str, name_key: &str| -> Vec<String> {
        let mut out: Vec<String> = apps
            .iter()
            .filter(|a| !a.id.is_empty())
            .filter(|a| {
                a.mime_types.split(';').any(|m| mimes.contains(&m.trim()))
                    || a.categories.split(';').any(|c| c.trim() == category)
                    || (!name_key.is_empty() && a.name.to_lowercase().contains(name_key))
            })
            .map(|a| a.id.clone())
            .collect();
        out.sort();
        out.dedup();
        out
    };
    let role = |role: &'static str,
                label: &'static str,
                mimes: &'static [&'static str],
                cands: Vec<String>| {
        let current_by_mime: Vec<(String, Option<String>)> = mimes
            .iter()
            .map(|mime| {
                (
                    mime.to_string(),
                    mime_defaults
                        .iter()
                        .find(|(m, _)| m == mime)
                        .map(|(_, id)| id.clone()),
                )
            })
            .collect();
        DefaultAppRole {
            role,
            label,
            mime: mimes.first().copied().unwrap_or(""),
            mimes,
            current: current_by_mime.first().and_then(|(_, id)| id.clone()),
            current_by_mime,
            candidates: cands,
        }
    };
    // Role -> every mimeapps.list key it owns. Browser must cover
    // https + text/html too, or half the links keep the old app.
    let browser_mimes: &[&str] = default_app_mimes("browser");
    let default_apps = vec![
        role(
            "browser",
            "Web browser",
            browser_mimes,
            candidates(browser_mimes, "WebBrowser", ""),
        ),
        role(
            "mail",
            "Email",
            &["x-scheme-handler/mailto"],
            candidates(&["x-scheme-handler/mailto"], "Email", ""),
        ),
        role(
            "files",
            "File manager",
            &["inode/directory"],
            candidates(&["inode/directory"], "FileManager", ""),
        ),
        role(
            "terminal",
            "Terminal",
            &[],
            candidates(&[], "TerminalEmulator", "terminal"),
        ),
    ];
    // Time / language.
    let timezone = std::fs::read_link("/etc/localtime")
        .ok()
        .and_then(|t| timezone_from_link(&t.to_string_lossy()))
        .or_else(|| read_trim(Path::new("/etc/timezone")));
    let locale = std::env::var("LANG")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/locale.conf")
                .ok()
                .and_then(|t| {
                    t.lines().find_map(|l| {
                        l.trim()
                            .strip_prefix("LANG=")
                            .map(|v| v.trim().trim_matches('"').to_string())
                    })
                })
        });
    let keymap = std::fs::read_to_string("/etc/vconsole.conf")
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("KEYMAP=")
                    .map(|v| v.trim().trim_matches('"').to_string())
            })
        });
    // GPU driver from DRM card uevent.
    let mut gpu = None;
    for name in sorted_dir_names(Path::new("/sys/class/drm")) {
        if !name.starts_with("card") || name.contains('-') {
            continue;
        }
        let uevent = Path::new("/sys/class/drm")
            .join(&name)
            .join("device/uevent");
        if let Ok(text) = std::fs::read_to_string(&uevent) {
            if let Some(driver) = text.lines().find_map(|l| l.strip_prefix("DRIVER=")) {
                let vendor = read_trim(
                    &Path::new("/sys/class/drm")
                        .join(&name)
                        .join("device/vendor"),
                );
                gpu = Some(match vendor {
                    Some(v) => format!("{} ({})", driver.trim(), v.trim_start_matches("0x")),
                    None => driver.trim().to_string(),
                });
                break;
            }
        }
    }
    // Package metadata freshness (local only, no network check).
    let package_sync = [
        ("apt", "/var/lib/apt/lists"),
        ("pacman", "/var/lib/pacman/sync"),
        ("dnf", "/var/cache/dnf"),
    ]
    .iter()
    .find_map(|(mgr, dir)| {
        let modified = std::fs::metadata(dir).and_then(|m| m.modified()).ok()?;
        let secs = modified
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if secs < 946_684_800 {
            return None; // epoch/placeholder mtime, not a real sync
        }
        Some(format!(
            "{mgr} metadata synced {}",
            crate::format_date_style(secs, 0, "iso")
        ))
    });
    // Live backend readouts: argv-only platform tools with a short
    // timeout, gated on the tool existing (and, for display modes,
    // on a graphical session) so headless snapshots stay fast and
    // honest. Absent tool = None = row says stored/unavailable.
    let (audio_live, radio_live, display_modes_live, battery_detail, time_locale_live) = if platform
        == "Linux"
    {
        use crate::settings_backends as backends;
        let caps = backends::Capabilities::probe(&backends::path_dirs());
        let runner = backends::SystemRunner {
            timeout: std::time::Duration::from_millis(700),
        };
        let audio = backends::read_audio_state(&runner, &caps).map(|a| a.label());
        let radio = backends::read_radio_state(&runner, &caps).map(|r| {
            let on_off = |v: Option<bool>| match v {
                Some(true) => "on",
                Some(false) => "off",
                None => "unknown",
            };
            format!("Wi-Fi {}, airplane {}", on_off(r.wifi), on_off(r.airplane))
        });
        let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        let display = if wayland || std::env::var_os("DISPLAY").is_some() {
            let outs = backends::read_display_outputs(&runner, &caps, wayland);
            let labels: Vec<String> = outs
                .iter()
                .filter(|o| o.connected)
                .map(|o| o.label())
                .collect();
            (!labels.is_empty()).then(|| labels.join(", "))
        } else {
            None
        };
        let battery =
            backends::read_battery_detail(Path::new("/sys/class/power_supply")).map(|b| b.label());
        let time_locale = backends::read_time_locale(&runner, &caps).and_then(|s| {
            let mut parts = Vec::new();
            if let Some(z) = &s.timezone {
                parts.push(z.clone());
            }
            if let Some(ntp) = s.ntp {
                parts.push(format!("NTP {}", if ntp { "on" } else { "off" }));
            }
            if let Some(l) = &s.locale {
                parts.push(l.clone());
            }
            (!parts.is_empty()).then(|| parts.join(", "))
        });
        (audio, radio, display, battery, time_locale)
    } else {
        // Windows/macOS stock-tool readouts (osascript/netsh/
        // tzutil/pmset/system_profiler/WMI...). Absent tool =
        // None = row says stored/unavailable, same contract.
        use crate::settings_backends as backends;
        use crate::settings_backends_platform as platform_backends;
        let platform = crate::settings_display::Platform::current();
        let caps = platform_backends::ToolCaps::probe(&backends::path_dirs());
        let runner = backends::SystemRunner {
            timeout: std::time::Duration::from_millis(700),
        };
        let audio =
            platform_backends::read_audio_state_for(platform, &runner, &caps).map(|a| a.label());
        let radio = platform_backends::read_radio_state_for(platform, &runner, &caps).map(|r| {
            let on_off = |v: Option<bool>| match v {
                Some(true) => "on",
                Some(false) => "off",
                None => "unknown",
            };
            format!("Wi-Fi {}, airplane {}", on_off(r.wifi), on_off(r.airplane))
        });
        let labels: Vec<String> =
            platform_backends::read_display_outputs_for(platform, &runner, &caps)
                .iter()
                .filter(|o| o.connected)
                .map(|o| o.label())
                .collect();
        let display = (!labels.is_empty()).then(|| labels.join(", "));
        let battery =
            platform_backends::read_battery_for(platform, &runner, &caps).map(|b| b.label());
        let time_locale = platform_backends::read_time_locale_for(platform, &runner, &caps)
            .and_then(|s| {
                let mut parts = Vec::new();
                if let Some(z) = &s.timezone {
                    parts.push(z.clone());
                }
                if let Some(l) = &s.locale {
                    parts.push(l.clone());
                }
                (!parts.is_empty()).then(|| parts.join(", "))
            });
        (audio, radio, display, battery, time_locale)
    };
    let info = crate::sys_info();
    let accounts = std::fs::read_to_string("/etc/passwd")
        .map(|t| parse_passwd(&t))
        .unwrap_or_default();
    // USER is unset in some sessions; fall back to matching $HOME.
    let current_user = std::env::var("USER")
        .ok()
        .filter(|u| !u.trim().is_empty())
        .or_else(|| {
            let home = std::env::var("HOME").ok()?;
            accounts
                .iter()
                .find(|a| a.home == home)
                .map(|a| a.name.clone())
        })
        .or_else(|| {
            // Last resort: real uid from /proc/self/status -> passwd.
            let status = std::fs::read_to_string("/proc/self/status").ok()?;
            let uid: u32 = status
                .lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|v| v.parse().ok())?;
            let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
            passwd.lines().find_map(|line| {
                let f: Vec<&str> = line.split(':').collect();
                (f.len() >= 3 && f[2].parse::<u32>().ok() == Some(uid)).then(|| f[0].to_string())
            })
        })
        .unwrap_or_else(|| "unknown".into());
    let (mut groups, is_admin) = std::fs::read_to_string("/etc/group")
        .map(|t| parse_groups(&t, &current_user))
        .unwrap_or_default();
    // Primary group from passwd gid.
    if let Some(me) = accounts.iter().find(|a| a.name == current_user) {
        if let Ok(text) = std::fs::read_to_string("/etc/group") {
            for line in text.lines() {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() >= 3 && f[2].parse::<u32>().ok() == Some(me.gid) {
                    if !groups.iter().any(|g| g == f[0]) {
                        groups.insert(0, f[0].to_string());
                    }
                    break;
                }
            }
        }
    }
    Snapshot {
        platform,
        os_name: std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|t| parse_os_release(&t))
            .unwrap_or_else(|| platform.to_string()),
        kernel: read_trim(Path::new("/proc/sys/kernel/osrelease")).unwrap_or_default(),
        uptime_secs: std::fs::read_to_string("/proc/uptime")
            .map(|t| parse_uptime(&t))
            .unwrap_or(0),
        displays,
        monitors,
        backlight,
        audio_cards: std::fs::read_to_string("/proc/asound/cards")
            .map(|t| parse_asound_cards(&t))
            .unwrap_or_default(),
        interfaces: crate::net_interfaces(),
        gateway: std::fs::read_to_string("/proc/net/route")
            .ok()
            .and_then(|t| parse_default_gateway(&t)),
        dns: std::fs::read_to_string("/etc/resolv.conf")
            .map(|t| parse_resolv(&t))
            .unwrap_or_default(),
        hostname: crate::hostname(),
        guest_present: accounts.iter().any(|a| a.name == "guest"),
        current_user,
        accounts,
        groups,
        is_admin,
        mem_avail_kb: info.mem_avail_kb,
        mem_total_kb: info.mem_total_kb,
        cpu_count: info.cpu_count,
        battery,
        ac_online,
        cpu_governor: read_trim(Path::new(
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
        )),
        mounts,
        trash_bytes,
        trash_items,
        thumbnail_cache_bytes,
        temp_bytes,
        temp_truncated,
        bluetooth_adapters,
        bluetooth_soft_blocked,
        paired_devices,
        printers,
        system_default_printer,
        cups_present: Path::new("/etc/cups").exists(),
        autostart,
        autostart_system_count,
        default_apps,
        timezone,
        locale,
        keymap,
        gpu,
        controllers: std::fs::read_to_string("/proc/bus/input/devices")
            .map(|t| parse_controllers(&t))
            .unwrap_or_default(),
        reboot_required: Path::new("/var/run/reboot-required").exists(),
        package_sync,
        audio_live,
        radio_live,
        display_modes_live,
        battery_detail,
        time_locale_live,
    }
}

// ---------- row model the shell renders ----------

#[derive(Clone, Debug, PartialEq)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    /// Percent stepper; `frac` drives the mini bar.
    Stepper {
        label: String,
        frac: f32,
    },
    /// Action button; consequential ones confirm first.
    Button {
        label: String,
        danger: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: String,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
}

/// Percent slider row (Stepper kind: -/+ buttons + clickable bar).
fn slider(id: &str, label: &str, desc: &str, value: u16, lo: u16, hi: u16) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Stepper {
            label: format!("{value}%"),
            frac: (value.saturating_sub(lo)) as f32 / (hi - lo).max(1) as f32,
        },
    }
}

fn info(id: &str, label: &str, desc: &str, value: String) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Info(value),
    }
}
fn toggle(id: &str, label: &str, desc: &str, on: bool) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Toggle { on, locked: false },
    }
}
fn choice(id: &str, label: &str, desc: &str, options: &[&str], selected: &str) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Choice {
            options: options.iter().map(|s| title_case(s)).collect(),
            selected: options.iter().position(|o| *o == selected).unwrap_or(0),
        },
    }
}
fn choice_labeled(
    id: &str,
    label: &str,
    desc: &str,
    options: &[(&str, &str)],
    selected: &str,
) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Choice {
            options: options.iter().map(|(_, l)| l.to_string()).collect(),
            selected: options
                .iter()
                .position(|(v, _)| *v == selected)
                .unwrap_or(0),
        },
    }
}
/// Row constructors shared with the `settings_*.rs` model
/// modules' native `rows()` (registry extension pages). Ids are
/// native (unprefixed); the registry adds `ext.<module>.`.
pub(crate) fn row_info(id: &str, label: &str, desc: &str, value: String) -> Row {
    info(id, label, desc, value)
}
pub(crate) fn row_toggle(id: &str, label: &str, desc: &str, on: bool) -> Row {
    toggle(id, label, desc, on)
}
#[allow(dead_code)]
pub(crate) fn row_toggle_locked(id: &str, label: &str, desc: &str, on: bool) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Toggle { on, locked: true },
    }
}
pub(crate) fn row_choice(
    id: &str,
    label: &str,
    desc: &str,
    options: &[(&str, &str)],
    selected: &str,
) -> Row {
    choice_labeled(id, label, desc, options, selected)
}
pub(crate) fn row_stepper_pct(id: &str, label: &str, desc: &str, pct: u16) -> Row {
    slider(id, label, desc, pct.min(100), 0, 100)
}
#[allow(dead_code)]
pub(crate) fn row_button(id: &str, label: &str, desc: &str, button: &str, danger: bool) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Button {
            label: button.into(),
            danger,
        },
    }
}

/// Choice whose options are runtime values (printer names, desktop
/// ids, timezones, resolutions); the shell passes the chosen value
/// back. Options are NEVER truncated here: an earlier 4-option cap
/// made every candidate past the fourth unreachable in the UI and
/// invisible to the agent API. The segmented control renders a
/// sliding window instead (see [`choice_window`]).
fn choice_dynamic(id: &str, label: &str, desc: &str, options: Vec<String>, selected: &str) -> Row {
    let sel = options.iter().position(|o| o == selected).unwrap_or(0);
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Choice {
            options,
            selected: sel,
        },
    }
}

/// Visible window `[start, end)` of a segmented choice control:
/// at most `max` segments, always containing `selected`, sliding
/// as the selection moves so every option is reachable by clicking
/// toward an edge. Pure, so draw and hit-testing share it exactly.
pub fn choice_window(len: usize, selected: usize, max: usize) -> (usize, usize) {
    if len <= max || max == 0 {
        return (0, len);
    }
    let selected = selected.min(len - 1);
    // Keep one neighbour on the left when possible so the user can
    // step back as well as forward.
    let start = selected.saturating_sub(1).min(len - max);
    (start, start + max)
}
fn minutes_choice(id: &str, label: &str, desc: &str, options: &[u16], selected: u16) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Choice {
            options: options
                .iter()
                .map(|m| {
                    if *m == 0 {
                        "Never".to_string()
                    } else {
                        format!("{m} min")
                    }
                })
                .collect(),
            selected: options.iter().position(|o| *o == selected).unwrap_or(0),
        },
    }
}
fn button(id: &str, label: &str, desc: &str, button_label: &str, danger: bool) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Button {
            label: button_label.into(),
            danger,
        },
    }
}
fn title_case(s: &str) -> String {
    s.split('-')
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn rows(cat: Category, s: &Settings, snap: &Snapshot) -> Vec<Row> {
    match cat {
        Category::Display => {
            // Bound to the display model: connected monitors and
            // their real DRM modes. Refresh rate is deliberately
            // NOT a choice row: sysfs modes carry no rate (the
            // model fills a 60 Hz placeholder), so offering rates
            // would present a guess as hardware fact.
            let primary = snap.monitors.first();
            let monitor_desc = if let Some(live) = &snap.display_modes_live {
                format!("Live modes (xrandr/wlr-randr): {live}")
            } else {
                match primary {
                    Some(m) => format!(
                        "{} mode(s) from DRM; refresh not exposed by sysfs",
                        m.modes.len()
                    ),
                    None if snap.is_linux() => "From /sys/class/drm".into(),
                    None => snap.unavailable(),
                }
            };
            let monitor_value = match primary {
                Some(m) if snap.monitors.len() > 1 => {
                    format!("{} +{} more", m.label(), snap.monitors.len() - 1)
                }
                Some(m) => m.label(),
                None if snap.is_linux() => "No DRM display detected".into(),
                None => snap.unavailable(),
            };
            let (bright, bdesc) = match &snap.backlight {
                Some((p, dev)) => (
                    *p,
                    format!("Backlight {dev}; applied when writable (0% is dimmest, never black)"),
                ),
                None => (
                    s.brightness_pct,
                    "No backlight device; preference stored".into(),
                ),
            };
            let mut v = vec![info(
                "display.monitor",
                "Monitor",
                &monitor_desc,
                monitor_value,
            )];
            // Resolution: every mode of the primary monitor, full
            // list (UI windows it). Selected = stored preference
            // when the monitor supports it, else preferred mode.
            let resolutions: Vec<String> = primary
                .map(|m| {
                    let mut out: Vec<String> = Vec::new();
                    for mode in &m.modes {
                        let r = mode.resolution.to_string();
                        if !out.contains(&r) {
                            out.push(r);
                        }
                    }
                    out
                })
                .unwrap_or_default();
            if resolutions.is_empty() {
                v.push(info(
                    "display.resolution",
                    "Resolution",
                    if snap.display_modes_live.is_some() {
                        "Connected displays (xrandr/wlr-randr)"
                    } else {
                        "Connected displays (DRM)"
                    },
                    if let Some(live) = &snap.display_modes_live {
                        live.clone()
                    } else if snap.displays.is_empty() {
                        if snap.is_linux() {
                            "No DRM display detected".into()
                        } else {
                            snap.unavailable()
                        }
                    } else {
                        snap.displays.join(", ")
                    },
                ));
            } else {
                let preferred = primary
                    .and_then(|m| m.preferred_mode())
                    .map(|m| m.resolution.to_string())
                    .unwrap_or_else(|| resolutions[0].clone());
                let selected = if resolutions.contains(&s.display_resolution) {
                    s.display_resolution.clone()
                } else {
                    preferred
                };
                let desc = if !s.display_resolution.is_empty() && s.display_resolution != selected {
                    format!(
                        "Stored {} not supported by this monitor; applies via xrandr when present, asks first",
                        s.display_resolution
                    )
                } else {
                    "Applies via xrandr when present, else stored; asks first".into()
                };
                v.push(choice_dynamic(
                    "display.resolution",
                    "Resolution",
                    &desc,
                    resolutions,
                    &selected,
                ));
            }
            let orientation =
                Orientation::from_name(&s.display_orientation).unwrap_or(Orientation::Landscape);
            v.push(Row {
                id: "display.orientation".into(),
                label: "Orientation".into(),
                desc: "Applies via xrandr when present, else stored; asks first".into(),
                kind: RowKind::Choice {
                    options: Orientation::ALL
                        .iter()
                        .map(|o| o.label().to_string())
                        .collect(),
                    selected: Orientation::ALL
                        .iter()
                        .position(|o| *o == orientation)
                        .unwrap_or(0),
                },
            });
            v.push(Row {
                id: "display.brightness".into(),
                label: "Brightness".into(),
                desc: bdesc,
                kind: RowKind::Stepper {
                    label: format!("{bright}%"),
                    frac: bright as f32 / 100.0,
                },
            });
            v.push(slider(
                "display.scale",
                "Display scale",
                "75-200% in 5% steps; stored for the compositor/session",
                s.display_scale_pct,
                75,
                200,
            ));
            v.push(toggle(
                "display.night_light",
                "Night light",
                "Applied via gsettings (GNOME) when present, else stored; asks first",
                s.night_light,
            ));
            v
        }
        Category::Sound => {
            let out = if snap.audio_cards.is_empty() {
                if snap.is_linux() {
                    "No audio device detected".into()
                } else {
                    snap.unavailable()
                }
            } else {
                snap.audio_cards.join(", ")
            };
            vec![
                info(
                    "sound.output",
                    "Output device",
                    "From /proc/asound/cards",
                    out,
                ),
                Row {
                    id: "sound.volume".into(),
                    label: "Volume".into(),
                    desc: match &snap.audio_live {
                        Some(live) => format!("Live output {live}; applied via wpctl/pactl/amixer"),
                        None => "Applied via wpctl/pactl/amixer when present, else stored".into(),
                    },
                    kind: RowKind::Stepper {
                        label: if s.muted {
                            "Muted".into()
                        } else {
                            format!("{}%", s.volume_pct)
                        },
                        frac: if s.muted {
                            0.0
                        } else {
                            s.volume_pct as f32 / 100.0
                        },
                    },
                },
                toggle(
                    "sound.muted",
                    "Mute",
                    "Applied via wpctl/pactl/amixer when present, else stored",
                    s.muted,
                ),
                toggle(
                    "sound.system_sounds",
                    "System sounds",
                    "Applied via gsettings (GNOME) when present, else stored; asks first",
                    s.system_sounds,
                ),
                // Was apply/reset/quick-settings only with no core
                // row, so ext dispatch claimed a writable target
                // that Settings never rendered.
                toggle(
                    "notifications.dnd",
                    "Do not disturb",
                    "Silences notification banners; notification server picks it up on next start",
                    s.do_not_disturb,
                ),
            ]
        }
        Category::Network => {
            let ifaces = if snap.interfaces.is_empty() {
                if snap.is_linux() {
                    "No interfaces found".into()
                } else {
                    snap.unavailable()
                }
            } else {
                snap.interfaces
                    .iter()
                    .map(|(n, st)| format!("{n} ({st})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let wifi_desc = match &snap.radio_live {
                Some(live) => format!("Radio now: {live}; toggling asks first"),
                None => "Applied via nmcli/rfkill when present, else stored; asks first".into(),
            };
            vec![
                info(
                    "network.interfaces",
                    "Interfaces",
                    "From /sys/class/net",
                    ifaces,
                ),
                info(
                    "network.gateway",
                    "Default gateway",
                    "From /proc/net/route",
                    snap.gateway.clone().unwrap_or_else(|| "None".into()),
                ),
                info(
                    "network.dns",
                    "DNS servers",
                    "From /etc/resolv.conf",
                    if snap.dns.is_empty() {
                        "None configured".into()
                    } else {
                        snap.dns.join(", ")
                    },
                ),
                toggle("network.wifi", "Wi-Fi", &wifi_desc, s.wifi),
                toggle(
                    "network.airplane",
                    "Airplane mode",
                    "Applied via nmcli/rfkill when present, else stored; asks first",
                    s.airplane_mode,
                ),
                toggle(
                    "network.metered",
                    "Metered connection",
                    "Applied to the active connection via nmcli when present, else stored; asks first",
                    s.metered_connection,
                ),
            ]
        }
        Category::Power => {
            let battery = match (&snap.battery, snap.ac_online) {
                (Some((name, pct, status)), _) => format!("{name}: {pct}% ({status})"),
                (None, Some(true)) => "No battery; on AC power".into(),
                (None, Some(false)) => "No battery detected".into(),
                (None, None) => {
                    if snap.is_linux() {
                        "No battery or AC adapter detected".into()
                    } else {
                        snap.unavailable()
                    }
                }
            };
            let governor = snap
                .cpu_governor
                .as_deref()
                .map(|g| format!("CPU governor now: {g}"))
                .unwrap_or_else(|| "Stored; governor not readable".into());
            vec![
                info(
                    "power.battery",
                    "Battery",
                    "From /sys/class/power_supply",
                    snap.battery_detail.clone().unwrap_or(battery),
                ),
                choice(
                    "power.plan",
                    "Power plan",
                    &governor,
                    &POWER_PLANS,
                    &s.power_plan,
                ),
                toggle(
                    "power.battery_saver",
                    "Battery saver",
                    "Applied via powerprofilesctl/pmset when present, else stored; asks first",
                    s.battery_saver,
                ),
                minutes_choice(
                    "power.screen_off",
                    "Turn screen off",
                    "Asks first; else stored",
                    &SCREEN_OFF_MINS,
                    s.screen_off_min,
                ),
                minutes_choice(
                    "power.sleep",
                    "Sleep after",
                    "Asks first; else stored",
                    &SLEEP_MINS,
                    s.sleep_min,
                ),
                choice(
                    "power.lid_action",
                    "Lid close action",
                    "Applied via gsettings/powercfg when present, else stored; asks first",
                    &LID_ACTIONS,
                    &s.lid_action,
                ),
                info(
                    "power.uptime",
                    "Uptime",
                    "Since last boot (/proc/uptime)",
                    if snap.uptime_secs > 0 {
                        format_uptime(snap.uptime_secs)
                    } else if snap.is_linux() {
                        "Unknown".into()
                    } else {
                        snap.unavailable()
                    },
                ),
            ]
        }
        Category::Storage => {
            let mount_row = |id: &str, label: &str, path: &str| {
                let value = snap
                    .mounts
                    .iter()
                    .find(|(p, _, _)| p == path)
                    .map(|(_, total, avail)| {
                        format!("{} free of {}", human_bytes(*avail), human_bytes(*total))
                    })
                    .unwrap_or_else(|| {
                        if snap.is_linux() {
                            "Usage unavailable".into()
                        } else {
                            snap.unavailable()
                        }
                    });
                info(id, label, &format!("statvfs {path}"), value)
            };
            let home_path = home_dir().to_string_lossy().into_owned();
            vec![
                mount_row("storage.root", "System drive", "/"),
                mount_row("storage.home", "Home drive", &home_path),
                button(
                    "storage.empty_trash",
                    "Trash",
                    &format!(
                        "{} item(s), {} in ~/.local/share/Trash",
                        snap.trash_items,
                        human_bytes(snap.trash_bytes)
                    ),
                    "Empty trash",
                    true,
                ),
                button(
                    "storage.clear_thumbnails",
                    "Thumbnail cache",
                    &format!(
                        "{} in ~/.cache/thumbnails; regenerated as needed",
                        human_bytes(snap.thumbnail_cache_bytes)
                    ),
                    "Clear cache",
                    false,
                ),
                info(
                    "storage.temp",
                    "Temporary files",
                    "Measured, never auto-deleted by Crabby",
                    format!(
                        "{}{}",
                        if snap.temp_truncated { "at least " } else { "" },
                        human_bytes(snap.temp_bytes)
                    ),
                ),
                toggle(
                    "storage.sense",
                    "Storage sense",
                    "Cleanup policy applied to the host on confirm; asks first",
                    s.storage_sense,
                ),
                choice(
                    "storage.cleanup_schedule",
                    "Automatic cleanup",
                    "Applied to the host on confirm; asks first",
                    &CLEANUP_SCHEDULES,
                    &s.cleanup_schedule,
                ),
            ]
        }
        Category::Bluetooth => {
            let adapter = if snap.bluetooth_adapters.is_empty() {
                if snap.is_linux() {
                    "No Bluetooth adapter detected".into()
                } else {
                    snap.unavailable()
                }
            } else {
                snap.bluetooth_adapters.join(", ")
            };
            let radio_desc = match snap.bluetooth_soft_blocked {
                Some(true) => "Radio is soft-blocked (rfkill); toggling asks first",
                Some(false) => "Radio on (rfkill); toggling asks first",
                None => "Applied via rfkill when present, else stored",
            };
            vec![
                info(
                    "bluetooth.adapter",
                    "Adapter",
                    "From /sys/class/bluetooth",
                    adapter,
                ),
                toggle(
                    "bluetooth.enabled",
                    "Bluetooth",
                    radio_desc,
                    s.bluetooth_enabled,
                ),
                toggle(
                    "bluetooth.discoverable",
                    "Discoverable",
                    "Applied via bluetoothctl/blueutil when present, else stored; asks first",
                    s.bluetooth_discoverable,
                ),
                info(
                    "bluetooth.paired",
                    "Paired devices",
                    "From /var/lib/bluetooth when readable",
                    if snap.paired_devices.is_empty() {
                        "None readable".into()
                    } else {
                        snap.paired_devices.join(", ")
                    },
                ),
                toggle(
                    "bluetooth.auto_connect",
                    "Auto-connect paired devices",
                    "Stored preference",
                    s.bluetooth_auto_connect,
                ),
            ]
        }
        Category::Printers => {
            let list = if snap.printers.is_empty() {
                if snap.cups_present {
                    "No printers configured in CUPS".into()
                } else if snap.is_linux() {
                    "CUPS not installed or no printers".into()
                } else {
                    snap.unavailable()
                }
            } else {
                snap.printers.join(", ")
            };
            let mut v = vec![info(
                "printers.list",
                "Printers",
                "From /etc/cups/printers.conf",
                list,
            )];
            if snap.printers.len() > 1 {
                let selected = if s.default_printer.is_empty() {
                    snap.system_default_printer
                        .as_deref()
                        .unwrap_or(&snap.printers[0])
                } else {
                    &s.default_printer
                };
                v.push(choice_dynamic(
                    "printers.default",
                    "Default printer",
                    "Applied via lpoptions; asks first",
                    snap.printers.clone(),
                    selected,
                ));
            } else {
                v.push(info(
                    "printers.default",
                    "Default printer",
                    "From lpoptions",
                    snap.system_default_printer
                        .clone()
                        .or_else(|| snap.printers.first().cloned())
                        .unwrap_or_else(|| "None".into()),
                ));
            }
            v.push(toggle(
                "printers.duplex",
                "Two-sided printing",
                "CUPS default via lpoptions when present, else stored; asks first",
                s.printer_duplex,
            ));
            v.push(choice(
                "printers.color",
                "Color",
                "CUPS default via lpoptions; asks first",
                &PRINTER_COLORS,
                &s.printer_color,
            ));
            v.push(button(
                "printers.test_page",
                "Test page",
                "Prints the CUPS test page on the default printer",
                "Print test page",
                false,
            ));
            v
        }
        Category::DefaultApps => {
            let mut v = Vec::new();
            for role in &snap.default_apps {
                let id = format!("default_apps.{}", role.role);
                let stored = match role.role {
                    "browser" => &s.default_browser,
                    "mail" => &s.default_mail,
                    "files" => &s.default_files,
                    _ => &s.default_terminal,
                };
                if role.candidates.is_empty() {
                    v.push(info(
                        &id,
                        role.label,
                        "No installed candidate apps found",
                        role.current
                            .clone()
                            .unwrap_or_else(|| "System default".into()),
                    ));
                } else {
                    // Selected shows the SYSTEM default when one is
                    // set (that is what actually opens links), not
                    // a stale stored preference. Divergence between
                    // stored/system and between the role's own
                    // mime keys is named in the description.
                    let selected = role
                        .current
                        .clone()
                        .filter(|c| role.candidates.contains(c))
                        .or_else(|| {
                            (!stored.is_empty() && role.candidates.contains(stored))
                                .then(|| stored.clone())
                        })
                        .unwrap_or_else(|| role.candidates[0].clone());
                    let mut notes: Vec<String> = Vec::new();
                    if role.mimes.is_empty() {
                        notes.push("Stored preference (no freedesktop standard)".into());
                    } else {
                        notes.push(format!(
                            "Writes {} in mimeapps.list; asks first",
                            role.mimes.join(", ")
                        ));
                        let divergent: Vec<String> = role
                            .current_by_mime
                            .iter()
                            .filter(|(_, cur)| cur.as_deref() != role.current.as_deref())
                            .map(|(mime, cur)| {
                                format!("{mime}={}", cur.as_deref().unwrap_or("unset"))
                            })
                            .collect();
                        if !divergent.is_empty() {
                            notes.push(format!("currently split: {}", divergent.join(", ")));
                        }
                    }
                    if !stored.is_empty() && role.current.as_deref() != Some(stored.as_str()) {
                        if role.mimes.is_empty() {
                            // Terminal: stored IS the setting.
                        } else {
                            notes.push(format!(
                                "stored preference {stored} differs from system default"
                            ));
                        }
                    }
                    v.push(choice_dynamic(
                        &id,
                        role.label,
                        &notes.join("; "),
                        role.candidates.clone(),
                        &selected,
                    ));
                }
            }
            v.push(button(
                "default_apps.reset",
                "Reset defaults",
                "Removes Crabby-written mimeapps.list defaults (browser incl. https/text/html)",
                "Reset",
                false,
            ));
            v
        }
        Category::Startup => {
            let mut v = vec![info(
                "startup.count",
                "Startup apps",
                &format!(
                    "~/.config/autostart ({} system entries in /etc/xdg/autostart)",
                    snap.autostart_system_count
                ),
                format!(
                    "{} user entr{}",
                    snap.autostart.len(),
                    if snap.autostart.len() == 1 {
                        "y"
                    } else {
                        "ies"
                    }
                ),
            )];
            if snap.autostart.is_empty() {
                v.push(info(
                    "startup.none",
                    "No startup apps",
                    "Add .desktop files to ~/.config/autostart",
                    if snap.is_linux() {
                        "None".into()
                    } else {
                        snap.unavailable()
                    },
                ));
            }
            for entry in snap.autostart.iter().take(5) {
                v.push(toggle(
                    &format!("startup.entry:{}", entry.file),
                    &entry.name,
                    &format!("{}; toggling asks first", entry.file),
                    entry.enabled,
                ));
            }
            v.push(info(
                "startup.folder",
                "Autostart folder",
                "User entries live here as .desktop files",
                "~/.config/autostart".into(),
            ));
            v.push(button(
                "startup.open_folder",
                "Manage startup apps",
                "Opens the autostart folder in CrabbyFiles",
                "Open folder",
                false,
            ));
            v
        }
        Category::Personalization => vec![
            choice(
                "personalization.theme",
                "Theme",
                "Applies to shell chrome now",
                &THEMES,
                &s.theme,
            ),
            choice(
                "personalization.accent",
                "Accent color",
                "Applies to shell highlights now",
                &ACCENTS,
                &s.accent,
            ),
            choice(
                "personalization.wallpaper",
                "Wallpaper",
                "Desktop gradient, applies now",
                &WALLPAPERS,
                &s.wallpaper,
            ),
            choice(
                "personalization.density_preset",
                "Density",
                "Compact to Large; sliders fine-tune",
                &DENSITY_PRESETS,
                &s.density_preset,
            ),
            slider(
                "personalization.ui_scale",
                "UI scale",
                "Everything scales (75-200%)",
                s.ui_scale_pct,
                75,
                200,
            ),
            slider(
                "personalization.padding",
                "Padding & density",
                "Button/row/card padding and gaps (60-160%)",
                s.padding_pct,
                60,
                160,
            ),
            slider(
                "personalization.icon_scale",
                "Icon size",
                "Desktop, taskbar, sidebar and tile icons (75-200%)",
                s.icon_scale_pct,
                75,
                200,
            ),
            slider(
                "personalization.radius",
                "Corner radius",
                "0% square corners to 200% extra-round",
                s.radius_pct,
                0,
                200,
            ),
            slider(
                "personalization.taskbar_size",
                "Taskbar size",
                "Taskbar height and its buttons (75-150%)",
                s.taskbar_pct,
                75,
                150,
            ),
            slider(
                "personalization.sidebar_size",
                "Sidebar width",
                "Settings and app sidebars (75-150%)",
                s.sidebar_pct,
                75,
                150,
            ),
            toggle(
                "personalization.taskbar_clock",
                "Taskbar clock",
                "Show clock and date on the taskbar",
                s.show_taskbar_clock,
            ),
            info(
                "personalization.device",
                "Device name",
                "Hostname",
                snap.hostname.clone(),
            ),
        ],
        Category::Gaming => vec![
            info(
                "gaming.gpu",
                "Graphics",
                "DRM driver from /sys/class/drm",
                snap.gpu.clone().unwrap_or_else(|| {
                    if snap.is_linux() {
                        "No GPU driver detected".into()
                    } else {
                        snap.unavailable()
                    }
                }),
            ),
            info(
                "gaming.controllers",
                "Controllers",
                "From /proc/bus/input/devices",
                if snap.controllers.is_empty() {
                    "None detected".into()
                } else {
                    snap.controllers.join(", ")
                },
            ),
            toggle(
                "gaming.game_mode",
                "Game mode",
                "Stored; compositor priority wiring pending",
                s.game_mode,
            ),
            toggle(
                "gaming.fps_overlay",
                "FPS overlay",
                "Stored preference",
                s.fps_overlay,
            ),
            toggle(
                "gaming.capture",
                "Game capture",
                "Stored; recording backend pending",
                s.game_capture,
            ),
            choice(
                "gaming.capture_quality",
                "Capture quality",
                "Stored preference",
                &CAPTURE_QUALITIES,
                &s.capture_quality,
            ),
        ],
        Category::Users => {
            let me = snap.accounts.iter().find(|a| a.name == snap.current_user);
            let display_name = me
                .map(|a| a.gecos.as_str())
                .filter(|g| !g.is_empty())
                .unwrap_or(&snap.current_user);
            vec![
                info(
                    "accounts.current",
                    "Signed in as",
                    &format!(
                        "{} · uid {} · {}",
                        snap.hostname,
                        me.map(|a| a.uid.to_string()).unwrap_or_else(|| "?".into()),
                        me.map(|a| a.shell.as_str()).unwrap_or("shell unknown")
                    ),
                    format!("{display_name} ({})", snap.current_user),
                ),
                info(
                    "accounts.type",
                    "Account type",
                    "From sudo/wheel group membership",
                    if snap.is_admin {
                        "Administrator".into()
                    } else {
                        "Standard user".into()
                    },
                ),
                info(
                    "accounts.groups",
                    "Groups",
                    "From /etc/group",
                    if snap.groups.is_empty() {
                        "None readable".into()
                    } else {
                        snap.groups.join(", ")
                    },
                ),
                info(
                    "accounts.home",
                    "Home folder",
                    "Account home directory",
                    me.map(|a| a.home.clone()).unwrap_or_else(|| {
                        std::env::var("HOME").unwrap_or_else(|_| "unknown".into())
                    }),
                ),
                info(
                    "accounts.others",
                    "Other accounts",
                    &format!(
                        "Human users in /etc/passwd{}",
                        if snap.guest_present {
                            "; guest account present"
                        } else {
                            ""
                        }
                    ),
                    {
                        let others: Vec<&str> = snap
                            .accounts
                            .iter()
                            .filter(|a| a.name != snap.current_user)
                            .map(|a| a.name.as_str())
                            .collect();
                        if others.is_empty() {
                            "None".into()
                        } else {
                            others.join(", ")
                        }
                    },
                ),
                toggle(
                    "accounts.auto_login",
                    "Automatic login",
                    "Stored; display-manager wiring pending",
                    s.auto_login,
                ),
                minutes_choice(
                    "accounts.lock_after",
                    "Lock screen after",
                    "Applied via gsettings/defaults when present, else stored; asks first",
                    &LOCK_AFTER_MINS,
                    s.lock_after_min,
                ),
                toggle(
                    "accounts.require_password_on_wake",
                    "Require password on wake",
                    "Applied via gsettings/defaults when present, else stored; asks first",
                    s.require_password_on_wake,
                ),
            ]
        }
        Category::TimeLanguage => {
            // Bound to the settings_time_language catalog (21
            // zones, full list; UI windows it). Selected = stored
            // preference, else the system zone when catalogued,
            // else UTC -- and the description says which, instead
            // of silently showing UTC for an uncatalogued zone.
            let system_zone = snap.timezone.as_deref().unwrap_or("unknown");
            let catalog = timezone_ids();
            let selected_zone: String =
                if settings_time_language::valid_timezone(&s.timezone) && !s.timezone.is_empty() {
                    s.timezone.clone()
                } else if catalog.contains(&system_zone) {
                    system_zone.to_string()
                } else {
                    "UTC".to_string()
                };
            let offset = settings_time_language::timezone_offset_min(&selected_zone)
                .map(settings_time_language::format_utc_offset)
                .unwrap_or_default();
            let mut tz_desc = format!(
                "System zone: {system_zone}; {offset} standard; applies via timedatectl, asks first"
            );
            if !s.timezone.is_empty() && s.timezone != system_zone {
                tz_desc.push_str("; stored preference differs from system");
            }
            if !catalog.contains(&system_zone) && system_zone != "unknown" {
                tz_desc.push_str("; system zone not in catalog");
            }
            // A stored fixed-offset zone (Etc/GMT+n) is valid but
            // not a catalog row; keep it selectable/visible.
            let mut tz_options: Vec<String> = catalog.iter().map(|z| z.to_string()).collect();
            if !tz_options.contains(&selected_zone) {
                tz_options.insert(0, selected_zone.clone());
            }
            vec![
                choice_dynamic(
                    "time.timezone",
                    "Time zone",
                    &match &snap.time_locale_live {
                        Some(live) => format!("System (timedatectl/localectl): {live}; {tz_desc}"),
                        None => tz_desc.clone(),
                    },
                    tz_options,
                    &selected_zone,
                ),
                choice_labeled(
                    "time.language",
                    "Language",
                    &format!(
                        "System locale: {}; asks first",
                        snap.locale.as_deref().unwrap_or("unknown")
                    ),
                    &LANGUAGES,
                    &s.language,
                ),
                choice_labeled(
                    "time.keyboard_layout",
                    "Keyboard layout",
                    &format!(
                        "Console keymap: {}; asks first",
                        snap.keymap.as_deref().unwrap_or("unknown")
                    ),
                    &KEYBOARD_LAYOUTS,
                    &s.keyboard_layout,
                ),
                choice_labeled(
                    "time.time_format",
                    "Time format",
                    "Applies to shell clocks now and to the host on confirm",
                    &TIME_FORMATS,
                    &s.time_format,
                ),
                choice_labeled(
                    "time.date_format",
                    "Date format",
                    "Applies to shell dates now and to the host on confirm",
                    &DATE_FORMATS,
                    &s.date_format,
                ),
                choice(
                    "time.first_day",
                    "First day of week",
                    "Calendar apps; applied to the host on confirm",
                    &FIRST_DAYS,
                    &s.first_day,
                ),
            ]
        }
        Category::Update => vec![
            info(
                "update.os",
                "Operating system",
                &format!(
                    "Kernel {}",
                    if snap.kernel.is_empty() {
                        "unknown".into()
                    } else {
                        snap.kernel.clone()
                    }
                ),
                snap.os_name.clone(),
            ),
            info(
                "update.crabby_version",
                "Crabby version",
                "This shell build",
                env!("CARGO_PKG_VERSION").to_string(),
            ),
            choice(
                "update.channel",
                "Update channel",
                "Stored preference",
                &UPDATE_CHANNELS,
                &s.update_channel,
            ),
            toggle(
                "update.auto",
                "Automatic updates",
                "Stored; package manager wiring pending",
                s.auto_updates,
            ),
            button(
                "update.check",
                "Check for updates",
                "Reads local package metadata only; no network",
                "Check now",
                false,
            ),
            info(
                "update.last_sync",
                "Package metadata",
                "Local sync state",
                snap.package_sync
                    .clone()
                    .unwrap_or_else(|| "Unknown".into()),
            ),
            info(
                "update.reboot_required",
                "Restart required",
                "From /var/run/reboot-required",
                if snap.reboot_required {
                    "Yes".into()
                } else {
                    "No".into()
                },
            ),
        ],
        Category::Privacy => vec![
            Row {
                id: "privacy.telemetry".into(),
                label: "Telemetry".into(),
                desc: "Crabby collects none. This cannot be turned on.".into(),
                kind: RowKind::Toggle {
                    on: false,
                    locked: true,
                },
            },
            toggle(
                "privacy.location",
                "Location access",
                "Applied via gsettings (GNOME) when present, else stored; asks first",
                s.location,
            ),
            toggle(
                "privacy.microphone",
                "Microphone access",
                "Applied to the host on confirm (GNOME/ConsentStore); per-app prompts pending",
                s.microphone,
            ),
            toggle(
                "privacy.camera",
                "Camera access",
                "Applied to the host on confirm (GNOME/ConsentStore); per-app prompts pending",
                s.camera,
            ),
            toggle(
                "privacy.activity_history",
                "Activity history",
                "Applied to the host on confirm; nothing is recorded while off",
                s.activity_history,
            ),
            toggle(
                "privacy.nearby_discoverable",
                "Nearby sharing discoverable",
                "Stored; nearby share prompts still required",
                s.nearby_discoverable,
            ),
            toggle(
                "privacy.agent_access",
                "Agent access",
                "Allow semantic agent get/set/reset; enabling asks first",
                s.agent_access,
            ),
            button(
                "privacy.reset_all",
                "Reset all settings",
                "Back to defaults; stored in ~/.config/crabby/settings.toml",
                "Reset all",
                true,
            ),
        ],
        Category::Accessibility => vec![
            slider(
                "accessibility.text_scale",
                "Text size",
                "80-225% in 5% steps, applies live across Crabby",
                s.text_scale_pct,
                80,
                225,
            ),
            toggle(
                "accessibility.high_contrast",
                "High contrast",
                "Stronger panel contrast, applies now and to the host on confirm",
                s.high_contrast,
            ),
            toggle(
                "accessibility.reduce_motion",
                "Reduce motion",
                "Applied via gsettings/defaults when present, else stored; asks first",
                s.reduce_motion,
            ),
            toggle(
                "accessibility.large_cursor",
                "Large cursor",
                "Applied via gsettings (GNOME) when present, else stored; asks first",
                s.large_cursor,
            ),
            toggle(
                "accessibility.sticky_keys",
                "Sticky keys",
                "Applied via gsettings (GNOME) when present, else stored; asks first",
                s.sticky_keys,
            ),
            toggle(
                "accessibility.screen_reader",
                "Screen reader",
                "Applied via gsettings (GNOME) when present, else stored; asks first",
                s.screen_reader,
            ),
        ],
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    Toggle,
    Choice(usize),
    Step(i32),
    Press,
}

/// Side effect the shell must perform after `apply` (beyond saving).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Effect {
    None,
    Theme,
    Volume,
    Brightness,
    PowerPlan,
    DoNotDisturb,
    Wifi,
    Bluetooth,
    Airplane,
    /// Resolution/orientation changed; shell tries xrandr.
    DisplayMode,
    /// A confirmation-gated backend plan exists for this row
    /// (sleep/screen-off timeouts, locale, keyboard layout,
    /// night light, system sounds, metered, battery saver,
    /// Bluetooth discoverable, printer defaults). The caller
    /// executes it via [`system_plan_suffix`] and appends the
    /// honest applied-vs-stored suffix.
    SystemPlan,
    /// A whole host-executor surface (privacy, accessibility,
    /// storage, time & language) applies through
    /// [`core_host_suffix`]; the caller appends its honest
    /// Applied/Partial/Refused outcome.
    HostSurface,
}

/// Core row ids whose write applies a whole host-executor
/// surface (the shell-next8 executors, wired in shell-next9).
pub fn is_host_surface_id(id: &str) -> bool {
    matches!(
        id,
        "privacy.microphone"
            | "privacy.camera"
            | "privacy.activity_history"
            | "storage.sense"
            | "storage.cleanup_schedule"
            | "accessibility.high_contrast"
            | "time.time_format"
            | "time.date_format"
            | "time.first_day"
    )
}

/// Registry module owning a core host-surface row.
pub fn host_surface_module(id: &str) -> Option<&'static str> {
    Some(match id {
        "privacy.microphone" | "privacy.camera" | "privacy.activity_history" => "privacy_security",
        "storage.sense" | "storage.cleanup_schedule" => "storage",
        "accessibility.high_contrast" => "accessibility",
        "time.time_format" | "time.date_format" | "time.first_day" => "time_language",
        _ => return None,
    })
}

/// Row ids whose write is a confirmation-gated backend plan.
pub fn is_system_plan_id(id: &str) -> bool {
    matches!(
        id,
        "power.sleep"
            | "power.screen_off"
            | "time.language"
            | "time.keyboard_layout"
            | "display.night_light"
            | "sound.system_sounds"
            | "network.metered"
            | "power.battery_saver"
            | "bluetooth.discoverable"
            | "printers.duplex"
            | "printers.color"
            | "power.lid_action"
            | "accounts.lock_after"
            | "accounts.require_password_on_wake"
            | "privacy.location"
            | "accessibility.reduce_motion"
            | "accessibility.large_cursor"
            | "accessibility.sticky_keys"
            | "accessibility.screen_reader"
    )
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

/// Toggle fields by row id; returns the new value.
fn toggle_field(s: &mut Settings, id: &str) -> Option<bool> {
    let field = match id {
        "display.night_light" => &mut s.night_light,
        "sound.muted" => &mut s.muted,
        "sound.system_sounds" => &mut s.system_sounds,
        "network.wifi" => &mut s.wifi,
        "network.airplane" => &mut s.airplane_mode,
        "network.metered" => &mut s.metered_connection,
        "power.battery_saver" => &mut s.battery_saver,
        "storage.sense" => &mut s.storage_sense,
        "bluetooth.enabled" => &mut s.bluetooth_enabled,
        "bluetooth.discoverable" => &mut s.bluetooth_discoverable,
        "bluetooth.auto_connect" => &mut s.bluetooth_auto_connect,
        "printers.duplex" => &mut s.printer_duplex,
        "personalization.taskbar_clock" => &mut s.show_taskbar_clock,
        "gaming.game_mode" => &mut s.game_mode,
        "gaming.fps_overlay" => &mut s.fps_overlay,
        "gaming.capture" => &mut s.game_capture,
        "accounts.auto_login" => &mut s.auto_login,
        "accounts.require_password_on_wake" => &mut s.require_password_on_wake,
        "update.auto" => &mut s.auto_updates,
        "privacy.location" => &mut s.location,
        "privacy.microphone" => &mut s.microphone,
        "privacy.camera" => &mut s.camera,
        "privacy.activity_history" => &mut s.activity_history,
        "privacy.nearby_discoverable" => &mut s.nearby_discoverable,
        "privacy.agent_access" => &mut s.agent_access,
        "accessibility.high_contrast" => &mut s.high_contrast,
        "accessibility.reduce_motion" => &mut s.reduce_motion,
        "accessibility.large_cursor" => &mut s.large_cursor,
        "accessibility.sticky_keys" => &mut s.sticky_keys,
        "accessibility.screen_reader" => &mut s.screen_reader,
        _ => return None,
    };
    *field = !*field;
    Some(*field)
}

fn toggle_label(id: &str) -> &'static str {
    match id {
        "display.night_light" => "Night light",
        "sound.system_sounds" => "System sounds",
        "network.wifi" => "Wi-Fi",
        "network.airplane" => "Airplane mode",
        "network.metered" => "Metered connection",
        "power.battery_saver" => "Battery saver",
        "storage.sense" => "Storage sense",
        "bluetooth.enabled" => "Bluetooth",
        "bluetooth.discoverable" => "Discoverable",
        "bluetooth.auto_connect" => "Auto-connect",
        "printers.duplex" => "Two-sided printing",
        "personalization.taskbar_clock" => "Taskbar clock",
        "gaming.game_mode" => "Game mode",
        "gaming.fps_overlay" => "FPS overlay",
        "gaming.capture" => "Game capture",
        "accounts.auto_login" => "Automatic login",
        "accounts.require_password_on_wake" => "Require password on wake",
        "update.auto" => "Automatic updates",
        "privacy.location" => "Location access",
        "privacy.microphone" => "Microphone access",
        "privacy.camera" => "Camera access",
        "privacy.activity_history" => "Activity history",
        "privacy.nearby_discoverable" => "Nearby discoverable",
        "privacy.agent_access" => "Agent access",
        "accessibility.high_contrast" => "High contrast",
        "accessibility.reduce_motion" => "Reduce motion",
        "accessibility.large_cursor" => "Large cursor",
        "accessibility.sticky_keys" => "Sticky keys",
        "accessibility.screen_reader" => "Screen reader",
        _ => "Setting",
    }
}

/// Rows whose change weakens sign-in or grants sensor/location
/// access. Human GUI clicks apply them directly today (stored
/// preferences, not yet system-applied); any future agent/MCP
/// exposure must gate these behind a granted permission, explicit
/// per-action human confirmation, and an audit entry.
pub fn is_sensitive(id: &str) -> bool {
    if matches!(
        id,
        "accounts.auto_login"
            | "privacy.location"
            | "privacy.microphone"
            | "privacy.camera"
            | "privacy.agent_access"
            | "privacy.nearby_discoverable"
            | "privacy.activity_history"
    ) {
        return true;
    }
    // Extension rows are classified by id shape, like secrets:
    // a sensor/auto-login/agent-access row is sensitive wherever
    // it lives, not only under its core spelling.
    let id = id.to_ascii_lowercase();
    id.starts_with("ext.")
        && [
            "auto_login",
            "autologin",
            "location",
            "microphone",
            "camera",
            "agent_access",
            "agent.enabled",
            "remote_desktop",
            "hotspot",
        ]
        .iter()
        .any(|needle| id.contains(needle))
}

/// Ids whose *value* is a secret and must never be returned to an
/// agent. No current row stores a secret value (the only
/// password-named row is a boolean), but classification is by id
/// shape so a future secret row is masked by construction, not by
/// remembering to add it here.
pub fn is_secret_id(id: &str) -> bool {
    let id = id.to_ascii_lowercase();
    // Boolean policy rows about passwords are not secrets.
    if id == "accounts.require_password_on_wake" {
        return false;
    }
    if [
        "password",
        "passphrase",
        "passwd",
        "secret",
        "token",
        "credential",
        "api_key",
        "apikey",
        "private_key",
        "bearer",
        "cookie",
        "session_key",
        "totp",
        "otp_code",
        "psk",
    ]
    .iter()
    .any(|needle| id.contains(needle))
    {
        return true;
    }
    // Whole-segment matches for short needles that would
    // false-positive as substrings (`keyboard`, `monkey`):
    // `accounts.signin.pin`, `ext.accounts.auth.code`,
    // `wifi.key`, `signing.key` are secret-shaped by segment.
    id.split(|c: char| matches!(c, '.' | '_' | '-' | ':' | '/'))
        .any(|segment| matches!(segment, "pin" | "auth" | "key" | "otp" | "pwd"))
}

/// Apply one interaction. Returns the effect + a status line.
/// Locked/info rows are no-ops with an explanatory status. Button
/// presses and dynamic choices are executed by the shell (IO), which
/// calls [`apply_choice_value`] for the stored-preference part.
/// Locked/info rows are no-ops with an explanatory status.
/// Human-GUI only: no permission check, confirmation, or audit —
/// see the module-level agent posture note.
pub fn apply(s: &mut Settings, id: &str, action: Action) -> (Effect, String) {
    let step_pct = |v: u8, d: i32| (v as i32 + d * 5).clamp(0, 100) as u8;
    match (id, action) {
        ("display.brightness", Action::Step(d)) => {
            s.brightness_pct = step_pct(s.brightness_pct, d);
            (
                Effect::Brightness,
                format!("Brightness {}%", s.brightness_pct),
            )
        }
        ("sound.volume", Action::Step(d)) => {
            s.volume_pct = step_pct(s.volume_pct, d);
            if d > 0 {
                s.muted = false;
            }
            (Effect::Volume, format!("Volume {}%", s.volume_pct))
        }
        ("display.scale", Action::Step(d)) => {
            s.display_scale_pct =
                slider_clamp(s.display_scale_pct as i64 + d as i64 * 5, 75, 200, 5);
            (
                Effect::None,
                format!("Display scale {}% (stored)", s.display_scale_pct),
            )
        }
        ("accessibility.text_scale", Action::Step(d)) => {
            s.text_scale_pct = slider_clamp(s.text_scale_pct as i64 + d as i64 * 5, 80, 225, 5);
            s.publish_density();
            (Effect::None, format!("Text size {}%", s.text_scale_pct))
        }
        ("personalization.ui_scale", Action::Step(d)) => {
            s.ui_scale_pct = slider_clamp(s.ui_scale_pct as i64 + d as i64 * 5, 75, 200, 5);
            s.density_preset = s.density().preset_name().into();
            s.publish_density();
            (Effect::None, format!("UI scale {}%", s.ui_scale_pct))
        }
        ("personalization.padding", Action::Step(d)) => {
            s.padding_pct = slider_clamp(s.padding_pct as i64 + d as i64 * 5, 60, 160, 5);
            s.density_preset = s.density().preset_name().into();
            s.publish_density();
            (
                Effect::None,
                format!("Padding & density {}%", s.padding_pct),
            )
        }
        ("personalization.icon_scale", Action::Step(d)) => {
            s.icon_scale_pct = slider_clamp(s.icon_scale_pct as i64 + d as i64 * 5, 75, 200, 5);
            s.density_preset = s.density().preset_name().into();
            s.publish_density();
            (Effect::None, format!("Icon size {}%", s.icon_scale_pct))
        }
        ("personalization.radius", Action::Step(d)) => {
            s.radius_pct = slider_clamp(s.radius_pct as i64 + d as i64 * 10, 0, 200, 10);
            s.publish_density();
            (Effect::None, format!("Corner radius {}%", s.radius_pct))
        }
        ("personalization.taskbar_size", Action::Step(d)) => {
            s.taskbar_pct = slider_clamp(s.taskbar_pct as i64 + d as i64 * 5, 75, 150, 5);
            s.density_preset = s.density().preset_name().into();
            s.publish_density();
            (Effect::None, format!("Taskbar size {}%", s.taskbar_pct))
        }
        ("personalization.sidebar_size", Action::Step(d)) => {
            s.sidebar_pct = slider_clamp(s.sidebar_pct as i64 + d as i64 * 5, 75, 150, 5);
            s.density_preset = s.density().preset_name().into();
            s.publish_density();
            (Effect::None, format!("Sidebar width {}%", s.sidebar_pct))
        }
        ("sound.muted", Action::Toggle) => {
            s.muted = !s.muted;
            (
                Effect::Volume,
                if s.muted {
                    "Muted".into()
                } else {
                    format!("Volume {}%", s.volume_pct)
                },
            )
        }
        ("sound.system_sounds", Action::Toggle) => {
            s.system_sounds = !s.system_sounds;
            (
                Effect::SystemPlan,
                format!("System sounds {}", on_off(s.system_sounds)),
            )
        }
        ("network.wifi", Action::Toggle) => {
            s.wifi = !s.wifi;
            if s.wifi {
                s.airplane_mode = false;
            }
            // Same backend path as the Quick Settings tile: the
            // shell runs nmcli/rfkill and reports applied vs stored.
            (Effect::Wifi, format!("Wi-Fi {}", on_off(s.wifi)))
        }
        ("network.airplane", Action::Toggle) => {
            s.airplane_mode = !s.airplane_mode;
            if s.airplane_mode {
                s.wifi = false;
                s.bluetooth_enabled = false;
            }
            (
                Effect::Airplane,
                format!("Airplane mode {}", on_off(s.airplane_mode)),
            )
        }
        ("personalization.theme", Action::Choice(i)) => {
            if let Some(v) = THEMES.get(i) {
                s.theme = v.to_string();
            }
            (Effect::Theme, format!("Theme: {}", title_case(&s.theme)))
        }
        ("personalization.accent", Action::Choice(i)) => {
            if let Some(v) = ACCENTS.get(i) {
                s.accent = v.to_string();
            }
            (Effect::None, format!("Accent: {}", title_case(&s.accent)))
        }
        ("personalization.wallpaper", Action::Choice(i)) => {
            if let Some(v) = WALLPAPERS.get(i) {
                s.wallpaper = v.to_string();
            }
            (
                Effect::None,
                format!("Wallpaper: {}", title_case(&s.wallpaper)),
            )
        }
        ("notifications.dnd", Action::Toggle) => {
            s.do_not_disturb = !s.do_not_disturb;
            (
                Effect::DoNotDisturb,
                format!("Do not disturb {}", on_off(s.do_not_disturb)),
            )
        }
        ("network.bluetooth", Action::Toggle) => {
            s.bluetooth_enabled = !s.bluetooth_enabled;
            (
                Effect::Bluetooth,
                format!("Bluetooth {}", on_off(s.bluetooth_enabled)),
            )
        }
        ("network.wifi_radio", Action::Toggle) => {
            s.wifi = !s.wifi;
            if s.wifi {
                s.airplane_mode = false;
            }
            (Effect::Wifi, format!("Wi-Fi {}", on_off(s.wifi)))
        }
        ("network.airplane_radio", Action::Toggle) => {
            s.airplane_mode = !s.airplane_mode;
            if s.airplane_mode {
                s.wifi = false;
                s.bluetooth_enabled = false;
            }
            (
                Effect::Airplane,
                format!("Airplane mode {}", on_off(s.airplane_mode)),
            )
        }
        ("accounts.auto_login", Action::Toggle) => {
            s.auto_login = !s.auto_login;
            (
                Effect::None,
                format!("Automatic login {} (stored)", on_off(s.auto_login)),
            )
        }
        ("privacy.telemetry", _) => (Effect::None, "Telemetry is always off in Crabby".into()),
        (_, Action::Toggle) => {
            if id.starts_with("startup.entry:") {
                // System state, not a stored preference; shell writes
                // the autostart file after confirmation.
                return (Effect::None, String::new());
            }
            match toggle_field(s, id) {
                Some(on) => {
                    if id == "network.airplane" && on {
                        s.wifi = false;
                    }
                    if is_system_plan_id(id) {
                        return (
                            Effect::SystemPlan,
                            format!("{} {}", toggle_label(id), on_off(on)),
                        );
                    }
                    if is_host_surface_id(id) {
                        return (
                            Effect::HostSurface,
                            format!("{} {}", toggle_label(id), on_off(on)),
                        );
                    }
                    if id == "bluetooth.enabled" {
                        return (Effect::Bluetooth, format!("Bluetooth {}", on_off(on)));
                    }
                    let stored = !matches!(
                        id,
                        "personalization.taskbar_clock" | "accessibility.high_contrast"
                    );
                    (
                        Effect::None,
                        format!(
                            "{} {}{}",
                            toggle_label(id),
                            on_off(on),
                            if stored { " (stored)" } else { "" }
                        ),
                    )
                }
                None => (Effect::None, format!("Unknown setting: {id}")),
            }
        }
        (_, Action::Choice(i)) => apply_choice_index(s, id, i),
        _ => (Effect::None, format!("Unknown setting: {id}")),
    }
}

fn apply_choice_index(s: &mut Settings, id: &str, i: usize) -> (Effect, String) {
    fn set_str(field: &mut String, options: &[&str], i: usize) -> bool {
        match options.get(i) {
            Some(v) => {
                *field = v.to_string();
                true
            }
            None => false,
        }
    }
    fn set_pair(
        field: &mut String,
        options: &[(&'static str, &'static str)],
        i: usize,
    ) -> Option<&'static str> {
        options.get(i).map(|(v, label)| {
            *field = v.to_string();
            *label
        })
    }
    fn set_mins(field: &mut u16, options: &[u16], i: usize) -> Option<u16> {
        options.get(i).map(|v| {
            *field = *v;
            *v
        })
    }
    // Backend-plan rows: the caller appends the applied/stored
    // suffix, so the base status carries no "(stored)".
    let mins_plan_status = |label: &str, v: Option<u16>, cur: u16| {
        let v = v.unwrap_or(cur);
        if v == 0 {
            format!("{label}: never")
        } else {
            format!("{label}: {v} min")
        }
    };
    match id {
        "personalization.density_preset" => {
            if let Some(name) = DENSITY_PRESETS.get(i) {
                if let Some(d) = crabby_suite_ui::UiDensity::preset(name) {
                    s.ui_scale_pct = d.ui_scale_pct;
                    s.text_scale_pct = d.text_scale_pct;
                    s.padding_pct = d.padding_pct;
                    s.icon_scale_pct = d.icon_scale_pct;
                    s.radius_pct = d.radius_pct;
                    s.taskbar_pct = d.taskbar_pct;
                    s.sidebar_pct = d.sidebar_pct;
                    s.density_preset = name.to_string();
                    s.publish_density();
                }
            }
            (
                Effect::None,
                format!("Size & density: {}", title_case(&s.density_preset)),
            )
        }
        "display.scale" => {
            if let Some(v) = DISPLAY_SCALES.get(i) {
                s.display_scale_pct = *v;
            }
            (
                Effect::None,
                format!("Display scale {}% (stored)", s.display_scale_pct),
            )
        }
        "display.orientation" => {
            if let Some(o) = Orientation::ALL.get(i) {
                s.display_orientation = o.name().to_string();
            }
            let label = Orientation::from_name(&s.display_orientation)
                .unwrap_or(Orientation::Landscape)
                .label();
            (Effect::DisplayMode, format!("Orientation: {label}"))
        }
        "accessibility.text_scale" => {
            if let Some(v) = TEXT_SCALES.get(i) {
                s.text_scale_pct = *v;
            }
            (Effect::None, format!("Text size {}%", s.text_scale_pct))
        }
        "personalization.theme" => {
            set_str(&mut s.theme, &THEMES, i);
            (Effect::Theme, format!("Theme: {}", title_case(&s.theme)))
        }
        "personalization.accent" => {
            set_str(&mut s.accent, &ACCENTS, i);
            (Effect::None, format!("Accent: {}", title_case(&s.accent)))
        }
        "personalization.wallpaper" => {
            set_str(&mut s.wallpaper, &WALLPAPERS, i);
            (
                Effect::None,
                format!("Wallpaper: {}", title_case(&s.wallpaper)),
            )
        }
        "power.plan" => {
            set_str(&mut s.power_plan, &POWER_PLANS, i);
            (
                Effect::PowerPlan,
                format!("Power plan: {}", title_case(&s.power_plan)),
            )
        }
        "power.lid_action" => {
            set_str(&mut s.lid_action, &LID_ACTIONS, i);
            (
                Effect::SystemPlan,
                format!("Lid close: {}", title_case(&s.lid_action)),
            )
        }
        "power.screen_off" => {
            let v = set_mins(&mut s.screen_off_min, &SCREEN_OFF_MINS, i);
            (
                Effect::SystemPlan,
                mins_plan_status("Screen off", v, s.screen_off_min),
            )
        }
        "power.sleep" => {
            let v = set_mins(&mut s.sleep_min, &SLEEP_MINS, i);
            (
                Effect::SystemPlan,
                mins_plan_status("Sleep after", v, s.sleep_min),
            )
        }
        "accounts.lock_after" => {
            let v = set_mins(&mut s.lock_after_min, &LOCK_AFTER_MINS, i);
            (
                Effect::SystemPlan,
                mins_plan_status("Lock screen after", v, s.lock_after_min),
            )
        }
        "storage.cleanup_schedule" => {
            set_str(&mut s.cleanup_schedule, &CLEANUP_SCHEDULES, i);
            (
                Effect::HostSurface,
                format!("Automatic cleanup: {}", title_case(&s.cleanup_schedule)),
            )
        }
        "printers.color" => {
            set_str(&mut s.printer_color, &PRINTER_COLORS, i);
            (
                Effect::SystemPlan,
                format!("Printer color: {}", title_case(&s.printer_color)),
            )
        }
        "gaming.capture_quality" => {
            set_str(&mut s.capture_quality, &CAPTURE_QUALITIES, i);
            (
                Effect::None,
                format!("Capture quality: {} (stored)", s.capture_quality),
            )
        }
        "time.language" => {
            let label = set_pair(&mut s.language, &LANGUAGES, i).unwrap_or("English");
            (Effect::SystemPlan, format!("Language: {label}"))
        }
        "time.keyboard_layout" => {
            let label = set_pair(&mut s.keyboard_layout, &KEYBOARD_LAYOUTS, i).unwrap_or("US");
            (Effect::SystemPlan, format!("Keyboard layout: {label}"))
        }
        "time.time_format" => {
            let label = set_pair(&mut s.time_format, &TIME_FORMATS, i).unwrap_or("24-hour");
            (Effect::HostSurface, format!("Time format: {label}"))
        }
        "time.date_format" => {
            let label = set_pair(&mut s.date_format, &DATE_FORMATS, i).unwrap_or("15 Dec 2026");
            (Effect::HostSurface, format!("Date format: {label}"))
        }
        "time.first_day" => {
            set_str(&mut s.first_day, &FIRST_DAYS, i);
            (
                Effect::HostSurface,
                format!("First day: {}", title_case(&s.first_day)),
            )
        }
        "update.channel" => {
            set_str(&mut s.update_channel, &UPDATE_CHANNELS, i);
            (
                Effect::None,
                format!("Update channel: {} (stored)", title_case(&s.update_channel)),
            )
        }
        _ => (Effect::None, format!("Unknown setting: {id}")),
    }
}

/// Stored-preference part of a dynamic choice (printer, default
/// app, timezone). The shell performs the system write after
/// confirmation and reports honestly whether it landed.
pub fn apply_choice_value(s: &mut Settings, id: &str, value: &str) -> String {
    let value = clean_free(Some(value));
    // Default-app values become mimeapps.list entries: only a
    // plain desktop id may be stored, never a path-shaped string.
    let desktop = |field: &mut String, label: &str| -> String {
        if valid_desktop_id(&value) {
            *field = value.clone();
            format!("{label}: {value}")
        } else {
            format!("Unknown app id: {value}")
        }
    };
    match id {
        "printers.default" => {
            s.default_printer = value.clone();
            format!("Default printer: {value}")
        }
        "default_apps.browser" => desktop(&mut s.default_browser, "Default browser"),
        "default_apps.mail" => desktop(&mut s.default_mail, "Default email app"),
        "default_apps.files" => desktop(&mut s.default_files, "Default file manager"),
        "default_apps.terminal" => {
            let status = desktop(&mut s.default_terminal, "Default terminal");
            if valid_desktop_id(&value) {
                format!("{status} (stored)")
            } else {
                status
            }
        }
        "display.resolution" => match Resolution::parse(&value).filter(|r| r.is_valid()) {
            Some(r) => {
                s.display_resolution = r.to_string();
                format!("Resolution: {r}")
            }
            None => format!("Unknown resolution: {value}"),
        },
        "time.timezone" => {
            if settings_time_language::valid_timezone(&value) {
                s.timezone = value.clone();
                format!("Time zone preference: {value}")
            } else {
                format!("Unknown time zone: {value}")
            }
        }
        _ => String::new(),
    }
}
/// Direct percent set for steppers (agent API).
pub fn set_stepper_value(s: &mut Settings, id: &str, pct_value: u8) -> Option<Effect> {
    match id {
        "display.brightness" => {
            s.brightness_pct = pct_value.min(100);
            Some(Effect::Brightness)
        }
        "sound.volume" => {
            s.volume_pct = pct_value.min(100);
            if pct_value > 0 {
                s.muted = false;
            }
            Some(Effect::Volume)
        }
        "display.scale" => {
            s.display_scale_pct = slider_clamp(pct_value as i64, 75, 200, 5);
            Some(Effect::None)
        }
        "accessibility.text_scale" => {
            s.text_scale_pct = slider_clamp(pct_value as i64, 80, 225, 5);
            s.publish_density();
            Some(Effect::None)
        }
        "personalization.ui_scale" => {
            s.ui_scale_pct = slider_clamp(pct_value as i64, 75, 200, 5);
            s.publish_density();
            Some(Effect::None)
        }
        "personalization.padding" => {
            s.padding_pct = slider_clamp(pct_value as i64, 60, 160, 5);
            s.publish_density();
            Some(Effect::None)
        }
        "personalization.icon_scale" => {
            s.icon_scale_pct = slider_clamp(pct_value as i64, 75, 200, 5);
            s.publish_density();
            Some(Effect::None)
        }
        "personalization.radius" => {
            s.radius_pct = slider_clamp(pct_value as i64, 0, 200, 10);
            s.publish_density();
            Some(Effect::None)
        }
        "personalization.taskbar_size" => {
            s.taskbar_pct = slider_clamp(pct_value as i64, 75, 150, 5);
            s.publish_density();
            Some(Effect::None)
        }
        "personalization.sidebar_size" => {
            s.sidebar_pct = slider_clamp(pct_value as i64, 75, 150, 5);
            s.publish_density();
            Some(Effect::None)
        }
        _ => None,
    }
}

/// Slider range (lo, hi, step) for a stepper row id, for bar-click
/// positioning in the shell. Brightness/volume are plain percents.
pub fn slider_range(id: &str) -> Option<(u16, u16, u16)> {
    Some(match id {
        "display.brightness" | "sound.volume" => (0, 100, 5),
        "display.scale" | "personalization.ui_scale" | "personalization.icon_scale" => (75, 200, 5),
        "accessibility.text_scale" => (80, 225, 5),
        "personalization.padding" => (60, 160, 5),
        "personalization.radius" => (0, 200, 10),
        "personalization.taskbar_size" | "personalization.sidebar_size" => (75, 150, 5),
        _ => return None,
    })
}

// ---------- confirmation gate for consequential writes ----------

#[derive(Clone, Debug, PartialEq)]
pub struct Confirmation {
    pub title: String,
    pub body: String,
    pub confirm_label: String,
    pub danger: bool,
}

/// Whether an interaction must be confirmed before it executes.
/// Preference-only toggles/choices return `None`; anything that
/// deletes files, flips a radio, rewrites system defaults, changes
/// startup behavior, or grants agent access asks first.
pub fn confirmation_for(
    id: &str,
    action: Action,
    s: &Settings,
    snap: &Snapshot,
) -> Option<Confirmation> {
    let c = |title: &str, body: String, label: &str, danger: bool| {
        Some(Confirmation {
            title: title.into(),
            body,
            confirm_label: label.into(),
            danger,
        })
    };
    match (id, action) {
        ("storage.empty_trash", Action::Press) => c(
            "Empty trash?",
            format!(
                "{} item(s), {} will be permanently deleted from ~/.local/share/Trash. This cannot be undone.",
                snap.trash_items,
                human_bytes(snap.trash_bytes)
            ),
            "Empty trash",
            true,
        ),
        ("storage.clear_thumbnails", Action::Press) => c(
            "Clear thumbnail cache?",
            format!(
                "{} of cached thumbnails will be deleted. They are regenerated as needed.",
                human_bytes(snap.thumbnail_cache_bytes)
            ),
            "Clear cache",
            false,
        ),
        ("printers.test_page", Action::Press) => c(
            "Print test page?",
            "A CUPS test page will be sent to the default printer.".into(),
            "Print",
            false,
        ),
        ("default_apps.reset", Action::Press) => c(
            "Reset default apps?",
            "Browser, email and file-manager defaults written by Crabby will be removed from mimeapps.list.".into(),
            "Reset defaults",
            false,
        ),
        ("privacy.reset_all", Action::Press) => c(
            "Reset all settings?",
            "Every Crabby Settings preference returns to its default. System state (trash, printers, startup apps) is not changed.".into(),
            "Reset all",
            true,
        ),
        ("network.wifi", Action::Toggle) => c(
            if s.wifi { "Turn Wi-Fi off?" } else { "Turn Wi-Fi on?" },
            if s.wifi {
                "You will disconnect from Wi-Fi networks. The radio is switched via nmcli/rfkill when available; otherwise the preference is only stored.".into()
            } else {
                "The Wi-Fi radio will be switched on via nmcli/rfkill when available; otherwise the preference is only stored.".into()
            },
            if s.wifi { "Turn off" } else { "Turn on" },
            false,
        ),
        ("network.airplane", Action::Toggle) => c(
            if s.airplane_mode { "Turn airplane mode off?" } else { "Turn airplane mode on?" },
            if s.airplane_mode {
                "Radios will be switched back on via nmcli/rfkill when available.".into()
            } else {
                "Wi-Fi and Bluetooth will turn off. Radios are switched via nmcli/rfkill when available; otherwise the preference is only stored.".into()
            },
            if s.airplane_mode { "Turn off" } else { "Turn on" },
            false,
        ),
        ("bluetooth.enabled", Action::Toggle) => c(
            if s.bluetooth_enabled { "Turn Bluetooth off?" } else { "Turn Bluetooth on?" },
            if s.bluetooth_enabled {
                "Connected Bluetooth devices will disconnect. The radio is switched via rfkill when available.".into()
            } else {
                "The Bluetooth radio will be unblocked via rfkill when available.".into()
            },
            if s.bluetooth_enabled { "Turn off" } else { "Turn on" },
            false,
        ),
        ("privacy.agent_access", Action::Toggle) if !s.agent_access => c(
            "Allow agent access?",
            "Agents and scripts will be able to read and change these settings through the semantic API. Consequential changes still need confirmation, and every change is audited. You can turn this off at any time.".into(),
            "Allow",
            false,
        ),
        ("power.plan", Action::Choice(_)) => c(
            "Change power plan?",
            "Crabby will try to write the CPU frequency governor. On most systems this needs admin rights; if the write fails the plan is only stored.".into(),
            "Change plan",
            false,
        ),
        ("printers.default", Action::Choice(_)) => c(
            "Change default printer?",
            "The system default printer will be set via lpoptions for your account.".into(),
            "Set default",
            false,
        ),
        ("time.timezone", Action::Choice(_)) => c(
            "Change time zone?",
            "Crabby will ask the system to set this time zone via timedatectl (may need admin approval). If that fails, the choice is only stored.".into(),
            "Set time zone",
            false,
        ),
        ("display.resolution", Action::Choice(_))
        | ("display.orientation", Action::Choice(_)) => c(
            "Change display mode?",
            "Crabby will try to apply this via xrandr. The screen may flicker or go blank briefly; if xrandr is unavailable the choice is only stored.".into(),
            "Apply",
            false,
        ),
        ("power.sleep", Action::Choice(_)) => c(
            "Change sleep timeout?",
            "Crabby will set the system sleep timeout via gsettings/powercfg/pmset when available. If no backend answers, the choice is only stored.".into(),
            "Set timeout",
            false,
        ),
        ("power.screen_off", Action::Choice(_)) => c(
            "Change screen-off timeout?",
            "Crabby will set the display sleep timeout via gsettings/xset/powercfg/pmset when available. If no backend answers, the choice is only stored.".into(),
            "Set timeout",
            false,
        ),
        ("time.language", Action::Choice(_)) => c(
            "Change language / locale?",
            "Crabby will set the system locale via localectl/defaults/Set-Culture when available (may need admin approval and a re-login). If that fails, the choice is only stored.".into(),
            "Set language",
            false,
        ),
        ("time.keyboard_layout", Action::Choice(_)) => c(
            "Change keyboard layout?",
            "Crabby will set the system keyboard layout via localectl when available (may need admin approval). If that fails, the choice is only stored.".into(),
            "Set layout",
            false,
        ),
        ("display.night_light", Action::Toggle) => c(
            if s.night_light { "Turn night light off?" } else { "Turn night light on?" },
            "Applied via gsettings (GNOME color settings) when available; otherwise the preference is only stored.".into(),
            if s.night_light { "Turn off" } else { "Turn on" },
            false,
        ),
        ("sound.system_sounds", Action::Toggle) => c(
            if s.system_sounds { "Turn system sounds off?" } else { "Turn system sounds on?" },
            "Applied via gsettings (GNOME sound settings) when available; otherwise the preference is only stored.".into(),
            if s.system_sounds { "Turn off" } else { "Turn on" },
            false,
        ),
        ("network.metered", Action::Toggle) => c(
            if s.metered_connection { "Mark connection unmetered?" } else { "Mark connection metered?" },
            "The active NetworkManager connection's metered flag will be set via nmcli when available; otherwise the preference is only stored.".into(),
            "Apply",
            false,
        ),
        ("power.battery_saver", Action::Toggle) => c(
            if s.battery_saver { "Turn battery saver off?" } else { "Turn battery saver on?" },
            "Applied via powerprofilesctl (Linux) or pmset Low Power Mode (macOS) when available; otherwise the preference is only stored.".into(),
            if s.battery_saver { "Turn off" } else { "Turn on" },
            false,
        ),
        ("bluetooth.discoverable", Action::Toggle) => c(
            if s.bluetooth_discoverable { "Stop being discoverable?" } else { "Become discoverable?" },
            "Other Bluetooth devices will be able to see this device while discoverable. Applied via bluetoothctl/blueutil when available; otherwise the preference is only stored.".into(),
            "Apply",
            false,
        ),
        ("printers.duplex", Action::Toggle) => c(
            "Change two-sided printing default?",
            "The CUPS default for your printer will be set via lpoptions when available; otherwise the preference is only stored.".into(),
            "Set default",
            false,
        ),
        ("printers.color", Action::Choice(_)) => c(
            "Change printer color default?",
            "The CUPS default for your printer will be set via lpoptions when available; otherwise the preference is only stored.".into(),
            "Set default",
            false,
        ),
        ("power.lid_action", Action::Choice(_)) => c(
            "Change lid-close action?",
            "Crabby will set the system lid-close action via gsettings/powercfg when available. If no backend answers, the choice is only stored.".into(),
            "Set action",
            false,
        ),
        ("accounts.lock_after", Action::Choice(_)) => c(
            "Change lock-screen delay?",
            "Crabby will set the system lock delay via gsettings/defaults when available. If no backend answers, the choice is only stored.".into(),
            "Set delay",
            false,
        ),
        ("accounts.require_password_on_wake", Action::Toggle) => c(
            if s.require_password_on_wake {
                "Stop requiring a password on wake?"
            } else {
                "Require a password on wake?"
            },
            "Applied via gsettings/defaults when available; otherwise the preference is only stored.".into(),
            "Apply",
            s.require_password_on_wake,
        ),
        ("privacy.microphone", Action::Toggle)
        | ("privacy.camera", Action::Toggle)
        | ("privacy.activity_history", Action::Toggle) => c(
            "Change privacy access?",
            "This applies the whole Privacy page to the host (GNOME privacy settings / Windows ConsentStore) when available; legs with no honest stock command refuse by name in the result. The preference is stored either way.".into(),
            "Apply",
            false,
        ),
        ("storage.sense", Action::Toggle)
        | ("storage.cleanup_schedule", Action::Choice(_)) => c(
            "Change automatic cleanup?",
            "This applies the cleanup policy to the host (GNOME old-trash/temp removal and save locations) when available. Nothing is deleted by this change itself.".into(),
            "Apply",
            false,
        ),
        ("accessibility.high_contrast", Action::Toggle) => c(
            "Change high contrast?",
            "Applies in Crabby now and to the host accessibility settings when available; refused legs are reported by name.".into(),
            "Apply",
            false,
        ),
        ("time.time_format", Action::Choice(_))
        | ("time.date_format", Action::Choice(_))
        | ("time.first_day", Action::Choice(_)) => c(
            "Change time & language format?",
            "Applies in Crabby now and to the host time & language settings when available; refused legs are reported by name.".into(),
            "Apply",
            false,
        ),
        ("privacy.location", Action::Toggle) => c(
            if s.location { "Turn location access off?" } else { "Turn location access on?" },
            "Applied via gsettings (GNOME location services) when available; otherwise the preference is only stored. Per-app prompts are not wired yet.".into(),
            "Apply",
            false,
        ),
        ("accessibility.reduce_motion", Action::Toggle)
        | ("accessibility.large_cursor", Action::Toggle)
        | ("accessibility.sticky_keys", Action::Toggle)
        | ("accessibility.screen_reader", Action::Toggle) => c(
            "Change accessibility option?",
            "Applied via gsettings/defaults when available; otherwise the preference is only stored.".into(),
            "Apply",
            false,
        ),
        _ if id.starts_with("default_apps.") && id != "default_apps.terminal" && matches!(action, Action::Choice(_)) => c(
            "Change default app?",
            "This writes the default handler in ~/.config/mimeapps.list for your account.".into(),
            "Set default",
            false,
        ),
        _ if id.starts_with("startup.entry:") && matches!(action, Action::Toggle) => {
            let file = id.trim_start_matches("startup.entry:");
            let entry = snap.autostart.iter().find(|e| e.file == file);
            let (name, enabled) = entry
                .map(|e| (e.name.as_str(), e.enabled))
                .unwrap_or((file, true));
            c(
                if enabled { "Disable startup app?" } else { "Enable startup app?" },
                format!(
                    "{name} will {} at login. This edits ~/.config/autostart/{file}.",
                    if enabled { "no longer start" } else { "start" }
                ),
                if enabled { "Disable" } else { "Enable" },
                false,
            )
        }
        _ => None,
    }
}

/// Ids whose change is consequential (agent descriptor view).
pub fn id_requires_confirmation(id: &str) -> bool {
    matches!(
        id,
        "storage.empty_trash"
            | "storage.clear_thumbnails"
            | "printers.test_page"
            | "printers.default"
            | "default_apps.reset"
            | "privacy.reset_all"
            | "bluetooth.enabled"
            | "network.wifi"
            | "network.airplane"
            | "privacy.agent_access"
            | "accounts.require_password_on_wake"
            | "power.plan"
            | "time.timezone"
            | "display.resolution"
            | "display.orientation"
    ) || is_system_plan_id(id)
        || is_host_surface_id(id)
        || is_sensitive(id)
        || (id.starts_with("default_apps.") && id != "default_apps.terminal")
        || id.starts_with("startup.entry:")
}

// ---------- reset ----------

/// Stored-preference ids per category (info/button/dynamic system
/// rows are not resettable preferences).
pub fn category_setting_ids(cat: Category) -> &'static [&'static str] {
    match cat {
        Category::Display => &[
            "display.brightness",
            "display.scale",
            "display.night_light",
            "display.resolution",
            "display.orientation",
        ],
        Category::Sound => &[
            "sound.volume",
            "sound.muted",
            "sound.system_sounds",
            "notifications.dnd",
        ],
        Category::Network => &["network.wifi", "network.airplane", "network.metered"],
        Category::Power => &[
            "power.plan",
            "power.battery_saver",
            "power.screen_off",
            "power.sleep",
            "power.lid_action",
        ],
        Category::Storage => &["storage.sense", "storage.cleanup_schedule"],
        Category::Bluetooth => &[
            "bluetooth.enabled",
            "bluetooth.discoverable",
            "bluetooth.auto_connect",
        ],
        Category::Printers => &["printers.default", "printers.duplex", "printers.color"],
        Category::DefaultApps => &[
            "default_apps.browser",
            "default_apps.mail",
            "default_apps.files",
            "default_apps.terminal",
        ],
        Category::Startup => &[],
        Category::Personalization => &[
            "personalization.theme",
            "personalization.accent",
            "personalization.wallpaper",
            "personalization.density_preset",
            "personalization.ui_scale",
            "personalization.padding",
            "personalization.icon_scale",
            "personalization.radius",
            "personalization.taskbar_size",
            "personalization.sidebar_size",
            "personalization.taskbar_clock",
        ],
        Category::Gaming => &[
            "gaming.game_mode",
            "gaming.fps_overlay",
            "gaming.capture",
            "gaming.capture_quality",
        ],
        Category::Users => &[
            "accounts.auto_login",
            "accounts.lock_after",
            "accounts.require_password_on_wake",
        ],
        Category::TimeLanguage => &[
            "time.timezone",
            "time.language",
            "time.keyboard_layout",
            "time.time_format",
            "time.date_format",
            "time.first_day",
        ],
        Category::Update => &["update.channel", "update.auto"],
        Category::Privacy => &[
            "privacy.location",
            "privacy.microphone",
            "privacy.camera",
            "privacy.activity_history",
            "privacy.nearby_discoverable",
            "privacy.agent_access",
        ],
        Category::Accessibility => &[
            "accessibility.text_scale",
            "accessibility.high_contrast",
            "accessibility.reduce_motion",
            "accessibility.large_cursor",
            "accessibility.sticky_keys",
            "accessibility.screen_reader",
        ],
    }
}

/// Reset one stored preference to its default. False for info,
/// button, locked, dynamic-system, or unknown ids.
pub fn reset_setting(s: &mut Settings, id: &str) -> bool {
    let d = Settings::default();
    match id {
        "display.brightness" => s.brightness_pct = d.brightness_pct,
        "display.scale" => s.display_scale_pct = d.display_scale_pct,
        "display.night_light" => s.night_light = d.night_light,
        "display.resolution" => s.display_resolution = d.display_resolution,
        "display.orientation" => s.display_orientation = d.display_orientation,
        "sound.volume" => s.volume_pct = d.volume_pct,
        "sound.muted" => s.muted = d.muted,
        "sound.system_sounds" => s.system_sounds = d.system_sounds,
        "notifications.dnd" => s.do_not_disturb = d.do_not_disturb,
        "network.wifi" => s.wifi = d.wifi,
        "network.airplane" => s.airplane_mode = d.airplane_mode,
        "network.metered" => s.metered_connection = d.metered_connection,
        "power.plan" => s.power_plan = d.power_plan,
        "power.battery_saver" => s.battery_saver = d.battery_saver,
        "power.screen_off" => s.screen_off_min = d.screen_off_min,
        "power.sleep" => s.sleep_min = d.sleep_min,
        "power.lid_action" => s.lid_action = d.lid_action,
        "storage.sense" => s.storage_sense = d.storage_sense,
        "storage.cleanup_schedule" => s.cleanup_schedule = d.cleanup_schedule,
        "bluetooth.enabled" => s.bluetooth_enabled = d.bluetooth_enabled,
        "bluetooth.discoverable" => s.bluetooth_discoverable = d.bluetooth_discoverable,
        "bluetooth.auto_connect" => s.bluetooth_auto_connect = d.bluetooth_auto_connect,
        "printers.default" => s.default_printer = d.default_printer,
        "printers.duplex" => s.printer_duplex = d.printer_duplex,
        "printers.color" => s.printer_color = d.printer_color,
        "default_apps.browser" => s.default_browser = d.default_browser,
        "default_apps.mail" => s.default_mail = d.default_mail,
        "default_apps.files" => s.default_files = d.default_files,
        "default_apps.terminal" => s.default_terminal = d.default_terminal,
        "personalization.theme" => s.theme = d.theme,
        "personalization.accent" => s.accent = d.accent,
        "personalization.wallpaper" => s.wallpaper = d.wallpaper,
        "personalization.density_preset" => s.density_preset = d.density_preset,
        "personalization.ui_scale" => s.ui_scale_pct = d.ui_scale_pct,
        "personalization.padding" => s.padding_pct = d.padding_pct,
        "personalization.icon_scale" => s.icon_scale_pct = d.icon_scale_pct,
        "personalization.radius" => s.radius_pct = d.radius_pct,
        "personalization.taskbar_size" => s.taskbar_pct = d.taskbar_pct,
        "personalization.sidebar_size" => s.sidebar_pct = d.sidebar_pct,
        "personalization.taskbar_clock" => s.show_taskbar_clock = d.show_taskbar_clock,
        "gaming.game_mode" => s.game_mode = d.game_mode,
        "gaming.fps_overlay" => s.fps_overlay = d.fps_overlay,
        "gaming.capture" => s.game_capture = d.game_capture,
        "gaming.capture_quality" => s.capture_quality = d.capture_quality,
        "accounts.auto_login" => s.auto_login = d.auto_login,
        "accounts.lock_after" => s.lock_after_min = d.lock_after_min,
        "accounts.require_password_on_wake" => {
            s.require_password_on_wake = d.require_password_on_wake
        }
        "time.timezone" => s.timezone = d.timezone,
        "time.language" => s.language = d.language,
        "time.keyboard_layout" => s.keyboard_layout = d.keyboard_layout,
        "time.time_format" => s.time_format = d.time_format,
        "time.date_format" => s.date_format = d.date_format,
        "time.first_day" => s.first_day = d.first_day,
        "update.channel" => s.update_channel = d.update_channel,
        "update.auto" => s.auto_updates = d.auto_updates,
        "privacy.location" => s.location = d.location,
        "privacy.microphone" => s.microphone = d.microphone,
        "privacy.camera" => s.camera = d.camera,
        "privacy.activity_history" => s.activity_history = d.activity_history,
        "privacy.nearby_discoverable" => s.nearby_discoverable = d.nearby_discoverable,
        "privacy.agent_access" => s.agent_access = d.agent_access,
        "accessibility.text_scale" => s.text_scale_pct = d.text_scale_pct,
        "accessibility.high_contrast" => s.high_contrast = d.high_contrast,
        "accessibility.reduce_motion" => s.reduce_motion = d.reduce_motion,
        "accessibility.large_cursor" => s.large_cursor = d.large_cursor,
        "accessibility.sticky_keys" => s.sticky_keys = d.sticky_keys,
        "accessibility.screen_reader" => s.screen_reader = d.screen_reader,
        _ => return false,
    }
    true
}

pub fn reset_category(s: &mut Settings, cat: Category) -> usize {
    category_setting_ids(cat)
        .iter()
        .filter(|id| reset_setting(s, id))
        .count()
}

pub fn reset_all(s: &mut Settings) {
    *s = Settings::default();
}

// ---------- safe system writes (user-scoped, confirmed by caller) ----------

/// Write one mimeapps.list default for the current user.
pub fn set_default_app(mime: &str, desktop_id: &str) -> std::io::Result<()> {
    set_default_app_mimes(&[mime], desktop_id)
}

/// Write every mimeapps.list key a role owns in one read/write, so
/// browser http/https/text/html can never half-apply.
pub fn set_default_app_mimes(mimes: &[&str], desktop_id: &str) -> std::io::Result<()> {
    if mimes.is_empty()
        || !valid_desktop_id(desktop_id)
        || mimes.iter().any(|m| {
            m.is_empty()
                || !m.contains('/')
                || m.chars().any(|c| c.is_control() || c.is_whitespace())
        })
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "bad mime type or desktop id",
        ));
    }
    let path = mimeapps_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut text = std::fs::read_to_string(&path).unwrap_or_default();
    for mime in mimes {
        text = mimeapps_set(&text, mime, Some(desktop_id));
    }
    std::fs::write(&path, text)
}

/// Remove every default Crabby can write (all role keys, including
/// browser https/text/html, not just the primary http key).
pub fn reset_default_apps() -> std::io::Result<()> {
    let path = mimeapps_path();
    let mut text = std::fs::read_to_string(&path).unwrap_or_default();
    for role in ["browser", "mail", "files"] {
        for mime in default_app_mimes(role) {
            text = mimeapps_set(&text, mime, None);
        }
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, text)
}

/// Command the shell runs to set the system time zone. The zone
/// must already be catalog-validated; argv form, never a shell.
pub fn timedatectl_args(zone: &str) -> Option<Vec<String>> {
    settings_time_language::valid_timezone(zone).then(|| {
        vec![
            "timedatectl".to_string(),
            "set-timezone".to_string(),
            zone.to_string(),
        ]
    })
}

/// Command the shell runs to apply resolution/orientation on X11
/// (the distro session). Connector/resolution/orientation are
/// validated values from the display model, argv form only.
/// Returns None when there is nothing safe to apply.
pub fn xrandr_args(connector: &str, resolution: &str, orientation: &str) -> Option<Vec<String>> {
    let res = Resolution::parse(resolution).filter(|r| r.is_valid())?;
    let rotate = match Orientation::from_name(orientation)? {
        Orientation::Landscape => "normal",
        Orientation::Portrait => "left",
        Orientation::LandscapeFlipped => "inverted",
        Orientation::PortraitFlipped => "right",
    };
    if connector.is_empty()
        || !connector
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return None;
    }
    Some(vec![
        "xrandr".to_string(),
        "--output".to_string(),
        connector.to_string(),
        "--mode".to_string(),
        res.to_string(),
        "--rotate".to_string(),
        rotate.to_string(),
    ])
}

/// Whether `resolution` may be handed to xrandr for `monitor`:
/// when the monitor advertises a mode list, only an advertised
/// resolution is applied (an unadvertised stored value is kept
/// stored, never forced — xrandr would reject it or, worse, a
/// custom mode could drive the panel out of spec). An empty
/// mode list means the probe learned nothing, so the validated
/// resolution is attempted as before. Unparseable resolutions
/// are never advertised.
pub fn display_mode_advertised(monitor: &MonitorInfo, resolution: &str) -> bool {
    if monitor.modes.is_empty() {
        return Resolution::parse(resolution).is_some_and(|r| r.is_valid());
    }
    let Some(want) = Resolution::parse(resolution) else {
        return false;
    };
    monitor.modes.iter().any(|m| m.resolution == want)
}

fn run_argv(argv: &[String]) -> bool {
    !argv.is_empty()
        && std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|st| st.success())
            .unwrap_or(false)
}

/// Execute a backend plan and render the honest status suffix.
/// Empty plans (no stock backend on this platform) report the
/// platform-specific stored reason instead of a generic stub text.
pub fn backend_plan_suffix(
    platform: crate::settings_display::Platform,
    id: &str,
    plan: &crate::settings_backends::BackendPlan,
    confirmed: bool,
) -> String {
    use crate::settings_backends as backends;
    if plan.alternatives.is_empty() {
        if let Some(reason) = crate::settings_backends_platform::stored_reason(platform, id) {
            return format!(" (stored; {reason})");
        }
    }
    let runner = backends::SystemRunner::default();
    match backends::execute_plan(&runner, plan, confirmed) {
        backends::ApplyOutcome::Applied { via } => {
            // Same read-back verifier as the batch engine:
            // "applied, verified" only when re-reading the
            // system agrees; a disagreement is reported, not
            // hidden behind the write's exit code.
            match crate::settings_apply_engine::verify_plan(&runner, plan, via) {
                crate::settings_apply_engine::VerifyOutcome::Verified { .. } => {
                    format!(" (applied via {via}, verified)")
                }
                crate::settings_apply_engine::VerifyOutcome::Unverifiable { .. } => {
                    format!(" (applied via {via})")
                }
                crate::settings_apply_engine::VerifyOutcome::Mismatch { detail } => {
                    format!(" (applied via {via}, but {detail})")
                }
            }
        }
        other => other.suffix(),
    }
}

/// Wi-Fi toggle suffix on any platform (discovers the macOS
/// device / Windows adapter name a plan needs). Caller gates
/// confirmation; `confirmed` is forwarded to the plan executor.
pub fn wifi_backend_suffix(on: bool, confirmed: bool) -> String {
    use crate::settings_backends as backends;
    use crate::settings_backends_platform as platform_backends;
    let platform = crate::settings_display::Platform::current();
    let caps = platform_backends::ToolCaps::probe(&backends::path_dirs());
    let runner = backends::SystemRunner::default();
    let device = platform_backends::wifi_device_for(platform, &runner, &caps);
    let plan = platform_backends::plan_wifi_for(platform, &caps, on, device.as_deref());
    backend_plan_suffix(platform, "network.wifi", &plan, confirmed)
}

/// Build (never execute) the backend plan for a system-plan
/// row ([`is_system_plan_id`]) from the stored preference.
/// `Ok(None)` = not a system-plan row; `Err` = the value
/// cannot form a safe plan (callers report stored-only with
/// that reason). Shared by the single-row suffix path and
/// the transactional batch engine.
pub fn system_plan_for(
    snap: &Snapshot,
    s: &Settings,
    id: &str,
) -> Result<Option<crate::settings_backends::BackendPlan>, String> {
    use crate::settings_backends as backends;
    use crate::settings_backends_platform as pb;
    let platform = crate::settings_display::Platform::current();
    let caps = pb::ToolCaps::probe(&backends::path_dirs());
    let plan = match id {
        "power.sleep" => pb::plan_sleep_timeout_for(platform, &caps, s.sleep_min as u32),
        "power.screen_off" => pb::plan_screen_off_for(platform, &caps, s.screen_off_min as u32),
        "time.language" => match pb::plan_locale_for(platform, &caps, &s.language) {
            Ok(plan) => plan,
            Err(e) => return Err(e),
        },
        "time.keyboard_layout" => {
            match pb::plan_keyboard_layout_for(platform, &caps, &s.keyboard_layout) {
                Ok(plan) => plan,
                Err(e) => return Err(e),
            }
        }
        "display.night_light" => pb::plan_night_light_for(platform, &caps, s.night_light),
        "sound.system_sounds" => pb::plan_system_sounds_for(platform, &caps, s.system_sounds),
        "network.metered" => {
            // Discover the active connection the flag belongs to;
            // no active connection = stored, with the reason.
            let runner = backends::SystemRunner::default();
            let conn = if caps.linux.nmcli {
                use backends::CommandRunner as _;
                runner
                    .run(&[
                        "nmcli".to_string(),
                        "-t".into(),
                        "-f".into(),
                        "NAME,TYPE".into(),
                        "connection".into(),
                        "show".into(),
                        "--active".into(),
                    ])
                    .ok()
                    .filter(|o| o.success)
                    .and_then(|o| pb::parse_nmcli_active_connection(&o.stdout))
            } else {
                None
            };
            pb::plan_metered_for(platform, &caps, conn.as_deref(), s.metered_connection)
        }
        "power.battery_saver" => pb::plan_battery_saver_for(platform, &caps, s.battery_saver),
        "bluetooth.discoverable" => {
            pb::plan_bluetooth_discoverable_for(platform, &caps, s.bluetooth_discoverable)
        }
        "printers.duplex" | "printers.color" => {
            let printer = if !s.default_printer.is_empty() {
                Some(s.default_printer.as_str())
            } else {
                snap.system_default_printer.as_deref()
            };
            let (key, value) = if id == "printers.duplex" {
                (
                    "sides",
                    if s.printer_duplex {
                        "two-sided-long-edge"
                    } else {
                        "one-sided"
                    },
                )
            } else if s.printer_color == "grayscale" {
                ("print-color-mode", "monochrome")
            } else {
                ("print-color-mode", "color")
            };
            match pb::plan_printer_option_for(platform, &caps, printer, key, value) {
                Ok(plan) => plan,
                Err(e) => return Err(e),
            }
        }
        "power.lid_action" => match pb::plan_lid_action_for(platform, &caps, &s.lid_action) {
            Ok(plan) => plan,
            Err(e) => return Err(e),
        },
        "accounts.lock_after" => pb::plan_lock_after_for(platform, &caps, s.lock_after_min as u32),
        "accounts.require_password_on_wake" => {
            pb::plan_require_password_for(platform, &caps, s.require_password_on_wake)
        }
        "privacy.location" => pb::plan_location_for(platform, &caps, s.location),
        "accessibility.reduce_motion" => {
            pb::plan_reduce_motion_for(platform, &caps, s.reduce_motion)
        }
        "accessibility.large_cursor" => pb::plan_large_cursor_for(platform, &caps, s.large_cursor),
        "accessibility.sticky_keys" => pb::plan_sticky_keys_for(platform, &caps, s.sticky_keys),
        "accessibility.screen_reader" => {
            pb::plan_screen_reader_for(platform, &caps, s.screen_reader)
        }
        _ => return Ok(None),
    };
    Ok(Some(plan))
}

/// Build + execute the backend plan for a system-plan row
/// from the already-updated stored preference, returning the
/// honest applied-vs-stored suffix. Single-row path; batch
/// callers (profile apply, bundle import) use
/// [`system_plan_for`] with the transactional batch engine.
pub fn system_plan_suffix(snap: &Snapshot, s: &Settings, id: &str, confirmed: bool) -> String {
    let platform = crate::settings_display::Platform::current();
    match system_plan_for(snap, s, id) {
        Ok(Some(plan)) => backend_plan_suffix(platform, id, &plan, confirmed),
        Ok(None) => String::new(),
        Err(e) => format!(" (stored; {e})"),
    }
}

/// Apply a whole host-executor surface for a core row write
/// ([`is_host_surface_id`]) and render the honest outcome
/// suffix. The surface model is reconstructed from the
/// persisted config (extension overrides included) with the
/// not-yet-saved core settings overlaid, so the executor sees
/// exactly the state the user just confirmed.
pub fn core_host_suffix(s: &Settings, id: &str) -> String {
    let Some(module) = host_surface_module(id) else {
        return String::new();
    };
    let mut cfg = load_config_file();
    // Overlay the not-yet-saved core values for this surface.
    for (key, value) in [
        ("privacy.camera", ConfigValue::Bool(s.camera)),
        ("privacy.microphone", ConfigValue::Bool(s.microphone)),
        ("privacy.location", ConfigValue::Bool(s.location)),
        (
            "privacy.activity_history",
            ConfigValue::Bool(s.activity_history),
        ),
        ("storage.sense", ConfigValue::Bool(s.storage_sense)),
        (
            "storage.cleanup_schedule",
            ConfigValue::String(s.cleanup_schedule.clone()),
        ),
        (
            "accessibility.high_contrast",
            ConfigValue::Bool(s.high_contrast),
        ),
        (
            "accessibility.text_scale_pct",
            ConfigValue::Integer(i64::from(s.text_scale_pct)),
        ),
        (
            "time.time_format",
            ConfigValue::String(s.time_format.clone()),
        ),
        (
            "time.date_format",
            ConfigValue::String(s.date_format.clone()),
        ),
        ("time.first_day", ConfigValue::String(s.first_day.clone())),
        ("time.timezone", ConfigValue::String(s.timezone.clone())),
        (
            "time.keyboard_layout",
            ConfigValue::String(s.keyboard_layout.clone()),
        ),
        (
            "accounts.lock_after_min",
            ConfigValue::Integer(i64::from(s.lock_after_min)),
        ),
        (
            "accounts.require_password_on_wake",
            ConfigValue::Bool(s.require_password_on_wake),
        ),
    ] {
        cfg.set(key, value);
    }
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(20),
    };
    match crate::settings_registry::host_apply_outcome(
        module,
        &cfg,
        &runner,
        crate::settings_personalization::OsKind::current(),
    ) {
        Some(outcome) => format!(" (host: {})", outcome.message),
        None => String::new(),
    }
}

/// System write behind a confirmed dynamic choice; returns a
/// status suffix saying honestly whether it landed or the choice
/// is only stored. Shared by the GUI (main.rs) and AgentApi so
/// both paths write identically. Callers gate confirmation and
/// (for agents) `apply_system_writes` before calling.
pub fn dynamic_backend_status(snap: &Snapshot, s: &Settings, id: &str, value: &str) -> String {
    use crate::settings_backends as backends;
    use crate::settings_backends_platform as platform_backends;
    let platform = crate::settings_display::Platform::current();
    match id {
        "printers.default" => {
            // lpoptions is CUPS: present on Linux and macOS, not
            // Windows (no stock default-printer CLI there).
            // Routed through the plan executor like every
            // other backend write, so the read-back verifier
            // re-reads `lpstat -d` and "verified" means CUPS
            // actually reports this default now. Caller has
            // already confirmed (asks-first row).
            let caps = platform_backends::ToolCaps::probe(&backends::path_dirs());
            let has_lpoptions =
                platform != crate::settings_display::Platform::Windows && caps.linux.lpoptions;
            let plan = backends::BackendPlan {
                id: "printers.default",
                label: format!("Default printer {value}"),
                alternatives: if has_lpoptions {
                    vec![(
                        "lpoptions",
                        vec![lpoptions_default_args(value)
                            .iter()
                            .map(|a| a.to_string())
                            .collect()],
                    )]
                } else {
                    Vec::new()
                },
                confirmation_required: false,
            };
            backend_plan_suffix(platform, id, &plan, true)
        }
        "default_apps.browser" | "default_apps.mail" | "default_apps.files" => {
            if platform != crate::settings_display::Platform::Linux {
                // Windows: UserChoice hash blocks direct writes.
                // macOS: duti when installed (browser role only,
                // value must be a bundle id).
                if platform == crate::settings_display::Platform::MacOs
                    && id == "default_apps.browser"
                {
                    let caps = platform_backends::ToolCaps::probe(&backends::path_dirs());
                    if let Ok(plan) = platform_backends::plan_default_browser_mac(&caps, value) {
                        if !plan.alternatives.is_empty() {
                            return backend_plan_suffix(platform, id, &plan, true);
                        }
                    }
                }
                let reason = platform_backends::stored_reason(platform, id)
                    .unwrap_or("no backend on this platform");
                return format!(" (stored; {reason})");
            }
            let role = id.trim_start_matches("default_apps.");
            match set_default_app_mimes(default_app_mimes(role), value) {
                Ok(()) => " (written to mimeapps.list)".into(),
                Err(e) => format!(" (stored; mimeapps write failed: {e})"),
            }
        }
        "time.timezone" => {
            let caps = platform_backends::ToolCaps::probe(&backends::path_dirs());
            match platform_backends::plan_timezone_for(platform, &caps, value) {
                Ok(plan) => backend_plan_suffix(platform, id, &plan, true),
                Err(e) => format!(" (stored; {e})"),
            }
        }
        "display.resolution" => {
            if platform != crate::settings_display::Platform::Linux {
                let reason = platform_backends::stored_reason(platform, id)
                    .unwrap_or("no backend on this platform");
                return format!(" (stored; {reason})");
            }
            let Some(monitor) = snap.monitors.first() else {
                return " (stored; no monitor detected)".into();
            };
            if !display_mode_advertised(monitor, value) {
                return " (stored; not an advertised mode for this monitor)".into();
            }
            match xrandr_args(&monitor.id.0, value, &s.display_orientation) {
                Some(argv) if run_argv(&argv) => " (applied via xrandr)".into(),
                _ => " (stored; xrandr unavailable)".into(),
            }
        }
        _ => String::new(),
    }
}

/// Apply stored resolution/orientation via xrandr (orientation and
/// scale choices are static rows, so they arrive as an Effect).
pub fn apply_display_mode(snap: &Snapshot, s: &Settings) -> bool {
    let Some(monitor) = snap.monitors.first() else {
        return false;
    };
    let resolution = if s.display_resolution.is_empty() {
        monitor
            .preferred_mode()
            .map(|m| m.resolution.to_string())
            .unwrap_or_default()
    } else {
        s.display_resolution.clone()
    };
    if !display_mode_advertised(monitor, &resolution) {
        return false;
    }
    xrandr_args(&monitor.id.0, &resolution, &s.display_orientation)
        .map(|argv| run_argv(&argv))
        .unwrap_or(false)
}

/// Enable/disable one user autostart entry by file name. The name
/// must be a plain `.desktop` file name — never a path.
pub fn set_startup_enabled(file_name: &str, enabled: bool) -> std::io::Result<()> {
    if file_name.contains('/') || file_name.contains('\\') || !file_name.ends_with(".desktop") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "bad autostart file name",
        ));
    }
    let path = autostart_dir().join(file_name);
    let text = std::fs::read_to_string(&path)?;
    std::fs::write(&path, autostart_set_enabled(&text, enabled))
}

/// Delete the contents (not the directory itself) of a cache/trash
/// directory. Refuses shallow or home/root paths so a bad caller
/// can never turn this into a recursive delete of something real.
/// Returns (items removed, bytes freed as measured before).
pub fn empty_dir_contents(path: &Path) -> std::io::Result<(u64, u64)> {
    let canon = path.canonicalize()?;
    let home = home_dir().canonicalize().unwrap_or_else(|_| home_dir());
    if canon == Path::new("/") || canon == home || canon.components().count() < 3 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to empty {}", canon.display()),
        ));
    }
    let (bytes, items, _) = dir_size_bounded(&canon, 100_000);
    for e in std::fs::read_dir(&canon)?.flatten() {
        let p = e.path();
        let ft = e.file_type()?;
        if ft.is_dir() {
            std::fs::remove_dir_all(&p)?;
        } else {
            std::fs::remove_file(&p)?;
        }
    }
    Ok((items, bytes))
}

/// Empty the freedesktop trash (files + info) for the current user.
pub fn empty_trash() -> std::io::Result<(u64, u64)> {
    let mut total = (0u64, 0u64);
    for sub in ["files", "info"] {
        let dir = trash_dir().join(sub);
        if dir.exists() {
            let (items, bytes) = empty_dir_contents(&dir)?;
            total.0 += items;
            total.1 += bytes;
        }
    }
    Ok(total)
}

pub fn clear_thumbnail_cache() -> std::io::Result<(u64, u64)> {
    let dir = thumbnail_cache_dir();
    if !dir.exists() {
        return Ok((0, 0));
    }
    empty_dir_contents(&dir)
}

/// Command the shell runs for the Bluetooth radio toggle.
pub fn rfkill_bluetooth_args(enabled: bool) -> [&'static str; 3] {
    [
        "rfkill",
        if enabled { "unblock" } else { "block" },
        "bluetooth",
    ]
}

/// Command the shell runs to set the CUPS default printer.
pub fn lpoptions_default_args(name: &str) -> [&str; 3] {
    ["lpoptions", "-d", name]
}

/// CUPS test page file, when CUPS data files are installed.
pub fn test_page_path() -> Option<PathBuf> {
    [
        "/usr/share/cups/data/testprint",
        "/usr/share/cups/data/default-testpage.pdf",
        "/usr/share/cups/data/testprint.ps",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
}

/// Try to apply a power plan by writing cpufreq governors.
/// Balanced prefers schedutil, then ondemand. Returns true when at
/// least one governor accepted the write (usually needs admin).
pub fn apply_power_plan(plan: &str) -> bool {
    let base = Path::new("/sys/devices/system/cpu");
    let mut applied = false;
    for name in sorted_dir_names(base) {
        if !name.starts_with("cpu") || !name[3..].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let dir = base.join(&name).join("cpufreq");
        let available = read_trim(&dir.join("scaling_available_governors")).unwrap_or_default();
        let available: Vec<&str> = available.split_whitespace().collect();
        let governor = match plan {
            "performance" => Some("performance"),
            "power-saver" => Some("powersave"),
            _ => ["schedutil", "ondemand", "powersave"]
                .iter()
                .copied()
                .find(|g| available.contains(g)),
        };
        if let Some(g) = governor {
            if available.is_empty() || available.contains(&g) {
                if std::fs::write(dir.join("scaling_governor"), g).is_ok() {
                    applied = true;
                }
            }
        }
    }
    applied
}

// ---------- semantic agent API (get / set / reset) ----------

/// What an agent caller may do. Read is separate from write; write
/// additionally requires Privacy > Agent access to be on, and
/// consequential changes require per-action confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_write: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_write: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SettingDescriptor {
    pub id: String,
    pub category: &'static str,
    pub label: String,
    pub description: String,
    /// `toggle` | `choice` | `stepper` | `info` | `button`
    pub kind: &'static str,
    /// Current value as text (on/off, option label, percent, readout).
    pub value: String,
    pub options: Vec<String>,
    pub writable: bool,
    pub requires_confirmation: bool,
    /// Sensitive classification ([`is_sensitive`]): set/reset need
    /// a plan plus explicit host confirmation, always.
    pub sensitive: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub action: String,
    pub id: String,
    pub detail: String,
    pub ok: bool,
}

/// Semantic, UI-free facade for agents over the same row ids the
/// Settings UI uses. Mutations land in `settings`; the caller
/// persists with `settings.save()` and applies shell effects
/// (theme/volume/brightness) the same way the UI does.
pub struct AgentApi {
    pub settings: Settings,
    pub snapshot: Snapshot,
    pub permissions: AgentPermissions,
    /// When true (default), confirmed consequential sets also perform
    /// the system write (mimeapps.list, autostart file, rfkill,
    /// lpoptions). Tests disable it to stay hermetic. Extension
    /// rows with a real backend (dispatched/host/applet/network/
    /// sound/power/bluetooth-discoverable) refuse while this is
    /// false instead of storing an override the backend never
    /// applied.
    pub apply_system_writes: bool,
    /// When true, stored extension-row writes/clear-override may
    /// persist to the shared settings file even while
    /// `apply_system_writes` is false (the live-persisting bus
    /// adapter: the host persists the model, the shell applies
    /// it). Default false, so a non-persisting adapter — and a
    /// hermetic test facade with system writes off — never
    /// writes the settings file through an ext row. A facade
    /// with `apply_system_writes` on is live by definition and
    /// may persist ext rows regardless of this flag.
    pub persist_ext_writes: bool,
    /// Policy backend roots for the `agent.access` policy gate.
    /// `None` (default) reads the live roots; hosts/tests may
    /// pin explicit roots. An explicitly Disabled policy
    /// refuses agent writes even when Privacy > Agent access
    /// is on.
    pub policy_roots: Option<crate::settings_applet_backends::BackendRoots>,
    audit: Vec<AuditEntry>,
}

/// Why an extension row is a backend write (not a plain stored
/// override), or `None` for a stored-only row. Mirrors the
/// registry's `apply_write` branches: dispatched core rows, host
/// modules, applet-backend modules (state file + external sync),
/// and the exact network/sound/power/gaming/bluetooth rows whose
/// write runs a system backend. The agent facade refuses these
/// while `apply_system_writes` is false.
fn ext_backend_write_reason(id: &str) -> Option<&'static str> {
    if crate::settings_registry::core_dispatch_target(id).is_some() {
        return Some("dispatched");
    }
    let module = id
        .strip_prefix("ext.")
        .and_then(|rest| rest.split('.').next())?;
    if crate::settings_registry::is_host_module(module) {
        return Some("host-surface");
    }
    if crate::settings_applet_backends::has_backend(module) {
        return Some("applet-backend");
    }
    if matches!(
        id,
        "ext.devices.bluetooth.discoverable"
            | "ext.network.network.wifi_enabled"
            | "ext.network.network.airplane_mode"
            | "ext.network.network.ethernet_enabled"
            | "ext.network.network.wifi.auto_connect"
            | "ext.network.network.wifi.mac_randomization"
            | "ext.network.network.proxy.mode"
            | "ext.network.network.dns.mode"
            | "ext.network.network.firewall.enabled"
            | "ext.network.network.firewall.profile"
            | "ext.network.network.ip.v4_mode"
            | "ext.network.network.ip.v6_mode"
            | "ext.network.network.metered_default"
            | "ext.network.network.hotspot.enabled"
            | "ext.gaming.gaming.game_mode.enabled"
            | "ext.sound.sound.mono_audio"
            | "ext.sound.sound.spatial"
            | "ext.sound.sound.virtual_surround"
            | "ext.sound.sound.equalizer"
            | "ext.sound.sound.bass_boost"
            | "ext.sound.sound.loudness_equalization"
            | "ext.sound.sound.noise_suppression"
            | "ext.sound.sound.echo_cancellation"
            | "ext.sound.sound.auto_gain_control"
            | "ext.power.power.profile.ac"
            | "ext.power.power.profile.battery"
    ) {
        return Some("backend-write");
    }
    None
}

impl AgentApi {
    pub fn new(settings: Settings, snapshot: Snapshot, permissions: AgentPermissions) -> Self {
        Self {
            settings,
            snapshot,
            permissions,
            apply_system_writes: true,
            persist_ext_writes: false,
            policy_roots: None,
            audit: Vec::new(),
        }
    }

    pub fn categories(&self) -> Vec<&'static str> {
        Category::ALL.iter().map(|c| c.label()).collect()
    }

    fn descriptor(&self, cat: Category, row: &Row) -> SettingDescriptor {
        let (kind, value, options, writable) = match &row.kind {
            RowKind::Info(v) => ("info", v.clone(), Vec::new(), false),
            RowKind::Toggle { on, locked } => {
                ("toggle", on_off(*on).to_string(), Vec::new(), !locked)
            }
            RowKind::Choice { options, selected } => (
                "choice",
                options.get(*selected).cloned().unwrap_or_default(),
                options.clone(),
                true,
            ),
            RowKind::Stepper { label, .. } => ("stepper", label.clone(), Vec::new(), true),
            RowKind::Button { label, .. } => ("button", label.clone(), Vec::new(), false),
        };
        SettingDescriptor {
            sensitive: is_sensitive(&row.id),
            id: row.id.clone(),
            category: cat.label(),
            label: row.label.clone(),
            description: row.desc.clone(),
            kind,
            // Secret values never leave through the agent facade.
            value: if is_secret_id(&row.id) {
                "********".to_string()
            } else {
                value
            },
            options: if is_secret_id(&row.id) {
                Vec::new()
            } else {
                options
            },
            writable,
            // Every extension write confirms first (GUI rule);
            // the agent facade must not be a softer path.
            requires_confirmation: id_requires_confirmation(&row.id)
                || crate::settings_registry::is_ext_id(&row.id),
        }
    }

    /// Extension-row descriptor (`ext.<module>.<native>`), or
    /// `None` when no registered page renders that id. Reads go
    /// through the registry so dispatched rows show the live
    /// core value and stored rows show their override.
    fn ext_descriptor(&self, id: &str) -> Option<SettingDescriptor> {
        let cat = crate::settings_registry::category_for_ext_id(id)?;
        // The facade's real snapshot, not the bare default:
        // dispatched conditionally-writable rows (resolution /
        // printers / default apps) only exist as core rows when
        // the snapshot sees the hardware, and without it they
        // would report the extension model default through the
        // agent API even on a machine that has the hardware.
        let row = crate::settings_registry::category_rows_with_snapshot(cat, &self.snapshot)
            .into_iter()
            .find(|r| r.id == id)?;
        Some(self.descriptor(cat, &row))
    }

    fn ext_row(&self, id: &str) -> Option<Row> {
        let cat = crate::settings_registry::category_for_ext_id(id)?;
        crate::settings_registry::category_rows_with_snapshot(cat, &self.snapshot)
            .into_iter()
            .find(|r| r.id == id)
    }

    /// All settings, or one category's when named.
    pub fn list(&self, category: Option<&str>) -> Result<Vec<SettingDescriptor>, String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read settings".into());
        }
        let cats: Vec<Category> = match category {
            Some(name) => {
                vec![Category::from_name(name).ok_or_else(|| format!("no such category: {name}"))?]
            }
            None => Category::ALL.to_vec(),
        };
        let mut out = Vec::new();
        for cat in cats {
            for row in rows(cat, &self.settings, &self.snapshot) {
                out.push(self.descriptor(cat, &row));
            }
        }
        Ok(out)
    }

    pub fn get(&self, id: &str) -> Result<SettingDescriptor, String> {
        if let Some(d) = self.list(None)?.into_iter().find(|d| d.id == id) {
            return Ok(d);
        }
        // Extension rows are reachable by id (search returns
        // them); list() stays core-only so its size/shape is
        // stable for existing consumers.
        self.ext_descriptor(id)
            .ok_or_else(|| format!("no such setting: {id}"))
    }

    fn record(&mut self, action: &str, id: &str, detail: String, ok: bool) {
        self.audit.push(AuditEntry {
            action: action.into(),
            id: id.into(),
            detail,
            ok,
        });
        if self.audit.len() > 100 {
            self.audit.remove(0);
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    fn write_gate(&self) -> Result<(), String> {
        self.check_agent_write(self.settings.agent_access)
    }

    /// The agent write gate against an explicit agent-access
    /// state: permission, Privacy > Agent access, and the
    /// `agent.access` policy (Disabled refuses even with the
    /// privacy switch on; unconfigured keeps the switch as the
    /// deciding gate). Settings import passes the on-disk
    /// document's switch, which is authoritative for the file
    /// being merged, instead of a possibly stale in-memory copy.
    pub fn check_agent_write(&self, agent_access_on: bool) -> Result<(), String> {
        if !self.permissions.can_write {
            return Err("permission denied: agent has read-only access".into());
        }
        if !agent_access_on {
            return Err(
                "agent access is off: enable Privacy > Agent access in Settings first".into(),
            );
        }
        let roots = match &self.policy_roots {
            Some(roots) => roots.clone(),
            None => crate::settings_applet_backends::default_roots(),
        };
        if !crate::settings_applet_consumers::agent_access_allowed(&roots) {
            return Err("agent access is disabled by policy (agent.access): \
                 an administrator policy overrides Privacy > Agent access"
                .into());
        }
        Ok(())
    }

    /// Whether stored extension-row writes may touch the
    /// settings file (see `persist_ext_writes`).
    fn ext_writes_persist(&self) -> bool {
        self.persist_ext_writes || self.apply_system_writes
    }

    /// Dry-run plan for [`AgentApi::set`]: validates the id and
    /// writability and describes the change (including the
    /// sensitive classification) without mutating anything. The
    /// host shows this plan when asking for confirmation; a
    /// sensitive set without that confirmation is refused.
    pub fn plan_set(&self, id: &str, value: &str) -> Result<String, String> {
        let desc = self.get(id)?;
        if !desc.writable {
            return Err(format!("{id} is not writable ({})", desc.kind));
        }
        Ok(format!(
            "set {} ({}) from {:?} to {:?}{}",
            desc.id,
            desc.label,
            desc.value,
            value,
            if desc.sensitive {
                " [sensitive: host confirmation required]"
            } else if desc.requires_confirmation {
                " [confirmation required]"
            } else {
                ""
            }
        ))
    }

    /// Dry-run plan for [`AgentApi::reset`]; unknown ids are an
    /// explicit error, never a silent no-op.
    pub fn plan_reset(&self, target: Option<&str>) -> Result<String, String> {
        match target {
            None => Ok(
                "reset ALL settings to defaults (agent access turns off) [confirmation required]"
                    .into(),
            ),
            Some(t) if t.starts_with("category:") => {
                let name = t.trim_start_matches("category:");
                let cat =
                    Category::from_name(name).ok_or_else(|| format!("no such category: {name}"))?;
                Ok(format!(
                    "reset {} {} setting(s) to defaults [confirmation required]",
                    category_setting_ids(cat).len(),
                    cat.label()
                ))
            }
            Some(id) => {
                let desc = self.get(id)?;
                if !crate::settings_registry::is_ext_id(id)
                    && !category_setting_ids(Category::ALL[0]).contains(&id)
                    && !Category::ALL
                        .iter()
                        .any(|c| category_setting_ids(*c).contains(&id))
                {
                    return Err(format!("{id} is not a resettable preference"));
                }
                Ok(format!(
                    "reset {} ({}) from {:?} to its default{}",
                    desc.id,
                    desc.label,
                    desc.value,
                    if desc.sensitive {
                        " [sensitive: host confirmation required]"
                    } else {
                        ""
                    }
                ))
            }
        }
    }

    /// Set one setting from a text value: `on`/`off` for toggles, an
    /// option label/value/index for choices, a percent for steppers.
    /// Consequential ids refuse until `confirmed` is true. Returns
    /// the status line plus the shell effect to apply.
    pub fn set(
        &mut self,
        id: &str,
        value: &str,
        confirmed: bool,
    ) -> Result<(Effect, String), String> {
        let result = self.set_inner(id, value, confirmed, false);
        match &result {
            Ok((_, status)) => self.record("set", id, status.clone(), true),
            Err(e) => self.record("set", id, e.clone(), false),
        }
        result
    }

    /// The user's own set (Settings GUI journal undo/redo
    /// buttons, confirmed CLI): same validation, writability
    /// and backend legs as [`AgentApi::set`], but the
    /// Privacy > Agent access gate does not apply — the user
    /// acting on their own settings is not an agent. The
    /// explicit click/`--confirm` is the confirmation, so
    /// sensitive/consequential ids are treated as confirmed;
    /// redacted journal entries never reach here.
    pub fn set_as_user(&mut self, id: &str, value: &str) -> Result<(Effect, String), String> {
        let result = self.set_inner(id, value, true, true);
        match &result {
            Ok((_, status)) => self.record("set_as_user", id, status.clone(), true),
            Err(e) => self.record("set_as_user", id, e.clone(), false),
        }
        result
    }

    fn set_inner(
        &mut self,
        id: &str,
        value: &str,
        confirmed: bool,
        as_user: bool,
    ) -> Result<(Effect, String), String> {
        if !as_user {
            self.write_gate()?;
        }
        let desc = self.get(id)?;
        if !desc.writable {
            return Err(format!(
                "{id} is not writable ({})",
                if id == "privacy.telemetry" {
                    "telemetry is always off in Crabby"
                } else {
                    desc.kind
                }
            ));
        }
        // Sensitive keys need host confirmation unconditionally:
        // a host that disabled confirmation for ordinary settings
        // has not thereby consented to auto-login/sensor changes.
        if (desc.sensitive || (desc.requires_confirmation && self.permissions.require_confirmation))
            && !confirmed
        {
            return Err(format!(
                "confirmation required: {} (host must confirm this exact change)",
                self.plan_set(id, value)?
            ));
        }
        if crate::settings_registry::is_ext_id(id) {
            return self.set_ext(id, &desc, value, confirmed);
        }
        match desc.kind {
            "toggle" => {
                let want = parse_bool(value)
                    .ok_or_else(|| format!("expected on/off for {id}, got {value}"))?;
                let current = desc.value == "on";
                if want == current {
                    return Ok((
                        Effect::None,
                        format!("{} already {}", desc.label, desc.value),
                    ));
                }
                if let Some(file) = id.strip_prefix("startup.entry:") {
                    if self.apply_system_writes {
                        set_startup_enabled(file, want)
                            .map_err(|e| format!("could not update {file}: {e}"))?;
                    }
                    if let Some(entry) = self.snapshot.autostart.iter_mut().find(|e| e.file == file)
                    {
                        entry.enabled = want;
                    }
                    return Ok((
                        Effect::None,
                        format!(
                            "{} {} at login",
                            desc.label,
                            if want { "enabled" } else { "disabled" }
                        ),
                    ));
                }
                let (effect, mut status) = apply(&mut self.settings, id, Action::Toggle);
                if self.apply_system_writes && id == "network.wifi" {
                    // Confirmed above via requires_confirmation.
                    status.push_str(&wifi_backend_suffix(self.settings.wifi, confirmed));
                }
                if self.apply_system_writes && id == "network.airplane" {
                    use crate::settings_backends as backends;
                    use crate::settings_backends_platform as platform_backends;
                    let platform = crate::settings_display::Platform::current();
                    let caps = platform_backends::ToolCaps::probe(&backends::path_dirs());
                    let plan = platform_backends::plan_airplane_for(
                        platform,
                        &caps,
                        self.settings.airplane_mode,
                    );
                    status.push_str(&backend_plan_suffix(platform, id, &plan, confirmed));
                }
                if id == "bluetooth.enabled" && self.apply_system_writes {
                    use crate::settings_backends as backends;
                    use crate::settings_backends_platform as platform_backends;
                    let platform = crate::settings_display::Platform::current();
                    let caps = platform_backends::ToolCaps::probe(&backends::path_dirs());
                    let plan = platform_backends::plan_bluetooth_for(platform, &caps, want);
                    // The bluetooth row is not confirmation-gated
                    // (unlike wifi/airplane); the toggle itself is
                    // the authorized action, as with the old rfkill
                    // path.
                    status.push_str(&backend_plan_suffix(platform, id, &plan, true));
                }
                if effect == Effect::SystemPlan {
                    if self.apply_system_writes {
                        // Confirmation was enforced above unless the
                        // host disabled it (which is itself consent).
                        let ok = confirmed || !self.permissions.require_confirmation;
                        status.push_str(&system_plan_suffix(
                            &self.snapshot,
                            &self.settings,
                            id,
                            ok,
                        ));
                    } else {
                        status.push_str(" (stored; system writes disabled for agent)");
                    }
                }
                if effect == Effect::HostSurface {
                    if self.apply_system_writes {
                        status.push_str(&core_host_suffix(&self.settings, id));
                    } else {
                        status.push_str(" (stored; system writes disabled for agent)");
                    }
                }
                Ok((effect, status))
            }
            "choice" => {
                // Dynamic choices take the raw option value.
                if is_dynamic_choice(id) {
                    let matched = desc
                        .options
                        .iter()
                        .find(|o| o.eq_ignore_ascii_case(value.trim()))
                        .cloned()
                        // Fixed-offset zones are valid settings even
                        // though they are not catalog picker rows.
                        .or_else(|| {
                            (id == "time.timezone"
                                && settings_time_language::valid_timezone(value.trim()))
                            .then(|| value.trim().to_string())
                        })
                        .ok_or_else(|| {
                            format!(
                                "{value} is not an option for {id}: {}",
                                desc.options.join(", ")
                            )
                        })?;
                    let mut status = apply_choice_value(&mut self.settings, id, &matched);
                    if self.apply_system_writes {
                        status.push_str(&self.dynamic_backend(id, &matched));
                    }
                    return Ok((Effect::None, status));
                }
                let index = match value.trim().parse::<usize>() {
                    Ok(i) if i < desc.options.len() => i,
                    _ => desc
                        .options
                        .iter()
                        .position(|o| {
                            o.eq_ignore_ascii_case(value.trim())
                                || o.replace(' ', "-").eq_ignore_ascii_case(value.trim())
                        })
                        .ok_or_else(|| {
                            format!(
                                "{value} is not an option for {id}: {}",
                                desc.options.join(", ")
                            )
                        })?,
                };
                let (effect, mut status) = apply(&mut self.settings, id, Action::Choice(index));
                if effect == Effect::SystemPlan {
                    if self.apply_system_writes {
                        let ok = confirmed || !self.permissions.require_confirmation;
                        status.push_str(&system_plan_suffix(
                            &self.snapshot,
                            &self.settings,
                            id,
                            ok,
                        ));
                    } else {
                        status.push_str(" (stored; system writes disabled for agent)");
                    }
                }
                if effect == Effect::HostSurface {
                    if self.apply_system_writes {
                        status.push_str(&core_host_suffix(&self.settings, id));
                    } else {
                        status.push_str(" (stored; system writes disabled for agent)");
                    }
                }
                Ok((effect, status))
            }
            "stepper" => {
                let pct_value: u8 = value
                    .trim()
                    .trim_end_matches('%')
                    .parse::<i64>()
                    .map(|v| v.clamp(0, 100) as u8)
                    .map_err(|_| format!("expected a percent for {id}, got {value}"))?;
                let effect = set_stepper_value(&mut self.settings, id, pct_value)
                    .ok_or_else(|| format!("{id} is not a stepper"))?;
                // Report the landed (clamped/quantized) value,
                // never the requested percent: a 77% display
                // scale request lands on the 75% grid point and
                // the status must say so.
                let landed = self
                    .get(id)
                    .map(|d| d.value)
                    .unwrap_or_else(|_| format!("{pct_value}%"));
                let mut status = format!("{}: {landed}", desc.label);
                if self.apply_system_writes {
                    use crate::settings_backends as backends;
                    use crate::settings_backends_platform as platform_backends;
                    let platform = crate::settings_display::Platform::current();
                    let suffix = match id {
                        "sound.volume" => {
                            let caps = platform_backends::ToolCaps::probe(&backends::path_dirs());
                            let plan = platform_backends::plan_volume_for(
                                platform,
                                &caps,
                                self.settings.volume_pct,
                                self.settings.muted,
                            );
                            backend_plan_suffix(platform, id, &plan, true)
                        }
                        "display.brightness" => {
                            if platform == crate::settings_display::Platform::Linux {
                                backends::apply_brightness(
                                    Path::new("/sys/class/backlight"),
                                    self.settings.brightness_pct,
                                )
                                .suffix()
                            } else {
                                let caps =
                                    platform_backends::ToolCaps::probe(&backends::path_dirs());
                                let plan = platform_backends::plan_brightness_for(
                                    platform,
                                    &caps,
                                    self.settings.brightness_pct,
                                );
                                backend_plan_suffix(platform, id, &plan, true)
                            }
                        }
                        _ => " (stored; no backend)".to_string(),
                    };
                    status.push_str(&suffix);
                }
                Ok((effect, status))
            }
            _ => Err(format!("{id} is not writable")),
        }
    }

    /// Set an extension row from a text value. Confirmation was
    /// already enforced by the caller (every ext write requires
    /// it; sensitive ext rows require it unconditionally).
    /// Dispatched rows write through the core backend; the rest
    /// persist as stored overrides — the status says which.
    /// Button rows are never agent-pressable: a stored
    /// "requested" with no executor would be a fake success.
    fn set_ext(
        &mut self,
        id: &str,
        desc: &SettingDescriptor,
        value: &str,
        _confirmed: bool,
    ) -> Result<(Effect, String), String> {
        let row = self
            .ext_row(id)
            .ok_or_else(|| format!("no such setting: {id}"))?;
        let (action, choice_value) = match desc.kind {
            "toggle" => {
                let want = parse_bool(value)
                    .ok_or_else(|| format!("expected on/off for {id}, got {value}"))?;
                if (desc.value == "on") == want {
                    return Ok((
                        Effect::None,
                        format!("{} already {}", desc.label, desc.value),
                    ));
                }
                (Action::Toggle, None)
            }
            "choice" => {
                let matched = desc
                    .options
                    .iter()
                    .find(|o| o.eq_ignore_ascii_case(value.trim()))
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "{value} is not an option for {id}: {}",
                            desc.options.join(", ")
                        )
                    })?;
                if matched == desc.value {
                    return Ok((
                        Effect::None,
                        format!("{} already {}", desc.label, desc.value),
                    ));
                }
                let index = desc.options.iter().position(|o| o == &matched).unwrap_or(0);
                (Action::Choice(index), Some(matched))
            }
            "stepper" => {
                let pct: i64 = value
                    .trim()
                    .trim_end_matches('%')
                    .parse()
                    .map_err(|_| format!("expected a percent for {id}, got {value}"))?;
                let current: i64 = desc
                    .value
                    .trim()
                    .trim_end_matches('%')
                    .parse()
                    .map_err(|_| format!("{id} is not a percent stepper"))?;
                // Registry steppers move in 5% steps; translate
                // the absolute target into steps (rounded).
                let steps = ((pct.clamp(0, 100) - current) as f64 / 5.0).round() as i32;
                if steps == 0 {
                    return Ok((
                        Effect::None,
                        format!("{} already {}", desc.label, desc.value),
                    ));
                }
                (Action::Step(steps), None)
            }
            _ => return Err(format!("{id} is not writable ({})", desc.kind)),
        };
        // Ext honesty gates, before any file write:
        // a non-persisting facade must not write the settings
        // file at all, and a backend-write row must refuse
        // while system writes are off instead of storing an
        // override its backend never applied.
        if !self.ext_writes_persist() {
            return Err(
                "non-persisting agent adapter: extension setting not changed \
                 (no settings file write)"
                    .into(),
            );
        }
        if !self.apply_system_writes {
            if let Some(reason) = ext_backend_write_reason(id) {
                return Err(format!(
                    "system writes disabled for agent: {reason} setting not changed"
                ));
            }
        }
        let status = crate::settings_registry::apply_write(&row, action, choice_value.as_deref())?;
        // Keep the in-process core settings in sync for
        // dispatched writes so later reads in this session agree.
        if crate::settings_registry::core_dispatch_target(id).is_some() {
            self.settings = Settings::load();
        }
        Ok((Effect::None, status))
    }

    /// System write behind a confirmed dynamic choice; returns a
    /// status suffix saying honestly whether it landed.
    fn dynamic_backend(&self, id: &str, value: &str) -> String {
        // Shared with the GUI path in main.rs: same writes, same
        // honest suffixes. Only called when apply_system_writes.
        dynamic_backend_status(&self.snapshot, &self.settings, id, value)
    }

    /// Reset one setting (`Some(id)`), one category
    /// (`Some("category:Power")`), or everything (`None`).
    /// Category/all resets always need confirmation.
    pub fn reset(&mut self, target: Option<&str>, confirmed: bool) -> Result<String, String> {
        let result = self.reset_inner(target, confirmed);
        match &result {
            Ok(status) => self.record("reset", target.unwrap_or("all"), status.clone(), true),
            Err(e) => self.record("reset", target.unwrap_or("all"), e.clone(), false),
        }
        result
    }

    fn reset_inner(&mut self, target: Option<&str>, confirmed: bool) -> Result<String, String> {
        self.write_gate()?;
        match target {
            None => {
                if self.permissions.require_confirmation && !confirmed {
                    return Err(
                        "confirmation required: reset all settings (pass confirmed=true)".into(),
                    );
                }
                // Agent access itself resets to off; say so plainly.
                reset_all(&mut self.settings);
                Ok("All settings reset to defaults (agent access is now off)".into())
            }
            Some(t) if t.starts_with("category:") => {
                let name = t.trim_start_matches("category:");
                let cat =
                    Category::from_name(name).ok_or_else(|| format!("no such category: {name}"))?;
                if self.permissions.require_confirmation && !confirmed {
                    return Err(format!(
                        "confirmation required: reset {} settings (pass confirmed=true)",
                        cat.label()
                    ));
                }
                let n = reset_category(&mut self.settings, cat);
                Ok(format!("Reset {n} {} setting(s) to defaults", cat.label()))
            }
            Some(id) => {
                // Unknown id is explicit; known-but-not-resettable
                // and sensitive-without-confirmation are distinct.
                let desc = self.get(id)?;
                if desc.sensitive && !confirmed {
                    return Err(format!(
                        "confirmation required: {} (host must confirm this exact change)",
                        self.plan_reset(Some(id))?
                    ));
                }
                if crate::settings_registry::is_ext_id(id) {
                    // Dispatched rows reset the shared core
                    // setting; stored rows clear their override.
                    if let Some(core_id) = crate::settings_registry::core_dispatch_target(id) {
                        if reset_setting(&mut self.settings, core_id) {
                            return Ok(format!("Reset {id} (shared {core_id}) to its default"));
                        }
                        return Err(format!("{id} is not a resettable preference"));
                    }
                    // Clearing an override writes the settings
                    // file: a non-persisting facade must not, and
                    // a backend-write row must refuse while
                    // system writes are off (the backend state
                    // would keep the old value).
                    if !self.ext_writes_persist() {
                        return Err("non-persisting agent adapter: extension setting not reset \
                             (no settings file write)"
                            .into());
                    }
                    if !self.apply_system_writes {
                        if let Some(reason) = ext_backend_write_reason(id) {
                            return Err(format!(
                                "system writes disabled for agent: {reason} setting not reset"
                            ));
                        }
                    }
                    return match crate::settings_registry::clear_override(id) {
                        Ok(true) => Ok(format!("Reset {id} to its default")),
                        Ok(false) => Ok(format!("{id} already at its default")),
                        Err(e) => Err(e),
                    };
                }
                if reset_setting(&mut self.settings, id) {
                    Ok(format!("Reset {id} to its default"))
                } else {
                    Err(format!("{id} is not a resettable preference"))
                }
            }
        }
    }

    /// JSON snapshot of every descriptor, for scripts/agents.
    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .list(None)
            .unwrap_or_default()
            .iter()
            .map(|d| {
                format!(
                    "{{\"id\":{},\"category\":{},\"label\":{},\"kind\":{},\"value\":{},\"options\":[{}],\"writable\":{},\"requires_confirmation\":{},\"sensitive\":{}}}",
                    json_str(&d.id),
                    json_str(d.category),
                    json_str(&d.label),
                    json_str(d.kind),
                    json_str(&d.value),
                    d.options.iter().map(|o| json_str(o)).collect::<Vec<_>>().join(","),
                    d.writable,
                    d.requires_confirmation,
                    d.sensitive
                )
            })
            .collect();
        format!(
            "{{\"agent_access\":{},\"categories\":[{}],\"settings\":[{}]}}",
            self.settings.agent_access,
            self.categories()
                .iter()
                .map(|c| json_str(c))
                .collect::<Vec<_>>()
                .join(","),
            items.join(",")
        )
    }
}

/// Choice rows whose options are runtime values, not a fixed list.
pub fn is_dynamic_choice(id: &str) -> bool {
    matches!(
        id,
        "printers.default"
            | "display.resolution"
            | "default_apps.browser"
            | "default_apps.mail"
            | "default_apps.files"
            | "default_apps.terminal"
            | "time.timezone"
    )
}

pub fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Some(true),
        "off" | "false" | "no" | "0" => Some(false),
        _ => None,
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_snapshot() -> Snapshot {
        Snapshot {
            platform: "Linux",
            os_name: "Test Linux 1".into(),
            hostname: "crabby".into(),
            current_user: "roshan".into(),
            accounts: vec![Account {
                name: "roshan".into(),
                uid: 1000,
                gid: 1000,
                gecos: "Roshan".into(),
                home: "/home/roshan".into(),
                shell: "/bin/bash".into(),
            }],
            groups: vec!["roshan".into(), "sudo".into()],
            is_admin: true,
            printers: vec!["OfficeJet".into(), "Laser".into()],
            system_default_printer: Some("Laser".into()),
            autostart: vec![StartupEntry {
                name: "Sync".into(),
                file: "sync.desktop".into(),
                exec: "sync --daemon".into(),
                enabled: true,
            }],
            default_apps: vec![
                DefaultAppRole {
                    role: "browser",
                    label: "Web browser",
                    mime: "x-scheme-handler/http",
                    mimes: default_app_mimes("browser"),
                    current: Some("firefox".into()),
                    current_by_mime: vec![
                        ("x-scheme-handler/http".into(), Some("firefox".into())),
                        ("x-scheme-handler/https".into(), Some("firefox".into())),
                        ("text/html".into(), None),
                    ],
                    candidates: vec!["firefox".into(), "chromium".into()],
                },
                DefaultAppRole {
                    role: "mail",
                    label: "Email",
                    mime: "x-scheme-handler/mailto",
                    mimes: default_app_mimes("mail"),
                    current: None,
                    current_by_mime: vec![("x-scheme-handler/mailto".into(), None)],
                    candidates: vec!["thunderbird".into()],
                },
                DefaultAppRole {
                    role: "files",
                    label: "File manager",
                    mime: "inode/directory",
                    mimes: default_app_mimes("files"),
                    current: Some("crabbyfiles".into()),
                    current_by_mime: vec![("inode/directory".into(), Some("crabbyfiles".into()))],
                    candidates: vec!["crabbyfiles".into(), "nautilus".into()],
                },
                DefaultAppRole {
                    role: "terminal",
                    label: "Terminal",
                    mime: "",
                    mimes: &[],
                    current: None,
                    current_by_mime: vec![],
                    candidates: vec!["xterm".into()],
                },
            ],
            timezone: Some("America/New_York".into()),
            battery: Some(("BAT0".into(), 73, "Discharging".into())),
            trash_items: 3,
            trash_bytes: 2048,
            ..Default::default()
        }
    }

    #[test]
    fn merge_save_preserves_other_writers_keys() {
        // Regression: shell save used to truncate the shared
        // CRABBY_SETTINGS_FILE, wiping explorer `appearance.*` and
        // extension `ext.*` keys. Overlay must keep them.
        let mut disk = Config::parse(
            "[appearance]\ntheme = \"dark\"\n[ext.gaming.game]\nmode = \"on\"\n[personalization]\ntheme = \"glass\"\n",
        )
        .unwrap();
        let mut s = Settings::default();
        s.theme = "light".into();
        disk.merge(&s.to_config());
        assert_eq!(disk.get_string("appearance.theme"), Some("dark"));
        assert_eq!(disk.get_string("ext.gaming.game.mode"), Some("on"));
        assert_eq!(disk.get_string("personalization.theme"), Some("light"));
        // Atomic write leaves exactly the target file, no temp litter.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "crabby-settings-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.toml");
        write_config_atomic(&path, &disk).unwrap();
        let back = Config::parse(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(back.get_string("appearance.theme"), Some("dark"));
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect();
        assert_eq!(names, ["settings.toml"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_round_trip_and_clamp() {
        let mut s = Settings::default();
        s.volume_pct = 42;
        s.theme = "dark".into();
        s.high_contrast = true;
        s.power_plan = "performance".into();
        s.default_browser = "firefox".into();
        s.agent_access = true;
        s.time_format = "12h".into();
        s.density_preset = "spacious".into();
        s.ui_scale_pct = 125;
        s.text_scale_pct = 150;
        s.padding_pct = 130;
        let back = Settings::from_config(&Config::parse(&s.to_config().serialize()).unwrap());
        assert_eq!(back, s);
        // Corrupt / out-of-range values fall back or clamp, never panic.
        let bad = Config::parse(
            "[sound]\nvolume_pct = 999\n[personalization]\ntheme = \"neon\"\n[display]\nscale_pct = 137\n[power]\nplan = \"turbo\"\nsleep_min = 7\n[default_apps]\nbrowser = \"../evil\"\n",
        )
        .unwrap();
        let s = Settings::from_config(&bad);
        assert_eq!(s.volume_pct, 100);
        assert_eq!(s.theme, "glass");
        assert_eq!(s.display_scale_pct, 135); // 137 snaps to 5% slider grid
        assert_eq!(s.power_plan, "balanced");
        assert_eq!(s.sleep_min, 30);
        assert_eq!(s.default_browser, "");
    }

    #[test]
    fn parsers() {
        assert_eq!(
            parse_display_mode("1920x1080\n1280x720\n").as_deref(),
            Some("1920x1080")
        );
        assert_eq!(backlight_pct(50, 200), Some(25));
        assert_eq!(backlight_pct(1, 0), None);
        let cards = parse_asound_cards(
            " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n 1 [HDMI           ]: HDA-Intel - HDA ATI HDMI\n",
        );
        assert_eq!(cards, vec!["HDA Intel PCH", "HDA ATI HDMI"]);
        assert_eq!(
            parse_resolv("# c\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n"),
            vec!["1.1.1.1", "8.8.8.8"]
        );
        let route = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\neth0 0001A8C0 00000000 0001 0 0 100 FFFFFF00 0 0 0\n";
        assert_eq!(parse_default_gateway(route).as_deref(), Some("192.168.1.1"));
        let users = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\nroshan:x:1000:1000:Roshan K:/home/roshan:/bin/bash\nsvc:x:999:999::/home/svc:/usr/sbin/nologin\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
        );
        assert_eq!(users.len(), 1);
        assert_eq!(
            (users[0].name.as_str(), users[0].gecos.as_str()),
            ("roshan", "Roshan K")
        );
        let (groups, admin) = parse_groups(
            "roshan:x:1000:\nsudo:x:27:roshan,other\ndocker:x:999:someone\n",
            "roshan",
        );
        assert_eq!(groups, vec!["sudo"]);
        assert!(admin);
        assert_eq!(
            parse_os_release("NAME=\"X\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n").as_deref(),
            Some("Ubuntu 24.04 LTS")
        );
        assert_eq!(parse_uptime("12345.67 9999.0\n"), 12345);
        assert_eq!(format_uptime(90061), "1d 1h 1m");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(
            timezone_from_link("/usr/share/zoneinfo/Europe/Berlin").as_deref(),
            Some("Europe/Berlin")
        );
        let controllers = parse_controllers(
            "I: Bus=0003\nN: Name=\"Xbox Wireless Controller\"\nI: Bus=0019\nN: Name=\"Power Button\"\n",
        );
        assert_eq!(controllers, vec!["Xbox Wireless Controller"]);
    }

    #[test]
    fn cups_mimeapps_autostart_parsers_and_writes() {
        let printers = parse_cups_printers(
            "<Printer OfficeJet>\nInfo x\n</Printer>\n<DefaultPrinter Laser>\n</DefaultPrinter>\n",
        );
        assert_eq!(printers, vec!["OfficeJet", "Laser"]);
        assert_eq!(
            parse_lpoptions_default("Default Laser\n").as_deref(),
            Some("Laser")
        );

        let text = "[Added Associations]\ntext/plain=gedit.desktop;\n\n[Default Applications]\nx-scheme-handler/http=firefox.desktop;\ninode/directory=nautilus.desktop;\n";
        assert_eq!(
            parse_mimeapps(text),
            vec![
                ("x-scheme-handler/http".into(), "firefox".into()),
                ("inode/directory".into(), "nautilus".into()),
            ]
        );
        let updated = mimeapps_set(text, "x-scheme-handler/http", Some("chromium"));
        assert!(updated.contains("x-scheme-handler/http=chromium.desktop"));
        assert!(
            updated.contains("text/plain=gedit.desktop;"),
            "other sections preserved"
        );
        assert_eq!(parse_mimeapps(&updated).len(), 2);
        let removed = mimeapps_set(&updated, "inode/directory", None);
        assert!(!removed.contains("inode/directory"));
        let created = mimeapps_set("", "x-scheme-handler/mailto", Some("thunderbird"));
        assert!(created.contains("[Default Applications]"));
        assert!(created.contains("x-scheme-handler/mailto=thunderbird.desktop"));

        let entry = "[Desktop Entry]\nType=Application\nName=Sync\nExec=sync --daemon\n";
        let parsed = parse_autostart(entry, "sync.desktop").unwrap();
        assert!(parsed.enabled);
        let disabled = autostart_set_enabled(entry, false);
        assert!(!parse_autostart(&disabled, "sync.desktop").unwrap().enabled);
        let enabled = autostart_set_enabled(&disabled, true);
        assert!(parse_autostart(&enabled, "sync.desktop").unwrap().enabled);
        assert!(
            enabled.contains("Exec=sync --daemon"),
            "other lines preserved"
        );
        assert!(parse_autostart("[Desktop Entry]\nName=X\nType=Link\n", "x.desktop").is_none());
    }

    #[test]
    fn system_plan_rows_are_gated_and_carry_effect() {
        let snap = test_snapshot();
        let mut s = Settings::default();
        // Every system-plan row: confirmation + id flag + Effect.
        for (id, action) in [
            ("power.sleep", Action::Choice(2)),
            ("power.screen_off", Action::Choice(3)),
            ("time.language", Action::Choice(4)),
            ("time.keyboard_layout", Action::Choice(1)),
            ("printers.color", Action::Choice(1)),
            ("display.night_light", Action::Toggle),
            ("sound.system_sounds", Action::Toggle),
            ("network.metered", Action::Toggle),
            ("power.battery_saver", Action::Toggle),
            ("bluetooth.discoverable", Action::Toggle),
            ("printers.duplex", Action::Toggle),
            ("power.lid_action", Action::Choice(1)),
            ("accounts.lock_after", Action::Choice(2)),
            ("accounts.require_password_on_wake", Action::Toggle),
            ("privacy.location", Action::Toggle),
            ("accessibility.reduce_motion", Action::Toggle),
            ("accessibility.large_cursor", Action::Toggle),
            ("accessibility.sticky_keys", Action::Toggle),
            ("accessibility.screen_reader", Action::Toggle),
        ] {
            assert!(is_system_plan_id(id), "{id}");
            assert!(id_requires_confirmation(id), "{id}");
            assert!(
                confirmation_for(id, action, &s, &snap).is_some(),
                "{id} must ask first"
            );
            let (fx, status) = apply(&mut s, id, action);
            assert_eq!(fx, Effect::SystemPlan, "{id}");
            assert!(
                !status.contains("(stored)"),
                "{id} base status must not claim stored; suffix decides: {status}"
            );
        }
        assert_eq!(s.sleep_min, 30);
        assert_eq!(s.screen_off_min, 10);
        assert_eq!(s.language, "hi");
        assert_eq!(s.keyboard_layout, "uk");
        assert_eq!(s.printer_color, "grayscale");
        // Bluetooth radio toggle now carries its real effect in the
        // GUI path too (was Effect::None via the generic toggle).
        let (fx, _) = apply(&mut s, "bluetooth.enabled", Action::Toggle);
        assert_eq!(fx, Effect::Bluetooth);
        // Row descriptions no longer claim these are stored-only.
        for cat in [
            Category::Power,
            Category::Display,
            Category::Sound,
            Category::Network,
            Category::Bluetooth,
            Category::Printers,
            Category::TimeLanguage,
            Category::Users,
            Category::Privacy,
            Category::Accessibility,
        ] {
            for row in rows(cat, &s, &snap) {
                if is_system_plan_id(&row.id) {
                    assert!(
                        row.desc.to_ascii_lowercase().contains("asks first"),
                        "{} desc: {}",
                        row.id,
                        row.desc
                    );
                }
            }
        }
    }

    #[test]
    fn every_category_has_bounded_rows_and_aliases_resolve() {
        let snap = test_snapshot();
        let s = Settings::default();
        assert_eq!(Category::ALL.len(), 16);
        for cat in Category::ALL {
            let r = rows(cat, &s, &snap);
            assert!(
                (4..=14).contains(&r.len()), // Personalization carries density sliders
                "{} has {} rows",
                cat.label(),
                r.len()
            );
            assert_eq!(Category::from_name(cat.label()), Some(cat));
            // Row ids are unique within a category.
            let mut ids: Vec<&str> = r.iter().map(|row| row.id.as_str()).collect();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), r.len(), "duplicate ids in {}", cat.label());
        }
        assert_eq!(Category::from_name("accounts"), Some(Category::Users));
        assert_eq!(
            Category::from_name("default-apps"),
            Some(Category::DefaultApps)
        );
        assert_eq!(Category::from_name("time"), Some(Category::TimeLanguage));
        assert_eq!(Category::from_name("battery"), Some(Category::Power));
        assert_eq!(Category::Display.shifted(-1), Category::Accessibility);
        // Dynamic rows carry runtime options.
        let printers = rows(Category::Printers, &s, &snap);
        let default = printers
            .iter()
            .find(|r| r.id == "printers.default")
            .unwrap();
        assert!(
            matches!(&default.kind, RowKind::Choice { options, selected: 1 } if options.len() == 2)
        );
        let startup = rows(Category::Startup, &s, &snap);
        assert!(startup.iter().any(|r| r.id == "startup.entry:sync.desktop"));
    }

    #[test]
    fn actions_apply_and_confirmations_gate() {
        let snap = test_snapshot();
        let mut s = Settings::default();
        // Telemetry is locked: applying does nothing.
        let before = s.clone();
        apply(&mut s, "privacy.telemetry", Action::Toggle);
        assert_eq!(s, before);
        // Steppers clamp; volume-up unmutes; airplane kills wifi pref.
        s.volume_pct = 98;
        s.muted = true;
        let (fx, _) = apply(&mut s, "sound.volume", Action::Step(1));
        assert_eq!((fx, s.volume_pct, s.muted), (Effect::Volume, 100, false));
        let (fx, status) = apply(&mut s, "network.airplane", Action::Toggle);
        assert!(s.airplane_mode && !s.wifi);
        // Radio rows are backend-applied (nmcli/rfkill via Effect),
        // not stored-only, and both are confirmation-gated.
        assert_eq!(fx, Effect::Airplane);
        assert!(!status.contains("stored"));
        assert!(confirmation_for("network.airplane", Action::Toggle, &s, &snap).is_some());
        assert!(confirmation_for("network.wifi", Action::Toggle, &s, &snap).is_some());
        assert!(id_requires_confirmation("network.wifi"));
        assert!(id_requires_confirmation("network.airplane"));
        let (fx, _) = apply(&mut s, "network.wifi", Action::Toggle);
        assert_eq!(fx, Effect::Wifi);
        assert!(s.wifi && !s.airplane_mode, "wifi on clears airplane");
        // Choices validate.
        apply(&mut s, "personalization.theme", Action::Choice(99));
        assert_eq!(s.theme, "glass");
        apply(&mut s, "personalization.theme", Action::Choice(1));
        assert_eq!(s.theme, "dark");
        let (fx, _) = apply(&mut s, "power.plan", Action::Choice(2));
        assert_eq!(
            (fx, s.power_plan.as_str()),
            (Effect::PowerPlan, "performance")
        );
        apply(&mut s, "time.time_format", Action::Choice(1));
        assert_eq!(s.time_format, "12h");
        // Dynamic choice values store.
        apply_choice_value(&mut s, "default_apps.browser", "chromium");
        assert_eq!(s.default_browser, "chromium");
        apply_choice_value(&mut s, "time.timezone", "Mars/Olympus");
        assert_eq!(s.timezone, "");
        // Confirmation gate: consequential yes, preference-only no.
        assert!(
            confirmation_for("storage.empty_trash", Action::Press, &s, &snap)
                .unwrap()
                .danger
        );
        assert!(confirmation_for("bluetooth.enabled", Action::Toggle, &s, &snap).is_some());
        assert!(
            confirmation_for("startup.entry:sync.desktop", Action::Toggle, &s, &snap).is_some()
        );
        assert!(confirmation_for("default_apps.browser", Action::Choice(0), &s, &snap).is_some());
        assert!(confirmation_for("default_apps.terminal", Action::Choice(0), &s, &snap).is_none());
        assert!(confirmation_for("privacy.agent_access", Action::Toggle, &s, &snap).is_some());
        s.agent_access = true;
        assert!(confirmation_for("privacy.agent_access", Action::Toggle, &s, &snap).is_none());
        assert!(confirmation_for("privacy.location", Action::Toggle, &s, &snap).is_some());
        assert!(confirmation_for("personalization.theme", Action::Choice(0), &s, &snap).is_none());
    }

    #[test]
    fn reset_setting_category_and_all() {
        let mut s = Settings::default();
        s.theme = "dark".into();
        s.volume_pct = 5;
        s.power_plan = "performance".into();
        assert!(reset_setting(&mut s, "personalization.theme"));
        assert_eq!(s.theme, "glass");
        assert!(!reset_setting(&mut s, "privacy.telemetry"));
        assert!(!reset_setting(&mut s, "storage.empty_trash"));
        assert!(!reset_setting(&mut s, "nope"));
        let n = reset_category(&mut s, Category::Sound);
        assert_eq!(n, 4); // volume, muted, system sounds, DND
        assert_eq!(s.volume_pct, 60);
        assert_eq!(s.power_plan, "performance", "other categories untouched");
        reset_all(&mut s);
        assert_eq!(s, Settings::default());
    }

    #[test]
    fn empty_dir_contents_guards_and_deletes() {
        let base =
            std::env::temp_dir().join(format!("crabby-settings-test-{}", std::process::id()));
        let trash = base.join("Trash/files");
        std::fs::create_dir_all(trash.join("sub")).unwrap();
        std::fs::write(trash.join("a.txt"), b"hello").unwrap();
        std::fs::write(trash.join("sub/b.txt"), b"world!").unwrap();
        let (bytes, items, truncated) = dir_size_bounded(&trash, 100);
        assert_eq!((bytes, items, truncated), (11, 2, false));
        let (removed, freed) = empty_dir_contents(&trash).unwrap();
        assert_eq!((removed, freed), (2, 11));
        assert!(trash.exists() && std::fs::read_dir(&trash).unwrap().next().is_none());
        assert!(empty_dir_contents(Path::new("/")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn bounded_config_read_rejects_oversized_and_non_utf8() {
        // Both loaders share the 2 MiB bound: the checked loader
        // refuses an oversized/non-UTF-8 document by name (never
        // silently empty, which a following write could replace),
        // and the lenient loader falls back to defaults without
        // slurping the planted file whole.
        let base =
            std::env::temp_dir().join(format!("crabby-settings-bounded-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("settings.toml");
        std::fs::write(&path, b"theme = \"dark\"\n").unwrap();
        assert!(load_config_file_checked_at(&path).is_ok());
        // One byte over the cap: refused, not truncated-parsed.
        std::fs::write(&path, vec![b'x'; (MAX_SETTINGS_BYTES + 1) as usize]).unwrap();
        let err = load_config_file_checked_at(&path).unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
        assert!(load_config_file_at(&path).get_string("theme").is_none());
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(load_config_file_checked_at(&path).is_err());
        assert!(load_config_file_checked_at(&base.join("missing.toml")).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn agent_get_set_reset_with_gates() {
        let snap = test_snapshot();
        // Read-only by default; write gate needs permission + opt-in.
        let mut api = AgentApi::new(
            Settings::default(),
            snap.clone(),
            AgentPermissions::default(),
        );
        api.apply_system_writes = false; // hermetic: no rfkill/mimeapps in tests
        assert_eq!(api.categories().len(), 16);
        assert_eq!(api.get("personalization.theme").unwrap().value, "Glass");
        assert!(api.set("personalization.theme", "dark", false).is_err());
        api.permissions.can_write = true;
        let err = api.set("personalization.theme", "dark", false).unwrap_err();
        assert!(err.contains("agent access is off"), "{err}");
        // User enables agent access in the UI (stored preference).
        api.settings.agent_access = true;
        let (fx, status) = api.set("personalization.theme", "dark", false).unwrap();
        assert_eq!(fx, Effect::Theme);
        assert!(status.contains("Dark"));
        assert_eq!(api.get("personalization.theme").unwrap().value, "Dark");
        // Toggle + stepper + choice by label.
        api.set("privacy.location", "on", true).unwrap(); // sensitive: confirmed
        assert!(api.settings.location);
        api.set("sound.volume", "35%", false).unwrap();
        assert_eq!(api.settings.volume_pct, 35);
        // System-plan choice: confirmation-gated, and with system
        // writes disabled the status honestly says stored.
        assert!(api.set("power.screen_off", "5 min", false).is_err());
        let (fx, status) = api.set("power.screen_off", "5 min", true).unwrap();
        assert_eq!(fx, Effect::SystemPlan);
        assert!(
            status.contains("stored; system writes disabled"),
            "{status}"
        );
        assert_eq!(api.settings.screen_off_min, 5);
        // Consequential ids need confirmation.
        let err = api.set("bluetooth.enabled", "off", false).unwrap_err();
        assert!(err.contains("confirmation required"), "{err}");
        assert!(api.settings.bluetooth_enabled);
        api.set("bluetooth.enabled", "off", true).unwrap();
        assert!(!api.settings.bluetooth_enabled);
        // Dynamic choice by value, also confirmation-gated.
        assert!(api.set("default_apps.browser", "chromium", false).is_err());
        api.set("default_apps.browser", "chromium", true).unwrap();
        assert_eq!(api.settings.default_browser, "chromium");
        // Locked / info / button rows refuse.
        assert!(api.set("privacy.telemetry", "on", true).is_err());
        assert!(api.set("power.battery", "50", true).is_err());
        assert!(api.set("storage.empty_trash", "yes", true).is_err());
        assert!(api.set("no.such.id", "x", true).is_err());
        // Reset: single, category (confirm), all (confirm, revokes access).
        api.reset(Some("personalization.theme"), false).unwrap();
        assert_eq!(api.settings.theme, "glass");
        assert!(api.reset(Some("category:Power"), false).is_err());
        api.reset(Some("category:Power"), true).unwrap();
        assert_eq!(api.settings.screen_off_min, 10);
        assert!(api.reset(None, false).is_err());
        api.reset(None, true).unwrap();
        assert_eq!(api.settings, Settings::default());
        assert!(!api.audit().is_empty());
        assert!(api.audit().iter().any(|a| a.action == "set" && a.ok));
        assert!(api.audit().iter().any(|a| !a.ok), "refusals audited too");
        let json = api.to_json();
        assert!(json.contains("\"agent_access\":false"));
        assert!(json.contains("\"id\":\"privacy.telemetry\""));
        assert!(json.contains("\"requires_confirmation\":true"));
    }

    #[test]
    fn agent_sensitive_gate_plan_and_unknown_id() {
        let mut api = AgentApi::new(
            Settings::default(),
            test_snapshot(),
            AgentPermissions {
                can_read: true,
                can_write: true,
                // Even with ordinary confirmation disabled by the
                // host, sensitive keys still need confirmation.
                require_confirmation: false,
            },
        );
        api.apply_system_writes = false;
        api.settings.agent_access = true;
        // Classification is visible on descriptors.
        for id in [
            "accounts.auto_login",
            "privacy.location",
            "privacy.microphone",
            "privacy.camera",
        ] {
            let d = api.get(id).unwrap();
            assert!(d.sensitive && d.requires_confirmation, "{id}");
            let plan = api.plan_set(id, "on").unwrap();
            assert!(plan.contains("sensitive"), "{plan}");
            let err = api.set(id, "on", false).unwrap_err();
            assert!(err.contains("confirmation required"), "{id}: {err}");
        }
        assert!(!api.settings.auto_login && !api.settings.location);
        assert!(!api.settings.microphone && !api.settings.camera);
        // Confirmed sensitive set lands and is audited.
        api.set("privacy.camera", "on", true).unwrap();
        assert!(api.settings.camera);
        assert!(api
            .audit()
            .iter()
            .any(|a| a.action == "set" && a.id == "privacy.camera" && a.ok));
        assert!(api.audit().iter().any(|a| !a.ok), "denials audited");
        // Sensitive reset also needs confirmation.
        assert!(api
            .plan_reset(Some("privacy.camera"))
            .unwrap()
            .contains("sensitive"));
        assert!(api.reset(Some("privacy.camera"), false).is_err());
        assert!(api.settings.camera);
        api.reset(Some("privacy.camera"), true).unwrap();
        assert!(!api.settings.camera);
        // Unknown ids are explicit errors everywhere.
        for err in [
            api.get("no.such.id").unwrap_err(),
            api.plan_set("no.such.id", "on").unwrap_err(),
            api.plan_reset(Some("no.such.id")).unwrap_err(),
            api.set("no.such.id", "on", true).unwrap_err(),
            api.reset(Some("no.such.id"), true).unwrap_err(),
        ] {
            assert!(err.contains("no such setting"), "{err}");
        }
        // Secret-shaped ids are classified for masking; the one
        // password-named boolean policy row is not a secret value.
        assert!(is_secret_id("wifi.password"));
        assert!(is_secret_id("account.api_key"));
        assert!(!is_secret_id("accounts.require_password_on_wake"));
        assert!(api.to_json().contains("\"sensitive\":true"));
    }

    #[test]
    fn agent_ext_rows_get_plan_and_gates() {
        // Extension rows are reachable by id through the same
        // verbs; every ext write confirms, sensitive ext ids are
        // classified by shape, and dispatched writes refuse when
        // system writes are disabled (hermetic: nothing persists).
        assert!(is_sensitive("ext.privacy_security.location.enabled"));
        assert!(is_sensitive("ext.accounts.auto_login"));
        assert!(is_sensitive("ext.network.hotspot.enabled"));
        assert!(!is_sensitive("ext.gaming.game_mode"));
        let mut api = AgentApi::new(
            Settings::default(),
            test_snapshot(),
            AgentPermissions {
                can_read: true,
                can_write: true,
                require_confirmation: true,
            },
        );
        api.apply_system_writes = false;
        api.settings.agent_access = true;
        let d = api.get("ext.accessibility.vision.reduce_motion").unwrap();
        assert_eq!(d.kind, "toggle");
        assert!(d.writable && d.requires_confirmation);
        assert!(api
            .plan_set("ext.accessibility.vision.reduce_motion", "on")
            .unwrap()
            .contains("confirmation required"));
        let want = if d.value == "on" { "off" } else { "on" };
        assert!(api
            .set("ext.accessibility.vision.reduce_motion", want, false)
            .unwrap_err()
            .contains("confirmation required"));
        // Non-persisting facade: ext set/reset refuse before
        // any settings-file write.
        let err = api
            .set("ext.accessibility.vision.reduce_motion", want, true)
            .unwrap_err();
        assert!(err.contains("non-persisting"), "{err}");
        // Persisting adapter with system writes off: a
        // host-surface (backend-write) row still refuses.
        api.persist_ext_writes = true;
        let err = api
            .set("ext.accessibility.vision.reduce_motion", want, true)
            .unwrap_err();
        assert!(err.contains("system writes disabled"), "{err}");
        // Dispatched ext rows read through the facade snapshot:
        // the descriptor carries the core-backend overlay copy,
        // proving ext_descriptor no longer reads bare-snapshot
        // model defaults.
        let d = api.get("ext.devices.bluetooth.enabled").unwrap();
        assert_eq!(d.kind, "toggle");
        assert!(d.description.contains("core backend"), "{}", d.description);
        // Unknown ext ids stay explicit errors; list stays core.
        assert!(api.get("ext.gaming.no_such_row").is_err());
        assert!(api
            .list(None)
            .unwrap()
            .iter()
            .all(|d| !d.id.starts_with("ext.")));
    }

    #[test]
    fn sensitive_rows_and_safe_defaults() {
        // Deny-by-default posture for sign-in/sensors.
        let s = Settings::default();
        assert!(!s.auto_login && !s.location && !s.microphone && !s.camera);
        for id in [
            "accounts.auto_login",
            "privacy.location",
            "privacy.microphone",
            "privacy.camera",
        ] {
            assert!(is_sensitive(id), "{id}");
        }
        assert!(!is_sensitive("personalization.theme"));
        assert!(!is_sensitive("privacy.telemetry")); // locked, not sensitive-toggleable
                                                     // Unknown ids are an explicit no-op, never a silent mutation.
        let mut s = Settings::default();
        let before = s.clone();
        let (_, status) = apply(&mut s, "privacy.explode", Action::Toggle);
        assert_eq!(s, before);
        assert!(status.contains("Unknown setting"));
    }
    #[test]
    fn choice_window_slides_and_never_truncates() {
        assert_eq!(choice_window(3, 1, 4), (0, 3));
        assert_eq!(choice_window(21, 0, 4), (0, 4));
        assert_eq!(choice_window(21, 10, 4), (9, 13));
        assert_eq!(choice_window(21, 20, 4), (17, 21));
        // Every option is inside some window reachable by stepping
        // the selection toward an edge.
        for sel in 0..21 {
            let (a, b) = choice_window(21, sel, 4);
            assert!(a <= sel && sel < b && b - a == 4, "sel {sel}");
        }
        // Rows keep the full candidate list (no 4-cap).
        let mut snap = test_snapshot();
        snap.default_apps[0].candidates = (0..9).map(|i| format!("browser{i}")).collect();
        snap.default_apps[0].current = Some("browser8".into());
        let rws = rows(Category::DefaultApps, &Settings::default(), &snap);
        let browser = rws.iter().find(|r| r.id == "default_apps.browser").unwrap();
        assert!(
            matches!(&browser.kind, RowKind::Choice { options, selected: 8 } if options.len() == 9),
            "full candidate list, system default selected: {:?}",
            browser.kind
        );
        // Split http/https/text-html defaults are named, not hidden.
        assert!(browser.desc.contains("text/html=unset"), "{}", browser.desc);
        assert!(
            browser.desc.contains("x-scheme-handler/https"),
            "{}",
            browser.desc
        );
    }

    #[test]
    fn timezone_bound_to_catalog_and_backend_args() {
        let snap = test_snapshot(); // system America/New_York
        let rws = rows(Category::TimeLanguage, &Settings::default(), &snap);
        let tz = rws.iter().find(|r| r.id == "time.timezone").unwrap();
        match &tz.kind {
            RowKind::Choice { options, selected } => {
                assert_eq!(options.len(), timezone_ids().len());
                assert!(options.len() > 8, "catalog, not the old 8-zone list");
                assert_eq!(options[*selected], "America/New_York");
            }
            other => panic!("timezone row not a choice: {other:?}"),
        }
        assert!(tz.desc.contains("timedatectl"), "{}", tz.desc);
        // Catalog + fixed-offset zones accepted, typos rejected,
        // and a stored typo in config falls back instead of
        // silently displaying UTC as the preference.
        let mut s = Settings::default();
        apply_choice_value(&mut s, "time.timezone", "Asia/Tokyo");
        assert_eq!(s.timezone, "Asia/Tokyo");
        apply_choice_value(&mut s, "time.timezone", "Etc/GMT+5");
        assert_eq!(s.timezone, "Etc/GMT+5");
        apply_choice_value(&mut s, "time.timezone", "Mars/Olympus");
        assert_eq!(s.timezone, "Etc/GMT+5", "invalid zone must not store");
        let bad = Config::parse("[time]\ntimezone = \"Mars/Olympus\"\n").unwrap();
        assert_eq!(Settings::from_config(&bad).timezone, "");
        // Backend argv is validated, never shell-shaped.
        assert_eq!(
            timedatectl_args("Europe/Berlin").unwrap(),
            ["timedatectl", "set-timezone", "Europe/Berlin"]
        );
        assert!(timedatectl_args("Europe/Berlin; rm -rf /").is_none());
        // System write asks first.
        assert!(confirmation_for("time.timezone", Action::Choice(0), &s, &snap).is_some());
        assert!(id_requires_confirmation("time.timezone"));
    }

    #[test]
    fn display_bound_to_monitor_modes() {
        use crate::settings_display::{ConnectorKind, DisplayMode, MonitorId, RefreshRate};
        let mut snap = test_snapshot();
        snap.monitors = vec![MonitorInfo {
            id: MonitorId::new("HDMI-A-1"),
            connector: ConnectorKind::Hdmi,
            connected: true,
            display_name: Some("DELL U2723QE".into()),
            manufacturer: Some("DEL".into()),
            modes: vec![
                DisplayMode {
                    resolution: Resolution::new(3840, 2160),
                    refresh: RefreshRate::from_hz(60),
                    preferred: true,
                    interlaced: false,
                },
                DisplayMode::new(Resolution::new(1920, 1080), RefreshRate::from_hz(60)),
                DisplayMode::new(Resolution::new(1280, 720), RefreshRate::from_hz(60)),
            ],
            diagonal_inches: None,
        }];
        let mut s = Settings::default();
        s.display_resolution = "1920x1080".into();
        let rws = rows(Category::Display, &s, &snap);
        assert!((4..=8).contains(&rws.len()), "{} rows", rws.len());
        let res = rws.iter().find(|r| r.id == "display.resolution").unwrap();
        assert!(
            matches!(&res.kind, RowKind::Choice { options, selected: 1 }
                if options == &vec!["3840x2160".to_string(), "1920x1080".into(), "1280x720".into()]),
            "{:?}",
            res.kind
        );
        let monitor = rws.iter().find(|r| r.id == "display.monitor").unwrap();
        assert!(matches!(&monitor.kind, RowKind::Info(v) if v.contains("DELL")));
        // Unsupported stored resolution: preferred mode shown, note named.
        s.display_resolution = "800x600".into();
        let rws = rows(Category::Display, &s, &snap);
        let res = rws.iter().find(|r| r.id == "display.resolution").unwrap();
        assert!(res.desc.contains("800x600"), "{}", res.desc);
        // Apply + validation + xrandr argv.
        apply_choice_value(&mut s, "display.resolution", "1280x720");
        assert_eq!(s.display_resolution, "1280x720");
        apply_choice_value(&mut s, "display.resolution", "12x9");
        assert_eq!(s.display_resolution, "1280x720");
        let (fx, _) = apply(&mut s, "display.orientation", Action::Choice(1));
        assert_eq!(fx, Effect::DisplayMode);
        assert_eq!(s.display_orientation, "portrait");
        assert_eq!(
            xrandr_args("HDMI-A-1", "1920x1080", "portrait").unwrap(),
            [
                "xrandr",
                "--output",
                "HDMI-A-1",
                "--mode",
                "1920x1080",
                "--rotate",
                "left"
            ]
        );
        assert!(xrandr_args("HDMI-A-1;evil", "1920x1080", "landscape").is_none());
        // Advertised-mode gate: listed modes pass, unlisted or
        // unparseable stored values never reach xrandr.
        let monitor = &snap.monitors[0];
        assert!(display_mode_advertised(monitor, "1920x1080"));
        assert!(display_mode_advertised(monitor, "3840x2160"));
        assert!(!display_mode_advertised(monitor, "800x600"));
        assert!(!display_mode_advertised(monitor, "huge"));
        // Unknown mode list (probe learned nothing): validated
        // resolutions still attempt, invalid ones do not.
        let mut unknown = monitor.clone();
        unknown.modes.clear();
        assert!(display_mode_advertised(&unknown, "800x600"));
        assert!(!display_mode_advertised(&unknown, "12x9"));
        // apply_display_mode refuses an unadvertised stored
        // resolution without invoking xrandr.
        let mut unadvertised = Settings::default();
        unadvertised.display_resolution = "800x600".into();
        assert!(!apply_display_mode(&snap, &unadvertised));
        assert!(confirmation_for("display.resolution", Action::Choice(0), &s, &snap).is_some());
        // Round-trip + corrupt fallback.
        let back = Settings::from_config(&Config::parse(&s.to_config().serialize()).unwrap());
        assert_eq!(back.display_resolution, "1280x720");
        assert_eq!(back.display_orientation, "portrait");
        let bad = Config::parse(
            "[display]\nresolution = \"huge\"\norientation = \"sideways\"\nscale_pct = 175\n",
        )
        .unwrap();
        let s = Settings::from_config(&bad);
        assert_eq!(s.display_resolution, "");
        assert_eq!(s.display_orientation, "landscape");
        assert_eq!(s.display_scale_pct, 175, "expanded scale steps persist");
    }

    #[test]
    fn default_apps_multi_mime_and_id_validation() {
        assert_eq!(
            default_app_mimes("browser"),
            [
                "x-scheme-handler/http",
                "x-scheme-handler/https",
                "text/html"
            ]
        );
        // One write covers every role key; reset removes every key.
        let text = "[Default Applications]\nx-scheme-handler/http=old.desktop;\n";
        let mut out = text.to_string();
        for mime in default_app_mimes("browser") {
            out = mimeapps_set(&out, mime, Some("crabby-browser"));
        }
        let parsed = parse_mimeapps(&out);
        assert_eq!(parsed.len(), 3);
        assert!(parsed.iter().all(|(_, id)| id == "crabby-browser"));
        // Path-shaped ids never store.
        let mut s = Settings::default();
        apply_choice_value(&mut s, "default_apps.browser", "../evil");
        assert_eq!(s.default_browser, "");
        apply_choice_value(&mut s, "default_apps.browser", "org.example.Browser");
        assert_eq!(s.default_browser, "org.example.Browser");
        assert!(valid_desktop_id("crabby-browser"));
        assert!(!valid_desktop_id("a/b"));
        assert!(!valid_desktop_id("a b"));
        assert!(!valid_desktop_id(""));
        let bad = Config::parse("[default_apps]\nbrowser = \"a/b\"\n").unwrap();
        assert_eq!(Settings::from_config(&bad).default_browser, "");
    }

    #[test]
    fn leap2_validation_bounds_and_reset_coverage() {
        // slider_clamp is total: zero step / inverted bounds.
        assert_eq!(slider_clamp(50, 0, 100, 0), 50);
        assert_eq!(slider_clamp(50, 100, 0, 5), 50);
        assert_eq!(slider_clamp(i64::MIN, 75, 200, 5), 75);
        assert_eq!(slider_clamp(i64::MAX, 75, 200, 5), 200);
        // pick_int must not wrap a huge hostile value into range:
        // 65546 as u16 == 10, a valid screen-off choice.
        let cfg = Config::parse("[power]\nscreen_off_min = 65546\n").unwrap();
        assert_eq!(
            Settings::from_config(&cfg).screen_off_min,
            Settings::default().screen_off_min
        );
        // Option/hidden-shaped desktop ids never store.
        assert!(!valid_desktop_id("-rf"));
        assert!(!valid_desktop_id(".hidden"));
        assert!(valid_desktop_id("org.example.App"));
        // Bidi override in a stored printer name is stripped, so
        // the rendered name is the name acted on.
        let cfg = Config::parse("[printers]\ndefault = \"hp\u{202e}evil\"\n").unwrap();
        assert_eq!(Settings::from_config(&cfg).default_printer, "hpevil");
        // DND is a stored preference: per-setting and category
        // reset must reach it (it was missing from both).
        let mut s = Settings::default();
        s.do_not_disturb = true;
        assert!(reset_setting(&mut s, "notifications.dnd"));
        assert!(!s.do_not_disturb);
        s.do_not_disturb = true;
        assert!(category_setting_ids(Category::Sound).contains(&"notifications.dnd"));
        reset_category(&mut s, Category::Sound);
        assert!(!s.do_not_disturb);
        // Every category id resets, and ids are unique across
        // categories (no preference owned by two categories).
        let mut seen = std::collections::BTreeSet::new();
        for cat in Category::ALL {
            for id in category_setting_ids(cat) {
                assert!(seen.insert(*id), "duplicate reset id {id}");
                let mut s = Settings::default();
                assert!(reset_setting(&mut s, id), "{id} not resettable");
            }
        }
        // Sensitive/secret classification covers agent access and
        // passphrase-shaped ids; boolean policy rows stay visible.
        assert!(is_sensitive("privacy.agent_access"));
        assert!(is_sensitive("privacy.nearby_discoverable"));
        assert!(is_secret_id("wifi.passphrase"));
        assert!(is_secret_id("ext.vpn.psk"));
        assert!(!is_secret_id("accounts.require_password_on_wake"));
    }

    #[test]
    fn host_surface_core_rows_apply_and_confirm() {
        let mut s = Settings::default();
        let snap = Snapshot::default();
        for id in [
            "privacy.microphone",
            "privacy.camera",
            "privacy.activity_history",
            "storage.sense",
            "accessibility.high_contrast",
        ] {
            assert!(is_host_surface_id(id), "{id}");
            assert!(id_requires_confirmation(id), "{id}");
            assert!(
                confirmation_for(id, Action::Toggle, &s, &snap).is_some(),
                "{id} must ask first"
            );
            let (fx, status) = apply(&mut s, id, Action::Toggle);
            assert_eq!(fx, Effect::HostSurface, "{id}");
            assert!(!status.contains("(stored)"), "{id}: {status}");
        }
        for (id, action) in [
            ("storage.cleanup_schedule", Action::Choice(1)),
            ("time.time_format", Action::Choice(1)),
            ("time.date_format", Action::Choice(1)),
            ("time.first_day", Action::Choice(1)),
        ] {
            assert!(is_host_surface_id(id), "{id}");
            assert!(
                confirmation_for(id, action, &s, &snap).is_some(),
                "{id} must ask first"
            );
            let (fx, status) = apply(&mut s, id, action);
            assert_eq!(fx, Effect::HostSurface, "{id}");
            assert!(!status.contains("(stored)"), "{id}: {status}");
        }
        assert_eq!(
            host_surface_module("privacy.camera"),
            Some("privacy_security")
        );
        assert_eq!(host_surface_module("display.scale"), None);
        assert_eq!(core_host_suffix(&s, "display.scale"), "");
    }

    fn temp_settings_path(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "crabby-settings-gates-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("settings.toml")
    }

    #[test]
    fn merge_save_refuses_corrupt_and_oversized_preserving_original() {
        // Corrupt: merge-save must refuse and leave the
        // recoverable original byte-for-byte intact, not
        // overwrite it with owned keys over an empty fallback.
        let path = temp_settings_path("corrupt");
        std::fs::write(&path, "[personalization\ntheme = ").unwrap();
        let mut owned = Config::new();
        owned.set("personalization.theme", ConfigValue::String("dark".into()));
        let err = write_config_merged_at(&path, &owned).unwrap_err();
        assert!(err.to_string().contains("corrupt"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "[personalization\ntheme = "
        );
        assert!(load_config_file_at(&path).flatten().is_empty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        // Oversized: plain loader is bounded (empty fallback,
        // no whole-file read) and merge-save refuses, original
        // preserved.
        let path = temp_settings_path("oversized");
        let big = format!("# {}\n", "x".repeat(MAX_SETTINGS_BYTES as usize));
        std::fs::write(&path, &big).unwrap();
        assert!(load_config_file_at(&path).flatten().is_empty());
        assert!(load_config_file_checked_at(&path).is_err());
        assert!(write_config_merged_at(&path, &owned).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), big);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());

        // Valid: merge preserves other writers' keys.
        let path = temp_settings_path("valid");
        std::fs::write(
            &path,
            "[ext.gaming.game]\nmode = \"on\"\n[personalization]\ntheme = \"glass\"\n",
        )
        .unwrap();
        write_config_merged_at(&path, &owned).unwrap();
        let back = load_config_file_checked_at(&path).unwrap();
        assert_eq!(back.get_string("ext.gaming.game.mode"), Some("on"));
        assert_eq!(back.get_string("personalization.theme"), Some("dark"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn secret_id_segments_pin_auth_key_masked() {
        for id in [
            "accounts.signin.pin",
            "ext.accounts.auth.code",
            "wifi.key",
            "signing.key",
            "account.user_pin",
            "remote.auth",
            "wifi.password",
        ] {
            assert!(is_secret_id(id), "{id}");
        }
        for id in [
            "time.keyboard_layout",
            "accounts.require_password_on_wake",
            "personalization.theme",
            "ext.input.keyboard.repeat_rate",
        ] {
            assert!(!is_secret_id(id), "{id}");
        }
    }

    #[test]
    fn agent_write_gate_policy_disabled_overrides_agent_access() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "crabby-settings-policy-{}-{nanos}",
            std::process::id()
        ));
        let roots = crate::settings_applet_backends::BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        };
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        let mut policy = crate::settings_policy::PolicySettings::default();
        policy
            .set
            .set(
                crate::settings_policy::PolicyScope::Computer,
                "agent.access",
                crate::settings_policy::PolicyState::Disabled,
            )
            .unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&roots, "policy"),
            policy.to_text(),
        )
        .unwrap();
        let mut api = AgentApi::new(
            Settings::default(),
            test_snapshot(),
            AgentPermissions {
                can_read: true,
                can_write: true,
                require_confirmation: true,
            },
        );
        api.apply_system_writes = false;
        api.settings.agent_access = true;
        api.policy_roots = Some(roots);
        let err = api.set("personalization.theme", "dark", true).unwrap_err();
        assert!(err.contains("disabled by policy"), "{err}");
        assert_eq!(api.settings.theme, "glass");
        // Import gate shares the same check.
        assert!(api
            .check_agent_write(true)
            .unwrap_err()
            .contains("disabled by policy"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ext_backend_rows_refuse_without_system_writes() {
        // Classification mirrors the registry apply_write
        // branches; stored-only rows stay allowed to persist.
        // wifi_enabled is a backend write (dispatched to the
        // core network row or via the network backend), never
        // stored-only.
        assert!(matches!(
            ext_backend_write_reason("ext.network.network.wifi_enabled"),
            Some("dispatched" | "backend-write")
        ));
        assert!(matches!(
            ext_backend_write_reason("ext.devices.bluetooth.discoverable"),
            Some("dispatched" | "backend-write")
        ));
        // Sound/gaming are host-executor pages now: every row
        // on them is a host-surface write, backend-write rows
        // included.
        assert_eq!(
            ext_backend_write_reason("ext.sound.sound.mono_audio"),
            Some("host-surface")
        );
        assert_eq!(
            ext_backend_write_reason("ext.gaming.gaming.game_mode.enabled"),
            Some("host-surface")
        );
        assert_eq!(
            ext_backend_write_reason("ext.policy.policy.agent_access"),
            Some("applet-backend")
        );
        assert_eq!(
            ext_backend_write_reason("ext.gaming.game.mode"),
            Some("host-surface")
        );
        assert_eq!(ext_backend_write_reason("ext.network.network.mode"), None);

        let mut api = AgentApi::new(
            Settings::default(),
            test_snapshot(),
            AgentPermissions {
                can_read: true,
                can_write: true,
                require_confirmation: true,
            },
        );
        api.apply_system_writes = false;
        api.settings.agent_access = true;
        // Non-persisting: clear-override reset refuses, no
        // settings-file write.
        let err = api
            .reset(Some("ext.gaming.gaming.game_mode.enabled"), true)
            .unwrap_err();
        assert!(err.contains("non-persisting"), "{err}");
        // Persisting but system writes off: backend-write set
        // and reset both refuse.
        api.persist_ext_writes = true;
        let d = api.get("ext.gaming.gaming.game_mode.enabled").unwrap();
        let want = if d.value == "on" { "off" } else { "on" };
        let err = api
            .set("ext.gaming.gaming.game_mode.enabled", want, true)
            .unwrap_err();
        assert!(err.contains("system writes disabled"), "{err}");
        let err = api
            .reset(Some("ext.gaming.gaming.game_mode.enabled"), true)
            .unwrap_err();
        assert!(err.contains("system writes disabled"), "{err}");
    }

    #[test]
    fn stepper_status_reports_landed_quantized_value() {
        let mut api = AgentApi::new(
            Settings::default(),
            test_snapshot(),
            AgentPermissions {
                can_read: true,
                can_write: true,
                require_confirmation: true,
            },
        );
        api.apply_system_writes = false;
        api.settings.agent_access = true;
        // 77% snaps to the 75% grid point; status says 75%.
        let (_, status) = api.set("display.scale", "77%", false).unwrap();
        assert_eq!(api.settings.display_scale_pct, 75);
        assert!(status.contains("75%"), "{status}");
        assert!(!status.contains("77%"), "{status}");
        // Radius moves in 10% steps: 14% lands on 10%.
        let (_, status) = api.set("personalization.radius", "14%", false).unwrap();
        assert_eq!(api.settings.radius_pct, 10);
        assert!(status.contains("10%"), "{status}");
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_parse_groups_empty_user_is_not_admin() {
        // "".split(',') yields [""], which equalled an empty
        // user and reported sudo membership.
        let (groups, admin) = parse_groups("sudo:x:27:\n", "");
        assert!(groups.is_empty() && !admin, "{groups:?} admin={admin}");
        // Duplicate admin group lines unioned members.
        let (_groups, admin) = parse_groups("sudo:x:27:mallory\nsudo:x:27:alice\n", "alice");
        assert!(!admin, "duplicate sudo lines unioned");
    }

    #[test]
    fn proof19_parse_passwd_garbage_gid_is_not_root_group() {
        // Garbage gid defaulted to 0 (root group), extra
        // fields and duplicate names were accepted.
        let text = "eve:x:+1000:garbage:Eve:/home/eve:/bin/bash:extra\n\
                    alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
                    alice:x:1001:1001:Alice2:/home/alice2:/bin/bash\n";
        let accounts = parse_passwd(text);
        assert_eq!(accounts.len(), 1, "{accounts:?}");
        assert_eq!(accounts[0].name, "alice");
        assert_eq!(accounts[0].gid, 1000);
    }

    #[test]
    fn proof19_parse_autostart_hidden_case_and_missing_fields() {
        // Only exact lowercase true/false were recognised:
        // Hidden=TRUE stayed enabled, and entries with no
        // Type/Exec were listed as startable.
        let entry = parse_autostart(
            "[Desktop Entry]\nName=X\nType=Application\nExec=/bin/true\nHidden=TRUE\n",
            "x.desktop",
        );
        assert!(
            entry.map(|e| e.enabled) != Some(true),
            "Hidden=TRUE shown enabled"
        );
        assert!(
            parse_autostart("[Desktop Entry]\nName=X\n", "x.desktop").is_none(),
            "missing Type/Exec accepted"
        );
    }

    #[test]
    fn proof19_parse_resolv_requires_keyword_and_ip() {
        // strip_prefix without a word boundary or IP
        // validation minted DNS servers from junk.
        let servers = parse_resolv(
            "nameserverXYZ\nnameserver 999.1.1.1\nnameserver 1.1.1.1 # evil\n\
             nameserver 1.1.1.1\nnameserver 1.1.1.1\n",
        );
        assert_eq!(servers, vec!["1.1.1.1".to_string()]);
    }

    #[test]
    fn proof19_parse_default_gateway_mask_and_metric() {
        // Mask and metric were ignored: a /32 row and a
        // high-metric first row won over the real default.
        let header = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n";
        let host_route = format!("{header}eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\tFFFFFFFF\n");
        assert_eq!(parse_default_gateway(&host_route), None);
        let two = format!(
            "{header}eth0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n\
             wlan0\t00000000\t0201A8C0\t0003\t0\t0\t0\t00000000\n"
        );
        assert_eq!(
            parse_default_gateway(&two).as_deref(),
            Some("192.168.1.2"),
            "lowest metric must win"
        );
        let short = format!("{header}eth0\t00000000\t1\t0003\t0\t0\t0\t00000000\n");
        assert_eq!(parse_default_gateway(&short), None);
    }

    #[test]
    fn proof19_backlight_over_max_and_uptime_inf_refused() {
        // Forged brightness > max clamped to 100%; an "inf"
        // uptime saturated to u64::MAX seconds.
        assert_eq!(backlight_pct(200, 100), None);
        assert_eq!(parse_uptime("inf 0"), 0);
        assert_eq!(parse_uptime("-5 0"), 0);
    }
}
