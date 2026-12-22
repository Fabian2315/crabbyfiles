//! Settings: persisted preferences, portable mode, and the Settings
//! window (Ctrl+,). Everything is std-only; preferences live in a
//! TOML-subset file parsed by `foundation::Config`, preserving any
//! unknown keys already in the file.
//!
//! Portable mode: `CRABBY_PORTABLE=1` (or `true`/`yes`) in the
//! environment, or a `portable.txt` file beside the executable, puts
//! config + data in `crabbyfiles-data/` beside the executable
//! instead of the per-user config/data directories.

use crate::*;
#[path = "settings_depth.rs"]
pub(crate) mod depth;
use foundation::{Config, ConfigValue};
use std::sync::OnceLock;

// ---- preference enums ----------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ThemePref {
    Light,
    Dark,
    Glass,
    System,
}
impl ThemePref {
    pub(crate) fn id(self) -> &'static str {
        match self {
            ThemePref::Light => "light",
            ThemePref::Dark => "dark",
            ThemePref::Glass => "glass",
            ThemePref::System => "system",
        }
    }
    fn from_id(id: &str) -> Option<Self> {
        match id {
            "light" => Some(ThemePref::Light),
            "dark" => Some(ThemePref::Dark),
            "glass" => Some(ThemePref::Glass),
            "system" => Some(ThemePref::System),
            _ => None,
        }
    }
    pub(crate) fn is_dark(self) -> bool {
        match self {
            ThemePref::Light => false,
            ThemePref::Dark | ThemePref::Glass => true,
            ThemePref::System => system_dark(),
        }
    }
}

/// Density preset: the shared `ui` model (Compact /
/// Comfortable / Spacious), so Explorer, shell, Settings and
/// suite apps agree on padding/row/control geometry.
pub(crate) use ui::Density;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Visibility {
    Everyone,
    Trusted,
    Hidden,
}
impl Visibility {
    pub(crate) fn id(self) -> &'static str {
        match self {
            Visibility::Everyone => "everyone",
            Visibility::Trusted => "trusted",
            Visibility::Hidden => "hidden",
        }
    }
    fn from_id(id: &str) -> Option<Self> {
        match id {
            "everyone" => Some(Visibility::Everyone),
            "trusted" => Some(Visibility::Trusted),
            "hidden" => Some(Visibility::Hidden),
            _ => None,
        }
    }
    /// Only "everyone" announces on the LAN (mDNS cannot announce to
    /// selected devices). Trusted-only and hidden suppress announcements;
    /// trusted devices still auto-accept and anyone can use address + PIN
    /// or the pairing QR.
    pub(crate) fn announces(self) -> bool {
        self == Visibility::Everyone
    }
}

pub(crate) const ACCENTS: &[(&str, &str)] = &[
    ("settings.accent_blue", "#0067C0"),
    ("settings.accent_violet", "#7C3AED"),
    ("settings.accent_teal", "#0F766E"),
    ("settings.accent_green", "#16A34A"),
    ("settings.accent_orange", "#EA580C"),
    ("settings.accent_rose", "#E11D48"),
    ("settings.accent_amber", "#D97706"),
    ("settings.accent_slate", "#475569"),
];

// ---- paths / portable mode ----------------------------------------------

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub(crate) fn portable_mode() -> bool {
    portable_mode_in(std::env::var("CRABBY_PORTABLE").ok().as_deref(), &exe_dir())
}

/// Pure core of portable detection, for tests.
pub(crate) fn portable_mode_in(env_value: Option<&str>, exe_dir: &Path) -> bool {
    if let Some(v) = env_value {
        let v = v.trim().to_ascii_lowercase();
        if matches!(v.as_str(), "1" | "true" | "yes" | "on") {
            return true;
        }
        if matches!(v.as_str(), "0" | "false" | "no" | "off") {
            return false;
        }
    }
    exe_dir.join("portable.txt").is_file()
        // Pre-rename portable installs: a legacy data folder beside
        // the executable still means portable (migrated on first use).
        || exe_dir.join("unify-explorer-data").is_dir()
}

fn home() -> PathBuf {
    crabby_core::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

fn config_dir_new() -> PathBuf {
    if portable_mode() {
        exe_dir().join("crabbyfiles-data")
    } else if cfg!(windows) {
        home().join("AppData/Roaming/CrabbyFiles")
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support/CrabbyFiles")
    } else {
        home().join(".config/crabbyfiles")
    }
}

fn data_dir_new() -> PathBuf {
    if portable_mode() {
        exe_dir().join("crabbyfiles-data")
    } else if cfg!(windows) {
        home().join("AppData/Local/CrabbyFiles")
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support/CrabbyFiles")
    } else {
        home().join(".local/share/crabbyfiles")
    }
}

/// Pre-rename (Unify Explorer) locations, for one-time migration.
fn legacy_config_dir() -> PathBuf {
    if portable_mode() {
        exe_dir().join("unify-explorer-data")
    } else if cfg!(windows) {
        home().join("AppData/Roaming/UnifyExplorer")
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support/UnifyExplorer")
    } else {
        home().join(".config/unify-explorer")
    }
}

fn legacy_data_dir() -> PathBuf {
    if portable_mode() {
        exe_dir().join("unify-explorer-data")
    } else if cfg!(windows) {
        home().join("AppData/Local/UnifyExplorer")
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support/UnifyExplorer")
    } else {
        home().join(".local/share/unify-explorer")
    }
}

/// Move a legacy directory to its CrabbyFiles location, once.
/// Only when the new location does not exist yet; if both exist the
/// new one wins and the legacy folder is left untouched.
fn migrate_legacy_dir(legacy: &Path, new: &Path) {
    if legacy != new && legacy.is_dir() && !new.exists() {
        if let Some(parent) = new.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::rename(legacy, new);
    }
}

fn migrate_legacy_dirs_once() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        migrate_legacy_dir(&legacy_config_dir(), &config_dir_new());
        migrate_legacy_dir(&legacy_data_dir(), &data_dir_new());
    });
}

pub(crate) fn config_dir() -> PathBuf {
    migrate_legacy_dirs_once();
    config_dir_new()
}

pub(crate) fn data_dir() -> PathBuf {
    migrate_legacy_dirs_once();
    data_dir_new()
}

pub(crate) fn settings_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_SETTINGS_FILE") {
        return PathBuf::from(path);
    }
    config_dir().join("settings.toml")
}

pub(crate) fn identity_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_NEARBY_IDENTITY") {
        return PathBuf::from(path);
    }
    config_dir().join("nearby-identity.key")
}

pub(crate) fn trust_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_TRUST_FILE") {
        return PathBuf::from(path);
    }
    config_dir().join("trusted-devices.txt")
}

/// Operation-journal sidecar (core `opjournal` text form):
/// write-ahead record of batch renames plus committed
/// transfer/trash/organize transactions, so undo and crash
/// recovery survive restart. Next to the library/session files.
pub(crate) fn journal_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_JOURNAL_FILE") {
        return PathBuf::from(path);
    }
    data_dir().join("operation-journal.txt")
}

pub(crate) fn library_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_LIBRARY_FILE") {
        return PathBuf::from(path);
    }
    data_dir().join("library.toml")
}

pub(crate) fn update_stage_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_UPDATE_STAGE_DIR") {
        return PathBuf::from(path);
    }
    data_dir().join("updates")
}

pub(crate) fn crash_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_CRASH_DIR") {
        return PathBuf::from(path);
    }
    data_dir().join("crashes")
}

pub(crate) fn session_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_SESSION_FILE") {
        return PathBuf::from(path);
    }
    data_dir().join("session.toml")
}

/// Per-folder view state sidecar (sort spec + group-by + collapsed
/// groups per folder), next to the session file.
/// Address-bar history sidecar (core `AddressHistory` text
/// form), next to the session/folder-views files.
pub(crate) fn address_history_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_ADDRESS_HISTORY_FILE") {
        return PathBuf::from(path);
    }
    data_dir().join("address-history.txt")
}

/// Open-with association store sidecar (core
/// `AssociationStore` text form), next to the session file.
pub(crate) fn associations_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_ASSOCIATIONS_FILE") {
        return PathBuf::from(path);
    }
    data_dir().join("associations.txt")
}

pub(crate) fn folder_views_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_FOLDER_VIEWS_FILE") {
        return PathBuf::from(path);
    }
    data_dir().join("folder-views.toml")
}

/// Local UTC offset in minutes at `now_unix`, for Modified group
/// buckets and structured-filter dates (local day, not UTC day).
/// Unix: `TZ` fixed-offset form first, then `/etc/localtime` TZif
/// (zone names in `TZ` resolve through the zoneinfo file when it
/// exists). Windows: `GetTimeZoneInformation` bias + DST bias.
/// Falls back to 0 (UTC) when no source answers — never guesses.
pub(crate) fn local_utc_offset_minutes(now_unix: i64) -> i32 {
    #[cfg(windows)]
    {
        if let Some(offset) = windows_utc_offset_minutes() {
            return offset;
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(tz) = std::env::var("TZ") {
            if let Some(offset) = crabby_core::posix_tz_utc_offset_minutes(&tz) {
                return offset;
            }
            // Zone name: read its TZif file (reject path escapes).
            let name = tz.trim().trim_start_matches(':');
            if !name.is_empty()
                && !name.contains("..")
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+' | '.'))
            {
                for base in ["/usr/share/zoneinfo", "/usr/share/lib/zoneinfo"] {
                    if let Ok(bytes) = std::fs::read(format!("{base}/{name}")) {
                        if let Some(offset) = crabby_core::tzif_utc_offset_minutes(&bytes, now_unix)
                        {
                            return offset;
                        }
                    }
                }
            }
        }
        if let Ok(bytes) = std::fs::read("/etc/localtime") {
            if let Some(offset) = crabby_core::tzif_utc_offset_minutes(&bytes, now_unix) {
                return offset;
            }
        }
    }
    let _ = now_unix;
    0
}

#[cfg(windows)]
fn windows_utc_offset_minutes() -> Option<i32> {
    // TIME_ZONE_INFORMATION: LONG bias, WCHAR[32] standard name,
    // SYSTEMTIME (8 x WORD) standard date, LONG standard bias,
    // WCHAR[32] daylight name, SYSTEMTIME daylight date, LONG
    // daylight bias = 172 bytes. Returns 1 = standard, 2 =
    // daylight, 0xFFFF_FFFF = failure. UTC = local + bias, so the
    // UTC offset is the negated effective bias.
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTimeZoneInformation(info: *mut u8) -> u32;
    }
    let mut info = [0u8; 172];
    let rc = unsafe { GetTimeZoneInformation(info.as_mut_ptr()) };
    if rc == 0xFFFF_FFFF {
        return None;
    }
    let long_at = |at: usize| i32::from_ne_bytes(info[at..at + 4].try_into().unwrap());
    let bias = long_at(0);
    let extra = if rc == 2 { long_at(168) } else { long_at(84) };
    Some(-(bias + extra))
}

pub(crate) fn plugins_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_PLUGINS_DIR") {
        return PathBuf::from(path);
    }
    config_dir().join("plugins")
}

pub(crate) fn index_path() -> PathBuf {
    if let Some(path) = std::env::var_os("CRABBY_INDEX_FILE") {
        return PathBuf::from(path);
    }
    data_dir().join("search-index.bin")
}

// ---- system theme --------------------------------------------------------

pub(crate) fn system_dark() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(detect_system_dark)
}

fn detect_system_dark() -> bool {
    if let Ok(v) = std::env::var("CRABBY_SYSTEM_THEME") {
        return v.trim().eq_ignore_ascii_case("dark");
    }
    #[cfg(windows)]
    {
        if let Some(dark) = windows_apps_dark() {
            return dark;
        }
    }
    #[cfg(not(windows))]
    {
        // GNOME color-scheme, then GTK theme name as a fallback.
        for args in [
            ["get", "org.gnome.desktop.interface", "color-scheme"],
            ["get", "org.gnome.desktop.interface", "gtk-theme"],
        ] {
            if let Ok(out) = std::process::Command::new("gsettings").args(args).output() {
                let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
                if text.contains("prefer-dark") || text.contains("-dark") {
                    return true;
                }
                if text.contains("prefer-light") || text.contains("default") {
                    return false;
                }
            }
        }
        if let Ok(v) = std::env::var("GTK_THEME") {
            return v.to_ascii_lowercase().contains("dark");
        }
    }
    false
}

/// Whether the OS asks for reduced motion: `CRABBY_REDUCE_MOTION`
/// wins, then GNOME's `enable-animations` (off = reduced). The
/// user's own Settings toggle overrides this either way once set.
pub(crate) fn system_reduce_motion() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(detect_reduce_motion)
}

fn detect_reduce_motion() -> bool {
    if let Ok(v) = std::env::var("CRABBY_REDUCE_MOTION") {
        return matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        );
    }
    #[cfg(not(windows))]
    {
        if let Ok(out) = std::process::Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "enable-animations"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.trim() == "false" {
                return true;
            }
        }
    }
    false
}

#[cfg(windows)]
fn windows_apps_dark() -> Option<bool> {
    // HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize
    // AppsUseLightTheme: 0 = dark, 1 = light. Direct advapi32 FFI.
    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            hkey: isize,
            sub_key: *const u16,
            value: *const u16,
            flags: u32,
            ty: *mut u32,
            data: *mut u8,
            size: *mut u32,
        ) -> i32;
    }
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain([0]).collect() };
    let sub = wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
    let name = wide("AppsUseLightTheme");
    let mut data: u32 = 0;
    let mut size: u32 = 4;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut data as *mut u32 as *mut u8,
            &mut size,
        )
    };
    (rc == 0).then_some(data == 0)
}

// ---- the settings record -------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) struct AppSettings {
    pub theme_pref: ThemePref,
    pub accent_hex: String,
    pub density: Density,
    pub font_size: i64,
    /// UI scale slider, 75-200% step 5 (everything scales).
    pub ui_scale_pct: i64,
    /// Text size slider, 80-225% step 5 (text only).
    pub text_scale_pct: i64,
    pub preview: bool,
    pub dual: bool,
    pub view: ViewMode,
    pub show_hidden: bool,
    pub confirm_delete: bool,
    pub verify_copies: bool,
    pub single_click: bool,
    /// Instant hover/highlight states instead of fades
    /// (Settings → Behavior). Defaults from the OS preference.
    pub reduce_motion: bool,
    pub device_name: String,
    pub visibility: Visibility,
    pub receive_folder: String,
    pub index_roots: Vec<String>,
    pub index_exclusions: Vec<String>,
    /// Decoded-thumbnail cache budget in MiB (index/cache
    /// dialog cycles 4/8/16/32; clamped on load).
    pub thumb_budget_mb: i64,
    /// Interface language: "system" or a locale tag ("es", "ar", ...).
    pub language: String,
    pub update_check_on_startup: bool,
    pub update_manifest_url: String,
    /// Shell integration (Settings → System). All off by default:
    /// registration only happens when the user turns it on.
    pub shell_default: bool,
    pub shell_context_menus: bool,
    pub shell_handlers: bool,
    /// GPU presentation (Settings → System): auto/on/off.
    pub gpu_mode: crate::gpu_present::GpuMode,
    /// SMB security policy (Settings → System). Signing/encryption
    /// are always used when the server enables/requires them; these
    /// additionally refuse connections that cannot do them.
    pub smb_require_signing: bool,
    pub smb_require_encryption: bool,
    /// Migration wizard has been completed or skipped.
    pub wizard_done: bool,
    // Depth pages (Display/Power/Privacy/Accessibility/Recovery).
    // Crabby preferences; OS backends are read-only probes except a
    // user-writable backlight node (see settings_depth).
    pub brightness_pct: i64,
    pub night_light: bool,
    pub hdr_pref: bool,
    pub adaptive_brightness: bool,
    pub power_mode: String,
    pub battery_saver_pct: i64,
    pub battery_saver_on: bool,
    pub screen_off_min: i64,
    pub sleep_min: i64,
    pub diagnostics: bool,
    pub activity_history: bool,
    pub perm_camera: String,
    pub perm_microphone: String,
    pub perm_location: String,
    pub high_contrast: bool,
    pub focus_highlight: bool,
    pub captions: bool,
    pub large_pointer: bool,
    /// Keyboard input aids, wired into the real input path
    /// (see `ui::input_aids`): sticky keys latch/lock modifiers,
    /// slow keys require a hold, bounce keys ignore fast repeats.
    pub sticky_keys: bool,
    pub slow_keys: bool,
    pub slow_keys_delay_ms: i64,
    pub bounce_keys: bool,
    pub bounce_keys_window_ms: i64,
    pub auto_backup: bool,
    /// No settings file existed at load (true first run). Not persisted.
    pub first_run: bool,
    /// The settings file could not be safely interpreted (corrupt,
    /// unreadable, or a future/invalid `meta.schema_version`):
    /// defaults are in use and `save` refuses to overwrite the
    /// original. Not persisted.
    pub schema_blocked: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme_pref: ThemePref::System,
            // Crab orange by default (the suite identity accent);
            // a saved accent choice always wins over this default.
            accent_hex: "#EA580C".to_string(),
            density: Density::Comfortable,
            font_size: 14,
            ui_scale_pct: 100,
            text_scale_pct: 100,
            preview: true,
            dual: false,
            view: ViewMode::List,
            show_hidden: false,
            confirm_delete: false,
            verify_copies: false,
            single_click: false,
            reduce_motion: system_reduce_motion(),
            device_name: String::new(),
            visibility: Visibility::Everyone,
            receive_folder: String::new(),
            index_roots: Vec::new(),
            index_exclusions: Vec::new(),
            thumb_budget_mb: 16,
            language: "system".to_string(),
            // Off by default: no update server exists yet, and the
            // app must never phone home unasked (docs/PRIVACY.md).
            update_check_on_startup: false,
            update_manifest_url: String::new(),
            shell_default: false,
            shell_context_menus: false,
            shell_handlers: false,
            gpu_mode: crate::gpu_present::GpuMode::Auto,
            smb_require_signing: false,
            smb_require_encryption: false,
            wizard_done: false,
            brightness_pct: 80,
            night_light: false,
            hdr_pref: false,
            adaptive_brightness: false,
            power_mode: "balanced".into(),
            battery_saver_pct: 20,
            battery_saver_on: true,
            screen_off_min: 15,
            sleep_min: 30,
            diagnostics: false,
            activity_history: true,
            perm_camera: "ask".into(),
            perm_microphone: "ask".into(),
            perm_location: "ask".into(),
            high_contrast: false,
            focus_highlight: true,
            captions: false,
            large_pointer: false,
            sticky_keys: false,
            slow_keys: false,
            slow_keys_delay_ms: 500,
            bounce_keys: false,
            bounce_keys_window_ms: 500,
            auto_backup: true,
            first_run: false,
            schema_blocked: false,
        }
    }
}

/// Bidi/format controls that make a displayed name or path read
/// differently from the bytes that will be used (spoofing), plus
/// C0/C1 controls. Such a value is refused whole, never repaired
/// by stripping characters out of the middle of it.
fn has_hostile_format(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00ad}'
                    | '\u{061c}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{feff}'
            )
    })
}

/// Trim a free-text setting; refuse (empty) when it carries
/// hostile format characters or exceeds `max_chars` — an
/// overlong value is not silently truncated into a different
/// name/path than the one that was written.
fn clean_text(value: &str, max_chars: usize) -> String {
    let trimmed = value.trim();
    if trimmed.chars().count() > max_chars || has_hostile_format(trimmed) {
        String::new()
    } else {
        trimmed.to_string()
    }
}

/// Canonical accent: `#RRGGBB` uppercase. Short/lowercase forms
/// canonicalize (` #e11 ` -> `#EE1111`); a translucent accent
/// (alpha other than opaque) is refused, not made opaque.
fn canonical_accent(value: &str) -> Option<String> {
    let color = Color::from_hex(value)?;
    (color.a == 255).then(|| color.to_hex())
}

/// Canonical language tag: `system`, or BCP-47-shaped
/// `primary[-subtag...]` with a 2-3 letter primary subtag and
/// 2-8 character alphanumeric subtags, case-canonicalized
/// (`pt-br` -> `pt-BR`, `zh-hans` -> `zh-Hans`). Anything else
/// (underscores, spaces, empty subtags, a bare letter, a full
/// language name) is refused so the caller falls back to
/// `system` rather than guessing.
fn canonical_language(value: &str) -> Option<String> {
    let value = value.trim_matches(|c: char| c.is_ascii_whitespace());
    if value == "system" {
        return Some(value.to_string());
    }
    let mut subtags = value.split('-');
    let primary = subtags.next()?;
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let mut out = primary.to_ascii_lowercase();
    for subtag in subtags {
        if !(2..=8).contains(&subtag.len()) || !subtag.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        out.push('-');
        if subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            out.push_str(&subtag.to_ascii_uppercase());
        } else if subtag.len() == 4 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            let lower = subtag.to_ascii_lowercase();
            out.push((lower.as_bytes()[0] as char).to_ascii_uppercase());
            out.push_str(&lower[1..]);
        } else {
            out.push_str(&subtag.to_ascii_lowercase());
        }
    }
    Some(out)
}

/// Exact update-manifest URL grammar. HTTPS anywhere; plain
/// HTTP only to a loopback host (local test manifests). No
/// userinfo, fragment, backslash, whitespace/control/format
/// characters, non-canonical port (leading zero, 0, >65535),
/// uppercase/trailing-dot/underscore host, or malformed
/// percent-encoding. Returns the URL unchanged when valid —
/// a near-miss is refused, never repaired into a different
/// endpoint than the one written.
fn valid_update_url(value: &str) -> Option<String> {
    let url = value.trim_matches(|c: char| c.is_ascii_whitespace());
    if url.is_empty()
        || url.len() > 2048
        || has_hostile_format(url)
        || url
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b == b'\\' || b == b'#')
    {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') || !path.starts_with('/') {
        return None;
    }
    // Path/query: printable ASCII minus the characters that are
    // never valid unencoded, with well-formed %HH escapes.
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len()
                    || !bytes[i + 1].is_ascii_hexdigit()
                    || !bytes[i + 2].is_ascii_hexdigit()
                {
                    return None;
                }
                i += 3;
            }
            b'"' | b'<' | b'>' | b'^' | b'`' | b'{' | b'|' | b'}' => return None,
            0x21..=0x7e => i += 1,
            _ => return None,
        }
    }
    // Authority: host[:port], host bracketed IPv6 or reg-name/IPv4.
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail {
            "" => None,
            _ => Some(tail.strip_prefix(':')?),
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if let Some(port) = port {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || (port.len() > 1 && port.starts_with('0'))
        {
            return None;
        }
        match port.parse::<u32>() {
            Ok(1..=65535) => {}
            _ => return None,
        }
    }
    let loopback = if authority.starts_with('[') {
        let addr: std::net::Ipv6Addr = host.parse().ok()?;
        addr.is_loopback()
    } else if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        // Dotted-decimal shape must be a canonical IPv4 address,
        // not a reg-name that other parsers read as an address.
        let octets: Vec<&str> = host.split('.').collect();
        if octets.len() != 4
            || octets.iter().any(|o| {
                o.is_empty()
                    || (o.len() > 1 && o.starts_with('0'))
                    || o.parse::<u32>().map_or(true, |v| v > 255)
            })
        {
            return None;
        }
        octets[0] == "127"
    } else {
        if host.len() > 253 || host.ends_with('.') {
            return None;
        }
        for label in host.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return None;
            }
        }
        host == "localhost"
    };
    if scheme == "http" && !loopback {
        return None;
    }
    Some(url.to_string())
}

fn string_array(cfg: &Config, path: &str) -> Vec<String> {
    // A non-string item poisons the whole list: silently
    // dropping it would index a different set of roots than
    // the file describes. Absent key is simply empty.
    match cfg.get_array(path) {
        Some(items) if items.iter().all(|v| v.as_str().is_some()) => items
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}

/// Read the settings file, preserving a corrupt/unreadable/
/// oversized original as `<name>.corrupt-backup` before defaults
/// are used and a later save overwrites it. A missing file is a
/// first run, not corruption. Returns the parsed config (empty
/// on any failure, so startup never bricks on settings).
#[cfg(test)]
fn read_settings_config(path: &Path) -> Config {
    read_settings_config_state(path).0
}

/// As [`read_settings_config`], plus whether an existing file was
/// unreadable/corrupt/oversized/non-regular. A blocked file is
/// preserved (`.corrupt-backup` where copying is safe) and a later
/// save must refuse to overwrite it: defaults in memory must never
/// destroy the only copy of settings this build cannot interpret.
/// A missing file is a first run, not blocked.
fn read_settings_config_state(path: &Path) -> (Config, bool) {
    let text = match std::fs::metadata(path) {
        // A directory/FIFO/device at the settings path is not a
        // corrupt settings file: never read it (a FIFO read
        // would block startup) and never preserve it as a
        // `.corrupt-backup` copy. It still blocks saving: a
        // rename over it would destroy whatever it is.
        Ok(meta) if !meta.is_file() => return (Config::default(), true),
        Ok(meta) if meta.len() > crabby_core::library::MAX_SIDECAR_BYTES => {
            crabby_core::library::preserve_unreadable(path);
            return (Config::default(), true);
        }
        Ok(_) => match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(_) => {
                crabby_core::library::preserve_unreadable(path);
                return (Config::default(), true);
            }
        },
        Err(_) => return (Config::default(), false),
    };
    match Config::parse(&text) {
        Ok(cfg) => (cfg, false),
        Err(_) => {
            crabby_core::library::preserve_unreadable(path);
            (Config::default(), true)
        }
    }
}

/// Current `meta.schema_version` written to settings.toml.
/// Version 0 is every pre-versioning file (no `meta` table, or an
/// explicit 0): canonical keys plus legacy shell-era aliases
/// (`personalization.*`, `display.scale_pct`, `power.plan`, ...).
/// A file from a newer build (version above this) or with a
/// malformed version value fails closed: defaults in memory, and
/// saving refuses to overwrite it, so a downgrade never silently
/// rewrites settings whose semantics this build does not know.
/// Unknown keys are preserved at every version.
pub(crate) const SETTINGS_SCHEMA_VERSION: i64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SchemaState {
    /// Pre-versioning file; aliases migrate to canonical keys.
    Legacy,
    Current,
    /// Written by a newer build; do not interpret or overwrite.
    Future(i64),
    /// Version present but not a non-negative integer.
    Invalid,
}

fn schema_state(cfg: &Config) -> SchemaState {
    match cfg.get("meta.schema_version") {
        None => SchemaState::Legacy,
        Some(ConfigValue::Integer(0)) => SchemaState::Legacy,
        Some(ConfigValue::Integer(v)) if *v == SETTINGS_SCHEMA_VERSION => SchemaState::Current,
        Some(ConfigValue::Integer(v)) if *v > SETTINGS_SCHEMA_VERSION => SchemaState::Future(*v),
        Some(_) => SchemaState::Invalid,
    }
}

/// Migrate a legacy (v0) config in place to the current schema:
/// fill each canonical key from its legacy alias only when the
/// canonical key is absent and the alias value is exactly valid
/// (canonical always wins; invalid aliases are left untouched,
/// never laundered), keep legacy and unknown keys, then stamp
/// the current version. Current files are untouched; future or
/// invalid files are returned unmutated. Idempotent.
pub(crate) fn migrate_settings_config(cfg: &mut Config) -> SchemaState {
    let state = schema_state(cfg);
    if state != SchemaState::Legacy {
        return state;
    }
    let s = |v: &str| ConfigValue::String(v.to_string());
    // String aliases with an exact valid-id set, optionally mapped.
    let fill_str = |cfg: &mut Config, canonical: &str, legacy: &str, map: &[(&str, &str)]| {
        if cfg.get(canonical).is_none() {
            if let Some(v) = cfg.get_string(legacy) {
                if let Some((_, mapped)) = map.iter().find(|(from, _)| *from == v) {
                    let mapped = mapped.to_string();
                    cfg.set(canonical, s(&mapped));
                }
            }
        }
    };
    fill_str(
        cfg,
        "appearance.theme",
        "personalization.theme",
        &[("light", "light"), ("dark", "dark"), ("glass", "glass")],
    );
    fill_str(
        cfg,
        "appearance.accent",
        "personalization.accent",
        &[
            ("orange", "#EA580C"),
            ("blue", "#0067C0"),
            ("green", "#16A34A"),
            ("purple", "#7C3AED"),
        ],
    );
    // Density: shell preset ids first, then the mirrored
    // personalization key (canonical density ids).
    fill_str(
        cfg,
        "appearance.density",
        "appearance.density_preset",
        &[
            ("compact", "compact"),
            ("default", "comfortable"),
            ("spacious", "spacious"),
            ("large", "spacious"),
        ],
    );
    fill_str(
        cfg,
        "appearance.density",
        "personalization.density",
        &[
            ("compact", "compact"),
            ("comfortable", "comfortable"),
            ("spacious", "spacious"),
        ],
    );
    fill_str(
        cfg,
        "power.mode",
        "power.plan",
        &[
            ("saver", "saver"),
            ("balanced", "balanced"),
            ("performance", "performance"),
        ],
    );
    // Integer / bool aliases, same type on both sides. Range
    // clamping stays with the loader, exactly as for canonical
    // values, so migration cannot change a value's meaning.
    for (canonical, legacy) in [
        ("appearance.ui_scale_pct", "display.scale_pct"),
        ("appearance.text_scale_pct", "accessibility.text_scale_pct"),
    ] {
        if cfg.get(canonical).is_none() {
            if let Some(v) = cfg.get_int(legacy) {
                cfg.set(canonical, ConfigValue::Integer(v));
            }
        }
    }
    for (canonical, legacy) in [
        ("behavior.reduce_motion", "accessibility.reduce_motion"),
        ("accessibility.large_pointer", "accessibility.large_cursor"),
        ("updates.check_on_startup", "update.auto"),
    ] {
        if cfg.get(canonical).is_none() {
            if let Some(v) = cfg.get_bool(legacy) {
                cfg.set(canonical, ConfigValue::Bool(v));
            }
        }
    }
    // Language: shell `time.language` tags canonicalize through
    // the same grammar the loader applies to the canonical key.
    if cfg.get("appearance.language").is_none() {
        if let Some(v) = cfg.get_string("time.language").and_then(canonical_language) {
            cfg.set("appearance.language", s(&v));
        }
    }
    cfg.set(
        "meta.schema_version",
        ConfigValue::Integer(SETTINGS_SCHEMA_VERSION),
    );
    state
}

/// Trim, drop empties/duplicates/hostile-or-overlong items,
/// and cap a persisted string list (index roots/exclusions
/// from a hand-edited file). Individual bad items drop; a
/// non-string item poisons the list earlier, in
/// `string_array`.
fn clean_string_list(items: Vec<String>, cap: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let item = clean_text(&item, 4096);
        if item.is_empty() || out.contains(&item) {
            continue;
        }
        out.push(item);
        if out.len() >= cap {
            break;
        }
    }
    out
}

impl AppSettings {
    pub(crate) fn load() -> Self {
        Self::load_from(&settings_path())
    }

    pub(crate) fn load_from(path: &Path) -> Self {
        let first_run = !path.exists();
        let (cfg, blocked_file) = read_settings_config_state(path);
        let mut settings = Self::from_config(&cfg);
        settings.first_run = first_run;
        settings.schema_blocked |= blocked_file;
        settings
    }

    pub(crate) fn from_config(cfg: &Config) -> Self {
        // Interpret through the schema gate: legacy files read
        // with their aliases migrated; future/invalid files fail
        // closed to defaults (their key semantics are not this
        // build's to guess) and block saving over them.
        let mut migrated = cfg.clone();
        match migrate_settings_config(&mut migrated) {
            SchemaState::Legacy | SchemaState::Current => {}
            SchemaState::Future(_) | SchemaState::Invalid => {
                return AppSettings {
                    schema_blocked: true,
                    ..AppSettings::default()
                };
            }
        }
        let cfg = &migrated;
        let d = AppSettings::default();
        Self {
            theme_pref: cfg
                .get_string("appearance.theme")
                .and_then(ThemePref::from_id)
                .unwrap_or(d.theme_pref),
            accent_hex: cfg
                .get_string("appearance.accent")
                .and_then(canonical_accent)
                .unwrap_or(d.accent_hex),
            density: cfg
                .get_string("appearance.density")
                .and_then(Density::from_id)
                .unwrap_or(d.density),
            font_size: cfg
                .get_int("appearance.font_size")
                .unwrap_or(d.font_size)
                .clamp(11, 20),
            ui_scale_pct: ui::UiScaleSettings::new(
                Density::Comfortable,
                cfg.get_int("appearance.ui_scale_pct")
                    .or_else(|| cfg.get_int("display.scale_pct"))
                    .unwrap_or(d.ui_scale_pct),
                100,
            )
            .ui_scale_pct as i64,
            text_scale_pct: ui::UiScaleSettings::new(
                Density::Comfortable,
                100,
                cfg.get_int("appearance.text_scale_pct")
                    .or_else(|| cfg.get_int("accessibility.text_scale_pct"))
                    .unwrap_or(d.text_scale_pct),
            )
            .text_scale_pct as i64,
            preview: cfg.get_bool("appearance.preview_pane").unwrap_or(d.preview),
            dual: cfg.get_bool("appearance.dual_pane").unwrap_or(d.dual),
            view: cfg
                .get_string("appearance.view")
                .and_then(ViewMode::from_id)
                .unwrap_or(d.view),
            show_hidden: cfg
                .get_bool("behavior.show_hidden")
                .unwrap_or(d.show_hidden),
            confirm_delete: cfg
                .get_bool("behavior.confirm_delete")
                .unwrap_or(d.confirm_delete),
            verify_copies: cfg
                .get_bool("behavior.verify_copies")
                .unwrap_or(d.verify_copies),
            single_click: cfg
                .get_string("behavior.open_click")
                .map(|s| s == "single")
                .unwrap_or(d.single_click),
            reduce_motion: cfg
                .get_bool("behavior.reduce_motion")
                .unwrap_or(d.reduce_motion),
            device_name: clean_text(cfg.get_string("nearby.device_name").unwrap_or_default(), 64),
            visibility: cfg
                .get_string("nearby.visibility")
                .and_then(Visibility::from_id)
                .unwrap_or(d.visibility),
            receive_folder: clean_text(
                cfg.get_string("nearby.receive_folder").unwrap_or_default(),
                4096,
            ),
            index_roots: clean_string_list(string_array(cfg, "index.roots"), 64),
            index_exclusions: clean_string_list(string_array(cfg, "index.exclusions"), 256),
            thumb_budget_mb: cfg
                .get_int("cache.thumb_budget_mb")
                .unwrap_or(d.thumb_budget_mb)
                .clamp(1, 256),
            language: cfg
                .get_string("appearance.language")
                .and_then(canonical_language)
                .unwrap_or_else(|| "system".to_string()),
            update_check_on_startup: cfg
                .get_bool("updates.check_on_startup")
                .unwrap_or(d.update_check_on_startup),
            update_manifest_url: cfg
                .get_string("updates.manifest_url")
                .and_then(valid_update_url)
                .unwrap_or_default(),
            shell_default: cfg.get_bool("shell.default_file_manager").unwrap_or(false),
            shell_context_menus: cfg.get_bool("shell.context_menus").unwrap_or(false),
            shell_handlers: cfg
                .get_bool("shell.thumbnail_preview_handlers")
                .unwrap_or(false),
            gpu_mode: cfg
                .get_string("system.gpu")
                .and_then(crate::gpu_present::GpuMode::from_id)
                .unwrap_or(d.gpu_mode),
            smb_require_signing: cfg.get_bool("network.smb_require_signing").unwrap_or(false),
            smb_require_encryption: cfg
                .get_bool("network.smb_require_encryption")
                .unwrap_or(false),
            wizard_done: cfg.get_bool("migration.wizard_done").unwrap_or(false),
            brightness_pct: cfg
                .get_int("display.brightness_pct")
                .unwrap_or(d.brightness_pct)
                .clamp(5, 100),
            night_light: cfg.get_bool("display.night_light").unwrap_or(false),
            hdr_pref: cfg.get_bool("display.hdr").unwrap_or(false),
            adaptive_brightness: cfg.get_bool("display.adaptive_brightness").unwrap_or(false),
            power_mode: cfg
                .get_string("power.mode")
                .filter(|v| ["saver", "balanced", "performance"].contains(v))
                .unwrap_or("balanced")
                .to_string(),
            battery_saver_pct: cfg
                .get_int("power.battery_saver_pct")
                .unwrap_or(d.battery_saver_pct)
                .clamp(5, 95),
            battery_saver_on: cfg.get_bool("power.battery_saver").unwrap_or(true),
            // 0 = never; negative or absurd hand-edited values clamp.
            screen_off_min: cfg
                .get_int("power.screen_off_min")
                .unwrap_or(d.screen_off_min)
                .clamp(0, 240),
            sleep_min: cfg
                .get_int("power.sleep_min")
                .unwrap_or(d.sleep_min)
                .clamp(0, 480),
            diagnostics: cfg.get_bool("privacy.diagnostics").unwrap_or(false),
            activity_history: cfg.get_bool("privacy.activity_history").unwrap_or(true),
            perm_camera: cfg
                .get_string("privacy.perm_camera")
                .filter(|v| ["ask", "allow", "deny"].contains(v))
                .unwrap_or("ask")
                .to_string(),
            perm_microphone: cfg
                .get_string("privacy.perm_microphone")
                .filter(|v| ["ask", "allow", "deny"].contains(v))
                .unwrap_or("ask")
                .to_string(),
            perm_location: cfg
                .get_string("privacy.perm_location")
                .filter(|v| ["ask", "allow", "deny"].contains(v))
                .unwrap_or("ask")
                .to_string(),
            high_contrast: cfg.get_bool("accessibility.high_contrast").unwrap_or(false),
            focus_highlight: cfg
                .get_bool("accessibility.focus_highlight")
                .unwrap_or(true),
            captions: cfg.get_bool("accessibility.captions").unwrap_or(false),
            large_pointer: cfg.get_bool("accessibility.large_pointer").unwrap_or(false),
            sticky_keys: cfg.get_bool("accessibility.sticky_keys").unwrap_or(false),
            slow_keys: cfg.get_bool("accessibility.slow_keys").unwrap_or(false),
            slow_keys_delay_ms: cfg
                .get_int("accessibility.slow_keys_delay_ms")
                .unwrap_or(500)
                .clamp(50, 5000),
            bounce_keys: cfg.get_bool("accessibility.bounce_keys").unwrap_or(false),
            bounce_keys_window_ms: cfg
                .get_int("accessibility.bounce_keys_window_ms")
                .unwrap_or(500)
                .clamp(50, 5000),
            auto_backup: cfg.get_bool("recovery.auto_backup").unwrap_or(true),
            first_run: false,
            schema_blocked: false,
        }
    }

    pub(crate) fn apply_to_config(&self, cfg: &mut Config) {
        // A save must never persist a value the loader would
        // refuse or repair differently: in-memory state can be
        // set by dialogs/imports that bypass `from_config`, so
        // apply the same canonicalization/clamps here. Enum-like
        // ids are exact (no trim/case repair): a near-miss falls
        // back to the default rather than guessing intent.
        let s = |v: &str| ConfigValue::String(v.to_string());
        let accent = canonical_accent(&self.accent_hex).unwrap_or_else(|| "#EA580C".into());
        let scale = ui::UiScaleSettings::new(self.density, self.ui_scale_pct, self.text_scale_pct);
        let language = canonical_language(&self.language).unwrap_or_else(|| "system".to_string());
        let device_name = clean_text(&self.device_name, 64);
        let receive_folder = clean_text(&self.receive_folder, 4096);
        let index_roots = clean_string_list(self.index_roots.clone(), 64);
        let index_exclusions = clean_string_list(self.index_exclusions.clone(), 256);
        let update_manifest_url = valid_update_url(&self.update_manifest_url).unwrap_or_default();
        let power_mode = if ["saver", "balanced", "performance"].contains(&self.power_mode.as_str())
        {
            self.power_mode.as_str()
        } else {
            "balanced"
        };
        let perm = |v: &str| match v {
            "allow" => "allow",
            "deny" => "deny",
            _ => "ask",
        };
        cfg.set("appearance.theme", s(self.theme_pref.id()));
        cfg.set("appearance.accent", s(&accent));
        cfg.set("appearance.density", s(self.density.id()));
        cfg.set(
            "appearance.font_size",
            ConfigValue::Integer(self.font_size.clamp(11, 20)),
        );
        cfg.set(
            "appearance.ui_scale_pct",
            ConfigValue::Integer(scale.ui_scale_pct as i64),
        );
        cfg.set(
            "appearance.text_scale_pct",
            ConfigValue::Integer(scale.text_scale_pct as i64),
        );
        // Mirror to the shell's legacy keys: one shared file, so
        // changing scale in Explorer moves the shell/suite too.
        cfg.set(
            "display.scale_pct",
            ConfigValue::Integer(scale.ui_scale_pct as i64),
        );
        cfg.set(
            "accessibility.text_scale_pct",
            ConfigValue::Integer(scale.text_scale_pct as i64),
        );
        cfg.set("personalization.density", s(self.density.id()));
        cfg.set(
            "appearance.density_preset",
            s(match self.density {
                Density::Compact => "compact",
                Density::Comfortable => "default",
                Density::Spacious => "spacious",
            }),
        );
        cfg.set("appearance.preview_pane", ConfigValue::Bool(self.preview));
        cfg.set("appearance.dual_pane", ConfigValue::Bool(self.dual));
        cfg.set("appearance.view", s(self.view.id()));
        cfg.set("appearance.language", s(&language));
        cfg.set("behavior.show_hidden", ConfigValue::Bool(self.show_hidden));
        cfg.set(
            "behavior.confirm_delete",
            ConfigValue::Bool(self.confirm_delete),
        );
        cfg.set(
            "behavior.verify_copies",
            ConfigValue::Bool(self.verify_copies),
        );
        cfg.set(
            "behavior.reduce_motion",
            ConfigValue::Bool(self.reduce_motion),
        );
        cfg.set(
            "behavior.open_click",
            s(if self.single_click {
                "single"
            } else {
                "double"
            }),
        );
        cfg.set("nearby.device_name", s(&device_name));
        cfg.set("nearby.visibility", s(self.visibility.id()));
        cfg.set("nearby.receive_folder", s(&receive_folder));
        let arr = |items: &[String]| {
            ConfigValue::Array(
                items
                    .iter()
                    .map(|i| ConfigValue::String(i.clone()))
                    .collect(),
            )
        };
        cfg.set("index.roots", arr(&index_roots));
        cfg.set("index.exclusions", arr(&index_exclusions));
        cfg.set(
            "cache.thumb_budget_mb",
            ConfigValue::Integer(self.thumb_budget_mb.clamp(1, 256)),
        );
        cfg.set(
            "updates.check_on_startup",
            ConfigValue::Bool(self.update_check_on_startup),
        );
        cfg.set("updates.manifest_url", s(&update_manifest_url));
        cfg.set(
            "shell.default_file_manager",
            ConfigValue::Bool(self.shell_default),
        );
        cfg.set(
            "shell.context_menus",
            ConfigValue::Bool(self.shell_context_menus),
        );
        cfg.set(
            "shell.thumbnail_preview_handlers",
            ConfigValue::Bool(self.shell_handlers),
        );
        cfg.set("system.gpu", s(self.gpu_mode.id()));
        cfg.set(
            "network.smb_require_signing",
            ConfigValue::Bool(self.smb_require_signing),
        );
        cfg.set(
            "network.smb_require_encryption",
            ConfigValue::Bool(self.smb_require_encryption),
        );
        cfg.set("migration.wizard_done", ConfigValue::Bool(self.wizard_done));
        cfg.set(
            "display.brightness_pct",
            ConfigValue::Integer(self.brightness_pct.clamp(5, 100)),
        );
        cfg.set("display.night_light", ConfigValue::Bool(self.night_light));
        cfg.set("display.hdr", ConfigValue::Bool(self.hdr_pref));
        cfg.set(
            "display.adaptive_brightness",
            ConfigValue::Bool(self.adaptive_brightness),
        );
        cfg.set("power.mode", s(power_mode));
        cfg.set(
            "power.battery_saver_pct",
            ConfigValue::Integer(self.battery_saver_pct.clamp(5, 95)),
        );
        cfg.set(
            "power.battery_saver",
            ConfigValue::Bool(self.battery_saver_on),
        );
        cfg.set(
            "power.screen_off_min",
            ConfigValue::Integer(self.screen_off_min.clamp(0, 240)),
        );
        cfg.set(
            "power.sleep_min",
            ConfigValue::Integer(self.sleep_min.clamp(0, 480)),
        );
        cfg.set("privacy.diagnostics", ConfigValue::Bool(self.diagnostics));
        cfg.set(
            "privacy.activity_history",
            ConfigValue::Bool(self.activity_history),
        );
        cfg.set("privacy.perm_camera", s(perm(&self.perm_camera)));
        cfg.set("privacy.perm_microphone", s(perm(&self.perm_microphone)));
        cfg.set("privacy.perm_location", s(perm(&self.perm_location)));
        cfg.set(
            "accessibility.high_contrast",
            ConfigValue::Bool(self.high_contrast),
        );
        cfg.set(
            "accessibility.focus_highlight",
            ConfigValue::Bool(self.focus_highlight),
        );
        cfg.set("accessibility.captions", ConfigValue::Bool(self.captions));
        cfg.set(
            "accessibility.large_pointer",
            ConfigValue::Bool(self.large_pointer),
        );
        cfg.set(
            "accessibility.sticky_keys",
            ConfigValue::Bool(self.sticky_keys),
        );
        cfg.set("accessibility.slow_keys", ConfigValue::Bool(self.slow_keys));
        cfg.set(
            "accessibility.slow_keys_delay_ms",
            ConfigValue::Integer(self.slow_keys_delay_ms.clamp(50, 5000)),
        );
        cfg.set(
            "accessibility.bounce_keys",
            ConfigValue::Bool(self.bounce_keys),
        );
        cfg.set(
            "accessibility.bounce_keys_window_ms",
            ConfigValue::Integer(self.bounce_keys_window_ms.clamp(50, 5000)),
        );
        cfg.set("recovery.auto_backup", ConfigValue::Bool(self.auto_backup));
        // Stamp the schema this build writes, but never downgrade
        // a future/invalid stamp already in the document: that
        // file belongs to semantics this build does not know.
        match schema_state(cfg) {
            SchemaState::Legacy | SchemaState::Current => cfg.set(
                "meta.schema_version",
                ConfigValue::Integer(SETTINGS_SCHEMA_VERSION),
            ),
            SchemaState::Future(_) | SchemaState::Invalid => {}
        }
    }

    pub(crate) fn smb_options(&self) -> crabby_core::SmbOptions {
        crabby_core::SmbOptions {
            require_signing: self.smb_require_signing,
            require_encryption: self.smb_require_encryption,
        }
    }

    pub(crate) fn shell_options(&self) -> platform::shell::ShellOptions {
        platform::shell::ShellOptions {
            default_file_manager: self.shell_default,
            context_menus: self.shell_context_menus,
            thumbnail_preview_handlers: self.shell_handlers,
        }
    }

    /// Persist, preserving unknown keys already in the file.
    pub(crate) fn save(&self) {
        let _ = self.save_to(&settings_path());
    }

    /// Persist to `path`; false when nothing was written. Fails
    /// closed without overwriting when the existing file is
    /// corrupt/unreadable/non-regular or carries a future/invalid
    /// schema version (re-checked at save time, so a file swapped
    /// in after load is protected too). Legacy files migrate on
    /// save: aliases fill canonical keys, unknown keys survive.
    pub(crate) fn save_to(&self, path: &Path) -> bool {
        let (mut cfg, blocked_file) = read_settings_config_state(path);
        if blocked_file
            || matches!(
                schema_state(&cfg),
                SchemaState::Future(_) | SchemaState::Invalid
            )
        {
            return false;
        }
        migrate_settings_config(&mut cfg);
        self.apply_to_config(&mut cfg);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        // Atomic replace: the shell and extension modules share
        // this file via CRABBY_SETTINGS_FILE, so a crash mid-write
        // must not leave a truncated document for them to parse.
        // Exclusive-create unique temp: never write through a
        // pre-planted file/symlink at a guessed name.
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut tmp = path.to_path_buf();
        let written = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut file = None;
            for _ in 0..16 {
                let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0);
                tmp = path.with_extension(format!("toml.tmp-{}-{seq}-{nanos}", std::process::id()));
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                match opts.open(&tmp) {
                    Ok(f) => {
                        file = Some(f);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            }
            let mut file = file.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "could not create a unique temp file",
                )
            })?;
            file.write_all(cfg.serialize().as_bytes())?;
            file.sync_all()
        })();
        if written.is_err() || std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        true
    }

    pub(crate) fn accent_color(&self) -> Color {
        Color::from_hex(&self.accent_hex).unwrap_or(Color::rgb(0xea, 0x58, 0x0c))
    }

    /// The shared accessibility settings object for this record:
    /// high contrast, reduced motion, text scale and the focus
    /// indicator, in the `ui` model every surface resolves
    /// against. Before this wiring `high_contrast` /
    /// `focus_highlight` / `large_pointer` were stored and shown
    /// in Settings but never applied anywhere.
    pub(crate) fn a11y_settings(&self) -> ui::AccessibilitySettings {
        ui::AccessibilitySettings {
            contrast: if self.high_contrast {
                // Keep the user's light/dark choice: Desert is
                // the light AAA palette, Night Sky the dark one.
                ui::ContrastMode::Theme(if self.theme_pref.is_dark() {
                    ui::HighContrastTheme::NightSky
                } else {
                    ui::HighContrastTheme::Desert
                })
            } else {
                ui::ContrastMode::Off
            },
            reduced_motion: if self.reduce_motion {
                ui::Preference::On
            } else {
                ui::Preference::Off
            },
            // Glass + high contrast is opaque via the palette;
            // reduced transparency as its own preference is not
            // yet a Settings row, so follow the host.
            reduced_transparency: ui::Preference::System,
            scale: self.density_settings(),
            text_scale_follows_system: false,
            focus_indicator: ui::FocusIndicator::new(
                if self.focus_highlight { 3.5 } else { 2.0 },
                2.0,
                self.focus_highlight,
            ),
            underline_links: false,
            cursor_scale: if self.large_pointer { 2.0 } else { 1.0 },
            sticky_keys: self.sticky_keys,
            key_filter: ui::KeyFilter {
                slow_keys: self.slow_keys,
                accept_delay_ms: self.slow_keys_delay_ms.max(0) as u64,
                bounce_keys: self.bounce_keys,
                bounce_window_ms: self.bounce_keys_window_ms.max(0) as u64,
            },
            mouse_keys: false,
            mouse_keys_speed: 400,
        }
        .clamped()
    }

    pub(crate) fn theme(&self) -> Theme {
        // Explorer carries the Crabby design system (harbor navy /
        // warm paper / crab orange from the shared suite palette),
        // not the generic grey/blue `ui::Theme` defaults: the
        // flagship surface must read as the same OS as the suite
        // apps in Light, Dark and Glass. The user's accent and
        // density/font settings still layer on top.
        let kind = match self.theme_pref {
            ThemePref::Glass => ui::ThemeKind::Glass,
            ThemePref::Dark => ui::ThemeKind::Dark,
            ThemePref::Light => ui::ThemeKind::Light,
            ThemePref::System if system_dark() => ui::ThemeKind::Dark,
            ThemePref::System => ui::ThemeKind::Light,
        };
        let themed = crabby_suite_ui::theme_for(kind)
            .with_accent(self.accent_color())
            .with_density(self.density_settings(), self.font_size as f32);
        // High contrast wins over accent/density colours (AAA
        // palette, opaque even from Glass); density geometry and
        // the user's font size survive because apply_to_theme
        // re-derives metrics from the same scale settings. The
        // base font is restored after, since apply_to_theme
        // assumes the 14px default.
        if self.high_contrast {
            let mut t = self
                .a11y_settings()
                .apply_to_theme(themed, &ui::SystemPreferences::default());
            t.font_size = themed.font_size;
            t.row_height = themed.row_height;
            t
        } else {
            themed
        }
    }

    /// The shared density/scale/text model for this record.
    pub(crate) fn density_settings(&self) -> ui::UiScaleSettings {
        ui::UiScaleSettings::new(self.density, self.ui_scale_pct, self.text_scale_pct)
    }

    pub(crate) fn index_root_paths(&self) -> Vec<PathBuf> {
        self.index_roots
            .iter()
            .map(|s| expand_home(s.trim()))
            .filter(|p| !p.as_os_str().is_empty())
            .collect()
    }
    pub(crate) fn index_exclusion_paths(&self) -> Vec<PathBuf> {
        self.index_exclusions
            .iter()
            .map(|s| expand_home(s.trim()))
            .filter(|p| !p.as_os_str().is_empty())
            .collect()
    }
}

pub(crate) fn expand_home(s: &str) -> PathBuf {
    if s == "~" {
        return home();
    }
    if let Some(rest) = s.strip_prefix("~/") {
        return home().join(rest);
    }
    PathBuf::from(s)
}

pub(crate) fn split_paths(text: &str) -> Vec<String> {
    text.split([',', ';', '\n'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

// ---- Settings window ------------------------------------------------------

pub(crate) const SECTIONS: [&str; 11] = [
    "Appearance",
    "Behavior",
    "Nearby",
    "Index",
    "System",
    "About",
    "Display",
    "Power",
    "Privacy",
    "Accessibility",
    "Recovery",
];

pub(crate) fn section_label(i: usize) -> String {
    // All 11 sections localize through the catalog (Leap-1 added
    // the five depth-page keys); partial languages fall back to
    // English for keys they do not carry yet.
    i18n::t(
        [
            "settings.appearance",
            "settings.behavior",
            "settings.nearby",
            "settings.index",
            "settings.system",
            "settings.about",
            "settings.display",
            "settings.power",
            "settings.privacy",
            "settings.accessibility",
            "settings.recovery",
        ][i.min(SECTIONS.len() - 1)],
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SettingsField {
    DeviceName,
    ReceiveFolder,
    IndexRoots,
    IndexExclusions,
    UpdateUrl,
}

pub(crate) struct SettingsDlg {
    pub section: usize,
    /// Last shell-integration status / error (System section).
    pub shell_status: String,
    pub focus: Option<SettingsField>,
    pub device_name: TextField,
    pub receive_folder: TextField,
    pub index_roots: TextField,
    pub index_exclusions: TextField,
    pub update_url: TextField,
    pub depth: depth::DepthSnapshot,
    pub depth_status: String,
    pub reset_armed: bool,
}

impl SettingsDlg {
    fn new(settings: &AppSettings, section: usize) -> Self {
        let field = |id: u32, placeholder: String, value: &str| {
            let mut f = TextField::new(ui::WidgetId(id), &placeholder);
            f.set_text(value.to_string());
            f
        };
        Self {
            section: section.min(SECTIONS.len() - 1),
            shell_status: platform::shell::current_status().detail,
            focus: None,
            device_name: field(
                40,
                i18n::t("settings.device_name_ph"),
                &settings.device_name,
            ),
            receive_folder: field(
                41,
                i18n::t("settings.receive_folder_ph"),
                &settings.receive_folder,
            ),
            index_roots: field(
                42,
                i18n::t("settings.index_roots_ph"),
                &settings.index_roots.join(", "),
            ),
            index_exclusions: field(
                43,
                i18n::t("settings.index_exclusions_ph"),
                &settings.index_exclusions.join(", "),
            ),
            update_url: field(
                44,
                i18n::t("settings.manifest_url_ph"),
                &settings.update_manifest_url,
            ),
            depth: depth::probe(),
            depth_status: String::new(),
            reset_armed: false,
        }
    }
    fn field_mut(&mut self, which: SettingsField) -> &mut TextField {
        match which {
            SettingsField::DeviceName => &mut self.device_name,
            SettingsField::ReceiveFolder => &mut self.receive_folder,
            SettingsField::IndexRoots => &mut self.index_roots,
            SettingsField::IndexExclusions => &mut self.index_exclusions,
            SettingsField::UpdateUrl => &mut self.update_url,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Act {
    Section(usize),
    Theme(ThemePref),
    Accent(usize),
    Density(Density),
    FontDelta(i64),
    UiScaleSlider,
    TextScaleSlider,
    TogglePreview,
    LanguageCycle,
    ToggleDual,
    ToggleHidden,
    ToggleConfirm,
    ToggleVerify,
    ToggleReduceMotion,
    ClickMode(bool),
    Visibility(Visibility),
    TrustAuto(usize),
    TrustRemove(usize),
    Field(SettingsField),
    Reindex,
    ToggleUpdateCheck,
    CheckUpdates,
    ToggleShellDefault,
    ToggleShellMenus,
    ToggleShellHandlers,
    GpuMode(crate::gpu_present::GpuMode),
    ToggleSmbSigning,
    ToggleSmbEncryption,
    DepthToggle(u8),
    DepthSeg(u8, u8),
    DepthSlider(u8),
    DepthAction(u8),
    Close,
}

// ---- Settings layout grid (single source for draw + hit-test) -----------
// 8pt rhythm, WinUI proportions: 200px sidebar, 24px content padding,
// 64px setting cards with 8px gaps, 32px controls vertically centred in
// their card, one label column and one control column for every section.
// The accent card is 80px so each swatch gets a 32px circle plus its name
// underneath with clear air on both sides (previously the name sat on the
// circle's bottom edge and was clipped by the next row).
const SIDEBAR_W: f32 = 200.0;
const CONTENT_PAD: f32 = 24.0;
const CONTENT_TOP: f32 = 64.0;
const CARD_H: f32 = 64.0;
const ACCENT_CARD_H: f32 = 80.0;
const CARD_GAP: f32 = 8.0;
const CARD_PAD: f32 = 16.0;
const LABEL_W: f32 = 168.0;
const CONTROL_H: f32 = 32.0;
const TOGGLE_W: f32 = 48.0;
const TRUSTED_CARD_TOP: f32 = 364.0;
const TRUSTED_ROW_H: f32 = 48.0;

fn dialog_rect(w: f32, h: f32) -> Rect {
    let bw = 896.0f32.min(w - 32.0).max(320.0);
    let bh = 736.0f32.min(h - 32.0).max(320.0);
    Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh)
}

/// (content x, content width) inside the dialog. RTL mirrors the
/// whole dialog: sidebar on the right, content on the left.
fn content_geom(r: &Rect, rtl: bool) -> (f32, f32) {
    let cx = if rtl {
        r.left() + CONTENT_PAD
    } else {
        r.left() + SIDEBAR_W + CONTENT_PAD
    };
    (cx, r.width() - SIDEBAR_W - CONTENT_PAD * 2.0)
}
/// Mirror a rect horizontally inside the dialog (RTL layout).
fn mirror_x(r: &Rect, x: f32, width: f32) -> f32 {
    r.left() + r.right() - x - width
}
/// Left edge of the control column (card pad + label column + gap).
fn control_x(cx: f32) -> f32 {
    cx + CARD_PAD + LABEL_W + CARD_PAD
}
/// Width of the control column; controls right-align to the card padding.
fn control_w(cw: f32) -> f32 {
    (cw - CARD_PAD - LABEL_W - CARD_PAD - CARD_PAD).max(96.0)
}
fn row_h(section: usize, i: usize) -> f32 {
    if section >= 6 && i == 0 {
        96.0 // depth hero card
    } else if section == 9 && i >= 1 {
        48.0 // Accessibility has nine rows; compact cards fit them
    } else if section == 0 && i == 1 {
        ACCENT_CARD_H
    } else {
        CARD_H
    }
}
fn row_top(section: usize, i: usize, r: &Rect) -> f32 {
    let mut y = r.top() + CONTENT_TOP;
    for j in 0..i {
        y += row_h(section, j) + CARD_GAP;
    }
    y
}
fn card_rect(section: usize, i: usize, r: &Rect, rtl: bool) -> Rect {
    let (cx, cw) = content_geom(r, rtl);
    Rect::new(cx, row_top(section, i, r), cw, row_h(section, i))
}
/// Y of a 32px control centred in row `i`'s card.
fn control_y(section: usize, i: usize, r: &Rect) -> f32 {
    row_top(section, i, r) + (row_h(section, i) - CONTROL_H) / 2.0
}
fn toggle_rect(section: usize, i: usize, r: &Rect) -> Rect {
    // LTR geometry; layout() mirrors every act rect for RTL.
    let (cx, cw) = content_geom(r, false);
    Rect::new(
        cx + cw - CARD_PAD - TOGGLE_W,
        control_y(section, i, r),
        TOGGLE_W,
        CONTROL_H,
    )
}

pub(crate) const TRUSTED_SHOWN: usize = 4;
/// Y of trusted-device row `i` in the Nearby section (inside its card,
/// below the visibility note + fingerprint lines and the heading).
fn trusted_row_top(r: &Rect, i: usize) -> f32 {
    r.top() + TRUSTED_CARD_TOP + i as f32 * TRUSTED_ROW_H
}

/// Can the thumbnail/preview handler toggle be used? Only on
/// Windows with `crabby_shell.dll` beside the exe — registering
/// handlers that point at a missing DLL is inert, so the toggle
/// is hidden (the row subtitle explains why). If handlers are
/// already registered, the toggle stays available so they can
/// still be turned off after the DLL is removed.
fn shell_handlers_toggle_available(currently_on: bool) -> bool {
    currently_on || (cfg!(windows) && platform::shell::shell_dll_present())
}

/// Shared layout for drawing + hit-testing: every rect returned here is
/// exactly the rect the painter draws for that control.
/// `handlers_toggle` gates the thumbnail-handler toggle (see
/// [`shell_handlers_toggle_available`]); when false the act is
/// absent, so no toggle is drawn or hit-tested.
fn layout(
    section: usize,
    w: f32,
    h: f32,
    trusted_count: usize,
    rtl: bool,
    handlers_toggle: bool,
) -> (Rect, Vec<(Act, Rect)>) {
    let r = dialog_rect(w, h);
    let mut acts: Vec<(Act, Rect)> = Vec::new();
    for i in 0..SECTIONS.len() {
        acts.push((
            Act::Section(i),
            Rect::new(
                r.left() + 12.0,
                r.top() + 72.0 + i as f32 * 48.0,
                SIDEBAR_W - 24.0,
                40.0,
            ),
        ));
    }
    acts.push((
        Act::Close,
        Rect::new(r.right() - 48.0, r.top() + 16.0, 32.0, 32.0),
    ));
    let (cx, cw) = content_geom(&r, false);
    let kx = control_x(cx);
    let kw = control_w(cw);
    // Segmented rows stretch across the whole control column so their
    // right edge lines up with fields, toggles and swatches.
    let seg = |acts: &mut Vec<(Act, Rect)>, i: usize, items: &[Act]| {
        let gap = 6.0;
        let seg_w = (kw - gap * (items.len() - 1) as f32) / items.len() as f32;
        for (j, act) in items.iter().enumerate() {
            acts.push((
                *act,
                Rect::new(
                    kx + j as f32 * (seg_w + gap),
                    control_y(section, i, &r),
                    seg_w,
                    CONTROL_H,
                ),
            ));
        }
    };
    match section {
        0 => {
            seg(
                &mut acts,
                0,
                &[
                    Act::Theme(ThemePref::Light),
                    Act::Theme(ThemePref::Dark),
                    Act::Theme(ThemePref::Glass),
                    Act::Theme(ThemePref::System),
                ],
            );
            // One cell per swatch across the control column; the cell is
            // the hit rect and holds circle + name (see draw).
            let cell_w = kw / ACCENTS.len() as f32;
            for i in 0..ACCENTS.len() {
                acts.push((
                    Act::Accent(i),
                    Rect::new(
                        kx + i as f32 * cell_w,
                        row_top(section, 1, &r) + 8.0,
                        cell_w,
                        ACCENT_CARD_H - 16.0,
                    ),
                ));
            }
            seg(
                &mut acts,
                2,
                &[
                    Act::Density(Density::Compact),
                    Act::Density(Density::Comfortable),
                    Act::Density(Density::Spacious),
                ],
            );
            // Stepper: [-] value [+] with the value centred between them.
            acts.push((
                Act::FontDelta(-1),
                Rect::new(kx, control_y(section, 3, &r), CONTROL_H, CONTROL_H),
            ));
            acts.push((
                Act::FontDelta(1),
                Rect::new(kx + 80.0, control_y(section, 3, &r), CONTROL_H, CONTROL_H),
            ));
            // Sliders span the control column (value drawn at
            // the trailing end); click position sets the value.
            acts.push((
                Act::UiScaleSlider,
                Rect::new(kx, control_y(section, 4, &r), kw, CONTROL_H),
            ));
            acts.push((
                Act::TextScaleSlider,
                Rect::new(kx, control_y(section, 5, &r), kw, CONTROL_H),
            ));
            acts.push((Act::TogglePreview, toggle_rect(section, 6, &r)));
            acts.push((Act::ToggleDual, toggle_rect(section, 7, &r)));
            acts.push((
                Act::LanguageCycle,
                Rect::new(kx, control_y(section, 8, &r), 256.0f32.min(kw), CONTROL_H),
            ));
        }
        1 => {
            acts.push((Act::ToggleHidden, toggle_rect(section, 0, &r)));
            acts.push((Act::ToggleConfirm, toggle_rect(section, 1, &r)));
            seg(&mut acts, 2, &[Act::ClickMode(false), Act::ClickMode(true)]);
            acts.push((Act::ToggleVerify, toggle_rect(section, 3, &r)));
            acts.push((Act::ToggleReduceMotion, toggle_rect(section, 4, &r)));
        }
        2 => {
            acts.push((
                Act::Field(SettingsField::DeviceName),
                Rect::new(kx, control_y(section, 0, &r), kw, CONTROL_H),
            ));
            seg(
                &mut acts,
                1,
                &[
                    Act::Visibility(Visibility::Everyone),
                    Act::Visibility(Visibility::Trusted),
                    Act::Visibility(Visibility::Hidden),
                ],
            );
            acts.push((
                Act::Field(SettingsField::ReceiveFolder),
                Rect::new(kx, control_y(section, 2, &r), kw, CONTROL_H),
            ));
            for i in 0..trusted_count.min(TRUSTED_SHOWN) {
                let y = trusted_row_top(&r, i) + (TRUSTED_ROW_H - CONTROL_H) / 2.0;
                acts.push((
                    Act::TrustAuto(i),
                    Rect::new(
                        cx + cw - CARD_PAD - 112.0 - 16.0 - TOGGLE_W,
                        y,
                        TOGGLE_W,
                        CONTROL_H,
                    ),
                ));
                acts.push((
                    Act::TrustRemove(i),
                    Rect::new(cx + cw - CARD_PAD - 112.0, y, 112.0, CONTROL_H),
                ));
            }
        }
        3 => {
            acts.push((
                Act::Field(SettingsField::IndexRoots),
                Rect::new(kx, control_y(section, 0, &r), kw, CONTROL_H),
            ));
            acts.push((
                Act::Field(SettingsField::IndexExclusions),
                Rect::new(kx, control_y(section, 1, &r), kw, CONTROL_H),
            ));
            acts.push((
                Act::Reindex,
                Rect::new(kx, control_y(section, 2, &r), 192.0f32.min(kw), CONTROL_H),
            ));
        }
        4 => {
            // System: shell integration toggles.
            acts.push((Act::ToggleShellDefault, toggle_rect(section, 0, &r)));
            acts.push((Act::ToggleShellMenus, toggle_rect(section, 1, &r)));
            if handlers_toggle {
                acts.push((Act::ToggleShellHandlers, toggle_rect(section, 2, &r)));
            }
            seg(
                &mut acts,
                3,
                &[
                    Act::GpuMode(crate::gpu_present::GpuMode::Auto),
                    Act::GpuMode(crate::gpu_present::GpuMode::On),
                    Act::GpuMode(crate::gpu_present::GpuMode::Off),
                ],
            );
            acts.push((Act::ToggleSmbSigning, toggle_rect(section, 4, &r)));
            acts.push((Act::ToggleSmbEncryption, toggle_rect(section, 5, &r)));
        }
        6..=10 => {
            // Depth pages: hero (row 0) + six control rows.
            // Kind per row: 0 toggle, 1 segment x3, 2 segment x4,
            // 3 slider, 4 action button. Id = section*10 + row.
            const KINDS: [&[u8]; 5] = [
                &[3, 3, 0, 0, 4, 0], // Display
                &[1, 3, 2, 2, 0, 4], // Power
                &[0, 0, 1, 1, 1, 4], // Privacy
                // Accessibility: text, contrast, focus, motion,
                // captions, pointer, sticky, slow, bounce keys.
                &[3, 0, 0, 0, 0, 0, 0, 0, 0],
                &[0, 4, 4, 4, 4, 4], // Recovery
            ];
            for (j, kind) in KINDS[section - 6].iter().enumerate() {
                let row = j + 1;
                let id = (section * 10 + row) as u8;
                match kind {
                    0 => acts.push((Act::DepthToggle(id), toggle_rect(section, row, &r))),
                    1 | 2 => {
                        let n = if *kind == 1 { 3 } else { 4 };
                        let items: Vec<Act> = (0..n).map(|k| Act::DepthSeg(id, k)).collect();
                        seg(&mut acts, row, &items);
                    }
                    3 => acts.push((
                        Act::DepthSlider(id),
                        Rect::new(kx, control_y(section, row, &r), kw, CONTROL_H),
                    )),
                    _ => acts.push((
                        Act::DepthAction(id),
                        Rect::new(kx, control_y(section, row, &r), 220.0f32.min(kw), CONTROL_H),
                    )),
                }
            }
        }
        _ => {
            // About: update controls above the info card.
            acts.push((Act::ToggleUpdateCheck, toggle_rect(section, 0, &r)));
            acts.push((
                Act::Field(SettingsField::UpdateUrl),
                Rect::new(kx, control_y(section, 1, &r), kw, CONTROL_H),
            ));
            acts.push((
                Act::CheckUpdates,
                Rect::new(kx, control_y(section, 2, &r), 192.0f32.min(kw), CONTROL_H),
            ));
        }
    }
    if rtl {
        // Mirror every control inside the dialog: sidebar items and
        // the close button swap sides, segmented/accent order
        // reverses (first item rightmost), toggles land on the left,
        // and the label column ends up on the right of each card.
        for (_, rect) in &mut acts {
            *rect = Rect::new(
                mirror_x(&r, rect.left(), rect.width()),
                rect.top(),
                rect.width(),
                rect.height(),
            );
        }
    }
    (r, acts)
}

impl App {
    pub(crate) fn open_settings(&mut self, section: usize) {
        self.settings_dlg = Some(SettingsDlg::new(&self.settings, section));
        self.focus = Focus::None;
    }
    pub(crate) fn close_settings(&mut self) {
        self.sync_settings_fields();
        self.settings_dlg = None;
        self.save_settings();
    }
    /// Pull text-field values into the settings record (live).
    pub(crate) fn sync_settings_fields(&mut self) {
        if let Some(dlg) = &self.settings_dlg {
            self.settings.device_name = dlg.device_name.text().trim().to_string();
            self.settings.receive_folder = dlg.receive_folder.text().trim().to_string();
            self.settings.index_roots = split_paths(dlg.index_roots.text());
            self.settings.index_exclusions = split_paths(dlg.index_exclusions.text());
            self.settings.update_manifest_url = dlg.update_url.text().trim().to_string();
        }
        self.nearby_net.set_device_name(&self.settings.device_name);
        self.nearby_net
            .set_announce_enabled(self.settings.visibility.announces());
    }
    pub(crate) fn apply_appearance(&mut self) {
        self.theme = self.settings.theme();
    }
    /// Push the shell toggles to the OS registration; on failure
    /// revert the toggles to what is actually registered.
    pub(crate) fn apply_shell_settings(&mut self) {
        let result = platform::shell::apply(self.settings.shell_options());
        let (status, failed) = match result {
            Ok(status) => (status, None),
            Err(err) => (
                platform::shell::current_status(),
                Some(i18n::tf(
                    "settings.shell_failed",
                    &[("error", &err.to_string())],
                )),
            ),
        };
        self.settings.shell_default = status.default_file_manager;
        self.settings.shell_context_menus = status.context_menus;
        self.settings.shell_handlers = status.thumbnail_preview_handlers;
        if let Some(dlg) = &mut self.settings_dlg {
            dlg.shell_status = failed.unwrap_or(status.detail);
        }
    }
    pub(crate) fn set_show_hidden(&mut self, value: bool) {
        self.show_hidden = value;
        self.settings.show_hidden = value;
        self.refilter();
        self.save_settings();
    }
    pub(crate) fn toggle_show_hidden(&mut self) {
        self.set_show_hidden(!self.show_hidden);
    }

    fn settings_act(&mut self, act: Act) {
        match act {
            Act::Section(i) => {
                self.sync_settings_fields();
                if let Some(dlg) = &mut self.settings_dlg {
                    dlg.section = i;
                    dlg.focus = None;
                }
            }
            Act::Theme(pref) => {
                self.settings.theme_pref = pref;
                self.apply_appearance();
            }
            Act::Accent(i) => {
                if let Some((_, hex)) = ACCENTS.get(i) {
                    self.settings.accent_hex = hex.to_string();
                    self.apply_appearance();
                }
            }
            Act::Density(d) => {
                self.settings.density = d;
                self.apply_appearance();
            }
            Act::FontDelta(d) => {
                self.settings.font_size = (self.settings.font_size + d).clamp(11, 20);
                self.apply_appearance();
            }
            // Slider value comes from the click position (see
            // settings_click); the bare act changes nothing.
            Act::UiScaleSlider | Act::TextScaleSlider => {}
            Act::LanguageCycle => {
                let order: Vec<&str> = std::iter::once("system")
                    .chain(i18n::LANGUAGES.iter().map(|(id, _)| *id))
                    .collect();
                let cur = order
                    .iter()
                    .position(|id| *id == self.settings.language)
                    .unwrap_or(0);
                self.settings.language = order[(cur + 1) % order.len()].to_string();
                i18n::init(&self.settings.language);
                self.address.placeholder = i18n::t("field.path");
                self.search.placeholder = i18n::t("field.search_folder");
            }
            Act::TogglePreview => self.toggle_preview(),
            Act::ToggleDual => self.toggle_dual(),
            Act::ToggleHidden => self.toggle_show_hidden(),
            Act::ToggleConfirm => {
                self.settings.confirm_delete = !self.settings.confirm_delete;
            }
            Act::ToggleVerify => {
                self.settings.verify_copies = !self.settings.verify_copies;
            }
            Act::ToggleReduceMotion => {
                self.settings.reduce_motion = !self.settings.reduce_motion;
                self.apply_reduce_motion();
            }
            Act::ClickMode(single) => self.settings.single_click = single,
            Act::Visibility(v) => {
                self.settings.visibility = v;
                self.nearby_net.set_announce_enabled(v.announces());
            }
            Act::TrustAuto(i) => {
                let mut store = self.nearby_net.trust.lock().unwrap();
                if let Some(device) = store.devices().get(i).cloned() {
                    let _ = store.set_auto_accept(&device.public_key, !device.auto_accept);
                }
            }
            Act::TrustRemove(i) => {
                let mut store = self.nearby_net.trust.lock().unwrap();
                if let Some(device) = store.devices().get(i).cloned() {
                    let _ = store.remove(&device.public_key);
                }
            }
            Act::Field(which) => {
                if let Some(dlg) = &mut self.settings_dlg {
                    dlg.focus = Some(which);
                    dlg.field_mut(which).select_all();
                }
                return; // no save needed for focus change
            }
            Act::ToggleShellDefault => {
                self.settings.shell_default = !self.settings.shell_default;
                self.apply_shell_settings();
            }
            Act::ToggleShellMenus => {
                self.settings.shell_context_menus = !self.settings.shell_context_menus;
                self.apply_shell_settings();
            }
            Act::ToggleShellHandlers => {
                // No crabby_shell.dll beside the exe (or not
                // Windows): the toggle is hidden in layout();
                // ignore the act too, except turning an existing
                // registration off.
                if shell_handlers_toggle_available(self.settings.shell_handlers) {
                    self.settings.shell_handlers = !self.settings.shell_handlers;
                    self.apply_shell_settings();
                }
            }
            Act::GpuMode(mode) => {
                self.settings.gpu_mode = mode;
            }
            Act::ToggleSmbSigning => {
                self.settings.smb_require_signing = !self.settings.smb_require_signing;
            }
            Act::ToggleSmbEncryption => {
                self.settings.smb_require_encryption = !self.settings.smb_require_encryption;
            }
            Act::ToggleUpdateCheck => {
                self.settings.update_check_on_startup = !self.settings.update_check_on_startup;
            }
            Act::CheckUpdates => {
                self.sync_settings_fields();
                self.save_settings();
                self.check_for_updates(true);
                return;
            }
            Act::Reindex => {
                self.sync_settings_fields();
                self.save_settings();
                self.start_indexing();
                self.tab().status = i18n::t("settings.reindexing");
                return;
            }
            Act::DepthToggle(id) => self.depth_toggle(id),
            Act::DepthSeg(id, k) => self.depth_segment(id, k),
            Act::DepthSlider(_) => {} // value from click position
            Act::DepthAction(id) => {
                self.depth_action(id);
                return; // depth_action saves / sets status itself
            }
            Act::Close => {
                self.close_settings();
                return;
            }
        }
        self.save_settings();
    }

    pub(crate) fn settings_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        let Some(dlg) = &self.settings_dlg else {
            return false;
        };
        let trusted_count = self.nearby_net.trust.lock().unwrap().devices().len();
        let (r, acts) = layout(
            dlg.section,
            w,
            h,
            trusted_count,
            i18n::is_rtl(),
            shell_handlers_toggle_available(self.settings.shell_handlers),
        );
        let pt = Point::new(x, y);
        if !r.contains(pt) {
            self.close_settings();
            return true;
        }
        for (act, rect) in acts {
            if rect.contains(pt) {
                // Slider rows: position along the track (mirrored
                // in RTL) is the value, snapped to the 5% grid.
                if let Act::DepthSlider(id) = act {
                    let mut frac = ((x - rect.left()) / rect.width()).clamp(0.0, 1.0);
                    if i18n::is_rtl() {
                        frac = 1.0 - frac;
                    }
                    self.depth_slider(id, frac);
                    self.save_settings();
                    return true;
                }
                if matches!(act, Act::UiScaleSlider | Act::TextScaleSlider) {
                    let mut frac = ((x - rect.left()) / rect.width()).clamp(0.0, 1.0);
                    if i18n::is_rtl() {
                        frac = 1.0 - frac;
                    }
                    let cur = self.settings.density_settings();
                    let next = if act == Act::UiScaleSlider {
                        cur.ui_scale_from_frac(frac)
                    } else {
                        cur.text_scale_from_frac(frac)
                    };
                    self.settings.ui_scale_pct = next.ui_scale_pct as i64;
                    self.settings.text_scale_pct = next.text_scale_pct as i64;
                    self.apply_appearance();
                    self.save_settings();
                    return true;
                }
                self.settings_act(act);
                return true;
            }
        }
        if let Some(dlg) = &mut self.settings_dlg {
            dlg.focus = None;
        }
        true
    }

    pub(crate) fn settings_key(&mut self, key: Key, mods: Modifiers) -> bool {
        if self.settings_dlg.is_none() {
            return false;
        }
        match key {
            Key::Escape => {
                self.close_settings();
                return true;
            }
            Key::Tab => {
                // Cycle text fields in this section, else sections.
                let fields: &[SettingsField] = match self.settings_dlg.as_ref().map(|d| d.section) {
                    Some(2) => &[SettingsField::DeviceName, SettingsField::ReceiveFolder],
                    Some(3) => &[SettingsField::IndexRoots, SettingsField::IndexExclusions],
                    Some(5) => &[SettingsField::UpdateUrl],
                    _ => &[],
                };
                if fields.is_empty() {
                    let cur = self.settings_dlg.as_ref().map(|d| d.section).unwrap_or(0);
                    let next = if mods.shift {
                        (cur + SECTIONS.len() - 1) % SECTIONS.len()
                    } else {
                        (cur + 1) % SECTIONS.len()
                    };
                    self.settings_act(Act::Section(next));
                } else {
                    let cur = self.settings_dlg.as_ref().and_then(|d| d.focus);
                    let idx = cur
                        .and_then(|f| fields.iter().position(|x| *x == f))
                        .map(|i| {
                            if mods.shift {
                                (i + fields.len() - 1) % fields.len()
                            } else {
                                (i + 1) % fields.len()
                            }
                        })
                        .unwrap_or(0);
                    self.settings_act(Act::Field(fields[idx]));
                }
                return true;
            }
            Key::Enter => {
                let section = self.settings_dlg.as_ref().map(|d| d.section);
                self.sync_settings_fields();
                self.save_settings();
                if section == Some(3) {
                    self.settings_act(Act::Reindex);
                } else if let Some(dlg) = &mut self.settings_dlg {
                    dlg.focus = None;
                }
                return true;
            }
            Key::Up | Key::Down
                if self
                    .settings_dlg
                    .as_ref()
                    .map(|d| d.focus.is_none())
                    .unwrap_or(false) =>
            {
                let cur = self.settings_dlg.as_ref().map(|d| d.section).unwrap_or(0);
                let next = if key == Key::Down {
                    (cur + 1) % SECTIONS.len()
                } else {
                    (cur + SECTIONS.len() - 1) % SECTIONS.len()
                };
                self.settings_act(Act::Section(next));
                return true;
            }
            _ => {}
        }
        // Editing keys go to the focused field.
        let focus = self.settings_dlg.as_ref().and_then(|d| d.focus);
        if let Some(which) = focus {
            if let Some(dlg) = &mut self.settings_dlg {
                Self::edit_field_key(dlg.field_mut(which), key, mods);
            }
            self.sync_settings_fields();
            self.save_settings();
        }
        true
    }

    pub(crate) fn settings_text(&mut self, s: &str) -> bool {
        let focus = self.settings_dlg.as_ref().and_then(|d| d.focus);
        match focus {
            Some(which) => {
                if let Some(dlg) = &mut self.settings_dlg {
                    dlg.field_mut(which).insert(s);
                }
                self.sync_settings_fields();
                self.save_settings();
                true
            }
            None => self.settings_dlg.is_some(),
        }
    }

    // ---- drawing ---------------------------------------------------------
    /// WinUI toggle switch: 40x20 track right-aligned inside its (larger)
    /// hit rect, 12px knob. Off = outlined track, muted knob; on = accent
    /// track, light knob.
    fn draw_toggle(&self, p: &mut Painter, rect: Rect, on: bool) {
        let t = &self.theme;
        let rtl = i18n::is_rtl();
        let track = Rect::new(
            if rtl {
                rect.left()
            } else {
                rect.right() - 40.0
            },
            rect.center().y - 10.0,
            40.0,
            20.0,
        );
        p.rounded_rect(track, 10.0, if on { t.accent } else { t.background });
        if !on {
            p.border(track, 10.0, 1.0, t.text_muted.with_alpha(160));
        }
        let knob = 12.0;
        // "On" knob sits at the trailing edge: right in LTR, left in RTL.
        let kx = if on != rtl {
            track.right() - knob - 4.0
        } else {
            track.left() + 4.0
        };
        p.rounded_rect(
            Rect::new(kx, track.center().y - knob / 2.0, knob, knob),
            knob / 2.0,
            if on { t.accent_text } else { t.text_muted },
        );
    }
    /// WinUI button / segmented item: 6px radius, inset fill + border when
    /// unselected, accent fill when selected. Shared with the other modal
    /// dialogs that call this (crash restore, copy conflicts, updates).
    pub(crate) fn draw_segment(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        rect: Rect,
        label: &str,
        selected: bool,
    ) {
        let t = &self.theme;
        let fill = if selected { t.accent } else { t.background };
        p.rounded_rect(rect, 6.0, fill);
        if !selected {
            self.draw_hover(
                p,
                rect,
                6.0,
                format!(
                    "segment:{}:{}:{}",
                    rect.left() as i32,
                    rect.top() as i32,
                    rect.width() as i32
                ),
                rect.contains(self.hover),
            );
        }
        p.border(rect, 6.0, 1.0, if selected { t.accent } else { t.border });
        let size = (t.font_size - 1.0).min(13.5);
        let label = text.fit(label, size, rect.width() - t.button_pad_x * 2.0);
        let tw = text.width(&label, size);
        text.draw(
            p,
            &label,
            rect.left() + (rect.width() - tw) / 2.0,
            rect.center().y + size * 0.36,
            size,
            if selected { t.accent_text } else { t.text },
        );
    }
    /// Percent slider: track, accent fill to the knob, value at
    /// the trailing end. Click position sets the value (5% grid).
    fn draw_slider(&self, p: &mut Painter, text: &TextRenderer, rect: Rect, frac: f32, pct: i64) {
        let t = &self.theme;
        let rtl = i18n::is_rtl();
        let value = format!("{pct}%");
        let vw = text.width(&value, 13.0);
        let track_w = (rect.width() - vw - 24.0).max(60.0);
        let track_x = if rtl {
            rect.right() - track_w
        } else {
            rect.left()
        };
        let track = Rect::new(track_x, rect.center().y - 3.0, track_w, 6.0);
        p.rounded_rect(track, 3.0, t.background);
        p.border(track, 3.0, 1.0, t.border);
        let fill_w = track_w * frac.clamp(0.0, 1.0);
        let fill_x = if rtl {
            track.right() - fill_w
        } else {
            track.left()
        };
        p.rounded_rect(Rect::new(fill_x, track.top(), fill_w, 6.0), 3.0, t.accent);
        let knob_x = if rtl {
            track.right() - fill_w
        } else {
            track.left() + fill_w
        };
        p.circle(Point::new(knob_x, rect.center().y), 9.0, t.accent);
        p.circle_border(Point::new(knob_x, rect.center().y), 9.0, 1.5, t.accent_text);
        text.draw(
            p,
            &value,
            if rtl { rect.left() } else { rect.right() - vw },
            rect.center().y + 4.5,
            13.0,
            t.text,
        );
    }
    /// One setting card: surface fill on the page background, hairline
    /// border, 8px radius (WinUI Settings card).
    fn draw_card(&self, p: &mut Painter, rect: Rect) {
        let t = &self.theme;
        p.rounded_rect(rect, 8.0, t.dialog_card());
        p.border(rect, 8.0, 1.0, t.border);
    }
    /// Label + optional muted note in the card's label column, vertically
    /// centred as a block whether or not a note is present.
    fn draw_row_label(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        card: Rect,
        label: &str,
        note: &str,
    ) {
        let t = &self.theme;
        let rtl = i18n::is_rtl();
        // Label column: left in LTR, right in RTL (controls mirror to
        // the opposite side via layout()).
        let align = |s: &str, size: f32| {
            if rtl {
                card.right() - CARD_PAD - text.width(s, size)
            } else {
                card.left() + CARD_PAD
            }
        };
        let label = text.fit(label, t.font_size, LABEL_W);
        if note.is_empty() {
            text.draw(
                p,
                &label,
                align(&label, t.font_size),
                card.center().y + t.font_size * 0.36,
                t.font_size,
                t.text,
            );
        } else {
            text.draw(
                p,
                &label,
                align(&label, t.font_size),
                card.center().y - 4.0,
                t.font_size,
                t.text,
            );
            let note = text.fit(note, 11.5, LABEL_W);
            text.draw(
                p,
                &note,
                align(&note, 11.5),
                card.center().y + 16.0,
                11.5,
                t.text_muted,
            );
        }
    }
    /// Lines inside an info card, inset by the card padding; the bool
    /// marks an emphasised (status) line vs muted body text.
    fn draw_card_lines(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        card: Rect,
        lines: &[(String, bool)],
        first_baseline: f32,
        pitch: f32,
    ) {
        let t = &self.theme;
        let rtl = i18n::is_rtl();
        for (i, (line, emphasised)) in lines.iter().enumerate() {
            let line = text.fit(line, 12.5, card.width() - CARD_PAD * 2.0);
            text.draw(
                p,
                &line,
                if rtl {
                    card.right() - CARD_PAD - text.width(&line, 12.5)
                } else {
                    card.left() + CARD_PAD
                },
                card.top() + first_baseline + i as f32 * pitch,
                12.5,
                if *emphasised { t.text } else { t.text_muted },
            );
        }
    }

    pub(crate) fn draw_settings(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(dlg) = &self.settings_dlg else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x4d00_0000));
        let trusted_count = self.nearby_net.trust.lock().unwrap().devices().len();
        let rtl = i18n::is_rtl();
        let (r, acts) = layout(
            dlg.section,
            w,
            h,
            trusted_count,
            rtl,
            shell_handlers_toggle_available(self.settings.shell_handlers),
        );
        // Right-align helper for RTL text (draw x is the left edge).
        let align = |s: &str, size: f32, left: f32, right: f32| {
            if rtl {
                right - text.width(s, size)
            } else {
                left
            }
        };
        // Dialog chrome: 8px radius (Win11 window), soft shadow, page
        // background with surface cards on top.
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 12.0),
            32.0,
            Color::from_argb_u32(0x4000_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        // Sidebar: rounded on the dialog's leading edge only (left in
        // LTR, right in RTL) — square off the divider side so the fill
        // does not eat the dialog corners.
        let sidebar_x = if rtl { r.right() - SIDEBAR_W } else { r.left() };
        p.rounded_rect(
            Rect::new(sidebar_x, r.top(), SIDEBAR_W, r.height()),
            8.0,
            t.background,
        );
        p.fill_rect(
            Rect::new(
                if rtl {
                    sidebar_x
                } else {
                    sidebar_x + SIDEBAR_W - 8.0
                },
                r.top(),
                8.0,
                r.height(),
            ),
            t.background,
        );
        p.fill_rect(
            Rect::new(
                if rtl {
                    sidebar_x - 1.0
                } else {
                    sidebar_x + SIDEBAR_W
                },
                r.top(),
                1.0,
                r.height(),
            ),
            t.border,
        );
        p.border(r, 8.0, 1.0, t.border);
        let title = i18n::t("settings.title");
        text.draw(
            p,
            &title,
            align(&title, 18.0, sidebar_x + 24.0, sidebar_x + SIDEBAR_W - 24.0),
            r.top() + 38.0,
            18.0,
            t.text,
        );
        let subtitle = if portable_mode() {
            i18n::t("settings.portable_mode")
        } else {
            i18n::t("settings.ctrl_comma")
        };
        text.draw(
            p,
            &subtitle,
            align(
                &subtitle,
                11.5,
                sidebar_x + 24.0,
                sidebar_x + SIDEBAR_W - 24.0,
            ),
            r.top() + 58.0,
            11.5,
            t.text_muted,
        );
        for (act, rect) in &acts {
            if let Act::Section(i) = act {
                let selected = *i == dlg.section;
                if selected {
                    p.rounded_rect(*rect, 6.0, t.surface_selected);
                    // WinUI navigation indicator bar (leading edge).
                    p.rounded_rect(
                        Rect::new(
                            if rtl { rect.right() - 3.0 } else { rect.left() },
                            rect.center().y - 10.0,
                            3.0,
                            20.0,
                        ),
                        1.5,
                        t.accent,
                    );
                } else {
                    self.draw_hover(
                        p,
                        *rect,
                        6.0,
                        format!("settings-section:{i}"),
                        rect.contains(self.hover),
                    );
                }
                let label = section_label(*i);
                text.draw(
                    p,
                    &label,
                    align(&label, t.font_size, rect.left() + 16.0, rect.right() - 16.0),
                    rect.center().y + t.font_size * 0.36,
                    t.font_size,
                    t.text,
                );
            }
            if *act == Act::Close {
                self.draw_hover(
                    p,
                    *rect,
                    6.0,
                    "settings-close".into(),
                    rect.contains(self.hover),
                );
                let tw = text.width("×", 16.0);
                text.draw(
                    p,
                    "×",
                    rect.center().x - tw / 2.0,
                    rect.center().y + 6.0,
                    16.0,
                    t.text_muted,
                );
            }
        }
        // Sidebar footer: two short lines that fit the 200px rail (the old
        // single line was clipped by the divider), above a hairline.
        p.fill_rect(
            Rect::new(sidebar_x + 24.0, r.bottom() - 56.0, SIDEBAR_W - 48.0, 1.0),
            t.border,
        );
        for (key, dy) in [("settings.saves_auto", 36.0), ("settings.esc_closes", 20.0)] {
            let line = i18n::t(key);
            text.draw(
                p,
                &line,
                align(&line, 11.5, sidebar_x + 24.0, sidebar_x + SIDEBAR_W - 24.0),
                r.bottom() - dy,
                11.5,
                t.text_muted,
            );
        }
        let (cx, cw) = content_geom(&r, rtl);
        let heading = section_label(dlg.section);
        text.draw(
            p,
            &heading,
            align(&heading, 22.0, cx, cx + cw),
            r.top() + 42.0,
            22.0,
            t.text,
        );
        let s = &self.settings;
        // Setting cards behind the rows of this section.
        let row_count = [9usize, 5, 3, 3, 6, 3, 7, 7, 7, 7, 7][dlg.section.min(10)];
        for i in 0..row_count {
            self.draw_card(p, card_rect(dlg.section, i, &r, rtl));
        }
        match dlg.section {
            0 => {
                let card = |i: usize| card_rect(0, i, &r, rtl);
                self.draw_row_label(
                    p,
                    text,
                    card(0),
                    &i18n::t("settings.theme"),
                    &i18n::t("settings.theme_sub"),
                );
                // Note names the current accent, e.g. "Blue · #0067C0".
                let accent_note = ACCENTS
                    .iter()
                    .find(|(_, hex)| s.accent_hex.eq_ignore_ascii_case(hex))
                    .map(|(name, hex)| format!("{} · {hex}", i18n::t(name)))
                    .unwrap_or_else(|| s.accent_hex.clone());
                self.draw_row_label(p, text, card(1), &i18n::t("settings.accent"), &accent_note);
                self.draw_row_label(
                    p,
                    text,
                    card(2),
                    &i18n::t("settings.density"),
                    &i18n::t("settings.density_sub"),
                );
                self.draw_row_label(p, text, card(3), &i18n::t("settings.font_size"), "");
                self.draw_row_label(
                    p,
                    text,
                    card(4),
                    &i18n::t("settings.ui_scale"),
                    &i18n::t("settings.ui_scale_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(5),
                    &i18n::t("settings.text_scale"),
                    &i18n::t("settings.text_scale_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(6),
                    &i18n::t("settings.preview_pane"),
                    "Ctrl+Shift+V",
                );
                self.draw_row_label(p, text, card(7), &i18n::t("settings.dual_pane"), "F6");
                self.draw_row_label(
                    p,
                    text,
                    card(8),
                    &i18n::t("settings.language"),
                    &i18n::t("settings.language_sub"),
                );
                // Font-size value centred between the stepper buttons,
                // preview text after them on the same baseline.
                // Control column mirrors in RTL: stepper at its right
                // end, preview text to its left, right-aligned.
                let kw = control_w(cw);
                let kx = if rtl { cx + CARD_PAD } else { control_x(cx) };
                let stepper_x = if rtl { kx + kw - 112.0 } else { kx };
                let cy = card(3).center().y;
                let value = format!("{}", s.font_size);
                let vw = text.width(&value, t.font_size + 1.0);
                text.draw(
                    p,
                    &value,
                    stepper_x + 56.0 - vw / 2.0,
                    cy + (t.font_size + 1.0) * 0.36,
                    t.font_size + 1.0,
                    t.text,
                );
                let preview = text.fit(&i18n::t("settings.font_preview"), t.font_size, kw - 128.0);
                text.draw(
                    p,
                    &preview,
                    align(&preview, t.font_size, kx + 128.0, stepper_x - 16.0),
                    cy + t.font_size * 0.36,
                    t.font_size,
                    t.text_muted,
                );
                for (act, rect) in &acts {
                    match act {
                        Act::Theme(pref) => {
                            let label = match pref {
                                ThemePref::Light => i18n::t("settings.light"),
                                ThemePref::Dark => i18n::t("settings.dark"),
                                ThemePref::Glass => i18n::t("settings.glass"),
                                ThemePref::System => i18n::t("common.system_pref"),
                            };
                            self.draw_segment(p, text, *rect, &label, s.theme_pref == *pref);
                        }
                        Act::Accent(i) => {
                            // Cell (hit rect) holds a 32px circle with its
                            // name fully below it: circle top+4..+36, name
                            // baseline +56, cell bottom +64.
                            let (name, hex) = ACCENTS[*i];
                            let color = Color::from_hex(hex).unwrap_or(t.accent);
                            let selected = s.accent_hex.eq_ignore_ascii_case(hex);
                            let center = Point::new(rect.center().x, rect.top() + 20.0);
                            p.circle(center, 16.0, color);
                            if selected {
                                p.circle_border(center, 20.0, 2.0, t.accent);
                                let tw = text.width("✓", 13.0);
                                text.draw(
                                    p,
                                    "✓",
                                    center.x - tw / 2.0,
                                    center.y + 5.0,
                                    13.0,
                                    Color::WHITE,
                                );
                            } else {
                                p.circle_border(center, 16.0, 1.0, t.text_muted.with_alpha(90));
                                if rect.contains(self.hover) {
                                    p.circle_border(center, 20.0, 1.5, t.text_muted);
                                }
                            }
                            let name = i18n::t(name);
                            let tw = text.width(&name, 11.0);
                            text.draw(
                                p,
                                &name,
                                rect.center().x - tw / 2.0,
                                rect.top() + 56.0,
                                11.0,
                                if selected { t.text } else { t.text_muted },
                            );
                        }
                        Act::Density(d) => {
                            let label = match d {
                                Density::Compact => i18n::t("settings.compact"),
                                Density::Comfortable => i18n::t("settings.comfortable"),
                                Density::Spacious => i18n::t("settings.spacious"),
                            };
                            self.draw_segment(p, text, *rect, &label, s.density == *d);
                        }
                        Act::FontDelta(d) => {
                            self.draw_segment(
                                p,
                                text,
                                *rect,
                                if *d < 0 { "−" } else { "+" },
                                false,
                            );
                        }
                        Act::UiScaleSlider => {
                            let cur = s.density_settings();
                            self.draw_slider(p, text, *rect, cur.ui_scale_frac(), s.ui_scale_pct);
                        }
                        Act::TextScaleSlider => {
                            let cur = s.density_settings();
                            self.draw_slider(
                                p,
                                text,
                                *rect,
                                cur.text_scale_frac(),
                                s.text_scale_pct,
                            );
                        }
                        Act::LanguageCycle => {
                            // Combo-box look: left-aligned value, chevron
                            // pinned to the right edge of the hit rect.
                            let label = if s.language == "system" {
                                format!(
                                    "{} ({})",
                                    i18n::t("common.system_pref"),
                                    i18n::locale().tag()
                                )
                            } else {
                                i18n::LANGUAGES
                                    .iter()
                                    .find(|(id, _)| *id == s.language)
                                    .map(|(_, name)| (*name).to_string())
                                    .unwrap_or_else(|| s.language.clone())
                            };
                            p.rounded_rect(*rect, 6.0, t.background);
                            p.border(*rect, 6.0, 1.0, t.border);
                            let size = (t.font_size - 1.0).min(13.5);
                            let label = text.fit(&label, size, rect.width() - 44.0);
                            text.draw(
                                p,
                                &label,
                                align(&label, size, rect.left() + 12.0, rect.right() - 12.0),
                                rect.center().y + size * 0.36,
                                size,
                                t.text,
                            );
                            let chevron = if rtl { "‹" } else { "›" };
                            let tw = text.width(chevron, 16.0);
                            text.draw(
                                p,
                                chevron,
                                if rtl {
                                    rect.left() + 12.0
                                } else {
                                    rect.right() - 12.0 - tw
                                },
                                rect.center().y + 6.0,
                                16.0,
                                t.text_muted,
                            );
                        }
                        Act::TogglePreview => self.draw_toggle(p, *rect, self.preview_open),
                        Act::ToggleDual => self.draw_toggle(p, *rect, self.dual),
                        _ => {}
                    }
                }
            }
            1 => {
                let card = |i: usize| card_rect(1, i, &r, rtl);
                self.draw_row_label(p, text, card(0), &i18n::t("settings.show_hidden"), "Ctrl+H");
                self.draw_row_label(
                    p,
                    text,
                    card(1),
                    &i18n::t("settings.confirm_delete"),
                    &i18n::t("settings.confirm_delete_sub"),
                );
                self.draw_row_label(p, text, card(2), &i18n::t("settings.open_with"), "");
                self.draw_row_label(
                    p,
                    text,
                    card(3),
                    &i18n::t("settings.verify_copies"),
                    &i18n::t("settings.verify_copies_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(4),
                    &i18n::t("settings.reduce_motion"),
                    &i18n::t("settings.reduce_motion_sub"),
                );
                let info = Rect::new(cx, row_top(1, 5, &r), cw, 88.0);
                self.draw_card(p, info);
                self.draw_card_lines(
                    p,
                    text,
                    info,
                    &[
                        (
                            if s.single_click {
                                i18n::t("settings.single_click_note")
                            } else {
                                i18n::t("settings.double_click_note")
                            },
                            true,
                        ),
                        (i18n::t("settings.behavior_hint"), false),
                    ],
                    36.0,
                    24.0,
                );
                for (act, rect) in &acts {
                    match act {
                        Act::ToggleHidden => self.draw_toggle(p, *rect, self.show_hidden),
                        Act::ToggleConfirm => self.draw_toggle(p, *rect, s.confirm_delete),
                        Act::ToggleVerify => self.draw_toggle(p, *rect, s.verify_copies),
                        Act::ToggleReduceMotion => self.draw_toggle(p, *rect, s.reduce_motion),
                        Act::ClickMode(single) => self.draw_segment(
                            p,
                            text,
                            *rect,
                            &if *single {
                                i18n::t("settings.single_click")
                            } else {
                                i18n::t("settings.double_click")
                            },
                            s.single_click == *single,
                        ),
                        _ => {}
                    }
                }
            }
            2 => {
                let card = |i: usize| card_rect(2, i, &r, rtl);
                self.draw_row_label(
                    p,
                    text,
                    card(0),
                    &i18n::t("settings.device_name"),
                    &i18n::t("settings.device_name_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(1),
                    &i18n::t("settings.visibility"),
                    &i18n::t("settings.visibility_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(2),
                    &i18n::t("settings.receive_folder"),
                    &i18n::t("settings.receive_folder_sub"),
                );
                let note = match s.visibility {
                    Visibility::Everyone => i18n::t("settings.vis_everyone_note"),
                    Visibility::Trusted => i18n::t("settings.vis_trusted_note"),
                    Visibility::Hidden => i18n::t("settings.vis_hidden_note"),
                };
                let note = text.fit(&note, 12.5, cw);
                text.draw(
                    p,
                    &note,
                    align(&note, 12.5, cx, cx + cw),
                    row_top(2, 3, &r) + 20.0,
                    12.5,
                    t.text_muted,
                );
                let fingerprint = i18n::tf(
                    "settings.key_fingerprint",
                    &[("fingerprint", &self.nearby_net.identity.fingerprint())],
                );
                text.draw(
                    p,
                    &fingerprint,
                    align(&fingerprint, 12.5, cx, cx + cw),
                    row_top(2, 3, &r) + 42.0,
                    12.5,
                    t.text_muted,
                );
                // Trusted devices (TOFU pins) with auto-accept + remove,
                // grouped in one card with hairline row dividers.
                let devices: Vec<_> = self.nearby_net.trust.lock().unwrap().devices().to_vec();
                let trusted_heading = i18n::t("settings.trusted_devices");
                text.draw(
                    p,
                    &trusted_heading,
                    align(&trusted_heading, t.font_size, cx, cx + cw),
                    trusted_row_top(&r, 0) - 16.0,
                    t.font_size,
                    t.text,
                );
                let shown = devices.len().min(TRUSTED_SHOWN);
                let trusted_card = Rect::new(
                    cx,
                    trusted_row_top(&r, 0),
                    cw,
                    TRUSTED_ROW_H * shown.max(1) as f32,
                );
                self.draw_card(p, trusted_card);
                if devices.is_empty() {
                    let empty = i18n::t("settings.no_trusted");
                    text.draw(
                        p,
                        &empty,
                        align(&empty, 12.5, cx + CARD_PAD, cx + cw - CARD_PAD),
                        trusted_card.center().y + 5.0,
                        12.5,
                        t.text_muted,
                    );
                }
                for (i, device) in devices.iter().take(TRUSTED_SHOWN).enumerate() {
                    let y = trusted_row_top(&r, i);
                    if i > 0 {
                        p.fill_rect(
                            Rect::new(cx + CARD_PAD, y, cw - CARD_PAD * 2.0, 1.0),
                            t.border,
                        );
                    }
                    // Same geometry as layout(): toggle, then Remove
                    // (mirrored to the left in RTL, label on the right).
                    let toggle_x = if rtl {
                        cx + CARD_PAD + 112.0 + 16.0
                    } else {
                        cx + cw - CARD_PAD - 112.0 - 16.0 - TOGGLE_W
                    };
                    let auto_label = i18n::t("settings.auto_accept");
                    let auto_w = text.width(&auto_label, 12.0);
                    let label = i18n::tf(
                        "settings.device_key",
                        &[
                            ("name", &device.name),
                            ("fingerprint", &device.fingerprint()),
                        ],
                    );
                    let label_room = if rtl {
                        (cx + cw - CARD_PAD - (toggle_x + TOGGLE_W + 8.0 + auto_w + 16.0)).max(40.0)
                    } else {
                        (toggle_x - 8.0 - auto_w - 16.0 - (cx + CARD_PAD)).max(40.0)
                    };
                    let label = text.fit(&label, 13.0, label_room);
                    text.draw(
                        p,
                        &label,
                        align(&label, 13.0, cx + CARD_PAD, cx + cw - CARD_PAD),
                        y + TRUSTED_ROW_H / 2.0 + 5.0,
                        13.0,
                        t.text,
                    );
                    text.draw(
                        p,
                        &auto_label,
                        if rtl {
                            toggle_x + TOGGLE_W + 8.0
                        } else {
                            toggle_x - 8.0 - auto_w
                        },
                        y + TRUSTED_ROW_H / 2.0 + 4.0,
                        12.0,
                        t.text_muted,
                    );
                }
                if devices.len() > TRUSTED_SHOWN {
                    let more = i18n::tf(
                        "common.more",
                        &[(
                            "count",
                            &i18n::fmt_int((devices.len() - TRUSTED_SHOWN) as i64),
                        )],
                    );
                    text.draw(
                        p,
                        &more,
                        align(&more, 12.0, cx, cx + cw),
                        trusted_card.bottom() + 20.0,
                        12.0,
                        t.text_muted,
                    );
                }
                for (act, rect) in &acts {
                    match act {
                        Act::TrustAuto(i) => {
                            if let Some(device) = devices.get(*i) {
                                self.draw_toggle(p, *rect, device.auto_accept);
                            }
                        }
                        Act::TrustRemove(_) => {
                            self.draw_segment(p, text, *rect, &i18n::t("settings.remove"), false)
                        }
                        Act::Field(which) => {
                            let field = match which {
                                SettingsField::DeviceName => &dlg.device_name,
                                SettingsField::ReceiveFolder => &dlg.receive_folder,
                                _ => continue,
                            };
                            self.draw_field(p, text, *rect, field, dlg.focus == Some(*which));
                        }
                        Act::Visibility(v) => {
                            let label = match v {
                                Visibility::Everyone => i18n::t("settings.everyone"),
                                Visibility::Trusted => i18n::t("settings.trusted_only"),
                                Visibility::Hidden => i18n::t("settings.hidden_vis"),
                            };
                            self.draw_segment(p, text, *rect, &label, s.visibility == *v);
                        }
                        _ => {}
                    }
                }
            }
            3 => {
                let card = |i: usize| card_rect(3, i, &r, rtl);
                self.draw_row_label(
                    p,
                    text,
                    card(0),
                    &i18n::t("settings.index_roots"),
                    &i18n::t("settings.index_roots_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(1),
                    &i18n::t("settings.exclusions"),
                    &i18n::t("settings.exclusions_sub"),
                );
                self.draw_row_label(p, text, card(2), &i18n::t("settings.rebuild_index"), "");
                let info = Rect::new(cx, row_top(3, 3, &r), cw, 104.0);
                self.draw_card(p, info);
                self.draw_card_lines(
                    p,
                    text,
                    info,
                    &[
                        (i18n::t("settings.index_note"), false),
                        (self.index_status.clone(), true),
                        (
                            i18n::tf(
                                "settings.index_file",
                                &[("path", &index_path().display().to_string())],
                            ),
                            false,
                        ),
                    ],
                    32.0,
                    24.0,
                );
                for (act, rect) in &acts {
                    match act {
                        Act::Field(which) => {
                            let field = match which {
                                SettingsField::IndexRoots => &dlg.index_roots,
                                SettingsField::IndexExclusions => &dlg.index_exclusions,
                                _ => continue,
                            };
                            self.draw_field(p, text, *rect, field, dlg.focus == Some(*which));
                        }
                        Act::Reindex => self.draw_segment(
                            p,
                            text,
                            *rect,
                            &i18n::t("settings.apply_reindex"),
                            true,
                        ),
                        _ => {}
                    }
                }
            }
            4 => {
                let card = |i: usize| card_rect(4, i, &r, rtl);
                self.draw_row_label(
                    p,
                    text,
                    card(0),
                    &i18n::t("settings.default_fm"),
                    &i18n::t("settings.default_fm_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(1),
                    &i18n::t("settings.context_menus"),
                    &if cfg!(windows) {
                        i18n::t("settings.context_menus_win")
                    } else {
                        "Nautilus / Dolphin / Nemo".to_string()
                    },
                );
                self.draw_row_label(
                    p,
                    text,
                    card(2),
                    &i18n::t("settings.thumbnail_preview"),
                    &if cfg!(windows) {
                        i18n::t("settings.thumbnail_dll")
                    } else {
                        i18n::t("settings.windows_only")
                    },
                );
                self.draw_row_label(
                    p,
                    text,
                    card(3),
                    &i18n::t("settings.gpu"),
                    &i18n::t("settings.gpu_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(4),
                    &i18n::t("settings.smb_signing"),
                    &i18n::t("settings.smb_signing_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(5),
                    &i18n::t("settings.smb_encryption"),
                    &i18n::t("settings.smb_encryption_sub"),
                );
                let info = Rect::new(cx, row_top(4, 6, &r), cw, 88.0);
                self.draw_card(p, info);
                let explanation: Vec<String> = if cfg!(windows) {
                    vec![
                        i18n::t("settings.shell_win_1"),
                        i18n::t("settings.shell_win_2"),
                    ]
                } else {
                    vec![
                        i18n::t("settings.shell_unix_1"),
                        i18n::t("settings.shell_unix_2"),
                    ]
                };
                let mut lines: Vec<(String, bool)> = vec![(dlg.shell_status.clone(), true)];
                lines.extend(explanation.into_iter().map(|l| (l, false)));
                lines.push((i18n::t("settings.shell_headless"), false));
                lines.push((
                    crabby_core::shell_extension_summary(crabby_core::ShellOs::current()),
                    false,
                ));
                self.draw_card_lines(p, text, info, &lines, 24.0, 20.0);
                for (act, rect) in &acts {
                    match act {
                        Act::ToggleShellDefault => self.draw_toggle(p, *rect, s.shell_default),
                        Act::ToggleSmbSigning => self.draw_toggle(p, *rect, s.smb_require_signing),
                        Act::ToggleSmbEncryption => {
                            self.draw_toggle(p, *rect, s.smb_require_encryption)
                        }
                        Act::ToggleShellMenus => self.draw_toggle(p, *rect, s.shell_context_menus),
                        Act::ToggleShellHandlers => self.draw_toggle(p, *rect, s.shell_handlers),
                        Act::GpuMode(mode) => {
                            let label = match mode {
                                crate::gpu_present::GpuMode::Auto => i18n::t("common.auto"),
                                crate::gpu_present::GpuMode::On => i18n::t("common.on"),
                                crate::gpu_present::GpuMode::Off => i18n::t("common.off"),
                            };
                            self.draw_segment(p, text, *rect, &label, s.gpu_mode == *mode);
                        }
                        _ => {}
                    }
                }
            }
            6..=10 => self.draw_depth_section(p, text, &r, &acts, rtl),
            _ => {
                // Update controls (rows 0-2), then status + info card.
                let card = |i: usize| card_rect(5, i, &r, rtl);
                self.draw_row_label(
                    p,
                    text,
                    card(0),
                    &i18n::t("settings.check_startup"),
                    &i18n::t("settings.check_startup_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(1),
                    &i18n::t("settings.update_server"),
                    &i18n::t("settings.update_server_sub"),
                );
                self.draw_row_label(
                    p,
                    text,
                    card(2),
                    &i18n::tf(
                        "settings.version",
                        &[("version", env!("CARGO_PKG_VERSION"))],
                    ),
                    "",
                );
                for (act, rect) in &acts {
                    match act {
                        Act::ToggleUpdateCheck => {
                            self.draw_toggle(p, *rect, s.update_check_on_startup)
                        }
                        Act::Field(SettingsField::UpdateUrl) => {
                            self.draw_field(
                                p,
                                text,
                                *rect,
                                &dlg.update_url,
                                dlg.focus == Some(SettingsField::UpdateUrl),
                            );
                        }
                        Act::CheckUpdates => {
                            self.draw_segment(
                                p,
                                text,
                                *rect,
                                &if self.update.busy {
                                    i18n::t("settings.checking")
                                } else {
                                    i18n::t("settings.check_updates")
                                },
                                true,
                            );
                        }
                        _ => {}
                    }
                }
                let info = Rect::new(cx, row_top(5, 3, &r), cw, 256.0);
                self.draw_card(p, info);
                let mut lines: Vec<(String, bool)> = vec![(self.update.status.clone(), true)];
                lines.extend(
                    [
                        "Crabby Files — crabbyfiles.com".to_string(),
                        i18n::t("settings.about_tagline"),
                        i18n::tf(
                            "settings.about_settings_path",
                            &[("path", &settings_path().display().to_string())],
                        ),
                        i18n::tf(
                            "settings.about_data_path",
                            &[("path", &data_dir().display().to_string())],
                        ),
                        if portable_mode() {
                            i18n::t("settings.portable_on")
                        } else {
                            i18n::t("settings.portable_off")
                        },
                        i18n::t("settings.about_built"),
                        i18n::t("settings.about_privacy_1"),
                        i18n::t("settings.about_privacy_2"),
                        i18n::tf(
                            "settings.about_crash",
                            &[("path", &crash_dir().display().to_string())],
                        ),
                        i18n::t("settings.about_license"),
                    ]
                    .into_iter()
                    .map(|l| (l, false)),
                );
                self.draw_card_lines(p, text, info, &lines, 30.0, 22.0);
            }
        }
    }

    // ---- depth pages (Display/Power/Privacy/Accessibility/Recovery) --
    fn depth_status(&mut self, msg: String) {
        if let Some(dlg) = &mut self.settings_dlg {
            dlg.depth_status = msg;
        }
    }
    fn depth_toggle(&mut self, id: u8) {
        let s = &mut self.settings;
        match id {
            63 => s.night_light = !s.night_light,
            64 => s.hdr_pref = !s.hdr_pref,
            66 => s.adaptive_brightness = !s.adaptive_brightness,
            75 => s.battery_saver_on = !s.battery_saver_on,
            81 => s.diagnostics = !s.diagnostics,
            82 => s.activity_history = !s.activity_history,
            92 => s.high_contrast = !s.high_contrast,
            93 => s.focus_highlight = !s.focus_highlight,
            94 => s.reduce_motion = !s.reduce_motion,
            95 => s.captions = !s.captions,
            96 => s.large_pointer = !s.large_pointer,
            97 => s.sticky_keys = !s.sticky_keys,
            98 => s.slow_keys = !s.slow_keys,
            99 => s.bounce_keys = !s.bounce_keys,
            101 => s.auto_backup = !s.auto_backup,
            _ => {}
        }
        if id == 94 {
            self.apply_reduce_motion();
        }
        // High contrast / focus highlight / large pointer take
        // effect immediately, not on next launch.
        if matches!(id, 92 | 93 | 96 | 97 | 98 | 99) {
            self.apply_appearance();
            self.sync_a11y_surface();
        }
    }
    fn depth_segment(&mut self, id: u8, k: u8) {
        let s = &mut self.settings;
        let perm = ["ask", "allow", "deny"][k.min(2) as usize];
        match id {
            71 => s.power_mode = ["saver", "balanced", "performance"][k.min(2) as usize].into(),
            73 => s.screen_off_min = [5, 15, 30, 0][k.min(3) as usize],
            74 => s.sleep_min = [15, 30, 60, 0][k.min(3) as usize],
            83 => s.perm_camera = perm.into(),
            84 => s.perm_microphone = perm.into(),
            85 => s.perm_location = perm.into(),
            _ => {}
        }
    }
    fn depth_slider(&mut self, id: u8, frac: f32) {
        let pct = (frac * 100.0).round() as i64;
        match id {
            61 => {
                self.settings.brightness_pct = pct.clamp(5, 100);
                let msg = match depth::apply_brightness(&depth::sysfs_root(), pct) {
                    Ok(m) | Err(m) => m,
                };
                self.depth_status(msg);
                if let Some(dlg) = &mut self.settings_dlg {
                    dlg.depth = depth::probe();
                }
            }
            62 => {
                // UI scale 75-200% (same model as Appearance).
                let v = 75 + (frac * 125.0 / 5.0).round() as i64 * 5;
                self.settings.ui_scale_pct = v.clamp(75, 200);
                self.apply_appearance();
            }
            72 => self.settings.battery_saver_pct = pct.clamp(5, 95),
            91 => {
                let v = 80 + (frac * 145.0 / 5.0).round() as i64 * 5;
                self.settings.text_scale_pct = v.clamp(80, 225);
                self.apply_appearance();
            }
            _ => {}
        }
    }
    fn depth_action(&mut self, id: u8) {
        match id {
            65 | 76 => {
                if let Some(dlg) = &mut self.settings_dlg {
                    dlg.depth = depth::probe();
                }
                self.depth_status("Refreshed from the OS just now.".into());
            }
            86 => self.depth_status(format!(
                "Permissions live in {} — nothing leaves this device.",
                settings_path().display()
            )),
            102 => {
                // Recovery snapshot: copy of settings + manifest,
                // only under the Crabby config dir.
                self.sync_settings_fields();
                self.save_settings();
                let dir = config_dir().join("recovery");
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let dest = dir.join(format!("snapshot-{secs}.toml"));
                let msg = std::fs::create_dir_all(&dir)
                    .and_then(|_| std::fs::copy(settings_path(), &dest))
                    .map(|_| format!("Snapshot saved: {}", dest.display()))
                    .unwrap_or_else(|e| format!("Snapshot failed: {e}"));
                self.depth_status(msg);
            }
            103 => {
                self.sync_settings_fields();
                self.save_settings();
                let dest = config_dir().join("settings-export.toml");
                let msg = std::fs::copy(settings_path(), &dest)
                    .map(|_| format!("Exported to {}", dest.display()))
                    .unwrap_or_else(|e| format!("Export failed: {e}"));
                self.depth_status(msg);
            }
            104 => {
                self.sync_settings_fields();
                self.save_settings();
                self.check_for_updates(true);
            }
            105 => {
                let n = depth::count_files(&crash_dir());
                self.depth_status(format!(
                    "{n} crash report(s) in {} — kept locally, never uploaded.",
                    crash_dir().display()
                ));
            }
            106 => {
                let armed = self
                    .settings_dlg
                    .as_ref()
                    .map(|d| d.reset_armed)
                    .unwrap_or(false);
                if !armed {
                    if let Some(dlg) = &mut self.settings_dlg {
                        dlg.reset_armed = true;
                    }
                    self.depth_status(
                        "Click again to reset Display/Power/Privacy/Accessibility/Recovery preferences."
                            .into(),
                    );
                    return;
                }
                let d = AppSettings::default();
                let s = &mut self.settings;
                s.brightness_pct = d.brightness_pct;
                s.night_light = d.night_light;
                s.hdr_pref = d.hdr_pref;
                s.adaptive_brightness = d.adaptive_brightness;
                s.power_mode = d.power_mode;
                s.battery_saver_pct = d.battery_saver_pct;
                s.battery_saver_on = d.battery_saver_on;
                s.screen_off_min = d.screen_off_min;
                s.sleep_min = d.sleep_min;
                s.diagnostics = d.diagnostics;
                s.activity_history = d.activity_history;
                s.perm_camera = d.perm_camera;
                s.perm_microphone = d.perm_microphone;
                s.perm_location = d.perm_location;
                s.high_contrast = d.high_contrast;
                s.focus_highlight = d.focus_highlight;
                s.captions = d.captions;
                s.large_pointer = d.large_pointer;
                s.sticky_keys = d.sticky_keys;
                s.slow_keys = d.slow_keys;
                s.slow_keys_delay_ms = d.slow_keys_delay_ms;
                s.bounce_keys = d.bounce_keys;
                s.bounce_keys_window_ms = d.bounce_keys_window_ms;
                s.auto_backup = d.auto_backup;
                if let Some(dlg) = &mut self.settings_dlg {
                    dlg.reset_armed = false;
                }
                self.save_settings();
                self.depth_status("Depth-page preferences reset to defaults.".into());
                return;
            }
            _ => {}
        }
        self.save_settings();
    }

    fn depth_toggle_value(&self, id: u8) -> bool {
        let s = &self.settings;
        match id {
            63 => s.night_light,
            64 => s.hdr_pref,
            66 => s.adaptive_brightness,
            75 => s.battery_saver_on,
            81 => s.diagnostics,
            82 => s.activity_history,
            92 => s.high_contrast,
            93 => s.focus_highlight,
            94 => s.reduce_motion,
            95 => s.captions,
            96 => s.large_pointer,
            97 => s.sticky_keys,
            98 => s.slow_keys,
            99 => s.bounce_keys,
            101 => s.auto_backup,
            _ => false,
        }
    }
    fn depth_seg_labels(&self, id: u8) -> (Vec<&'static str>, usize) {
        let s = &self.settings;
        let perm_idx = |v: &str| {
            ["ask", "allow", "deny"]
                .iter()
                .position(|x| *x == v)
                .unwrap_or(0)
        };
        match id {
            71 => (
                vec!["Saver", "Balanced", "Performance"],
                ["saver", "balanced", "performance"]
                    .iter()
                    .position(|x| *x == s.power_mode)
                    .unwrap_or(1),
            ),
            73 => (
                vec!["5 min", "15 min", "30 min", "Never"],
                [5, 15, 30, 0]
                    .iter()
                    .position(|x| *x == s.screen_off_min)
                    .unwrap_or(1),
            ),
            74 => (
                vec!["15 min", "30 min", "1 hour", "Never"],
                [15, 30, 60, 0]
                    .iter()
                    .position(|x| *x == s.sleep_min)
                    .unwrap_or(1),
            ),
            83 => (vec!["Ask", "Allow", "Deny"], perm_idx(&s.perm_camera)),
            84 => (vec!["Ask", "Allow", "Deny"], perm_idx(&s.perm_microphone)),
            85 => (vec!["Ask", "Allow", "Deny"], perm_idx(&s.perm_location)),
            _ => (vec![], 0),
        }
    }
    fn depth_slider_value(&self, id: u8) -> (f32, i64) {
        let s = &self.settings;
        match id {
            61 => (s.brightness_pct as f32 / 100.0, s.brightness_pct),
            62 => ((s.ui_scale_pct - 75) as f32 / 125.0, s.ui_scale_pct),
            72 => (s.battery_saver_pct as f32 / 100.0, s.battery_saver_pct),
            91 => ((s.text_scale_pct - 80) as f32 / 145.0, s.text_scale_pct),
            _ => (0.0, 0),
        }
    }

    /// Hero + rows for sections 6..=10. All values come from the
    /// probe snapshot taken when Settings opened (Refresh re-probes);
    /// missing hardware is stated, never invented.
    fn draw_depth_section(
        &self,
        p: &mut Painter,
        text: &TextRenderer,
        r: &Rect,
        acts: &[(Act, Rect)],
        rtl: bool,
    ) {
        let Some(dlg) = &self.settings_dlg else {
            return;
        };
        let t = &self.theme;
        let s = &self.settings;
        let d = &dlg.depth;
        let section = dlg.section;
        let (cx, cw) = content_geom(r, rtl);
        let card = |i: usize| card_rect(section, i, r, rtl);
        // Hero card with accent spine + status pill.
        let hero = card(0);
        p.rounded_rect(
            Rect::new(
                if rtl { hero.right() - 6.0 } else { hero.left() },
                hero.top() + 12.0,
                6.0,
                hero.height() - 24.0,
            ),
            3.0,
            t.accent,
        );
        let bat = d.power.batteries.first();
        let conn = d.display.connectors.iter().find(|c| c.connected);
        let (title, sub1, sub2, pill): (String, String, String, String) = match section {
            6 => (
                conn.map(|c| {
                    format!(
                        "{} · {}",
                        c.name
                            .split_once('-')
                            .map(|(_, rest)| rest)
                            .unwrap_or(&c.name),
                        c.preferred_mode().unwrap_or("mode unknown")
                    )
                })
                .unwrap_or_else(|| "No connected display reported".into()),
                format!(
                    "{} connector(s) · max {} · session {} {}",
                    d.display.connectors.len(),
                    conn.and_then(|c| c.max_refresh_mode()).unwrap_or("—"),
                    d.display.session_type,
                    if d.display.desktop.is_empty() {
                        String::new()
                    } else {
                        format!("· {}", d.display.desktop)
                    }
                ),
                d.display
                    .backlights
                    .first()
                    .map(|b| {
                        format!(
                            "Backlight {} at {}%{}",
                            b.name,
                            b.pct(),
                            if b.writable {
                                " (writable)"
                            } else {
                                " (read-only for your user)"
                            }
                        )
                    })
                    .unwrap_or_else(|| "No backlight device (desktop / VM)".into()),
                format!("{}% scale", s.ui_scale_pct),
            ),
            7 => (
                bat.map(|b| {
                    format!(
                        "{}% · {}",
                        b.capacity_pct
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "?".into()),
                        b.status
                    )
                })
                .unwrap_or_else(|| "No battery detected".into()),
                bat.map(|b| {
                    let mut parts = vec![];
                    if let Some(m) = b.minutes_remaining() {
                        parts.push(format!(
                            "{} {}",
                            depth::fmt_minutes(m),
                            if b.status == "Charging" {
                                "to full"
                            } else {
                                "remaining"
                            }
                        ));
                    }
                    if let Some(h) = b.health_pct() {
                        parts.push(format!("health {h}% of design"));
                    }
                    if let Some(c) = b.cycle_count {
                        parts.push(format!("{c} cycles"));
                    }
                    if parts.is_empty() {
                        "Battery present; no estimate reported".into()
                    } else {
                        parts.join(" · ")
                    }
                })
                .unwrap_or_else(|| "Desktop / VM power — preferences still apply to Crabby".into()),
                match d.power.ac_online {
                    Some(true) => format!("Plugged in ({})", d.power.ac_name),
                    Some(false) => "On battery".into(),
                    None => "AC state not reported".into(),
                },
                s.power_mode.clone(),
            ),
            8 => (
                "No telemetry. Ever.".into(),
                "CrabbyFiles sends nothing home; diagnostics stay off unless you turn them on."
                    .into(),
                format!(
                    "Camera {} · Microphone {} · Location {}",
                    s.perm_camera, s.perm_microphone, s.perm_location
                ),
                "Local only".into(),
            ),
            9 => (
                format!("Text at {}%", s.text_scale_pct),
                format!(
                    "Reduce motion {} · High contrast {} · Captions {}",
                    if s.reduce_motion { "on" } else { "off" },
                    if s.high_contrast { "on" } else { "off" },
                    if s.captions { "on" } else { "off" }
                ),
                "Preferences apply across Crabby apps; OS-wide settings stay in your OS.".into(),
                if s.focus_highlight {
                    "Focus ring on"
                } else {
                    "Focus ring off"
                }
                .into(),
            ),
            _ => (
                if d.system.os_name.is_empty() {
                    "This device".into()
                } else {
                    d.system.os_name.clone()
                },
                format!(
                    "{} · {} CPU · {} RAM ({} free)",
                    if d.system.kernel.is_empty() {
                        "kernel unknown".into()
                    } else {
                        format!("kernel {}", d.system.kernel)
                    },
                    if d.system.cpu_model.is_empty() {
                        d.system.cpu_count.to_string()
                    } else {
                        format!("{}x {}", d.system.cpu_count, d.system.cpu_model)
                    },
                    depth::fmt_gb(d.system.mem_total_kb),
                    depth::fmt_gb(d.system.mem_available_kb)
                ),
                format!(
                    "Uptime {} · load {} · {} mounts · {} snapshots · {} crash report(s)",
                    depth::fmt_uptime(d.system.uptime_secs),
                    if d.system.load1.is_empty() {
                        "—"
                    } else {
                        &d.system.load1
                    },
                    d.system.mounts,
                    depth::count_files(&config_dir().join("recovery")),
                    depth::count_files(&crash_dir())
                ),
                if s.auto_backup {
                    "Auto-backup on"
                } else {
                    "Auto-backup off"
                }
                .into(),
            ),
        };
        let hx = if rtl {
            cx + CARD_PAD
        } else {
            cx + CARD_PAD + 14.0
        };
        let title_fit = text.fit(&title, 19.0, cw - 190.0);
        text.draw(
            p,
            &title_fit,
            if rtl {
                cx + cw - CARD_PAD - 14.0 - text.width(&title_fit, 19.0)
            } else {
                hx
            },
            hero.top() + 34.0,
            19.0,
            t.text,
        );
        for (i, line) in [&sub1, &sub2].iter().enumerate() {
            let line = text.fit(line, 12.0, cw - 190.0);
            text.draw(
                p,
                &line,
                if rtl {
                    cx + cw - CARD_PAD - 14.0 - text.width(&line, 12.0)
                } else {
                    hx
                },
                hero.top() + 58.0 + i as f32 * 20.0,
                12.0,
                t.text_muted,
            );
        }
        // Status pill (trailing side).
        let pill_w = text.width(&pill, 12.0) + 28.0;
        let pill_rect = Rect::new(
            if rtl {
                cx + CARD_PAD
            } else {
                cx + cw - CARD_PAD - pill_w
            },
            hero.center().y - 15.0,
            pill_w,
            30.0,
        );
        p.rounded_rect(pill_rect, 15.0, t.accent);
        text.draw(
            p,
            &pill,
            pill_rect.center().x - text.width(&pill, 12.0) / 2.0,
            pill_rect.center().y + 4.5,
            12.0,
            t.accent_text,
        );
        // Row labels.
        let rows: &[(&str, &str)] = match section {
            6 => &[
                ("Brightness", "If backlight is writable"),
                ("Display scale", "75–200%, all Crabby apps"),
                ("Night light", "Warm tint preference"),
                ("HDR", "OS support required"),
                ("Displays", "Re-read display devices"),
                ("Adaptive brightness", "Ambient sensor if present"),
            ],
            7 => &[
                ("Power mode", "Background work budget"),
                ("Battery saver at", "Engage saver below this"),
                ("Turn screen off", "Crabby shell preference"),
                ("Sleep", "Crabby shell preference"),
                ("Battery saver", "Reduce background indexing"),
                ("Battery", "Re-read power supplies"),
            ],
            8 => &[
                ("Diagnostics", "Off: nothing collected"),
                ("Activity history", "Recent files, local only"),
                ("Camera", "Apps must ask first"),
                ("Microphone", "Apps must ask first"),
                ("Location", "Apps must ask first"),
                ("Permissions store", "Where these choices live"),
            ],
            9 => &[
                ("Text size", "80–225%, text only"),
                ("High contrast", "Stronger borders, focus"),
                ("Focus highlight", "Keyboard focus ring"),
                ("Reduce motion", "Instant states, no fades"),
                ("Captions", "Captions in media apps"),
                ("Large pointer", "Bigger cursor in apps"),
                ("Sticky keys", "Tap Ctrl/Shift/Alt, then the key"),
                ("Slow keys", "Hold a key 500 ms to register"),
                ("Bounce keys", "Ignore fast repeats of a key"),
            ],
            _ => &[
                ("Auto-backup settings", "Snapshot before update"),
                ("Recovery snapshot", "Copy settings locally"),
                ("Export settings", "settings-export.toml"),
                ("Check for updates", "Manual only, not silent"),
                ("Crash reports", "Local count + location"),
                ("Reset these pages", "Reset to defaults"),
            ],
        };
        for (j, (label, note)) in rows.iter().enumerate() {
            self.draw_row_label(p, text, card(j + 1), label, note);
        }
        // Controls.
        for (act, rect) in acts {
            match act {
                Act::DepthToggle(id) => self.draw_toggle(p, *rect, self.depth_toggle_value(*id)),
                Act::DepthSeg(id, k) => {
                    let (labels, sel) = self.depth_seg_labels(*id);
                    if let Some(label) = labels.get(*k as usize) {
                        self.draw_segment(p, text, *rect, label, sel == *k as usize);
                    }
                }
                Act::DepthSlider(id) => {
                    let (frac, pct) = self.depth_slider_value(*id);
                    self.draw_slider(p, text, *rect, frac, pct);
                }
                Act::DepthAction(id) => {
                    let label = match id {
                        65 | 76 => "Refresh",
                        86 => "Show path",
                        102 => "Create snapshot",
                        103 => "Export",
                        104 => "Check now",
                        105 => "Show reports",
                        106 => {
                            if dlg.reset_armed {
                                "Click again to reset"
                            } else {
                                "Reset…"
                            }
                        }
                        _ => "Open",
                    };
                    self.draw_segment(p, text, *rect, label, *id == 106 && dlg.reset_armed);
                }
                _ => {}
            }
        }
        // Footer: backend honesty + last action status.
        let footer_y = row_top(section, rows.len() + 1, r) + 6.0;
        let backend = if d.fixture {
            format!("{} · fixture data (CRABBY_SYSFS_ROOT)", d.platform_label)
        } else {
            d.platform_label.to_string()
        };
        let backend = text.fit(&backend, 11.5, cw);
        text.draw(
            p,
            &backend,
            if rtl {
                cx + cw - text.width(&backend, 11.5)
            } else {
                cx
            },
            footer_y,
            11.5,
            t.text_muted,
        );
        if !dlg.depth_status.is_empty() {
            let st = text.fit(&dlg.depth_status, 11.5, cw);
            text.draw(
                p,
                &st,
                if rtl {
                    cx + cw - text.width(&st, 11.5)
                } else {
                    cx
                },
                footer_y + 20.0,
                11.5,
                t.accent,
            );
        }
    }

    // ---- confirm-delete dialog ------------------------------------------
    pub(crate) fn draw_confirm_delete(&self, p: &mut Painter, text: &TextRenderer, w: f32, h: f32) {
        let Some(paths) = &self.confirm_delete else {
            return;
        };
        let t = &self.theme;
        p.fill_rect(Rect::new(0.0, 0.0, w, h), Color::from_argb_u32(0x4d00_0000));
        let (bw, bh) = (460.0f32.min(w - 32.0), 210.0);
        let r = Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh);
        p.shadow(
            r,
            8.0,
            Point::new(0.0, 12.0),
            32.0,
            Color::from_argb_u32(0x4000_0000),
        );
        p.rounded_rect(r, 8.0, t.dialog_surface());
        p.border(r, 8.0, 1.0, t.border);
        let title = if paths.len() == 1 {
            i18n::tf(
                "dialog.trash_one",
                &[(
                    "name",
                    &paths[0]
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                )],
            )
        } else {
            i18n::tf(
                "dialog.trash_many",
                &[("count", &i18n::fmt_int(paths.len() as i64))],
            )
        };
        let rtl = i18n::is_rtl();
        let title = text.fit(&title, 16.0, bw - 48.0);
        text.draw(
            p,
            &title,
            if rtl {
                r.right() - 24.0 - text.width(&title, 16.0)
            } else {
                r.left() + 24.0
            },
            r.top() + 44.0,
            16.0,
            t.text,
        );
        let restore = i18n::t("dialog.trash_restore");
        text.draw(
            p,
            &restore,
            if rtl {
                r.right() - 24.0 - text.width(&restore, 13.0)
            } else {
                r.left() + 24.0
            },
            r.top() + 74.0,
            13.0,
            t.text_muted,
        );
        let (cancel, confirm) = Self::confirm_rects(r);
        self.draw_segment(
            p,
            text,
            cancel,
            &format!("{} (Esc)", i18n::t("dialog.cancel")),
            false,
        );
        p.rounded_rect(confirm, 6.0, t.danger);
        let label = i18n::t("dialog.move_to_trash");
        let tw = text.width(&label, 13.0);
        text.draw(
            p,
            &label,
            confirm.left() + (confirm.width() - tw) / 2.0,
            confirm.center().y + 5.0,
            13.0,
            t.danger_text,
        );
    }
    pub(crate) fn confirm_rects(r: Rect) -> (Rect, Rect) {
        // (cancel, confirm); RTL mirrors: cancel right, confirm left.
        let cancel = Rect::new(r.left() + 24.0, r.bottom() - 60.0, 160.0, 36.0);
        let confirm = Rect::new(r.right() - 184.0, r.bottom() - 60.0, 160.0, 36.0);
        if i18n::is_rtl() {
            (confirm, cancel)
        } else {
            (cancel, confirm)
        }
    }
    pub(crate) fn confirm_delete_click(&mut self, x: f32, y: f32, w: f32, h: f32) -> bool {
        if self.confirm_delete.is_none() {
            return false;
        }
        let (bw, bh) = (460.0f32.min(w - 32.0), 210.0);
        let r = Rect::new((w - bw) / 2.0, (h - bh) / 2.0, bw, bh);
        let (cancel, confirm) = Self::confirm_rects(r);
        let pt = Point::new(x, y);
        if confirm.contains(pt) {
            if let Some(paths) = self.confirm_delete.take() {
                self.do_trash(&paths);
            }
        } else if cancel.contains(pt) || !r.contains(pt) {
            self.confirm_delete = None;
            self.tab().status = i18n::t("settings.delete_cancelled");
        }
        true
    }
    pub(crate) fn confirm_delete_key(&mut self, key: Key) -> bool {
        if self.confirm_delete.is_none() {
            return false;
        }
        match key {
            Key::Enter => {
                if let Some(paths) = self.confirm_delete.take() {
                    self.do_trash(&paths);
                }
            }
            Key::Escape => {
                self.confirm_delete = None;
                self.tab().status = i18n::t("settings.delete_cancelled");
            }
            _ => {}
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip_through_config() {
        let mut s = AppSettings {
            theme_pref: ThemePref::System,
            accent_hex: "#E11D48".into(),
            density: Density::Compact,
            font_size: 16,
            ui_scale_pct: 125,
            text_scale_pct: 150,
            show_hidden: true,
            confirm_delete: true,
            single_click: true,
            reduce_motion: true,
            smb_require_signing: true,
            smb_require_encryption: true,
            device_name: "Roshan-PC".into(),
            visibility: Visibility::Hidden,
            receive_folder: "~/Downloads/Incoming".into(),
            index_roots: vec!["~/Documents".into(), "/data".into()],
            index_exclusions: vec!["~/Documents/cache".into()],
            ..AppSettings::default()
        };
        s.view = ViewMode::Gallery;
        let mut cfg = Config::parse("[custom]\nkeep = \"me\"\n").unwrap();
        s.apply_to_config(&mut cfg);
        let text = cfg.serialize();
        let back = AppSettings::from_config(&Config::parse(&text).unwrap());
        assert_eq!(back.theme_pref, ThemePref::System);
        assert_eq!(back.accent_hex, "#E11D48");
        assert_eq!(back.density, Density::Compact);
        assert_eq!(back.font_size, 16);
        assert_eq!((back.ui_scale_pct, back.text_scale_pct), (125, 150));
        // Mirrored shell keys ride along in the shared file.
        assert!(text.contains("scale_pct = 125"));
        assert!(back.show_hidden && back.confirm_delete && back.single_click);
        assert!(back.reduce_motion);
        assert!(text.contains("reduce_motion"));
        assert!(back.smb_require_signing && back.smb_require_encryption);
        assert!(text.contains("smb_require_signing"));
        assert!(back.smb_options().require_signing);
        assert!(back.smb_options().require_encryption);
        assert_eq!(back.device_name, "Roshan-PC");
        assert_eq!(back.visibility, Visibility::Hidden);
        assert_eq!(back.receive_folder, "~/Downloads/Incoming");
        assert_eq!(back.index_roots, vec!["~/Documents", "/data"]);
        assert_eq!(back.index_exclusions, vec!["~/Documents/cache"]);
        assert_eq!(back.view, ViewMode::Gallery);
        // Unknown keys survive a save cycle.
        assert!(text.contains("keep = \"me\""));
        // Invalid values fall back to defaults.
        let bad =
            Config::parse("[appearance]\ntheme = \"neon\"\naccent = \"junk\"\nfont_size = 99\n")
                .unwrap();
        let back = AppSettings::from_config(&bad);
        // First run / invalid values default to following the system.
        assert_eq!(back.theme_pref, ThemePref::System);
        assert_eq!(AppSettings::default().theme_pref, ThemePref::System);
        assert_eq!(back.font_size, 20);
    }

    #[test]
    fn legacy_dir_migration() {
        let base = std::env::temp_dir().join(format!("crabby-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let legacy = base.join("unify-explorer");
        let new = base.join("crabbyfiles");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("settings.toml"), "x").unwrap();
        migrate_legacy_dir(&legacy, &new);
        assert!(!legacy.exists());
        assert_eq!(
            std::fs::read_to_string(new.join("settings.toml")).unwrap(),
            "x"
        );
        // Both exist: new wins, legacy untouched.
        std::fs::create_dir_all(&legacy).unwrap();
        migrate_legacy_dir(&legacy, &new);
        assert!(legacy.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn portable_detection() {
        let dir = std::env::temp_dir().join(format!("crabby-portable-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        assert!(!portable_mode_in(None, &dir));
        assert!(portable_mode_in(Some("1"), &dir));
        assert!(portable_mode_in(Some("true"), &dir));
        assert!(!portable_mode_in(Some("0"), &dir));
        std::fs::write(dir.join("portable.txt"), "").unwrap();
        assert!(portable_mode_in(None, &dir));
        assert!(!portable_mode_in(Some("0"), &dir)); // env can force off
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_layout_mirrors_for_rtl() {
        let (r, ltr) = layout(0, 1200.0, 800.0, 2, false, true);
        let (r2, rtl) = layout(0, 1200.0, 800.0, 2, true, true);
        assert_eq!(r.left(), r2.left());
        assert_eq!(ltr.len(), rtl.len());
        for ((act, a), (act2, b)) in ltr.iter().zip(rtl.iter()) {
            assert_eq!(act, act2);
            // Every RTL rect is the exact horizontal mirror of LTR.
            assert!((b.left() - mirror_x(&r, a.left(), a.width())).abs() < 0.01);
            assert_eq!(a.top(), b.top());
            assert_eq!(a.width(), b.width());
        }
        // Sidebar section items move to the right half, close to the
        // left, toggles to the left of the content area.
        let section0 = rtl.iter().find(|(a, _)| *a == Act::Section(0)).unwrap().1;
        assert!(section0.left() > r.center().x);
        let close = rtl.iter().find(|(a, _)| *a == Act::Close).unwrap().1;
        assert!(close.left() < r.center().x);
        let (cx_ltr, cw) = content_geom(&r, false);
        let (cx_rtl, cw2) = content_geom(&r, true);
        assert_eq!(cw, cw2);
        assert!(cx_rtl < cx_ltr);
        // First theme segment is rightmost in RTL.
        let light = rtl
            .iter()
            .find(|(a, _)| *a == Act::Theme(ThemePref::Light))
            .unwrap()
            .1;
        let system = rtl
            .iter()
            .find(|(a, _)| *a == Act::Theme(ThemePref::System))
            .unwrap()
            .1;
        assert!(light.left() > system.left());
    }

    #[test]
    fn thumbnail_toggle_hidden_without_shell_dll() {
        // Section 4 = System. Without crabby_shell.dll beside
        // the exe the handler toggle act must be absent (nothing
        // drawn, nothing hit-tested); with it, present.
        let (_, without) = layout(4, 1200.0, 800.0, 0, false, false);
        assert!(!without
            .iter()
            .any(|(act, _)| *act == Act::ToggleShellHandlers));
        // Other System toggles are unaffected.
        assert!(without
            .iter()
            .any(|(act, _)| *act == Act::ToggleShellDefault));
        let (_, with) = layout(4, 1200.0, 800.0, 0, false, true);
        assert!(with.iter().any(|(act, _)| *act == Act::ToggleShellHandlers));
        // Already-registered handlers can always be turned off;
        // off + no DLL (this test binary's dir has none, and
        // non-Windows never qualifies) is unavailable.
        assert!(shell_handlers_toggle_available(true));
        #[cfg(not(windows))]
        assert!(!shell_handlers_toggle_available(false));
    }

    #[test]
    fn theme_applies_accent_density_font() {
        let s = AppSettings {
            theme_pref: ThemePref::Dark,
            accent_hex: "#E11D48".into(),
            density: Density::Spacious,
            font_size: 16,
            ..AppSettings::default()
        };
        let t = s.theme();
        assert!(t.is_dark());
        // Dark theme lightens the accent for contrast, hue preserved.
        assert!(
            t.accent.r > 0xe1 && t.accent.r > t.accent.g && t.accent.g > t.accent.b
                || t.accent.r > t.accent.b
        );
        assert_eq!(t.row_height, 46.0); // Spacious (was 44)
        assert_eq!(t.font_size, 16.0);
        assert_eq!(t.button_pad_x, 20.0);
        // Sliders compose: 125% UI x 150% text on a 16px base.
        let s2 = AppSettings {
            ui_scale_pct: 125,
            text_scale_pct: 150,
            ..s
        };
        let t2 = s2.theme();
        assert!((t2.font_size - 30.0).abs() < 0.01);
        assert!(t2.row_height >= t2.font_size * 1.9);
        assert_eq!(split_paths(" ~/a, /b ;~/c "), vec!["~/a", "/b", "~/c"]);
    }

    #[test]
    fn high_contrast_and_focus_highlight_actually_apply() {
        // Regression: these Settings toggles were stored but
        // never reached the theme / focus ring.
        for pref in [ThemePref::Light, ThemePref::Dark, ThemePref::Glass] {
            let s = AppSettings {
                theme_pref: pref,
                high_contrast: true,
                focus_highlight: true,
                large_pointer: true,
                reduce_motion: true,
                ..AppSettings::default()
            };
            let t = s.theme();
            for c in [t.background, t.surface, t.content, t.control, t.border] {
                assert_eq!(c.a, 255, "HC token translucent for {pref:?}");
            }
            for bg in [t.background, t.surface, t.content, t.surface_selected] {
                assert!(
                    t.text.contrast_ratio(bg) >= 7.0,
                    "HC text on {} = {:.2} for {pref:?}",
                    bg.to_hex(),
                    t.text.contrast_ratio(bg)
                );
            }
            let a11y = s.a11y_settings();
            assert!(a11y.focus_indicator.always_visible);
            assert_eq!(a11y.focus_indicator.thickness, 3.5);
            assert_eq!(a11y.cursor_scale, 2.0);
            assert_eq!(a11y.reduced_motion, ui::Preference::On);
        }
        // Off means off: plain theme, standard ring.
        let plain = AppSettings {
            focus_highlight: false,
            ..AppSettings::default()
        };
        assert_eq!(plain.a11y_settings().contrast, ui::ContrastMode::Off);
        assert!(!plain.a11y_settings().focus_indicator.always_visible);
        assert_eq!(plain.a11y_settings().focus_indicator.thickness, 2.0);
    }

    #[test]
    fn keyboard_aids_settings_roundtrip_and_reach_input_path() {
        // Regression: sticky/slow/bounce were hardcoded off in
        // a11y_settings() and had no Settings rows, so the input
        // aids could never be enabled.
        let s = AppSettings {
            sticky_keys: true,
            slow_keys: true,
            slow_keys_delay_ms: 750,
            bounce_keys: true,
            bounce_keys_window_ms: 300,
            ..AppSettings::default()
        };
        let a11y = s.a11y_settings();
        assert!(a11y.sticky_keys);
        assert!(a11y.key_filter.slow_keys && a11y.key_filter.accept_delay_ms == 750);
        assert!(a11y.key_filter.bounce_keys && a11y.key_filter.bounce_window_ms == 300);
        // Persisted and reloaded intact.
        let mut cfg = Config::parse("").unwrap();
        s.apply_to_config(&mut cfg);
        let back = AppSettings::from_config(&Config::parse(&cfg.serialize()).unwrap());
        assert!(back.sticky_keys && back.slow_keys && back.bounce_keys);
        assert_eq!(back.slow_keys_delay_ms, 750);
        assert_eq!(back.bounce_keys_window_ms, 300);
        // Out-of-range delays clamp instead of wedging input.
        let cfg = Config::parse(
            "[accessibility]\nslow_keys_delay_ms = 99999\nbounce_keys_window_ms = 1\n",
        )
        .unwrap();
        let clamped = AppSettings::from_config(&cfg);
        assert_eq!(clamped.slow_keys_delay_ms, 5000);
        assert_eq!(clamped.bounce_keys_window_ms, 50);
        // Accessibility page: nine rows, sticky/slow/bounce
        // toggles (97/98/99) inside the dialog at 1280x800.
        let (r, acts) = layout(9, 1280.0, 800.0, 0, false, false);
        for id in [97u8, 98, 99] {
            let (_, rect) = acts
                .iter()
                .find(|(a, _)| matches!(a, Act::DepthToggle(i) if *i == id))
                .unwrap_or_else(|| panic!("toggle {id} missing"));
            assert!(
                rect.bottom() <= r.bottom(),
                "toggle {id} overflows dialog: {rect:?} vs {r:?}"
            );
        }
    }

    #[test]
    fn explorer_theme_carries_crabby_identity() {
        // Default accent is crab orange, and every theme's surfaces
        // come from the shared suite palette (neutral mica /
        // charcoal / glass), never the generic grey/blue defaults.
        assert_eq!(AppSettings::default().accent_hex, "#EA580C");
        for (pref, kind) in [
            (ThemePref::Light, ui::ThemeKind::Light),
            (ThemePref::Dark, ui::ThemeKind::Dark),
            (ThemePref::Glass, ui::ThemeKind::Glass),
        ] {
            let s = AppSettings {
                theme_pref: pref,
                ..AppSettings::default()
            };
            let t = s.theme();
            let pal = crabby_suite_ui::palette(kind);
            assert_eq!(t.kind, kind);
            assert_eq!(t.text, pal.ink, "{pref:?} ink");
            assert_eq!(t.border, pal.border, "{pref:?} border");
            // Body and secondary text stay WCAG AA on the content
            // surface they are read on (composited for Glass).
            let content = t.content.blend_over(t.background);
            for fg in [t.text, t.text_muted] {
                assert!(
                    fg.contrast_ratio(content) >= 4.5,
                    "{pref:?} text contrast {:.2}",
                    fg.contrast_ratio(content)
                );
            }
            // The crab accent (small text: breadcrumbs, links)
            // clears AA on the resting background after shading.
            assert!(
                t.accent.contrast_ratio(t.background) >= 4.5,
                "{pref:?} accent contrast {:.2}",
                t.accent.contrast_ratio(t.background)
            );
            // Selection tint keeps body text legible.
            let sel = t.surface_selected.blend_over(content);
            assert!(t.text.contrast_ratio(sel) >= 4.5, "{pref:?} selection");
        }
        // Light and Dark are visibly different materials, both
        // neutral OS surfaces (mica / charcoal) per the neutral
        // design system; crab identity rides the accent.
        let light = AppSettings {
            theme_pref: ThemePref::Light,
            ..AppSettings::default()
        }
        .theme();
        let dark = AppSettings {
            theme_pref: ThemePref::Dark,
            ..AppSettings::default()
        }
        .theme();
        assert_ne!(light.background, dark.background);
        assert!(dark.background.r.abs_diff(dark.background.b) <= 8);
        assert!(light.background.r.abs_diff(light.background.b) <= 8);
        assert!(dark.background.r < 64);
        assert!(light.background.r > 200);
    }

    #[test]
    fn corrupt_settings_preserved_and_defaults_used() {
        let dir =
            std::env::temp_dir().join(format!("crabby-settings-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.toml");
        std::fs::write(&path, "this is [not toml").unwrap();
        let cfg = read_settings_config(&path);
        let settings = AppSettings::from_config(&cfg);
        assert_eq!(
            settings.screen_off_min,
            AppSettings::default().screen_off_min
        );
        assert!(dir.join("settings.toml.corrupt-backup").exists());
        assert!(path.exists(), "original kept until a save replaces it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_from_config_clamps_and_cleans() {
        let cfg = Config::parse(
            "[power]\nscreen_off_min = -5\nsleep_min = 99999\n[index]\nroots = [\" /a \", \"/a\", \"\", \"/b\"]\n",
        )
        .unwrap();
        let settings = AppSettings::from_config(&cfg);
        assert_eq!(settings.screen_off_min, 0);
        assert_eq!(settings.sleep_min, 480);
        assert_eq!(settings.index_roots, ["/a", "/b"]);
    }

    #[test]
    fn chief0116_hostile_strings_and_list_poison() {
        let long = "x".repeat(5000);
        let cfg = Config::parse(&format!(
            "[nearby]\ndevice_name = \"PC\u{202e}evil\"\nreceive_folder = \"/tmp/a\\nb\"\n[index]\nroots = [\"/ok\", 42]\nexclusions = [\"/ok\", \"/bad\u{200b}\", \"{long}\"]\n"
        )).unwrap();
        let s = AppSettings::from_config(&cfg);
        assert_eq!(s.device_name, "");
        assert_eq!(s.receive_folder, "");
        assert!(
            s.index_roots.is_empty(),
            "non-string item poisons list: {:?}",
            s.index_roots
        );
        assert_eq!(s.index_exclusions, ["/ok"]);
        let cfg =
            Config::parse("[nearby]\ndevice_name = \"  My PC  \"\nreceive_folder = \" ~/In \"\n")
                .unwrap();
        let s = AppSettings::from_config(&cfg);
        assert_eq!(s.device_name, "My PC");
        assert_eq!(s.receive_folder, "~/In");
    }

    #[test]
    fn chief0116_language_and_accent_canonical() {
        for bad in [
            "pt_BR",
            "es\u{202e}",
            "ENGLISH",
            "e",
            "en-",
            "-en",
            "en--US",
            "en US",
        ] {
            let cfg = Config::parse(&format!("[appearance]\nlanguage = \"{bad}\"\n")).unwrap();
            assert_eq!(AppSettings::from_config(&cfg).language, "system", "{bad:?}");
        }
        let cfg =
            Config::parse("[appearance]\nlanguage = \"pt-BR\"\naccent = \" #e11 \"\n").unwrap();
        let s = AppSettings::from_config(&cfg);
        assert_eq!(s.language, "pt-BR");
        assert_eq!(s.accent_hex, "#EE1111");
    }

    #[test]
    fn chief0116_update_url_exact_grammar() {
        for bad in [
            "http://example.com/m.json",
            "https://user@example.com/m.json",
            "https://example.com/m.json#frag",
            "https://example.com\\m.json",
            "https://example.com:0443/m.json",
            "https://example.com:0/m.json",
            "https://example.com:99999/m.json",
            "https://exa mple.com/m.json",
            "javascript:alert(1)",
            "//example.com/m.json",
        ] {
            // Escape for the config text so the backslash case
            // reaches settings validation instead of failing
            // config parsing first.
            let escaped = bad.replace('\\', "\\\\");
            let cfg = Config::parse(&format!("[updates]\nmanifest_url = \"{escaped}\"\n")).unwrap();
            assert_eq!(
                AppSettings::from_config(&cfg).update_manifest_url,
                "",
                "{bad}"
            );
        }
        for good in [
            "https://example.com/m.json",
            "http://127.0.0.1:8080/m.json",
            "http://localhost/m.json",
            "https://[::1]/m.json",
        ] {
            let cfg = Config::parse(&format!("[updates]\nmanifest_url = \"{good}\"\n")).unwrap();
            assert_eq!(AppSettings::from_config(&cfg).update_manifest_url, good);
        }
    }

    #[test]
    fn chief0116_apply_sanitizes_in_memory_values() {
        let mut s = AppSettings::default();
        s.power_mode = "Performance ".into();
        s.perm_camera = "allow ".into();
        s.language = "junk tag!".into();
        s.brightness_pct = 999;
        s.font_size = 99;
        s.slow_keys_delay_ms = 1;
        s.device_name = "PC\u{202e}".into();
        s.update_manifest_url = "http://example.com/m.json".into();
        s.index_roots = vec!["/a".into(), "/a".into(), "/b\u{7}".into()];
        s.accent_hex = "junk".into();
        let mut cfg = Config::default();
        s.apply_to_config(&mut cfg);
        let text = cfg.serialize();
        for junk in ["Performance", "allow ", "junk tag", "999", "example.com"] {
            assert!(!text.contains(junk), "{junk} in {text}");
        }
        let back = AppSettings::from_config(&Config::parse(&text).unwrap());
        assert_eq!(back.power_mode, "balanced");
        assert_eq!(back.perm_camera, "ask");
        assert_eq!(back.language, "system");
        assert_eq!(back.brightness_pct, 100);
        assert_eq!(back.font_size, 20);
        assert_eq!(back.slow_keys_delay_ms, 50);
        assert_eq!(back.device_name, "");
        assert_eq!(back.index_roots, ["/a"]);
        assert_eq!(back.accent_hex, "#EA580C");
    }

    #[test]
    fn chief0116_non_regular_settings_path_not_preserved_or_read() {
        let dir = std::env::temp_dir().join(format!("crabby-settings-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = read_settings_config(&dir);
        assert!(cfg.get_string("appearance.theme").is_none());
        let backup = dir.with_extension("corrupt-backup");
        assert!(
            !backup.exists(),
            "directory must not be copied as corrupt file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief0116_canonical_pins() {
        // Language/accent canonicalize case; translucent accent
        // and non-canonical hosts refuse rather than repair.
        let cfg =
            Config::parse("[appearance]\nlanguage = \"zh-hans-cn\"\naccent = \"#e11d4800\"\n")
                .unwrap();
        let s = AppSettings::from_config(&cfg);
        assert_eq!(s.language, "zh-Hans-CN");
        assert_eq!(s.accent_hex, "#EA580C");
        for bad in [
            "https://EXAMPLE.com/m.json",
            "https://example.com./m.json",
            "https://exa_mple.com/m.json",
            "https://0177.0.0.1/m.json",
            "https://example.com/%zz",
            "https://example.com",
            "http://192.168.1.1/m.json",
        ] {
            let cfg = Config::parse(&format!("[updates]\nmanifest_url = \"{bad}\"\n")).unwrap();
            assert_eq!(
                AppSettings::from_config(&cfg).update_manifest_url,
                "",
                "{bad}"
            );
        }
        let cfg = Config::parse(
            "[updates]\nmanifest_url = \"https://example.com:8443/a%20b.json?x=1\"\n",
        )
        .unwrap();
        assert_eq!(
            AppSettings::from_config(&cfg).update_manifest_url,
            "https://example.com:8443/a%20b.json?x=1"
        );
    }

    // ---- schema versioning / migration (lane5 1741) ----

    #[test]
    fn chief1741_legacy_v0_aliases_migrate_semantics_preserved() {
        // Generated old-version (unversioned v0, shell-legacy keys
        // only) settings: migrate -> canonical semantics preserved,
        // legacy + unknown keys kept, migration idempotent.
        let themes = ["light", "dark", "glass"];
        let accents = [
            ("orange", "#EA580C"),
            ("blue", "#0067C0"),
            ("green", "#16A34A"),
            ("purple", "#7C3AED"),
        ];
        let presets = [
            ("compact", Density::Compact),
            ("default", Density::Comfortable),
            ("spacious", Density::Spacious),
            ("large", Density::Spacious),
        ];
        let mut seed = 0x1741_5eed_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for case in 0..120 {
            let theme = themes[(next() % 3) as usize];
            let (accent_name, accent_hex) = accents[(next() % 4) as usize];
            let (preset, density) = presets[(next() % 4) as usize];
            let ui_scale = 75 + (next() % 26) as i64 * 5;
            let text_scale = 80 + (next() % 30) as i64 * 5;
            let reduce = next() % 2 == 0;
            let large_cursor = next() % 2 == 0;
            let power = ["saver", "balanced", "performance"][(next() % 3) as usize];
            let auto_update = next() % 2 == 0;
            let text = format!(
                "[personalization]\ntheme = \"{theme}\"\naccent = \"{accent_name}\"\n\
                 [appearance]\ndensity_preset = \"{preset}\"\n\
                 [display]\nscale_pct = {ui_scale}\n\
                 [accessibility]\ntext_scale_pct = {text_scale}\nreduce_motion = {reduce}\nlarge_cursor = {large_cursor}\n\
                 [power]\nplan = \"{power}\"\n[update]\nauto = {auto_update}\n\
                 [custom]\nkeep_{case} = \"me\"\n"
            );
            let mut cfg = Config::parse(&text).unwrap();
            assert_eq!(
                migrate_settings_config(&mut cfg),
                SchemaState::Legacy,
                "{text}"
            );
            assert_eq!(
                cfg.get_int("meta.schema_version"),
                Some(SETTINGS_SCHEMA_VERSION)
            );
            let s = AppSettings::from_config(&cfg);
            assert_eq!(s.theme_pref.id(), theme, "{text}");
            assert_eq!(s.accent_hex, accent_hex, "{text}");
            assert_eq!(s.density, density, "{text}");
            assert_eq!(s.ui_scale_pct, ui_scale, "{text}");
            assert_eq!(s.text_scale_pct, text_scale, "{text}");
            assert_eq!(s.reduce_motion, reduce, "{text}");
            assert_eq!(s.large_pointer, large_cursor, "{text}");
            assert_eq!(s.power_mode, power, "{text}");
            assert_eq!(s.update_check_on_startup, auto_update, "{text}");
            assert!(!s.schema_blocked);
            // Legacy + unknown keys survive; second migration is a no-op.
            let once = cfg.serialize();
            assert!(once.contains(&format!("keep_{case}")), "{once}");
            assert!(once.contains("density_preset"), "{once}");
            let mut again = Config::parse(&once).unwrap();
            assert_eq!(migrate_settings_config(&mut again), SchemaState::Current);
            assert_eq!(again.serialize(), once);
            // Round-trip through save form keeps semantics.
            let mut saved = Config::parse(&once).unwrap();
            s.apply_to_config(&mut saved);
            let back = AppSettings::from_config(&Config::parse(&saved.serialize()).unwrap());
            assert_eq!(back.theme_pref.id(), theme);
            assert_eq!(back.density, density);
            assert_eq!(back.ui_scale_pct, ui_scale);
        }
    }

    #[test]
    fn chief1741_canonical_wins_and_invalid_legacy_not_migrated() {
        // Canonical key present: legacy alias must not override it.
        let mut cfg = Config::parse(
            "[appearance]\ntheme = \"light\"\ndensity = \"compact\"\n[personalization]\ntheme = \"dark\"\n[display]\nscale_pct = 150\n",
        )
        .unwrap();
        cfg.set("appearance.ui_scale_pct", ConfigValue::Integer(100));
        migrate_settings_config(&mut cfg);
        let s = AppSettings::from_config(&cfg);
        assert_eq!(s.theme_pref, ThemePref::Light);
        assert_eq!(s.density, Density::Compact);
        assert_eq!(s.ui_scale_pct, 100);
        // Invalid legacy values are not laundered into canonical keys.
        let mut cfg = Config::parse(
            "[personalization]\ntheme = \"neon\"\naccent = \"pink\"\n[appearance]\ndensity_preset = \"custom\"\n[power]\nplan = \"turbo\"\n",
        )
        .unwrap();
        migrate_settings_config(&mut cfg);
        assert!(cfg.get("appearance.theme").is_none());
        assert!(cfg.get("appearance.accent").is_none());
        assert!(cfg.get("appearance.density").is_none());
        assert!(cfg.get("power.mode").is_none());
        // Explicit version 0 migrates like unversioned.
        let mut cfg =
            Config::parse("[meta]\nschema_version = 0\n[personalization]\ntheme = \"dark\"\n")
                .unwrap();
        assert_eq!(migrate_settings_config(&mut cfg), SchemaState::Legacy);
        assert_eq!(AppSettings::from_config(&cfg).theme_pref, ThemePref::Dark);
    }

    #[test]
    fn chief1741_future_and_invalid_schema_fail_closed_no_overwrite() {
        let dir = std::env::temp_dir().join(format!("crabby-schema-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, text) in [
            (
                "future",
                "[meta]\nschema_version = 99\n[appearance]\ntheme = \"dark\"\n[future]\nknob = 7\n",
            ),
            (
                "neg",
                "[meta]\nschema_version = -1\n[appearance]\ntheme = \"dark\"\n",
            ),
            (
                "str",
                "[meta]\nschema_version = \"1\"\n[appearance]\ntheme = \"dark\"\n",
            ),
            (
                "float",
                "[meta]\nschema_version = 1.5\n[appearance]\ntheme = \"dark\"\n",
            ),
            (
                "bool",
                "[meta]\nschema_version = true\n[appearance]\ntheme = \"dark\"\n",
            ),
            ("corrupt", "this is [not toml\n"),
        ] {
            let path = dir.join(format!("settings-{name}.toml"));
            std::fs::write(&path, text).unwrap();
            // Load: defaults, blocked, file untouched.
            let s = AppSettings::load_from(&path);
            assert!(s.schema_blocked, "{name}: {text}");
            assert_eq!(s.theme_pref, ThemePref::System, "{name}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text, "{name}");
            // Save refuses to overwrite the blocked file.
            let mut changed = AppSettings::default();
            changed.theme_pref = ThemePref::Dark;
            assert!(!changed.save_to(&path), "{name}");
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                text,
                "{name} overwritten"
            );
            // apply_to_config never downgrades a future stamp.
            if name == "future" {
                let mut cfg = Config::parse(text).unwrap();
                assert_eq!(migrate_settings_config(&mut cfg), SchemaState::Future(99));
                assert_eq!(cfg.serialize(), Config::parse(text).unwrap().serialize());
                changed.apply_to_config(&mut cfg);
                assert_eq!(cfg.get_int("meta.schema_version"), Some(99));
                assert_eq!(cfg.get_int("future.knob"), Some(7));
            }
        }
        // Corrupt original also preserved as backup.
        assert!(dir.join("settings-corrupt.toml.corrupt-backup").exists());
        // Legacy + current files save normally and stamp the version.
        for (name, text) in [
            (
                "legacy",
                "[personalization]\ntheme = \"glass\"\n[custom]\nkeep = 1\n",
            ),
            (
                "current",
                "[meta]\nschema_version = 1\n[appearance]\ntheme = \"dark\"\n",
            ),
            ("fresh", ""),
        ] {
            let path = dir.join(format!("settings-{name}.toml"));
            if name != "fresh" {
                std::fs::write(&path, text).unwrap();
            }
            let s = AppSettings::load_from(&path);
            assert!(!s.schema_blocked, "{name}");
            assert!(s.save_to(&path), "{name}");
            let saved = std::fs::read_to_string(&path).unwrap();
            let cfg = Config::parse(&saved).unwrap();
            assert_eq!(
                cfg.get_int("meta.schema_version"),
                Some(SETTINGS_SCHEMA_VERSION),
                "{name}: {saved}"
            );
            if name == "legacy" {
                assert_eq!(cfg.get_string("appearance.theme"), Some("glass"), "{saved}");
                assert_eq!(cfg.get_int("custom.keep"), Some(1), "{saved}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
