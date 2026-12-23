//! Crabby Shell logic: .desktop app discovery, /proc process and
//! system info, clock formatting. Pure std, unit-tested; the binary
//! (`main.rs`) renders it with the Crabby UI engine.

use std::path::{Path, PathBuf};

pub mod a11y_input;
pub mod agent;
pub mod capture;
pub mod config_watch;
pub mod core;
pub mod desktop;
pub mod desktop_icon_layout;
pub mod family_gate;
pub mod family_session;
pub mod family_usage;
pub mod foreground_app;
pub mod foreground_producer;
pub mod host_deep;
pub mod host_exec;
pub mod host_next;
pub mod host_next2;
pub mod host_next3;
pub mod host_next4;
pub mod host_next5;
pub mod host_next6;
pub mod host_next7;
pub mod idle_actuators;
pub mod idle_watcher;
pub mod layer_taskbar;
pub mod lock_screen_policy;
pub mod notification_center_model;
pub mod notification_digest;
pub mod policy_audit;
pub mod quick;
pub mod quick_settings_model;
pub mod search_overlay_model;
pub mod services;
pub mod session_restore;
pub mod session_services;
pub mod session_services_loop;
pub mod session_services_status;
pub mod settings;
pub mod settings_accessibility;
pub mod settings_accounts;
pub mod settings_applet_backends;
pub mod settings_applet_consumers;
pub mod settings_applet_plans;
pub mod settings_applet_probes;
pub mod settings_apply_engine;
pub mod settings_apps;
pub mod settings_backends;
pub mod settings_backends_platform;
pub mod settings_bundle;
pub mod settings_change_history;
pub mod settings_charmap;
pub mod settings_color;
pub mod settings_config_editor;
pub mod settings_control_applets;
pub mod settings_core;
pub mod settings_deeplink;
pub mod settings_devices;
pub mod settings_display;
pub mod settings_env;
pub mod settings_explorer_options;
pub mod settings_family;
pub mod settings_fonts;
pub mod settings_gaming;
pub mod settings_graphics_diag;
pub mod settings_input;
pub mod settings_migration;
pub mod settings_multitasking;
pub mod settings_network;
pub mod settings_network_backend;
pub mod settings_notifications;
pub mod settings_optimize;
pub mod settings_personalization;
pub mod settings_phone_modem;
pub mod settings_policy;
pub mod settings_power;
pub mod settings_power_plans;
pub mod settings_privacy_security;
pub mod settings_profiles;
pub mod settings_registry;
pub mod settings_remote;
pub mod settings_scheduler;
pub mod settings_search;
pub mod settings_sound;
pub mod settings_speech;
pub mod settings_storage;
pub mod settings_storage_spaces;
pub mod settings_system_update;
pub mod settings_time_language;
pub mod settings_troubleshoot;
pub mod shell_panels;
pub mod shell_surfaces;
pub mod start_menu_model;
pub mod start_search_federation;
pub mod suite;
pub mod switcher;
pub mod system_tray_model;
pub mod taskbar_pins;
pub mod taskbar_progress_model;
pub mod tz_database;

pub use suite::{
    desktop_entry, exe_dir, launcher_apps, merge_launcher_apps, pinned_defaults, program_name,
    resolve_launch_program, suite_app_by_exec, suite_app_by_id, suite_listing, AppSource,
    LauncherApp, LauncherFilter, SuiteApp, SuiteCategory, SuiteIcon, SUITE_APPS,
};
pub mod workspace_layouts;
pub mod workspaces;

pub use notification_digest::{
    due_schedule, next_release, plan_notification_digest, validate_digest_policy, AppDigestMode,
    AppDigestRule, DigestClock, DigestItem, DigestPlan, DigestPolicy, DigestSchedule,
    DigestSection, ExcludeReason, HeldItem,
};
pub use session_restore::{
    assess_session_health, plan_session_restore, LaunchWave, MonitorInfo, RestoreEnvironment,
    SavedSession, SavedWindow, SessionHealth, SessionRestorePlan, SessionRestorePolicy,
    SessionStep, SessionVerdict,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopApp {
    /// `.desktop` file stem (e.g. `firefox`), the id mimeapps.list
    /// and autostart entries refer to. Empty when parsed from text
    /// without a filename (tests); discovery fills it in.
    pub id: String,
    pub name: String,
    pub exec: String,
    pub icon: String,
    pub comment: String,
    pub categories: String,
    /// `MimeType=` list, semicolon-separated as written.
    pub mime_types: String,
    pub terminal: bool,
}

/// Parse one `.desktop` file's `[Desktop Entry]` group. Returns None
/// for non-Application / NoDisplay / Hidden / missing Name+Exec.
pub fn parse_desktop(text: &str) -> Option<DesktopApp> {
    let mut in_entry = false;
    let (mut name, mut exec, mut icon, mut comment, mut cats, mut mimes) = (
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    );
    let (mut typ, mut nodisplay, mut hidden, mut terminal) = (String::new(), false, false, false);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_entry || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "Name" if name.is_empty() => name = v.into(),
            "Exec" => exec = v.into(),
            "Icon" => icon = v.into(),
            "Comment" if comment.is_empty() => comment = v.into(),
            "Categories" => cats = v.into(),
            "MimeType" => mimes = v.into(),
            "Type" => typ = v.into(),
            "NoDisplay" => nodisplay = v == "true",
            "Hidden" => hidden = v == "true",
            "Terminal" => terminal = v == "true",
            _ => {}
        }
    }
    if name.is_empty() || exec.is_empty() || nodisplay || hidden {
        return None;
    }
    if !typ.is_empty() && typ != "Application" {
        return None;
    }
    Some(DesktopApp {
        id: String::new(),
        name,
        exec,
        icon,
        comment,
        categories: cats,
        mime_types: mimes,
        terminal,
    })
}

/// Strip freedesktop field codes (%f %F %u %U %i %c %k ...) from Exec
/// and split into argv (simple quote handling).
pub fn exec_argv(exec: &str) -> Vec<String> {
    let mut argv = Vec::new();
    let mut cur = String::new();
    let mut chars = exec.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            '%' if !quoted => {
                // Drop field code; %% is a literal %.
                match chars.next() {
                    Some('%') => cur.push('%'),
                    _ => {}
                }
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    argv.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        argv.push(cur);
    }
    argv
}

pub fn app_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share/applications"));
    }
    let xdg =
        std::env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
    for d in xdg.split(':').filter(|s| !s.is_empty()) {
        dirs.push(Path::new(d).join("applications"));
    }
    dirs
}

/// Discover installed apps, de-duplicated by name, sorted.
pub fn discover_apps() -> Vec<DesktopApp> {
    let mut apps: Vec<DesktopApp> = Vec::new();
    for dir in app_dirs() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "desktop") {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    if let Some(mut app) = parse_desktop(&text) {
                        app.id = p
                            .file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        if !apps.iter().any(|a| a.name == app.name) {
                            apps.push(app);
                        }
                    }
                }
            }
        }
    }
    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    apps
}

pub fn filter_apps<'a>(apps: &'a [DesktopApp], query: &str) -> Vec<&'a DesktopApp> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return apps.iter().collect();
    }
    apps.iter()
        .filter(|a| {
            a.name.to_lowercase().contains(&q)
                || a.comment.to_lowercase().contains(&q)
                || a.categories.to_lowercase().contains(&q)
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub state: char,
    /// utime+stime in clock ticks (for CPU% deltas).
    pub ticks: u64,
    pub rss_kb: u64,
}

/// Parse /proc/<pid>/stat + status VmRSS. comm may contain spaces/parens.
pub fn parse_stat(stat: &str, status: &str) -> Option<ProcInfo> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let pid: u32 = stat[..open].trim().parse().ok()?;
    let name = stat[open + 1..close].to_string();
    let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    // rest[0]=state(field3); utime field14 -> rest[11], stime -> rest[12]
    let state = rest.first()?.chars().next()?;
    let utime: u64 = rest.get(11)?.parse().ok()?;
    let stime: u64 = rest.get(12)?.parse().ok()?;
    let rss_kb = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    Some(ProcInfo {
        pid,
        name,
        state,
        ticks: utime + stime,
        rss_kb,
    })
}

pub fn list_processes() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let base = format!("/proc/{pid}");
        if let Ok(stat) = std::fs::read_to_string(format!("{base}/stat")) {
            let status = std::fs::read_to_string(format!("{base}/status")).unwrap_or_default();
            if let Some(p) = parse_stat(&stat, &status) {
                out.push(p);
            }
        }
    }
    out.sort_by(|a, b| b.rss_kb.cmp(&a.rss_kb));
    out
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SysInfo {
    pub mem_total_kb: u64,
    pub mem_avail_kb: u64,
    pub cpu_count: usize,
    pub load1: f32,
}

pub fn parse_meminfo(text: &str) -> (u64, u64) {
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    (get("MemTotal:"), get("MemAvailable:"))
}

pub fn sys_info() -> SysInfo {
    let (t, a) = std::fs::read_to_string("/proc/meminfo")
        .map(|s| parse_meminfo(&s))
        .unwrap_or((0, 0));
    let load1 = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .map(|v| v.parse().unwrap_or(0.0))
        })
        .unwrap_or(0.0);
    SysInfo {
        mem_total_kb: t,
        mem_avail_kb: a,
        cpu_count: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        load1,
    }
}

/// Network interfaces with IPv4 addresses, from /proc/net/fib_trie is
/// complex; use `ip`/`hostname` free approach: /sys/class/net + operstate.
pub fn net_interfaces() -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name == "lo" {
                continue;
            }
            let state = std::fs::read_to_string(e.path().join("operstate"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".into());
            out.push((name, state));
        }
    }
    out.sort();
    out
}

pub fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "crabby".into())
}

/// HH:MM from unix seconds + tz offset seconds (localtime via /etc/localtime
/// is out of scope; caller passes offset from `date +%z` equivalent env).
pub fn format_clock(unix_secs: i64, offset_secs: i64) -> String {
    let t = (unix_secs + offset_secs).rem_euclid(86_400);
    format!("{:02}:{:02}", t / 3600, (t % 3600) / 60)
}

pub fn format_date(unix_secs: i64, offset_secs: i64) -> String {
    // Civil-from-days (Howard Hinnant algorithm).
    let days = (unix_secs + offset_secs).div_euclid(86_400) + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!("{} {} {}", d, MON[(m - 1) as usize], y)
}

/// 12-hour clock with AM/PM, e.g. `1:05 PM`.
pub fn format_clock_12h(unix_secs: i64, offset_secs: i64) -> String {
    let t = (unix_secs + offset_secs).rem_euclid(86_400);
    let (h24, m) = (t / 3600, (t % 3600) / 60);
    let suffix = if h24 < 12 { "AM" } else { "PM" };
    let h = match h24 % 12 {
        0 => 12,
        h => h,
    };
    format!("{h}:{m:02} {suffix}")
}

/// Date in a Settings-chosen style: `long` (15 Dec 2026),
/// `iso` (2026-12-15), `short` (12/15/2026). Unknown -> long.
pub fn format_date_style(unix_secs: i64, offset_secs: i64, style: &str) -> String {
    let (y, mo, d, ..) = civil_from_unix(unix_secs, offset_secs);
    match style {
        "iso" => format!("{y:04}-{mo:02}-{d:02}"),
        "short" => format!("{mo:02}/{d:02}/{y:04}"),
        _ => format_date(unix_secs, offset_secs),
    }
}

pub fn human_kb(kb: u64) -> String {
    if kb >= 1_048_576 {
        format!("{:.1} GiB", kb as f64 / 1_048_576.0)
    } else if kb >= 1024 {
        format!("{:.0} MiB", kb as f64 / 1024.0)
    } else {
        format!("{kb} KiB")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_parse_and_filter() {
        let a = parse_desktop("[Desktop Entry]\nType=Application\nName=Files\nExec=crabbyfiles %U\nIcon=crabbyfiles\nComment=Browse files\nCategories=Utility;FileManager;\nMimeType=inode/directory;\n").unwrap();
        assert_eq!(a.name, "Files");
        assert_eq!(a.mime_types, "inode/directory;");
        assert!(parse_desktop("[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true\n").is_none());
        assert!(parse_desktop("[Desktop Entry]\nName=X\nExec=x\nType=Link\n").is_none());
        let apps = vec![a];
        assert_eq!(filter_apps(&apps, "file").len(), 1);
        assert_eq!(filter_apps(&apps, "zzz").len(), 0);
    }

    #[test]
    fn exec_codes_stripped() {
        assert_eq!(exec_argv("firefox %u"), vec!["firefox"]);
        assert_eq!(exec_argv("\"my app\" --flag %F"), vec!["my app", "--flag"]);
        assert_eq!(exec_argv("echo 100%%"), vec!["echo", "100%"]);
    }

    #[test]
    fn stat_parse_with_spaces_in_comm() {
        // fields: pid (comm) state ppid pgrp session tty tpgid flags
        // minflt cminflt majflt cmajflt utime stime ...
        let stat = "123 (my proc) S 1 123 123 0 -1 4194304 100 0 0 0 50 25 0 0 20 0 1 0 1000";
        let p = parse_stat(stat, "VmRSS:\t  20480 kB\n").unwrap();
        assert_eq!(
            (p.pid, p.name.as_str(), p.ticks, p.rss_kb),
            (123, "my proc", 75, 20480)
        );
    }

    #[test]
    fn meminfo_and_clock() {
        assert_eq!(
            parse_meminfo("MemTotal: 8000 kB\nMemAvailable: 3000 kB\n"),
            (8000, 3000)
        );
        assert_eq!(format_clock(0, 0), "00:00");
        assert_eq!(format_clock(3661, 3600), "02:01");
        assert_eq!(format_date(0, 0), "1 Jan 1970");
        assert_eq!(human_kb(2_097_152), "2.0 GiB");
        assert_eq!(format_clock_12h(0, 0), "12:00 AM");
        assert_eq!(format_clock_12h(13 * 3600 + 5 * 60, 0), "1:05 PM");
        assert_eq!(format_date_style(0, 0, "iso"), "1970-01-01");
        assert_eq!(format_date_style(0, 0, "short"), "01/01/1970");
        assert_eq!(format_date_style(0, 0, "bogus"), "1 Jan 1970");
    }
}

// ---------- P0 shell basics: config, crab SVG, notifications,
// clipboard history, calculator, screenshot ----------

/// Normalize `#rgb`/`#rrggbb` (leading `#` optional) to `#rrggbb`.
pub fn normalize_hex_color(s: &str) -> Option<String> {
    let hex = s.trim().strip_prefix('#').unwrap_or(s.trim());
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match hex.len() {
        3 => Some(format!(
            "#{}",
            hex.bytes()
                .flat_map(|b| [b, b])
                .map(|b| (b as char).to_ascii_lowercase())
                .collect::<String>()
        )),
        6 => Some(format!("#{}", hex.to_ascii_lowercase())),
        _ => None,
    }
}

/// Customizable crab mark colors (brand defaults from
/// `brand/logo/crabbyfiles-icon.svg`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrabStyle {
    pub body: String,
    pub dark: String,
    pub belly: String,
    pub background: String,
    pub plate: bool,
}
impl Default for CrabStyle {
    fn default() -> Self {
        Self {
            body: "#f06423".into(),
            dark: "#c74818".into(),
            belly: "#fff3e0".into(),
            background: "#1e3a5f".into(),
            plate: true,
        }
    }
}
impl CrabStyle {
    fn valid(&self) -> CrabStyle {
        let d = CrabStyle::default();
        CrabStyle {
            body: normalize_hex_color(&self.body).unwrap_or(d.body),
            dark: normalize_hex_color(&self.dark).unwrap_or(d.dark),
            belly: normalize_hex_color(&self.belly).unwrap_or(d.belly),
            background: normalize_hex_color(&self.background).unwrap_or(d.background),
            plate: self.plate,
        }
    }
}

/// The crab mark as a standalone SVG string, geometry mirroring the
/// brand icon. Colors are validated, so user config can never inject
/// markup. `size` is clamped to 16..=1024.
pub fn crab_svg(style: &CrabStyle, size: u32) -> String {
    let s = style.valid();
    let size = size.clamp(16, 1024);
    let plate = if s.plate {
        format!(
            "<rect x=\"14\" y=\"14\" width=\"228\" height=\"228\" rx=\"52\" fill=\"{}\"/>",
            s.background
        )
    } else {
        String::new()
    };
    // Claw notches are cut with the plate color; without a plate use
    // transparency via a mask-free approximation (background color).
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 256 256\" width=\"{size}\" height=\"{size}\" role=\"img\" aria-label=\"Crabby\">\n{plate}\n<g stroke=\"{dark}\" stroke-width=\"15\" stroke-linecap=\"round\"><path d=\"M80 146 L22 182\"/><path d=\"M80 166 L16 208\"/><path d=\"M80 186 L22 228\"/><path d=\"M176 146 L234 182\"/><path d=\"M176 166 L240 208\"/><path d=\"M176 186 L234 228\"/></g>\n<g stroke=\"{body}\" stroke-width=\"24\" stroke-linecap=\"round\"><path d=\"M76 132 L50 98\"/><path d=\"M180 132 L206 98\"/></g>\n<circle cx=\"46\" cy=\"84\" r=\"34\" fill=\"{body}\"/><circle cx=\"210\" cy=\"84\" r=\"34\" fill=\"{body}\"/>\n<circle cx=\"20\" cy=\"66\" r=\"20\" fill=\"{bg}\"/><circle cx=\"236\" cy=\"66\" r=\"20\" fill=\"{bg}\"/>\n<ellipse cx=\"128\" cy=\"152\" rx=\"66\" ry=\"46\" fill=\"{body}\"/>\n<ellipse cx=\"128\" cy=\"168\" rx=\"42\" ry=\"26\" fill=\"{belly}\"/>\n<g stroke=\"{dark}\" stroke-width=\"11\" stroke-linecap=\"round\"><path d=\"M102 118 L102 92\"/><path d=\"M154 118 L154 92\"/></g>\n<circle cx=\"102\" cy=\"84\" r=\"16\" fill=\"{belly}\"/><circle cx=\"154\" cy=\"84\" r=\"16\" fill=\"{belly}\"/>\n<circle cx=\"102\" cy=\"86\" r=\"8\" fill=\"#182030\"/><circle cx=\"154\" cy=\"86\" r=\"8\" fill=\"#182030\"/>\n<path d=\"M110 162 a20 13 0 0 0 36 0\" fill=\"none\" stroke=\"#182030\" stroke-width=\"5\" stroke-linecap=\"round\"/>\n</svg>\n",
        dark = s.dark,
        body = s.body,
        belly = s.belly,
        bg = s.background,
    )
}

/// User-customizable shell settings. Plain `key=value` text at
/// `~/.config/crabby-shell/config` (or `$XDG_CONFIG_HOME/...`);
/// unknown keys are ignored, invalid values fall back to defaults.
#[derive(Clone, Debug, PartialEq)]
pub struct ShellConfig {
    pub start_label: String,
    pub accent: String,
    pub crab: CrabStyle,
    /// (label, exec) pairs; exec may be an internal `@view` target.
    pub pinned: Vec<(String, String)>,
    pub bar_height: u32,
    pub show_clock: bool,
    pub notifications_enabled: bool,
    pub clipboard_history_max: usize,
}
impl Default for ShellConfig {
    fn default() -> Self {
        Self {
            start_label: "Start".into(),
            accent: "#f06423".into(),
            crab: CrabStyle::default(),
            pinned: pinned_defaults(),
            bar_height: 56,
            show_clock: true,
            notifications_enabled: true,
            clipboard_history_max: 30,
        }
    }
}
impl ShellConfig {
    pub fn parse(text: &str) -> ShellConfig {
        fn clean_label(v: &str, max: usize) -> String {
            v.chars()
                .filter(|c| !c.is_control() && !crate::settings_bundle::is_bidi_or_zero_width(*c))
                .take(max)
                .collect::<String>()
                .trim()
                .to_string()
        }
        // Exact booleans only, fail closed (proof23):
        // "FALSE"/"0"/garbage used to enable the feature.
        fn bool_of(v: &str) -> bool {
            v == "true"
        }
        let mut c = ShellConfig::default();
        // First occurrence of a known key wins (proof23):
        // an appended duplicate must not flip a setting.
        let mut seen: Vec<&str> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            const KEYS: &[&str] = &[
                "start_label",
                "accent",
                "crab_body",
                "crab_dark",
                "crab_belly",
                "crab_background",
                "crab_plate",
                "bar_height",
                "show_clock",
                "notifications",
                "clipboard_history_max",
                "pinned",
            ];
            if !KEYS.contains(&k) || seen.contains(&k) {
                continue;
            }
            seen.push(k);
            match k {
                "start_label" => {
                    let label = clean_label(v, 16);
                    if !label.is_empty() {
                        c.start_label = label;
                    }
                }
                "accent" => {
                    if let Some(h) = normalize_hex_color(v) {
                        c.accent = h;
                    }
                }
                "crab_body" => {
                    if let Some(h) = normalize_hex_color(v) {
                        c.crab.body = h;
                    }
                }
                "crab_dark" => {
                    if let Some(h) = normalize_hex_color(v) {
                        c.crab.dark = h;
                    }
                }
                "crab_belly" => {
                    if let Some(h) = normalize_hex_color(v) {
                        c.crab.belly = h;
                    }
                }
                "crab_background" => {
                    if let Some(h) = normalize_hex_color(v) {
                        c.crab.background = h;
                    }
                }
                "crab_plate" => c.crab.plate = bool_of(v),
                "bar_height" => {
                    if let Ok(n) = v.parse::<u32>() {
                        c.bar_height = n.clamp(44, 72);
                    }
                }
                "show_clock" => c.show_clock = bool_of(v),
                "notifications" => c.notifications_enabled = bool_of(v),
                "clipboard_history_max" => {
                    if let Ok(n) = v.parse::<usize>() {
                        c.clipboard_history_max = n.clamp(1, 200);
                    }
                }
                // pinned=Files:crabbyfiles;Terminal:xterm;Tasks:@tasks
                "pinned" => {
                    let items: Vec<(String, String)> = v
                        .split(';')
                        .filter_map(|item| {
                            let (label, exec) = item.split_once(':')?;
                            let label = clean_label(label.trim(), 32);
                            let exec = exec.trim();
                            let exec_ok = !exec.is_empty()
                                && exec.len() <= 256
                                && !exec.chars().any(|ch| {
                                    ch.is_control()
                                        || ch.is_whitespace()
                                        || crate::settings_bundle::is_bidi_or_zero_width(ch)
                                        || matches!(ch, ';' | '=')
                                });
                            (!label.is_empty() && exec_ok).then(|| (label, exec.to_string()))
                        })
                        .take(10)
                        .collect();
                    // Migrate the pre-suite default pins (xterm /
                    // firefox placeholders) to the suite defaults;
                    // any user-customised set is kept as-is.
                    const LEGACY: [(&str, &str); 5] = [
                        ("Files", "crabbyfiles"),
                        ("Terminal", "xterm"),
                        ("Browser", "firefox"),
                        ("Tasks", "@tasks"),
                        ("Settings", "@control"),
                    ];
                    let is_legacy = items.len() == LEGACY.len()
                        && items
                            .iter()
                            .zip(LEGACY)
                            .all(|((l, e), (ll, le))| l == ll && e == le);
                    if is_legacy {
                        c.pinned = pinned_defaults();
                    } else if !items.is_empty() {
                        c.pinned = items;
                    }
                }
                _ => {}
            }
        }
        c
    }
    pub fn to_text(&self) -> String {
        // Forged pub fields are canonicalised like parse
        // (proof23): no line/separator injection on write.
        fn clean_label(v: &str, max: usize) -> String {
            v.chars()
                .filter(|c| {
                    !c.is_control()
                        && !crate::settings_bundle::is_bidi_or_zero_width(*c)
                        && !matches!(c, ';' | ':' | '=')
                })
                .take(max)
                .collect::<String>()
                .trim()
                .to_string()
        }
        let color = |v: &str, fallback: &str| {
            normalize_hex_color(v).unwrap_or_else(|| fallback.to_string())
        };
        let d = ShellConfig::default();
        let start_label = clean_label(&self.start_label, 16);
        format!(
            "# Crabby Shell config\nstart_label={}\naccent={}\ncrab_body={}\ncrab_dark={}\ncrab_belly={}\ncrab_background={}\ncrab_plate={}\nbar_height={}\nshow_clock={}\nnotifications={}\nclipboard_history_max={}\npinned={}\n",
            if start_label.is_empty() { d.start_label.clone() } else { start_label },
            color(&self.accent, &d.accent),
            color(&self.crab.body, &d.crab.body),
            color(&self.crab.dark, &d.crab.dark),
            color(&self.crab.belly, &d.crab.belly),
            color(&self.crab.background, &d.crab.background),
            self.crab.plate,
            self.bar_height.clamp(44, 72),
            self.show_clock,
            self.notifications_enabled,
            self.clipboard_history_max.clamp(1, 200),
            self.pinned
                .iter()
                .filter_map(|(l, e)| {
                    let label = clean_label(l, 32);
                    let exec_ok = !e.is_empty()
                        && e.len() <= 256
                        && !e.chars().any(|ch| {
                            ch.is_control()
                                || ch.is_whitespace()
                                || crate::settings_bundle::is_bidi_or_zero_width(ch)
                                || matches!(ch, ';' | '=')
                        });
                    (!label.is_empty() && exec_ok).then(|| format!("{label}:{e}"))
                })
                .take(10)
                .collect::<Vec<_>>()
                .join(";"),
        )
    }
}
pub fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("CRABBY_SHELL_CONFIG") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .unwrap_or_else(|| PathBuf::from(".config"));
    base.join("crabby-shell/config")
}
pub fn load_config() -> ShellConfig {
    std::fs::read_to_string(config_path())
        .map(|t| ShellConfig::parse(&t))
        .unwrap_or_default()
}

// ----- notifications -----
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Urgency {
    Low,
    Normal,
    Critical,
}
/// A notification action button. `id` is an opaque identifier
/// the HOST maps to behaviour; it is never a shell command,
/// path or URL to execute/open, so a notification producer
/// cannot turn a click into code execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationAction {
    pub id: String,
    pub label: String,
}
impl NotificationAction {
    /// Validate: id is `[A-Za-z0-9_-]{1,64}`, label 1..=40 chars,
    /// neither may contain control characters.
    pub fn new(id: &str, label: &str) -> Option<Self> {
        let id_ok = (1..=64).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        let label = label.trim();
        let label_ok = (1..=40).contains(&label.chars().count())
            && !label
                .chars()
                .any(|c| c.is_control() || crate::settings_bundle::is_bidi_or_zero_width(c));
        (id_ok && label_ok).then(|| Self {
            id: id.into(),
            label: label.into(),
        })
    }
}
#[derive(Clone, Debug, PartialEq)]
pub struct Notification {
    pub id: u64,
    pub app: String,
    pub title: String,
    pub body: String,
    pub urgency: Urgency,
    pub created_unix: i64,
    pub read: bool,
    /// freedesktop app_icon (name or file URI), empty if none.
    pub icon: String,
    /// Validated action buttons; id "default" is the body click.
    pub actions: Vec<NotificationAction>,
    pub category: String,
    /// Resident: stay in the center after an action is invoked.
    pub resident: bool,
    /// Transient: never persisted, dropped when it expires/closes.
    pub transient: bool,
    /// Absolute expiry (unix ms); None = never auto-expires.
    pub expires_at_ms: Option<i64>,
    /// D-Bus sender unique name (for ActionInvoked routing), if any.
    pub sender: String,
}
impl Notification {
    pub fn new(id: u64, app: &str, title: &str, body: &str, urgency: Urgency, now: i64) -> Self {
        Self {
            id,
            app: app.into(),
            title: title.into(),
            body: body.into(),
            urgency,
            created_unix: now,
            read: false,
            icon: String::new(),
            actions: Vec::new(),
            category: String::new(),
            resident: false,
            transient: false,
            expires_at_ms: None,
            sender: String::new(),
        }
    }
}
#[derive(Clone, Debug)]
pub struct NotificationCenter {
    items: Vec<Notification>,
    next_id: u64,
    pub max: usize,
}
impl Default for NotificationCenter {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            next_id: 1,
            max: 50,
        }
    }
}
/// Clean a directly-constructed/persisted notification the
/// way `push_with_actions` cleans a live one (proof23):
/// capped, control/spoof-free text and at most 3 validated,
/// deduped actions.
fn clean_notification(mut n: Notification) -> Notification {
    fn clean(t: &str, max: usize) -> String {
        t.chars()
            .filter(|c| {
                (!c.is_control() || *c == ' ') && !crate::settings_bundle::is_bidi_or_zero_width(*c)
            })
            .take(max)
            .collect()
    }
    n.app = clean(&n.app, 64);
    n.title = clean(&n.title, 200);
    n.body = clean(&n.body, 1000);
    n.icon = clean(&n.icon, 256);
    n.category = clean(&n.category, 64);
    n.sender = clean(&n.sender, 128);
    let mut kept: Vec<NotificationAction> = Vec::new();
    for a in n.actions {
        if kept.len() < 3 && !kept.iter().any(|k| k.id == a.id) {
            if let Some(v) = NotificationAction::new(&a.id, &a.label) {
                kept.push(v);
            }
        }
    }
    n.actions = kept;
    n
}

impl NotificationCenter {
    pub fn push(
        &mut self,
        app: &str,
        title: &str,
        body: &str,
        urgency: Urgency,
        now_unix: i64,
    ) -> u64 {
        self.push_with_actions(app, title, body, urgency, now_unix, Vec::new())
    }
    /// Push with action buttons. Title/body/app are length-capped
    /// and stripped of control characters (a producer must not
    /// forge UI lines or exhaust memory); invalid/duplicate
    /// actions are dropped, at most 3 are kept.
    pub fn push_with_actions(
        &mut self,
        app: &str,
        title: &str,
        body: &str,
        urgency: Urgency,
        now_unix: i64,
        actions: Vec<NotificationAction>,
    ) -> u64 {
        let clean = |t: &str, max: usize| -> String {
            t.chars()
                .filter(|c| !c.is_control() || *c == ' ')
                .take(max)
                .collect()
        };
        let mut kept: Vec<NotificationAction> = Vec::new();
        for a in actions {
            if kept.len() < 3 && !kept.iter().any(|k| k.id == a.id) {
                if let Some(v) = NotificationAction::new(&a.id, &a.label) {
                    kept.push(v);
                }
            }
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.items.insert(0, {
            let mut n = Notification::new(
                id,
                &clean(app, 64),
                &clean(title, 200),
                &clean(body, 1000),
                urgency,
                now_unix,
            );
            n.actions = kept;
            n
        });
        // Cap: drop oldest read first, then oldest overall (never the new one).
        while self.items.len() > self.max.max(1) {
            let idx = self
                .items
                .iter()
                .rposition(|n| n.read && n.id != id)
                .unwrap_or(self.items.len() - 1);
            self.items.remove(idx);
        }
        id
    }
    pub fn items(&self) -> &[Notification] {
        &self.items
    }
    pub fn unread(&self) -> usize {
        self.items.iter().filter(|n| !n.read).count()
    }
    pub fn mark_all_read(&mut self) {
        for n in &mut self.items {
            n.read = true;
        }
    }
    pub fn dismiss(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|n| n.id != id);
        self.items.len() != before
    }
    pub fn clear(&mut self) {
        self.items.clear();
    }
    /// Restore previously dismissed/cleared notifications
    /// (agent undo): items whose id is not currently live are
    /// re-inserted in snapshot order; live items are untouched.
    /// Returns how many came back.
    pub fn restore_items(&mut self, snapshot: Vec<Notification>) -> usize {
        let mut restored = 0;
        for item in snapshot.into_iter().rev() {
            if !self.items.iter().any(|n| n.id == item.id) {
                self.next_id = self.next_id.max(item.id.saturating_add(1));
                self.items.insert(0, clean_notification(item));
                restored += 1;
            }
        }
        // Restore honours the cap like push/upsert (proof23).
        while self.items.len() > self.max.max(1) {
            let idx = self
                .items
                .iter()
                .rposition(|n| n.read)
                .unwrap_or(self.items.len() - 1);
            self.items.remove(idx);
        }
        restored
    }
    /// Insert or atomically replace (freedesktop replaces_id): an
    /// existing id is updated in place and moved to front, keeping
    /// its read state only if the content is unchanged. Returns
    /// true when an existing notification was replaced.
    pub fn upsert(&mut self, mut n: Notification) -> bool {
        if n.id == 0 {
            n.id = self.next_id;
        }
        self.next_id = self.next_id.max(n.id.saturating_add(1));
        n = clean_notification(n);
        let replaced = if let Some(pos) = self.items.iter().position(|x| x.id == n.id) {
            self.items.remove(pos);
            true
        } else {
            false
        };
        let id = n.id;
        self.items.insert(0, n);
        while self.items.len() > self.max.max(1) {
            let idx = self
                .items
                .iter()
                .rposition(|x| x.read && x.id != id)
                .unwrap_or(self.items.len() - 1);
            self.items.remove(idx);
        }
        replaced
    }
    pub fn get(&self, id: u64) -> Option<&Notification> {
        self.items.iter().find(|n| n.id == id)
    }
    pub fn next_id(&self) -> u64 {
        self.next_id
    }
    /// Remove notifications whose absolute expiry has passed;
    /// returns their ids (for NotificationClosed reason=1).
    pub fn expire_due(&mut self, now_ms: i64) -> Vec<u64> {
        let mut gone = Vec::new();
        self.items.retain(|n| match n.expires_at_ms {
            Some(t) if t <= now_ms => {
                gone.push(n.id);
                false
            }
            _ => true,
        });
        gone
    }
    /// Resolve an action click: returns the validated action id
    /// for the host to dispatch, marks the notification read.
    /// Unknown notification/action returns None. Never executes
    /// anything itself.
    pub fn activate_action(&mut self, id: u64, action_id: &str) -> Option<String> {
        let n = self.items.iter_mut().find(|n| n.id == id)?;
        let action = n.actions.iter().find(|a| a.id == action_id)?.id.clone();
        n.read = true;
        Some(action)
    }
    /// Remove non-critical notifications older than `ttl_secs`.
    pub fn expire(&mut self, now_unix: i64, ttl_secs: i64) -> usize {
        let before = self.items.len();
        self.items.retain(|n| {
            n.urgency == Urgency::Critical || now_unix.saturating_sub(n.created_unix) < ttl_secs
        });
        before - self.items.len()
    }
}

// ----- clipboard history -----
/// Heuristic secret detection for shell clipboard previews,
/// mirroring crabby-clipboard's stance (that crate is a full
/// app, so the shell keeps a small local copy rather than
/// depending on it). False positives only mask a preview.
pub fn looks_sensitive_clipboard(text: &str) -> bool {
    let t = text.trim();
    if t.contains("-----BEGIN") && t.contains("PRIVATE KEY") {
        return true;
    }
    for prefix in [
        "ghp_",
        "gho_",
        "github_pat_",
        "sk_live_",
        "rk_live_",
        "AKIA",
        "xoxb-",
        "xoxp-",
        "AIza",
        "glpat-",
        "npm_",
        "pypi-",
    ] {
        if let Some(pos) = t.find(prefix) {
            let n = t[pos + prefix.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .count();
            if n > 8 {
                return true;
            }
        }
    }
    for (pos, _) in t.match_indices("sk-") {
        let boundary = pos == 0 || !t.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let n = t[pos + 3..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .count();
        if boundary && n > 8 {
            return true;
        }
    }
    let lower = t.to_ascii_lowercase();
    if lower.contains("bearer ") && t.len() > 24 {
        return true;
    }
    if t.starts_with("eyJ") && t.matches('.').count() == 2 && !t.contains(char::is_whitespace) {
        return true;
    }
    for name in ["password", "passwd", "api_key", "apikey", "secret", "token"] {
        if lower.contains(name) && (t.contains('=') || t.contains(':')) && t.len() < 300 {
            return true;
        }
    }
    // Long single token, >=3 character classes: likely a key.
    if !t.contains(char::is_whitespace) && t.len() >= 20 {
        let classes = [
            t.bytes().any(|b| b.is_ascii_lowercase()),
            t.bytes().any(|b| b.is_ascii_uppercase()),
            t.bytes().any(|b| b.is_ascii_digit()),
            t.bytes().any(|b| !b.is_ascii_alphanumeric()),
        ];
        if classes.iter().filter(|c| **c).count() >= 3 {
            return true;
        }
    }
    false
}
/// One-line preview safe to render/list: sensitive entries are
/// masked (exact length withheld, unlike a char count, to avoid
/// fingerprinting the secret); others are flattened.
pub fn clipboard_preview(text: &str) -> String {
    if looks_sensitive_clipboard(text) {
        "•••••••• (hidden)".to_string()
    } else {
        text.replace(['\n', '\r', '\t'], " ")
    }
}

/// Short kind label for a clipboard entry in the shell panel.
/// Sensitive entries are labelled "Secret" without inspecting
/// them further than the masking check.
pub fn clipboard_kind_label(text: &str) -> &'static str {
    let t = text.trim();
    if looks_sensitive_clipboard(t) {
        "Secret"
    } else if t.starts_with("http://") || t.starts_with("https://") {
        "Link"
    } else if t.contains('@') && !t.contains(char::is_whitespace) && t.contains('.') {
        "Email"
    } else if t.starts_with("cargo ")
        || t.starts_with("git ")
        || t.starts_with("sudo ")
        || t.starts_with("./")
    {
        "Command"
    } else if t.starts_with('/') || t.starts_with("~/") {
        "Path"
    } else if t.contains('\n') {
        "Multi-line"
    } else {
        "Text"
    }
}

/// Compact age for notification cards ("now", "5m ago", "2h ago").
pub fn relative_age_label(now_unix: i64, then_unix: i64) -> String {
    let age = (now_unix - then_unix).max(0);
    if age < 60 {
        "now".into()
    } else if age < 3600 {
        format!("{}m ago", age / 60)
    } else if age < 86_400 {
        format!("{}h ago", age / 3600)
    } else {
        format!("{}d ago", age / 86_400)
    }
}

/// Group notification indices by app, preserving first-seen app
/// order (newest group first, as items are newest-first) and
/// item order inside each group. The shell notification center
/// renders one header per group.
pub fn group_notifications_by_app(items: &[Notification]) -> Vec<(String, Vec<usize>)> {
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (i, n) in items.iter().enumerate() {
        if let Some(g) = groups.iter_mut().find(|(app, _)| *app == n.app) {
            g.1.push(i);
        } else {
            groups.push((n.app.clone(), vec![i]));
        }
    }
    groups
}

#[derive(Clone, Debug)]
pub struct ClipboardHistory {
    entries: Vec<String>,
    pub max: usize,
}
impl ClipboardHistory {
    pub fn new(max: usize) -> Self {
        Self {
            entries: Vec::new(),
            max: max.clamp(1, 200),
        }
    }
    /// Record text: newest first, duplicates move to front. Empty and
    /// >64 KiB payloads are rejected. Returns whether it was stored.
    pub fn push(&mut self, text: &str) -> bool {
        let text = text.trim_end_matches(['\n', '\r']);
        if text.trim().is_empty() || text.len() > 64 * 1024 {
            return false;
        }
        self.entries.retain(|e| e != text);
        self.entries.insert(0, text.to_string());
        self.entries.truncate(self.max);
        true
    }
    pub fn entries(&self) -> &[String] {
        &self.entries
    }
    pub fn remove(&mut self, index: usize) -> Option<String> {
        (index < self.entries.len()).then(|| self.entries.remove(index))
    }
    pub fn clear(&mut self) {
        self.entries.clear();
    }
    pub fn search(&self, query: &str) -> Vec<&String> {
        let q = query.trim().to_lowercase();
        self.entries
            .iter()
            .filter(|e| q.is_empty() || e.to_lowercase().contains(&q))
            .collect()
    }
}
impl Default for ClipboardHistory {
    fn default() -> Self {
        Self::new(30)
    }
}

// ----- calculator -----
/// Evaluate `+ - * / %`, parentheses and unary minus. `%` is modulo.
pub fn eval_expr(input: &str) -> Result<f64, String> {
    struct P<'a> {
        chars: Vec<char>,
        pos: usize,
        depth: usize,
        _src: &'a str,
    }
    impl P<'_> {
        fn peek(&mut self) -> Option<char> {
            while self.chars.get(self.pos) == Some(&' ') {
                self.pos += 1;
            }
            self.chars.get(self.pos).copied()
        }
        fn bump(&mut self) -> Option<char> {
            let c = self.peek()?;
            self.pos += 1;
            Some(c)
        }
        fn expr(&mut self) -> Result<f64, String> {
            let mut v = self.term()?;
            loop {
                match self.peek() {
                    Some('+') => {
                        self.bump();
                        v += self.term()?;
                    }
                    Some('-') => {
                        self.bump();
                        v -= self.term()?;
                    }
                    _ => return Ok(v),
                }
            }
        }
        fn term(&mut self) -> Result<f64, String> {
            let mut v = self.factor()?;
            loop {
                match self.peek() {
                    Some('*') => {
                        self.bump();
                        v *= self.factor()?;
                    }
                    Some('/') => {
                        self.bump();
                        let d = self.factor()?;
                        if d == 0.0 {
                            return Err("Division by zero".into());
                        }
                        v /= d;
                    }
                    Some('%') => {
                        self.bump();
                        let d = self.factor()?;
                        if d == 0.0 {
                            return Err("Division by zero".into());
                        }
                        v %= d;
                    }
                    _ => return Ok(v),
                }
            }
        }
        fn factor(&mut self) -> Result<f64, String> {
            match self.peek() {
                Some('-') => {
                    self.bump();
                    Ok(-self.factor()?)
                }
                Some('+') => {
                    self.bump();
                    self.factor()
                }
                _ => self.primary(),
            }
        }
        fn primary(&mut self) -> Result<f64, String> {
            match self.bump() {
                Some('(') => {
                    self.depth += 1;
                    if self.depth > 64 {
                        return Err("Too deeply nested".into());
                    }
                    let v = self.expr()?;
                    self.depth -= 1;
                    if self.bump() != Some(')') {
                        return Err("Missing )".into());
                    }
                    Ok(v)
                }
                Some(c) if c.is_ascii_digit() || c == '.' => {
                    let mut s = String::from(c);
                    while let Some(c) = self.chars.get(self.pos).copied() {
                        if c.is_ascii_digit() || c == '.' {
                            s.push(c);
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    s.parse::<f64>().map_err(|_| format!("Bad number {s}"))
                }
                Some(c) => Err(format!("Unexpected '{c}'")),
                None => Err("Incomplete expression".into()),
            }
        }
    }
    if input.trim().is_empty() {
        return Err("Empty expression".into());
    }
    let mut p = P {
        chars: input.chars().collect(),
        pos: 0,
        depth: 0,
        _src: input,
    };
    let v = p.expr()?;
    if p.peek().is_some() {
        return Err("Trailing characters".into());
    }
    if !v.is_finite() {
        return Err("Result out of range".into());
    }
    Ok(v)
}
pub fn format_result(v: f64) -> String {
    if v == v.trunc() && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        let s = format!("{v:.10}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}
#[derive(Clone, Debug, Default)]
pub struct Calculator {
    pub display: String,
    pub error: Option<String>,
    just_evaluated: bool,
}
impl Calculator {
    pub fn press(&mut self, key: &str) {
        match key {
            "C" => {
                self.display.clear();
                self.error = None;
                self.just_evaluated = false;
            }
            "⌫" | "Del" => {
                self.display.pop();
                self.error = None;
                self.just_evaluated = false;
            }
            "=" => match eval_expr(&self.display) {
                Ok(v) => {
                    self.display = format_result(v);
                    self.error = None;
                    self.just_evaluated = true;
                }
                Err(e) => self.error = Some(e),
            },
            k if k.len() == 1 && "0123456789.+-*/%()".contains(k) => {
                // Digit after a result starts fresh; operator continues.
                if self.just_evaluated
                    && (k.chars().next().is_some_and(|c| c.is_ascii_digit()) || k == ".")
                {
                    self.display.clear();
                }
                self.just_evaluated = false;
                self.error = None;
                if self.display.len() < 64 {
                    self.display.push_str(k);
                }
            }
            _ => {}
        }
    }
}

// ----- screenshot -----
pub fn civil_from_unix(unix_secs: i64, offset_secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let t = unix_secs + offset_secs;
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant algorithm), as in format_date.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}
pub fn screenshot_filename(unix_secs: i64, offset_secs: i64) -> String {
    let (y, mo, d, h, mi, s) = civil_from_unix(unix_secs, offset_secs);
    format!("crabby-screenshot-{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}.png")
}
pub fn screenshot_dir() -> PathBuf {
    if let Ok(p) = std::env::var("CRABBY_SCREENSHOT_DIR") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    std::env::var("HOME")
        .map(|h| PathBuf::from(h).join("Pictures"))
        .unwrap_or_else(|_| PathBuf::from("."))
}
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}
/// Encode ARGB pixels (`0xAARRGGBB`, framebuffer format) as a PNG
/// with stored (uncompressed) deflate blocks. Valid PNG, larger
/// than a filtered/compressed encode; no new dependencies.
pub fn encode_png(width: u32, height: u32, pixels: &[u32]) -> Vec<u8> {
    let mut raw = Vec::with_capacity((width as usize * 4 + 1) * height as usize);
    for y in 0..height as usize {
        raw.push(0u8); // filter: none
        for x in 0..width as usize {
            let px = pixels.get(y * width as usize + x).copied().unwrap_or(0);
            raw.extend_from_slice(&[
                (px >> 16) as u8,
                (px >> 8) as u8,
                px as u8,
                (px >> 24) as u8,
            ]);
        }
    }
    let mut idat = vec![0x78u8, 0x01]; // zlib header, stored blocks
    for (i, chunk) in raw.chunks(65_535).enumerate() {
        let last = (i + 1) * 65_535 >= raw.len();
        idat.push(u8::from(last));
        let len = chunk.len() as u16;
        idat.extend_from_slice(&len.to_le_bytes());
        idat.extend_from_slice(&(!len).to_le_bytes());
        idat.extend_from_slice(chunk);
    }
    if raw.is_empty() {
        idat.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    idat.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let chunk = |png: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]| {
        png.extend_from_slice(&(data.len() as u32).to_be_bytes());
        png.extend_from_slice(kind);
        png.extend_from_slice(data);
        let mut crc_data = kind.to_vec();
        crc_data.extend_from_slice(data);
        png.extend_from_slice(&crc32(&crc_data).to_be_bytes());
    };
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    chunk(&mut png, b"IHDR", &ihdr);
    chunk(&mut png, b"IDAT", &idat);
    chunk(&mut png, b"IEND", &[]);
    png
}
/// Save a screenshot PNG into `dir`, never overwriting (`-1`, `-2`, ...).
/// Uses `create_new` (no exists-check/write race, no following a
/// pre-planted symlink) and, on Unix, mode 0600: a screenshot may
/// show private content, so it is not world-readable by default.
pub fn save_screenshot_png(
    dir: &Path,
    width: u32,
    height: u32,
    pixels: &[u32],
    unix_secs: i64,
    offset_secs: i64,
) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let name = screenshot_filename(unix_secs, offset_secs);
    let stem = name.trim_end_matches(".png");
    for n in 0..1000 {
        let path = if n == 0 {
            dir.join(&name)
        } else {
            dir.join(format!("{stem}-{n}.png"))
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(&encode_png(width, height, pixels))?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "too many screenshots in the same second",
    ))
}

#[cfg(test)]
mod basics_tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_fallbacks() {
        let c = ShellConfig::parse(
            "start_label=Crab\naccent=#0AF\ncrab_body=#123456\nbar_height=999\nnotifications=false\npinned=Files:crabbyfiles;Calc:@calculator;Bad\nbogus=1\n",
        );
        assert_eq!(c.start_label, "Crab");
        assert_eq!(c.accent, "#00aaff");
        assert_eq!(c.crab.body, "#123456");
        assert_eq!(c.bar_height, 72);
        assert!(!c.notifications_enabled);
        assert_eq!(c.pinned.len(), 2);
        assert_eq!(ShellConfig::parse(&c.to_text()), c);
        assert_eq!(ShellConfig::parse("accent=notacolor").accent, "#f06423");
        // Default pins are the suite defaults; the exact pre-suite
        // placeholder set migrates, custom pins survive.
        assert_eq!(ShellConfig::default().pinned, pinned_defaults());
        let legacy = ShellConfig::parse(
            "pinned=Files:crabbyfiles;Terminal:xterm;Browser:firefox;Tasks:@tasks;Settings:@control\n",
        );
        assert_eq!(legacy.pinned, pinned_defaults());
        let custom = ShellConfig::parse("pinned=Files:crabbyfiles;Terminal:xterm\n");
        assert_eq!(custom.pinned.len(), 2);
        assert_eq!(custom.pinned[1].1, "xterm");
    }

    #[test]
    fn crab_svg_custom_and_injection_safe() {
        let mut s = CrabStyle::default();
        s.body = "#00b3a4".into();
        let svg = crab_svg(&s, 128);
        assert!(svg.contains("width=\"128\"") && svg.contains("#00b3a4"));
        assert!(svg.contains("<ellipse"));
        s.body = "\"><script>alert(1)</script>".into();
        let svg = crab_svg(&s, 99999);
        assert!(!svg.contains("script") && svg.contains("#f06423"));
        assert!(svg.contains("width=\"1024\""));
    }

    #[test]
    fn notifications_unread_expire_cap() {
        let mut n = NotificationCenter {
            max: 3,
            ..Default::default()
        };
        n.push("Files", "Copy done", "3 files", Urgency::Normal, 100);
        let crit = n.push("Shell", "Disk full", "", Urgency::Critical, 100);
        assert_eq!(n.unread(), 2);
        n.mark_all_read();
        assert_eq!(n.unread(), 0);
        assert_eq!(n.expire(100 + 3600, 60), 1); // critical survives
        assert_eq!(n.items()[0].id, crit);
        for i in 0..5 {
            n.push("A", &format!("t{i}"), "", Urgency::Low, 200);
        }
        assert_eq!(n.items().len(), 3);
        assert!(n.dismiss(n.items()[0].id));
        n.clear();
        assert!(n.items().is_empty());
    }

    #[test]
    fn clipboard_history_dedupe_and_limits() {
        let mut h = ClipboardHistory::new(3);
        assert!(h.push("one"));
        assert!(h.push("two\n"));
        assert!(h.push("one")); // moves to front, no duplicate
        assert_eq!(h.entries(), ["one", "two"]);
        assert!(!h.push("   "));
        assert!(!h.push(&"x".repeat(64 * 1024 + 1)));
        h.push("three");
        h.push("four");
        assert_eq!(h.entries(), ["four", "three", "one"]);
        assert_eq!(h.search("THR").len(), 1);
        assert_eq!(h.remove(0).as_deref(), Some("four"));
    }

    #[test]
    fn calculator_eval_and_keys() {
        assert_eq!(eval_expr("2+3*4").unwrap(), 14.0);
        assert_eq!(eval_expr("(2+3)*4").unwrap(), 20.0);
        assert_eq!(eval_expr("-5+10/4").unwrap(), -2.5);
        assert_eq!(eval_expr("10%3").unwrap(), 1.0);
        assert!(eval_expr("1/0").is_err());
        assert!(eval_expr("2+").is_err());
        assert!(eval_expr("2 2").is_err());
        assert!(eval_expr("((((((((((1").is_err());
        let mut c = Calculator::default();
        for k in ["1", "2", "+", "3", "="] {
            c.press(k);
        }
        assert_eq!(c.display, "15");
        c.press("7"); // fresh entry after result
        assert_eq!(c.display, "7");
        c.press("⌫");
        assert_eq!(c.display, "");
        c.press("C");
        assert!(c.error.is_none());
    }

    #[test]
    fn screenshot_name_and_png() {
        assert_eq!(
            screenshot_filename(0, 0),
            "crabby-screenshot-19700101-000000.png"
        );
        assert_eq!(civil_from_unix(1_700_000_000, 0).0, 2023);
        let png = encode_png(2, 1, &[0xffff_0000, 0xff00_ff00]);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert!(png.windows(4).any(|w| w == b"IEND"));
        let dir = std::env::temp_dir().join(format!("crabby-shot-test-{}", std::process::id()));
        let p1 = save_screenshot_png(&dir, 1, 1, &[0xff00_0000], 0, 0).unwrap();
        let p2 = save_screenshot_png(&dir, 1, 1, &[0xff00_0000], 0, 0).unwrap();
        assert_ne!(p1, p2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ----- persistence: clipboard history + notification center -----
// Plain escaped-line files under the data dir, atomic replace,
// 0600 on Unix. Sensitive clipboard entries are never written
// (same privacy default as crabby-clipboard); transient
// notifications are never written.

pub fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("CRABBY_SHELL_DATA_DIR") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".local/share"))
        })
        .unwrap_or_else(|| PathBuf::from(".local/share"))
        .join("crabby-shell")
}
pub fn clipboard_history_path() -> PathBuf {
    std::env::var("CRABBY_CLIPBOARD_FILE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir().join("clipboard-history.txt"))
}
pub fn notifications_path() -> PathBuf {
    std::env::var("CRABBY_NOTIFICATIONS_FILE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir().join("notifications.txt"))
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c => o.push(c),
        }
    }
    o
}
fn unesc(s: &str) -> Option<String> {
    let mut o = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next()? {
                '\\' => o.push('\\'),
                'n' => o.push('\n'),
                'r' => o.push('\r'),
                't' => o.push('\t'),
                _ => return None,
            }
        } else {
            o.push(c);
        }
    }
    Some(o)
}

/// Conservative secret heuristic for clipboard persistence: known
/// token prefixes, private-key blocks, and long high-entropy-ish
/// single tokens. False positives only cost one history entry.
pub fn looks_sensitive_clip(text: &str) -> bool {
    let t = text.trim();
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "github_pat_",
        "sk-",
        "sk_live_",
        "rk_live_",
        "AKIA",
        "xoxb-",
        "xoxp-",
        "AIza",
        "-----BEGIN",
        "password=",
        "passwd=",
        "secret=",
        "token=",
        "Bearer ",
    ];
    if PREFIXES
        .iter()
        .any(|p| t.starts_with(p) || t.contains(&format!("\n{p}")))
    {
        return true;
    }
    // One token, >=40 chars, mixed classes, no spaces: likely a key.
    if t.len() >= 40 && !t.contains(char::is_whitespace) {
        let classes = [
            t.bytes().any(|b| b.is_ascii_lowercase()),
            t.bytes().any(|b| b.is_ascii_uppercase()),
            t.bytes().any(|b| b.is_ascii_digit()),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if classes >= 3 {
            return true;
        }
    }
    false
}

impl ClipboardHistory {
    /// Serialise newest-first; returns (text, withheld_sensitive).
    pub fn serialize(&self) -> (String, usize) {
        let mut out = String::from("crabby-shell-clipboard 1\n");
        let mut withheld = 0;
        for e in &self.entries {
            if looks_sensitive_clip(e) {
                withheld += 1;
                continue;
            }
            out.push_str(&esc(e));
            out.push('\n');
        }
        (out, withheld)
    }
    pub fn deserialize(text: &str, max: usize) -> Option<ClipboardHistory> {
        let mut lines = text.lines();
        if lines.next()? != "crabby-shell-clipboard 1" {
            return None;
        }
        let mut h = ClipboardHistory::new(max);
        // File is newest-first; push in reverse so order survives.
        let entries: Vec<String> = lines.filter_map(unesc).collect();
        for e in entries.iter().rev() {
            h.push(e);
        }
        Some(h)
    }
    pub fn save_to(&self, path: &Path) -> std::io::Result<usize> {
        let (text, withheld) = self.serialize();
        atomic_write_private(path, text.as_bytes())?;
        Ok(withheld)
    }
    pub fn load_from(path: &Path, max: usize) -> ClipboardHistory {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| ClipboardHistory::deserialize(&t, max))
            .unwrap_or_else(|| ClipboardHistory::new(max))
    }
}

impl NotificationCenter {
    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-shell-notifications 1\n");
        for n in &self.items {
            if n.transient {
                continue;
            }
            let urg = match n.urgency {
                Urgency::Low => 0,
                Urgency::Normal => 1,
                Urgency::Critical => 2,
            };
            let actions = n
                .actions
                .iter()
                .map(|a| format!("{}\u{1f}{}", esc(&a.id), esc(&a.label)))
                .collect::<Vec<_>>()
                .join("\u{1e}");
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                n.id,
                n.created_unix,
                urg,
                u8::from(n.read),
                u8::from(n.resident),
                esc(&n.app),
                esc(&n.title),
                esc(&n.body),
                esc(&n.icon),
                format!("{}\t{}", esc(&n.category), actions)
            ));
        }
        out
    }
    pub fn deserialize(text: &str, max: usize) -> Option<NotificationCenter> {
        let mut lines = text.lines();
        if lines.next()? != "crabby-shell-notifications 1" {
            return None;
        }
        let mut c = NotificationCenter {
            max: max.max(1),
            ..Default::default()
        };
        let rows: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();
        for line in rows.iter().rev() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 11 {
                continue;
            }
            let (Ok(id), Ok(created)) = (f[0].parse::<u64>(), f[1].parse::<i64>()) else {
                continue;
            };
            let mut n = Notification::new(
                id,
                &unesc(f[5])?,
                &unesc(f[6])?,
                &unesc(f[7])?,
                match f[2] {
                    "0" => Urgency::Low,
                    "2" => Urgency::Critical,
                    _ => Urgency::Normal,
                },
                created,
            );
            n.read = f[3] == "1";
            n.resident = f[4] == "1";
            n.icon = unesc(f[8]).unwrap_or_default();
            n.category = unesc(f[9]).unwrap_or_default();
            n.actions = f[10]
                .split('\u{1e}')
                .filter(|a| !a.is_empty())
                .filter_map(|a| {
                    let (id, label) = a.split_once('\u{1f}')?;
                    NotificationAction::new(&unesc(id)?, &unesc(label)?)
                })
                .collect();
            c.upsert(n);
        }
        Some(c)
    }
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        atomic_write_private(path, self.serialize().as_bytes())
    }
    pub fn load_from(path: &Path, max: usize) -> NotificationCenter {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| NotificationCenter::deserialize(&t, max))
            .unwrap_or_else(|| NotificationCenter {
                max: max.max(1),
                ..Default::default()
            })
    }
}

/// Write via temp file + rename in the same directory; 0600 on Unix
/// (clipboard/notification contents are private by default).
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => Path::new(".").to_path_buf(),
    };
    std::fs::create_dir_all(&dir)?;
    // Unpredictable temp name + create_new: a pre-planted
    // predictable temp (e.g. `state.tmp` symlinked at a
    // victim file) is never followed, truncated, chmodded,
    // or deleted by us, and concurrent writers never share
    // one temp. Only a temp we created is removed, and only
    // on our own failure. Renaming onto the target replaces
    // a symlinked target itself rather than writing through
    // it.
    let mut last_err = None;
    for _ in 0..16 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!(
            ".{}.tmp-{}-{nonce}-{n}",
            path.file_name().unwrap_or_default().to_string_lossy(),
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
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        let write_result = (|| -> std::io::Result<()> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(bytes)?;
            file.sync_all()
        })();
        if let Err(e) = write_result {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        drop(file);
        return match std::fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        };
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, "temp name collision")
    }))
}

#[cfg(test)]
mod persistence_tests {
    use super::*;
    #[test]
    fn clipboard_roundtrip_withholds_secrets() {
        let mut h = ClipboardHistory::new(10);
        h.push("hello\nworld\ttab \\ slash");
        h.push("ghp_0123456789abcdefghij");
        h.push("https://crabbyfiles.com");
        let (text, withheld) = h.serialize();
        assert_eq!(withheld, 1);
        assert!(!text.contains("ghp_"));
        let back = ClipboardHistory::deserialize(&text, 10).unwrap();
        assert_eq!(
            back.entries(),
            ["https://crabbyfiles.com", "hello\nworld\ttab \\ slash"]
        );
        assert!(ClipboardHistory::deserialize("nope", 10).is_none());
        assert!(looks_sensitive_clip("AKIAIOSFODNN7EXAMPLE"));
        assert!(!looks_sensitive_clip(
            "a normal sentence with several words in it ok"
        ));
    }
    #[test]
    fn notifications_roundtrip_skips_transient() {
        let mut c = NotificationCenter::default();
        let mut n = Notification::new(7, "Files", "Done", "3 files", Urgency::Critical, 100);
        n.actions = vec![
            NotificationAction::new("default", "Open").unwrap(),
            NotificationAction::new("undo", "Undo").unwrap(),
        ];
        n.resident = true;
        c.upsert(n);
        let mut t = Notification::new(8, "X", "temp", "", Urgency::Low, 101);
        t.transient = true;
        c.upsert(t);
        let back = NotificationCenter::deserialize(&c.serialize(), 50).unwrap();
        assert_eq!(back.items().len(), 1);
        assert_eq!(back.items()[0].id, 7);
        assert_eq!(back.items()[0].actions.len(), 2);
        assert!(back.next_id() > 7);
    }
    #[test]
    fn upsert_replaces_and_expire_due() {
        let mut c = NotificationCenter::default();
        c.upsert(Notification::new(3, "A", "one", "", Urgency::Normal, 0));
        let mut n = Notification::new(3, "A", "two", "", Urgency::Normal, 1);
        n.expires_at_ms = Some(5000);
        assert!(c.upsert(n));
        assert_eq!(c.items().len(), 1);
        assert_eq!(c.items()[0].title, "two");
        assert!(c.expire_due(4999).is_empty());
        assert_eq!(c.expire_due(5000), vec![3]);
    }

    #[test]
    fn panel_helpers_group_label_and_age() {
        let items = vec![
            Notification::new(1, "Files", "Copy complete", "", Urgency::Normal, 100),
            Notification::new(2, "Shell", "Screenshot saved", "", Urgency::Normal, 90),
            Notification::new(3, "Files", "Copy complete", "", Urgency::Normal, 80),
        ];
        let groups = group_notifications_by_app(&items);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].0, "Files");
        assert_eq!(groups[0].1, vec![0, 2]);
        assert_eq!(groups[1].1, vec![1]);
        assert_eq!(clipboard_kind_label("https://crabbyfiles.com"), "Link");
        assert_eq!(
            clipboard_kind_label("cargo test -p crabby-shell"),
            "Command"
        );
        assert_eq!(clipboard_kind_label("hello@crabbyfiles.com"), "Email");
        assert_eq!(clipboard_kind_label("Meeting notes"), "Text");
        assert_eq!(relative_age_label(1000, 990), "now");
        assert_eq!(relative_age_label(1000, 700), "5m ago");
        assert_eq!(relative_age_label(10_000, 2_800), "2h ago");
        assert_eq!(relative_age_label(200_000, 0), "2d ago");
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_config_bool_fail_open_and_duplicate_flip() {
        assert!(
            !ShellConfig::parse("notifications=false\nnotifications=garbage\n")
                .notifications_enabled,
            "appended garbage re-enabled notifications"
        );
        assert!(
            !ShellConfig::parse("notifications=FALSE\n").notifications_enabled
                || !ShellConfig::default().notifications_enabled,
            "non-canonical FALSE enabled notifications"
        );
        assert!(
            !ShellConfig::parse("show_clock=0\n").show_clock || !ShellConfig::default().show_clock
        );
    }
    #[test]
    fn proof23_persisted_notification_cleaned_and_id_saturates() {
        let actions = (0..5)
            .map(|_| "open\u{1f}Open")
            .collect::<Vec<_>>()
            .join("\u{1e}");
        let text = format!(
            "crabby-shell-notifications 1\n{}\t100\t1\t0\t0\tPay\u{202e}evil\tHi\tbody\t\t\t{actions}\n",
            u64::MAX);
        let c = NotificationCenter::deserialize(&text, 50).unwrap();
        assert_eq!(c.items().len(), 1);
        let n = &c.items()[0];
        assert!(
            !n.app.contains('\u{202e}'),
            "bidi app survived: {:?}",
            n.app
        );
        assert!(
            n.actions.len() <= 3,
            "duplicate actions kept: {}",
            n.actions.len()
        );
        let mut c2 = NotificationCenter::default();
        c2.upsert(Notification::new(
            u64::MAX,
            "A",
            "t",
            "",
            Urgency::Normal,
            0,
        ));
        c2.restore_items(vec![Notification::new(
            u64::MAX - 1,
            "A",
            "t",
            "",
            Urgency::Normal,
            0,
        )]);
        let mut old = Notification::new(9, "A", "t", "", Urgency::Normal, 0);
        old.created_unix = i64::MIN;
        c2.upsert(old);
        c2.expire(i64::MAX, 60);
        assert!(c2.get(9).is_none(), "expire wrapped and kept ancient row");
    }
}
