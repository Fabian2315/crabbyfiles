//! Crabby Quick Settings + System Tray core: quick toggles
//! (Wi-Fi, Bluetooth, airplane, Do Not Disturb, night light,
//! dark mode), brightness/volume sliders, battery and power
//! profile, a StatusNotifierItem tray registry model, the
//! calendar/clock flyout date math, real Linux /proc + /sys
//! readouts, and a semantic agent API with permissions, audit
//! and undo. Toggle groups, quantized slider stepping, daily
//! night-light/DND schedules (planning only), an accessibility /
//! focus-order model, tray pinning/search with hostile-input
//! sanitization, and persistence recovery (duplicate/malformed
//! records, v0 migration, non-UTF-8 damage) round out the shell
//! surface.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`)
//! is a three-tab window (Quick Settings / Tray / Calendar) on
//! the shared Crabby UI engine.
//!
//! Honest limits: readouts are real where /proc and /sys expose
//! them and labelled unavailable where they do not (volume,
//! and battery/backlight/Bluetooth in most VMs). System
//! mutations are plan + confirm into the real backend executor
//! (`backend`): allowlisted unprivileged argv only, never sudo,
//! sysfs brightness, and the model updates only when the
//! backend actually applied (dry-run and failure are reported
//! honestly, hardware untouched). The tray is live SNI
//! (`tray_dbus`): watcher owner when the name is free, else
//! host of the existing watcher, with real Activate /
//! ContextMenu / Scroll / dbusmenu clicks; demo items only
//! in --demo.

pub mod agent;
pub mod backend;
pub mod model;
pub mod persist;
pub use crabby_suite_ui::png;
pub mod probe;
pub mod reconcile;
pub mod tray;
pub mod tray_dbus;

pub use agent::{
    ActionInfo, AgentApi, AgentPermissions, AuditEntry, StateSnapshot, MAX_AUDIT_ENTRIES,
    MAX_UNDO_ENTRIES,
};
pub use backend::{
    argv_chain_for_change, argv_for_change, brightness_value, execute_and_apply, execute_plan,
    find_backlight, parse_readback, readback_argv, write_brightness, BackendOutcome, CommandRunner,
    RunnerError, SystemRunner, ALLOWED_PROGRAMS,
};
pub use model::{
    add_months, civil_from_unix, days_in_month, month_grid, next_focus, weekday, AccessNode,
    AccessRole, Battery, CalCell, Change, Civil, DaySchedule, GroupState, MutationPlan,
    PowerProfile, QuickState, ScheduleStatus, Slider, Toggle, ToggleGroup, MINUTES_PER_DAY, MONTHS,
    WEEKDAYS, WEEKDAYS_SHORT,
};
pub use persist::{
    default_store_path, default_store_path_from, deserialize as deserialize_state,
    deserialize_bytes as deserialize_state_bytes, deserialize_bytes_with_tray_pins,
    deserialize_with_tray_pins, load_state, load_state_with_tray_pins, save_state,
    save_state_with_tray_pins, serialize as serialize_state, serialize_with_tray_pins,
    MAX_LINE_CHARS, MAX_STORE_BYTES, MAX_STORE_LINES, MAX_TRAY_PINS,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use probe::{probe_linux, Probe, Readout};
pub use tray::{
    demo_registry, TrayCategory, TrayItem, TrayMenuEntry, TrayRegistry, TrayStatus, ITEM_INTERFACE,
    MAX_ID_CHARS, MAX_MENU_ITEMS, MAX_MENU_ITEM_CHARS, MAX_TITLE_CHARS, MAX_TOOLTIP_CHARS,
    MAX_TRAY_ITEMS, MENU_INTERFACE, WATCHER_PATH, WATCHER_SERVICE,
};
pub use tray_dbus::{item_from_props, parse_menu_layout, parse_registered, SniTransport, TrayRole};

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Local UTC offset in minutes: env CRABBY_TZ_OFFSET_SECS, else
/// the system `date +%z`, else UTC. (Same approach as
/// crabby-clock; no timezone database, fixed offset only.)
pub(crate) fn parse_offset_hhmm(s: &str) -> Option<i32> {
    // Optional trailing newline only (date output); padding
    // and negative zero are not offset spellings.
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s == "-0000" {
        return None;
    }
    let b = s.as_bytes();
    if b.len() != 5 || !(b[0] == b'+' || b[0] == b'-') || !b[1..].iter().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let h = i32::from(b[1] - b'0') * 10 + i32::from(b[2] - b'0');
    let m = i32::from(b[3] - b'0') * 10 + i32::from(b[4] - b'0');
    // Real-world offsets run -12:00..=+14:00: the cap is
    // sign-aware, not a symmetric 14 hours (proof17).
    let max_h = if b[0] == b'-' { 12 } else { 14 };
    if h > max_h || m > 59 || (h == max_h && m > 0) {
        return None;
    }
    let sign = if b[0] == b'-' { -1 } else { 1 };
    Some(sign * (h * 60 + m))
}

pub fn discover_offset_min() -> i32 {
    if let Ok(v) = std::env::var("CRABBY_TZ_OFFSET_SECS") {
        if let Ok(secs) = v.trim().parse::<i64>() {
            if (-14 * 3600..=14 * 3600).contains(&secs) {
                return (secs / 60) as i32;
            }
        }
    }
    #[cfg(unix)]
    let date = "/bin/date";
    #[cfg(not(unix))]
    let date = "date";
    if let Ok(out) = std::process::Command::new(date).arg("+%z").output() {
        if out.stdout.len() <= 64 {
            if let Ok(s) = String::from_utf8(out.stdout) {
                if let Some(min) = parse_offset_hhmm(&s) {
                    return min;
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::parse_offset_hhmm;
    #[test]
    fn depth_offset_parse_is_strict_and_never_slices_unicode() {
        assert_eq!(parse_offset_hhmm("-0500"), Some(-300));
        assert_eq!(parse_offset_hhmm("+1400"), Some(840));
        assert_eq!(parse_offset_hhmm("+9999"), None);
        assert_eq!(parse_offset_hhmm("ééx"), None);
        assert_eq!(parse_offset_hhmm("0500"), None);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::parse_offset_hhmm;
    #[test]
    fn proof11_offset_negative_zero_and_padding_refused() {
        assert_eq!(parse_offset_hhmm("+0000"), Some(0));
        assert_eq!(parse_offset_hhmm("-0000"), None);
        assert_eq!(parse_offset_hhmm(" +0530 "), None);
        assert_eq!(parse_offset_hhmm("+0530\n"), Some(330));
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::parse_offset_hhmm;

    #[test]
    fn proof17_offset_negative_beyond_twelve_hours_refused() {
        // Real-world offsets run -12:00..=+14:00; the cap is
        // sign-aware, not a symmetric 14 hours.
        assert_eq!(parse_offset_hhmm("+1400"), Some(840));
        assert_eq!(parse_offset_hhmm("-1200"), Some(-720));
        assert_eq!(parse_offset_hhmm("-1400"), None);
        assert_eq!(parse_offset_hhmm("-1230"), None);
    }
}
