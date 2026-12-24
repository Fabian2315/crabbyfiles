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
    demo_registry, TrayCategory, TrayIcon, TrayItem, TrayMenuEntry, TrayRegistry, TrayStatus,
    ICON_TARGET_DIM, ITEM_INTERFACE, MAX_ICON_BYTES, MAX_ICON_DIM, MAX_ID_CHARS, MAX_MENU_ITEMS,
    MAX_MENU_ITEM_CHARS, MAX_TITLE_CHARS, MAX_TOOLTIP_CHARS, MAX_TRAY_ITEMS, MENU_INTERFACE,
    WATCHER_PATH, WATCHER_SERVICE,
};
pub use tray_dbus::{
    decode_icon_value, item_from_props, parse_menu_layout, parse_registered, SniTransport, TrayRole,
};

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
    // Exact `date +%z` shape (proof175): one optional trailing
    // LF, no trim-repair of padded/CRLF spellings. Real offsets
    // run -12:00..=+14:00 (crabby-auth parity); -13/-14 mint no
    // false local time. Negative zero is not an offset spelling
    // date emits (proof11).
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
    if m > 59
        || (b[0] == b'+' && (h > 14 || (h == 14 && m > 0)))
        || (b[0] == b'-' && (h > 12 || (h == 12 && m > 0) || (h == 0 && m == 0)))
    {
        return None;
    }
    let sign = if b[0] == b'-' { -1 } else { 1 };
    Some(sign * (h * 60 + m))
}

/// Canonical env offset seconds: optional '-', no sign-plus,
/// leading zeros or surrounding space, whole minutes only
/// (3599 must not silently truncate to 59 minutes).
pub(crate) fn parse_offset_secs(s: &str) -> Option<i32> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || digits.len() > 5
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    let secs: i64 = s.parse().ok()?;
    if !(-12 * 3600..=14 * 3600).contains(&secs) || secs % 60 != 0 {
        return None;
    }
    Some((secs / 60) as i32)
}

pub fn discover_offset_min() -> i32 {
    if let Ok(v) = std::env::var("CRABBY_TZ_OFFSET_SECS") {
        if let Some(min) = parse_offset_secs(&v) {
            return min;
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
    #[test]
    fn proof62_offset_negative_zero_and_env_secs_canonical() {
        assert_eq!(parse_offset_hhmm("-0000"), None);
        assert_eq!(parse_offset_hhmm("+0000"), Some(0));
        assert_eq!(super::parse_offset_secs("3600"), Some(60));
        assert_eq!(super::parse_offset_secs("-18000"), Some(-300));
        for bad in [
            "+3600",
            "03600",
            "3599",
            "-3599",
            " 3600",
            "3600 ",
            "99999999999999999999",
            "50401",
        ] {
            assert_eq!(super::parse_offset_secs(bad), None, "{bad}");
        }
    }
}

#[cfg(test)]
mod proof175_tests {
    use super::{parse_offset_hhmm, parse_offset_secs};
    #[test]
    fn proof175_offset_asymmetric_range_and_exact_shape() {
        // Real offsets run -12:00..=+14:00 (crabby-auth parity,
        // proof173): -13/-14 must not mint a false local time.
        assert_eq!(parse_offset_hhmm("-1200"), Some(-720));
        assert_eq!(parse_offset_hhmm("+1400"), Some(840));
        assert_eq!(parse_offset_hhmm("+0500\n"), Some(300));
        for bad in [
            "-1201",
            "-1300",
            "-1400",
            " +0500",
            "+0500 ",
            "+0500\n\n",
            "\u{a0}+0500",
            "+0500\r\n",
        ] {
            assert_eq!(parse_offset_hhmm(bad), None, "{bad:?}");
        }
        assert_eq!(parse_offset_secs("-43200"), Some(-720));
        assert_eq!(parse_offset_secs("50400"), Some(840));
        for bad in ["-43260", "-46800", "-50400"] {
            assert_eq!(parse_offset_secs(bad), None, "{bad}");
        }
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
