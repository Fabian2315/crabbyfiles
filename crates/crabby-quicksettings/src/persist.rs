//! Quick-settings persistence: toggles, sliders, mute and power
//! profile in a strict line-oriented store with guarded atomic save
//! (bounded no-follow load; unpredictable create-new 0600 temp,
//! fsync, rename, directory fsync; symlinked parents refused),
//! following the login/lock + notifications/widgets patterns.
//!
//! Format (one record per line, `#` comments allowed):
//! ```text
//! crabby-quicksettings 1
//! toggle wifi on
//! slider brightness 72
//! muted off
//! profile balanced
//! saved-radios on off
//! schedule night-light 19:00 07:00
//! schedule dnd off
//! tray-pin <escaped service> <escaped object-path>
//! ```
//! Unknown/malformed lines become repair notes on load (forward
//! compatibility without silent data loss); only a missing or
//! unsupported header, or an oversized file, is an error. Records
//! are exact writer grammar (proof156): LF-terminated, exact
//! field counts, no CRLF repair, a torn final record is dropped
//! with a note, and a foreign BOM is noted, never silent. Version
//! 0 stores migrate forward; non-UTF-8 damage is recovered
//! lossily with a note. Battery is deliberately NOT persisted:
//! it is a live readout, and restoring a stale percentage would be
//! fake data. Values are clamped to slider floors on load, and the
//! airplane invariant (airplane on => radios off) is repaired
//! rather than trusting a hand-edited or torn file.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::model::{DaySchedule, PowerProfile, QuickState, Slider, Toggle};

/// Cap on persisted tray pins (service + object path pairs).
pub const MAX_TRAY_PINS: usize = 128;

fn esc_tray_id(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        // Escape every whitespace (incl. NBSP/U+2003/U+2028,
        // which split_whitespace would split on) and controls,
        // percent-encoding UTF-8 bytes so pins round-trip.
        if c == '%' || c.is_whitespace() || c.is_control() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn unesc_tray_id(s: &str) -> Option<String> {
    // Strict inverse of esc_tray_id: only uppercase %XX escapes
    // of a character esc() would escape (`%`, whitespace,
    // control) decode. A foreign escape (%41, %C3%A9, lowercase
    // %2f) must not launder into a service/path identity the
    // writer never recorded.
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut escaped: Vec<bool> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            if !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
            {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            escaped.push(true);
            i += 3;
        } else {
            out.push(bytes[i]);
            escaped.push(false);
            i += 1;
        }
    }
    let text = String::from_utf8(out).ok()?;
    let mut byte_idx = 0;
    for c in text.chars() {
        let n = c.len_utf8();
        let esc_flags = &escaped[byte_idx..byte_idx + n];
        let escapable = c == '%' || c.is_whitespace() || c.is_control();
        if esc_flags.iter().all(|e| *e) {
            if !escapable {
                return None;
            }
        } else if esc_flags.iter().any(|e| *e) || escapable {
            return None;
        }
        byte_idx += n;
    }
    Some(text)
}

fn clean_tray_pin(service: &str, path: &str) -> Option<(String, String)> {
    // A pin is a tray identity, not a free-form label: only a
    // D-Bus bus name + object path (the shapes the registry
    // itself accepts) can ever match a real item, and anything
    // else could spoof/collide with one in pin surfaces.
    (crate::tray::valid_tray_bus_name(service) && crate::tray::valid_tray_object_path(path))
        .then(|| (service.to_string(), path.to_string()))
}

/// Serialize the persistable part of `state`.
pub fn serialize(state: &QuickState) -> String {
    serialize_with_tray_pins(state, &[])
}

/// Serialize state plus tray pins. Invalid/duplicate pins are
/// dropped and the list is capped, so a hostile in-memory pin
/// (newline/control in the service) can never inject extra
/// store records.
pub fn serialize_with_tray_pins(state: &QuickState, pins: &[(String, String)]) -> String {
    let mut out = String::from("crabby-quicksettings 1\n");
    for t in Toggle::ALL {
        out.push_str(&format!(
            "toggle {} {}\n",
            t.id(),
            if state.get(t) { "on" } else { "off" }
        ));
    }
    for s in [Slider::Brightness, Slider::Volume] {
        // Canonicalise forged slider values at write time so
        // save/reload is identity, not a silent repair.
        out.push_str(&format!(
            "slider {} {}\n",
            s.id(),
            s.clamp(i32::from(state.slider(s)))
        ));
    }
    out.push_str(&format!(
        "muted {}\n",
        if state.muted { "on" } else { "off" }
    ));
    out.push_str(&format!("profile {}\n", state.power_profile.id()));
    for (id, schedule) in [
        ("night-light", state.night_schedule),
        ("dnd", state.dnd_schedule),
    ] {
        match schedule {
            Some(s) if !s.is_empty() && s.start_min < 1440 && s.end_min < 1440 => {
                out.push_str(&format!(
                    "schedule {id} {} {}\n",
                    DaySchedule::fmt_hhmm(s.start_min),
                    DaySchedule::fmt_hhmm(s.end_min)
                ))
            }
            _ => out.push_str(&format!("schedule {id} off\n")),
        }
    }
    if let Some((wifi, bluetooth)) = state.saved_radios() {
        out.push_str(&format!(
            "saved-radios {} {}\n",
            if wifi { "on" } else { "off" },
            if bluetooth { "on" } else { "off" }
        ));
    }
    let mut written: Vec<(String, String)> = Vec::new();
    // Filter/dedupe before the cap (proof14): 4096 junk pins
    // crowded a valid pin out of the take(4096) prefix.
    for (service, path) in pins.iter() {
        if written.len() >= MAX_TRAY_PINS {
            break;
        }
        if let Some(pin) = clean_tray_pin(service, path) {
            if !written.contains(&pin) {
                out.push_str(&format!(
                    "tray-pin {} {}\n",
                    esc_tray_id(&pin.0),
                    esc_tray_id(&pin.1)
                ));
                written.push(pin);
            }
        }
    }
    out
}

/// Canonical decimal as `serialize` writes it.
fn canon_i64(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

fn parse_on_off(s: Option<&str>) -> Option<bool> {
    // Canonical writer values only; true/1 aliases are
    // malformed records, not a second spelling of a setting.
    match s {
        Some("on") => Some(true),
        Some("off") => Some(false),
        _ => None,
    }
}

/// Hard caps so a corrupt/hostile store cannot exhaust memory:
/// the real file is a few hundred bytes.
pub const MAX_STORE_BYTES: usize = 256 * 1024;
pub const MAX_STORE_LINES: usize = 4096;
pub const MAX_LINE_CHARS: usize = 512;

/// Parse a store file into a state (battery left `None` — callers
/// seed it from a live probe). Returns the state plus human-readable
/// repair notes for anything that had to be fixed up, so the UI can
/// say what happened instead of silently changing settings.
///
/// Recovery contract: a recognizable header (version 0 or 1) with
/// any mixture of valid, duplicate, unknown and malformed records
/// still loads — valid records win, everything else becomes a
/// repair note. Only a missing/unsupported header or an oversized
/// file is an error. Version 0 (pre-schedule format, same record
/// shapes) migrates forward with a note; saving always writes v1.
pub fn deserialize(text: &str) -> Result<(QuickState, Vec<String>), String> {
    let (state, repairs, _pins) = deserialize_with_tray_pins(text)?;
    Ok((state, repairs))
}

/// Like [`deserialize`], also returning persisted tray pins.
pub fn deserialize_with_tray_pins(
    text: &str,
) -> Result<(QuickState, Vec<String>, Vec<(String, String)>), String> {
    if text.len() > MAX_STORE_BYTES {
        return Err(format!(
            "quick-settings store too large ({} bytes, limit {MAX_STORE_BYTES})",
            text.len()
        ));
    }
    let mut state = QuickState::default();
    let mut tray_pins: Vec<(String, String)> = Vec::new();
    let mut repairs = Vec::new();
    // Editors on other platforms may prepend a UTF-8 BOM; the
    // writer never does, so stripping it is a noted repair.
    let text = match text.strip_prefix('\u{feff}') {
        Some(rest) => {
            repairs.push("UTF-8 BOM stripped from store header".into());
            rest
        }
        None => text,
    };
    let mut saw_header = false;
    let mut seen: Vec<String> = Vec::new();
    // First value wins: an appended duplicate record must
    // not override the value the store first declared (the
    // repair note still surfaces the corruption).
    let mut is_duplicate = |key: &str, repairs: &mut Vec<String>| -> bool {
        if seen.iter().any(|k| k == key) {
            repairs.push(format!("duplicate {key} record ignored; first value wins"));
            true
        } else {
            seen.push(key.to_string());
            false
        }
    };
    // split('\n'), not lines(): lines() strips a trailing CR,
    // laundering a CRLF file into canonical records. A final
    // segment with no LF is a torn record, dropped with a note.
    let mut raw_lines: Vec<&str> = text.split('\n').collect();
    if text.ends_with('\n') {
        raw_lines.pop();
    } else if !text.is_empty() {
        raw_lines.pop();
        repairs.push("unterminated final record ignored (torn write?)".into());
    }
    for (lineno, raw) in raw_lines.into_iter().enumerate() {
        if lineno >= MAX_STORE_LINES {
            repairs.push(format!(
                "store truncated at {MAX_STORE_LINES} lines; rest ignored"
            ));
            break;
        }
        if raw.chars().count() > MAX_LINE_CHARS {
            repairs.push(format!("line {} too long; ignored", lineno + 1));
            continue;
        }
        if raw.is_empty() {
            repairs.push(format!("line {}: blank line ignored", lineno + 1));
            continue;
        }
        if raw.starts_with('#') {
            // Comments are allowed, but they do not bypass the
            // canonical check: control/format payload in a
            // comment spoofs the file a human reviews.
            if raw
                .chars()
                .any(|c| (c.is_whitespace() && c != ' ') || crate::tray::is_format_spoof(c))
            {
                repairs.push(format!(
                    "line {}: non-canonical comment ignored",
                    lineno + 1
                ));
            }
            continue;
        }
        // Canonical records only: single-space separated, no
        // leading/trailing or non-space whitespace, no control
        // or invisible-format payload. Anything else is a
        // repair note, never a silently applied setting (and
        // never echoed back into a status line).
        if raw.trim() != raw
            || raw.contains("  ")
            || raw
                .chars()
                .any(|c| (c.is_whitespace() && c != ' ') || crate::tray::is_format_spoof(c))
        {
            repairs.push(format!(
                "line {} is not a canonical record; ignored",
                lineno + 1
            ));
            continue;
        }
        let line = raw;
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts[0] {
            "crabby-quicksettings" => {
                if saw_header {
                    repairs.push("duplicate store header ignored".into());
                    continue;
                }
                match (parts.get(1).copied(), parts.len()) {
                    (Some("1"), 2) => {}
                    (Some("0"), 2) => {
                        repairs.push("migrated version 0 store (schedules default to off)".into())
                    }
                    (other, _) => {
                        return Err(format!(
                            "unsupported quick-settings store version {:?}",
                            other.unwrap_or("")
                        ));
                    }
                }
                if parts.len() != 2 {
                    // Exact header (proof13): trailing junk
                    // means this is not a store the writer
                    // produced; refuse whole rather than
                    // applying the records after it.
                    return Err(format!(
                        "malformed quick-settings store header on line {}",
                        lineno + 1
                    ));
                }
                saw_header = true;
            }
            _ if !saw_header => {
                return Err("not a crabby-quicksettings store (header must come first)".into());
            }
            "toggle" => {
                match (
                    (parts.len() == 3)
                        .then(|| parts.get(1).and_then(|id| Toggle::from_id(id)))
                        .flatten(),
                    (parts.len() == 3)
                        .then(|| parse_on_off(parts.get(2).copied()))
                        .flatten(),
                ) {
                    (Some(t), Some(on)) => {
                        if !is_duplicate(&format!("toggle {}", t.id()), &mut repairs) {
                            state.set_persisted_toggle(t, on);
                        }
                    }
                    _ => {
                        if let Some(t) = parts.get(1).and_then(|id| Toggle::from_id(id)) {
                            let _ = is_duplicate(&format!("toggle {}", t.id()), &mut repairs);
                        }
                        repairs.push(format!(
                            "line {}: malformed toggle record ignored",
                            lineno + 1
                        ));
                    }
                }
            }
            "slider" => {
                match (
                    (parts.len() == 3)
                        .then(|| parts.get(1).and_then(|id| Slider::from_id(id)))
                        .flatten(),
                    (parts.len() == 3)
                        .then(|| parts.get(2).and_then(|v| canon_i64(v)))
                        .flatten(),
                ) {
                    // Proof12: out-of-range slider refuses
                    // whole instead of clamping/wrapping
                    // (v as u8) into a value never declared.
                    (Some(s), Some(v)) if v >= s.floor() as i64 && v <= 100 => {
                        if is_duplicate(&format!("slider {}", s.id()), &mut repairs) {
                            continue;
                        }
                        state.set_persisted_slider(s, v as u8);
                    }
                    _ => {
                        if let Some(s) = parts.get(1).and_then(|id| Slider::from_id(id)) {
                            let _ = is_duplicate(&format!("slider {}", s.id()), &mut repairs);
                        }
                        repairs.push(format!(
                            "line {}: malformed slider record ignored",
                            lineno + 1
                        ));
                    }
                }
            }
            "muted" => {
                match (parts.len() == 2)
                    .then(|| parse_on_off(parts.get(1).copied()))
                    .flatten()
                {
                    Some(m) => {
                        if !is_duplicate("muted", &mut repairs) {
                            state.muted = m;
                        }
                    }
                    None => {
                        // Malformed first record claims its key
                        // (proof21): an appended valid duplicate
                        // must not become the declared value.
                        let _ = is_duplicate("muted", &mut repairs);
                        repairs.push(format!(
                            "line {}: malformed muted record ignored",
                            lineno + 1
                        ));
                    }
                }
            }
            "profile" => {
                match (parts.len() == 2)
                    .then(|| parts.get(1).and_then(|id| PowerProfile::from_id(id)))
                    .flatten()
                {
                    Some(p) => {
                        if !is_duplicate("profile", &mut repairs) {
                            state.power_profile = p;
                        }
                    }
                    None => {
                        let _ = is_duplicate("profile", &mut repairs);
                        repairs.push(format!(
                            "line {}: unknown power profile ignored",
                            lineno + 1
                        ));
                    }
                }
            }
            "saved-radios" => {
                match (
                    (parts.len() == 3)
                        .then(|| parse_on_off(parts.get(1).copied()))
                        .flatten(),
                    (parts.len() == 3)
                        .then(|| parse_on_off(parts.get(2).copied()))
                        .flatten(),
                ) {
                    (Some(w), Some(b)) => {
                        if !is_duplicate("saved-radios", &mut repairs) {
                            state.set_saved_radios(Some((w, b)));
                        }
                    }
                    _ => {
                        let _ = is_duplicate("saved-radios", &mut repairs);
                        repairs.push(format!(
                            "line {}: malformed saved-radios record ignored",
                            lineno + 1
                        ));
                    }
                }
            }
            "schedule" => {
                let target = match parts.get(1).copied() {
                    Some("night-light") => Some("night-light"),
                    Some("dnd") => Some("dnd"),
                    _ => None,
                };
                let parsed = match (parts.get(2).copied(), parts.get(3).copied(), parts.len()) {
                    (Some("off"), None, 3) => Some(None),
                    (Some(start), Some(end), 4) => {
                        match (DaySchedule::parse_hhmm(start), DaySchedule::parse_hhmm(end)) {
                            (Some(a), Some(b)) if a != b => Some(Some(DaySchedule {
                                start_min: a,
                                end_min: b,
                            })),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                match (target, parsed) {
                    (Some(id), Some(schedule)) => {
                        if !is_duplicate(&format!("schedule {id}"), &mut repairs) {
                            if id == "night-light" {
                                state.night_schedule = schedule;
                            } else {
                                state.dnd_schedule = schedule;
                            }
                        }
                    }
                    _ => {
                        if let Some(id) = target {
                            let _ = is_duplicate(&format!("schedule {id}"), &mut repairs);
                        }
                        repairs.push(format!(
                            "line {}: malformed schedule record ignored",
                            lineno + 1
                        ));
                    }
                }
            }
            "tray-pin" => {
                let pin = match (
                    (parts.len() == 3).then(|| parts.get(1)).flatten(),
                    (parts.len() == 3).then(|| parts.get(2)).flatten(),
                ) {
                    (Some(svc), Some(path)) => match (unesc_tray_id(svc), unesc_tray_id(path)) {
                        (Some(svc), Some(path)) => clean_tray_pin(&svc, &path),
                        _ => None,
                    },
                    _ => None,
                };
                match pin {
                    Some(pin) if tray_pins.contains(&pin) => {
                        repairs.push("duplicate tray-pin record ignored".into());
                    }
                    Some(_pin) if tray_pins.len() >= MAX_TRAY_PINS => {
                        repairs.push(format!(
                            "tray pins capped at {MAX_TRAY_PINS}; extra ignored"
                        ));
                    }
                    Some(pin) => tray_pins.push(pin),
                    None => repairs.push(format!(
                        "line {}: malformed tray-pin record ignored",
                        lineno + 1
                    )),
                }
            }
            "toggle" | "slider" | "muted" | "profile" | "saved-radios" | "tray-pin" => {
                // Wrong arity claims its key like exact-arity
                // malformed records do (proof23): an appended
                // twin must not become the declared value.
                let key = match parts[0] {
                    "toggle" => parts
                        .get(1)
                        .and_then(|id| Toggle::from_id(id))
                        .map(|t| format!("toggle {}", t.id())),
                    "slider" => parts
                        .get(1)
                        .and_then(|id| Slider::from_id(id))
                        .map(|s| format!("slider {}", s.id())),
                    "muted" | "profile" | "saved-radios" => Some(parts[0].to_string()),
                    _ => None,
                };
                if let Some(key) = key {
                    let _ = is_duplicate(&key, &mut repairs);
                }
                repairs.push(format!(
                    "line {}: malformed {} record ignored",
                    lineno + 1,
                    parts[0]
                ));
            }
            // Unknown record: ignore for forward compatibility,
            // but say so instead of dropping it silently.
            other => {
                repairs.push(format!(
                    "line {}: unknown record {other:?} ignored",
                    lineno + 1
                ));
            }
        }
    }
    if !saw_header {
        return Err("not a crabby-quicksettings store (missing header)".into());
    }
    repairs.extend(state.repair_invariants());
    if repairs.len() > 64 {
        let dropped = repairs.len() - 63;
        repairs.truncate(63);
        repairs.push(format!("...and {dropped} more repair notes"));
    }
    Ok((state, repairs, tray_pins))
}

/// Parse raw store bytes. Non-UTF-8 bytes refuse whole
/// (proof12): lossy decoding applied records from a file
/// that was never a store this writer produced.
pub fn deserialize_bytes(bytes: &[u8]) -> Result<(QuickState, Vec<String>), String> {
    let (state, repairs, _pins) = deserialize_bytes_with_tray_pins(bytes)?;
    Ok((state, repairs))
}

pub fn deserialize_bytes_with_tray_pins(
    bytes: &[u8],
) -> Result<(QuickState, Vec<String>, Vec<(String, String)>), String> {
    if bytes.len() > MAX_STORE_BYTES {
        return Err(format!(
            "quick-settings store too large ({} bytes, limit {MAX_STORE_BYTES})",
            bytes.len()
        ));
    }
    // Invalid UTF-8 refuses whole: lossy repair applied
    // intact-looking records from a file that was never a
    // store this writer produced.
    match std::str::from_utf8(bytes) {
        Ok(text) => deserialize_with_tray_pins(text),
        Err(_) => Err("quick-settings store is not valid UTF-8; refusing".into()),
    }
}

/// Where the store lives when no `--store`/env is given:
/// `$XDG_CONFIG_HOME/crabby/quicksettings.txt` or
/// `~/.config/crabby/quicksettings.txt` on Linux,
/// `~/Library/Application Support/Crabby/` on macOS,
/// `%APPDATA%\Crabby\` on Windows. Absolute bases only (a
/// relative XDG base is invalid per freedesktop and ignored);
/// `None` when no usable base is known.
pub fn default_store_path() -> Option<PathBuf> {
    default_store_path_from(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::var_os("APPDATA").map(PathBuf::from),
        std::env::consts::OS,
    )
}

/// Pure core of [`default_store_path`] (widgets pattern).
pub fn default_store_path_from(
    xdg_config_home: Option<PathBuf>,
    home: Option<PathBuf>,
    appdata: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    let usable = |p: &PathBuf| {
        let text = p.to_string_lossy();
        if text.is_empty() {
            return false;
        }
        if os == "windows" {
            let b = text.as_bytes();
            (b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/'))
                || text.starts_with("\\\\")
        } else {
            text.starts_with('/')
        }
    };
    let dir = match os {
        "windows" => appdata.filter(|p| usable(p))?.join("Crabby"),
        "macos" => home
            .filter(|p| usable(p))?
            .join("Library/Application Support/Crabby"),
        _ => match xdg_config_home.filter(|p| usable(p)) {
            Some(x) => x.join("crabby"),
            None => home.filter(|p| usable(p))?.join(".config/crabby"),
        },
    };
    Some(dir.join("quicksettings.txt"))
}

/// Bounded, guarded read: no-follow/non-blocking open (a
/// symlinked store is not read through and a fifo refuses
/// instead of blocking), regular files only, and the size cap
/// is checked from metadata before allocating, then enforced
/// again with `take(cap + 1)` so a file growing under us is
/// proven oversized rather than truncated into a prefix.
fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    // Same trust bar as lock/login stores: a foreign-owned or
    // group/world-writable store is not restored (save writes
    // 0600 owner-only; anything looser was planted or shared).
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        extern "C" {
            fn getuid() -> u32;
        }
        // SAFETY: getuid takes no arguments and cannot fail.
        let euid = unsafe { getuid() };
        if meta.mode() & 0o022 != 0 || meta.uid() != euid {
            return Err(format!(
                "{} is foreign-owned or group/world-writable; refusing to load",
                path.display()
            ));
        }
    }
    if meta.len() > MAX_STORE_BYTES as u64 {
        return Err(format!(
            "quick-settings store too large ({} bytes, limit {MAX_STORE_BYTES})",
            meta.len()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_STORE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if buf.len() > MAX_STORE_BYTES {
        return Err(format!(
            "quick-settings store too large (over {MAX_STORE_BYTES} bytes)"
        ));
    }
    Ok(buf)
}

/// Every existing component of `parent` must be a plain
/// directory (macOS canonical /tmp, /var, /etc links exempt),
/// so temp+rename cannot be redirected through a symlink.
fn check_parent_components(parent: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        let Ok(md) = std::fs::symlink_metadata(&cur) else {
            continue;
        };
        if md.file_type().is_symlink() {
            let exempt = matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"))
                && std::fs::read_link(&cur)
                    .map(|t| {
                        matches!(
                            t.to_str(),
                            Some("private/tmp" | "private/var" | "private/etc")
                        )
                    })
                    .unwrap_or(false);
            if exempt {
                continue;
            }
            return Err(format!(
                "store directory component is a symlink: {}",
                cur.display()
            ));
        }
        if !md.is_dir() {
            return Err(format!(
                "store directory component is not a directory: {}",
                cur.display()
            ));
        }
    }
    Ok(())
}

/// Atomic save: unpredictable create-new temp (0600 on Unix)
/// in the same directory, fsync, rename, directory fsync. A
/// pre-planted symlink at any predictable temp name is never
/// followed, truncated, or removed.
fn save_atomic_text(path: &Path, text: &str) -> Result<(), String> {
    if text.len() > MAX_STORE_BYTES {
        return Err(format!(
            "serialized store exceeds {MAX_STORE_BYTES} byte cap; not writing {}",
            path.display()
        ));
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        check_parent_components(parent)?;
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
        check_parent_components(parent)?;
    }
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "quicksettings".into());
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut last_err = String::new();
    for attempt in 0..16u32 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{stem}.tmp-{}-{nonce}-{seq}-{attempt}", std::process::id());
        let tmp = parent
            .map(|p| p.join(&tmp_name))
            .unwrap_or_else(|| PathBuf::from(&tmp_name));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let write = file
                    .write_all(text.as_bytes())
                    .and_then(|()| file.sync_all());
                drop(file);
                if let Err(e) = write {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(format!("could not write {}: {e}", tmp.display()));
                }
                std::fs::rename(&tmp, path).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    format!("could not save {}: {e}", path.display())
                })?;
                #[cfg(unix)]
                if let Some(dir) = parent {
                    if let Ok(d) = std::fs::File::open(dir) {
                        let _ = d.sync_all();
                    }
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = e.to_string();
                continue;
            }
            Err(e) => return Err(format!("could not write {}: {e}", tmp.display())),
        }
    }
    Err(format!("could not create temp store file: {last_err}"))
}

/// Load state from `path`. A missing file is an error the caller
/// treats as "fresh profile".
pub fn load_state(path: &Path) -> Result<(QuickState, Vec<String>), String> {
    let (state, repairs, _pins) = load_state_with_tray_pins(path)?;
    Ok((state, repairs))
}

pub fn load_state_with_tray_pins(
    path: &Path,
) -> Result<(QuickState, Vec<String>, Vec<(String, String)>), String> {
    // Load gets the same parent-component check as save: a
    // store reached through a symlinked directory is not ours.
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        check_parent_components(parent)?;
    }
    deserialize_bytes_with_tray_pins(&read_bounded(path)?)
}

/// Save state atomically (see `save_atomic_text`).
pub fn save_state(state: &QuickState, path: &Path) -> Result<(), String> {
    save_atomic_text(path, &serialize(state))
}

pub fn save_state_with_tray_pins(
    state: &QuickState,
    pins: &[(String, String)],
    path: &Path,
) -> Result<(), String> {
    save_atomic_text(path, &serialize_with_tray_pins(state, pins))
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_serialize_canonicalises_forged_state_and_pins() {
        let mut state = QuickState::default();
        state.brightness = 255;
        state.volume = 200;
        state.night_schedule = Some(crate::model::DaySchedule {
            start_min: 2040,
            end_min: 60,
        });
        let mut pins: Vec<(String, String)> = (0..128)
            .map(|i| (format!("not a bus name {i}!!"), "/../etc".to_string()))
            .collect();
        pins.push(("org.example.App".into(), "/StatusNotifierItem".into()));
        let text = serialize_with_tray_pins(&state, &pins);
        assert!(
            text.contains("tray-pin org.example.App /StatusNotifierItem"),
            "{text}"
        );
        let (back, repairs) = deserialize(&text).unwrap();
        assert!(repairs.is_empty(), "{repairs:?}");
        assert_eq!(back.brightness, 100);
        assert!(back.volume <= 100);
    }
    use super::*;
    use crate::model::Change;

    #[test]
    fn state_roundtrip_including_saved_radios() {
        let mut state = QuickState::default();
        state.apply(&Change::Toggle(Toggle::Bluetooth, true));
        state.apply(&Change::Toggle(Toggle::Airplane, true));
        state.apply(&Change::Toggle(Toggle::NightLight, true));
        state.apply(&Change::Slider(Slider::Brightness, 33));
        state.apply(&Change::Slider(Slider::Volume, 0));
        state.apply(&Change::Muted(true));
        state.apply(&Change::PowerProfile(PowerProfile::PowerSaver));
        let text = serialize(&state);
        let (back, repairs) = deserialize(&text).unwrap();
        assert!(repairs.is_empty(), "{repairs:?}");
        assert_eq!(back, state);
        // Battery is never persisted (live readout, not a setting).
        assert!(!text.contains("battery"));
    }

    #[test]
    fn load_repairs_inconsistent_and_out_of_range_values() {
        // Hand-edited file: airplane on but radios on, brightness
        // below the floor, volume above 100, unknown future record.
        let text = "\
crabby-quicksettings 1
toggle airplane on
toggle wifi on
toggle bluetooth on
slider brightness 0
slider volume 250
future-record xyz
";
        let (state, repairs) = deserialize(text).unwrap();
        assert!(state.airplane);
        assert!(
            !state.wifi && !state.bluetooth,
            "airplane invariant repaired"
        );
        // Proof12: out-of-range sliders refuse, defaults stand.
        assert_eq!(state.brightness, QuickState::default().brightness);
        assert_eq!(state.volume, QuickState::default().volume);
        assert!(repairs.len() >= 3, "{repairs:?}");
        // Turning airplane off restores the radios the file claimed.
        let mut state = state;
        state.apply(&Change::Toggle(Toggle::Airplane, false));
        assert!(state.wifi && state.bluetooth);
    }

    #[test]
    fn bad_header_and_version_refused() {
        assert!(deserialize("toggle wifi on\n").is_err());
        assert!(deserialize("crabby-quicksettings 99\n").is_err());
        assert!(deserialize("").is_err());
    }
    #[test]
    fn schedule_roundtrip_and_off_records() {
        let mut state = QuickState::default();
        state.night_schedule = Some(DaySchedule::new(19 * 60, 7 * 60));
        let text = serialize(&state);
        assert!(text.contains("schedule night-light 19:00 07:00"), "{text}");
        assert!(text.contains("schedule dnd off"), "{text}");
        let (back, repairs) = deserialize(&text).unwrap();
        assert!(repairs.is_empty(), "{repairs:?}");
        assert_eq!(back, state);
        state.night_schedule = None;
        let (back, _) = deserialize(&serialize(&state)).unwrap();
        assert_eq!(back.night_schedule, None);
    }

    #[test]
    fn duplicate_malformed_and_unknown_records_become_notes() {
        let text = "\
crabby-quicksettings 1
toggle wifi off
toggle wifi on
toggle gps on
slider volume loud
slider volume 999999999999999999
profile turbo
muted maybe
schedule night-light 25:00 07:00
schedule bogus 01:00 02:00
toggle dnd on extra fields here
future-thing xyz
";
        let (state, repairs) = deserialize(text).unwrap();
        assert!(
            !state.wifi,
            "first duplicate wins; appended record cannot override"
        );
        assert_eq!(
            state.volume,
            QuickState::default().volume,
            "proof12: huge slider refuses, not clamps"
        );
        assert!(!state.dnd, "proof12: trailing-junk record does not apply");
        assert_eq!(state.night_schedule, None);
        // duplicate + gps + loud + clamp + turbo + muted + 2 schedule + trailing
        assert!(repairs.len() >= 8, "{repairs:?}");
        assert!(repairs.iter().any(|r| r.contains("duplicate toggle wifi")));
        assert!(repairs.iter().any(|r| r.contains("unknown record")));
        assert!(repairs.iter().any(|r| r.contains("malformed toggle")));
    }

    #[test]
    fn version0_migrates_and_header_must_come_first() {
        let (state, repairs) = deserialize("crabby-quicksettings 0\ntoggle dnd on\n").unwrap();
        assert!(state.dnd);
        assert_eq!(state.night_schedule, None);
        assert!(
            repairs.iter().any(|r| r.contains("migrated")),
            "{repairs:?}"
        );
        // Records before the header are not a store we trust.
        assert!(deserialize("toggle dnd on\ncrabby-quicksettings 1\n").is_err());
        // BOM from a foreign editor loads as a noted repair;
        // CRLF is not writer grammar and does not load (proof156).
        let (state, repairs) =
            deserialize("\u{feff}crabby-quicksettings 1\ntoggle dnd on\n").unwrap();
        assert!(state.dnd);
        assert!(repairs.iter().any(|r| r.contains("BOM")), "{repairs:?}");
        assert!(deserialize("crabby-quicksettings 1\r\ntoggle dnd on\r\n").is_err());
        // Duplicate header is a note, not a failure.
        let (_, repairs) = deserialize("crabby-quicksettings 1\ncrabby-quicksettings 1\n").unwrap();
        assert!(repairs.iter().any(|r| r.contains("duplicate store header")));
    }

    #[test]
    fn non_utf8_and_oversized_stores() {
        let mut bytes = b"crabby-quicksettings 1\ntoggle dnd on\n".to_vec();
        bytes.extend_from_slice(b"toggle wifi \xff\xfe\n");
        // Proof12: invalid UTF-8 refuses whole.
        assert!(deserialize_bytes(&bytes).is_err());
        let huge = vec![b'x'; MAX_STORE_BYTES + 1];
        assert!(deserialize_bytes(&huge).is_err());
        let long_line = format!(
            "crabby-quicksettings 1\n{}\ntoggle dnd on\n",
            "x".repeat(MAX_LINE_CHARS + 10)
        );
        let (state, repairs) = deserialize(&long_line).unwrap();
        assert!(state.dnd);
        assert!(repairs.iter().any(|r| r.contains("too long")));
    }

    #[test]
    fn save_load_roundtrip_leaves_no_temp_files() {
        let dir =
            std::env::temp_dir().join(format!("crabby-qs-persist-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("quicksettings.txt");
        let mut state = QuickState::default();
        state.apply(&Change::Toggle(Toggle::DarkMode, true));
        save_state(&state, &path).unwrap();
        // Second save over the first (rename path) also works.
        state.apply(&Change::Slider(Slider::Volume, 12));
        save_state(&state, &path).unwrap();
        let (back, repairs) = load_state(&path).unwrap();
        assert!(repairs.is_empty(), "{repairs:?}");
        assert_eq!(back, state);
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tray_pins_roundtrip_and_cannot_inject_records() {
        let state = QuickState::default();
        let pins = vec![
            (
                "org.example.App".to_string(),
                "/StatusNotifierItem".to_string(),
            ),
            // A space-bearing service is not a bus name and a
            // newline/control service is refused outright:
            // neither becomes a pin or an extra record.
            ("evil app".to_string(), "/x".to_string()),
            ("evil\ntoggle wifi on".to_string(), "/y".to_string()),
            ("bad".to_string(), "not-a-path".to_string()),
            (
                "org.example.App".to_string(),
                "/StatusNotifierItem".to_string(),
            ),
        ];
        let text = serialize_with_tray_pins(&state, &pins);
        assert_eq!(text.matches("tray-pin ").count(), 1, "{text}");
        assert!(!text.contains("\ntoggle wifi on\ntray"), "{text}");
        let (_back, repairs, back_pins) = deserialize_with_tray_pins(&text).unwrap();
        assert!(repairs.is_empty(), "{repairs:?}");
        assert_eq!(
            back_pins,
            vec![(
                "org.example.App".to_string(),
                "/StatusNotifierItem".to_string()
            )]
        );
        // Malformed / duplicate / over-cap pins become notes.
        let mut hostile = String::from(
            "crabby-quicksettings 1\ntray-pin %zz /x\ntray-pin org.example.A relative\ntray-pin org.example.A /x\ntray-pin org.example.A /x\n",
        );
        for i in 0..MAX_TRAY_PINS + 5 {
            hostile.push_str(&format!("tray-pin org.example.Svc{i} /p{i}\n"));
        }
        let (_s, repairs, pins) = deserialize_with_tray_pins(&hostile).unwrap();
        assert_eq!(pins.len(), MAX_TRAY_PINS);
        assert!(repairs.len() >= 4, "{repairs:?}");
    }

    #[test]
    fn proof41_tray_strict_escapes_slider_canonical_header_fields() {
        let (_s, repairs, pins) = deserialize_with_tray_pins(
            "crabby-quicksettings 1\nslider brightness +72\nslider volume 072\n\
             tray-pin %41pp /x\ntray-pin svc %2fetc\ntray-pin caf%C3%A9 /x\n\
             tray-pin a\u{200b}b /x\ntray-pin a%20b /ok\n",
        )
        .unwrap();
        assert!(pins.is_empty(), "no free-form pin identities: {pins:?}");
        let (state, repairs2) =
            deserialize("crabby-quicksettings 1\nslider brightness +72\nslider volume 072\n")
                .unwrap();
        assert_eq!(state.brightness, 70);
        assert_eq!(state.volume, 45);
        assert!(repairs2.len() >= 2, "{repairs2:?}");
        assert!(!repairs.is_empty(), "malformed records noted");
        assert!(
            deserialize("crabby-quicksettings 1 junk\n").is_err(),
            "header trailing fields refused (proof156)"
        );
    }

    #[test]
    fn default_store_path_absolute_bases_only() {
        assert_eq!(
            default_store_path_from(
                Some(PathBuf::from("/xdg")),
                Some(PathBuf::from("/home/u")),
                None,
                "linux"
            ),
            Some(PathBuf::from("/xdg/crabby/quicksettings.txt"))
        );
        // Relative XDG ignored, falls back to absolute HOME.
        assert_eq!(
            default_store_path_from(
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("/home/u")),
                None,
                "linux"
            ),
            Some(PathBuf::from("/home/u/.config/crabby/quicksettings.txt"))
        );
        assert_eq!(
            default_store_path_from(
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("also-relative")),
                None,
                "linux"
            ),
            None
        );
        assert_eq!(default_store_path_from(None, None, None, "linux"), None);
    }

    #[cfg(unix)]
    #[test]
    fn depth_tray_pin_unicode_whitespace_roundtrips_and_repairs_bounded() {
        // Unicode-whitespace identities are not bus names /
        // object paths: refused outright (proof15), never
        // escaped into a pin that can never match an item.
        let state = QuickState::default();
        // Unicode-whitespace identities are not bus names/paths:
        // dropped, while a real identity round-trips exactly.
        let pins = vec![
            (
                "svc\u{a0}name".to_string(),
                "/Status\u{2003}Item".to_string(),
            ),
            (
                "org.example.App".to_string(),
                "/StatusNotifierItem".to_string(),
            ),
        ];
        let text = serialize_with_tray_pins(&state, &pins);
        assert_eq!(text.matches("tray-pin ").count(), 1, "{text}");
        assert!(
            text.contains("tray-pin org.example.App /StatusNotifierItem"),
            "{text}"
        );
        let (_back, _repairs, back_pins) = deserialize_with_tray_pins(&text).unwrap();
        assert_eq!(back_pins, pins[1..].to_vec());
        let mut hostile = String::from("crabby-quicksettings 1\n");
        for i in 0..500 {
            hostile.push_str(&format!("bogus{i} x\n"));
        }
        let (_s, repairs, _p) = deserialize_with_tray_pins(&hostile).unwrap();
        assert!(repairs.len() <= 64, "{}", repairs.len());
    }

    #[cfg(unix)]
    #[test]
    fn guarded_load_and_save_symlink_fifo_oversize_and_mode() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("crabby-qs-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        let victim = base.join("real/victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        let state = QuickState::default();
        // Planted symlinks at every predictable temp name: save
        // still succeeds via an unpredictable temp, victim intact.
        let path = base.join("real/quicksettings.txt");
        for planted in [
            format!("quicksettings.tmp-{}-0", std::process::id()),
            format!(".quicksettings.txt.tmp{}", std::process::id()),
            "quicksettings.tmp".to_string(),
        ] {
            let _ = std::os::unix::fs::symlink(&victim, base.join("real").join(planted));
        }
        save_state(&state, &path).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Symlinked store file is not read through.
        let link = base.join("link.txt");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load_state(&link).is_err());
        // Symlinked parent: save refuses, creates nothing there.
        std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
        assert!(save_state(&state, &base.join("linkdir/new.txt")).is_err());
        assert!(!base.join("real/new.txt").exists());
        // Fifo refuses instead of blocking.
        let fifo = base.join("fifo.txt");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            assert!(load_state(&fifo).is_err());
        }
        // Oversized file refused from metadata (sparse).
        let big = base.join("big.txt");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_STORE_BYTES as u64 + 1).unwrap();
        drop(f);
        assert!(load_state(&big).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn duplicate_records_first_value_wins() {
        let text = "crabby-quicksettings 1\ntoggle wifi on\ntoggle wifi off\nslider volume 30\nslider volume 90\nmuted on\nmuted off\n";
        let (state, repairs) = deserialize(text).unwrap();
        assert!(state.wifi, "first toggle stands");
        assert_eq!(state.volume, 30, "first slider stands");
        assert!(state.muted, "first muted stands");
        assert!(repairs.iter().any(|r| r.contains("duplicate")));
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn proof7_load_refuses_world_writable_and_symlinked_parent() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("crabby-proof7-qs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("quicksettings.txt");
        save_state(&QuickState::default(), &path).unwrap();
        assert!(load_state(&path).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            load_state(&path).is_err(),
            "world-writable store trusted on load"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("linkdir");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(
            load_state(&link.join("quicksettings.txt")).is_err(),
            "store loaded through symlinked parent"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_store_exact_records_no_alias_clamp_trailing() {
        // Header with trailing junk refuses whole (main
        // proof156, stricter than proof12 load-with-notes).
        assert!(
            deserialize("crabby-quicksettings 1 junk\ntoggle dnd on\n").is_err(),
            "header trailing junk loaded"
        );
        let (state, _) = deserialize("crabby-quicksettings 1\ntoggle bluetooth true extra\nslider volume +250 junk\nmuted 1\n").unwrap();
        assert!(
            !state.get(crate::model::Toggle::Bluetooth),
            "alias/trailing toggle applied"
        );
        assert_ne!(
            state.slider(crate::model::Slider::Volume),
            100,
            "slider clamped+applied"
        );
        assert!(!state.muted, "muted alias applied");
        assert!(
            deserialize_bytes(b"crabby-quicksettings 1\ntoggle wifi on\xff\n").is_err(),
            "invalid UTF-8 lossy-repaired"
        );
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_store_header_and_separators_exact() {
        assert!(
            deserialize("crabby-quicksettings 1 junk\ntoggle bluetooth on\n").is_err(),
            "header with trailing junk applied records"
        );
        let (state, _) =
            deserialize("crabby-quicksettings 1\ntoggle\u{a0}bluetooth\u{a0}on\n").unwrap();
        assert!(
            !state.get(crate::model::Toggle::Bluetooth),
            "NBSP-separated record applied"
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_tray_pin_crowdout_does_not_drop_valid_pin() {
        let mut pins: Vec<(String, String)> = (0..4096)
            .map(|i| (format!("bad\n{i}"), "/x".to_string()))
            .collect();
        pins.push(("org.example.App".into(), "/StatusNotifierItem".into()));
        let text = serialize_with_tray_pins(&QuickState::default(), &pins);
        assert!(
            text.contains("tray-pin org.example.App /StatusNotifierItem"),
            "valid pin crowded out: {text}"
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_impossible_tray_pin_identities_do_not_crowd_out_valid_pin() {
        // 128 pins that can never be D-Bus identities: a
        // service containing a space, and an object path
        // with an empty (`//`) element. Neither may consume
        // the pin cap ahead of a valid pin, on write or load.
        let junk: Vec<(String, String)> = (0..MAX_TRAY_PINS)
            .map(|i| {
                if i % 2 == 0 {
                    (format!("bad svc{i}"), "/StatusNotifierItem".to_string())
                } else {
                    (
                        format!("org.example.App{i}"),
                        format!("//StatusNotifierItem{i}"),
                    )
                }
            })
            .collect();
        let valid = (
            "org.example.App".to_string(),
            "/StatusNotifierItem".to_string(),
        );
        let mut pins = junk.clone();
        pins.push(valid.clone());
        let text = serialize_with_tray_pins(&QuickState::default(), &pins);
        assert!(
            text.contains("tray-pin org.example.App /StatusNotifierItem"),
            "valid pin crowded out by impossible identities: {text}"
        );
        assert!(
            !text.contains("%20") && !text.contains("//StatusNotifierItem"),
            "impossible pin identity written to store: {text}"
        );
        // Load side: same junk as store lines (space escaped
        // as the writer escapes it), valid pin last. Junk is
        // dropped *and reported*; the valid pin survives.
        let mut store = String::from("crabby-quicksettings 1\n");
        for (service, path) in &junk {
            store.push_str(&format!(
                "tray-pin {} {}\n",
                esc_tray_id(service),
                esc_tray_id(path)
            ));
        }
        store.push_str("tray-pin org.example.App /StatusNotifierItem\n");
        let (_state, repairs, loaded) = deserialize_with_tray_pins(&store).unwrap();
        assert_eq!(
            loaded,
            vec![valid],
            "impossible identities kept / valid pin crowded out on load"
        );
        assert!(
            repairs.iter().any(|r| r.contains("tray-pin")),
            "dropped junk pins not reported: {repairs:?}"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_saved_radios_without_airplane_repair_noted() {
        let (_s, repairs) = deserialize("crabby-quicksettings 1\nsaved-radios on off\n").unwrap();
        assert!(
            !repairs.is_empty(),
            "saved-radios silently dropped, load clean"
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_malformed_first_record_claims_its_key() {
        let text = "crabby-quicksettings 1\ntoggle wifi garbage\ntoggle wifi off\nslider volume 999\nslider volume 30\n";
        let (state, repairs) = deserialize(text).unwrap();
        assert!(
            state.wifi,
            "appended toggle applied after malformed first record: {repairs:?}"
        );
        assert_ne!(
            state.volume, 30,
            "appended slider applied after malformed first record"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_wrong_arity_record_still_claims_its_key() {
        let (state, repairs) =
            deserialize("crabby-quicksettings 1\ntoggle wifi on extra\ntoggle wifi off\n").unwrap();
        assert!(state.wifi, "appended twin stole the wifi slot: {repairs:?}");
        assert!(!repairs.is_empty());
        let (state, _) = deserialize("crabby-quicksettings 1\nmuted on extra\nmuted on\n").unwrap();
        assert!(!state.muted, "appended twin stole the muted slot");
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_canonical_records_and_pin_identity() {
        // Writer emits on/off only; aliases are malformed records.
        let (state, repairs) = deserialize(
            "crabby-quicksettings 1\ntoggle dnd true\nmuted 1\nsaved-radios true off\n",
        )
        .unwrap();
        assert!(
            !state.dnd && !state.muted && state.saved_radios().is_none(),
            "{repairs:?}"
        );
        // Canonical spacing: indented/tabbed/double-spaced records
        // are notes, not silently applied settings.
        let (state, repairs) = deserialize(
            "crabby-quicksettings 1\n toggle dnd on\ntoggle\twifi\toff\nslider  volume  30\n",
        )
        .unwrap();
        assert!(
            !state.dnd && state.wifi && state.volume == 45,
            "{repairs:?}"
        );
        assert!(repairs.len() >= 3, "{repairs:?}");
        // Pins are tray identities: a bus name + object path, never
        // a free-form label that can spoof/collide with a real item.
        let (_s, _r, pins) = deserialize_with_tray_pins(
            "crabby-quicksettings 1\ntray-pin evil%20app /x\ntray-pin a /x\ntray-pin :01.42 /StatusNotifierItem\ntray-pin org.example.App /StatusNotifierItem\n").unwrap();
        assert_eq!(
            pins,
            vec![(
                "org.example.App".to_string(),
                "/StatusNotifierItem".to_string()
            )]
        );
        let text =
            serialize_with_tray_pins(&QuickState::default(), &[("evil app".into(), "/x".into())]);
        assert!(!text.contains("tray-pin"), "{text}");
    }
}

#[cfg(test)]
mod proof156_tests {
    use super::*;

    #[test]
    fn proof156_store_exact_writer_grammar() {
        // CRLF is not the writer grammar: lines() used to strip
        // the CR and apply every record with no repair note.
        assert!(
            deserialize("crabby-quicksettings 1\r\ntoggle dnd on\r\n").is_err(),
            "CRLF store must not load as canonical"
        );
        // BOM loads only as a noted repair, never silently.
        let (state, repairs) =
            deserialize("\u{feff}crabby-quicksettings 1\ntoggle dnd on\n").unwrap();
        assert!(state.dnd);
        assert!(
            repairs.iter().any(|r| r.contains("BOM")),
            "BOM repair noted: {repairs:?}"
        );
        // Extra fields poison the record whole: a setting the
        // writer never wrote must not apply on a prefix match.
        for text in [
            "crabby-quicksettings 1 extra\ntoggle dnd on\n",
            "crabby-quicksettings 1\ntoggle dnd on junk\n",
            "crabby-quicksettings 1\nslider volume 33 junk\n",
            "crabby-quicksettings 1\nmuted on junk\n",
            "crabby-quicksettings 1\nprofile performance junk\n",
            "crabby-quicksettings 1\nsaved-radios on on junk\n",
            "crabby-quicksettings 1\nschedule dnd off 01:00 02:00\n",
            "crabby-quicksettings 1\nschedule dnd 01:00 02:00 junk\n",
        ] {
            match deserialize(text) {
                Ok((state, repairs)) => {
                    assert_eq!(state, QuickState::default(), "{text:?} applied");
                    assert!(!repairs.is_empty(), "{text:?} silent");
                }
                Err(_) => {}
            }
        }
        let (_s, _r, pins) = deserialize_with_tray_pins(
            "crabby-quicksettings 1\ntray-pin org.example.App /StatusNotifierItem junk\n",
        )
        .unwrap();
        assert!(
            pins.is_empty(),
            "tray-pin with extra field pinned: {pins:?}"
        );
        // A torn final record (no LF) is not applied.
        let (state, repairs) = deserialize("crabby-quicksettings 1\ntoggle dnd on").unwrap();
        assert!(!state.dnd, "unterminated record applied");
        assert!(!repairs.is_empty(), "torn record silent: {repairs:?}");
        // Blank lines and spoof-bearing comments are noted,
        // not silently skipped past the canonical check.
        let (_state, repairs) =
            deserialize("crabby-quicksettings 1\n\n# note\u{202e}evil\ntoggle dnd on\n").unwrap();
        assert!(repairs.len() >= 2, "blank/spoof-comment noted: {repairs:?}");
    }
}
