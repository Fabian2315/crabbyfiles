//! Persistence: a strict line-oriented store format with atomic
//! save (write temp, then rename), following the suite pattern.
//! The v5 store holds alarms (incl. snooze), timers (incl.
//! repeat cycles), focus state (including a running/paused
//! phase's remaining time and daily totals), the stopwatch,
//! pinned world cities and display preferences (incl. locale
//! and seconds-hand), so Clock state survives a restart;
//! v4/v3/v2 stores and legacy v1 alarm files still load
//! (missing records/fields come back as defaults, and a
//! pre-v4 focus phase restores Idle as it did when written).
//! Older builds refuse a v5 store as a future version rather
//! than silently dropping the new fields on their next save.
//!
//! A store written by a newer Clock (header version above
//! the ones below) is refused outright, never treated as
//! corruption: falling back to the older backup and then
//! saving would overwrite the newer store. The same
//! refusal covers a recognised kind token with a missing
//! or unreadable version, a non-canonical or wrong-kind
//! header, and a store file whose header cannot be
//! verified at all (unreadable, or a header line past the
//! byte cap) — only a missing file is no refusal. The
//! load error leaves both files untouched and callers
//! keep saving off.
//!
//! Recovery (Clipboard pattern): every save also writes the
//! same serialised store to a last-good backup
//! (`<store>.bak`, same atomic owner-only write), and a load
//! whose primary file is missing, oversized, invalid UTF-8 or
//! fatally corrupt falls back to that backup instead of
//! starting empty and overwriting the evidence on the next
//! save. A primary that parses always wins: it is newer. The
//! corrupt primary is left exactly as found; the next save
//! rewrites both files. Deleting a store to erase Clock
//! state means deleting the `.bak` file too.
//!
//! Format (v1):
//! ```text
//! crabby-clock-alarms 1
//! alarm <id> <HH:MM> <days-bits Sun..Sat> <enabled 0|1> <label...>
//! ```
//! Labels may contain spaces but not newlines (sanitised on save).

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::model::Alarm;
use crate::time::parse_hhmm;

pub const HEADER: &str = "crabby-clock-alarms 1";

/// Record caps. The agent facade caps alarms/timers at 200
/// and labels at 200 chars; these load/save caps are far
/// above anything the GUI creates, and exist so a hostile
/// or runaway store inside the byte limit cannot materialise
/// unbounded records (or be written in a form the loader
/// would refuse).
pub const MAX_ALARMS: usize = 4096;
pub const MAX_TIMERS: usize = 4096;
pub const MAX_PINNED_CITIES: usize = 256;
pub const MAX_LAPS: usize = 10_000;
pub const MAX_LABEL_CHARS: usize = 1024;
pub const MAX_CITY_CHARS: usize = 256;
/// Longest timer duration the store carries (GUI presets are
/// an hour, custom entry a day, the agent facade 7 days).
pub const MAX_TIMER_DURATION_MS: i64 = 366 * 24 * 60 * 60 * 1000;
/// Stopwatch accumulated/lap totals and focus lifetime total
/// caps, far beyond a human lifetime of use, so model
/// arithmetic on restored values cannot overflow.
pub const MAX_STOPWATCH_MS: i64 = 10 * 366 * 24 * 60 * 60 * 1000;
pub const MAX_FOCUSED_MS: i64 = 100 * 366 * 24 * 60 * 60 * 1000;
/// Absolute instants are capped at 9999-12-31 so restored
/// end/start arithmetic (`end - now`) cannot overflow.
pub const MAX_UNIX_MS: i64 = 253_402_300_799_999;
pub const MAX_UNIX_SECS: i64 = 253_402_300_799;

const FUTURE_PREFIX: &str = "newer crabby-clock";
const UNKNOWN_HEADER_PREFIX: &str = "unrecognised crabby-clock";

/// Parse a header line loosely enough to recognise our own
/// format family however a newer build (or a mangling copy)
/// spelled it: BOM, any whitespace separator, any case, and
/// version spellings like `v6`, `+6` or `6.0`. Returns
/// `(is_store_kind, version)` for a recognised kind token;
/// `version` is `None` when the version token is missing or
/// carries no leading digits (`crabby-clock-store`,
/// `... six`, `... -6`, `... .6`) — the caller must still
/// refuse, since a recognised kind with an unreadable
/// version is not generic corruption to fall back from and
/// then overwrite. A version too large for u64 saturates to
/// `u64::MAX` (still a future version). `None` overall only
/// when the first token names neither kind.
fn header_kind_version(header: &str) -> Option<(bool, Option<u64>)> {
    let header = header.trim().trim_start_matches('\u{feff}').trim();
    let mut parts = header.split_whitespace();
    let kind = parts.next()?;
    let is_store = if kind.eq_ignore_ascii_case("crabby-clock-store") {
        true
    } else if kind.eq_ignore_ascii_case("crabby-clock-alarms") {
        false
    } else {
        return None;
    };
    // A family header with a missing/non-numeric version
    // still names our format: it must refuse as unknown,
    // not fall through as generic corruption that backup
    // fallback and save then overwrite (proof 18).
    let Some(version) = parts.next() else {
        return Some((is_store, None));
    };
    let version = version.trim_start_matches(['v', 'V', '+']);
    let digits: String = version.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return Some((is_store, None));
    }
    Some((is_store, Some(digits.parse::<u64>().unwrap_or(u64::MAX))))
}

/// A header as quoted in a refusal error, bounded: a
/// mangled header line can be megabytes of padding or junk,
/// and the error must not embed all of it.
fn header_for_error(header: &str) -> String {
    const MAX_CHARS: usize = 128;
    let mut shown: String = header.chars().take(MAX_CHARS).collect();
    if header.chars().count() > MAX_CHARS {
        shown.push('\u{2026}');
    }
    shown
}

fn future_error(header: &str) -> String {
    format!(
        "{FUTURE_PREFIX} store version in header {:?}; \
         refusing to load or overwrite it with this older build",
        header_for_error(header)
    )
}

/// Refusal error for a header that names our format family
/// but is not a header this build can load in this slot:
/// a newer version, the wrong kind for the slot, a
/// non-canonical spelling of a known version, or a
/// recognised kind whose version is missing/unreadable.
/// Such a file must never be treated as generic corruption:
/// falling back to the older backup (or saving over it)
/// would destroy a store this build merely cannot read.
/// `None` for an exact known header for the slot, and for
/// headers that do not name our family at all.
fn header_refusal(header: &str, allow_store: bool, allow_alarms: bool) -> Option<String> {
    let header = header.trim();
    let known_here = (allow_store
        && matches!(
            header,
            STORE_HEADER | STORE_HEADER_V3 | STORE_HEADER_V4 | STORE_HEADER_V5
        ))
        || (allow_alarms && header == HEADER);
    if known_here {
        return None;
    }
    let (is_store, version) = header_kind_version(header)?;
    let known = if is_store { 5 } else { 1 };
    if version.is_some_and(|version| version > known) {
        return Some(future_error(header));
    }
    Some(format!(
        "{UNKNOWN_HEADER_PREFIX} store header {:?}; \
         refusing to load or overwrite it with this build",
        header_for_error(header)
    ))
}

/// Refusal for a store file whose header cannot be
/// verified at all (unreadable, or a header line too long
/// to see whole within the store cap): fail closed, with
/// the unrecognised-header prefix so callers classify it
/// as a refusal, never as corruption to recover over.
/// Path and failure kind only, never store contents.
fn unverifiable_error(path: &Path, why: &str) -> String {
    format!(
        "{UNKNOWN_HEADER_PREFIX} store at {}: {why}; \
         refusing to load or overwrite it with this build",
        path.display()
    )
}

/// Whether a header-line prefix that [`header_refusal`]
/// did not refuse could still be one of ours once the
/// unseen remainder of an over-cap line is known: nothing
/// but whitespace/BOM so far (the kind may follow), a
/// partial kind token at the cut, or an exact known header
/// followed only by padding (junk may follow). A complete
/// first token naming neither kind is generic corruption,
/// however long the line runs.
fn truncated_header_may_be_ours(header: &str) -> bool {
    let header = header.trim().trim_start_matches('\u{feff}').trim();
    if header.is_empty()
        || matches!(
            header,
            HEADER | STORE_HEADER | STORE_HEADER_V3 | STORE_HEADER_V4 | STORE_HEADER_V5
        )
    {
        return true;
    }
    header.len() <= "crabby-clock-alarms".len()
        && !header.contains(char::is_whitespace)
        && ["crabby-clock-store", "crabby-clock-alarms"]
            .iter()
            .any(|kind| {
                kind.to_ascii_lowercase()
                    .starts_with(&header.to_ascii_lowercase())
            })
}

/// Peek at a file's first line for a header refusal,
/// without reading the whole store: the size/UTF-8 gates
/// in [`read_store_text`] fire before the header is
/// parsed, and a newer store that outgrew this build's
/// cap or encoding is still a newer store, not corruption
/// to recover over.
///
/// The peek reads the whole first line, bounded by the
/// store byte cap (plus slack to tell a line that merely
/// fills the cap from one that runs past it): separator
/// or padding mangling of any length within the cap is
/// recognised, and a header line running past the cap
/// still refuses whenever the seen prefix could be ours
/// ([`truncated_header_may_be_ours`]). Work and memory
/// stay cap-bounded, and a normal store's first line is
/// short, so the common case reads a few dozen bytes.
///
/// A missing file is no refusal (the normal first save,
/// or backup recovery). Any other I/O failure — an
/// unreadable primary or backup — refuses: treating it as
/// "no refusal" let load fall back and the next save
/// overwrite a store this build never verified. A
/// non-regular file (directory, FIFO, device) carries no
/// header to protect and is left to the caller's own
/// regular-file refusal, as before.
fn peek_header_refusal(path: &Path, allow_store: bool, allow_alarms: bool) -> Option<String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        options.custom_flags(0o4000); // O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        options.custom_flags(0x0004); // O_NONBLOCK (macOS/BSD)
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            return Some(unverifiable_error(
                path,
                &format!("cannot verify its header ({e})"),
            ))
        }
    };
    let file_len = match file.metadata() {
        Ok(metadata) if metadata.is_file() => metadata.len(),
        Ok(_) => return None,
        Err(e) => {
            return Some(unverifiable_error(
                path,
                &format!("cannot verify its header ({e})"),
            ))
        }
    };
    // Scan past blank/BOM padding for the header line:
    // 600 leading newlines pushed a future header past
    // the old 512-byte peek and a direct save overwrote
    // it; a BOM-only line hid it behind backup recovery
    // (proof 19). Padding scanned is bounded; padding
    // beyond the window refuses rather than guessing.
    // The header line itself is read whole up to one
    // byte past the store cap plus one: a line longer
    // than this was truncated by the peek, not ended by
    // EOF, so its unseen remainder must be accounted for.
    const PEEK_BYTES: u64 = 1024 * 1024;
    let limit = MAX_STORE_BYTES + 2;
    let mut reader = std::io::BufReader::new(file);
    let mut bytes = Vec::new();
    let mut truncated = false;
    loop {
        let mut line = Vec::new();
        if let Err(e) = (&mut reader).take(limit).read_until(b'\n', &mut line) {
            return Some(unverifiable_error(
                path,
                &format!("cannot verify its header ({e})"),
            ));
        }
        if line.is_empty() {
            break;
        }
        let line_text = String::from_utf8_lossy(&line);
        let padding = line_text
            .trim()
            .trim_start_matches('\u{feff}')
            .trim()
            .is_empty();
        let before = bytes.len() as u64;
        truncated =
            line.len() as u64 == limit && !line.ends_with(b"\n") && file_len > before + limit;
        bytes.extend_from_slice(&line);
        if !padding || bytes.len() as u64 > PEEK_BYTES {
            break;
        }
    }
    let text = String::from_utf8_lossy(&bytes);
    let is_padding = |l: &str| l.trim().trim_start_matches('\u{feff}').trim().is_empty();
    let header = text.lines().find(|l| !is_padding(l)).unwrap_or("");
    if header.is_empty() && file_len > bytes.len() as u64 {
        return Some(format!(
            "{UNKNOWN_HEADER_PREFIX} store header (padding beyond peek window); \
             refusing to load or overwrite it with this build"
        ));
    }
    if let Some(refusal) = header_refusal(header, allow_store, allow_alarms) {
        return Some(refusal);
    }
    if truncated && truncated_header_may_be_ours(header) {
        return Some(unverifiable_error(
            path,
            &format!("its header line exceeds the {MAX_STORE_BYTES}-byte store limit"),
        ));
    }
    None
}

fn is_future_error(err: &str) -> bool {
    err.starts_with(FUTURE_PREFIX) || err.starts_with(UNKNOWN_HEADER_PREFIX)
}

/// Ids share one allocation space across alarms and timers
/// (the GUI/agent `next_id` is max+1 over both), so zero and
/// `u64::MAX` (no successor) are never valid stored ids.
fn valid_id(id: u64) -> bool {
    id != 0 && id != u64::MAX
}

/// Canonical decimal as the writer emits it: no `+`, no
/// leading zeros, no `-0`. Headers already refuse
/// non-canonical spellings; records accepted aliases of
/// the same state (proof 19).
fn canonical_digits(s: &str, signed: bool) -> bool {
    let digits = if signed {
        s.strip_prefix('-').unwrap_or(s)
    } else {
        s
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits.len() == 1 || !digits.starts_with('0'))
        && s != "-0"
}

fn canonical_i64(s: &str) -> Option<i64> {
    canonical_digits(s, true).then(|| s.parse().ok()).flatten()
}

fn canonical_u64(s: &str) -> Option<u64> {
    canonical_digits(s, false).then(|| s.parse().ok()).flatten()
}

fn canonical_u32(s: &str) -> Option<u32> {
    canonical_digits(s, false).then(|| s.parse().ok()).flatten()
}

/// Label as the infallible serialisers emit it: cleaned,
/// truncated to the loader's char cap, and never empty
/// (a blank label serialised unloadably, proof 20).
fn sanitised_label(label: &str, fallback: &str) -> String {
    let cleaned: String = clean_label(label).chars().take(MAX_LABEL_CHARS).collect();
    let cleaned = cleaned.trim_end().to_string();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// City name as the infallible serialiser emits it:
/// cleaned and truncated to the loader's city cap.
fn sanitised_city(name: &str) -> String {
    clean_label(name)
        .chars()
        .take(MAX_CITY_CHARS)
        .collect::<String>()
        .trim_end()
        .to_string()
}

/// Alarms as the infallible serialisers emit them:
/// invalid/duplicate ids dropped, count capped, time
/// clamped into the day, label sanitised, and an
/// impossible snooze (disabled alarm, out of range, or
/// past the loader's 7-day-plus-skew cap at `now_unix`)
/// dropped instead of emitted unloadably (proof 20).
/// State `validate_alarms` accepts passes through
/// unchanged, so the checked forms stay exact.
fn sanitised_alarms(alarms: &[Alarm], now_unix: Option<i64>) -> Vec<Alarm> {
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut out: Vec<Alarm> = Vec::new();
    for a in alarms {
        if out.len() >= MAX_ALARMS {
            break;
        }
        if !valid_id(a.id) || !seen.insert(a.id) {
            continue;
        }
        let mut a = a.clone();
        a.hour = a.hour.min(23);
        a.minute = a.minute.min(59);
        a.label = sanitised_label(&a.label, "Alarm");
        if let Some(until) = a.snooze_until_unix {
            let keep = a.enabled
                && (1..=MAX_UNIX_SECS).contains(&until)
                && now_unix.is_none_or(|now| until <= now.saturating_add(8 * 86_400));
            if !keep {
                a.snooze_until_unix = None;
            }
        }
        out.push(a);
    }
    out
}

/// Canonical writer form for a known-header store/alarms
/// text: LF endings with a final newline, no blank lines,
/// no leading/trailing whitespace, no tabs, single-space
/// field separators (free-text tails may carry internal
/// double spaces, but may not start with one), the
/// writer's record order in every store version, and for
/// v5 no duplicate pins and no free text the loader would
/// silently clean. Aliases of the
/// same state loaded silently before (proof 20); a
/// hand-edited or mangled copy is refused, not guessed.
/// Called only after the header refusal check, so a
/// newer store in non-canonical dress still refuses as
/// newer rather than as generic corruption.
fn validate_canonical_form(text: &str, store_version: Option<u8>) -> Result<(), String> {
    if text.contains('\r') || text.contains('\t') {
        return Err("non-canonical line endings or tabs in clock store".into());
    }
    // Every writer record ends with LF; a missing final
    // newline is a truncated write, not a complete store
    // (proof 21).
    if !text.ends_with('\n') {
        return Err("non-canonical missing final newline in clock store".into());
    }
    // Writer record order (v5): seen, prefs, pins, alarms,
    // snoozes, timers, focus, stopwatch, laps. Alarms were
    // pre-parsed out of order, so a snooze before its
    // alarm loaded while the main loop disagreed.
    let rank = |kind: &str| -> Option<u8> {
        Some(match kind {
            "seen" => 0,
            "prefs" => 1,
            "pin" => 2,
            "alarm" => 3,
            "snooze" => 4,
            "timer" => 5,
            "focus" => 6,
            "stopwatch" => 7,
            "lap" => 8,
            _ => return None,
        })
    };
    let mut last_rank = 0u8;
    let mut pins: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (n, line) in text.lines().enumerate() {
        let bad = |what: &str| format!("line {}: non-canonical {what}", n + 1);
        if line.is_empty() || line.trim() != line {
            return Err(bad("blank or padded line"));
        }
        if n == 0 {
            continue; // header, already matched exactly
        }
        let kind = line.split(' ').next().unwrap_or("");
        // Field separators are single spaces. Records with
        // a free-text tail (alarm/timer label, pin city,
        // prefs selected city) may carry double spaces
        // inside the tail, never in the separator run.
        let separator_ok = match kind {
            "alarm" => {
                let parts: Vec<&str> = line.splitn(6, ' ').collect();
                parts[..parts.len().min(5)].iter().all(|f| !f.is_empty())
                    && parts.get(5).is_none_or(|label| !label.starts_with(' '))
            }
            "timer" => {
                // Tokens before the label, kind included:
                // v5 carries cycles_total/cycles_done too.
                let fields = if store_version.is_some_and(|v| v >= 5) {
                    9
                } else {
                    7
                };
                let parts: Vec<&str> = line.splitn(fields, ' ').collect();
                parts[..parts.len().min(fields - 1)]
                    .iter()
                    .all(|f| !f.is_empty())
                    && parts
                        .get(fields - 1)
                        .is_none_or(|label| !label.starts_with(' '))
            }
            "pin" => !line[3..].starts_with("  "),
            "prefs" => match line.split_once(" selected=") {
                Some((fields, selected)) => !fields.contains("  ") && !selected.starts_with(' '),
                None => !line.contains("  "),
            },
            _ => !line.contains("  "),
        };
        if !separator_ok {
            return Err(bad("field separators"));
        }
        // Record order is the writer's in every store
        // version (minus records that version lacks), not
        // just v5: a legacy store with a snooze before its
        // alarm loaded through the out-of-order alarm
        // pre-parse (proof 21, completing proof 20).
        if store_version.is_some() {
            if let Some(r) = rank(kind) {
                if r < last_rank {
                    return Err(bad("record order"));
                }
                last_rank = r;
            }
        }
        if store_version == Some(5) {
            // v5 free text the loader would silently clean
            // (format/control characters) is not writer
            // output; legacy stores keep sanitise-on-load.
            let free_text: Option<&str> = match kind {
                "alarm" => line.splitn(6, ' ').nth(5),
                "timer" => line.splitn(9, ' ').nth(8),
                "pin" => line.get(4..),
                "prefs" => line.split_once(" selected=").map(|(_, sel)| sel),
                _ => None,
            };
            if let Some(tail) = free_text {
                if clean_label(tail) != tail {
                    return Err(bad("free text the loader would rewrite"));
                }
            }
            if kind == "pin" {
                // The v5 writer never duplicates a pin and
                // validate_store refuses duplicates; the
                // loader silently collapsed them (legacy
                // stores keep the collapse).
                let name = clean_label(line[3..].trim_start());
                if !pins.insert(name) {
                    return Err(bad("duplicate pin record"));
                }
            }
        }
    }
    Ok(())
}

pub fn serialize_alarms(alarms: &[Alarm]) -> String {
    serialize_alarms_inner(alarms, true)
}

/// `budget` drops whole alarm+snooze units past the
/// loader's aggregate byte cap: per-record caps alone let
/// 4096 wide-char labels serialise unloadably (proof 21).
/// The checked/save forms pass `false` so over-budget
/// state refuses there instead of dropping silently.
fn serialize_alarms_inner(alarms: &[Alarm], budget: bool) -> String {
    let mut out = String::from(HEADER);
    out.push('\n');
    for a in sanitised_alarms(alarms, None) {
        let days: String = a.days.iter().map(|d| if *d { '1' } else { '0' }).collect();
        let mut unit = format!(
            "alarm {} {:02}:{:02} {} {} {}\n",
            a.id,
            a.hour,
            a.minute,
            days,
            if a.enabled { 1 } else { 0 },
            a.label
        );
        // Snooze rides in its own record (as in the v5
        // store): dropping it here silently lost state the
        // fallible save path refuses to drop (proof 16), so
        // the budget keeps or drops the pair together.
        if let Some(until) = a.snooze_until_unix {
            unit.push_str(&format!("snooze {} {}\n", a.id, until));
        }
        if budget && (out.len() + unit.len()) as u64 > MAX_STORE_BYTES {
            continue;
        }
        out.push_str(&unit);
    }
    out
}

pub fn deserialize_alarms(text: &str) -> Result<Vec<Alarm>, String> {
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "clock alarms text is {} bytes; the limit is {MAX_STORE_BYTES}",
            text.len()
        ));
    }
    let mut lines = text.lines().skip_while(|l| l.trim().is_empty());
    match lines.next() {
        Some(h) if h.trim() == HEADER => {}
        Some(h) => match header_refusal(h, false, true) {
            Some(refusal) => return Err(refusal),
            None => return Err("not a crabby-clock alarms file (bad header)".into()),
        },
        None => return Err("not a crabby-clock alarms file (bad header)".into()),
    }
    validate_canonical_form(text, None)?;
    let mut alarms: Vec<Alarm> = Vec::new();
    // The writer emits a snooze immediately after its
    // alarm; interleaved placement is a non-canonical
    // alias (proof 21).
    let mut prev_alarm_id: Option<u64> = None;
    for (n, line) in lines.enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(6, ' ');
        let parse = |what: &str| format!("line {}: bad {what}", n + 2);
        if line.starts_with("snooze ") {
            let mut sp = line.split_whitespace();
            sp.next();
            let id: u64 = sp
                .next()
                .and_then(canonical_u64)
                .ok_or_else(|| parse("snooze id"))?;
            let until: i64 = sp
                .next()
                .and_then(canonical_i64)
                .filter(|v| (1..=MAX_UNIX_SECS).contains(v))
                .ok_or_else(|| parse("snooze time"))?;
            if sp.next().is_some() {
                return Err(parse("snooze record"));
            }
            if prev_alarm_id != Some(id) {
                return Err(parse("snooze not immediately after its alarm"));
            }
            prev_alarm_id = None;
            match alarms.iter_mut().find(|a| a.id == id) {
                // A disabled alarm's snooze is state the
                // writer never emits (proof 21).
                Some(alarm) if alarm.snooze_until_unix.is_none() && alarm.enabled => {
                    alarm.snooze_until_unix = Some(until)
                }
                _ => return Err(parse("snooze for unknown, duplicate or disabled alarm")),
            }
            continue;
        }
        if parts.next() != Some("alarm") {
            return Err(parse("record"));
        }
        if alarms.len() >= MAX_ALARMS {
            return Err(parse("alarm count over cap"));
        }
        let id: u64 = parts
            .next()
            .and_then(canonical_u64)
            .filter(|id| valid_id(*id))
            .ok_or_else(|| parse("id"))?;
        if alarms.iter().any(|a| a.id == id) {
            return Err(parse("duplicate alarm id"));
        }
        // Writer form is exactly HH:MM; `7:30` is a
        // non-canonical alias (proof 19).
        let (hour, minute) = parts
            .next()
            .filter(|t| t.len() == 5)
            .and_then(parse_hhmm)
            .ok_or_else(|| parse("time"))?;
        let days_str = parts.next().ok_or_else(|| parse("days"))?;
        if days_str.len() != 7 || !days_str.bytes().all(|b| b == b'0' || b == b'1') {
            return Err(parse("days"));
        }
        let mut days = [false; 7];
        for (i, b) in days_str.bytes().enumerate() {
            days[i] = b == b'1';
        }
        let enabled = match parts.next() {
            Some("1") => true,
            Some("0") => false,
            _ => return Err(parse("enabled flag")),
        };
        // A missing or format-only label loaded as an
        // invented "Alarm", and the cap never saw the raw
        // length (proof 19).
        let raw_label = parts.next().ok_or_else(|| parse("label"))?;
        if raw_label.chars().count() > MAX_LABEL_CHARS {
            return Err(parse("label over cap"));
        }
        let label = clean_label(raw_label);
        if label.is_empty() {
            return Err(parse("label"));
        }
        prev_alarm_id = Some(id);
        alarms.push(Alarm {
            id,
            label,
            hour,
            minute,
            days,
            enabled,
            snooze_until_unix: None,
        });
    }
    Ok(alarms)
}

/// Checked form of [`serialize_alarms`]: refuses state the
/// loader would reject (bad/duplicate id, invalid time,
/// unroundtrippable label, unpersistable snooze, over-cap
/// count or serialised size) instead of emitting it
/// unloadably (proof 18). The infallible form stays as a
/// documented-lossy sanitiser.
pub fn checked_serialize_alarms(alarms: &[Alarm]) -> Result<String, String> {
    validate_alarms(alarms)?;
    let text = serialize_alarms_inner(alarms, false);
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "serialised clock alarms are {} bytes; the limit is {MAX_STORE_BYTES}",
            text.len()
        ));
    }
    Ok(text)
}

/// [`deserialize_alarms`] with the store loader's
/// now-relative snooze rules: a snooze beyond the 7-day
/// cap (+1 day skew) or on a disabled alarm is refused
/// instead of suppressing the schedule for millennia
/// (proof 18). The now-less parser cannot apply this.
pub fn deserialize_alarms_at(text: &str, now_unix: i64) -> Result<Vec<Alarm>, String> {
    let alarms = deserialize_alarms(text)?;
    if alarms.iter().any(|a| {
        a.snooze_until_unix
            .is_some_and(|u| u > now_unix.saturating_add(8 * 86_400) || !a.enabled)
    }) {
        return Err("alarm snooze beyond the 7-day cap or on a disabled alarm".into());
    }
    Ok(alarms)
}

pub fn save_alarms(alarms: &[Alarm], path: &Path) -> Result<(), String> {
    // Never overwrite a newer (or wrong-kind) file this
    // build cannot read.
    if let Some(refusal) = peek_header_refusal(path, false, true) {
        return Err(refusal);
    }
    validate_alarms(alarms)?;
    // The legacy v1 alarm file has no snooze record (the v5
    // store carries it separately): refuse rather than
    // silently drop a pending snooze on save.
    if alarms.iter().any(|a| a.snooze_until_unix.is_some()) {
        return Err(
            "alarm snooze cannot be stored in the legacy v1 alarm file; refusing to save".into(),
        );
    }
    // Per-record caps do not bound serialised bytes (4096
    // four-byte-char labels overflow the loader's byte
    // cap): refuse before touching the file (proof 18).
    let text = checked_serialize_alarms(alarms)?;
    write_store_file(path, &text)
}

pub fn load_alarms(path: &Path) -> Result<Vec<Alarm>, String> {
    // A newer alarms file that is oversized or non-UTF-8
    // fails the read gates before its header is parsed;
    // name it as newer, not generic corruption.
    if let Some(refusal) = peek_header_refusal(path, false, true) {
        return Err(refusal);
    }
    deserialize_alarms(&read_store_text(path)?)
}

/// [`load_alarms`] with the now-relative snooze cap (see
/// [`deserialize_alarms_at`]).
pub fn load_alarms_at(path: &Path, now_unix: i64) -> Result<Vec<Alarm>, String> {
    if let Some(refusal) = peek_header_refusal(path, false, true) {
        return Err(refusal);
    }
    deserialize_alarms_at(&read_store_text(path)?, now_unix)
}

/// Refuse to write alarms the loader would reject (bad id,
/// duplicate id, out-of-range time, over-cap count/label),
/// before any file is touched. Contents-free errors.
fn validate_alarms(alarms: &[Alarm]) -> Result<(), String> {
    if alarms.len() > MAX_ALARMS {
        return Err(format!("too many alarms to save (cap {MAX_ALARMS})"));
    }
    for (i, a) in alarms.iter().enumerate() {
        if !valid_id(a.id) || alarms[..i].iter().any(|b| b.id == a.id) {
            return Err("alarm id is zero, maximal or duplicated; refusing to save".into());
        }
        if a.hour > 23 || a.minute > 59 {
            return Err("alarm time out of range; refusing to save".into());
        }
        // An accepted save must reload as the same state:
        // a blank or sanitiser-altered label would silently
        // become a different label (proof round 12).
        if a.label.is_empty() || clean_label(&a.label) != a.label {
            return Err("alarm label would not round-trip; refusing to save".into());
        }
        if a.label.chars().count() > MAX_LABEL_CHARS {
            return Err(format!(
                "alarm label over {MAX_LABEL_CHARS} chars; refusing to save"
            ));
        }
        if let Some(until) = a.snooze_until_unix {
            if !(1..=MAX_UNIX_SECS).contains(&until) {
                return Err("alarm snooze instant out of range; refusing to save".into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut a = Alarm::new(1, "Wake up", 7, 30);
        a.days = [false, true, true, true, true, true, false];
        let mut b = Alarm::new(2, "Gym", 18, 15);
        b.enabled = false;
        let text = serialize_alarms(&[a.clone(), b.clone()]);
        let back = deserialize_alarms(&text).unwrap();
        assert_eq!(back, vec![a, b]);
        assert!(deserialize_alarms("nope").is_err());
        assert!(deserialize_alarms("crabby-clock-alarms 1\nalarm x 07:30 0000000 1 L").is_err());
        assert!(deserialize_alarms("crabby-clock-alarms 1\nalarm 1 25:30 0000000 1 L").is_err());
    }
}

// ---------- v3 store: alarms + timers + focus + stopwatch + prefs ----------

use crate::model::{CountdownTimer, FocusPhase, FocusSession, Lap, Stopwatch, TimerState};

pub const STORE_HEADER: &str = "crabby-clock-store 2";
pub const STORE_HEADER_V3: &str = "crabby-clock-store 3";
pub const STORE_HEADER_V4: &str = "crabby-clock-store 4";
pub const STORE_HEADER_V5: &str = "crabby-clock-store 5";

/// Display preferences that survive a restart.
#[derive(Clone, Debug, PartialEq)]
pub struct ClockPrefs {
    pub hour12: bool,
    pub sort_by_offset: bool,
    /// UI locale code (`en|es|de|fr|pt`); empty = not chosen
    /// (detect from environment). Stored as a code, not an
    /// enum, so persist stays independent of the strings
    /// table; unknown codes are refused on load.
    pub locale: String,
    /// Show the analog seconds hand.
    pub show_seconds: bool,
    /// Selected world-clock city, by name (stable across
    /// catalogue reordering).
    pub selected_city: Option<String>,
    pub custom_minutes: i64,
}

impl Default for ClockPrefs {
    fn default() -> Self {
        Self {
            hour12: true,
            sort_by_offset: false,
            locale: String::new(),
            show_seconds: true,
            selected_city: None,
            custom_minutes: 5,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Store {
    pub alarms: Vec<Alarm>,
    pub timers: Vec<CountdownTimer>,
    pub focus: Option<FocusSession>,
    /// Last time the app was known running (Unix seconds),
    /// for missed-alarm detection. 0 in legacy files.
    pub last_seen_unix: i64,
    pub prefs: ClockPrefs,
    /// Whether the loaded store actually carried a prefs
    /// record (false for legacy/fresh stores, whose prefs are
    /// defaults). Lets the caller tell a persisted hour-format
    /// choice from the default. Not serialised: the writer
    /// always emits a prefs record.
    pub prefs_present: bool,
    /// Pinned world-clock cities, by name, in pin order.
    pub pinned_cities: Vec<String>,
    pub stopwatch: Option<Stopwatch>,
    /// Focus phase whose end passed while the app was closed,
    /// completed exactly once on load (the next phase is armed
    /// Idle in `focus`). `None` on a fresh/legacy store. Not
    /// serialised: it is a load-time report for the UI banner.
    pub focus_finished_while_closed: Option<FocusPhase>,
    /// The primary store could not be read at all and this
    /// state came from its last-good backup ([`backup_path`])
    /// instead. The corrupt primary was left untouched; the
    /// next save rewrites both files. Not serialised: a
    /// load-time report for the UI status line.
    pub recovered_from_backup: bool,
    /// Why the primary store failed, when
    /// `recovered_from_backup` is set. Path and failure kind
    /// only, never store contents.
    pub primary_error: Option<String>,
}

/// Refuse to read a store larger than this. Alarms, timers,
/// laps and pins a person creates fit in kilobytes; anything
/// bigger is not a store we wrote, and the backup is tried
/// instead of exhausting memory on a hostile/runaway file.
pub const MAX_STORE_BYTES: u64 = 16 * 1024 * 1024;

/// The last-good backup kept beside a store: the store's
/// full file name with `.bak` appended, so `clock.crabby`
/// backs up to `clock.crabby.bak` (never replacing an
/// extension another file might own).
pub fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".bak");
    PathBuf::from(name)
}

/// Labels/city names as stored: line breaks and tabs become
/// spaces; other control characters (C0/C1/DEL, incl. escape)
/// and bidi/zero-width format characters are dropped, so a
/// stored label cannot smuggle terminal escapes or reorder
/// the status line it is later shown in. Applied on both
/// save and load, so older stores carrying such characters
/// load sanitised instead of being refused.
fn clean_label(label: &str) -> String {
    label
        .chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\t' => Some(' '),
            c if c.is_control() => None,
            '\u{00ad}'
            | '\u{034f}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{115f}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2065}'
            | '\u{2066}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}' => None,
            c => Some(c),
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Whether a stopwatch's last lap total is impossible for
/// its accumulated time plus the current run up to `now_ms`
/// (a running stopwatch with ~0 elapsed cannot carry a
/// ten-year lap). A running stopwatch gets the same one-day
/// clock-skew allowance as its future-start check: a clock
/// that moved backwards after the lap was recorded must not
/// make a legitimately recorded lap unloadable. A stopped
/// stopwatch's accumulated time is exact, so no allowance.
fn lap_total_exceeds_elapsed(
    accumulated_ms: i64,
    started_at_ms: Option<i64>,
    last_lap_total_ms: i64,
    now_ms: i64,
) -> bool {
    let run_ms = started_at_ms
        .map(|s| now_ms.saturating_sub(s).max(0))
        .unwrap_or(0);
    let skew_ms: i128 = if started_at_ms.is_some() {
        86_400_000
    } else {
        0
    };
    last_lap_total_ms as i128 > accumulated_ms as i128 + run_ms as i128 + skew_ms
}

fn state_key(state: TimerState) -> &'static str {
    match state {
        TimerState::Idle => "idle",
        TimerState::Running => "running",
        TimerState::Paused => "paused",
        TimerState::Finished => "finished",
    }
}

fn state_from_key(s: &str) -> Option<TimerState> {
    match s {
        "idle" => Some(TimerState::Idle),
        "running" => Some(TimerState::Running),
        "paused" => Some(TimerState::Paused),
        "finished" => Some(TimerState::Finished),
        _ => None,
    }
}

/// Serialise the full store (v5). Running timers, a running
/// focus phase and a running stopwatch record absolute
/// wall-clock instants (Unix ms) so elapsed/remaining time
/// survives a restart; `now_ms` also snapshots paused
/// remaining time and the last-seen stamp.
pub fn serialize_store_full(store: &Store, now_ms: i64) -> String {
    serialize_store_full_inner(store, now_ms, true)
}

/// `budget` drops whole pin/alarm/timer/lap records past
/// the loader's aggregate byte cap (reserving room for
/// the focus/stopwatch tail), so the infallible form
/// always emits loadable text; the checked/save forms
/// pass `false` and refuse over-budget state instead of
/// dropping it silently (proof 21).
fn serialize_store_full_inner(store: &Store, now_ms: i64, budget: bool) -> String {
    // The infallible serialiser is a documented-lossy
    // sanitiser: every field is clamped/dropped into the
    // loader's accepted form instead of emitted unloadably
    // (proof 20, completing proof 19's cycles clamp).
    // State `validate_store` accepts and that fits the
    // byte budget passes through unchanged, so the
    // checked form stays exact.
    let tail_reserve = if budget { 1024 } else { 0 };
    let now_ms = now_ms.clamp(0, MAX_UNIX_MS);
    let now_unix = now_ms / 1000;
    let mut out = String::from(STORE_HEADER_V5);
    out.push('\n');
    // Preserve the missed-alarm watermark: writing only
    // `now` let a clock-rollback save move it backwards
    // and silently dropped last_seen_unix (proof 19). A
    // watermark past the loader's one-day skew allowance
    // clamps to it instead of poisoning the text.
    let seen = now_unix
        .max(store.last_seen_unix.clamp(0, MAX_UNIX_SECS))
        .min(now_unix.saturating_add(86_400))
        .min(MAX_UNIX_SECS);
    out.push_str(&format!("seen {seen}\n"));
    let prefs = &store.prefs;
    // A selected city carrying the field separator is
    // unrepresentable (validate refuses it); the sanitiser
    // rewrites the separator instead of emitting a second
    // selected= field the loader refuses.
    let mut selected = sanitised_city(prefs.selected_city.as_deref().unwrap_or(""));
    while selected.contains(" selected=") {
        selected = selected.replace(" selected=", " selected =");
    }
    let mut selected = sanitised_city(&selected);
    while selected.contains(" selected=") {
        selected = selected.replace(" selected=", " selected =");
    }
    let selected = sanitised_city(&selected);
    out.push_str(&format!(
        "prefs hour12={} sort={} custom={} locale={} seconds={} selected={}\n",
        prefs.hour12 as u8,
        prefs.sort_by_offset as u8,
        prefs.custom_minutes.clamp(1, 24 * 60),
        // Only a known locale code is ever written: a hostile
        // or unknown value (e.g. containing a newline) must
        // not inject records into the store or make the
        // serialised text unloadable. It serialises as "-"
        // (not chosen), exactly what the loader accepts.
        // `validate_store` still refuses unknown locales on
        // the fallible save path; this infallible serialiser
        // sanitises instead of emitting them.
        match prefs.locale.as_str() {
            "en" | "es" | "de" | "fr" | "pt" => prefs.locale.as_str(),
            _ => "-",
        },
        prefs.show_seconds as u8,
        selected
    ));
    let mut pin_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for name in &store.pinned_cities {
        if pin_seen.len() >= MAX_PINNED_CITIES {
            break;
        }
        let name = sanitised_city(name);
        if !name.is_empty() && pin_seen.insert(name.clone()) {
            let line = format!("pin {name}\n");
            if budget && (out.len() + line.len() + tail_reserve) as u64 > MAX_STORE_BYTES {
                continue;
            }
            out.push_str(&line);
        }
    }
    let alarms = sanitised_alarms(&store.alarms, Some(now_unix));
    // Snooze records follow the alarm block; reserve their
    // bytes as each alarm is kept so the budget never
    // keeps an alarm and drops its snooze.
    let mut snooze_lines: Vec<String> = Vec::new();
    let mut snooze_bytes = 0usize;
    for a in &alarms {
        let days: String = a.days.iter().map(|d| if *d { '1' } else { '0' }).collect();
        let line = format!(
            "alarm {} {:02}:{:02} {} {} {}\n",
            a.id,
            a.hour,
            a.minute,
            days,
            if a.enabled { 1 } else { 0 },
            a.label
        );
        let snooze_line = a
            .snooze_until_unix
            .map(|until| format!("snooze {} {}\n", a.id, until));
        let extra = snooze_line.as_ref().map_or(0, |l| l.len());
        if budget
            && (out.len() + line.len() + snooze_bytes + extra + tail_reserve) as u64
                > MAX_STORE_BYTES
        {
            continue;
        }
        out.push_str(&line);
        if let Some(snooze_line) = snooze_line {
            snooze_bytes += snooze_line.len();
            snooze_lines.push(snooze_line);
        }
    }
    for line in snooze_lines {
        out.push_str(&line);
    }
    // One id space across alarms and timers, as the loader
    // enforces: colliding/duplicate/invalid timer ids drop.
    let mut timer_ids: std::collections::HashSet<u64> = alarms.iter().map(|a| a.id).collect();
    let mut timers_written = 0usize;
    for t in &store.timers {
        if timers_written >= MAX_TIMERS {
            break;
        }
        if !valid_id(t.id) || !timer_ids.insert(t.id) {
            continue;
        }
        let duration = t.duration_ms.clamp(1, MAX_TIMER_DURATION_MS);
        let cycles_total = t.cycles_total.clamp(1, 999);
        // A live timer must have cycles left: clamping done
        // to the total minted exactly the state the loader
        // refuses (proof 19's clamp, completed here).
        let cycles_done = if t.state == TimerState::Finished {
            t.cycles_done.min(cycles_total)
        } else {
            t.cycles_done.min(cycles_total - 1)
        };
        // State/remaining/end must agree as the loader
        // checks them: a running timer with no valid end
        // banks its remaining as Paused, a non-running
        // timer's forged end drops, and remaining clamps
        // into the duration.
        let (state, remaining, ends) = match (t.state, t.ends_at_ms()) {
            (TimerState::Running, Some(end)) if (0..=MAX_UNIX_MS).contains(&end) => {
                let remaining = end.saturating_sub(now_ms).clamp(0, duration);
                let ends = if end > now_ms.saturating_add(duration).saturating_add(86_400_000) {
                    now_ms.saturating_add(duration)
                } else {
                    end
                };
                (TimerState::Running, remaining, ends)
            }
            (TimerState::Running, _) => (
                TimerState::Paused,
                t.remaining_ms(now_ms).clamp(0, duration),
                -1,
            ),
            (TimerState::Paused, _) => (
                TimerState::Paused,
                t.remaining_ms(now_ms).clamp(0, duration),
                -1,
            ),
            (TimerState::Idle, _) => (TimerState::Idle, duration, -1),
            (TimerState::Finished, _) => (TimerState::Finished, 0, -1),
        };
        let line = format!(
            "timer {} {} {} {} {} {} {} {}\n",
            t.id,
            duration,
            state_key(state),
            remaining,
            ends,
            cycles_total,
            cycles_done,
            sanitised_label(&t.label, "Timer")
        );
        if budget && (out.len() + line.len() + tail_reserve) as u64 > MAX_STORE_BYTES {
            continue;
        }
        timers_written += 1;
        out.push_str(&line);
    }
    if let Some(f) = &store.focus {
        let focus_minutes = f.focus_minutes.clamp(1, 240);
        let short_break_minutes = f.short_break_minutes.clamp(1, 120);
        let long_break_minutes = f.long_break_minutes.clamp(1, 180);
        let cycles = f.cycles_before_long.clamp(1, 12);
        let completed_in_set = f.completed_in_set.min(cycles - 1);
        let completed_today = f.completed_today.min(f.completed_total);
        // Totals clamp into the loader's lifetime/daily
        // invariants (caps and 240 focused minutes per
        // completed session), today within lifetime.
        let focused_ms_total = f
            .focused_ms_total
            .clamp(0, MAX_FOCUSED_MS)
            .min((f.completed_total as i128 * 240 * 60_000).min(i64::MAX as i128) as i64);
        let focused_ms_today = f
            .focused_ms_today
            .clamp(0, focused_ms_total)
            .min((completed_today as i128 * 240 * 60_000).min(i64::MAX as i128) as i64);
        let phase_ms = match f.phase {
            FocusPhase::Focus => focus_minutes,
            FocusPhase::ShortBreak => short_break_minutes,
            FocusPhase::LongBreak => long_break_minutes,
        } * 60_000;
        // A Finished phase has no loader form: it re-arms
        // Idle, as the model's configure does. Running
        // with no valid end banks as Paused; remaining
        // clamps into the phase.
        let (state, remaining, ends) = match (f.state, f.ends_at_ms()) {
            (TimerState::Running, Some(end)) if (0..=MAX_UNIX_MS).contains(&end) => {
                let remaining = end.saturating_sub(now_ms).clamp(0, phase_ms);
                let ends = if end > now_ms.saturating_add(phase_ms).saturating_add(86_400_000) {
                    now_ms.saturating_add(phase_ms)
                } else {
                    end
                };
                (TimerState::Running, remaining, ends)
            }
            (TimerState::Running, _) => (
                TimerState::Paused,
                f.remaining_ms(now_ms).clamp(0, phase_ms),
                -1,
            ),
            (TimerState::Paused, _) => (
                TimerState::Paused,
                f.remaining_ms(now_ms).clamp(0, phase_ms),
                -1,
            ),
            (TimerState::Idle | TimerState::Finished, _) => (TimerState::Idle, phase_ms, -1),
        };
        // Optional 15th field: phase credit, only when it
        // differs from the phase length (a shrunk phase's
        // elapsed time), so ordinary stores are unchanged
        // and the credit is not silently lost (proof 17).
        // A forged credit clamps into the loader's range.
        let credit = if matches!(state, TimerState::Running | TimerState::Paused) {
            let cap = match f.phase {
                FocusPhase::Focus => 240 * 60_000,
                FocusPhase::ShortBreak => 120 * 60_000,
                FocusPhase::LongBreak => 180 * 60_000,
            };
            let credit = f.phase_credit_ms().clamp(remaining.max(phase_ms), cap);
            if credit != phase_ms {
                format!(" {credit}")
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        out.push_str(&format!(
            "focus {} {} {} {} {} {} {} {} {} {} {} {} {} {}{credit}\n",
            focus_minutes,
            short_break_minutes,
            long_break_minutes,
            cycles,
            f.phase.key(),
            completed_in_set,
            f.completed_total,
            focused_ms_total,
            state_key(state),
            remaining,
            ends,
            completed_today,
            focused_ms_today,
            f.today_stamp.clamp(-100_000, 3_000_000)
        ));
    }
    if let Some(sw) = &store.stopwatch {
        let accumulated = sw.accumulated_ms().clamp(0, MAX_STOPWATCH_MS);
        // A start the loader refuses (out of range, or
        // past its one-day skew allowance) drops to a
        // stopped stopwatch; a run that would push elapsed
        // past the cap does the same.
        let mut started = sw.started_at_ms().filter(|started| {
            (0..=MAX_UNIX_MS).contains(started) && *started <= now_ms.saturating_add(86_400_000)
        });
        let run_ms = started
            .map(|started| now_ms.saturating_sub(started).max(0))
            .unwrap_or(0);
        if accumulated.saturating_add(run_ms) > MAX_STOPWATCH_MS {
            started = None;
        }
        let run_ms = started
            .map(|started| now_ms.saturating_sub(started).max(0))
            .unwrap_or(0);
        let skew_ms: i128 = if started.is_some() { 86_400_000 } else { 0 };
        out.push_str(&format!(
            "stopwatch {} {}\n",
            accumulated,
            started.unwrap_or(-1)
        ));
        // Only the consistent lap prefix is emitted: an
        // inconsistent or over-elapsed lap (and everything
        // after it) drops instead of poisoning the text.
        let mut prev_total = 0i64;
        for lap in sw.laps.iter().take(MAX_LAPS) {
            if lap.lap_ms <= 0
                || lap.total_ms > MAX_STOPWATCH_MS
                || prev_total.checked_add(lap.lap_ms) != Some(lap.total_ms)
                || lap.total_ms as i128 > accumulated as i128 + run_ms as i128 + skew_ms
            {
                break;
            }
            let line = format!("lap {} {}\n", lap.lap_ms, lap.total_ms);
            if budget && (out.len() + line.len()) as u64 > MAX_STORE_BYTES {
                break;
            }
            out.push_str(&line);
            prev_total = lap.total_ms;
        }
    }
    out
}

/// Checked form of [`serialize_store_full`]: refuses state
/// the loader would reject instead of emitting it
/// unloadably (proof 18).
pub fn checked_serialize_store_full(store: &Store, now_ms: i64) -> Result<String, String> {
    validate_store(store, now_ms)?;
    let text = serialize_store_full_inner(store, now_ms, false);
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "serialised clock store is {} bytes; the limit is {MAX_STORE_BYTES}",
            text.len()
        ));
    }
    Ok(text)
}

/// Serialise alarms/timers/focus only (older call shape; prefs,
/// pins and stopwatch come back as defaults on load).
pub fn serialize_store(
    alarms: &[Alarm],
    timers: &[CountdownTimer],
    focus: Option<&FocusSession>,
    now_ms: i64,
) -> String {
    serialize_store_full(
        &Store {
            alarms: alarms.to_vec(),
            timers: timers.to_vec(),
            focus: focus.cloned(),
            ..Store::default()
        },
        now_ms,
    )
}

/// Parse a store with UTC day boundaries (see
/// [`deserialize_store_at`]).
pub fn deserialize_store(text: &str, now_ms: i64) -> Result<Store, String> {
    deserialize_store_at(text, now_ms, 0)
}

/// Parse a v4/v3/v2 store, or a legacy v1 alarms file (the rest
/// comes back as defaults). `now_ms` decides whether a running
/// timer or focus phase already expired while the app was
/// closed; `offset_min` is the caller's local UTC offset, so a
/// focus phase that finished while closed is credited to the
/// local day it ended on, matching the live poll's local-day
/// rollover. Unknown or malformed records are errors naming
/// the line, never guesses.
pub fn deserialize_store_at(text: &str, now_ms: i64, offset_min: i32) -> Result<Store, String> {
    // The offset derives the local day a finished focus
    // phase is credited to; a forged offset would poison
    // today_stamp into a state the next save refuses.
    if !(-720..=840).contains(&offset_min) {
        return Err("local UTC offset out of range".into());
    }
    // An extreme now_ms overflowed the finished-day
    // arithmetic (panic in debug, wrap in release) even
    // for an idle focus phase (proof round 12).
    if !(0..=MAX_UNIX_MS).contains(&now_ms) {
        return Err("load instant out of range".into());
    }
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "clock store text is {} bytes; the limit is {MAX_STORE_BYTES}",
            text.len()
        ));
    }
    let header = text
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(str::trim)
        .unwrap_or("");
    if header == HEADER {
        let alarms = deserialize_alarms(text)?;
        if alarms.iter().any(|a| {
            a.snooze_until_unix
                .is_some_and(|u| u > now_ms / 1000 + 8 * 86_400 || !a.enabled)
        }) {
            return Err("alarm snooze beyond the 7-day cap".into());
        }
        return Ok(Store {
            alarms,
            ..Store::default()
        });
    }
    if let Some(refusal) = header_refusal(header, true, true) {
        return Err(refusal);
    }
    // Records are version-gated: a v2 store carrying v3
    // records (or a v3 store carrying the v4 focus shape, or
    // a v4 store carrying v5 timer/focus/prefs fields) was
    // not written by that version and is refused, not guessed.
    let version: u8 = match header {
        STORE_HEADER => 2,
        STORE_HEADER_V3 => 3,
        STORE_HEADER_V4 => 4,
        STORE_HEADER_V5 => 5,
        _ => return Err("not a crabby-clock store file (bad header)".into()),
    };
    validate_canonical_form(text, Some(version))?;
    // A header-only store is a truncated write in every
    // version: no writer emits it (seen/prefs or at least
    // one record always follows), and loading it as an
    // empty ready store suppresses the last-good backup
    // fallback (proof 22, completing the v5 seen/prefs
    // absence check below). Legacy stores carrying
    // records without seen/prefs keep their leniency.
    if text.lines().count() < 2 {
        return Err("truncated store: header with no records".into());
    }
    let mut store = Store::default();
    // Reuse the strict v1 alarm parser over alarm lines only.
    let alarm_lines: Vec<&str> = text
        .lines()
        .filter(|l| l.trim_start().starts_with("alarm "))
        .collect();
    let alarm_text = if alarm_lines.is_empty() {
        format!("{HEADER}\n")
    } else {
        format!("{HEADER}\n{}\n", alarm_lines.join("\n"))
    };
    store.alarms = deserialize_alarms(&alarm_text)?;
    let mut seen_seen = false;
    let mut seen_prefs = false;
    let mut seen_focus = false;
    let mut pin_records = 0usize;
    let mut pin_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut snoozed: Vec<u64> = Vec::new();
    let mut sw_accumulated: Option<i64> = None;
    let mut sw_started: Option<i64> = None;
    let mut laps: Vec<Lap> = Vec::new();
    let mut header_consumed = false;
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !header_consumed {
            header_consumed = true;
            continue;
        }
        if line.starts_with("alarm ") {
            continue;
        }
        let parse = |what: &str| format!("line {}: bad {what}", n + 1);
        if let Some(rest) = line.strip_prefix("timer ") {
            if store.timers.len() >= MAX_TIMERS {
                return Err(parse("timer count over cap"));
            }
            // v5 timer lines carry cycles_total/cycles_done
            // before the label; earlier lines go straight to it.
            let mut parts = rest.splitn(if version >= 5 { 8 } else { 6 }, ' ');
            let mut next = |what: &str| parts.next().ok_or_else(|| parse(what));
            let id: u64 = canonical_u64(next("timer id")?).ok_or_else(|| parse("timer id"))?;
            // One id space across alarms and timers.
            if !valid_id(id)
                || store.alarms.iter().any(|a| a.id == id)
                || store.timers.iter().any(|t| t.id == id)
            {
                return Err(parse("timer id"));
            }
            let duration: i64 =
                canonical_i64(next("timer duration")?).ok_or_else(|| parse("timer duration"))?;
            let state = state_from_key(next("timer state")?).ok_or_else(|| parse("timer state"))?;
            let remaining: i64 =
                canonical_i64(next("timer remaining")?).ok_or_else(|| parse("timer remaining"))?;
            let ends: i64 = canonical_i64(next("timer end")?).ok_or_else(|| parse("timer end"))?;
            if !(1..=MAX_TIMER_DURATION_MS).contains(&duration)
                || !(0..=duration).contains(&remaining)
                || !(-1..=MAX_UNIX_MS).contains(&ends)
            {
                return Err(parse("timer duration/remaining/end"));
            }
            // State/remaining/end must agree, as the writer emits
            // them; a corrupt combination is refused, not repaired.
            let consistent = match state {
                TimerState::Idle => remaining == duration && ends == -1,
                // A running end further out than the duration
                // (plus a day of clock skew, as the stopwatch
                // start allows) is corrupt: restoring it made
                // the next save write remaining > duration,
                // which this loader refuses, poisoning both
                // primary and backup (proof round 3).
                TimerState::Running => {
                    ends >= 0 && ends <= now_ms.saturating_add(duration).saturating_add(86_400_000)
                }
                TimerState::Paused => ends == -1,
                TimerState::Finished => remaining == 0 && ends == -1,
            };
            if !consistent {
                return Err(parse("timer state/remaining/end"));
            }
            // v5: cycles_total/cycles_done precede the label.
            let (cycles_total, cycles_done) = if version >= 5 {
                let total: u32 = canonical_u32(next("timer cycles")?)
                    .filter(|v| (1..=999).contains(v))
                    .ok_or_else(|| parse("timer cycles"))?;
                let done: u32 = canonical_u32(next("timer cycles done")?)
                    .filter(|v| *v <= total)
                    .ok_or_else(|| parse("timer cycles done"))?;
                // A live timer has cycles left; a finished one
                // may have done all of them (ran to completion)
                // or fewer (a repeating timer whose end passed
                // while the app was closed restores Finished
                // with cycles left — the honest "expired while
                // closed" state the writer then saves back, so
                // the loader must accept it or the next save
                // would make the whole store unloadable).
                let cycles_consistent = match state {
                    TimerState::Finished => done <= total,
                    _ => done < total,
                };
                if !cycles_consistent {
                    return Err(parse("timer cycles/state"));
                }
                (total, done)
            } else {
                (1, 0)
            };
            // Missing/format-only labels are refused, not
            // fabricated as "Timer" (proof 19).
            let raw_label = parts.next().ok_or_else(|| parse("timer label"))?;
            if raw_label.chars().count() > MAX_LABEL_CHARS {
                return Err(parse("timer label over cap"));
            }
            let label = clean_label(raw_label);
            if label.is_empty() {
                return Err(parse("timer label"));
            }
            // Clamp the clock-skew allowance on load: a
            // running end beyond now+duration (accepted above
            // within a day) would restore remaining > duration,
            // which the next save refuses, poisoning the store
            // it just loaded from. The excess is skew, not
            // extra countdown time.
            let ends = if state == TimerState::Running {
                ends.min(now_ms.saturating_add(duration))
            } else {
                ends
            };
            let mut timer = CountdownTimer::restore(
                id,
                label,
                duration,
                state,
                remaining,
                (ends >= 0).then_some(ends),
                now_ms,
            );
            timer.cycles_total = cycles_total;
            timer.cycles_done = cycles_done;
            store.timers.push(timer);
        } else if let Some(rest) = line.strip_prefix("seen ") {
            if seen_seen {
                return Err(parse("duplicate seen record"));
            }
            seen_seen = true;
            store.last_seen_unix = canonical_i64(rest.trim())
                // A seen stamp in year 9999 silently
                // suppresses missed-alarm detection and the
                // next save erases the evidence; one day of
                // clock skew is the allowance (proof 18).
                .filter(|v| (0..=MAX_UNIX_SECS).contains(v) && *v <= now_ms / 1000 + 86_400)
                .ok_or_else(|| parse("seen timestamp"))?;
        } else if let Some(rest) = line.strip_prefix("prefs ") {
            if version < 3 || seen_prefs {
                return Err(parse("prefs record"));
            }
            seen_prefs = true;
            store.prefs = parse_prefs(rest, version).ok_or_else(|| parse("prefs record"))?;
            store.prefs_present = true;
        } else if let Some(rest) = line.strip_prefix("pin ") {
            if version < 3 {
                return Err(parse("pin record"));
            }
            // Total pin records are capped too: unlimited
            // duplicates made load quadratic in the
            // contains() scan (proof 17).
            pin_records += 1;
            if pin_records > 4 * MAX_PINNED_CITIES {
                return Err(parse("pin record count over cap"));
            }
            let name = clean_label(rest);
            if name.is_empty() || name.chars().count() > MAX_CITY_CHARS {
                return Err(parse("pin record"));
            }
            if pin_seen.insert(name.clone()) {
                if store.pinned_cities.len() >= MAX_PINNED_CITIES {
                    return Err(parse("pin count over cap"));
                }
                store.pinned_cities.push(name);
            }
        } else if let Some(rest) = line.strip_prefix("snooze ") {
            if version < 3 {
                return Err(parse("snooze record"));
            }
            let mut parts = rest.split_whitespace();
            let id: u64 = parts
                .next()
                .and_then(canonical_u64)
                .ok_or_else(|| parse("snooze id"))?;
            let until: i64 = parts
                .next()
                .and_then(canonical_i64)
                .filter(|v| {
                    // Model snooze caps at 7 days (+1 day
                    // clock skew, as elsewhere): a snooze to
                    // year 9999 suppresses the schedule for
                    // millennia (proof 16).
                    (1..=MAX_UNIX_SECS).contains(v) && *v <= now_ms / 1000 + 8 * 86_400
                })
                .ok_or_else(|| parse("snooze time"))?;
            if parts.next().is_some() || snoozed.contains(&id) {
                return Err(parse("snooze record"));
            }
            // The writer emits snoozes in alarm order; a
            // shuffled snooze block is a hand-edited alias
            // (proof 21).
            let alarm_pos = store.alarms.iter().position(|a| a.id == id);
            let last_pos = snoozed
                .last()
                .and_then(|last| store.alarms.iter().position(|a| a.id == *last));
            if let (Some(pos), Some(last)) = (alarm_pos, last_pos) {
                if pos < last {
                    return Err(parse("snooze record order"));
                }
            }
            snoozed.push(id);
            match store.alarms.iter_mut().find(|a| a.id == id) {
                Some(alarm) if alarm.snooze_until_unix.is_none() && alarm.enabled => {
                    alarm.snooze_until_unix = Some(until)
                }
                Some(alarm) if !alarm.enabled => return Err(parse("snooze for disabled alarm")),
                Some(_) => return Err(parse("duplicate snooze record")),
                None => return Err(parse("snooze for unknown alarm")),
            }
        } else if let Some(rest) = line.strip_prefix("stopwatch ") {
            if version < 3 {
                return Err(parse("stopwatch record"));
            }
            let mut parts = rest.split_whitespace();
            let accumulated: i64 = parts
                .next()
                .and_then(canonical_i64)
                .filter(|v| (0..=MAX_STOPWATCH_MS).contains(v))
                .ok_or_else(|| parse("stopwatch accumulated"))?;
            let started: i64 = parts
                .next()
                .and_then(canonical_i64)
                .filter(|v| {
                    (-1..=MAX_UNIX_MS).contains(v) && *v <= now_ms.saturating_add(86_400_000)
                })
                .ok_or_else(|| parse("stopwatch start"))?;
            if parts.next().is_some() || sw_accumulated.is_some() {
                return Err(parse("stopwatch record"));
            }
            sw_accumulated = Some(accumulated);
            sw_started = (started >= 0).then_some(started);
        } else if let Some(rest) = line.strip_prefix("lap ") {
            if sw_accumulated.is_none() {
                return Err(parse("lap before stopwatch record"));
            }
            let mut parts = rest.split_whitespace();
            let lap_ms: i64 = parts
                .next()
                .and_then(canonical_i64)
                .ok_or_else(|| parse("lap time"))?;
            let total_ms: i64 = parts
                .next()
                .and_then(canonical_i64)
                .ok_or_else(|| parse("lap total"))?;
            if parts.next().is_some() {
                return Err(parse("lap record"));
            }
            if laps.len() >= MAX_LAPS {
                return Err(parse("lap count over cap"));
            }
            // Laps must be internally consistent: each total is
            // the previous total plus this lap, and positive.
            // Checked, so hostile totals cannot overflow.
            let prev_total = laps.last().map(|l: &Lap| l.total_ms).unwrap_or(0);
            if lap_ms <= 0
                || total_ms > MAX_STOPWATCH_MS
                || prev_total.checked_add(lap_ms) != Some(total_ms)
            {
                return Err(parse("lap totals"));
            }
            laps.push(Lap {
                index: laps.len() + 1,
                lap_ms,
                total_ms,
            });
        } else if let Some(rest) = line.strip_prefix("focus ") {
            if seen_focus {
                return Err(parse("duplicate focus record"));
            }
            seen_focus = true;
            // Bounded tokenisation: collecting every token
            // of a hostile focus line allocated ~8x the
            // store size before the field-count check
            // (proof 18).
            let parts: Vec<&str> = rest.split_whitespace().take(16).collect();
            // v4 appends remaining-ms and ends-at-ms; v5 also
            // appends daily totals (completed_today,
            // focused_ms_today, today_stamp); the 9-field
            // v2/v3 record carries no run state and restores
            // Idle, exactly as those versions behaved when
            // written. The shape must match the header
            // version exactly.
            // v5 may append a 15th field, the phase
            // credit, when it differs from the phase
            // length (proof 17).
            let fields_ok = match version {
                5 => matches!(parts.len(), 14 | 15),
                4 => parts.len() == 11,
                _ => parts.len() == 9,
            };
            if !fields_ok {
                return Err(parse("focus record"));
            }
            let num = |i: usize, what: &str| -> Result<i64, String> {
                canonical_i64(parts[i]).ok_or_else(|| parse(what))
            };
            let cycles = num(3, "cycles")?;
            let completed_in_set = num(5, "completed in set")?;
            let completed_total = num(6, "completed total")?;
            let focused_ms_total = num(7, "focused total")?;
            let focus_mins = num(0, "focus minutes")?;
            let short_mins = num(1, "short break")?;
            let long_mins = num(2, "long break")?;
            if !(1..=240).contains(&focus_mins)
                || !(1..=120).contains(&short_mins)
                || !(1..=180).contains(&long_mins)
                || !(1..=12).contains(&cycles)
                || completed_in_set < 0
                || completed_in_set >= cycles
                // completed_in_set may exceed completed_total:
                // skipping advances the set without minting a
                // completed session (proof round 12).
                || completed_total < 0
                || completed_total > u32::MAX as i64
                || focused_ms_total < 0
                || focused_ms_total > MAX_FOCUSED_MS
                || focused_ms_total as i128 > completed_total as i128 * 240 * 60_000
            {
                return Err(parse("focus totals"));
            }
            let state = state_from_key(parts[8]).ok_or_else(|| parse("focus state"))?;
            let mut f = FocusSession::new(focus_mins, short_mins, long_mins, cycles as u32);
            f.phase = FocusPhase::from_key(parts[4]).ok_or_else(|| parse("focus phase"))?;
            f.completed_in_set = completed_in_set as u32;
            f.completed_total = completed_total as u32;
            f.focused_ms_total = focused_ms_total;
            // Daily totals are assigned BEFORE restoring the run
            // state: a phase that finished while closed advances
            // on restore, and that advance must add to (or roll
            // over) the stored daily totals, not be overwritten
            // by them afterwards.
            if parts.len() >= 14 {
                let completed_today = num(11, "focus completed today")?;
                let focused_ms_today = num(12, "focus focused today")?;
                let today_stamp = num(13, "focus today stamp")?;
                // Daily totals cannot exceed lifetime totals,
                // and the stamp is a plausible day number.
                if completed_today < 0
                    || completed_today > completed_total
                    || focused_ms_today < 0
                    || focused_ms_today > focused_ms_total
                    // Daily analogue of the lifetime cap:
                    // no more than 240 focused minutes per
                    // session completed today.
                    || focused_ms_today as i128 > completed_today as i128 * 240 * 60_000
                    || !(-100_000..=3_000_000).contains(&today_stamp)
                {
                    return Err(parse("focus daily totals"));
                }
                f.completed_today = completed_today as u32;
                f.focused_ms_today = focused_ms_today;
                f.today_stamp = today_stamp;
            }
            if parts.len() >= 11 {
                let remaining = num(9, "focus remaining")?;
                let ends = num(10, "focus end")?;
                let phase_ms = f.phase_duration_ms();
                let consistent = match state {
                    // Same far-future-end poison as timers.
                    TimerState::Running => {
                        ends >= 0
                            && remaining <= phase_ms
                            && ends <= now_ms.saturating_add(phase_ms).saturating_add(86_400_000)
                    }
                    TimerState::Paused => ends == -1 && remaining <= phase_ms,
                    TimerState::Idle => ends == -1 && remaining == phase_ms,
                    // No model path produces a Finished
                    // focus record; restoring it resurrected
                    // a full Idle phase (proof 18).
                    TimerState::Finished => false,
                };
                if !(0..=7 * 24 * 60 * 60 * 1000).contains(&remaining)
                    || !(-1..=MAX_UNIX_MS).contains(&ends)
                    || !consistent
                {
                    return Err(parse("focus remaining/end"));
                }
                // Clamp the clock-skew allowance on load, as
                // for timers: a running end beyond now+phase
                // would restore remaining > phase and the next
                // save would refuse the store it just loaded.
                let ends = if state == TimerState::Running {
                    ends.min(now_ms.saturating_add(phase_ms))
                } else {
                    ends
                };
                // Credit a phase that ended while closed to the
                // local day it ended on (the caller's offset),
                // not the UTC day or the reopening day.
                let finished_ms = if ends >= 0 { ends } else { now_ms };
                let finished_local_day = finished_ms
                    .saturating_add(offset_min as i64 * 60_000)
                    .div_euclid(86_400_000);
                // Optional 15th field: phase credit for a
                // shrunk running/paused phase (proof 17).
                let credit = if parts.len() == 15 {
                    let credit = num(14, "focus phase credit")?;
                    let cap = match f.phase {
                        crate::model::FocusPhase::Focus => 240 * 60_000,
                        crate::model::FocusPhase::ShortBreak => 120 * 60_000,
                        crate::model::FocusPhase::LongBreak => 180 * 60_000,
                    };
                    // Credit is elapsed + remaining, so it
                    // is at least the phase length; below
                    // that a completion mints a session for
                    // a fraction of the phase (proof 18).
                    // The writer omits the field when the
                    // credit equals the phase length;
                    // spelling it out is a non-canonical
                    // alias (proof 21).
                    if !matches!(state, TimerState::Running | TimerState::Paused)
                        || credit == phase_ms
                        || !(remaining.max(phase_ms)..=cap).contains(&credit)
                    {
                        return Err(parse("focus phase credit"));
                    }
                    Some(credit)
                } else {
                    None
                };
                store.focus_finished_while_closed = f.restore_state_with_credit(
                    state,
                    remaining,
                    (ends >= 0).then_some(ends),
                    now_ms,
                    finished_local_day,
                    credit,
                );
            } else {
                f.restore_state(TimerState::Idle, 0, None, now_ms);
            }
            store.focus = Some(f);
        } else {
            return Err(parse("record"));
        }
    }
    if let Some(accumulated) = sw_accumulated {
        // Banked + current run must stay within the
        // stopwatch cap: a start at the epoch loaded as
        // ~56 years elapsed and became unsavable on pause
        // (proof 18).
        let elapsed = accumulated.saturating_add(
            sw_started
                .map(|started| now_ms.saturating_sub(started).max(0))
                .unwrap_or(0),
        );
        if elapsed > MAX_STOPWATCH_MS {
            return Err("stopwatch elapsed time over cap".into());
        }
        // The last lap's total cannot exceed the time the
        // stopwatch has actually elapsed: accumulated plus
        // the current run (proof round 3: a stopped
        // stopwatch 0 with a 60s lap loaded and round-tripped
        // forever; proof round 11: a running one with ~0
        // elapsed carrying a ten-year lap). A running one
        // legitimately banks less than its laps; the current
        // run (plus the one-day skew allowance) makes up the
        // rest.
        if laps
            .last()
            .is_some_and(|l| lap_total_exceeds_elapsed(accumulated, sw_started, l.total_ms, now_ms))
        {
            return Err("stopwatch lap total exceeds elapsed time".into());
        }
        store.stopwatch = Some(Stopwatch::restore(accumulated, sw_started, laps));
    }
    // The v5 writer always emits seen+prefs first; their
    // absence is a truncated write, not an empty store.
    // Loading it as ready also suppressed backup fallback
    // and the next save overwrote both files (proof 12).
    if version >= 5 && !(seen_seen && seen_prefs) {
        return Err("truncated v5 store: missing seen/prefs records".into());
    }
    Ok(store)
}

fn parse_prefs(rest: &str, version: u8) -> Option<ClockPrefs> {
    // `hour12=1 sort=0 custom=5 locale=es seconds=1
    // selected=New York` — selected is last because city
    // names contain spaces. The writer always emits every
    // field for its version exactly once plus `selected=`;
    // anything else (missing/duplicate/unknown field, v5
    // fields in an older store, custom outside the writer's
    // 1..=1440 clamp, unknown locale code) is refused.
    // `selected=` must sit at a field boundary, exactly
    // once: `seconds=1selected=Tokyo` glued the field to
    // the previous value, and a second `selected=` was
    // absorbed into the city name (proof 19).
    let (fields, selected) = rest.split_once(" selected=")?;
    if selected.contains(" selected=") || fields.contains("selected=") {
        return None;
    }
    let mut hour12 = None;
    let mut sort = None;
    let mut custom = None;
    let mut locale = None;
    let mut seconds = None;
    // The writer emits fields in one order per version;
    // reordered fields are a hand-edited alias (proof 21).
    let mut keys: Vec<&str> = Vec::new();
    for field in fields.split_whitespace() {
        let (key, value) = field.split_once('=')?;
        keys.push(key);
        match key {
            "hour12" if hour12.is_none() => hour12 = Some(parse_flag(value)?),
            "sort" if sort.is_none() => sort = Some(parse_flag(value)?),
            "custom" if custom.is_none() => {
                custom = Some(canonical_i64(value).filter(|v| (1..=24 * 60).contains(v))?)
            }
            "locale" if version >= 5 && locale.is_none() => {
                locale = Some(match value {
                    "-" => String::new(),
                    "en" | "es" | "de" | "fr" | "pt" => value.to_string(),
                    _ => return None,
                })
            }
            "seconds" if version >= 5 && seconds.is_none() => seconds = Some(parse_flag(value)?),
            _ => return None,
        }
    }
    if version >= 5 && (locale.is_none() || seconds.is_none()) {
        return None;
    }
    let expected: &[&str] = if version >= 5 {
        &["hour12", "sort", "custom", "locale", "seconds"]
    } else {
        &["hour12", "sort", "custom"]
    };
    if keys != expected {
        return None;
    }
    let selected = clean_label(selected);
    if selected.chars().count() > MAX_CITY_CHARS {
        return None;
    }
    Some(ClockPrefs {
        hour12: hour12?,
        sort_by_offset: sort?,
        locale: locale.unwrap_or_default(),
        show_seconds: seconds.unwrap_or(true),
        selected_city: (!selected.is_empty()).then_some(selected),
        custom_minutes: custom?,
    })
}

fn parse_flag(value: &str) -> Option<bool> {
    match value {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Everything `deserialize_store` would refuse, checked on
/// the in-memory store: counts, the shared alarm/timer id
/// space, ranges and caps. Contents-free errors.
fn validate_store(store: &Store, now_ms: i64) -> Result<(), String> {
    // The seen stamp must satisfy the loader's range.
    if !(0..=MAX_UNIX_SECS).contains(&(now_ms / 1000)) || now_ms < 0 {
        return Err("save instant out of range; refusing to save".into());
    }
    // last_seen_unix is written (as a watermark), not
    // dropped: an absurd value must refuse here instead
    // of serialising a seen stamp the loader rejects or
    // that suppresses missed alarms (proof 19).
    if !(0..=MAX_UNIX_SECS).contains(&store.last_seen_unix)
        || store.last_seen_unix > now_ms / 1000 + 86_400
    {
        return Err("last-seen stamp out of range; refusing to save".into());
    }
    if !(1..=24 * 60).contains(&store.prefs.custom_minutes) {
        return Err("custom minutes out of range; refusing to save".into());
    }
    validate_alarms(&store.alarms)?;
    if store.alarms.iter().any(|a| {
        a.snooze_until_unix
            .is_some_and(|u| u > now_ms / 1000 + 8 * 86_400 || !a.enabled)
    }) {
        // Disabled+snoozed saved to primary+backup and
        // the loader then refused both (proof 19).
        return Err(
            "alarm snooze beyond the 7-day cap or on a disabled alarm; refusing to save".into(),
        );
    }
    if store.timers.len() > MAX_TIMERS {
        return Err(format!("too many timers to save (cap {MAX_TIMERS})"));
    }
    for (i, t) in store.timers.iter().enumerate() {
        if !valid_id(t.id)
            || store.alarms.iter().any(|a| a.id == t.id)
            || store.timers[..i].iter().any(|b| b.id == t.id)
        {
            return Err("timer id is zero, maximal or duplicated; refusing to save".into());
        }
        if !(1..=MAX_TIMER_DURATION_MS).contains(&t.duration_ms) {
            return Err("timer duration out of range; refusing to save".into());
        }
        if !(1..=999).contains(&t.cycles_total) || t.cycles_done > t.cycles_total {
            return Err("timer cycles out of range; refusing to save".into());
        }
        // Match the loader's cycles/state agreement, except a
        // timer that expired while closed (Finished with
        // cycles left) must still save: normalise that case
        // by refusing only the impossible live state.
        if t.state != TimerState::Finished && t.cycles_done >= t.cycles_total {
            return Err("live timer has no cycles left; refusing to save".into());
        }
        if t.label.is_empty() || clean_label(&t.label) != t.label {
            return Err("timer label would not round-trip; refusing to save".into());
        }
        if t.label.chars().count() > MAX_LABEL_CHARS {
            return Err(format!(
                "timer label over {MAX_LABEL_CHARS} chars; refusing to save"
            ));
        }
        // The serialised remaining must satisfy the loader's
        // 0 <= remaining <= duration, whatever the end is.
        if !(0..=t.duration_ms).contains(&t.remaining_ms(now_ms)) {
            return Err("timer remaining exceeds its duration; refusing to save".into());
        }
        match (t.state, t.ends_at_ms()) {
            (TimerState::Running, Some(end)) if (0..=MAX_UNIX_MS).contains(&end) => {}
            (TimerState::Running, _) => {
                return Err("running timer has no valid end instant; refusing to save".into())
            }
            (_, None) => {}
            (_, Some(_)) => {
                return Err("non-running timer carries an end instant; refusing to save".into())
            }
        }
    }
    if let Some(f) = &store.focus {
        if !(1..=240).contains(&f.focus_minutes)
            || !(1..=120).contains(&f.short_break_minutes)
            || !(1..=180).contains(&f.long_break_minutes)
            || !(1..=12).contains(&(f.cycles_before_long as i64))
            || f.completed_in_set >= f.cycles_before_long
            || !(0..=MAX_FOCUSED_MS).contains(&f.focused_ms_total)
            || f.completed_today > f.completed_total
            || !(0..=f.focused_ms_total).contains(&f.focused_ms_today)
            || !(-100_000..=3_000_000).contains(&f.today_stamp)
            // Mirror the loader's lifetime/daily invariants:
            // focused time cannot exceed 240 min per
            // completed session. (Day stamp 0 is the real
            // epoch day, not a sentinel: proof 19.)
            || f.focused_ms_total as i128 > f.completed_total as i128 * 240 * 60_000
            || f.focused_ms_today as i128 > f.completed_today as i128 * 240 * 60_000
        {
            return Err("focus session out of range; refusing to save".into());
        }
        if !(0..=f.phase_duration_ms()).contains(&f.remaining_ms(now_ms)) {
            return Err("focus remaining exceeds its phase; refusing to save".into());
        }
        if f.state == TimerState::Finished {
            return Err("finished focus phase cannot be saved; refusing to save".into());
        }
        // Mirror the loader's phase-credit rule: a credit
        // the loader refuses (over the phase-type cap, or
        // below the phase length) must refuse here, before
        // primary and backup are both poisoned (proof 18).
        // Idle credit must equal the phase length: the
        // serialiser emits the 15th field whenever they
        // differ, and the loader refuses it for Idle
        // (proof 19).
        if f.state == TimerState::Idle && f.phase_credit_ms() != f.phase_duration_ms() {
            return Err("focus phase credit out of range; refusing to save".into());
        }
        if matches!(f.state, TimerState::Running | TimerState::Paused)
            && f.phase_credit_ms() != f.phase_duration_ms()
        {
            let cap = match f.phase {
                crate::model::FocusPhase::Focus => 240 * 60_000,
                crate::model::FocusPhase::ShortBreak => 120 * 60_000,
                crate::model::FocusPhase::LongBreak => 180 * 60_000,
            };
            let floor = f.remaining_ms(now_ms).max(f.phase_duration_ms());
            if !(floor..=cap).contains(&f.phase_credit_ms()) {
                return Err("focus phase credit out of range; refusing to save".into());
            }
        }
        match (f.state, f.ends_at_ms()) {
            (TimerState::Running, Some(end)) if (0..=MAX_UNIX_MS).contains(&end) => {}
            (TimerState::Running, _) => {
                return Err("running focus phase has no valid end; refusing to save".into())
            }
            (_, None) => {}
            (_, Some(_)) => {
                return Err("non-running focus phase carries an end; refusing to save".into())
            }
        }
    }
    // HashSet dedup with the distinct-count cap checked as
    // soon as it is exceeded: a linear contains() scan over
    // an uncapped pin list was quadratic before the cap was
    // ever reached. Duplicates/empties still collapse exactly
    // as the loader collapses them.
    // Empty/duplicate/sanitiser-altered pins would silently
    // collapse on reload; refuse instead (proof round 12).
    let mut pins: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for name in &store.pinned_cities {
        if name.is_empty() || clean_label(name) != *name {
            return Err("pinned city would not round-trip; refusing to save".into());
        }
        if name.chars().count() > MAX_CITY_CHARS {
            return Err(format!(
                "pinned city over {MAX_CITY_CHARS} chars; refusing to save"
            ));
        }
        if !pins.insert(name.as_str()) {
            return Err("duplicate pinned city; refusing to save".into());
        }
        if pins.len() > MAX_PINNED_CITIES {
            return Err(format!(
                "too many pinned cities to save (cap {MAX_PINNED_CITIES})"
            ));
        }
    }
    if !matches!(
        store.prefs.locale.as_str(),
        "" | "en" | "es" | "de" | "fr" | "pt"
    ) {
        return Err("locale preference unknown; refusing to save".into());
    }
    if let Some(city) = &store.prefs.selected_city {
        if city.is_empty() || clean_label(city) != *city {
            return Err("selected city would not round-trip; refusing to save".into());
        }
        if city.chars().count() > MAX_CITY_CHARS {
            return Err(format!(
                "selected city over {MAX_CITY_CHARS} chars; refusing to save"
            ));
        }
        if city.contains(" selected=") {
            return Err("selected city would not round-trip; refusing to save".into());
        }
    }
    if let Some(sw) = &store.stopwatch {
        if sw.elapsed_ms(now_ms) > MAX_STOPWATCH_MS
            || !(0..=MAX_STOPWATCH_MS).contains(&sw.accumulated_ms())
            || sw.laps.len() > MAX_LAPS
            // Mirror the loader's lap/elapsed invariant, so a
            // save never writes a store the loader refuses.
            || sw.laps.last().is_some_and(|l| {
                lap_total_exceeds_elapsed(
                    sw.accumulated_ms(),
                    sw.started_at_ms(),
                    l.total_ms,
                    now_ms,
                )
            })
        {
            return Err("stopwatch out of range; refusing to save".into());
        }
        if let Some(started) = sw.started_at_ms() {
            // Mirror the loader exactly, including its one-day
            // clock-skew allowance for a future start: saving
            // a start further out wrote a primary+backup pair
            // the loader then refused both of.
            if !(0..=MAX_UNIX_MS).contains(&started) || started > now_ms.saturating_add(86_400_000)
            {
                return Err("stopwatch start out of range; refusing to save".into());
            }
        }
        let mut prev_total = 0i64;
        for (i, lap) in sw.laps.iter().enumerate() {
            if lap.index != i + 1
                || lap.lap_ms <= 0
                || lap.total_ms > MAX_STOPWATCH_MS
                || prev_total.checked_add(lap.lap_ms) != Some(lap.total_ms)
            {
                return Err("stopwatch laps inconsistent; refusing to save".into());
            }
            prev_total = lap.total_ms;
        }
    }
    Ok(())
}

/// Durably save the full store: primary first (so it is
/// never older than the backup), then the same serialised
/// text to the last-good backup ([`backup_path`]). If the
/// backup write fails the error says so explicitly: the
/// primary did save, the recovery copy is stale, and the
/// next save refreshes it.
pub fn save_store_full(store: &Store, now_ms: i64, path: &Path) -> Result<(), String> {
    // Refuse unloadable state before touching either file, so
    // a save can never replace a good store+backup pair with
    // text the loader (or its backup fallback) would reject.
    validate_store(store, now_ms)?;
    // Never overwrite a newer store (primary or backup)
    // this build cannot read, even if the caller ignored
    // the load refusal.
    if let Some(refusal) = peek_header_refusal(path, true, true)
        .or_else(|| peek_header_refusal(&backup_path(path), true, true))
    {
        return Err(refusal);
    }
    let text = serialize_store_full_inner(store, now_ms, false);
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "serialised clock store is {} bytes; the limit is {MAX_STORE_BYTES}, refusing to save",
            text.len()
        ));
    }
    write_store_file(path, &text)?;
    let backup = backup_path(path);
    write_store_file(&backup, &text).map_err(|e| {
        format!(
            "primary store {} saved, but its backup {} could not be updated ({e}); \
             the recovery copy is stale until the next save",
            path.display(),
            backup.display()
        )
    })
}

/// One durable atomic file write: unique temp file in the
/// same directory (owner-only from creation on Unix, so the
/// plain-text store is never briefly world-readable), write
/// + fsync, rename over the target, fsync the directory so
/// a crash cannot leave a torn or vanished store. A failed
/// write removes the temp file and leaves the old target
/// intact.
fn write_store_file(path: &Path, text: &str) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => Path::new(".").to_path_buf(),
    };
    create_parent_dirs(&parent)?;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "clock".into());
    // Unique temp in the same directory, retrying on collision
    // (a crashed save's leftover, or a planted file at the
    // predictable temp path). Only a temp this call created is
    // ever removed; a pre-existing file is left exactly as found.
    for _ in 0..128 {
        let tmp = parent.join(format!(
            ".{file_name}.tmp-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&tmp) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot write {}: {e}", tmp.display())),
        };
        // Exact owner-only mode before content lands, whatever
        // the umask did to the creation mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("cannot write {}: {e}", tmp.display()));
            }
        }
        if let Err(e) = file
            .write_all(text.as_bytes())
            .and_then(|_| file.sync_all())
        {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot write {}: {e}", tmp.display()));
        }
        drop(file);
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot rename to {}: {e}", path.display()));
        }
        // Make the rename itself durable. Best-effort: some
        // filesystems refuse directory fsync, and the store is
        // already correctly in place either way.
        #[cfg(unix)]
        {
            if let Ok(dir) = std::fs::File::open(&parent) {
                let _ = dir.sync_all();
            }
        }
        return Ok(());
    }
    Err(format!(
        "cannot create a temp file beside {} (128 collisions)",
        path.display()
    ))
}

/// Create missing parent directories owner-only (0700) on
/// Unix; existing directories keep their permissions.
fn create_parent_dirs(parent: &Path) -> Result<(), String> {
    if parent.exists() {
        return Ok(());
    }
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cur = Some(parent);
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() || dir.exists() {
            break;
        }
        missing.push(dir.to_path_buf());
        cur = dir.parent();
    }
    for dir in missing.iter().rev() {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
        }
    }
    Ok(())
}

pub fn save_store(
    alarms: &[Alarm],
    timers: &[CountdownTimer],
    focus: Option<&FocusSession>,
    now_ms: i64,
    path: &Path,
) -> Result<(), String> {
    save_store_full(
        &Store {
            alarms: alarms.to_vec(),
            timers: timers.to_vec(),
            focus: focus.cloned(),
            ..Store::default()
        },
        now_ms,
        path,
    )
}

/// Load a store with last-good recovery. If the primary file
/// cannot be read at all (missing, oversized, invalid
/// UTF-8, bad header/record, I/O error), its backup
/// ([`backup_path`]) is tried and the returned store is
/// marked `recovered_from_backup` with `primary_error`
/// naming the failure; the primary is left exactly as
/// found. Only when the backup also fails is the primary's
/// error returned, so callers can tell "no store yet" (both
/// missing) from "store exists but is unreadable".
pub fn load_store(path: &Path, now_ms: i64) -> Result<Store, String> {
    load_store_at(path, now_ms, 0)
}

/// [`load_store`] with the caller's local UTC offset, for
/// focus daily-totals attribution on restore.
pub fn load_store_at(path: &Path, now_ms: i64, offset_min: i32) -> Result<Store, String> {
    let primary_error = match load_one_store(path, now_ms, offset_min) {
        Ok(store) => return Ok(store),
        Err(primary_error) => primary_error,
    };
    // A newer-format primary is never "recovered" from the
    // older backup: the next save would overwrite it.
    if is_future_error(&primary_error) {
        return Err(primary_error);
    }
    // Oversized/non-UTF-8 primaries fail before the header
    // is parsed; peek so a newer store is not recovered
    // over from the older backup. Bind the peek once: it
    // re-opens the file, so a second peek in the arm could
    // race a replaced/deleted/unreadable file and panic
    // unwrapping a refusal that is no longer there.
    if let Some(refusal) = peek_header_refusal(path, true, true) {
        return Err(refusal);
    }
    match load_one_store(&backup_path(path), now_ms, offset_min) {
        Ok(mut store) => {
            store.recovered_from_backup = true;
            store.primary_error = Some(primary_error);
            Ok(store)
        }
        Err(backup_error) => {
            // Same for a newer-format backup behind a corrupt
            // primary: name it, so saving stays off.
            if is_future_error(&backup_error) {
                return Err(backup_error);
            }
            if let Some(refusal) = peek_header_refusal(&backup_path(path), true, true) {
                return Err(refusal);
            }
            Err(format!(
                "{primary_error} (backup also unreadable: {backup_error})"
            ))
        }
    }
}

fn load_one_store(path: &Path, now_ms: i64, offset_min: i32) -> Result<Store, String> {
    deserialize_store_at(&read_store_text(path)?, now_ms, offset_min)
}

/// Bounded read of a regular file only. A directory, FIFO or
/// device is refused (a FIFO must not block the load); the
/// Unix open is non-blocking and the opened file itself is
/// re-checked, closing the swap race between metadata and
/// open; the read is capped at `MAX_STORE_BYTES + 1` so a
/// file growing after the size check cannot allocate
/// unboundedly.
fn read_store_text(path: &Path) -> Result<String, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        options.custom_flags(0o4000); // O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        options.custom_flags(0x0004); // O_NONBLOCK (macOS/BSD)
    }
    let file = options
        .open(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "clock store {} is not a regular file",
            path.display()
        ));
    }
    if metadata.len() > MAX_STORE_BYTES {
        return Err(format!(
            "clock store {} is {} bytes; the limit is {MAX_STORE_BYTES}",
            path.display(),
            metadata.len()
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_STORE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "clock store {} grew past the {MAX_STORE_BYTES}-byte limit while reading",
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| format!("clock store {} is not valid UTF-8", path.display()))
}

#[cfg(test)]
mod store_tests {
    use super::*;

    #[test]
    fn store_roundtrip_and_legacy() {
        let mut alarm = Alarm::new(1, "Wake up", 7, 30);
        alarm.days = [false, true, true, true, true, true, false];
        let mut running = CountdownTimer::new(2, "Tea", 180_000);
        running.start(100_000); // ends 280_000
        let mut paused = CountdownTimer::new(3, "Egg timer", 60_000);
        paused.start(0);
        paused.pause(20_000);
        let mut focus = FocusSession::default();
        focus.completed_total = 3;
        focus.focused_ms_total = 75 * 60_000;
        let text = serialize_store(&[alarm.clone()], &[running, paused], Some(&focus), 100_000);
        let back = deserialize_store(&text, 160_000).unwrap();
        assert_eq!(back.alarms, vec![alarm]);
        assert_eq!(back.last_seen_unix, 100);
        assert_eq!(back.timers.len(), 2);
        assert_eq!(back.timers[0].state, TimerState::Running);
        assert_eq!(back.timers[0].remaining_ms(160_000), 120_000);
        assert_eq!(back.timers[1].state, TimerState::Paused);
        assert_eq!(back.timers[1].remaining_ms(0), 40_000);
        assert_eq!(back.timers[1].label, "Egg timer");
        let f = back.focus.unwrap();
        assert_eq!(f.completed_total, 3);
        assert_eq!(f.state, TimerState::Idle);
        // Expired while closed -> Finished, not restarted.
        let back = deserialize_store(&text, 999_000).unwrap();
        assert_eq!(back.timers[0].state, TimerState::Finished);
        // Legacy v1 file still loads.
        let legacy = serialize_alarms(&[Alarm::new(9, "Old", 6, 0)]);
        let back = deserialize_store(&legacy, 0).unwrap();
        assert_eq!(back.alarms.len(), 1);
        assert!(back.timers.is_empty() && back.focus.is_none());
        assert!(deserialize_store("crabby-clock-store 2\ntimer x 1 idle 1 -1 T", 0).is_err());
    }

    #[test]
    fn store_v3_prefs_pins_snooze_stopwatch_roundtrip() {
        let mut alarm = Alarm::new(1, "Wake up", 7, 30);
        // Within the 7-day snooze cap of the load instant
        // below (proof 16).
        alarm.snooze_until_unix = Some(2_010 + 3600);
        let mut sw = Stopwatch::new();
        sw.start(1_000_000);
        sw.lap(1_028_120);
        sw.lap(1_057_890);
        sw.pause(1_092_340);
        sw.start(2_000_000); // running again at save time
        let store = Store {
            alarms: vec![alarm.clone()],
            prefs: ClockPrefs {
                hour12: false,
                sort_by_offset: true,
                locale: "es".into(),
                show_seconds: false,
                selected_city: Some("New York".into()),
                custom_minutes: 45,
            },
            pinned_cities: vec!["Tokyo".into(), "New York".into()],
            stopwatch: Some(sw.clone()),
            ..Store::default()
        };
        let text = serialize_store_full(&store, 2_010_000);
        assert!(text.starts_with(STORE_HEADER_V5));
        let back = deserialize_store(&text, 2_010_000).unwrap();
        // Snooze survives (it was silently dropped before v3).
        assert_eq!(back.alarms, vec![alarm]);
        assert_eq!(back.prefs, store.prefs);
        assert_eq!(back.pinned_cities, store.pinned_cities);
        let back_sw = back.stopwatch.unwrap();
        assert_eq!(back_sw, sw);
        assert!(back_sw.is_running());
        assert_eq!(back_sw.elapsed_ms(2_060_000), 92_340 + 60_000);
        // A hand-written v2 store still loads with defaults.
        let v2 = "crabby-clock-store 2\nseen 100\nalarm 1 07:30 0111110 1 Wake up\n\
                  timer 2 60000 idle 60000 -1 Tea\nfocus 25 5 15 4 focus 0 3 4500000 idle\n";
        let back = deserialize_store(v2, 100_000).unwrap();
        assert_eq!(back.alarms.len(), 1);
        assert_eq!(back.prefs, ClockPrefs::default());
        assert!(back.pinned_cities.is_empty() && back.stopwatch.is_none());
        // Malformed v3 records are refused by line, not guessed.
        for bad in [
            "crabby-clock-store 3\nsnooze 99 123\n",
            "crabby-clock-store 3\nprefs hour12=2 sort=0 custom=5 selected=\n",
            "crabby-clock-store 3\nstopwatch -5 -1\n",
            "crabby-clock-store 3\nlap 1000 1000\n",
            "crabby-clock-store 3\nstopwatch 0 -1\nlap 1000 2000\n",
            "crabby-clock-store 3\npin \n",
            "crabby-clock-store 3\nbogus 1\n",
        ] {
            assert!(deserialize_store(bad, 0).is_err(), "{bad:?}");
        }
        // Duplicate pins dedupe, order kept.
        let back = deserialize_store(
            "crabby-clock-store 3\npin Tokyo\npin London\npin Tokyo\n",
            0,
        )
        .unwrap();
        assert_eq!(back.pinned_cities, vec!["Tokyo", "London"]);
    }

    #[test]
    fn store_v4_focus_running_paused_and_finished_while_closed() {
        // Running focus: the absolute end survives, so reopening
        // 10 minutes later shows 15 of 25 minutes left.
        let mut focus = FocusSession::new(25, 5, 15, 4);
        focus.completed_total = 2;
        focus.focused_ms_total = 50 * 60_000;
        focus.start(1_000_000);
        let store = Store {
            focus: Some(focus),
            ..Store::default()
        };
        let text = serialize_store_full(&store, 1_000_000);
        assert!(text.starts_with(STORE_HEADER_V5));
        let back = deserialize_store(&text, 1_600_000).unwrap();
        let f = back.focus.unwrap();
        assert_eq!(f.state, TimerState::Running);
        assert_eq!(f.remaining_ms(1_600_000), 15 * 60_000);
        assert_eq!(back.focus_finished_while_closed, None);

        // Reopening after the end: that phase completes once,
        // the break is armed Idle, and the load reports it.
        let back = deserialize_store(&text, 1_000_000 + 26 * 60_000).unwrap();
        let f = back.focus.unwrap();
        assert_eq!(f.phase, FocusPhase::ShortBreak);
        assert_eq!(f.state, TimerState::Idle);
        assert_eq!(f.completed_total, 3);
        assert_eq!(f.focused_ms_total, 75 * 60_000);
        assert_eq!(back.focus_finished_while_closed, Some(FocusPhase::Focus));

        // Paused focus keeps its remaining time across a restart.
        let mut paused = FocusSession::new(25, 5, 15, 4);
        paused.start(0);
        paused.pause(18 * 60_000);
        let text = serialize_store_full(
            &Store {
                focus: Some(paused),
                ..Store::default()
            },
            18 * 60_000,
        );
        let back = deserialize_store(&text, 999_000_000).unwrap();
        let f = back.focus.unwrap();
        assert_eq!(f.state, TimerState::Paused);
        assert_eq!(f.remaining_ms(999_000_000), 7 * 60_000);

        // A v3 9-field focus record (even one saved "running")
        // restores Idle as v3 behaved; it has no end to resume.
        let v3 = "crabby-clock-store 3\nfocus 25 5 15 4 focus 1 3 4500000 running\n";
        let back = deserialize_store(v3, 100_000).unwrap();
        let f = back.focus.unwrap();
        assert_eq!(f.state, TimerState::Idle);
        assert_eq!(f.remaining_ms(100_000), 25 * 60_000);
        assert_eq!(back.focus_finished_while_closed, None);

        // Malformed v4 focus records are refused, not guessed
        // (including a bogus state, which pre-v4 parsing ignored).
        for bad in [
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 0 0 bogus 1000 -1\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 0 0 running -5 1000\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 4 0 0 idle 1000 -1\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 -1 0 idle 1000 -1\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 0 0 running 1000\n",
        ] {
            assert!(deserialize_store(bad, 0).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn corrupt_records_are_refused_not_repaired() {
        for bad in [
            // duplicate ids / records
            "crabby-clock-store 4\nalarm 1 07:30 0000000 1 A\nalarm 1 08:30 0000000 1 B\n",
            "crabby-clock-store 4\ntimer 1 60000 idle 60000 -1 A\ntimer 1 60000 idle 60000 -1 B\n",
            "crabby-clock-store 4\nseen 1\nseen 2\n",
            "crabby-clock-store 4\nseen -1\n",
            "crabby-clock-store 4\nprefs hour12=1 hour12=0 sort=0 custom=5 selected=\n",
            "crabby-clock-store 4\nprefs hour12=1 sort=0 custom=0 selected=\n",
            "crabby-clock-store 4\nprefs hour12=1 sort=0 custom=99999 selected=\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 0 0 idle 1500000 -1\nfocus 25 5 15 4 focus 0 0 0 idle 1500000 -1\n",
            // timer state/remaining/end inconsistencies + bounds
            "crabby-clock-store 4\ntimer 1 60000 running 60000 -1 A\n",
            "crabby-clock-store 4\ntimer 1 60000 paused 60001 -1 A\n",
            "crabby-clock-store 4\ntimer 1 60000 finished 1 -1 A\n",
            "crabby-clock-store 4\ntimer 1 -5 idle 0 -1 A\n",
            "crabby-clock-store 4\ntimer 1 999999999999 idle 999999999999 -1 A\n",
            // focus ranges/totals/consistency (no silent clamping)
            "crabby-clock-store 4\nfocus 999 5 15 4 focus 0 0 0 idle 1500000 -1\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 0 999999999 idle 1500000 -1\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 9999999999 0 idle 1500000 -1\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 0 0 paused 9999999 -1\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 0 0 running 1000 -1\n",
            // snooze / stopwatch corruption
            "crabby-clock-store 4\nalarm 1 07:30 0000000 1 A\nsnooze 1 -5\n",
            "crabby-clock-store 4\nalarm 1 07:30 0000000 1 A\nsnooze 1 100\nsnooze 1 200\n",
            "crabby-clock-store 4\nstopwatch 999999999999 -1\n",
            "crabby-clock-store 4\nstopwatch 0 -1\nlap 9223372036854775807 9223372036854775807\n",
        ] {
            assert!(deserialize_store(bad, 1_000_000).is_err(), "{bad:?}");
        }
        assert!(deserialize_alarms(&"x".repeat(MAX_STORE_BYTES as usize + 1)).is_err());
    }

    #[test]
    fn store_last_good_backup_and_recovery() {
        let dir =
            std::env::temp_dir().join(format!("crabby-clock-r13-recovery-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("clock.crabby");
        let backup = backup_path(&path);
        assert_eq!(backup, dir.join("clock.crabby.bak"));
        assert_eq!(backup_path(Path::new("history")), Path::new("history.bak"));

        let mut alarm = Alarm::new(1, "Wake up", 7, 30);
        alarm.days = [false, true, true, true, true, true, false];
        let store = Store {
            alarms: vec![alarm.clone()],
            pinned_cities: vec!["Tokyo".into()],
            ..Store::default()
        };
        save_store_full(&store, 100_000, &path).unwrap();
        // Both files hold the same serialised store, and no
        // temp file is left behind.
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            std::fs::read_to_string(&backup).unwrap()
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        let back = load_store(&path, 100_000).unwrap();
        assert!(!back.recovered_from_backup);
        assert_eq!(back.primary_error, None);
        assert_eq!(back.alarms, vec![alarm.clone()]);

        // Corrupt primary (bad record): the backup supplies
        // the state, the failure is named, and the corrupt
        // primary is left exactly as found.
        std::fs::write(&path, "crabby-clock-store 4\nbogus 1\n").unwrap();
        let back = load_store(&path, 100_000).unwrap();
        assert!(back.recovered_from_backup);
        assert!(
            back.primary_error
                .as_deref()
                .is_some_and(|e| e.contains("bad record")),
            "{:?}",
            back.primary_error
        );
        assert_eq!(back.alarms, vec![alarm.clone()]);
        assert_eq!(back.pinned_cities, vec!["Tokyo"]);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "crabby-clock-store 4\nbogus 1\n"
        );

        // The next save rewrites both files from recovered
        // state, so recovery is not a one-shot.
        save_store_full(&back, 200_000, &path).unwrap();
        let back = load_store(&path, 200_000).unwrap();
        assert!(!back.recovered_from_backup);
        assert_eq!(back.alarms, vec![alarm.clone()]);

        // Missing primary, invalid UTF-8 primary and an
        // oversized primary all fall back the same way.
        std::fs::remove_file(&path).unwrap();
        assert!(load_store(&path, 200_000).unwrap().recovered_from_backup);
        std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
        assert!(load_store(&path, 200_000).unwrap().recovered_from_backup);
        std::fs::write(&path, vec![b'x'; MAX_STORE_BYTES as usize + 1]).unwrap();
        let back = load_store(&path, 200_000).unwrap();
        assert!(back.recovered_from_backup);
        assert!(
            back.primary_error
                .as_deref()
                .is_some_and(|e| e.contains("limit")),
            "{:?}",
            back.primary_error
        );

        // Both unreadable: the primary's error is returned
        // (callers distinguish this from "no store yet" by
        // the file existing), never a silent empty store.
        std::fs::write(&path, "nope\n").unwrap();
        std::fs::write(&backup, "also nope\n").unwrap();
        let err = load_store(&path, 0).unwrap_err();
        assert!(err.contains("bad header"), "{err}");
        // Both missing: still an error, naming the primary.
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&backup).unwrap();
        assert!(load_store(&path, 0).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn store_future_version_never_falls_back_or_clobbers() {
        let dir = std::env::temp_dir().join(format!("crabby-clock-future-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("clock.crabby");
        let backup = backup_path(&path);
        let store = Store {
            alarms: vec![Alarm::new(1, "Wake up", 7, 30)],
            ..Store::default()
        };
        save_store_full(&store, 100_000, &path).unwrap();
        let good_backup = std::fs::read_to_string(&backup).unwrap();
        // Newer primary + valid older backup: refuse outright,
        // do not recover (the next save would clobber v6).
        std::fs::write(&path, "crabby-clock-store 6\nseen 1\n").unwrap();
        let err = load_store(&path, 100_000).unwrap_err();
        assert!(err.contains("newer crabby-clock"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "crabby-clock-store 6\nseen 1\n"
        );
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), good_backup);
        // Corrupt primary + newer backup: name the future
        // backup so saving stays off.
        std::fs::write(&path, "nope\n").unwrap();
        std::fs::write(&backup, "crabby-clock-store 9\n").unwrap();
        let err = load_store(&path, 100_000).unwrap_err();
        assert!(err.contains("newer crabby-clock"), "{err}");
        // Future alarms header is refused the same way.
        assert!(deserialize_store("crabby-clock-alarms 2\n", 0)
            .unwrap_err()
            .contains("newer crabby-clock"));
        assert!(deserialize_alarms("crabby-clock-alarms 2\n").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_hostile_records_refused() {
        for bad in [
            // Duplicate / zero / maximal ids, shared id space.
            "crabby-clock-store 4\nalarm 1 07:30 0000000 1 A\nalarm 1 08:30 0000000 1 B\n",
            "crabby-clock-store 4\nalarm 0 07:30 0000000 1 A\n",
            "crabby-clock-store 4\nalarm 18446744073709551615 07:30 0000000 1 A\n",
            "crabby-clock-store 4\nalarm 1 07:30 0000000 1 A\ntimer 1 60000 idle 60000 -1 T\n",
            "crabby-clock-store 4\ntimer 2 60000 idle 60000 -1 T\ntimer 2 60000 idle 60000 -1 U\n",
            // Timer ranges and state/end consistency.
            "crabby-clock-store 4\ntimer 2 -1 idle 0 -1 T\n",
            "crabby-clock-store 4\ntimer 2 60000 running 60000 -1 T\n",
            "crabby-clock-store 4\ntimer 2 60000 idle 60000 999999999999 T\n",
            "crabby-clock-store 4\ntimer 2 60000 paused 70000 -1 T\n",
            "crabby-clock-store 4\ntimer 2 99999999999 idle 0 -1 T\n",
            // Singleton duplicates and version gating.
            "crabby-clock-store 4\nseen 1\nseen 2\n",
            "crabby-clock-store 4\nseen -5\n",
            "crabby-clock-store 2\npin Tokyo\n",
            "crabby-clock-store 3\nfocus 25 5 15 4 focus 0 0 0 idle 1000 -1\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 0 0 idle\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 0 0 idle 1000 -1\nfocus 25 5 15 4 focus 0 0 0 idle 1000 -1\n",
            // Focus ranges / cast truncation.
            "crabby-clock-store 4\nfocus 9999 5 15 4 focus 0 0 0 idle 1000 -1\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 4294967296 0 idle 1000 -1\n",
            "crabby-clock-store 4\nfocus 25 5 15 4 focus 0 0 0 running 1000 -1\n",
            // Prefs strictness.
            "crabby-clock-store 4\nprefs hour12=1 sort=0 selected=\n",
            "crabby-clock-store 4\nprefs hour12=1 hour12=0 sort=0 custom=5 selected=\n",
            "crabby-clock-store 4\nprefs hour12=1 sort=0 custom=9999 selected=\n",
            // Snooze duplicate / range.
            "crabby-clock-store 4\nalarm 1 07:30 0000000 1 A\nsnooze 1 100\nsnooze 1 200\n",
            "crabby-clock-store 4\nalarm 1 07:30 0000000 1 A\nsnooze 1 -1\n",
            // Stopwatch/lap overflow and caps.
            "crabby-clock-store 4\nstopwatch 9223372036854775807 -1\n",
            "crabby-clock-store 4\nstopwatch 0 -1\nlap 9223372036854775807 9223372036854775807\nlap 1 9223372036854775807\n",
        ] {
            assert!(deserialize_store(bad, 0).is_err(), "{bad:?}");
        }
        // Count caps.
        let mut many = String::from("crabby-clock-store 4\n");
        for i in 1..=(MAX_ALARMS + 1) {
            many.push_str(&format!("alarm {i} 07:30 0000000 1 A\n"));
        }
        assert!(deserialize_store(&many, 0).is_err());
        let long_label = format!(
            "crabby-clock-store 4\nalarm 1 07:30 0000000 1 {}\n",
            "x".repeat(MAX_LABEL_CHARS + 1)
        );
        assert!(deserialize_store(&long_label, 0).is_err());
        // Control/bidi characters in a label load sanitised.
        let back = deserialize_store(
            "crabby-clock-store 4\nalarm 1 07:30 0000000 1 Wa\u{1b}[31mke\u{202e} up\n",
            0,
        )
        .unwrap();
        assert_eq!(back.alarms[0].label, "Wa[31mke up");
    }

    #[test]
    fn store_save_refuses_unloadable_state() {
        let dir =
            std::env::temp_dir().join(format!("crabby-clock-savevalid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("clock.crabby");
        let good = Store {
            alarms: vec![Alarm::new(1, "Wake up", 7, 30)],
            ..Store::default()
        };
        save_store_full(&good, 100_000, &path).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        // Out-of-range time via the pub fields, duplicate ids
        // and a maximal id are all refused before either file
        // is touched.
        let mut bad_alarm = Alarm::new(2, "Bad", 7, 30);
        bad_alarm.hour = 25;
        for bad in [
            Store {
                alarms: vec![bad_alarm.clone()],
                ..Store::default()
            },
            Store {
                alarms: vec![Alarm::new(1, "A", 7, 30), Alarm::new(1, "B", 8, 30)],
                ..Store::default()
            },
            Store {
                alarms: vec![Alarm::new(u64::MAX, "A", 7, 30)],
                ..Store::default()
            },
        ] {
            assert!(save_store_full(&bad, 100_000, &path).is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
            assert_eq!(std::fs::read_to_string(backup_path(&path)).unwrap(), before);
        }
        let parent = path.parent().unwrap();
        // A directory where the store should be is refused by
        // the regular-file check, not read.
        let dirpath = dir.join("a-directory");
        std::fs::create_dir_all(&dirpath).unwrap();
        assert!(load_alarms(&dirpath).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let dir_mode = std::fs::metadata(parent).unwrap().permissions().mode();
            assert_eq!(dir_mode & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn store_v5_cycles_daily_locale_and_old_versions() {
        // Repeating timer mid-run + focus daily totals +
        // locale/seconds prefs roundtrip through v5.
        let mut timer = CountdownTimer::new(2, "Intervals", 60_000);
        timer.set_cycles_total(4);
        timer.start(0);
        assert!(timer.poll(60_000)); // cycle 1 done, restarted
        assert_eq!((timer.cycles_done, timer.state), (1, TimerState::Running));
        let mut focus = FocusSession::new(25, 5, 15, 4);
        focus.completed_total = 3;
        focus.focused_ms_total = 75 * 60_000;
        focus.completed_today = 2;
        focus.focused_ms_today = 50 * 60_000;
        focus.today_stamp = 20_000;
        let store = Store {
            timers: vec![timer],
            focus: Some(focus),
            prefs: ClockPrefs {
                locale: "de".into(),
                show_seconds: false,
                ..ClockPrefs::default()
            },
            ..Store::default()
        };
        let text = serialize_store_full(&store, 60_000);
        assert!(text.starts_with(STORE_HEADER_V5));
        let back = deserialize_store(&text, 60_000).unwrap();
        assert_eq!(back.timers[0].cycles_total, 4);
        assert_eq!(back.timers[0].cycles_done, 1);
        assert_eq!(back.timers[0].remaining_ms(60_000), 60_000);
        let f = back.focus.unwrap();
        assert_eq!(
            (f.completed_today, f.focused_ms_today, f.today_stamp),
            (2, 50 * 60_000, 20_000)
        );
        assert_eq!(back.prefs.locale, "de");
        assert!(!back.prefs.show_seconds);

        // A v4 store still loads; new fields default.
        let v4 = "crabby-clock-store 4\nseen 100\nprefs hour12=0 sort=1 custom=9 selected=Tokyo\n\
                  timer 2 60000 idle 60000 -1 Tea\n\
                  focus 25 5 15 4 focus 1 3 4500000 idle 1500000 -1\n";
        let back = deserialize_store(v4, 100_000).unwrap();
        assert_eq!(back.timers[0].cycles_total, 1);
        assert_eq!(back.focus.unwrap().completed_today, 0);
        assert_eq!(back.prefs.locale, "");
        assert!(back.prefs.show_seconds);
        assert_eq!(back.prefs.custom_minutes, 9);

        // v5 fields smuggled into a v4 store are refused, as
        // are inconsistent v5 records; v6 is a future version.
        for bad in [
            "crabby-clock-store 4\nprefs hour12=1 sort=0 custom=5 locale=es seconds=1 selected=\n",
            "crabby-clock-store 5\nprefs hour12=1 sort=0 custom=5 locale=xx seconds=1 selected=\n",
            "crabby-clock-store 5\nprefs hour12=1 sort=0 custom=5 selected=\n",
            "crabby-clock-store 5\ntimer 1 60000 idle 60000 -1 0 0 Tea\n",
            "crabby-clock-store 5\ntimer 1 60000 idle 60000 -1 4 4 Tea\n",
            "crabby-clock-store 5\ntimer 1 60000 finished 0 -1 4 5 Tea\n",
            "crabby-clock-store 5\nfocus 25 5 15 4 focus 0 1 1500000 idle 1500000 -1 2 3000000 20000\n",
            "crabby-clock-store 5\nfocus 25 5 15 4 focus 0 1 1500000 idle 1500000 -1 1 1500000 0\n",
        ] {
            assert!(deserialize_store(bad, 0).is_err(), "{bad:?}");
        }
        let err = deserialize_store("crabby-clock-store 6\nseen 1\n", 0).unwrap_err();
        assert!(err.contains("newer crabby-clock"), "{err}");
    }

    #[test]
    fn expired_repeating_timer_and_focus_daily_roundtrip() {
        // Regression (cross-review #220): a repeating timer
        // expiring while closed restores Finished with
        // cycles_done < total; saving that state must produce
        // a store the loader accepts again (it used to refuse
        // it, bricking primary and backup).
        let mut timer = CountdownTimer::new(2, "Intervals", 60_000);
        timer.set_cycles_total(4);
        timer.start(0);
        assert!(timer.poll(60_000)); // cycle 1 done, restarted
        let store = Store {
            timers: vec![timer],
            ..Store::default()
        };
        let text = serialize_store_full(&store, 60_000);
        let back = deserialize_store(&text, 180_000).unwrap();
        assert_eq!(back.timers[0].state, TimerState::Finished);
        assert_eq!(
            (back.timers[0].cycles_done, back.timers[0].cycles_total),
            (1, 4)
        );
        let text2 = serialize_store_full(&back, 180_000);
        let back2 = deserialize_store(&text2, 180_000).unwrap();
        assert_eq!(back2.timers[0].state, TimerState::Finished);
        assert_eq!(
            (back2.timers[0].cycles_done, back2.timers[0].cycles_total),
            (1, 4)
        );

        // Regression: a focus phase finishing while closed
        // adds to the stored daily totals (they used to
        // overwrite the restore advance), credited to the
        // local day it ended on. Offset UTC-5: the phase ends
        // 2026-12-16 04:30 UTC = 2026-12-15 23:30 local, and
        // the app reopens after UTC midnight; the stored
        // stamp is the local day (days since epoch at UTC-5).
        let day_ms = 86_400_000i64;
        let local_day = 20_800i64;
        // Local midnight starting local_day, in Unix ms.
        let local_midnight_ms = local_day * day_ms + 5 * 3_600_000;
        let ends = local_midnight_ms + 23 * 3_600_000 + 30 * 60_000;
        let reopen = ends + 2 * 3_600_000; // after both UTC and local midnight
        let mut focus = FocusSession::new(25, 5, 15, 4);
        focus.completed_total = 3;
        focus.focused_ms_total = 75 * 60_000;
        focus.completed_today = 2;
        focus.focused_ms_today = 50 * 60_000;
        focus.today_stamp = local_day;
        focus.start(ends - 25 * 60_000);
        let store = Store {
            focus: Some(focus),
            ..Store::default()
        };
        let text = serialize_store_full(&store, ends - 25 * 60_000);
        let back = deserialize_store_at(&text, reopen, -300).unwrap();
        assert!(back.focus_finished_while_closed.is_some());
        let f = back.focus.unwrap();
        assert_eq!(f.completed_total, 4);
        assert_eq!(
            (f.completed_today, f.focused_ms_today, f.today_stamp),
            (3, 75 * 60_000, local_day)
        );
        // And the advanced state round-trips.
        let text2 = serialize_store_full(
            &Store {
                focus: Some(f),
                ..Store::default()
            },
            reopen,
        );
        assert!(deserialize_store_at(&text2, reopen, -300).is_ok());
    }
}
