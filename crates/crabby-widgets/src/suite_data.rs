//! Read-only views over sibling Crabby suite data, so the
//! board shows real suite state instead of only its own
//! board-local config:
//!
//! - **Crabby Notes** store file (`crabby-notes-store` v1/v2,
//!   the `--store` file crabby-notes writes): active note
//!   count and the most recent titles, pinned first.
//! - **Crabby Clock** alarms file (`crabby-clock-alarms 1`):
//!   the next enabled alarm at the board's fixed offset.
//! - **Crabby Calendar** ICS export (`--export-ics` output,
//!   or any `.ics`): the next upcoming events. Recurring
//!   series are counted and labelled, never expanded here —
//!   expansion (with timezones) is crabby-calendar's job, and
//!   inventing occurrences would be fake data. Events whose
//!   `DTSTART` carries a named `TZID` are likewise counted as
//!   offset-unresolved rather than guessed.
//!
//! Everything is opt-in by explicit path (`--notes-store`,
//! `--clock-store`, `--calendar-ics` or the matching env
//! vars): the sibling apps have no shared default store
//! location to discover, and guessing one would risk showing
//! the wrong person's notes. Files are only read, never
//! written, and reads are size-capped. A configured-but-
//! unreadable source is labelled unavailable on the card
//! with the error, never silently replaced by sample data.
//!
//! Media has no equivalent: crabby-media keeps no session
//! store on disk; the media card reads MPRIS players over
//! the D-Bus session bus instead (see `media.rs`).

use std::path::{Path, PathBuf};

use crate::time::{civil_from_unix, days_from_civil, unix_from_civil, Civil};

/// Cap for sibling store reads. A notes store with bodies can
/// be larger than the board file, but a widget glance never
/// needs to slurp an unbounded file.
pub const MAX_SUITE_BYTES: u64 = 8 * 1_048_576;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SuitePaths {
    pub notes_store: Option<PathBuf>,
    pub clock_store: Option<PathBuf>,
    pub calendar_ics: Option<PathBuf>,
}

/// One sibling source: not configured, loaded, or configured
/// but unreadable (error kept for the card label).
#[derive(Clone, Debug, PartialEq)]
pub enum Source<T> {
    NotConfigured,
    Loaded(T),
    Unavailable(String),
}

impl<T> Source<T> {
    pub fn loaded(&self) -> Option<&T> {
        match self {
            Source::Loaded(v) => Some(v),
            _ => None,
        }
    }
    pub fn is_configured(&self) -> bool {
        !matches!(self, Source::NotConfigured)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NotesSummary {
    /// Non-trashed, non-archived notes.
    pub active: usize,
    pub pinned: usize,
    /// Pinned first, then most recently updated (max 3).
    pub recent_titles: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NextAlarm {
    pub label: String,
    pub hour: u32,
    pub minute: u32,
    /// 0 = today, 1 = tomorrow, ...
    pub days_until: i64,
    /// 0 = Sunday .. 6 = Saturday, of the alarm day.
    pub weekday: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClockSummary {
    pub enabled: usize,
    pub total: usize,
    pub next: Option<NextAlarm>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UpcomingEvent {
    pub title: String,
    pub start_unix: i64,
    pub all_day: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CalendarSummary {
    /// Next non-recurring events, soonest first (max 3).
    pub upcoming: Vec<UpcomingEvent>,
    /// RRULE series present but not expanded here.
    pub recurring_series: usize,
    /// Events skipped because DTSTART names a TZID this
    /// board cannot resolve (no timezone database).
    pub tz_unresolved: usize,
    pub total_events: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SuiteData {
    pub notes: Source<NotesSummary>,
    pub clock: Source<ClockSummary>,
    pub calendar: Source<CalendarSummary>,
}

impl Default for SuiteData {
    fn default() -> Self {
        Self {
            notes: Source::NotConfigured,
            clock: Source::NotConfigured,
            calendar: Source::NotConfigured,
        }
    }
}

/// Card titles/labels from sibling files are display text:
/// strip control + bidi-override characters, collapse
/// whitespace, and cap length so a hostile title cannot
/// spoof or blow up the card.
pub const MAX_CARD_TITLE_CHARS: usize = 120;

/// Canonical invisible/format set for card text and ICS
/// property names (line/paragraph separators excluded here:
/// title sanitising treats them as word breaks).
fn is_format_spoof_card(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}'
                | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}'
                | '\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
        )
}

pub fn sanitize_card_title(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut last_space = true; // also trims leading space
    for c in raw.chars() {
        if (c.is_control() && !c.is_whitespace()) || is_format_spoof_card(c) {
            continue;
        }
        if out_chars >= MAX_CARD_TITLE_CHARS {
            break;
        }
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                out_chars += 1;
                last_space = true;
            }
            continue;
        }
        // Full spoof set (zero-width, bidi, variation
        // selectors, tags, fillers), shared with media text:
        // a narrower local list let those through (proof13).
        if crate::media::is_format_spoof(c) {
            continue;
        }
        out.push(c);
        out_chars += 1;
        last_space = false;
    }
    let out = out.trim_end().to_string();
    if out.is_empty() {
        fallback.to_string()
    } else {
        out
    }
}

fn read_capped(path: &Path) -> Result<String, String> {
    use std::io::Read;
    // Open first (no-follow, non-blocking), then check the
    // opened file: no metadata-then-read race where a symlink
    // or a growing file slips past the cap.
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
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > MAX_SUITE_BYTES {
        return Err(format!(
            "{} is {} bytes, over the {MAX_SUITE_BYTES}-byte read cap",
            path.display(),
            meta.len()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_SUITE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_SUITE_BYTES {
        return Err(format!(
            "{} is over the {MAX_SUITE_BYTES}-byte read cap",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|_| format!("{} is not valid UTF-8", path.display()))
}

fn load<T>(path: &Option<PathBuf>, parse: impl Fn(&str) -> Result<T, String>) -> Source<T> {
    match path {
        None => Source::NotConfigured,
        Some(p) => match read_capped(p).and_then(|text| parse(&text)) {
            Ok(v) => Source::Loaded(v),
            Err(e) => Source::Unavailable(e),
        },
    }
}

/// Load every configured sibling source. `now_unix` and
/// `offset_min` are the board's clock, so "next alarm" and
/// "upcoming" agree with what the clock/calendar cards show.
pub fn load_suite_data(paths: &SuitePaths, now_unix: i64, offset_min: i32) -> SuiteData {
    SuiteData {
        notes: load(&paths.notes_store, parse_notes_store),
        clock: load(&paths.clock_store, |text| {
            parse_clock_alarms(text, now_unix, offset_min)
        }),
        calendar: load(&paths.calendar_ics, |text| {
            parse_calendar_ics(text, now_unix, offset_min)
        }),
    }
}

// ---------- Crabby Notes store ----------

fn unescape_notes_field(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                other => return Err(format!("bad escape \\{other:?} in notes store")),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Exact `ReminderRepeat::encode()` shape as the notes writer
/// emits it (proof155): lowercase freq label, canonical
/// interval 1..=366, remaining `-`/canonical <=10000, until
/// `-`/canonical sane instant not before the due time, anchor
/// day 1..=31. Aliases the model parser accepts for humans
/// (day/annual/case/padding) are not writer spellings.
fn valid_reminder_repeat(
    text: &str,
    due: i64,
    canon_u64: &dyn Fn(&str) -> Option<u64>,
    canon_i64: &dyn Fn(&str) -> Option<i64>,
) -> bool {
    let f: Vec<&str> = text.split(':').collect();
    if f.len() != 5 || !matches!(f[0], "daily" | "weekly" | "monthly" | "yearly") {
        return false;
    }
    let interval_ok = canon_u64(f[1]).is_some_and(|v| (1..=366).contains(&v));
    let remaining_ok = f[2] == "-" || canon_u64(f[2]).is_some_and(|v| v <= 10_000);
    let until_ok = f[3] == "-"
        || canon_i64(f[3]).is_some_and(|u| (0..=4_102_444_800).contains(&u) && u >= due);
    let anchor_ok = canon_u64(f[4]).is_some_and(|v| (1..=31).contains(&v));
    interval_ok && remaining_ok && until_ok && anchor_ok
}

/// Parse the `crabby-notes-store` line format (see crabby-notes
/// `persist.rs`): v1, and v2 as the writer now emits it
/// (note-tag/note-reminder/revision* records). Bodies and
/// attachments are skipped after shape validation: titles and
/// flags are all a glance needs, and note bodies stay out of
/// the widget surface.
pub fn parse_notes_store(text: &str) -> Result<NotesSummary, String> {
    // Exact LF grammar (proof155): lines() would silently
    // strip CR and repair a CRLF file the writer never emits
    // (field CRs are escaped). One trailing LF ends the file.
    let mut split: Vec<&str> = text.split('\n').collect();
    if split.last() == Some(&"") {
        split.pop();
    }
    if split.iter().any(|l| l.contains('\r')) {
        return Err("notes store: CR line ending is not the writer grammar".into());
    }
    let mut lines = split.into_iter();
    let version = match lines.next() {
        Some("crabby-notes-store\tv1") => 1,
        Some("crabby-notes-store\tv2") => 2,
        _ => return Err("not a crabby-notes store file (bad header)".into()),
    };
    struct Row {
        pinned: bool,
        updated_at: i64,
        title: String,
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut seen_ids: Vec<u64> = Vec::new();
    let mut seen_notebooks: Vec<u64> = Vec::new();
    let mut seen_reminders: Vec<u64> = Vec::new();
    let mut seen_next_id = false;
    let mut next_id: Option<u64> = None;
    // Cross-references validated after the loop (record
    // order is free): note -> notebook, body/attachment ->
    // note, one body per note (proof20).
    let mut note_notebooks: Vec<u64> = Vec::new();
    let mut aux_note_refs: Vec<u64> = Vec::new();
    let mut seen_bodies: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let canon_u64 = |s: &str| -> Option<u64> {
        if s.is_empty()
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            None
        } else {
            s.parse().ok()
        }
    };
    let canon_i64 = |s: &str| -> Option<i64> {
        let digits = s.strip_prefix('-').unwrap_or(s);
        if digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || (digits.len() > 1 && digits.starts_with('0'))
            || s == "-0"
        {
            None
        } else {
            s.parse().ok()
        }
    };
    for (n, line) in lines.enumerate() {
        let mut fields = line.split('\t');
        match fields.next() {
            Some("note") => {
                let f: Vec<&str> = fields.collect();
                // id, notebook, pinned, archived, trashed,
                // created, updated, tags, title
                if f.len() != 9 {
                    return Err(format!("notes store line {}: malformed note record", n + 2));
                }
                let flag = |s: &str| match s {
                    "0" => Ok(false),
                    "1" => Ok(true),
                    _ => Err(format!("notes store line {}: bad flag", n + 2)),
                };
                let id = canon_u64(f[0])
                    .filter(|v| *v != 0)
                    .ok_or_else(|| format!("notes store line {}: bad id", n + 2))?;
                if seen_ids.contains(&id) {
                    return Err(format!("notes store line {}: duplicate note id", n + 2));
                }
                seen_ids.push(id);
                if f[1] != "-" {
                    match canon_u64(f[1]).filter(|v| *v != 0) {
                        Some(nb) => note_notebooks.push(nb),
                        None => {
                            return Err(format!(
                                "notes store line {}: bad notebook",
                                n + 2
                            ))
                        }
                    }
                }
                let pinned = flag(f[2])?;
                let archived = flag(f[3])?;
                let trashed = flag(f[4])?;
                let created_at: i64 = canon_i64(f[5])
                    .ok_or_else(|| format!("notes store line {}: bad timestamp", n + 2))?;
                let updated_at: i64 = canon_i64(f[6])
                    .ok_or_else(|| format!("notes store line {}: bad timestamp", n + 2))?;
                if created_at < 0 || updated_at < 0 || updated_at < created_at {
                    return Err(format!(
                        "notes store line {}: updated before created",
                        n + 2
                    ));
                }
                unescape_notes_field(f[7])?;
                // Validate the title escape even for hidden
                // rows: a corrupt archived record is still a
                // corrupt store, not a clean summary.
                let title = unescape_notes_field(f[8])?;
                if archived || trashed {
                    continue;
                }
                let title = sanitize_card_title(&title, "Untitled note");
                rows.push(Row {
                    pinned,
                    updated_at,
                    title,
                });
            }
            // Auxiliary records carry nothing the card shows,
            // but their shape is validated: a corrupt store is
            // unavailable, not a clean summary. v2-only records
            // in a v1 file are unknown records.
            Some(
                kind @ ("next-id"
                | "notebook"
                | "body"
                | "attachment"
                | "note-tag"
                | "note-reminder"
                | "revision"
                | "revision-tag"
                | "revision-attachment"
                | "revision-meta"),
            ) => {
                let f: Vec<&str> = fields.collect();
                let v2_only = matches!(
                    kind,
                    "note-tag"
                        | "note-reminder"
                        | "revision"
                        | "revision-tag"
                        | "revision-attachment"
                        | "revision-meta"
                );
                let bad = || format!("notes store line {}: malformed {kind} record", n + 2);
                let id = |s: &str| canon_u64(s).filter(|v| *v != 0);
                let shape_ok = (!v2_only || version == 2)
                    && match kind {
                        "next-id" => f.len() == 1 && id(f[0]).is_some() && !seen_next_id,
                        "notebook" => {
                            // Colour is {:06x} lowercase as
                            // written; notebook ids are unique
                            // (proof155).
                            f.len() == 3
                                && id(f[0]).is_some_and(|v| !seen_notebooks.contains(&v))
                                && f[1].len() == 6
                                && f[1]
                                    .bytes()
                                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                                && unescape_notes_field(f[2]).is_ok()
                        }
                        "body" | "note-tag" | "revision-tag" => {
                            f.len() == 2 && id(f[0]).is_some() && unescape_notes_field(f[1]).is_ok()
                        }
                        "note-reminder" => {
                            // Exact reminder grammar (proof155):
                            // known note (writer order), one per
                            // note, due in the sane range, and a
                            // repeat field in exact encode() form
                            // freq:interval:remaining:until:anchor.
                            let due = canon_i64(f.get(1).copied().unwrap_or(""));
                            (f.len() == 3 || f.len() == 4)
                                && id(f[0]).is_some_and(|v| {
                                    seen_ids.contains(&v) && !seen_reminders.contains(&v)
                                })
                                && due.is_some_and(|d| (0..=4_102_444_800).contains(&d))
                                && matches!(f[2], "0" | "1")
                                && (f.len() == 3
                                    || valid_reminder_repeat(
                                        f[3],
                                        due.unwrap_or(0),
                                        &canon_u64,
                                        &canon_i64,
                                    ))
                        }
                        "attachment" | "revision-attachment" => {
                            f.len() == 7
                                && id(f[0]).is_some()
                                && id(f[1]).is_some()
                                && canon_u64(f[2]).is_some()
                                && f[3..].iter().all(|v| unescape_notes_field(v).is_ok())
                        }
                        "revision" => {
                            f.len() == 6
                                && id(f[0]).is_some()
                                && id(f[1]).is_some()
                                && canon_i64(f[2]).is_some()
                                && (f[3] == "-" || id(f[3]).is_some())
                                && unescape_notes_field(f[4]).is_ok()
                                && unescape_notes_field(f[5]).is_ok()
                        }
                        "revision-meta" => {
                            f.len() == 3
                                && id(f[0]).is_some()
                                && matches!(f[1], "0" | "1")
                                && unescape_notes_field(f[2]).is_ok()
                        }
                        _ => false,
                    };
                if !shape_ok {
                    return Err(bad());
                }
                if kind == "next-id" {
                    seen_next_id = true;
                    // Captured for the post-loop collision
                    // check: next-id must exceed every live
                    // note id, wherever it appears (proof16).
                    next_id = id(f[0]);
                }
                if kind == "notebook" {
                    if let Some(v) = id(f[0]) {
                        seen_notebooks.push(v);
                    }
                }
                if kind == "note-reminder" {
                    if let Some(v) = id(f[0]) {
                        seen_reminders.push(v);
                    }
                }
                if kind == "body" && !seen_bodies.insert(id(f[0]).unwrap()) {
                    return Err(format!("notes store line {}: duplicate body", n + 2));
                }
                if kind == "body" || kind == "attachment" {
                    aux_note_refs.push(id(f[0]).unwrap());
                }
                for field in &f[1..] {
                    unescape_notes_field(field)?;
                }
            }
            Some(other) => {
                return Err(format!(
                    "notes store line {}: unknown record {other:?}",
                    n + 2
                ))
            }
            None => {}
        }
    }
    if note_notebooks.iter().any(|nb| !seen_notebooks.contains(nb)) {
        return Err("notes store: note references a missing notebook".into());
    }
    if aux_note_refs.iter().any(|id| !seen_ids.contains(id)) {
        return Err("notes store: body/attachment references a missing note".into());
    }
    // next-id must not reissue a live note id (proof16).
    if let Some(next) = next_id {
        if seen_ids.iter().any(|id| *id >= next) {
            return Err("notes store: next-id collides with a live note id".into());
        }
    }
    let active = rows.len();
    let pinned = rows.iter().filter(|r| r.pinned).count();
    rows.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then(b.updated_at.cmp(&a.updated_at))
            .then(a.title.cmp(&b.title))
    });
    Ok(NotesSummary {
        active,
        pinned,
        recent_titles: rows.into_iter().take(3).map(|r| r.title).collect(),
    })
}

// ---------- Crabby Clock alarms ----------

/// Parse the `crabby-clock-alarms 1` format (see crabby-clock
/// `persist.rs`) and compute the next enabled alarm at the
/// board's fixed offset. One-shot alarms (no repeat days)
/// fire at the next occurrence of their time.
pub fn parse_clock_alarms(
    text: &str,
    now_unix: i64,
    offset_min: i32,
) -> Result<ClockSummary, String> {
    // Exact writer grammar (proof155): LF lines, header and
    // records unpadded, no blank lines; trim()/lines() repair
    // of CRLF/Unicode padding is a second spelling.
    let mut split: Vec<&str> = text.split('\n').collect();
    if split.last() == Some(&"") {
        split.pop();
    }
    let mut lines = split.into_iter();
    match lines.next() {
        Some("crabby-clock-alarms 1") => {}
        _ => return Err("not a crabby-clock alarms file (bad header)".into()),
    }
    struct Alarm {
        label: String,
        hour: u32,
        minute: u32,
        days: [bool; 7],
        enabled: bool,
    }
    let mut alarms: Vec<Alarm> = Vec::new();
    let mut seen_alarm_ids: Vec<u64> = Vec::new();
    for (n, line) in lines.enumerate() {
        let bad = |what: &str| format!("clock alarms line {}: bad {what}", n + 2);
        if alarms.len() >= 4096 {
            return Err(bad("alarm count over cap"));
        }
        let mut parts = line.splitn(6, ' ');
        if parts.next() != Some("alarm") {
            return Err(bad("record"));
        }
        // Canonical id, unique per file; time is exactly the
        // writer's HH:MM spelling (proof13).
        let id: u64 = parts
            .next()
            .and_then(|v| {
                if v.is_empty()
                    || !v.bytes().all(|b| b.is_ascii_digit())
                    || (v.len() > 1 && v.starts_with('0'))
                {
                    None
                } else {
                    v.parse().ok()
                }
            })
            .filter(|v| *v != 0 && *v != u64::MAX)
            .ok_or_else(|| bad("id"))?;
        if seen_alarm_ids.contains(&id) {
            return Err(bad("duplicate id"));
        }
        seen_alarm_ids.push(id);
        let (hour, minute) = parts
            .next()
            .and_then(|v| {
                // Canonical HH:MM as the writer emits it.
                let (h, m) = v.split_once(':')?;
                if h.len() != 2
                    || m.len() != 2
                    || !h.bytes().all(|b| b.is_ascii_digit())
                    || !m.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                let h: u32 = h.parse().ok()?;
                let m: u32 = m.parse().ok()?;
                (h <= 23 && m <= 59).then_some((h, m))
            })
            .ok_or_else(|| bad("time"))?;
        let days_str = parts.next().ok_or_else(|| bad("days"))?;
        if days_str.len() != 7 || !days_str.bytes().all(|b| b == b'0' || b == b'1') {
            return Err(bad("days"));
        }
        let mut days = [false; 7];
        for (i, b) in days_str.bytes().enumerate() {
            days[i] = b == b'1';
        }
        let enabled = match parts.next() {
            Some("1") => true,
            Some("0") => false,
            _ => return Err(bad("enabled flag")),
        };
        // Writer label is clean_label output: unpadded, no
        // control/format characters to sanitise away.
        let label = match parts.next() {
            Some(l)
                if !l.is_empty()
                    && l.trim() == l
                    && !l.chars().any(|c| c.is_control() || is_format_spoof_card(c)) =>
            {
                l
            }
            _ => return Err(bad("label")),
        };
        alarms.push(Alarm {
            label: sanitize_card_title(label, "Alarm"),
            hour,
            minute,
            days,
            enabled,
        });
    }
    let today = civil_from_unix(now_unix, offset_min);
    let mut best: Option<(i64, NextAlarm)> = None;
    for alarm in alarms.iter().filter(|a| a.enabled) {
        let repeats = alarm.days.iter().any(|d| *d);
        for days_until in 0..8i64 {
            let weekday = ((today.weekday as i64 + days_until).rem_euclid(7)) as u32;
            if repeats && !alarm.days[weekday as usize] {
                continue;
            }
            let date_days =
                days_from_civil(today.year, today.month, today.day).saturating_add(days_until);
            let (y, m, d) = crate::time::civil_from_days(date_days);
            let at = unix_from_civil(
                &Civil {
                    year: y,
                    month: m,
                    day: d,
                    hour: alarm.hour,
                    minute: alarm.minute,
                    second: 0,
                    weekday,
                },
                offset_min,
            );
            if at <= now_unix {
                continue;
            }
            let candidate = NextAlarm {
                label: alarm.label.clone(),
                hour: alarm.hour,
                minute: alarm.minute,
                days_until,
                weekday,
            };
            if best.as_ref().is_none_or(|(t, _)| at < *t) {
                best = Some((at, candidate));
            }
            break; // first future day is this alarm's next
        }
    }
    Ok(ClockSummary {
        enabled: alarms.iter().filter(|a| a.enabled).count(),
        total: alarms.len(),
        next: best.map(|(_, n)| n),
    })
}

// ---------- Crabby Calendar ICS ----------

fn unescape_ics_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push(' '),
                Some(c) => out.push(c),
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

/// Parse an ICS `DTSTART` value. Returns `(start_unix,
/// all_day)`, or `None` for a named-TZID / unparseable value
/// the caller counts as unresolved. Floating times are read
/// at the board offset (the same fixed-offset model the
/// calendar card already labels).
fn parse_dtstart(params: &str, value: &str, offset_min: i32) -> Option<(i64, bool)> {
    // Exact parameter keys: a TZID anywhere is unresolved, and
    // a VALUE= type must match the value shape it declares.
    let mut declared: Option<String> = None;
    for param in params.split(';').filter(|p| !p.is_empty()) {
        let (key, val) = param.split_once('=')?;
        match key.to_ascii_uppercase().as_str() {
            "TZID" => return None,
            "VALUE" => {
                if declared.is_some() {
                    return None;
                }
                declared = Some(val.to_ascii_uppercase());
            }
            _ => {}
        }
    }
    let v_trim = value.trim();
    match declared.as_deref() {
        None | Some("DATE-TIME") if v_trim.len() != 8 => {}
        Some("DATE") if v_trim.len() == 8 => {}
        _ => return None,
    }
    let v = value.trim();
    let digits = |s: &str| -> Option<Vec<u32>> {
        s.chars()
            .map(|c| c.to_digit(10))
            .collect::<Option<Vec<_>>>()
    };
    if v.len() == 8 {
        // All-day DATE: local midnight at the board offset.
        let d = digits(v)?;
        let (y, m, day) = (
            (d[0] * 1000 + d[1] * 100 + d[2] * 10 + d[3]) as i64,
            d[4] * 10 + d[5],
            d[6] * 10 + d[7],
        );
        if y < 1 || !(1..=12).contains(&m) || day == 0 || day > crate::time::days_in_month(y, m) {
            return None;
        }
        return Some((
            unix_from_civil(
                &Civil {
                    year: y,
                    month: m,
                    day,
                    hour: 0,
                    minute: 0,
                    second: 0,
                    weekday: 0,
                },
                offset_min,
            ),
            true,
        ));
    }
    // DATE-TIME: YYYYMMDDTHHMMSS with optional trailing Z.
    let (body, utc) = match v.strip_suffix('Z') {
        Some(b) => (b, true),
        None => (v, false),
    };
    let (date, time) = body.split_once('T')?;
    if date.len() != 8 || time.len() != 6 {
        return None;
    }
    let d = digits(date)?;
    let t = digits(time)?;
    let (y, m, day) = (
        (d[0] * 1000 + d[1] * 100 + d[2] * 10 + d[3]) as i64,
        d[4] * 10 + d[5],
        d[6] * 10 + d[7],
    );
    let (hh, mm, ss) = (t[0] * 10 + t[1], t[2] * 10 + t[3], t[4] * 10 + t[5]);
    if y < 1
        || !(1..=12).contains(&m)
        || day == 0
        || day > crate::time::days_in_month(y, m)
        || hh > 23
        || mm > 59
        || ss > 59
    {
        return None;
    }
    let civil = Civil {
        year: y,
        month: m,
        day,
        hour: hh,
        minute: mm,
        second: ss,
        weekday: 0,
    };
    Some((
        unix_from_civil(&civil, if utc { 0 } else { offset_min }),
        false,
    ))
}

/// Parse an ICS `DURATION` value: the canonical RFC 5545
/// subset `P<n>W`, `P[<n>D][T[<n>H][<n>M][<n>S]]` (at least
/// one component, in order, canonical numbers with no
/// leading zeros or sign). Year/month components, fractions,
/// lowercase units and out-of-order/duplicate components are
/// not this subset: `None`, and the caller drops the event
/// rather than guessing its end. Returns seconds.
fn parse_ics_duration(value: &str) -> Option<i64> {
    let rest = value.trim().strip_prefix('P')?;
    if rest.is_empty() {
        return None;
    }
    // One canonical number + unit at the head of `rest`.
    fn component<'a>(rest: &'a str) -> Option<(i64, u8, &'a str)> {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 || (digits > 1 && rest.starts_with('0')) {
            return None;
        }
        let mut n: i64 = 0;
        for b in rest[..digits].bytes() {
            n = n.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
        }
        let unit = *rest.as_bytes().get(digits)?;
        Some((n, unit, &rest[digits + 1..]))
    }
    // Week form stands alone: P<n>W and nothing else.
    if rest.ends_with('W') {
        let (n, unit, tail) = component(rest)?;
        if unit != b'W' || !tail.is_empty() {
            return None;
        }
        return n.checked_mul(7 * 86_400);
    }
    let mut rest = rest;
    let mut total: i64 = 0;
    let mut components = 0usize;
    let mut in_time = false;
    let mut time_components = 0usize;
    // Component order rank: D < H < M < S, each at most once.
    let mut last_rank: Option<u8> = None;
    while !rest.is_empty() {
        if let Some(after_t) = rest.strip_prefix('T') {
            if in_time || after_t.is_empty() {
                return None;
            }
            in_time = true;
            rest = after_t;
            continue;
        }
        let (n, unit, tail) = component(rest)?;
        let (rank, secs) = match unit {
            b'D' if !in_time => (0, 86_400),
            b'H' if in_time => (1, 3_600),
            b'M' if in_time => (2, 60),
            b'S' if in_time => (3, 1),
            _ => return None,
        };
        if last_rank.is_some_and(|last| rank <= last) {
            return None;
        }
        last_rank = Some(rank);
        total = total.checked_add(n.checked_mul(secs)?)?;
        components += 1;
        if in_time {
            time_components += 1;
        }
        rest = tail;
    }
    if components == 0 || (in_time && time_components == 0) {
        return None;
    }
    Some(total)
}

/// Parse an `.ics` file for the next upcoming events.
/// Cancelled events are dropped; recurring series and
/// named-TZID events are counted, not guessed (see module
/// docs). An event that started within the last hour still
/// counts as upcoming (it may be in progress), unless its
/// `DTEND`/`DURATION` says it already ended. Events sharing
/// one `UID` are conflicting identity evidence and are all
/// dropped (a cancelled event must not be resurrected by a
/// live twin, nor a live one listed twice).
pub fn parse_calendar_ics(
    text: &str,
    now_unix: i64,
    offset_min: i32,
) -> Result<CalendarSummary, String> {
    // Unfold continuation lines (RFC 5545: CRLF + one WSP).
    let mut logical: Vec<String> = Vec::new();
    for raw in text.lines() {
        if let Some(rest) = raw.strip_prefix([' ', '\t']) {
            match logical.last_mut() {
                Some(prev) => prev.push_str(rest),
                None => return Err("ics: continuation line with nothing before it".into()),
            }
        } else {
            logical.push(raw.trim_end_matches('\r').to_string());
        }
    }
    // Strict structure: BEGIN:VCALENDAR first, END:VCALENDAR
    // last, exactly once each. Events outside that envelope
    // are not a calendar (proof12).
    let meaningful: Vec<&str> = logical
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    if meaningful
        .first()
        .is_none_or(|l| !l.eq_ignore_ascii_case("BEGIN:VCALENDAR"))
        || meaningful
            .last()
            .is_none_or(|l| !l.eq_ignore_ascii_case("END:VCALENDAR"))
        || meaningful
            .iter()
            .filter(|l| l.eq_ignore_ascii_case("BEGIN:VCALENDAR"))
            .count()
            != 1
        || meaningful
            .iter()
            .filter(|l| l.eq_ignore_ascii_case("END:VCALENDAR"))
            .count()
            != 1
    {
        return Err("not an ICS calendar file (bad VCALENDAR envelope)".into());
    }
    // The calendar envelope must wrap the events: a VEVENT
    // outside BEGIN/END:VCALENDAR (or a missing END) is not a
    // calendar other readers would agree on.
    let mut in_calendar = false;
    let mut seen_calendar = false;
    for l in &logical {
        let l = l.trim();
        if l.eq_ignore_ascii_case("BEGIN:VCALENDAR") {
            if seen_calendar {
                return Err("ics: duplicate BEGIN:VCALENDAR".into());
            }
            seen_calendar = true;
            in_calendar = true;
        } else if l.eq_ignore_ascii_case("END:VCALENDAR") {
            if !in_calendar {
                return Err("ics: END:VCALENDAR without BEGIN".into());
            }
            in_calendar = false;
        } else if l.eq_ignore_ascii_case("BEGIN:VEVENT") && !in_calendar {
            return Err("ics: VEVENT outside VCALENDAR".into());
        }
    }
    if !seen_calendar {
        return Err("not an ICS calendar file (no BEGIN:VCALENDAR)".into());
    }
    if in_calendar {
        return Err("ics: unterminated VCALENDAR".into());
    }
    // Per-event outcomes are collected first so duplicate
    // UIDs can drop every twin, including one already seen.
    struct EventOutcome {
        uid: Option<String>,
        counted: bool,
        recurring: bool,
        tz_unresolved: bool,
        upcoming: Option<UpcomingEvent>,
    }
    let mut outcomes: Vec<EventOutcome> = Vec::new();
    let mut in_event = false;
    let mut title = String::new();
    let mut start: Option<(i64, bool)> = None;
    let mut start_seen = false;
    let mut recurring = false;
    let mut cancelled = false;
    let mut summary_seen = false;
    let mut status_seen = false;
    let mut rrule_seen = false;
    let mut end: Option<(i64, bool)> = None;
    let mut end_seen = false;
    let mut duration_secs: Option<i64> = None;
    let mut duration_seen = false;
    let mut uid: Option<String> = None;
    let mut uid_seen = false;
    // Subcomponent nesting inside a VEVENT (VALARM etc.):
    // nested fields are the subcomponent's, not the event's.
    let mut nested = 0usize;
    let mut ambiguous = false;
    for line in &logical {
        let line = line.trim();
        if line.eq_ignore_ascii_case("BEGIN:VEVENT") {
            if in_event {
                return Err("ics: nested BEGIN:VEVENT".into());
            }
            in_event = true;
            title.clear();
            start = None;
            start_seen = false;
            recurring = false;
            cancelled = false;
            summary_seen = false;
            status_seen = false;
            rrule_seen = false;
            end = None;
            end_seen = false;
            duration_secs = None;
            duration_seen = false;
            uid = None;
            uid_seen = false;
            nested = 0;
            ambiguous = false;
            continue;
        }
        if in_event && line.to_ascii_uppercase().starts_with("BEGIN:") {
            nested += 1;
            continue;
        }
        if in_event
            && line.to_ascii_uppercase().starts_with("END:")
            && !line.eq_ignore_ascii_case("END:VEVENT")
            && !line.eq_ignore_ascii_case("END:VCALENDAR")
        {
            if nested == 0 {
                return Err("ics: END of unopened subcomponent in VEVENT".into());
            }
            nested -= 1;
            continue;
        }
        if line.eq_ignore_ascii_case("END:VCALENDAR") && in_event {
            return Err("ics: VEVENT not closed before END:VCALENDAR".into());
        }
        if line.eq_ignore_ascii_case("END:VEVENT") {
            if in_event && nested > 0 {
                return Err("ics: VEVENT closed inside a subcomponent".into());
            }
            if in_event {
                let mut outcome = EventOutcome {
                    uid: uid.clone(),
                    counted: !cancelled,
                    recurring: false,
                    tz_unresolved: false,
                    upcoming: None,
                };
                if outcome.counted {
                    if recurring && !ambiguous {
                        outcome.recurring = true;
                    } else if let Some((start_unix, all_day)) = start.filter(|_| !ambiguous) {
                        // All-day events start at local midnight and
                        // stay upcoming through their day; the
                        // one-hour in-progress grace hid them by
                        // mid-morning.
                        let grace = if all_day { 86_400 } else { 3600 };
                        // An event whose end (DTEND, or DTSTART +
                        // DURATION) has passed or precedes its
                        // start is over, however recent its start
                        // (proof16/17). DTEND and DURATION never
                        // coexist here: together they dropped the
                        // event as conflicting evidence.
                        let effective_end = end
                            .map(|(end_unix, _)| end_unix)
                            .or_else(|| duration_secs.map(|d| start_unix.saturating_add(d)));
                        let ended = effective_end
                            .is_some_and(|end_unix| end_unix <= now_unix || end_unix < start_unix);
                        if !ended && start_unix >= now_unix.saturating_sub(grace) {
                            outcome.upcoming = Some(UpcomingEvent {
                                title: if title.is_empty() {
                                    "Untitled event".into()
                                } else {
                                    title.clone()
                                },
                                start_unix,
                                all_day,
                            });
                        }
                    } else {
                        // No DTSTART, unparseable/TZID start, or
                        // ambiguous duplicate: counted
                        // unresolved, never silently dropped.
                        let _ = start_seen;
                        outcome.tz_unresolved = true;
                    }
                }
                outcomes.push(outcome);
            }
            in_event = false;
            continue;
        }
        if !in_event || nested > 0 {
            continue;
        }
        let Some((name_params, value)) = line.split_once(':') else {
            continue;
        };
        let (name, params) = match name_params.split_once(';') {
            Some((n, p)) => (n, p),
            None => (name_params, ""),
        };
        // A format/control-bearing property name must not be
        // skipped so a clean duplicate wins: readers stripping
        // the payload would see two of the property.
        if name.chars().any(|c| {
            c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || is_format_spoof_card(c)
        }) {
            ambiguous = true;
            continue;
        }
        match name.to_ascii_uppercase().as_str() {
            "SUMMARY" => {
                if summary_seen {
                    ambiguous = true;
                }
                summary_seen = true;
                title = sanitize_card_title(&unescape_ics_text(value), "");
            }
            "DTSTART" => {
                if start_seen {
                    // Two starts is ambiguity: count the event
                    // unresolved instead of taking the last.
                    start = None;
                } else {
                    start = parse_dtstart(params, value, offset_min);
                }
                start_seen = true;
            }
            "DTEND" if !end_seen => {
                end_seen = true;
                if duration_seen {
                    // DTEND and DURATION together are
                    // conflicting evidence (proof17).
                    cancelled = true;
                }
                end = parse_dtstart(params, value, offset_min);
                if end.is_none() {
                    // Present but unparseable end is
                    // incoherent evidence: drop the event.
                    // `ambiguous` too, so a later
                    // STATUS:CONFIRMED cannot resurrect it
                    // by clearing `cancelled`.
                    cancelled = true;
                    ambiguous = true;
                }
            }
            // Duplicate DTEND is conflicting evidence.
            "DTEND" => {
                cancelled = true;
                ambiguous = true;
            }
            "DURATION" if !duration_seen => {
                duration_seen = true;
                if end_seen {
                    cancelled = true;
                    ambiguous = true;
                }
                match parse_ics_duration(value) {
                    Some(secs) => duration_secs = Some(secs),
                    // Present but invalid duration is
                    // incoherent evidence: drop the event
                    // rather than guess it is still running.
                    None => cancelled = true,
                }
            }
            // Duplicate DURATION is conflicting evidence.
            "DURATION" => {
                cancelled = true;
                ambiguous = true;
            }
            "UID" if !uid_seen => {
                uid_seen = true;
                let value = value.trim();
                // An empty UID is no identity, not an identity
                // every such event shares.
                if !value.is_empty() {
                    uid = Some(value.to_string());
                }
            }
            // Duplicate UID field within one event is
            // conflicting identity evidence.
            "UID" => {
                cancelled = true;
                ambiguous = true;
            }
            // Duplicate RRULE is conflicting evidence
            // (proof20): an empty first RRULE must not hide
            // a recurring series behind a one-off listing.
            "RRULE" => {
                if rrule_seen {
                    ambiguous = true;
                } else {
                    recurring = !value.trim().is_empty();
                }
                rrule_seen = true;
            }
            "STATUS" if !status_seen => {
                // First status wins (both sides): a forged
                // STATUS:CONFIRMED cannot un-cancel, nor a
                // forged CANCELLED hide a confirmed event.
                status_seen = true;
                cancelled = value.trim().eq_ignore_ascii_case("CANCELLED");
            }
            // Duplicate STATUS is conflicting evidence: a
            // later CANCELLED must not be hidden by
            // first-wins (proof15). Drop the event.
            "STATUS" => {
                cancelled = true;
            }
            _ => {}
        }
    }
    if in_event {
        return Err("ics: unterminated VEVENT".into());
    }
    // Duplicate UID across events (proof17): drop every
    // event carrying it, counted or not, so a cancelled
    // event cannot be resurrected by a live twin and a live
    // event is never listed twice.
    let mut seen_uids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut duplicate_uids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for outcome in &outcomes {
        if let Some(uid) = &outcome.uid {
            if !seen_uids.insert(uid.as_str()) {
                duplicate_uids.insert(uid.clone());
            }
        }
    }
    let mut upcoming: Vec<UpcomingEvent> = Vec::new();
    let mut recurring_series = 0usize;
    let mut tz_unresolved = 0usize;
    let mut total_events = 0usize;
    for outcome in outcomes {
        if outcome
            .uid
            .as_deref()
            .is_some_and(|uid| duplicate_uids.contains(uid))
        {
            continue;
        }
        if outcome.counted {
            total_events += 1;
            if outcome.recurring {
                recurring_series += 1;
            }
            if outcome.tz_unresolved {
                tz_unresolved += 1;
            }
            if let Some(event) = outcome.upcoming {
                upcoming.push(event);
            }
        }
    }
    upcoming.sort_by(|a, b| a.start_unix.cmp(&b.start_unix).then(a.title.cmp(&b.title)));
    upcoming.truncate(3);
    Ok(CalendarSummary {
        upcoming,
        recurring_series,
        tz_unresolved,
        total_events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Tue 2026-12-15 17:05:30 at UTC-5.
    const NOW: i64 = 1_797_372_330;
    const OFFSET: i32 = -300;

    #[test]
    fn notes_store_recent_pinned_first_archived_trashed_hidden() {
        let text = "crabby-notes-store\tv1\n\
            next-id\t6\n\
            notebook\t1\t2563eb\tWork\n\
            note\t1\t1\t0\t0\t0\t100\t500\t\tOlder note\n\
            body\t1\tsecret body text\n\
            note\t2\t-\t1\t0\t0\t100\t400\t\tPinned older\n\
            note\t3\t-\t0\t0\t0\t100\t900\t\tNewest note\n\
            note\t4\t-\t0\t1\t0\t100\t999\t\tArchived\n\
            note\t5\t-\t0\t0\t1\t100\t999\t\tTrashed\n";
        let s = parse_notes_store(text).unwrap();
        assert_eq!(s.active, 3);
        assert_eq!(s.pinned, 1);
        assert_eq!(
            s.recent_titles,
            ["Pinned older", "Newest note", "Older note"]
        );
        assert!(parse_notes_store("nope").is_err());
        assert!(parse_notes_store("crabby-notes-store\tv1\nnote\t1\tbad\n").is_err());
        assert!(parse_notes_store("crabby-notes-store\tv1\nmystery\t1\n").is_err());
    }

    #[test]
    fn clock_next_alarm_respects_days_enabled_and_now() {
        // Tue 17:05 local. Weekday 07:30 already passed today,
        // so next is Wed; the 18:15 one-shot today wins.
        let text = "crabby-clock-alarms 1\n\
            alarm 1 07:30 0111110 1 Wake up\n\
            alarm 2 18:15 0000000 1 Gym\n\
            alarm 3 17:30 0000000 0 Disabled soon\n";
        let s = parse_clock_alarms(text, NOW, OFFSET).unwrap();
        assert_eq!((s.enabled, s.total), (2, 3));
        let next = s.next.unwrap();
        assert_eq!(next.label, "Gym");
        assert_eq!(next.days_until, 0);
        assert_eq!((next.hour, next.minute), (18, 15));
        // Without the one-shot, weekday alarm lands tomorrow.
        let text = "crabby-clock-alarms 1\nalarm 1 07:30 0111110 1 Wake up\n";
        let next = parse_clock_alarms(text, NOW, OFFSET).unwrap().next.unwrap();
        assert_eq!(next.days_until, 1);
        assert_eq!(next.weekday, 3); // Wednesday
                                     // Weekend-only from Tuesday: Saturday is 4 days out.
        let text = "crabby-clock-alarms 1\nalarm 1 09:00 1000001 1 Weekend\n";
        let next = parse_clock_alarms(text, NOW, OFFSET).unwrap().next.unwrap();
        assert_eq!(next.days_until, 4);
        assert!(parse_clock_alarms("nope", NOW, OFFSET).is_err());
        assert!(parse_clock_alarms(
            "crabby-clock-alarms 1\nalarm 1 25:00 0000000 1 X\n",
            NOW,
            OFFSET
        )
        .is_err());
    }

    #[test]
    fn calendar_ics_upcoming_recurring_and_tz_counted_not_guessed() {
        let text = "BEGIN:VCALENDAR\r\n\
            VERSION:2.0\r\n\
            BEGIN:VEVENT\r\n\
            SUMMARY:Past event\r\n\
            DTSTART:20261214T150000Z\r\n\
            END:VEVENT\r\n\
            BEGIN:VEVENT\r\n\
            SUMMARY:Design review\\, weekly sync\r\n\
            DTSTART:20261216T140000Z\r\n\
            END:VEVENT\r\n\
            BEGIN:VEVENT\r\n\
            SUMMARY:All-day deadline\r\n\
            DTSTART;VALUE=DATE:20261218\r\n\
            END:VEVENT\r\n\
            BEGIN:VEVENT\r\n\
            SUMMARY:Standup\r\n\
            DTSTART:20261216T143000Z\r\n\
            RRULE:FREQ=DAILY\r\n\
            END:VEVENT\r\n\
            BEGIN:VEVENT\r\n\
            SUMMARY:Named zone call\r\n\
            DTSTART;TZID=America/New_York:20261217T100000\r\n\
            END:VEVENT\r\n\
            BEGIN:VEVENT\r\n\
            SUMMARY:Cancelled thing\r\n\
            DTSTART:20261217T100000Z\r\n\
            STATUS:CANCELLED\r\n\
            END:VEVENT\r\n\
            END:VCALENDAR\r\n";
        let s = parse_calendar_ics(text, NOW, OFFSET).unwrap();
        assert_eq!(s.total_events, 5);
        assert_eq!(s.recurring_series, 1);
        assert_eq!(s.tz_unresolved, 1);
        assert_eq!(s.upcoming.len(), 2);
        assert_eq!(s.upcoming[0].title, "Design review, weekly sync");
        assert!(!s.upcoming[0].all_day);
        // 2026-12-16 14:00 UTC = 09:00 at UTC-5.
        let c = civil_from_unix(s.upcoming[0].start_unix, OFFSET);
        assert_eq!((c.day, c.hour, c.minute), (16, 9, 0));
        assert_eq!(s.upcoming[1].title, "All-day deadline");
        assert!(s.upcoming[1].all_day);
        assert!(parse_calendar_ics("hello", NOW, OFFSET).is_err());
    }

    #[test]
    fn load_suite_data_labels_unavailable_and_unconfigured() {
        let dir = std::env::temp_dir().join(format!("crabby-widgets-suite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let notes = dir.join("notes.txt");
        std::fs::write(&notes, "garbage").unwrap();
        let paths = SuitePaths {
            notes_store: Some(notes),
            clock_store: Some(dir.join("missing.txt")),
            calendar_ics: None,
        };
        let data = load_suite_data(&paths, NOW, OFFSET);
        assert!(matches!(data.notes, Source::Unavailable(_)));
        assert!(matches!(data.clock, Source::Unavailable(_)));
        assert!(matches!(data.calendar, Source::NotConfigured));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn card_titles_sanitized_and_capped() {
        let long = "x".repeat(500);
        let notes = format!(
            "crabby-notes-store\tv1\nnote\t1\t-\t0\t0\t0\t0\t100\t\tEvil\u{202e}title\u{1b}[31m {long}\n"
        );
        let s = parse_notes_store(&notes).unwrap();
        assert!(!s.recent_titles[0].contains('\u{202e}'));
        assert!(!s.recent_titles[0].contains('\u{1b}'));
        assert!(s.recent_titles[0].chars().count() <= MAX_CARD_TITLE_CHARS);
        let ics = format!(
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Hi\u{2066} there {long}\nDTSTART:20261216T140000Z\nEND:VEVENT\nEND:VCALENDAR\n"
        );
        let s = parse_calendar_ics(&ics, NOW, OFFSET).unwrap();
        assert!(!s.upcoming[0].title.contains('\u{2066}'));
        assert!(s.upcoming[0].title.chars().count() <= MAX_CARD_TITLE_CHARS);
        assert_eq!(sanitize_card_title("  \u{202e}  ", "Fallback"), "Fallback");
        assert_eq!(sanitize_card_title("a\n\tb", "x"), "a b");
        // Extreme now does not overflow the upcoming window.
        assert!(parse_calendar_ics(&ics, i64::MIN, OFFSET).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn read_capped_refuses_symlink_fifo_oversize() {
        let dir =
            std::env::temp_dir().join(format!("crabby-widgets-suite-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("notes.txt");
        std::fs::write(&real, "crabby-notes-store\tv1\n").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_capped(&link).is_err());
        assert!(read_capped(&real).is_ok());
        let fifo = dir.join("fifo.txt");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            assert!(read_capped(&fifo).is_err());
        }
        let big = dir.join("big.txt");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_SUITE_BYTES + 1).unwrap();
        drop(f);
        assert!(read_capped(&big).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof75_notes_v2_store_and_ics_coherence() {
        // The notes writer emits v2 (note-tag/note-reminder/
        // revision* records); the widget card must read the
        // store the suite actually writes, not only v1.
        let v2 = "crabby-notes-store\tv2\n\
            next-id\t9\n\
            notebook\t1\t2563eb\tWork\n\
            note\t1\t1\t1\t0\t0\t100\t500\twork,urgent\tShip it\n\
            body\t1\tbody text\n\
            note-tag\t1\twork\n\
            note-reminder\t1\t1999999999\t0\n\
            attachment\t1\t2\t12\ttext/plain\t-\ta.txt\tfiles/a.txt\n\
            revision\t3\t1\t450\t1\tShip it\told body\n\
            revision-tag\t3\twork\n\
            revision-attachment\t3\t2\t12\ttext/plain\t-\ta.txt\tfiles/a.txt\n\
            revision-meta\t3\t1\t-\n";
        let s = parse_notes_store(v2).expect("v2 notes store rejected");
        assert_eq!((s.active, s.pinned), (1, 1));
        assert_eq!(s.recent_titles, ["Ship it"]);
        // Malformed auxiliary records are corruption, not
        // silently-ignored lines; updated<created likewise.
        for bad in [
            "crabby-notes-store\tv2\nnext-id\t9\nnext-id\t10\n",
            "crabby-notes-store\tv2\nnotebook\t1\n",
            "crabby-notes-store\tv2\nbody\tnotanid\tx\n",
            "crabby-notes-store\tv1\nnote\t1\t-\t0\t0\t0\t500\t100\t\tBackwards\n",
        ] {
            assert!(parse_notes_store(bad).is_err(), "{bad:?}");
        }
        // Card titles: extended invisible set stripped.
        assert_eq!(
            sanitize_card_title("A\u{00ad}B\u{2065}C\u{e0041}D", "x"),
            "ABCD"
        );
        assert_eq!(
            sanitize_card_title("\u{2800}\u{3164}", "Fallback"),
            "Fallback"
        );
        // ICS: no DTSTART and duplicate SUMMARY are unresolved,
        // never silently dropped / last-wins.
        let ics = |body: &str| format!("BEGIN:VCALENDAR\n{body}END:VCALENDAR\n");
        let s = parse_calendar_ics(
            &ics("BEGIN:VEVENT\nSUMMARY:No start\nEND:VEVENT\n"),
            NOW,
            OFFSET,
        )
        .unwrap();
        assert_eq!(s.upcoming.len(), 0);
        assert_eq!(s.tz_unresolved, 1, "startless event vanished silently");
        let s = parse_calendar_ics(&ics(
            "BEGIN:VEVENT\nSUMMARY:First\nSUMMARY:Second\nDTSTART:20261216T140000Z\nEND:VEVENT\n"),
            NOW, OFFSET).unwrap();
        assert_eq!(
            s.upcoming.len(),
            0,
            "duplicate SUMMARY last-wins: {:?}",
            s.upcoming
        );
        assert_eq!(s.tz_unresolved, 1);
    }

    #[test]
    fn proof53_suite_data_coherence() {
        // Duplicate note id / non-canonical timestamps.
        let dup = "crabby-notes-store\tv1\n\
            note\t1\t-\t0\t0\t0\t100\t500\t\tOne\n\
            note\t1\t-\t0\t0\t0\t100\t600\t\tTwo\n";
        assert!(parse_notes_store(dup).is_err());
        let bad_ts = "crabby-notes-store\tv1\n\
            note\t1\t-\t0\t0\t0\t100\t+500\t\tOne\n";
        assert!(parse_notes_store(bad_ts).is_err());
        let bad_archived = "crabby-notes-store\tv1\n\
            note\t1\t-\t0\t1\t0\t100\t500\t\tBad \\q title\n";
        assert!(parse_notes_store(bad_archived).is_err());
        // Clock: duplicate id, non-canonical time/id, missing label.
        for bad in [
            "crabby-clock-alarms 1\nalarm 1 07:30 0000000 1 A\nalarm 1 08:30 0000000 1 B\n",
            "crabby-clock-alarms 1\nalarm 01 07:30 0000000 1 A\n",
            "crabby-clock-alarms 1\nalarm 1 7:30 0000000 1 A\n",
            "crabby-clock-alarms 1\nalarm 1 07:30 0000000 1\n",
            "crabby-clock-alarms 1\nalarm 1 07:30 0000000 1 \n",
        ] {
            assert!(parse_clock_alarms(bad, NOW, OFFSET).is_err(), "{bad:?}");
        }
        // ICS: nested/unterminated event, duplicate DTSTART,
        // STATUS flip, VALUE mismatch, year 0000.
        let ics = |body: &str| format!("BEGIN:VCALENDAR\n{body}END:VCALENDAR\n");
        assert!(parse_calendar_ics(
            &ics("BEGIN:VEVENT\nSUMMARY:A\nBEGIN:VEVENT\nDTSTART:20261216T140000Z\nEND:VEVENT\n"),
            NOW,
            OFFSET
        )
        .is_err());
        assert!(parse_calendar_ics(
            &ics("BEGIN:VEVENT\nSUMMARY:A\nDTSTART:20261216T140000Z\n"),
            NOW,
            OFFSET
        )
        .is_err());
        let dup_dt = parse_calendar_ics(
            &ics("BEGIN:VEVENT\nSUMMARY:A\nDTSTART:20261216T140000Z\nDTSTART:20261217T140000Z\nEND:VEVENT\n"),
            NOW, OFFSET).unwrap();
        assert_eq!(dup_dt.upcoming.len(), 0);
        assert_eq!(dup_dt.tz_unresolved, 1);
        let flip = parse_calendar_ics(
            &ics("BEGIN:VEVENT\nSUMMARY:A\nDTSTART:20261216T140000Z\nSTATUS:CANCELLED\nSTATUS:CONFIRMED\nEND:VEVENT\n"),
            NOW, OFFSET).unwrap();
        assert_eq!(flip.total_events, 0, "cancelled then confirmed stays out");
        for dt in [
            "DTSTART;VALUE=DATE:20261216T140000Z",
            "DTSTART;VALUE=DATE-TIME:20261216",
            "DTSTART:00001216T140000Z",
            "DTSTART;VALUE=DATE:00001216",
        ] {
            let s = parse_calendar_ics(
                &ics(&format!("BEGIN:VEVENT\nSUMMARY:A\n{dt}\nEND:VEVENT\n")),
                NOW,
                OFFSET,
            )
            .unwrap();
            assert_eq!(s.upcoming.len(), 0, "{dt}");
            assert_eq!(s.tz_unresolved, 1, "{dt}");
        }
    }
}

#[cfg(test)]
mod proof108_tests {
    use super::*;
    #[test]
    fn proof108_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters must not split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert_eq!(
                sanitize_card_title(&format!("a{c}b"), "x"),
                "ab",
                "{c:?} kept"
            );
        }
    }
}

#[cfg(test)]
mod proof135_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;
    const OFFSET: i32 = -300;

    #[test]
    fn proof135_clock_and_ics_canonical_no_spoofed_duplicates() {
        // Clock HH:MM is digits only: Rust's integer parser
        // accepting a leading '+' is not the writer's shape.
        for text in [
            "crabby-clock-alarms 1\nalarm 1 +7:30 0000000 1 Wake\n",
            "crabby-clock-alarms 1\nalarm 1 07:+5 0000000 1 Wake\n",
        ] {
            assert!(parse_clock_alarms(text, NOW, OFFSET).is_err(), "{text:?}");
        }
        // ICS: an event outside BEGIN/END:VCALENDAR, a missing
        // END:VCALENDAR, a format-spoofed duplicate SUMMARY key,
        // and a leap-second-clamped DTSTART
        // must not present as a clean upcoming event.
        let event = "BEGIN:VEVENT\nSUMMARY:Hi\nDTSTART:20261216T140000Z\nEND:VEVENT\n";
        assert!(parse_calendar_ics(event, NOW, OFFSET).is_err());
        assert!(parse_calendar_ics(&format!("BEGIN:VCALENDAR\n{event}"), NOW, OFFSET).is_err());
        for body in [
            "BEGIN:VEVENT\nSUMMARY\u{200b}:Evil\nSUMMARY:Good\nDTSTART:20261216T140000Z\nEND:VEVENT\n",
            "BEGIN:VEVENT\nSUMMARY:Hi\nDTSTART:20261216T140060Z\nEND:VEVENT\n",
        ] {
            let s = parse_calendar_ics(
                &format!("BEGIN:VCALENDAR\n{body}END:VCALENDAR\n"),
                NOW,
                OFFSET,
            )
            .unwrap();
            assert!(s.upcoming.is_empty(), "{body:?} -> {s:?}");
            assert_eq!(s.tz_unresolved, 1, "{body:?} -> {s:?}");
        }
    }
}

#[cfg(test)]
mod proof155_tests {
    use super::*;
    const NOW: i64 = 1_797_372_330;
    const OFFSET: i32 = -300;
    const NOTE: &str = "note\t1\t-\t0\t0\t0\t100\t100\t\tTitle\nbody\t1\tbody\n";

    #[test]
    fn proof155_notes_reminder_exact_and_referential() {
        let ok = format!(
            "crabby-notes-store\tv2\nnext-id\t2\n{NOTE}note-reminder\t1\t1800000000\t0\tweekly:2:-:-:15\n"
        );
        assert!(parse_notes_store(&ok).is_ok(), "{ok:?}");
        for bad in [
            // Repeat field was wholly unvalidated.
            "note-reminder\t1\t1800000000\t0\tjunk\n",
            "note-reminder\t1\t1800000000\t0\tWeekly:1:-:-:15\n",
            "note-reminder\t1\t1800000000\t0\tday:1:-:-:15\n",
            "note-reminder\t1\t1800000000\t0\tweekly:0:-:-:15\n",
            "note-reminder\t1\t1800000000\t0\tweekly:367:-:-:15\n",
            "note-reminder\t1\t1800000000\t0\tweekly:01:-:-:15\n",
            "note-reminder\t1\t1800000000\t0\tweekly:1:10001:-:15\n",
            "note-reminder\t1\t1800000000\t0\tweekly:1:-:1799999999:15\n",
            "note-reminder\t1\t1800000000\t0\tweekly:1:-:-:0\n",
            "note-reminder\t1\t1800000000\t0\tweekly:1:-:-:32\n",
            // Due outside the sane reminder range.
            "note-reminder\t1\t-1\t0\n",
            "note-reminder\t1\t4102444801\t0\n",
            // Ghost / duplicate reminder.
            "note-reminder\t99\t1800000000\t0\n",
            "note-reminder\t1\t1800000000\t0\nnote-reminder\t1\t1800000001\t1\n",
        ] {
            let text = format!("crabby-notes-store\tv2\nnext-id\t2\n{NOTE}{bad}");
            assert!(parse_notes_store(&text).is_err(), "{bad:?}");
        }
        // Notebook colour is lowercase hex as written; ids unique.
        for bad in [
            "notebook\t1\t2F6FED\tWork\n",
            "notebook\t1\t2f6fed\tWork\nnotebook\t1\t2f6fed\tAgain\n",
        ] {
            let text = format!("crabby-notes-store\tv2\nnext-id\t2\n{bad}{NOTE}");
            assert!(parse_notes_store(&text).is_err(), "{bad:?}");
        }
        // CRLF is not the writer grammar (fields escape CR).
        let crlf = format!("crabby-notes-store\tv2\r\nnext-id\t2\r\n{NOTE}");
        assert!(parse_notes_store(&crlf).is_err());
    }

    #[test]
    fn proof155_clock_exact_writer_grammar() {
        let ok = "crabby-clock-alarms 1\nalarm 1 07:30 1111100 1 Wake up\n";
        assert!(parse_clock_alarms(ok, NOW, OFFSET).is_ok());
        for bad in [
            " crabby-clock-alarms 1\nalarm 1 07:30 1111100 1 Wake\n",
            "crabby-clock-alarms 1 \nalarm 1 07:30 1111100 1 Wake\n",
            "crabby-clock-alarms 1\r\nalarm 1 07:30 1111100 1 Wake\r\n",
            "crabby-clock-alarms 1\n alarm 1 07:30 1111100 1 Wake\n",
            "crabby-clock-alarms 1\nalarm 1 07:30 1111100 1 Wake \n",
            "crabby-clock-alarms 1\nalarm 1 07:30 1111100 1 \u{a0}Wake\n",
            "crabby-clock-alarms 1\nalarm 1 07:30 1111100 1 Wa\u{200b}ke\n",
            "crabby-clock-alarms 1\n\nalarm 1 07:30 1111100 1 Wake\n",
            "crabby-clock-alarms 1\nalarm 18446744073709551615 07:30 1111100 1 Wake\n",
        ] {
            assert!(parse_clock_alarms(bad, NOW, OFFSET).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_all_day_event_visible_through_its_day() {
        let text = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:All day\r\nDTSTART;VALUE=DATE:20261216\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        // 2026-12-16 12:00 UTC.
        let noon = 1_797_422_400i64;
        let s = parse_calendar_ics(text, noon, 0).unwrap();
        assert_eq!(s.upcoming.len(), 1, "all-day event vanished at noon");
        assert!(s.upcoming[0].all_day);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_ics_duplicate_fields_and_structure_refused() {
        // Duplicate SUMMARY/DTSTART: appended forged fields must
        // not hide/move the event. Union chief-call: main's
        // ambiguous-excluded (counted unresolved) is stricter
        // than proof12 first-wins, so neither title is shown.
        let ics = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Real\nDTSTART:20261220T120000Z\nSUMMARY:Forged\nDTSTART:20200101T120000Z\nEND:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(ics, 1_797_372_330, -300).unwrap();
        assert!(
            out.upcoming.is_empty(),
            "duplicate fields shown as an event: {out:?}"
        );
        assert_eq!(out.tz_unresolved, 1, "ambiguous event vanished: {out:?}");
        // Missing END:VCALENDAR / event outside calendar is not a calendar.
        assert!(parse_calendar_ics(
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:X\nDTSTART:20261220T120000Z\nEND:VEVENT\n",
            1_797_372_330,
            -300
        )
        .is_err());
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_card_title_strips_full_spoof_set() {
        // sanitize_card_title misses spoof chars other sanitisers
        // strip: ZWSP, deprecated format, ALM, variation selector,
        // tag chars, soft hyphen, Hangul filler.
        let raw = "Re\u{200b}al\u{206a}\u{061c}\u{fe0f}\u{e0041}\u{00ad}\u{115f}Title";
        assert_eq!(sanitize_card_title(raw, "x"), "RealTitle");
    }

    #[test]
    fn proof13_notes_and_clock_duplicate_ids_and_noncanonical_refused() {
        // Duplicate note id counted twice; signed/leading-zero
        // timestamps and a junk created field accepted.
        let notes = "crabby-notes-store\tv1\n\
            note\t1\t0\t1\t0\t0\tjunk\t+001700000000\t\tReal\n\
            note\t1\t0\t1\t0\t0\t1700000000\t1700000000\t\tForged twin\n";
        // Duplicate alarm id and non-canonical 7:5 / +01 id accepted.
        let clock =
            "crabby-clock-alarms 1\nalarm +01 7:5 1111111 1 Wake\nalarm 1 07:05 1111111 1 Twin\n";
        assert!(
            parse_notes_store(notes).is_err()
                && parse_clock_alarms(clock, 1_797_372_330, -300).is_err(),
            "notes={:?} clock={:?}",
            parse_notes_store(notes),
            parse_clock_alarms(clock, 1_797_372_330, -300)
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_notes_aux_records_and_archived_escapes_validated() {
        let base = "crabby-notes-store\tv1\nnote\t1\t-\t0\t0\t0\t100\t100\t\tTitle\n";
        for extra in [
            "next-id\tjunk\n",
            "next-id\t2\nnext-id\t3\n",
            "body\n",
            "note\t2\t-\t0\t1\t0\t100\t100\t\tBad\\qescape\n",
        ] {
            assert!(
                parse_notes_store(&format!("{base}{extra}")).is_err(),
                "{extra:?} accepted"
            );
        }
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    // Same clock as the existing calendar tests:
    // Tue 2026-12-15 17:05:30 at UTC-5.
    const NOW: i64 = 1_797_372_330;
    const OFFSET: i32 = -300;

    #[test]
    fn proof15_ics_valarm_fields_and_duplicate_status_do_not_make_event() {
        // Fields nested in a VALARM subcomponent are the
        // alarm's, not the event's: they must not supply a
        // summary/start for an event that has none.
        let alarm_only = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nBEGIN:VALARM\n\
            SUMMARY:Alarm title\nDTSTART:20261220T120000Z\nEND:VALARM\n\
            END:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(alarm_only, NOW, OFFSET);
        assert!(
            out.as_ref().map_or(true, |s| s.upcoming.is_empty()),
            "VALARM fields supplied an upcoming event: {out:?}"
        );
        // Nor may VALARM fields shadow/block the event's own
        // later fields.
        let shadowed = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nBEGIN:VALARM\n\
            SUMMARY:Alarm title\nDTSTART:20200101T120000Z\nEND:VALARM\n\
            SUMMARY:Real event\nDTSTART:20261220T120000Z\n\
            END:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(shadowed, NOW, OFFSET).expect("calendar");
        assert_eq!(out.upcoming.len(), 1, "real event lost: {out:?}");
        assert_eq!(out.upcoming[0].title, "Real event");
        // Duplicate STATUS: a later CANCELLED is conflicting
        // evidence, not a normal upcoming event (first-wins
        // must not hide the cancellation).
        let dup_status = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Maybe\n\
            DTSTART:20261220T120000Z\nSTATUS:CONFIRMED\nSTATUS:CANCELLED\n\
            END:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(dup_status, NOW, OFFSET);
        assert!(
            out.as_ref().map_or(true, |s| s.upcoming.is_empty()),
            "CONFIRMED-then-CANCELLED yielded a normal upcoming event: {out:?}"
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;
    const NOW: i64 = 1_797_372_330;
    const OFFSET: i32 = -300;

    #[test]
    fn proof16_ics_ended_or_invalid_dtend_not_upcoming() {
        // Started 30 min ago (inside the in-progress grace)
        // but already ended: not upcoming.
        let ended = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Done\n\
            DTSTART:20261215T213000Z\nDTEND:20261215T214500Z\nEND:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(ended, NOW, OFFSET).expect("calendar");
        assert!(out.upcoming.is_empty(), "ended event upcoming: {out:?}");
        // End before start is incoherent evidence: drop.
        let invalid = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Bad\n\
            DTSTART:20261220T120000Z\nDTEND:20261220T110000Z\nEND:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(invalid, NOW, OFFSET).expect("calendar");
        assert!(
            out.upcoming.is_empty(),
            "end-before-start upcoming: {out:?}"
        );
        // Duplicate DTEND is conflicting evidence: drop.
        let dup = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Dup\n\
            DTSTART:20261220T120000Z\nDTEND:20261220T130000Z\nDTEND:20261220T140000Z\n\
            END:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(dup, NOW, OFFSET).expect("calendar");
        assert!(out.upcoming.is_empty(), "duplicate DTEND upcoming: {out:?}");
        // A still-running event stays upcoming.
        let running = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Live\n\
            DTSTART:20261215T220000Z\nDTEND:20261215T233000Z\nEND:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(running, NOW, OFFSET).expect("calendar");
        assert_eq!(out.upcoming.len(), 1, "running event lost: {out:?}");
    }

    #[test]
    fn proof16_notes_store_next_id_and_coherence_validated() {
        let base = "crabby-notes-store\tv1\nnote\t1\t-\t0\t0\t0\t100\t100\t\tTitle\n";
        for extra in ["next-id\t1\n", "next-id\t0\n"] {
            assert!(
                parse_notes_store(&format!("{base}{extra}")).is_err(),
                "{extra:?} reissues a live id but loaded clean"
            );
        }
        assert!(parse_notes_store(&format!("{base}next-id\t2\n")).is_ok());
        // Notebook 0, created after updated, bad tag escape.
        for note in [
            "note\t2\t0\t0\t0\t0\t100\t100\t\tT\n",
            "note\t2\t-\t0\t0\t0\t200\t100\t\tT\n",
            "note\t2\t-\t0\t0\t0\t100\t100\tbad\\qtag\tT\n",
        ] {
            assert!(
                parse_notes_store(&format!("{base}{note}")).is_err(),
                "{note:?} loaded clean"
            );
        }
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    const NOW: i64 = 1_797_372_330;
    const OFFSET: i32 = -300;

    #[test]
    fn proof17_ics_duration_ended_duplicate_or_with_dtend_not_upcoming() {
        // Still running via DURATION: stays upcoming.
        let running = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Live\n\
            DTSTART:20261215T220000Z\nDURATION:PT1H\nEND:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(running, NOW, OFFSET).expect("calendar");
        assert_eq!(out.upcoming.len(), 1, "running event lost: {out:?}");
        // Started 35 min ago (inside the in-progress grace)
        // but its DURATION already elapsed: not upcoming.
        let ended = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Done\n\
            DTSTART:20261215T213000Z\nDURATION:PT1M\nEND:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(ended, NOW, OFFSET).expect("calendar");
        assert!(out.upcoming.is_empty(), "duration-ended upcoming: {out:?}");
        // Duplicate DURATION is conflicting evidence: drop.
        let dup = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Dup\n\
            DTSTART:20261220T120000Z\nDURATION:PT1H\nDURATION:PT2H\n\
            END:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(dup, NOW, OFFSET).expect("calendar");
        assert!(
            out.upcoming.is_empty(),
            "duplicate DURATION upcoming: {out:?}"
        );
        // DTEND and DURATION together are conflicting: drop.
        let both = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:Both\n\
            DTSTART:20261220T120000Z\nDTEND:20261220T130000Z\nDURATION:PT1H\n\
            END:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(both, NOW, OFFSET).expect("calendar");
        assert!(out.upcoming.is_empty(), "DTEND+DURATION upcoming: {out:?}");
    }

    #[test]
    fn proof17_ics_duplicate_uid_never_double_or_resurrected() {
        // A cancelled and a live event sharing one UID: the
        // cancellation must not be resurrected by its twin.
        let cancelled_twin = "BEGIN:VCALENDAR\n\
            BEGIN:VEVENT\nUID:proof17-shared\nSUMMARY:Gone\n\
            DTSTART:20261220T120000Z\nSTATUS:CANCELLED\nEND:VEVENT\n\
            BEGIN:VEVENT\nUID:proof17-shared\nSUMMARY:Gone\n\
            DTSTART:20261220T120000Z\nEND:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(cancelled_twin, NOW, OFFSET).expect("calendar");
        assert!(
            out.upcoming.is_empty(),
            "cancelled UID resurrected by live twin: {out:?}"
        );
        // Two live events sharing one UID are one event, not
        // two upcoming entries.
        let live_twins = "BEGIN:VCALENDAR\n\
            BEGIN:VEVENT\nUID:proof17-shared\nSUMMARY:Meet\n\
            DTSTART:20261220T120000Z\nEND:VEVENT\n\
            BEGIN:VEVENT\nUID:proof17-shared\nSUMMARY:Meet\n\
            DTSTART:20261220T120000Z\nEND:VEVENT\nEND:VCALENDAR\n";
        let out = parse_calendar_ics(live_twins, NOW, OFFSET).expect("calendar");
        assert!(
            out.upcoming.len() <= 1,
            "duplicate UID listed twice: {out:?}"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_notes_aux_records_are_validated() {
        // Auxiliary records were accepted with any payload:
        // a bad escape / duplicate notebook id hid in a file
        // reported as a clean notes store.
        let bad_escape = "crabby-notes-store\tv1\nbody\t1\tbad\\qescape\n";
        assert!(parse_notes_store(bad_escape).is_err());
        let dup_notebook = "crabby-notes-store\tv1\nnotebook\t1\t2563eb\tWork\n\
                            notebook\t1\t2563eb\tHome\n";
        assert!(parse_notes_store(dup_notebook).is_err());
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_ics_duplicate_rrule_drops_event() {
        let text = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Standup\r\nDTSTART:20261216T140000Z\r\nRRULE:\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let s = parse_calendar_ics(text, 1_797_372_330, -300).unwrap();
        assert!(
            s.upcoming.is_empty(),
            "duplicate RRULE listed as one-off: {:?}",
            s.upcoming.len()
        );
    }
    #[test]
    fn proof20_notes_dangling_or_duplicate_aux_refused() {
        let dangling = "crabby-notes-store\tv1\nnext-id\t2\nnote\t1\t-\t0\t0\t0\t1\t1\t\tTitle\nbody\t999\ttext\n";
        assert!(
            parse_notes_store(dangling).is_err(),
            "dangling body loaded clean"
        );
        let dup = "crabby-notes-store\tv1\nnext-id\t2\nnote\t1\t-\t0\t0\t0\t1\t1\t\tTitle\nbody\t1\tfirst\nbody\t1\tsecond\n";
        assert!(
            parse_notes_store(dup).is_err(),
            "duplicate body loaded clean"
        );
        let dangling_nb =
            "crabby-notes-store\tv1\nnext-id\t2\nnote\t1\t999\t0\t0\t0\t1\t1\t\tTitle\n";
        assert!(
            parse_notes_store(dangling_nb).is_err(),
            "dangling notebook loaded clean"
        );
    }
}
