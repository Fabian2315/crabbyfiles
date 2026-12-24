//! Leap-9 depth: timezone-database parsing (TZif binary
//! files per RFC 8536 and POSIX `TZ` rule strings, the two
//! formats a real tz database ships), iCalendar *import*
//! (unfolding, `VEVENT` parsing, text unescaping, busy/free
//! analysis — earlier leaps only exported alarms), schedule
//! optimisation (weighted interval scheduling, Moore–Hodgson
//! maximum on-time jobs, Smith's WSPT rule, preemptive EDF
//! simulation, focus-block packing, and CPM critical-path
//! analysis), and habit/focus analytics beyond streaks
//! (exponential-decay habit strength with forecasting,
//! weekday profiles, lapse/recovery analysis, and pomodoro
//! completion/interruption analytics).
//!
//! Everything is pure and deterministic: callers pass bytes,
//! text, and samples in; hostile inputs (oversized files,
//! truncated TZif blocks, unbalanced iCalendar components,
//! cyclic task graphs, non-finite floats) are refused or
//! capped instead of panicking, and every list result is
//! bounded. Honest limits: a TZif file is only as current as
//! the tzdata release that produced it; POSIX rules with a
//! DST name but no explicit start/end rules are refused
//! (the POSIX default is implementation-defined); iCalendar
//! `TZID` values are recorded but not resolved against a
//! timezone database here — floating and `TZID` times are
//! read at the caller-supplied fixed offset, while `Z`
//! times are exact UTC; habit strength is the common
//! exponential-smoothing heuristic, not a clinical measure.

use crate::leap6::{expand_rrule_window, parse_rrule, TimeInterval};
use crate::leap7::parse_iso_duration;
use crate::planner::CivilDate;
use crate::time::{civil_from_unix, days_in_month, is_leap_year, is_valid_date};

/// Largest TZif file accepted (real zone files are < 10 KiB).
pub const MAX_TZIF_BYTES: usize = 1024 * 1024;
/// Most transitions one TZif file may declare.
pub const MAX_TZIF_TRANSITIONS: usize = 4096;
/// Most local-time types one TZif file may declare.
pub const MAX_TZIF_TYPES: usize = 64;
/// Most leap-second records one TZif file may declare.
pub const MAX_TZIF_LEAPS: usize = 128;
/// Longest POSIX `TZ` string accepted.
pub const MAX_POSIX_TZ_CHARS: usize = 128;
/// Largest iCalendar text accepted.
pub const MAX_ICS_CHARS: usize = 512 * 1024;
/// Most `VEVENT`s one iCalendar import returns.
pub const MAX_ICS_EVENTS: usize = 512;
/// Longest unfolded iCalendar content line accepted.
pub const MAX_ICS_LINE_CHARS: usize = 8192;
/// Most jobs/tasks one scheduling optimisation accepts.
pub const MAX_SCHEDULE_JOBS: usize = 512;
/// Most habit days one analysis accepts.
pub const MAX_HABIT_DAYS: usize = 3660;
/// Most focus samples one analysis accepts.
pub const MAX_FOCUS_SAMPLES: usize = 10_000;

// ---------- TZif (RFC 8536) parsing ----------

/// One local-time type from a TZif file: a UTC offset
/// (seconds east, so historical LMT offsets keep their
/// sub-minute precision), a DST flag, and an abbreviation
/// such as `EST` or `+01`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzType {
    pub offset_secs: i32,
    pub is_dst: bool,
    pub abbrev: String,
}

/// One TZif transition: at `unix` the zone switches to the
/// type at `type_index` in [`TzifZone::types`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TzTransition {
    pub unix: i64,
    pub type_index: usize,
}

/// A parsed TZif zone file (versions 1–4). For version 2+
/// the 64-bit transition block is authoritative and the
/// POSIX `TZ` footer (when present) governs instants after
/// the last recorded transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzifZone {
    pub version: u8,
    pub transitions: Vec<TzTransition>,
    pub types: Vec<TzType>,
    /// `(transition unix, total correction seconds)` pairs.
    pub leap_seconds: Vec<(i64, i32)>,
    /// POSIX `TZ` footer string, version 2+ only.
    pub footer: Option<String>,
}

struct TzifCounts {
    isut: usize,
    isstd: usize,
    leap: usize,
    time: usize,
    typ: usize,
    chars: usize,
}

fn be_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn be_i32(bytes: &[u8], at: usize) -> Option<i32> {
    be_u32(bytes, at).map(|v| v as i32)
}

fn be_i64(bytes: &[u8], at: usize) -> Option<i64> {
    let b = bytes.get(at..at + 8)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(b);
    Some(i64::from_be_bytes(buf))
}

fn parse_tzif_header(bytes: &[u8], at: usize) -> Result<(u8, TzifCounts), String> {
    let head = bytes
        .get(at..at + 44)
        .ok_or("TZif file too short for a header")?;
    if &head[0..4] != b"TZif" {
        return Err("missing TZif magic".into());
    }
    if head[5..20].iter().any(|b| *b != 0) {
        return Err("TZif reserved header bytes are not zero".into());
    }
    let version = match head[4] {
        0 => 1,
        b'2' => 2,
        b'3' => 3,
        b'4' => 4,
        other => return Err(format!("unsupported TZif version byte {other}")),
    };
    let count = |i: usize| -> Result<usize, String> {
        let v = be_u32(head, 20 + i * 4).ok_or("truncated TZif counts")? as usize;
        Ok(v)
    };
    let counts = TzifCounts {
        isut: count(0)?,
        isstd: count(1)?,
        leap: count(2)?,
        time: count(3)?,
        typ: count(4)?,
        chars: count(5)?,
    };
    if counts.time > MAX_TZIF_TRANSITIONS
        || counts.typ == 0
        || counts.typ > MAX_TZIF_TYPES
        || counts.leap > MAX_TZIF_LEAPS
        || counts.chars > 4096
        || counts.isut > counts.typ
        || counts.isstd > counts.typ
    {
        return Err("TZif counts out of bounds".into());
    }
    Ok((version, counts))
}

/// Byte length of one TZif data block. `wide` selects the
/// 64-bit (version 2+) transition/leap records.
fn tzif_block_len(counts: &TzifCounts, wide: bool) -> Option<usize> {
    let t = if wide { 8 } else { 4 };
    let leap = if wide { 12 } else { 8 };
    counts
        .time
        .checked_mul(t + 1)?
        .checked_add(counts.typ.checked_mul(6)?)?
        .checked_add(counts.chars)?
        .checked_add(counts.leap.checked_mul(leap)?)?
        .checked_add(counts.isstd)?
        .checked_add(counts.isut)
}

fn parse_tzif_block(
    bytes: &[u8],
    at: usize,
    counts: &TzifCounts,
    wide: bool,
) -> Result<(Vec<TzTransition>, Vec<TzType>, Vec<(i64, i32)>), String> {
    let len = tzif_block_len(counts, wide).ok_or("TZif block size overflow")?;
    let block = bytes
        .get(at..at.checked_add(len).ok_or("TZif block overflow")?)
        .ok_or("truncated TZif data block")?;
    let tsize = if wide { 8 } else { 4 };
    let mut pos = 0usize;
    let mut times = Vec::with_capacity(counts.time);
    for _ in 0..counts.time {
        let v = if wide {
            be_i64(block, pos)
        } else {
            be_i32(block, pos).map(i64::from)
        }
        .ok_or("truncated TZif transitions")?;
        times.push(v);
        pos += tsize;
    }
    if times.windows(2).any(|w| w[0] >= w[1]) {
        return Err("TZif transitions are not strictly increasing".into());
    }
    let indices = block
        .get(pos..pos + counts.time)
        .ok_or("truncated TZif type indices")?;
    pos += counts.time;
    let mut raw_types = Vec::with_capacity(counts.typ);
    for _ in 0..counts.typ {
        let offset = be_i32(block, pos).ok_or("truncated TZif types")?;
        let is_dst = *block.get(pos + 4).ok_or("truncated TZif types")?;
        let abbr_at = *block.get(pos + 5).ok_or("truncated TZif types")? as usize;
        if !(-86_400..=86_400).contains(&offset) || is_dst > 1 || abbr_at >= counts.chars {
            return Err("TZif type record out of bounds".into());
        }
        raw_types.push((offset, is_dst == 1, abbr_at));
        pos += 6;
    }
    let abbrev_bytes = block
        .get(pos..pos + counts.chars)
        .ok_or("truncated TZif abbreviations")?;
    pos += counts.chars;
    let mut types = Vec::with_capacity(counts.typ);
    for (offset_secs, is_dst, abbr_at) in raw_types {
        let tail = &abbrev_bytes[abbr_at..];
        let end = tail
            .iter()
            .position(|b| *b == 0)
            .ok_or("unterminated TZif abbreviation")?;
        let abbrev = std::str::from_utf8(&tail[..end])
            .map_err(|_| "TZif abbreviation is not UTF-8")?
            .to_string();
        if abbrev.is_empty()
            || abbrev.chars().count() > 16
            || abbrev.chars().any(|c| c.is_control())
        {
            return Err("TZif abbreviation out of bounds".into());
        }
        types.push(TzType {
            offset_secs,
            is_dst,
            abbrev,
        });
    }
    let mut leaps = Vec::with_capacity(counts.leap);
    for _ in 0..counts.leap {
        let (when, correction) = if wide {
            (
                be_i64(block, pos).ok_or("truncated TZif leap records")?,
                be_i32(block, pos + 8).ok_or("truncated TZif leap records")?,
            )
        } else {
            (
                i64::from(be_i32(block, pos).ok_or("truncated TZif leap records")?),
                be_i32(block, pos + 4).ok_or("truncated TZif leap records")?,
            )
        };
        if correction.unsigned_abs() > 1024 {
            return Err("TZif leap correction out of bounds".into());
        }
        if let Some((prev_when, prev_corr)) = leaps.last() {
            // Leap records are strictly increasing and the
            // correction steps by exactly one second.
            if when <= *prev_when || (correction - prev_corr).unsigned_abs() != 1 {
                return Err("TZif leap records are not a unit-step sequence".into());
            }
        }
        leaps.push((when, correction));
        pos += if wide { 12 } else { 8 };
    }
    // std/wall and UT/local indicator arrays follow the leap
    // records; each byte must be 0 or 1.
    let indicators = block
        .get(pos..pos + counts.isstd + counts.isut)
        .ok_or("truncated TZif indicators")?;
    if indicators.iter().any(|b| *b > 1) {
        return Err("TZif indicator byte out of bounds".into());
    }
    let mut transitions = Vec::with_capacity(counts.time);
    for (unix, index) in times.into_iter().zip(indices.iter()) {
        let type_index = *index as usize;
        if type_index >= counts.typ {
            return Err("TZif transition references an unknown type".into());
        }
        transitions.push(TzTransition { unix, type_index });
    }
    Ok((transitions, types, leaps))
}

/// Parse a TZif zone file (the binary format under
/// `/usr/share/zoneinfo`). Version 2+ files carry a 32-bit
/// block first for compatibility; it is skipped after a
/// bounds check and the 64-bit block plus POSIX footer are
/// used. Trailing garbage after the final block/footer is
/// refused.
pub fn parse_tzif(bytes: &[u8]) -> Result<TzifZone, String> {
    if bytes.len() > MAX_TZIF_BYTES {
        return Err(format!("TZif file over the {MAX_TZIF_BYTES}-byte cap"));
    }
    let (version, counts) = parse_tzif_header(bytes, 0)?;
    if version == 1 {
        let len = tzif_block_len(&counts, false).ok_or("TZif block size overflow")?;
        if bytes.len() != 44 + len {
            return Err("TZif v1 file has trailing or missing bytes".into());
        }
        let (transitions, types, leap_seconds) = parse_tzif_block(bytes, 44, &counts, false)?;
        return Ok(TzifZone {
            version,
            transitions,
            types,
            leap_seconds,
            footer: None,
        });
    }
    let first_len = tzif_block_len(&counts, false).ok_or("TZif block size overflow")?;
    // Validate (but discard) the v1 block, then read the
    // second header and 64-bit block.
    let _ = parse_tzif_block(bytes, 44, &counts, false)?;
    let second_at = 44 + first_len;
    let (version2, counts2) = parse_tzif_header(bytes, second_at)?;
    if version2 != version {
        return Err("TZif second header version differs from the first".into());
    }
    let block_at = second_at + 44;
    let (transitions, types, leap_seconds) = parse_tzif_block(bytes, block_at, &counts2, true)?;
    let block_len = tzif_block_len(&counts2, true).ok_or("TZif block size overflow")?;
    let rest = &bytes[block_at + block_len..];
    let footer = if rest.is_empty() {
        None
    } else {
        // Footer is "\n<TZ string>\n" and may be just "\n\n".
        if rest.len() < 2 || rest[0] != b'\n' || rest[rest.len() - 1] != b'\n' {
            return Err("malformed TZif POSIX footer".into());
        }
        let inner = std::str::from_utf8(&rest[1..rest.len() - 1])
            .map_err(|_| "TZif footer is not UTF-8")?;
        if inner.is_empty() {
            None
        } else {
            // A footer we cannot parse would silently give
            // wrong future offsets; refuse the file instead.
            parse_posix_tz(inner)?;
            Some(inner.to_string())
        }
    };
    Ok(TzifZone {
        version,
        transitions,
        types,
        leap_seconds,
        footer,
    })
}

impl TzifZone {
    /// Whether the (public) fields form a zone the reader
    /// methods can trust: types present with sane offsets,
    /// transitions strictly increasing and referencing real
    /// types, footer parseable. A hand-built zone that fails
    /// this yields `None`/empty from the readers instead of
    /// a binary search over unsorted transitions inventing
    /// an offset (proof round 2).
    pub fn is_valid(&self) -> bool {
        // Mirror every parser bound, not just some: version,
        // abbreviation shape, and the leap-second unit-step
        // sequence were unchecked, so forged zones the
        // parser would refuse read as valid (proof 12).
        (1..=4).contains(&self.version)
            && !self.types.is_empty()
            && self.types.len() <= MAX_TZIF_TYPES
            && self.transitions.len() <= MAX_TZIF_TRANSITIONS
            && self.leap_seconds.len() <= MAX_TZIF_LEAPS
            && self.types.iter().all(|t| {
                (-86_400..=86_400).contains(&t.offset_secs)
                    && !t.abbrev.is_empty()
                    && t.abbrev.chars().count() <= 16
                    && !t.abbrev.chars().any(|c| c.is_control())
            })
            && self
                .transitions
                .iter()
                .all(|t| t.type_index < self.types.len())
            && self.transitions.windows(2).all(|w| w[0].unix < w[1].unix)
            && self
                .leap_seconds
                .iter()
                .all(|(_, corr)| corr.unsigned_abs() <= 1024)
            && self
                .leap_seconds
                .windows(2)
                .all(|w| w[0].0 < w[1].0 && (w[1].1 - w[0].1).unsigned_abs() == 1)
            && self
                .footer
                .as_deref()
                .map_or(true, |f| parse_posix_tz(f).is_ok())
    }

    /// The local-time type in effect at `unix`. Before the
    /// first transition the first standard-time type is
    /// used (the RFC 8536 reader guidance), falling back to
    /// the first type. After the last transition the POSIX
    /// footer rules take over when present.
    pub fn type_at(&self, unix: i64) -> Option<TzType> {
        if !self.is_valid() {
            return None;
        }
        // The footer governs after the last transition --
        // and at every instant when there are no recorded
        // transitions at all (proof round 13: a footer-only
        // zone read as standard time all July).
        let after_last = self
            .transitions
            .last()
            .map_or(true, |last| unix > last.unix);
        if after_last {
            {
                if let Some(footer) = &self.footer {
                    if let Ok(tz) = parse_posix_tz(footer) {
                        if let Some((offset_secs, is_dst, abbrev)) = posix_offset_at(&tz, unix) {
                            return Some(TzType {
                                offset_secs,
                                is_dst,
                                abbrev,
                            });
                        }
                    }
                }
            }
        }
        let idx = match self.transitions.binary_search_by_key(&unix, |t| t.unix) {
            Ok(i) => self.transitions[i].type_index,
            Err(0) => {
                return Some(
                    self.types
                        .iter()
                        .find(|t| !t.is_dst)
                        .unwrap_or(&self.types[0])
                        .clone(),
                );
            }
            Err(i) => self.transitions[i - 1].type_index,
        };
        self.types.get(idx).cloned()
    }

    /// UTC offset in seconds east of UTC at `unix`.
    pub fn offset_secs_at(&self, unix: i64) -> Option<i32> {
        self.type_at(unix).map(|t| t.offset_secs)
    }

    /// The first recorded transition strictly after `unix`,
    /// with the type it switches to. Footer-generated future
    /// transitions are not synthesised here; use
    /// [`posix_transitions_for_year`] for those.
    pub fn next_transition(&self, unix: i64) -> Option<(i64, TzType)> {
        if !self.is_valid() {
            return None;
        }
        let i = self.transitions.partition_point(|t| t.unix <= unix);
        let t = self.transitions.get(i)?;
        Some((t.unix, self.types.get(t.type_index)?.clone()))
    }

    /// Recorded transitions in `[from_unix, to_unix)`,
    /// oldest first.
    pub fn transitions_between(&self, from_unix: i64, to_unix: i64) -> Vec<(i64, TzType)> {
        if from_unix >= to_unix || !self.is_valid() {
            return Vec::new();
        }
        self.transitions
            .iter()
            .filter(|t| t.unix >= from_unix && t.unix < to_unix)
            .filter_map(|t| Some((t.unix, self.types.get(t.type_index)?.clone())))
            .collect()
    }

    /// Distinct UTC offsets this zone ever uses, sorted.
    /// Footer offsets count: a footer-only zone's DST
    /// offset is a real offset of the zone (proof 13).
    pub fn distinct_offsets(&self) -> Vec<i32> {
        if !self.is_valid() {
            return Vec::new();
        }
        let mut offsets: Vec<i32> = self.types.iter().map(|t| t.offset_secs).collect();
        if let Some(footer) = &self.footer {
            if let Ok(tz) = parse_posix_tz(footer) {
                offsets.push(tz.std_offset_secs);
                if let Some(dst) = &tz.dst {
                    offsets.push(dst.offset_secs);
                }
            }
        }
        offsets.sort_unstable();
        offsets.dedup();
        offsets
    }
}

/// How a naive local wall-clock reading resolves in a zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalTimeResolution {
    /// Exactly one instant has this wall-clock reading.
    Unique(i64),
    /// The reading occurs twice (autumn fold); both
    /// instants, earliest first.
    Ambiguous(i64, i64),
    /// The reading never occurs (spring gap). `transition`
    /// is the instant clocks jump over it, when known.
    Gap { transition: Option<i64> },
}

/// Resolve a naive local date-time (`date` plus
/// `secs_of_day`, 0..86400) against a parsed TZif zone by
/// testing every distinct offset the zone uses (plus the
/// footer offsets) for self-consistency.
pub fn resolve_local_tzif(
    zone: &TzifZone,
    date: CivilDate,
    secs_of_day: i64,
) -> Option<LocalTimeResolution> {
    if !(0..86_400).contains(&secs_of_day) || !date.is_valid() || !zone.is_valid() {
        // An invalid hand-built date must not resolve as the
        // epoch (CivilDate::to_days falls back to 0).
        return None;
    }
    let naive = date
        .to_days()
        .checked_mul(86_400)?
        .checked_add(secs_of_day)?;
    let mut offsets = zone.distinct_offsets();
    if let Some(footer) = &zone.footer {
        if let Ok(tz) = parse_posix_tz(footer) {
            offsets.push(tz.std_offset_secs);
            if let Some(dst) = &tz.dst {
                offsets.push(dst.offset_secs);
            }
        }
    }
    offsets.sort_unstable();
    offsets.dedup();
    let mut hits: Vec<i64> = Vec::new();
    for offset in offsets {
        if let Some(candidate) = naive.checked_sub(i64::from(offset)) {
            if zone.offset_secs_at(candidate) == Some(offset) {
                hits.push(candidate);
            }
        }
    }
    hits.sort_unstable();
    hits.dedup();
    match hits.len() {
        1 => Some(LocalTimeResolution::Unique(hits[0])),
        2.. => Some(LocalTimeResolution::Ambiguous(
            hits[0],
            hits[hits.len() - 1],
        )),
        _ => {
            // Find the transition whose jump skips this
            // reading: local time just before it is below the
            // reading and just at it is above.
            let mut transition = None;
            for t in &zone.transitions {
                // Checked throughout: a hostile transition near
                // i64::MIN/MAX must be skipped, not overflow.
                let Some(before_unix) = t.unix.checked_sub(1) else {
                    continue;
                };
                if let (Some(before), Some(after)) = (
                    zone.offset_secs_at(before_unix),
                    zone.offset_secs_at(t.unix),
                ) {
                    let (Some(local_before), Some(local_after)) = (
                        before_unix.checked_add(i64::from(before)),
                        t.unix.checked_add(i64::from(after)),
                    ) else {
                        continue;
                    };
                    if local_before < naive && naive < local_after {
                        transition = Some(t.unix);
                        break;
                    }
                }
            }
            if transition.is_none() {
                // Footer-generated gap (after the last recorded
                // transition): search the POSIX rule's switch
                // instants around the requested year too.
                if let Some(footer) = &zone.footer {
                    if let Ok(tz) = parse_posix_tz(footer) {
                        'outer: for y in (date.year - 1)..=(date.year + 1) {
                            for (t, _) in posix_transitions_for_year(&tz, y) {
                                let Some(before_unix) = t.checked_sub(1) else {
                                    continue;
                                };
                                if let (Some(before), Some(after)) =
                                    (zone.offset_secs_at(before_unix), zone.offset_secs_at(t))
                                {
                                    let (Some(local_before), Some(local_after)) = (
                                        before_unix.checked_add(i64::from(before)),
                                        t.checked_add(i64::from(after)),
                                    ) else {
                                        continue;
                                    };
                                    if local_before < naive && naive < local_after {
                                        transition = Some(t);
                                        break 'outer;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Some(LocalTimeResolution::Gap { transition })
        }
    }
}

// ---------- POSIX TZ rule strings ----------

/// One POSIX DST switch rule: the day it fires and the
/// local wall-clock second of day (default 02:00; version-3
/// strings may use negative or >24h values, kept here as a
/// signed second count in -167h..=167h).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PosixRule {
    pub day: PosixRuleDay,
    pub secs_of_day: i32,
}

/// The day a [`PosixRule`] fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PosixRuleDay {
    /// `Jn`: Julian day 1..=365, never counting Feb 29
    /// (so J60 is always March 1).
    JulianNoLeap(u16),
    /// `n`: zero-based day of year 0..=365, counting Feb 29.
    ZeroBasedDay(u16),
    /// `Mm.w.d`: month 1..=12, week 1..=5 (5 = last),
    /// weekday 0=Sunday..6=Saturday.
    MonthWeekDay { month: u32, week: u32, weekday: u32 },
}

/// The DST half of a POSIX `TZ` string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PosixDst {
    pub name: String,
    /// Seconds east of UTC while DST is in effect.
    pub offset_secs: i32,
    /// When DST starts (wall time read in standard offset).
    pub start: PosixRule,
    /// When DST ends (wall time read in DST offset).
    pub end: PosixRule,
}

impl PosixTz {
    /// Whether the (public) fields form a rule the evaluator
    /// can trust: names of at least 3 characters from the
    /// POSIX name alphabet, offsets within +/-24h, DST
    /// offset different from standard (an equal offset would
    /// flip the DST flag without moving the clock), rule
    /// days in range, and rule times within +/-167h. The
    /// parser enforces all of this; hand-built values that
    /// fail yield `None`/empty from the evaluators instead
    /// of transitions in the wrong year or offsets of
    /// `i32::MIN` seconds (proof round 2).
    pub fn is_valid(&self) -> bool {
        fn name_ok(name: &str) -> bool {
            name.chars().count() >= 3
                && name.chars().count() <= 64
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-')
        }
        fn rule_ok(rule: &PosixRule) -> bool {
            (-167 * 3600..=167 * 3600).contains(&rule.secs_of_day)
                && match rule.day {
                    PosixRuleDay::JulianNoLeap(n) => (1..=365).contains(&n),
                    PosixRuleDay::ZeroBasedDay(n) => n <= 365,
                    PosixRuleDay::MonthWeekDay {
                        month,
                        week,
                        weekday,
                    } => (1..=12).contains(&month) && (1..=5).contains(&week) && weekday <= 6,
                }
        }
        name_ok(&self.std_name)
            && (-86_400..=86_400).contains(&self.std_offset_secs)
            && self.dst.as_ref().map_or(true, |dst| {
                name_ok(&dst.name)
                    && (-86_400..=86_400).contains(&dst.offset_secs)
                    && dst.offset_secs != self.std_offset_secs
                    && rule_ok(&dst.start)
                    && rule_ok(&dst.end)
            })
    }
}

/// A parsed POSIX `TZ` string such as
/// `EST5EDT,M3.2.0,M11.1.0` or `<+01>-1<+02>,M3.5.0,M10.5.0/3`.
/// Offsets are stored as seconds *east* of UTC; the POSIX
/// text form is inverted (`EST5` means UTC-5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PosixTz {
    pub std_name: String,
    pub std_offset_secs: i32,
    pub dst: Option<PosixDst>,
}

struct TzParser<'a> {
    chars: Vec<char>,
    pos: usize,
    _text: &'a str,
}

impl TzParser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn name(&mut self) -> Result<String, String> {
        if self.peek() == Some('<') {
            self.pos += 1;
            let start = self.pos;
            while let Some(c) = self.peek() {
                if c == '>' {
                    break;
                }
                if !(c.is_ascii_alphanumeric() || c == '+' || c == '-') {
                    return Err("invalid character in <...> TZ name".into());
                }
                self.pos += 1;
            }
            if self.peek() != Some('>') || !(3..=64).contains(&(self.pos - start)) {
                return Err("TZ <...> name needs 3..=64 characters".into());
            }
            let name: String = self.chars[start..self.pos].iter().collect();
            self.pos += 1;
            Ok(name)
        } else {
            let start = self.pos;
            while matches!(self.peek(), Some(c) if c.is_ascii_alphabetic()) {
                self.pos += 1;
            }
            if !(3..=64).contains(&(self.pos - start)) {
                return Err("TZ name needs 3..=64 letters".into());
            }
            Ok(self.chars[start..self.pos].iter().collect())
        }
    }

    fn number(&mut self, max_digits: usize) -> Result<i64, String> {
        let start = self.pos;
        let mut value: i64 = 0;
        while self.pos - start < max_digits {
            match self.peek() {
                Some(c) if c.is_ascii_digit() => {
                    value = value * 10 + i64::from(c as u32 - '0' as u32);
                    self.pos += 1;
                }
                _ => break,
            }
        }
        if self.pos == start {
            return Err("expected a number in TZ string".into());
        }
        Ok(value)
    }

    /// `hh[:mm[:ss]]` with optional sign; returns signed
    /// seconds. `max_hours` bounds the hour field.
    fn hms(&mut self, max_hours: i64) -> Result<i32, String> {
        let sign = match self.peek() {
            Some('-') => {
                self.pos += 1;
                -1i64
            }
            Some('+') => {
                self.pos += 1;
                1
            }
            _ => 1,
        };
        let hours = self.number(3)?;
        if hours > max_hours {
            return Err("TZ hour field out of range".into());
        }
        let mut total = hours * 3600;
        for unit in [60i64, 1] {
            if self.peek() == Some(':') {
                self.pos += 1;
                let part = self.number(2)?;
                if part > 59 {
                    return Err("TZ minute/second field out of range".into());
                }
                total += part * unit;
            } else {
                break;
            }
        }
        Ok((sign * total) as i32)
    }

    fn rule(&mut self) -> Result<PosixRule, String> {
        let day = match self.peek() {
            Some('J') => {
                self.pos += 1;
                let n = self.number(3)?;
                if !(1..=365).contains(&n) {
                    return Err("Julian TZ rule day out of range".into());
                }
                PosixRuleDay::JulianNoLeap(n as u16)
            }
            Some('M') => {
                self.pos += 1;
                let month = self.number(2)?;
                if self.peek() != Some('.') {
                    return Err("expected '.' in Mm.w.d TZ rule".into());
                }
                self.pos += 1;
                let week = self.number(1)?;
                if self.peek() != Some('.') {
                    return Err("expected '.' in Mm.w.d TZ rule".into());
                }
                self.pos += 1;
                let weekday = self.number(1)?;
                if !(1..=12).contains(&month) || !(1..=5).contains(&week) || weekday > 6 {
                    return Err("Mm.w.d TZ rule out of range".into());
                }
                PosixRuleDay::MonthWeekDay {
                    month: month as u32,
                    week: week as u32,
                    weekday: weekday as u32,
                }
            }
            Some(c) if c.is_ascii_digit() => {
                let n = self.number(3)?;
                if n > 365 {
                    return Err("zero-based TZ rule day out of range".into());
                }
                PosixRuleDay::ZeroBasedDay(n as u16)
            }
            _ => return Err("expected a DST rule day in TZ string".into()),
        };
        let secs_of_day = if self.peek() == Some('/') {
            self.pos += 1;
            self.hms(167)?
        } else {
            2 * 3600
        };
        Ok(PosixRule { day, secs_of_day })
    }
}

/// Parse a POSIX `TZ` string. A DST name without explicit
/// `,start,end` rules is refused: POSIX leaves the default
/// rules implementation-defined, and guessing US rules for
/// a southern-hemisphere zone would be silently wrong.
pub fn parse_posix_tz(text: &str) -> Result<PosixTz, String> {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > MAX_POSIX_TZ_CHARS {
        return Err("POSIX TZ string empty or over the length cap".into());
    }
    if text.chars().any(|c| c.is_control() || c == ' ') {
        return Err("POSIX TZ string contains spaces or controls".into());
    }
    let mut p = TzParser {
        chars: text.chars().collect(),
        pos: 0,
        _text: text,
    };
    let std_name = p.name()?;
    // POSIX offsets are what you add to local time to get
    // UTC, so east-of-UTC is the negation.
    let std_offset_secs = -p.hms(24)?;
    if !(-86_400..=86_400).contains(&std_offset_secs) {
        return Err("standard offset out of range".into());
    }
    if p.peek().is_none() {
        return Ok(PosixTz {
            std_name,
            std_offset_secs,
            dst: None,
        });
    }
    let dst_name = p.name()?;
    let dst_offset_secs = match p.peek() {
        Some(',') => std_offset_secs + 3600,
        _ => -p.hms(24)?,
    };
    if p.peek() != Some(',') {
        return Err("DST TZ name without explicit start,end rules".into());
    }
    p.pos += 1;
    let start = p.rule()?;
    if p.peek() != Some(',') {
        return Err("expected ',' between TZ DST rules".into());
    }
    p.pos += 1;
    let end = p.rule()?;
    if p.peek().is_some() {
        return Err("trailing characters in POSIX TZ string".into());
    }
    if !(-86_400..=86_400).contains(&dst_offset_secs) {
        return Err("DST offset out of range".into());
    }
    if dst_offset_secs == std_offset_secs {
        return Err("DST offset equals standard offset".into());
    }
    if !(-167 * 3600..=167 * 3600).contains(&start.secs_of_day)
        || !(-167 * 3600..=167 * 3600).contains(&end.secs_of_day)
    {
        return Err("DST rule time out of range".into());
    }
    Ok(PosixTz {
        std_name,
        std_offset_secs,
        dst: Some(PosixDst {
            name: dst_name,
            offset_secs: dst_offset_secs,
            start,
            end,
        }),
    })
}

/// The calendar date a rule fires on in `year`.
fn posix_rule_date(day: PosixRuleDay, year: i64) -> Option<CivilDate> {
    match day {
        PosixRuleDay::JulianNoLeap(n) => {
            // J59 = Feb 28, J60 = Mar 1 in every year.
            let jan1 = CivilDate::new(year, 1, 1)?;
            let skip = if is_leap_year(year) && n >= 60 { 1 } else { 0 };
            jan1.add_days(i64::from(n) - 1 + skip)
        }
        PosixRuleDay::ZeroBasedDay(n) => CivilDate::new(year, 1, 1)?.add_days(i64::from(n)),
        PosixRuleDay::MonthWeekDay {
            month,
            week,
            weekday,
        } => {
            let first = CivilDate::new(year, month, 1)?;
            let lead = (weekday + 7 - first.weekday()) % 7;
            let mut day_num = 1 + lead + (week - 1) * 7;
            if day_num > days_in_month(year, month) {
                day_num -= 7;
            }
            CivilDate::new(year, month, day_num)
        }
    }
}

/// The two DST switch instants a POSIX rule pair generates
/// in `year`, as `(unix, is_dst_after)` sorted by instant.
/// Empty for a fixed-offset zone. Southern-hemisphere
/// zones (start month after end month) naturally produce
/// the end switch before the start switch within a year.
pub fn posix_transitions_for_year(tz: &PosixTz, year: i64) -> Vec<(i64, bool)> {
    if !tz.is_valid() {
        return Vec::new();
    }
    let Some(dst) = &tz.dst else {
        return Vec::new();
    };
    let instant = |rule: PosixRule, offset_before: i32| -> Option<i64> {
        let date = posix_rule_date(rule.day, year)?;
        date.to_days()
            .checked_mul(86_400)?
            .checked_add(i64::from(rule.secs_of_day))?
            .checked_sub(i64::from(offset_before))
    };
    let mut out = Vec::with_capacity(2);
    if let Some(t) = instant(dst.start, tz.std_offset_secs) {
        out.push((t, true));
    }
    if let Some(t) = instant(dst.end, dst.offset_secs) {
        out.push((t, false));
    }
    out.sort_unstable();
    out
}

/// Offset, DST flag, and abbreviation a POSIX `TZ` rule
/// gives at `unix`. Switches from the neighbouring years
/// are considered so January in a southern-hemisphere zone
/// (DST started the previous October) resolves correctly.
pub fn posix_offset_at(tz: &PosixTz, unix: i64) -> Option<(i32, bool, String)> {
    if !tz.is_valid() {
        return None;
    }
    let Some(dst) = &tz.dst else {
        return Some((tz.std_offset_secs, false, tz.std_name.clone()));
    };
    let year = civil_from_unix(unix, 0).year;
    if !(-9999..=9999).contains(&year) {
        return None;
    }
    let mut latest: Option<(i64, bool)> = None;
    for y in [year - 1, year, year + 1] {
        for (t, is_dst) in posix_transitions_for_year(tz, y) {
            if t <= unix && latest.map_or(true, |(best, _)| t > best) {
                latest = Some((t, is_dst));
            }
        }
    }
    match latest {
        Some((_, true)) => Some((dst.offset_secs, true, dst.name.clone())),
        _ => Some((tz.std_offset_secs, false, tz.std_name.clone())),
    }
}

/// Whole days of DST a POSIX rule produces in `year`
/// (0 for fixed zones), measured between the year's switch
/// instants; for southern zones this counts the two partial
/// periods inside the calendar year.
pub fn posix_dst_days_in_year(tz: &PosixTz, year: i64) -> Option<f64> {
    if !tz.is_valid() {
        return None;
    }
    if tz.dst.is_none() {
        return Some(0.0);
    }
    let jan1 = CivilDate::new(year, 1, 1)?.to_days().checked_mul(86_400)?;
    let next = CivilDate::new(year + 1, 1, 1)?
        .to_days()
        .checked_mul(86_400)?;
    let mut points = vec![jan1];
    for y in [year - 1, year, year + 1] {
        for (t, _) in posix_transitions_for_year(tz, y) {
            if t > jan1 && t < next {
                points.push(t);
            }
        }
    }
    points.push(next);
    points.sort_unstable();
    points.dedup();
    let mut dst_secs = 0i64;
    for w in points.windows(2) {
        if let Some((_, is_dst, _)) = posix_offset_at(tz, w[0]) {
            if is_dst {
                dst_secs += w[1] - w[0];
            }
        }
    }
    Some(dst_secs as f64 / 86_400.0)
}

// ---------- iCalendar import (RFC 5545 subset) ----------

/// One imported `VEVENT`. Times are Unix seconds; `Z`
/// values are exact UTC, floating/`TZID` values were read
/// at the import's fixed offset (the `TZID` is kept in
/// `dtstart_tzid` so a caller with a tz database can
/// re-resolve). All-day events start at local midnight of
/// the import offset and have `dtstart_is_date` set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcsEvent {
    pub uid: Option<String>,
    pub summary: String,
    pub description: Option<String>,
    pub location: Option<String>,
    pub dtstart_unix: i64,
    pub dtstart_is_date: bool,
    pub dtstart_tzid: Option<String>,
    pub dtend_unix: Option<i64>,
    pub duration_secs: Option<i64>,
    /// Raw `RRULE` value, expandable with
    /// [`crate::leap6::expand_rrule`] via
    /// [`ics_event_occurrences`].
    pub rrule: Option<String>,
    pub exdates: Vec<i64>,
    pub status: Option<String>,
    pub sequence: Option<u32>,
}

impl IcsEvent {
    /// Length of one occurrence: `DTEND - DTSTART`, else
    /// `DURATION`, else one day for all-day events and zero
    /// for instantaneous ones (RFC 5545 defaults).
    pub fn occurrence_len_secs(&self) -> i64 {
        if let Some(end) = self.dtend_unix {
            // Saturating: a hand-built end/start pair at the
            // i64 extremes must not overflow.
            return end.saturating_sub(self.dtstart_unix).max(0);
        }
        if let Some(d) = self.duration_secs {
            return d.max(0);
        }
        if self.dtstart_is_date {
            86_400
        } else {
            0
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.status
            .as_deref()
            .map_or(false, |s| s.eq_ignore_ascii_case("CANCELLED"))
    }
}

/// A parsed iCalendar object.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IcsCalendar {
    pub prodid: Option<String>,
    pub version: Option<String>,
    pub events: Vec<IcsEvent>,
    /// `TZID`s of any `VTIMEZONE` components, in file order.
    pub timezone_ids: Vec<String>,
    /// Components skipped: non-event components plus events
    /// too malformed to keep (missing/bad `DTSTART`).
    pub skipped_components: usize,
}

/// Unescape an RFC 5545 TEXT value (`\\n`, `\\,`, `\\;`,
/// `\\\\`); unknown escapes keep the escaped character.
pub fn ics_unescape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Escape a string as an RFC 5545 TEXT value. Control
/// characters other than tab are dropped: a raw CR, NUL or
/// escape byte in the output would break the content-line
/// structure (or smuggle a fake property) when the text is
/// embedded in a calendar.
pub fn ics_escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push('\t'),
            c if c.is_control() => {}
            other => out.push(other),
        }
    }
    out
}

/// Fold one content line to the RFC 5545 75-octet limit
/// (continuation lines start with a space), never splitting
/// a UTF-8 character. Lines are joined with CRLF.
pub fn ics_fold_line(line: &str) -> String {
    let mut out = String::new();
    let mut col = 0usize;
    // A caller-supplied CR/LF would end the content line
    // early and let the remainder pose as a new property;
    // fold only a single logical line.
    for c in line.chars().filter(|c| *c != '\r' && *c != '\n') {
        let w = c.len_utf8();
        if col + w > 75 {
            out.push_str("\r\n ");
            col = 1;
        }
        out.push(c);
        col += w;
    }
    out
}

fn unfold_ics(text: &str) -> Result<Vec<String>, String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(rest) = raw.strip_prefix([' ', '\t']) {
            match lines.last_mut() {
                Some(prev) => prev.push_str(rest),
                None => return Err("iCalendar starts with a folded continuation".into()),
            }
        } else if !raw.is_empty() {
            lines.push(raw.to_string());
        }
        if lines.last().map_or(0, |l| l.chars().count()) > MAX_ICS_LINE_CHARS {
            return Err("iCalendar content line over the length cap".into());
        }
    }
    Ok(lines)
}

/// Split `NAME;PARAM=value;PARAM2="a:b":value` into the
/// upper-cased name, parameters, and raw value. Colons and
/// semicolons inside quoted parameter values do not split.
/// A parameter without `=`, an unterminated quote, or a
/// malformed group prefix makes the line malformed (`None`)
/// instead of being silently dropped (proof round 2).
fn split_ics_line(line: &str) -> Option<(String, Vec<(String, String)>, String)> {
    let mut in_quotes = false;
    let mut split_at = None;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                split_at = Some(i);
                break;
            }
            _ => {}
        }
    }
    if in_quotes {
        return None;
    }
    let split_at = split_at?;
    let (head, value) = line.split_at(split_at);
    let value = &value[1..];
    // Split the head on semicolons outside quotes.
    let mut parts: Vec<&str> = Vec::new();
    let mut in_quotes = false;
    let mut last = 0usize;
    for (i, c) in head.char_indices() {
        match c {
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                parts.push(&head[last..i]);
                last = i + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return None;
    }
    parts.push(&head[last..]);
    let raw_name = parts.first()?.trim();
    // Strip a group prefix (`home.SUMMARY`); both halves
    // must be well-formed names.
    let name = match raw_name.split_once('.') {
        Some((group, rest)) => {
            if group.is_empty()
                || !group.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                || rest.contains('.')
            {
                return None;
            }
            rest
        }
        None => raw_name,
    }
    .to_ascii_uppercase();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return None;
    }
    let mut params = Vec::new();
    for part in &parts[1..] {
        let (k, v) = part.split_once('=')?;
        let k = k.trim().to_ascii_uppercase();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return None;
        }
        let v = v.trim();
        // A quoted value must be quoted as a whole; stray
        // quotes are malformed, not decoration to trim.
        let v = if v.starts_with('"') || v.ends_with('"') {
            let inner = v.strip_prefix('"')?.strip_suffix('"')?;
            if inner.contains('"') {
                return None;
            }
            inner
        } else {
            v
        };
        params.push((k, v.to_string()));
    }
    Some((name, params, value.to_string()))
}

fn parse_ics_datetime(
    value: &str,
    params: &[(String, String)],
    default_offset_min: i32,
) -> Option<(i64, bool, Option<String>)> {
    let value = value.trim();
    let tzid = params
        .iter()
        .find(|(k, _)| k == "TZID")
        .map(|(_, v)| v.clone());
    if params.iter().filter(|(k, _)| k == "TZID").count() > 1
        || params.iter().filter(|(k, _)| k == "VALUE").count() > 1
    {
        return None; // duplicated parameter
    }
    // VALUE, when present, must agree with the value shape;
    // other value types are not date-times at all.
    let value_kind = params
        .iter()
        .find(|(k, _)| k == "VALUE")
        .map(|(_, v)| v.to_ascii_uppercase());
    match value_kind.as_deref() {
        None => {}
        Some("DATE") if value.len() == 8 => {}
        Some("DATE-TIME") if value.len() != 8 => {}
        Some(_) => return None,
    }
    let digits = |s: &str| -> Option<Vec<u32>> {
        s.chars()
            .map(|c| c.to_digit(10))
            .collect::<Option<Vec<u32>>>()
    };
    let num = |d: &[u32]| d.iter().fold(0i64, |a, x| a * 10 + i64::from(*x));
    if value.len() == 8 {
        if tzid.is_some() {
            return None; // an all-day DATE carries no TZID
        }
        let d = digits(value)?;
        let (y, m, day) = (num(&d[0..4]), num(&d[4..6]) as u32, num(&d[6..8]) as u32);
        if !is_valid_date(y, m, day) {
            return None;
        }
        let date = CivilDate::new(y, m, day)?;
        let unix = date
            .to_days()
            .checked_mul(86_400)?
            .checked_sub(i64::from(default_offset_min) * 60)?;
        return Some((unix, true, tzid));
    }
    let (body, is_utc) = match value.strip_suffix(['Z', 'z']) {
        Some(b) => (b, true),
        None => (value, false),
    };
    if is_utc && tzid.is_some() {
        return None; // TZID must not accompany a UTC value
    }
    let (date_part, time_part) = body.split_once(['T', 't'])?;
    if date_part.len() != 8 || time_part.len() != 6 {
        return None;
    }
    let dd = digits(date_part)?;
    let td = digits(time_part)?;
    let (y, m, day) = (num(&dd[0..4]), num(&dd[4..6]) as u32, num(&dd[6..8]) as u32);
    let (hh, mm, ss) = (num(&td[0..2]), num(&td[2..4]), num(&td[4..6]));
    // Second 60 is a leap second: only 23:59:60 can be
    // one, and only on Jun 30 / Dec 31, the month ends
    // that can carry one. `12:00:60` (or Jun 15 23:59:60)
    // used to clamp silently to :59 and keep the event.
    if !is_valid_date(y, m, day)
        || hh > 23
        || mm > 59
        || ss > 60
        || (ss == 60 && !(hh == 23 && mm == 59 && matches!((m, day), (6, 30) | (12, 31))))
    {
        return None;
    }
    let date = CivilDate::new(y, m, day)?;
    let offset_min = if is_utc { 0 } else { default_offset_min };
    let unix = date
        .to_days()
        .checked_mul(86_400)?
        .checked_add(hh * 3600 + mm * 60 + ss.min(59))?
        .checked_sub(i64::from(offset_min) * 60)?;
    Some((unix, false, if is_utc { None } else { tzid }))
}

/// Parse an iCalendar text. Structural problems (no
/// `VCALENDAR`, unbalanced `BEGIN`/`END`, oversized input,
/// content outside the calendar, a malformed content line,
/// `VEVENT`/`VTIMEZONE` nested anywhere but directly in
/// `VCALENDAR`) are errors; individual malformed events
/// and non-event components are skipped and counted. An
/// event is malformed when a singleton property
/// (`UID`/`SUMMARY`/`DTSTART`/...) repeats, when a typed
/// property value does not parse, when both `DTEND` and
/// `DURATION` appear, or when `DTEND`/`EXDATE` value types
/// disagree with `DTSTART` -- proof round 2: these used to
/// overwrite or silently drop, so a second `DTSTART` (or an
/// invalid one after a valid one) quietly moved the event.
/// `default_offset_min` reads floating and `TZID`
/// date-times (see [`IcsEvent`]).
pub fn parse_ics(text: &str, default_offset_min: i32) -> Result<IcsCalendar, String> {
    if text.chars().count() > MAX_ICS_CHARS {
        return Err(format!("iCalendar text over the {MAX_ICS_CHARS}-char cap"));
    }
    if !(-720..=840).contains(&default_offset_min) {
        return Err("default offset out of range".into());
    }
    let lines = unfold_ics(text)?;
    let mut cal = IcsCalendar::default();
    let mut stack: Vec<String> = Vec::new();
    let mut saw_calendar = false;
    let mut calendar_closed = false;
    // Current VEVENT under construction plus its DTSTART.
    let mut event: Option<IcsEvent> = None;
    let mut event_has_start = false;
    let mut event_malformed = false;
    let mut event_seen: Vec<&'static str> = Vec::new();
    let mut event_dtend_is_date: Option<bool> = None;
    let mut event_exdate_is_date: Option<bool> = None;
    let mut in_vtimezone = false;
    for line in &lines {
        let Some((name, params, value)) = split_ics_line(line) else {
            return Err("malformed iCalendar content line".into());
        };
        match name.as_str() {
            "BEGIN" => {
                let comp = value.trim().to_ascii_uppercase();
                if comp.is_empty() || !comp.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                    return Err("malformed iCalendar component name".into());
                }
                if comp == "VCALENDAR" {
                    if saw_calendar || !stack.is_empty() {
                        return Err("nested or repeated VCALENDAR".into());
                    }
                    saw_calendar = true;
                } else if stack.is_empty() {
                    return Err("iCalendar component outside VCALENDAR".into());
                }
                if (comp == "VEVENT" || comp == "VTIMEZONE")
                    && stack.last().map(String::as_str) != Some("VCALENDAR")
                {
                    // A VEVENT nested in a VEVENT used to merge
                    // its properties into the outer event.
                    return Err(format!("{comp} nested outside VCALENDAR level"));
                }
                if stack.len() >= 8 {
                    return Err("iCalendar components nested too deeply".into());
                }
                if comp == "VEVENT" {
                    event = Some(IcsEvent {
                        uid: None,
                        summary: String::new(),
                        description: None,
                        location: None,
                        dtstart_unix: 0,
                        dtstart_is_date: false,
                        dtstart_tzid: None,
                        dtend_unix: None,
                        duration_secs: None,
                        rrule: None,
                        exdates: Vec::new(),
                        status: None,
                        sequence: None,
                    });
                    event_has_start = false;
                    event_malformed = false;
                    event_seen.clear();
                    event_dtend_is_date = None;
                    event_exdate_is_date = None;
                } else if comp == "VTIMEZONE" {
                    in_vtimezone = true;
                }
                stack.push(comp);
            }
            "END" => {
                let comp = value.trim().to_ascii_uppercase();
                if stack.pop().as_deref() != Some(comp.as_str()) {
                    return Err(format!("unbalanced END:{comp} in iCalendar"));
                }
                if comp == "VCALENDAR" {
                    calendar_closed = true;
                }
                if comp == "VEVENT" {
                    if let Some(ev) = event.take() {
                        let end_ok = ev.dtend_unix.map_or(true, |e| e >= ev.dtstart_unix);
                        let types_ok = event_dtend_is_date
                            .map_or(true, |d| d == ev.dtstart_is_date)
                            && event_exdate_is_date.map_or(true, |d| d == ev.dtstart_is_date);
                        let both_end = ev.dtend_unix.is_some() && ev.duration_secs.is_some();
                        if event_has_start
                            && !event_malformed
                            && end_ok
                            && types_ok
                            && !both_end
                            && cal.events.len() < MAX_ICS_EVENTS
                        {
                            cal.events.push(ev);
                        } else {
                            cal.skipped_components += 1;
                        }
                    }
                } else if comp == "VTIMEZONE" {
                    in_vtimezone = false;
                } else if comp != "VCALENDAR" && stack.len() == 1 {
                    cal.skipped_components += 1;
                }
            }
            _ => {
                if stack.is_empty() {
                    return Err("iCalendar property outside VCALENDAR".into());
                }
                if in_vtimezone
                    && name == "TZID"
                    && stack.last().map(String::as_str) == Some("VTIMEZONE")
                {
                    if cal.timezone_ids.len() < 64 {
                        cal.timezone_ids.push(value.trim().to_string());
                    }
                    continue;
                }
                if stack.len() == 1 {
                    match name.as_str() {
                        "PRODID" => {
                            if cal.prodid.is_some() {
                                return Err("duplicate PRODID in iCalendar".into());
                            }
                            cal.prodid = Some(ics_unescape_text(&value));
                        }
                        "VERSION" => {
                            if cal.version.is_some() {
                                return Err("duplicate VERSION in iCalendar".into());
                            }
                            cal.version = Some(value.trim().to_string());
                        }
                        _ => {}
                    }
                    continue;
                }
                let Some(ev) = event.as_mut() else { continue };
                if stack.last().map(String::as_str) != Some("VEVENT") {
                    continue; // e.g. VALARM properties
                }
                // Singleton properties must not repeat.
                let singleton: Option<&'static str> = match name.as_str() {
                    "UID" => Some("UID"),
                    "SUMMARY" => Some("SUMMARY"),
                    "DESCRIPTION" => Some("DESCRIPTION"),
                    "LOCATION" => Some("LOCATION"),
                    "DTSTART" => Some("DTSTART"),
                    "DTEND" => Some("DTEND"),
                    "DURATION" => Some("DURATION"),
                    "RRULE" => Some("RRULE"),
                    "STATUS" => Some("STATUS"),
                    "SEQUENCE" => Some("SEQUENCE"),
                    _ => None,
                };
                if let Some(key) = singleton {
                    if event_seen.contains(&key) {
                        event_malformed = true;
                        continue;
                    }
                    event_seen.push(key);
                }
                match name.as_str() {
                    // TEXT values are taken verbatim (leading
                    // and trailing spaces are content).
                    "UID" => ev.uid = Some(ics_unescape_text(&value)),
                    "SUMMARY" => ev.summary = ics_unescape_text(&value).chars().take(512).collect(),
                    "DESCRIPTION" => {
                        ev.description =
                            Some(ics_unescape_text(&value).chars().take(4096).collect())
                    }
                    "LOCATION" => {
                        ev.location = Some(ics_unescape_text(&value).chars().take(512).collect())
                    }
                    "DTSTART" => match parse_ics_datetime(&value, &params, default_offset_min) {
                        Some((unix, is_date, tzid)) => {
                            ev.dtstart_unix = unix;
                            ev.dtstart_is_date = is_date;
                            ev.dtstart_tzid = tzid;
                            event_has_start = true;
                        }
                        None => event_malformed = true,
                    },
                    "DTEND" => match parse_ics_datetime(&value, &params, default_offset_min) {
                        Some((unix, is_date, _)) => {
                            ev.dtend_unix = Some(unix);
                            event_dtend_is_date = Some(is_date);
                        }
                        None => event_malformed = true,
                    },
                    "DURATION" => {
                        match parse_iso_duration(value.trim())
                            .and_then(|d| d.total_seconds())
                            .filter(|s| *s >= 0)
                        {
                            Some(secs) => ev.duration_secs = Some(secs),
                            None => event_malformed = true,
                        }
                    }
                    "RRULE" => ev.rrule = Some(value.trim().to_string()),
                    "EXDATE" => {
                        for part in value.split(',') {
                            if ev.exdates.len() >= 512 {
                                event_malformed = true;
                                break;
                            }
                            match parse_ics_datetime(part, &params, default_offset_min) {
                                Some((unix, is_date, _)) => {
                                    if event_exdate_is_date.map_or(false, |d| d != is_date) {
                                        event_malformed = true;
                                    }
                                    event_exdate_is_date = Some(is_date);
                                    ev.exdates.push(unix);
                                }
                                None => event_malformed = true,
                            }
                        }
                    }
                    "STATUS" => ev.status = Some(value.trim().to_ascii_uppercase()),
                    "SEQUENCE" => {
                        let parsed = value
                            .trim()
                            .bytes()
                            .all(|b| b.is_ascii_digit())
                            .then(|| value.trim().parse::<u32>().ok())
                            .flatten();
                        match parsed {
                            Some(seq) => ev.sequence = Some(seq),
                            None => event_malformed = true,
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if !saw_calendar || !calendar_closed {
        return Err("no VCALENDAR component".into());
    }
    if !stack.is_empty() {
        return Err("unclosed iCalendar component".into());
    }
    Ok(cal)
}

/// Occurrence start instants of one event inside
/// `[from_unix, to_unix)`, oldest first, at most `max`
/// (capped at 512). Recurring events expand through the
/// Leap-6 RRULE subset at `offset_min`; an unparseable
/// `RRULE` yields just the `DTSTART` occurrence if it lies
/// in the window. Cancelled events yield nothing.
pub fn ics_event_occurrences(
    event: &IcsEvent,
    from_unix: i64,
    to_unix: i64,
    max: usize,
    offset_min: i32,
) -> Vec<i64> {
    if event.is_cancelled()
        || from_unix >= to_unix
        || max == 0
        || !(-720..=840).contains(&offset_min)
    {
        // An out-of-range offset used to fall through the
        // RRULE expansion failure into a fabricated single
        // DTSTART occurrence.
        return Vec::new();
    }
    let max = max.min(512);
    let mut starts: Vec<i64> = match &event.rrule {
        Some(text) => match parse_rrule(text) {
            Ok(rule) => expand_rrule_window(
                &rule,
                event.dtstart_unix,
                offset_min,
                &event.exdates,
                from_unix,
                to_unix,
                max,
            )
            .unwrap_or_else(|| vec![event.dtstart_unix]),
            Err(_) => vec![event.dtstart_unix],
        },
        None => vec![event.dtstart_unix],
    };
    starts.retain(|t| *t >= from_unix && *t < to_unix && !event.exdates.contains(t));
    starts.sort_unstable();
    starts.dedup();
    starts.truncate(max);
    starts
}

/// Merged busy intervals of a whole calendar inside
/// `[from_unix, to_unix)` (occurrences clipped to the
/// window, overlaps coalesced). The window is expanded in
/// 256-day chunks so a daily event's occurrences are not
/// truncated at the 512-occurrence expansion cap, which
/// invented free time past ~17 months (proof round 13);
/// a window over ten years is refused (empty, like an
/// invalid offset in [`ics_free_slots`]) rather than
/// partially expanded. Merged here rather than through
/// `leap6::merge_intervals`, whose 4096-input cap silently
/// dropped later events' busy time (proof round 8).
pub fn ics_busy_intervals(
    cal: &IcsCalendar,
    from_unix: i64,
    to_unix: i64,
    offset_min: i32,
) -> Vec<TimeInterval> {
    if from_unix >= to_unix || to_unix as i128 - from_unix as i128 > 10 * 366 * 86_400 {
        return Vec::new();
    }
    let mut raw = Vec::new();
    for event in cal.events.iter().take(MAX_ICS_EVENTS) {
        let len = event.occurrence_len_secs();
        if len <= 0 {
            continue;
        }
        // Chunk by occurrence-start window; the first chunk
        // looks back one occurrence length so an event that
        // started before the window still blocks its tail,
        // and later chunks inherit long occurrences through
        // the merge (their ends clip to `to_unix`, not to
        // the chunk end).
        let mut chunk_from = from_unix;
        let mut first = true;
        while chunk_from < to_unix {
            let chunk_to = chunk_from.saturating_add(256 * 86_400).min(to_unix);
            let look_from = if first {
                chunk_from.saturating_sub(len)
            } else {
                chunk_from
            };
            for start in ics_event_occurrences(event, look_from, chunk_to, 512, offset_min) {
                let s = start.max(from_unix);
                let e = start.saturating_add(len).min(to_unix);
                if let Some(iv) = TimeInterval::new(s, e) {
                    raw.push(iv);
                }
            }
            first = false;
            chunk_from = chunk_to;
        }
    }
    raw.sort_unstable();
    let mut out: Vec<TimeInterval> = Vec::with_capacity(raw.len());
    for iv in raw {
        match out.last_mut() {
            Some(last) if last.touches_or_overlaps(iv) => {
                last.end = last.end.max(iv.end);
            }
            _ => out.push(iv),
        }
    }
    out
}

/// Free gaps of at least `min_gap_secs` inside a window,
/// given a calendar's busy time.
pub fn ics_free_slots(
    cal: &IcsCalendar,
    from_unix: i64,
    to_unix: i64,
    min_gap_secs: i64,
    offset_min: i32,
) -> Vec<TimeInterval> {
    let Some(window) = TimeInterval::new(from_unix, to_unix) else {
        return Vec::new();
    };
    // An invalid offset empties the busy list; presenting
    // the whole window as free would invent free time
    // (proof round 12). Empty is the refusal.
    if !(-720..=840).contains(&offset_min) {
        return Vec::new();
    }
    // Gaps are walked off the already-merged busy list
    // directly: `leap6::interval_gaps` re-merges through the
    // 4096-input cap and would invent free time past it.
    let busy = ics_busy_intervals(cal, from_unix, to_unix, offset_min);
    let mut out = Vec::new();
    let mut cursor = window.start;
    for iv in busy {
        if iv.start > cursor {
            if let Some(gap) = TimeInterval::new(cursor, iv.start.min(window.end)) {
                if gap.len_secs() >= min_gap_secs.max(0) {
                    out.push(gap);
                }
            }
        }
        cursor = cursor.max(iv.end);
        if cursor >= window.end {
            break;
        }
    }
    if cursor < window.end {
        if let Some(gap) = TimeInterval::new(cursor, window.end) {
            if gap.len_secs() >= min_gap_secs.max(0) {
                out.push(gap);
            }
        }
    }
    out
}

/// Total busy seconds of a calendar inside a window
/// (overlaps counted once, saturating).
pub fn ics_busy_secs(cal: &IcsCalendar, from_unix: i64, to_unix: i64, offset_min: i32) -> i64 {
    ics_busy_intervals(cal, from_unix, to_unix, offset_min)
        .iter()
        .fold(0i64, |acc, iv| acc.saturating_add(iv.len_secs()))
}

// ---------- Schedule optimisation ----------

/// A job for the single-machine scheduling optimisers.
/// Times are minutes from a common origin (usually "now"
/// or the start of the workday).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedJob {
    pub id: u64,
    pub duration_min: u32,
    /// Deadline in minutes from the origin; `u32::MAX`
    /// means no deadline.
    pub deadline_min: u32,
    /// Importance weight for weighted objectives.
    pub weight: u32,
    /// Earliest start, minutes from the origin.
    pub release_min: u32,
}

impl SchedJob {
    pub fn new(id: u64, duration_min: u32, deadline_min: u32) -> Self {
        Self {
            id,
            duration_min,
            deadline_min,
            weight: 1,
            release_min: 0,
        }
    }
}

fn valid_jobs(jobs: &[SchedJob]) -> bool {
    jobs.len() <= MAX_SCHEDULE_JOBS && jobs.iter().all(|j| j.duration_min <= 60 * 24 * 366)
}

/// A fixed interval competing for one resource (a room, a
/// person's attention), with a weight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeightedInterval {
    pub id: u64,
    pub start_min: i64,
    pub end_min: i64,
    pub weight: u32,
}

/// Result of [`weighted_interval_scheduling`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeightedSchedule {
    /// Chosen interval ids, in start order.
    pub chosen_ids: Vec<u64>,
    pub total_weight: u64,
    pub busy_min: i64,
}

/// Maximum-weight subset of non-overlapping intervals
/// (classic DP over end-sorted intervals with binary-search
/// predecessors). Touching intervals (`end == start`) are
/// compatible. Invalid intervals (`end <= start`) are
/// ignored; more than [`MAX_SCHEDULE_JOBS`] inputs yield
/// an empty schedule.
pub fn weighted_interval_scheduling(intervals: &[WeightedInterval]) -> WeightedSchedule {
    let empty = WeightedSchedule {
        chosen_ids: Vec::new(),
        total_weight: 0,
        busy_min: 0,
    };
    if intervals.len() > MAX_SCHEDULE_JOBS {
        return empty;
    }
    let mut items: Vec<WeightedInterval> = intervals
        .iter()
        .copied()
        // Span must be representable: end-start overflowing
        // i64 is not a busy-minutes figure.
        .filter(|iv| iv.end_min > iv.start_min && iv.end_min.checked_sub(iv.start_min).is_some())
        .collect();
    items.sort_by_key(|iv| (iv.end_min, iv.start_min, iv.id));
    let n = items.len();
    if n == 0 {
        return empty;
    }
    // p[j] = number of intervals (in sorted order) ending
    // at or before items[j] starts.
    let ends: Vec<i64> = items.iter().map(|iv| iv.end_min).collect();
    let p: Vec<usize> = items
        .iter()
        .map(|iv| ends.partition_point(|e| *e <= iv.start_min))
        .collect();
    // best[j] = optimum over the first j intervals.
    let mut best = vec![0u64; n + 1];
    for j in 1..=n {
        let take = u64::from(items[j - 1].weight) + best[p[j - 1]];
        best[j] = best[j - 1].max(take);
    }
    let mut chosen = Vec::new();
    let mut j = n;
    while j > 0 {
        let take = u64::from(items[j - 1].weight) + best[p[j - 1]];
        if take > best[j - 1] {
            chosen.push(items[j - 1]);
            j = p[j - 1];
        } else {
            j -= 1;
        }
    }
    chosen.reverse();
    WeightedSchedule {
        total_weight: best[n],
        // Each span is representable, their sum need not
        // be: saturate rather than wrap negative.
        busy_min: chosen.iter().fold(0i64, |acc, iv| {
            acc.saturating_add(iv.end_min - iv.start_min)
        }),
        chosen_ids: chosen.iter().map(|iv| iv.id).collect(),
    }
}

/// Result of [`moore_hodgson`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnTimePlan {
    /// Ids scheduled on time, earliest-deadline first.
    pub on_time_ids: Vec<u64>,
    /// Ids that cannot all fit; run them after, in
    /// earliest-deadline order.
    pub late_ids: Vec<u64>,
    /// Minute the on-time block finishes.
    pub finish_min: u64,
}

/// Moore–Hodgson: the maximum-cardinality subset of jobs
/// that can all meet their deadlines on one machine (all
/// released at the origin). `None` when a job has a release
/// time (the algorithm does not apply) or inputs are over
/// the cap. Zero-duration jobs are always on time.
pub fn moore_hodgson(jobs: &[SchedJob]) -> Option<OnTimePlan> {
    if !valid_jobs(jobs) || jobs.iter().any(|j| j.release_min > 0) {
        return None;
    }
    let mut order: Vec<&SchedJob> = jobs.iter().collect();
    order.sort_by_key(|j| (j.deadline_min, j.duration_min, j.id));
    // Max-heap by duration via a sorted Vec (n <= 512).
    let mut kept: Vec<&SchedJob> = Vec::new();
    let mut late: Vec<&SchedJob> = Vec::new();
    let mut clock: u64 = 0;
    for job in order {
        kept.push(job);
        clock += u64::from(job.duration_min);
        if clock > u64::from(job.deadline_min) {
            // Eject the longest job seen so far.
            let (at, _) = kept
                .iter()
                .enumerate()
                .max_by_key(|(_, j)| (j.duration_min, j.id))?;
            let ejected = kept.remove(at);
            clock -= u64::from(ejected.duration_min);
            late.push(ejected);
        }
    }
    late.sort_by_key(|j| (j.deadline_min, j.id));
    Some(OnTimePlan {
        on_time_ids: kept.iter().map(|j| j.id).collect(),
        late_ids: late.iter().map(|j| j.id).collect(),
        finish_min: clock,
    })
}

/// Smith's rule (WSPT): order minimising the weighted sum
/// of completion times — shortest duration/weight ratio
/// first, compared by cross-multiplication so no float is
/// involved. Zero-weight jobs go last (they cannot improve
/// the objective); ties break by deadline then id.
pub fn smith_rule_order(jobs: &[SchedJob]) -> Vec<u64> {
    // WSPT assumes every job is available at minute 0; a
    // release time silently ignored produced an infeasible
    // order presented as optimal (proof round 12).
    if !valid_jobs(jobs) || jobs.iter().any(|j| j.release_min > 0) {
        return Vec::new();
    }
    let mut order: Vec<&SchedJob> = jobs.iter().collect();
    order.sort_by(|a, b| {
        let lhs = i128::from(a.duration_min) * i128::from(b.weight.max(1));
        let rhs = i128::from(b.duration_min) * i128::from(a.weight.max(1));
        (a.weight == 0)
            .cmp(&(b.weight == 0))
            .then(lhs.cmp(&rhs))
            .then(a.deadline_min.cmp(&b.deadline_min))
            .then(a.id.cmp(&b.id))
    });
    order.iter().map(|j| j.id).collect()
}

/// Weighted sum of completion times for an explicit order
/// of job ids (unknown ids are skipped, jobs run back to
/// back from minute 0). Lets callers score any heuristic
/// against [`smith_rule_order`]. Only the first
/// [`MAX_SCHEDULE_JOBS`] order ids are considered and a
/// repeated id counts once (a job cannot run twice); the
/// job slice itself is uncapped, so it is scanned once
/// against the bounded wanted set instead of once per id
/// (proof round 8). With duplicate job ids the first wins,
/// as the old linear `find` behaved.
pub fn weighted_completion_sum(jobs: &[SchedJob], order_ids: &[u64]) -> u64 {
    let mut wanted: Vec<u64> = Vec::new();
    for id in order_ids.iter().take(MAX_SCHEDULE_JOBS) {
        if !wanted.contains(id) {
            wanted.push(*id);
        }
    }
    let mut sorted = wanted.clone();
    sorted.sort_unstable();
    let mut found: Vec<Option<&SchedJob>> = vec![None; sorted.len()];
    let mut remaining = sorted.len();
    for job in jobs {
        if remaining == 0 {
            break;
        }
        if let Ok(at) = sorted.binary_search(&job.id) {
            if found[at].is_none() {
                found[at] = Some(job);
                remaining -= 1;
            }
        }
    }
    let mut clock: u64 = 0;
    let mut total: u64 = 0;
    for id in &wanted {
        if let Ok(at) = sorted.binary_search(id) {
            if let Some(job) = found[at] {
                clock = clock.saturating_add(u64::from(job.duration_min));
                total = total.saturating_add(clock.saturating_mul(u64::from(job.weight)));
            }
        }
    }
    total
}

/// One job's outcome under [`edf_schedule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdfOutcome {
    pub id: u64,
    pub completion_min: u64,
    pub met_deadline: bool,
    /// `deadline - completion` when met, else minutes late.
    pub slack_min: i64,
    /// How many times the job was preempted.
    pub preemptions: u32,
}

/// Preemptive earliest-deadline-first simulation over jobs
/// with release times. EDF is optimal for preemptive
/// single-machine feasibility, so a missed deadline here
/// means no preemptive schedule meets every deadline.
/// Outcomes are returned in completion order. Total work is
/// capped; over-cap input yields an empty vec.
pub fn edf_schedule(jobs: &[SchedJob]) -> Vec<EdfOutcome> {
    if !valid_jobs(jobs) {
        return Vec::new();
    }
    let total_work: u64 = jobs.iter().map(|j| u64::from(j.duration_min)).sum();
    if total_work > 60 * 24 * 366 {
        return Vec::new();
    }
    struct State<'a> {
        job: &'a SchedJob,
        remaining: u32,
        preemptions: u32,
        started: bool,
    }
    let mut states: Vec<State> = jobs
        .iter()
        .map(|job| State {
            job,
            remaining: job.duration_min,
            preemptions: 0,
            started: false,
        })
        .collect();
    let mut outcomes = Vec::new();
    let mut now: u64 = 0;
    let mut running: Option<usize> = None;
    loop {
        let ready: Vec<usize> = states
            .iter()
            .enumerate()
            .filter(|(_, st)| st.remaining > 0 && u64::from(st.job.release_min) <= now)
            .map(|(i, _)| i)
            .collect();
        if ready.is_empty() {
            // Jump to the next release, or finish.
            match states
                .iter()
                .filter(|st| st.remaining > 0)
                .map(|st| u64::from(st.job.release_min))
                .min()
            {
                Some(next) => {
                    now = next;
                    running = None;
                    continue;
                }
                None => break,
            }
        }
        let pick = *ready
            .iter()
            .min_by_key(|&&i| {
                (
                    states[i].job.deadline_min,
                    states[i].job.release_min,
                    states[i].job.id,
                )
            })
            .unwrap_or(&ready[0]);
        if let Some(prev) = running {
            if prev != pick && states[prev].remaining > 0 {
                states[prev].preemptions += 1;
            }
        }
        running = Some(pick);
        states[pick].started = true;
        // Run until this job finishes or the next release
        // could preempt it.
        let next_release = states
            .iter()
            .filter(|st| st.remaining > 0 && u64::from(st.job.release_min) > now)
            .map(|st| u64::from(st.job.release_min))
            .min()
            .unwrap_or(u64::MAX);
        let run_for = u64::from(states[pick].remaining).min(next_release - now);
        let run_for = run_for.max(1).min(u64::from(states[pick].remaining));
        states[pick].remaining -= run_for as u32;
        now += run_for;
        if states[pick].remaining == 0 {
            let job = states[pick].job;
            outcomes.push(EdfOutcome {
                id: job.id,
                completion_min: now,
                met_deadline: now <= u64::from(job.deadline_min),
                slack_min: i64::from(job.deadline_min) - now as i64,
                preemptions: states[pick].preemptions,
            });
            running = None;
        }
    }
    // Zero-duration jobs complete at their release.
    for job in jobs.iter().filter(|j| j.duration_min == 0) {
        let at = u64::from(job.release_min);
        outcomes.push(EdfOutcome {
            id: job.id,
            completion_min: at,
            met_deadline: at <= u64::from(job.deadline_min),
            slack_min: i64::from(job.deadline_min) - at as i64,
            preemptions: 0,
        });
    }
    outcomes.sort_by_key(|o| (o.completion_min, o.id));
    outcomes
}

/// One packed focus block from [`pack_focus_blocks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusBlock {
    /// Minute offset from the plan start (breaks included).
    pub start_min: u32,
    pub task_ids: Vec<u64>,
    pub used_min: u32,
    pub idle_min: u32,
}

/// Result of [`pack_focus_blocks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusPacking {
    pub blocks: Vec<FocusBlock>,
    /// Tasks that fit nowhere (longer than a block, or no
    /// blocks left).
    pub unscheduled_ids: Vec<u64>,
    /// Minute the last block ends (breaks between blocks
    /// included, none after the last).
    pub finish_min: u32,
}

/// Pack tasks into fixed-length focus blocks separated by
/// breaks, first-fit decreasing (largest task first, into
/// the earliest block with room). A task longer than one
/// block is reported unscheduled rather than split —
/// splitting deep work silently is how plans lie.
pub fn pack_focus_blocks(
    tasks: &[(u64, u32)],
    block_min: u32,
    break_min: u32,
    max_blocks: usize,
) -> FocusPacking {
    let empty = FocusPacking {
        blocks: Vec::new(),
        unscheduled_ids: tasks.iter().map(|t| t.0).collect(),
        finish_min: 0,
    };
    if block_min == 0 || max_blocks == 0 || tasks.len() > MAX_SCHEDULE_JOBS {
        return empty;
    }
    // Block/break arithmetic is u32 in the result; refuse
    // shapes whose timeline cannot be represented instead
    // of wrapping start/finish minutes.
    if u64::from(block_min) + u64::from(break_min) > u64::from(u32::MAX) / 64 {
        return empty;
    }
    let max_blocks = max_blocks.min(64);
    let mut order: Vec<(u64, u32)> = tasks.iter().copied().filter(|t| t.1 > 0).collect();
    order.sort_by_key(|t| (std::cmp::Reverse(t.1), t.0));
    let mut blocks: Vec<(Vec<u64>, u32)> = Vec::new();
    let mut unscheduled: Vec<u64> = tasks.iter().filter(|t| t.1 == 0).map(|t| t.0).collect();
    for (id, mins) in order {
        if mins > block_min {
            unscheduled.push(id);
            continue;
        }
        match blocks
            .iter()
            .position(|(_, used)| *used + mins <= block_min)
        {
            Some(at) => {
                blocks[at].0.push(id);
                blocks[at].1 += mins;
            }
            None if blocks.len() < max_blocks => blocks.push((vec![id], mins)),
            None => unscheduled.push(id),
        }
    }
    let mut start = 0u32;
    let mut out = Vec::with_capacity(blocks.len());
    for (ids, used) in blocks {
        out.push(FocusBlock {
            start_min: start,
            task_ids: ids,
            used_min: used,
            idle_min: block_min - used,
        });
        start += block_min + break_min;
    }
    let finish_min = out.last().map(|b| b.start_min + block_min).unwrap_or(0);
    FocusPacking {
        blocks: out,
        unscheduled_ids: unscheduled,
        finish_min,
    }
}

/// One task in a dependency graph for [`critical_path`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagTask {
    pub id: u64,
    pub duration_min: u32,
    /// Ids that must finish before this task starts.
    pub depends_on: Vec<u64>,
}

/// CPM schedule for one task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpmEntry {
    pub id: u64,
    pub earliest_start: u64,
    pub earliest_finish: u64,
    pub latest_start: u64,
    pub slack_min: u64,
    pub on_critical_path: bool,
}

/// Critical-path (CPM) analysis: earliest/latest starts,
/// slack, and the critical chain length. `None` for a
/// cyclic graph, duplicate ids, unknown dependencies, or
/// over-cap input. Entries come back in topological order.
pub fn critical_path(tasks: &[DagTask]) -> Option<(u64, Vec<CpmEntry>)> {
    if tasks.len() > MAX_SCHEDULE_JOBS {
        return None;
    }
    // Id -> index via a sorted table: resolving every
    // dependency with a linear scan made duplicate-heavy
    // graphs cubic (proof round 8). The deduplicated
    // dependency lists are computed once and reused by the
    // topological sort and the earliest-start pass.
    let mut by_id: Vec<(u64, usize)> = tasks.iter().enumerate().map(|(i, t)| (t.id, i)).collect();
    by_id.sort_unstable();
    if by_id.windows(2).any(|w| w[0].0 == w[1].0) {
        return None; // duplicate ids
    }
    let index_of = |id: u64| {
        by_id
            .binary_search_by_key(&id, |&(task_id, _)| task_id)
            .ok()
            .map(|at| by_id[at].1)
    };
    let n = tasks.len();
    let mut deps_of: Vec<Vec<usize>> = Vec::with_capacity(n);
    for t in tasks {
        if t.depends_on.len() > MAX_SCHEDULE_JOBS {
            return None;
        }
        let mut deps: Vec<usize> = Vec::with_capacity(t.depends_on.len());
        for dep in &t.depends_on {
            deps.push(index_of(*dep)?);
        }
        deps.sort_unstable();
        deps.dedup();
        deps_of.push(deps);
    }
    // Kahn topological sort.
    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, deps) in deps_of.iter().enumerate() {
        indegree[i] = deps.len();
        for &d in deps {
            dependents[d].push(i);
        }
    }
    let mut queue: Vec<usize> = (0..n).filter(|i| indegree[*i] == 0).collect();
    queue.sort_by_key(|i| tasks[*i].id);
    let mut topo: Vec<usize> = Vec::with_capacity(n);
    while let Some(i) = queue.first().copied() {
        queue.remove(0);
        topo.push(i);
        for &d in &dependents[i] {
            indegree[d] -= 1;
            if indegree[d] == 0 {
                queue.push(d);
            }
        }
        queue.sort_by_key(|i| tasks[*i].id);
    }
    if topo.len() != n {
        return None; // cycle
    }
    let mut es = vec![0u64; n];
    let mut ef = vec![0u64; n];
    for &i in &topo {
        es[i] = deps_of[i].iter().map(|&d| ef[d]).max().unwrap_or(0);
        ef[i] = es[i] + u64::from(tasks[i].duration_min);
    }
    let project = ef.iter().copied().max().unwrap_or(0);
    let mut lf = vec![project; n];
    for &i in topo.iter().rev() {
        if !dependents[i].is_empty() {
            lf[i] = dependents[i]
                .iter()
                .map(|d| lf[*d] - u64::from(tasks[*d].duration_min))
                .min()
                .unwrap_or(project);
        }
    }
    let entries = topo
        .iter()
        .map(|&i| {
            let ls = lf[i] - u64::from(tasks[i].duration_min);
            CpmEntry {
                id: tasks[i].id,
                earliest_start: es[i],
                earliest_finish: ef[i],
                latest_start: ls,
                slack_min: ls - es[i],
                on_critical_path: ls == es[i],
            }
        })
        .collect();
    Some((project, entries))
}

// ---------- Habit & focus analytics ----------

/// One day of habit logging: `value` is the completion
/// fraction 0.0..=1.0 (1.0 = fully done; partial credit is
/// allowed, which streaks cannot express).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HabitDay {
    pub date: CivilDate,
    pub value: f64,
}

fn clean_habit_days(days: &[HabitDay]) -> Option<Vec<HabitDay>> {
    if days.is_empty() || days.len() > MAX_HABIT_DAYS {
        return None;
    }
    // Invalid dates and out-of-range values are refused,
    // not laundered to the epoch / clamped to full credit.
    if days
        .iter()
        .any(|d| !d.date.is_valid() || !(0.0..=1.0).contains(&d.value))
    {
        return None;
    }
    let mut out: Vec<HabitDay> = days.to_vec();
    out.sort_by_key(|d| d.date.to_days());
    // Same-day duplicates: keep the best value.
    out.dedup_by(|b, a| {
        if a.date == b.date {
            a.value = a.value.max(b.value);
            true
        } else {
            false
        }
    });
    let span = out.last()?.date.to_days() - out.first()?.date.to_days();
    if span > MAX_HABIT_DAYS as i64 {
        return None;
    }
    Some(out)
}

/// Habit strength by exponential smoothing: each calendar
/// day moves strength toward that day's value by a factor
/// set by `half_life_days` (13 days matches the popular
/// Loop Habit Tracker feel: a perfect month reaches ~0.8,
/// one missed day dents rather than resets). Unlogged days
/// inside the span count as 0. Returns the strength after
/// the last logged day, in 0.0..=1.0.
pub fn habit_strength(days: &[HabitDay], half_life_days: f64) -> Option<f64> {
    habit_strength_series(days, half_life_days).map(|s| s.last().map(|(_, v)| *v).unwrap_or(0.0))
}

/// Daily habit-strength series over the logged span
/// (unlogged days included as decay steps).
pub fn habit_strength_series(
    days: &[HabitDay],
    half_life_days: f64,
) -> Option<Vec<(CivilDate, f64)>> {
    if !half_life_days.is_finite() || !(0.5..=365.0).contains(&half_life_days) {
        return None;
    }
    let days = clean_habit_days(days)?;
    let alpha = 1.0 - 0.5f64.powf(1.0 / half_life_days);
    let start = days.first()?.date.to_days();
    let end = days.last()?.date.to_days();
    let mut strength = 0.0f64;
    let mut series = Vec::with_capacity((end - start + 1) as usize);
    let mut idx = 0usize;
    for day in start..=end {
        let value = if idx < days.len() && days[idx].date.to_days() == day {
            let v = days[idx].value;
            idx += 1;
            v
        } else {
            0.0
        };
        strength += (value - strength) * alpha;
        series.push((CivilDate::from_days(day)?, strength));
    }
    Some(series)
}

/// Days of perfect adherence needed to lift `current`
/// strength to `target` at the given half-life, assuming
/// every coming day scores `daily_value`. `None` when the
/// target is unreachable at that daily value (strength
/// asymptotes to it); `Some(0)` when already there.
pub fn habit_days_to_target(
    current: f64,
    target: f64,
    half_life_days: f64,
    daily_value: f64,
) -> Option<u32> {
    if ![current, target, half_life_days, daily_value]
        .iter()
        .all(|v| v.is_finite())
        || !(0.5..=365.0).contains(&half_life_days)
    {
        return None;
    }
    let current = current.clamp(0.0, 1.0);
    let target = target.clamp(0.0, 1.0);
    let daily_value = daily_value.clamp(0.0, 1.0);
    if current >= target {
        return Some(0);
    }
    if daily_value <= target {
        return None;
    }
    // strength(n) = daily - (daily-current) * r^n,
    // r = 0.5^(1/half_life). Solve for n in log space via
    // log1p: the ratio itself rounds to 1.0 for a tiny
    // target gap and was refused as unreachable.
    let ln_ratio = (-(target - current) / (daily_value - current)).ln_1p();
    let ln_r = -std::f64::consts::LN_2 / half_life_days;
    let n = (ln_ratio / ln_r).ceil();
    if n.is_finite() && n >= 0.0 && n <= 36_600.0 {
        Some(n as u32)
    } else {
        None
    }
}

/// Per-weekday habit profile entry (0=Sunday..6=Saturday).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WeekdayHabit {
    pub weekday: u32,
    pub logged_days: usize,
    pub mean_value: f64,
    /// Fraction of logged days scoring at least 0.5.
    pub done_rate: f64,
}

/// Mean habit value by weekday over logged days — the
/// "weekends are where it dies" view streaks hide.
pub fn habit_weekday_profile(days: &[HabitDay]) -> Option<[WeekdayHabit; 7]> {
    let days = clean_habit_days(days)?;
    let mut counts = [0usize; 7];
    let mut sums = [0.0f64; 7];
    let mut done = [0usize; 7];
    for d in &days {
        let w = d.date.weekday() as usize;
        counts[w] += 1;
        sums[w] += d.value;
        if d.value >= 0.5 {
            done[w] += 1;
        }
    }
    let mut out = [WeekdayHabit {
        weekday: 0,
        logged_days: 0,
        mean_value: 0.0,
        done_rate: 0.0,
    }; 7];
    for w in 0..7 {
        out[w] = WeekdayHabit {
            weekday: w as u32,
            logged_days: counts[w],
            mean_value: if counts[w] > 0 {
                sums[w] / counts[w] as f64
            } else {
                0.0
            },
            done_rate: if counts[w] > 0 {
                done[w] as f64 / counts[w] as f64
            } else {
                0.0
            },
        };
    }
    Some(out)
}

/// Lapse/recovery analysis over a habit log. A *lapse* is
/// a run of at least `lapse_min_days` consecutive calendar
/// days scoring below 0.5 (unlogged counts as below).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LapseReport {
    pub lapses: usize,
    pub longest_lapse_days: u32,
    /// Lapse length still running at the last logged day
    /// (0 when the last day scored at least 0.5).
    pub current_lapse_days: u32,
    /// Mean days from a lapse's start until the next done
    /// day, over completed lapses.
    pub mean_recovery_days: Option<f64>,
    /// Coefficient of variation of gaps between done days
    /// (0 = metronome-regular); `None` under 3 done days.
    pub gap_cv: Option<f64>,
    pub done_days: usize,
    pub span_days: u32,
}

pub fn habit_lapse_report(days: &[HabitDay], lapse_min_days: u32) -> Option<LapseReport> {
    if lapse_min_days == 0 || lapse_min_days > 366 {
        return None;
    }
    let days = clean_habit_days(days)?;
    let start = days.first()?.date.to_days();
    let end = days.last()?.date.to_days();
    let span = (end - start + 1) as u32;
    let mut done_at: Vec<i64> = Vec::new();
    let mut idx = 0usize;
    let mut run_below: u32 = 0;
    let mut lapses = 0usize;
    let mut longest = 0u32;
    let mut recovery_total = 0u64;
    let mut recoveries = 0usize;
    let mut lapse_start: Option<i64> = None;
    for day in start..=end {
        let value = if idx < days.len() && days[idx].date.to_days() == day {
            let v = days[idx].value;
            idx += 1;
            v
        } else {
            0.0
        };
        if value >= 0.5 {
            done_at.push(day);
            if run_below >= lapse_min_days {
                lapses += 1;
                if let Some(s) = lapse_start {
                    recovery_total += (day - s) as u64;
                    recoveries += 1;
                }
            }
            longest = longest.max(run_below);
            run_below = 0;
            lapse_start = None;
        } else {
            if run_below == 0 {
                lapse_start = Some(day);
            }
            run_below += 1;
        }
    }
    longest = longest.max(run_below);
    let current_lapse = run_below;
    if run_below >= lapse_min_days {
        lapses += 1;
    }
    let gap_cv = if done_at.len() >= 3 {
        let gaps: Vec<f64> = done_at.windows(2).map(|w| (w[1] - w[0]) as f64).collect();
        let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
        if mean > 0.0 {
            let var = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / gaps.len() as f64;
            Some(var.sqrt() / mean)
        } else {
            None
        }
    } else {
        None
    };
    Some(LapseReport {
        lapses,
        longest_lapse_days: longest,
        current_lapse_days: current_lapse,
        mean_recovery_days: if recoveries > 0 {
            Some(recovery_total as f64 / recoveries as f64)
        } else {
            None
        },
        gap_cv,
        done_days: done_at.len(),
        span_days: span,
    })
}

/// One recorded focus (pomodoro) session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FocusSample {
    pub planned_min: u32,
    pub actual_min: u32,
    pub interruptions: u32,
    pub completed: bool,
    /// Local hour the session started, 0..=23.
    pub start_hour: u32,
}

/// Aggregate focus analytics over recorded sessions.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FocusAnalytics {
    pub sessions: usize,
    pub completion_rate: f64,
    pub mean_actual_min: f64,
    pub median_actual_min: f64,
    /// Interruptions per actual focus hour.
    pub interruptions_per_hour: f64,
    /// Fraction of sessions that ran at least 50 minutes
    /// with at most one interruption (deep-work blocks).
    pub deep_work_ratio: f64,
    /// Two-hour start bucket (0,2,..22) with the best
    /// completion rate among buckets with >= 3 sessions.
    pub best_start_bucket: Option<u32>,
    /// Planned-length bucket with the best completion rate
    /// among buckets with >= 3 sessions: 0 = <=25m,
    /// 1 = 26..=50m, 2 = 51..=90m, 3 = >90m.
    pub best_length_bucket: Option<u32>,
    /// Mean actual minutes, second half of the log minus
    /// first half (trend; log order is chronological).
    pub trend_min: f64,
    pub total_actual_min: u64,
}

pub fn focus_analytics(samples: &[FocusSample]) -> Option<FocusAnalytics> {
    if samples.is_empty() || samples.len() > MAX_FOCUS_SAMPLES {
        return None;
    }
    if samples
        .iter()
        .any(|s| s.planned_min > 1440 || s.actual_min > 1440 || s.start_hour > 23)
    {
        return None;
    }
    let n = samples.len();
    let completed = samples.iter().filter(|s| s.completed).count();
    let total_actual: u64 = samples.iter().map(|s| u64::from(s.actual_min)).sum();
    let mut actuals: Vec<u32> = samples.iter().map(|s| s.actual_min).collect();
    actuals.sort_unstable();
    let median = if n % 2 == 1 {
        f64::from(actuals[n / 2])
    } else {
        (f64::from(actuals[n / 2 - 1]) + f64::from(actuals[n / 2])) / 2.0
    };
    let interruptions: u64 = samples.iter().map(|s| u64::from(s.interruptions)).sum();
    let deep = samples
        .iter()
        .filter(|s| s.actual_min >= 50 && s.interruptions <= 1)
        .count();
    let best_bucket = |key: &dyn Fn(&FocusSample) -> u32, buckets: u32| -> Option<u32> {
        let mut counts = vec![0usize; buckets as usize];
        let mut done = vec![0usize; buckets as usize];
        for s in samples {
            let b = key(s) as usize;
            counts[b] += 1;
            if s.completed {
                done[b] += 1;
            }
        }
        (0..buckets)
            .filter(|b| counts[*b as usize] >= 3)
            .max_by(|a, b| {
                let ra = done[*a as usize] as f64 / counts[*a as usize] as f64;
                let rb = done[*b as usize] as f64 / counts[*b as usize] as f64;
                ra.partial_cmp(&rb)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(b.cmp(a))
            })
    };
    let half = n / 2;
    let trend = if half > 0 && n - half > 0 {
        let first: f64 = samples[..half]
            .iter()
            .map(|s| f64::from(s.actual_min))
            .sum::<f64>()
            / half as f64;
        let second: f64 = samples[half..]
            .iter()
            .map(|s| f64::from(s.actual_min))
            .sum::<f64>()
            / (n - half) as f64;
        second - first
    } else {
        0.0
    };
    Some(FocusAnalytics {
        sessions: n,
        completion_rate: completed as f64 / n as f64,
        mean_actual_min: total_actual as f64 / n as f64,
        median_actual_min: median,
        interruptions_per_hour: if total_actual > 0 {
            interruptions as f64 / (total_actual as f64 / 60.0)
        } else {
            0.0
        },
        deep_work_ratio: deep as f64 / n as f64,
        best_start_bucket: best_bucket(&|s| (s.start_hour / 2) * 2, 24).filter(|b| b % 2 == 0),
        best_length_bucket: best_bucket(
            &|s| match s.planned_min {
                0..=25 => 0,
                26..=50 => 1,
                51..=90 => 2,
                _ => 3,
            },
            4,
        ),
        trend_min: trend,
        total_actual_min: total_actual,
    })
}

/// A recommended focus cycle shape for an available window.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FocusCycleAdvice {
    pub work_min: u32,
    pub break_min: u32,
    pub cycles: u32,
    /// Predicted effective focus minutes under the fatigue
    /// model below.
    pub effective_min: f64,
}

/// Choose work/break lengths for `available_min` by a
/// simple fatigue model: within a work block, marginal
/// effectiveness decays with a 50-minute half-life scaled
/// by `stamina` (0.5..=2.0, 1.0 = typical), and a break
/// restores effectiveness with a 10-minute half-life.
/// Searches work 15..=90 and break 5..=30 in 5-minute steps
/// for the shape whose whole cycles fit the window with
/// the most predicted effective minutes. A planning
/// heuristic, not physiology.
pub fn recommend_focus_cycle(available_min: u32, stamina: f64) -> Option<FocusCycleAdvice> {
    if !(15..=1440).contains(&available_min) || !stamina.is_finite() {
        return None;
    }
    let stamina = stamina.clamp(0.5, 2.0);
    let mut best: Option<FocusCycleAdvice> = None;
    for work in (15..=90).step_by(5) {
        for brk in (5..=30).step_by(5) {
            let cycle = work + brk;
            let cycles = available_min / cycle;
            if cycles == 0 {
                continue;
            }
            // Simulate minute by minute (<= 1440 steps).
            let mut freshness = 1.0f64;
            let mut effective = 0.0f64;
            let decay = 0.5f64.powf(1.0 / (50.0 * stamina));
            let restore = 0.5f64.powf(1.0 / 10.0);
            for c in 0..cycles {
                for _ in 0..work {
                    effective += freshness;
                    freshness *= decay;
                }
                if c + 1 < cycles {
                    for _ in 0..brk {
                        freshness = 1.0 - (1.0 - freshness) * restore;
                    }
                }
            }
            let advice = FocusCycleAdvice {
                work_min: work,
                break_min: brk,
                cycles,
                effective_min: effective,
            };
            if best.map_or(true, |b| advice.effective_min > b.effective_min) {
                best = Some(advice);
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unix(y: i64, m: u32, d: u32, secs: i64) -> i64 {
        CivilDate::new(y, m, d).unwrap().to_days() * 86_400 + secs
    }

    fn header(version: u8, time: u32, typ: u32, chars: u32, leap: u32) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(b"TZif");
        h.push(version);
        h.extend_from_slice(&[0u8; 15]);
        for n in [0, 0, leap, time, typ, chars] {
            h.extend_from_slice(&n.to_be_bytes());
        }
        h
    }

    /// EST/EDT zone: springs forward 2026-03-08 07:00Z,
    /// falls back 2026-11-01 06:00Z.
    fn sample_tzif_v2() -> Vec<u8> {
        let spring = unix(2026, 3, 8, 7 * 3600);
        let fall = unix(2026, 11, 1, 6 * 3600);
        let abbrev = b"EST\0EDT\0";
        let types: [(i32, u8, u8); 2] = [(-5 * 3600, 0, 0), (-4 * 3600, 1, 4)];
        let mut out = header(b'2', 2, 2, abbrev.len() as u32, 0);
        // v1 block
        for t in [spring, fall] {
            out.extend_from_slice(&(t as i32).to_be_bytes());
        }
        out.extend_from_slice(&[1, 0]);
        for (off, dst, ab) in types {
            out.extend_from_slice(&off.to_be_bytes());
            out.push(dst);
            out.push(ab);
        }
        out.extend_from_slice(abbrev);
        // v2 header + block
        out.extend_from_slice(&header(b'2', 2, 2, abbrev.len() as u32, 1));
        for t in [spring, fall] {
            out.extend_from_slice(&t.to_be_bytes());
        }
        out.extend_from_slice(&[1, 0]);
        for (off, dst, ab) in types {
            out.extend_from_slice(&off.to_be_bytes());
            out.push(dst);
            out.push(ab);
        }
        out.extend_from_slice(abbrev);
        // one leap record
        out.extend_from_slice(&unix(2016, 12, 31, 23 * 3600 + 59 * 60 + 60).to_be_bytes());
        out.extend_from_slice(&37i32.to_be_bytes());
        out.extend_from_slice(b"\nEST5EDT,M3.2.0,M11.1.0\n");
        out
    }

    #[test]
    fn tzif_v2_parses_and_resolves() {
        let zone = parse_tzif(&sample_tzif_v2()).unwrap();
        assert_eq!(zone.version, 2);
        assert_eq!(zone.types.len(), 2);
        assert_eq!(zone.leap_seconds.len(), 1);
        assert_eq!(zone.footer.as_deref(), Some("EST5EDT,M3.2.0,M11.1.0"));
        // Winter / summer offsets.
        assert_eq!(
            zone.type_at(unix(2026, 1, 15, 12 * 3600)).unwrap().abbrev,
            "EST"
        );
        let summer = zone.type_at(unix(2026, 7, 15, 12 * 3600)).unwrap();
        assert_eq!((summer.offset_secs, summer.is_dst), (-4 * 3600, true));
        // Before the first transition: standard type.
        assert_eq!(zone.offset_secs_at(0), Some(-5 * 3600));
        // After the last transition the footer rules apply:
        // July 2030 is EDT even though no transition is recorded.
        assert_eq!(zone.type_at(unix(2030, 7, 1, 0)).unwrap().abbrev, "EDT");
        assert_eq!(zone.type_at(unix(2030, 1, 1, 0)).unwrap().abbrev, "EST");
        let (when, ty) = zone.next_transition(unix(2026, 1, 1, 0)).unwrap();
        assert_eq!(when, unix(2026, 3, 8, 7 * 3600));
        assert_eq!(ty.abbrev, "EDT");
        assert_eq!(
            zone.transitions_between(unix(2026, 1, 1, 0), unix(2027, 1, 1, 0))
                .len(),
            2
        );
        assert_eq!(zone.distinct_offsets(), vec![-5 * 3600, -4 * 3600]);
    }

    #[test]
    fn tzif_local_gap_and_fold() {
        let zone = parse_tzif(&sample_tzif_v2()).unwrap();
        // 2026-03-08 02:30 local never happens.
        let gap = resolve_local_tzif(&zone, CivilDate::new(2026, 3, 8).unwrap(), 2 * 3600 + 1800)
            .unwrap();
        assert_eq!(
            gap,
            LocalTimeResolution::Gap {
                transition: Some(unix(2026, 3, 8, 7 * 3600))
            }
        );
        // 2026-11-01 01:30 local happens twice.
        let fold =
            resolve_local_tzif(&zone, CivilDate::new(2026, 11, 1).unwrap(), 3600 + 1800).unwrap();
        assert_eq!(
            fold,
            LocalTimeResolution::Ambiguous(
                unix(2026, 11, 1, 5 * 3600 + 1800),
                unix(2026, 11, 1, 6 * 3600 + 1800)
            )
        );
        // Ordinary time is unique.
        let plain =
            resolve_local_tzif(&zone, CivilDate::new(2026, 6, 1).unwrap(), 12 * 3600).unwrap();
        assert_eq!(
            plain,
            LocalTimeResolution::Unique(unix(2026, 6, 1, 16 * 3600))
        );
        assert!(resolve_local_tzif(&zone, CivilDate::new(2026, 6, 1).unwrap(), 86_400).is_none());
    }

    #[test]
    fn tzif_rejects_hostile_input() {
        assert!(parse_tzif(b"").is_err());
        assert!(parse_tzif(b"NOPE").is_err());
        let good = sample_tzif_v2();
        assert!(parse_tzif(&good[..good.len() - 3]).is_err());
        let mut bad_magic = good.clone();
        bad_magic[0] = b'X';
        assert!(parse_tzif(&bad_magic).is_err());
        // Absurd transition count in the first header.
        let mut huge = header(b'2', u32::MAX, 2, 8, 0);
        huge.extend_from_slice(&[0u8; 64]);
        assert!(parse_tzif(&huge).is_err());
        // Oversized file.
        assert!(parse_tzif(&vec![0u8; MAX_TZIF_BYTES + 1]).is_err());
        // A footer that is not a valid POSIX TZ is refused.
        let mut bad_footer = good.clone();
        let at = bad_footer.len() - 5;
        bad_footer[at] = b'!';
        assert!(parse_tzif(&bad_footer).is_err());
    }

    #[test]
    fn tzif_v1_fixed_zone() {
        let abbrev = b"JST\0";
        let mut bytes = header(0, 0, 1, abbrev.len() as u32, 0);
        bytes.extend_from_slice(&(9 * 3600i32).to_be_bytes());
        bytes.push(0);
        bytes.push(0);
        bytes.extend_from_slice(abbrev);
        let zone = parse_tzif(&bytes).unwrap();
        assert_eq!(zone.version, 1);
        assert_eq!(zone.offset_secs_at(1_700_000_000), Some(9 * 3600));
        assert_eq!(zone.type_at(0).unwrap().abbrev, "JST");
        assert!(zone.next_transition(0).is_none());
    }

    #[test]
    fn posix_us_and_eu_rules() {
        let us = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        assert_eq!(us.std_offset_secs, -5 * 3600);
        assert_eq!(us.dst.as_ref().unwrap().offset_secs, -4 * 3600);
        // 2026: DST starts Sun Mar 8 02:00 EST = 07:00Z,
        // ends Sun Nov 1 02:00 EDT = 06:00Z.
        assert_eq!(
            posix_transitions_for_year(&us, 2026),
            vec![
                (unix(2026, 3, 8, 7 * 3600), true),
                (unix(2026, 11, 1, 6 * 3600), false)
            ]
        );
        assert_eq!(posix_offset_at(&us, unix(2026, 7, 1, 0)).unwrap().2, "EDT");
        let eu = parse_posix_tz("CET-1CEST,M3.5.0,M10.5.0/3").unwrap();
        // EU switches at 01:00Z on the last Sundays.
        assert_eq!(
            posix_transitions_for_year(&eu, 2026),
            vec![
                (unix(2026, 3, 29, 3600), true),
                (unix(2026, 10, 25, 3600), false)
            ]
        );
        let days = posix_dst_days_in_year(&eu, 2026).unwrap();
        assert!((209.0..211.0).contains(&days), "eu dst days {days}");
    }

    #[test]
    fn posix_southern_fixed_and_angle_names() {
        let nz = parse_posix_tz("NZST-12NZDT,M9.5.0,M4.1.0/3").unwrap();
        // January is DST (started previous September).
        let (off, is_dst, name) = posix_offset_at(&nz, unix(2026, 1, 15, 0)).unwrap();
        assert_eq!((off, is_dst, name.as_str()), (13 * 3600, true, "NZDT"));
        let (off, is_dst, _) = posix_offset_at(&nz, unix(2026, 6, 15, 0)).unwrap();
        assert_eq!((off, is_dst), (12 * 3600, false));
        let fixed = parse_posix_tz("JST-9").unwrap();
        assert!(fixed.dst.is_none());
        assert_eq!(posix_offset_at(&fixed, 0).unwrap().0, 9 * 3600);
        assert_eq!(posix_dst_days_in_year(&fixed, 2026), Some(0.0));
        let angle = parse_posix_tz("<+01>-1<+02>,M3.5.0,M10.5.0/3").unwrap();
        assert_eq!(angle.std_name, "+01");
        assert_eq!(
            posix_offset_at(&angle, unix(2026, 7, 1, 0)).unwrap().0,
            2 * 3600
        );
        // Half-hour offsets and explicit DST offset.
        let half = parse_posix_tz("ACST-9:30ACDT-10:30,M10.1.0,M4.1.0/3").unwrap();
        assert_eq!(half.std_offset_secs, 9 * 3600 + 1800);
        assert_eq!(half.dst.unwrap().offset_secs, 10 * 3600 + 1800);
    }

    #[test]
    fn posix_julian_and_zero_based_rules() {
        // J96 = Apr 6 every year (Feb 29 never counted);
        // 95 zero-based = Apr 6 in a leap year, Apr 5 else.
        let j = parse_posix_tz("XXX5YYY,J96,J302").unwrap();
        let t = posix_transitions_for_year(&j, 2028);
        assert_eq!(t[0].0, unix(2028, 4, 6, 7 * 3600));
        let z = parse_posix_tz("XXX5YYY,95,301").unwrap();
        assert_eq!(
            posix_transitions_for_year(&z, 2028)[0].0,
            unix(2028, 4, 5, 7 * 3600)
        );
        assert_eq!(
            posix_transitions_for_year(&z, 2027)[0].0,
            unix(2027, 4, 6, 7 * 3600)
        );
        // Negative switch time (v3 style): 25:00 previous
        // evening is written /-1 on the rule day... here
        // /24 means midnight at the end of the rule day.
        let late = parse_posix_tz("EST5EDT,M3.2.0/24,M11.1.0").unwrap();
        assert_eq!(
            posix_transitions_for_year(&late, 2026)[0].0,
            unix(2026, 3, 9, 5 * 3600)
        );
    }

    #[test]
    fn posix_rejects_bad_strings() {
        for bad in [
            "",
            "ES5",
            "EST",
            "EST5EDT",
            "EST5EDT,M3.2.0",
            "EST5EDT,M13.2.0,M11.1.0",
            "EST5EDT,M3.6.0,M11.1.0",
            "EST5EDT,J366,J1",
            "EST 5",
            "EST25",
            "<+1>-1",
            "EST5EDT,M3.2.0,M11.1.0junk",
        ] {
            assert!(parse_posix_tz(bad).is_err(), "accepted {bad:?}");
        }
    }

    const SAMPLE_ICS: &str = "BEGIN:VCALENDAR\r\n\
        VERSION:2.0\r\n\
        PRODID:-//Example//EN\r\n\
        BEGIN:VTIMEZONE\r\n\
        TZID:America/New_York\r\n\
        END:VTIMEZONE\r\n\
        BEGIN:VEVENT\r\n\
        UID:standup-1\r\n\
        SUMMARY:Team standup\\, daily\r\n\
        DTSTART;TZID=America/New_York:20261214T093000\r\n\
        DTEND;TZID=America/New_York:20261214T100000\r\n\
        RRULE:FREQ=DAILY;COUNT=5\r\n\
        EXDATE;TZID=America/New_York:20261216T093000\r\n\
        LOCATION:Room 4\\; north\r\n\
        END:VEVENT\r\n\
        BEGIN:VEVENT\r\n\
        UID:flight-1\r\n\
        SUMMARY:Flight to London with a very long summary that was fold\r\n \
        ed across lines\r\n\
        DTSTART:20261220T140000Z\r\n\
        DURATION:PT7H30M\r\n\
        STATUS:CONFIRMED\r\n\
        SEQUENCE:3\r\n\
        END:VEVENT\r\n\
        BEGIN:VEVENT\r\n\
        UID:holiday\r\n\
        SUMMARY:All day\r\n\
        DTSTART;VALUE=DATE:20261225\r\n\
        END:VEVENT\r\n\
        BEGIN:VTODO\r\n\
        SUMMARY:Not an event\r\n\
        END:VTODO\r\n\
        BEGIN:VEVENT\r\n\
        SUMMARY:Broken, no start\r\n\
        END:VEVENT\r\n\
        END:VCALENDAR\r\n";

    #[test]
    fn ics_import_parses_events() {
        let cal = parse_ics(SAMPLE_ICS, -300).unwrap();
        assert_eq!(cal.version.as_deref(), Some("2.0"));
        assert_eq!(cal.timezone_ids, vec!["America/New_York"]);
        assert_eq!(cal.events.len(), 3);
        assert_eq!(cal.skipped_components, 2); // VTODO + broken VEVENT
        let standup = &cal.events[0];
        assert_eq!(standup.summary, "Team standup, daily");
        assert_eq!(standup.location.as_deref(), Some("Room 4; north"));
        assert_eq!(standup.dtstart_tzid.as_deref(), Some("America/New_York"));
        // 09:30 at UTC-5 = 14:30Z.
        assert_eq!(standup.dtstart_unix, unix(2026, 12, 14, 14 * 3600 + 1800));
        assert_eq!(standup.occurrence_len_secs(), 1800);
        let flight = &cal.events[1];
        assert!(flight.summary.ends_with("folded across lines"));
        assert_eq!(flight.duration_secs, Some(7 * 3600 + 1800));
        assert_eq!(flight.sequence, Some(3));
        let holiday = &cal.events[2];
        assert!(holiday.dtstart_is_date);
        assert_eq!(holiday.occurrence_len_secs(), 86_400);
    }

    #[test]
    fn ics_occurrences_busy_and_free() {
        let cal = parse_ics(SAMPLE_ICS, -300).unwrap();
        let standup = &cal.events[0];
        let occ = ics_event_occurrences(
            standup,
            unix(2026, 12, 14, 0),
            unix(2026, 12, 21, 0),
            512,
            -300,
        );
        // 5 daily occurrences minus the Dec 16 EXDATE.
        assert_eq!(occ.len(), 4);
        assert!(!occ.contains(&unix(2026, 12, 16, 14 * 3600 + 1800)));
        // Busy on Dec 14: just the 30-minute standup.
        assert_eq!(
            ics_busy_secs(&cal, unix(2026, 12, 14, 0), unix(2026, 12, 15, 0), -300),
            1800
        );
        let free = ics_free_slots(
            &cal,
            unix(2026, 12, 14, 14 * 3600),
            unix(2026, 12, 14, 16 * 3600),
            900,
            -300,
        );
        assert_eq!(free.len(), 2);
        assert_eq!(free[0].len_secs(), 1800);
        assert_eq!(free[1].len_secs(), 3600);
    }

    #[test]
    fn ics_text_escape_and_fold_round_trip() {
        let raw = "a,b;c\\d\ne";
        assert_eq!(ics_unescape_text(&ics_escape_text(raw)), raw);
        let long = "SUMMARY:".to_string() + &"é".repeat(60);
        let folded = ics_fold_line(&long);
        for line in folded.split("\r\n") {
            assert!(line.len() <= 75, "folded line {} bytes", line.len());
        }
        let unfolded: String = folded.replace("\r\n ", "");
        assert_eq!(unfolded, long);
    }

    #[test]
    fn ics_rejects_structural_garbage() {
        assert!(parse_ics("", 0).is_err());
        assert!(parse_ics("BEGIN:VEVENT\r\nEND:VEVENT\r\n", 0).is_err());
        assert!(parse_ics("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nEND:VCALENDAR\r\n", 0).is_err());
        assert!(parse_ics(SAMPLE_ICS, 9999).is_err());
        let huge = "x".repeat(MAX_ICS_CHARS + 1);
        assert!(parse_ics(&huge, 0).is_err());
        // Cancelled events produce no occurrences.
        let mut cal = parse_ics(SAMPLE_ICS, -300).unwrap();
        cal.events[1].status = Some("CANCELLED".into());
        assert!(ics_event_occurrences(
            &cal.events[1],
            unix(2026, 12, 1, 0),
            unix(2027, 1, 1, 0),
            10,
            -300
        )
        .is_empty());
    }

    #[test]
    fn weighted_interval_scheduling_picks_optimum() {
        // Greedy by weight would take id 2 (w5) blocking
        // both neighbours; optimum is 1+3+4 = 9.
        let items = [
            WeightedInterval {
                id: 1,
                start_min: 0,
                end_min: 60,
                weight: 3,
            },
            WeightedInterval {
                id: 2,
                start_min: 30,
                end_min: 120,
                weight: 5,
            },
            WeightedInterval {
                id: 3,
                start_min: 60,
                end_min: 120,
                weight: 3,
            },
            WeightedInterval {
                id: 4,
                start_min: 120,
                end_min: 180,
                weight: 3,
            },
            WeightedInterval {
                id: 5,
                start_min: 10,
                end_min: 10,
                weight: 99,
            },
        ];
        let plan = weighted_interval_scheduling(&items);
        assert_eq!(plan.chosen_ids, vec![1, 3, 4]);
        assert_eq!(plan.total_weight, 9);
        assert_eq!(plan.busy_min, 180);
        assert!(weighted_interval_scheduling(&[]).chosen_ids.is_empty());
    }

    #[test]
    fn moore_hodgson_maximises_on_time() {
        // Durations/deadlines (2,3) (3,4) (2,5) (4,7)
        // (3,9): no 4-subset is feasible, 3 is optimal.
        let jobs = [
            SchedJob::new(1, 2, 3),
            SchedJob::new(2, 3, 4),
            SchedJob::new(3, 2, 5),
            SchedJob::new(4, 4, 7),
            SchedJob::new(5, 3, 9),
        ];
        let plan = moore_hodgson(&jobs).unwrap();
        assert_eq!(plan.on_time_ids, vec![1, 3, 5]);
        assert_eq!(plan.late_ids.len(), 2);
        assert_eq!(plan.finish_min, 7);
        // Verify the on-time block really meets deadlines.
        let mut clock = 0u64;
        for id in &plan.on_time_ids {
            let job = jobs.iter().find(|j| j.id == *id).unwrap();
            clock += u64::from(job.duration_min);
            assert!(clock <= u64::from(job.deadline_min));
        }
        let mut released = jobs;
        released[0].release_min = 10;
        assert!(moore_hodgson(&released).is_none());
    }

    #[test]
    fn smith_rule_beats_naive_orders() {
        let mut a = SchedJob::new(1, 10, u32::MAX);
        a.weight = 1;
        let mut b = SchedJob::new(2, 3, u32::MAX);
        b.weight = 3;
        let mut c = SchedJob::new(3, 5, u32::MAX);
        c.weight = 1;
        let jobs = [a, b, c];
        let order = smith_rule_order(&jobs);
        assert_eq!(order, vec![2, 3, 1]);
        let best = weighted_completion_sum(&jobs, &order);
        for perm in [[1, 2, 3], [1, 3, 2], [2, 1, 3], [3, 1, 2], [3, 2, 1]] {
            assert!(best <= weighted_completion_sum(&jobs, &perm));
        }
    }

    #[test]
    fn edf_preempts_and_meets_deadlines() {
        // Long low-urgency job released at 0, urgent job at 2.
        let mut long = SchedJob::new(1, 10, 20);
        long.release_min = 0;
        let mut urgent = SchedJob::new(2, 3, 6);
        urgent.release_min = 2;
        let out = edf_schedule(&[long, urgent]);
        assert_eq!(out.len(), 2);
        let urgent_out = out.iter().find(|o| o.id == 2).unwrap();
        assert_eq!(urgent_out.completion_min, 5);
        assert!(urgent_out.met_deadline);
        let long_out = out.iter().find(|o| o.id == 1).unwrap();
        assert_eq!(long_out.completion_min, 13);
        assert_eq!(long_out.preemptions, 1);
        // Infeasible set: EDF still reports the miss.
        let impossible = [SchedJob::new(1, 10, 5), SchedJob::new(2, 10, 8)];
        let out = edf_schedule(&impossible);
        assert!(out.iter().any(|o| !o.met_deadline));
        // Zero-duration job completes at release.
        let mut zero = SchedJob::new(9, 0, 100);
        zero.release_min = 42;
        assert_eq!(edf_schedule(&[zero])[0].completion_min, 42);
    }

    #[test]
    fn focus_packing_first_fit_decreasing() {
        let tasks = [(1, 40), (2, 30), (3, 25), (4, 20), (5, 90), (6, 10)];
        let plan = pack_focus_blocks(&tasks, 50, 10, 4);
        // 40+10, 30+20, 25 alone; 90 is oversized.
        assert_eq!(plan.blocks.len(), 3);
        assert_eq!(plan.unscheduled_ids, vec![5]);
        assert_eq!(plan.blocks[0].start_min, 0);
        assert_eq!(plan.blocks[1].start_min, 60);
        assert_eq!(plan.finish_min, 170);
        assert!(plan.blocks.iter().all(|b| b.used_min <= 50));
        // Block cap respected.
        let capped = pack_focus_blocks(&tasks, 50, 10, 1);
        assert_eq!(capped.blocks.len(), 1);
        assert_eq!(capped.unscheduled_ids.len(), 4);
    }

    #[test]
    fn critical_path_finds_slack_and_cycles() {
        let tasks = [
            DagTask {
                id: 1,
                duration_min: 30,
                depends_on: vec![],
            },
            DagTask {
                id: 2,
                duration_min: 20,
                depends_on: vec![1],
            },
            DagTask {
                id: 3,
                duration_min: 50,
                depends_on: vec![1],
            },
            DagTask {
                id: 4,
                duration_min: 10,
                depends_on: vec![2, 3],
            },
        ];
        let (project, entries) = critical_path(&tasks).unwrap();
        assert_eq!(project, 90);
        let e2 = entries.iter().find(|e| e.id == 2).unwrap();
        assert_eq!(e2.slack_min, 30);
        assert!(!e2.on_critical_path);
        for id in [1, 3, 4] {
            assert!(
                entries
                    .iter()
                    .find(|e| e.id == id)
                    .unwrap()
                    .on_critical_path
            );
        }
        let cyclic = [
            DagTask {
                id: 1,
                duration_min: 5,
                depends_on: vec![2],
            },
            DagTask {
                id: 2,
                duration_min: 5,
                depends_on: vec![1],
            },
        ];
        assert!(critical_path(&cyclic).is_none());
        let unknown = [DagTask {
            id: 1,
            duration_min: 5,
            depends_on: vec![99],
        }];
        assert!(critical_path(&unknown).is_none());
    }

    fn habit_span(start: CivilDate, values: &[f64]) -> Vec<HabitDay> {
        values
            .iter()
            .enumerate()
            .map(|(i, v)| HabitDay {
                date: start.add_days(i as i64).unwrap(),
                value: *v,
            })
            .collect()
    }

    #[test]
    fn habit_strength_grows_and_decays() {
        let start = CivilDate::new(2026, 1, 1).unwrap();
        let perfect = habit_span(start, &[1.0; 30]);
        let s = habit_strength(&perfect, 13.0).unwrap();
        assert!((0.75..0.85).contains(&s), "strength {s}");
        // One missed day dents, does not reset.
        let mut with_miss = habit_span(start, &[1.0; 30]);
        with_miss.push(HabitDay {
            date: start.add_days(30).unwrap(),
            value: 0.0,
        });
        let s2 = habit_strength(&with_miss, 13.0).unwrap();
        assert!(s2 < s && s2 > 0.7, "after miss {s2}");
        // Unlogged gap decays like explicit zeros.
        let gappy = vec![
            HabitDay {
                date: start,
                value: 1.0,
            },
            HabitDay {
                date: start.add_days(29).unwrap(),
                value: 1.0,
            },
        ];
        assert!(habit_strength(&gappy, 13.0).unwrap() < 0.2);
        // Forecast: from 0 to 0.8 perfect days at hl=13.
        let days = habit_days_to_target(0.0, 0.8, 13.0, 1.0).unwrap();
        assert!((28..=32).contains(&days), "days {days}");
        assert_eq!(habit_days_to_target(0.9, 0.8, 13.0, 1.0), Some(0));
        assert_eq!(habit_days_to_target(0.0, 0.8, 13.0, 0.5), None);
        assert!(habit_strength(&[], 13.0).is_none());
        assert!(habit_strength(&perfect, f64::NAN).is_none());
    }

    #[test]
    fn habit_weekday_and_lapse_views() {
        // 2026-01-05 is a Monday; log Mon-Fri done,
        // weekends missed, for three weeks.
        let start = CivilDate::new(2026, 1, 5).unwrap();
        assert_eq!(start.weekday(), 1);
        let values: Vec<f64> = (0..21).map(|i| if i % 7 < 5 { 1.0 } else { 0.0 }).collect();
        let days = habit_span(start, &values);
        let profile = habit_weekday_profile(&days).unwrap();
        assert_eq!(profile[1].done_rate, 1.0); // Monday
        assert_eq!(profile[6].done_rate, 0.0); // Saturday
        assert_eq!(profile[0].done_rate, 0.0); // Sunday
        let report = habit_lapse_report(&days, 2).unwrap();
        assert_eq!(report.lapses, 3);
        assert_eq!(report.longest_lapse_days, 2);
        assert_eq!(report.done_days, 15);
        assert_eq!(report.span_days, 21);
        assert_eq!(report.mean_recovery_days, Some(2.0));
        // A long current lapse is reported as running.
        let mut tail = days.clone();
        for i in 21..28 {
            tail.push(HabitDay {
                date: start.add_days(i).unwrap(),
                value: 0.0,
            });
        }
        let report = habit_lapse_report(&tail, 2).unwrap();
        // The final weekend plus the extra week is one
        // 9-day running lapse.
        assert_eq!(report.current_lapse_days, 9);
        assert_eq!(report.longest_lapse_days, 9);
    }

    #[test]
    fn focus_analytics_summarises_sessions() {
        let mut samples = Vec::new();
        // Mornings complete; evenings do not.
        for _ in 0..4 {
            samples.push(FocusSample {
                planned_min: 50,
                actual_min: 50,
                interruptions: 1,
                completed: true,
                start_hour: 9,
            });
        }
        for _ in 0..4 {
            samples.push(FocusSample {
                planned_min: 25,
                actual_min: 10,
                interruptions: 3,
                completed: false,
                start_hour: 21,
            });
        }
        let a = focus_analytics(&samples).unwrap();
        assert_eq!(a.sessions, 8);
        assert_eq!(a.completion_rate, 0.5);
        assert_eq!(a.median_actual_min, 30.0);
        assert_eq!(a.deep_work_ratio, 0.5);
        assert_eq!(a.best_start_bucket, Some(8));
        assert_eq!(a.best_length_bucket, Some(1));
        assert!(a.trend_min < 0.0);
        assert!(focus_analytics(&[]).is_none());
        let bad = [FocusSample {
            planned_min: 25,
            actual_min: 25,
            interruptions: 0,
            completed: true,
            start_hour: 24,
        }];
        assert!(focus_analytics(&bad).is_none());
    }

    #[test]
    fn focus_cycle_advice_fits_window() {
        let advice = recommend_focus_cycle(240, 1.0).unwrap();
        assert!(advice.cycles >= 2);
        assert!(advice.work_min >= 15 && advice.work_min <= 90);
        let used = advice.cycles * (advice.work_min + advice.break_min);
        assert!(used <= 240);
        assert!(advice.effective_min > 100.0);
        assert!(recommend_focus_cycle(10, 1.0).is_none());
        assert!(recommend_focus_cycle(240, f64::NAN).is_none());
        // Higher stamina never predicts fewer effective
        // minutes over the same search space.
        let low = recommend_focus_cycle(480, 0.5).unwrap();
        let high = recommend_focus_cycle(480, 2.0).unwrap();
        assert!(high.effective_min >= low.effective_min);
    }
}
