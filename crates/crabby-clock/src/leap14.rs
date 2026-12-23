//! Leap-14 depth: TZif *writing* (versions 2/3/4, the
//! inverse of Leap-9's parser) with structural validation,
//! POSIX `TZ` formatting (the inverse of Leap-9's parser)
//! and evaluator depth (next transition, offset segments,
//! local-time resolution with gap/fold policies); the
//! leap-second table as data (full history, NTP
//! `leap-seconds.list` parse/write with expiry, linear
//! smear windows, 23:59:60 labelling, TAI/GPS/TT offsets);
//! calendar depth (ISO 8601 week dates both ways with
//! parsing, Julian/Gregorian cutover presets with
//! skipped-day classification, proleptic Julian and
//! Revised Julian conversion, Hebrew molad / Rosh Hashanah
//! postponement arithmetic, tabular Islamic epoch and
//! leap-set variants); astronomical depth (truncated
//! periodic-term Moon longitude/distance/illumination with
//! quarter refinement, Saros/inex/tritos series projection,
//! planetary synodic periods, retrograde intervals and
//! conjunction search over Leap-12 positions); scheduling
//! and finance depth (cron next-fire under a POSIX zone
//! with DST gap/fold policies, business-calendar models
//! with configurable weekends, date-adjustment and
//! day-count conventions, settlement arithmetic); and
//! time-series depth (bucket resampling, gap filling,
//! rolling statistics, LTTB downsampling, as-of alignment).
//!
//! Everything is pure and deterministic. Hostile inputs
//! (oversized slices, non-finite floats, invalid dates,
//! instants near the `i64` extremes — `unsigned_abs` bound
//! checks so `i64::MIN` is refused, never wrapped) are
//! refused or capped instead of panicking; arithmetic on
//! caller-controlled values is checked or saturating and
//! every list result is bounded by the caps below. Honest
//! limits: the Moon series is a truncated Meeus-style
//! model (arcminutes, not arcseconds); Saros projection is
//! mean-motion — it predicts *when* a series member falls
//! and roughly how far west, not magnitude or path; the
//! Hebrew arithmetic is the standard molad/dehiyyot model
//! (exact for the arithmetic calendar); tabular Islamic
//! variants are arithmetic calendars, not crescent
//! sighting; cron-under-DST follows the stated policies,
//! which differ between real cron daemons.

use crate::leap12::{planet_position, Planet};
use crate::leap7::CronExpr;
use crate::leap9::{posix_offset_at, PosixRule, PosixRuleDay, PosixTz, TzifZone};
use crate::planner::CivilDate;
use crate::time::{civil_from_unix, Civil};

pub const MAX_TZIF_WRITE_TRANSITIONS: usize = 4_096;
pub const MAX_TZIF_WRITE_TYPES: usize = 64;
/// Capped at the parser's limit so a written file always
/// parses back (proof round 2: 256 leaps / 32-char
/// abbreviations wrote files `parse_tzif` refused).
pub const MAX_TZIF_WRITE_LEAPS: usize = 128;
pub const MAX_TZIF_ABBREV_CHARS: usize = 16;
pub const MAX_OFFSET_SEGMENTS: usize = 4_096;
pub const MAX_LEAP_FILE_CHARS: usize = 65_536;
pub const MAX_LEAP_FILE_ENTRIES: usize = 512;
pub const MAX_SERIES_MEMBERS: usize = 128;
pub const MAX_RETROGRADE_SCAN_DAYS: i64 = 36_500;
pub const MAX_CONJUNCTION_SCAN_DAYS: i64 = 36_500;
pub const MAX_CRON_DST_SEARCH_MINUTES: i64 = 600_000;
pub const MAX_CRON_DST_FIRES: usize = 512;
/// Combined minute-step budget across *all* fires in one
/// [`cron_fires_in_zone`] call (the per-fire search bound is
/// [`MAX_CRON_DST_SEARCH_MINUTES`]). Without a combined cap,
/// 512 sparse fires could each scan 600,000 minutes
/// (~307M steps); with it, worst-case work per call is
/// bounded while frequent schedules (e.g. 512 daily fires,
/// ~737k steps) still fit.
pub const MAX_CRON_DST_TOTAL_SEARCH_MINUTES: i64 = 1_200_000;
pub const MAX_BUSINESS_HOLIDAYS: usize = 4_096;
pub const MAX_SETTLE_DAYS: i64 = 36_500;
pub const MAX_TS_POINTS: usize = 65_536;
pub const MAX_RESAMPLE_BUCKETS: usize = 65_536;
/// Instants with magnitude beyond this are refused by the
/// astronomy / evaluator entry points (about ±31,700 years,
/// far inside `i64` so day arithmetic cannot overflow).
pub const MAX_UNIX_MAGNITUDE: i64 = 1_000_000_000_000;

fn bounded_unix(unix: i64) -> bool {
    unix.unsigned_abs() <= MAX_UNIX_MAGNITUDE as u64
}

fn finite_in(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

/// A computed result, refused (`None`) when it is not
/// finite: finite-but-huge inputs must not surface as
/// `Some(inf)` / `Some(NaN)`.
fn finite_some(value: f64) -> Option<f64> {
    value.is_finite().then_some(value)
}

/// Power-of-two scale from the largest magnitude, so
/// dividing by it is exact and scaled values lie in
/// [0, 2). Subnormal-only inputs scale by the smallest
/// subnormal, turning them into exact integers.
fn pow2_scale14(max_abs: f64) -> f64 {
    let exponent = (max_abs.to_bits() >> 52) & 0x7ff;
    if exponent == 0 {
        f64::from_bits(1)
    } else {
        f64::from_bits(exponent << 52)
    }
}

/// One Neumaier (improved Kahan) compensated-addition
/// step: `(sum, compensation)` plus `x`, where the
/// compensation accumulates the exact rounding error of
/// each addition. Plain summation loses a small term
/// added to a large running total even when a later
/// cancellation would have exposed it — `(1e17 + 1) -
/// 1e17` summed to 0, not 1 — while the compensated pair
/// keeps the unit term in the compensation.
fn compensated_add14((sum, compensation): (f64, f64), x: f64) -> (f64, f64) {
    let total = sum + x;
    let error = if sum.abs() >= x.abs() {
        (sum - total) + x
    } else {
        (x - total) + sum
    };
    (total, compensation + error)
}

/// Mean that stays accurate at both ends of the range:
/// dividing each value by the count first underflows
/// subnormal inputs to 0, and summing first overflows
/// huge inputs to inf. Scaling by a power of two is
/// exact at either end. The scaled sum is compensated
/// (see [`compensated_add14`]) so cancellation between
/// large opposite terms does not erase small ones; the
/// compensation is folded in only after dividing by the
/// count, so it is not rounded away against a large sum
/// that a later term would have cancelled.
fn mean_scaled14(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let max_abs = values.iter().map(|v| v.abs()).fold(0.0f64, f64::max);
    if max_abs == 0.0 {
        return 0.0;
    }
    let scale = pow2_scale14(max_abs);
    let (sum, compensation) = values
        .iter()
        .map(|v| v / scale)
        .fold((0.0, 0.0), compensated_add14);
    let count = values.len() as f64;
    (sum / count + compensation / count) * scale
}

fn norm360(deg: f64) -> f64 {
    let d = deg % 360.0;
    if d < 0.0 {
        d + 360.0
    } else {
        d
    }
}

/// Signed smallest angular difference `a - b`, -180..180.
fn angle_diff(a: f64, b: f64) -> f64 {
    let d = norm360(a - b);
    if d > 180.0 {
        d - 360.0
    } else {
        d
    }
}

// ---------- TZif writing (RFC 8536) ----------

/// One local-time type to write into a TZif file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzWriteType {
    pub offset_secs: i32,
    pub is_dst: bool,
    pub abbrev: String,
}

/// A zone description ready for [`write_tzif`]. Transitions
/// must be strictly increasing; `type_index` refers into
/// `types`. `footer` is a POSIX `TZ` string (versions 2+).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzWriteZone {
    pub transitions: Vec<(i64, usize)>,
    pub types: Vec<TzWriteType>,
    /// `(transition unix, total correction seconds)`.
    pub leap_seconds: Vec<(i64, i32)>,
    pub footer: Option<String>,
}

fn valid_abbrev(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= MAX_TZIF_ABBREV_CHARS
        && s.chars()
            .all(|c| c.is_ascii_graphic() && c != ',' && c != ';')
}

/// Structural validation shared by the writer; returns a
/// human-readable refusal reason. Checks caps, ordering,
/// index ranges, offset sanity (±24 h), abbreviation shape,
/// leap-record monotonicity, and footer parseability.
pub fn validate_tz_write_zone(zone: &TzWriteZone) -> Result<(), String> {
    if zone.types.is_empty() || zone.types.len() > MAX_TZIF_WRITE_TYPES {
        return Err("type count empty or over cap".into());
    }
    if zone.transitions.len() > MAX_TZIF_WRITE_TRANSITIONS {
        return Err("transition count over cap".into());
    }
    if zone.leap_seconds.len() > MAX_TZIF_WRITE_LEAPS {
        return Err("leap record count over cap".into());
    }
    for t in &zone.types {
        if t.offset_secs.unsigned_abs() > 86_400 {
            return Err("type offset beyond ±24h".into());
        }
        if !valid_abbrev(&t.abbrev) {
            // Never echo the abbreviation: it is
            // caller-controlled and may be arbitrarily long,
            // so the error must stay bounded.
            return Err("invalid abbreviation".into());
        }
    }
    let mut prev: Option<i64> = None;
    for (unix, idx) in &zone.transitions {
        if !bounded_unix(*unix) {
            return Err("transition instant out of range".into());
        }
        if *idx >= zone.types.len() {
            return Err("transition type index out of range".into());
        }
        if prev.is_some_and(|p| *unix <= p) {
            return Err("transitions not strictly increasing".into());
        }
        prev = Some(*unix);
    }
    let mut prev: Option<(i64, i32)> = None;
    for (unix, corr) in &zone.leap_seconds {
        if !bounded_unix(*unix) || corr.unsigned_abs() > 1_000 {
            return Err("leap record out of range".into());
        }
        if let Some((pu, pc)) = prev {
            if *unix <= pu {
                return Err("leap records not strictly increasing".into());
            }
            if (*corr - pc).unsigned_abs() != 1 {
                return Err("leap correction must step by one second".into());
            }
        }
        prev = Some((*unix, *corr));
    }
    if let Some(footer) = &zone.footer {
        crate::leap9::parse_posix_tz(footer)
            .map_err(|e| format!("footer is not a valid POSIX TZ string: {e}"))?;
    }
    Ok(())
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn tzif_header(out: &mut Vec<u8>, version: u8, zone: &TzWriteZone, abbrev_bytes: usize) {
    out.extend_from_slice(b"TZif");
    out.push(if version == 1 { 0 } else { b'0' + version });
    out.extend_from_slice(&[0u8; 15]);
    // isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt
    push_u32(out, 0);
    push_u32(out, 0);
    push_u32(out, zone.leap_seconds.len() as u32);
    push_u32(out, zone.transitions.len() as u32);
    push_u32(out, zone.types.len() as u32);
    push_u32(out, abbrev_bytes as u32);
}

fn tzif_block(out: &mut Vec<u8>, zone: &TzWriteZone, wide: bool, abbrev_offsets: &[usize]) {
    for (unix, _) in &zone.transitions {
        if wide {
            out.extend_from_slice(&unix.to_be_bytes());
        } else {
            out.extend_from_slice(&(*unix as i32).to_be_bytes());
        }
    }
    for (_, idx) in &zone.transitions {
        out.push(*idx as u8);
    }
    for (i, t) in zone.types.iter().enumerate() {
        out.extend_from_slice(&t.offset_secs.to_be_bytes());
        out.push(u8::from(t.is_dst));
        out.push(abbrev_offsets[i] as u8);
    }
    for t in &zone.types {
        out.extend_from_slice(t.abbrev.as_bytes());
        out.push(0);
    }
    for (unix, corr) in &zone.leap_seconds {
        if wide {
            out.extend_from_slice(&unix.to_be_bytes());
        } else {
            out.extend_from_slice(&(*unix as i32).to_be_bytes());
        }
        out.extend_from_slice(&corr.to_be_bytes());
    }
    // std/wall and UT/local indicator arrays are empty
    // (counts are zero in the header).
}

/// Serialise a zone as TZif. Versions 2, 3 and 4 write the
/// 32-bit block (transitions clamped into the `i32` range,
/// as RFC 8536 requires the first block to be a usable
/// approximation), then the 64-bit block, then the
/// newline-wrapped POSIX footer. Version 4 additionally
/// requires the footer to be present when DST rules extend
/// beyond the last transition — enforced here as: v4 needs
/// a footer. Version 1 is refused (the parser reads it,
/// but writing new v1 files loses information).
pub fn write_tzif(zone: &TzWriteZone, version: u8) -> Result<Vec<u8>, String> {
    if !(2..=4).contains(&version) {
        return Err("only TZif versions 2, 3 and 4 are written".into());
    }
    if version == 4 && zone.footer.is_none() {
        return Err("TZif version 4 requires a POSIX footer".into());
    }
    validate_tz_write_zone(zone)?;
    let abbrev_bytes: usize = zone.types.iter().map(|t| t.abbrev.len() + 1).sum();
    if abbrev_bytes > 255 {
        return Err("abbreviation table over 255 bytes".into());
    }
    let mut abbrev_offsets = Vec::with_capacity(zone.types.len());
    let mut acc = 0usize;
    for t in &zone.types {
        abbrev_offsets.push(acc);
        acc += t.abbrev.len() + 1;
    }
    // 32-bit approximation: clamp instants into i32 range
    // and drop duplicates created by clamping.
    let mut narrow = zone.clone();
    narrow.transitions = zone
        .transitions
        .iter()
        .map(|(u, i)| ((*u).clamp(i64::from(i32::MIN), i64::from(i32::MAX)), *i))
        .collect();
    narrow.transitions.dedup_by(|a, b| a.0 == b.0);
    narrow.leap_seconds = zone
        .leap_seconds
        .iter()
        .map(|(u, c)| ((*u).clamp(i64::from(i32::MIN), i64::from(i32::MAX)), *c))
        .collect();
    narrow.leap_seconds.dedup_by(|a, b| a.0 == b.0);

    let mut out = Vec::new();
    tzif_header(&mut out, version, &narrow, abbrev_bytes);
    tzif_block(&mut out, &narrow, false, &abbrev_offsets);
    tzif_header(&mut out, version, zone, abbrev_bytes);
    tzif_block(&mut out, zone, true, &abbrev_offsets);
    out.push(b'\n');
    if let Some(footer) = &zone.footer {
        out.extend_from_slice(footer.as_bytes());
    }
    out.push(b'\n');
    Ok(out)
}

/// Checked form of [`tz_write_zone_from_parsed`]: `None`
/// for a forged zone (oversized, unsorted, bad type index
/// or abbreviation, unparseable footer), decided from the
/// caps in `TzifZone::is_valid` before any clone, so a
/// hostile zone cannot force an unbounded allocation
/// (proof 24).
pub fn tz_write_zone_from_parsed_checked(zone: &TzifZone) -> Option<TzWriteZone> {
    if !zone.is_valid() {
        return None;
    }
    let write_zone = tz_write_zone_from_parsed(zone);
    validate_tz_write_zone(&write_zone).ok()?;
    Some(write_zone)
}

/// Convenience: build a write-zone from a parsed zone
/// (e.g. to re-emit at a newer version). A forged zone
/// yields an empty, unwritable zone rather than an
/// unbounded clone of its fields (proof 24); use
/// [`tz_write_zone_from_parsed_checked`] to refuse
/// explicitly.
pub fn tz_write_zone_from_parsed(zone: &TzifZone) -> TzWriteZone {
    if !zone.is_valid() {
        return TzWriteZone {
            transitions: Vec::new(),
            types: Vec::new(),
            leap_seconds: Vec::new(),
            footer: None,
        };
    }
    TzWriteZone {
        transitions: zone
            .transitions
            .iter()
            .map(|t| (t.unix, t.type_index))
            .collect(),
        types: zone
            .types
            .iter()
            .map(|t| TzWriteType {
                offset_secs: t.offset_secs,
                is_dst: t.is_dst,
                abbrev: t.abbrev.clone(),
            })
            .collect(),
        leap_seconds: zone.leap_seconds.clone(),
        footer: zone.footer.clone(),
    }
}

// ---------- POSIX TZ formatting + evaluator depth ----------

fn format_posix_name(name: &str) -> String {
    // Bare names must be alphabetic and at least 3 chars;
    // anything else is angle-quoted. A hand-built name with
    // characters outside the POSIX name alphabet (spaces,
    // `>`, controls) is reduced to that alphabet, and a
    // name that reduces below 3 chars becomes `<UTC>`, so
    // the output always parses back instead of emitting an
    // unparseable string (proof round 2).
    let cleaned: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '-')
        .take(64)
        .collect();
    if cleaned.len() >= 3 && cleaned.chars().all(|c| c.is_ascii_alphabetic()) {
        cleaned
    } else if cleaned.chars().count() >= 3 {
        format!("<{cleaned}>")
    } else {
        "<UTC>".to_string()
    }
}

/// POSIX offsets are inverted: the text is what you add to
/// local time to get UTC. Format `[-]hh[:mm[:ss]]`.
fn format_posix_offset(offset_secs_east: i32) -> String {
    // Clamp before negating: `-i32::MIN` overflows.
    let inverted = -offset_secs_east.clamp(-86_400, 86_400);
    let sign = if inverted < 0 { "-" } else { "" };
    let a = inverted.unsigned_abs();
    let (h, m, s) = (a / 3600, (a % 3600) / 60, a % 60);
    if s != 0 {
        format!("{sign}{h}:{m:02}:{s:02}")
    } else if m != 0 {
        format!("{sign}{h}:{m:02}")
    } else {
        format!("{sign}{h}")
    }
}

fn format_posix_rule(rule: &PosixRule) -> String {
    // Clamp hostile rule fields into the parseable ranges.
    let day = match rule.day {
        PosixRuleDay::JulianNoLeap(n) => format!("J{}", n.clamp(1, 365)),
        PosixRuleDay::ZeroBasedDay(n) => format!("{}", n.min(365)),
        PosixRuleDay::MonthWeekDay {
            month,
            week,
            weekday,
        } => format!(
            "M{}.{}.{}",
            month.clamp(1, 12),
            week.clamp(1, 5),
            weekday.min(6)
        ),
    };
    let secs_of_day = rule.secs_of_day.clamp(-167 * 3600, 167 * 3600);
    if secs_of_day == 2 * 3600 {
        day
    } else {
        // Rule times are wall-clock, may be negative or
        // past 24h in the extended syntax.
        let sign = if secs_of_day < 0 { "-" } else { "" };
        let a = secs_of_day.unsigned_abs();
        let (h, m, s) = (a / 3600, (a % 3600) / 60, a % 60);
        if s != 0 {
            format!("{day}/{sign}{h}:{m:02}:{s:02}")
        } else if m != 0 {
            format!("{day}/{sign}{h}:{m:02}")
        } else {
            format!("{day}/{sign}{h}")
        }
    }
}

/// Format a parsed POSIX `TZ` back to text — the inverse
/// of `leap9::parse_posix_tz`. Round-trips: parsing the
/// output yields an equal value. A DST offset exactly one
/// hour ahead of standard is omitted, per POSIX convention.
pub fn format_posix_tz(tz: &PosixTz) -> String {
    let mut out = format!(
        "{}{}",
        format_posix_name(&tz.std_name),
        format_posix_offset(tz.std_offset_secs)
    );
    if let Some(dst) = &tz.dst {
        out.push_str(&format_posix_name(&dst.name));
        let std_clamped = tz.std_offset_secs.clamp(-86_400, 86_400);
        let dst_clamped = dst.offset_secs.clamp(-86_400, 86_400);
        if dst_clamped == std_clamped && std_clamped + 3600 > 86_400 {
            // A forged DST offset equal to standard at the
            // +24h cap has no parseable "+1h" form; sanitise
            // to std-1h explicitly so the output still
            // parses back (proof 24).
            out.push_str(&format_posix_offset(std_clamped - 3600));
        } else if dst_clamped != std_clamped.saturating_add(3600) && dst_clamped != std_clamped {
            // dst == std (forged) also omits the offset:
            // the parser's std+1h default is the sanitised
            // reading, where printing the equal offset
            // produced text the parser refuses.
            out.push_str(&format_posix_offset(dst.offset_secs));
        }
        out.push(',');
        out.push_str(&format_posix_rule(&dst.start));
        out.push(',');
        out.push_str(&format_posix_rule(&dst.end));
    }
    out
}

/// Checked form of [`format_posix_tz`]: `None` for a
/// forged struct instead of the legacy sanitising
/// rewrite into a different, parseable zone (whose
/// parse-back contract proof2 pins). Refuse-never-repair
/// callers use this form (proof 24).
pub fn format_posix_tz_checked(tz: &PosixTz) -> Option<String> {
    if !tz.is_valid() {
        return None;
    }
    Some(format_posix_tz(tz))
}

/// The next offset transition of a POSIX zone strictly
/// after `unix`, as `(instant, offset_secs_after, is_dst)`.
/// `None` for fixed-offset zones or out-of-range input.
pub fn posix_next_transition(tz: &PosixTz, unix: i64) -> Option<(i64, i32, bool)> {
    if !bounded_unix(unix) || !tz.is_valid() {
        return None;
    }
    let dst = tz.dst.as_ref()?;
    let year = civil_from_unix(unix, 0).year;
    let mut best: Option<(i64, i32, bool)> = None;
    for y in (year - 1)..=(year + 2) {
        for (instant, to_dst) in crate::leap9::posix_transitions_for_year(tz, y) {
            if instant > unix && best.is_none_or(|(b, _, _)| instant < b) {
                let offset = if to_dst {
                    dst.offset_secs
                } else {
                    tz.std_offset_secs
                };
                best = Some((instant, offset, to_dst));
            }
        }
    }
    best
}

/// One maximal span of constant offset in a POSIX zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OffsetSegment14 {
    pub start_unix: i64,
    pub end_unix: i64,
    pub offset_secs: i32,
    pub is_dst: bool,
    pub abbrev: String,
}

/// Offset segments covering `[from_unix, to_unix)`, split
/// at every DST transition. Capped at
/// [`MAX_OFFSET_SEGMENTS`]; `None` on bad range.
pub fn posix_offset_segments(
    tz: &PosixTz,
    from_unix: i64,
    to_unix: i64,
) -> Option<Vec<OffsetSegment14>> {
    if !bounded_unix(from_unix) || !bounded_unix(to_unix) || to_unix <= from_unix || !tz.is_valid()
    {
        return None;
    }
    let mut cuts = vec![from_unix];
    let mut cursor = from_unix;
    while let Some((instant, _, _)) = posix_next_transition(tz, cursor) {
        if instant >= to_unix {
            break;
        }
        cuts.push(instant);
        if cuts.len() > MAX_OFFSET_SEGMENTS {
            return None;
        }
        cursor = instant;
    }
    cuts.push(to_unix);
    let mut segments = Vec::with_capacity(cuts.len() - 1);
    for w in cuts.windows(2) {
        let (offset, is_dst, abbrev) = posix_offset_at(tz, w[0])?;
        segments.push(OffsetSegment14 {
            start_unix: w[0],
            end_unix: w[1],
            offset_secs: offset,
            is_dst,
            abbrev,
        });
    }
    Some(segments)
}

/// How to resolve a local wall time that falls in a DST
/// gap (spring forward) or fold (fall back).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapFoldPolicy {
    /// Gap: refuse. Fold: refuse.
    Reject,
    /// Gap: shift forward by the gap length. Fold: first
    /// (earlier, DST) occurrence.
    ShiftForwardEarlier,
    /// Gap: shift backward by the gap length. Fold: second
    /// (later, standard) occurrence.
    ShiftBackwardLater,
}

/// Outcome of resolving a local wall time in a POSIX zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalResolution14 {
    pub unix: i64,
    pub offset_secs: i32,
    pub is_dst: bool,
    /// True when the wall time was in a gap/fold and the
    /// policy moved or chose an occurrence.
    pub adjusted: bool,
}

/// Resolve `date` + `secs_of_day` wall time in a POSIX
/// zone under `policy`.
pub fn posix_resolve_local(
    tz: &PosixTz,
    date: CivilDate,
    secs_of_day: i64,
    policy: GapFoldPolicy,
) -> Option<LocalResolution14> {
    if !(0..86_400).contains(&secs_of_day) || !date.is_valid() || !tz.is_valid() {
        return None;
    }
    let naive = date
        .to_days()
        .checked_mul(86_400)?
        .checked_add(secs_of_day)?;
    if !bounded_unix(naive) {
        return None;
    }
    let mut offsets = vec![tz.std_offset_secs];
    if let Some(dst) = &tz.dst {
        if dst.offset_secs != tz.std_offset_secs {
            offsets.push(dst.offset_secs);
        }
    }
    let mut matches: Vec<LocalResolution14> = Vec::new();
    for offset in &offsets {
        let candidate = naive.checked_sub(i64::from(*offset))?;
        if let Some((actual, is_dst, _)) = posix_offset_at(tz, candidate) {
            if actual == *offset {
                matches.push(LocalResolution14 {
                    unix: candidate,
                    offset_secs: actual,
                    is_dst,
                    adjusted: false,
                });
            }
        }
    }
    matches.sort_by_key(|m| m.unix);
    matches.dedup_by_key(|m| m.unix);
    match matches.len() {
        1 => Some(matches[0]),
        2.. => match policy {
            GapFoldPolicy::Reject => None,
            GapFoldPolicy::ShiftForwardEarlier => Some(LocalResolution14 {
                adjusted: true,
                ..matches[0]
            }),
            GapFoldPolicy::ShiftBackwardLater => Some(LocalResolution14 {
                adjusted: true,
                ..*matches.last()?
            }),
        },
        _ => {
            // Gap: the wall time never occurs. Find the
            // transition whose local span covers `naive` and
            // shift by the actual offset jump. Deriving the
            // jump from `dst - std` assumed DST is ahead of
            // standard; for negative-DST zones (Ireland:
            // IST +01 standard, GMT 0 "DST") the gap is at
            // the DST *end* and the old formula landed an
            // hour wrong in both directions (proof round 2).
            let mut found: Option<(i64, i32, i32)> = None;
            for y in (date.year - 1)..=(date.year + 1) {
                for (t, _) in crate::leap9::posix_transitions_for_year(tz, y) {
                    let Some(before_unix) = t.checked_sub(1) else {
                        continue;
                    };
                    let (Some((before, _, _)), Some((after, _, _))) =
                        (posix_offset_at(tz, before_unix), posix_offset_at(tz, t))
                    else {
                        continue;
                    };
                    if after > before
                        && naive >= t + i64::from(before)
                        && naive < t + i64::from(after)
                    {
                        found = Some((t, before, after));
                    }
                }
            }
            let (_, before, after) = found?;
            let gap = i64::from(after - before);
            match policy {
                GapFoldPolicy::Reject => None,
                GapFoldPolicy::ShiftForwardEarlier => {
                    let unix = naive.checked_add(gap)?.checked_sub(i64::from(after))?;
                    let (offset, is_dst, _) = posix_offset_at(tz, unix)?;
                    Some(LocalResolution14 {
                        unix,
                        offset_secs: offset,
                        is_dst,
                        adjusted: true,
                    })
                }
                GapFoldPolicy::ShiftBackwardLater => {
                    let unix = naive.checked_sub(gap)?.checked_sub(i64::from(before))?;
                    let (offset, is_dst, _) = posix_offset_at(tz, unix)?;
                    Some(LocalResolution14 {
                        unix,
                        offset_secs: offset,
                        is_dst,
                        adjusted: true,
                    })
                }
            }
        }
    }
}

// ---------- leap-second table depth ----------

/// One leap-second insertion: at `unix` (the first second
/// of the new month, UTC) TAI−UTC becomes `tai_minus_utc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeapSecondEntry {
    pub unix: i64,
    pub tai_minus_utc: i64,
}

/// The full leap-second history, 1972-01-01 (TAI−UTC = 10)
/// through the 2017-01-01 insertion (37). No leap second
/// has been inserted since; the table is data, and the NTP
/// file functions below accept newer tables from callers.
pub const LEAP_SECOND_TABLE: &[LeapSecondEntry] = &[
    LeapSecondEntry {
        unix: 63_072_000,
        tai_minus_utc: 10,
    },
    LeapSecondEntry {
        unix: 78_796_800,
        tai_minus_utc: 11,
    },
    LeapSecondEntry {
        unix: 94_694_400,
        tai_minus_utc: 12,
    },
    LeapSecondEntry {
        unix: 126_230_400,
        tai_minus_utc: 13,
    },
    LeapSecondEntry {
        unix: 157_766_400,
        tai_minus_utc: 14,
    },
    LeapSecondEntry {
        unix: 189_302_400,
        tai_minus_utc: 15,
    },
    LeapSecondEntry {
        unix: 220_924_800,
        tai_minus_utc: 16,
    },
    LeapSecondEntry {
        unix: 252_460_800,
        tai_minus_utc: 17,
    },
    LeapSecondEntry {
        unix: 283_996_800,
        tai_minus_utc: 18,
    },
    LeapSecondEntry {
        unix: 315_532_800,
        tai_minus_utc: 19,
    },
    LeapSecondEntry {
        unix: 362_793_600,
        tai_minus_utc: 20,
    },
    LeapSecondEntry {
        unix: 394_329_600,
        tai_minus_utc: 21,
    },
    LeapSecondEntry {
        unix: 425_865_600,
        tai_minus_utc: 22,
    },
    LeapSecondEntry {
        unix: 489_024_000,
        tai_minus_utc: 23,
    },
    LeapSecondEntry {
        unix: 567_993_600,
        tai_minus_utc: 24,
    },
    LeapSecondEntry {
        unix: 631_152_000,
        tai_minus_utc: 25,
    },
    LeapSecondEntry {
        unix: 662_688_000,
        tai_minus_utc: 26,
    },
    LeapSecondEntry {
        unix: 709_948_800,
        tai_minus_utc: 27,
    },
    LeapSecondEntry {
        unix: 741_484_800,
        tai_minus_utc: 28,
    },
    LeapSecondEntry {
        unix: 773_020_800,
        tai_minus_utc: 29,
    },
    LeapSecondEntry {
        unix: 820_454_400,
        tai_minus_utc: 30,
    },
    LeapSecondEntry {
        unix: 867_715_200,
        tai_minus_utc: 31,
    },
    LeapSecondEntry {
        unix: 915_148_800,
        tai_minus_utc: 32,
    },
    LeapSecondEntry {
        unix: 1_136_073_600,
        tai_minus_utc: 33,
    },
    LeapSecondEntry {
        unix: 1_230_768_000,
        tai_minus_utc: 34,
    },
    LeapSecondEntry {
        unix: 1_341_100_800,
        tai_minus_utc: 35,
    },
    LeapSecondEntry {
        unix: 1_435_708_800,
        tai_minus_utc: 36,
    },
    LeapSecondEntry {
        unix: 1_483_228_800,
        tai_minus_utc: 37,
    },
];

/// TAI−UTC in effect at `unix` from an explicit table.
/// `None` before the table starts, and `None` for a table
/// that is not a leap-second table at all: the same entry
/// rules the NTP file parser/formatter enforce (bounded
/// instants, corrections within ±1,000, strictly
/// increasing instants, correction stepping by exactly
/// one second per entry). A hand-built out-of-order or
/// wild-step table previously answered from whichever
/// entry a reverse scan happened to hit first.
pub fn tai_minus_utc_from(table: &[LeapSecondEntry], unix: i64) -> Option<i64> {
    if table.len() > MAX_LEAP_FILE_ENTRIES || !bounded_unix(unix) {
        return None;
    }
    let mut prev: Option<&LeapSecondEntry> = None;
    for e in table {
        if !bounded_unix(e.unix) || e.tai_minus_utc.unsigned_abs() > 1_000 {
            return None;
        }
        if let Some(prev) = prev {
            if e.unix <= prev.unix || (e.tai_minus_utc - prev.tai_minus_utc).unsigned_abs() != 1 {
                return None;
            }
        }
        prev = Some(e);
    }
    table
        .iter()
        .rev()
        .find(|e| unix >= e.unix)
        .map(|e| e.tai_minus_utc)
}

/// Everything known about leap seconds at an instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeapSecondInfo {
    pub tai_minus_utc: i64,
    /// GPS−UTC (= TAI−UTC − 19).
    pub gps_minus_utc: i64,
    /// TT−UTC (= TAI−UTC + 32.184 s, whole part).
    pub tt_minus_utc_secs: i64,
    /// True during the leap second itself, 23:59:60 UTC of
    /// the day before an insertion (the second that Unix
    /// time cannot label distinctly).
    pub in_leap_second: bool,
    /// Next scheduled insertion in the bundled table, if any.
    pub next_insertion_unix: Option<i64>,
    /// Seconds until that insertion, if any.
    pub secs_until_next: Option<i64>,
}

pub fn leap_second_info(unix: i64) -> Option<LeapSecondInfo> {
    let tai = tai_minus_utc_from(LEAP_SECOND_TABLE, unix)?;
    let next = LEAP_SECOND_TABLE.iter().find(|e| e.unix > unix);
    Some(LeapSecondInfo {
        tai_minus_utc: tai,
        gps_minus_utc: tai - 19,
        tt_minus_utc_secs: tai + 32,
        in_leap_second: LEAP_SECOND_TABLE
            .iter()
            .any(|e| unix == e.unix - 1 && e.tai_minus_utc > 10),
        next_insertion_unix: next.map(|e| e.unix),
        secs_until_next: next.map(|e| e.unix - unix),
    })
}

/// Length of the UTC day containing `unix`, in seconds:
/// 86,401 on a leap day, 86,400 otherwise (the bundled
/// table has no negative leaps).
pub fn utc_day_length_secs(unix: i64) -> Option<i64> {
    if !bounded_unix(unix) {
        return None;
    }
    let day_start = unix.div_euclid(86_400) * 86_400;
    let leap = LEAP_SECOND_TABLE
        .iter()
        .any(|e| e.unix == day_start + 86_400 && e.tai_minus_utc > 10);
    Some(if leap { 86_401 } else { 86_400 })
}

/// UTC label for an instant, rendering the leap second as
/// `23:59:60`. Unix time maps 23:59:60 and the following
/// 00:00:00 onto adjacent integers with the leap second
/// conventionally sharing the label of 23:59:59's successor;
/// here the second immediately before an insertion is
/// labelled 23:59:60 and the insertion instant 00:00:00.
pub fn utc_label_with_leap(unix: i64) -> Option<String> {
    if !bounded_unix(unix) {
        return None;
    }
    let c = civil_from_unix(unix, 0);
    if LEAP_SECOND_TABLE
        .iter()
        .any(|e| unix == e.unix - 1 && e.tai_minus_utc > 10)
    {
        return Some(format!(
            "{:04}-{:02}-{:02}T23:59:60Z",
            c.year, c.month, c.day
        ));
    }
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        c.year, c.month, c.day, c.hour, c.minute, c.second
    ))
}

/// Convert TAI seconds (counted on the Unix epoch scale,
/// i.e. TAI reading at the Unix epoch is 10) back to Unix
/// UTC, refusing the ambiguous leap-second labels: a TAI
/// value inside an inserted second maps to the insertion
/// instant minus one, flagged by [`tai_to_unix14`]'s
/// second return value.
pub fn tai_to_unix14(tai_secs: i64) -> Option<(i64, bool)> {
    if !bounded_unix(tai_secs) {
        return None;
    }
    // Walk the table: each entry covers TAI readings from
    // unix + tai_minus_utc onward.
    let mut chosen: Option<&LeapSecondEntry> = None;
    for e in LEAP_SECOND_TABLE {
        if tai_secs >= e.unix + e.tai_minus_utc {
            chosen = Some(e);
        }
    }
    let entry = chosen?;
    // The inserted second itself: TAI in
    // [insertion_unix + old_offset, insertion_unix + new_offset)
    // i.e. exactly one value, insertion_unix + new - 1.
    if let Some(e) = LEAP_SECOND_TABLE
        .iter()
        .find(|e| e.tai_minus_utc > 10 && tai_secs == e.unix + e.tai_minus_utc - 1)
    {
        // The inserted second itself: label it as the
        // second before the insertion instant (23:59:60).
        return Some((e.unix - 1, true));
    }
    Some((tai_secs - entry.tai_minus_utc, false))
}

/// Unix UTC to TAI (Unix-epoch scale).
pub fn unix_to_tai14(unix: i64) -> Option<i64> {
    unix.checked_add(tai_minus_utc_from(LEAP_SECOND_TABLE, unix)?)
}

/// A parsed NTP `leap-seconds.list` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeapSecondsFile {
    pub entries: Vec<LeapSecondEntry>,
    /// `#@` expiry, as Unix seconds, when present.
    pub expires_unix: Option<i64>,
    /// `#$` last-update, as Unix seconds, when present.
    pub updated_unix: Option<i64>,
}

const NTP_EPOCH_OFFSET: i64 = 2_208_988_800; // 1900 -> 1970

/// Parse an NTP leap-seconds file: comment lines starting
/// with `#` (`#@` expiry and `#$` update are NTP-epoch
/// seconds), data lines `<ntp-seconds> <tai-minus-utc>`.
/// Entries must be increasing in both columns (by one
/// second of correction). Caps enforced.
pub fn parse_leap_seconds_file(text: &str) -> Result<LeapSecondsFile, String> {
    if text.chars().count() > MAX_LEAP_FILE_CHARS {
        return Err("leap-seconds file over the length cap".into());
    }
    let mut entries = Vec::new();
    let mut expires = None;
    let mut updated = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#@") {
            // Duplicate metadata refuses instead of last-win,
            // and the instant must be bounded like entries
            // (proof 23): an unbounded expiry read as fresh
            // forever and could not be written back.
            if expires.is_some() {
                return Err("duplicate #@ expiry".into());
            }
            let v: i64 = rest
                .trim()
                .parse()
                .map_err(|_| "bad #@ expiry".to_string())?;
            let unix = v.checked_sub(NTP_EPOCH_OFFSET).ok_or("expiry overflow")?;
            if !bounded_unix(unix) {
                return Err("expiry out of range".into());
            }
            expires = Some(unix);
            continue;
        }
        if let Some(rest) = line.strip_prefix("#$") {
            if updated.is_some() {
                return Err("duplicate #$ update".into());
            }
            let v: i64 = rest
                .trim()
                .parse()
                .map_err(|_| "bad #$ update".to_string())?;
            let unix = v.checked_sub(NTP_EPOCH_OFFSET).ok_or("update overflow")?;
            if !bounded_unix(unix) {
                return Err("update out of range".into());
            }
            updated = Some(unix);
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let ntp: i64 = parts
            .next()
            .ok_or("missing timestamp")?
            .parse()
            .map_err(|_| "bad timestamp".to_string())?;
        let corr: i64 = parts
            .next()
            .ok_or("missing correction")?
            .parse()
            .map_err(|_| "bad correction".to_string())?;
        if parts.next().is_some() {
            return Err("trailing fields on data line".into());
        }
        let unix = ntp
            .checked_sub(NTP_EPOCH_OFFSET)
            .ok_or("timestamp overflow")?;
        if !bounded_unix(unix) || corr.unsigned_abs() > 1_000 {
            return Err("entry out of range".into());
        }
        if let Some(prev) = entries.last() {
            let prev: &LeapSecondEntry = prev;
            if unix <= prev.unix {
                return Err("entries not increasing".into());
            }
            if (corr - prev.tai_minus_utc).unsigned_abs() != 1 {
                return Err("correction must step by one".into());
            }
        }
        entries.push(LeapSecondEntry {
            unix,
            tai_minus_utc: corr,
        });
        if entries.len() > MAX_LEAP_FILE_ENTRIES {
            return Err("too many entries".into());
        }
    }
    if entries.is_empty() {
        return Err("no entries".into());
    }
    Ok(LeapSecondsFile {
        entries,
        expires_unix: expires,
        updated_unix: updated,
    })
}

/// Serialise entries as an NTP leap-seconds file with the
/// given expiry (Unix seconds). Inverse of the parser.
pub fn format_leap_seconds_file(
    entries: &[LeapSecondEntry],
    expires_unix: i64,
    updated_unix: i64,
) -> Option<String> {
    if entries.is_empty() || entries.len() > MAX_LEAP_FILE_ENTRIES {
        return None;
    }
    if !bounded_unix(expires_unix) || !bounded_unix(updated_unix) {
        return None;
    }
    // Mirror the parser's entry rules so this never emits a
    // file `parse_leap_seconds_file` would reject: bounded
    // instants, corrections within ±1,000, strictly
    // increasing instants, correction stepping by one.
    let mut prev: Option<&LeapSecondEntry> = None;
    for e in entries {
        if !bounded_unix(e.unix) || e.tai_minus_utc.unsigned_abs() > 1_000 {
            return None;
        }
        if let Some(prev) = prev {
            if e.unix <= prev.unix || (e.tai_minus_utc - prev.tai_minus_utc).unsigned_abs() != 1 {
                return None;
            }
        }
        prev = Some(e);
    }
    let mut out = String::from("# Leap seconds (TAI-UTC), generated by Crabby Clock\n");
    out.push_str(&format!("#@ {}\n", expires_unix + NTP_EPOCH_OFFSET));
    out.push_str(&format!("#$ {}\n", updated_unix + NTP_EPOCH_OFFSET));
    for e in entries {
        out.push_str(&format!(
            "{}\t{}\n",
            e.unix + NTP_EPOCH_OFFSET,
            e.tai_minus_utc
        ));
    }
    Some(out)
}

/// Is a parsed leap file stale at `now_unix`? Fail-closed
/// (proof 23): a forged file — no/invalid entries, an
/// expiry or update instant outside the bounded range —
/// or an unbounded `now_unix` reads as stale, never as
/// fresh forever.
pub fn leap_file_expired(file: &LeapSecondsFile, now_unix: i64) -> bool {
    if !bounded_unix(now_unix)
        || file.entries.is_empty()
        || file.entries.len() > MAX_LEAP_FILE_ENTRIES
        || file.expires_unix.is_some_and(|e| !bounded_unix(e))
        || file.updated_unix.is_some_and(|u| !bounded_unix(u))
    {
        return true;
    }
    let mut prev: Option<&LeapSecondEntry> = None;
    for e in &file.entries {
        if !bounded_unix(e.unix) || e.tai_minus_utc.unsigned_abs() > 1_000 {
            return true;
        }
        if let Some(prev) = prev {
            if e.unix <= prev.unix || (e.tai_minus_utc - prev.tai_minus_utc).unsigned_abs() != 1 {
                return true;
            }
        }
        prev = Some(e);
    }
    file.expires_unix.is_some_and(|e| now_unix > e)
}

/// Linear leap smear (the Google-style model): over a
/// window of `window_secs` centred on the insertion, the
/// clock runs slow (positive leap) so the extra second is
/// spread evenly and smeared time never steps. Returns the
/// offset to *add* to true UTC: 0 at the window start,
/// ramping to -0.5 s just before the leap second, +0.5 s
/// just after it (true UTC stepped, smeared did not), and
/// back to 0 at the window end. Signs flip for a negative
/// leap (`direction` -1). `insertion_unix` is the first
/// second of the new month.
pub fn leap_smear_offset_secs(
    unix: f64,
    insertion_unix: i64,
    window_secs: f64,
    direction: i64,
) -> Option<f64> {
    if !unix.is_finite() || !finite_in(window_secs, 1.0, 31_536_000.0) {
        return None;
    }
    if direction != 1 && direction != -1 {
        return None;
    }
    if !bounded_unix(insertion_unix) {
        return None;
    }
    let centre = insertion_unix as f64 - 0.5; // middle of leap second
    let start = centre - window_secs / 2.0;
    let end = centre + window_secs / 2.0;
    if unix <= start || unix >= end {
        return Some(0.0);
    }
    let d = direction as f64;
    if unix < centre {
        Some(-d * (unix - start) / window_secs)
    } else {
        Some(d * (end - unix) / window_secs)
    }
}

/// Maximum smear rate error, parts per million, for a
/// window: the clock runs slow (positive leap) by
/// 1/window. A 24 h window gives ≈11.57 ppm.
pub fn leap_smear_ppm(window_secs: f64) -> Option<f64> {
    if !finite_in(window_secs, 1.0, 31_536_000.0) {
        return None;
    }
    Some(1_000_000.0 / window_secs)
}

/// Days (Unix day starts) in `[from_unix, to_unix)` whose
/// UTC length is not 86,400 s, per the bundled table.
pub fn leap_days_between(from_unix: i64, to_unix: i64) -> Option<Vec<i64>> {
    if !bounded_unix(from_unix) || !bounded_unix(to_unix) || to_unix < from_unix {
        return None;
    }
    Some(
        LEAP_SECOND_TABLE
            .iter()
            .filter(|e| e.tai_minus_utc > 10)
            .map(|e| e.unix - 86_400)
            .filter(|d| *d >= from_unix && *d < to_unix)
            .collect(),
    )
}

// ---------- calendar depth: ISO weeks, cutovers, variants ----------

/// An ISO 8601 week date: ISO year, week 1..=53, weekday
/// 1 = Monday .. 7 = Sunday.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct IsoWeekDate {
    pub iso_year: i64,
    pub week: u32,
    pub weekday: u32,
}

fn gregorian_leap(year: i64) -> bool {
    year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0)
}

/// Weeks in an ISO year: 53 when Jan 1 is a Thursday, or a
/// leap year whose Jan 1 is a Wednesday; else 52.
pub fn iso_weeks_in_year(year: i64) -> Option<u32> {
    let jan1 = CivilDate::new(year, 1, 1)?;
    let wd = jan1.weekday(); // 0 Sun
    Some(if wd == 4 || (wd == 3 && gregorian_leap(year)) {
        53
    } else {
        52
    })
}

/// ISO week date of a Gregorian date (the Thursday rule:
/// the ISO year is the Gregorian year of this week's
/// Thursday).
pub fn iso_week_date(date: CivilDate) -> IsoWeekDate {
    let iso_wd = (date.weekday() + 6) % 7 + 1; // Mon=1
    let thursday = date.add_days(4 - i64::from(iso_wd)).unwrap_or(date);
    let iso_year = thursday.year;
    let jan1 = CivilDate {
        year: iso_year,
        month: 1,
        day: 1,
    };
    // Thursday of the week containing Jan 4 is in week 1.
    let jan4 = CivilDate {
        year: iso_year,
        month: 1,
        day: 4,
    };
    let jan4_wd = (jan4.weekday() + 6) % 7 + 1;
    let first_thursday_days = jan4.to_days() + (4 - i64::from(jan4_wd));
    let _ = jan1;
    let week = ((thursday.to_days() - first_thursday_days) / 7 + 1) as u32;
    IsoWeekDate {
        iso_year,
        week,
        weekday: iso_wd,
    }
}

/// [`iso_week_date`] refusing a forged Gregorian date
/// instead of laundering it through the epoch into an
/// absurd week number (proof 23).
pub fn iso_week_date_checked(date: CivilDate) -> Option<IsoWeekDate> {
    date.is_valid().then(|| iso_week_date(date))
}

/// Gregorian date of an ISO week date; `None` when the
/// week does not exist in that ISO year.
pub fn date_from_iso_week_date(w: IsoWeekDate) -> Option<CivilDate> {
    if !(1..=7).contains(&w.weekday) || w.week == 0 || w.week > iso_weeks_in_year(w.iso_year)? {
        return None;
    }
    let jan4 = CivilDate::new(w.iso_year, 1, 4)?;
    let jan4_wd = (jan4.weekday() + 6) % 7 + 1;
    let week1_monday = jan4.to_days() - i64::from(jan4_wd - 1);
    let days = week1_monday
        .checked_add(i64::from(w.week - 1) * 7)?
        .checked_add(i64::from(w.weekday - 1))?;
    CivilDate::from_days(days)
}

/// `2026-W51-5` formatting. A forged week date that does
/// not exist reads `Invalid ISO week date` instead of a
/// plausible-looking `2026-W99-99` (proof 23, mirroring
/// `CivilDate::iso`).
pub fn format_iso_week_date(w: IsoWeekDate) -> String {
    if date_from_iso_week_date(w).is_none() {
        return "Invalid ISO week date".to_string();
    }
    format!("{:04}-W{:02}-{}", w.iso_year, w.week, w.weekday)
}

/// Parse `2026-W51-5` (also `2026W515` basic form).
pub fn parse_iso_week_date(text: &str) -> Option<IsoWeekDate> {
    let text = text.trim();
    // ASCII only: the basic form below slices by byte index,
    // and a non-ASCII input of the right byte length (e.g.
    // "2026W5é", 8 bytes) would otherwise slice inside a
    // multi-byte char and panic.
    if text.chars().count() > 16 || !text.is_ascii() {
        return None;
    }
    let (year, week, weekday) = if let Some((y, rest)) = text.split_once("-W") {
        let (w, d) = rest.split_once('-')?;
        (y.parse().ok()?, w.parse().ok()?, d.parse().ok()?)
    } else if text.len() == 8 && text.as_bytes().get(4) == Some(&b'W') {
        (
            text.get(0..4)?.parse().ok()?,
            text.get(5..7)?.parse().ok()?,
            text.get(7..8)?.parse().ok()?,
        )
    } else {
        return None;
    };
    let w = IsoWeekDate {
        iso_year: year,
        week,
        weekday,
    };
    // Validate existence (week 53 only in long years).
    date_from_iso_week_date(w)?;
    Some(w)
}

/// Monday..Sunday span of an ISO week.
pub fn iso_week_span(iso_year: i64, week: u32) -> Option<(CivilDate, CivilDate)> {
    let monday = date_from_iso_week_date(IsoWeekDate {
        iso_year,
        week,
        weekday: 1,
    })?;
    Some((monday, monday.add_days(6)?))
}

/// Shift an ISO week date by whole weeks.
pub fn add_iso_weeks(w: IsoWeekDate, weeks: i64) -> Option<IsoWeekDate> {
    if weeks.unsigned_abs() > 520_000 {
        return None;
    }
    let date = date_from_iso_week_date(w)?;
    Some(iso_week_date(date.add_days(weeks.checked_mul(7)?)?))
}

/// A historical Julian→Gregorian cutover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutoverPreset {
    pub name: &'static str,
    /// Last day reckoned in the Julian calendar.
    pub last_julian: CivilDate,
    /// First day reckoned in the Gregorian calendar (the
    /// next civil day).
    pub first_gregorian: CivilDate,
}

const fn cd(year: i64, month: u32, day: u32) -> CivilDate {
    CivilDate { year, month, day }
}

/// Well-known cutovers. Sweden's gradual scheme (including
/// 30 February 1712) is modelled separately below.
pub const CUTOVER_PRESETS: &[CutoverPreset] = &[
    CutoverPreset {
        name: "italy-spain-portugal-1582",
        last_julian: cd(1582, 10, 4),
        first_gregorian: cd(1582, 10, 15),
    },
    CutoverPreset {
        name: "france-1582",
        last_julian: cd(1582, 12, 9),
        first_gregorian: cd(1582, 12, 20),
    },
    CutoverPreset {
        name: "britain-america-1752",
        last_julian: cd(1752, 9, 2),
        first_gregorian: cd(1752, 9, 14),
    },
    CutoverPreset {
        name: "sweden-1753",
        last_julian: cd(1753, 2, 17),
        first_gregorian: cd(1753, 3, 1),
    },
    CutoverPreset {
        name: "russia-1918",
        last_julian: cd(1918, 1, 31),
        first_gregorian: cd(1918, 2, 14),
    },
    CutoverPreset {
        name: "romania-1919",
        last_julian: cd(1919, 3, 31),
        first_gregorian: cd(1919, 4, 14),
    },
    CutoverPreset {
        name: "greece-1923",
        last_julian: cd(1923, 2, 15),
        first_gregorian: cd(1923, 3, 1),
    },
];

pub fn cutover_preset(name: &str) -> Option<CutoverPreset> {
    CUTOVER_PRESETS.iter().find(|c| c.name == name).copied()
}

/// Whether a (public-field) preset is a real cutover: a
/// clean name, Gregorian-valid boundary dates, and
/// 1..=31 skipped nominal days between them (proof 23;
/// mirrors Leap-11's CalendarCutover rule). Forged presets
/// previously classified and converted as if real.
fn cutover_preset_valid(preset: &CutoverPreset) -> bool {
    let name = preset.name;
    !name.is_empty()
        && name.trim() == name
        && name.chars().count() <= 64
        && name.chars().all(|c| !c.is_control() && !c.is_whitespace())
        && preset.last_julian.is_valid()
        && preset.first_gregorian.is_valid()
        && (1..=31).contains(&(preset.last_julian.days_until(preset.first_gregorian) - 1))
}

/// Whether a nominal date could exist in Julian reckoning
/// (1700-02-29 did, though Gregorian reckoning refuses
/// it), within the supported year range.
fn nominal_julian_possible(date: CivilDate) -> bool {
    (-9999..=9999).contains(&date.year)
        && (1..=12).contains(&date.month)
        && date.day >= 1
        && date.day <= month_lengths(julian_leap(date.year))[(date.month - 1) as usize]
}

/// Days skipped at a cutover (the nominal dates that never
/// existed there): 10 in 1582, 11 in Britain, 13 in Russia.
/// A forged preset reads -1, below every real cutover.
pub fn cutover_skipped_days(preset: CutoverPreset) -> i64 {
    if !cutover_preset_valid(&preset) {
        return -1;
    }
    preset.last_julian.days_until(preset.first_gregorian) - 1
}

/// Where a nominal date falls relative to a cutover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutoverSide14 {
    /// On/before the last Julian day: reckoned Julian.
    Julian,
    /// In the skipped span: never existed there.
    Skipped,
    /// On/after the first Gregorian day.
    Gregorian,
}

/// [`cutover_classify`] refusing a forged preset or a
/// nominal date that could not exist in either reckoning
/// (proof 23). Julian-side nominal dates need only be
/// Julian-possible (1700-02-29); Gregorian-side dates must
/// be Gregorian-valid.
pub fn cutover_classify_checked(
    preset: CutoverPreset,
    nominal: CivilDate,
) -> Option<CutoverSide14> {
    if !cutover_preset_valid(&preset) || !nominal_julian_possible(nominal) {
        return None;
    }
    if nominal <= preset.last_julian {
        Some(CutoverSide14::Julian)
    } else if nominal >= preset.first_gregorian {
        nominal.is_valid().then_some(CutoverSide14::Gregorian)
    } else {
        Some(CutoverSide14::Skipped)
    }
}

pub fn cutover_classify(preset: CutoverPreset, nominal: CivilDate) -> CutoverSide14 {
    // Forged preset/nominal reads Skipped (never existed)
    // rather than a fabricated Julian/Gregorian side.
    cutover_classify_checked(preset, nominal).unwrap_or(CutoverSide14::Skipped)
}

// Day-count conversions for Julian / Revised Julian dates.
// Both are anchored so their 2000-01-01 readings map to the
// correct proleptic Gregorian day: Julian 2000-01-01 is
// Gregorian 2000-01-14; Revised Julian agrees with
// Gregorian 1600-03-01..2800-02-28.

fn month_lengths(leap: bool) -> [u32; 12] {
    let mut m = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if leap {
        m[1] = 29;
    }
    m
}

/// Days from a calendar's own 0001-01-01 to `date`, given
/// its leap rule. `None` for invalid dates.
fn calendar_days(year: i64, month: u32, day: u32, leap: fn(i64) -> bool) -> Option<i64> {
    if !(-9999..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let lengths = month_lengths(leap(year));
    if day == 0 || day > lengths[(month - 1) as usize] {
        return None;
    }
    // Whole years before `year`, counted with floor
    // division so negative years stay consistent.
    let y = year - 1;
    let mut days = y.checked_mul(365)?;
    // Leap days in years 1..year: count via the rule's
    // period structure is rule-specific, so count directly
    // over at most ~20k years — bounded and exact.
    if y >= 0 {
        for yy in 1..=y {
            if leap(yy) {
                days += 1;
            }
        }
    } else {
        for yy in (y + 1)..=0 {
            if leap(yy) {
                days -= 1;
            }
        }
    }
    for m in 1..month {
        days += i64::from(lengths[(m - 1) as usize]);
    }
    Some(days + i64::from(day) - 1)
}

fn calendar_from_days(mut days: i64, leap: fn(i64) -> bool) -> Option<(i64, u32, u32)> {
    if days.unsigned_abs() > 4_000_000 {
        return None;
    }
    let mut year = days.div_euclid(365) + 1;
    // Correct the estimate (at most a few steps either way
    // because leap density is near 1/4).
    loop {
        let start = calendar_days(year, 1, 1, leap)?;
        let next = calendar_days(year + 1, 1, 1, leap)?;
        if days < start {
            year -= 1;
        } else if days >= next {
            year += 1;
        } else {
            days -= start;
            break;
        }
        if !(-9999..=9999).contains(&year) {
            return None;
        }
    }
    let lengths = month_lengths(leap(year));
    let mut month = 1u32;
    while days >= i64::from(lengths[(month - 1) as usize]) {
        days -= i64::from(lengths[(month - 1) as usize]);
        month += 1;
    }
    Some((year, month, (days + 1) as u32))
}

fn julian_leap(year: i64) -> bool {
    year.rem_euclid(4) == 0
}

/// Revised Julian (Milanković) leap rule: leap every 4
/// years except century years, which are leap only when
/// `year mod 900` is 200 or 600.
pub fn revised_julian_leap(year: i64) -> bool {
    if year.rem_euclid(4) != 0 {
        return false;
    }
    if year.rem_euclid(100) != 0 {
        return true;
    }
    matches!(year.rem_euclid(900), 200 | 600)
}

/// Proleptic Julian date → proleptic Gregorian date.
/// Anchor: Julian 2000-01-01 = Gregorian 2000-01-14.
pub fn gregorian_from_julian14(year: i64, month: u32, day: u32) -> Option<CivilDate> {
    let julian_days = calendar_days(year, month, day, julian_leap)?;
    let anchor_julian = calendar_days(2000, 1, 1, julian_leap)?;
    let anchor_greg = CivilDate::new(2000, 1, 14)?.to_days();
    CivilDate::from_days(anchor_greg.checked_add(julian_days - anchor_julian)?)
}

/// Proleptic Gregorian → proleptic Julian date.
pub fn julian_from_gregorian14(date: CivilDate) -> Option<(i64, u32, u32)> {
    if !date.is_valid() {
        return None;
    }
    let anchor_julian = calendar_days(2000, 1, 1, julian_leap)?;
    let anchor_greg = CivilDate::new(2000, 1, 14)?.to_days();
    calendar_from_days(
        anchor_julian.checked_add(date.to_days() - anchor_greg)?,
        julian_leap,
    )
}

/// Revised Julian date → proleptic Gregorian. Anchor:
/// Revised Julian 2000-01-01 = Gregorian 2000-01-01.
pub fn gregorian_from_revised_julian(year: i64, month: u32, day: u32) -> Option<CivilDate> {
    let rj_days = calendar_days(year, month, day, revised_julian_leap)?;
    let anchor_rj = calendar_days(2000, 1, 1, revised_julian_leap)?;
    let anchor_greg = CivilDate::new(2000, 1, 1)?.to_days();
    CivilDate::from_days(anchor_greg.checked_add(rj_days - anchor_rj)?)
}

/// Proleptic Gregorian → Revised Julian date.
pub fn revised_julian_from_gregorian(date: CivilDate) -> Option<(i64, u32, u32)> {
    if !date.is_valid() {
        return None;
    }
    let anchor_rj = calendar_days(2000, 1, 1, revised_julian_leap)?;
    let anchor_greg = CivilDate::new(2000, 1, 1)?.to_days();
    calendar_from_days(
        anchor_rj.checked_add(date.to_days() - anchor_greg)?,
        revised_julian_leap,
    )
}

/// Convert a nominal historical date in a cutover
/// jurisdiction to proleptic Gregorian: Julian-side dates
/// shift by the era's offset, Gregorian-side dates are
/// already Gregorian, skipped dates are refused.
pub fn historical_to_gregorian14(preset: CutoverPreset, nominal: CivilDate) -> Option<CivilDate> {
    match cutover_classify_checked(preset, nominal)? {
        CutoverSide14::Gregorian => Some(nominal),
        CutoverSide14::Skipped => None,
        CutoverSide14::Julian => gregorian_from_julian14(nominal.year, nominal.month, nominal.day),
    }
}

/// Sweden's one-off 30 February 1712: Sweden, mid-way
/// through a gradual transition, inserted a double leap
/// day to realign with the Julian calendar. This returns
/// the proleptic Gregorian equivalent (1712-03-11 Julian
/// reckoning was 1712-02-30 Swedish; Gregorian 1712-03-11).
pub fn swedish_1712_feb30_gregorian() -> CivilDate {
    cd(1712, 3, 11)
}

// ---------- Hebrew molad / postponement arithmetic ----------

/// Molad (mean lunar conjunction) of Tishrei for a Hebrew
/// year, with the postponement (dehiyyot) outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HebrewNewYear {
    pub hebrew_year: i64,
    /// Rosh Hashanah as a proleptic Gregorian date.
    pub rosh_hashanah: CivilDate,
    /// Weekday of Rosh Hashanah, 0 = Sunday.
    pub weekday: u32,
    /// Whether the molad day was postponed by the rules
    /// (molad zaken / Lo ADU / GaTaRaD / BeTuTaKPaT,
    /// collapsed by the compact arithmetic).
    pub postponed: bool,
    /// Length of this Hebrew year in days
    /// (353/354/355 common, 383/384/385 leap).
    pub year_length_days: i64,
    pub is_leap_year: bool,
}

/// Hebrew leap years in the 19-year Metonic cycle:
/// years 3, 6, 8, 11, 14, 17, 19 of the cycle.
pub fn hebrew_leap_year(year: i64) -> bool {
    matches!(year.rem_euclid(19), 0 | 3 | 6 | 8 | 11 | 14 | 17)
}

fn hebrew_rh_days(year: i64) -> Option<(i64, bool)> {
    if !(1..=20_000).contains(&year) {
        return None;
    }
    // Compact Dershowitz–Reingold arithmetic: months to
    // Tishrei, molad parts (25,920 parts per day), then the
    // postponement collapse. Day count is relative to the
    // Hebrew epoch; the constant maps it onto Unix days
    // (verified: 5786 → 2025-09-23).
    let months = (235 * year - 234) / 19;
    let parts = 12_084 + 13_753 * months;
    let mut day = 29 * months + parts / 25_920;
    let molad_parts = parts % 25_920;
    let molad_day = day;
    // Dehiyyot (postponement rules). In this day count
    // day % 7 == 0 is Monday, 1 Tuesday, ..., 6 Sunday.
    // Molad zaken: molad at/after noon (18h = 19,440
    // parts from the 18:00 day start) postpones a day.
    // GaTaRaD: common year, Tuesday molad at/after
    // 9h 204p. BeTuTaKPaT: year after a leap year, Monday
    // molad at/after 15h 589p.
    if molad_parts >= 19_440
        || (day.rem_euclid(7) == 1 && molad_parts >= 9_924 && !hebrew_leap_year(year))
        || (day.rem_euclid(7) == 0 && molad_parts >= 16_789 && hebrew_leap_year(year - 1))
    {
        day += 1;
    }
    // Lo ADU Rosh: never Sunday, Wednesday or Friday.
    if matches!(day.rem_euclid(7), 6 | 2 | 4) {
        day += 1;
    }
    Some((day - 2_092_590, day != molad_day))
}

/// Rosh Hashanah arithmetic for a Hebrew year.
pub fn hebrew_new_year(year: i64) -> Option<HebrewNewYear> {
    let (days, postponed) = hebrew_rh_days(year)?;
    let (next_days, _) = hebrew_rh_days(year + 1)?;
    let date = CivilDate::from_days(days)?;
    Some(HebrewNewYear {
        hebrew_year: year,
        rosh_hashanah: date,
        weekday: date.weekday(),
        postponed,
        year_length_days: next_days - days,
        is_leap_year: hebrew_leap_year(year),
    })
}

/// Year type from its length: deficient / regular /
/// complete (Cheshvan and Kislev lengths follow).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HebrewYearKind {
    Deficient,
    Regular,
    Complete,
}

pub fn hebrew_year_kind(year: i64) -> Option<HebrewYearKind> {
    match hebrew_new_year(year)?.year_length_days {
        353 | 383 => Some(HebrewYearKind::Deficient),
        354 | 384 => Some(HebrewYearKind::Regular),
        355 | 385 => Some(HebrewYearKind::Complete),
        _ => None,
    }
}

/// Month lengths (Tishrei first) for a Hebrew year; leap
/// years insert Adar I (30) before Adar II (29).
pub fn hebrew_month_lengths(year: i64) -> Option<Vec<(&'static str, u32)>> {
    let kind = hebrew_year_kind(year)?;
    let cheshvan = if kind == HebrewYearKind::Complete {
        30
    } else {
        29
    };
    let kislev = if kind == HebrewYearKind::Deficient {
        29
    } else {
        30
    };
    let mut months = vec![
        ("Tishrei", 30),
        ("Cheshvan", cheshvan),
        ("Kislev", kislev),
        ("Tevet", 29),
        ("Shevat", 30),
    ];
    if hebrew_leap_year(year) {
        months.push(("Adar I", 30));
        months.push(("Adar II", 29));
    } else {
        months.push(("Adar", 29));
    }
    months.extend([
        ("Nisan", 30),
        ("Iyar", 29),
        ("Sivan", 30),
        ("Tammuz", 29),
        ("Av", 30),
        ("Elul", 29),
    ]);
    Some(months)
}

// ---------- tabular Islamic variants ----------

/// Tabular Islamic calendar variants: epoch (civil =
/// Friday 16 July 622 Julian; astronomical = one day
/// earlier) and the 30-year leap-year set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IslamicVariant {
    /// Civil epoch, leap set I (the common tabular rule).
    CivilTypeI,
    /// Astronomical epoch, leap set I.
    AstronomicalTypeI,
    /// Civil epoch, leap set II (Kuwaiti-style variant).
    CivilTypeII,
}

impl IslamicVariant {
    fn epoch_days(self) -> i64 {
        // 1 Muharram 1 AH civil = 622-07-19 proleptic
        // Gregorian; astronomical is one day earlier.
        let civil = cd(622, 7, 19).to_days();
        match self {
            IslamicVariant::AstronomicalTypeI => civil - 1,
            _ => civil,
        }
    }
    fn is_leap(self, year: i64) -> bool {
        let r = year.rem_euclid(30);
        match self {
            IslamicVariant::CivilTypeII => {
                matches!(r, 2 | 5 | 8 | 10 | 13 | 16 | 19 | 21 | 24 | 27 | 29)
            }
            _ => matches!(r, 2 | 5 | 7 | 10 | 13 | 16 | 18 | 21 | 24 | 26 | 29),
        }
    }
}

/// Days in a tabular Islamic year (354 or 355).
pub fn islamic_year_length(variant: IslamicVariant, year: i64) -> Option<i64> {
    if !(1..=20_000).contains(&year) {
        return None;
    }
    Some(if variant.is_leap(year) { 355 } else { 354 })
}

fn islamic_days_before_year(variant: IslamicVariant, year: i64) -> i64 {
    // Whole 30-year cycles hold 10,631 days either way.
    let y = year - 1;
    let cycles = y.div_euclid(30);
    let rem = y.rem_euclid(30);
    let mut days = cycles * 10_631 + rem * 354;
    for yy in 1..=rem {
        if variant.is_leap(yy) {
            days += 1;
        }
    }
    days
}

/// Tabular Islamic date → proleptic Gregorian.
pub fn gregorian_from_islamic14(
    variant: IslamicVariant,
    year: i64,
    month: u32,
    day: u32,
) -> Option<CivilDate> {
    if !(1..=20_000).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let month_len = if month == 12 && variant.is_leap(year) {
        30
    } else if month % 2 == 1 {
        30
    } else {
        29
    };
    if day == 0 || day > month_len {
        return None;
    }
    // Months alternate 30/29 starting with Muharram 30:
    // days before month m = 29*(m-1) + ceil((m-1)/2).
    let m = i64::from(month) - 1;
    let before_month = 29 * m + (m + 1) / 2;
    let days = variant
        .epoch_days()
        .checked_add(islamic_days_before_year(variant, year))?
        .checked_add(before_month)?
        .checked_add(i64::from(day) - 1)?;
    CivilDate::from_days(days)
}

/// Proleptic Gregorian → tabular Islamic date under a
/// variant. `None` before the epoch.
pub fn islamic_from_gregorian14(
    variant: IslamicVariant,
    date: CivilDate,
) -> Option<(i64, u32, u32)> {
    if !date.is_valid() {
        return None;
    }
    let mut remaining = date.to_days().checked_sub(variant.epoch_days())?;
    if remaining < 0 {
        return None;
    }
    let cycles = remaining / 10_631;
    remaining -= cycles * 10_631;
    let mut year = cycles * 30 + 1;
    loop {
        let len = islamic_year_length(variant, year)?;
        if remaining < len {
            break;
        }
        remaining -= len;
        year += 1;
        if year > 20_000 {
            return None;
        }
    }
    let mut month = 1u32;
    loop {
        let month_len = if month == 12 && variant.is_leap(year) {
            30
        } else if month % 2 == 1 {
            30
        } else {
            29
        };
        if remaining < i64::from(month_len) {
            break;
        }
        remaining -= i64::from(month_len);
        month += 1;
    }
    Some((year, month, (remaining + 1) as u32))
}

// ---------- astronomical depth ----------

/// Moon state from a truncated periodic-term model
/// (Meeus low-precision series: the largest longitude and
/// distance terms in the Moon's mean elongation `D`, Sun
/// anomaly `M`, Moon anomaly `M'`, and argument of
/// latitude `F`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MoonState14 {
    /// Geocentric ecliptic longitude, degrees 0..360.
    pub longitude_deg: f64,
    /// Geocentric ecliptic latitude, degrees.
    pub latitude_deg: f64,
    /// Distance from Earth's centre, km.
    pub distance_km: f64,
    /// Phase angle (Sun–Moon–Earth), degrees 0..180;
    /// 0 at full moon, 180 at new moon.
    pub phase_angle_deg: f64,
    /// Illuminated fraction of the disc, 0..1.
    pub illumination: f64,
    /// Angular diameter, arcminutes.
    pub angular_diameter_arcmin: f64,
    /// Age since the preceding new moon, days (mean).
    pub age_days: f64,
    /// Sun's geocentric ecliptic longitude, degrees.
    pub sun_longitude_deg: f64,
    /// Elongation from the Sun, degrees 0..360 eastward;
    /// 0 new, 90 first quarter, 180 full, 270 last quarter.
    pub elongation_deg: f64,
}

fn julian_centuries(unix: i64) -> Option<f64> {
    if !bounded_unix(unix) {
        return None;
    }
    // JD 2451545.0 = 2000-01-01 12:00 TT ≈ unix 946728000.
    Some((unix as f64 - 946_728_000.0) / (86_400.0 * 36_525.0))
}

/// Moon state at an instant. Longitude good to roughly an
/// arcminute near the present era; distance to a few
/// hundred km. Not an ephemeris for occultation work.
pub fn moon_state14(unix: i64) -> Option<MoonState14> {
    let t = julian_centuries(unix)?;
    // Mean elements (degrees).
    let l_prime = norm360(218.316_447_7 + 481_267.881_234_21 * t);
    let d = norm360(297.850_192_1 + 445_267.111_403_4 * t);
    let m = norm360(357.529_109_2 + 35_999.050_290_9 * t);
    let m_prime = norm360(134.963_396_4 + 477_198.867_505_5 * t);
    let f = norm360(93.272_095_0 + 483_202.017_523_3 * t);
    let rad = |deg: f64| deg.to_radians();
    // Largest periodic terms for longitude (degrees) and
    // distance (km): (D, M, M', F) multipliers.
    const TERMS: &[(i32, i32, i32, i32, f64, f64)] = &[
        (0, 0, 1, 0, 6.288_774, -20_905.0),
        (2, 0, -1, 0, 1.274_027, -3_699.0),
        (2, 0, 0, 0, 0.658_314, -2_956.0),
        (0, 0, 2, 0, 0.213_618, -570.0),
        (0, 1, 0, 0, -0.185_116, 0.0),
        (0, 0, 0, 2, -0.114_332, 0.0),
        (2, 0, -2, 0, 0.058_793, 246.0),
        (2, -1, -1, 0, 0.057_066, -152.0),
        (2, 0, 1, 0, 0.053_322, -170.0),
        (2, -1, 0, 0, 0.045_758, -204.0),
        (0, 1, -1, 0, -0.040_923, 0.0),
        (1, 0, 0, 0, -0.034_720, 0.0),
        (0, 1, 1, 0, -0.030_383, 0.0),
        (2, 0, 0, -2, 0.015_327, 0.0),
        (0, 0, 1, 2, -0.012_528, 0.0),
        (0, 0, 1, -2, 0.010_980, 0.0),
        (4, 0, -1, 0, 0.010_675, -111.0),
        (0, 0, 3, 0, 0.010_034, -57.0),
        (4, 0, -2, 0, 0.008_548, -79.0),
        (2, 1, -1, 0, -0.007_888, 0.0),
        (2, 1, 0, 0, -0.006_766, 0.0),
        (1, 0, -1, 0, -0.005_163, 0.0),
        (1, 1, 0, 0, 0.004_987, 0.0),
        (2, -1, 1, 0, 0.004_036, 0.0),
        (2, 0, 2, 0, 0.003_994, 0.0),
        (4, 0, 0, 0, 0.003_861, 0.0),
        (2, 0, -3, 0, 0.003_665, 0.0),
        (0, 1, -2, 0, -0.002_689, 0.0),
        (2, 0, -1, 2, -0.002_602, 0.0),
        (2, -1, -2, 0, 0.002_390, 0.0),
    ];
    let mut lon = l_prime;
    let mut dist = 385_000.56f64;
    for (cd, cm, cmp, cf, lon_term, dist_term) in TERMS {
        let arg = rad(*cd as f64 * d + *cm as f64 * m + *cmp as f64 * m_prime + *cf as f64 * f);
        lon += lon_term * arg.sin();
        dist += dist_term * arg.cos();
    }
    // Latitude: largest terms only.
    let lat = 5.128_122 * rad(f).sin()
        + 0.280_602 * rad(m_prime + f).sin()
        + 0.277_693 * rad(m_prime - f).sin()
        + 0.173_237 * rad(2.0 * d - f).sin();
    // Sun longitude (low precision, equation of centre).
    let sun_mean = norm360(280.466_46 + 36_000.769_83 * t);
    let sun_lon = norm360(
        sun_mean
            + 1.914_602 * rad(m).sin()
            + 0.019_993 * rad(2.0 * m).sin()
            + 0.000_289 * rad(3.0 * m).sin(),
    );
    let elongation = norm360(lon - sun_lon);
    let phase_angle = (180.0 - elongation).abs();
    let illumination = (1.0 + rad(phase_angle).cos()) / 2.0;
    // Angular diameter: Moon radius 1737.4 km.
    let angular = 2.0 * (1_737.4 / dist).asin().to_degrees() * 60.0;
    Some(MoonState14 {
        longitude_deg: norm360(lon),
        latitude_deg: lat,
        distance_km: dist,
        phase_angle_deg: phase_angle,
        illumination,
        angular_diameter_arcmin: angular,
        age_days: elongation / 360.0 * 29.530_588_853,
        sun_longitude_deg: sun_lon,
        elongation_deg: elongation,
    })
}

/// Moon quarter kinds for [`next_moon_quarter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoonQuarter14 {
    New,
    FirstQuarter,
    Full,
    LastQuarter,
}

impl MoonQuarter14 {
    fn target_elongation(self) -> f64 {
        match self {
            MoonQuarter14::New => 0.0,
            MoonQuarter14::FirstQuarter => 90.0,
            MoonQuarter14::Full => 180.0,
            MoonQuarter14::LastQuarter => 270.0,
        }
    }
}

/// Next instant (strictly after `unix`) at which the
/// Moon's elongation crosses the quarter target, refined
/// by bisection on the truncated series. Accurate to
/// minutes, not seconds.
pub fn next_moon_quarter(unix: i64, quarter: MoonQuarter14) -> Option<i64> {
    let start = moon_state14(unix)?;
    let target = quarter.target_elongation();
    // Degrees of elongation still to travel.
    let mut to_go = norm360(target - start.elongation_deg);
    if to_go < 0.01 {
        to_go += 360.0;
    }
    // Mean rate ~12.19 deg/day. Step in <=4-day increments
    // accumulating *unwrapped* elongation travel: a single
    // normalized difference wraps past 360 when the quarter
    // is almost a full cycle away (just after a new moon,
    // the next new moon read as unreachable).
    let approx_days = to_go / 12.19;
    let horizon = unix as f64 + (approx_days + 5.0) * 86_400.0;
    let mut seg_start = unix as f64;
    let mut seg_elongation = start.elongation_deg;
    let mut travelled_before = 0.0f64;
    loop {
        let seg_end = (seg_start + 4.0 * 86_400.0).min(horizon);
        let end_state = moon_state14(seg_end as i64)?;
        let seg_travel = norm360(end_state.elongation_deg - seg_elongation);
        if travelled_before + seg_travel >= to_go {
            // Bisect inside this segment, where travel from
            // the segment start cannot wrap.
            let need = to_go - travelled_before;
            let (mut lo, mut hi) = (seg_start, seg_end);
            for _ in 0..48 {
                let mid = (lo + hi) / 2.0;
                let s = moon_state14(mid as i64)?;
                if norm360(s.elongation_deg - seg_elongation) < need {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            return Some(((lo + hi) / 2.0).round() as i64);
        }
        travelled_before += seg_travel;
        seg_start = seg_end;
        seg_elongation = end_state.elongation_deg;
        if seg_start >= horizon {
            return None;
        }
    }
}

/// All four quarters in `(from_unix, from_unix + days]`,
/// chronological.
pub fn moon_quarters_between(from_unix: i64, days: i64) -> Option<Vec<(i64, MoonQuarter14)>> {
    if !(1..=3_660).contains(&days) || !bounded_unix(from_unix) {
        return None;
    }
    let end = from_unix.checked_add(days.checked_mul(86_400)?)?;
    let mut out = Vec::new();
    let mut cursor = from_unix;
    loop {
        let mut best: Option<(i64, MoonQuarter14)> = None;
        for q in [
            MoonQuarter14::New,
            MoonQuarter14::FirstQuarter,
            MoonQuarter14::Full,
            MoonQuarter14::LastQuarter,
        ] {
            if let Some(at) = next_moon_quarter(cursor, q) {
                if best.is_none_or(|(b, _)| at < b) {
                    best = Some((at, q));
                }
            }
        }
        let (at, q) = best?;
        if at > end {
            break;
        }
        out.push((at, q));
        if out.len() > 512 {
            return None;
        }
        cursor = at + 3_600;
    }
    Some(out)
}

/// Saros cycle length in days (223 synodic months ≈
/// 6585.3211 d); each member falls ~0.3211 d later in the
/// day, shifting visibility ~115° west.
pub const SAROS_DAYS14: f64 = 6_585.321_1;
/// Inex cycle: 358 lunations ≈ 10571.95 d.
pub const INEX_DAYS: f64 = 10_571.95;
/// Tritos cycle: 135 lunations ≈ 3986.63 d.
pub const TRITOS_DAYS: f64 = 3_986.63;

/// One projected member of an eclipse series.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SeriesMember {
    /// Offset in cycles from the seed (negative = past).
    pub cycle_offset: i64,
    pub unix: i64,
    /// Approximate westward longitude shift of the
    /// visibility region relative to the seed, degrees
    /// (negative = west). Mean-motion only.
    pub longitude_shift_deg: f64,
}

/// Project an eclipse series from a seed eclipse instant:
/// members at `seed + k * cycle_days` for k in
/// `-before..=after`. This is mean-motion projection — it
/// gives the date/time and rough longitude shift of series
/// members, not whether a given member is central, its
/// magnitude, or its path.
pub fn eclipse_series_members(
    seed_unix: i64,
    cycle_days: f64,
    before: usize,
    after: usize,
) -> Option<Vec<SeriesMember>> {
    if !bounded_unix(seed_unix) || !finite_in(cycle_days, 100.0, 100_000.0) {
        return None;
    }
    // Checked: `before = usize::MAX, after = 1` must be
    // refused, not overflow (panic in debug, wrap in
    // release and then misbehave in the casts below).
    let total = before.checked_add(after)?.checked_add(1)?;
    if total > MAX_SERIES_MEMBERS {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    for k in -(before as i64)..=(after as i64) {
        let offset_secs = (k as f64 * cycle_days * 86_400.0).round() as i64;
        let unix = seed_unix.checked_add(offset_secs)?;
        if !bounded_unix(unix) {
            return None;
        }
        let frac_day = (k as f64 * cycle_days).rem_euclid(1.0);
        let shift = -frac_day * 360.0;
        let shift = if shift < -180.0 { shift + 360.0 } else { shift };
        out.push(SeriesMember {
            cycle_offset: k,
            unix,
            longitude_shift_deg: shift,
        });
    }
    Some(out)
}

/// Eclipse seasons recur every half eclipse year
/// (173.31 d). Given one season centre, the next `count`
/// season centres (solar eclipses are possible within
/// roughly ±18 days of a centre, lunar within ±12).
pub fn eclipse_season_centres(seed_unix: i64, count: usize) -> Option<Vec<i64>> {
    if !bounded_unix(seed_unix) || count == 0 || count > MAX_SERIES_MEMBERS {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for k in 0..count {
        let offset = (k as f64 * 173.310_038 * 86_400.0).round() as i64;
        let centre = seed_unix.checked_add(offset)?;
        // Generated centres obey the same bound as the seed,
        // like eclipse_series_members (proof 14).
        if !bounded_unix(centre) {
            return None;
        }
        out.push(centre);
    }
    Some(out)
}

/// Sidereal orbital periods, days (Earth = tropical year).
pub fn sidereal_period_days(planet: Planet) -> f64 {
    match planet {
        Planet::Mercury => 87.969,
        Planet::Venus => 224.701,
        Planet::Earth => 365.256,
        Planet::Mars => 686.980,
        Planet::Jupiter => 4_332.589,
        Planet::Saturn => 10_759.22,
        Planet::Uranus => 30_688.5,
        Planet::Neptune => 60_195.0,
    }
}

/// Synodic period (time between successive same
/// configurations as seen from Earth), days. `None` for
/// Earth itself.
pub fn synodic_period_days(planet: Planet) -> Option<f64> {
    if planet == Planet::Earth {
        return None;
    }
    let p = sidereal_period_days(planet);
    let e = sidereal_period_days(Planet::Earth);
    Some(1.0 / (1.0 / p - 1.0 / e).abs())
}

/// A retrograde interval (geocentric longitude decreasing),
/// found by sampling Leap-12 positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetrogradeInterval {
    pub start_unix: i64,
    pub end_unix: i64,
}

/// Retrograde intervals of a planet within
/// `[from_unix, from_unix + days]`, sampled daily and
/// refined to the day. Inner planets and Earth: Earth
/// never retrogrades (its "geocentric longitude" is the
/// Sun's, always prograde), so it returns an empty list.
pub fn retrograde_intervals(
    planet: Planet,
    from_unix: i64,
    days: i64,
) -> Option<Vec<RetrogradeInterval>> {
    if !bounded_unix(from_unix) || !(1..=MAX_RETROGRADE_SCAN_DAYS).contains(&days) {
        return None;
    }
    let lon_at = |day: i64| -> Option<f64> {
        planet_position(planet, from_unix + day * 86_400).map(|p| p.geocentric_lon_deg)
    };
    let mut out = Vec::new();
    let mut prev_lon = lon_at(0)?;
    let mut in_retro: Option<i64> = None;
    for day in 1..=days {
        let lon = lon_at(day)?;
        let rate = angle_diff(lon, prev_lon);
        if rate < 0.0 && in_retro.is_none() {
            in_retro = Some(day - 1);
        } else if rate >= 0.0 {
            if let Some(start_day) = in_retro.take() {
                out.push(RetrogradeInterval {
                    start_unix: from_unix + start_day * 86_400,
                    end_unix: from_unix + day * 86_400,
                });
                if out.len() > 512 {
                    return None;
                }
            }
        }
        prev_lon = lon;
    }
    if let Some(start_day) = in_retro {
        out.push(RetrogradeInterval {
            start_unix: from_unix + start_day * 86_400,
            end_unix: from_unix + days * 86_400,
        });
    }
    Some(out)
}

/// Next geocentric conjunction (equal ecliptic longitude)
/// of two planets after `from_unix`, searched by daily
/// sampling plus bisection, up to `max_days` ahead.
/// Returns the instant and the shared longitude.
pub fn next_conjunction(a: Planet, b: Planet, from_unix: i64, max_days: i64) -> Option<(i64, f64)> {
    if a == b || !bounded_unix(from_unix) {
        return None;
    }
    if !(1..=MAX_CONJUNCTION_SCAN_DAYS).contains(&max_days) {
        return None;
    }
    let diff_at = |unix: i64| -> Option<f64> {
        let pa = planet_position(a, unix)?;
        let pb = planet_position(b, unix)?;
        Some(angle_diff(pa.geocentric_lon_deg, pb.geocentric_lon_deg))
    };
    let mut prev_unix = from_unix;
    let mut prev_diff = diff_at(from_unix)?;
    for day in 1..=max_days {
        let unix = from_unix + day * 86_400;
        let diff = diff_at(unix)?;
        // Sign change without a wrap jump (|Δ| < 180).
        if prev_diff == 0.0 {
            let lon = planet_position(a, prev_unix)?.geocentric_lon_deg;
            return Some((prev_unix, lon));
        }
        if (prev_diff < 0.0) != (diff < 0.0) && (diff - prev_diff).abs() < 180.0 {
            let (mut lo, mut hi) = (prev_unix as f64, unix as f64);
            let lo_negative = prev_diff < 0.0;
            for _ in 0..40 {
                let mid = (lo + hi) / 2.0;
                let d = diff_at(mid as i64)?;
                if (d < 0.0) == lo_negative {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let at = ((lo + hi) / 2.0).round() as i64;
            let lon = planet_position(a, at)?.geocentric_lon_deg;
            return Some((at, lon));
        }
        prev_unix = unix;
        prev_diff = diff;
    }
    None
}

// ---------- scheduling / finance depth ----------

/// A business-calendar model: which weekdays are weekend
/// (bit 0 = Sunday .. bit 6 = Saturday) plus explicit
/// holiday dates. Locale presets below are *models* (the
/// weekend pattern), not authoritative holiday lists —
/// pair them with a Leap-13 holiday set or explicit dates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BusinessCalendar14 {
    pub weekend_mask: u8,
    pub holidays: Vec<CivilDate>,
}

impl BusinessCalendar14 {
    /// Saturday/Sunday weekend (most of the world).
    pub fn sat_sun(holidays: Vec<CivilDate>) -> Option<Self> {
        Self::new(0b100_0001, holidays)
    }
    /// Friday/Saturday weekend (parts of the Middle East).
    pub fn fri_sat(holidays: Vec<CivilDate>) -> Option<Self> {
        Self::new(0b110_0000, holidays)
    }
    /// Sunday-only weekend (e.g. historical / some retail).
    pub fn sun_only(holidays: Vec<CivilDate>) -> Option<Self> {
        Self::new(0b000_0001, holidays)
    }
    /// No weekend (continuous operations; holidays only).
    pub fn no_weekend(holidays: Vec<CivilDate>) -> Option<Self> {
        Self::new(0, holidays)
    }
    pub fn new(weekend_mask: u8, mut holidays: Vec<CivilDate>) -> Option<Self> {
        if weekend_mask & !0b111_1111 != 0 || weekend_mask == 0b111_1111 {
            return None; // a calendar with no business days
        }
        if holidays.len() > MAX_BUSINESS_HOLIDAYS
            || holidays
                .iter()
                .any(|d| CivilDate::new(d.year, d.month, d.day) != Some(*d))
        {
            return None;
        }
        holidays.sort_unstable();
        holidays.dedup();
        Some(Self {
            weekend_mask,
            holidays,
        })
    }
    /// The fields are `pub`, so a caller can construct (or
    /// mutate into) a calendar `new` would have refused:
    /// stray mask bits, an all-weekend mask, or holidays
    /// that are oversized, invalid, duplicated, or unsorted
    /// (which would silently break the `binary_search`
    /// below). Every entry point re-validates at use and
    /// refuses an invalid calendar instead of answering
    /// from it. Validation is O(holidays); the looping
    /// entry points validate once and then use the
    /// unchecked helper, so this does not make them
    /// quadratic.
    fn valid(&self) -> bool {
        self.weekend_mask & !0b111_1111 == 0
            && self.weekend_mask != 0b111_1111
            && self.holidays.len() <= MAX_BUSINESS_HOLIDAYS
            && self
                .holidays
                .iter()
                .all(|d| CivilDate::new(d.year, d.month, d.day) == Some(*d))
            && self.holidays.windows(2).all(|w| w[0] < w[1])
    }
    /// `is_business_day` for a calendar already known
    /// [`Self::valid`].
    fn is_business_day_validated(&self, date: CivilDate) -> bool {
        self.weekend_mask & (1u8 << date.weekday()) == 0
            && self.holidays.binary_search(&date).is_err()
    }
    /// `false` for every date when the calendar itself is
    /// invalid (see `valid`), and for a forged `date`
    /// (2023-02-29 built through the public fields, whose
    /// weekday arithmetic would otherwise launder it into
    /// a plausible answer); the `Option`-returning entry
    /// points refuse either with `None`.
    pub fn is_business_day(&self, date: CivilDate) -> bool {
        self.valid() && date.is_valid() && self.is_business_day_validated(date)
    }
    fn next_business_day_validated(&self, date: CivilDate) -> Option<CivilDate> {
        let mut d = date;
        for _ in 0..370 {
            d = d.add_days(1)?;
            if self.is_business_day_validated(d) {
                return Some(d);
            }
        }
        None
    }
    fn prev_business_day_validated(&self, date: CivilDate) -> Option<CivilDate> {
        let mut d = date;
        for _ in 0..370 {
            d = d.add_days(-1)?;
            if self.is_business_day_validated(d) {
                return Some(d);
            }
        }
        None
    }
    /// Next business day strictly after `date` (bounded
    /// search: a year of consecutive non-business days is
    /// refused rather than looped over).
    pub fn next_business_day(&self, date: CivilDate) -> Option<CivilDate> {
        if !self.valid() || !date.is_valid() {
            return None;
        }
        self.next_business_day_validated(date)
    }
    pub fn prev_business_day(&self, date: CivilDate) -> Option<CivilDate> {
        if !self.valid() || !date.is_valid() {
            return None;
        }
        self.prev_business_day_validated(date)
    }
    /// Shift by `n` business days (negative moves back;
    /// zero returns `date` unchanged even if not a
    /// business day, the settlement convention — but a
    /// forged `date` is refused even for zero).
    pub fn add_business_days(&self, date: CivilDate, n: i64) -> Option<CivilDate> {
        if !self.valid() || !date.is_valid() || n.unsigned_abs() > MAX_SETTLE_DAYS as u64 {
            return None;
        }
        let mut d = date;
        let step = n.signum();
        for _ in 0..n.unsigned_abs() {
            d = if step > 0 {
                self.next_business_day_validated(d)?
            } else {
                self.prev_business_day_validated(d)?
            };
        }
        Some(d)
    }
    /// Business days in `(from, to]` (negative when
    /// `to < from`, counting `(to, from]`).
    pub fn business_days_between(&self, from: CivilDate, to: CivilDate) -> Option<i64> {
        if !self.valid() || !from.is_valid() || !to.is_valid() {
            return None;
        }
        let span = from.days_until(to);
        if span.unsigned_abs() > 400_000 {
            return None;
        }
        if span < 0 {
            // Already validated; count the forward span
            // directly instead of recursing through the
            // validating entry point.
            return self.business_days_between_validated(to, from).map(|n| -n);
        }
        self.business_days_between_validated(from, to)
    }
    fn business_days_between_validated(&self, from: CivilDate, to: CivilDate) -> Option<i64> {
        let span = from.days_until(to);
        let mut count = 0i64;
        let mut d = from;
        for _ in 0..span {
            d = d.add_days(1)?;
            if self.is_business_day_validated(d) {
                count += 1;
            }
        }
        Some(count)
    }
    /// Intersection calendar: business only when both are
    /// (e.g. a payment needing both centres open). Weekend
    /// masks union; holidays union.
    pub fn intersect(&self, other: &BusinessCalendar14) -> Option<BusinessCalendar14> {
        // Validate before cloning: an oversized pub-field
        // holiday list must not be copied first.
        if !self.valid() || !other.valid() {
            return None;
        }
        // Merge the two sorted, deduplicated holiday lists
        // into their union directly. Concatenating and
        // letting `new` dedup refused two identical
        // calendars at the holiday cap: the concatenated
        // list is twice the cap before dedup, even though
        // the union is exactly at it. The cap applies to
        // the union, so refuse only when that exceeds it.
        let mut holidays = Vec::with_capacity(self.holidays.len().max(other.holidays.len()));
        let (mut i, mut j) = (0, 0);
        while i < self.holidays.len() && j < other.holidays.len() {
            let next = match self.holidays[i].cmp(&other.holidays[j]) {
                std::cmp::Ordering::Less => {
                    let date = self.holidays[i];
                    i += 1;
                    date
                }
                std::cmp::Ordering::Greater => {
                    let date = other.holidays[j];
                    j += 1;
                    date
                }
                std::cmp::Ordering::Equal => {
                    let date = self.holidays[i];
                    i += 1;
                    j += 1;
                    date
                }
            };
            holidays.push(next);
            if holidays.len() > MAX_BUSINESS_HOLIDAYS {
                return None;
            }
        }
        holidays.extend_from_slice(&self.holidays[i..]);
        holidays.extend_from_slice(&other.holidays[j..]);
        if holidays.len() > MAX_BUSINESS_HOLIDAYS {
            return None;
        }
        BusinessCalendar14::new(self.weekend_mask | other.weekend_mask, holidays)
    }
}

/// Date-adjustment conventions (ISDA-style).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DateAdjustment {
    /// Roll forward to the next business day.
    Following,
    /// Roll back to the previous business day.
    Preceding,
    /// Following, unless that crosses into a new month,
    /// in which case roll back.
    ModifiedFollowing,
    /// Preceding, unless that crosses into a new month,
    /// in which case roll forward.
    ModifiedPreceding,
    /// Nearest business day (ties roll forward).
    Nearest,
    /// No adjustment.
    Unadjusted,
}

pub fn adjust_date(
    calendar: &BusinessCalendar14,
    date: CivilDate,
    convention: DateAdjustment,
) -> Option<CivilDate> {
    // A forged date is refused under every convention,
    // including Unadjusted: returning it unchanged would
    // launder it into a settlement date downstream.
    if !calendar.valid() || !date.is_valid() {
        return None;
    }
    if calendar.is_business_day_validated(date) || convention == DateAdjustment::Unadjusted {
        return Some(date);
    }
    match convention {
        DateAdjustment::Following => calendar.next_business_day(date),
        DateAdjustment::Preceding => calendar.prev_business_day(date),
        DateAdjustment::ModifiedFollowing => {
            let fwd = calendar.next_business_day(date)?;
            if fwd.month != date.month || fwd.year != date.year {
                calendar.prev_business_day(date)
            } else {
                Some(fwd)
            }
        }
        DateAdjustment::ModifiedPreceding => {
            let back = calendar.prev_business_day(date)?;
            if back.month != date.month || back.year != date.year {
                calendar.next_business_day(date)
            } else {
                Some(back)
            }
        }
        DateAdjustment::Nearest => {
            let fwd = calendar.next_business_day(date)?;
            let back = calendar.prev_business_day(date)?;
            if date.days_until(fwd) <= back.days_until(date) {
                Some(fwd)
            } else {
                Some(back)
            }
        }
        DateAdjustment::Unadjusted => Some(date),
    }
}

/// Settlement date: trade date plus `n` business days
/// (T+1, T+2, ...), then adjusted. `n` may be 0 (same-day).
pub fn settlement_date(
    calendar: &BusinessCalendar14,
    trade: CivilDate,
    n: i64,
    convention: DateAdjustment,
) -> Option<CivilDate> {
    let raw = calendar.add_business_days(trade, n)?;
    adjust_date(calendar, raw, convention)
}

/// Day-count conventions for interest accrual.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DayCount {
    /// Actual/Actual (ISDA): split by calendar year.
    ActActIsda,
    /// Actual/360 (money market).
    Act360,
    /// Actual/365 Fixed.
    Act365Fixed,
    /// 30/360 US (NASD): D1/D2 capped at 30 with the
    /// February end-of-month rule.
    Thirty360Us,
    /// 30E/360 (European): both days capped at 30.
    Thirty360European,
    /// Actual/Actual ICMA simplified to Act/365 in
    /// non-leap spans is *not* modelled; this is
    /// Actual/366 for leap-year spans only — refused
    /// outside a single leap year. (Kept explicit so
    /// callers do not silently get Act/365.)
    Act366LeapOnly,
}

/// Year fraction between two dates under a convention.
/// Negative when `to < from` (computed by symmetry).
pub fn day_count_fraction(from: CivilDate, to: CivilDate, convention: DayCount) -> Option<f64> {
    // A forged date must not launder through the epoch
    // day-count fallback into a huge plausible fraction.
    if !from.is_valid() || !to.is_valid() {
        return None;
    }
    if to < from {
        return day_count_fraction(to, from, convention).map(|f| -f);
    }
    let actual = from.days_until(to) as f64;
    match convention {
        DayCount::Act360 => Some(actual / 360.0),
        DayCount::Act365Fixed => Some(actual / 365.0),
        DayCount::Act366LeapOnly => {
            if from.year != to.year || !gregorian_leap(from.year) {
                return None;
            }
            Some(actual / 366.0)
        }
        DayCount::ActActIsda => {
            // Sum per-year slices: days in leap years /366,
            // days in common years /365.
            let mut total = 0.0;
            let mut cursor = from;
            while cursor < to {
                // The final slice ends at `to` itself; do
                // not construct next year's 1 January for
                // it, which does not exist when `to` is in
                // year 9999 (the top of the supported
                // range) and refused the whole fraction.
                let slice_end = if cursor.year == to.year {
                    to
                } else {
                    CivilDate::new(cursor.year + 1, 1, 1)?.min(to)
                };
                let days = cursor.days_until(slice_end) as f64;
                total += days
                    / if gregorian_leap(cursor.year) {
                        366.0
                    } else {
                        365.0
                    };
                cursor = slice_end;
            }
            Some(total)
        }
        DayCount::Thirty360Us | DayCount::Thirty360European => {
            let mut d1 = from.day;
            let mut d2 = to.day;
            if convention == DayCount::Thirty360European {
                d1 = d1.min(30);
                d2 = d2.min(30);
            } else {
                // US rule: if D1 is last day of February or
                // 31, set to 30; if D2 is last day of
                // February and D1 was, or D2=31 and D1>=30,
                // set D2 to 30.
                let feb_last = |date: CivilDate| {
                    date.month == 2 && date.day == if gregorian_leap(date.year) { 29 } else { 28 }
                };
                if feb_last(from) || d1 == 31 {
                    d1 = 30;
                }
                if (feb_last(to) && feb_last(from)) || (d2 == 31 && d1 >= 30) {
                    d2 = 30;
                }
            }
            let days = 360 * (to.year - from.year)
                + 30 * (i64::from(to.month) - i64::from(from.month))
                + (i64::from(d2) - i64::from(d1));
            Some(days as f64 / 360.0)
        }
    }
}

/// Accrued interest: principal × rate × year fraction.
pub fn accrued_interest(
    principal: f64,
    annual_rate: f64,
    from: CivilDate,
    to: CivilDate,
    convention: DayCount,
) -> Option<f64> {
    if !finite_in(principal, -1e15, 1e15) || !finite_in(annual_rate, -10.0, 10.0) {
        return None;
    }
    Some(principal * annual_rate * day_count_fraction(from, to, convention)?)
}

/// How a cron schedule behaves when its wall time falls in
/// a DST gap or fold. Real daemons differ; the policy is
/// explicit here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CronDstPolicy {
    /// Gap times never fire that day; fold times fire at
    /// both occurrences (the Vixie-cron-like behaviour of
    /// firing when the wall clock reads the time).
    WallClock,
    /// Gap: shift forward past the gap. Fold: first only.
    ShiftForwardFirst,
    /// Gap: skip. Fold: first only (fire once per day).
    SkipGapFirst,
    /// Gap: skip. Fold: second only.
    SkipGapSecond,
}

/// Next cron fire strictly after `after_unix`, evaluating
/// the expression in the POSIX zone's wall time under
/// `policy`. Minute-stepping over UTC instants, checking
/// the wall reading at each — which naturally yields both
/// fold occurrences under [`CronDstPolicy::WallClock`] —
/// with gap handling layered on top. Bounded by
/// [`MAX_CRON_DST_SEARCH_MINUTES`].
pub fn cron_next_in_zone(
    expr: &CronExpr,
    tz: &PosixTz,
    after_unix: i64,
    policy: CronDstPolicy,
) -> Option<i64> {
    // +1: the search window spans this many minutes
    // after the first candidate, inclusive.
    let mut budget = MAX_CRON_DST_SEARCH_MINUTES + 1;
    cron_next_in_zone_budgeted(expr, tz, after_unix, policy, &mut budget)
}

/// The other instant with the same wall minute as
/// `candidate` under the zone's other offset, if the zone
/// has a DST rule with a different offset.
fn other_occurrence(tz: &PosixTz, candidate: i64, offset: i32) -> Option<i64> {
    let dst = tz.dst.as_ref()?;
    let other_offset = if offset == dst.offset_secs {
        tz.std_offset_secs
    } else if offset == tz.std_offset_secs {
        dst.offset_secs
    } else {
        return None;
    };
    if other_offset == offset {
        return None;
    }
    candidate.checked_add(i64::from(offset - other_offset))
}

/// [`cron_next_in_zone`] drawing minute-steps from a shared
/// `budget`, so a multi-fire call cannot multiply the
/// per-fire search bound by the fire count. Exhausting the
/// budget is a refusal (`None`), never a partial answer.
fn cron_next_in_zone_budgeted(
    expr: &CronExpr,
    tz: &PosixTz,
    after_unix: i64,
    policy: CronDstPolicy,
    budget: &mut i64,
) -> Option<i64> {
    if !bounded_unix(after_unix) {
        return None;
    }
    let wall = |unix: i64| -> Option<(Civil, i32, bool)> {
        let (offset, is_dst, _) = posix_offset_at(tz, unix)?;
        // civil_from_unix takes offset minutes; POSIX
        // offsets may carry seconds (historical), so shift
        // manually and read at offset 0.
        let shifted = unix.checked_add(i64::from(offset))?;
        Some((civil_from_unix(shifted, 0), offset, is_dst))
    };
    // First candidate: the next whole minute.
    let mut candidate = after_unix.div_euclid(60) * 60 + 60;
    let limit = candidate.checked_add(MAX_CRON_DST_SEARCH_MINUTES * 60)?;
    // Seed the previous wall minute from the minute
    // containing `after_unix` (at the offset in force at
    // `after_unix`), not from the first candidate: a
    // search starting seconds before a spring-forward
    // transition has the gap in its very first step, and
    // with no previous minute the skipped wall times were
    // never detected, so a ShiftForwardFirst fire inside
    // the gap was missed until the next day. Using the
    // offset at `after_unix` (rather than at the floored
    // minute) also keeps a gap that already ended before
    // `after_unix` from being reported again.
    let mut prev_wall_minute: Option<i64> =
        wall(after_unix).map(|(_, offset, _)| candidate - 60 + i64::from(offset));
    while candidate <= limit {
        if *budget <= 0 {
            return None;
        }
        *budget -= 1;
        let (civil, offset, _is_dst) = wall(candidate)?;
        let wall_minute = candidate + i64::from(offset);
        // Detect a forward jump of the wall clock (gap):
        // wall time advanced by more than the 60 s step.
        if let Some(prev) = prev_wall_minute {
            let jump = wall_minute - prev;
            if jump > 60 {
                // Wall minutes (prev, wall_minute) were
                // skipped. Under ShiftForwardFirst, a cron
                // time inside the gap fires at the first
                // instant after the gap.
                if policy == CronDstPolicy::ShiftForwardFirst {
                    let mut skipped = prev + 60;
                    while skipped < wall_minute {
                        if *budget <= 0 {
                            return None;
                        }
                        *budget -= 1;
                        let c = civil_from_unix(skipped, 0);
                        if expr.matches(&c) {
                            return Some(candidate);
                        }
                        skipped += 60;
                    }
                }
            }
        }
        prev_wall_minute = Some(wall_minute);
        if expr.matches(&civil) {
            match policy {
                CronDstPolicy::WallClock | CronDstPolicy::ShiftForwardFirst => {
                    // ShiftForwardFirst must not double-fire
                    // in a fold: if this wall minute already
                    // occurred at the other offset, skip this
                    // second occurrence. Chronology, not the
                    // DST label, decides which is second
                    // (negative-DST zones fold the other way).
                    if policy == CronDstPolicy::ShiftForwardFirst {
                        if let Some(other) = other_occurrence(tz, candidate, offset) {
                            // Even when the search starts
                            // after the first occurrence, the
                            // second is not this policy's fire.
                            if other < candidate {
                                if let Some((oc, _, _)) = wall(other) {
                                    if expr.matches(&oc) {
                                        candidate += 60;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    return Some(candidate);
                }
                CronDstPolicy::SkipGapFirst | CronDstPolicy::SkipGapSecond => {
                    // In a fold, "first"/"second" are the
                    // chronological occurrences of the wall
                    // minute, whichever offset is labelled
                    // DST (Ireland-style negative DST inverts
                    // the usual assumption).
                    if let Some(other) = other_occurrence(tz, candidate, offset) {
                        if other != candidate {
                            if let Some((oc, _, _)) = wall(other) {
                                if expr.matches(&oc) {
                                    let is_first = other > candidate;
                                    let want_first = policy == CronDstPolicy::SkipGapFirst;
                                    if is_first != want_first {
                                        candidate += 60;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    return Some(candidate);
                }
            }
        }
        candidate += 60;
    }
    None
}

/// The next `count` cron fires in a zone under a policy.
/// Total minute-stepping across all fires is capped by
/// [`MAX_CRON_DST_TOTAL_SEARCH_MINUTES`]; a sparse schedule
/// whose fires cannot all be found within that combined
/// budget is refused (`None`) rather than scanning
/// `count` × [`MAX_CRON_DST_SEARCH_MINUTES`] minutes.
pub fn cron_fires_in_zone(
    expr: &CronExpr,
    tz: &PosixTz,
    after_unix: i64,
    count: usize,
    policy: CronDstPolicy,
) -> Option<Vec<i64>> {
    if count == 0 || count > MAX_CRON_DST_FIRES {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    let mut cursor = after_unix;
    let mut budget = MAX_CRON_DST_TOTAL_SEARCH_MINUTES;
    for _ in 0..count {
        let next = cron_next_in_zone_budgeted(expr, tz, cursor, policy, &mut budget)?;
        out.push(next);
        cursor = next;
    }
    Some(out)
}

// ---------- time-series depth ----------

/// One timestamped sample. Series passed to this section
/// must be sorted by `unix` (checked); values must be
/// finite (checked).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TsPoint {
    pub unix: i64,
    pub value: f64,
}

fn valid_series(points: &[TsPoint]) -> bool {
    points.len() <= MAX_TS_POINTS
        && points
            .iter()
            .all(|p| bounded_unix(p.unix) && p.value.is_finite())
        && points.windows(2).all(|w| w[0].unix < w[1].unix)
}

/// Bucket aggregation for [`resample_series`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BucketAgg {
    Mean,
    Sum,
    Min,
    Max,
    First,
    Last,
    Count,
    /// Median of the bucket's samples.
    Median,
}

/// One resampled bucket: `[start_unix, start_unix+width)`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TsBucket {
    pub start_unix: i64,
    /// Aggregated value; `None` for an empty bucket.
    pub value: Option<f64>,
    pub samples: usize,
}

/// Resample an irregular series onto a regular grid of
/// `width_secs` buckets starting at `origin_unix`
/// (buckets are `[origin + k*width, ...)` for integer k,
/// including negative k for samples before the origin).
/// Empty buckets are emitted with `value: None` so gap
/// filling can be applied explicitly. Capped output.
pub fn resample_series(
    points: &[TsPoint],
    origin_unix: i64,
    width_secs: i64,
    agg: BucketAgg,
) -> Option<Vec<TsBucket>> {
    if points.is_empty() || !valid_series(points) || !bounded_unix(origin_unix) {
        return None;
    }
    if !(1..=31_536_000).contains(&width_secs) {
        return None;
    }
    let bucket_of = |unix: i64| (unix - origin_unix).div_euclid(width_secs);
    let first = bucket_of(points.first()?.unix);
    let last = bucket_of(points.last()?.unix);
    let count = last.checked_sub(first)?.checked_add(1)?;
    if count < 1 || count > MAX_RESAMPLE_BUCKETS as i64 {
        return None;
    }
    let mut buckets: Vec<Vec<f64>> = vec![Vec::new(); count as usize];
    for p in points {
        let idx = (bucket_of(p.unix) - first) as usize;
        buckets[idx].push(p.value);
    }
    let mut out = Vec::with_capacity(count as usize);
    for (i, values) in buckets.iter().enumerate() {
        let start = origin_unix + (first + i as i64) * width_secs;
        let value = if values.is_empty() {
            None
        } else {
            // Mean/median are computed scaled by a power of
            // two, finite for huge inputs and non-zero for
            // subnormal ones; Sum can genuinely overflow,
            // and any non-finite aggregate refuses the whole
            // call instead of surfacing as `Some(inf)`.
            let aggregated = match agg {
                BucketAgg::Mean => mean_scaled14(values),
                BucketAgg::Sum => values.iter().sum(),
                BucketAgg::Min => values.iter().copied().fold(f64::INFINITY, f64::min),
                BucketAgg::Max => values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                BucketAgg::First => values[0],
                BucketAgg::Last => *values.last()?,
                BucketAgg::Count => values.len() as f64,
                BucketAgg::Median => {
                    let mut sorted = values.clone();
                    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                    let mid = sorted.len() / 2;
                    if sorted.len() % 2 == 1 {
                        sorted[mid]
                    } else {
                        mean_scaled14(&[sorted[mid - 1], sorted[mid]])
                    }
                }
            };
            Some(finite_some(aggregated)?)
        };
        out.push(TsBucket {
            start_unix: start,
            value,
            samples: values.len(),
        });
    }
    Some(out)
}

/// Gap-filling strategy for empty buckets.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GapFill {
    /// Leave `None`.
    None,
    /// Carry the last observed value forward (leading gaps
    /// stay `None`).
    Forward,
    /// Carry the next observed value backward.
    Backward,
    /// Linear interpolation between neighbours (edges take
    /// the nearest observed value).
    Linear,
    /// Fill with a constant.
    Constant(f64),
    /// Fill with the mean of observed buckets.
    Mean,
}

/// Apply a gap-fill strategy to resampled buckets,
/// returning one `Option<f64>` per bucket.
pub fn fill_gaps(buckets: &[TsBucket], strategy: GapFill) -> Option<Vec<Option<f64>>> {
    if buckets.len() > MAX_RESAMPLE_BUCKETS {
        return None;
    }
    // `TsBucket` fields are `pub`: a hand-built bucket can
    // carry a non-finite value `resample_series` would
    // never emit. Refuse those instead of propagating
    // them (or interpolating from them) as `Some(NaN)`.
    if buckets
        .iter()
        .any(|b| b.value.is_some_and(|v| !v.is_finite()))
    {
        return None;
    }
    if let GapFill::Constant(v) = strategy {
        if !v.is_finite() {
            return None;
        }
    }
    let mut out: Vec<Option<f64>> = buckets.iter().map(|b| b.value).collect();
    match strategy {
        GapFill::None => {}
        GapFill::Constant(v) => {
            for slot in out.iter_mut() {
                if slot.is_none() {
                    *slot = Some(v);
                }
            }
        }
        GapFill::Mean => {
            let observed: Vec<f64> = out.iter().flatten().copied().collect();
            if !observed.is_empty() {
                let mean = finite_some(mean_scaled14(&observed))?;
                for slot in out.iter_mut() {
                    if slot.is_none() {
                        *slot = Some(mean);
                    }
                }
            }
        }
        GapFill::Forward => {
            let mut last: Option<f64> = None;
            for slot in out.iter_mut() {
                match slot {
                    Some(v) => last = Some(*v),
                    None => *slot = last,
                }
            }
        }
        GapFill::Backward => {
            let mut next: Option<f64> = None;
            for slot in out.iter_mut().rev() {
                match slot {
                    Some(v) => next = Some(*v),
                    None => *slot = next,
                }
            }
        }
        GapFill::Linear => {
            let n = out.len();
            let mut i = 0;
            while i < n {
                if out[i].is_some() {
                    i += 1;
                    continue;
                }
                let gap_start = i;
                while i < n && out[i].is_none() {
                    i += 1;
                }
                let gap_end = i; // first observed after gap, or n
                let left = if gap_start > 0 {
                    out[gap_start - 1]
                } else {
                    None
                };
                let right = if gap_end < n { out[gap_end] } else { None };
                for (j, slot) in out.iter_mut().enumerate().take(gap_end).skip(gap_start) {
                    *slot = match (left, right) {
                        (Some(l), Some(r)) => {
                            let span = (gap_end - gap_start + 1) as f64;
                            let frac = (j - gap_start + 1) as f64 / span;
                            // Convex combination, not
                            // `l + (r - l) * frac`: the latter
                            // overflows when `l` and `r` are
                            // opposite-signed extremes.
                            Some(l * (1.0 - frac) + r * frac)
                        }
                        (Some(l), None) => Some(l),
                        (None, Some(r)) => Some(r),
                        (None, None) => None,
                    };
                }
            }
        }
    }
    if out.iter().flatten().any(|v| !v.is_finite()) {
        return None;
    }
    Some(out)
}

/// Rolling-window statistic over values (not time): one
/// output per full window, `values.len() - window + 1`
/// entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollingStat {
    Mean,
    Sum,
    Min,
    Max,
    /// Population standard deviation.
    StdDev,
    /// Last minus first in the window.
    Range,
}

/// O(n) for every statistic — block prefix/suffix sums
/// for Mean/Sum, Welford/Chan aggregates for StdDev,
/// monotonic deques for Min/Max — never O(n · window):
/// with both `values.len()` and `window` capped at
/// [`MAX_TS_POINTS`], the naive form is ~10^9 inner
/// operations at window ≈ n/2. Sums are accumulated
/// scaled by a power of two (exact) chosen from the
/// largest magnitude, so Mean/StdDev stay finite for huge
/// finite inputs; a Sum/Range that genuinely overflows
/// refuses the call instead of returning `inf`. StdDev
/// never forms `E[x²] − mean²` (catastrophic cancellation
/// for large-offset, small-variance data such as
/// `1e9 + (i % 2)`): its aggregates are centred
/// (mean, M2) pairs built only from each window's own
/// elements.
pub fn rolling_stat(values: &[f64], window: usize, stat: RollingStat) -> Option<Vec<f64>> {
    if window == 0 || window > values.len() || values.len() > MAX_TS_POINTS {
        return None;
    }
    if values.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let n = values.len();
    let w = window as f64;
    let mut out = Vec::with_capacity(n - window + 1);
    match stat {
        RollingStat::Min | RollingStat::Max => {
            // Monotonic deque of candidate indices.
            let mut deque: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
            for (i, &v) in values.iter().enumerate() {
                while deque.front().is_some_and(|&j| j + window <= i) {
                    deque.pop_front();
                }
                while deque.back().is_some_and(|&j| {
                    if stat == RollingStat::Min {
                        values[j] >= v
                    } else {
                        values[j] <= v
                    }
                }) {
                    deque.pop_back();
                }
                deque.push_back(i);
                if i + 1 >= window {
                    out.push(values[*deque.front()?]);
                }
            }
        }
        RollingStat::Range => {
            for i in 0..=(n - window) {
                out.push(finite_some(values[i + window - 1] - values[i])?);
            }
        }
        RollingStat::Mean | RollingStat::Sum | RollingStat::StdDev => {
            let max_abs = values.iter().map(|v| v.abs()).fold(0.0f64, f64::max);
            // Power-of-two scale from the exponent of the
            // largest magnitude: division/multiplication by
            // it is exact, and scaled values lie in [0, 2).
            // Subnormal-only inputs (exponent field 0) need
            // no scaling — their sums cannot overflow.
            let exponent = (max_abs.to_bits() >> 52) & 0x7ff;
            let scale = if exponent == 0 {
                if max_abs == 0.0 {
                    1.0
                } else {
                    // Subnormal-only inputs: scale by the
                    // largest power of two not exceeding the
                    // maximum magnitude (a subnormal with a
                    // single mantissa bit), so scaled values
                    // are O(1) and StdDev squares do not
                    // underflow to a false zero (proof 14).
                    let mantissa = max_abs.to_bits() & ((1u64 << 52) - 1);
                    let highest_bit = 63 - mantissa.leading_zeros() as u64;
                    f64::from_bits(1u64 << highest_bit)
                }
            } else {
                f64::from_bits(exponent << 52)
            };
            let scaled: Vec<f64> = values.iter().map(|v| v / scale).collect();
            if stat == RollingStat::StdDev {
                // Centred aggregates over blocks of
                // `window` elements: `prefix[i]` covers its
                // block start..=i, `suffix[i]` covers
                // i..=its block end. Each aggregate is
                // (mean − shift, M2) for a shift that is a
                // member of its block (the block's first
                // element for a prefix, its last for a
                // suffix), built by Welford updates on
                // `scaled[j] − shift`. Centring before any
                // squaring — and keeping the running mean
                // itself offset-free, since a mean stored
                // at the data's magnitude rounds at
                // ulp(offset) and leaks that error into M2
                // at first order — means a large common
                // offset cancels in subtractions, never in
                // a sum of squares. A window either is one
                // whole block or spans exactly two, so it
                // is one prefix aggregate or a Chan combine
                // of a suffix and a prefix — O(1) per
                // window, O(n) total, and no element
                // outside the window ever contaminates its
                // aggregate (unlike a sliding sum of
                // squares, whose history can swamp a tight
                // cluster after an outlier or a regime
                // shift leaves the window).
                let mut prefix = vec![(0.0f64, 0.0f64); n];
                for i in 0..n {
                    prefix[i] = if i % window == 0 {
                        (0.0, 0.0)
                    } else {
                        let (mean, m2) = prefix[i - 1];
                        let count = (i % window + 1) as f64;
                        let d = scaled[i] - scaled[i - i % window];
                        let delta = d - mean;
                        let mean = mean + delta / count;
                        (mean, m2 + delta * (d - mean))
                    };
                }
                let mut suffix = vec![(0.0f64, 0.0f64); n];
                for i in (0..n).rev() {
                    suffix[i] = if i + 1 == n || (i + 1) % window == 0 {
                        (0.0, 0.0)
                    } else {
                        let (mean, m2) = suffix[i + 1];
                        let block_start = i - i % window;
                        let block_end = usize::min(block_start + window, n) - 1;
                        let count = (block_end - i + 1) as f64;
                        let d = scaled[i] - scaled[block_end];
                        let delta = d - mean;
                        let mean = mean + delta / count;
                        (mean, m2 + delta * (d - mean))
                    };
                }
                for i in 0..=(n - window) {
                    let end = i + window - 1;
                    let m2 = if i % window == 0 {
                        // The window is exactly one block.
                        prefix[end].1
                    } else {
                        // Suffix of i's (full) block plus
                        // prefix of the next, Chan-combined.
                        // The mean difference is formed from
                        // the two shifts and the two
                        // offset-free means, so it stays
                        // accurate when both segments share a
                        // large common offset.
                        let (mean_a, m2_a) = suffix[i];
                        let (mean_b, m2_b) = prefix[end];
                        let shift_a = scaled[i - i % window + window - 1];
                        let shift_b = scaled[end - end % window];
                        let count_a = (window - i % window) as f64;
                        let count_b = w - count_a;
                        let delta = (shift_b - shift_a) + (mean_b - mean_a);
                        m2_a + m2_b + delta * delta * count_a * count_b / w
                    };
                    // Clamp tiny negative round-off.
                    let var = (m2 / w).max(0.0);
                    out.push(finite_some(var.sqrt() * scale)?);
                }
            } else {
                // Block prefix/suffix sums, as for StdDev: a
                // sliding sum retains the cancellation
                // history of everything that left the window
                // ([1e16, 1, 1] window 2 reported the second
                // mean as 0). Each window here is one prefix
                // or a suffix+prefix of its own elements.
                // The segment sums are compensated pairs
                // (see `compensated_add14`): a plain prefix
                // sum still loses a small term between two
                // large cancelling ones inside the window
                // ([1e17, 1, -1e17] meaned to 0, not 1/3).
                let mut prefix = vec![(0.0f64, 0.0f64); n];
                for i in 0..n {
                    prefix[i] = if i % window == 0 {
                        (scaled[i], 0.0)
                    } else {
                        compensated_add14(prefix[i - 1], scaled[i])
                    };
                }
                let mut suffix = vec![(0.0f64, 0.0f64); n];
                for i in (0..n).rev() {
                    suffix[i] = if i + 1 == n || (i + 1) % window == 0 {
                        (scaled[i], 0.0)
                    } else {
                        compensated_add14(suffix[i + 1], scaled[i])
                    };
                }
                for i in 0..=(n - window) {
                    let end = i + window - 1;
                    let (sum, compensation) = if i % window == 0 {
                        prefix[end]
                    } else {
                        // Combine the two segment pairs with
                        // compensation throughout, folding the
                        // segment compensations in last so a
                        // cancellation between the segment
                        // sums exposes them instead of
                        // rounding them away first.
                        [suffix[i].0, prefix[end].0, suffix[i].1, prefix[end].1]
                            .into_iter()
                            .fold((0.0, 0.0), compensated_add14)
                    };
                    let v = match stat {
                        RollingStat::Mean => (sum / w + compensation / w) * scale,
                        _ => (sum + compensation) * scale,
                    };
                    out.push(finite_some(v)?);
                }
            }
        }
    }
    Some(out)
}
/// Exponentially weighted moving average with smoothing
/// factor `alpha` in (0, 1]; seeded with the first value.
pub fn ewma(values: &[f64], alpha: f64) -> Option<Vec<f64>> {
    if values.is_empty() || values.len() > MAX_TS_POINTS {
        return None;
    }
    if !finite_in(alpha, f64::MIN_POSITIVE, 1.0) || values.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut out = Vec::with_capacity(values.len());
    let mut current = values[0];
    out.push(current);
    for v in &values[1..] {
        current = alpha * v + (1.0 - alpha) * current;
        out.push(current);
    }
    Some(out)
}

/// First differences with their timestamps (at the later
/// sample), and per-second rates when `rate` is set.
pub fn series_diff(points: &[TsPoint], rate: bool) -> Option<Vec<TsPoint>> {
    if points.len() < 2 || !valid_series(points) {
        return None;
    }
    let mut out = Vec::with_capacity(points.len() - 1);
    for w in points.windows(2) {
        // Opposite-signed extremes subtract to `inf`;
        // refuse rather than emit a non-finite sample.
        let dv = finite_some(w[1].value - w[0].value)?;
        let value = if rate {
            finite_some(dv / (w[1].unix - w[0].unix) as f64)?
        } else {
            dv
        };
        out.push(TsPoint {
            unix: w[1].unix,
            value,
        });
    }
    Some(out)
}

/// Largest-Triangle-Three-Buckets downsampling to
/// `target` points, preserving visual shape (peaks and
/// troughs) far better than stride sampling. First and
/// last points are always kept.
pub fn lttb_downsample(points: &[TsPoint], target: usize) -> Option<Vec<TsPoint>> {
    if !valid_series(points) || target < 3 {
        return None;
    }
    if points.len() <= target {
        return Some(points.to_vec());
    }
    let n = points.len();
    // Compare triangle areas in normalised coordinates:
    // x as seconds from the first point, y scaled by the
    // largest magnitude. Raw bucket averages overflowed to
    // inf for values near f64::MAX, making every area inf
    // and losing the spike (proof 14). Area ordering is
    // invariant under this positive affine transform.
    let x0 = points[0].unix;
    let y_scale = points
        .iter()
        .map(|p| p.value.abs())
        .fold(0.0f64, f64::max)
        .max(f64::MIN_POSITIVE);
    let norm = |p: &TsPoint| ((p.unix - x0) as f64, p.value / y_scale);
    let bucket_size = (n - 2) as f64 / (target - 2) as f64;
    let mut out = Vec::with_capacity(target);
    out.push(points[0]);
    let mut a = 0usize; // index of last selected point
    for i in 0..(target - 2) {
        // Average of the *next* bucket.
        let next_start = ((i + 1) as f64 * bucket_size) as usize + 1;
        let next_end = (((i + 2) as f64 * bucket_size) as usize + 1).min(n);
        let (mut avg_x, mut avg_y) = (0.0f64, 0.0f64);
        for p in &points[next_start..next_end] {
            let (x, y) = norm(p);
            avg_x += x;
            avg_y += y;
        }
        let next_len = (next_end - next_start).max(1) as f64;
        avg_x /= next_len;
        avg_y /= next_len;
        // Candidate bucket: pick the point forming the
        // largest triangle with `a` and the next average.
        let cand_start = (i as f64 * bucket_size) as usize + 1;
        let cand_end = (((i + 1) as f64 * bucket_size) as usize + 1).min(n - 1);
        let (ax, ay) = norm(&points[a]);
        let mut best = cand_start;
        let mut best_area = -1.0f64;
        for (j, p) in points.iter().enumerate().take(cand_end).skip(cand_start) {
            let (px, py) = norm(p);
            let area = ((ax - avg_x) * (py - ay) - (ax - px) * (avg_y - ay)).abs() / 2.0;
            if area > best_area {
                best_area = area;
                best = j;
            }
        }
        out.push(points[best]);
        a = best;
    }
    out.push(points[n - 1]);
    Some(out)
}

/// As-of alignment: for each timestamp in `grid`, the
/// latest sample at or before it (optionally refusing
/// samples older than `max_staleness_secs`).
pub fn asof_align(
    points: &[TsPoint],
    grid: &[i64],
    max_staleness_secs: Option<i64>,
) -> Option<Vec<Option<f64>>> {
    if !valid_series(points) || grid.len() > MAX_TS_POINTS {
        return None;
    }
    if grid.iter().any(|g| !bounded_unix(*g)) {
        return None;
    }
    if let Some(s) = max_staleness_secs {
        if !(0..=31_536_000).contains(&s) {
            return None;
        }
    }
    let mut out = Vec::with_capacity(grid.len());
    for g in grid {
        let idx = points.partition_point(|p| p.unix <= *g);
        if idx == 0 {
            out.push(None);
            continue;
        }
        let sample = points[idx - 1];
        if let Some(s) = max_staleness_secs {
            if g - sample.unix > s {
                out.push(None);
                continue;
            }
        }
        out.push(Some(sample.value));
    }
    Some(out)
}

/// Summary statistics of a series' values with
/// time-weighted mean (step interpolation between
/// samples), which differs from the plain mean when
/// sampling is irregular.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SeriesSummary14 {
    pub samples: usize,
    pub mean: f64,
    pub time_weighted_mean: f64,
    pub min: f64,
    pub max: f64,
    pub first_unix: i64,
    pub last_unix: i64,
    /// Largest gap between consecutive samples, seconds.
    pub max_gap_secs: i64,
    /// Median gap between consecutive samples, seconds.
    pub median_gap_secs: f64,
}

pub fn series_summary14(points: &[TsPoint]) -> Option<SeriesSummary14> {
    if points.len() < 2 || !valid_series(points) {
        return None;
    }
    // Power-of-two scaled means, so huge finite values
    // summarise finitely and subnormal ones do not
    // underflow to a false zero.
    let values: Vec<f64> = points.iter().map(|p| p.value).collect();
    let mean = finite_some(mean_scaled14(&values))?;
    let span = (points.last()?.unix - points.first()?.unix) as f64;
    let max_abs = values.iter().map(|v| v.abs()).fold(0.0f64, f64::max);
    let scale = if max_abs == 0.0 {
        1.0
    } else {
        pow2_scale14(max_abs)
    };
    let mut time_weighted_mean = 0.0;
    let mut gaps: Vec<i64> = Vec::with_capacity(points.len() - 1);
    for w in points.windows(2) {
        let gap = w[1].unix - w[0].unix;
        gaps.push(gap);
        time_weighted_mean += (w[0].value / scale) * (gap as f64 / span);
    }
    let time_weighted_mean = finite_some(time_weighted_mean * scale)?;
    let mut sorted_gaps = gaps.clone();
    sorted_gaps.sort_unstable();
    let mid = sorted_gaps.len() / 2;
    let median_gap = if sorted_gaps.len() % 2 == 1 {
        sorted_gaps[mid] as f64
    } else {
        (sorted_gaps[mid - 1] + sorted_gaps[mid]) as f64 / 2.0
    };
    Some(SeriesSummary14 {
        samples: points.len(),
        mean,
        time_weighted_mean,
        min: points.iter().map(|p| p.value).fold(f64::INFINITY, f64::min),
        max: points
            .iter()
            .map(|p| p.value)
            .fold(f64::NEG_INFINITY, f64::max),
        first_unix: points.first()?.unix,
        last_unix: points.last()?.unix,
        max_gap_secs: *gaps.iter().max()?,
        median_gap_secs: median_gap,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leap7::parse_cron;
    use crate::leap9::{parse_posix_tz, parse_tzif};

    fn unix_of(year: i64, month: u32, day: u32, secs: i64) -> i64 {
        CivilDate::new(year, month, day).unwrap().to_days() * 86_400 + secs
    }

    fn est_zone() -> TzWriteZone {
        TzWriteZone {
            transitions: vec![
                (unix_of(2026, 3, 8, 7 * 3600), 1),
                (unix_of(2026, 11, 1, 6 * 3600), 0),
                (unix_of(2027, 3, 14, 7 * 3600), 1),
            ],
            types: vec![
                TzWriteType {
                    offset_secs: -5 * 3600,
                    is_dst: false,
                    abbrev: "EST".into(),
                },
                TzWriteType {
                    offset_secs: -4 * 3600,
                    is_dst: true,
                    abbrev: "EDT".into(),
                },
            ],
            leap_seconds: vec![(1_483_228_800, 37)],
            footer: Some("EST5EDT,M3.2.0,M11.1.0".into()),
        }
    }

    #[test]
    fn tzif_write_round_trips_through_parser() {
        for version in [2u8, 3, 4] {
            let bytes = write_tzif(&est_zone(), version).unwrap();
            assert_eq!(&bytes[0..4], b"TZif");
            assert_eq!(bytes[4], b'0' + version);
            let parsed = parse_tzif(&bytes).unwrap();
            assert_eq!(parsed.version, version);
            assert_eq!(parsed.transitions.len(), 3);
            assert_eq!(parsed.transitions[0].unix, unix_of(2026, 3, 8, 7 * 3600));
            assert_eq!(parsed.transitions[0].type_index, 1);
            assert_eq!(parsed.types.len(), 2);
            assert_eq!(parsed.types[0].offset_secs, -5 * 3600);
            assert_eq!(parsed.types[1].abbrev, "EDT");
            assert!(parsed.types[1].is_dst);
            assert_eq!(parsed.leap_seconds, vec![(1_483_228_800, 37)]);
            assert_eq!(parsed.footer.as_deref(), Some("EST5EDT,M3.2.0,M11.1.0"));
            // Re-emitting the parsed zone is stable.
            let again = write_tzif(&tz_write_zone_from_parsed(&parsed), version).unwrap();
            assert_eq!(parse_tzif(&again).unwrap(), parsed);
        }
    }

    #[test]
    fn tzif_writer_refuses_hostile_zones() {
        assert!(write_tzif(&est_zone(), 1).is_err());
        assert!(write_tzif(&est_zone(), 5).is_err());
        let mut no_footer = est_zone();
        no_footer.footer = None;
        assert!(write_tzif(&no_footer, 4).is_err());
        assert!(write_tzif(&no_footer, 3).is_ok());
        let mut unsorted = est_zone();
        unsorted.transitions.swap(0, 1);
        assert!(write_tzif(&unsorted, 2).is_err());
        let mut bad_index = est_zone();
        bad_index.transitions[0].1 = 9;
        assert!(write_tzif(&bad_index, 2).is_err());
        let mut bad_abbrev = est_zone();
        bad_abbrev.types[0].abbrev = "E ST".into();
        assert!(write_tzif(&bad_abbrev, 2).is_err());
        let mut bad_offset = est_zone();
        bad_offset.types[0].offset_secs = 90_000;
        assert!(write_tzif(&bad_offset, 2).is_err());
        let mut bad_footer = est_zone();
        bad_footer.footer = Some("not a tz!!".into());
        assert!(write_tzif(&bad_footer, 2).is_err());
        let mut empty = est_zone();
        empty.types.clear();
        assert!(write_tzif(&empty, 2).is_err());
        let mut extreme = est_zone();
        extreme.transitions[0].0 = i64::MIN;
        assert!(write_tzif(&extreme, 2).is_err());
    }

    #[test]
    fn posix_format_round_trips() {
        for text in [
            "EST5EDT,M3.2.0,M11.1.0",
            "CST6CDT,M3.2.0/2,M11.1.0/2",
            "<+01>-1<+02>,M3.5.0,M10.5.0/3",
            "UTC0",
            "IST-5:30",
            "<-03>3",
            "EST5EDT4,J96,J302",
            "EST5EDT,95,300",
            "NZST-12NZDT,M9.5.0,M4.1.0/3",
            "CST6CDT,M3.2.0/0:30,M11.1.0/1:30",
        ] {
            let parsed = parse_posix_tz(text).unwrap();
            let formatted = format_posix_tz(&parsed);
            let reparsed =
                parse_posix_tz(&formatted).unwrap_or_else(|e| panic!("{text} -> {formatted}: {e}"));
            assert_eq!(reparsed, parsed, "{text} -> {formatted}");
        }
        assert_eq!(
            format_posix_tz(&parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap()),
            "EST5EDT,M3.2.0,M11.1.0"
        );
        assert_eq!(
            format_posix_tz(&parse_posix_tz("IST-5:30").unwrap()),
            "IST-5:30"
        );
    }

    #[test]
    fn posix_evaluator_depth() {
        let tz = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        let jan = unix_of(2026, 1, 1, 0);
        let (at, offset, is_dst) = posix_next_transition(&tz, jan).unwrap();
        assert_eq!(at, unix_of(2026, 3, 8, 7 * 3600));
        assert_eq!(offset, -4 * 3600);
        assert!(is_dst);
        let (at2, _, is_dst2) = posix_next_transition(&tz, at).unwrap();
        assert_eq!(at2, unix_of(2026, 11, 1, 6 * 3600));
        assert!(!is_dst2);
        // Southern hemisphere: DST over the new year.
        let nz = parse_posix_tz("NZST-12NZDT,M9.5.0,M4.1.0/3").unwrap();
        let (at, _, is_dst) = posix_next_transition(&nz, jan).unwrap();
        assert!(!is_dst); // DST ends in April
        assert!(at > jan && at < unix_of(2026, 5, 1, 0));
        // Fixed zone has no transitions.
        let utc = parse_posix_tz("UTC0").unwrap();
        assert!(posix_next_transition(&utc, jan).is_none());
        assert!(posix_next_transition(&tz, i64::MIN).is_none());

        let segments = posix_offset_segments(&tz, jan, unix_of(2027, 1, 1, 0)).unwrap();
        assert_eq!(segments.len(), 3);
        assert_eq!(segments[0].abbrev, "EST");
        assert_eq!(segments[1].abbrev, "EDT");
        assert_eq!(segments[1].start_unix, unix_of(2026, 3, 8, 7 * 3600));
        assert_eq!(segments[2].end_unix, unix_of(2027, 1, 1, 0));
        assert!(posix_offset_segments(&tz, jan, jan).is_none());
    }

    #[test]
    fn posix_resolve_local_gap_and_fold() {
        let tz = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // Spring gap: 2026-03-08 02:30 never happens.
        let gap_day = CivilDate::new(2026, 3, 8).unwrap();
        assert!(
            posix_resolve_local(&tz, gap_day, 2 * 3600 + 1800, GapFoldPolicy::Reject).is_none()
        );
        let shifted = posix_resolve_local(
            &tz,
            gap_day,
            2 * 3600 + 1800,
            GapFoldPolicy::ShiftForwardEarlier,
        )
        .unwrap();
        assert_eq!(shifted.unix, unix_of(2026, 3, 8, 7 * 3600 + 1800)); // 03:30 EDT
        assert!(shifted.adjusted && shifted.is_dst);
        let back = posix_resolve_local(
            &tz,
            gap_day,
            2 * 3600 + 1800,
            GapFoldPolicy::ShiftBackwardLater,
        )
        .unwrap();
        assert_eq!(back.unix, unix_of(2026, 3, 8, 6 * 3600 + 1800)); // 01:30 EST
                                                                     // Autumn fold: 2026-11-01 01:30 happens twice.
        let fold_day = CivilDate::new(2026, 11, 1).unwrap();
        assert!(posix_resolve_local(&tz, fold_day, 5400, GapFoldPolicy::Reject).is_none());
        let earlier =
            posix_resolve_local(&tz, fold_day, 5400, GapFoldPolicy::ShiftForwardEarlier).unwrap();
        assert_eq!(earlier.unix, unix_of(2026, 11, 1, 5 * 3600 + 1800));
        assert!(earlier.is_dst);
        let later =
            posix_resolve_local(&tz, fold_day, 5400, GapFoldPolicy::ShiftBackwardLater).unwrap();
        assert_eq!(later.unix, unix_of(2026, 11, 1, 6 * 3600 + 1800));
        assert!(!later.is_dst);
        // Ordinary time is unadjusted under every policy.
        let plain = posix_resolve_local(
            &tz,
            CivilDate::new(2026, 6, 1).unwrap(),
            12 * 3600,
            GapFoldPolicy::Reject,
        )
        .unwrap();
        assert_eq!(plain.unix, unix_of(2026, 6, 1, 16 * 3600));
        assert!(!plain.adjusted);
        assert!(posix_resolve_local(&tz, gap_day, 86_400, GapFoldPolicy::Reject).is_none());
    }

    #[test]
    fn leap_second_table_and_info() {
        assert_eq!(LEAP_SECOND_TABLE.len(), 28);
        assert_eq!(LEAP_SECOND_TABLE[0].tai_minus_utc, 10);
        assert_eq!(LEAP_SECOND_TABLE.last().unwrap().tai_minus_utc, 37);
        let info = leap_second_info(unix_of(2026, 6, 1, 0)).unwrap();
        assert_eq!(info.tai_minus_utc, 37);
        assert_eq!(info.gps_minus_utc, 18);
        assert_eq!(info.tt_minus_utc_secs, 69);
        assert!(!info.in_leap_second);
        assert!(info.next_insertion_unix.is_none());
        // Just before the 2017 insertion.
        let before = leap_second_info(1_483_228_799).unwrap();
        assert_eq!(before.tai_minus_utc, 36);
        assert!(before.in_leap_second);
        assert_eq!(before.next_insertion_unix, Some(1_483_228_800));
        assert_eq!(before.secs_until_next, Some(1));
        assert!(leap_second_info(0).is_none()); // pre-1972
        assert!(leap_second_info(i64::MIN).is_none());
        assert_eq!(utc_day_length_secs(unix_of(2016, 12, 31, 0)), Some(86_401));
        assert_eq!(utc_day_length_secs(unix_of(2016, 12, 30, 0)), Some(86_400));
        assert_eq!(
            utc_label_with_leap(1_483_228_799).as_deref(),
            Some("2016-12-31T23:59:60Z")
        );
        assert_eq!(
            utc_label_with_leap(1_483_228_800).as_deref(),
            Some("2017-01-01T00:00:00Z")
        );
        let days = leap_days_between(unix_of(2010, 1, 1, 0), unix_of(2020, 1, 1, 0)).unwrap();
        assert_eq!(days.len(), 3); // 2012, 2015, 2016
    }

    #[test]
    fn tai_conversion_round_trips_and_flags_leap() {
        for unix in [63_072_000, 1_000_000_000, 1_483_228_800, 1_800_000_000] {
            let tai = unix_to_tai14(unix).unwrap();
            let (back, in_leap) = tai_to_unix14(tai).unwrap();
            assert_eq!(back, unix);
            assert!(!in_leap);
        }
        // TAI reading inside the inserted second.
        let (unix, in_leap) = tai_to_unix14(1_483_228_800 + 36).unwrap();
        assert!(in_leap);
        assert_eq!(unix, 1_483_228_799);
        assert!(tai_to_unix14(i64::MAX).is_none());
    }

    #[test]
    fn leap_seconds_file_round_trip_and_hostile() {
        let text = format_leap_seconds_file(
            LEAP_SECOND_TABLE,
            unix_of(2027, 6, 28, 0),
            unix_of(2026, 1, 1, 0),
        )
        .unwrap();
        let parsed = parse_leap_seconds_file(&text).unwrap();
        assert_eq!(parsed.entries, LEAP_SECOND_TABLE);
        assert_eq!(parsed.expires_unix, Some(unix_of(2027, 6, 28, 0)));
        assert!(!leap_file_expired(&parsed, unix_of(2026, 6, 1, 0)));
        assert!(leap_file_expired(&parsed, unix_of(2028, 1, 1, 0)));
        // A realistic file with comments and hash lines.
        let sample = "# comment\n#@ 3913697179\n#$ 3786825600\n2272060800\t10\n2287785600\t11\n";
        let parsed = parse_leap_seconds_file(sample).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].unix, 63_072_000);
        for hostile in [
            "",
            "garbage",
            "2272060800 10 99\n",
            "2272060800\t10\n2272060800\t11\n",
            "2272060800\t10\n2287785600\t13\n",
            "#@ notanumber\n2272060800\t10\n",
        ] {
            assert!(parse_leap_seconds_file(hostile).is_err(), "{hostile:?}");
        }
        assert!(parse_leap_seconds_file(&"x".repeat(MAX_LEAP_FILE_CHARS + 1)).is_err());
    }

    #[test]
    fn leap_smear_model() {
        let insertion = 1_483_228_800i64;
        let window = 86_400.0;
        let centre = insertion as f64 - 0.5;
        assert_eq!(
            leap_smear_offset_secs(centre - window / 2.0, insertion, window, 1),
            Some(0.0)
        );
        assert_eq!(
            leap_smear_offset_secs(centre + window / 2.0, insertion, window, 1),
            Some(0.0)
        );
        let just_before = leap_smear_offset_secs(centre - 1.0, insertion, window, 1).unwrap();
        assert!((just_before + 0.5).abs() < 0.001);
        let just_after = leap_smear_offset_secs(centre + 1.0, insertion, window, 1).unwrap();
        assert!((just_after - 0.5).abs() < 0.001);
        // Negative leap flips the sign.
        let neg = leap_smear_offset_secs(centre - 1.0, insertion, window, -1).unwrap();
        assert!((neg - 0.5).abs() < 0.001);
        assert!((leap_smear_ppm(86_400.0).unwrap() - 11.574).abs() < 0.01);
        assert!(leap_smear_offset_secs(0.0, insertion, 0.0, 1).is_none());
        assert!(leap_smear_offset_secs(f64::NAN, insertion, window, 1).is_none());
        assert!(leap_smear_offset_secs(0.0, insertion, window, 2).is_none());
    }

    #[test]
    fn iso_week_dates() {
        assert_eq!(iso_weeks_in_year(2020), Some(53));
        assert_eq!(iso_weeks_in_year(2021), Some(52));
        assert_eq!(iso_weeks_in_year(2026), Some(53)); // Jan 1 Thursday
        let w = iso_week_date(CivilDate::new(2026, 12, 18).unwrap());
        assert_eq!(
            w,
            IsoWeekDate {
                iso_year: 2026,
                week: 51,
                weekday: 5
            }
        );
        assert_eq!(format_iso_week_date(w), "2026-W51-5");
        assert_eq!(parse_iso_week_date("2026-W51-5"), Some(w));
        assert_eq!(parse_iso_week_date("2026W515"), Some(w));
        // Year-boundary cases.
        assert_eq!(
            iso_week_date(CivilDate::new(2019, 12, 30).unwrap()),
            IsoWeekDate {
                iso_year: 2020,
                week: 1,
                weekday: 1
            }
        );
        assert_eq!(
            iso_week_date(CivilDate::new(2021, 1, 1).unwrap()),
            IsoWeekDate {
                iso_year: 2020,
                week: 53,
                weekday: 5
            }
        );
        // Round-trip a span of dates.
        let mut date = CivilDate::new(1995, 1, 1).unwrap();
        for _ in 0..2_000 {
            let w = iso_week_date(date);
            assert_eq!(date_from_iso_week_date(w), Some(date));
            date = date.add_days(7).unwrap();
        }
        assert!(parse_iso_week_date("2021-W53-1").is_none()); // no week 53
        assert!(parse_iso_week_date("2026-W00-1").is_none());
        assert!(parse_iso_week_date("nonsense").is_none());
        let (mon, sun) = iso_week_span(2026, 51).unwrap();
        assert_eq!(mon, CivilDate::new(2026, 12, 14).unwrap());
        assert_eq!(sun, CivilDate::new(2026, 12, 20).unwrap());
        let shifted = add_iso_weeks(w, 3).unwrap();
        assert_eq!(date_from_iso_week_date(shifted), CivilDate::new(2027, 1, 8));
        assert!(add_iso_weeks(w, i64::MAX).is_none());
    }

    #[test]
    fn cutovers_and_julian_variants() {
        let britain = cutover_preset("britain-america-1752").unwrap();
        assert_eq!(cutover_skipped_days(britain), 11);
        assert_eq!(
            cutover_skipped_days(cutover_preset("italy-spain-portugal-1582").unwrap()),
            10
        );
        assert_eq!(
            cutover_skipped_days(cutover_preset("russia-1918").unwrap()),
            13
        );
        assert_eq!(
            cutover_classify(britain, CivilDate::new(1752, 9, 5).unwrap()),
            CutoverSide14::Skipped
        );
        assert_eq!(
            historical_to_gregorian14(britain, CivilDate::new(1752, 9, 2).unwrap()),
            CivilDate::new(1752, 9, 13)
        );
        assert!(historical_to_gregorian14(britain, CivilDate::new(1752, 9, 7).unwrap()).is_none());
        assert_eq!(
            historical_to_gregorian14(britain, CivilDate::new(1752, 9, 14).unwrap()),
            CivilDate::new(1752, 9, 14)
        );
        // Julian <-> Gregorian anchors and round-trips.
        assert_eq!(
            gregorian_from_julian14(1582, 10, 4),
            CivilDate::new(1582, 10, 14)
        );
        assert_eq!(
            gregorian_from_julian14(2000, 1, 1),
            CivilDate::new(2000, 1, 14)
        );
        // Julian 1900 is a leap year, Gregorian 1900 is not.
        assert!(gregorian_from_julian14(1900, 2, 29).is_some());
        for (y, m, d) in [(1066, 10, 14), (1700, 3, 1), (2026, 12, 18), (622, 7, 16)] {
            let greg = gregorian_from_julian14(y, m, d).unwrap();
            assert_eq!(julian_from_gregorian14(greg), Some((y, m, d)));
        }
        // Revised Julian: agrees now, diverges in 2800.
        assert!(revised_julian_leap(2000));
        assert!(revised_julian_leap(2400)); // 2400 mod 900 = 600
        assert!(!revised_julian_leap(2800)); // 2800 mod 900 = 100
        assert_eq!(
            revised_julian_from_gregorian(CivilDate::new(2026, 12, 18).unwrap()),
            Some((2026, 12, 18))
        );
        assert!(gregorian_from_revised_julian(2800, 2, 29).is_none());
        assert_eq!(
            gregorian_from_revised_julian(2800, 3, 1),
            CivilDate::new(2800, 2, 29)
        );
        assert_eq!(
            swedish_1712_feb30_gregorian(),
            CivilDate::new(1712, 3, 11).unwrap()
        );
        assert!(cutover_preset("atlantis-1900").is_none());
    }

    #[test]
    fn hebrew_new_year_arithmetic() {
        let y5786 = hebrew_new_year(5786).unwrap();
        assert_eq!(y5786.rosh_hashanah, CivilDate::new(2025, 9, 23).unwrap());
        assert_eq!(y5786.weekday, 2); // Tuesday
        assert!(!y5786.is_leap_year);
        assert_eq!(y5786.year_length_days, 354);
        assert_eq!(hebrew_year_kind(5786), Some(HebrewYearKind::Regular));
        let y5785 = hebrew_new_year(5785).unwrap();
        assert_eq!(y5785.rosh_hashanah, CivilDate::new(2024, 10, 3).unwrap());
        let y5787 = hebrew_new_year(5787).unwrap();
        assert_eq!(y5787.rosh_hashanah, CivilDate::new(2026, 9, 12).unwrap());
        assert!(y5787.is_leap_year);
        // Invariants over two centuries: Rosh Hashanah never
        // Sun/Wed/Fri (Lo ADU), lengths in the legal set,
        // month lengths sum to the year length.
        for year in 5700..5900 {
            let info = hebrew_new_year(year).unwrap();
            assert!(!matches!(info.weekday, 0 | 3 | 5), "{year}");
            assert!(matches!(info.year_length_days, 353..=355 | 383..=385));
            let months = hebrew_month_lengths(year).unwrap();
            let sum: u32 = months.iter().map(|(_, d)| d).sum();
            assert_eq!(i64::from(sum), info.year_length_days, "{year}");
            assert_eq!(months.len(), if info.is_leap_year { 13 } else { 12 });
        }
        assert!(hebrew_new_year(0).is_none());
        assert!(hebrew_new_year(i64::MAX).is_none());
    }

    #[test]
    fn islamic_variants() {
        let civil = IslamicVariant::CivilTypeI;
        assert_eq!(
            gregorian_from_islamic14(civil, 1447, 1, 1),
            CivilDate::new(2025, 6, 27)
        );
        assert_eq!(
            gregorian_from_islamic14(IslamicVariant::AstronomicalTypeI, 1447, 1, 1),
            CivilDate::new(2025, 6, 26)
        );
        assert_eq!(
            islamic_from_gregorian14(civil, CivilDate::new(2025, 6, 27).unwrap()),
            Some((1447, 1, 1))
        );
        // Type II leap set differs: year 8 starts a day
        // earlier under type II (leap year 7 vs 8).
        let type1 = gregorian_from_islamic14(civil, 8, 1, 1).unwrap();
        let type2 = gregorian_from_islamic14(IslamicVariant::CivilTypeII, 8, 1, 1).unwrap();
        assert_eq!(type2.add_days(1), Some(type1));
        // Round-trips across variants.
        for variant in [
            IslamicVariant::CivilTypeI,
            IslamicVariant::AstronomicalTypeI,
            IslamicVariant::CivilTypeII,
        ] {
            for (y, m, d) in [(1, 1, 1), (1447, 9, 1), (1500, 12, 29), (999, 6, 15)] {
                let greg = gregorian_from_islamic14(variant, y, m, d).unwrap();
                assert_eq!(islamic_from_gregorian14(variant, greg), Some((y, m, d)));
            }
        }
        assert!(gregorian_from_islamic14(civil, 1447, 2, 30).is_none());
        assert!(islamic_from_gregorian14(civil, CivilDate::new(600, 1, 1).unwrap()).is_none());
        assert_eq!(islamic_year_length(civil, 1447), Some(355)); // 1447 mod 30 = 7
        assert_eq!(islamic_year_length(civil, 1446), Some(354));
    }

    #[test]
    fn moon_state_and_quarters() {
        let start = unix_of(2026, 1, 1, 0);
        let full = next_moon_quarter(start, MoonQuarter14::Full).unwrap();
        let state = moon_state14(full).unwrap();
        assert!(state.illumination > 0.99, "{}", state.illumination);
        assert!((state.elongation_deg - 180.0).abs() < 1.0);
        let new = next_moon_quarter(full, MoonQuarter14::New).unwrap();
        let state = moon_state14(new).unwrap();
        assert!(state.illumination < 0.01);
        // Full-to-new is about half a synodic month.
        let gap_days = (new - full) as f64 / 86_400.0;
        assert!((13.0..=16.5).contains(&gap_days), "{gap_days}");
        // Distance and angular diameter stay physical.
        for k in 0..60 {
            let s = moon_state14(start + k * 86_400).unwrap();
            assert!(
                (350_000.0..=410_000.0).contains(&s.distance_km),
                "{}",
                s.distance_km
            );
            assert!((29.0..=34.0).contains(&s.angular_diameter_arcmin));
            assert!((0.0..=1.0).contains(&s.illumination));
            assert!(s.latitude_deg.abs() < 6.0);
        }
        let quarters = moon_quarters_between(start, 60).unwrap();
        assert!((7..=9).contains(&quarters.len()));
        assert!(quarters.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(moon_state14(i64::MIN).is_none());
        assert!(next_moon_quarter(i64::MAX, MoonQuarter14::New).is_none());
    }

    #[test]
    fn eclipse_series_projection() {
        // Total solar eclipse 2026-08-12 (seed); Saros 126.
        let seed = unix_of(2026, 8, 12, 17 * 3600);
        let members = eclipse_series_members(seed, SAROS_DAYS14, 2, 2).unwrap();
        assert_eq!(members.len(), 5);
        assert_eq!(members[2].unix, seed);
        let step_days = (members[3].unix - members[2].unix) as f64 / 86_400.0;
        assert!((step_days - SAROS_DAYS14).abs() < 0.01);
        // Each Saros shifts visibility ~115 degrees west.
        assert!((members[3].longitude_shift_deg + 115.6).abs() < 1.0);
        // Three Saros (exeligmos) nearly repeats longitude.
        let exeligmos = eclipse_series_members(seed, SAROS_DAYS14 * 3.0, 0, 1).unwrap();
        assert!(exeligmos[1].longitude_shift_deg.abs() < 20.0);
        let seasons = eclipse_season_centres(seed, 4).unwrap();
        assert_eq!(seasons.len(), 4);
        let gap = (seasons[1] - seasons[0]) as f64 / 86_400.0;
        assert!((gap - 173.31).abs() < 0.01);
        assert!(eclipse_series_members(seed, SAROS_DAYS14, 100, 100).is_none());
        assert!(eclipse_series_members(i64::MIN, SAROS_DAYS14, 0, 1).is_none());
        assert!(eclipse_series_members(seed, f64::NAN, 0, 1).is_none());
    }

    #[test]
    fn planets_synodic_retrograde_conjunction() {
        assert!((synodic_period_days(Planet::Mars).unwrap() - 779.9).abs() < 1.0);
        assert!((synodic_period_days(Planet::Venus).unwrap() - 583.9).abs() < 1.0);
        assert!((synodic_period_days(Planet::Mercury).unwrap() - 115.9).abs() < 1.0);
        assert!(synodic_period_days(Planet::Earth).is_none());
        let start = unix_of(2026, 1, 1, 0);
        let mercury = retrograde_intervals(Planet::Mercury, start, 400).unwrap();
        assert!(mercury.len() >= 2, "{mercury:?}");
        for interval in &mercury {
            let days = (interval.end_unix - interval.start_unix) / 86_400;
            assert!((5..=60).contains(&days), "{days}");
        }
        assert!(retrograde_intervals(Planet::Earth, start, 400)
            .unwrap()
            .is_empty());
        assert!(retrograde_intervals(Planet::Mars, start, MAX_RETROGRADE_SCAN_DAYS + 1).is_none());
        let (at, lon) = next_conjunction(Planet::Mercury, Planet::Venus, start, 400).unwrap();
        assert!(at > start && at < start + 400 * 86_400);
        assert!((0.0..360.0).contains(&lon));
        let pa = planet_position(Planet::Mercury, at).unwrap();
        let pb = planet_position(Planet::Venus, at).unwrap();
        assert!(angle_diff(pa.geocentric_lon_deg, pb.geocentric_lon_deg).abs() < 2.0);
        assert!(next_conjunction(Planet::Mars, Planet::Mars, start, 10).is_none());
    }

    #[test]
    fn business_calendars_and_adjustment() {
        let cal = BusinessCalendar14::sat_sun(vec![]).unwrap();
        let friday = CivilDate::new(2026, 12, 18).unwrap();
        assert_eq!(friday.weekday(), 5);
        assert_eq!(
            cal.add_business_days(friday, 1),
            CivilDate::new(2026, 12, 21) // Monday
        );
        assert_eq!(cal.add_business_days(friday, 0), Some(friday));
        assert_eq!(
            cal.add_business_days(CivilDate::new(2026, 12, 21).unwrap(), -1),
            Some(friday)
        );
        assert_eq!(
            cal.business_days_between(friday, CivilDate::new(2026, 12, 25).unwrap()),
            Some(5)
        );
        // Friday/Saturday weekend: Thursday + 1 = Sunday.
        let fri_sat = BusinessCalendar14::fri_sat(vec![]).unwrap();
        let thursday = CivilDate::new(2026, 12, 17).unwrap();
        assert_eq!(
            fri_sat.add_business_days(thursday, 1),
            CivilDate::new(2026, 12, 20)
        );
        // Holidays and intersection.
        let with_holiday =
            BusinessCalendar14::sat_sun(vec![CivilDate::new(2026, 12, 25).unwrap()]).unwrap();
        assert!(!with_holiday.is_business_day(CivilDate::new(2026, 12, 25).unwrap()));
        let both = cal.intersect(&fri_sat).unwrap();
        assert!(!both.is_business_day(CivilDate::new(2026, 12, 20).unwrap())); // Sunday
        assert!(both.is_business_day(thursday));
        assert!(BusinessCalendar14::new(0b111_1111, vec![]).is_none());
        assert!(cal.add_business_days(friday, i64::MAX).is_none());
        // Adjustment conventions: 2026-01-31 is a Saturday.
        let jan31 = CivilDate::new(2026, 1, 31).unwrap();
        assert_eq!(jan31.weekday(), 6);
        assert_eq!(
            adjust_date(&cal, jan31, DateAdjustment::Following),
            CivilDate::new(2026, 2, 2)
        );
        assert_eq!(
            adjust_date(&cal, jan31, DateAdjustment::ModifiedFollowing),
            CivilDate::new(2026, 1, 30)
        );
        assert_eq!(
            adjust_date(&cal, jan31, DateAdjustment::Preceding),
            CivilDate::new(2026, 1, 30)
        );
        assert_eq!(
            adjust_date(
                &cal,
                CivilDate::new(2026, 2, 1).unwrap(),
                DateAdjustment::ModifiedPreceding
            ),
            CivilDate::new(2026, 2, 2)
        );
        assert_eq!(
            settlement_date(&cal, friday, 2, DateAdjustment::Following),
            CivilDate::new(2026, 12, 22)
        );
    }

    #[test]
    fn day_count_conventions() {
        let jan1 = CivilDate::new(2026, 1, 1).unwrap();
        let jul1 = CivilDate::new(2026, 7, 1).unwrap();
        assert!(
            (day_count_fraction(jan1, jul1, DayCount::Act360).unwrap() - 181.0 / 360.0).abs()
                < 1e-12
        );
        assert!(
            (day_count_fraction(jan1, jul1, DayCount::Act365Fixed).unwrap() - 181.0 / 365.0).abs()
                < 1e-12
        );
        // Full years are exactly 1 under Act/Act ISDA.
        for year in [2023, 2024, 2026] {
            let f = day_count_fraction(
                CivilDate::new(year, 1, 1).unwrap(),
                CivilDate::new(year + 1, 1, 1).unwrap(),
                DayCount::ActActIsda,
            )
            .unwrap();
            assert!((f - 1.0).abs() < 1e-12, "{year} {f}");
        }
        let f = day_count_fraction(
            CivilDate::new(2023, 7, 1).unwrap(),
            CivilDate::new(2024, 7, 1).unwrap(),
            DayCount::ActActIsda,
        )
        .unwrap();
        assert!((f - (184.0 / 365.0 + 182.0 / 366.0)).abs() < 1e-12);
        // 30/360 US: Jan 31 -> Jul 31 is exactly half a year.
        let f = day_count_fraction(
            CivilDate::new(2026, 1, 31).unwrap(),
            CivilDate::new(2026, 7, 31).unwrap(),
            DayCount::Thirty360Us,
        )
        .unwrap();
        assert!((f - 0.5).abs() < 1e-12);
        // 30E/360 caps both at 30: Jan 30 -> Jul 31 also 0.5.
        let f = day_count_fraction(
            CivilDate::new(2026, 1, 30).unwrap(),
            CivilDate::new(2026, 7, 31).unwrap(),
            DayCount::Thirty360European,
        )
        .unwrap();
        assert!((f - 0.5).abs() < 1e-12);
        // Reversed spans negate.
        let f = day_count_fraction(jul1, jan1, DayCount::Act360).unwrap();
        assert!(f < 0.0);
        assert!(day_count_fraction(jan1, jul1, DayCount::Act366LeapOnly).is_none());
        let accrued = accrued_interest(1_000_000.0, 0.05, jan1, jul1, DayCount::Act360).unwrap();
        assert!((accrued - 1_000_000.0 * 0.05 * 181.0 / 360.0).abs() < 1e-6);
        assert!(accrued_interest(f64::NAN, 0.05, jan1, jul1, DayCount::Act360).is_none());
    }

    #[test]
    fn cron_dst_policies() {
        let tz = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // 02:30 daily across the spring gap (2026-03-08).
        let expr = parse_cron("30 2 * * *").unwrap();
        let after = unix_of(2026, 3, 7, 12 * 3600);
        // Wall-clock: Mar 8 02:30 never reads, next is Mar 9.
        assert_eq!(
            cron_next_in_zone(&expr, &tz, after, CronDstPolicy::WallClock),
            Some(unix_of(2026, 3, 9, 6 * 3600 + 1800))
        );
        assert_eq!(
            cron_next_in_zone(&expr, &tz, after, CronDstPolicy::SkipGapFirst),
            Some(unix_of(2026, 3, 9, 6 * 3600 + 1800))
        );
        // Shift-forward fires at the gap end (03:00 EDT).
        assert_eq!(
            cron_next_in_zone(&expr, &tz, after, CronDstPolicy::ShiftForwardFirst),
            Some(unix_of(2026, 3, 8, 7 * 3600))
        );
        // 01:30 daily across the autumn fold (2026-11-01).
        let expr = parse_cron("30 1 * * *").unwrap();
        let after = unix_of(2026, 10, 31, 12 * 3600);
        let wall = cron_fires_in_zone(&expr, &tz, after, 3, CronDstPolicy::WallClock).unwrap();
        assert_eq!(
            wall,
            vec![
                unix_of(2026, 11, 1, 5 * 3600 + 1800), // 01:30 EDT
                unix_of(2026, 11, 1, 6 * 3600 + 1800), // 01:30 EST
                unix_of(2026, 11, 2, 6 * 3600 + 1800),
            ]
        );
        let first = cron_fires_in_zone(&expr, &tz, after, 2, CronDstPolicy::SkipGapFirst).unwrap();
        assert_eq!(
            first,
            vec![
                unix_of(2026, 11, 1, 5 * 3600 + 1800),
                unix_of(2026, 11, 2, 6 * 3600 + 1800),
            ]
        );
        let second =
            cron_fires_in_zone(&expr, &tz, after, 2, CronDstPolicy::SkipGapSecond).unwrap();
        assert_eq!(second[0], unix_of(2026, 11, 1, 6 * 3600 + 1800));
        assert!(cron_next_in_zone(&expr, &tz, i64::MIN, CronDstPolicy::WallClock).is_none());
        assert!(cron_fires_in_zone(&expr, &tz, after, 0, CronDstPolicy::WallClock).is_none());
    }

    #[test]
    fn resample_and_fill() {
        let points = vec![
            TsPoint {
                unix: 0,
                value: 1.0,
            },
            TsPoint {
                unix: 600,
                value: 3.0,
            },
            TsPoint {
                unix: 3_600,
                value: 10.0,
            },
            // gap bucket at 7200
            TsPoint {
                unix: 10_800,
                value: 22.0,
            },
        ];
        let buckets = resample_series(&points, 0, 3_600, BucketAgg::Mean).unwrap();
        assert_eq!(buckets.len(), 4);
        assert_eq!(buckets[0].value, Some(2.0));
        assert_eq!(buckets[0].samples, 2);
        assert_eq!(buckets[2].value, None);
        let linear = fill_gaps(&buckets, GapFill::Linear).unwrap();
        assert_eq!(linear[2], Some(16.0));
        let forward = fill_gaps(&buckets, GapFill::Forward).unwrap();
        assert_eq!(forward[2], Some(10.0));
        let backward = fill_gaps(&buckets, GapFill::Backward).unwrap();
        assert_eq!(backward[2], Some(22.0));
        let constant = fill_gaps(&buckets, GapFill::Constant(-1.0)).unwrap();
        assert_eq!(constant[2], Some(-1.0));
        assert!(fill_gaps(&buckets, GapFill::Constant(f64::NAN)).is_none());
        // Other aggregations.
        let sums = resample_series(&points, 0, 3_600, BucketAgg::Sum).unwrap();
        assert_eq!(sums[0].value, Some(4.0));
        let medians = resample_series(&points, 0, 3_600, BucketAgg::Median).unwrap();
        assert_eq!(medians[0].value, Some(2.0));
        let counts = resample_series(&points, 0, 3_600, BucketAgg::Count).unwrap();
        assert_eq!(counts[0].value, Some(2.0));
        // Samples before the origin land in negative buckets.
        let shifted = resample_series(&points, 7_200, 3_600, BucketAgg::Last).unwrap();
        assert_eq!(shifted[0].start_unix, 0);
        // Hostile series are refused.
        let unsorted = vec![
            TsPoint {
                unix: 10,
                value: 1.0,
            },
            TsPoint {
                unix: 5,
                value: 2.0,
            },
        ];
        assert!(resample_series(&unsorted, 0, 60, BucketAgg::Mean).is_none());
        let nan = vec![TsPoint {
            unix: 0,
            value: f64::NAN,
        }];
        assert!(resample_series(&nan, 0, 60, BucketAgg::Mean).is_none());
        let extreme = vec![TsPoint {
            unix: i64::MIN,
            value: 1.0,
        }];
        assert!(resample_series(&extreme, 0, 60, BucketAgg::Mean).is_none());
        assert!(resample_series(&points, 0, 0, BucketAgg::Mean).is_none());
    }

    #[test]
    fn rolling_ewma_diff_lttb_asof_summary() {
        let values = [1.0, 2.0, 3.0, 4.0, 5.0];
        assert_eq!(
            rolling_stat(&values, 3, RollingStat::Mean).unwrap(),
            vec![2.0, 3.0, 4.0]
        );
        assert_eq!(
            rolling_stat(&values, 5, RollingStat::Range).unwrap(),
            vec![4.0]
        );
        let sd = rolling_stat(&values, 5, RollingStat::StdDev).unwrap();
        assert!((sd[0] - 2.0f64.sqrt()).abs() < 1e-12);
        assert!(rolling_stat(&values, 0, RollingStat::Mean).is_none());
        assert!(rolling_stat(&values, 6, RollingStat::Mean).is_none());
        let smoothed = ewma(&[0.0, 10.0, 10.0], 0.5).unwrap();
        assert_eq!(smoothed, vec![0.0, 5.0, 7.5]);
        assert!(ewma(&values, 0.0).is_none());
        assert!(ewma(&values, 1.5).is_none());

        let points: Vec<TsPoint> = (0..100)
            .map(|i| TsPoint {
                unix: i * 60,
                value: if i == 50 { 100.0 } else { (i as f64).sin() },
            })
            .collect();
        let diffs = series_diff(&points, false).unwrap();
        assert_eq!(diffs.len(), 99);
        let down = lttb_downsample(&points, 10).unwrap();
        assert_eq!(down.len(), 10);
        assert_eq!(down.first().unwrap().unix, 0);
        assert_eq!(down.last().unwrap().unix, 99 * 60);
        // The spike survives downsampling.
        assert!(down.iter().any(|p| p.value == 100.0));
        assert!(lttb_downsample(&points, 2).is_none());

        let aligned = asof_align(&points, &[0, 30, 90, 1_000_000], Some(3_600)).unwrap();
        assert_eq!(aligned[0], Some(points[0].value));
        assert_eq!(aligned[1], Some(points[0].value));
        assert_eq!(aligned[2], Some(points[1].value));
        assert_eq!(aligned[3], None); // stale
        let summary = series_summary14(&points).unwrap();
        assert_eq!(summary.samples, 100);
        assert_eq!(summary.max, 100.0);
        assert_eq!(summary.max_gap_secs, 60);
        assert_eq!(summary.median_gap_secs, 60.0);
        // Time-weighted mean differs under irregular sampling.
        let irregular = vec![
            TsPoint {
                unix: 0,
                value: 0.0,
            },
            TsPoint {
                unix: 10,
                value: 10.0,
            },
            TsPoint {
                unix: 1_010,
                value: 10.0,
            },
        ];
        let summary = series_summary14(&irregular).unwrap();
        assert!((summary.mean - 20.0 / 3.0).abs() < 1e-12);
        assert!((summary.time_weighted_mean - 10_000.0 / 1_010.0).abs() < 1e-9);
    }
    #[test]
    fn glint_parse_iso_week_date_non_ascii_refused_not_panic() {
        // 8 bytes with `W` at byte 4, but the last char is
        // 2-byte: byte-index slicing used to panic here.
        assert!(parse_iso_week_date("2026W5é").is_none());
        assert!(parse_iso_week_date("2026-W51-é").is_none());
        assert!(parse_iso_week_date("２０２６W515").is_none());
        // The ASCII forms still parse.
        assert!(parse_iso_week_date("2026W515").is_some());
        assert!(parse_iso_week_date("2026-W51-5").is_some());
    }

    #[test]
    fn glint_eclipse_series_members_extreme_counts_refused() {
        let seed = unix_of(2026, 8, 12, 0);
        assert!(eclipse_series_members(seed, SAROS_DAYS14, usize::MAX, 1).is_none());
        assert!(eclipse_series_members(seed, SAROS_DAYS14, 1, usize::MAX).is_none());
        assert!(eclipse_series_members(seed, SAROS_DAYS14, usize::MAX, usize::MAX).is_none());
        assert!(eclipse_series_members(seed, SAROS_DAYS14, MAX_SERIES_MEMBERS, 0).is_none());
        assert_eq!(
            eclipse_series_members(seed, SAROS_DAYS14, MAX_SERIES_MEMBERS - 1, 0)
                .unwrap()
                .len(),
            MAX_SERIES_MEMBERS
        );
    }

    #[test]
    fn glint_cron_fires_combined_search_budget() {
        let tz = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // Annual fires each need ~525,600 minute-steps, so
        // three of them exceed the combined budget and the
        // call is refused instead of scanning on; the
        // per-fire bound alone would have allowed all
        // three (and 512 would have meant ~307M steps).
        let annual = parse_cron("0 0 1 1 *").unwrap();
        let after = unix_of(2026, 1, 2, 0);
        assert!(cron_fires_in_zone(&annual, &tz, after, 3, CronDstPolicy::WallClock).is_none());
        // Frequent schedules still return many fires well
        // inside the combined budget.
        let hourly = parse_cron("0 * * * *").unwrap();
        let fires = cron_fires_in_zone(
            &hourly,
            &tz,
            after,
            MAX_CRON_DST_FIRES,
            CronDstPolicy::WallClock,
        )
        .unwrap();
        assert_eq!(fires.len(), MAX_CRON_DST_FIRES);
        assert!(fires.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn glint_rolling_stat_large_window_and_finiteness() {
        // Window ≈ n/2 at the caps: O(n) now, and the
        // results still agree with the naive definition.
        let values: Vec<f64> = (0..MAX_TS_POINTS).map(|i| (i % 7) as f64).collect();
        let window = MAX_TS_POINTS / 2;
        let means = rolling_stat(&values, window, RollingStat::Mean).unwrap();
        assert_eq!(means.len(), MAX_TS_POINTS - window + 1);
        let naive_first: f64 = values[..window].iter().sum::<f64>() / window as f64;
        assert!((means[0] - naive_first).abs() < 1e-9);
        let mins = rolling_stat(&values, window, RollingStat::Min).unwrap();
        assert!(mins.iter().all(|v| *v == 0.0));
        let maxs = rolling_stat(&values, window, RollingStat::Max).unwrap();
        assert!(maxs.iter().all(|v| *v == 6.0));
        // Deque Min/Max agree with naive windows.
        let small: Vec<f64> = (0..50).map(|i| ((i * 37) % 11) as f64).collect();
        for stat in [RollingStat::Min, RollingStat::Max] {
            let got = rolling_stat(&small, 7, stat).unwrap();
            for (i, v) in got.iter().enumerate() {
                let w = &small[i..i + 7];
                let want = if stat == RollingStat::Min {
                    w.iter().copied().fold(f64::INFINITY, f64::min)
                } else {
                    w.iter().copied().fold(f64::NEG_INFINITY, f64::max)
                };
                assert_eq!(*v, want);
            }
        }
        // Huge finite inputs: Mean/StdDev stay finite, a
        // genuinely overflowing Sum/Range is refused.
        assert_eq!(
            rolling_stat(&[1e308, 1e308], 2, RollingStat::Mean).unwrap(),
            vec![1e308]
        );
        assert!(rolling_stat(&[1e308, 1e308], 2, RollingStat::Sum).is_none());
        assert_eq!(
            rolling_stat(&[1e308, -1e308], 2, RollingStat::StdDev).unwrap(),
            vec![1e308]
        );
        assert!(rolling_stat(&[-1e308, 1e308], 2, RollingStat::Range).is_none());
    }

    #[test]
    fn glint_rolling_stat_stddev_large_offset_small_variance() {
        // The sliding sum-of-squares form returned
        // [0.0, 0.0, 0.0] here: the variance is far below
        // f64 epsilon relative to E[x²] at a 1e9 offset.
        assert_eq!(
            rolling_stat(&[1e9, 1e9 + 1.0, 1e9, 1e9 + 1.0], 2, RollingStat::StdDev).unwrap(),
            vec![0.5, 0.5, 0.5]
        );
        // Long alternating large-offset series at
        // window ≈ n/2 (even window, so every window
        // holds equal counts and the StdDev is 0.5).
        let values: Vec<f64> = (0..MAX_TS_POINTS).map(|i| 1e9 + (i % 2) as f64).collect();
        let window = MAX_TS_POINTS / 2;
        let sds = rolling_stat(&values, window, RollingStat::StdDev).unwrap();
        assert_eq!(sds.len(), MAX_TS_POINTS - window + 1);
        assert!(
            sds.iter().all(|v| (v - 0.5).abs() < 1e-9),
            "large-offset alternating StdDev drifted: {:?}",
            &sds[..4]
        );
        // A regime shift must not contaminate windows
        // wholly inside the new regime, and a constant
        // large-offset window has StdDev exactly 0.
        let shifted: Vec<f64> = (0..400)
            .map(|i| {
                if i < 200 {
                    1e9 + (i % 2) as f64
                } else {
                    2e9 + (i % 2) as f64
                }
            })
            .collect();
        let sds = rolling_stat(&shifted, 100, RollingStat::StdDev).unwrap();
        assert!((sds[0] - 0.5).abs() < 1e-9);
        assert!((sds[sds.len() - 1] - 0.5).abs() < 1e-9);
        assert_eq!(
            rolling_stat(&[1e12; 10], 3, RollingStat::StdDev).unwrap(),
            vec![0.0; 8]
        );
        assert_eq!(
            rolling_stat(&[1e9, -1e9], 1, RollingStat::StdDev).unwrap(),
            vec![0.0, 0.0]
        );
        // Accuracy against the two-pass definition on
        // deterministic pseudo-random data, with and
        // without a large offset, across window sizes
        // (including block-boundary crossings).
        let mut state = 0x1234_5678_9abc_def0u64;
        let noise: Vec<f64> = (0..500)
            .map(|i| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                ((state >> 33) % 20_001) as f64 / 100.0 - 100.0 + (i % 13) as f64 * 0.37
            })
            .collect();
        for offset in [0.0, 1e6, -1e9] {
            let series: Vec<f64> = noise.iter().map(|v| offset + v).collect();
            for window in [1usize, 2, 3, 7, 16, 50, 123, 500] {
                let got = rolling_stat(&series, window, RollingStat::StdDev).unwrap();
                assert_eq!(got.len(), series.len() - window + 1);
                for (i, &g) in got.iter().enumerate() {
                    let win = &series[i..i + window];
                    let mean = win.iter().sum::<f64>() / window as f64;
                    let want = (win.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>()
                        / window as f64)
                        .sqrt();
                    assert!(
                        (g - want).abs() <= 1e-9 * want.max(1.0),
                        "offset {offset} window {window} i {i}: got {g}, two-pass {want}"
                    );
                }
            }
        }
    }

    #[test]
    fn glint_series_non_finite_results_refused() {
        let huge = vec![
            TsPoint {
                unix: 0,
                value: 1e308,
            },
            TsPoint {
                unix: 60,
                value: 1e308,
            },
        ];
        // Mean/Median of huge values are finite and kept;
        // Sum overflows and is refused, never `Some(inf)`.
        assert_eq!(
            resample_series(&huge, 0, 3_600, BucketAgg::Mean).unwrap()[0].value,
            Some(1e308)
        );
        assert_eq!(
            resample_series(&huge, 0, 3_600, BucketAgg::Median).unwrap()[0].value,
            Some(1e308)
        );
        assert!(resample_series(&huge, 0, 3_600, BucketAgg::Sum).is_none());
        let summary = series_summary14(&huge).unwrap();
        assert_eq!(summary.mean, 1e308);
        assert_eq!(summary.time_weighted_mean, 1e308);

        let opposite = vec![
            TsPoint {
                unix: 0,
                value: -1e308,
            },
            TsPoint {
                unix: 60,
                value: 1e308,
            },
        ];
        assert!(series_diff(&opposite, false).is_none());
        assert!(series_diff(&opposite, true).is_none());
        assert_eq!(
            resample_series(&opposite, 0, 3_600, BucketAgg::Median).unwrap()[0].value,
            Some(0.0)
        );

        // Hand-built buckets with non-finite values are
        // refused by fill_gaps under every strategy.
        for bad in [f64::INFINITY, f64::NAN] {
            let buckets = vec![
                TsBucket {
                    start_unix: 0,
                    value: Some(bad),
                    samples: 1,
                },
                TsBucket {
                    start_unix: 3_600,
                    value: None,
                    samples: 0,
                },
            ];
            for strategy in [
                GapFill::None,
                GapFill::Forward,
                GapFill::Backward,
                GapFill::Linear,
                GapFill::Mean,
                GapFill::Constant(0.0),
            ] {
                assert!(fill_gaps(&buckets, strategy).is_none());
            }
        }
        // Mean fill and linear interpolation stay finite
        // for huge / opposite-signed extremes.
        let buckets = vec![
            TsBucket {
                start_unix: 0,
                value: Some(-1e308),
                samples: 1,
            },
            TsBucket {
                start_unix: 3_600,
                value: None,
                samples: 0,
            },
            TsBucket {
                start_unix: 7_200,
                value: Some(1e308),
                samples: 1,
            },
        ];
        assert_eq!(fill_gaps(&buckets, GapFill::Linear).unwrap()[1], Some(0.0));
        assert_eq!(fill_gaps(&buckets, GapFill::Mean).unwrap()[1], Some(0.0));
    }

    #[test]
    fn glint_business_calendar_pub_fields_validated_at_use() {
        let monday = CivilDate::new(2026, 12, 21).unwrap();
        let christmas = CivilDate::new(2026, 12, 25).unwrap();
        let new_year = CivilDate::new(2027, 1, 1).unwrap();
        let invalid_calendars = [
            // Unsorted holidays (binary_search would lie).
            BusinessCalendar14 {
                weekend_mask: 0b100_0001,
                holidays: vec![new_year, christmas],
            },
            // Duplicated holidays.
            BusinessCalendar14 {
                weekend_mask: 0b100_0001,
                holidays: vec![christmas, christmas],
            },
            // Oversized holiday list.
            BusinessCalendar14 {
                weekend_mask: 0b100_0001,
                holidays: vec![christmas; MAX_BUSINESS_HOLIDAYS + 1],
            },
            // All-weekend mask.
            BusinessCalendar14 {
                weekend_mask: 0b111_1111,
                holidays: vec![],
            },
            // Stray mask bit.
            BusinessCalendar14 {
                weekend_mask: 0b1000_0001,
                holidays: vec![],
            },
            // Invalid holiday date.
            BusinessCalendar14 {
                weekend_mask: 0b100_0001,
                holidays: vec![CivilDate {
                    year: 2026,
                    month: 2,
                    day: 30,
                }],
            },
        ];
        let valid = BusinessCalendar14::sat_sun(vec![]).unwrap();
        for cal in &invalid_calendars {
            assert!(!cal.is_business_day(monday));
            assert!(cal.next_business_day(monday).is_none());
            assert!(cal.prev_business_day(monday).is_none());
            assert!(cal.add_business_days(monday, 1).is_none());
            assert!(cal.add_business_days(monday, 0).is_none());
            assert!(cal.business_days_between(monday, christmas).is_none());
            assert!(cal.intersect(&valid).is_none());
            assert!(valid.intersect(cal).is_none());
            assert!(adjust_date(cal, monday, DateAdjustment::Following).is_none());
            assert!(adjust_date(cal, monday, DateAdjustment::Unadjusted).is_none());
            assert!(settlement_date(cal, monday, 1, DateAdjustment::Following).is_none());
        }
        // Mutating a valid calendar into an invalid one is
        // likewise refused at use.
        let mut mutated = BusinessCalendar14::sat_sun(vec![christmas, new_year]).unwrap();
        assert!(mutated.is_business_day(monday));
        mutated.holidays.reverse();
        assert!(mutated.next_business_day(monday).is_none());
        // And `new` itself refuses invalid holiday dates.
        assert!(BusinessCalendar14::sat_sun(vec![CivilDate {
            year: 2026,
            month: 13,
            day: 1,
        }])
        .is_none());
    }

    #[test]
    fn glint_format_leap_seconds_file_validates_entries() {
        let entry = |unix: i64, tai_minus_utc: i64| LeapSecondEntry {
            unix,
            tai_minus_utc,
        };
        // Valid entries round-trip through the parser.
        let text =
            format_leap_seconds_file(&[entry(0, 10), entry(86_400, 11)], 100_000, 90_000).unwrap();
        let parsed = parse_leap_seconds_file(&text).unwrap();
        assert_eq!(parsed.entries, vec![entry(0, 10), entry(86_400, 11)]);
        // Everything the parser would reject is refused
        // here instead of being emitted.
        assert!(
            format_leap_seconds_file(&[entry(86_400, 11), entry(0, 10)], 100_000, 90_000).is_none()
        );
        assert!(format_leap_seconds_file(&[entry(0, 10), entry(0, 11)], 100_000, 90_000).is_none());
        assert!(
            format_leap_seconds_file(&[entry(0, 10), entry(86_400, 12)], 100_000, 90_000).is_none()
        );
        assert!(format_leap_seconds_file(&[entry(0, 1_001)], 100_000, 90_000).is_none());
        assert!(format_leap_seconds_file(&[entry(0, -1_001)], 100_000, 90_000).is_none());
        assert!(format_leap_seconds_file(&[entry(i64::MIN, 10)], 100_000, 90_000).is_none());
    }

    #[test]
    fn glint_validate_tz_write_zone_error_does_not_echo_abbrev() {
        let long_abbrev = "A".repeat(100_000);
        let zone = TzWriteZone {
            transitions: vec![],
            types: vec![TzWriteType {
                offset_secs: 0,
                is_dst: false,
                abbrev: long_abbrev.clone(),
            }],
            leap_seconds: vec![],
            footer: None,
        };
        let err = validate_tz_write_zone(&zone).unwrap_err();
        assert!(err.len() < 64, "error echoes caller input: {err:.80}");
        assert!(!err.contains(&long_abbrev));
    }
}
