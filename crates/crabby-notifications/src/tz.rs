//! Timezone database support: a pure-Rust TZif reader
//! (RFC 8536, versions 1-4) plus POSIX TZ footer/rule
//! evaluation, so quiet hours and focus schedules follow
//! real DST transitions instead of a fixed UTC offset
//! discovered once at startup.
//!
//! What is real here:
//! - TZif parsing with hostile-input caps: header counts,
//!   32-bit (v1) and 64-bit (v2+) transition tables, local
//!   time types, abbreviation strings, leap-second records
//!   (validated, not applied: this crate speaks POSIX time),
//!   and the standard/wall + UT indicator arrays.
//! - The POSIX TZ footer string (`EST5EDT,M3.2.0/2,M11.1.0/2`)
//!   evaluated for instants past the last recorded
//!   transition, including `Jn` / `n` / `Mm.w.d` rule days,
//!   wall/standard/UTC rule-time suffixes, southern-hemisphere
//!   wrap, and quoted `<...>` abbreviations.
//! - Discovery: explicit `--tz NAME`, `--offset-min`,
//!   `CRABBY_TZ_OFFSET_SECS`, the `TZ` environment variable
//!   (zone name, `:name`, or a POSIX rule string), then
//!   `/etc/localtime`, then the legacy fixed-offset discovery
//!   (`date +%z`) as an honest fallback.
//!
//! Honest limits: no bundled tzdata (the host's zoneinfo
//! files are read; Windows/macOS without them fall back to
//! the fixed offset unless `TZ` carries a POSIX rule),
//! leap seconds are not applied to timestamps, and a POSIX
//! DST name without start/end rules is refused rather than
//! guessed (real TZif footers always carry the rules).

use std::path::{Path, PathBuf};

/// Largest TZif file accepted. Real zone files are a few
/// KiB; the biggest (with full history) stay well under
/// this. Anything larger is not a zone file we trust.
pub const MAX_TZIF_BYTES: usize = 2 * 1024 * 1024;
const MAX_TRANSITIONS: usize = 100_000;
const MAX_TYPES: usize = 256;
const MAX_ABBREV_BYTES: usize = 8192;
const MAX_LEAP_RECORDS: usize = 1024;
/// RFC 8536 tt_gmtoff range: -24:59:59 ..= +25:59:59.
const MIN_GMTOFF_SECS: i32 = -89_999;
const MAX_GMTOFF_SECS: i32 = 93_599;

/// One local-time type: UTC offset, DST flag, abbreviation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzType {
    pub offset_secs: i32,
    pub is_dst: bool,
    pub abbrev: String,
}

/// The offset in force at one instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalOffset<'a> {
    pub offset_secs: i32,
    pub is_dst: bool,
    pub abbrev: &'a str,
}

impl LocalOffset<'_> {
    /// Whole minutes, truncated toward zero like the legacy
    /// fixed-offset path (sub-minute LMT offsets only occur
    /// in pre-1900 history).
    pub fn offset_min(&self) -> i32 {
        self.offset_secs / 60
    }
}

/// Broken-down local civil time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CivilDateTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// 0 = Monday .. 6 = Sunday, matching `schedule`.
    pub weekday: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleDay {
    /// `Jn`: 1..=365, February 29 never counted.
    JulianNoLeap(u16),
    /// `n`: 0..=365, February 29 counted when present.
    DayOfYear(u16),
    /// `Mm.w.d`: month 1..=12, week 1..=5 (5 = last),
    /// weekday 0 = Sunday .. 6 = Saturday.
    MonthWeekDay { month: u8, week: u8, weekday: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleBasis {
    /// Wall clock in force before the transition (default).
    Wall,
    /// Standard time (`s` suffix).
    Standard,
    /// UTC (`u` / `g` / `z` suffix).
    Utc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DstRule {
    day: RuleDay,
    /// Seconds into the rule day; may be negative or past
    /// 24h (RFC 8536 allows -167h ..= +167h).
    time_secs: i32,
    basis: RuleBasis,
}

/// A parsed POSIX TZ string (footer or `TZ` rule form).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PosixTz {
    std_type: TzType,
    dst: Option<(TzType, DstRule, DstRule)>,
}

impl PosixTz {
    /// The (instant, type-in-force-after) transitions this
    /// rule generates for one calendar year.
    fn transitions_for_year(&self, year: i64) -> Vec<(i64, &TzType)> {
        let Some((dst_type, start, end)) = &self.dst else {
            return Vec::new();
        };
        vec![
            (
                rule_instant(
                    year,
                    start,
                    self.std_type.offset_secs,
                    dst_type.offset_secs,
                    true,
                ),
                dst_type,
            ),
            (
                rule_instant(
                    year,
                    end,
                    self.std_type.offset_secs,
                    dst_type.offset_secs,
                    false,
                ),
                &self.std_type,
            ),
        ]
    }

    fn type_at(&self, unix_secs: i64) -> &TzType {
        if self.dst.is_none() {
            return &self.std_type;
        }
        let year = civil_from_days(unix_secs.div_euclid(86_400)).0;
        let mut best: Option<(i64, &TzType)> = None;
        for y in year - 1..=year + 1 {
            for (instant, ty) in self.transitions_for_year(y) {
                if instant <= unix_secs && best.is_none_or(|(b, _)| instant >= b) {
                    best = Some((instant, ty));
                }
            }
        }
        best.map_or(&self.std_type, |(_, ty)| ty)
    }

    fn next_transition_after(&self, unix_secs: i64) -> Option<i64> {
        if self.dst.is_none() {
            return None;
        }
        let year = civil_from_days(unix_secs.div_euclid(86_400)).0;
        let mut next: Option<i64> = None;
        for y in year - 1..=year + 2 {
            for (instant, _) in self.transitions_for_year(y) {
                if instant > unix_secs && next.is_none_or(|n| instant < n) {
                    next = Some(instant);
                }
            }
        }
        next
    }
}

fn rule_instant(year: i64, rule: &DstRule, std_off: i32, dst_off: i32, is_start: bool) -> i64 {
    let days = match rule.day {
        RuleDay::JulianNoLeap(n) => {
            let leap_extra = i64::from(is_leap_year(year) && n > 59);
            days_from_civil(year, 1, 1) + i64::from(n - 1) + leap_extra
        }
        RuleDay::DayOfYear(n) => days_from_civil(year, 1, 1) + i64::from(n),
        RuleDay::MonthWeekDay {
            month,
            week,
            weekday,
        } => {
            // Weekday of the 1st, Sunday = 0. 1970-01-01 was
            // Thursday (4 with Sunday = 0).
            let first = days_from_civil(year, u32::from(month), 1);
            let first_wd = (first + 4).rem_euclid(7);
            let delta = (i64::from(weekday) - first_wd).rem_euclid(7);
            let mut day = first + delta + i64::from(week - 1) * 7;
            if week == 5 {
                // "Last" weekday: step back if we overshot
                // into the next month.
                let (_, m, _) = civil_from_days(day);
                if m != u32::from(month) {
                    day -= 7;
                }
            }
            day
        }
    };
    let basis_off = match rule.basis {
        RuleBasis::Wall => {
            if is_start {
                std_off
            } else {
                dst_off
            }
        }
        RuleBasis::Standard => std_off,
        RuleBasis::Utc => 0,
    };
    days * 86_400 + i64::from(rule.time_secs) - i64::from(basis_off)
}

pub fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (Howard Hinnant's algorithm).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from((month + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`]: (year, month, day).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

/// A timezone: recorded transitions plus an optional POSIX
/// footer rule for the future past the last transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeZone {
    name: Option<String>,
    version: u8,
    /// (unix instant, index into `types`), strictly increasing.
    transitions: Vec<(i64, usize)>,
    types: Vec<TzType>,
    footer: Option<PosixTz>,
    leap_records: usize,
}

impl TimeZone {
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// TZif version 1..=4, or 0 for a pure POSIX-rule zone.
    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn transition_count(&self) -> usize {
        self.transitions.len()
    }

    pub fn leap_record_count(&self) -> usize {
        self.leap_records
    }

    pub fn has_footer_rule(&self) -> bool {
        self.footer.is_some()
    }

    /// A fixed-offset zone (no transitions, no DST).
    pub fn fixed(offset_secs: i32, abbrev: impl Into<String>) -> Self {
        Self {
            name: None,
            version: 0,
            transitions: Vec::new(),
            types: vec![TzType {
                offset_secs: offset_secs.clamp(MIN_GMTOFF_SECS, MAX_GMTOFF_SECS),
                is_dst: false,
                abbrev: abbrev.into(),
            }],
            footer: None,
            leap_records: 0,
        }
    }

    /// A zone defined only by a POSIX TZ rule string.
    pub fn from_posix_rule(rule: &str) -> Result<Self, String> {
        let footer = parse_posix_tz(rule)?;
        let mut types = vec![footer.std_type.clone()];
        if let Some((dst, _, _)) = &footer.dst {
            types.push(dst.clone());
        }
        Ok(Self {
            name: None,
            version: 0,
            transitions: Vec::new(),
            types,
            footer: Some(footer),
            leap_records: 0,
        })
    }

    fn type_at(&self, unix_secs: i64) -> &TzType {
        match self
            .transitions
            .binary_search_by(|(t, _)| t.cmp(&unix_secs))
        {
            Ok(i) => &self.types[self.transitions[i].1],
            Err(0) => {
                // Before the first recorded transition (or no
                // transitions at all): a footer rule governs a
                // transition-less zone; otherwise RFC 8536
                // picks the first standard-time type, or the
                // first type when every type is DST.
                if self.transitions.is_empty() {
                    if let Some(footer) = &self.footer {
                        return footer.type_at(unix_secs);
                    }
                }
                self.types
                    .iter()
                    .find(|t| !t.is_dst)
                    .unwrap_or(&self.types[0])
            }
            Err(i) if i == self.transitions.len() => {
                // Past the last recorded transition the POSIX
                // footer (when present) is authoritative;
                // without one the last type holds forever.
                if let Some(footer) = &self.footer {
                    footer.type_at(unix_secs)
                } else {
                    &self.types[self.transitions[i - 1].1]
                }
            }
            Err(i) => &self.types[self.transitions[i - 1].1],
        }
    }

    /// Offset, DST flag and abbreviation in force at an instant.
    pub fn offset_at(&self, unix_secs: i64) -> LocalOffset<'_> {
        let ty = self.type_at(unix_secs);
        LocalOffset {
            offset_secs: ty.offset_secs,
            is_dst: ty.is_dst,
            abbrev: &ty.abbrev,
        }
    }

    /// Next instant at which the offset may change, if known.
    pub fn next_transition_after(&self, unix_secs: i64) -> Option<i64> {
        let idx = match self
            .transitions
            .binary_search_by(|(t, _)| t.cmp(&unix_secs))
        {
            Ok(i) => i + 1,
            Err(i) => i,
        };
        if let Some((t, _)) = self.transitions.get(idx) {
            return Some(*t);
        }
        self.footer
            .as_ref()
            .and_then(|f| f.next_transition_after(unix_secs))
    }

    /// (weekday 0=Mon, minute of day) in this zone, matching
    /// `schedule::weekday_minute_from_unix` conventions.
    pub fn weekday_minute_at(&self, unix_secs: i64) -> (u8, u16) {
        let local = unix_secs.saturating_add(i64::from(self.offset_at(unix_secs).offset_secs));
        let days = local.div_euclid(86_400);
        let minute = (local.rem_euclid(86_400) / 60) as u16;
        let weekday = days.saturating_add(3).rem_euclid(7) as u8;
        (weekday, minute)
    }

    /// Broken-down local civil time in this zone.
    pub fn civil_at(&self, unix_secs: i64) -> CivilDateTime {
        let local = unix_secs.saturating_add(i64::from(self.offset_at(unix_secs).offset_secs));
        let days = local.div_euclid(86_400);
        let secs = local.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        CivilDateTime {
            year,
            month,
            day,
            hour: (secs / 3600) as u32,
            minute: ((secs % 3600) / 60) as u32,
            second: (secs % 60) as u32,
            weekday: days.saturating_add(3).rem_euclid(7) as u8,
        }
    }

    /// Parse TZif bytes (versions 1-4). Hostile input is
    /// refused, never partially trusted: bad magic/version,
    /// count caps, truncated blocks, non-increasing
    /// transitions, out-of-range type/abbreviation indices,
    /// out-of-range offsets, non-0/1 indicator bytes, and
    /// trailing garbage all error.
    pub fn parse_tzif(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_TZIF_BYTES {
            return Err(format!("TZif file larger than {MAX_TZIF_BYTES} bytes"));
        }
        let (version, mut pos) = parse_tzif_header(bytes, 0)?;
        if version == 1 {
            let block = parse_tzif_block(bytes, pos, false)?;
            if block.end != bytes.len() {
                return Err("trailing bytes after TZif v1 block".into());
            }
            return Ok(Self::from_block(None, 1, block, None));
        }
        // v2+: skip the 32-bit block, then the real 64-bit one.
        let first = parse_tzif_block(bytes, pos, false)?;
        pos = first.end;
        let (version2, pos2) = parse_tzif_header(bytes, pos)?;
        if version2 != version {
            return Err("TZif second header version differs from first".into());
        }
        let block = parse_tzif_block(bytes, pos2, true)?;
        pos = block.end;
        // Footer: "\n" POSIX-TZ "\n", possibly empty.
        let footer = if pos == bytes.len() {
            None
        } else {
            let rest = &bytes[pos..];
            if rest.len() < 2 || rest[0] != b'\n' || rest[rest.len() - 1] != b'\n' {
                return Err("malformed TZif footer".into());
            }
            let text = std::str::from_utf8(&rest[1..rest.len() - 1])
                .map_err(|_| "TZif footer is not UTF-8".to_string())?;
            if text.is_empty() {
                None
            } else {
                // A footer we cannot parse is dropped, not
                // fatal: recorded transitions stay usable and
                // the last type then holds (honest limit).
                parse_posix_tz(text).ok()
            }
        };
        Ok(Self::from_block(None, version, block, footer))
    }

    fn from_block(
        name: Option<String>,
        version: u8,
        block: TzifBlock,
        footer: Option<PosixTz>,
    ) -> Self {
        Self {
            name,
            version,
            transitions: block.transitions,
            types: block.types,
            footer,
            leap_records: block.leap_records,
        }
    }

    fn with_name(mut self, name: String) -> Self {
        self.name = Some(name);
        self
    }
}

struct TzifBlock {
    transitions: Vec<(i64, usize)>,
    types: Vec<TzType>,
    leap_records: usize,
    end: usize,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.bytes.len())
            .ok_or_else(|| "truncated TZif file".to_string())?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn i32be(&mut self) -> Result<i32, String> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u32be(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn i64be(&mut self) -> Result<i64, String> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

/// Returns (version, position after the 44-byte header).
/// The header counts are re-read by `parse_tzif_block` from
/// the same bytes; this validates magic + version only.
fn parse_tzif_header(bytes: &[u8], pos: usize) -> Result<(u8, usize), String> {
    let mut r = Reader { bytes, pos };
    if r.take(4)? != b"TZif" {
        return Err("not a TZif file (bad magic)".into());
    }
    let version = match r.u8()? {
        0 => 1,
        b'2' => 2,
        b'3' => 3,
        b'4' => 4,
        other => return Err(format!("unsupported TZif version byte {other:#04x}")),
    };
    r.take(15)?; // reserved
    Ok((version, r.pos))
}

fn parse_tzif_block(
    bytes: &[u8],
    header_counts_pos: usize,
    wide: bool,
) -> Result<TzifBlock, String> {
    let mut r = Reader {
        bytes,
        pos: header_counts_pos,
    };
    let isutcnt = r.u32be()? as usize;
    let isstdcnt = r.u32be()? as usize;
    let leapcnt = r.u32be()? as usize;
    let timecnt = r.u32be()? as usize;
    let typecnt = r.u32be()? as usize;
    let charcnt = r.u32be()? as usize;
    if typecnt == 0 || typecnt > MAX_TYPES {
        return Err(format!("TZif type count {typecnt} out of range"));
    }
    if timecnt > MAX_TRANSITIONS {
        return Err(format!("TZif transition count {timecnt} over cap"));
    }
    if charcnt == 0 || charcnt > MAX_ABBREV_BYTES {
        return Err(format!("TZif abbreviation bytes {charcnt} out of range"));
    }
    if leapcnt > MAX_LEAP_RECORDS {
        return Err(format!("TZif leap record count {leapcnt} over cap"));
    }
    if !(isstdcnt == 0 || isstdcnt == typecnt) || !(isutcnt == 0 || isutcnt == typecnt) {
        return Err("TZif indicator counts must be 0 or the type count".into());
    }
    let mut times = Vec::with_capacity(timecnt);
    for _ in 0..timecnt {
        times.push(if wide {
            r.i64be()?
        } else {
            i64::from(r.i32be()?)
        });
    }
    if times.windows(2).any(|w| w[1] <= w[0]) {
        return Err("TZif transitions are not strictly increasing".into());
    }
    let mut indices = Vec::with_capacity(timecnt);
    for _ in 0..timecnt {
        let idx = usize::from(r.u8()?);
        if idx >= typecnt {
            return Err("TZif transition type index out of range".into());
        }
        indices.push(idx);
    }
    let mut raw_types = Vec::with_capacity(typecnt);
    for _ in 0..typecnt {
        let gmtoff = r.i32be()?;
        if !(MIN_GMTOFF_SECS..=MAX_GMTOFF_SECS).contains(&gmtoff) {
            return Err(format!("TZif gmtoff {gmtoff} out of range"));
        }
        let isdst = match r.u8()? {
            0 => false,
            1 => true,
            other => return Err(format!("TZif isdst byte {other} is not 0/1")),
        };
        let abbrind = usize::from(r.u8()?);
        if abbrind >= charcnt {
            return Err("TZif abbreviation index out of range".into());
        }
        raw_types.push((gmtoff, isdst, abbrind));
    }
    let abbrev_bytes = r.take(charcnt)?.to_vec();
    let mut types = Vec::with_capacity(typecnt);
    for (gmtoff, isdst, abbrind) in raw_types {
        let tail = &abbrev_bytes[abbrind..];
        let nul = tail
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| "TZif abbreviation is not NUL-terminated".to_string())?;
        let raw = &tail[..nul];
        if raw.is_empty() || raw.iter().any(|b| !(0x21..=0x7e).contains(b)) {
            return Err("TZif abbreviation is empty or non-printable".into());
        }
        types.push(TzType {
            offset_secs: gmtoff,
            is_dst: isdst,
            abbrev: String::from_utf8_lossy(raw).into_owned(),
        });
    }
    // Leap-second records: (transition, correction). Parsed
    // and validated, not applied (POSIX timestamps).
    let mut prev_leap: Option<(i64, i32)> = None;
    for _ in 0..leapcnt {
        let at = if wide {
            r.i64be()?
        } else {
            i64::from(r.i32be()?)
        };
        let correction = r.i32be()?;
        if let Some((prev_at, prev_corr)) = prev_leap {
            if at <= prev_at {
                return Err("TZif leap transitions not increasing".into());
            }
            if (correction - prev_corr).abs() != 1 {
                return Err("TZif leap correction does not step by one".into());
            }
        }
        prev_leap = Some((at, correction));
    }
    for _ in 0..isstdcnt {
        if r.u8()? > 1 {
            return Err("TZif std/wall indicator is not 0/1".into());
        }
    }
    for _ in 0..isutcnt {
        if r.u8()? > 1 {
            return Err("TZif UT indicator is not 0/1".into());
        }
    }
    Ok(TzifBlock {
        transitions: times.into_iter().zip(indices).collect(),
        types,
        leap_records: leapcnt,
        end: r.pos,
    })
}

/// Parse a POSIX TZ string: `std offset [dst [offset]
/// [,start[/time],end[/time]]]`. The offset is what you add
/// to local time to get UTC, so `EST5` means UTC-5 and
/// `<+0545>-5:45` means UTC+5:45.
pub fn parse_posix_tz(s: &str) -> Result<PosixTz, String> {
    let bytes = s.as_bytes();
    if s.is_empty() || s.len() > 256 || !s.is_ascii() {
        return Err("POSIX TZ string empty, overlong, or non-ASCII".into());
    }
    let mut pos = 0usize;
    let std_name = parse_tz_name(bytes, &mut pos)?;
    let std_value = parse_posix_offset(bytes, &mut pos, 24)?;
    let std_type = TzType {
        offset_secs: -std_value,
        is_dst: false,
        abbrev: std_name,
    };
    if pos == bytes.len() {
        return Ok(PosixTz {
            std_type,
            dst: None,
        });
    }
    let dst_name = parse_tz_name(bytes, &mut pos)?;
    let dst_offset = if pos < bytes.len() && bytes[pos] != b',' {
        -parse_posix_offset(bytes, &mut pos, 24)?
    } else {
        std_type.offset_secs + 3600
    };
    if !(MIN_GMTOFF_SECS..=MAX_GMTOFF_SECS).contains(&dst_offset) {
        return Err("POSIX TZ DST offset out of range".into());
    }
    if pos >= bytes.len() || bytes[pos] != b',' {
        // DST name with no rules: POSIX leaves the rules
        // implementation-defined. Refuse to guess.
        return Err("POSIX TZ DST name without start/end rules".into());
    }
    pos += 1;
    let start = parse_dst_rule(bytes, &mut pos)?;
    if pos >= bytes.len() || bytes[pos] != b',' {
        return Err("POSIX TZ missing DST end rule".into());
    }
    pos += 1;
    let end = parse_dst_rule(bytes, &mut pos)?;
    if pos != bytes.len() {
        return Err("trailing garbage in POSIX TZ string".into());
    }
    Ok(PosixTz {
        std_type,
        dst: Some((
            TzType {
                offset_secs: dst_offset,
                is_dst: true,
                abbrev: dst_name,
            },
            start,
            end,
        )),
    })
}

fn parse_tz_name(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    if *pos < bytes.len() && bytes[*pos] == b'<' {
        let start = *pos + 1;
        let mut i = start;
        while i < bytes.len() && bytes[i] != b'>' {
            let b = bytes[i];
            if !(b.is_ascii_alphanumeric() || b == b'+' || b == b'-') {
                return Err("bad character in quoted POSIX TZ name".into());
            }
            i += 1;
        }
        if i >= bytes.len() || i - start < 3 {
            return Err("quoted POSIX TZ name needs at least 3 characters".into());
        }
        let name = String::from_utf8_lossy(&bytes[start..i]).into_owned();
        *pos = i + 1;
        return Ok(name);
    }
    let start = *pos;
    while *pos < bytes.len() && bytes[*pos].is_ascii_alphabetic() {
        *pos += 1;
    }
    if *pos - start < 3 {
        return Err("POSIX TZ name needs at least 3 letters".into());
    }
    Ok(String::from_utf8_lossy(&bytes[start..*pos]).into_owned())
}

/// `[+-]hh[:mm[:ss]]` in seconds. `max_hours` bounds the
/// hour field (24 for zone offsets, 167 for rule times).
fn parse_posix_offset(bytes: &[u8], pos: &mut usize, max_hours: i32) -> Result<i32, String> {
    let mut sign = 1i32;
    if *pos < bytes.len() && (bytes[*pos] == b'-' || bytes[*pos] == b'+') {
        if bytes[*pos] == b'-' {
            sign = -1;
        }
        *pos += 1;
    }
    let hours = parse_uint(bytes, pos, 3)?;
    if hours > max_hours {
        return Err("POSIX TZ offset hours out of range".into());
    }
    let mut total = hours * 3600;
    for unit in [60, 1] {
        if *pos < bytes.len() && bytes[*pos] == b':' {
            *pos += 1;
            let v = parse_uint(bytes, pos, 2)?;
            if v > 59 {
                return Err("POSIX TZ offset minutes/seconds over 59".into());
            }
            total += v * unit;
        } else {
            break;
        }
    }
    if hours == max_hours && total != max_hours * 3600 {
        return Err("POSIX TZ offset past the hour bound".into());
    }
    Ok(sign * total)
}

fn parse_uint(bytes: &[u8], pos: &mut usize, max_digits: usize) -> Result<i32, String> {
    let start = *pos;
    let mut value = 0i32;
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() && *pos - start < max_digits {
        value = value * 10 + i32::from(bytes[*pos] - b'0');
        *pos += 1;
    }
    if *pos == start {
        return Err("expected a number in POSIX TZ string".into());
    }
    if *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        return Err("number too long in POSIX TZ string".into());
    }
    Ok(value)
}

fn parse_dst_rule(bytes: &[u8], pos: &mut usize) -> Result<DstRule, String> {
    let day = if *pos < bytes.len() && bytes[*pos] == b'J' {
        *pos += 1;
        let n = parse_uint(bytes, pos, 3)?;
        if !(1..=365).contains(&n) {
            return Err("POSIX TZ Jn day out of range 1..=365".into());
        }
        RuleDay::JulianNoLeap(n as u16)
    } else if *pos < bytes.len() && bytes[*pos] == b'M' {
        *pos += 1;
        let month = parse_uint(bytes, pos, 2)?;
        if !(1..=12).contains(&month) || *pos >= bytes.len() || bytes[*pos] != b'.' {
            return Err("POSIX TZ Mm.w.d month out of range".into());
        }
        *pos += 1;
        let week = parse_uint(bytes, pos, 1)?;
        if !(1..=5).contains(&week) || *pos >= bytes.len() || bytes[*pos] != b'.' {
            return Err("POSIX TZ Mm.w.d week out of range".into());
        }
        *pos += 1;
        let weekday = parse_uint(bytes, pos, 1)?;
        if weekday > 6 {
            return Err("POSIX TZ Mm.w.d weekday out of range".into());
        }
        RuleDay::MonthWeekDay {
            month: month as u8,
            week: week as u8,
            weekday: weekday as u8,
        }
    } else {
        let n = parse_uint(bytes, pos, 3)?;
        if n > 365 {
            return Err("POSIX TZ day-of-year out of range 0..=365".into());
        }
        RuleDay::DayOfYear(n as u16)
    };
    let mut time_secs = 2 * 3600;
    let mut basis = RuleBasis::Wall;
    if *pos < bytes.len() && bytes[*pos] == b'/' {
        *pos += 1;
        time_secs = parse_posix_offset(bytes, pos, 167)?;
        if *pos < bytes.len() {
            basis = match bytes[*pos] {
                b'w' => RuleBasis::Wall,
                b's' => RuleBasis::Standard,
                b'u' | b'g' | b'z' => RuleBasis::Utc,
                _ => RuleBasis::Wall,
            };
            if matches!(bytes[*pos], b'w' | b's' | b'u' | b'g' | b'z') {
                *pos += 1;
            }
        }
    }
    Ok(DstRule {
        day,
        time_secs,
        basis,
    })
}

/// A zone name is safe to join under a zoneinfo root:
/// slash-separated components of `[A-Za-z0-9._+-]`, never
/// empty, `.` or `..`, no leading dot, bounded length. This
/// is what stops `--tz ../../etc/passwd` style escapes.
pub fn valid_zone_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name.starts_with('/') || name.contains('\\') {
        return false;
    }
    name.split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && !part.starts_with('.')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    })
}

/// Default zoneinfo search roots (plus `$TZDIR` when absolute).
pub fn zoneinfo_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(dir) = std::env::var("TZDIR") {
        let p = PathBuf::from(dir);
        if p.is_absolute() {
            roots.push(p);
        }
    }
    for dir in [
        "/usr/share/zoneinfo",
        "/usr/share/lib/zoneinfo",
        "/etc/zoneinfo",
    ] {
        roots.push(PathBuf::from(dir));
    }
    roots
}

fn read_tzif_file(path: &Path) -> Option<TimeZone> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_TZIF_BYTES as u64 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    TimeZone::parse_tzif(&bytes).ok()
}

/// Load a named zone (`America/New_York`) from zoneinfo roots.
pub fn load_zone_named(name: &str, roots: &[PathBuf]) -> Option<TimeZone> {
    if !valid_zone_name(name) {
        return None;
    }
    for root in roots {
        if let Some(zone) = read_tzif_file(&root.join(name)) {
            return Some(zone.with_name(name.to_string()));
        }
    }
    None
}

/// Interpret a `TZ` environment value: empty means UTC,
/// `:name` / `name` load from zoneinfo when the file exists,
/// otherwise the value is parsed as a POSIX rule string.
pub fn zone_from_tz_value(value: &str, roots: &[PathBuf]) -> Option<TimeZone> {
    let value = value.strip_prefix(':').unwrap_or(value);
    if value.is_empty() {
        return Some(TimeZone::fixed(0, "UTC").with_name("UTC".into()));
    }
    if let Some(zone) = load_zone_named(value, roots) {
        return Some(zone);
    }
    TimeZone::from_posix_rule(value).ok()
}

/// Discover the host zone: `TZ` env, else `/etc/localtime`.
/// `None` means no usable zone data (caller falls back to a
/// fixed offset, honestly).
pub fn discover_local_zone() -> Option<TimeZone> {
    let roots = zoneinfo_roots();
    if let Ok(tz) = std::env::var("TZ") {
        if let Some(zone) = zone_from_tz_value(&tz, &roots) {
            return Some(zone);
        }
    }
    read_tzif_file(Path::new("/etc/localtime")).map(|zone| zone.with_name("localtime".into()))
}

/// How the center learns local weekday/minute: a real zone
/// (DST-aware) or the legacy fixed offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocalClock {
    FixedOffsetMin(i32),
    Zone(TimeZone),
}

impl LocalClock {
    pub fn offset_secs_at(&self, unix_secs: i64) -> i32 {
        match self {
            Self::FixedOffsetMin(min) => (*min).clamp(-14 * 60, 14 * 60) * 60,
            Self::Zone(zone) => zone.offset_at(unix_secs).offset_secs,
        }
    }

    pub fn weekday_minute_at(&self, unix_secs: i64) -> (u8, u16) {
        match self {
            Self::FixedOffsetMin(min) => crate::schedule::weekday_minute_from_unix(unix_secs, *min),
            Self::Zone(zone) => zone.weekday_minute_at(unix_secs),
        }
    }

    /// Human label for status lines, e.g. `America/New_York
    /// (EDT, UTC-04:00)` or `UTC-05:00 (fixed offset)`.
    pub fn label_at(&self, unix_secs: i64) -> String {
        match self {
            Self::FixedOffsetMin(min) => {
                format!("{} (fixed offset)", format_utc_offset(min * 60))
            }
            Self::Zone(zone) => {
                let at = zone.offset_at(unix_secs);
                match zone.name() {
                    Some(name) => format!(
                        "{name} ({}, {})",
                        at.abbrev,
                        format_utc_offset(at.offset_secs)
                    ),
                    None => format!("{} ({})", at.abbrev, format_utc_offset(at.offset_secs)),
                }
            }
        }
    }

    pub fn is_zone(&self) -> bool {
        matches!(self, Self::Zone(_))
    }
}

pub fn format_utc_offset(offset_secs: i32) -> String {
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let mag = offset_secs.unsigned_abs();
    if mag % 60 == 0 {
        format!("UTC{sign}{:02}:{:02}", mag / 3600, (mag % 3600) / 60)
    } else {
        format!(
            "UTC{sign}{:02}:{:02}:{:02}",
            mag / 3600,
            (mag % 3600) / 60,
            mag % 60
        )
    }
}

/// Resolve the clock for a run. Precedence: explicit
/// `--tz NAME` (error when unloadable: the user asked for a
/// specific zone, silently using another would be a lie),
/// explicit `--offset-min`, `CRABBY_TZ_OFFSET_SECS`, `TZ` /
/// `/etc/localtime` zone data, legacy fixed-offset discovery.
pub fn discover_local_clock(
    explicit_offset_min: Option<i32>,
    explicit_zone_name: Option<&str>,
) -> Result<LocalClock, String> {
    if explicit_offset_min.is_some() && explicit_zone_name.is_some() {
        return Err("--offset-min and --tz are mutually exclusive".into());
    }
    if let Some(name) = explicit_zone_name {
        if !valid_zone_name(name) {
            return Err(format!("invalid timezone name {name:?}"));
        }
        return load_zone_named(name, &zoneinfo_roots())
            .map(LocalClock::Zone)
            .ok_or_else(|| format!("timezone {name:?} not found in zoneinfo"));
    }
    if let Some(min) = explicit_offset_min {
        return Ok(LocalClock::FixedOffsetMin(min));
    }
    if let Ok(v) = std::env::var("CRABBY_TZ_OFFSET_SECS") {
        if let Some(min) = crate::schedule::parse_env_offset_secs(&v) {
            return Ok(LocalClock::FixedOffsetMin(min));
        }
    }
    if let Some(zone) = discover_local_zone() {
        return Ok(LocalClock::Zone(zone));
    }
    Ok(LocalClock::FixedOffsetMin(
        crate::schedule::discover_offset_min(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-03-08T07:00:00Z: US spring forward (2:00 EST -> 3:00 EDT).
    const SPRING_2026: i64 = 1_772_953_200;
    // 2026-11-01T06:00:00Z: US fall back (2:00 EDT -> 1:00 EST).
    const FALL_2026: i64 = 1_793_512_800;

    fn header(version: u8, counts: [u32; 6]) -> Vec<u8> {
        let mut b = b"TZif".to_vec();
        b.push(version);
        b.extend_from_slice(&[0u8; 15]);
        for c in counts {
            b.extend_from_slice(&c.to_be_bytes());
        }
        b
    }

    /// Synthetic America/New_York-like TZif v2: EST/EDT types,
    /// the two 2026 transitions recorded, POSIX footer after.
    fn ny_tzif() -> Vec<u8> {
        let abbrevs = b"EST\0EDT\0";
        let counts = [2, 2, 0, 2, 2, abbrevs.len() as u32];
        let mut b = Vec::new();
        // v1 block (32-bit): same transitions (they fit).
        b.extend(header(b'2', counts));
        for t in [SPRING_2026, FALL_2026] {
            b.extend_from_slice(&(t as i32).to_be_bytes());
        }
        b.extend_from_slice(&[1, 0]); // -> EDT, -> EST
        for (off, dst, abbr) in [(-18_000i32, 0u8, 0u8), (-14_400, 1, 4)] {
            b.extend_from_slice(&off.to_be_bytes());
            b.push(dst);
            b.push(abbr);
        }
        b.extend_from_slice(abbrevs);
        b.extend_from_slice(&[0, 1]); // std/wall indicators
        b.extend_from_slice(&[0, 0]); // UT indicators
                                      // v2 block (64-bit).
        b.extend(header(b'2', counts));
        for t in [SPRING_2026, FALL_2026] {
            b.extend_from_slice(&t.to_be_bytes());
        }
        b.extend_from_slice(&[1, 0]);
        for (off, dst, abbr) in [(-18_000i32, 0u8, 0u8), (-14_400, 1, 4)] {
            b.extend_from_slice(&off.to_be_bytes());
            b.push(dst);
            b.push(abbr);
        }
        b.extend_from_slice(abbrevs);
        b.extend_from_slice(&[0, 1]);
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(b"\nEST5EDT,M3.2.0/2,M11.1.0/2\n");
        b
    }

    #[test]
    fn tzif_v2_offsets_across_dst() {
        let zone = TimeZone::parse_tzif(&ny_tzif()).unwrap();
        assert_eq!(zone.version(), 2);
        assert_eq!(zone.transition_count(), 2);
        assert!(zone.has_footer_rule());
        // Before first transition: first standard type (EST).
        assert_eq!(zone.offset_at(SPRING_2026 - 1).abbrev, "EST");
        assert_eq!(zone.offset_at(SPRING_2026 - 1).offset_secs, -18_000);
        assert!(!zone.offset_at(SPRING_2026 - 1).is_dst);
        // At/after spring forward: EDT.
        assert_eq!(zone.offset_at(SPRING_2026).abbrev, "EDT");
        assert_eq!(zone.offset_at(SPRING_2026).offset_secs, -14_400);
        assert!(zone.offset_at(SPRING_2026).is_dst);
        // Fall back.
        assert_eq!(zone.offset_at(FALL_2026 - 1).abbrev, "EDT");
        assert_eq!(zone.offset_at(FALL_2026).abbrev, "EST");
        assert_eq!(
            zone.next_transition_after(SPRING_2026 - 1),
            Some(SPRING_2026)
        );
        assert_eq!(zone.next_transition_after(SPRING_2026), Some(FALL_2026));
    }

    #[test]
    fn footer_rule_governs_past_last_transition() {
        let zone = TimeZone::parse_tzif(&ny_tzif()).unwrap();
        // 2027-03-14 spring forward, 2027-11-07 fall back
        // (second Sunday March / first Sunday November).
        let spring_2027 = days_from_civil(2027, 3, 14) * 86_400 + 7 * 3600;
        let fall_2027 = days_from_civil(2027, 11, 7) * 86_400 + 6 * 3600;
        assert_eq!(zone.offset_at(spring_2027 - 1).abbrev, "EST");
        assert_eq!(zone.offset_at(spring_2027).abbrev, "EDT");
        assert_eq!(zone.offset_at(fall_2027 - 1).abbrev, "EDT");
        assert_eq!(zone.offset_at(fall_2027).abbrev, "EST");
        assert_eq!(zone.next_transition_after(FALL_2026), Some(spring_2027));
        // Deep future still alternates.
        let summer_2040 = days_from_civil(2040, 7, 1) * 86_400;
        let winter_2040 = days_from_civil(2040, 1, 15) * 86_400;
        assert_eq!(zone.offset_at(summer_2040).abbrev, "EDT");
        assert_eq!(zone.offset_at(winter_2040).abbrev, "EST");
    }

    #[test]
    fn weekday_minute_and_civil_follow_zone() {
        let zone = TimeZone::parse_tzif(&ny_tzif()).unwrap();
        // 2026-03-08 is a Sunday; 07:30Z = 03:30 EDT (the
        // 02:xx hour never exists locally that day).
        let t = SPRING_2026 + 1800;
        assert_eq!(zone.weekday_minute_at(t), (6, 3 * 60 + 30));
        let civil = zone.civil_at(t);
        assert_eq!(
            (civil.year, civil.month, civil.day, civil.hour, civil.minute),
            (2026, 3, 8, 3, 30)
        );
        // Fall-back repeated hour: 05:30Z = 01:30 EDT and
        // 06:30Z = 01:30 EST, same wall minute, different offset.
        assert_eq!(zone.weekday_minute_at(FALL_2026 - 1800).1, 90);
        assert_eq!(zone.weekday_minute_at(FALL_2026 + 1800).1, 90);
        assert_ne!(
            zone.offset_at(FALL_2026 - 1800).offset_secs,
            zone.offset_at(FALL_2026 + 1800).offset_secs
        );
    }

    #[test]
    fn posix_rule_forms() {
        // Fixed zones, both sign conventions.
        let ktm = TimeZone::from_posix_rule("<+0545>-5:45").unwrap();
        assert_eq!(ktm.offset_at(0).offset_secs, 5 * 3600 + 45 * 60);
        assert_eq!(ktm.offset_at(0).abbrev, "+0545");
        let est = TimeZone::from_posix_rule("EST5").unwrap();
        assert_eq!(est.offset_at(0).offset_secs, -18_000);
        // EU rule with UTC-basis transition times.
        let eu = TimeZone::from_posix_rule("CET-1CEST,M3.5.0/2,M10.5.0/3").unwrap();
        let summer = days_from_civil(2026, 7, 1) * 86_400;
        let winter = days_from_civil(2026, 1, 15) * 86_400;
        assert_eq!(eu.offset_at(summer).abbrev, "CEST");
        assert_eq!(eu.offset_at(summer).offset_secs, 7200);
        assert_eq!(eu.offset_at(winter).abbrev, "CET");
        // Last Sunday of March 2026 = Mar 29, 02:00 wall CET
        // = 01:00Z.
        let start = days_from_civil(2026, 3, 29) * 86_400 + 3600;
        assert_eq!(eu.offset_at(start - 1).abbrev, "CET");
        assert_eq!(eu.offset_at(start).abbrev, "CEST");
        // Southern hemisphere wraps the year (Sydney-like).
        let syd = TimeZone::from_posix_rule("AEST-10AEDT,M10.1.0/2,M4.1.0/3").unwrap();
        assert_eq!(
            syd.offset_at(days_from_civil(2026, 1, 15) * 86_400).abbrev,
            "AEDT"
        );
        assert_eq!(
            syd.offset_at(days_from_civil(2026, 7, 1) * 86_400).abbrev,
            "AEST"
        );
        assert_eq!(
            syd.offset_at(days_from_civil(2026, 12, 25) * 86_400).abbrev,
            "AEDT"
        );
        // Jn and n rule days, standard-basis suffix.
        let j = TimeZone::from_posix_rule("XXX5YYY,J96/2s,J300/2s").unwrap();
        // J96 = Apr 6 (2026 not leap); 02:00 standard = 07:00Z.
        let start = days_from_civil(2026, 4, 6) * 86_400 + 7 * 3600;
        assert_eq!(j.offset_at(start - 1).abbrev, "XXX");
        assert_eq!(j.offset_at(start).abbrev, "YYY");
        let n = TimeZone::from_posix_rule("XXX5YYY,95/2u,299/2u").unwrap();
        let start = days_from_civil(2026, 4, 6) * 86_400 + 2 * 3600;
        assert_eq!(n.offset_at(start - 1).abbrev, "XXX");
        assert_eq!(n.offset_at(start).abbrev, "YYY");
        // Explicit DST offset different from std+1h.
        let odd = TimeZone::from_posix_rule("XXX5YYY4:30,M3.2.0,M11.1.0").unwrap();
        assert_eq!(odd.offset_at(summer).offset_secs, -(4 * 3600 + 1800));
    }

    #[test]
    fn posix_rule_refusals() {
        for bad in [
            "",
            "ES5",                         // name too short
            "EST",                         // no offset
            "EST25",                       // offset past 24h
            "EST5EDT",                     // DST without rules: refuse to guess
            "EST5EDT,M3.2.0",              // missing end rule
            "EST5EDT,M13.2.0,M11.1.0",     // month 13
            "EST5EDT,M3.6.0,M11.1.0",      // week 6
            "EST5EDT,M3.2.7,M11.1.0",      // weekday 7
            "EST5EDT,J0,J300",             // Jn starts at 1
            "EST5EDT,J366,J300",           // Jn ends at 365
            "EST5EDT,366,300",             // n ends at 365
            "EST5EDT,M3.2.0/2,M11.1.0/2x", // trailing garbage
            "EST5:99",                     // minutes over 59
            "<EST>5EDT,M3.2.0,M11.1.0",    // quoted std name is fine actually
        ] {
            let result = parse_posix_tz(bad);
            if bad.starts_with("<EST>") {
                assert!(result.is_ok(), "{bad:?} should parse");
            } else {
                assert!(result.is_err(), "{bad:?} should be refused");
            }
        }
    }

    #[test]
    fn tzif_v1_and_hostile_inputs() {
        // Minimal v1: one type, no transitions.
        let abbrevs = b"UTC\0";
        let mut b = header(0, [0, 0, 0, 0, 1, abbrevs.len() as u32]);
        b.extend_from_slice(&0i32.to_be_bytes());
        b.push(0);
        b.push(0);
        b.extend_from_slice(abbrevs);
        let zone = TimeZone::parse_tzif(&b).unwrap();
        assert_eq!(zone.version(), 1);
        assert_eq!(zone.offset_at(123_456).abbrev, "UTC");

        let good = ny_tzif();
        // Every truncation must error, never panic. The one
        // exception is cutting exactly at the footer start:
        // that is a complete footer-less TZif v2 file.
        let footer_len = b"\nEST5EDT,M3.2.0/2,M11.1.0/2\n".len();
        for cut in 0..good.len() {
            if cut == good.len() - footer_len {
                assert!(TimeZone::parse_tzif(&good[..cut]).is_ok(), "cut {cut}");
            } else {
                assert!(TimeZone::parse_tzif(&good[..cut]).is_err(), "cut {cut}");
            }
        }
        // Bad magic / version.
        let mut bad = good.clone();
        bad[0] = b'X';
        assert!(TimeZone::parse_tzif(&bad).is_err());
        let mut bad = good.clone();
        bad[4] = b'9';
        assert!(TimeZone::parse_tzif(&bad).is_err());
        // Trailing garbage after footer.
        let mut bad = good.clone();
        bad.push(b'x');
        assert!(TimeZone::parse_tzif(&bad).is_err());
        // Oversized.
        assert!(TimeZone::parse_tzif(&vec![0u8; MAX_TZIF_BYTES + 1]).is_err());
    }

    #[test]
    fn tzif_semantic_refusals() {
        // Non-increasing transitions.
        let abbrevs = b"EST\0";
        let mut b = header(0, [0, 0, 0, 2, 1, abbrevs.len() as u32]);
        b.extend_from_slice(&100i32.to_be_bytes());
        b.extend_from_slice(&100i32.to_be_bytes());
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(&(-18_000i32).to_be_bytes());
        b.push(0);
        b.push(0);
        b.extend_from_slice(abbrevs);
        assert!(TimeZone::parse_tzif(&b).is_err());
        // Type index out of range.
        let mut b = header(0, [0, 0, 0, 1, 1, abbrevs.len() as u32]);
        b.extend_from_slice(&100i32.to_be_bytes());
        b.push(7);
        b.extend_from_slice(&(-18_000i32).to_be_bytes());
        b.push(0);
        b.push(0);
        b.extend_from_slice(abbrevs);
        assert!(TimeZone::parse_tzif(&b).is_err());
        // gmtoff out of range.
        let mut b = header(0, [0, 0, 0, 0, 1, abbrevs.len() as u32]);
        b.extend_from_slice(&200_000i32.to_be_bytes());
        b.push(0);
        b.push(0);
        b.extend_from_slice(abbrevs);
        assert!(TimeZone::parse_tzif(&b).is_err());
        // isdst not 0/1.
        let mut b = header(0, [0, 0, 0, 0, 1, abbrevs.len() as u32]);
        b.extend_from_slice(&0i32.to_be_bytes());
        b.push(2);
        b.push(0);
        b.extend_from_slice(abbrevs);
        assert!(TimeZone::parse_tzif(&b).is_err());
        // Leap records: valid pair parses, bad step refuses.
        let leap = |corrections: [i32; 2]| {
            let mut b = header(0, [0, 0, 2, 0, 1, abbrevs.len() as u32]);
            b.extend_from_slice(&0i32.to_be_bytes());
            b.push(0);
            b.push(0);
            b.extend_from_slice(abbrevs);
            for (i, c) in corrections.iter().enumerate() {
                b.extend_from_slice(&((i as i32 + 1) * 1000).to_be_bytes());
                b.extend_from_slice(&c.to_be_bytes());
            }
            b
        };
        assert_eq!(
            TimeZone::parse_tzif(&leap([1, 2]))
                .unwrap()
                .leap_record_count(),
            2
        );
        assert!(TimeZone::parse_tzif(&leap([1, 3])).is_err());
    }

    #[test]
    fn zone_name_validation_and_tz_value() {
        for good in ["America/New_York", "UTC", "Etc/GMT+5", "Asia/Ulaanbaatar"] {
            assert!(valid_zone_name(good), "{good}");
        }
        for bad in [
            "",
            "/etc/passwd",
            "../etc/passwd",
            "America/../../etc/passwd",
            "America//New_York",
            "America/New York",
            ".hidden/zone",
            "America\\New_York",
        ] {
            assert!(!valid_zone_name(bad), "{bad}");
        }
        // TZ value forms without touching the host zoneinfo.
        let roots: Vec<PathBuf> = Vec::new();
        assert_eq!(
            zone_from_tz_value("", &roots)
                .unwrap()
                .offset_at(0)
                .offset_secs,
            0
        );
        let rule = zone_from_tz_value("EST5EDT,M3.2.0/2,M11.1.0/2", &roots).unwrap();
        assert_eq!(rule.offset_at(SPRING_2026).abbrev, "EDT");
        assert!(zone_from_tz_value("No/Such_Zone", &roots).is_none());
        assert!(load_zone_named("../../etc/passwd", &roots).is_none());
    }

    #[test]
    fn local_clock_labels_and_fixed() {
        let fixed = LocalClock::FixedOffsetMin(-300);
        assert_eq!(fixed.label_at(0), "UTC-05:00 (fixed offset)");
        assert_eq!(fixed.offset_secs_at(0), -18_000);
        assert!(!fixed.is_zone());
        let zone = LocalClock::Zone(
            TimeZone::parse_tzif(&ny_tzif())
                .unwrap()
                .with_name("America/New_York".into()),
        );
        assert!(zone.is_zone());
        assert_eq!(
            zone.label_at(SPRING_2026),
            "America/New_York (EDT, UTC-04:00)"
        );
        assert_eq!(format_utc_offset(20_700), "UTC+05:45");
        assert_eq!(format_utc_offset(-18_000), "UTC-05:00");
        // Conflicting explicit flags refuse.
        assert!(discover_local_clock(Some(-300), Some("America/New_York")).is_err());
        assert!(discover_local_clock(None, Some("../../etc/passwd")).is_err());
        assert_eq!(
            discover_local_clock(Some(330), None).unwrap(),
            LocalClock::FixedOffsetMin(330)
        );
    }

    #[test]
    fn host_zoneinfo_when_present() {
        // Real tzdata check, skipped on hosts without
        // zoneinfo files (the fixed-offset fallback path).
        // Expected values cross-checked against Python
        // zoneinfo on system tzdata.
        let roots = zoneinfo_roots();
        let Some(ny) = load_zone_named("America/New_York", &roots) else {
            return;
        };
        assert_eq!(ny.name(), Some("America/New_York"));
        assert_eq!(ny.offset_at(SPRING_2026 - 1).abbrev, "EST");
        assert_eq!(ny.offset_at(SPRING_2026).abbrev, "EDT");
        assert_eq!(ny.offset_at(FALL_2026 - 1).abbrev, "EDT");
        assert_eq!(ny.offset_at(FALL_2026).abbrev, "EST");
        if let Some(ktm) = load_zone_named("Asia/Kathmandu", &roots) {
            assert_eq!(ktm.offset_at(SPRING_2026).offset_secs, 20_700);
        }
        if let Some(syd) = load_zone_named("Australia/Sydney", &roots) {
            // July is standard time in Sydney, January is DST.
            let july = days_from_civil(2026, 7, 1) * 86_400;
            let jan = days_from_civil(2026, 1, 15) * 86_400;
            assert_eq!(syd.offset_at(july).offset_secs, 36_000);
            assert_eq!(syd.offset_at(jan).offset_secs, 39_600);
        }
    }

    #[test]
    fn civil_math_round_trip() {
        for (y, m, d) in [
            (1970, 1, 1),
            (2000, 2, 29),
            (2026, 3, 8),
            (1900, 3, 1),
            (2100, 12, 31),
            (1969, 12, 31),
        ] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert!(is_leap_year(2000) && !is_leap_year(1900) && is_leap_year(2024));
    }
}
