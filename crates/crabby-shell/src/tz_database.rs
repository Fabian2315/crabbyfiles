//! TZif timezone database: parse one IANA tzfile (the format of
//! `/usr/share/zoneinfo/<Zone>`, RFC 8536) and answer, for an epoch
//! second, the UTC offset, DST flag, and abbreviation in effect.
//!
//! Pure std, no dependencies. Parsing is bounded and hostile-safe:
//! input size and every count field are capped, all arithmetic is
//! checked or saturating, and malformed input (bad magic, truncated
//! blocks, absurd counts, out-of-range type or abbreviation indices,
//! non-increasing transitions, empty/control/spoof abbreviations) is a
//! named `Err`, never a panic. [`TzDatabase::load`] reads only a
//! regular file — symlink, FIFO, device, and directory are refused,
//! mirroring the bounded reads in
//! [`crate::settings_applet_backends`] — so a caller pointing at
//! `/etc/localtime` (usually a symlink) must resolve the link itself
//! and pass the real zone file.
//!
//! Semantics:
//!
//! - TZif versions 1, 2, 3, and 4 are accepted (v4 shares v3's
//!   layout). For v2+, the 32-bit v1 block is skipped (its lengths
//!   are validated, its contents are not) and the 64-bit block is
//!   authoritative.
//! - Before the first transition, the first non-DST type is used if
//!   one exists, else the first type — the standard tzcode rule.
//! - After the last transition, the POSIX TZ footer string (v2+)
//!   governs when present and well-formed: standard abbreviation and
//!   offset, optional DST abbreviation and offset (default one hour
//!   ahead of standard), and start/end rules in `Mm.w.d`, `Jn`, and
//!   `n` forms with an optional signed `/time` (default 02:00:00,
//!   may be negative or exceed 24 hours). Southern-hemisphere rules
//!   (start after end within a year) work. A malformed footer —
//!   including a DST abbreviation with no rules, for which POSIX
//!   leaves the default implementation-defined — is treated as
//!   absent rather than failing the parse: the last transition's
//!   type then stays in effect indefinitely. A file with no
//!   transitions at all is governed by its footer for every time.
//!   `<...>`-quoted footer abbreviations (e.g. `<-03>`) are kept
//!   as-is, angle brackets included.
//! - Leap-second records are parsed over and skipped, never
//!   applied: epoch seconds here are POSIX time, so a "right/"
//!   leap-second zone file reads the same as its POSIX twin and is
//!   off by the accumulated leap count against true UTC.
//!
//! Honest limits: this is one zone file, not a database — no zone
//! name lookup, no `/etc/localtime` resolution, no formatting of
//! local times. Offsets (type records and footer) are capped at
//! 24 hours in magnitude, which covers every real zone but rejects
//! theoretical larger values. Evaluation is exact for the
//! transition table and footer rules; it proves nothing about
//! whether the file on disk is current tzdata.

use std::io::Read;
use std::path::Path;

/// Hard cap on tzfile size. Real zone files are a few KiB (tens of
/// KiB with leap seconds); 1 MiB is generous headroom.
const MAX_TZIF_BYTES: u64 = 1024 * 1024;
/// Cap on transition records (real files: a few hundred).
const MAX_TRANSITIONS: u32 = 100_000;
/// Cap on local-time type records (real files: under a dozen).
const MAX_TYPES: u32 = 1_024;
/// Cap on the abbreviation character pool.
const MAX_ABBREV_CHARS: u32 = 65_536;
/// Cap on leap-second records (real count: a few dozen).
const MAX_LEAP_RECORDS: u32 = 10_000;
/// Cap on offset magnitude, seconds east/west of UTC.
const MAX_OFFSET_SECS: i64 = 24 * 60 * 60;
/// Cap on a footer rule `/time` magnitude (tzcode allows 167h).
const MAX_RULE_TIME_SECS: i64 = 167 * 60 * 60;

const HEADER_LEN: usize = 44;

/// One local-time type from the tzfile type table.
#[derive(Clone, Debug)]
struct TtInfo {
    /// Seconds east of UTC.
    offset: i64,
    is_dst: bool,
    abbrev: String,
}

/// A footer DST start/end rule: which local date, at what local
/// wall-clock time (seconds into the day; may be negative or
/// exceed a day).
#[derive(Clone, Debug)]
struct Rule {
    kind: RuleKind,
    time_secs: i64,
}

#[derive(Clone, Debug)]
enum RuleKind {
    /// `Mm.w.d`: month 1-12, week 1-5 (5 = last), weekday 0-6
    /// with Sunday = 0.
    MonthWeekDay { month: u32, week: u32, weekday: u32 },
    /// `Jn`: Julian day 1-365, February 29 never counted.
    JulianNoLeap(u32),
    /// `n`: zero-based day of year 0-365, February 29 counted.
    DayOfYear(u32),
}

/// Parsed POSIX TZ footer.
#[derive(Clone, Debug)]
struct PosixTz {
    std_abbrev: String,
    /// Seconds east of UTC (POSIX writes the negation; converted
    /// at parse time).
    std_offset: i64,
    dst: Option<DstRule>,
}

#[derive(Clone, Debug)]
struct DstRule {
    abbrev: String,
    /// Seconds east of UTC.
    offset: i64,
    /// Transition into DST; wall time is in standard offset.
    start: Rule,
    /// Transition back to standard; wall time is in DST offset.
    end: Rule,
}

/// A parsed TZif zone file. See the module docs for semantics and
/// limits.
#[derive(Clone, Debug)]
pub struct TzDatabase {
    /// `(epoch_secs, type_index)`, strictly increasing.
    transitions: Vec<(i64, usize)>,
    types: Vec<TtInfo>,
    /// Type used before the first transition (and for all times
    /// when there are no transitions and no usable footer).
    default_type: usize,
    footer: Option<PosixTz>,
}

/// The type in effect at an instant, borrowed from the database.
struct Resolved<'a> {
    offset: i64,
    is_dst: bool,
    abbrev: &'a str,
}

impl TzDatabase {
    /// Parse tzfile bytes. Bounded and panic-free on hostile
    /// input; every failure is a named error string.
    pub fn parse(bytes: &[u8]) -> Result<TzDatabase, String> {
        if bytes.len() as u64 > MAX_TZIF_BYTES {
            return Err(format!("tzfile exceeds {MAX_TZIF_BYTES} bytes; refusing"));
        }
        let header = Header::parse(bytes, 0)?;
        if header.version == 1 {
            let block = Block::parse(bytes, HEADER_LEN, &header, false)?;
            if block.end != bytes.len() {
                return Err("tzfile v1 has trailing bytes after its data block".to_string());
            }
            return Ok(Self::from_block(block, None));
        }
        // v2+: validate the v1 block's extent, then skip it; the
        // 64-bit block after the second header is authoritative.
        let v1_len = header.block_len(false)?;
        let second_header_at = HEADER_LEN
            .checked_add(v1_len)
            .ok_or_else(|| "tzfile v1 block length overflows".to_string())?;
        let header2 = Header::parse(bytes, second_header_at)?;
        if header2.version != header.version {
            return Err(format!(
                "tzfile second header version {} does not match first header version {}",
                header2.version, header.version
            ));
        }
        let block = Block::parse(bytes, second_header_at + HEADER_LEN, &header2, true)?;
        let footer = parse_footer(&bytes[block.end..]);
        Ok(Self::from_block(block, footer))
    }

    /// Load and parse a tzfile from disk. Only a regular file is
    /// read: a symlink, FIFO, device, or directory is refused
    /// rather than followed or blocked on, and the read is capped
    /// at [`MAX_TZIF_BYTES`]. The open also carries
    /// `O_NOFOLLOW|O_NONBLOCK` on Unix so a path swapped after the
    /// stat cannot redirect or stall the read.
    pub fn load(path: &Path) -> Result<TzDatabase, String> {
        match std::fs::symlink_metadata(path) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(format!(
                        "{} is a symlink; refusing to read it",
                        path.display()
                    ));
                }
                if !md.is_file() {
                    return Err(format!(
                        "{} is not a regular file; refusing",
                        path.display()
                    ));
                }
                if md.len() > MAX_TZIF_BYTES {
                    return Err(format!(
                        "{} exceeds {MAX_TZIF_BYTES} bytes; refusing whole",
                        path.display()
                    ));
                }
            }
            Err(e) => return Err(format!("could not stat {}: {e}", path.display())),
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // O_NOFOLLOW|O_NONBLOCK, values platform-specific
            // (Linux vs macOS/BSD), mirroring the bounded reads in
            // settings_applet_backends.
            #[cfg(target_os = "linux")]
            const FLAGS: i32 = 0o400000 | 0o4000;
            #[cfg(not(target_os = "linux"))]
            const FLAGS: i32 = 0x0100 | 0x0004;
            opts.custom_flags(FLAGS);
        }
        let mut file = opts
            .open(path)
            .map_err(|e| format!("could not open {}: {e}", path.display()))?;
        let md = file
            .metadata()
            .map_err(|e| format!("could not stat {}: {e}", path.display()))?;
        if !md.is_file() {
            return Err(format!(
                "{} is not a regular file; refusing",
                path.display()
            ));
        }
        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_TZIF_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?;
        if bytes.len() as u64 > MAX_TZIF_BYTES {
            return Err(format!(
                "{} exceeds {MAX_TZIF_BYTES} bytes; refusing whole",
                path.display()
            ));
        }
        Self::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Seconds east of UTC in effect at `epoch_secs`.
    pub fn offset_at(&self, epoch_secs: i64) -> i64 {
        self.resolve(epoch_secs).offset
    }

    /// Whether daylight saving time is in effect at `epoch_secs`.
    pub fn is_dst_at(&self, epoch_secs: i64) -> bool {
        self.resolve(epoch_secs).is_dst
    }

    /// The zone abbreviation (e.g. `EST`, `EDT`) in effect at
    /// `epoch_secs`. Footer `<...>` forms keep their brackets.
    pub fn abbreviation_at(&self, epoch_secs: i64) -> &str {
        self.resolve(epoch_secs).abbrev
    }

    fn from_block(block: Block, footer: Option<PosixTz>) -> TzDatabase {
        // tzcode rule for times before the first transition: the
        // first non-DST type if one exists, else the first type.
        let default_type = block.types.iter().position(|t| !t.is_dst).unwrap_or(0);
        TzDatabase {
            transitions: block.transitions,
            types: block.types,
            default_type,
            footer,
        }
    }

    fn resolve(&self, epoch_secs: i64) -> Resolved<'_> {
        let after_last = match self.transitions.last() {
            Some(&(last_at, _)) => epoch_secs > last_at,
            None => true,
        };
        if after_last {
            if let Some(footer) = &self.footer {
                return footer.resolve(epoch_secs);
            }
        }
        let idx = match self
            .transitions
            .binary_search_by(|&(at, _)| at.cmp(&epoch_secs))
        {
            Ok(i) => self.transitions[i].1,
            Err(0) => self.default_type,
            Err(i) => self.transitions[i - 1].1,
        };
        let t = &self.types[idx];
        Resolved {
            offset: t.offset,
            is_dst: t.is_dst,
            abbrev: &t.abbrev,
        }
    }
}

/// One 44-byte TZif header.
struct Header {
    /// 1, 2, 3, or 4 (a NUL or `1` version byte is version 1).
    version: u8,
    isutcnt: u32,
    isstdcnt: u32,
    leapcnt: u32,
    timecnt: u32,
    typecnt: u32,
    charcnt: u32,
}

impl Header {
    fn parse(bytes: &[u8], at: usize) -> Result<Header, String> {
        let head = bytes
            .get(
                at..at
                    .checked_add(HEADER_LEN)
                    .ok_or("tzfile header offset overflows")?,
            )
            .ok_or_else(|| "tzfile is truncated inside a header".to_string())?;
        if &head[0..4] != b"TZif" {
            return Err("tzfile has bad magic (expected TZif)".to_string());
        }
        let version = match head[4] {
            0 | b'1' => 1,
            b'2' => 2,
            b'3' => 3,
            b'4' => 4,
            other => return Err(format!("tzfile has unsupported version byte {other:#04x}")),
        };
        let count = |i: usize| u32::from_be_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]);
        let header = Header {
            version,
            isutcnt: count(20),
            isstdcnt: count(24),
            leapcnt: count(28),
            timecnt: count(32),
            typecnt: count(36),
            charcnt: count(40),
        };
        if header.timecnt > MAX_TRANSITIONS {
            return Err(format!(
                "tzfile transition count {} exceeds cap {MAX_TRANSITIONS}",
                header.timecnt
            ));
        }
        if header.typecnt == 0 {
            return Err("tzfile declares zero local-time types".to_string());
        }
        if header.typecnt > MAX_TYPES {
            return Err(format!(
                "tzfile type count {} exceeds cap {MAX_TYPES}",
                header.typecnt
            ));
        }
        if header.charcnt == 0 {
            return Err("tzfile declares an empty abbreviation pool".to_string());
        }
        if header.charcnt > MAX_ABBREV_CHARS {
            return Err(format!(
                "tzfile abbreviation pool {} exceeds cap {MAX_ABBREV_CHARS}",
                header.charcnt
            ));
        }
        if header.leapcnt > MAX_LEAP_RECORDS {
            return Err(format!(
                "tzfile leap-second count {} exceeds cap {MAX_LEAP_RECORDS}",
                header.leapcnt
            ));
        }
        // RFC 8536: each indicator count is zero or equals typecnt.
        for (name, cnt) in [
            ("standard/wall", header.isstdcnt),
            ("UT/local", header.isutcnt),
        ] {
            if cnt != 0 && cnt != header.typecnt {
                return Err(format!(
                    "tzfile {name} indicator count {cnt} is neither zero nor the type count {}",
                    header.typecnt
                ));
            }
        }
        Ok(header)
    }

    /// Byte length of the data block following this header.
    /// `wide` selects the 64-bit (v2+) transition/leap layout.
    fn block_len(&self, wide: bool) -> Result<usize, String> {
        let transition_len: u64 = if wide { 8 } else { 4 };
        let leap_len: u64 = if wide { 12 } else { 8 };
        let total = u64::from(self.timecnt) * (transition_len + 1)
            + u64::from(self.typecnt) * 6
            + u64::from(self.charcnt)
            + u64::from(self.leapcnt) * leap_len
            + u64::from(self.isstdcnt)
            + u64::from(self.isutcnt);
        usize::try_from(total).map_err(|_| "tzfile data block length overflows".to_string())
    }
}

/// A parsed data block plus the offset just past it.
struct Block {
    transitions: Vec<(i64, usize)>,
    types: Vec<TtInfo>,
    end: usize,
}

impl Block {
    fn parse(bytes: &[u8], at: usize, header: &Header, wide: bool) -> Result<Block, String> {
        let len = header.block_len(wide)?;
        let end = at
            .checked_add(len)
            .ok_or_else(|| "tzfile data block length overflows".to_string())?;
        let data = bytes
            .get(at..end)
            .ok_or_else(|| "tzfile is truncated inside a data block".to_string())?;
        let mut cur = Cursor { data, pos: 0 };

        let mut times = Vec::with_capacity(header.timecnt as usize);
        for _ in 0..header.timecnt {
            times.push(if wide {
                cur.i64()?
            } else {
                i64::from(cur.i32()?)
            });
        }
        for pair in times.windows(2) {
            if pair[1] <= pair[0] {
                return Err(format!(
                    "tzfile transitions are not strictly increasing ({} then {})",
                    pair[0], pair[1]
                ));
            }
        }
        let mut transitions = Vec::with_capacity(times.len());
        for at in times {
            let idx = usize::from(cur.u8()?);
            if idx >= header.typecnt as usize {
                return Err(format!(
                    "tzfile transition type index {idx} is out of range ({} types)",
                    header.typecnt
                ));
            }
            transitions.push((at, idx));
        }

        // Type records first, abbreviation pool after; collect the
        // raw records, then resolve abbreviations against the pool.
        let mut raw_types = Vec::with_capacity(header.typecnt as usize);
        for _ in 0..header.typecnt {
            let offset = i64::from(cur.i32()?);
            if offset.abs() > MAX_OFFSET_SECS {
                return Err(format!(
                    "tzfile type offset {offset} exceeds 24 hours in magnitude"
                ));
            }
            let is_dst = match cur.u8()? {
                0 => false,
                1 => true,
                other => return Err(format!("tzfile type DST flag {other} is not 0 or 1")),
            };
            let abbrev_index = usize::from(cur.u8()?);
            raw_types.push((offset, is_dst, abbrev_index));
        }
        let pool = cur.take(header.charcnt as usize)?;
        let mut types = Vec::with_capacity(raw_types.len());
        for (offset, is_dst, abbrev_index) in raw_types {
            if abbrev_index >= pool.len() {
                return Err(format!(
                    "tzfile abbreviation index {abbrev_index} is out of range (pool is {} bytes)",
                    pool.len()
                ));
            }
            let tail = &pool[abbrev_index..];
            let nul = tail.iter().position(|&b| b == 0).ok_or_else(|| {
                "tzfile abbreviation is not NUL-terminated inside the pool".to_string()
            })?;
            let abbrev = std::str::from_utf8(&tail[..nul])
                .map_err(|_| "tzfile abbreviation is not valid UTF-8".to_string())?
                .to_string();
            // Abbreviations are rendered next to clock times: an
            // empty one, or one carrying control/bidi/format
            // spoof characters, is malformed, never displayed.
            if abbrev.is_empty()
                || abbrev.chars().any(|c| {
                    c.is_control()
                        || c.is_whitespace()
                        || matches!(
                            c,
                            '\u{200b}'..='\u{200f}'
                                | '\u{202a}'..='\u{202e}'
                                | '\u{2060}'..='\u{206f}'
                                | '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{061c}'
                                | '\u{feff}' | '\u{fe00}'..='\u{fe0f}'
                                | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
                        )
                })
            {
                return Err(
                    "tzfile abbreviation is empty or carries control/spoof characters".to_string(),
                );
            }
            types.push(TtInfo {
                offset,
                is_dst,
                abbrev,
            });
        }

        // Leap-second records and the indicator bytes are skipped,
        // never applied (see module docs). Their extent was
        // already bounds-checked by the block slice above.
        let leap_len = if wide { 12 } else { 8 };
        cur.skip(header.leapcnt as usize * leap_len)?;
        cur.skip(header.isstdcnt as usize)?;
        cur.skip(header.isutcnt as usize)?;
        debug_assert_eq!(cur.pos, data.len());
        Ok(Block {
            transitions,
            types,
            end,
        })
    }
}

/// Bounds-checked big-endian reader over one data block. Every
/// read is fallible; the block slice is pre-validated, so failures
/// here mean the header counts disagreed with the block length.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "tzfile data block offset overflows".to_string())?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| "tzfile is truncated inside a data block".to_string())?;
        self.pos = end;
        Ok(slice)
    }

    fn skip(&mut self, n: usize) -> Result<(), String> {
        self.take(n).map(|_| ())
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn i32(&mut self) -> Result<i32, String> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i64(&mut self) -> Result<i64, String> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

/// Extract and parse the POSIX TZ footer from the bytes after the
/// 64-bit block: `\n<TZ string>\n`. Anything else — absent, empty,
/// unframed, non-UTF-8, or a malformed TZ string — is treated as
/// no footer (see module docs).
fn parse_footer(rest: &[u8]) -> Option<PosixTz> {
    let inner = rest.strip_prefix(b"\n")?.strip_suffix(b"\n")?;
    if inner.is_empty() || inner.contains(&b'\n') {
        return None;
    }
    let text = std::str::from_utf8(inner).ok()?;
    PosixTz::parse(text)
}

impl PosixTz {
    /// Parse a POSIX TZ string. `None` on any malformation; the
    /// caller treats that as an absent footer.
    fn parse(text: &str) -> Option<PosixTz> {
        let mut p = TzParser {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let std_abbrev = p.abbrev()?;
        let std_offset = -p.offset(MAX_OFFSET_SECS)?;
        if p.at_end() {
            return Some(PosixTz {
                std_abbrev,
                std_offset,
                dst: None,
            });
        }
        let dst_abbrev = p.abbrev()?;
        // DST offset defaults to one hour ahead of standard.
        let dst_offset = match p.peek() {
            Some(b',') => std_offset.checked_add(3600)?,
            _ => -p.offset(MAX_OFFSET_SECS)?,
        };
        if dst_offset.abs() > MAX_OFFSET_SECS {
            return None;
        }
        // A DST abbreviation with no rules has only an
        // implementation-defined POSIX default; treat the footer
        // as malformed rather than inventing rules.
        p.expect(b',')?;
        let start = p.rule()?;
        p.expect(b',')?;
        let end = p.rule()?;
        if !p.at_end() {
            return None;
        }
        Some(PosixTz {
            std_abbrev,
            std_offset,
            dst: Some(DstRule {
                abbrev: dst_abbrev,
                offset: dst_offset,
                start,
                end,
            }),
        })
    }

    fn resolve(&self, epoch_secs: i64) -> Resolved<'_> {
        let std = Resolved {
            offset: self.std_offset,
            is_dst: false,
            abbrev: &self.std_abbrev,
        };
        let Some(dst) = &self.dst else {
            return std;
        };
        // Generate the start/end instants for the UTC year of the
        // epoch and its neighbours (a rule time can push an
        // instant across a year boundary), then take the latest
        // rule transition at or before the epoch. This handles
        // southern-hemisphere rules, where DST spans the new year,
        // with no special case.
        let (year, _, _) = civil_from_days(epoch_secs.div_euclid(86_400));
        let mut in_dst: Option<bool> = None;
        let mut latest = i64::MIN;
        for y in [year.saturating_sub(1), year, year.saturating_add(1)] {
            for (rule, offset_before, to_dst) in [
                (&dst.start, self.std_offset, true),
                (&dst.end, dst.offset, false),
            ] {
                let at = rule_instant(y, rule, offset_before);
                if at <= epoch_secs && at >= latest {
                    latest = at;
                    in_dst = Some(to_dst);
                }
            }
        }
        match in_dst {
            Some(true) => Resolved {
                offset: dst.offset,
                is_dst: true,
                abbrev: &dst.abbrev,
            },
            _ => std,
        }
    }
}

/// UTC epoch second of a rule firing in `year`: the rule date at
/// `rule.time_secs` wall-clock, read in `offset_before` (the offset
/// in effect just before the transition). Saturating, so extreme
/// epochs cannot overflow.
fn rule_instant(year: i64, rule: &Rule, offset_before: i64) -> i64 {
    let days = match rule.kind {
        RuleKind::MonthWeekDay {
            month,
            week,
            weekday,
        } => {
            let first = days_from_civil(year, month, 1);
            let first_weekday = weekday_of(first);
            let delta = (i64::from(weekday) - first_weekday).rem_euclid(7);
            let mut day = first
                .saturating_add(delta)
                .saturating_add(i64::from(week - 1) * 7);
            // Week 5 means the last such weekday: step back if the
            // fifth occurrence fell into the next month.
            if week == 5 {
                let (_, m, _) = civil_from_days(day);
                if m != month {
                    day = day.saturating_sub(7);
                }
            }
            day
        }
        RuleKind::JulianNoLeap(n) => {
            let mut day = days_from_civil(year, 1, 1).saturating_add(i64::from(n) - 1);
            if is_leap_year(year) && n >= 60 {
                day = day.saturating_add(1);
            }
            day
        }
        RuleKind::DayOfYear(n) => days_from_civil(year, 1, 1).saturating_add(i64::from(n)),
    };
    days.saturating_mul(86_400)
        .saturating_add(rule.time_secs)
        .saturating_sub(offset_before)
}

fn is_leap_year(year: i64) -> bool {
    year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0)
}

/// Weekday of an epoch day, Sunday = 0 (1970-01-01 was Thursday).
fn weekday_of(days: i64) -> i64 {
    (days.rem_euclid(7) + 4) % 7
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// algorithm; exact for any year whose day count fits `i64`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 {
        year.saturating_sub(1)
    } else {
        year
    };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let mp = i64::from((month + 9) % 12); // Mar=0 .. Feb=11
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

/// Inverse of [`days_from_civil`]: `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era.saturating_mul(400);
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; // Mar=0 .. Feb=11
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

/// Byte parser for a POSIX TZ footer string. Every failure is
/// `None` (malformed footer, treated as absent).
struct TzParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl TzParser<'_> {
    fn at_end(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, b: u8) -> Option<()> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    /// An abbreviation: `<...>`-quoted (kept as-is, brackets
    /// included) or at least three ASCII letters.
    fn abbrev(&mut self) -> Option<String> {
        if self.peek() == Some(b'<') {
            let start = self.pos;
            let close = self.bytes[self.pos..]
                .iter()
                .position(|&b| b == b'>')
                .map(|i| self.pos + i)?;
            let inner = &self.bytes[start + 1..close];
            // POSIX allows alphanumerics and `+`/`-` inside the
            // quotes; require at least one character.
            if inner.is_empty()
                || !inner
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'-')
            {
                return None;
            }
            self.pos = close + 1;
            return String::from_utf8(self.bytes[start..=close].to_vec()).ok();
        }
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_alphabetic()) {
            self.pos += 1;
        }
        if self.pos - start < 3 {
            return None;
        }
        String::from_utf8(self.bytes[start..self.pos].to_vec()).ok()
    }

    /// A POSIX offset/time value: optional sign, `hh[:mm[:ss]]`.
    /// Returns the value as written (for offsets, the caller
    /// negates: POSIX writes what is added to local time to get
    /// UTC). Magnitude must not exceed `max_secs`.
    fn offset(&mut self, max_secs: i64) -> Option<i64> {
        let sign = match self.peek() {
            Some(b'-') => {
                self.pos += 1;
                -1i64
            }
            Some(b'+') => {
                self.pos += 1;
                1
            }
            _ => 1,
        };
        let hours = self.number()?;
        let mut secs = hours.checked_mul(3600)?;
        for unit in [60i64, 1] {
            if self.peek() == Some(b':') {
                self.pos += 1;
                let part = self.number()?;
                if part > 59 {
                    return None;
                }
                secs = secs.checked_add(part * unit)?;
            } else {
                break;
            }
        }
        if secs > max_secs {
            return None;
        }
        Some(sign * secs)
    }

    /// A run of ASCII digits as a non-negative integer. Capped
    /// well below overflow; footer fields are small.
    fn number(&mut self) -> Option<i64> {
        let start = self.pos;
        let mut value: i64 = 0;
        while let Some(b) = self.peek() {
            if !b.is_ascii_digit() {
                break;
            }
            value = value.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
            if value > 1_000_000 {
                return None;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        Some(value)
    }

    /// One DST rule with optional `/time`.
    fn rule(&mut self) -> Option<Rule> {
        let kind = match self.peek()? {
            b'M' => {
                self.pos += 1;
                let month = self.number()?;
                self.expect(b'.')?;
                let week = self.number()?;
                self.expect(b'.')?;
                let weekday = self.number()?;
                if !(1..=12).contains(&month)
                    || !(1..=5).contains(&week)
                    || !(0..=6).contains(&weekday)
                {
                    return None;
                }
                RuleKind::MonthWeekDay {
                    month: month as u32,
                    week: week as u32,
                    weekday: weekday as u32,
                }
            }
            b'J' => {
                self.pos += 1;
                let n = self.number()?;
                if !(1..=365).contains(&n) {
                    return None;
                }
                RuleKind::JulianNoLeap(n as u32)
            }
            b'0'..=b'9' => {
                let n = self.number()?;
                if !(0..=365).contains(&n) {
                    return None;
                }
                RuleKind::DayOfYear(n as u32)
            }
            _ => return None,
        };
        let time_secs = if self.peek() == Some(b'/') {
            self.pos += 1;
            self.offset(MAX_RULE_TIME_SECS)?
        } else {
            2 * 3600
        };
        Some(Rule { kind, time_secs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Synthetic TZif fixture builder (byte-by-byte) ----

    struct Fixture {
        version: u8, // 0 = v1 NUL byte, else b'2'..b'4'
        transitions: Vec<(i64, u8)>,
        /// (gmtoff, is_dst, abbrev)
        types: Vec<(i32, u8, &'static str)>,
        leaps: Vec<(i64, i32)>,
        footer: Option<&'static str>,
        indicators: bool,
    }

    impl Fixture {
        fn new(version: u8) -> Fixture {
            Fixture {
                version,
                transitions: Vec::new(),
                types: vec![(-5 * 3600, 0, "EST"), (-4 * 3600, 1, "EDT")],
                leaps: Vec::new(),
                footer: None,
                indicators: false,
            }
        }

        fn header(&self, wide: bool) -> Vec<u8> {
            let mut pool_len = 0usize;
            for (_, _, abbrev) in &self.types {
                pool_len += abbrev.len() + 1;
            }
            let (timecnt, leapcnt) = if wide || self.version == 0 {
                (self.transitions.len(), self.leaps.len())
            } else {
                // The v1 block of a v2+ file only carries what fits
                // in 32 bits; the builder writes a truncated copy.
                (
                    self.transitions
                        .iter()
                        .filter(|(at, _)| i32::try_from(*at).is_ok())
                        .count(),
                    self.leaps.len(),
                )
            };
            let mut out = Vec::new();
            out.extend_from_slice(b"TZif");
            out.push(self.version);
            out.extend_from_slice(&[0u8; 15]);
            let indicator = if self.indicators {
                self.types.len() as u32
            } else {
                0
            };
            for count in [
                indicator,
                indicator,
                leapcnt as u32,
                timecnt as u32,
                self.types.len() as u32,
                pool_len as u32,
            ] {
                out.extend_from_slice(&count.to_be_bytes());
            }
            out
        }

        fn block(&self, wide: bool) -> Vec<u8> {
            let transitions: Vec<(i64, u8)> = if wide || self.version == 0 {
                self.transitions.clone()
            } else {
                self.transitions
                    .iter()
                    .copied()
                    .filter(|(at, _)| i32::try_from(*at).is_ok())
                    .collect()
            };
            let mut out = Vec::new();
            for (at, _) in &transitions {
                if wide {
                    out.extend_from_slice(&at.to_be_bytes());
                } else {
                    out.extend_from_slice(&(*at as i32).to_be_bytes());
                }
            }
            for (_, idx) in &transitions {
                out.push(*idx);
            }
            let mut pool: Vec<u8> = Vec::new();
            let mut offsets = Vec::new();
            for (_, _, abbrev) in &self.types {
                offsets.push(pool.len() as u8);
                pool.extend_from_slice(abbrev.as_bytes());
                pool.push(0);
            }
            for (i, (gmtoff, is_dst, _)) in self.types.iter().enumerate() {
                out.extend_from_slice(&gmtoff.to_be_bytes());
                out.push(*is_dst);
                out.push(offsets[i]);
            }
            out.extend_from_slice(&pool);
            for (at, correction) in &self.leaps {
                if wide {
                    out.extend_from_slice(&at.to_be_bytes());
                } else {
                    out.extend_from_slice(&(*at as i32).to_be_bytes());
                }
                out.extend_from_slice(&correction.to_be_bytes());
            }
            if self.indicators {
                out.extend(std::iter::repeat_n(0u8, self.types.len() * 2));
            }
            out
        }

        fn build(&self) -> Vec<u8> {
            let mut out = self.header(false);
            out.extend_from_slice(&self.block(false));
            if self.version != 0 {
                out.extend_from_slice(&self.header(true));
                out.extend_from_slice(&self.block(true));
                if let Some(footer) = self.footer {
                    out.push(b'\n');
                    out.extend_from_slice(footer.as_bytes());
                    out.push(b'\n');
                }
            }
            out
        }
    }

    // America/New_York-like: spring forward 2026-03-08 07:00 UTC,
    // fall back 2026-11-01 06:00 UTC.
    const SPRING_2026: i64 = 1_772_953_200; // 2026-03-08T07:00:00Z
    const FALL_2026: i64 = 1_793_512_800; // 2026-11-01T06:00:00Z
    const JAN_2026: i64 = 1_768_478_400; // 2026-01-15T12:00:00Z
    const JUL_2026: i64 = 1_784_116_800; // 2026-07-15T12:00:00Z

    fn new_york(version: u8) -> Fixture {
        let mut f = Fixture::new(version);
        f.transitions = vec![(SPRING_2026, 1), (FALL_2026, 0)];
        f
    }

    #[test]
    fn v1_transitions_and_before_first() {
        let db = TzDatabase::parse(&new_york(0).build()).unwrap();
        // Before the first transition: first non-DST type (EST).
        assert_eq!(db.offset_at(JAN_2026), -5 * 3600);
        assert!(!db.is_dst_at(JAN_2026));
        assert_eq!(db.abbreviation_at(JAN_2026), "EST");
        assert_eq!(db.offset_at(SPRING_2026 - 1), -5 * 3600);
        // At the transition instant the new type applies.
        assert_eq!(db.offset_at(SPRING_2026), -4 * 3600);
        assert!(db.is_dst_at(SPRING_2026));
        assert_eq!(db.abbreviation_at(JUL_2026), "EDT");
        assert_eq!(db.offset_at(FALL_2026 - 1), -4 * 3600);
        assert_eq!(db.offset_at(FALL_2026), -5 * 3600);
        // No footer in v1: last type forever.
        assert_eq!(db.offset_at(FALL_2026 + 10 * 365 * 86_400), -5 * 3600);
    }

    #[test]
    fn v2_uses_64_bit_block_and_footer_after_last() {
        let mut f = new_york(b'2');
        f.footer = Some("EST5EDT,M3.2.0,M11.1.0");
        f.leaps = vec![(1_483_228_800, 27)];
        f.indicators = true;
        let db = TzDatabase::parse(&f.build()).unwrap();
        assert_eq!(db.offset_at(JAN_2026), -5 * 3600);
        assert_eq!(db.abbreviation_at(JUL_2026), "EDT");
        // Footer years beyond the table: 2040 winter/summer.
        assert_eq!(db.offset_at(2_210_241_600), -5 * 3600); // 2040-01-15
        assert_eq!(db.abbreviation_at(2_210_241_600), "EST");
        assert_eq!(db.offset_at(2_225_966_400), -4 * 3600); // 2040-07-15
        assert!(db.is_dst_at(2_225_966_400));
        // Footer transition instants in 2027: spring forward the
        // second Sunday of March (Mar 14) 02:00 EST = 07:00 UTC;
        // fall back the first Sunday of November (Nov 7) 02:00
        // EDT = 06:00 UTC.
        let spring_2027 = SPRING_2026 + 371 * 86_400; // 2027-03-14T07:00Z
        assert_eq!(db.offset_at(spring_2027 - 1), -5 * 3600);
        assert_eq!(db.offset_at(spring_2027), -4 * 3600);
        let fall_2027 = FALL_2026 + 371 * 86_400; // 2027-11-07T06:00Z
        assert_eq!(db.offset_at(fall_2027 - 1), -4 * 3600);
        assert_eq!(db.offset_at(fall_2027), -5 * 3600);
    }

    #[test]
    fn v3_and_v4_accepted() {
        for version in [b'3', b'4'] {
            let mut f = new_york(version);
            f.footer = Some("EST5EDT,M3.2.0,M11.1.0");
            let db = TzDatabase::parse(&f.build()).unwrap();
            assert_eq!(db.offset_at(JUL_2026), -4 * 3600, "version {version}");
        }
    }

    #[test]
    fn before_first_skips_dst_types() {
        // Type table ordered DST-first (as some historical files
        // are): before-first must still pick the non-DST type.
        let mut f = Fixture::new(b'2');
        f.types = vec![(-4 * 3600, 1, "EDT"), (-5 * 3600, 0, "EST")];
        f.transitions = vec![(SPRING_2026, 0), (FALL_2026, 1)];
        let db = TzDatabase::parse(&f.build()).unwrap();
        assert_eq!(db.abbreviation_at(JAN_2026), "EST");
        assert_eq!(db.abbreviation_at(JUL_2026), "EDT");
    }

    #[test]
    fn before_first_all_dst_uses_first_type() {
        let mut f = Fixture::new(0);
        f.types = vec![(-4 * 3600, 1, "EDT")];
        f.transitions = vec![(SPRING_2026, 0)];
        let db = TzDatabase::parse(&f.build()).unwrap();
        assert_eq!(db.abbreviation_at(JAN_2026), "EDT");
        assert!(db.is_dst_at(JAN_2026));
    }

    #[test]
    fn southern_hemisphere_footer() {
        // New Zealand-like: NZST +12, NZDT +13 from the last
        // Sunday of September 02:00 to the first Sunday of April
        // 03:00. Table ends in 2026; footer governs after.
        let mut f = Fixture::new(b'2');
        f.types = vec![(12 * 3600, 0, "NZST"), (13 * 3600, 1, "NZDT")];
        f.transitions = vec![(1_768_478_400, 1)]; // some 2026 instant
        f.footer = Some("NZST-12NZDT,M9.5.0,M4.1.0/3");
        let db = TzDatabase::parse(&f.build()).unwrap();
        // DST ends 2026-04-05 03:00 NZDT = 2026-04-04T14:00Z.
        assert_eq!(db.offset_at(1_775_311_199), 13 * 3600);
        assert_eq!(db.offset_at(1_775_311_200), 12 * 3600);
        assert_eq!(db.abbreviation_at(1_775_311_200), "NZST");
        // DST starts 2026-09-27 02:00 NZST = 2026-09-26T14:00Z.
        assert_eq!(db.offset_at(1_790_431_199), 12 * 3600);
        assert_eq!(db.offset_at(1_790_431_200), 13 * 3600);
        assert!(db.is_dst_at(1_790_431_200));
        // Mid-summer (January) is DST; mid-winter (July) is not.
        assert_eq!(db.offset_at(1_797_336_000), 13 * 3600); // 2026-12-15
        assert_eq!(db.offset_at(JUL_2026), 12 * 3600);
    }

    #[test]
    fn footer_julian_and_day_of_year_rules() {
        // Jn: J60 is March 1 every year (Feb 29 never counted).
        // Start J60/2 (02:00 EST = 07:00Z), end J305/2 (Nov 1 in
        // a non-leap year, 02:00 EDT = 06:00Z).
        let mut f = new_york(b'2');
        f.footer = Some("EST5EDT,J60,J305");
        let db = TzDatabase::parse(&f.build()).unwrap();
        // 2027-03-01T07:00Z and 2027-11-01T06:00Z.
        let start_2027 = 1_803_884_400;
        assert_eq!(db.offset_at(start_2027 - 1), -5 * 3600);
        assert_eq!(db.offset_at(start_2027), -4 * 3600);
        let end_2027 = 1_825_048_800;
        assert_eq!(db.offset_at(end_2027 - 1), -4 * 3600);
        assert_eq!(db.offset_at(end_2027), -5 * 3600);
        // In leap year 2028, J60 is still March 1 (366 days on,
        // since 2028-02-29 falls in between).
        let start_2028 = start_2027 + 366 * 86_400;
        assert_eq!(db.offset_at(start_2028 - 1), -5 * 3600);
        assert_eq!(db.offset_at(start_2028), -4 * 3600);

        // n form: day 59 is Feb 29 in a leap year, Mar 1 otherwise.
        let mut f = new_york(b'2');
        f.footer = Some("EST5EDT,59,304");
        let db = TzDatabase::parse(&f.build()).unwrap();
        // 2027 (non-leap): day 59 = Mar 1, same instant as J60.
        assert_eq!(db.offset_at(start_2027 - 1), -5 * 3600);
        assert_eq!(db.offset_at(start_2027), -4 * 3600);
        // 2028 (leap): day 59 = Feb 29, one day earlier.
        assert_eq!(db.offset_at(start_2028 - 86_400 - 1), -5 * 3600);
        assert_eq!(db.offset_at(start_2028 - 86_400), -4 * 3600);
    }

    #[test]
    fn footer_rule_times_and_explicit_dst_offset() {
        // Explicit DST offset and rule times beyond/before the
        // day: start at 24:00 (midnight ending the rule day),
        // end at -1:00 (23:00 the day before).
        let mut f = new_york(b'2');
        f.footer = Some("EST5EDT4,M3.2.0/24,M11.1.0/-1");
        let db = TzDatabase::parse(&f.build()).unwrap();
        // 2027 start: Mar 14 24:00 EST = Mar 15 05:00Z.
        let start_2027 = SPRING_2026 + 371 * 86_400 + 22 * 3600;
        assert_eq!(db.offset_at(start_2027 - 1), -5 * 3600);
        assert_eq!(db.offset_at(start_2027), -4 * 3600);
        // 2027 end: Nov 7 -1:00 EDT = Nov 7 03:00Z... wall clock
        // Nov 6 23:00 EDT = Nov 7 03:00 UTC.
        let end_2027 = FALL_2026 + 371 * 86_400 - 3 * 3600;
        assert_eq!(db.offset_at(end_2027 - 1), -4 * 3600);
        assert_eq!(db.offset_at(end_2027), -5 * 3600);
    }

    #[test]
    fn footer_fixed_offset_and_quoted_abbrev() {
        // No transitions, fixed footer: governs every time.
        let mut f = Fixture::new(b'2');
        f.types = vec![(-3 * 3600, 0, "-03")];
        f.footer = Some("<-03>3");
        let db = TzDatabase::parse(&f.build()).unwrap();
        assert_eq!(db.offset_at(0), -3 * 3600);
        assert_eq!(db.offset_at(JUL_2026), -3 * 3600);
        assert!(!db.is_dst_at(JUL_2026));
        // Quoted form kept as-is, brackets included.
        assert_eq!(db.abbreviation_at(JUL_2026), "<-03>");

        // Minutes/seconds offsets, POSIX sign inverted:
        // IST-5:30 means +5:30 east.
        let mut f = Fixture::new(b'2');
        f.types = vec![(5 * 3600 + 1800, 0, "IST")];
        f.footer = Some("IST-5:30");
        let db = TzDatabase::parse(&f.build()).unwrap();
        assert_eq!(db.offset_at(JUL_2026), 5 * 3600 + 1800);
    }

    #[test]
    fn malformed_footer_falls_back_to_last_type() {
        for footer in [
            "EST5EDT",                    // DST abbrev, no rules
            "EST5EDT,M3.2.0",             // one rule only
            "EST5EDT,M13.2.0,M11.1.0",    // month out of range
            "EST5EDT,M3.2.0,M11.1.0junk", // trailing garbage
            "E5",                         // abbrev too short
            "EST25",                      // offset over 24h
            "EST5EDT,J366,J1",            // Julian day out of range
            "",                           // empty footer
        ] {
            let mut f = new_york(b'2');
            f.footer = Some(footer);
            let db = TzDatabase::parse(&f.build())
                .unwrap_or_else(|e| panic!("footer {footer:?} should not fail parse: {e}"));
            // Last table type (EST after fall 2026) forever.
            assert_eq!(
                db.offset_at(JUL_2026 + 365 * 86_400),
                -5 * 3600,
                "footer {footer:?}"
            );
        }
    }

    #[test]
    fn hostile_inputs_error_not_panic() {
        let good = new_york(b'2').build();
        // Empty and truncated at several points.
        for cut in [0, 3, 4, 20, 43, 44, 60, good.len() / 2, good.len() - 1] {
            assert!(
                TzDatabase::parse(&good[..cut]).is_err(),
                "truncation at {cut} must error"
            );
        }
        // Bad magic.
        let mut bad = good.clone();
        bad[0] = b'X';
        assert!(TzDatabase::parse(&bad).unwrap_err().contains("magic"));
        // Unsupported version.
        let mut bad = good.clone();
        bad[4] = b'9';
        assert!(TzDatabase::parse(&bad).unwrap_err().contains("version"));
        // Absurd counts in the first header.
        for (at, what) in [
            (32, "transition"),
            (36, "type"),
            (40, "abbreviation"),
            (28, "leap"),
        ] {
            let mut bad = good.clone();
            bad[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
            let err = TzDatabase::parse(&bad).unwrap_err();
            assert!(err.contains(what), "count at {at}: {err}");
        }
        // Zero types.
        let mut bad = good.clone();
        bad[36..40].copy_from_slice(&0u32.to_be_bytes());
        assert!(TzDatabase::parse(&bad).unwrap_err().contains("zero"));
        // Indicator count neither zero nor typecnt.
        let mut bad = good.clone();
        bad[24..28].copy_from_slice(&7u32.to_be_bytes());
        assert!(TzDatabase::parse(&bad).unwrap_err().contains("indicator"));
        // Oversized input.
        let huge = vec![0u8; (MAX_TZIF_BYTES + 1) as usize];
        assert!(TzDatabase::parse(&huge).unwrap_err().contains("exceeds"));
    }

    #[test]
    fn hostile_block_contents_error_not_panic() {
        // Out-of-range transition type index (v1: after header +
        // 2 i32 transitions).
        let mut bytes = new_york(0).build();
        bytes[HEADER_LEN + 8] = 9;
        assert!(TzDatabase::parse(&bytes)
            .unwrap_err()
            .contains("type index"));
        // Non-monotonic transitions: swap the two v1 times.
        let mut f = new_york(0);
        f.transitions = vec![(FALL_2026, 0), (SPRING_2026, 1)];
        assert!(TzDatabase::parse(&f.build())
            .unwrap_err()
            .contains("strictly increasing"));
        // Equal transitions are also rejected.
        let mut f = new_york(0);
        f.transitions = vec![(SPRING_2026, 1), (SPRING_2026, 0)];
        assert!(TzDatabase::parse(&f.build()).is_err());
        // Abbreviation index out of bounds (first type record:
        // header + transitions + indices, gmtoff 4 + isdst 1).
        let mut bytes = new_york(0).build();
        bytes[HEADER_LEN + 8 + 2 + 5] = 200;
        assert!(TzDatabase::parse(&bytes)
            .unwrap_err()
            .contains("abbreviation index"));
        // Invalid UTF-8 abbreviation.
        let mut bytes = new_york(0).build();
        let pool_at = HEADER_LEN + 8 + 2 + 12;
        bytes[pool_at] = 0xFF;
        assert!(TzDatabase::parse(&bytes).unwrap_err().contains("UTF-8"));
        // Abbreviation with no NUL in the pool.
        let mut bytes = new_york(0).build();
        for b in &mut bytes[pool_at..pool_at + 8] {
            *b = b'A';
        }
        assert!(TzDatabase::parse(&bytes)
            .unwrap_err()
            .contains("NUL-terminated"));
        // Bad DST flag.
        let mut bytes = new_york(0).build();
        bytes[HEADER_LEN + 8 + 2 + 4] = 2;
        assert!(TzDatabase::parse(&bytes).unwrap_err().contains("DST flag"));
        // Absurd gmtoff.
        let mut f = new_york(0);
        f.types[0].0 = i32::MAX;
        assert!(TzDatabase::parse(&f.build())
            .unwrap_err()
            .contains("24 hours"));
        // Trailing bytes after a v1 block.
        let mut bytes = new_york(0).build();
        bytes.push(0);
        assert!(TzDatabase::parse(&bytes).unwrap_err().contains("trailing"));
        // Second header magic/version mismatch.
        let mut f = new_york(b'2');
        f.footer = Some("EST5");
        let mut bytes = f.build();
        let second = HEADER_LEN + f.block(false).len();
        bytes[second] = b'X';
        assert!(TzDatabase::parse(&bytes).unwrap_err().contains("magic"));
        let mut bytes = f.build();
        bytes[second + 4] = b'3';
        assert!(TzDatabase::parse(&bytes)
            .unwrap_err()
            .contains("does not match"));
    }

    #[test]
    fn extreme_epochs_do_not_panic() {
        let mut f = new_york(b'2');
        f.footer = Some("EST5EDT,M3.2.0,M11.1.0");
        let db = TzDatabase::parse(&f.build()).unwrap();
        for epoch in [i64::MIN, i64::MIN + 1, -1, 0, i64::MAX - 1, i64::MAX] {
            let offset = db.offset_at(epoch);
            assert!(offset == -5 * 3600 || offset == -4 * 3600, "{epoch}");
            let _ = db.is_dst_at(epoch);
            let _ = db.abbreviation_at(epoch);
        }
    }

    #[test]
    fn civil_conversions_round_trip() {
        for (y, m, d) in [
            (1970, 1, 1),
            (1969, 12, 31),
            (2000, 2, 29),
            (1900, 3, 1),
            (2026, 3, 8),
            (1582, 10, 15),
            (1, 1, 1),
            (-400, 2, 29),
        ] {
            let days = days_from_civil(y, m, d);
            assert_eq!(civil_from_days(days), (y, m, d), "{y}-{m}-{d}");
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(weekday_of(0), 4); // Thursday
                                      // 2026-03-08 is a Sunday.
        assert_eq!(weekday_of(days_from_civil(2026, 3, 8)), 0);
    }

    #[test]
    fn load_refusals_and_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-tzdb-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cleanup = |dir: &Path| {
            let _ = std::fs::remove_dir_all(dir);
        };

        // Missing file.
        assert!(TzDatabase::load(&dir.join("nope")).is_err());
        // Directory.
        assert!(TzDatabase::load(&dir)
            .unwrap_err()
            .contains("not a regular file"));
        // Regular file round-trips.
        let zone = dir.join("New_York");
        std::fs::write(&zone, new_york(b'2').build()).unwrap();
        let db = TzDatabase::load(&zone).unwrap();
        assert_eq!(db.offset_at(JUL_2026), -4 * 3600);
        // Symlink refused even though the target is a valid zone.
        #[cfg(unix)]
        {
            let link = dir.join("localtime");
            std::os::unix::fs::symlink(&zone, &link).unwrap();
            assert!(TzDatabase::load(&link).unwrap_err().contains("symlink"));
        }
        // Oversized regular file refused whole.
        let big = dir.join("big");
        std::fs::write(&big, vec![0u8; (MAX_TZIF_BYTES + 1) as usize]).unwrap();
        assert!(TzDatabase::load(&big).unwrap_err().contains("exceeds"));
        // Garbage regular file: named parse error with the path.
        let junk = dir.join("junk");
        std::fs::write(&junk, b"not a tzfile at all, honestly").unwrap();
        assert!(TzDatabase::load(&junk).unwrap_err().contains("junk"));
        cleanup(&dir);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    fn v1_with_pool(pool: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 44];
        b[0..4].copy_from_slice(b"TZif");
        // typecnt = 1 at offset 36, charcnt at offset 40; all else zero.
        b[39] = 1;
        b[40..44].copy_from_slice(&(pool.len() as u32).to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // offset 0, not DST, abbrev index 0
        b.extend_from_slice(pool);
        b
    }

    #[test]
    fn proof13_tzif_abbreviation_cannot_be_empty_or_carry_spoof_chars() {
        assert!(
            TzDatabase::parse(&v1_with_pool(b"\0")).is_err(),
            "empty abbreviation accepted"
        );
        let spoof = "E\u{202e}ST\0".as_bytes();
        assert!(
            TzDatabase::parse(&v1_with_pool(spoof)).is_err(),
            "bidi abbreviation accepted"
        );
        assert!(
            TzDatabase::parse(&v1_with_pool(b"E\x01ST\0")).is_err(),
            "control abbreviation accepted"
        );
    }
}
