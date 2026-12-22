//! Embedded named-zone rules: a small, auditable subset of the IANA
//! tz database covering the zones Crabby users most commonly import,
//! with real DST transition rules (not fixed offsets pretending).
//!
//! Honest scope: this is *current* civil rules projected over the
//! years the calendar realistically shows. Historical rule changes
//! (pre-2007 US DST, wartime offsets, zones that abolished DST in a
//! specific year) are not modelled; a government changing its rules
//! needs a table update here. Zones outside the table stay
//! [`crate::datetime::TzKind::NamedUnresolved`] — preserved verbatim,
//! never silently converted with a guessed offset.
//!
//! Transition instants follow the published rules: US/Canada zones
//! spring forward at 02:00 local standard time on the second Sunday
//! of March and fall back at 02:00 local daylight time on the first
//! Sunday of November; EU/UK at 01:00 UTC on the last Sundays of
//! March/October; Australia/New Zealand in the southern spring/autumn.

use crate::datetime::{days_in_month, Date, DateTime, Weekday};

/// Which occurrence of a weekday in a month a transition falls on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NthWeekday {
    First,
    Second,
    Third,
    Fourth,
    Last,
}

/// The clock a transition time is expressed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionBasis {
    /// 01:00 UTC for EU/UK rules.
    Utc,
    /// Wall time under the standard offset (spring-forward).
    StandardWall,
    /// Wall time under the daylight offset (fall-back).
    DaylightWall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transition {
    pub month: u32,
    pub nth: NthWeekday,
    pub weekday: Weekday,
    /// Minutes after midnight; may be 1440 (midnight ending the day).
    pub at_minutes: i64,
    pub basis: TransitionBasis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DstRule {
    pub dst_offset_minutes: i32,
    pub dst_abbr: &'static str,
    /// Standard -> daylight.
    pub start: Transition,
    /// Daylight -> standard.
    pub end: Transition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneRule {
    pub id: &'static str,
    pub std_offset_minutes: i32,
    pub std_abbr: &'static str,
    pub dst: Option<DstRule>,
}

/// The offset in force at one instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneOffset {
    pub minutes: i32,
    pub abbr: &'static str,
    pub is_dst: bool,
}

const fn tr(
    month: u32,
    nth: NthWeekday,
    weekday: Weekday,
    at_minutes: i64,
    basis: TransitionBasis,
) -> Transition {
    Transition {
        month,
        nth,
        weekday,
        at_minutes,
        basis,
    }
}

/// US/Canada: 2nd Sun Mar 02:00 std -> 1st Sun Nov 02:00 dst.
const fn us_dst(dst_offset_minutes: i32, dst_abbr: &'static str) -> Option<DstRule> {
    Some(DstRule {
        dst_offset_minutes,
        dst_abbr,
        start: tr(
            3,
            NthWeekday::Second,
            Weekday::Sun,
            120,
            TransitionBasis::StandardWall,
        ),
        end: tr(
            11,
            NthWeekday::First,
            Weekday::Sun,
            120,
            TransitionBasis::DaylightWall,
        ),
    })
}

/// EU/UK: last Sun Mar 01:00 UTC -> last Sun Oct 01:00 UTC.
const fn eu_dst(dst_offset_minutes: i32, dst_abbr: &'static str) -> Option<DstRule> {
    Some(DstRule {
        dst_offset_minutes,
        dst_abbr,
        start: tr(3, NthWeekday::Last, Weekday::Sun, 60, TransitionBasis::Utc),
        end: tr(10, NthWeekday::Last, Weekday::Sun, 60, TransitionBasis::Utc),
    })
}

/// Australia (NSW/VIC/SA): 1st Sun Oct 02:00 std -> 1st Sun Apr 03:00 dst.
const fn au_dst(dst_offset_minutes: i32, dst_abbr: &'static str) -> Option<DstRule> {
    Some(DstRule {
        dst_offset_minutes,
        dst_abbr,
        start: tr(
            10,
            NthWeekday::First,
            Weekday::Sun,
            120,
            TransitionBasis::StandardWall,
        ),
        end: tr(
            4,
            NthWeekday::First,
            Weekday::Sun,
            180,
            TransitionBasis::DaylightWall,
        ),
    })
}

/// New Zealand: last Sun Sep 02:00 std -> 1st Sun Apr 03:00 dst.
const fn nz_dst(dst_offset_minutes: i32, dst_abbr: &'static str) -> Option<DstRule> {
    Some(DstRule {
        dst_offset_minutes,
        dst_abbr,
        start: tr(
            9,
            NthWeekday::Last,
            Weekday::Sun,
            120,
            TransitionBasis::StandardWall,
        ),
        end: tr(
            4,
            NthWeekday::First,
            Weekday::Sun,
            180,
            TransitionBasis::DaylightWall,
        ),
    })
}

/// Chatham Islands: NZ-shaped dates but the clock changes at
/// 02:45 standard / 03:45 daylight (the +12:45 base offset),
/// not 02:00/03:00 like the mainland.
const fn chatham_dst() -> Option<DstRule> {
    Some(DstRule {
        dst_offset_minutes: 825,
        dst_abbr: "CHADT",
        start: tr(
            9,
            NthWeekday::Last,
            Weekday::Sun,
            165,
            TransitionBasis::StandardWall,
        ),
        end: tr(
            4,
            NthWeekday::First,
            Weekday::Sun,
            225,
            TransitionBasis::DaylightWall,
        ),
    })
}

/// Lord Howe Island: the world's only half-hour DST shift.
/// 1st Sun Oct 02:00 std (+10:30) -> 1st Sun Apr 01:30 dst (+11).
const fn lord_howe_dst() -> Option<DstRule> {
    Some(DstRule {
        dst_offset_minutes: 660,
        dst_abbr: "LHDT",
        start: tr(
            10,
            NthWeekday::First,
            Weekday::Sun,
            120,
            TransitionBasis::StandardWall,
        ),
        end: tr(
            4,
            NthWeekday::First,
            Weekday::Sun,
            90,
            TransitionBasis::DaylightWall,
        ),
    })
}

const fn fixed(id: &'static str, minutes: i32, abbr: &'static str) -> ZoneRule {
    ZoneRule {
        id,
        std_offset_minutes: minutes,
        std_abbr: abbr,
        dst: None,
    }
}

const fn zoned(
    id: &'static str,
    std_minutes: i32,
    std_abbr: &'static str,
    dst: Option<DstRule>,
) -> ZoneRule {
    ZoneRule {
        id,
        std_offset_minutes: std_minutes,
        std_abbr,
        dst,
    }
}

static ZONES: &[ZoneRule] = &[
    // North America
    zoned("America/New_York", -300, "EST", us_dst(-240, "EDT")),
    zoned("America/Toronto", -300, "EST", us_dst(-240, "EDT")),
    zoned("America/Chicago", -360, "CST", us_dst(-300, "CDT")),
    zoned("America/Winnipeg", -360, "CST", us_dst(-300, "CDT")),
    zoned("America/Denver", -420, "MST", us_dst(-360, "MDT")),
    zoned("America/Edmonton", -420, "MST", us_dst(-360, "MDT")),
    fixed("America/Phoenix", -420, "MST"),
    zoned("America/Los_Angeles", -480, "PST", us_dst(-420, "PDT")),
    zoned("America/Vancouver", -480, "PST", us_dst(-420, "PDT")),
    zoned("America/Anchorage", -540, "AKST", us_dst(-480, "AKDT")),
    fixed("Pacific/Honolulu", -600, "HST"),
    zoned("America/St_Johns", -210, "NST", us_dst(-150, "NDT")),
    zoned("Atlantic/Bermuda", -240, "AST", us_dst(-180, "ADT")),
    // Mexico abolished DST in 2022; Sao Paulo in 2019.
    fixed("America/Mexico_City", -360, "CST"),
    fixed("America/Sao_Paulo", -180, "BRT"),
    fixed("America/Bogota", -300, "COT"),
    fixed("America/Lima", -300, "PET"),
    // Paraguay adopted permanent -03 in Oct 2024; Magallanes has
    // kept -03 year-round since 2017. Marquesas is a half-hour
    // zone west of UTC.
    fixed("America/Asuncion", -180, "-03"),
    fixed("America/Punta_Arenas", -180, "-03"),
    fixed("Pacific/Marquesas", -570, "MART"),
    fixed("Pacific/Niue", -660, "NUT"),
    // Europe / Africa
    zoned("Europe/London", 0, "GMT", eu_dst(60, "BST")),
    zoned("Europe/Dublin", 0, "GMT", eu_dst(60, "IST")),
    zoned("Europe/Lisbon", 0, "WET", eu_dst(60, "WEST")),
    zoned("Europe/Paris", 60, "CET", eu_dst(120, "CEST")),
    zoned("Europe/Berlin", 60, "CET", eu_dst(120, "CEST")),
    zoned("Europe/Madrid", 60, "CET", eu_dst(120, "CEST")),
    zoned("Europe/Rome", 60, "CET", eu_dst(120, "CEST")),
    zoned("Europe/Amsterdam", 60, "CET", eu_dst(120, "CEST")),
    zoned("Europe/Stockholm", 60, "CET", eu_dst(120, "CEST")),
    zoned("Europe/Warsaw", 60, "CET", eu_dst(120, "CEST")),
    zoned("Europe/Athens", 120, "EET", eu_dst(180, "EEST")),
    zoned("Europe/Helsinki", 120, "EET", eu_dst(180, "EEST")),
    zoned("Europe/Bucharest", 120, "EET", eu_dst(180, "EEST")),
    fixed("Europe/Istanbul", 180, "TRT"),
    fixed("Europe/Moscow", 180, "MSK"),
    fixed("Africa/Lagos", 60, "WAT"),
    fixed("Africa/Johannesburg", 120, "SAST"),
    fixed("Africa/Nairobi", 180, "EAT"),
    // Middle East / Asia
    fixed("Asia/Dubai", 240, "GST"),
    // Iran abolished DST in 2022 (+03:30 year-round). Kabul,
    // Kolkata, Yangon and Kathmandu are the half/quarter-hour
    // offsets a JSCalendar/VTIMEZONE corpus must not round away;
    // Pyongyang returned to +08:30 in 2018.
    fixed("Asia/Tehran", 210, "IRST"),
    fixed("Asia/Kabul", 270, "AFT"),
    fixed("Asia/Karachi", 300, "PKT"),
    fixed("Asia/Kolkata", 330, "IST"),
    fixed("Asia/Kathmandu", 345, "NPT"),
    fixed("Asia/Dhaka", 360, "BST"),
    fixed("Asia/Yangon", 390, "MMT"),
    fixed("Asia/Pyongyang", 510, "KST"),
    fixed("Asia/Bangkok", 420, "ICT"),
    fixed("Asia/Jakarta", 420, "WIB"),
    fixed("Asia/Singapore", 480, "SGT"),
    fixed("Asia/Shanghai", 480, "CST"),
    fixed("Asia/Hong_Kong", 480, "HKT"),
    fixed("Asia/Taipei", 480, "CST"),
    fixed("Asia/Manila", 480, "PHT"),
    fixed("Asia/Tokyo", 540, "JST"),
    fixed("Asia/Seoul", 540, "KST"),
    // Oceania
    fixed("Australia/Perth", 480, "AWST"),
    // Eucla's unofficial-but-IANA-listed +08:45.
    fixed("Australia/Eucla", 525, "ACWST"),
    zoned("Australia/Adelaide", 570, "ACST", au_dst(630, "ACDT")),
    fixed("Australia/Brisbane", 600, "AEST"),
    zoned("Australia/Lord_Howe", 630, "LHST", lord_howe_dst()),
    zoned("Australia/Sydney", 600, "AEST", au_dst(660, "AEDT")),
    zoned("Australia/Melbourne", 600, "AEST", au_dst(660, "AEDT")),
    zoned("Australia/Hobart", 600, "AEST", au_dst(660, "AEDT")),
    // Norfolk Island adopted DST (+11 -> +12, Sydney-shaped
    // dates) in 2019; Samoa abolished it in 2021 (+13 fixed);
    // Kiritimati is the +14 extreme.
    zoned("Pacific/Norfolk", 660, "NFT", au_dst(720, "NFDT")),
    zoned("Pacific/Auckland", 720, "NZST", nz_dst(780, "NZDT")),
    zoned("Pacific/Chatham", 765, "CHAST", chatham_dst()),
    fixed("Pacific/Apia", 780, "WSST"),
    fixed("Pacific/Kiritimati", 840, "LINT"),
];

/// Common aliases / legacy names -> canonical id in the table.
static ALIASES: &[(&str, &str)] = &[
    ("US/Eastern", "America/New_York"),
    ("US/Central", "America/Chicago"),
    ("US/Mountain", "America/Denver"),
    ("US/Pacific", "America/Los_Angeles"),
    ("US/Alaska", "America/Anchorage"),
    ("US/Hawaii", "Pacific/Honolulu"),
    ("Canada/Eastern", "America/Toronto"),
    ("Canada/Central", "America/Winnipeg"),
    ("Canada/Mountain", "America/Edmonton"),
    ("Canada/Pacific", "America/Vancouver"),
    ("Asia/Calcutta", "Asia/Kolkata"),
    ("Asia/Katmandu", "Asia/Kathmandu"),
    ("Asia/Rangoon", "Asia/Yangon"),
    ("Asia/Saigon", "Asia/Bangkok"),
    ("Australia/ACT", "Australia/Sydney"),
    ("Australia/NSW", "Australia/Sydney"),
    ("Australia/Victoria", "Australia/Melbourne"),
    ("Australia/Queensland", "Australia/Brisbane"),
    ("Australia/West", "Australia/Perth"),
    ("NZ", "Pacific/Auckland"),
    ("Europe/Kiev", "Europe/Bucharest"), // EET/EEST rules; Kyiv kept DST schedule
    ("Europe/Kyiv", "Europe/Bucharest"),
    // NOTE: "GMT" / "Etc/GMT" are deliberately NOT aliases for
    // Europe/London: GMT never observes DST, London does.
    // `TimeZone::named` resolves the whole Etc/GMT family as
    // fixed offsets (with IANA's inverted sign).
    // Windows TZIDs (Outlook ICS without a VTIMEZONE, Microsoft
    // Graph): mapped to the IANA zone with the same current
    // rules. Only names whose target is in the embedded table
    // are listed; the rest stay honestly unresolved rather
    // than borrowing a near-but-wrong zone's DST.
    ("Eastern Standard Time", "America/New_York"),
    ("US Eastern Standard Time", "America/New_York"), // Indianapolis: same rules since 2006
    ("Central Standard Time", "America/Chicago"),
    ("Mountain Standard Time", "America/Denver"),
    ("US Mountain Standard Time", "America/Phoenix"),
    ("Pacific Standard Time", "America/Los_Angeles"),
    ("Alaskan Standard Time", "America/Anchorage"),
    ("Hawaiian Standard Time", "Pacific/Honolulu"),
    ("Atlantic Standard Time", "Atlantic/Bermuda"),
    ("Newfoundland Standard Time", "America/St_Johns"),
    ("Central Standard Time (Mexico)", "America/Mexico_City"),
    ("E. South America Standard Time", "America/Sao_Paulo"),
    ("SA Pacific Standard Time", "America/Bogota"),
    ("SA Western Standard Time", "America/Lima"),
    ("Paraguay Standard Time", "America/Asuncion"),
    ("Magallanes Standard Time", "America/Punta_Arenas"),
    ("GMT Standard Time", "Europe/London"), // Windows name for London/Dublin rules
    ("Greenwich Standard Time", "Europe/Lisbon"),
    ("W. Europe Standard Time", "Europe/Berlin"),
    ("Central Europe Standard Time", "Europe/Warsaw"),
    ("Romance Standard Time", "Europe/Paris"),
    ("Central European Standard Time", "Europe/Warsaw"),
    ("E. Europe Standard Time", "Europe/Bucharest"),
    ("GTB Standard Time", "Europe/Bucharest"),
    ("FLE Standard Time", "Europe/Helsinki"),
    ("Turkey Standard Time", "Europe/Istanbul"),
    ("Russian Standard Time", "Europe/Moscow"),
    ("South Africa Standard Time", "Africa/Johannesburg"),
    ("W. Central Africa Standard Time", "Africa/Lagos"),
    ("E. Africa Standard Time", "Africa/Nairobi"),
    ("Arabian Standard Time", "Asia/Dubai"),
    ("Iran Standard Time", "Asia/Tehran"),
    ("Afghanistan Standard Time", "Asia/Kabul"),
    ("Pakistan Standard Time", "Asia/Karachi"),
    ("India Standard Time", "Asia/Kolkata"),
    ("Nepal Standard Time", "Asia/Kathmandu"),
    ("Bangladesh Standard Time", "Asia/Dhaka"),
    ("Myanmar Standard Time", "Asia/Yangon"),
    ("SE Asia Standard Time", "Asia/Bangkok"),
    ("Singapore Standard Time", "Asia/Singapore"),
    ("China Standard Time", "Asia/Shanghai"),
    ("Taipei Standard Time", "Asia/Taipei"),
    ("Korea Standard Time", "Asia/Seoul"),
    ("Tokyo Standard Time", "Asia/Tokyo"),
    ("W. Australia Standard Time", "Australia/Perth"),
    ("AUS Central Standard Time", "Australia/Adelaide"),
    ("E. Australia Standard Time", "Australia/Brisbane"),
    ("AUS Eastern Standard Time", "Australia/Sydney"),
    ("Tasmania Standard Time", "Australia/Hobart"),
    ("Lord Howe Standard Time", "Australia/Lord_Howe"),
    ("New Zealand Standard Time", "Pacific/Auckland"),
    ("Chatham Islands Standard Time", "Pacific/Chatham"),
    ("Samoa Standard Time", "Pacific/Apia"),
    ("Line Islands Standard Time", "Pacific/Kiritimati"),
    ("Norfolk Standard Time", "Pacific/Norfolk"),
];

/// Look up a named zone (canonical id or known alias).
pub fn zone_rule(id: &str) -> Option<&'static ZoneRule> {
    let canonical = ALIASES
        .iter()
        .find(|(a, _)| *a == id)
        .map(|(_, c)| *c)
        .unwrap_or(id);
    ZONES.iter().find(|z| z.id == canonical)
}

/// Every canonical zone id with embedded rules, table order.
pub fn known_zone_ids() -> Vec<&'static str> {
    ZONES.iter().map(|z| z.id).collect()
}

fn transition_date(year: i32, t: &Transition) -> Date {
    let first = Date::new(year, t.month, 1).expect("valid month");
    let delta = (t.weekday.index() - first.weekday().index()).rem_euclid(7);
    let first_occurrence = 1 + delta as u32;
    let day = match t.nth {
        NthWeekday::First => first_occurrence,
        NthWeekday::Second => first_occurrence + 7,
        NthWeekday::Third => first_occurrence + 14,
        NthWeekday::Fourth => first_occurrence + 21,
        NthWeekday::Last => {
            let mut d = first_occurrence;
            while d + 7 <= days_in_month(year, t.month) {
                d += 7;
            }
            d
        }
    };
    Date::new(year, t.month, day).expect("nth weekday exists")
}

/// UTC instant of one transition in `year`, and the offset in force
/// immediately after it.
fn transition_utc(
    rule: &ZoneRule,
    dst: &DstRule,
    t: &Transition,
    year: i32,
    to_dst: bool,
) -> DateTime {
    let date = transition_date(year, t);
    let wall = DateTime::midnight(date).add_minutes(t.at_minutes);
    let basis_offset = match t.basis {
        TransitionBasis::Utc => 0,
        TransitionBasis::StandardWall => rule.std_offset_minutes,
        TransitionBasis::DaylightWall => dst.dst_offset_minutes,
    };
    let _ = to_dst;
    wall.add_minutes(-(basis_offset as i64))
}

/// Both transitions of `year` as `(utc_instant, offset_after)`,
/// sorted by instant. Empty for fixed zones.
pub fn transitions_for_year(id: &str, year: i32) -> Vec<(DateTime, ZoneOffset)> {
    let Some(rule) = zone_rule(id) else {
        return Vec::new();
    };
    let Some(dst) = &rule.dst else {
        return Vec::new();
    };
    let mut out = vec![
        (
            transition_utc(rule, dst, &dst.start, year, true),
            ZoneOffset {
                minutes: dst.dst_offset_minutes,
                abbr: dst.dst_abbr,
                is_dst: true,
            },
        ),
        (
            transition_utc(rule, dst, &dst.end, year, false),
            ZoneOffset {
                minutes: rule.std_offset_minutes,
                abbr: rule.std_abbr,
                is_dst: false,
            },
        ),
    ];
    out.sort_by_key(|(at, _)| *at);
    out
}

/// Offset in force in zone `id` at UTC instant `utc`.
pub fn offset_at_utc(id: &str, utc: DateTime) -> Option<ZoneOffset> {
    let rule = zone_rule(id)?;
    let std = ZoneOffset {
        minutes: rule.std_offset_minutes,
        abbr: rule.std_abbr,
        is_dst: false,
    };
    if rule.dst.is_none() {
        return Some(std);
    }
    // Southern-hemisphere DST spans the year boundary, so look at a
    // window of transitions and take the last one at or before `utc`.
    let mut current = std;
    let mut best: Option<DateTime> = None;
    for year in (utc.date.year - 2)..=(utc.date.year + 1) {
        for (at, after) in transitions_for_year(rule.id, year) {
            if at <= utc && best.is_none_or(|b| at >= b) {
                best = Some(at);
                current = after;
            }
        }
    }
    Some(current)
}

/// How a wall-clock time maps into a named zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WallResolution {
    /// Exactly one UTC instant.
    Unique { utc: DateTime, offset: ZoneOffset },
    /// Fall-back overlap: the wall time happens twice. `earlier` is
    /// the daylight occurrence, `later` the standard one.
    Ambiguous {
        earlier_utc: DateTime,
        later_utc: DateTime,
    },
    /// Spring-forward gap: the wall time never happens.
    /// `shifted_utc` is the instant the same wall time would have
    /// had under the pre-transition offset (i.e. shifted forward
    /// past the gap when displayed back in the zone).
    Gap { shifted_utc: DateTime },
}

impl WallResolution {
    /// The UTC instant to use when a single answer is required:
    /// ambiguous resolves to the earlier (daylight) occurrence,
    /// gap resolves shifted forward past the gap. Callers that
    /// care can match on the variant instead.
    pub fn utc(self) -> DateTime {
        match self {
            WallResolution::Unique { utc, .. } => utc,
            WallResolution::Ambiguous { earlier_utc, .. } => earlier_utc,
            WallResolution::Gap { shifted_utc } => shifted_utc,
        }
    }
}

/// Resolve a wall time in zone `id`.
pub fn resolve_wall(id: &str, wall: DateTime) -> Option<WallResolution> {
    let rule = zone_rule(id)?;
    let mut candidates: Vec<(DateTime, ZoneOffset)> = Vec::new();
    let mut offsets = vec![ZoneOffset {
        minutes: rule.std_offset_minutes,
        abbr: rule.std_abbr,
        is_dst: false,
    }];
    if let Some(dst) = &rule.dst {
        offsets.push(ZoneOffset {
            minutes: dst.dst_offset_minutes,
            abbr: dst.dst_abbr,
            is_dst: true,
        });
    }
    for off in offsets {
        let utc = wall.add_minutes(-(off.minutes as i64));
        if offset_at_utc(rule.id, utc) == Some(off) {
            candidates.push((utc, off));
        }
    }
    candidates.sort_by_key(|(utc, _)| *utc);
    candidates.dedup_by_key(|(utc, _)| *utc);
    Some(match candidates.len() {
        1 => WallResolution::Unique {
            utc: candidates[0].0,
            offset: candidates[0].1,
        },
        2 => WallResolution::Ambiguous {
            earlier_utc: candidates[0].0,
            later_utc: candidates[1].0,
        },
        _ => {
            // Gap: pre-transition offset is the smaller candidate
            // offset in spring (clocks jump forward). Shifting by
            // the standard offset lands after the gap for northern
            // and southern spring-forwards alike.
            let shifted = wall.add_minutes(-(rule.std_offset_minutes as i64));
            WallResolution::Gap {
                shifted_utc: shifted,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime {
        DateTime::at(Date::new(y, mo, d).unwrap(), h, mi)
    }

    #[test]
    fn new_york_dst_2026() {
        // EST in winter, EDT in summer.
        assert_eq!(
            offset_at_utc("America/New_York", dt(2026, 1, 15, 12, 0))
                .unwrap()
                .abbr,
            "EST"
        );
        assert_eq!(
            offset_at_utc("America/New_York", dt(2026, 7, 15, 12, 0))
                .unwrap()
                .minutes,
            -240
        );
        // Spring forward 2026: Sun Mar 8, 02:00 EST = 07:00 UTC.
        let tr = transitions_for_year("America/New_York", 2026);
        assert_eq!(tr[0].0.iso(), "2026-03-08 07:00");
        assert_eq!(tr[0].1.abbr, "EDT");
        // Fall back: Sun Nov 1, 02:00 EDT = 06:00 UTC.
        assert_eq!(tr[1].0.iso(), "2026-11-01 06:00");
        assert_eq!(tr[1].1.abbr, "EST");
        // Wall conversions either side.
        match resolve_wall("America/New_York", dt(2026, 7, 15, 9, 0)).unwrap() {
            WallResolution::Unique { utc, offset } => {
                assert_eq!(utc.iso(), "2026-07-15 13:00");
                assert_eq!(offset.abbr, "EDT");
            }
            other => panic!("expected unique, got {other:?}"),
        }
        assert_eq!(
            resolve_wall("America/New_York", dt(2026, 1, 15, 9, 0))
                .unwrap()
                .utc()
                .iso(),
            "2026-01-15 14:00"
        );
    }

    #[test]
    fn gap_and_ambiguous() {
        // 2026-03-08 02:30 never happens in New York.
        match resolve_wall("America/New_York", dt(2026, 3, 8, 2, 30)).unwrap() {
            WallResolution::Gap { shifted_utc } => {
                // 02:30 EST would be 07:30 UTC = 03:30 EDT displayed.
                assert_eq!(shifted_utc.iso(), "2026-03-08 07:30");
            }
            other => panic!("expected gap, got {other:?}"),
        }
        // 2026-11-01 01:30 happens twice.
        match resolve_wall("America/New_York", dt(2026, 11, 1, 1, 30)).unwrap() {
            WallResolution::Ambiguous {
                earlier_utc,
                later_utc,
            } => {
                assert_eq!(earlier_utc.iso(), "2026-11-01 05:30"); // EDT
                assert_eq!(later_utc.iso(), "2026-11-01 06:30"); // EST
            }
            other => panic!("expected ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn europe_and_fixed_and_aliases() {
        // London: BST from last Sun Mar 01:00 UTC (Mar 29 2026).
        let tr = transitions_for_year("Europe/London", 2026);
        assert_eq!(tr[0].0.iso(), "2026-03-29 01:00");
        assert_eq!(tr[1].0.iso(), "2026-10-25 01:00");
        assert_eq!(
            offset_at_utc("Europe/Berlin", dt(2026, 7, 1, 0, 0))
                .unwrap()
                .minutes,
            120
        );
        // Kolkata fixed +05:30 year-round; alias resolves canonically.
        assert_eq!(zone_rule("Asia/Calcutta").unwrap().id, "Asia/Kolkata");
        assert_eq!(
            resolve_wall("Asia/Kolkata", dt(2026, 12, 15, 9, 0))
                .unwrap()
                .utc()
                .iso(),
            "2026-12-15 03:30"
        );
        assert!(transitions_for_year("Asia/Kolkata", 2026).is_empty());
        // Phoenix never springs forward, unlike Denver.
        assert_eq!(
            offset_at_utc("America/Phoenix", dt(2026, 7, 1, 0, 0))
                .unwrap()
                .minutes,
            -420
        );
        assert_eq!(
            offset_at_utc("America/Denver", dt(2026, 7, 1, 0, 0))
                .unwrap()
                .minutes,
            -360
        );
    }

    #[test]
    fn southern_hemisphere() {
        // Sydney is on AEDT (+11) in January, AEST (+10) in July.
        assert_eq!(
            offset_at_utc("Australia/Sydney", dt(2026, 1, 15, 0, 0))
                .unwrap()
                .abbr,
            "AEDT"
        );
        assert_eq!(
            offset_at_utc("Australia/Sydney", dt(2026, 7, 15, 0, 0))
                .unwrap()
                .minutes,
            600
        );
        // DST ends 1st Sun Apr 03:00 AEDT = Apr 4 16:00 UTC 2026.
        let tr = transitions_for_year("Australia/Sydney", 2026);
        assert_eq!(tr[0].0.iso(), "2026-04-04 16:00");
        assert_eq!(tr[0].1.abbr, "AEST");
        // Starts 1st Sun Oct 02:00 AEST = Oct 3 16:00 UTC.
        assert_eq!(tr[1].0.iso(), "2026-10-03 16:00");
        // Auckland +13 in January.
        assert_eq!(
            offset_at_utc("Pacific/Auckland", dt(2026, 1, 15, 0, 0))
                .unwrap()
                .minutes,
            780
        );
        // Half-hour zone with DST.
        assert_eq!(
            offset_at_utc("America/St_Johns", dt(2026, 7, 15, 0, 0))
                .unwrap()
                .minutes,
            -150
        );
    }

    #[test]
    fn unknown_zone_is_none_not_guessed() {
        assert!(zone_rule("Mars/Olympus_Mons").is_none());
        assert!(offset_at_utc("Custom/Zone", dt(2026, 1, 1, 0, 0)).is_none());
        assert!(resolve_wall("Custom/Zone", dt(2026, 1, 1, 0, 0)).is_none());
        assert!(known_zone_ids().len() >= 50);
    }
}
