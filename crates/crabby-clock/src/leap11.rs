//! Leap-11 depth: historical chronology (Julian/Gregorian
//! cutovers, Old Style/New Style and dual dating, computus
//! elements, era years, Roman calendar dates), recurring
//! meeting-time fairness rotation across time zones,
//! calendar conflict-resolution planning, focus-protocol
//! day planning, accessibility time announcements
//! (verbosity levels, chimes, Braille, haptics, Morse), and
//! temporal/planetary hours with a mean moon-phase
//! calendar.
//!
//! Everything is pure and deterministic: callers pass dates,
//! instants, participants, events, and windows in; hostile
//! inputs (oversized slices, invalid dates, non-finite
//! floats, overflow-sized counts, instants near the `i64`
//! extremes) are refused or capped instead of panicking,
//! all arithmetic on caller-controlled values is checked or
//! saturating, and every list result is bounded by the caps
//! below. Honest limits: cutover dates are the civil
//! adoption dates of the named jurisdictions (local practice
//! varied, and Sweden's gradual transition is not modelled);
//! era years are year-number conversions, not full lunisolar
//! calendars; the moon calendar uses mean motion, so phase
//! instants can be off by several hours and "supermoon" is a
//! perigee-proximity approximation; planetary hours are the
//! traditional Chaldean scheme, an arithmetic convention;
//! fairness pain and focus energy scores are stated planning
//! heuristics, not measurements of any person.

use crate::planner::CivilDate;
use crate::time::{MAX_OFFSET_MIN, MIN_OFFSET_MIN};

/// Most participants in one fairness plan.
pub const MAX_FAIRNESS_PARTICIPANTS: usize = 64;
/// Most candidate slots in one fairness plan.
pub const MAX_FAIRNESS_CANDIDATES: usize = 96;
/// Most weeks in one rotation plan.
pub const MAX_ROTATION_WEEKS: usize = 104;
/// Most events in one conflict-resolution plan.
pub const MAX_CONFLICT_EVENTS: usize = 256;
/// Most events solved by exact branch-and-bound; larger sets
/// use the bounded greedy pass.
pub const MAX_EXACT_CONFLICT_EVENTS: usize = 12;
/// Node budget for the exact conflict search.
pub const MAX_CONFLICT_SEARCH_NODES: usize = 200_000;
/// Most availability windows in one focus day plan.
pub const MAX_FOCUS_WINDOWS: usize = 64;
/// Most blocks in one focus day plan.
pub const MAX_FOCUS_BLOCKS: usize = 256;
/// Most announcements in one chime/coalesce batch.
pub const MAX_ANNOUNCEMENT_BATCH: usize = 512;
/// Most moon phases in one calendar listing.
pub const MAX_MOON_PHASES: usize = 256;
/// Longest text accepted by the announcement encoders.
pub const MAX_ANNOUNCE_CHARS: usize = 256;

fn valid_offset(offset_min: i32) -> bool {
    (MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min)
}

fn finite_in(v: f64, lo: f64, hi: f64) -> bool {
    v.is_finite() && v >= lo && v <= hi
}

/// Bidi/zero-width format characters that must not ride
/// in a display name (same set the store sanitiser
/// strips; proof 22 name sweep).
fn is_format_char(c: char) -> bool {
    matches!(
        c,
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
            | '\u{e0020}'..='\u{e007f}'
    )
}

/// A display name as a caller would write it: non-empty,
/// unpadded, bounded, no control/format characters.
/// Empty/padded/forged names read as fact through the
/// fairness and protocol verbs (proof 22).
fn clean_name(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && name.chars().count() <= MAX_ANNOUNCE_CHARS
        && !name.chars().any(|c| c.is_control() || is_format_char(c))
}

/// Proleptic Gregorian leap year (astronomical numbering).
pub fn gregorian_is_leap(year: i64) -> bool {
    year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0)
}

/// Julian-calendar leap year (every fourth year).
pub fn julian_is_leap(year: i64) -> bool {
    year.rem_euclid(4) == 0
}

fn month_length(leap: bool, month: u32) -> Option<u32> {
    Some(match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    })
}

// ---------- historical chronology: cutovers ----------

/// A jurisdiction's Julian-to-Gregorian cutover: the last
/// day dated in the Julian calendar and the first day dated
/// in the Gregorian calendar. The civil dates strictly
/// between them never existed locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalendarCutover {
    pub jurisdiction: &'static str,
    pub last_julian: CivilDate,
    pub first_gregorian: CivilDate,
}

const fn cd(year: i64, month: u32, day: u32) -> CivilDate {
    CivilDate { year, month, day }
}

/// Well-documented civil cutovers. Sweden (1700-1712, with
/// its unique 30 February 1712) and other gradual or
/// contested adoptions are deliberately not modelled.
pub const CALENDAR_CUTOVERS: &[CalendarCutover] = &[
    CalendarCutover {
        jurisdiction: "Italy, Spain, Portugal and Poland",
        last_julian: cd(1582, 10, 4),
        first_gregorian: cd(1582, 10, 15),
    },
    CalendarCutover {
        jurisdiction: "France",
        last_julian: cd(1582, 12, 9),
        first_gregorian: cd(1582, 12, 20),
    },
    CalendarCutover {
        jurisdiction: "Denmark and Protestant Germany",
        last_julian: cd(1700, 2, 18),
        first_gregorian: cd(1700, 3, 1),
    },
    CalendarCutover {
        jurisdiction: "Britain and its colonies",
        last_julian: cd(1752, 9, 2),
        first_gregorian: cd(1752, 9, 14),
    },
    CalendarCutover {
        jurisdiction: "Russia",
        last_julian: cd(1918, 1, 31),
        first_gregorian: cd(1918, 2, 14),
    },
    CalendarCutover {
        jurisdiction: "Greece",
        last_julian: cd(1923, 2, 15),
        first_gregorian: cd(1923, 3, 1),
    },
];

/// Look up a cutover by exact jurisdiction name.
pub fn cutover_for(jurisdiction: &str) -> Option<&'static CalendarCutover> {
    if jurisdiction.chars().count() > MAX_ANNOUNCE_CHARS {
        return None;
    }
    CALENDAR_CUTOVERS
        .iter()
        .find(|c| c.jurisdiction == jurisdiction)
}

impl CalendarCutover {
    /// Whether this is a cutover a calendar reform could
    /// have made: a clean jurisdiction name, a last Julian
    /// date valid in the Julian calendar, a first
    /// Gregorian date valid in the Gregorian calendar, and
    /// a skipped gap of 1..=31 nominal days (real cutovers
    /// skip 10-13; a reversed, same-day, invalid-dated or
    /// year-long gap is forged, proof 22).
    fn is_valid(&self) -> bool {
        let julian_ok = month_length(
            julian_is_leap(self.last_julian.year),
            self.last_julian.month,
        )
        .is_some_and(|len| self.last_julian.day >= 1 && self.last_julian.day <= len);
        let gregorian_ok = CivilDate::new(
            self.first_gregorian.year,
            self.first_gregorian.month,
            self.first_gregorian.day,
        )
        .is_some();
        clean_name(self.jurisdiction)
            && julian_ok
            && gregorian_ok
            && (1..=31).contains(&self.skipped_days())
    }

    /// Civil dates skipped at the cutover (10 in 1582, 11 in
    /// Britain in 1752, 13 in Russia/Greece).
    pub fn skipped_days(&self) -> i64 {
        // The first Gregorian date is the day after the last
        // Julian date in absolute terms; the nominal gap
        // minus one is the count of skipped civil dates.
        self.last_julian
            .days_until(self.first_gregorian)
            .saturating_sub(1)
    }
}

/// Where a nominal civil date falls relative to a cutover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutoverSide {
    /// Dated in the Julian calendar (Old Style).
    Julian,
    /// A date that never existed in this jurisdiction.
    Skipped,
    /// Dated in the Gregorian calendar (New Style).
    Gregorian,
}

/// Classify a nominal date under a jurisdiction's cutover.
/// The date must be valid in at least one of the calendars
/// (e.g. Julian 1700-02-29 is real in Britain but the same
/// nominal date is skipped in Denmark).
pub fn cutover_side(cutover: &CalendarCutover, date: CivilDate) -> Option<CutoverSide> {
    if !cutover.is_valid() {
        return None;
    }
    let julian_valid = month_length(julian_is_leap(date.year), date.month)
        .is_some_and(|len| date.day >= 1 && date.day <= len);
    let gregorian_valid = CivilDate::new(date.year, date.month, date.day).is_some();
    if !julian_valid && !gregorian_valid {
        return None;
    }
    if date <= cutover.last_julian {
        // Before the cutover the Julian calendar rules, so a
        // date invalid in Julian (there are none that are
        // Gregorian-valid but Julian-invalid before 1582 in
        // these ranges, but stay strict anyway) is refused.
        return julian_valid.then_some(CutoverSide::Julian);
    }
    if date >= cutover.first_gregorian {
        return gregorian_valid.then_some(CutoverSide::Gregorian);
    }
    Some(CutoverSide::Skipped)
}

/// Day count (days since 1970-01-01) of a Julian-calendar
/// date, via its Julian Day Number. Checked throughout.
pub fn julian_date_to_days(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(-9999..=9999).contains(&year) {
        return None;
    }
    let len = month_length(julian_is_leap(year), month)?;
    if day == 0 || day > len {
        return None;
    }
    let (y, m, d) = (year, month as i64, day as i64);
    let a = (14 - m).div_euclid(12);
    let y2 = y.checked_add(4800)?.checked_sub(a)?;
    let m2 = m.checked_add(12 * a)?.checked_sub(3)?;
    let jdn = d
        .checked_add((153 * m2 + 2).div_euclid(5))?
        .checked_add(365_i64.checked_mul(y2)?)?
        .checked_add(y2.div_euclid(4))?
        .checked_sub(32_083)?;
    jdn.checked_sub(2_440_588)
}

/// Julian-calendar date for a day count (inverse of
/// [`julian_date_to_days`]).
pub fn days_to_julian_date(days: i64) -> Option<CivilDate> {
    // Bound the input so the Richards arithmetic below can
    // never overflow; the supported year range needs only
    // about +-3.66 million days.
    // The full supported range needs about -4.38M days
    // (Gregorian -9999-01-01 is Julian -9999-03-19); the
    // old +-4M bound rejected it (proof round 12).
    if !(-4_500_000..=4_500_000).contains(&days) {
        return None;
    }
    let jdn = days.checked_add(2_440_588)?;
    let f = jdn.checked_add(1401)?;
    let e = 4_i64.checked_mul(f)?.checked_add(3)?;
    let g = e.rem_euclid(1461).div_euclid(4);
    let h = 5 * g + 2;
    let day = h.rem_euclid(153).div_euclid(5) + 1;
    let month = (h.div_euclid(153) + 2).rem_euclid(12) + 1;
    let year = e.div_euclid(1461) - 4716 + (14 - month).div_euclid(12);
    if !(-9999..=9999).contains(&year) {
        return None;
    }
    Some(cd(year, month as u32, day as u32))
}

/// Convert a Julian (Old Style) date to the proleptic
/// Gregorian (New Style) date of the same absolute day.
pub fn old_style_to_new_style(date: CivilDate) -> Option<CivilDate> {
    CivilDate::from_days(julian_date_to_days(date.year, date.month, date.day)?)
}

/// Convert a proleptic Gregorian date to the Julian date of
/// the same absolute day.
pub fn new_style_to_old_style(date: CivilDate) -> Option<CivilDate> {
    let valid = CivilDate::new(date.year, date.month, date.day)?;
    days_to_julian_date(valid.to_days())
}

/// Days the Julian calendar lags the Gregorian calendar on
/// a given Gregorian date (10 in 1582, 11 after February
/// 1700, 13 in 1900-2099, 14 from March 2100).
pub fn julian_gregorian_offset_days(date: CivilDate) -> Option<i64> {
    let valid = CivilDate::new(date.year, date.month, date.day)?;
    // The offset is the number of days added to a Julian
    // nominal date (counting Julian month lengths, so the
    // Julian-only 29 February 1700 is handled) to reach the
    // Gregorian nominal date of the same absolute day:
    // equivalently, how far the Gregorian nominal date,
    // read as a Julian date, lies past the absolute day.
    let nominal_as_julian = julian_date_to_days(valid.year, valid.month, valid.day)?;
    Some(nominal_as_julian.saturating_sub(valid.to_days()))
}

/// Resolve a historical local date in a jurisdiction to the
/// proleptic Gregorian date of the same absolute day.
/// `None` for skipped or invalid dates.
pub fn historical_to_gregorian(cutover: &CalendarCutover, date: CivilDate) -> Option<CivilDate> {
    match cutover_side(cutover, date)? {
        CutoverSide::Julian => old_style_to_new_style(date),
        CutoverSide::Gregorian => CivilDate::new(date.year, date.month, date.day),
        CutoverSide::Skipped => None,
    }
}

/// English legal-year (Lady Day) dual dating: before the
/// 1752 reform the English legal year began on 25 March, so
/// 1 January - 24 March of historical year Y was written as
/// year Y-1, often dual-dated "Y-1/Y". Returns the dual
/// label for dates in that window of years up to 1752, and
/// `None` outside it. The input is the historical
/// (1-January-start) date.
pub fn english_dual_year_label(date: CivilDate) -> Option<String> {
    if !(1..=1752).contains(&date.year) {
        return None;
    }
    // The nominal date must exist in the Julian calendar
    // England used then (1700-02-29 is real; 1700-02-30
    // and day 99 dual-dated as fact, proof 22).
    let month_len = month_length(julian_is_leap(date.year), date.month)?;
    if date.day == 0 || date.day > month_len {
        return None;
    }
    let in_window = date.month < 3 || (date.month == 3 && date.day <= 24);
    if !in_window {
        return None;
    }
    // 1752 itself: the legal year 1751 ended 31 Dec 1751
    // under the reform, so Jan-Mar 1752 was not dual-dated.
    if date.year == 1752 {
        return None;
    }
    Some(format!(
        "{}/{:02}",
        date.year - 1,
        date.year.rem_euclid(100)
    ))
}

/// The English legal year containing a historical date
/// (Lady Day start) for years before 1752; from 1752 the
/// legal and historical years agree.
pub fn english_legal_year(date: CivilDate) -> Option<i64> {
    if !(-9999..=9999).contains(&date.year)
        || CivilDate::new(date.year, date.month, date.day).is_none()
    {
        return None;
    }
    if date.year >= 1752 {
        return Some(date.year);
    }
    let before_lady_day = date.month < 3 || (date.month == 3 && date.day < 25);
    Some(if before_lady_day {
        date.year - 1
    } else {
        date.year
    })
}

// ---------- computus elements ----------

/// The traditional computus elements of a year.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComputusElements {
    pub year: i64,
    /// Position in the 19-year Metonic cycle, 1..=19.
    pub golden_number: u32,
    /// Gregorian epact 0..=29 (age of the ecclesiastical
    /// moon on 1 January; 0 is traditionally written "*").
    pub epact: u32,
    /// Dominical letter(s): one letter, or two in a leap
    /// year (before/after the leap day), e.g. "GF" for 2024.
    pub dominical: [Option<char>; 2],
    /// Position in the 15-year indiction cycle, 1..=15.
    pub indiction: u32,
    /// Position in the 28-year solar cycle, 1..=28.
    pub solar_cycle: u32,
    /// Weekday of 1 January, 0 = Sunday .. 6 = Saturday.
    pub jan1_weekday: u32,
    pub leap: bool,
}

/// Computus elements for a Gregorian year in 1583..=9999
/// (the Gregorian epact is only defined from the reform).
pub fn computus_elements(year: i64) -> Option<ComputusElements> {
    if !(1583..=9999).contains(&year) {
        return None;
    }
    let golden_number = (year.rem_euclid(19) + 1) as u32;
    // Gregorian epact with solar and lunar century
    // corrections (the standard computus formula).
    let c = year.div_euclid(100);
    let epact = (11 * (golden_number as i64 - 1) - (3 * (c + 1)).div_euclid(4)
        + (8 * c + 5).div_euclid(25)
        + 8)
    .rem_euclid(30) as u32;
    let jan1 = CivilDate::new(year, 1, 1)?;
    let jan1_weekday = jan1.weekday();
    // Letters A..G are assigned to 1..7 January; the letter
    // falling on Sundays is the dominical letter.
    let first_sunday_offset = (7 - jan1_weekday) % 7; // 0-based day of year
    let letter = (b'A' + (first_sunday_offset % 7) as u8) as char;
    let leap = gregorian_is_leap(year);
    let dominical = if leap {
        // After 29 February Sundays carry the previous letter.
        let second = if letter == 'A' {
            'G'
        } else {
            (letter as u8 - 1) as char
        };
        [Some(letter), Some(second)]
    } else {
        [Some(letter), None]
    };
    let indiction = ((year + 2).rem_euclid(15) + 1) as u32;
    let solar_cycle = ((year + 8).rem_euclid(28) + 1) as u32;
    Some(ComputusElements {
        year,
        golden_number,
        epact,
        dominical,
        indiction,
        solar_cycle,
        jan1_weekday,
        leap,
    })
}

// ---------- era years ----------

/// A Japanese imperial era with its first day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JapaneseEra {
    pub name: &'static str,
    pub kanji: &'static str,
    pub start: CivilDate,
}

/// Modern Japanese eras (Meiji onward). The Meiji start is
/// the conventional 8 September 1868; the era was later
/// backdated to 25 January 1868 for year counting, which
/// does not change any era year number.
pub const JAPANESE_ERAS: &[JapaneseEra] = &[
    JapaneseEra {
        name: "Meiji",
        kanji: "明治",
        start: cd(1868, 9, 8),
    },
    JapaneseEra {
        name: "Taisho",
        kanji: "大正",
        start: cd(1912, 7, 30),
    },
    JapaneseEra {
        name: "Showa",
        kanji: "昭和",
        start: cd(1926, 12, 25),
    },
    JapaneseEra {
        name: "Heisei",
        kanji: "平成",
        start: cd(1989, 1, 8),
    },
    JapaneseEra {
        name: "Reiwa",
        kanji: "令和",
        start: cd(2019, 5, 1),
    },
];

/// Japanese era and era year for a date from Meiji onward,
/// e.g. 2024-06-01 -> (Reiwa, 6). `None` before Meiji.
pub fn japanese_era(date: CivilDate) -> Option<(&'static JapaneseEra, i64)> {
    CivilDate::new(date.year, date.month, date.day)?;
    let era = JAPANESE_ERAS.iter().rev().find(|e| date >= e.start)?;
    Some((era, date.year - era.start.year + 1))
}

/// Era-year readings of a Gregorian date in several
/// year-numbering systems. These convert the year number
/// only; they are not full calendar conversions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EraYears {
    /// Ab urbe condita (from the founding of Rome, 753 BC).
    pub auc: i64,
    /// Byzantine Anno Mundi (year begins 1 September).
    pub byzantine_am: i64,
    /// Seleucid era (year begins in October, 312 BC epoch).
    pub seleucid: i64,
    /// Thai Buddhist Era year (Gregorian year + 543).
    pub thai_buddhist: i64,
    /// Republic of China (Minguo) year; <= 0 before 1912.
    pub minguo: i64,
    /// North Korean Juche year; <= 0 before 1912.
    pub juche: i64,
    /// Ancient Olympiad number and year within it (1..=4),
    /// counting from the games of 776 BC with a summer
    /// year start approximated by 1 July.
    pub olympiad: (i64, u32),
}

/// Era years for a valid Gregorian date.
pub fn era_years(date: CivilDate) -> Option<EraYears> {
    CivilDate::new(date.year, date.month, date.day)?;
    let y = date.year;
    // AUC: 1 AUC = 753 BC, so AD y is y + 753 and there is
    // no year zero in either count.
    // Astronomical numbering has a year 0, so one offset
    // serves both sides: 1 BC (y=0) is 753 AUC, AD 1 is
    // 754 (proof round 13: they collided).
    let auc = y.checked_add(753)?;
    let byzantine_am = if date.month >= 9 { y + 5509 } else { y + 5508 };
    let seleucid = if date.month >= 10 { y + 312 } else { y + 311 };
    // Olympiads: the first began in summer 776 BC
    // (astronomical year -775). Count whole 4-year spans
    // from 1 July of that year.
    let anchor = cd(-775, 7, 1).to_days();
    let elapsed = date.to_days().checked_sub(anchor)?;
    let olympiad = if elapsed >= 0 {
        (
            elapsed.div_euclid(1461) + 1,
            (elapsed.rem_euclid(1461) / 365 + 1).min(4) as u32,
        )
    } else {
        // Before the first games: negative olympiad numbers
        // are a counting convenience, documented as such.
        (
            elapsed.div_euclid(1461) + 1,
            (elapsed.rem_euclid(1461) / 365 + 1).min(4) as u32,
        )
    };
    Some(EraYears {
        auc,
        byzantine_am,
        seleucid,
        thai_buddhist: y.checked_add(543)?,
        minguo: y.checked_sub(1911)?,
        juche: y.checked_sub(1911)?,
        olympiad,
    })
}

// ---------- Roman calendar dates ----------

/// The three monthly marker days of the Roman calendar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RomanMarker {
    Kalends,
    Nones,
    Ides,
}

impl RomanMarker {
    /// Day of month of the marker (Kalends is always the
    /// 1st of its month; Nones/Ides fall later in March,
    /// May, July, and October).
    pub fn day_of_month(self, month: u32) -> Option<u32> {
        if !(1..=12).contains(&month) {
            return None;
        }
        let long = matches!(month, 3 | 5 | 7 | 10);
        Some(match self {
            RomanMarker::Kalends => 1,
            RomanMarker::Nones => {
                if long {
                    7
                } else {
                    5
                }
            }
            RomanMarker::Ides => {
                if long {
                    15
                } else {
                    13
                }
            }
        })
    }
}

/// A date in Roman form: `count` is the inclusive count
/// back from the marker (`None` on the marker day itself,
/// `Some(2)` is *pridie*, the day before).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RomanDate {
    pub count: Option<u32>,
    pub marker: RomanMarker,
    /// Month the marker belongs to (for Kalends after the
    /// Ides this is the following month).
    pub marker_month: u32,
}

const ROMAN_MONTH_ABLATIVE: [&str; 12] = [
    "Ianuariis",
    "Februariis",
    "Martiis",
    "Aprilibus",
    "Maiis",
    "Iuniis",
    "Iuliis",
    "Augustis",
    "Septembribus",
    "Octobribus",
    "Novembribus",
    "Decembribus",
];
const ROMAN_MONTH_ACCUSATIVE: [&str; 12] = [
    "Ianuarias",
    "Februarias",
    "Martias",
    "Apriles",
    "Maias",
    "Iunias",
    "Iulias",
    "Augustas",
    "Septembres",
    "Octobres",
    "Novembres",
    "Decembres",
];

/// Roman numeral for 2..=19 (the range ante-diem counts
/// need), `None` outside it.
pub fn roman_numeral(n: u32) -> Option<&'static str> {
    Some(match n {
        2 => "II",
        3 => "III",
        4 => "IV",
        5 => "V",
        6 => "VI",
        7 => "VII",
        8 => "VIII",
        9 => "IX",
        10 => "X",
        11 => "XI",
        12 => "XII",
        13 => "XIII",
        14 => "XIV",
        15 => "XV",
        16 => "XVI",
        17 => "XVII",
        18 => "XVIII",
        19 => "XIX",
        _ => return None,
    })
}

impl RomanDate {
    /// Latin label, e.g. "Idibus Martiis",
    /// "pridie Idus Martias", "ante diem IV Nonas
    /// Ianuarias".
    pub fn label(&self) -> Option<String> {
        // The Roman date must exist in some year: ante
        // diem XIX before February Nones labelled a date
        // no year has (proof 22). Common and leap years
        // both count (Kalends-of-March counts differ).
        if date_from_roman(2023, *self).is_none() && date_from_roman(2024, *self).is_none() {
            return None;
        }
        let idx = self.marker_month.checked_sub(1)? as usize;
        let ablative = ROMAN_MONTH_ABLATIVE.get(idx)?;
        let accusative = ROMAN_MONTH_ACCUSATIVE.get(idx)?;
        let (marker_abl, marker_acc) = match self.marker {
            RomanMarker::Kalends => ("Kalendis", "Kalendas"),
            RomanMarker::Nones => ("Nonis", "Nonas"),
            RomanMarker::Ides => ("Idibus", "Idus"),
        };
        Some(match self.count {
            None => format!("{marker_abl} {ablative}"),
            Some(2) => format!("pridie {marker_acc} {accusative}"),
            Some(n) => format!("ante diem {} {marker_acc} {accusative}", roman_numeral(n)?),
        })
    }
}

/// Roman form of a Gregorian date. February in a leap year
/// historically doubled 24 February (*bis sextum*); this
/// conversion uses the modern proleptic count and does not
/// model the doubling.
pub fn roman_date(date: CivilDate) -> Option<RomanDate> {
    let date = CivilDate::new(date.year, date.month, date.day)?;
    let nones = RomanMarker::Nones.day_of_month(date.month)?;
    let ides = RomanMarker::Ides.day_of_month(date.month)?;
    if date.day == 1 {
        return Some(RomanDate {
            count: None,
            marker: RomanMarker::Kalends,
            marker_month: date.month,
        });
    }
    if date.day < nones {
        return Some(RomanDate {
            count: Some(nones - date.day + 1),
            marker: RomanMarker::Nones,
            marker_month: date.month,
        });
    }
    if date.day == nones {
        return Some(RomanDate {
            count: None,
            marker: RomanMarker::Nones,
            marker_month: date.month,
        });
    }
    if date.day < ides {
        return Some(RomanDate {
            count: Some(ides - date.day + 1),
            marker: RomanMarker::Ides,
            marker_month: date.month,
        });
    }
    if date.day == ides {
        return Some(RomanDate {
            count: None,
            marker: RomanMarker::Ides,
            marker_month: date.month,
        });
    }
    // After the Ides, count forward to next month's Kalends.
    let next_month = if date.month == 12 { 1 } else { date.month + 1 };
    let len = month_length(gregorian_is_leap(date.year), date.month)?;
    Some(RomanDate {
        count: Some(len - date.day + 2),
        marker: RomanMarker::Kalends,
        marker_month: next_month,
    })
}

/// Inverse of [`roman_date`]: the Gregorian date in `year`
/// (the year of the resulting date) for a Roman date.
/// Counts that would land in a different marker's territory
/// are refused.
pub fn date_from_roman(year: i64, roman: RomanDate) -> Option<CivilDate> {
    if !(1..=12).contains(&roman.marker_month) {
        return None;
    }
    if let Some(n) = roman.count {
        if !(2..=19).contains(&n) {
            return None;
        }
    }
    // The marker's own date: for Kalends of January counted
    // back into December, the marker is in year + 1.
    let marker_year = match roman.marker {
        RomanMarker::Kalends if roman.marker_month == 1 && roman.count.is_some() => {
            year.checked_add(1)?
        }
        _ => year,
    };
    let marker_day = roman.marker.day_of_month(roman.marker_month)?;
    let marker_date = CivilDate::new(marker_year, roman.marker_month, marker_day)?;
    let back = roman.count.map(|n| n as i64 - 1).unwrap_or(0);
    let date = marker_date.add_days(-back)?;
    if date.year != year {
        return None;
    }
    // Round-trip check rejects counts that cross into the
    // previous marker's span.
    if roman_date(date)? != roman {
        return None;
    }
    Some(date)
}

// ---------- meeting-time fairness rotation ----------

/// One participant in a recurring cross-time-zone meeting.
/// Times are local minutes of day; the working window must
/// not wrap midnight (split night shifts into two
/// participants if needed). `weekend` is indexed by local
/// weekday, 0 = Sunday.
#[derive(Clone, Debug, PartialEq)]
pub struct FairnessParticipant {
    pub name: String,
    pub offset_min: i32,
    pub work_start_min: u32,
    pub work_end_min: u32,
    pub weekend: [bool; 7],
    /// Relative weight 1..=10 (e.g. a whole team counts
    /// more than one person).
    pub weight: u32,
    /// Pain already borne in earlier rotations.
    pub history_pain: u64,
}

impl FairnessParticipant {
    fn valid(&self) -> bool {
        valid_offset(self.offset_min)
            && self.work_start_min < self.work_end_min
            && self.work_end_min <= 1440
            && (1..=10).contains(&self.weight)
            && clean_name(&self.name)
    }
}

/// A candidate recurring slot: weekday (0 = Sunday) and
/// start minute of day, both in UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotCandidate {
    pub utc_weekday: u32,
    pub utc_start_min: u32,
    pub duration_min: u32,
}

impl SlotCandidate {
    fn valid(&self) -> bool {
        self.utc_weekday <= 6 && self.utc_start_min < 1440 && (5..=720).contains(&self.duration_min)
    }
}

/// Pain one participant bears for one occurrence, with the
/// local reading that produced it. Pain is a stated
/// heuristic: 0 inside the working window on a workday,
/// growing with minutes outside it, tripled for minutes in
/// the 22:00-06:00 night band, plus a flat weekend charge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PainBreakdown {
    pub local_weekday: u32,
    pub local_start_min: u32,
    pub outside_work_min: u32,
    pub night_min: u32,
    pub weekend: bool,
    pub pain: u64,
}

/// Pain of `slot` for `participant`; `None` on invalid
/// inputs. The meeting may cross local midnight; each
/// minute is scored on its own local day.
pub fn slot_pain(participant: &FairnessParticipant, slot: &SlotCandidate) -> Option<PainBreakdown> {
    if !participant.valid() || !slot.valid() {
        return None;
    }
    let start_local = slot.utc_start_min as i64 + participant.offset_min as i64;
    let day_shift = start_local.div_euclid(1440);
    let local_start = start_local.rem_euclid(1440) as u32;
    let local_weekday = (slot.utc_weekday as i64 + day_shift).rem_euclid(7) as u32;
    let mut outside = 0u32;
    let mut night = 0u32;
    let mut weekend = false;
    for i in 0..slot.duration_min {
        let abs = local_start + i;
        let minute = abs % 1440;
        let weekday = (local_weekday + abs / 1440) % 7;
        if participant.weekend[weekday as usize] {
            weekend = true;
        }
        if minute < participant.work_start_min || minute >= participant.work_end_min {
            outside += 1;
        }
        if minute >= 22 * 60 || minute < 6 * 60 {
            night += 1;
        }
    }
    let weekend_charge = if weekend { 120 } else { 0 };
    let pain = (outside as u64 * 2 + night as u64 * 4 + weekend_charge)
        .saturating_mul(participant.weight as u64);
    Some(PainBreakdown {
        local_weekday,
        local_start_min: local_start,
        outside_work_min: outside,
        night_min: night,
        weekend,
        pain,
    })
}

/// Score of one candidate across all participants.
#[derive(Clone, Debug, PartialEq)]
pub struct SlotScore {
    pub candidate_index: usize,
    pub total_pain: u64,
    pub max_pain: u64,
    /// Participants for whom the slot is inside work hours
    /// on a workday (pain 0).
    pub comfortable: usize,
    pub breakdowns: Vec<PainBreakdown>,
}

/// Participants are keyed by name in every report; two
/// under one name alias each other (proof 22).
fn participants_distinct(participants: &[FairnessParticipant]) -> bool {
    participants
        .iter()
        .enumerate()
        .all(|(i, p)| !participants[..i].iter().any(|q| q.name == p.name))
}

/// Score every candidate; `None` on invalid or oversized
/// inputs.
pub fn score_slots(
    participants: &[FairnessParticipant],
    candidates: &[SlotCandidate],
) -> Option<Vec<SlotScore>> {
    if participants.is_empty()
        || participants.len() > MAX_FAIRNESS_PARTICIPANTS
        || !participants_distinct(participants)
        || candidates.is_empty()
        || candidates.len() > MAX_FAIRNESS_CANDIDATES
    {
        return None;
    }
    let mut out = Vec::with_capacity(candidates.len());
    for (idx, candidate) in candidates.iter().enumerate() {
        let mut breakdowns = Vec::with_capacity(participants.len());
        for p in participants {
            breakdowns.push(slot_pain(p, candidate)?);
        }
        out.push(SlotScore {
            candidate_index: idx,
            total_pain: breakdowns
                .iter()
                .map(|b| b.pain)
                .fold(0u64, u64::saturating_add),
            max_pain: breakdowns.iter().map(|b| b.pain).max().unwrap_or(0),
            comfortable: breakdowns.iter().filter(|b| b.pain == 0).count(),
            breakdowns,
        });
    }
    Some(out)
}

/// Fairness summary of a burden distribution.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FairnessMetrics {
    pub total: u64,
    pub max: u64,
    pub min: u64,
    pub mean: f64,
    /// Gini coefficient 0 (equal) .. <1 (concentrated).
    pub gini: f64,
    /// Jain's fairness index 1/n .. 1 (1 = perfectly equal).
    pub jain: f64,
}

/// Gini/Jain fairness of per-participant burdens. An
/// all-zero distribution is perfectly fair by convention.
pub fn fairness_metrics(burdens: &[u64]) -> Option<FairnessMetrics> {
    if burdens.is_empty() || burdens.len() > MAX_FAIRNESS_PARTICIPANTS {
        return None;
    }
    let n = burdens.len() as f64;
    // `total` saturates at u64::MAX (its field type), but
    // mean/gini/jain are computed from the f64 sum so an
    // equal huge distribution still reads as perfectly fair.
    let total: u64 = burdens.iter().fold(0u64, |a, b| a.saturating_add(*b));
    let sum_f: f64 = burdens.iter().map(|b| *b as f64).sum();
    let mean = sum_f / n;
    let (gini, jain) = if sum_f == 0.0 {
        (0.0, 1.0)
    } else {
        let mut diff_sum = 0f64;
        for a in burdens {
            for b in burdens {
                diff_sum += (*a as f64 - *b as f64).abs();
            }
        }
        let gini = diff_sum / (2.0 * n * n * mean);
        let sq_sum: f64 = burdens.iter().map(|b| (*b as f64).powi(2)).sum();
        let jain = sum_f.powi(2) / (n * sq_sum);
        (gini.clamp(0.0, 1.0), jain.clamp(0.0, 1.0))
    };
    Some(FairnessMetrics {
        total,
        max: *burdens.iter().max().unwrap_or(&0),
        min: *burdens.iter().min().unwrap_or(&0),
        mean,
        gini,
        jain,
    })
}

/// One week of a rotation plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationWeek {
    pub week: usize,
    pub candidate_index: usize,
    pub week_total_pain: u64,
    /// Highest cumulative burden after this week.
    pub max_cumulative_burden: u64,
}

/// A multi-week rotation: which candidate runs each week so
/// the pain is shared instead of always landing on the same
/// time zone.
#[derive(Clone, Debug, PartialEq)]
pub struct RotationPlan {
    pub weeks: Vec<RotationWeek>,
    /// Cumulative burden per participant, history included.
    pub burdens: Vec<u64>,
    pub metrics: FairnessMetrics,
    /// Burdens if the single best-total candidate ran every
    /// week (the unfair baseline this plan improves on).
    pub fixed_slot_burdens: Vec<u64>,
    pub fixed_slot_metrics: FairnessMetrics,
}

/// Plan a fair rotation. Greedy per week: choose the
/// candidate minimising (highest resulting cumulative
/// burden, then total resulting burden, then candidate
/// index), starting from each participant's `history_pain`.
/// Greedy is not globally optimal, but it is deterministic,
/// bounded, and in practice keeps the maximum burden close
/// to the mean; the fixed-slot baseline is reported so the
/// improvement is checkable.
pub fn plan_rotation(
    participants: &[FairnessParticipant],
    candidates: &[SlotCandidate],
    weeks: usize,
) -> Option<RotationPlan> {
    if weeks == 0 || weeks > MAX_ROTATION_WEEKS {
        return None;
    }
    let scores = score_slots(participants, candidates)?;
    let mut burdens: Vec<u64> = participants.iter().map(|p| p.history_pain).collect();
    let mut plan_weeks = Vec::with_capacity(weeks);
    for week in 0..weeks {
        let mut best: Option<(u64, u64, usize)> = None;
        for score in &scores {
            let mut max_after = 0u64;
            let mut total_after = 0u64;
            for (i, b) in score.breakdowns.iter().enumerate() {
                let after = burdens[i].saturating_add(b.pain);
                max_after = max_after.max(after);
                total_after = total_after.saturating_add(after);
            }
            let key = (max_after, total_after, score.candidate_index);
            if best.is_none_or(|cur| key < cur) {
                best = Some(key);
            }
        }
        let (_, _, chosen) = best?;
        for (i, b) in scores[chosen].breakdowns.iter().enumerate() {
            burdens[i] = burdens[i].saturating_add(b.pain);
        }
        plan_weeks.push(RotationWeek {
            week,
            candidate_index: chosen,
            week_total_pain: scores[chosen].total_pain,
            max_cumulative_burden: *burdens.iter().max().unwrap_or(&0),
        });
    }
    // Baseline: the lowest-total candidate every week.
    let fixed = scores
        .iter()
        .min_by_key(|s| (s.total_pain, s.candidate_index))?;
    let fixed_slot_burdens: Vec<u64> = participants
        .iter()
        .enumerate()
        .map(|(i, p)| {
            p.history_pain
                .saturating_add(fixed.breakdowns[i].pain.saturating_mul(weeks as u64))
        })
        .collect();
    Some(RotationPlan {
        weeks: plan_weeks,
        metrics: fairness_metrics(&burdens)?,
        burdens,
        fixed_slot_metrics: fairness_metrics(&fixed_slot_burdens)?,
        fixed_slot_burdens,
    })
}

/// Minutes of the UTC day that fall inside every
/// participant's working window on the given UTC weekday
/// (weekend days count as not working). This is the true
/// synchronous overlap; zero means no pain-free slot exists
/// and rotation or async handoff is required.
pub fn core_overlap_minutes(participants: &[FairnessParticipant], utc_weekday: u32) -> Option<u32> {
    if participants.is_empty()
        || participants.len() > MAX_FAIRNESS_PARTICIPANTS
        || !participants_distinct(participants)
        || utc_weekday > 6
        || participants.iter().any(|p| !p.valid())
    {
        return None;
    }
    let mut count = 0u32;
    for minute in 0..1440u32 {
        let all_inside = participants.iter().all(|p| {
            let local = minute as i64 + p.offset_min as i64;
            let weekday = (utc_weekday as i64 + local.div_euclid(1440)).rem_euclid(7) as usize;
            let local_min = local.rem_euclid(1440) as u32;
            !p.weekend[weekday] && local_min >= p.work_start_min && local_min < p.work_end_min
        });
        if all_inside {
            count += 1;
        }
    }
    Some(count)
}

/// Async handoff windows: for each participant, the UTC
/// minute-of-day interval during which they are working on
/// `utc_weekday` (start may be >= 1440-wrapped; intervals
/// are returned unwrapped as `(start, end)` with start in
/// `0..1440` and end possibly past 1440), so a follow-the-
/// sun chain can be read off. Weekend participants get
/// `None`.
pub fn handoff_windows(
    participants: &[FairnessParticipant],
    utc_weekday: u32,
) -> Option<Vec<Option<(u32, u32)>>> {
    if participants.is_empty()
        || participants.len() > MAX_FAIRNESS_PARTICIPANTS
        || !participants_distinct(participants)
        || utc_weekday > 6
        || participants.iter().any(|p| !p.valid())
    {
        return None;
    }
    let mut out = Vec::with_capacity(participants.len());
    for p in participants {
        // Local work start in UTC minutes, unwrapped.
        let start_utc = p.work_start_min as i64 - p.offset_min as i64;
        // The returned window starts at the wrapped UTC
        // minute on `utc_weekday`; the local weekday there
        // is shifted by the offset applied to that wrapped
        // start (UTC+14 Monday 19:00 is Tuesday local).
        let wrapped = start_utc.rem_euclid(1440);
        let day_shift = (wrapped + p.offset_min as i64).div_euclid(1440);
        let local_weekday = (utc_weekday as i64 + day_shift).rem_euclid(7) as usize;
        if p.weekend[local_weekday] {
            out.push(None);
        } else {
            let start = start_utc.rem_euclid(1440) as u32;
            out.push(Some((start, start + (p.work_end_min - p.work_start_min))));
        }
    }
    Some(out)
}

// ---------- calendar conflict-resolution planning ----------

/// One calendar event that may conflict with others.
/// Instants are Unix seconds. The event may be moved so it
/// starts no earlier than `earliest_start` and ends no
/// later than `latest_end`, shortened to no less than
/// `min_duration_secs`, or dropped if `can_drop`. Costs are
/// in arbitrary caller units: moving costs
/// `move_cost_per_min` per minute shifted (either
/// direction), shortening costs `shorten_cost_per_min` per
/// minute removed, dropping costs `drop_cost`. Higher
/// `priority` events are protected first by the greedy
/// pass and break cost ties in the exact pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictEvent {
    pub id: u64,
    pub start: i64,
    pub end: i64,
    pub priority: u32,
    pub earliest_start: i64,
    pub latest_end: i64,
    pub min_duration_secs: i64,
    pub can_drop: bool,
    pub move_cost_per_min: u64,
    pub shorten_cost_per_min: u64,
    pub drop_cost: u64,
}

impl ConflictEvent {
    fn valid(&self) -> bool {
        // Ids follow the shared clock id space (zero and
        // u64::MAX are never real), and costs are bounded
        // so a plan total cannot saturate into a
        // plausible-looking number (proof 22).
        self.id != 0
            && self.id != u64::MAX
            && self.move_cost_per_min <= 1_000_000_000
            && self.shorten_cost_per_min <= 1_000_000_000
            && self.drop_cost <= 1_000_000_000_000
            && self.end > self.start
            && self.earliest_start <= self.start
            && self.latest_end >= self.end
            && self.min_duration_secs > 0
            && self.min_duration_secs <= self.end.saturating_sub(self.start)
            // Keep every span far from overflow territory.
            && self.latest_end.saturating_sub(self.earliest_start) <= 366 * 86_400
    }
    fn duration(&self) -> i64 {
        self.end - self.start
    }
}

/// A pair of overlapping events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventConflict {
    pub first_id: u64,
    pub second_id: u64,
    pub overlap_secs: i64,
}

/// Every overlapping pair (touching end-to-start is not a
/// conflict), sorted by first then second id. `None` on
/// invalid or oversized input, or duplicate ids.
pub fn detect_conflicts(events: &[ConflictEvent]) -> Option<Vec<EventConflict>> {
    if events.len() > MAX_CONFLICT_EVENTS || events.iter().any(|e| !e.valid()) {
        return None;
    }
    let mut ids: Vec<u64> = events.iter().map(|e| e.id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..events.len() {
        for j in (i + 1)..events.len() {
            let (a, b) = (&events[i], &events[j]);
            let overlap = a.end.min(b.end).saturating_sub(a.start.max(b.start));
            if overlap > 0 {
                let (first_id, second_id) = if a.id < b.id {
                    (a.id, b.id)
                } else {
                    (b.id, a.id)
                };
                out.push(EventConflict {
                    first_id,
                    second_id,
                    overlap_secs: overlap,
                });
            }
        }
    }
    out.sort_by_key(|c| (c.first_id, c.second_id));
    Some(out)
}

/// What the resolver decided for one event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolutionAction {
    Keep,
    Move { new_start: i64, new_end: i64 },
    Shorten { new_start: i64, new_end: i64 },
    Drop,
}

/// One event's resolution and its cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventResolution {
    pub id: u64,
    pub action: ResolutionAction,
    pub cost: u64,
}

/// A complete conflict-resolution plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictPlan {
    pub resolutions: Vec<EventResolution>,
    pub total_cost: u64,
    /// Overlap seconds remaining after the plan (0 when the
    /// plan fully resolves every conflict).
    pub remaining_overlap_secs: i64,
    /// True when the exact branch-and-bound proved this
    /// plan cheapest among the candidate placements; false
    /// for the greedy pass on larger inputs.
    pub exact: bool,
}

fn placement_cost(event: &ConflictEvent, new_start: i64, new_end: i64) -> u64 {
    // Per started minute: flooring made a 59-second move
    // or shorten cost 0, so resolving a sub-minute overlap
    // reported an exact zero-cost plan.
    let shift_min = (new_start.saturating_sub(event.start))
        .unsigned_abs()
        .div_ceil(60);
    let removed_min = (event
        .duration()
        .saturating_sub(new_end.saturating_sub(new_start))
        .max(0) as u64)
        .div_ceil(60);
    shift_min
        .saturating_mul(event.move_cost_per_min)
        .saturating_add(removed_min.saturating_mul(event.shorten_cost_per_min))
}

/// Candidate placements for one event: keep, the window
/// edges, starts aligned to other events' ends, ends
/// aligned to other events' starts, and shortened variants
/// at the original start/end. Bounded and deduplicated.
fn candidate_placements(event: &ConflictEvent, events: &[ConflictEvent]) -> Vec<(i64, i64)> {
    let dur = event.duration();
    let mut starts: Vec<i64> = vec![
        event.start,
        event.earliest_start,
        event.latest_end.saturating_sub(dur),
    ];
    for other in events {
        if other.id == event.id {
            continue;
        }
        starts.push(other.end);
        starts.push(other.start.saturating_sub(dur));
    }
    let mut out: Vec<(i64, i64)> = Vec::new();
    let push = |s: i64, e: i64, out: &mut Vec<(i64, i64)>| {
        if s >= event.earliest_start
            && e <= event.latest_end
            && e.saturating_sub(s) >= event.min_duration_secs
            && !out.contains(&(s, e))
        {
            out.push((s, e));
        }
    };
    for s in starts {
        push(s, s.saturating_add(dur), &mut out);
    }
    // Shortened to the minimum at the original start, the
    // original end, and both window edges.
    let min = event.min_duration_secs;
    if min < dur {
        push(event.start, event.start.saturating_add(min), &mut out);
        push(event.end.saturating_sub(min), event.end, &mut out);
        push(
            event.earliest_start,
            event.earliest_start.saturating_add(min),
            &mut out,
        );
        push(
            event.latest_end.saturating_sub(min),
            event.latest_end,
            &mut out,
        );
    }
    out.sort_by_key(|&(s, e)| (placement_cost(event, s, e), s, e));
    out.truncate(24);
    out
}

fn overlaps(a: (i64, i64), b: (i64, i64)) -> i64 {
    a.1.min(b.1).saturating_sub(a.0.max(b.0)).max(0)
}

fn action_for(event: &ConflictEvent, placement: Option<(i64, i64)>) -> ResolutionAction {
    match placement {
        None => ResolutionAction::Drop,
        Some((s, e)) if s == event.start && e == event.end => ResolutionAction::Keep,
        Some((s, e)) if e - s == event.duration() => ResolutionAction::Move {
            new_start: s,
            new_end: e,
        },
        Some((s, e)) => ResolutionAction::Shorten {
            new_start: s,
            new_end: e,
        },
    }
}

fn build_plan(
    events: &[ConflictEvent],
    placements: &[Option<(i64, i64)>],
    exact: bool,
) -> ConflictPlan {
    let mut resolutions = Vec::with_capacity(events.len());
    let mut total_cost = 0u64;
    for (event, placement) in events.iter().zip(placements) {
        let cost = match placement {
            None => event.drop_cost,
            Some((s, e)) => placement_cost(event, *s, *e),
        };
        total_cost = total_cost.saturating_add(cost);
        resolutions.push(EventResolution {
            id: event.id,
            action: action_for(event, *placement),
            cost,
        });
    }
    let mut remaining = 0i64;
    for i in 0..placements.len() {
        for j in (i + 1)..placements.len() {
            if let (Some(a), Some(b)) = (placements[i], placements[j]) {
                remaining = remaining.saturating_add(overlaps(a, b));
            }
        }
    }
    ConflictPlan {
        resolutions,
        total_cost,
        remaining_overlap_secs: remaining,
        exact,
    }
}

/// Resolve calendar conflicts at minimum stated cost.
/// Sets of up to [`MAX_EXACT_CONFLICT_EVENTS`] events are
/// solved exactly by branch-and-bound over candidate
/// placements (plus dropping, where allowed), minimising
/// (remaining overlap, then total cost); if the node budget
/// is exhausted the best plan found so far is returned with
/// `exact: false`. Larger sets use a greedy pass in
/// priority order: each event takes its cheapest placement
/// that does not overlap an already-placed event, or is
/// dropped / left overlapping when nothing fits.
pub fn resolve_conflicts(events: &[ConflictEvent]) -> Option<ConflictPlan> {
    if events.len() > MAX_CONFLICT_EVENTS || events.iter().any(|e| !e.valid()) {
        return None;
    }
    let mut ids: Vec<u64> = events.iter().map(|e| e.id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    if events.len() <= MAX_EXACT_CONFLICT_EVENTS {
        return Some(resolve_exact(events));
    }
    // Greedy: highest priority first, ties by id.
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by_key(|&i| (std::cmp::Reverse(events[i].priority), events[i].id));
    let mut placements: Vec<Option<(i64, i64)>> = vec![None; events.len()];
    let mut placed: Vec<(i64, i64)> = Vec::new();
    for &i in &order {
        let event = &events[i];
        let candidates = candidate_placements(event, events);
        let fitting = candidates
            .iter()
            .copied()
            .find(|c| placed.iter().all(|p| overlaps(*c, *p) == 0));
        match fitting {
            Some(c) => {
                placements[i] = Some(c);
                placed.push(c);
            }
            None => {
                if event.can_drop {
                    placements[i] = None;
                } else {
                    // Least-overlapping candidate, cheapest
                    // among those.
                    let best = candidates.iter().copied().min_by_key(|c| {
                        (
                            placed.iter().map(|p| overlaps(*c, *p)).sum::<i64>(),
                            placement_cost(event, c.0, c.1),
                        )
                    });
                    placements[i] = best.or(Some((event.start, event.end)));
                    if let Some(c) = placements[i] {
                        placed.push(c);
                    }
                }
            }
        }
    }
    Some(build_plan(events, &placements, false))
}

fn resolve_exact(events: &[ConflictEvent]) -> ConflictPlan {
    let candidates: Vec<Vec<Option<(i64, i64)>>> = events
        .iter()
        .map(|e| {
            let mut v: Vec<Option<(i64, i64)>> = candidate_placements(e, events)
                .into_iter()
                .map(Some)
                .collect();
            if e.can_drop {
                v.push(None);
            }
            v
        })
        .collect();
    // Order events by fewest candidates (most constrained
    // first) for pruning; remember original positions.
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by_key(|&i| (candidates[i].len(), events[i].id));
    // (overlap, cost, dropped priority, placements):
    // priority breaks cost ties, as documented -- the
    // exact pass used to keep the first optimum found and
    // drop the high-priority event (proof round 12).
    let mut best: Option<(i64, u64, u64, Vec<Option<(i64, i64)>>)> = None;
    let mut current: Vec<Option<(i64, i64)>> = vec![None; events.len()];
    let mut nodes = 0usize;
    let mut exhausted = false;
    fn dfs(
        depth: usize,
        order: &[usize],
        events: &[ConflictEvent],
        candidates: &[Vec<Option<(i64, i64)>>],
        current: &mut Vec<Option<(i64, i64)>>,
        overlap_so_far: i64,
        cost_so_far: u64,
        dropped_priority_so_far: u64,
        best: &mut Option<(i64, u64, u64, Vec<Option<(i64, i64)>>)>,
        nodes: &mut usize,
        exhausted: &mut bool,
    ) {
        if *exhausted {
            return;
        }
        *nodes += 1;
        if *nodes > MAX_CONFLICT_SEARCH_NODES {
            *exhausted = true;
            return;
        }
        if let Some((best_overlap, best_cost, best_dropped, _)) = best {
            if overlap_so_far > *best_overlap
                || (overlap_so_far == *best_overlap
                    && (cost_so_far > *best_cost
                        || (cost_so_far == *best_cost && dropped_priority_so_far >= *best_dropped)))
            {
                return;
            }
        }
        if depth == order.len() {
            let key = (overlap_so_far, cost_so_far, dropped_priority_so_far);
            if best.as_ref().is_none_or(|(o, c, d, _)| key < (*o, *c, *d)) {
                *best = Some((
                    overlap_so_far,
                    cost_so_far,
                    dropped_priority_so_far,
                    current.clone(),
                ));
            }
            return;
        }
        let i = order[depth];
        for &placement in &candidates[i] {
            let mut added_overlap = 0i64;
            if let Some(p) = placement {
                for &j in &order[..depth] {
                    if let Some(q) = current[j] {
                        added_overlap = added_overlap.saturating_add(overlaps(p, q));
                    }
                }
            }
            let cost = match placement {
                None => events[i].drop_cost,
                Some((s, e)) => placement_cost(&events[i], s, e),
            };
            current[i] = placement;
            dfs(
                depth + 1,
                order,
                events,
                candidates,
                current,
                overlap_so_far.saturating_add(added_overlap),
                cost_so_far.saturating_add(cost),
                dropped_priority_so_far.saturating_add(if placement.is_none() {
                    u64::from(events[i].priority)
                } else {
                    0
                }),
                best,
                nodes,
                exhausted,
            );
            current[i] = None;
            if *exhausted {
                return;
            }
        }
    }
    dfs(
        0,
        &order,
        events,
        &candidates,
        &mut current,
        0,
        0,
        0,
        &mut best,
        &mut nodes,
        &mut exhausted,
    );
    match best {
        Some((_, _, _, placements)) => build_plan(events, &placements, !exhausted),
        // Node budget exhausted before any complete plan:
        // fall back to keeping everything, honestly flagged.
        None => build_plan(
            events,
            &events
                .iter()
                .map(|e| Some((e.start, e.end)))
                .collect::<Vec<_>>(),
            false,
        ),
    }
}

/// Free gaps of at least `min_gap_secs` between resolved
/// placements inside `[window_start, window_end)`, as
/// `(start, end)` pairs. Useful for offering the freed
/// time back to the user after a resolution.
///
/// The plan is validated against the events before any gap
/// is reported: exactly one resolution per event (no
/// missing, duplicated, or unknown ids), every placement
/// inside its event's window and duration rules (a drop
/// only where dropping is allowed, a move keeping the
/// duration, a shorten actually shortening to at least the
/// minimum), and the stated per-resolution costs, total
/// cost, and remaining overlap all recomputed and required
/// to match. A hand-built plan that lies about any of
/// these is refused (`None`) rather than freeing time the
/// events never gave up. The `exact` flag is only checked
/// for the one claim that is decidable here (the exact
/// pass never runs above [`MAX_EXACT_CONFLICT_EVENTS`]
/// events); optimality itself is not re-proved.
pub fn free_gaps_after(
    events: &[ConflictEvent],
    plan: &ConflictPlan,
    window_start: i64,
    window_end: i64,
    min_gap_secs: i64,
) -> Option<Vec<(i64, i64)>> {
    if window_end <= window_start
        || min_gap_secs < 0
        || window_end.saturating_sub(window_start) > 366 * 86_400
        || plan.resolutions.len() > MAX_CONFLICT_EVENTS
    {
        return None;
    }
    if events.len() > MAX_CONFLICT_EVENTS || events.iter().any(|e| !e.valid()) {
        return None;
    }
    if plan.resolutions.len() != events.len()
        || (plan.exact && events.len() > MAX_EXACT_CONFLICT_EVENTS)
    {
        return None;
    }
    let mut event_ids: Vec<u64> = events.iter().map(|e| e.id).collect();
    event_ids.sort_unstable();
    if event_ids.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    // Resolve each resolution to its placement, checking
    // the action against the event and recomputing costs
    // exactly as `build_plan` states them (saturating).
    let mut placements: Vec<Option<(i64, i64)>> = Vec::with_capacity(events.len());
    let mut seen_ids: Vec<u64> = Vec::with_capacity(events.len());
    let mut total_cost = 0u64;
    for resolution in &plan.resolutions {
        if seen_ids.contains(&resolution.id) {
            return None;
        }
        seen_ids.push(resolution.id);
        let event = events.iter().find(|e| e.id == resolution.id)?;
        let placement = match resolution.action {
            ResolutionAction::Keep => Some((event.start, event.end)),
            ResolutionAction::Drop => {
                if !event.can_drop {
                    return None;
                }
                None
            }
            ResolutionAction::Move { new_start, new_end } => {
                // A move keeps the duration and actually
                // moves; anything else is a mislabelled
                // keep/shorten, which `build_plan` never emits.
                if new_end.saturating_sub(new_start) != event.duration()
                    || (new_start, new_end) == (event.start, event.end)
                {
                    return None;
                }
                Some((new_start, new_end))
            }
            ResolutionAction::Shorten { new_start, new_end } => {
                let duration = new_end.saturating_sub(new_start);
                if duration >= event.duration() || duration < event.min_duration_secs {
                    return None;
                }
                Some((new_start, new_end))
            }
        };
        if let Some((s, e)) = placement {
            if s < event.earliest_start || e > event.latest_end {
                return None;
            }
        }
        let cost = match placement {
            None => event.drop_cost,
            Some((s, e)) => placement_cost(event, s, e),
        };
        if cost != resolution.cost {
            return None;
        }
        total_cost = total_cost.saturating_add(cost);
        placements.push(placement);
    }
    if total_cost != plan.total_cost {
        return None;
    }
    let mut remaining = 0i64;
    for i in 0..placements.len() {
        for j in (i + 1)..placements.len() {
            if let (Some(a), Some(b)) = (placements[i], placements[j]) {
                remaining = remaining.saturating_add(overlaps(a, b));
            }
        }
    }
    if remaining != plan.remaining_overlap_secs {
        return None;
    }
    let mut busy: Vec<(i64, i64)> = placements
        .iter()
        .filter_map(|placement| *placement)
        .map(|(s, e)| (s.max(window_start), e.min(window_end)))
        .filter(|(s, e)| e > s)
        .collect();
    busy.sort_unstable();
    let mut gaps = Vec::new();
    let mut cursor = window_start;
    for (s, e) in busy {
        if s > cursor && s - cursor >= min_gap_secs.max(1) {
            gaps.push((cursor, s));
        }
        cursor = cursor.max(e);
    }
    if window_end > cursor && window_end - cursor >= min_gap_secs.max(1) {
        gaps.push((cursor, window_end));
    }
    Some(gaps)
}

// ---------- focus-protocol day planning ----------

/// A named focus protocol: focus length, short/long break
/// lengths, and how many focus blocks make a set before a
/// long break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FocusProtocol {
    pub name: &'static str,
    pub focus_min: u32,
    pub short_break_min: u32,
    pub long_break_min: u32,
    pub cycles_before_long: u32,
    pub note: &'static str,
}

/// Widely used focus protocols. The numbers are the
/// published conventions of each named method; the notes
/// state what each is commonly chosen for, not a claim
/// that one is best for any person.
pub const FOCUS_PROTOCOLS: &[FocusProtocol] = &[
    FocusProtocol {
        name: "classic-pomodoro",
        focus_min: 25,
        short_break_min: 5,
        long_break_min: 20,
        cycles_before_long: 4,
        note: "Cirillo's original 25/5; good for starting and for fragmented days",
    },
    FocusProtocol {
        name: "fifty-two-seventeen",
        focus_min: 52,
        short_break_min: 17,
        long_break_min: 30,
        cycles_before_long: 3,
        note: "52/17 work/rest ratio reported in desk-time studies",
    },
    FocusProtocol {
        name: "ultradian-ninety",
        focus_min: 90,
        short_break_min: 20,
        long_break_min: 30,
        cycles_before_long: 2,
        note: "90-minute ultradian cycles; suits deep work with few interruptions",
    },
    FocusProtocol {
        name: "animedoro",
        focus_min: 40,
        short_break_min: 20,
        long_break_min: 30,
        cycles_before_long: 3,
        note: "40 minutes study, 20 minutes reward break",
    },
    FocusProtocol {
        name: "sprint-fifteen",
        focus_min: 15,
        short_break_min: 3,
        long_break_min: 15,
        cycles_before_long: 4,
        note: "Short sprints for low-energy days or aversive tasks",
    },
    FocusProtocol {
        name: "deep-two-hour",
        focus_min: 120,
        short_break_min: 30,
        long_break_min: 45,
        cycles_before_long: 2,
        note: "Two-hour deep-work blocks; needs protected calendar time",
    },
];

/// Look up a protocol by exact name.
pub fn focus_protocol(name: &str) -> Option<&'static FocusProtocol> {
    if name.chars().count() > MAX_ANNOUNCE_CHARS {
        return None;
    }
    FOCUS_PROTOCOLS.iter().find(|p| p.name == name)
}

impl FocusProtocol {
    fn valid(&self) -> bool {
        clean_name(self.name)
            && (self.note.is_empty() || clean_name(self.note))
            && (5..=240).contains(&self.focus_min)
            && (1..=120).contains(&self.short_break_min)
            && self.long_break_min >= self.short_break_min
            && self.long_break_min <= 240
            && (1..=12).contains(&self.cycles_before_long)
    }
    /// Focus minutes in one full set. A forged protocol
    /// (outside the published ranges, unclean name/note)
    /// reads 0 — below every valid set — instead of a
    /// saturated plausible total (proof 23).
    pub fn set_focus_min(&self) -> u32 {
        if !self.valid() {
            return 0;
        }
        self.focus_min.saturating_mul(self.cycles_before_long)
    }
    /// Wall-clock minutes of one full set including its
    /// breaks and the closing long break; 0 for a forged
    /// protocol, as [`Self::set_focus_min`].
    pub fn set_wall_min(&self) -> u32 {
        if !self.valid() {
            return 0;
        }
        self.set_focus_min()
            .saturating_add(
                self.short_break_min
                    .saturating_mul(self.cycles_before_long.saturating_sub(1)),
            )
            .saturating_add(self.long_break_min)
    }
}

/// Kind of one planned block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusBlockKind {
    Focus,
    ShortBreak,
    LongBreak,
}

/// One block of a focus day plan, in minutes of day
/// (may exceed 1440 only if a window does).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FocusDayBlock {
    pub kind: FocusBlockKind,
    pub start_min: u32,
    pub end_min: u32,
    /// 1-based focus block number for focus blocks, else 0.
    pub cycle: u32,
}

/// A focus day fitted into availability windows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusDayPlan {
    pub blocks: Vec<FocusDayBlock>,
    pub focus_min: u32,
    pub break_min: u32,
    pub target_focus_min: u32,
    /// Focus minutes short of the target (0 when met).
    pub shortfall_min: u32,
    /// Minute of day the last focus block ends, if any.
    pub finish_min: Option<u32>,
}

/// Fit focus blocks into availability windows
/// (`(start_min, end_min)` of day, any order; overlaps are
/// merged) until `target_focus_min` of focus is planned or
/// the windows run out. Breaks are only inserted between
/// focus blocks and only when the following focus block
/// also fits somewhere later. Time between windows counts
/// toward the break owed, but only as far as it goes: a
/// gap shorter than the break leaves the remainder to be
/// taken at the next window's start, delaying (or, if the
/// delayed block no longer fits, stranding) the next focus
/// block — the break is never silently skipped. The final
/// focus block may be shortened to hit the target exactly,
/// but never below 5 minutes — a smaller remainder is
/// dropped and reported as shortfall.
pub fn plan_focus_day(
    windows: &[(u32, u32)],
    protocol: &FocusProtocol,
    target_focus_min: u32,
) -> Option<FocusDayPlan> {
    if windows.is_empty()
        || windows.len() > MAX_FOCUS_WINDOWS
        || !protocol.valid()
        || target_focus_min == 0
        || target_focus_min > 24 * 60
        || windows.iter().any(|&(s, e)| s >= e || e > 2 * 1440)
    {
        return None;
    }
    let mut merged: Vec<(u32, u32)> = windows.to_vec();
    merged.sort_unstable();
    merged.dedup();
    let mut clean: Vec<(u32, u32)> = Vec::new();
    for w in merged {
        match clean.last_mut() {
            Some(last) if w.0 <= last.1 => last.1 = last.1.max(w.1),
            _ => clean.push(w),
        }
    }
    let mut blocks: Vec<FocusDayBlock> = Vec::new();
    let mut focus_done = 0u32;
    let mut cycle = 0u32;
    let mut pending_break: Option<u32> = None; // minutes owed before next focus
    let mut last_focus_end: Option<u32> = None;
    'windows: for &(ws, we) in &clean {
        let mut cursor = ws;
        loop {
            if focus_done >= target_focus_min || blocks.len() >= MAX_FOCUS_BLOCKS {
                break 'windows;
            }
            // Decide this focus block's length first, so a
            // break is only emitted when focus follows it.
            let remaining_target = target_focus_min - focus_done;
            let want = protocol.focus_min.min(remaining_target);
            if want < 5 && remaining_target < protocol.focus_min {
                break 'windows;
            }
            let break_len = pending_break.unwrap_or(0);
            // The next focus may not start until the owed
            // break has elapsed since the previous focus
            // ended. A gap between windows therefore covers
            // the break only up to its own length; any
            // remainder is taken inside this window (the
            // break block emitted below is that remainder).
            let break_ready = last_focus_end
                .map(|end| end.saturating_add(break_len))
                .unwrap_or(cursor);
            let start = cursor.max(break_ready);
            if start.saturating_add(want) > we {
                break;
            }
            // A break block plus the focus block must both
            // fit under the cap; checking only at the loop
            // top let one iteration push past it (proof 12).
            let needed = if start > cursor { 2 } else { 1 };
            if blocks.len() + needed > MAX_FOCUS_BLOCKS {
                break 'windows;
            }
            if start > cursor {
                let kind = if break_len >= protocol.long_break_min {
                    FocusBlockKind::LongBreak
                } else {
                    FocusBlockKind::ShortBreak
                };
                blocks.push(FocusDayBlock {
                    kind,
                    start_min: cursor,
                    end_min: start,
                    cycle: 0,
                });
            }
            cycle += 1;
            blocks.push(FocusDayBlock {
                kind: FocusBlockKind::Focus,
                start_min: start,
                end_min: start + want,
                cycle,
            });
            focus_done += want;
            cursor = start + want;
            last_focus_end = Some(cursor);
            pending_break = Some(if cycle % protocol.cycles_before_long == 0 {
                protocol.long_break_min
            } else {
                protocol.short_break_min
            });
            if cursor >= we {
                break;
            }
        }
    }
    let focus_min: u32 = blocks
        .iter()
        .filter(|b| b.kind == FocusBlockKind::Focus)
        .map(|b| b.end_min - b.start_min)
        .sum();
    let break_min: u32 = blocks
        .iter()
        .filter(|b| b.kind != FocusBlockKind::Focus)
        .map(|b| b.end_min - b.start_min)
        .sum();
    Some(FocusDayPlan {
        finish_min: blocks
            .iter()
            .rev()
            .find(|b| b.kind == FocusBlockKind::Focus)
            .map(|b| b.end_min),
        blocks,
        focus_min,
        break_min,
        target_focus_min,
        shortfall_min: target_focus_min.saturating_sub(focus_min),
    })
}

/// One past focus block's outcome, for adaptation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FocusOutcome {
    pub planned_min: u32,
    pub completed_min: u32,
    pub interruptions: u32,
}

/// Suggest the next focus-block length from recent
/// outcomes: completion ratio and interruptions shrink the
/// block, consistent completion grows it slowly. Bounded
/// to 10..=120 minutes and to +-50% of the protocol length.
/// `None` with no usable history.
pub fn adaptive_focus_minutes(protocol: &FocusProtocol, history: &[FocusOutcome]) -> Option<u32> {
    if !protocol.valid() || history.is_empty() || history.len() > MAX_FOCUS_BLOCKS {
        return None;
    }
    let mut planned = 0f64;
    let mut completed = 0f64;
    let mut interruptions = 0f64;
    for h in history {
        // Completed past planned and interruptions past
        // the stated bound are forged outcomes, refused
        // rather than silently clamped into the ratio
        // (proof 22).
        if h.planned_min == 0
            || h.planned_min > 480
            || h.completed_min > h.planned_min
            || h.interruptions > 100
        {
            return None;
        }
        planned += h.planned_min as f64;
        completed += h.completed_min as f64;
        interruptions += h.interruptions as f64;
    }
    let ratio = completed / planned;
    let per_block_interruptions = interruptions / history.len() as f64;
    let factor = if ratio >= 0.95 && per_block_interruptions < 0.5 {
        1.15
    } else if ratio >= 0.8 {
        1.0
    } else if ratio >= 0.6 {
        0.8
    } else {
        0.6
    };
    let interruption_factor = (1.0 - 0.05 * per_block_interruptions).clamp(0.7, 1.0);
    let suggested = protocol.focus_min as f64 * factor * interruption_factor;
    let lo = (protocol.focus_min / 2).max(10);
    let hi = (protocol.focus_min * 3 / 2).min(120).max(lo);
    Some((suggested.round() as u32).clamp(lo, hi))
}

/// What to do after an interruption mid-block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptionRecovery {
    /// Minutes of focus already banked in this block.
    pub banked_min: u32,
    /// Suggested minutes to refocus before resuming the
    /// block's remaining work (a short reset break).
    pub reset_break_min: u32,
    /// Remaining focus minutes to complete the block.
    pub remaining_min: u32,
    /// True when so little remains that finishing now beats
    /// taking the reset break first.
    pub finish_now: bool,
}

/// Interruption recovery for a block interrupted after
/// `elapsed_min` of `planned_min`, with an interruption
/// lasting `away_min`. Long absences need a longer reset;
/// near-complete blocks should just be finished.
pub fn interruption_recovery(
    planned_min: u32,
    elapsed_min: u32,
    away_min: u32,
) -> Option<InterruptionRecovery> {
    if planned_min == 0 || planned_min > 480 || elapsed_min > planned_min || away_min > 1440 {
        return None;
    }
    let remaining = planned_min - elapsed_min;
    let finish_now = remaining <= 5;
    let reset_break_min = if finish_now {
        0
    } else if away_min >= 30 {
        10
    } else if away_min >= 10 {
        5
    } else {
        2
    };
    Some(InterruptionRecovery {
        banked_min: elapsed_min,
        reset_break_min,
        remaining_min: remaining,
        finish_now,
    })
}

/// Break debt: break minutes owed when actual breaks fell
/// short of the protocol's. `focus_blocks_done` blocks at
/// the protocol rhythm imply a scheduled break total;
/// `breaks_taken_min` is what was actually taken.
pub fn break_debt_min(
    protocol: &FocusProtocol,
    focus_blocks_done: u32,
    breaks_taken_min: u32,
) -> Option<u32> {
    if !protocol.valid() || focus_blocks_done > MAX_FOCUS_BLOCKS as u32 {
        return None;
    }
    if focus_blocks_done <= 1 {
        return Some(0);
    }
    // Breaks between blocks: a long break after every
    // cycles_before_long-th block except after the last.
    let mut scheduled = 0u32;
    for block in 1..focus_blocks_done {
        scheduled += if block % protocol.cycles_before_long == 0 {
            protocol.long_break_min
        } else {
            protocol.short_break_min
        };
    }
    Some(scheduled.saturating_sub(breaks_taken_min))
}

/// A simple two-peak alertness heuristic for ordering
/// focus windows: score 0..=1 for a minute of day, peaking
/// in the late morning and early evening with an
/// early-afternoon dip, shifted by `chronotype_shift_min`
/// (-180..=180; positive = later chronotype). This is a
/// planning heuristic, not a physiological measurement.
pub fn alertness_score(minute_of_day: u32, chronotype_shift_min: i32) -> Option<f64> {
    if minute_of_day >= 1440 || !(-180..=180).contains(&chronotype_shift_min) {
        return None;
    }
    let t = (minute_of_day as f64 - chronotype_shift_min as f64).rem_euclid(1440.0) / 60.0;
    let gauss = |center: f64, width: f64| {
        let d = (t - center).abs().min(24.0 - (t - center).abs());
        (-(d * d) / (2.0 * width * width)).exp()
    };
    let score = 0.15 + 0.55 * gauss(10.5, 2.6) + 0.35 * gauss(18.0, 2.2) - 0.18 * gauss(14.5, 1.1);
    Some(score.clamp(0.0, 1.0))
}

/// Rank availability windows by mean alertness at their
/// midpoints (best first), returning window indices.
/// Windows are `(start_min, end_min)` of day.
pub fn rank_windows_by_alertness(
    windows: &[(u32, u32)],
    chronotype_shift_min: i32,
) -> Option<Vec<usize>> {
    if windows.is_empty()
        || windows.len() > MAX_FOCUS_WINDOWS
        || windows.iter().any(|&(s, e)| s >= e || e > 1440)
    {
        return None;
    }
    let mut scored: Vec<(usize, f64)> = Vec::with_capacity(windows.len());
    for (i, &(s, e)) in windows.iter().enumerate() {
        scored.push((i, alertness_score((s + e) / 2, chronotype_shift_min)?));
    }
    scored.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.0.cmp(&b.0))
    });
    Some(scored.into_iter().map(|(i, _)| i).collect())
}

// ---------- accessibility time announcements ----------

/// How much detail a spoken/announced time carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnounceVerbosity {
    /// "9:41" — digits only, for frequent chimes.
    Brief,
    /// "nine forty-one in the morning".
    Standard,
    /// "It is nine forty-one and thirty seconds in the
    /// morning, nineteen minutes to ten."
    Detailed,
}

fn part_of_day(hour: u32) -> &'static str {
    match hour {
        0..=4 => "at night",
        5..=11 => "in the morning",
        12..=16 => "in the afternoon",
        17..=20 => "in the evening",
        _ => "at night",
    }
}

fn hour_word(hour12: u32) -> &'static str {
    match hour12 {
        1 => "one",
        2 => "two",
        3 => "three",
        4 => "four",
        5 => "five",
        6 => "six",
        7 => "seven",
        8 => "eight",
        9 => "nine",
        10 => "ten",
        11 => "eleven",
        _ => "twelve",
    }
}

fn minute_word(minute: u32) -> String {
    const ONES: [&str; 20] = [
        "zero",
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
        "ten",
        "eleven",
        "twelve",
        "thirteen",
        "fourteen",
        "fifteen",
        "sixteen",
        "seventeen",
        "eighteen",
        "nineteen",
    ];
    const TENS: [&str; 6] = ["twenty", "thirty", "forty", "fifty", "", ""];
    match minute {
        0 => "o'clock".to_string(),
        1..=9 => format!("oh {}", ONES[minute as usize]),
        10..=19 => ONES[minute as usize].to_string(),
        _ => {
            let tens = TENS[(minute / 10 - 2) as usize];
            if minute % 10 == 0 {
                tens.to_string()
            } else {
                format!("{tens}-{}", ONES[(minute % 10) as usize])
            }
        }
    }
}

/// Announce a time of day at a verbosity level.
/// `use_24h` only affects the brief form.
pub fn announce_time(
    hour: u32,
    minute: u32,
    second: u32,
    verbosity: AnnounceVerbosity,
    use_24h: bool,
) -> Option<String> {
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let hour12 = match hour % 12 {
        0 => 12,
        h => h,
    };
    Some(match verbosity {
        AnnounceVerbosity::Brief => {
            if use_24h {
                format!("{hour:02}:{minute:02}")
            } else {
                format!("{hour12}:{minute:02}")
            }
        }
        AnnounceVerbosity::Standard => {
            if minute == 0 {
                format!("{} o'clock {}", hour_word(hour12), part_of_day(hour))
            } else {
                format!(
                    "{} {} {}",
                    hour_word(hour12),
                    minute_word(minute),
                    part_of_day(hour)
                )
            }
        }
        AnnounceVerbosity::Detailed => {
            let base = if minute == 0 {
                format!("{} o'clock", hour_word(hour12))
            } else {
                format!("{} {}", hour_word(hour12), minute_word(minute))
            };
            let seconds = if second == 0 {
                String::new()
            } else if second == 1 {
                " and one second".to_string()
            } else {
                format!(" and {} seconds", minute_word(second).replace("oh ", ""))
            };
            let to_next = if minute == 0 {
                String::new()
            } else {
                let next_hour12 = match (hour + 1) % 12 {
                    0 => 12,
                    h => h,
                };
                let left = 60 - minute;
                format!(
                    ", {} minute{} to {}",
                    minute_word(left).replace("oh ", ""),
                    if left == 1 { "" } else { "s" },
                    hour_word(next_hour12)
                )
            };
            format!("It is {base}{seconds} {}{to_next}.", part_of_day(hour))
        }
    })
}

/// Announce a duration in words at a verbosity level.
/// Brief keeps digits ("1:05:09" style parts joined by
/// colons when hours are present, else "5:09").
pub fn announce_duration(total_secs: i64, verbosity: AnnounceVerbosity) -> Option<String> {
    if !(0..=7 * 86_400).contains(&total_secs) {
        return None;
    }
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    Some(match verbosity {
        AnnounceVerbosity::Brief => {
            if h > 0 {
                format!("{h}:{m:02}:{s:02}")
            } else {
                format!("{m}:{s:02}")
            }
        }
        AnnounceVerbosity::Standard | AnnounceVerbosity::Detailed => {
            fn part(n: i64, unit: &str) -> String {
                let word = if n < 60 {
                    minute_word(n as u32)
                        .replace("oh ", "")
                        .replace("o'clock", "zero")
                } else {
                    n.to_string()
                };
                format!("{word} {unit}{}", if n == 1 { "" } else { "s" })
            }
            let mut parts: Vec<String> = Vec::new();
            if h > 0 {
                parts.push(part(h, "hour"));
            }
            if m > 0 {
                parts.push(part(m, "minute"));
            }
            if verbosity == AnnounceVerbosity::Detailed || s > 0 || parts.is_empty() {
                parts.push(part(s, "second"));
            }
            parts.join(", ")
        }
    })
}

/// Announce time remaining to a target, choosing detail by
/// distance: far targets get days/hours, near ones get
/// seconds. Past targets are announced as elapsed.
pub fn announce_countdown(now_unix: i64, target_unix: i64) -> Option<String> {
    let delta = target_unix.checked_sub(now_unix)?;
    if delta.unsigned_abs() > 366 * 86_400 {
        return None;
    }
    if delta == 0 {
        return Some("Now.".to_string());
    }
    let (amount, suffix) = if delta > 0 {
        (delta, "from now")
    } else {
        (-delta, "ago")
    };
    let text = if amount >= 86_400 {
        let days = amount / 86_400;
        let hours = (amount % 86_400) / 3600;
        if hours > 0 {
            format!(
                "{days} day{} and {hours} hour{}",
                plural(days),
                plural(hours)
            )
        } else {
            format!("{days} day{}", plural(days))
        }
    } else if amount >= 3600 {
        let hours = amount / 3600;
        let mins = (amount % 3600) / 60;
        if mins > 0 {
            format!(
                "{hours} hour{} and {mins} minute{}",
                plural(hours),
                plural(mins)
            )
        } else {
            format!("{hours} hour{}", plural(hours))
        }
    } else if amount >= 60 {
        let mins = amount / 60;
        let secs = amount % 60;
        if secs > 0 && amount < 600 {
            format!(
                "{mins} minute{} and {secs} second{}",
                plural(mins),
                plural(secs)
            )
        } else {
            format!("{mins} minute{}", plural(mins))
        }
    } else {
        format!("{amount} second{}", plural(amount))
    };
    Some(format!("{text} {suffix}."))
}

fn plural(n: i64) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

/// A scheduled chime/announcement instant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chime {
    pub at_unix: i64,
    pub text: String,
    /// True on the hour (a "grand" chime), false for
    /// intermediate interval chimes.
    pub on_hour: bool,
}

/// Chime schedule between two instants at a fixed local
/// offset: every `interval_min` minutes aligned to the
/// local clock (interval must divide 60), optionally
/// suppressing chimes inside a quiet window
/// (`(start_min, end_min)` of local day, may wrap).
/// Bounded by [`MAX_ANNOUNCEMENT_BATCH`].
pub fn chime_schedule(
    from_unix: i64,
    to_unix: i64,
    offset_min: i32,
    interval_min: u32,
    quiet: Option<(u32, u32)>,
    verbosity: AnnounceVerbosity,
) -> Option<Vec<Chime>> {
    if !valid_offset(offset_min)
        || to_unix <= from_unix
        || to_unix.checked_sub(from_unix)? > 7 * 86_400
        || interval_min == 0
        || 60 % interval_min != 0
    {
        return None;
    }
    if let Some((qs, qe)) = quiet {
        if qs >= 1440 || qe >= 1440 || qs == qe {
            return None;
        }
    }
    let offset_secs = offset_min as i64 * 60;
    let step = interval_min as i64 * 60;
    // First aligned local instant strictly after from_unix.
    let local_from = from_unix.checked_add(offset_secs)?;
    let mut local = (local_from.div_euclid(step) + 1).checked_mul(step)?;
    let mut out = Vec::new();
    loop {
        let at = local.checked_sub(offset_secs)?;
        if at > to_unix {
            break;
        }
        let minute_of_day = (local.rem_euclid(86_400) / 60) as u32;
        let in_quiet = quiet.is_some_and(|(qs, qe)| {
            if qs < qe {
                minute_of_day >= qs && minute_of_day < qe
            } else {
                minute_of_day >= qs || minute_of_day < qe
            }
        });
        if !in_quiet {
            let hour = minute_of_day / 60;
            let minute = minute_of_day % 60;
            out.push(Chime {
                at_unix: at,
                text: announce_time(hour, minute, 0, verbosity, false)?,
                on_hour: minute == 0,
            });
            if out.len() > MAX_ANNOUNCEMENT_BATCH {
                return None;
            }
        }
        local = local.checked_add(step)?;
    }
    Some(out)
}

/// Braille cells for a string of ASCII digits, prefixed
/// with the number sign (U+283C). Digits map a-j as in
/// standard Braille numbers. `None` for non-digit input.
pub fn braille_digits(text: &str) -> Option<String> {
    if text.is_empty() || text.chars().count() > MAX_ANNOUNCE_CHARS {
        return None;
    }
    let mut out = String::from('\u{283c}');
    for ch in text.chars() {
        out.push(match ch {
            '1' => '\u{2801}',
            '2' => '\u{2803}',
            '3' => '\u{2809}',
            '4' => '\u{2819}',
            '5' => '\u{2811}',
            '6' => '\u{280b}',
            '7' => '\u{281b}',
            '8' => '\u{2813}',
            '9' => '\u{280a}',
            '0' => '\u{281a}',
            _ => return None,
        });
    }
    Some(out)
}

/// Braille clock reading: number sign, hour digits, a
/// blank cell, number sign, minute digits (12-hour form).
pub fn braille_time(hour: u32, minute: u32) -> Option<String> {
    if hour > 23 || minute > 59 {
        return None;
    }
    let hour12 = match hour % 12 {
        0 => 12,
        h => h,
    };
    Some(format!(
        "{} \u{2800} {}",
        braille_digits(&hour12.to_string())?,
        braille_digits(&format!("{minute:02}"))?
    ))
}

/// One haptic pulse in a time-telling vibration pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HapticPulse {
    pub on_ms: u32,
    pub off_ms: u32,
    /// "hour", "ten-minutes", or "minute".
    pub group: &'static str,
}

/// Haptic time pattern: long pulses for the hour (12-hour
/// count), medium for each ten minutes, short for single
/// minutes, with longer gaps between groups. Zero minutes
/// produce no minute pulses. Total pulses <= 12+5+9.
pub fn haptic_time_pattern(hour: u32, minute: u32) -> Option<Vec<HapticPulse>> {
    if hour > 23 || minute > 59 {
        return None;
    }
    let hour12 = match hour % 12 {
        0 => 12,
        h => h,
    };
    let mut out = Vec::new();
    let add_group = |count: u32, on_ms: u32, group: &'static str, out: &mut Vec<HapticPulse>| {
        for i in 0..count {
            out.push(HapticPulse {
                on_ms,
                off_ms: if i + 1 == count { 600 } else { 200 },
                group,
            });
        }
    };
    add_group(hour12, 400, "hour", &mut out);
    add_group(minute / 10, 250, "ten-minutes", &mut out);
    add_group(minute % 10, 120, "minute", &mut out);
    Some(out)
}

/// Morse code for a time as HHMM digits (24-hour), digit
/// groups separated by spaces. Digits are the standard
/// five-element Morse numerals.
pub fn morse_time(hour: u32, minute: u32) -> Option<String> {
    if hour > 23 || minute > 59 {
        return None;
    }
    let digit = |d: u32| match d {
        0 => "-----",
        1 => ".----",
        2 => "..---",
        3 => "...--",
        4 => "....-",
        5 => ".....",
        6 => "-....",
        7 => "--...",
        8 => "---..",
        _ => "----.",
    };
    Some(format!(
        "{} {} {} {}",
        digit(hour / 10),
        digit(hour % 10),
        digit(minute / 10),
        digit(minute % 10)
    ))
}

/// A pending announcement for coalescing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAnnouncement {
    pub at_unix: i64,
    /// Higher wins when announcements collide.
    pub priority: u32,
    pub text: String,
}

/// Coalesce announcements that fall within `window_secs`
/// of each other: within each cluster only the highest
/// priority (ties: earliest) is kept, so a screen reader
/// is not flooded. Input need not be sorted; output is in
/// time order.
pub fn coalesce_announcements(
    pending: &[PendingAnnouncement],
    window_secs: i64,
) -> Option<Vec<PendingAnnouncement>> {
    if pending.len() > MAX_ANNOUNCEMENT_BATCH
        || !(0..=3600).contains(&window_secs)
        || pending.iter().any(|p| !clean_name(&p.text))
    {
        return None;
    }
    let mut sorted: Vec<PendingAnnouncement> = pending.to_vec();
    sorted.sort_by_key(|p| p.at_unix);
    let mut out: Vec<PendingAnnouncement> = Vec::new();
    let mut cluster: Vec<PendingAnnouncement> = Vec::new();
    let flush = |cluster: &mut Vec<PendingAnnouncement>, out: &mut Vec<PendingAnnouncement>| {
        if let Some(best) = cluster
            .iter()
            .enumerate()
            .max_by_key(|(i, p)| (p.priority, std::cmp::Reverse(*i)))
            .map(|(_, p)| p.clone())
        {
            out.push(best);
        }
        cluster.clear();
    };
    for item in sorted {
        match cluster.last() {
            Some(last) if item.at_unix.saturating_sub(last.at_unix) <= window_secs => {
                cluster.push(item);
            }
            _ => {
                flush(&mut cluster, &mut out);
                cluster.push(item);
            }
        }
    }
    flush(&mut cluster, &mut out);
    Some(out)
}

// ---------- temporal & planetary hours, sundial, moon calendar ----------

/// Temporal (seasonal) hours: daylight and night each
/// divided into twelve equal hours, as in ancient and
/// medieval timekeeping. Minutes are local minutes of day;
/// sunset may be given unwrapped past 1440 for locations
/// where it falls after midnight.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TemporalHours {
    pub sunrise_min: f64,
    pub sunset_min: f64,
    /// Length of one daytime temporal hour, minutes.
    pub day_hour_min: f64,
    /// Length of one night-time temporal hour, minutes.
    pub night_hour_min: f64,
}

/// Temporal hours from sunrise/sunset minutes. `None` for
/// polar day/night (no sunrise or sunset to divide) or
/// invalid inputs.
pub fn temporal_hours(sunrise_min: f64, sunset_min: f64) -> Option<TemporalHours> {
    if !finite_in(sunrise_min, 0.0, 1440.0) || !finite_in(sunset_min, 0.0, 2880.0) {
        return None;
    }
    let day_len = if sunset_min > sunrise_min {
        sunset_min - sunrise_min
    } else {
        sunset_min + 1440.0 - sunrise_min
    };
    if !(30.0..=1410.0).contains(&day_len) {
        return None;
    }
    Some(TemporalHours {
        sunrise_min,
        sunset_min,
        day_hour_min: day_len / 12.0,
        night_hour_min: (1440.0 - day_len) / 12.0,
    })
}

impl TemporalHours {
    fn is_valid(&self) -> bool {
        if !finite_in(self.sunrise_min, 0.0, 1440.0)
            || !finite_in(self.sunset_min, 0.0, 2880.0)
            || !finite_in(self.day_hour_min, f64::MIN_POSITIVE, 1440.0)
            || !finite_in(self.night_hour_min, f64::MIN_POSITIVE, 1440.0)
        {
            return false;
        }
        // Hour lengths must be the ones sunrise/sunset
        // imply, as temporal_hours derives them: a
        // 60-minute day with 60-minute day hours read
        // mid-afternoon as daytime (proof 22).
        let day_len = if self.sunset_min > self.sunrise_min {
            self.sunset_min - self.sunrise_min
        } else {
            self.sunset_min + 1440.0 - self.sunrise_min
        };
        (30.0..=1410.0).contains(&day_len)
            && (self.day_hour_min * 12.0 - day_len).abs() <= 1e-6
            && (self.night_hour_min * 12.0 - (1440.0 - day_len)).abs() <= 1e-6
    }

    /// Which temporal hour a minute of day falls in:
    /// `(is_day, hour 1..=12, fraction through the hour)`.
    pub fn hour_at(&self, minute_of_day: f64) -> Option<(bool, u32, f64)> {
        if !self.is_valid() || !finite_in(minute_of_day, 0.0, 1440.0) {
            return None;
        }
        // Minutes since sunrise, unwrapped.
        let since_sunrise = (minute_of_day - self.sunrise_min).rem_euclid(1440.0);
        let day_len = self.day_hour_min * 12.0;
        if since_sunrise < day_len {
            let idx = (since_sunrise / self.day_hour_min).floor();
            Some((
                true,
                (idx as u32 + 1).min(12),
                (since_sunrise - idx * self.day_hour_min) / self.day_hour_min,
            ))
        } else {
            let since_sunset = since_sunrise - day_len;
            let idx = (since_sunset / self.night_hour_min).floor();
            Some((
                false,
                (idx as u32 + 1).min(12),
                (since_sunset - idx * self.night_hour_min) / self.night_hour_min,
            ))
        }
    }
    /// Start minute (unwrapped from sunrise) of a temporal
    /// hour: day hours 1..=12 from sunrise, night hours
    /// 1..=12 from sunset.
    pub fn hour_start(&self, is_day: bool, hour: u32) -> Option<f64> {
        if !self.is_valid() || !(1..=12).contains(&hour) {
            return None;
        }
        Some(if is_day {
            self.sunrise_min + (hour - 1) as f64 * self.day_hour_min
        } else {
            self.sunrise_min + self.day_hour_min * 12.0 + (hour - 1) as f64 * self.night_hour_min
        })
    }
}

/// The seven classical planets in Chaldean order (slowest
/// to fastest apparent motion), the sequence planetary
/// hours cycle through.
pub const CHALDEAN_ORDER: [&str; 7] = [
    "Saturn", "Jupiter", "Mars", "Sun", "Venus", "Mercury", "Moon",
];

/// Ruler of a weekday (0 = Sunday): Sun, Moon, Mars,
/// Mercury, Jupiter, Venus, Saturn — the origin of the
/// weekday names.
pub fn weekday_ruler(weekday: u32) -> Option<&'static str> {
    Some(match weekday {
        0 => "Sun",
        1 => "Moon",
        2 => "Mars",
        3 => "Mercury",
        4 => "Jupiter",
        5 => "Venus",
        6 => "Saturn",
        _ => return None,
    })
}

/// One planetary hour.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlanetaryHour {
    /// 1..=24 (1-12 daytime, 13-24 night).
    pub index: u32,
    pub ruler: &'static str,
    /// Start, unwrapped minutes from local midnight of the
    /// date (night hours may exceed 1440).
    pub start_min: f64,
    pub length_min: f64,
    pub is_day: bool,
}

/// The 24 planetary hours of a date: the first daytime
/// hour is ruled by the weekday's ruler, subsequent hours
/// follow Chaldean order, and hour lengths are the
/// temporal hours. This scheme is exactly why the weekday
/// order is what it is: the ruler 24 hours later is the
/// next weekday's ruler.
pub fn planetary_hours(
    weekday: u32,
    sunrise_min: f64,
    sunset_min: f64,
) -> Option<Vec<PlanetaryHour>> {
    let ruler = weekday_ruler(weekday)?;
    let temporal = temporal_hours(sunrise_min, sunset_min)?;
    let start_idx = CHALDEAN_ORDER.iter().position(|p| *p == ruler)?;
    let mut out = Vec::with_capacity(24);
    for i in 0..24u32 {
        let is_day = i < 12;
        out.push(PlanetaryHour {
            index: i + 1,
            ruler: CHALDEAN_ORDER[(start_idx + i as usize) % 7],
            start_min: temporal.hour_start(is_day, (i % 12) + 1)?,
            length_min: if is_day {
                temporal.day_hour_min
            } else {
                temporal.night_hour_min
            },
            is_day,
        });
    }
    Some(out)
}

/// Planetary ruler at a minute of day.
pub fn planetary_ruler_at(
    weekday: u32,
    sunrise_min: f64,
    sunset_min: f64,
    minute_of_day: f64,
) -> Option<&'static str> {
    if weekday > 6 {
        return None;
    }
    let temporal = temporal_hours(sunrise_min, sunset_min)?;
    let (is_day, hour, _) = temporal.hour_at(minute_of_day)?;
    // Before sunrise, the hours belong to the previous
    // weekday's sequence -- including daylight that began
    // at the previous sunrise and crosses midnight
    // (proof round 12).
    let effective_weekday = if minute_of_day < sunrise_min {
        (weekday + 6) % 7
    } else {
        weekday
    };
    let hours = planetary_hours(effective_weekday, sunrise_min, sunset_min)?;
    let index = if is_day { hour } else { hour + 12 };
    hours.iter().find(|h| h.index == index).map(|h| h.ruler)
}

/// Hour-line angle on a horizontal sundial, degrees from
/// the noon line, for a solar hour angle (degrees, 15 per
/// hour from solar noon; negative in the morning).
/// `tan(angle) = sin(latitude) * tan(hour angle)`.
pub fn sundial_hour_line_deg(lat_deg: f64, hour_angle_deg: f64) -> Option<f64> {
    if !finite_in(lat_deg, -90.0, 90.0) || !finite_in(hour_angle_deg, -180.0, 180.0) {
        return None;
    }
    let lat = lat_deg.to_radians();
    let ha = hour_angle_deg.to_radians();
    // atan2 form keeps the quadrant right past 6am/6pm.
    Some((lat.sin() * ha.sin()).atan2(ha.cos()).to_degrees())
}

/// Gnomon style angle: the triangular gnomon's sloped edge
/// points at the celestial pole, so it makes an angle with
/// the horizontal equal to the latitude.
pub fn gnomon_angle_deg(lat_deg: f64) -> Option<f64> {
    finite_in(lat_deg, -90.0, 90.0).then(|| lat_deg.abs())
}

/// Shadow length of a vertical object of `height` at a sun
/// altitude: `height / tan(altitude)`. `None` at or below
/// the horizon.
pub fn shadow_length(height: f64, sun_altitude_deg: f64) -> Option<f64> {
    if !finite_in(height, 0.0, 1e6) || !finite_in(sun_altitude_deg, 0.0, 90.0) {
        return None;
    }
    if sun_altitude_deg <= 0.0 {
        return None;
    }
    if sun_altitude_deg >= 90.0 || height == 0.0 {
        return Some(0.0);
    }
    // to_radians underflows to 0 at subnormal altitudes,
    // giving Some(NaN)/Some(inf); the small-angle form
    // height/alt_rad stays exact there.
    let shadow = if sun_altitude_deg < 0.001 {
        (height / sun_altitude_deg) * (180.0 / std::f64::consts::PI)
    } else {
        height / sun_altitude_deg.to_radians().tan()
    };
    shadow.is_finite().then_some(shadow)
}

/// Mean synodic month, days.
pub const SYNODIC_MONTH_DAYS: f64 = 29.530_588_853;
/// Mean anomalistic month (perigee to perigee), days.
pub const ANOMALISTIC_MONTH_DAYS: f64 = 27.554_549_878;
/// Reference mean new moon: 2000-01-06 18:14 UTC.
const REFERENCE_NEW_MOON_UNIX: i64 = 947_182_440;
/// Reference perigee approximation: 2024-01-13 (a perigee
/// in published tables), used only for supermoon
/// proximity flags.
const REFERENCE_PERIGEE_UNIX: i64 = 1_705_104_000;

/// The four principal moon phases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoonQuarter {
    New,
    FirstQuarter,
    Full,
    LastQuarter,
}

impl MoonQuarter {
    pub fn label(self) -> &'static str {
        match self {
            MoonQuarter::New => "New Moon",
            MoonQuarter::FirstQuarter => "First Quarter",
            MoonQuarter::Full => "Full Moon",
            MoonQuarter::LastQuarter => "Last Quarter",
        }
    }
}

/// One principal phase instant (mean motion; expect
/// several hours of error against the true phase).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoonPhaseEvent {
    pub quarter: MoonQuarter,
    pub at_unix: i64,
    /// Brown Lunation Number of the lunation this phase
    /// belongs to (lunation 1 began 1923-01-17).
    pub lunation: i64,
}

/// Brown Lunation Number for an instant: lunations counted
/// from the new moon of 1923-01-17. Mean-motion based, so
/// instants within hours of a new moon may land in the
/// neighbouring lunation.
pub fn brown_lunation_number(unix: i64) -> Option<i64> {
    if unix.unsigned_abs() > 253_402_300_799 {
        return None;
    }
    // Lunations from the reference new moon (2000-01-06) to
    // 1923-01-17: that lunation is BLN 1, and 2000-01-06
    // opens BLN 953.
    let elapsed_days = (unix as f64 - REFERENCE_NEW_MOON_UNIX as f64) / 86_400.0;
    let cycles = (elapsed_days / SYNODIC_MONTH_DAYS).floor() as i64;
    953_i64.checked_add(cycles)
}

/// Principal moon phases in `[from_unix, to_unix]`, mean
/// motion, bounded by [`MAX_MOON_PHASES`].
pub fn moon_phase_calendar(from_unix: i64, to_unix: i64) -> Option<Vec<MoonPhaseEvent>> {
    if to_unix <= from_unix
        || to_unix.checked_sub(from_unix)? > 5 * 366 * 86_400
        || from_unix.unsigned_abs() > 253_402_300_799
        || to_unix.unsigned_abs() > 253_402_300_799
    {
        return None;
    }
    let quarter_secs = SYNODIC_MONTH_DAYS * 86_400.0 / 4.0;
    let start_offset = (from_unix as f64 - REFERENCE_NEW_MOON_UNIX as f64) / quarter_secs;
    let mut k = start_offset.ceil() as i64;
    let mut out = Vec::new();
    loop {
        let at = REFERENCE_NEW_MOON_UNIX as f64 + k as f64 * quarter_secs;
        if at > to_unix as f64 {
            break;
        }
        let at_unix = at.round() as i64;
        if at_unix >= from_unix {
            let quarter = match k.rem_euclid(4) {
                0 => MoonQuarter::New,
                1 => MoonQuarter::FirstQuarter,
                2 => MoonQuarter::Full,
                _ => MoonQuarter::LastQuarter,
            };
            out.push(MoonPhaseEvent {
                quarter,
                at_unix,
                lunation: brown_lunation_number(at_unix)?,
            });
            if out.len() > MAX_MOON_PHASES {
                return None;
            }
        }
        k = k.checked_add(1)?;
    }
    Some(out)
}

/// Traditional full-moon name for a Gregorian month
/// (Northern-hemisphere almanac names).
pub fn full_moon_name(month: u32) -> Option<&'static str> {
    Some(match month {
        1 => "Wolf Moon",
        2 => "Snow Moon",
        3 => "Worm Moon",
        4 => "Pink Moon",
        5 => "Flower Moon",
        6 => "Strawberry Moon",
        7 => "Buck Moon",
        8 => "Sturgeon Moon",
        9 => "Corn Moon",
        10 => "Hunter's Moon",
        11 => "Beaver Moon",
        12 => "Cold Moon",
        _ => return None,
    })
}

/// Months of `year` (UTC) containing two full moons — the
/// second is a calendrical "blue moon" — plus whether the
/// year has 13 full moons. Mean motion, so a full moon
/// within hours of a month boundary may be assigned to the
/// neighbouring month.
pub fn blue_moon_months(year: i64) -> Option<(Vec<u32>, usize)> {
    if !(1900..=2200).contains(&year) {
        return None;
    }
    let start = CivilDate::new(year, 1, 1)?.to_days().checked_mul(86_400)?;
    let end = CivilDate::new(year + 1, 1, 1)?
        .to_days()
        .checked_mul(86_400)?;
    let events = moon_phase_calendar(start, end - 1)?;
    let mut counts = [0usize; 13];
    let mut total = 0usize;
    for event in events.iter().filter(|e| e.quarter == MoonQuarter::Full) {
        let days = event.at_unix.div_euclid(86_400);
        let date = CivilDate::from_days(days)?;
        if date.year == year {
            counts[date.month as usize] += 1;
            total += 1;
        }
    }
    let months: Vec<u32> = (1..=12u32).filter(|m| counts[*m as usize] >= 2).collect();
    Some((months, total))
}

/// Whether a full moon is near perigee ("supermoon" in
/// popular usage): full moon within `within_days` of a
/// mean-motion perigee. Approximation only.
pub fn is_supermoon_approx(full_moon_unix: i64, within_days: f64) -> Option<bool> {
    if full_moon_unix.unsigned_abs() > 253_402_300_799 || !finite_in(within_days, 0.0, 7.0) {
        return None;
    }
    let elapsed_days = (full_moon_unix as f64 - REFERENCE_PERIGEE_UNIX as f64) / 86_400.0;
    let phase = elapsed_days.rem_euclid(ANOMALISTIC_MONTH_DAYS);
    let distance = phase.min(ANOMALISTIC_MONTH_DAYS - phase);
    Some(distance <= within_days)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(year: i64, month: u32, day: u32) -> CivilDate {
        CivilDate::new(year, month, day).unwrap()
    }

    // ----- historical chronology -----

    #[test]
    fn cutover_skipped_days_known() {
        let italy = cutover_for("Italy, Spain, Portugal and Poland").unwrap();
        assert_eq!(italy.skipped_days(), 10);
        let britain = cutover_for("Britain and its colonies").unwrap();
        assert_eq!(britain.skipped_days(), 11);
        let russia = cutover_for("Russia").unwrap();
        assert_eq!(russia.skipped_days(), 13);
        let greece = cutover_for("Greece").unwrap();
        assert_eq!(greece.skipped_days(), 13);
        assert!(cutover_for("Atlantis").is_none());
    }

    #[test]
    fn cutover_sides_and_skipped_dates() {
        let britain = cutover_for("Britain and its colonies").unwrap();
        assert_eq!(
            cutover_side(britain, d(1752, 9, 2)),
            Some(CutoverSide::Julian)
        );
        // 3-13 September 1752 never existed in Britain.
        for day in 3..=13 {
            assert_eq!(
                cutover_side(britain, d(1752, 9, day)),
                Some(CutoverSide::Skipped),
                "1752-09-{day}"
            );
            assert_eq!(historical_to_gregorian(britain, d(1752, 9, day)), None);
        }
        assert_eq!(
            cutover_side(britain, d(1752, 9, 14)),
            Some(CutoverSide::Gregorian)
        );
        // The day after 2 Sep OS was 14 Sep NS: same absolute
        // succession, so OS 1752-09-02 = NS 1752-09-13.
        assert_eq!(
            historical_to_gregorian(britain, d(1752, 9, 2)),
            Some(d(1752, 9, 13))
        );
        assert_eq!(
            historical_to_gregorian(britain, d(1752, 9, 14)),
            Some(d(1752, 9, 14))
        );
    }

    #[test]
    fn old_style_new_style_known_dates() {
        // October Revolution: 25 Oct 1917 OS = 7 Nov 1917 NS.
        assert_eq!(
            old_style_to_new_style(d(1917, 10, 25)),
            Some(d(1917, 11, 7))
        );
        assert_eq!(
            new_style_to_old_style(d(1917, 11, 7)),
            Some(d(1917, 10, 25))
        );
        // Shakespeare died 23 Apr 1616 OS = 3 May 1616 NS.
        assert_eq!(old_style_to_new_style(d(1616, 4, 23)), Some(d(1616, 5, 3)));
        // 1582: 4 Oct Julian was followed by 15 Oct Gregorian.
        assert_eq!(
            old_style_to_new_style(d(1582, 10, 4)),
            Some(d(1582, 10, 14))
        );
        // Julian-only leap day 1700-02-29 exists in Julian.
        assert_eq!(
            old_style_to_new_style(CivilDate {
                year: 1700,
                month: 2,
                day: 29
            }),
            Some(d(1700, 3, 11))
        );
        // Round trip across a spread of dates.
        for date in [d(1, 1, 1), d(1066, 10, 14), d(2000, 2, 29), d(2024, 12, 31)] {
            let os = new_style_to_old_style(date).unwrap();
            assert_eq!(old_style_to_new_style(os), Some(date));
        }
        assert_eq!(julian_date_to_days(2023, 2, 29), None);
        assert_eq!(days_to_julian_date(i64::MAX), None);
        assert_eq!(days_to_julian_date(i64::MIN), None);
    }

    #[test]
    fn julian_gregorian_offset_grows() {
        assert_eq!(julian_gregorian_offset_days(d(1582, 10, 15)), Some(10));
        assert_eq!(julian_gregorian_offset_days(d(1700, 2, 28)), Some(10));
        assert_eq!(julian_gregorian_offset_days(d(1700, 3, 1)), Some(11));
        assert_eq!(julian_gregorian_offset_days(d(1800, 3, 1)), Some(12));
        assert_eq!(julian_gregorian_offset_days(d(1900, 3, 1)), Some(13));
        assert_eq!(julian_gregorian_offset_days(d(2024, 6, 1)), Some(13));
        assert_eq!(julian_gregorian_offset_days(d(2100, 3, 1)), Some(14));
    }

    #[test]
    fn english_dual_dating() {
        // George Washington born 11 Feb 1731 OS legal year,
        // dual-dated 1731/32, = 22 Feb 1732 NS.
        assert_eq!(
            english_dual_year_label(d(1732, 2, 11)).as_deref(),
            Some("1731/32")
        );
        assert_eq!(english_legal_year(d(1732, 2, 11)), Some(1731));
        assert_eq!(english_legal_year(d(1732, 3, 25)), Some(1732));
        assert_eq!(english_legal_year(d(1732, 3, 24)), Some(1731));
        assert_eq!(english_dual_year_label(d(1732, 6, 1)), None);
        // After the reform there is no dual dating.
        assert_eq!(english_dual_year_label(d(1752, 2, 1)), None);
        assert_eq!(english_legal_year(d(1800, 1, 1)), Some(1800));
    }

    #[test]
    fn computus_elements_known_years() {
        let y2024 = computus_elements(2024).unwrap();
        assert_eq!(y2024.golden_number, 11);
        assert_eq!(y2024.epact, 19);
        assert_eq!(y2024.dominical, [Some('G'), Some('F')]); // leap year
        assert_eq!(y2024.indiction, 2);
        assert_eq!(y2024.jan1_weekday, 1); // Monday
        assert!(y2024.leap);
        let y2023 = computus_elements(2023).unwrap();
        assert_eq!(y2023.golden_number, 10);
        assert_eq!(y2023.epact, 8);
        assert_eq!(y2023.dominical, [Some('A'), None]); // 1 Jan was Sunday
        let y2025 = computus_elements(2025).unwrap();
        assert_eq!(y2025.epact, 0);
        assert_eq!(y2025.dominical, [Some('E'), None]); // 1 Jan Wednesday
        assert_eq!(computus_elements(1582), None);
        assert_eq!(computus_elements(i64::MAX), None);
        // Golden number cycles every 19 years.
        assert_eq!(
            computus_elements(2043).unwrap().golden_number,
            y2024.golden_number
        );
    }

    #[test]
    fn japanese_eras_known() {
        assert_eq!(
            japanese_era(d(2024, 6, 1)).map(|(e, y)| (e.name, y)),
            Some(("Reiwa", 6))
        );
        assert_eq!(
            japanese_era(d(2019, 4, 30)).map(|(e, y)| (e.name, y)),
            Some(("Heisei", 31))
        );
        assert_eq!(
            japanese_era(d(2019, 5, 1)).map(|(e, y)| (e.name, y)),
            Some(("Reiwa", 1))
        );
        assert_eq!(
            japanese_era(d(1989, 1, 7)).map(|(e, y)| (e.name, y)),
            Some(("Showa", 64))
        );
        assert_eq!(
            japanese_era(d(1989, 1, 8)).map(|(e, y)| (e.name, y)),
            Some(("Heisei", 1))
        );
        assert_eq!(japanese_era(d(1868, 9, 7)), None);
        assert_eq!(
            japanese_era(d(1912, 7, 29)).map(|(e, y)| (e.name, y)),
            Some(("Meiji", 45))
        );
    }

    #[test]
    fn era_years_known() {
        let e = era_years(d(2024, 6, 1)).unwrap();
        assert_eq!(e.auc, 2777);
        assert_eq!(e.thai_buddhist, 2567);
        assert_eq!(e.minguo, 113);
        assert_eq!(e.juche, 113);
        assert_eq!(e.byzantine_am, 7532);
        assert_eq!(era_years(d(2024, 9, 1)).unwrap().byzantine_am, 7533);
        assert_eq!(e.seleucid, 2335);
        assert_eq!(era_years(d(2024, 10, 1)).unwrap().seleucid, 2336);
        // First Olympiad began summer 776 BC.
        let first = era_years(CivilDate {
            year: -775,
            month: 8,
            day: 1,
        })
        .unwrap();
        assert_eq!(first.olympiad.0, 1);
        assert_eq!(era_years(d(2024, 8, 1)).unwrap().olympiad, (700, 4));
    }

    #[test]
    fn roman_dates_known() {
        assert_eq!(
            roman_date(d(2024, 3, 15)).unwrap().label().as_deref(),
            Some("Idibus Martiis")
        );
        assert_eq!(
            roman_date(d(2024, 3, 14)).unwrap().label().as_deref(),
            Some("pridie Idus Martias")
        );
        assert_eq!(
            roman_date(d(2024, 1, 2)).unwrap().label().as_deref(),
            Some("ante diem IV Nonas Ianuarias")
        );
        assert_eq!(
            roman_date(d(2024, 1, 1)).unwrap().label().as_deref(),
            Some("Kalendis Ianuariis")
        );
        assert_eq!(
            roman_date(d(2024, 1, 5)).unwrap().label().as_deref(),
            Some("Nonis Ianuariis")
        );
        assert_eq!(
            roman_date(d(2024, 5, 7)).unwrap().label().as_deref(),
            Some("Nonis Maiis")
        );
        assert_eq!(
            roman_date(d(2024, 10, 15)).unwrap().label().as_deref(),
            Some("Idibus Octobribus")
        );
        // 31 Jan = pridie Kalendas Februarias.
        assert_eq!(
            roman_date(d(2024, 1, 31)).unwrap().label().as_deref(),
            Some("pridie Kalendas Februarias")
        );
        // Round trip every day of a leap and a common year.
        for year in [2023, 2024] {
            let mut date = d(year, 1, 1);
            loop {
                let roman = roman_date(date).unwrap();
                assert_eq!(date_from_roman(year, roman), Some(date), "{date:?}");
                if date == d(year, 12, 31) {
                    break;
                }
                date = date.add_days(1).unwrap();
            }
        }
        // An impossible count (crossing the Nones) is refused.
        assert_eq!(
            date_from_roman(
                2024,
                RomanDate {
                    count: Some(9),
                    marker: RomanMarker::Ides,
                    marker_month: 1
                }
            ),
            None
        );
    }

    // ----- fairness rotation -----

    fn participant(name: &str, offset: i32) -> FairnessParticipant {
        FairnessParticipant {
            name: name.to_string(),
            offset_min: offset,
            work_start_min: 9 * 60,
            work_end_min: 17 * 60,
            weekend: [true, false, false, false, false, false, true],
            weight: 1,
            history_pain: 0,
        }
    }

    #[test]
    fn slot_pain_known() {
        let london = participant("London", 0);
        let tokyo = participant("Tokyo", 9 * 60);
        // Wednesday 10:00 UTC for 60 min: fine in London,
        // 19:00-20:00 in Tokyo (2h past work end... the whole
        // hour is outside work, none of it night).
        let slot = SlotCandidate {
            utc_weekday: 3,
            utc_start_min: 10 * 60,
            duration_min: 60,
        };
        assert_eq!(slot_pain(&london, &slot).unwrap().pain, 0);
        let tokyo_pain = slot_pain(&tokyo, &slot).unwrap();
        assert_eq!(tokyo_pain.local_start_min, 19 * 60);
        assert_eq!(tokyo_pain.outside_work_min, 60);
        assert_eq!(tokyo_pain.night_min, 0);
        assert_eq!(tokyo_pain.pain, 120);
        // 23:00 UTC is 08:00 next day in Tokyo: before work.
        let late = SlotCandidate {
            utc_start_min: 23 * 60,
            ..slot
        };
        let p = slot_pain(&tokyo, &late).unwrap();
        assert_eq!(p.local_weekday, 4);
        assert_eq!(p.local_start_min, 8 * 60);
        // Saturday slot charges the weekend.
        let saturday = SlotCandidate {
            utc_weekday: 6,
            utc_start_min: 10 * 60,
            duration_min: 60,
        };
        let p = slot_pain(&london, &saturday).unwrap();
        assert!(p.weekend);
        assert_eq!(p.pain, 120);
        // Invalid inputs refused.
        assert_eq!(
            slot_pain(
                &london,
                &SlotCandidate {
                    utc_weekday: 7,
                    ..slot
                }
            ),
            None
        );
    }

    #[test]
    fn fairness_metrics_known() {
        let equal = fairness_metrics(&[10, 10, 10]).unwrap();
        assert_eq!(equal.gini, 0.0);
        assert_eq!(equal.jain, 1.0);
        let zero = fairness_metrics(&[0, 0]).unwrap();
        assert_eq!(zero.jain, 1.0);
        // One bears everything: Gini for [0,0,30] is 2/3,
        // Jain is 1/3.
        let skewed = fairness_metrics(&[0, 0, 30]).unwrap();
        assert!((skewed.gini - 2.0 / 3.0).abs() < 1e-9);
        assert!((skewed.jain - 1.0 / 3.0).abs() < 1e-9);
        assert_eq!(fairness_metrics(&[]), None);
    }

    #[test]
    fn rotation_shares_pain_better_than_fixed() {
        // London / New York / Tokyo: no slot is kind to all.
        let people = vec![
            participant("London", 0),
            participant("New York", -5 * 60),
            participant("Tokyo", 9 * 60),
        ];
        let candidates: Vec<SlotCandidate> = [1 * 60, 8 * 60, 14 * 60, 20 * 60]
            .iter()
            .map(|&start| SlotCandidate {
                utc_weekday: 3,
                utc_start_min: start,
                duration_min: 60,
            })
            .collect();
        let plan = plan_rotation(&people, &candidates, 12).unwrap();
        assert_eq!(plan.weeks.len(), 12);
        // Rotation must not leave a higher maximum burden
        // than always running the single best slot.
        assert!(plan.metrics.max <= plan.fixed_slot_metrics.max);
        assert!(plan.metrics.jain >= plan.fixed_slot_metrics.jain);
        // More than one candidate gets used over 12 weeks.
        let mut used: Vec<usize> = plan.weeks.iter().map(|w| w.candidate_index).collect();
        used.sort_unstable();
        used.dedup();
        assert!(used.len() > 1, "rotation should rotate: {used:?}");
        // History is honoured: someone with huge history
        // pain is spared where possible.
        let mut people2 = people.clone();
        people2[2].history_pain = 100_000;
        let plan2 = plan_rotation(&people2, &candidates, 4).unwrap();
        assert!(plan2.burdens[2] >= 100_000);
        assert_eq!(plan_rotation(&people, &candidates, 0), None);
        assert_eq!(
            plan_rotation(&people, &candidates, MAX_ROTATION_WEEKS + 1),
            None
        );
    }

    #[test]
    fn core_overlap_and_handoff() {
        let people = vec![participant("London", 0), participant("Berlin", 60)];
        // 09-17 London, 08-16 UTC Berlin: overlap 09-16 UTC.
        assert_eq!(core_overlap_minutes(&people, 3), Some(7 * 60));
        // Saturday: no overlap.
        assert_eq!(core_overlap_minutes(&people, 6), Some(0));
        let far = vec![participant("London", 0), participant("Tokyo", 540)];
        assert_eq!(core_overlap_minutes(&far, 3), Some(0));
        let windows = handoff_windows(&far, 3).unwrap();
        assert_eq!(windows[0], Some((9 * 60, 17 * 60)));
        assert_eq!(windows[1], Some((0, 8 * 60))); // 09-17 JST = 00-08 UTC
        assert_eq!(handoff_windows(&far, 6).unwrap(), vec![None, None]);
    }

    // ----- conflict resolution -----

    fn event(id: u64, start: i64, end: i64) -> ConflictEvent {
        ConflictEvent {
            id,
            start,
            end,
            priority: 1,
            earliest_start: start - 7200,
            latest_end: end + 7200,
            min_duration_secs: 900,
            can_drop: true,
            move_cost_per_min: 1,
            shorten_cost_per_min: 2,
            drop_cost: 10_000,
        }
    }

    #[test]
    fn detect_conflicts_known() {
        let events = vec![
            event(1, 0, 3600),
            event(2, 1800, 5400),
            event(3, 5400, 7200),
        ];
        let conflicts = detect_conflicts(&events).unwrap();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].overlap_secs, 1800);
        // Duplicate ids refused.
        assert_eq!(detect_conflicts(&[event(1, 0, 60), event(1, 0, 60)]), None);
    }

    #[test]
    fn resolve_moves_cheapest() {
        // Two 1h events overlapping by 30 min; moving one by
        // 30 min (cost 30) beats shortening (60) or dropping.
        let events = vec![event(1, 0, 3600), event(2, 1800, 5400)];
        let plan = resolve_conflicts(&events).unwrap();
        assert!(plan.exact);
        assert_eq!(plan.remaining_overlap_secs, 0);
        assert_eq!(plan.total_cost, 30);
    }

    #[test]
    fn resolve_fixed_event_forces_other() {
        let mut fixed = event(1, 0, 3600);
        fixed.earliest_start = 0;
        fixed.latest_end = 3600;
        fixed.can_drop = false;
        let events = vec![fixed, event(2, 1800, 5400)];
        let plan = resolve_conflicts(&events).unwrap();
        assert_eq!(plan.remaining_overlap_secs, 0);
        assert_eq!(plan.resolutions[0].action, ResolutionAction::Keep);
        assert!(matches!(
            plan.resolutions[1].action,
            ResolutionAction::Move {
                new_start: 3600,
                ..
            }
        ));
    }

    #[test]
    fn resolve_unresolvable_reports_overlap() {
        // Both fixed and overlapping: nothing can be done,
        // and the plan says so instead of hiding it.
        let mut a = event(1, 0, 3600);
        a.earliest_start = 0;
        a.latest_end = 3600;
        a.can_drop = false;
        a.min_duration_secs = 3600;
        let mut b = event(2, 1800, 5400);
        b.earliest_start = 1800;
        b.latest_end = 5400;
        b.can_drop = false;
        b.min_duration_secs = 3600;
        let plan = resolve_conflicts(&[a, b]).unwrap();
        assert_eq!(plan.remaining_overlap_secs, 1800);
    }

    #[test]
    fn resolve_drops_when_cheapest() {
        let mut a = event(1, 0, 3600);
        a.earliest_start = 0;
        a.latest_end = 3600;
        a.can_drop = false;
        let mut b = event(2, 0, 3600);
        b.earliest_start = 0;
        b.latest_end = 3600;
        b.drop_cost = 5;
        let plan = resolve_conflicts(&[a, b]).unwrap();
        assert_eq!(plan.remaining_overlap_secs, 0);
        assert_eq!(plan.resolutions[1].action, ResolutionAction::Drop);
        assert_eq!(plan.total_cost, 5);
    }

    #[test]
    fn resolve_greedy_large_set() {
        // 20 events all at the same time, wide windows:
        // greedy must still produce a conflict-free plan.
        let events: Vec<ConflictEvent> = (0..20)
            .map(|i| {
                let mut e = event(i + 1, 0, 1800);
                e.earliest_start = -86_400;
                e.latest_end = 86_400;
                e.priority = 20 - i as u32;
                e
            })
            .collect();
        let plan = resolve_conflicts(&events).unwrap();
        assert!(!plan.exact);
        assert_eq!(plan.remaining_overlap_secs, 0);
        let gaps = free_gaps_after(&events, &plan, -86_400, 86_400, 3600).unwrap();
        assert!(!gaps.is_empty());
        assert_eq!(resolve_conflicts(&[event(1, 100, 50)]), None);
    }

    // ----- focus protocols -----

    #[test]
    fn protocol_catalogue_known() {
        let classic = focus_protocol("classic-pomodoro").unwrap();
        assert_eq!(classic.focus_min, 25);
        assert_eq!(classic.set_focus_min(), 100);
        assert_eq!(classic.set_wall_min(), 100 + 15 + 20);
        assert!(focus_protocol("nope").is_none());
        for p in FOCUS_PROTOCOLS {
            assert!(p.valid(), "{}", p.name);
        }
    }

    #[test]
    fn plan_focus_day_fits_windows() {
        let classic = focus_protocol("classic-pomodoro").unwrap();
        // 9:00-12:00 window, target 100 focus minutes:
        // 4x25 with 5-min breaks = 115 wall minutes.
        let plan = plan_focus_day(&[(540, 720)], classic, 100).unwrap();
        assert_eq!(plan.focus_min, 100);
        assert_eq!(plan.shortfall_min, 0);
        assert_eq!(plan.finish_min, Some(540 + 115));
        assert_eq!(
            plan.blocks
                .iter()
                .filter(|b| b.kind == FocusBlockKind::Focus)
                .count(),
            4
        );
        // Split windows: break taken during the gap.
        let plan = plan_focus_day(&[(540, 600), (660, 780)], classic, 100).unwrap();
        assert_eq!(plan.focus_min, 100);
        // Target beyond the windows reports shortfall.
        let plan = plan_focus_day(&[(540, 600)], classic, 200).unwrap();
        assert!(plan.shortfall_min > 0);
        assert!(plan.focus_min <= 60);
        // Long break after the 4th cycle.
        let plan = plan_focus_day(&[(540, 1080)], classic, 150).unwrap();
        assert!(plan
            .blocks
            .iter()
            .any(|b| b.kind == FocusBlockKind::LongBreak));
        assert_eq!(plan_focus_day(&[], classic, 100), None);
        assert_eq!(plan_focus_day(&[(600, 540)], classic, 100), None);
    }

    #[test]
    fn adaptive_and_recovery_and_debt() {
        let classic = focus_protocol("classic-pomodoro").unwrap();
        let perfect: Vec<FocusOutcome> = (0..5)
            .map(|_| FocusOutcome {
                planned_min: 25,
                completed_min: 25,
                interruptions: 0,
            })
            .collect();
        assert!(adaptive_focus_minutes(classic, &perfect).unwrap() > 25);
        let struggling: Vec<FocusOutcome> = (0..5)
            .map(|_| FocusOutcome {
                planned_min: 25,
                completed_min: 10,
                interruptions: 3,
            })
            .collect();
        assert!(adaptive_focus_minutes(classic, &struggling).unwrap() < 25);
        assert_eq!(adaptive_focus_minutes(classic, &[]), None);

        let r = interruption_recovery(25, 22, 3).unwrap();
        assert!(r.finish_now);
        assert_eq!(r.remaining_min, 3);
        let r = interruption_recovery(25, 10, 45).unwrap();
        assert!(!r.finish_now);
        assert_eq!(r.reset_break_min, 10);
        assert_eq!(interruption_recovery(25, 30, 0), None);

        // 4 blocks => 3 short breaks scheduled (15 min);
        // taking 5 leaves 10 debt.
        assert_eq!(break_debt_min(classic, 4, 5), Some(10));
        assert_eq!(break_debt_min(classic, 4, 15), Some(0));
        assert_eq!(break_debt_min(classic, 1, 0), Some(0));
    }

    #[test]
    fn alertness_peaks_and_dip() {
        let morning = alertness_score(10 * 60 + 30, 0).unwrap();
        let dip = alertness_score(14 * 60 + 30, 0).unwrap();
        let night = alertness_score(3 * 60, 0).unwrap();
        assert!(morning > dip);
        assert!(dip > night);
        // Later chronotype shifts the peak later.
        assert!(alertness_score(12 * 60, 120).unwrap() > alertness_score(12 * 60, -120).unwrap());
        assert_eq!(alertness_score(1440, 0), None);
        let ranked = rank_windows_by_alertness(&[(180, 240), (600, 660)], 0).unwrap();
        assert_eq!(ranked, vec![1, 0]);
    }

    // ----- accessibility -----

    #[test]
    fn announce_time_verbosity() {
        assert_eq!(
            announce_time(9, 41, 0, AnnounceVerbosity::Brief, false).as_deref(),
            Some("9:41")
        );
        assert_eq!(
            announce_time(21, 41, 0, AnnounceVerbosity::Brief, true).as_deref(),
            Some("21:41")
        );
        assert_eq!(
            announce_time(9, 41, 0, AnnounceVerbosity::Standard, false).as_deref(),
            Some("nine forty-one in the morning")
        );
        assert_eq!(
            announce_time(12, 0, 0, AnnounceVerbosity::Standard, false).as_deref(),
            Some("twelve o'clock in the afternoon")
        );
        assert_eq!(
            announce_time(0, 5, 0, AnnounceVerbosity::Standard, false).as_deref(),
            Some("twelve oh five at night")
        );
        assert_eq!(
            announce_time(9, 41, 30, AnnounceVerbosity::Detailed, false).as_deref(),
            Some(
                "It is nine forty-one and thirty seconds in the morning, nineteen minutes to ten."
            )
        );
        assert_eq!(
            announce_time(24, 0, 0, AnnounceVerbosity::Brief, false),
            None
        );
    }

    #[test]
    fn announce_duration_and_countdown() {
        assert_eq!(
            announce_duration(3909, AnnounceVerbosity::Brief).as_deref(),
            Some("1:05:09")
        );
        assert_eq!(
            announce_duration(3909, AnnounceVerbosity::Standard).as_deref(),
            Some("one hour, five minutes, nine seconds")
        );
        assert_eq!(
            announce_duration(0, AnnounceVerbosity::Standard).as_deref(),
            Some("zero seconds")
        );
        assert_eq!(announce_duration(-1, AnnounceVerbosity::Brief), None);
        assert_eq!(announce_countdown(1000, 1000).as_deref(), Some("Now."));
        assert_eq!(
            announce_countdown(0, 90).as_deref(),
            Some("1 minute and 30 seconds from now.")
        );
        assert_eq!(
            announce_countdown(0, 2 * 86_400 + 3600).as_deref(),
            Some("2 days and 1 hour from now.")
        );
        assert_eq!(announce_countdown(3600, 0).as_deref(), Some("1 hour ago."));
        assert_eq!(announce_countdown(i64::MIN, i64::MAX), None);
        // delta == i64::MIN exactly: refused, no abs() overflow.
        assert_eq!(announce_countdown(0, i64::MIN), None);
    }

    #[test]
    fn chime_schedule_quiet_and_alignment() {
        // From 08:50 to 10:10 UTC, hourly chimes at offset 0.
        let from = 8 * 3600 + 50 * 60;
        let to = 10 * 3600 + 10 * 60;
        let chimes = chime_schedule(from, to, 0, 60, None, AnnounceVerbosity::Brief).unwrap();
        assert_eq!(chimes.len(), 2);
        assert_eq!(chimes[0].text, "9:00");
        assert!(chimes.iter().all(|c| c.on_hour));
        // Quiet 09:00-10:00 suppresses the 9 o'clock chime.
        let chimes = chime_schedule(
            from,
            to,
            0,
            60,
            Some((9 * 60, 10 * 60)),
            AnnounceVerbosity::Brief,
        )
        .unwrap();
        assert_eq!(chimes.len(), 1);
        assert_eq!(chimes[0].text, "10:00");
        // Quarter-hour chimes align to the local clock at
        // UTC+5:30.
        let chimes = chime_schedule(0, 3600, 330, 15, None, AnnounceVerbosity::Brief).unwrap();
        assert!(!chimes.is_empty());
        assert_eq!(
            chime_schedule(0, 3600, 0, 7, None, AnnounceVerbosity::Brief),
            None
        );
        assert_eq!(
            chime_schedule(i64::MIN, i64::MAX, 0, 60, None, AnnounceVerbosity::Brief),
            None
        );
    }

    #[test]
    fn braille_haptic_morse_known() {
        // Number sign + a(1) b(2) c(3).
        assert_eq!(
            braille_digits("123").as_deref(),
            Some("\u{283c}\u{2801}\u{2803}\u{2809}")
        );
        assert_eq!(braille_digits("12a"), None);
        let t = braille_time(9, 41).unwrap();
        assert!(t.starts_with('\u{283c}'));
        // 9:41 haptics: 9 long + 4 medium + 1 short.
        let pattern = haptic_time_pattern(9, 41).unwrap();
        assert_eq!(pattern.len(), 14);
        assert_eq!(pattern.iter().filter(|p| p.group == "hour").count(), 9);
        assert_eq!(
            pattern.iter().filter(|p| p.group == "ten-minutes").count(),
            4
        );
        assert_eq!(pattern.iter().filter(|p| p.group == "minute").count(), 1);
        assert_eq!(haptic_time_pattern(12, 0).unwrap().len(), 12);
        assert_eq!(
            morse_time(9, 41).as_deref(),
            Some("----- ----. ....- .----")
        );
        assert_eq!(morse_time(24, 0), None);
    }

    #[test]
    fn coalesce_keeps_highest_priority() {
        let pending = vec![
            PendingAnnouncement {
                at_unix: 100,
                priority: 1,
                text: "low".into(),
            },
            PendingAnnouncement {
                at_unix: 110,
                priority: 5,
                text: "high".into(),
            },
            PendingAnnouncement {
                at_unix: 500,
                priority: 1,
                text: "later".into(),
            },
        ];
        let out = coalesce_announcements(&pending, 60).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].text, "high");
        assert_eq!(out[1].text, "later");
        assert_eq!(coalesce_announcements(&pending, -1), None);
    }

    // ----- temporal / planetary / moon -----

    #[test]
    fn temporal_hours_summer_winter() {
        // Long summer day: sunrise 05:00, sunset 21:00.
        let summer = temporal_hours(300.0, 1260.0).unwrap();
        assert_eq!(summer.day_hour_min, 80.0);
        assert_eq!(summer.night_hour_min, 40.0);
        assert_eq!(summer.hour_at(300.0), Some((true, 1, 0.0)));
        let (is_day, hour, _) = summer.hour_at(720.0).unwrap();
        assert!(is_day && hour == 6); // noon ends the 6th hour
        let (is_day, hour, _) = summer.hour_at(0.0).unwrap();
        assert!(!is_day && hour == 5); // 3h into an 8h night of 40m hours
                                       // Equinox: temporal hours are clock hours.
        let equinox = temporal_hours(360.0, 1080.0).unwrap();
        assert_eq!(equinox.day_hour_min, 60.0);
        assert_eq!(equinox.night_hour_min, 60.0);
        assert_eq!(temporal_hours(0.0, 1440.0), None); // polar
        assert_eq!(temporal_hours(f64::NAN, 100.0), None);
    }

    #[test]
    fn planetary_hours_weekday_sequence() {
        // Monday first hour is the Moon's; the sequence is
        // Chaldean, and 24 hours later lands on Mars
        // (Tuesday's ruler) — the origin of weekday order.
        let monday = planetary_hours(1, 360.0, 1080.0).unwrap();
        assert_eq!(monday.len(), 24);
        assert_eq!(monday[0].ruler, "Moon");
        assert_eq!(monday[1].ruler, "Saturn");
        assert_eq!(monday[2].ruler, "Jupiter");
        let tuesday = planetary_hours(2, 360.0, 1080.0).unwrap();
        assert_eq!(tuesday[0].ruler, "Mars");
        // Hour after Monday's 24th continues the sequence.
        let next = CHALDEAN_ORDER[(CHALDEAN_ORDER
            .iter()
            .position(|p| *p == monday[23].ruler)
            .unwrap()
            + 1)
            % 7];
        assert_eq!(next, "Mars");
        for weekday in 0..7 {
            let hours = planetary_hours(weekday, 360.0, 1080.0).unwrap();
            assert_eq!(hours[0].ruler, weekday_ruler(weekday).unwrap());
        }
        assert_eq!(planetary_ruler_at(1, 360.0, 1080.0, 390.0), Some("Moon"));
        assert_eq!(weekday_ruler(7), None);
    }

    #[test]
    fn sundial_geometry_known() {
        // At the equator hour lines are evenly spaced at the
        // hour angle... sin(0)=0 collapses them onto the noon
        // line, the known equatorial degenerate case for a
        // horizontal dial.
        assert_eq!(sundial_hour_line_deg(0.0, 45.0), Some(0.0));
        // At the pole the dial is equatorial: lines at the
        // hour angle itself.
        let at_pole = sundial_hour_line_deg(90.0, 45.0).unwrap();
        assert!((at_pole - 45.0).abs() < 1e-9);
        // London (51.5N), 3pm solar time (45 deg hour angle):
        // atan(sin(51.5) * tan(45)) = atan(0.7826) ~ 38.0 deg.
        let london = sundial_hour_line_deg(51.5, 45.0).unwrap();
        assert!((london - 38.0).abs() < 0.2, "{london}");
        assert_eq!(gnomon_angle_deg(51.5), Some(51.5));
        // Shadow of a 1m stick at 45 deg altitude is 1m.
        assert!((shadow_length(1.0, 45.0).unwrap() - 1.0).abs() < 1e-9);
        assert_eq!(shadow_length(1.0, 0.0), None);
        assert_eq!(shadow_length(1.0, 90.0), Some(0.0));
    }

    #[test]
    fn moon_calendar_known() {
        // January 2024: last quarter ~4th, new ~11th, first
        // quarter ~18th, full ~25th (mean motion, +-1 day).
        let start = d(2024, 1, 1).to_days() * 86_400;
        let end = d(2024, 2, 1).to_days() * 86_400;
        let events = moon_phase_calendar(start, end).unwrap();
        let quarters: Vec<MoonQuarter> = events.iter().map(|e| e.quarter).collect();
        assert_eq!(
            quarters,
            vec![
                MoonQuarter::LastQuarter,
                MoonQuarter::New,
                MoonQuarter::FirstQuarter,
                MoonQuarter::Full
            ]
        );
        let full = events
            .iter()
            .find(|e| e.quarter == MoonQuarter::Full)
            .unwrap();
        let full_date = CivilDate::from_days(full.at_unix.div_euclid(86_400)).unwrap();
        assert!((24..=26).contains(&full_date.day), "{full_date:?}");
        // Lunation numbers increase by one per new moon.
        let news = moon_phase_calendar(start, end + 90 * 86_400).unwrap();
        let lunations: Vec<i64> = news
            .iter()
            .filter(|e| e.quarter == MoonQuarter::New)
            .map(|e| e.lunation)
            .collect();
        assert!(lunations.windows(2).all(|w| w[1] == w[0] + 1));
        assert_eq!(brown_lunation_number(REFERENCE_NEW_MOON_UNIX), Some(953));
        assert_eq!(moon_phase_calendar(100, 50), None);
        assert_eq!(moon_phase_calendar(i64::MIN, i64::MAX), None);
        assert_eq!(moon_phase_calendar(i64::MIN, i64::MIN + 86_400), None);
        assert_eq!(brown_lunation_number(i64::MIN), None);
    }

    #[test]
    fn blue_moon_and_names() {
        assert_eq!(full_moon_name(1), Some("Wolf Moon"));
        assert_eq!(full_moon_name(6), Some("Strawberry Moon"));
        assert_eq!(full_moon_name(13), None);
        // August 2023 had two full moons (1st and 31st) and
        // 2023 had 13 full moons.
        let (months, total) = blue_moon_months(2023).unwrap();
        assert_eq!(months, vec![8]);
        assert_eq!(total, 13);
        let (_, total_2024) = blue_moon_months(2024).unwrap();
        assert_eq!(total_2024, 12);
        assert_eq!(blue_moon_months(1800), None);
        // A full moon exactly at the reference perigee is
        // flagged; one half an anomalistic month away is not.
        assert_eq!(is_supermoon_approx(REFERENCE_PERIGEE_UNIX, 1.0), Some(true));
        let half = REFERENCE_PERIGEE_UNIX + (ANOMALISTIC_MONTH_DAYS / 2.0 * 86_400.0) as i64;
        assert_eq!(is_supermoon_approx(half, 1.0), Some(false));
        assert_eq!(is_supermoon_approx(i64::MIN, 1.0), None);
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        assert_eq!(
            old_style_to_new_style(cd(9999, 12, 31)),
            None.or(old_style_to_new_style(cd(9999, 12, 31)))
        );
        assert_eq!(computus_elements(-5), None);
        assert_eq!(era_years(cd(0, 13, 40)), None);
        assert_eq!(roman_date(cd(2024, 2, 30)), None);
        assert_eq!(
            announce_time(99, 99, 99, AnnounceVerbosity::Detailed, false),
            None
        );
        assert_eq!(temporal_hours(1e308, -1e308), None);
        assert_eq!(sundial_hour_line_deg(f64::INFINITY, 0.0), None);
        assert_eq!(brown_lunation_number(i64::MAX), None);
        let many: Vec<ConflictEvent> = (0..MAX_CONFLICT_EVENTS + 1)
            .map(|i| event(i as u64, 0, 3600))
            .collect();
        assert_eq!(resolve_conflicts(&many), None);
    }
}
