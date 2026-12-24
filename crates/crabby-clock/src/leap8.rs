//! Leap-8 depth: world-calendar conversion (Julian, Coptic,
//! Ethiopic, tabular Islamic, Hebrew, arithmetic Jalali,
//! Maya Long Count / Calendar Round, Chinese sexagenary
//! years), computing-epoch interchange (Windows FILETIME,
//! .NET ticks, WebKit/Chrome microseconds, Cocoa, Excel
//! 1900/1904 serials, OLE Automation dates, classic Mac OS
//! seconds, Unix sub-second scales), a quiet-hours alarm
//! policy (suppress/defer/exempt with batch staggering),
//! analog-clock hand geometry and SMPTE timecode (including
//! 29.97/59.94 drop-frame), and ISO 8601 time-interval /
//! repeating-interval parsing and expansion.
//!
//! Everything is pure and deterministic: callers pass
//! instants in, hostile inputs (oversized text, invalid
//! dates, non-finite floats, overflow-sized counts) are
//! refused or capped instead of panicking, and every list
//! result is bounded. Honest limits: the Islamic calendar
//! here is the tabular (civil/arithmetic) calendar, which
//! can differ by a day or two from observed/religious
//! month starts; the Jalali conversion is the 33-year-cycle
//! arithmetic calendar, which can differ by a day from the
//! official astronomical Persian calendar in some years;
//! the sexagenary year mapping is by year number and does
//! not model the Lunar New Year boundary (the cycle year
//! changes at Lunar New Year, not on 1 January); quiet
//! hours work at a fixed UTC offset (a window spanning a
//! DST transition still needs `dst::resolve_local` for the
//! wall-clock reading); Excel/OLE serials are decoded to
//! whole seconds.

use crate::leap7::{format_rfc3339, parse_iso_duration, parse_rfc3339};
use crate::planner::CivilDate;
use crate::time::{civil_from_unix, weekday_from_days, MAX_OFFSET_MIN, MIN_OFFSET_MIN};

/// Most alarm instants one quiet-hours batch evaluates.
pub const MAX_QUIET_BATCH: usize = 512;
/// Longest ISO interval text accepted.
pub const MAX_ISO_INTERVAL_CHARS: usize = 256;
/// Most occurrences one repeating-interval expansion returns.
pub const MAX_REPEATING_INTERVALS: usize = 256;
/// Longest SMPTE timecode text accepted.
pub const MAX_TIMECODE_CHARS: usize = 32;

fn valid_offset(offset_min: i32) -> bool {
    (MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min)
}

// ---------- World calendars ----------

/// A date in one of the [`CalendarKind`] calendars.
/// `year` uses astronomical numbering where the calendar
/// has a year zero (Julian); the other calendars here
/// start at year 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CalendarDate {
    pub year: i64,
    pub month: u32,
    pub day: u32,
}

impl CalendarDate {
    pub fn new(year: i64, month: u32, day: u32) -> Self {
        Self { year, month, day }
    }
}

/// Calendars convertible to and from proleptic Gregorian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CalendarKind {
    Julian,
    Coptic,
    Ethiopic,
    /// Tabular (civil/arithmetic) Islamic calendar.
    IslamicTabular,
    Hebrew,
    /// 33-year-cycle arithmetic Jalali (Persian) calendar.
    JalaliArithmetic,
}

const JULIAN_MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const COPTIC_MONTHS: [&str; 13] = [
    "Thout",
    "Paopi",
    "Hathor",
    "Koiak",
    "Tobi",
    "Meshir",
    "Paremhat",
    "Parmouti",
    "Pashons",
    "Paoni",
    "Epip",
    "Mesori",
    "Pi Kogi Enavot",
];
const ETHIOPIC_MONTHS: [&str; 13] = [
    "Meskerem", "Tikimt", "Hidar", "Tahsas", "Tir", "Yekatit", "Megabit", "Miyazya", "Ginbot",
    "Sene", "Hamle", "Nehase", "Pagumen",
];
const ISLAMIC_MONTHS: [&str; 12] = [
    "Muharram",
    "Safar",
    "Rabi' al-awwal",
    "Rabi' al-thani",
    "Jumada al-awwal",
    "Jumada al-thani",
    "Rajab",
    "Sha'ban",
    "Ramadan",
    "Shawwal",
    "Dhu al-Qa'dah",
    "Dhu al-Hijjah",
];
const JALALI_MONTHS: [&str; 12] = [
    "Farvardin",
    "Ordibehesht",
    "Khordad",
    "Tir",
    "Mordad",
    "Shahrivar",
    "Mehr",
    "Aban",
    "Azar",
    "Dey",
    "Bahman",
    "Esfand",
];

/// Hebrew month names in civil order (the year starts at
/// Tishri). In a leap year month 6 is Adar I and month 7
/// Adar II, shifting Nisan..Elul to 8..=13; in a common
/// year month 6 is Adar and Nisan..Elul are 7..=12.
fn hebrew_month_name(year: i64, month: u32) -> Option<&'static str> {
    const COMMON: [&str; 12] = [
        "Tishri", "Cheshvan", "Kislev", "Tevet", "Shevat", "Adar", "Nisan", "Iyar", "Sivan",
        "Tammuz", "Av", "Elul",
    ];
    const LEAP: [&str; 13] = [
        "Tishri", "Cheshvan", "Kislev", "Tevet", "Shevat", "Adar I", "Adar II", "Nisan", "Iyar",
        "Sivan", "Tammuz", "Av", "Elul",
    ];
    if hebrew_is_leap(year) {
        LEAP.get(month.checked_sub(1)? as usize).copied()
    } else {
        COMMON.get(month.checked_sub(1)? as usize).copied()
    }
}

fn hebrew_is_leap(year: i64) -> bool {
    // 7 leap years in each 19-year Metonic cycle. Reduce
    // first so huge years cannot overflow (proof round 3).
    (7 * year.rem_euclid(19) + 1) % 19 < 7
}

/// Days from the Hebrew epoch to the molad-based start of
/// `year`, before the postponement delay. This is the
/// classical elapsed-days computation (Dershowitz &
/// Reingold): months elapsed in the Metonic cycle, the
/// molad interval of 29d 12h 793 parts, and the
/// "lo ADU rosh" postponement folded in.
fn hebrew_elapsed_days(year: i64) -> i64 {
    let months = (235 * year - 234).div_euclid(19);
    let parts = 12_084 + 13_753 * months;
    let day = 29 * months + parts.div_euclid(25_920);
    if (3 * (day + 1)).rem_euclid(7) < 3 {
        day + 1
    } else {
        day
    }
}

fn hebrew_new_year_delay(year: i64) -> i64 {
    let ny0 = hebrew_elapsed_days(year - 1);
    let ny1 = hebrew_elapsed_days(year);
    let ny2 = hebrew_elapsed_days(year + 1);
    if ny2 - ny1 == 356 {
        2
    } else if ny1 - ny0 == 382 {
        1
    } else {
        0
    }
}

/// Rata Die number of 1 Tishri of `year` (R.D. 1 is
/// 1 January of year 1, Gregorian).
fn hebrew_new_year_rd(year: i64) -> i64 {
    -1_373_427 + hebrew_elapsed_days(year) + hebrew_new_year_delay(year)
}

fn hebrew_year_length(year: i64) -> i64 {
    hebrew_new_year_rd(year + 1) - hebrew_new_year_rd(year)
}

fn hebrew_month_length(year: i64, month: u32) -> Option<u32> {
    let length = hebrew_year_length(year);
    // Cheshvan gains a day in "complete" years (355/385);
    // Kislev loses one in "deficient" years (353/383).
    let cheshvan = if length % 10 == 5 { 30 } else { 29 };
    let kislev = if length % 10 == 3 { 29 } else { 30 };
    let leap = hebrew_is_leap(year);
    let len = match month {
        1 => 30,       // Tishri
        2 => cheshvan, // Cheshvan
        3 => kislev,   // Kislev
        4 => 29,       // Tevet
        5 => 30,       // Shevat
        6 => {
            if leap {
                30 // Adar I
            } else {
                29 // Adar
            }
        }
        7 => {
            if leap {
                29 // Adar II
            } else {
                30 // Nisan
            }
        }
        m => {
            // Nisan..Elul after the Adar block.
            let idx = if leap { m - 8 } else { m - 7 };
            match idx {
                0 => 30, // Nisan (leap years only reach here)
                1 => 29, // Iyar
                2 => 30, // Sivan
                3 => 29, // Tammuz
                4 => 30, // Av
                5 => 29, // Elul
                _ => return None,
            }
        }
    };
    Some(len)
}

fn jalali_is_leap(year: i64) -> bool {
    // Leap years of the 33-year arithmetic cycle.
    matches!(year.rem_euclid(33), 1 | 5 | 9 | 13 | 17 | 22 | 26 | 30)
}

fn jalali_days_before_year(year: i64) -> i64 {
    // Years 1..year, for year >= 1.
    let n = year - 1;
    let full = n / 33;
    let rem = n % 33;
    let mut leaps = full * 8;
    let mut r = 1;
    while r <= rem {
        if matches!(r, 1 | 5 | 9 | 13 | 17 | 22 | 26 | 30) {
            leaps += 1;
        }
        r += 1;
    }
    n * 365 + leaps
}

fn islamic_is_leap(year: i64) -> bool {
    // 11 leap years in each 30-year tabular cycle.
    (11 * year.rem_euclid(30) + 14) % 30 < 11
}

impl CalendarKind {
    pub fn name(self) -> &'static str {
        match self {
            CalendarKind::Julian => "Julian",
            CalendarKind::Coptic => "Coptic",
            CalendarKind::Ethiopic => "Ethiopic",
            CalendarKind::IslamicTabular => "Islamic (tabular)",
            CalendarKind::Hebrew => "Hebrew",
            CalendarKind::JalaliArithmetic => "Jalali (arithmetic)",
        }
    }

    pub fn months_in_year(self, year: i64) -> u32 {
        match self {
            CalendarKind::Coptic | CalendarKind::Ethiopic => 13,
            CalendarKind::Hebrew => {
                if hebrew_is_leap(year) {
                    13
                } else {
                    12
                }
            }
            _ => 12,
        }
    }

    pub fn is_leap_year(self, year: i64) -> bool {
        match self {
            CalendarKind::Julian => year.rem_euclid(4) == 0,
            CalendarKind::Coptic | CalendarKind::Ethiopic => year.rem_euclid(4) == 3,
            CalendarKind::IslamicTabular => islamic_is_leap(year),
            CalendarKind::Hebrew => hebrew_is_leap(year),
            CalendarKind::JalaliArithmetic => jalali_is_leap(year),
        }
    }

    pub fn days_in_month(self, year: i64, month: u32) -> Option<u32> {
        // Out-of-range years are refused: the Hebrew length
        // computation overflowed on huge years (proof
        // round 3), and is_valid already bounds years so.
        if !self.year_in_range(year) || month == 0 || month > self.months_in_year(year) {
            return None;
        }
        let len = match self {
            CalendarKind::Julian => match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                _ => {
                    if self.is_leap_year(year) {
                        29
                    } else {
                        28
                    }
                }
            },
            CalendarKind::Coptic | CalendarKind::Ethiopic => {
                if month <= 12 {
                    30
                } else if self.is_leap_year(year) {
                    6
                } else {
                    5
                }
            }
            CalendarKind::IslamicTabular => {
                if month == 12 {
                    if self.is_leap_year(year) {
                        30
                    } else {
                        29
                    }
                } else if month % 2 == 1 {
                    30
                } else {
                    29
                }
            }
            CalendarKind::Hebrew => return hebrew_month_length(year, month),
            CalendarKind::JalaliArithmetic => match month {
                1..=6 => 31,
                7..=11 => 30,
                _ => {
                    if self.is_leap_year(year) {
                        30
                    } else {
                        29
                    }
                }
            },
        };
        Some(len)
    }

    pub fn month_name(self, year: i64, month: u32) -> Option<&'static str> {
        let idx = month.checked_sub(1)? as usize;
        match self {
            CalendarKind::Julian => JULIAN_MONTHS.get(idx).copied(),
            CalendarKind::Coptic => COPTIC_MONTHS.get(idx).copied(),
            CalendarKind::Ethiopic => ETHIOPIC_MONTHS.get(idx).copied(),
            CalendarKind::IslamicTabular => ISLAMIC_MONTHS.get(idx).copied(),
            CalendarKind::Hebrew => hebrew_month_name(year, month),
            CalendarKind::JalaliArithmetic => JALALI_MONTHS.get(idx).copied(),
        }
    }

    fn year_in_range(self, year: i64) -> bool {
        match self {
            // Astronomical numbering, matching `CivilDate`.
            CalendarKind::Julian => (-9999..=9999).contains(&year),
            // Generous caps that still keep day arithmetic
            // far from overflow; conversions additionally
            // require the Gregorian result to be in range.
            CalendarKind::Hebrew => (1..=30_000).contains(&year),
            _ => (1..=20_000).contains(&year),
        }
    }

    /// Whether `date` is a real date in this calendar.
    pub fn is_valid(self, date: CalendarDate) -> bool {
        self.year_in_range(date.year)
            && date.day >= 1
            && self
                .days_in_month(date.year, date.month)
                .is_some_and(|len| date.day <= len)
    }

    /// Days since 1970-01-01 for a date in this calendar.
    fn to_days(self, date: CalendarDate) -> Option<i64> {
        if !self.is_valid(date) {
            return None;
        }
        let (y, m, d) = (date.year, date.month as i64, date.day as i64);
        let days = match self {
            CalendarKind::Julian => {
                // Julian Day Number, then JDN - 2440588.
                let a = (14 - m).div_euclid(12);
                let y2 = y + 4800 - a;
                let m2 = m + 12 * a - 3;
                let jdn = d + (153 * m2 + 2).div_euclid(5) + 365 * y2 + y2.div_euclid(4) - 32_083;
                jdn - 2_440_588
            }
            CalendarKind::Coptic | CalendarKind::Ethiopic => {
                // Epoch day counts anchored so that
                // 2024-09-11 = Coptic 1741-01-01 =
                // Ethiopic 2017-01-01. Leap years are
                // year % 4 == 3, so leap days before year
                // `y` number floor(y / 4).
                let epoch = if self == CalendarKind::Coptic {
                    -615_558
                } else {
                    -716_367
                };
                epoch + (y - 1) * 365 + y.div_euclid(4) + (m - 1) * 30 + (d - 1)
            }
            CalendarKind::IslamicTabular => {
                // Civil epoch: 1 Muharram 1 AH = JDN
                // 1948440 (19 July 622 proleptic Gregorian).
                let before_year = (y - 1) * 354 + (11 * (y - 1) + 14).div_euclid(30);
                let before_month = 29 * (m - 1) + m.div_euclid(2);
                1_948_440 - 2_440_588 + before_year + before_month + (d - 1)
            }
            CalendarKind::Hebrew => {
                let mut offset = d - 1;
                let mut month = 1;
                while month < date.month {
                    offset += hebrew_month_length(y, month)? as i64;
                    month += 1;
                }
                // R.D. 719163 is 1970-01-01.
                hebrew_new_year_rd(y) + offset - 719_163
            }
            CalendarKind::JalaliArithmetic => {
                // Anchored so 1403-01-01 = 2024-03-20.
                let before_month = if m <= 7 {
                    (m - 1) * 31
                } else {
                    6 * 31 + (m - 7) * 30
                };
                -492_268 + jalali_days_before_year(y) + before_month + (d - 1)
            }
        };
        Some(days)
    }

    /// Date in this calendar for a day count, `None` when
    /// it lands before year 1 (or outside the supported
    /// range) of a calendar without a year zero.
    fn from_days(self, days: i64) -> Option<CalendarDate> {
        let date = match self {
            CalendarKind::Julian => {
                // Richards' generic algorithm, Julian form.
                let jdn = days.checked_add(2_440_588)?;
                let f = jdn + 1401;
                let e = 4 * f + 3;
                let g = e.rem_euclid(1461).div_euclid(4);
                let h = 5 * g + 2;
                let day = h.rem_euclid(153).div_euclid(5) + 1;
                let month = (h.div_euclid(153) + 2).rem_euclid(12) + 1;
                let year = e.div_euclid(1461) - 4716 + (14 - month).div_euclid(12);
                CalendarDate::new(year, month as u32, day as u32)
            }
            CalendarKind::Coptic | CalendarKind::Ethiopic => {
                let epoch = if self == CalendarKind::Coptic {
                    -615_558
                } else {
                    -716_367
                };
                let since = days.checked_sub(epoch)?;
                if since < 0 {
                    return None;
                }
                // 1461 days per 4-year cycle.
                let mut year = since * 4 / 1461 + 1;
                let year_start = |y: i64| (y - 1) * 365 + y.div_euclid(4);
                while year_start(year + 1) <= since {
                    year += 1;
                }
                while year_start(year) > since {
                    year -= 1;
                }
                let doy = since - year_start(year);
                CalendarDate::new(year, (doy / 30 + 1) as u32, (doy % 30 + 1) as u32)
            }
            CalendarKind::IslamicTabular => {
                let since = days.checked_sub(1_948_440 - 2_440_588)?;
                if since < 0 {
                    return None;
                }
                // 10631 days per 30-year cycle.
                let mut year = since * 30 / 10_631 + 1;
                let year_start = |y: i64| (y - 1) * 354 + (11 * (y - 1) + 14).div_euclid(30);
                while year_start(year + 1) <= since {
                    year += 1;
                }
                while year_start(year) > since {
                    year -= 1;
                }
                let mut doy = since - year_start(year);
                let mut month = 1;
                loop {
                    let len = self.days_in_month(year, month)? as i64;
                    if doy < len {
                        break;
                    }
                    doy -= len;
                    month += 1;
                }
                CalendarDate::new(year, month, (doy + 1) as u32)
            }
            CalendarKind::Hebrew => {
                let rd = days.checked_add(719_163)?;
                if rd < hebrew_new_year_rd(1) {
                    return None;
                }
                let mut year = (rd - hebrew_new_year_rd(1)) / 366 + 1;
                while hebrew_new_year_rd(year + 1) <= rd {
                    year += 1;
                }
                while hebrew_new_year_rd(year) > rd {
                    year -= 1;
                }
                let mut doy = rd - hebrew_new_year_rd(year);
                let mut month = 1;
                loop {
                    let len = hebrew_month_length(year, month)? as i64;
                    if doy < len {
                        break;
                    }
                    doy -= len;
                    month += 1;
                }
                CalendarDate::new(year, month, (doy + 1) as u32)
            }
            CalendarKind::JalaliArithmetic => {
                let since = days.checked_sub(-492_268)?;
                if since < 0 {
                    return None;
                }
                // 12053 days per 33-year cycle.
                let mut year = since * 33 / 12_053 + 1;
                while jalali_days_before_year(year + 1) <= since {
                    year += 1;
                }
                while jalali_days_before_year(year) > since {
                    year -= 1;
                }
                let mut doy = since - jalali_days_before_year(year);
                let mut month = 1;
                loop {
                    let len = self.days_in_month(year, month)? as i64;
                    if doy < len {
                        break;
                    }
                    doy -= len;
                    month += 1;
                }
                CalendarDate::new(year, month, (doy + 1) as u32)
            }
        };
        self.is_valid(date).then_some(date)
    }

    /// Convert a date in this calendar to proleptic
    /// Gregorian. `None` for invalid dates or results
    /// outside the `CivilDate` year range.
    pub fn to_gregorian(self, date: CalendarDate) -> Option<CivilDate> {
        CivilDate::from_days(self.to_days(date)?)
    }

    /// Convert a proleptic Gregorian date into this
    /// calendar. `None` before the calendar's year 1.
    pub fn from_gregorian(self, date: CivilDate) -> Option<CalendarDate> {
        // A forged CivilDate must not read as 1970-01-01 via
        // the to_days fallback (proof round 3).
        if !date.is_valid() {
            return None;
        }
        self.from_days(date.to_days())
    }

    /// `3 Tishri 5785` style rendering, `None` if invalid.
    pub fn format_date(self, date: CalendarDate) -> Option<String> {
        if !self.is_valid(date) {
            return None;
        }
        Some(format!(
            "{} {} {}",
            date.day,
            self.month_name(date.year, date.month)?,
            date.year
        ))
    }
}

/// Convert directly between two calendars via the shared
/// day count.
pub fn convert_calendar(
    date: CalendarDate,
    from: CalendarKind,
    to: CalendarKind,
) -> Option<CalendarDate> {
    to.from_days(from.to_days(date)?)
}

// ---------- Maya Long Count / Calendar Round ----------

const TZOLKIN_NAMES: [&str; 20] = [
    "Imix", "Ik'", "Ak'bal", "K'an", "Chikchan", "Kimi", "Manik'", "Lamat", "Muluk", "Ok",
    "Chuwen", "Eb", "Ben", "Ix", "Men", "K'ib", "Kab'an", "Etz'nab", "Kawak", "Ajaw",
];
const HAAB_MONTHS: [&str; 19] = [
    "Pop", "Wo", "Sip", "Sotz'", "Sek", "Xul", "Yaxk'in", "Mol", "Ch'en", "Yax", "Sak", "Keh",
    "Mak", "K'ank'in", "Muwan", "Pax", "K'ayab", "Kumk'u", "Wayeb'",
];
/// Day count of 2012-12-21, Long Count 13.0.0.0.0 under
/// the GMT correlation (584283), Calendar Round
/// 4 Ajaw 3 K'ank'in.
const MAYA_ANCHOR_DAYS: i64 = 15_695;
const MAYA_ANCHOR_TOTAL: i64 = 13 * 144_000;

/// A Maya date: Long Count components plus the Calendar
/// Round (Tzolk'in + Haab') reading for the same day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MayanDate {
    pub baktun: i64,
    pub katun: u32,
    pub tun: u32,
    pub uinal: u32,
    pub kin: u32,
    /// Total days since the Long Count epoch (0.0.0.0.0).
    pub total_days: i64,
    pub tzolkin_number: u32,
    pub tzolkin_name: &'static str,
    pub haab_day: u32,
    pub haab_month: &'static str,
}

impl MayanDate {
    /// `13.0.0.0.0 4 Ajaw 3 K'ank'in`.
    pub fn format(&self) -> String {
        format!(
            "{}.{}.{}.{}.{} {} {} {} {}",
            self.baktun,
            self.katun,
            self.tun,
            self.uinal,
            self.kin,
            self.tzolkin_number,
            self.tzolkin_name,
            self.haab_day,
            self.haab_month
        )
    }
}

/// Maya date for a Gregorian day. `None` before the Long
/// Count epoch (11 August 3114 BC proleptic Gregorian
/// under the GMT correlation).
pub fn mayan_from_gregorian(date: CivilDate) -> Option<MayanDate> {
    if !date.is_valid() {
        return None;
    }
    let total = MAYA_ANCHOR_TOTAL + (date.to_days() - MAYA_ANCHOR_DAYS);
    if total < 0 {
        return None;
    }
    let diff = date.to_days() - MAYA_ANCHOR_DAYS;
    Some(MayanDate {
        baktun: total / 144_000,
        katun: ((total / 7_200) % 20) as u32,
        tun: ((total / 360) % 20) as u32,
        uinal: ((total / 20) % 18) as u32,
        kin: (total % 20) as u32,
        total_days: total,
        tzolkin_number: ((diff + 3).rem_euclid(13) + 1) as u32,
        tzolkin_name: TZOLKIN_NAMES[(19 + diff).rem_euclid(20) as usize],
        // Anchor Haab' position: 13*20 + 3 = 263.
        haab_day: ((263 + diff).rem_euclid(365) % 20) as u32,
        haab_month: HAAB_MONTHS[((263 + diff).rem_euclid(365) / 20) as usize],
    })
}

/// Gregorian date for Long Count components. `uinal` must
/// be 0..=17 (a tun is 18 uinals), the other components
/// 0..=19, and the result must land in `CivilDate` range.
pub fn gregorian_from_mayan(
    baktun: i64,
    katun: u32,
    tun: u32,
    uinal: u32,
    kin: u32,
) -> Option<CivilDate> {
    if !(0..=100).contains(&baktun) || katun > 19 || tun > 19 || uinal > 17 || kin > 19 {
        return None;
    }
    let total =
        baktun * 144_000 + katun as i64 * 7_200 + tun as i64 * 360 + uinal as i64 * 20 + kin as i64;
    CivilDate::from_days(MAYA_ANCHOR_DAYS + (total - MAYA_ANCHOR_TOTAL))
}

// ---------- Chinese sexagenary cycle ----------

const STEMS: [&str; 10] = [
    "Jia", "Yi", "Bing", "Ding", "Wu", "Ji", "Geng", "Xin", "Ren", "Gui",
];
const BRANCHES: [&str; 12] = [
    "Zi", "Chou", "Yin", "Mao", "Chen", "Si", "Wu", "Wei", "Shen", "You", "Xu", "Hai",
];
const ANIMALS: [&str; 12] = [
    "Rat", "Ox", "Tiger", "Rabbit", "Dragon", "Snake", "Horse", "Goat", "Monkey", "Rooster", "Dog",
    "Pig",
];
const ELEMENTS: [&str; 5] = ["Wood", "Fire", "Earth", "Metal", "Water"];

/// One year of the 60-year sexagenary cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SexagenaryYear {
    /// Position in the cycle, 0 (Jia-Zi) ..= 59.
    pub index: u32,
    pub stem: &'static str,
    pub branch: &'static str,
    pub element: &'static str,
    pub animal: &'static str,
    /// Even stems are yang, odd stems yin.
    pub yang: bool,
}

impl SexagenaryYear {
    /// `Jia-Chen (Wood Dragon)`.
    pub fn format(&self) -> String {
        format!(
            "{}-{} ({} {})",
            self.stem, self.branch, self.element, self.animal
        )
    }
}

fn sexagenary_at(index: u32) -> SexagenaryYear {
    let stem = (index % 10) as usize;
    let branch = (index % 12) as usize;
    SexagenaryYear {
        index,
        stem: STEMS[stem],
        branch: BRANCHES[branch],
        element: ELEMENTS[stem / 2],
        animal: ANIMALS[branch],
        yang: stem % 2 == 0,
    }
}

/// Sexagenary designation of a year number (4 CE and 1984
/// are Jia-Zi; 2024 is Jia-Chen, Wood Dragon). This maps
/// the year number only: the cycle year actually changes
/// at Lunar New Year, so dates in January/February before
/// Lunar New Year belong to the previous designation.
pub fn sexagenary_year(year: i64) -> Option<SexagenaryYear> {
    if !(1..=9999).contains(&year) {
        return None;
    }
    Some(sexagenary_at((year - 4).rem_euclid(60) as u32))
}

/// Next year at or after `from_year` whose designation
/// has stem `stem` (0..=9) and branch `branch` (0..=11).
/// Stem and branch parity must agree (only 60 of the 120
/// pairings occur); mismatched parity returns `None`.
pub fn next_sexagenary_year(from_year: i64, stem: u32, branch: u32) -> Option<i64> {
    if stem > 9 || branch > 11 || stem % 2 != branch % 2 {
        return None;
    }
    let start = sexagenary_year(from_year)?.index;
    let mut index = 0;
    while index < 60 {
        if index % 10 == stem && index % 12 == branch {
            let delta = (index + 60 - start) % 60;
            let year = from_year + delta as i64;
            return (year <= 9999).then_some(year);
        }
        index += 1;
    }
    None
}

/// Every calendar reading of one Gregorian day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorldCalendar {
    pub gregorian: CivilDate,
    pub julian: Option<CalendarDate>,
    pub coptic: Option<CalendarDate>,
    pub ethiopic: Option<CalendarDate>,
    pub islamic_tabular: Option<CalendarDate>,
    pub hebrew: Option<CalendarDate>,
    pub jalali_arithmetic: Option<CalendarDate>,
    pub mayan: Option<MayanDate>,
    pub sexagenary: Option<SexagenaryYear>,
}

/// All calendar readings of a Gregorian date at once.
/// Individual fields are `None` before that calendar's
/// epoch (e.g. Hebrew before 3761 BC, Maya before
/// 3114 BC).
pub fn world_calendar(date: CivilDate) -> WorldCalendar {
    WorldCalendar {
        gregorian: date,
        julian: CalendarKind::Julian.from_gregorian(date),
        coptic: CalendarKind::Coptic.from_gregorian(date),
        ethiopic: CalendarKind::Ethiopic.from_gregorian(date),
        islamic_tabular: CalendarKind::IslamicTabular.from_gregorian(date),
        hebrew: CalendarKind::Hebrew.from_gregorian(date),
        jalali_arithmetic: CalendarKind::JalaliArithmetic.from_gregorian(date),
        mayan: mayan_from_gregorian(date),
        sexagenary: sexagenary_year(date.year),
    }
}

// ---------- Computing-epoch interchange ----------

/// Unix seconds of 1601-01-01 (FILETIME / WebKit epoch).
pub const FILETIME_EPOCH_UNIX: i64 = -11_644_473_600;
/// Unix seconds of 1900-01-01 (Excel 1900 serial 1).
pub const EXCEL_1900_EPOCH_UNIX: i64 = -2_208_988_800;
/// Unix seconds of 1904-01-01 (Excel 1904 / classic Mac).
pub const MAC_EPOCH_UNIX: i64 = -2_082_844_800;
/// Unix seconds of 1899-12-30 (OLE Automation epoch).
pub const OLE_EPOCH_UNIX: i64 = -2_209_161_600;
/// Unix seconds of 2001-01-01 (Cocoa / Core Data epoch).
pub const COCOA_EPOCH_UNIX: i64 = 978_307_200;
/// Unix day count of 0001-01-01 (.NET ticks epoch).
const DOTNET_EPOCH_DAYS: i64 = -719_162;

/// Windows FILETIME (100 ns ticks since 1601-01-01) to
/// Unix seconds plus the sub-second remainder in 100 ns
/// units (0..=9_999_999). Negative FILETIME is refused.
pub fn filetime_to_unix(filetime: i64) -> Option<(i64, u32)> {
    if filetime < 0 {
        return None;
    }
    Some((
        FILETIME_EPOCH_UNIX + filetime / 10_000_000,
        (filetime % 10_000_000) as u32,
    ))
}

/// Unix seconds plus a 100 ns remainder to FILETIME.
/// `None` before 1601 or on overflow.
pub fn unix_to_filetime(unix_secs: i64, remainder_100ns: u32) -> Option<i64> {
    if remainder_100ns >= 10_000_000 {
        return None;
    }
    let since = unix_secs.checked_sub(FILETIME_EPOCH_UNIX)?;
    if since < 0 {
        return None;
    }
    since
        .checked_mul(10_000_000)?
        .checked_add(remainder_100ns as i64)
}

/// .NET ticks (100 ns since 0001-01-01) to Unix seconds
/// plus the 100 ns remainder. Negative ticks refused.
pub fn dotnet_ticks_to_unix(ticks: i64) -> Option<(i64, u32)> {
    if ticks < 0 {
        return None;
    }
    let epoch_secs = DOTNET_EPOCH_DAYS * 86_400;
    Some((epoch_secs + ticks / 10_000_000, (ticks % 10_000_000) as u32))
}

/// Unix seconds plus a 100 ns remainder to .NET ticks.
pub fn unix_to_dotnet_ticks(unix_secs: i64, remainder_100ns: u32) -> Option<i64> {
    if remainder_100ns >= 10_000_000 {
        return None;
    }
    let since = unix_secs.checked_sub(DOTNET_EPOCH_DAYS * 86_400)?;
    if since < 0 {
        return None;
    }
    since
        .checked_mul(10_000_000)?
        .checked_add(remainder_100ns as i64)
}

/// WebKit/Chrome time (microseconds since 1601-01-01) to
/// Unix seconds plus the microsecond remainder.
pub fn webkit_micros_to_unix(micros: i64) -> Option<(i64, u32)> {
    if micros < 0 {
        return None;
    }
    Some((
        FILETIME_EPOCH_UNIX + micros / 1_000_000,
        (micros % 1_000_000) as u32,
    ))
}

/// Unix seconds plus a microsecond remainder to
/// WebKit/Chrome microseconds.
pub fn unix_to_webkit_micros(unix_secs: i64, remainder_micros: u32) -> Option<i64> {
    if remainder_micros >= 1_000_000 {
        return None;
    }
    let since = unix_secs.checked_sub(FILETIME_EPOCH_UNIX)?;
    if since < 0 {
        return None;
    }
    since
        .checked_mul(1_000_000)?
        .checked_add(remainder_micros as i64)
}

/// Cocoa/Core Data seconds (since 2001-01-01, fractional)
/// to Unix seconds, rounded to the nearest second.
/// Non-finite or absurd magnitudes are refused.
pub fn cocoa_to_unix(cocoa_secs: f64) -> Option<i64> {
    if !cocoa_secs.is_finite() || cocoa_secs.abs() > 3.0e11 {
        return None;
    }
    Some(COCOA_EPOCH_UNIX + cocoa_secs.round() as i64)
}

/// Unix seconds to Cocoa/Core Data seconds.
pub fn unix_to_cocoa(unix_secs: i64) -> f64 {
    // Float subtraction: i64 subtraction overflows at
    // i64::MIN and wraps to the wrong sign.
    unix_secs as f64 - COCOA_EPOCH_UNIX as f64
}

/// Excel 1900-system serial to Unix seconds. Serial 1 is
/// 1900-01-01; the fictitious 1900-02-29 (serial 60, the
/// Lotus 1-2-3 compatibility bug) is refused rather than
/// mapped onto a real day, as are serials below 1.
pub fn excel_1900_serial_to_unix(serial: f64) -> Option<i64> {
    // Exclusive cap: 2958466 is 10000-01-01, a day past
    // Excel's maximum (proof round 13).
    if !serial.is_finite() || !(1.0..2_958_466.0).contains(&serial) {
        return None;
    }
    if (60.0..61.0).contains(&serial) {
        return None;
    }
    let days = if serial < 60.0 {
        serial - 1.0
    } else {
        serial - 2.0
    };
    Some(EXCEL_1900_EPOCH_UNIX + (days * 86_400.0).round() as i64)
}

/// Unix seconds to an Excel 1900-system serial. `None`
/// before 1900-01-01. Instants on/after 1900-03-01 carry
/// the extra fictitious day, matching Excel.
pub fn unix_to_excel_1900_serial(unix_secs: i64) -> Option<f64> {
    let since = unix_secs.checked_sub(EXCEL_1900_EPOCH_UNIX)?;
    if since < 0 {
        return None;
    }
    // 1900-03-01 is 59 real days after 1900-01-01.
    let bug = if since >= 59 * 86_400 { 1.0 } else { 0.0 };
    let serial = since as f64 / 86_400.0 + 1.0 + bug;
    // Never mint a serial the inverse refuses (proof 12),
    // including the year-10000 serial (proof 13).
    (serial < 2_958_466.0).then_some(serial)
}

/// Excel 1904-system serial to Unix seconds (serial 0 is
/// 1904-01-01; no fictitious leap day in this system).
pub fn excel_1904_serial_to_unix(serial: f64) -> Option<i64> {
    if !serial.is_finite() || !(0.0..2_957_004.0).contains(&serial) {
        return None;
    }
    Some(MAC_EPOCH_UNIX + (serial * 86_400.0).round() as i64)
}

/// Unix seconds to an Excel 1904-system serial.
pub fn unix_to_excel_1904_serial(unix_secs: i64) -> Option<f64> {
    let since = unix_secs.checked_sub(MAC_EPOCH_UNIX)?;
    if since < 0 {
        return None;
    }
    let serial = since as f64 / 86_400.0;
    (serial < 2_957_004.0).then_some(serial)
}

/// OLE Automation date (days since 1899-12-30) to Unix
/// seconds. Negative values are refused: their fractional
/// part has sign quirks in the original definition that
/// are not modelled here.
pub fn ole_date_to_unix(ole: f64) -> Option<i64> {
    if !ole.is_finite() || !(0.0..2_958_466.0).contains(&ole) {
        return None;
    }
    Some(OLE_EPOCH_UNIX + (ole * 86_400.0).round() as i64)
}

/// Unix seconds to an OLE Automation date.
pub fn unix_to_ole_date(unix_secs: i64) -> Option<f64> {
    let since = unix_secs.checked_sub(OLE_EPOCH_UNIX)?;
    if since < 0 {
        return None;
    }
    let ole = since as f64 / 86_400.0;
    (ole < 2_958_466.0).then_some(ole)
}

/// Classic Mac OS seconds (unsigned 32-bit count since
/// 1904-01-01, wrapping in February 2040) to Unix
/// seconds, with `era` counting wraps (0 before 2040).
/// Treated as UTC; the original count was local time.
pub fn mac_classic_to_unix(secs: u32, era: u32) -> Option<i64> {
    if era > 100 {
        return None;
    }
    Some(MAC_EPOCH_UNIX + era as i64 * 4_294_967_296 + secs as i64)
}

/// Unix seconds to classic Mac OS `(era, seconds)`.
pub fn unix_to_mac_classic(unix_secs: i64) -> Option<(u32, u32)> {
    let since = unix_secs.checked_sub(MAC_EPOCH_UNIX)?;
    if since < 0 {
        return None;
    }
    // The inverse caps era at 100; never mint beyond it.
    let era = since / 4_294_967_296;
    if era > 100 {
        return None;
    }
    Some((era as u32, (since % 4_294_967_296) as u32))
}

/// Checked Unix sub-second conversions. Each returns
/// `None` on overflow instead of wrapping.
pub fn unix_secs_to_millis(unix_secs: i64) -> Option<i64> {
    unix_secs.checked_mul(1_000)
}

pub fn unix_millis_to_secs(millis: i64) -> (i64, u32) {
    (millis.div_euclid(1_000), millis.rem_euclid(1_000) as u32)
}

pub fn unix_secs_to_micros(unix_secs: i64) -> Option<i64> {
    unix_secs.checked_mul(1_000_000)
}

pub fn unix_micros_to_secs(micros: i64) -> (i64, u32) {
    (
        micros.div_euclid(1_000_000),
        micros.rem_euclid(1_000_000) as u32,
    )
}

pub fn unix_secs_to_nanos(unix_secs: i64) -> Option<i64> {
    unix_secs.checked_mul(1_000_000_000)
}

pub fn unix_nanos_to_secs(nanos: i64) -> (i64, u32) {
    (
        nanos.div_euclid(1_000_000_000),
        nanos.rem_euclid(1_000_000_000) as u32,
    )
}

/// One instant read in every supported epoch scale.
/// Fields are `None` where the instant predates that
/// epoch or overflows its count.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EpochReadings {
    pub unix_secs: i64,
    pub filetime: Option<i64>,
    pub dotnet_ticks: Option<i64>,
    pub webkit_micros: Option<i64>,
    pub cocoa_secs: f64,
    pub excel_1900_serial: Option<f64>,
    pub excel_1904_serial: Option<f64>,
    pub ole_date: Option<f64>,
    pub mac_classic: Option<(u32, u32)>,
    /// Rata Die number with fractional day (R.D. 1.0 is
    /// midnight at the start of 1 January of year 1).
    pub rata_die: f64,
}

/// Read one instant in every epoch scale at once.
pub fn epoch_readings(unix_secs: i64) -> EpochReadings {
    EpochReadings {
        unix_secs,
        filetime: unix_to_filetime(unix_secs, 0),
        dotnet_ticks: unix_to_dotnet_ticks(unix_secs, 0),
        webkit_micros: unix_to_webkit_micros(unix_secs, 0),
        cocoa_secs: unix_to_cocoa(unix_secs),
        excel_1900_serial: unix_to_excel_1900_serial(unix_secs),
        excel_1904_serial: unix_to_excel_1904_serial(unix_secs),
        ole_date: unix_to_ole_date(unix_secs),
        mac_classic: unix_to_mac_classic(unix_secs),
        rata_die: 719_163.0 + unix_secs as f64 / 86_400.0,
    }
}

// ---------- Quiet-hours alarm policy ----------

/// A daily quiet window (do-not-disturb). `start_min` and
/// `end_min` are minutes after local midnight; a window
/// with `start_min > end_min` wraps past midnight (22:00
/// to 07:00). `days_mask` bit 0 is Sunday .. bit 6
/// Saturday and names the day the window *starts*, so a
/// Friday 22:00-07:00 window covers early Saturday.
/// `end_min` may be 1440 (midnight at the day's end).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietWindow {
    pub start_min: u16,
    pub end_min: u16,
    pub days_mask: u8,
}

impl QuietWindow {
    /// `None` for out-of-range minutes, an empty day mask,
    /// mask bits outside Sunday..Saturday, or a zero-length
    /// window (`start == end` is ambiguous between "never"
    /// and "all day", so it is refused; use two windows or
    /// a 0..1440 window for all-day quiet).
    pub fn new(start_min: u16, end_min: u16, days_mask: u8) -> Option<Self> {
        if start_min >= 1440 || end_min > 1440 || days_mask == 0 || days_mask & !0x7f != 0 {
            return None;
        }
        if start_min == end_min % 1440 && end_min != 1440 {
            return None;
        }
        if start_min == 0 && end_min == 1440 {
            // All-day window: valid and unambiguous.
            return Some(Self {
                start_min,
                end_min,
                days_mask,
            });
        }
        if start_min == end_min {
            return None;
        }
        Some(Self {
            start_min,
            end_min,
            days_mask,
        })
    }

    fn wraps(self) -> bool {
        self.start_min > self.end_min
    }

    /// Whether the (public) fields form a window `new`
    /// would accept.
    fn is_valid(self) -> bool {
        QuietWindow::new(self.start_min, self.end_min, self.days_mask).is_some()
    }

    /// Length of one window occurrence in minutes (0 for a
    /// forged window outside `new`'s contract).
    pub fn duration_min(self) -> u32 {
        if !self.is_valid() {
            return 0;
        }
        if self.wraps() {
            (1440 - self.start_min as u32) + self.end_min as u32
        } else {
            self.end_min as u32 - self.start_min as u32
        }
    }

    fn starts_on(self, weekday: u32) -> bool {
        self.days_mask & (1u8 << (weekday % 7)) != 0
    }

    /// Whether a local weekday/minute reading is inside
    /// the window. `weekday` is 0=Sunday..6=Saturday and
    /// `minute` is minutes after local midnight.
    pub fn contains_local(self, weekday: u32, minute: u32) -> bool {
        if weekday > 6 || minute >= 1440 || !self.is_valid() {
            return false;
        }
        let (start, end) = (self.start_min as u32, self.end_min as u32);
        if self.wraps() {
            (self.starts_on(weekday) && minute >= start)
                || (self.starts_on((weekday + 6) % 7) && minute < end)
        } else {
            self.starts_on(weekday) && minute >= start && minute < end
        }
    }

    /// Minutes from a local reading until the window ends,
    /// when the reading is inside the window.
    pub fn minutes_until_end(self, weekday: u32, minute: u32) -> Option<u32> {
        if !self.contains_local(weekday, minute) {
            return None;
        }
        let end = self.end_min as u32;
        Some(if self.wraps() && minute >= self.start_min as u32 {
            (1440 - minute) + end
        } else {
            end - minute
        })
    }

    /// Total quiet minutes in a week.
    pub fn quiet_minutes_per_week(self) -> u32 {
        self.duration_min() * self.days_mask.count_ones()
    }
}

/// What to do with an alarm that lands in quiet hours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuietPolicy {
    /// Ring at the end of the window instead.
    Defer,
    /// Do not ring at all.
    Suppress,
}

/// Outcome of evaluating one alarm instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuietDecision {
    /// Outside quiet hours: ring as scheduled.
    Allowed,
    /// Inside quiet hours but marked exempt (e.g. a
    /// wake-up alarm the user flagged as critical).
    Exempt,
    /// Deferred to the window's end.
    Deferred { until_unix: i64 },
    /// Suppressed; the window would have ended then.
    Suppressed { window_end_unix: i64 },
}

impl QuietDecision {
    /// When the alarm will actually ring, if it rings.
    pub fn effective_unix(self, scheduled_unix: i64) -> Option<i64> {
        match self {
            QuietDecision::Allowed | QuietDecision::Exempt => Some(scheduled_unix),
            QuietDecision::Deferred { until_unix } => Some(until_unix),
            QuietDecision::Suppressed { .. } => None,
        }
    }
}

fn local_reading(unix_secs: i64, offset_min: i32) -> Option<(u32, u32, u32)> {
    if !valid_offset(offset_min) {
        return None;
    }
    let civil = civil_from_unix(unix_secs, offset_min);
    if !(-9999..=9999).contains(&civil.year) {
        return None;
    }
    Some((civil.weekday, civil.hour * 60 + civil.minute, civil.second))
}

/// First instant at or after `unix_secs` that is outside
/// the quiet window (the instant itself when already
/// outside). Works at a fixed UTC offset.
pub fn next_allowed_instant(unix_secs: i64, offset_min: i32, window: QuietWindow) -> Option<i64> {
    if !window.is_valid() {
        return None;
    }
    // Step occurrence by occurrence: consecutive all-day
    // windows chain (weekday-only quiet lifts Saturday),
    // and a window that never lifts within a week is None
    // rather than a deferral into itself.
    let mut cursor = unix_secs;
    for _ in 0..8 {
        let (weekday, minute, second) = local_reading(cursor, offset_min)?;
        match window.minutes_until_end(weekday, minute) {
            None => return Some(cursor),
            Some(minutes) => {
                cursor = cursor.checked_add(minutes as i64 * 60 - second as i64)?;
            }
        }
    }
    let (weekday, minute, _) = local_reading(cursor, offset_min)?;
    if window.contains_local(weekday, minute) {
        None
    } else {
        Some(cursor)
    }
}

/// Evaluate one alarm instant against a quiet window.
pub fn evaluate_quiet(
    unix_secs: i64,
    offset_min: i32,
    window: QuietWindow,
    policy: QuietPolicy,
    exempt: bool,
) -> Option<QuietDecision> {
    // A forged window (public fields `new` would refuse)
    // must not read as "outside quiet hours": `contains_local`
    // is false for it, which would otherwise answer Allowed.
    if !window.is_valid() {
        return None;
    }
    let (weekday, minute, _) = local_reading(unix_secs, offset_min)?;
    if !window.contains_local(weekday, minute) {
        return Some(QuietDecision::Allowed);
    }
    if exempt {
        return Some(QuietDecision::Exempt);
    }
    let end = next_allowed_instant(unix_secs, offset_min, window)?;
    Some(match policy {
        QuietPolicy::Defer => QuietDecision::Deferred { until_unix: end },
        QuietPolicy::Suppress => QuietDecision::Suppressed {
            window_end_unix: end,
        },
    })
}

/// Where a snooze of `snooze_min` minutes from `now_unix`
/// lands under the quiet policy: the snooze target when
/// allowed/exempt, the window end when deferred, and
/// `None` when suppressed (or on invalid input).
pub fn snooze_through_quiet(
    now_unix: i64,
    snooze_min: u32,
    offset_min: i32,
    window: QuietWindow,
    policy: QuietPolicy,
    exempt: bool,
) -> Option<i64> {
    if snooze_min == 0 || snooze_min > 1440 {
        return None;
    }
    let target = now_unix.checked_add(snooze_min as i64 * 60)?;
    evaluate_quiet(target, offset_min, window, policy, exempt)?.effective_unix(target)
}

/// One evaluated alarm in a quiet-hours batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietOutcome {
    pub scheduled_unix: i64,
    pub decision: QuietDecision,
    /// When it will ring after deferral staggering, if it
    /// rings at all.
    pub effective_unix: Option<i64>,
}

/// Evaluate a batch of alarm instants (at most
/// [`MAX_QUIET_BATCH`]) against one window. Alarms
/// deferred to the same window end are staggered by
/// `stagger_min` minutes each in input order, so a stack
/// of overnight alarms does not all ring in the same
/// minute when quiet hours lift; `stagger_min` 0 disables
/// staggering. `exempt` is parallel to `instants` (a
/// shorter slice means the rest are not exempt).
pub fn apply_quiet_policy(
    instants: &[i64],
    exempt: &[bool],
    offset_min: i32,
    window: QuietWindow,
    policy: QuietPolicy,
    stagger_min: u32,
) -> Option<Vec<QuietOutcome>> {
    if instants.len() > MAX_QUIET_BATCH || stagger_min > 120 || !valid_offset(offset_min) {
        return None;
    }
    let mut outcomes = Vec::with_capacity(instants.len());
    let mut deferred_to: Vec<(i64, u32)> = Vec::new();
    for (i, &instant) in instants.iter().enumerate() {
        let is_exempt = exempt.get(i).copied().unwrap_or(false);
        let decision = evaluate_quiet(instant, offset_min, window, policy, is_exempt)?;
        let effective = match decision {
            QuietDecision::Deferred { until_unix } => {
                let slot = deferred_to
                    .iter_mut()
                    .find(|(end, _)| *end == until_unix)
                    .map(|(_, count)| {
                        let slot = *count;
                        *count += 1;
                        slot
                    })
                    .unwrap_or_else(|| {
                        deferred_to.push((until_unix, 1));
                        0
                    });
                Some(until_unix.checked_add(slot as i64 * stagger_min as i64 * 60)?)
            }
            other => other.effective_unix(instant),
        };
        outcomes.push(QuietOutcome {
            scheduled_unix: instant,
            decision,
            effective_unix: effective,
        });
    }
    Some(outcomes)
}

/// Counts by outcome for a quiet-hours batch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuietSummary {
    pub allowed: usize,
    pub exempt: usize,
    pub deferred: usize,
    pub suppressed: usize,
}

pub fn summarize_quiet(outcomes: &[QuietOutcome]) -> QuietSummary {
    let mut summary = QuietSummary::default();
    for outcome in outcomes {
        match outcome.decision {
            QuietDecision::Allowed => summary.allowed += 1,
            QuietDecision::Exempt => summary.exempt += 1,
            QuietDecision::Deferred { .. } => summary.deferred += 1,
            QuietDecision::Suppressed { .. } => summary.suppressed += 1,
        }
    }
    summary
}

/// Minutes per week covered by both windows, and minutes
/// covered by either. Computed by scanning the week's
/// 10,080 minutes, so wrapping windows and day masks are
/// handled exactly.
pub fn quiet_overlap_minutes(a: QuietWindow, b: QuietWindow) -> (u32, u32) {
    let mut both = 0;
    let mut either = 0;
    for weekday in 0..7u32 {
        for minute in 0..1440u32 {
            let in_a = a.contains_local(weekday, minute);
            let in_b = b.contains_local(weekday, minute);
            if in_a && in_b {
                both += 1;
            }
            if in_a || in_b {
                either += 1;
            }
        }
    }
    (both, either)
}

/// Weekday of a Unix instant at a fixed offset
/// (0=Sunday), exposed for quiet-window callers.
pub fn weekday_at(unix_secs: i64, offset_min: i32) -> Option<u32> {
    if !valid_offset(offset_min) {
        return None;
    }
    let local = unix_secs.checked_add(offset_min as i64 * 60)?;
    Some(weekday_from_days(local.div_euclid(86_400)))
}

// ---------- Analog hand geometry ----------

/// Hand angles in degrees clockwise from 12 for a clock
/// reading: `(hour, minute, second)`, each in `[0, 360)`.
/// The hour hand moves continuously (halfway between
/// numerals at half past), as does the minute hand.
pub fn hand_angles_deg(
    hour: u32,
    minute: u32,
    second: u32,
    millis: u32,
) -> Option<(f64, f64, f64)> {
    if hour > 23 || minute > 59 || second > 59 || millis > 999 {
        return None;
    }
    let secs = second as f64 + millis as f64 / 1000.0;
    let minute_angle = (minute as f64 + secs / 60.0) * 6.0;
    let hour_angle = ((hour % 12) as f64 + minute as f64 / 60.0 + secs / 3600.0) * 30.0;
    Some((hour_angle % 360.0, minute_angle % 360.0, secs * 6.0))
}

/// Smaller angle between the hour and minute hands, in
/// degrees `[0, 180]`.
pub fn angle_between_hands_deg(hour: u32, minute: u32, second: u32) -> Option<f64> {
    let (hour_angle, minute_angle, _) = hand_angles_deg(hour, minute, second, 0)?;
    let diff = (hour_angle - minute_angle).abs() % 360.0;
    Some(if diff > 180.0 { 360.0 - diff } else { diff })
}

/// Configurations of the hour and minute hands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandEvent {
    /// Hands overlap (11 times per 12 hours).
    Coincidence,
    /// Hands point opposite ways (11 per 12 hours).
    Opposition,
    /// Hands at right angles (22 per 12 hours).
    RightAngle,
}

/// Seconds-of-day of the next hand event strictly after
/// `secs_of_day` (which must be in `[0, 86400)`). The
/// result may be >= 86400 when the next event falls after
/// midnight; subtract 86400 for the next day's reading.
pub fn next_hand_event_secs(secs_of_day: f64, event: HandEvent) -> Option<f64> {
    if !secs_of_day.is_finite() || !(0.0..86_400.0).contains(&secs_of_day) {
        return None;
    }
    // The minute hand gains a full turn on the hour hand
    // every 43200/11 seconds.
    let period = 43_200.0 / 11.0;
    let phase = (secs_of_day % period) / period; // 0 at a coincidence
    let targets: &[f64] = match event {
        HandEvent::Coincidence => &[0.0],
        HandEvent::Opposition => &[0.5],
        HandEvent::RightAngle => &[0.25, 0.75],
    };
    let mut best = f64::INFINITY;
    for &target in targets {
        let mut delta = target - phase;
        if delta <= 1e-9 {
            delta += 1.0;
        }
        best = best.min(delta * period);
    }
    Some(secs_of_day + best)
}

/// The reading a vertical mirror shows for a clock
/// reading `hour:minute` (12-hour dial): 12:00 mirrors to
/// 12:00, 3:00 to 9:00, 6:30 to 5:30.
pub fn mirror_time(hour: u32, minute: u32) -> Option<(u32, u32)> {
    if hour > 12 || minute > 59 {
        return None;
    }
    let total = (hour % 12) * 60 + minute;
    let mirrored = (720 - total) % 720;
    let h = mirrored / 60;
    Some((if h == 0 { 12 } else { h }, mirrored % 60))
}

/// Whether two hand angles could be a real clock position
/// with the hands swapped: the minute angle must match
/// the fractional part of the hour angle. Angles are
/// degrees clockwise from 12; `tolerance_deg` absorbs
/// reading error. Most positions fail this test, which is
/// why swapped-hand puzzles usually have few solutions.
pub fn swapped_hands_valid(hour_angle: f64, minute_angle: f64, tolerance_deg: f64) -> bool {
    if !hour_angle.is_finite()
        || !minute_angle.is_finite()
        || !tolerance_deg.is_finite()
        || !(0.0..=45.0).contains(&tolerance_deg)
    {
        return false;
    }
    let hour_angle = hour_angle.rem_euclid(360.0);
    let minute_angle = minute_angle.rem_euclid(360.0);
    // A real position: minute angle = 12 * (hour angle mod
    // 30). Swapped: hour angle = 12 * (minute angle mod 30)
    // must also hold for the swapped reading to be valid.
    let implied_minute = (hour_angle % 30.0) * 12.0;
    let implied_hour = (minute_angle % 30.0) * 12.0;
    let angular_gap = |a: f64, b: f64| {
        let diff = (a - b).abs() % 360.0;
        if diff > 180.0 {
            360.0 - diff
        } else {
            diff
        }
    };
    angular_gap(implied_minute, minute_angle) <= tolerance_deg
        && angular_gap(implied_hour, hour_angle) <= tolerance_deg
}

// ---------- SMPTE timecode ----------

/// Broadcast frame rates with SMPTE timecode labelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRate {
    Fps24,
    Fps25,
    /// 30000/1001 fps with drop-frame labelling.
    Fps2997Drop,
    Fps30,
    Fps50,
    /// 60000/1001 fps with drop-frame labelling.
    Fps5994Drop,
    Fps60,
}

impl FrameRate {
    /// Frames per second used for labelling (30 for 29.97).
    pub fn nominal_fps(self) -> u32 {
        match self {
            FrameRate::Fps24 => 24,
            FrameRate::Fps25 => 25,
            FrameRate::Fps2997Drop | FrameRate::Fps30 => 30,
            FrameRate::Fps50 => 50,
            FrameRate::Fps5994Drop | FrameRate::Fps60 => 60,
        }
    }

    /// True frame rate.
    pub fn actual_fps(self) -> f64 {
        match self {
            FrameRate::Fps2997Drop => 30_000.0 / 1001.0,
            FrameRate::Fps5994Drop => 60_000.0 / 1001.0,
            other => other.nominal_fps() as f64,
        }
    }

    pub fn is_drop_frame(self) -> bool {
        matches!(self, FrameRate::Fps2997Drop | FrameRate::Fps5994Drop)
    }

    /// Frame labels skipped at most minute boundaries
    /// (2 for 29.97, 4 for 59.94, 0 otherwise). No frames
    /// are dropped from the video; only labels are skipped
    /// so the timecode tracks wall time.
    pub fn drop_count(self) -> u32 {
        match self {
            FrameRate::Fps2997Drop => 2,
            FrameRate::Fps5994Drop => 4,
            _ => 0,
        }
    }

    /// Parse `24`, `25`, `29.97`, `29.97df`, `30`, `50`,
    /// `59.94`, `59.94df`, `60` (case-insensitive).
    pub fn from_name(text: &str) -> Option<Self> {
        if text.len() > MAX_TIMECODE_CHARS {
            return None;
        }
        match text.trim().to_ascii_lowercase().as_str() {
            "24" => Some(FrameRate::Fps24),
            "25" => Some(FrameRate::Fps25),
            "29.97" | "29.97df" | "30000/1001" => Some(FrameRate::Fps2997Drop),
            "30" => Some(FrameRate::Fps30),
            "50" => Some(FrameRate::Fps50),
            "59.94" | "59.94df" | "60000/1001" => Some(FrameRate::Fps5994Drop),
            "60" => Some(FrameRate::Fps60),
            _ => None,
        }
    }
}

/// An SMPTE timecode label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timecode {
    pub hours: u32,
    pub minutes: u32,
    pub seconds: u32,
    pub frames: u32,
}

impl Timecode {
    /// Whether this label exists at `rate`: fields in
    /// range, frame below the nominal rate, and not one of
    /// the labels drop-frame numbering skips.
    pub fn is_valid(self, rate: FrameRate) -> bool {
        if self.hours > 23
            || self.minutes > 59
            || self.seconds > 59
            || self.frames >= rate.nominal_fps()
        {
            return false;
        }
        !(rate.is_drop_frame()
            && self.minutes % 10 != 0
            && self.seconds == 0
            && self.frames < rate.drop_count())
    }

    /// `HH:MM:SS:FF`, with `;` before the frames for
    /// drop-frame rates (`HH:MM:SS;FF`), per convention.
    pub fn format(self, rate: FrameRate) -> String {
        let sep = if rate.is_drop_frame() { ';' } else { ':' };
        format!(
            "{:02}:{:02}:{:02}{}{:02}",
            self.hours, self.minutes, self.seconds, sep, self.frames
        )
    }
}

/// Frame count (from 00:00:00:00) for a timecode label.
/// `None` for labels that do not exist at `rate`.
pub fn timecode_to_frames(tc: Timecode, rate: FrameRate) -> Option<i64> {
    if !tc.is_valid(rate) {
        return None;
    }
    let nominal = rate.nominal_fps() as i64;
    let total_minutes = 60 * tc.hours as i64 + tc.minutes as i64;
    let labelled = nominal * (3600 * tc.hours as i64 + 60 * tc.minutes as i64 + tc.seconds as i64)
        + tc.frames as i64;
    Some(labelled - rate.drop_count() as i64 * (total_minutes - total_minutes / 10))
}

/// Timecode label for a frame count from 00:00:00:00.
/// Labels wrap at 24 hours; counts beyond a day (or
/// negative) are refused instead of wrapping silently.
pub fn frames_to_timecode(frames: i64, rate: FrameRate) -> Option<Timecode> {
    let nominal = rate.nominal_fps() as i64;
    // Bound before the drop-frame adjustment, which
    // overflowed on huge counts (proof round 3).
    if frames < 0 || frames >= nominal * 86_400 {
        return None;
    }
    let drop = rate.drop_count() as i64;
    let adjusted = if drop > 0 {
        let per_10_min = nominal * 600 - drop * 9;
        let per_min = nominal * 60 - drop;
        let mut adj = frames + drop * 9 * (frames / per_10_min);
        let rem = frames % per_10_min;
        if rem >= drop {
            adj += drop * ((rem - drop) / per_min);
        }
        adj
    } else {
        frames
    };
    let hours = adjusted / (nominal * 3600);
    if hours > 23 {
        return None;
    }
    let rest = adjusted % (nominal * 3600);
    Some(Timecode {
        hours: hours as u32,
        minutes: (rest / (nominal * 60)) as u32,
        seconds: ((rest % (nominal * 60)) / nominal) as u32,
        frames: (rest % nominal) as u32,
    })
}

/// Parse `HH:MM:SS:FF` (or `HH:MM:SS;FF` for drop-frame
/// rates; the separator must match the rate's convention).
/// Strictly two digits per field.
pub fn parse_timecode(text: &str, rate: FrameRate) -> Option<Timecode> {
    let text = text.trim();
    if text.len() != 11 || text.len() > MAX_TIMECODE_CHARS {
        return None;
    }
    let bytes = text.as_bytes();
    let expected_sep = if rate.is_drop_frame() { b';' } else { b':' };
    if bytes[2] != b':' || bytes[5] != b':' || bytes[8] != expected_sep {
        return None;
    }
    let field = |at: usize| -> Option<u32> {
        let (a, b) = (bytes[at], bytes[at + 1]);
        if !a.is_ascii_digit() || !b.is_ascii_digit() {
            return None;
        }
        Some((a - b'0') as u32 * 10 + (b - b'0') as u32)
    };
    let tc = Timecode {
        hours: field(0)?,
        minutes: field(3)?,
        seconds: field(6)?,
        frames: field(9)?,
    };
    tc.is_valid(rate).then_some(tc)
}

/// Shift a timecode by a frame count (either direction).
/// `None` if the result leaves the 24-hour label range.
pub fn timecode_add_frames(tc: Timecode, delta: i64, rate: FrameRate) -> Option<Timecode> {
    frames_to_timecode(timecode_to_frames(tc, rate)?.checked_add(delta)?, rate)
}

/// Wall-clock seconds a frame count represents at the
/// true frame rate.
pub fn frames_duration_secs(frames: i64, rate: FrameRate) -> Option<f64> {
    if frames < 0 {
        return None;
    }
    Some(frames as f64 / rate.actual_fps())
}

// ---------- ISO 8601 time intervals ----------

/// A resolved ISO 8601 time interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsoInterval {
    pub start_unix: i64,
    pub end_unix: i64,
}

impl IsoInterval {
    pub fn duration_secs(self) -> i64 {
        // Public fields can be forged to the i64 extremes;
        // saturate like the sibling interval types instead
        // of overflowing.
        self.end_unix.saturating_sub(self.start_unix).max(0)
    }

    /// Half-open containment: start inclusive, end
    /// exclusive (a zero-length interval contains nothing).
    pub fn contains(self, unix_secs: i64) -> bool {
        unix_secs >= self.start_unix && unix_secs < self.end_unix
    }

    pub fn overlaps(self, other: IsoInterval) -> bool {
        self.start_unix < other.end_unix && other.start_unix < self.end_unix
    }
}

fn parse_interval_parts(start: &str, end: &str) -> Option<IsoInterval> {
    // Each side is an RFC 3339 instant or an ISO duration
    // (durations start with P, or a sign then P).
    let is_duration = |s: &str| {
        let s = s.strip_prefix(['-', '+']).unwrap_or(s);
        s.starts_with('P')
    };
    // Whole-second storage: fractional endpoints are
    // refused rather than truncated (truncation accepted
    // reversed intervals whose ends differed sub-second).
    let instant = |s: &str| -> Option<i64> {
        let parsed = parse_rfc3339(s)?;
        (parsed.nanos == 0).then_some(parsed.unix_secs)
    };
    let interval = match (is_duration(start), is_duration(end)) {
        (false, false) => IsoInterval {
            start_unix: instant(start)?,
            end_unix: instant(end)?,
        },
        (false, true) => {
            let start_unix = instant(start)?;
            let duration = parse_iso_duration(end)?.total_seconds()?;
            IsoInterval {
                start_unix,
                end_unix: start_unix.checked_add(duration)?,
            }
        }
        (true, false) => {
            let end_unix = instant(end)?;
            let duration = parse_iso_duration(start)?.total_seconds()?;
            IsoInterval {
                start_unix: end_unix.checked_sub(duration)?,
                end_unix,
            }
        }
        (true, true) => return None,
    };
    (interval.end_unix >= interval.start_unix).then_some(interval)
}

/// Parse an ISO 8601 time interval: `start/end`,
/// `start/duration`, or `duration/end`, where instants
/// are RFC 3339 and durations are the ISO 8601 durations
/// `leap7` accepts. End before start is refused.
pub fn parse_iso_interval(text: &str) -> Option<IsoInterval> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_ISO_INTERVAL_CHARS {
        return None;
    }
    let (start, end) = text.split_once('/')?;
    if start.is_empty() || end.is_empty() || end.contains('/') {
        return None;
    }
    parse_interval_parts(start, end)
}

/// Format an interval as `start/end` in RFC 3339 at a
/// fixed offset.
pub fn format_iso_interval(interval: IsoInterval, offset_min: i32) -> Option<String> {
    if interval.end_unix < interval.start_unix {
        return None;
    }
    Some(format!(
        "{}/{}",
        format_rfc3339(interval.start_unix, offset_min, true)?,
        format_rfc3339(interval.end_unix, offset_min, true)?
    ))
}

/// A parsed ISO 8601 repeating interval
/// (`R5/2026-01-01T09:00:00Z/PT1H`, `R/...` for unbounded).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepeatingInterval {
    /// `None` for the unbounded `R/` form.
    pub repetitions: Option<u32>,
    pub first: IsoInterval,
}

/// Parse a repeating interval. The interval part follows
/// [`parse_iso_interval`]'s forms and must have positive
/// duration, so expansion always makes progress.
pub fn parse_repeating_interval(text: &str) -> Option<RepeatingInterval> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_ISO_INTERVAL_CHARS {
        return None;
    }
    let (head, rest) = text.split_once('/')?;
    let repetitions = if head == "R" {
        None
    } else {
        let digits = head.strip_prefix('R')?;
        if digits.is_empty() || digits.len() > 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let count: u32 = digits.parse().ok()?;
        if count == 0 {
            return None;
        }
        Some(count)
    };
    let first = parse_iso_interval(rest)?;
    if first.duration_secs() <= 0 {
        return None;
    }
    Some(RepeatingInterval { repetitions, first })
}

/// Expand a repeating interval into successive intervals,
/// each starting one duration after the previous start
/// (so they tile back-to-back). At most `max` occurrences
/// (1..=[`MAX_REPEATING_INTERVALS`]) are returned; a
/// finite repetition count above `max` is truncated to
/// `max`, and the unbounded form expands to exactly
/// `max`.
pub fn expand_repeating_interval(text: &str, max: usize) -> Option<Vec<IsoInterval>> {
    if max == 0 || max > MAX_REPEATING_INTERVALS {
        return None;
    }
    let repeating = parse_repeating_interval(text)?;
    let count = repeating
        .repetitions
        .map(|n| (n as usize).min(max))
        .unwrap_or(max);
    let duration = repeating.first.duration_secs();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let shift = duration.checked_mul(i as i64)?;
        out.push(IsoInterval {
            start_unix: repeating.first.start_unix.checked_add(shift)?,
            end_unix: repeating.first.end_unix.checked_add(shift)?,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn greg(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }
    fn cal(y: i64, m: u32, d: u32) -> CalendarDate {
        CalendarDate::new(y, m, d)
    }
    fn at(date: CivilDate, hour: i64, minute: i64) -> i64 {
        date.to_days() * 86_400 + hour * 3600 + minute * 60
    }

    #[test]
    fn julian_calendar_known_dates() {
        let julian = CalendarKind::Julian;
        // 13-day difference in the 21st century.
        assert_eq!(
            julian.from_gregorian(greg(2024, 1, 1)),
            Some(cal(2023, 12, 19))
        );
        assert_eq!(
            julian.to_gregorian(cal(2023, 12, 19)),
            Some(greg(2024, 1, 1))
        );
        // Julian 1900 is a leap year; Gregorian 1900 is not.
        assert_eq!(
            julian.to_gregorian(cal(1900, 2, 29)),
            Some(greg(1900, 3, 13))
        );
        assert_eq!(julian.to_gregorian(cal(2023, 2, 29)), None);
        // Last Julian day before the Gregorian cutover.
        assert_eq!(
            julian.to_gregorian(cal(1582, 10, 4)),
            Some(greg(1582, 10, 14))
        );
        // Year 0 exists (astronomical numbering) and leaps.
        assert!(julian.is_valid(cal(0, 2, 29)));
        assert_eq!(julian.month_name(2024, 1), Some("January"));
    }

    #[test]
    fn coptic_and_ethiopic_known_dates() {
        // Both new years fell on 2024-09-11.
        assert_eq!(
            CalendarKind::Coptic.from_gregorian(greg(2024, 9, 11)),
            Some(cal(1741, 1, 1))
        );
        assert_eq!(
            CalendarKind::Ethiopic.from_gregorian(greg(2024, 9, 11)),
            Some(cal(2017, 1, 1))
        );
        // Sixth epagomenal day in leap years (year % 4 == 3):
        // Ethiopic 2015-13-06 = 2023-09-11, pushing the new
        // year to 2023-09-12.
        assert_eq!(
            CalendarKind::Ethiopic.to_gregorian(cal(2015, 13, 6)),
            Some(greg(2023, 9, 11))
        );
        assert_eq!(
            CalendarKind::Ethiopic.to_gregorian(cal(2016, 1, 1)),
            Some(greg(2023, 9, 12))
        );
        assert_eq!(CalendarKind::Ethiopic.to_gregorian(cal(2016, 13, 6)), None);
        assert_eq!(
            CalendarKind::Coptic.format_date(cal(1741, 1, 1)),
            Some("1 Thout 1741".to_string())
        );
        // Coptic and Ethiopic share month/day structure.
        let converted = convert_calendar(
            cal(2017, 5, 10),
            CalendarKind::Ethiopic,
            CalendarKind::Coptic,
        );
        assert_eq!(converted, Some(cal(1741, 5, 10)));
    }

    #[test]
    fn islamic_tabular_known_dates() {
        let islamic = CalendarKind::IslamicTabular;
        assert_eq!(
            islamic.to_gregorian(cal(1446, 1, 1)),
            Some(greg(2024, 7, 8))
        );
        assert_eq!(
            islamic.to_gregorian(cal(1445, 9, 1)),
            Some(greg(2024, 3, 11))
        );
        assert_eq!(
            islamic.to_gregorian(cal(1447, 1, 1)),
            Some(greg(2025, 6, 27))
        );
        assert_eq!(
            islamic.from_gregorian(greg(2024, 7, 8)),
            Some(cal(1446, 1, 1))
        );
        // 1445 is a tabular leap year: Dhu al-Hijjah has 30.
        assert!(islamic.is_leap_year(1445));
        assert_eq!(islamic.days_in_month(1445, 12), Some(30));
        assert_eq!(islamic.days_in_month(1446, 12), Some(29));
        assert_eq!(islamic.to_gregorian(cal(1446, 12, 30)), None);
        assert_eq!(islamic.month_name(1445, 9), Some("Ramadan"));
        // Before the epoch there is no year 0.
        assert_eq!(islamic.from_gregorian(greg(622, 7, 18)), None);
        assert_eq!(islamic.from_gregorian(greg(622, 7, 19)), Some(cal(1, 1, 1)));
    }

    #[test]
    fn hebrew_known_dates() {
        let hebrew = CalendarKind::Hebrew;
        // Rosh Hashanah.
        assert_eq!(
            hebrew.to_gregorian(cal(5784, 1, 1)),
            Some(greg(2023, 9, 16))
        );
        assert_eq!(
            hebrew.to_gregorian(cal(5785, 1, 1)),
            Some(greg(2024, 10, 3))
        );
        assert_eq!(
            hebrew.to_gregorian(cal(5786, 1, 1)),
            Some(greg(2025, 9, 23))
        );
        // 5784 is a leap year (383 days, deficient): Adar I
        // and II exist, Cheshvan and Kislev both short.
        assert!(hebrew.is_leap_year(5784));
        assert_eq!(hebrew.months_in_year(5784), 13);
        assert_eq!(hebrew.days_in_month(5784, 2), Some(29));
        assert_eq!(hebrew.days_in_month(5784, 3), Some(29));
        assert_eq!(hebrew.month_name(5784, 6), Some("Adar I"));
        assert_eq!(hebrew.month_name(5784, 7), Some("Adar II"));
        // 15 Nisan 5784 (Passover) = 2024-04-23; Nisan is
        // month 8 in a leap year.
        assert_eq!(
            hebrew.to_gregorian(cal(5784, 8, 15)),
            Some(greg(2024, 4, 23))
        );
        // 5785 is complete (355): Cheshvan gains a day.
        assert_eq!(hebrew.days_in_month(5785, 2), Some(30));
        assert_eq!(hebrew.days_in_month(5785, 3), Some(30));
        assert_eq!(hebrew.month_name(5785, 7), Some("Nisan"));
        assert_eq!(
            hebrew.from_gregorian(greg(2024, 10, 3)),
            Some(cal(5785, 1, 1))
        );
        assert_eq!(hebrew.to_gregorian(cal(5785, 13, 1)), None);
    }

    #[test]
    fn jalali_arithmetic_known_dates() {
        let jalali = CalendarKind::JalaliArithmetic;
        assert_eq!(
            jalali.to_gregorian(cal(1403, 1, 1)),
            Some(greg(2024, 3, 20))
        );
        assert_eq!(
            jalali.to_gregorian(cal(1404, 1, 1)),
            Some(greg(2025, 3, 21))
        );
        // 1403 is a leap year in the 33-year cycle.
        assert!(jalali.is_leap_year(1403));
        assert_eq!(
            jalali.to_gregorian(cal(1403, 12, 30)),
            Some(greg(2025, 3, 20))
        );
        assert_eq!(jalali.to_gregorian(cal(1402, 12, 30)), None);
        assert_eq!(
            jalali.from_gregorian(greg(2024, 3, 20)),
            Some(cal(1403, 1, 1))
        );
        assert_eq!(jalali.month_name(1403, 1), Some("Farvardin"));
        assert_eq!(jalali.days_in_month(1403, 6), Some(31));
        assert_eq!(jalali.days_in_month(1403, 7), Some(30));
    }

    #[test]
    fn calendar_roundtrips_over_two_centuries() {
        let kinds = [
            CalendarKind::Julian,
            CalendarKind::Coptic,
            CalendarKind::Ethiopic,
            CalendarKind::IslamicTabular,
            CalendarKind::Hebrew,
            CalendarKind::JalaliArithmetic,
        ];
        let start = greg(1900, 1, 1).to_days();
        let end = greg(2100, 12, 31).to_days();
        let mut day = start;
        while day <= end {
            let date = CivilDate::from_days(day).unwrap();
            for kind in kinds {
                let converted = kind.from_gregorian(date).unwrap();
                assert_eq!(
                    kind.to_gregorian(converted),
                    Some(date),
                    "{kind:?} {date:?}"
                );
            }
            day += 37;
        }
        // Hostile dates are refused, not normalised.
        for kind in kinds {
            assert_eq!(kind.to_gregorian(cal(2024, 13, 40)), None, "{kind:?}");
            assert_eq!(kind.to_gregorian(cal(i64::MAX, 1, 1)), None, "{kind:?}");
            assert_eq!(kind.to_gregorian(cal(2024, 0, 1)), None, "{kind:?}");
            assert_eq!(kind.to_gregorian(cal(2024, 1, 0)), None, "{kind:?}");
        }
    }

    #[test]
    fn mayan_long_count_and_calendar_round() {
        let anchor = mayan_from_gregorian(greg(2012, 12, 21)).unwrap();
        assert_eq!(anchor.format(), "13.0.0.0.0 4 Ajaw 3 K'ank'in");
        let new_year = mayan_from_gregorian(greg(2024, 1, 1)).unwrap();
        assert_eq!(new_year.format(), "13.0.11.3.8 2 Lamat 16 K'ank'in");
        assert_eq!(
            gregorian_from_mayan(13, 0, 0, 0, 0),
            Some(greg(2012, 12, 21))
        );
        assert_eq!(
            gregorian_from_mayan(13, 0, 11, 3, 8),
            Some(greg(2024, 1, 1))
        );
        // Uinal is base-18; the rest base-20.
        assert_eq!(gregorian_from_mayan(13, 0, 0, 18, 0), None);
        assert_eq!(gregorian_from_mayan(13, 0, 0, 0, 20), None);
        assert_eq!(gregorian_from_mayan(-1, 0, 0, 0, 0), None);
        // Wayeb' has only 5 days: Haab' position 360..364.
        // 2013-03-31 is 100 days after the anchor:
        // (263+100) mod 365 = 363 -> 3 Wayeb'.
        let wayeb = mayan_from_gregorian(greg(2013, 3, 31)).unwrap();
        assert_eq!((wayeb.haab_day, wayeb.haab_month), (3, "Wayeb'"));
    }

    #[test]
    fn sexagenary_cycle() {
        let dragon = sexagenary_year(2024).unwrap();
        assert_eq!(dragon.format(), "Jia-Chen (Wood Dragon)");
        assert!(dragon.yang);
        assert_eq!(sexagenary_year(1984).unwrap().format(), "Jia-Zi (Wood Rat)");
        let snake = sexagenary_year(2025).unwrap();
        assert_eq!(snake.format(), "Yi-Si (Wood Snake)");
        assert!(!snake.yang);
        assert_eq!(sexagenary_year(0), None);
        // Next Jia-Zi (stem 0, branch 0) after 2024 is 2044.
        assert_eq!(next_sexagenary_year(2025, 0, 0), Some(2044));
        assert_eq!(next_sexagenary_year(2024, 0, 4), Some(2024));
        // Parity mismatch never occurs in the cycle.
        assert_eq!(next_sexagenary_year(2024, 0, 1), None);
        assert_eq!(next_sexagenary_year(2024, 10, 0), None);
    }

    #[test]
    fn world_calendar_bundle() {
        let world = world_calendar(greg(2024, 10, 3));
        assert_eq!(world.hebrew, Some(cal(5785, 1, 1)));
        assert_eq!(world.julian, Some(cal(2024, 9, 20)));
        assert!(world.mayan.is_some());
        assert_eq!(world.sexagenary.unwrap().animal, "Dragon");
        // Before most epochs only Julian resolves.
        let ancient = world_calendar(greg(-4000, 1, 1));
        assert!(ancient.julian.is_some());
        assert_eq!(ancient.hebrew, None);
        assert_eq!(ancient.mayan, None);
    }

    #[test]
    fn epoch_known_values() {
        assert_eq!(unix_to_filetime(0, 0), Some(116_444_736_000_000_000));
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), Some((0, 0)));
        assert_eq!(unix_to_dotnet_ticks(0, 0), Some(621_355_968_000_000_000));
        assert_eq!(dotnet_ticks_to_unix(621_355_968_000_000_000), Some((0, 0)));
        assert_eq!(unix_to_webkit_micros(0, 0), Some(11_644_473_600_000_000));
        assert_eq!(cocoa_to_unix(0.0), Some(978_307_200));
        assert_eq!(unix_to_cocoa(978_307_200), 0.0);
        // Sub-second remainders round-trip.
        let (secs, rem) = filetime_to_unix(unix_to_filetime(123, 4_567_890).unwrap()).unwrap();
        assert_eq!((secs, rem), (123, 4_567_890));
        assert_eq!(unix_to_filetime(0, 10_000_000), None);
        assert_eq!(filetime_to_unix(-1), None);
        assert_eq!(unix_to_filetime(FILETIME_EPOCH_UNIX - 1, 0), None);
        assert_eq!(cocoa_to_unix(f64::NAN), None);
        assert_eq!(cocoa_to_unix(f64::INFINITY), None);
    }

    #[test]
    fn excel_and_ole_serials() {
        // 44927 is 2023-01-01 in the 1900 system.
        assert_eq!(
            excel_1900_serial_to_unix(44_927.0),
            Some(at(greg(2023, 1, 1), 0, 0))
        );
        assert_eq!(
            unix_to_excel_1900_serial(at(greg(2023, 1, 1), 0, 0)),
            Some(44_927.0)
        );
        // The fictitious 1900-02-29 is refused, its
        // neighbours are real.
        assert_eq!(excel_1900_serial_to_unix(60.0), None);
        assert_eq!(excel_1900_serial_to_unix(60.5), None);
        assert_eq!(
            excel_1900_serial_to_unix(59.0),
            Some(at(greg(1900, 2, 28), 0, 0))
        );
        assert_eq!(
            excel_1900_serial_to_unix(61.0),
            Some(at(greg(1900, 3, 1), 0, 0))
        );
        assert_eq!(excel_1900_serial_to_unix(0.0), None);
        assert_eq!(
            unix_to_excel_1900_serial(at(greg(1899, 12, 31), 0, 0)),
            None
        );
        // 1904 system: serial 0 is 1904-01-01, and the two
        // systems differ by 1462 days after Feb 1900.
        assert_eq!(
            excel_1904_serial_to_unix(0.0),
            Some(at(greg(1904, 1, 1), 0, 0))
        );
        let instant = at(greg(2023, 1, 1), 12, 0);
        let s1900 = unix_to_excel_1900_serial(instant).unwrap();
        let s1904 = unix_to_excel_1904_serial(instant).unwrap();
        assert!((s1900 - s1904 - 1462.0).abs() < 1e-9);
        assert_eq!(excel_1904_serial_to_unix(s1904), Some(instant));
        // OLE dates coincide with 1900 serials after the
        // fictitious day, but OLE 1/2 are 1899-12-31 and
        // 1900-01-01.
        assert_eq!(ole_date_to_unix(1.0), Some(at(greg(1899, 12, 31), 0, 0)));
        assert_eq!(ole_date_to_unix(2.0), Some(at(greg(1900, 1, 1), 0, 0)));
        assert_eq!(ole_date_to_unix(-1.5), None);
        assert_eq!(unix_to_ole_date(at(greg(2023, 1, 1), 0, 0)), Some(44_927.0));
        assert_eq!(excel_1900_serial_to_unix(f64::NAN), None);
    }

    #[test]
    fn mac_classic_and_unix_subseconds() {
        assert_eq!(mac_classic_to_unix(0, 0), Some(MAC_EPOCH_UNIX));
        assert_eq!(unix_to_mac_classic(MAC_EPOCH_UNIX), Some((0, 0)));
        // The 32-bit count wraps in February 2040.
        let last = mac_classic_to_unix(u32::MAX, 0).unwrap();
        assert_eq!(unix_to_mac_classic(last + 1), Some((1, 0)));
        assert_eq!(mac_classic_to_unix(0, 101), None);
        assert_eq!(unix_secs_to_millis(1), Some(1000));
        assert_eq!(unix_secs_to_millis(i64::MAX), None);
        assert_eq!(unix_millis_to_secs(-1), (-1, 999));
        assert_eq!(unix_micros_to_secs(1_500_000), (1, 500_000));
        assert_eq!(unix_nanos_to_secs(-1), (-1, 999_999_999));
        assert_eq!(unix_secs_to_nanos(i64::MAX), None);
    }

    #[test]
    fn epoch_readings_bundle() {
        let readings = epoch_readings(0);
        assert_eq!(readings.filetime, Some(116_444_736_000_000_000));
        assert_eq!(readings.cocoa_secs, -978_307_200.0);
        assert!(readings.excel_1900_serial.unwrap() > 25_000.0);
        assert!((readings.rata_die - 719_163.0).abs() < 1e-9);
        // Before every epoch but .NET ticks (year 1).
        let ancient = epoch_readings(-62_135_596_800); // 0001-01-01
        assert_eq!(ancient.filetime, None);
        assert_eq!(ancient.excel_1900_serial, None);
        assert_eq!(ancient.dotnet_ticks, Some(0));
    }

    #[test]
    fn quiet_window_basics() {
        let night = QuietWindow::new(22 * 60, 7 * 60, 0x7f).unwrap();
        assert_eq!(night.duration_min(), 540);
        assert_eq!(night.quiet_minutes_per_week(), 540 * 7);
        assert!(night.contains_local(5, 23 * 60 + 30));
        assert!(night.contains_local(6, 3 * 60));
        assert!(!night.contains_local(6, 7 * 60));
        assert!(!night.contains_local(6, 12 * 60));
        assert_eq!(night.minutes_until_end(5, 23 * 60), Some(480));
        assert_eq!(night.minutes_until_end(6, 3 * 60), Some(240));
        // Invalid windows.
        assert_eq!(QuietWindow::new(60, 60, 0x7f), None);
        assert_eq!(QuietWindow::new(60, 120, 0), None);
        assert_eq!(QuietWindow::new(60, 120, 0x80), None);
        assert_eq!(QuietWindow::new(1440, 60, 0x7f), None);
        assert!(QuietWindow::new(0, 1440, 0x7f).is_some());
        // Day mask names the start day: a Friday-night
        // window covers early Saturday, not early Friday.
        let friday = QuietWindow::new(22 * 60, 7 * 60, 1 << 5).unwrap();
        assert!(friday.contains_local(5, 23 * 60));
        assert!(friday.contains_local(6, 3 * 60));
        assert!(!friday.contains_local(5, 3 * 60));
        assert!(!friday.contains_local(0, 3 * 60));
    }

    #[test]
    fn quiet_evaluation_and_snooze() {
        let night = QuietWindow::new(22 * 60, 7 * 60, 0x7f).unwrap();
        // 2026-12-18 is a Friday.
        let late = at(greg(2026, 12, 18), 23, 30);
        assert_eq!(
            evaluate_quiet(late, 0, night, QuietPolicy::Defer, false),
            Some(QuietDecision::Deferred {
                until_unix: at(greg(2026, 12, 19), 7, 0)
            })
        );
        let early = at(greg(2026, 12, 19), 3, 0);
        assert_eq!(
            evaluate_quiet(early, 0, night, QuietPolicy::Suppress, false),
            Some(QuietDecision::Suppressed {
                window_end_unix: at(greg(2026, 12, 19), 7, 0)
            })
        );
        assert_eq!(
            evaluate_quiet(early, 0, night, QuietPolicy::Suppress, true),
            Some(QuietDecision::Exempt)
        );
        let noon = at(greg(2026, 12, 19), 12, 0);
        assert_eq!(
            evaluate_quiet(noon, 0, night, QuietPolicy::Defer, false),
            Some(QuietDecision::Allowed)
        );
        assert_eq!(next_allowed_instant(noon, 0, night), Some(noon));
        // Offset shifts the local reading: 23:30 UTC is
        // 18:30 at UTC-5, outside the window.
        assert_eq!(
            evaluate_quiet(late, -300, night, QuietPolicy::Defer, false),
            Some(QuietDecision::Allowed)
        );
        assert_eq!(
            evaluate_quiet(late, 9999, night, QuietPolicy::Defer, false),
            None
        );
        // Snoozing from 21:50 by 20 minutes lands in quiet
        // hours and defers to 07:00; suppressing cancels it.
        let evening = at(greg(2026, 12, 18), 21, 50);
        assert_eq!(
            snooze_through_quiet(evening, 20, 0, night, QuietPolicy::Defer, false),
            Some(at(greg(2026, 12, 19), 7, 0))
        );
        assert_eq!(
            snooze_through_quiet(evening, 20, 0, night, QuietPolicy::Suppress, false),
            None
        );
        assert_eq!(
            snooze_through_quiet(evening, 0, 0, night, QuietPolicy::Defer, false),
            None
        );
    }

    #[test]
    fn quiet_batch_stagger_and_overlap() {
        let night = QuietWindow::new(22 * 60, 7 * 60, 0x7f).unwrap();
        let instants = [
            at(greg(2026, 12, 18), 23, 0),
            at(greg(2026, 12, 18), 23, 30),
            at(greg(2026, 12, 19), 1, 0),
            at(greg(2026, 12, 19), 8, 0),
        ];
        let outcomes = apply_quiet_policy(
            &instants,
            &[false, false, true],
            0,
            night,
            QuietPolicy::Defer,
            5,
        )
        .unwrap();
        // Two deferred to 07:00, staggered 5 minutes apart;
        // the exempt 01:00 alarm rings as scheduled.
        assert_eq!(
            outcomes[0].effective_unix,
            Some(at(greg(2026, 12, 19), 7, 0))
        );
        assert_eq!(
            outcomes[1].effective_unix,
            Some(at(greg(2026, 12, 19), 7, 5))
        );
        assert_eq!(outcomes[2].effective_unix, Some(instants[2]));
        assert_eq!(outcomes[3].decision, QuietDecision::Allowed);
        let summary = summarize_quiet(&outcomes);
        assert_eq!(
            summary,
            QuietSummary {
                allowed: 1,
                exempt: 1,
                deferred: 2,
                suppressed: 0
            }
        );
        // Oversized batches and stagger are refused.
        let big = vec![instants[0]; MAX_QUIET_BATCH + 1];
        assert!(apply_quiet_policy(&big, &[], 0, night, QuietPolicy::Defer, 0).is_none());
        assert!(apply_quiet_policy(&instants, &[], 0, night, QuietPolicy::Defer, 121).is_none());
        // 22:00-07:00 vs 23:00-06:00: 7h shared, 9h union.
        let inner = QuietWindow::new(23 * 60, 6 * 60, 0x7f).unwrap();
        assert_eq!(quiet_overlap_minutes(night, inner), (420 * 7, 540 * 7));
        assert_eq!(weekday_at(at(greg(2026, 12, 18), 12, 0), 0), Some(5));
    }

    #[test]
    fn analog_hand_geometry() {
        assert_eq!(hand_angles_deg(12, 0, 0, 0), Some((0.0, 0.0, 0.0)));
        assert_eq!(hand_angles_deg(6, 0, 0, 0), Some((180.0, 0.0, 0.0)));
        let (hour, minute, _) = hand_angles_deg(12, 30, 0, 0).unwrap();
        assert!((hour - 15.0).abs() < 1e-9 && (minute - 180.0).abs() < 1e-9);
        assert_eq!(angle_between_hands_deg(3, 0, 0), Some(90.0));
        assert_eq!(angle_between_hands_deg(12, 30, 0), Some(165.0));
        assert_eq!(hand_angles_deg(24, 0, 0, 0), None);
        // Events: coincidence every 43200/11 s.
        let period = 43_200.0 / 11.0;
        let next = next_hand_event_secs(0.0, HandEvent::Coincidence).unwrap();
        assert!((next - period).abs() < 1e-6);
        let opposition = next_hand_event_secs(0.0, HandEvent::Opposition).unwrap();
        assert!((opposition - period / 2.0).abs() < 1e-6);
        let right = next_hand_event_secs(0.0, HandEvent::RightAngle).unwrap();
        assert!((right - period / 4.0).abs() < 1e-6);
        // Just after a coincidence, the next is a full
        // period away; late in the day it wraps past
        // midnight (result >= 86400).
        let late = next_hand_event_secs(86_399.0, HandEvent::Coincidence).unwrap();
        assert!(late > 86_399.0);
        assert_eq!(next_hand_event_secs(-1.0, HandEvent::Coincidence), None);
        assert_eq!(next_hand_event_secs(f64::NAN, HandEvent::Coincidence), None);
        // Mirror readings.
        assert_eq!(mirror_time(12, 0), Some((12, 0)));
        assert_eq!(mirror_time(3, 0), Some((9, 0)));
        assert_eq!(mirror_time(6, 30), Some((5, 30)));
        assert_eq!(mirror_time(11, 55), Some((12, 5)));
        assert_eq!(mirror_time(13, 0), None);
        // Swapped hands: a coincidence works, 3:00 does not.
        assert!(swapped_hands_valid(0.0, 0.0, 0.5));
        assert!(!swapped_hands_valid(90.0, 0.0, 0.5));
        assert!(!swapped_hands_valid(f64::NAN, 0.0, 0.5));
    }

    #[test]
    fn smpte_drop_frame() {
        let rate = FrameRate::Fps2997Drop;
        assert_eq!(FrameRate::from_name("29.97df"), Some(rate));
        assert_eq!(FrameRate::from_name("59.94"), Some(FrameRate::Fps5994Drop));
        assert_eq!(FrameRate::from_name("23.976"), None);
        // The first minute boundary skips labels ;00 and ;01.
        let tc = frames_to_timecode(1800, rate).unwrap();
        assert_eq!(tc.format(rate), "00:01:00;02");
        assert_eq!(timecode_to_frames(tc, rate), Some(1800));
        assert_eq!(parse_timecode("00:01:00;00", rate), None);
        assert_eq!(parse_timecode("00:01:00;02", rate), Some(tc));
        // Every tenth minute keeps all labels.
        let ten = parse_timecode("00:10:00;00", rate).unwrap();
        assert_eq!(timecode_to_frames(ten, rate), Some(17_982));
        // One hour of 29.97 is 107892 frames.
        let hour = parse_timecode("01:00:00;00", rate).unwrap();
        assert_eq!(timecode_to_frames(hour, rate), Some(107_892));
        assert_eq!(frames_to_timecode(107_892, rate), Some(hour));
        // 59.94 drops four labels.
        let rate59 = FrameRate::Fps5994Drop;
        let tc59 = frames_to_timecode(3600, rate59).unwrap();
        assert_eq!(tc59.format(rate59), "00:01:00;04");
        assert_eq!(timecode_to_frames(tc59, rate59), Some(3600));
        // Round-trip across two hours, sampled.
        for rate in [FrameRate::Fps2997Drop, FrameRate::Fps5994Drop] {
            let mut frames = 0;
            while frames < 200_000 {
                let label = frames_to_timecode(frames, rate).unwrap();
                assert!(label.is_valid(rate));
                assert_eq!(timecode_to_frames(label, rate), Some(frames));
                frames += 997;
            }
        }
        // Non-drop rates use ':' and reject ';'.
        let pal = FrameRate::Fps25;
        assert_eq!(
            parse_timecode("00:00:01:24", pal).map(|tc| timecode_to_frames(tc, pal)),
            Some(Some(49))
        );
        assert_eq!(parse_timecode("00:00:01;24", pal), None);
        assert_eq!(parse_timecode("00:00:01:25", pal), None);
        assert_eq!(parse_timecode("0:00:01:24", pal), None);
        assert_eq!(frames_to_timecode(-1, pal), None);
        assert_eq!(frames_to_timecode(25 * 86_400, pal), None);
        // Adding frames crosses the dropped labels.
        let before = parse_timecode("00:00:59;29", rate).unwrap();
        assert_eq!(
            timecode_add_frames(before, 1, rate).map(|tc| tc.format(rate)),
            Some("00:01:00;02".to_string())
        );
        let duration = frames_duration_secs(107_892, rate).unwrap();
        assert!((duration - 3600.0).abs() < 0.01);
    }

    #[test]
    fn iso_intervals() {
        // 2026-01-01T00:00:00Z.
        let start = 1_767_225_600;
        let by_end = parse_iso_interval("2026-01-01T00:00:00Z/2026-01-01T01:00:00Z").unwrap();
        assert_eq!(
            by_end,
            IsoInterval {
                start_unix: start,
                end_unix: start + 3600
            }
        );
        let by_duration = parse_iso_interval("2026-01-01T00:00:00Z/PT1H").unwrap();
        assert_eq!(by_duration, by_end);
        let duration_first = parse_iso_interval("PT1H/2026-01-01T01:00:00Z").unwrap();
        assert_eq!(duration_first, by_end);
        assert!(by_end.contains(start));
        assert!(!by_end.contains(start + 3600));
        assert!(by_end.overlaps(IsoInterval {
            start_unix: start + 1800,
            end_unix: start + 5400
        }));
        assert_eq!(
            format_iso_interval(by_end, 0).as_deref(),
            Some("2026-01-01T00:00:00Z/2026-01-01T01:00:00Z")
        );
        // Refusals: reversed, two durations, junk, oversized.
        assert_eq!(
            parse_iso_interval("2026-01-01T01:00:00Z/2026-01-01T00:00:00Z"),
            None
        );
        assert_eq!(parse_iso_interval("PT1H/PT2H"), None);
        assert_eq!(parse_iso_interval("2026-01-01/PT1H"), None);
        assert_eq!(parse_iso_interval(""), None);
        assert_eq!(
            parse_iso_interval(&"x".repeat(MAX_ISO_INTERVAL_CHARS + 1)),
            None
        );
        // Repeating intervals tile back-to-back.
        let expanded = expand_repeating_interval("R3/2026-01-01T00:00:00Z/PT1H", 10).unwrap();
        assert_eq!(expanded.len(), 3);
        assert_eq!(expanded[1].start_unix, start + 3600);
        assert_eq!(expanded[2].end_unix, start + 3 * 3600);
        let unbounded = expand_repeating_interval("R/2026-01-01T00:00:00Z/PT30M", 4).unwrap();
        assert_eq!(unbounded.len(), 4);
        assert_eq!(unbounded[3].start_unix, start + 3 * 1800);
        // Finite count above max truncates to max.
        let truncated = expand_repeating_interval("R100/2026-01-01T00:00:00Z/PT1H", 5).unwrap();
        assert_eq!(truncated.len(), 5);
        assert_eq!(
            expand_repeating_interval("R0/2026-01-01T00:00:00Z/PT1H", 5),
            None
        );
        assert_eq!(
            expand_repeating_interval("R3/2026-01-01T00:00:00Z/PT0S", 5),
            None
        );
        assert_eq!(
            expand_repeating_interval("R3/2026-01-01T00:00:00Z/PT1H", 0),
            None
        );
        assert_eq!(
            expand_repeating_interval("R3/2026-01-01T00:00:00Z/PT1H", MAX_REPEATING_INTERVALS + 1),
            None
        );
    }
}
