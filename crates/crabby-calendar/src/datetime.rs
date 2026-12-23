//! Civil date/time primitives (proleptic Gregorian calendar) and the
//! timezone model.
//!
//! Timezone honesty: [`crate::tz`] embeds current DST rules for the
//! common IANA zones, so those convert exactly (including gap and
//! fall-back-overlap wall times), and a `VTIMEZONE` definition
//! carried by an imported document ([`crate::vtimezone`]) resolves
//! its `TZID` from its own observance rules. A [`TimeZone`] is one
//! of UTC, a fixed UTC offset, floating (wall-clock) time, a named
//! zone with embedded rules, a zone defined by a `VTIMEZONE`
//! component, or a named zone outside the embedded table with no
//! definition, whose `TZID` is preserved verbatim but whose offset
//! is *unresolved* (labelled as such everywhere it is shown, and
//! treated as wall time for display). Nothing here silently
//! pretends an unknown named zone was converted correctly.

use std::fmt;

/// Day of week. Monday-first ordering matches the calendar grids.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    pub const ALL: [Weekday; 7] = [
        Weekday::Mon,
        Weekday::Tue,
        Weekday::Wed,
        Weekday::Thu,
        Weekday::Fri,
        Weekday::Sat,
        Weekday::Sun,
    ];

    /// 0 = Monday .. 6 = Sunday.
    pub fn index(self) -> i64 {
        self as i64
    }

    pub fn from_index(i: i64) -> Weekday {
        Weekday::ALL[i.rem_euclid(7) as usize]
    }

    pub fn short(self) -> &'static str {
        match self {
            Weekday::Mon => "Mon",
            Weekday::Tue => "Tue",
            Weekday::Wed => "Wed",
            Weekday::Thu => "Thu",
            Weekday::Fri => "Fri",
            Weekday::Sat => "Sat",
            Weekday::Sun => "Sun",
        }
    }

    pub fn long(self) -> &'static str {
        match self {
            Weekday::Mon => "Monday",
            Weekday::Tue => "Tuesday",
            Weekday::Wed => "Wednesday",
            Weekday::Thu => "Thursday",
            Weekday::Fri => "Friday",
            Weekday::Sat => "Saturday",
            Weekday::Sun => "Sunday",
        }
    }

    /// Two-letter ICS code (`MO`, `TU`, ...).
    pub fn ics_code(self) -> &'static str {
        match self {
            Weekday::Mon => "MO",
            Weekday::Tue => "TU",
            Weekday::Wed => "WE",
            Weekday::Thu => "TH",
            Weekday::Fri => "FR",
            Weekday::Sat => "SA",
            Weekday::Sun => "SU",
        }
    }

    pub fn from_ics_code(s: &str) -> Option<Weekday> {
        Some(match s {
            "MO" => Weekday::Mon,
            "TU" => Weekday::Tue,
            "WE" => Weekday::Wed,
            "TH" => Weekday::Thu,
            "FR" => Weekday::Fri,
            "SA" => Weekday::Sat,
            "SU" => Weekday::Sun,
            _ => return None,
        })
    }
}

pub fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

pub fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

pub const MONTH_NAMES: [&str; 12] = [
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

/// A civil (wall-calendar) date. Validated on construction via
/// [`Date::new`]; fields are public for pattern convenience but
/// `new`/`from_days` are the safe constructors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    pub year: i32,
    pub month: u32, // 1..=12
    pub day: u32,   // 1..=days_in_month
}

impl Date {
    pub fn new(year: i32, month: u32, day: u32) -> Option<Date> {
        if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
            return None;
        }
        Some(Date { year, month, day })
    }

    /// Days since 1970-01-01 (Howard Hinnant's days_from_civil).
    pub fn to_days(self) -> i64 {
        let y = if self.month <= 2 {
            self.year as i64 - 1
        } else {
            self.year as i64
        };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400; // [0, 399]
        let mp = if self.month > 2 {
            self.month as i64 - 3
        } else {
            self.month as i64 + 9
        }; // Mar=0 .. Feb=11
        let doy = (153 * mp + 2) / 5 + self.day as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    pub fn from_days(days: i64) -> Date {
        // Clamp to the representable i32-year range instead of
        // overflowing/wrapping into a plausible different date.
        // Bounds are Date::new(i32::MIN/MAX, 1, 1).to_days()-ish,
        // padded inward so the arithmetic below cannot overflow.
        let days = days.clamp(-784_353_015_833, 784_351_576_776);
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097; // [0, 146096]
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153; // Mar=0 .. Feb=11
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let year = if month <= 2 { y + 1 } else { y } as i32;
        Date { year, month, day }
    }

    pub fn weekday(self) -> Weekday {
        // 1970-01-01 was a Thursday (index 3 with Mon=0).
        Weekday::from_index(self.to_days() + 3)
    }

    pub fn add_days(self, n: i64) -> Date {
        Date::from_days(self.to_days().saturating_add(n))
    }

    /// Shift by whole months, clamping the day to the target month
    /// (Jan 31 + 1 month = Feb 28). Recurrence expansion does NOT use
    /// this; it skips invalid days per RFC 5545.
    pub fn add_months_clamped(self, n: i64) -> Date {
        let total = (self.year as i64 * 12 + (self.month as i64 - 1)).saturating_add(n);
        // Clamp into i32 years; a wrapped year would silently
        // move a recurrence anchor to a different era.
        let year = total
            .div_euclid(12)
            .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        let month = (total.rem_euclid(12) + 1) as u32;
        let day = self.day.min(days_in_month(year, month));
        Date { year, month, day }
    }

    pub fn first_of_month(self) -> Date {
        Date { day: 1, ..self }
    }

    /// Monday of the week containing this date (or `week_start`'s day).
    pub fn start_of_week(self, week_start: Weekday) -> Date {
        let delta = (self.weekday().index() - week_start.index()).rem_euclid(7);
        self.add_days(-delta)
    }

    pub fn month_name(self) -> &'static str {
        MONTH_NAMES[(self.month - 1) as usize]
    }

    /// `2026-12-15`
    pub fn iso(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// `Tue 15 Dec 2026`
    pub fn pretty(self) -> String {
        format!(
            "{} {} {} {}",
            self.weekday().short(),
            self.day,
            &self.month_name()[..3],
            self.year
        )
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.iso())
    }
}

/// Wall-clock time of day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeOfDay {
    pub hour: u32,   // 0..=23
    pub minute: u32, // 0..=59
    pub second: u32, // 0..=59
}

impl TimeOfDay {
    pub const MIDNIGHT: TimeOfDay = TimeOfDay {
        hour: 0,
        minute: 0,
        second: 0,
    };

    pub fn new(hour: u32, minute: u32, second: u32) -> Option<TimeOfDay> {
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        Some(TimeOfDay {
            hour,
            minute,
            second,
        })
    }

    pub fn hm(hour: u32, minute: u32) -> TimeOfDay {
        TimeOfDay {
            hour: hour.min(23),
            minute: minute.min(59),
            second: 0,
        }
    }

    pub fn minutes_since_midnight(self) -> i64 {
        self.hour as i64 * 60 + self.minute as i64
    }

    pub fn seconds_since_midnight(self) -> i64 {
        self.minutes_since_midnight() * 60 + self.second as i64
    }

    /// `09:30` (24-hour; the UI formats 12-hour where it shows times).
    pub fn hhmm(self) -> String {
        format!("{:02}:{:02}", self.hour, self.minute)
    }

    /// `9:30 AM`
    pub fn pretty12(self) -> String {
        let (h, suffix) = match self.hour {
            0 => (12, "AM"),
            1..=11 => (self.hour, "AM"),
            12 => (12, "PM"),
            h => (h - 12, "PM"),
        };
        format!("{}:{:02} {}", h, self.minute, suffix)
    }
}

/// A naive wall-clock date-time (no zone attached; the zone lives on
/// the event). Ordering is wall-clock ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateTime {
    pub date: Date,
    pub time: TimeOfDay,
}

impl DateTime {
    pub fn new(date: Date, time: TimeOfDay) -> DateTime {
        DateTime { date, time }
    }

    pub fn at(date: Date, hour: u32, minute: u32) -> DateTime {
        DateTime::new(date, TimeOfDay::hm(hour, minute))
    }

    pub fn midnight(date: Date) -> DateTime {
        DateTime::new(date, TimeOfDay::MIDNIGHT)
    }

    /// Seconds since the Unix epoch treating the wall time as UTC.
    pub fn epoch_seconds_as_utc(self) -> i64 {
        self.date
            .to_days()
            .saturating_mul(86_400)
            .saturating_add(self.time.seconds_since_midnight())
    }

    pub fn from_epoch_seconds_utc(secs: i64) -> DateTime {
        let days = secs.div_euclid(86_400);
        let rem = secs.rem_euclid(86_400);
        DateTime {
            date: Date::from_days(days),
            time: TimeOfDay {
                hour: (rem / 3600) as u32,
                minute: ((rem % 3600) / 60) as u32,
                second: (rem % 60) as u32,
            },
        }
    }

    pub fn add_seconds(self, n: i64) -> DateTime {
        DateTime::from_epoch_seconds_utc(self.epoch_seconds_as_utc().saturating_add(n))
    }

    pub fn add_minutes(self, n: i64) -> DateTime {
        self.add_seconds(n.saturating_mul(60))
    }

    pub fn add_days(self, n: i64) -> DateTime {
        DateTime {
            date: self.date.add_days(n),
            time: self.time,
        }
    }

    /// `other - self` in seconds.
    pub fn seconds_until(self, other: DateTime) -> i64 {
        other
            .epoch_seconds_as_utc()
            .saturating_sub(self.epoch_seconds_as_utc())
    }

    /// `2026-12-15 09:30`
    pub fn iso(self) -> String {
        format!("{} {}", self.date.iso(), self.time.hhmm())
    }
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.iso())
    }
}

/// What to do with a wall time that never happens (spring-forward
/// gap). Default per RFC 5545 §3.3.5 is `ShiftForward`: read it
/// under the pre-transition offset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum GapPolicy {
    #[default]
    ShiftForward,
    /// Read it under the post-transition offset (lands before the gap).
    ShiftBackward,
    Reject,
}

/// What to do with a wall time that happens twice (fall-back
/// overlap). Default per RFC 5545 §3.3.5 is `Earlier`: read it
/// under the pre-transition offset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum OverlapPolicy {
    #[default]
    Earlier,
    Later,
    Reject,
}

/// How a [`TimeZone`]'s offset was obtained. `NamedUnresolved` is the
/// honest state for an imported IANA name: preserved, not converted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TzKind {
    Utc,
    FixedOffset,
    Floating,
    /// Named zone with embedded DST rules (see [`crate::tz`]).
    NamedResolved,
    /// Zone defined by a `VTIMEZONE` component carried with the
    /// zone (see [`crate::vtimezone`]); the definition in the
    /// document is authoritative for that `TZID`, even when the
    /// name also exists in the embedded table.
    VTimeZoneDefined,
    NamedUnresolved,
}

/// A timezone as Crabby Calendar can currently represent it: UTC, a
/// fixed offset, floating wall time, a named zone with embedded
/// DST rules, a `VTIMEZONE`-defined zone, or a
/// preserved-but-unresolved named zone outside the embedded table.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TimeZone {
    /// `UTC`, `UTC+05:30`, `Floating`, or an IANA-style name.
    pub id: String,
    /// Minutes east of UTC. For NamedResolved/VTimeZoneDefined this
    /// is the standard offset only — the offset in force depends on
    /// the instant, see [`TimeZone::offset_at_utc`]. Meaningless
    /// (0) for Floating and NamedUnresolved.
    pub offset_minutes: i32,
    pub kind: TzKind,
    /// The `VTIMEZONE` definition, present exactly when
    /// `kind == TzKind::VTimeZoneDefined`.
    pub vtimezone: Option<Box<crate::vtimezone::VTimeZone>>,
}

impl TimeZone {
    pub fn utc() -> TimeZone {
        TimeZone {
            id: "UTC".into(),
            offset_minutes: 0,
            kind: TzKind::Utc,
            vtimezone: None,
        }
    }

    pub fn floating() -> TimeZone {
        TimeZone {
            id: "Floating".into(),
            offset_minutes: 0,
            kind: TzKind::Floating,
            vtimezone: None,
        }
    }

    pub fn fixed(offset_minutes: i32) -> TimeZone {
        TimeZone {
            id: format_offset_id(offset_minutes),
            offset_minutes,
            kind: TzKind::FixedOffset,
            vtimezone: None,
        }
    }

    /// A named zone (e.g. from an ICS `TZID=America/New_York`).
    /// Zones in the embedded rule table ([`crate::tz`]) resolve to
    /// [`TzKind::NamedResolved`] and convert with real DST rules;
    /// anything else is preserved verbatim as
    /// [`TzKind::NamedUnresolved`] so export round-trips and times
    /// display as wall time, honestly labelled.
    pub fn named(id: impl Into<String>) -> TimeZone {
        let id = id.into();
        // `UTC+05:30` / `UTC-04:00` style ids ARE resolvable.
        if let Some(off) = parse_offset_id(&id) {
            return TimeZone::fixed(off);
        }
        if id == "UTC" || id == "Etc/UTC" {
            return TimeZone::utc();
        }
        // The Etc/GMT family is fixed-offset by definition and
        // never observes DST (unlike Europe/London, which it
        // used to alias to, shifting summer times by an hour).
        // IANA signs are inverted: Etc/GMT+5 is UTC-05:00.
        if let Some(offset) = etc_gmt_offset_minutes(&id) {
            return TimeZone {
                id,
                offset_minutes: offset,
                kind: TzKind::FixedOffset,
                vtimezone: None,
            };
        }
        if let Some(rule) = crate::tz::zone_rule(&id) {
            return TimeZone {
                id: rule.id.to_string(),
                offset_minutes: rule.std_offset_minutes,
                kind: TzKind::NamedResolved,
                vtimezone: None,
            };
        }
        TimeZone {
            id,
            offset_minutes: 0,
            kind: TzKind::NamedUnresolved,
            vtimezone: None,
        }
    }

    /// A zone defined by a `VTIMEZONE` component (imported ICS /
    /// CalDAV). The definition travels with the zone so recurrence
    /// expansion, export, and persistence keep resolving it.
    pub fn vtimezone_defined(definition: crate::vtimezone::VTimeZone) -> TimeZone {
        // Leap-29 canonicalization: a definition identical to
        // the one Crabby generates for a built-in zone collapses
        // back to the named zone, so export->import round-trips
        // are stable. Foreign definitions that differ in any
        // observance stay attached verbatim.
        if crate::tz_generate::generate_vtimezone(&definition.tzid).as_ref() == Some(&definition) {
            return TimeZone::named(definition.tzid.clone());
        }
        let offset_minutes = definition
            .standard_offset_seconds()
            .map(|secs| secs.div_euclid(60))
            .unwrap_or(0);
        TimeZone {
            id: definition.tzid.clone(),
            offset_minutes,
            kind: TzKind::VTimeZoneDefined,
            vtimezone: Some(Box::new(definition)),
        }
    }

    /// Back-compat alias: historically every named zone was
    /// unresolved; now known zones resolve (see [`TimeZone::named`]).
    pub fn named_unresolved(id: impl Into<String>) -> TimeZone {
        TimeZone::named(id)
    }

    /// True when wall <-> UTC conversion is possible. For
    /// NamedResolved the offset varies by instant; use
    /// [`TimeZone::offset_at_utc`] rather than `offset_minutes`.
    pub fn offset_is_known(&self) -> bool {
        matches!(
            self.kind,
            TzKind::Utc | TzKind::FixedOffset | TzKind::NamedResolved | TzKind::VTimeZoneDefined
        ) && (self.kind != TzKind::VTimeZoneDefined
            || self
                .vtimezone
                .as_ref()
                .is_some_and(|def| !def.observances.is_empty()))
    }

    /// Offset in force at a UTC instant, seconds east of UTC —
    /// the exact form, including historical seconds offsets from a
    /// `VTIMEZONE` definition. `None` for floating / unresolved.
    pub fn offset_seconds_at_utc(&self, utc: DateTime) -> Option<i32> {
        match self.kind {
            TzKind::Utc => Some(0),
            TzKind::FixedOffset => Some(self.offset_minutes * 60),
            TzKind::NamedResolved => {
                crate::tz::offset_at_utc(&self.id, utc).map(|o| o.minutes * 60)
            }
            TzKind::VTimeZoneDefined => self
                .vtimezone
                .as_ref()
                .and_then(|def| def.offset_at_utc(utc))
                .map(|o| o.offset_seconds),
            TzKind::Floating | TzKind::NamedUnresolved => None,
        }
    }

    /// Offset in force at a UTC instant (abbreviation + DST flag
    /// for named zones). `None` for floating / unresolved, and for
    /// a `VTIMEZONE` offset that is not minute-aligned (use
    /// [`TimeZone::offset_seconds_at_utc`] there; the abbreviation
    /// for a defined zone is its `TZNAME`, see
    /// [`TimeZone::label_at_utc`]).
    pub fn offset_at_utc(&self, utc: DateTime) -> Option<crate::tz::ZoneOffset> {
        match self.kind {
            TzKind::Utc => Some(crate::tz::ZoneOffset {
                minutes: 0,
                abbr: "UTC",
                is_dst: false,
            }),
            TzKind::FixedOffset => Some(crate::tz::ZoneOffset {
                minutes: self.offset_minutes,
                abbr: "",
                is_dst: false,
            }),
            TzKind::NamedResolved => crate::tz::offset_at_utc(&self.id, utc),
            TzKind::VTimeZoneDefined => {
                let offset = self.vtimezone.as_ref()?.offset_at_utc(utc)?;
                Some(crate::tz::ZoneOffset {
                    minutes: offset.offset_minutes()?,
                    abbr: "",
                    is_dst: offset.is_daylight,
                })
            }
            TzKind::Floating | TzKind::NamedUnresolved => None,
        }
    }

    /// Full wall-time resolution for named zones: distinguishes
    /// unique, fall-back-ambiguous and spring-forward-gap times.
    pub fn resolve_wall(&self, wall: DateTime) -> Option<crate::tz::WallResolution> {
        use crate::tz::WallResolution;
        use crate::vtimezone::VtzWallResolution;
        match self.kind {
            TzKind::NamedResolved => crate::tz::resolve_wall(&self.id, wall),
            TzKind::VTimeZoneDefined => match self.vtimezone.as_ref()?.resolve_wall(wall)? {
                VtzWallResolution::Unique { utc, offset } => Some(WallResolution::Unique {
                    utc,
                    offset: crate::tz::ZoneOffset {
                        // Exact for minute-aligned offsets; for a
                        // seconds offset this legacy minute view is
                        // truncated toward zero — the UTC instant
                        // itself stays exact, and
                        // offset_seconds_at_utc has the full value.
                        minutes: offset.offset_seconds / 60,
                        abbr: "",
                        is_dst: offset.is_daylight,
                    },
                }),
                VtzWallResolution::Ambiguous {
                    earlier_utc,
                    later_utc,
                    ..
                } => Some(WallResolution::Ambiguous {
                    earlier_utc,
                    later_utc,
                }),
                VtzWallResolution::Gap { forward_utc, .. } => Some(WallResolution::Gap {
                    shifted_utc: forward_utc,
                }),
            },
            TzKind::Utc | TzKind::FixedOffset => {
                let off = self.offset_at_utc(wall)?;
                Some(WallResolution::Unique {
                    utc: wall.add_minutes(-(off.minutes as i64)),
                    offset: off,
                })
            }
            TzKind::Floating | TzKind::NamedUnresolved => None,
        }
    }

    /// Wall time -> UTC under explicit gap/overlap policies
    /// (defaults are the RFC 5545 readings; see [`GapPolicy`] /
    /// [`OverlapPolicy`]). `None` when not convertible or the
    /// matching policy rejects.
    pub fn wall_to_utc_with_policies(
        &self,
        wall: DateTime,
        gap: GapPolicy,
        overlap: OverlapPolicy,
    ) -> Option<DateTime> {
        use crate::tz::WallResolution;
        if self.kind == TzKind::VTimeZoneDefined {
            return self
                .vtimezone
                .as_ref()?
                .wall_to_utc_with_policies(wall, gap, overlap);
        }
        match self.resolve_wall(wall)? {
            WallResolution::Unique { utc, .. } => Some(utc),
            WallResolution::Ambiguous {
                earlier_utc,
                later_utc,
            } => match overlap {
                OverlapPolicy::Earlier => Some(earlier_utc),
                OverlapPolicy::Later => Some(later_utc),
                OverlapPolicy::Reject => None,
            },
            WallResolution::Gap { shifted_utc } => match gap {
                GapPolicy::ShiftForward => Some(shifted_utc),
                GapPolicy::Reject => None,
                GapPolicy::ShiftBackward => {
                    // Embedded-rule gap: shifted_utc read the wall
                    // time under the standard (pre-transition)
                    // offset; reading it under the daylight
                    // (post-transition) offset lands before the gap.
                    let rule = crate::tz::zone_rule(&self.id)?;
                    let dst = rule.dst.as_ref()?;
                    Some(wall.add_minutes(-(dst.dst_offset_minutes as i64)))
                }
            },
        }
    }

    /// Human label, honest about unresolved zones.
    pub fn label(&self) -> String {
        match self.kind {
            TzKind::Utc => "UTC".into(),
            TzKind::FixedOffset => format!("{} (fixed offset)", self.id),
            TzKind::Floating => "Floating (local wall time)".into(),
            TzKind::NamedResolved => match crate::tz::zone_rule(&self.id) {
                Some(rule) => match &rule.dst {
                    Some(dst) => format!(
                        "{} ({}/{}, embedded DST rules)",
                        self.id, rule.std_abbr, dst.dst_abbr
                    ),
                    None => format!("{} ({}, fixed)", self.id, rule.std_abbr),
                },
                None => self.id.clone(),
            },
            TzKind::VTimeZoneDefined => match &self.vtimezone {
                Some(def) if !def.names().is_empty() => {
                    format!("{} ({}, VTIMEZONE-defined)", self.id, def.names().join("/"))
                }
                _ => format!("{} (VTIMEZONE-defined)", self.id),
            },
            TzKind::NamedUnresolved => {
                format!(
                    "{} (offset unresolved, not in embedded tz table, no VTIMEZONE definition)",
                    self.id
                )
            }
        }
    }

    /// Wall time in this zone -> UTC instant, when convertible.
    /// Ambiguous fall-back times resolve to the earlier occurrence
    /// and gap times shift forward past the gap (RFC 5545
    /// defaults); use [`TimeZone::resolve_wall`] to see which case
    /// applied, or [`TimeZone::wall_to_utc_with_policies`] to pick
    /// the other side / reject.
    pub fn wall_to_utc(&self, wall: DateTime) -> Option<DateTime> {
        self.resolve_wall(wall).map(|r| r.utc())
    }

    /// UTC instant -> wall time in this zone, when known.
    /// Seconds-exact for `VTIMEZONE` offsets.
    pub fn utc_to_wall(&self, utc: DateTime) -> Option<DateTime> {
        let secs = self.offset_seconds_at_utc(utc)?;
        Some(utc.add_seconds(secs as i64))
    }

    /// `America/New_York (EDT, UTC-04:00)` at a UTC instant;
    /// falls back to [`TimeZone::label`] when not convertible.
    pub fn label_at_utc(&self, utc: DateTime) -> String {
        if self.kind == TzKind::VTimeZoneDefined {
            if let Some(offset) = self
                .vtimezone
                .as_ref()
                .and_then(|def| def.offset_at_utc(utc))
            {
                let off = crate::vtimezone::format_utc_offset(offset.offset_seconds);
                return match &offset.name {
                    Some(name) => format!("{} ({}, UTC{})", self.id, name, off),
                    None => format!("{} (UTC{})", self.id, off),
                };
            }
        }
        match self.offset_at_utc(utc) {
            Some(off) if !off.abbr.is_empty() => format!(
                "{} ({}, {})",
                self.id,
                off.abbr,
                format_offset_id(off.minutes)
            ),
            _ => self.label(),
        }
    }

    /// Convert a wall time from this zone to `other`'s wall time.
    /// Only possible when both offsets are known.
    pub fn convert_wall(&self, wall: DateTime, other: &TimeZone) -> Option<DateTime> {
        other.utc_to_wall(self.wall_to_utc(wall)?)
    }
}

impl Default for TimeZone {
    fn default() -> Self {
        TimeZone::floating()
    }
}

/// Fixed offset for the `Etc/GMT` family and its zero-offset
/// synonyms (`GMT`, `Greenwich`, `Universal`, `Zulu`), minutes
/// east of UTC. IANA defines `Etc/GMT+12` .. `Etc/GMT-14` with
/// the sign inverted relative to ISO 8601 (`Etc/GMT+5` is
/// UTC-05:00); anything outside that range, or with minutes,
/// is not an IANA Etc zone and returns `None`.
pub fn etc_gmt_offset_minutes(id: &str) -> Option<i32> {
    match id {
        "GMT" | "Etc/GMT" | "GMT0" | "Etc/GMT0" | "Greenwich" | "Etc/Greenwich" | "Universal"
        | "Etc/Universal" | "Zulu" | "Etc/Zulu" => return Some(0),
        _ => {}
    }
    let rest = id.strip_prefix("Etc/GMT")?;
    let (sign, digits) = match rest.strip_prefix('+') {
        Some(d) => (-1, d), // Etc/GMT+5 == UTC-05:00
        None => (1, rest.strip_prefix('-')?),
    };
    if digits.is_empty() || digits.len() > 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hours: i32 = digits.parse().ok()?;
    // IANA range: Etc/GMT+12 (UTC-12) through Etc/GMT-14 (UTC+14).
    let offset = sign * hours * 60;
    if !(-12 * 60..=14 * 60).contains(&offset) {
        return None;
    }
    Some(offset)
}

/// `UTC+05:30` / `UTC-04:00` / `UTC+00:00`
pub fn format_offset_id(offset_minutes: i32) -> String {
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let abs = offset_minutes.unsigned_abs();
    format!("UTC{}{:02}:{:02}", sign, abs / 60, abs % 60)
}

/// Parse `UTC+05:30`, `UTC-0400`, `+05:30` into offset minutes.
pub fn parse_offset_id(s: &str) -> Option<i32> {
    let rest = s
        .strip_prefix("UTC")
        .or_else(|| s.strip_prefix("GMT"))
        .unwrap_or(s);
    let (sign, digits) = match rest.strip_prefix('+') {
        Some(d) => (1, d),
        None => (-1, rest.strip_prefix('-')?),
    };
    // ASCII digits only, checked before any slicing: a
    // multibyte "digits" of byte-length 4 (e.g. "+€x") would
    // panic at a fixed offset, and signed components
    // ("+-5:-30") must not smuggle a second sign past the
    // range check below.
    let (h, m) = match digits.split_once(':') {
        Some((h, m)) => {
            if h.is_empty()
                || h.len() > 2
                || m.len() != 2
                || !h.bytes().all(|b| b.is_ascii_digit())
                || !m.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            (h.parse::<i32>().ok()?, m.parse::<i32>().ok()?)
        }
        None => {
            if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (
                digits[..2].parse::<i32>().ok()?,
                digits[2..].parse::<i32>().ok()?,
            )
        }
    };
    if h > 14 || m > 59 || (h == 14 && m != 0) {
        return None;
    }
    Some(sign * (h * 60 + m))
}

/// Today's date in UTC from the system clock. (Local-zone "today"
/// needs the OS zone, which the platform layer does not expose yet;
/// the GUI accepts an explicit focus date and labels demo data.)
pub fn today_utc() -> Date {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    DateTime::from_epoch_seconds_utc(secs).date
}

pub fn now_utc() -> DateTime {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    DateTime::from_epoch_seconds_utc(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_round_trip_and_weekday() {
        // 2026-12-15 is a Tuesday.
        let d = Date::new(2026, 12, 15).unwrap();
        assert_eq!(d.weekday(), Weekday::Tue);
        assert_eq!(Date::from_days(d.to_days()), d);
        assert_eq!(Date::new(1970, 1, 1).unwrap().to_days(), 0);
        assert_eq!(Date::new(1970, 1, 1).unwrap().weekday(), Weekday::Thu);
        for days in [-100_000, -1, 0, 1, 20_000, 100_000] {
            assert_eq!(Date::from_days(days).to_days(), days);
        }
    }

    #[test]
    fn leap_and_month_lengths() {
        assert!(Date::new(2024, 2, 29).is_some());
        assert!(Date::new(2026, 2, 29).is_none());
        assert!(Date::new(1900, 2, 29).is_none());
        assert!(Date::new(2000, 2, 29).is_some());
        assert_eq!(days_in_month(2026, 12), 31);
        assert_eq!(
            Date::new(2026, 1, 31).unwrap().add_months_clamped(1).iso(),
            "2026-02-28"
        );
        assert_eq!(
            Date::new(2026, 12, 31).unwrap().add_days(1).iso(),
            "2027-01-01"
        );
    }

    #[test]
    fn datetime_arithmetic() {
        let a = DateTime::at(Date::new(2026, 12, 15).unwrap(), 23, 30);
        assert_eq!(a.add_minutes(45).iso(), "2026-12-16 00:15");
        assert_eq!(a.seconds_until(a.add_minutes(90)), 5400);
        assert_eq!(
            DateTime::from_epoch_seconds_utc(0).iso(),
            "1970-01-01 00:00"
        );
        assert_eq!(TimeOfDay::hm(13, 5).pretty12(), "1:05 PM");
        assert_eq!(TimeOfDay::hm(0, 5).pretty12(), "12:05 AM");
    }

    #[test]
    fn timezone_fixed_and_unresolved() {
        let ist = TimeZone::fixed(330);
        assert_eq!(ist.id, "UTC+05:30");
        let wall = DateTime::at(Date::new(2026, 12, 15).unwrap(), 9, 0);
        assert_eq!(ist.wall_to_utc(wall).unwrap().iso(), "2026-12-15 03:30");
        let est = TimeZone::fixed(-300);
        assert_eq!(
            ist.convert_wall(wall, &est).unwrap().iso(),
            "2026-12-14 22:30"
        );
        // Known named zones now resolve with DST rules: Dec 15 is EST.
        let ny = TimeZone::named("America/New_York");
        assert_eq!(ny.kind, TzKind::NamedResolved);
        assert!(ny.offset_is_known());
        assert_eq!(ny.wall_to_utc(wall).unwrap().iso(), "2026-12-15 14:00");
        let summer = DateTime::at(Date::new(2026, 7, 15).unwrap(), 9, 0);
        assert_eq!(ny.wall_to_utc(summer).unwrap().iso(), "2026-07-15 13:00");
        assert!(ny.label().contains("EST/EDT"));
        assert!(ny
            .label_at_utc(DateTime::at(Date::new(2026, 7, 15).unwrap(), 13, 0))
            .contains("EDT, UTC-04:00"));
        // Unknown named zones stay honestly unresolved.
        let mars = TimeZone::named("Mars/Olympus_Mons");
        assert_eq!(mars.kind, TzKind::NamedUnresolved);
        assert!(!mars.offset_is_known());
        assert!(mars.wall_to_utc(wall).is_none());
        assert!(mars.label().contains("unresolved"));
        assert_eq!(TimeZone::named_unresolved("UTC-04:00").offset_minutes, -240);
        assert_eq!(parse_offset_id("+05:30"), Some(330));
    }

    #[test]
    fn week_start() {
        let tue = Date::new(2026, 12, 15).unwrap();
        assert_eq!(tue.start_of_week(Weekday::Mon).iso(), "2026-12-14");
        assert_eq!(tue.start_of_week(Weekday::Sun).iso(), "2026-12-13");
    }
}

#[cfg(test)]
mod etc_gmt_and_windows_tests {
    use super::*;

    fn wall(y: i32, m: u32, d: u32, h: u32) -> DateTime {
        DateTime::at(Date::new(y, m, d).unwrap(), h, 0)
    }

    #[test]
    fn gmt_never_observes_dst() {
        // Regression: GMT/Etc/GMT used to alias Europe/London,
        // shifting summer wall times by an hour.
        for id in ["GMT", "Etc/GMT", "GMT0", "Etc/Zulu", "Greenwich"] {
            let z = TimeZone::named(id);
            assert_eq!(z.offset_minutes, 0, "{id}");
            assert_eq!(
                z.wall_to_utc(wall(2026, 7, 1, 9)).unwrap().iso(),
                "2026-07-01 09:00",
                "{id} in July"
            );
        }
        // London itself still springs forward.
        assert_eq!(
            TimeZone::named("Europe/London")
                .wall_to_utc(wall(2026, 7, 1, 9))
                .unwrap()
                .iso(),
            "2026-07-01 08:00"
        );
    }

    #[test]
    fn etc_gmt_sign_is_inverted_and_range_bounded() {
        // zoneinfo reference: Etc/GMT+5 is UTC-05:00 year-round.
        let z = TimeZone::named("Etc/GMT+5");
        assert_eq!(z.id, "Etc/GMT+5");
        assert_eq!(z.offset_minutes, -300);
        assert_eq!(
            z.wall_to_utc(wall(2026, 7, 1, 9)).unwrap().iso(),
            "2026-07-01 14:00"
        );
        assert_eq!(TimeZone::named("Etc/GMT-14").offset_minutes, 840);
        assert_eq!(TimeZone::named("Etc/GMT+12").offset_minutes, -720);
        // Outside the IANA Etc range: unresolved, not guessed.
        for id in ["Etc/GMT+13", "Etc/GMT-15", "Etc/GMT+5:30", "Etc/GMT+"] {
            assert_eq!(TimeZone::named(id).kind, TzKind::NamedUnresolved, "{id}");
        }
    }

    #[test]
    fn windows_tzids_resolve_with_dst() {
        let eastern = TimeZone::named("Eastern Standard Time");
        assert_eq!(eastern.id, "America/New_York");
        assert_eq!(
            eastern.wall_to_utc(wall(2026, 1, 15, 9)).unwrap().iso(),
            "2026-01-15 14:00"
        );
        assert_eq!(
            eastern.wall_to_utc(wall(2026, 7, 15, 9)).unwrap().iso(),
            "2026-07-15 13:00"
        );
        // GMT Standard Time is Windows' name for London (DST),
        // unlike plain GMT above.
        assert_eq!(
            TimeZone::named("GMT Standard Time")
                .wall_to_utc(wall(2026, 7, 1, 9))
                .unwrap()
                .iso(),
            "2026-07-01 08:00"
        );
        assert_eq!(TimeZone::named("India Standard Time").offset_minutes, 330);
        assert_eq!(
            TimeZone::named("AUS Eastern Standard Time")
                .wall_to_utc(wall(2026, 1, 15, 9))
                .unwrap()
                .iso(),
            "2026-01-14 22:00",
            "Sydney is on AEDT (+11) in January"
        );
    }
}
