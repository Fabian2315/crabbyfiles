//! Leap-10 depth: prayer / astronomical times, a time-zone
//! abbreviation catalogue and offset-history model, shift-
//! roster fatigue rules, stopwatch lap analytics, and
//! countdown / event planning.
//!
//! Everything is pure and deterministic: callers pass
//! coordinates, instants, rosters, laps, and events in;
//! hostile inputs (oversized slices/text, invalid dates,
//! non-finite floats, overflow-sized counts) are refused or
//! capped instead of panicking, and every list result is
//! bounded. Honest limits: prayer times inherit the NOAA
//! solar approximation in `solar` (a few minutes) and the
//! named calculation methods are the widely published angle
//! conventions — they are arithmetic, not a religious
//! ruling, and local authorities may differ; the bundled
//! zone histories are curated samples of well-documented
//! eras, not a timezone database (use `leap9` TZif parsing
//! for that); the fatigue score is a stated planning
//! heuristic, not a medical or regulatory determination;
//! lap projections extrapolate the laps handed in and know
//! nothing about the course.

use crate::leap6::{shadow_factor_time_at, sun_depression_times_at};
use crate::leap7::RosterDay;
use crate::model::WorldCity;
use crate::planner::CivilDate;
use crate::solar::solar_terms;
use crate::time::{MAX_OFFSET_MIN, MIN_OFFSET_MIN};

pub const MAX_PRAYER_CALENDAR_DAYS: usize = 366;
pub const MAX_ZONE_ERAS: usize = 512;
pub const MAX_ABBREV_CHARS: usize = 16;
pub const MAX_ROSTER_SHIFTS: usize = 4_096;
pub const MAX_LAP_SAMPLES: usize = 10_000;
pub const MAX_EVENTS: usize = 512;
pub const MAX_EVENT_TASKS: usize = 512;
pub const MAX_CHECKPOINTS: usize = 256;
pub const MAX_EVENT_NAME_CHARS: usize = 200;

fn valid_geo(lat_deg: f64, lon_deg: f64, offset_min: i32) -> bool {
    lat_deg.is_finite()
        && lon_deg.is_finite()
        && lat_deg.abs() <= 90.0
        && lon_deg.abs() <= 180.0
        && (MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min)
}

/// Bidi/zero-width/tag format characters that must not
/// ride in names/abbreviations readers present as fact
/// (mirror of the persist/agent label sets, proof 21).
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
            | '\u{2060}'..='\u{206f}'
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

fn wrap_min(minutes: f64) -> f64 {
    let wrapped = minutes.rem_euclid(1440.0);
    // A tiny negative input rounds up to exactly 1440.0;
    // the documented range is 0..1440, so fold it to 0.
    if wrapped >= 1440.0 {
        0.0
    } else {
        wrapped
    }
}

// ---------- prayer / astronomical times ----------

/// One of the five daily prayers, plus sunrise (the end of
/// the Fajr window, conventionally listed with them).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Prayer {
    Fajr,
    Sunrise,
    Dhuhr,
    Asr,
    Maghrib,
    Isha,
}

impl Prayer {
    pub fn label(self) -> &'static str {
        match self {
            Prayer::Fajr => "Fajr",
            Prayer::Sunrise => "Sunrise",
            Prayer::Dhuhr => "Dhuhr",
            Prayer::Asr => "Asr",
            Prayer::Maghrib => "Maghrib",
            Prayer::Isha => "Isha",
        }
    }
    pub const ALL: [Prayer; 6] = [
        Prayer::Fajr,
        Prayer::Sunrise,
        Prayer::Dhuhr,
        Prayer::Asr,
        Prayer::Maghrib,
        Prayer::Isha,
    ];
}

/// How Isha (or Maghrib) is determined: a solar depression
/// angle, or a fixed interval after Maghrib (the Umm al-Qura
/// / Gulf convention).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TwilightRule {
    Angle(f64),
    MinutesAfterMaghrib(f64),
}

/// A named prayer-time calculation convention: the Fajr
/// depression angle and the Isha/Maghrib rules. Angles are
/// the widely published values for each authority.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PrayerMethod {
    /// Muslim World League: Fajr 18°, Isha 17°.
    MuslimWorldLeague,
    /// ISNA (North America): Fajr 15°, Isha 15°.
    Isna,
    /// Egyptian General Authority: Fajr 19.5°, Isha 17.5°.
    Egyptian,
    /// University of Islamic Sciences, Karachi: 18° / 18°.
    Karachi,
    /// Umm al-Qura, Makkah: Fajr 18.5°, Isha 90 minutes
    /// after Maghrib (120 in Ramadan — see
    /// [`PrayerOptions::isha_interval_override_min`]).
    UmmAlQura,
    /// Gulf region: Fajr 19.5°, Isha 90 minutes after Maghrib.
    Gulf,
    /// Kuwait: Fajr 18°, Isha 17.5°.
    Kuwait,
    /// Qatar: Fajr 18°, Isha 90 minutes after Maghrib.
    Qatar,
    /// Singapore (MUIS): Fajr 20°, Isha 18°.
    Singapore,
    /// Diyanet (Turkey): Fajr 18°, Isha 17°.
    Diyanet,
    /// Institute of Geophysics, Tehran: Fajr 17.7°,
    /// Maghrib 4.5°, Isha 14°.
    Tehran,
    /// Shia Ithna-Ashari (Jafari): Fajr 16°, Maghrib 4°,
    /// Isha 14°.
    Jafari,
    /// Caller-supplied angles.
    Custom {
        fajr_angle: f64,
        isha: TwilightRule,
        maghrib_angle: Option<f64>,
    },
}

impl PrayerMethod {
    pub fn label(self) -> &'static str {
        match self {
            PrayerMethod::MuslimWorldLeague => "Muslim World League",
            PrayerMethod::Isna => "ISNA",
            PrayerMethod::Egyptian => "Egyptian General Authority",
            PrayerMethod::Karachi => "Karachi",
            PrayerMethod::UmmAlQura => "Umm al-Qura (Makkah)",
            PrayerMethod::Gulf => "Gulf",
            PrayerMethod::Kuwait => "Kuwait",
            PrayerMethod::Qatar => "Qatar",
            PrayerMethod::Singapore => "Singapore (MUIS)",
            PrayerMethod::Diyanet => "Diyanet (Turkey)",
            PrayerMethod::Tehran => "Tehran",
            PrayerMethod::Jafari => "Jafari",
            PrayerMethod::Custom { .. } => "Custom",
        }
    }

    /// Parse a method name (case-insensitive, punctuation
    /// ignored): "mwl", "isna", "egyptian", "karachi",
    /// "makkah"/"umm al-qura", "gulf", "kuwait", "qatar",
    /// "singapore", "diyanet"/"turkey", "tehran", "jafari".
    pub fn from_name(name: &str) -> Option<PrayerMethod> {
        if name.chars().count() > 64 {
            return None;
        }
        let key: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(|c| c.to_lowercase())
            .collect();
        Some(match key.as_str() {
            "mwl" | "muslimworldleague" => PrayerMethod::MuslimWorldLeague,
            "isna" | "northamerica" => PrayerMethod::Isna,
            "egyptian" | "egypt" => PrayerMethod::Egyptian,
            "karachi" => PrayerMethod::Karachi,
            "makkah" | "mecca" | "ummalqura" => PrayerMethod::UmmAlQura,
            "gulf" => PrayerMethod::Gulf,
            "kuwait" => PrayerMethod::Kuwait,
            "qatar" => PrayerMethod::Qatar,
            "singapore" | "muis" => PrayerMethod::Singapore,
            "diyanet" | "turkey" | "turkiye" => PrayerMethod::Diyanet,
            "tehran" => PrayerMethod::Tehran,
            "jafari" | "shia" => PrayerMethod::Jafari,
            _ => return None,
        })
    }

    /// (Fajr angle, Isha rule, Maghrib angle if not sunset).
    fn params(self) -> (f64, TwilightRule, Option<f64>) {
        use TwilightRule::{Angle, MinutesAfterMaghrib};
        match self {
            PrayerMethod::MuslimWorldLeague => (18.0, Angle(17.0), None),
            PrayerMethod::Isna => (15.0, Angle(15.0), None),
            PrayerMethod::Egyptian => (19.5, Angle(17.5), None),
            PrayerMethod::Karachi => (18.0, Angle(18.0), None),
            PrayerMethod::UmmAlQura => (18.5, MinutesAfterMaghrib(90.0), None),
            PrayerMethod::Gulf => (19.5, MinutesAfterMaghrib(90.0), None),
            PrayerMethod::Kuwait => (18.0, Angle(17.5), None),
            PrayerMethod::Qatar => (18.0, MinutesAfterMaghrib(90.0), None),
            PrayerMethod::Singapore => (20.0, Angle(18.0), None),
            PrayerMethod::Diyanet => (18.0, Angle(17.0), None),
            PrayerMethod::Tehran => (17.7, Angle(14.0), Some(4.5)),
            PrayerMethod::Jafari => (16.0, Angle(14.0), Some(4.0)),
            PrayerMethod::Custom {
                fajr_angle,
                isha,
                maghrib_angle,
            } => (fajr_angle, isha, maghrib_angle),
        }
    }
}

/// Asr shadow factor: 1 (majority / Shafi'i) or 2 (Hanafi).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsrFactor {
    Standard,
    Hanafi,
}

impl AsrFactor {
    pub fn factor(self) -> f64 {
        match self {
            AsrFactor::Standard => 1.0,
            AsrFactor::Hanafi => 2.0,
        }
    }
}

/// What to do when the sun never reaches the Fajr/Isha angle
/// (high latitudes in summer): estimate from the night
/// length (sunset to sunrise) instead of reporting nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HighLatitudeRule {
    /// Report `None` for unreachable twilight prayers.
    None,
    /// Fajr/Isha at the middle of the night.
    MiddleOfNight,
    /// Fajr one seventh of the night before sunrise; Isha
    /// one seventh after sunset.
    OneSeventh,
    /// Fajr/Isha `angle/60` of the night from sunrise/sunset.
    AngleBased,
}

/// Knobs for [`prayer_times_at`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PrayerOptions {
    pub method: PrayerMethod,
    pub asr: AsrFactor,
    pub high_latitude: HighLatitudeRule,
    /// Minutes added to Dhuhr (some authorities add a small
    /// precautionary offset). Clamped to ±30.
    pub dhuhr_offset_min: f64,
    /// Replace an interval-based Isha (e.g. 120 for Ramadan
    /// under Umm al-Qura). Ignored for angle-based methods.
    pub isha_interval_override_min: Option<f64>,
    /// Per-prayer minute adjustments, in [`Prayer::ALL`]
    /// order, each clamped to ±60.
    pub adjustments_min: [f64; 6],
}

impl Default for PrayerOptions {
    fn default() -> Self {
        Self {
            method: PrayerMethod::MuslimWorldLeague,
            asr: AsrFactor::Standard,
            high_latitude: HighLatitudeRule::AngleBased,
            dhuhr_offset_min: 0.0,
            isha_interval_override_min: None,
            adjustments_min: [0.0; 6],
        }
    }
}

/// One day's prayer times as minutes after local midnight
/// (wrapped into 0..1440). `None` where the sun never
/// reaches the required angle and no high-latitude rule
/// supplies an estimate (or on polar day/night).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PrayerTimes {
    pub date: CivilDate,
    pub fajr_min: Option<f64>,
    pub sunrise_min: Option<f64>,
    pub dhuhr_min: f64,
    pub asr_min: Option<f64>,
    pub maghrib_min: Option<f64>,
    pub isha_min: Option<f64>,
    /// True when Fajr or Isha came from the high-latitude
    /// estimate rather than a real solar crossing.
    pub estimated: bool,
}

impl PrayerTimes {
    /// Whether the (public) fields form a day the readers
    /// can trust: a valid date and every present minute
    /// finite and in `0..1440` (the range
    /// [`prayer_times_at`] wraps into). Hand-built values
    /// that fail yield `None`/empty from every reader
    /// instead of NaN spans or minutes-until far beyond a
    /// day (proof round 8). Ordering is deliberately not
    /// required: wrapped past-midnight Isha and per-prayer
    /// adjustments can legitimately reorder neighbours.
    pub fn is_valid(&self) -> bool {
        fn minute_ok(minute: Option<f64>) -> bool {
            minute.map_or(true, |m| m.is_finite() && (0.0..1440.0).contains(&m))
        }
        self.date.is_valid()
            && minute_ok(self.fajr_min)
            && minute_ok(self.sunrise_min)
            && minute_ok(Some(self.dhuhr_min))
            && minute_ok(self.asr_min)
            && minute_ok(self.maghrib_min)
            && minute_ok(self.isha_min)
    }

    pub fn get(&self, prayer: Prayer) -> Option<f64> {
        if !self.is_valid() {
            return None;
        }
        match prayer {
            Prayer::Fajr => self.fajr_min,
            Prayer::Sunrise => self.sunrise_min,
            Prayer::Dhuhr => Some(self.dhuhr_min),
            Prayer::Asr => self.asr_min,
            Prayer::Maghrib => self.maghrib_min,
            Prayer::Isha => self.isha_min,
        }
    }

    /// Present prayers in day order (Fajr first). Note the
    /// wrapped minutes of an estimated Isha can fall after
    /// midnight; ordering here is by prayer, not by minute.
    pub fn ordered(&self) -> Vec<(Prayer, f64)> {
        if !self.is_valid() {
            return Vec::new();
        }
        Prayer::ALL
            .iter()
            .filter_map(|&p| self.get(p).map(|m| (p, m)))
            .collect()
    }

    /// Fasting length Fajr→Maghrib in minutes, when both
    /// exist. Handles a Maghrib wrapped past midnight.
    pub fn fasting_minutes(&self) -> Option<f64> {
        if !self.is_valid() {
            return None;
        }
        let fajr = self.fajr_min?;
        let maghrib = self.maghrib_min?;
        let span = maghrib - fajr;
        Some(if span >= 0.0 { span } else { span + 1440.0 })
    }

    /// Night length Maghrib→next Fajr is not knowable from
    /// one day alone; this is sunset→sunrise of the same
    /// civil date (the night that ends this morning).
    pub fn night_minutes(&self) -> Option<f64> {
        if !self.is_valid() {
            return None;
        }
        let sunrise = self.sunrise_min?;
        let maghrib = self.maghrib_min?;
        let span = sunrise - maghrib;
        Some(if span >= 0.0 { span } else { span + 1440.0 })
    }

    /// Islamic midnight (midpoint Maghrib→Fajr, using this
    /// day's Fajr as a stand-in for tomorrow's) and the
    /// start of the last third of the night, as wrapped
    /// minutes. An approximation — tomorrow's Fajr shifts
    /// by a minute or so a day.
    pub fn night_thirds(&self) -> Option<(f64, f64)> {
        if !self.is_valid() {
            return None;
        }
        let maghrib = self.maghrib_min?;
        let fajr = self.fajr_min?;
        let night = {
            let span = fajr - maghrib;
            if span >= 0.0 {
                span
            } else {
                span + 1440.0
            }
        };
        Some((
            wrap_min(maghrib + night / 2.0),
            wrap_min(maghrib + 2.0 * night / 3.0),
        ))
    }
}

fn valid_angle(angle: f64) -> bool {
    angle.is_finite() && (0.0..=30.0).contains(&angle)
}

/// Prayer times for coordinates on a local civil date at a
/// fixed UTC offset. `None` only for invalid inputs; a
/// polar day/night still returns Dhuhr (solar noon) with
/// the horizon prayers `None`.
pub fn prayer_times_at(
    lat_deg: f64,
    lon_deg: f64,
    date: CivilDate,
    offset_min: i32,
    options: &PrayerOptions,
) -> Option<PrayerTimes> {
    if !valid_geo(lat_deg, lon_deg, offset_min)
        || !(0..=9999).contains(&date.year)
        || !date.is_valid()
    {
        return None;
    }
    let (fajr_angle, isha_rule, maghrib_angle) = options.method.params();
    if !valid_angle(fajr_angle) {
        return None;
    }
    match isha_rule {
        TwilightRule::Angle(a) if !valid_angle(a) => return None,
        TwilightRule::MinutesAfterMaghrib(m) if !(m.is_finite() && (0.0..=360.0).contains(&m)) => {
            return None
        }
        _ => {}
    }
    if let Some(a) = maghrib_angle {
        if !valid_angle(a) {
            return None;
        }
    }
    if !options.dhuhr_offset_min.is_finite()
        || options.adjustments_min.iter().any(|a| !a.is_finite())
    {
        return None;
    }
    // A supplied Isha interval override that is nonsense
    // was silently ignored in favour of the method
    // default, answering a different convention than the
    // caller asked for (proof 21).
    if let Some(v) = options.isha_interval_override_min {
        if !v.is_finite() || !(0.0..=360.0).contains(&v) {
            return None;
        }
    }
    let dep = |angle: f64| sun_depression_times_at(lat_deg, lon_deg, date, offset_min, angle);
    let rise_set = dep(0.833);
    let (sunrise, sunset) = match rise_set {
        Some((r, s)) => (Some(r), Some(s)),
        None => (None, None),
    };
    let (noon_min, _) = solar_terms(lon_deg, date.year, date.month, date.day, offset_min);
    let dhuhr = wrap_min(noon_min + options.dhuhr_offset_min.clamp(-30.0, 30.0));
    let maghrib = match maghrib_angle {
        Some(angle) => dep(angle).map(|p| p.1).or(sunset),
        None => sunset,
    };
    let asr = shadow_factor_time_at(lat_deg, lon_deg, date, offset_min, options.asr.factor());
    let mut fajr = dep(fajr_angle).map(|p| p.0);
    let mut isha = match isha_rule {
        TwilightRule::Angle(a) => dep(a).map(|p| p.1),
        TwilightRule::MinutesAfterMaghrib(m) => {
            let interval = options.isha_interval_override_min.unwrap_or(m);
            maghrib.map(|mg| wrap_min(mg + interval))
        }
    };
    // High-latitude estimation from the night length.
    let mut estimated = false;
    if (fajr.is_none() || isha.is_none()) && options.high_latitude != HighLatitudeRule::None {
        if let (Some(sr), Some(ss)) = (sunrise, sunset) {
            let night = {
                let span = sr - ss;
                if span >= 0.0 {
                    span
                } else {
                    span + 1440.0
                }
            };
            let portion = |angle: f64| match options.high_latitude {
                HighLatitudeRule::MiddleOfNight => night / 2.0,
                HighLatitudeRule::OneSeventh => night / 7.0,
                HighLatitudeRule::AngleBased => angle / 60.0 * night,
                HighLatitudeRule::None => 0.0,
            };
            if fajr.is_none() {
                fajr = Some(wrap_min(sr - portion(fajr_angle)));
                estimated = true;
            }
            if isha.is_none() {
                if let TwilightRule::Angle(a) = isha_rule {
                    isha = Some(wrap_min(ss + portion(a)));
                    estimated = true;
                }
            }
        }
    }
    let adj = |value: Option<f64>, idx: usize| {
        value.map(|v| wrap_min(v + options.adjustments_min[idx].clamp(-60.0, 60.0)))
    };
    Some(PrayerTimes {
        date,
        fajr_min: adj(fajr, 0),
        sunrise_min: adj(sunrise, 1),
        dhuhr_min: wrap_min(dhuhr + options.adjustments_min[2].clamp(-60.0, 60.0)),
        asr_min: adj(asr, 3),
        maghrib_min: adj(maghrib, 4),
        isha_min: adj(isha, 5),
        estimated,
    })
}

/// [`prayer_times_at`] for a world city at the offset in
/// force (the caller resolves DST, e.g. via
/// `dst::effective_offset`).
pub fn prayer_times(
    city: &WorldCity,
    date: CivilDate,
    offset_min: i32,
    options: &PrayerOptions,
) -> Option<PrayerTimes> {
    prayer_times_at(city.lat_deg, city.lon_deg, date, offset_min, options)
}

/// A bounded run of daily prayer times starting at `start`
/// (`days` capped at [`MAX_PRAYER_CALENDAR_DAYS`]). Days
/// whose inputs fail are skipped, so the result can be
/// shorter than requested at the year-range edge.
pub fn prayer_calendar_at(
    lat_deg: f64,
    lon_deg: f64,
    start: CivilDate,
    days: usize,
    offset_min: i32,
    options: &PrayerOptions,
) -> Vec<PrayerTimes> {
    let days = days.min(MAX_PRAYER_CALENDAR_DAYS);
    let mut out = Vec::with_capacity(days);
    for i in 0..days {
        let Some(date) = start.add_days(i as i64) else {
            break;
        };
        match prayer_times_at(lat_deg, lon_deg, date, offset_min, options) {
            Some(times) => out.push(times),
            None => break,
        }
    }
    out
}

/// The next prayer at or after `now_min` (minutes after
/// local midnight), looking into tomorrow's Fajr when today
/// is exhausted. Returns the prayer, minutes until it
/// (0..1440), and whether it falls tomorrow. Sunrise is
/// included; callers that only want obligatory prayers can
/// filter it out of the inputs' ordering themselves.
pub fn next_prayer(
    today: &PrayerTimes,
    tomorrow: Option<&PrayerTimes>,
    now_min: f64,
) -> Option<(Prayer, f64, bool)> {
    if !now_min.is_finite() || !today.is_valid() {
        return None;
    }
    let now = wrap_min(now_min);
    // Unwrap the day: an Isha estimated past midnight has a
    // small wrapped minute but belongs at the end of today.
    let mut best: Option<(Prayer, f64)> = None;
    for (prayer, minute) in today.ordered() {
        let mut at = minute;
        if prayer == Prayer::Isha && at < today.dhuhr_min {
            at += 1440.0;
        }
        if at >= now && best.map_or(true, |(_, b)| at < b) {
            best = Some((prayer, at));
        }
    }
    if let Some((prayer, at)) = best {
        return Some((prayer, at - now, at >= 1440.0));
    }
    let tomorrow = tomorrow?;
    // The stand-in must actually be tomorrow: a same-day
    // or far-future date's Fajr is not tomorrow's Fajr
    // (proof 21).
    if !tomorrow.is_valid() || today.date.add_days(1) != Some(tomorrow.date) {
        return None;
    }
    let fajr = tomorrow.fajr_min?;
    Some((Prayer::Fajr, 1440.0 - now + fajr, true))
}

/// The most recent prayer at or before `now_min` today, and
/// minutes since it. `None` before Fajr (that prayer was
/// yesterday's Isha, which one day alone cannot date).
pub fn current_prayer(today: &PrayerTimes, now_min: f64) -> Option<(Prayer, f64)> {
    if !now_min.is_finite() || !today.is_valid() {
        return None;
    }
    let now = wrap_min(now_min);
    let mut best: Option<(Prayer, f64)> = None;
    for (prayer, minute) in today.ordered() {
        let mut at = minute;
        if prayer == Prayer::Isha && at < today.dhuhr_min {
            at += 1440.0;
        }
        if at <= now && best.map_or(true, |(_, b)| at > b) {
            best = Some((prayer, at));
        }
    }
    best.map(|(prayer, at)| (prayer, now - at))
}

/// Kaaba coordinates (degrees), the qibla reference point.
pub const KAABA_LAT_DEG: f64 = 21.4225;
pub const KAABA_LON_DEG: f64 = 39.8262;

/// Initial great-circle bearing to the Kaaba from
/// coordinates, degrees clockwise from true north
/// (0..360). `None` for invalid inputs or (near-)exactly
/// at the Kaaba/antipode, where the bearing is undefined.
pub fn qibla_bearing_deg(lat_deg: f64, lon_deg: f64) -> Option<f64> {
    if !lat_deg.is_finite() || !lon_deg.is_finite() || lat_deg.abs() > 90.0 || lon_deg.abs() > 180.0
    {
        return None;
    }
    let lat = lat_deg.to_radians();
    let kaaba_lat = KAABA_LAT_DEG.to_radians();
    let dlon = (KAABA_LON_DEG - lon_deg).to_radians();
    let y = dlon.sin();
    let x = lat.cos() * kaaba_lat.tan() - lat.sin() * dlon.cos();
    if y.abs() < 1e-12 && x.abs() < 1e-12 {
        return None;
    }
    Some(y.atan2(x).to_degrees().rem_euclid(360.0))
}

/// Great-circle distance to the Kaaba in kilometres
/// (haversine, mean Earth radius).
pub fn qibla_distance_km(lat_deg: f64, lon_deg: f64) -> Option<f64> {
    great_circle_km(lat_deg, lon_deg, KAABA_LAT_DEG, KAABA_LON_DEG)
}

/// Haversine great-circle distance between two points, km.
pub fn great_circle_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> Option<f64> {
    let valid = |lat: f64, lon: f64| {
        lat.is_finite() && lon.is_finite() && lat.abs() <= 90.0 && lon.abs() <= 180.0
    };
    if !valid(lat1, lon1) || !valid(lat2, lon2) {
        return None;
    }
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let dlat = (lat2 - lat1).to_radians();
    let dlon = (lon2 - lon1).to_radians();
    let a = (dlat / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dlon / 2.0).sin().powi(2);
    Some(2.0 * 6371.0088 * a.clamp(0.0, 1.0).sqrt().asin())
}

/// Sixteen-point compass label for a bearing in degrees.
pub fn compass_point(bearing_deg: f64) -> Option<&'static str> {
    if !bearing_deg.is_finite() {
        return None;
    }
    const POINTS: [&str; 16] = [
        "N", "NNE", "NE", "ENE", "E", "ESE", "SE", "SSE", "S", "SSW", "SW", "WSW", "W", "WNW",
        "NW", "NNW",
    ];
    let idx = ((bearing_deg.rem_euclid(360.0) / 22.5).round() as usize) % 16;
    POINTS.get(idx).copied()
}

// ---------- time-zone abbreviations ----------

/// One meaning of a time-zone abbreviation. Abbreviations
/// are not unique (IST is India, Ireland, and Israel;
/// CST is North America, China, and Cuba), so lookup
/// returns every candidate and callers must disambiguate
/// by place — this catalogue exists to make that ambiguity
/// explicit instead of silently picking one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbbrevMeaning {
    pub abbrev: &'static str,
    pub name: &'static str,
    /// Minutes east of UTC.
    pub offset_min: i32,
    pub is_dst: bool,
    /// Where this meaning is used.
    pub region: &'static str,
}

const fn m(
    abbrev: &'static str,
    name: &'static str,
    offset_min: i32,
    is_dst: bool,
    region: &'static str,
) -> AbbrevMeaning {
    AbbrevMeaning {
        abbrev,
        name,
        offset_min,
        is_dst,
        region,
    }
}

/// Curated abbreviation catalogue (common current and
/// historical abbreviations; not exhaustive — the tz
/// database has hundreds, many purely numeric).
pub const TZ_ABBREVIATIONS: &[AbbrevMeaning] = &[
    m("UTC", "Coordinated Universal Time", 0, false, "worldwide"),
    m("GMT", "Greenwich Mean Time", 0, false, "UK / worldwide"),
    m("UT", "Universal Time", 0, false, "worldwide"),
    m("Z", "Zulu Time", 0, false, "military / aviation"),
    m("BST", "British Summer Time", 60, true, "United Kingdom"),
    m("IST", "Irish Standard Time", 60, true, "Ireland"),
    m("IST", "India Standard Time", 330, false, "India"),
    m("IST", "Israel Standard Time", 120, false, "Israel"),
    m("IDT", "Israel Daylight Time", 180, true, "Israel"),
    m(
        "WET",
        "Western European Time",
        0,
        false,
        "Portugal / Canaries",
    ),
    m("WEST", "Western European Summer Time", 60, true, "Portugal"),
    m("CET", "Central European Time", 60, false, "central Europe"),
    m(
        "CEST",
        "Central European Summer Time",
        120,
        true,
        "central Europe",
    ),
    m("EET", "Eastern European Time", 120, false, "eastern Europe"),
    m(
        "EEST",
        "Eastern European Summer Time",
        180,
        true,
        "eastern Europe",
    ),
    m("MSK", "Moscow Time", 180, false, "Russia"),
    m("TRT", "Turkey Time", 180, false, "Turkey"),
    m(
        "AST",
        "Arabia Standard Time",
        180,
        false,
        "Saudi Arabia / Gulf",
    ),
    m(
        "AST",
        "Atlantic Standard Time",
        -240,
        false,
        "Atlantic Canada / Caribbean",
    ),
    m(
        "ADT",
        "Atlantic Daylight Time",
        -180,
        true,
        "Atlantic Canada",
    ),
    m(
        "EST",
        "Eastern Standard Time",
        -300,
        false,
        "eastern North America",
    ),
    m(
        "EDT",
        "Eastern Daylight Time",
        -240,
        true,
        "eastern North America",
    ),
    m(
        "CST",
        "Central Standard Time",
        -360,
        false,
        "central North America",
    ),
    m(
        "CDT",
        "Central Daylight Time",
        -300,
        true,
        "central North America",
    ),
    m("CST", "China Standard Time", 480, false, "China"),
    m("CST", "Cuba Standard Time", -300, false, "Cuba"),
    m(
        "MST",
        "Mountain Standard Time",
        -420,
        false,
        "mountain North America",
    ),
    m(
        "MDT",
        "Mountain Daylight Time",
        -360,
        true,
        "mountain North America",
    ),
    m(
        "PST",
        "Pacific Standard Time",
        -480,
        false,
        "Pacific North America",
    ),
    m(
        "PDT",
        "Pacific Daylight Time",
        -420,
        true,
        "Pacific North America",
    ),
    m("AKST", "Alaska Standard Time", -540, false, "Alaska"),
    m("AKDT", "Alaska Daylight Time", -480, true, "Alaska"),
    m("HST", "Hawaii Standard Time", -600, false, "Hawaii"),
    m(
        "HAST",
        "Hawaii-Aleutian Standard Time",
        -600,
        false,
        "Hawaii / Aleutians",
    ),
    m(
        "HADT",
        "Hawaii-Aleutian Daylight Time",
        -540,
        true,
        "Aleutians",
    ),
    m("SST", "Samoa Standard Time", -660, false, "American Samoa"),
    m(
        "ChST",
        "Chamorro Standard Time",
        600,
        false,
        "Guam / Marianas",
    ),
    m(
        "NZST",
        "New Zealand Standard Time",
        720,
        false,
        "New Zealand",
    ),
    m(
        "NZDT",
        "New Zealand Daylight Time",
        780,
        true,
        "New Zealand",
    ),
    m(
        "AEST",
        "Australian Eastern Standard Time",
        600,
        false,
        "eastern Australia",
    ),
    m(
        "AEDT",
        "Australian Eastern Daylight Time",
        660,
        true,
        "eastern Australia",
    ),
    m(
        "ACST",
        "Australian Central Standard Time",
        570,
        false,
        "central Australia",
    ),
    m(
        "ACDT",
        "Australian Central Daylight Time",
        630,
        true,
        "central Australia",
    ),
    m(
        "AWST",
        "Australian Western Standard Time",
        480,
        false,
        "western Australia",
    ),
    m("JST", "Japan Standard Time", 540, false, "Japan"),
    m("KST", "Korea Standard Time", 540, false, "Korea"),
    m("SGT", "Singapore Time", 480, false, "Singapore"),
    m("HKT", "Hong Kong Time", 480, false, "Hong Kong"),
    m("PKT", "Pakistan Standard Time", 300, false, "Pakistan"),
    m("BST", "Bangladesh Standard Time", 360, false, "Bangladesh"),
    m("NPT", "Nepal Time", 345, false, "Nepal"),
    m("GST", "Gulf Standard Time", 240, false, "UAE / Oman"),
    m("GST", "South Georgia Time", -120, false, "South Georgia"),
    m("IRST", "Iran Standard Time", 210, false, "Iran"),
    m("AFT", "Afghanistan Time", 270, false, "Afghanistan"),
    m(
        "SAST",
        "South Africa Standard Time",
        120,
        false,
        "South Africa",
    ),
    m("EAT", "East Africa Time", 180, false, "east Africa"),
    m("WAT", "West Africa Time", 60, false, "west Africa"),
    m("CAT", "Central Africa Time", 120, false, "central Africa"),
    m("ART", "Argentina Time", -180, false, "Argentina"),
    m("BRT", "Brasilia Time", -180, false, "Brazil"),
    m("CLT", "Chile Standard Time", -240, false, "Chile"),
    m("CLST", "Chile Summer Time", -180, true, "Chile"),
    m("PET", "Peru Time", -300, false, "Peru"),
    m("COT", "Colombia Time", -300, false, "Colombia"),
    m(
        "SST",
        "Singapore Standard Time (historical)",
        480,
        false,
        "Singapore (historical)",
    ),
    m(
        "LMT",
        "Local Mean Time",
        0,
        false,
        "pre-standard-time (offset varies by place)",
    ),
    m("EWT", "Eastern War Time", -240, true, "USA 1942-1945"),
    m(
        "BDST",
        "British Double Summer Time",
        120,
        true,
        "UK 1941-1945",
    ),
    m(
        "LHST",
        "Lord Howe Standard Time",
        630,
        false,
        "Lord Howe Island",
    ),
    m(
        "LHDT",
        "Lord Howe Daylight Time",
        660,
        true,
        "Lord Howe Island",
    ),
];

/// Every catalogue meaning of an abbreviation
/// (case-insensitive). Empty for unknown/oversized input.
pub fn abbrev_meanings(abbrev: &str) -> Vec<&'static AbbrevMeaning> {
    if abbrev.is_empty() || abbrev.chars().count() > MAX_ABBREV_CHARS {
        return Vec::new();
    }
    TZ_ABBREVIATIONS
        .iter()
        .filter(|e| e.abbrev.eq_ignore_ascii_case(abbrev))
        .collect()
}

/// True when an abbreviation has more than one meaning in
/// the catalogue (IST, CST, BST, AST, GST, SST, …) and so
/// cannot be resolved without a place.
pub fn abbrev_is_ambiguous(abbrev: &str) -> bool {
    abbrev_meanings(abbrev).len() > 1
}

/// Catalogue entries at an exact UTC offset (minutes),
/// optionally restricted to DST or standard entries.
pub fn abbrevs_at_offset(offset_min: i32, dst: Option<bool>) -> Vec<&'static AbbrevMeaning> {
    if !(MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min) {
        return Vec::new();
    }
    TZ_ABBREVIATIONS
        .iter()
        .filter(|e| e.offset_min == offset_min && dst.map_or(true, |d| e.is_dst == d))
        .collect()
}

/// Resolve an abbreviation in a region: the meaning whose
/// region text contains `region_hint` (case-insensitive),
/// or the sole meaning when unambiguous. `None` when the
/// abbreviation is unknown, or ambiguous with no match —
/// refusing beats guessing an offset hours wrong.
pub fn resolve_abbrev(abbrev: &str, region_hint: &str) -> Option<&'static AbbrevMeaning> {
    let meanings = abbrev_meanings(abbrev);
    if meanings.len() == 1 {
        return meanings.first().copied();
    }
    if region_hint.is_empty() || region_hint.chars().count() > 64 {
        return None;
    }
    let hint = region_hint.to_lowercase();
    let mut hits = meanings.iter().filter(|e| {
        e.region.to_lowercase().contains(&hint) || e.name.to_lowercase().contains(&hint)
    });
    let first = hits.next()?;
    if hits.next().is_some() {
        return None; // hint still ambiguous
    }
    Some(first)
}

/// Local mean time offset (minutes east of UTC, fractional)
/// for a longitude: 4 minutes per degree. The offset every
/// place effectively kept before standard time.
pub fn local_mean_time_offset_min(lon_deg: f64) -> Option<f64> {
    if !lon_deg.is_finite() || lon_deg.abs() > 180.0 {
        return None;
    }
    Some(lon_deg * 4.0)
}

/// How far a standard offset sits from local mean time, in
/// minutes (positive: clocks ahead of the sun). E.g.
/// western China on Beijing time is hours ahead.
pub fn offset_vs_mean_time_min(lon_deg: f64, offset_min: i32) -> Option<f64> {
    if !(MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min) {
        return None;
    }
    Some(offset_min as f64 - local_mean_time_offset_min(lon_deg)?)
}

// ---------- offset-history model ----------

/// One era of a zone's history: from `from_unix` (inclusive)
/// until the next era, the zone kept `offset_secs` east of
/// UTC under `abbrev`. Seconds, because historical LMT
/// offsets are not whole minutes (New York LMT was
/// UTC-4:56:02).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OffsetEra {
    pub from_unix: i64,
    pub offset_secs: i32,
    pub abbrev: String,
    pub is_dst: bool,
}

/// A validated, chronological list of offset eras — the
/// shape a TZif file (see `leap9`) decodes into, and the
/// shape the bundled sample histories use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneHistory {
    pub zone: String,
    pub eras: Vec<OffsetEra>,
}

impl ZoneHistory {
    /// Validate: bounded era count, strictly increasing
    /// start instants, offsets within ±16h, short printable
    /// abbreviations. Returns a refusal reason, never panics.
    pub fn new(zone: impl Into<String>, eras: Vec<OffsetEra>) -> Result<ZoneHistory, String> {
        let zone = zone.into();
        Self::validate(&zone, &eras)?;
        Ok(ZoneHistory { zone, eras })
    }

    fn validate(zone: &str, eras: &[OffsetEra]) -> Result<(), String> {
        // Byte-length pre-checks keep the char counts
        // bounded on hostile hand-built strings (a char is
        // at most 4 bytes, so past 4x the cap the count is
        // certainly over it).
        if zone.len() > 4 * 128 || zone.chars().count() > 128 {
            return Err("zone name too long".into());
        }
        // An empty/padded/control/format-carrying zone name
        // is not a zone any catalogue would name; readers
        // presented it as fact (proof 21).
        if zone.is_empty()
            || zone.trim() != zone
            || zone.chars().any(|c| c.is_control() || is_format_char(c))
        {
            return Err("zone name invalid".into());
        }
        if eras.is_empty() || eras.len() > MAX_ZONE_ERAS {
            return Err("era count out of bounds".into());
        }
        for (i, era) in eras.iter().enumerate() {
            if !(-16 * 3600..=16 * 3600).contains(&era.offset_secs) {
                return Err("era offset out of bounds".into());
            }
            if era.abbrev.is_empty()
                || era.abbrev.len() > 4 * MAX_ABBREV_CHARS
                || era.abbrev.chars().count() > MAX_ABBREV_CHARS
                || era.abbrev.trim() != era.abbrev
                || era
                    .abbrev
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || is_format_char(c))
            {
                return Err("era abbreviation invalid".into());
            }
            if i > 0 && era.from_unix <= eras[i - 1].from_unix {
                return Err("eras not strictly increasing".into());
            }
        }
        Ok(())
    }

    /// Whether the (public) fields pass the same validation
    /// [`ZoneHistory::new`] enforces. Every reader checks
    /// this first: a hand-built history with unsorted eras
    /// or out-of-range offsets yields `None`/empty/0 rather
    /// than answers from a binary search over a lie or an
    /// overflowing jump subtraction (proof round 8).
    pub fn is_valid(&self) -> bool {
        Self::validate(&self.zone, &self.eras).is_ok()
    }

    /// Era in force at an instant; instants before the first
    /// era report the first era (histories are samples, and
    /// the first era is usually LMT "since forever").
    /// `None` for a hand-built history that fails
    /// [`ZoneHistory::is_valid`] (the fields are public, so
    /// `new` is not the only way in).
    pub fn era_at(&self, unix: i64) -> Option<&OffsetEra> {
        if !self.is_valid() {
            return None;
        }
        let idx = match self.eras.binary_search_by_key(&unix, |e| e.from_unix) {
            Ok(i) => i,
            Err(0) => 0,
            Err(i) => i - 1,
        };
        self.eras.get(idx.min(self.eras.len() - 1))
    }

    pub fn offset_secs_at(&self, unix: i64) -> Option<i32> {
        self.era_at(unix).map(|era| era.offset_secs)
    }

    /// Next era change strictly after `unix`, if any.
    pub fn next_change(&self, unix: i64) -> Option<&OffsetEra> {
        if !self.is_valid() {
            return None;
        }
        self.eras.iter().find(|e| e.from_unix > unix)
    }

    /// Era changes inside `[from_unix, to_unix)`, bounded by
    /// the era count. Empty when the range is inverted.
    pub fn changes_between(&self, from_unix: i64, to_unix: i64) -> Vec<&OffsetEra> {
        if to_unix <= from_unix || !self.is_valid() {
            return Vec::new();
        }
        self.eras
            .iter()
            .filter(|e| e.from_unix >= from_unix && e.from_unix < to_unix)
            .collect()
    }

    /// Distinct abbreviations the zone has used, in first-
    /// use order.
    pub fn abbreviations_used(&self) -> Vec<&str> {
        if !self.is_valid() {
            return Vec::new();
        }
        let mut out: Vec<&str> = Vec::new();
        for era in &self.eras {
            if !out.contains(&era.abbrev.as_str()) {
                out.push(era.abbrev.as_str());
            }
        }
        out
    }

    /// Seconds spent on DST inside `[from_unix, to_unix)`
    /// according to the era flags. Saturating; inverted or
    /// absurd ranges yield 0 / a capped total.
    pub fn dst_seconds_between(&self, from_unix: i64, to_unix: i64) -> i64 {
        if to_unix <= from_unix || !self.is_valid() {
            return 0;
        }
        let mut total: i128 = 0;
        for (i, era) in self.eras.iter().enumerate() {
            if !era.is_dst {
                continue;
            }
            let era_end = self
                .eras
                .get(i + 1)
                .map(|e| e.from_unix)
                .unwrap_or(i64::MAX);
            let start = era.from_unix.max(from_unix);
            let end = era_end.min(to_unix);
            if end > start {
                total += (end as i128) - (start as i128);
            }
        }
        total.min(i64::MAX as i128) as i64
    }

    /// Largest single clock jump (seconds, signed) between
    /// consecutive eras — e.g. Apia's +24h date-line skip.
    pub fn largest_jump_secs(&self) -> Option<i32> {
        if !self.is_valid() {
            return None;
        }
        self.eras
            .windows(2)
            .map(|w| w[1].offset_secs.saturating_sub(w[0].offset_secs))
            .max_by_key(|j| j.unsigned_abs())
    }

    /// Number of times the offset (not just the label)
    /// changed.
    pub fn offset_change_count(&self) -> usize {
        if !self.is_valid() {
            return 0;
        }
        self.eras
            .windows(2)
            .filter(|w| w[0].offset_secs != w[1].offset_secs)
            .count()
    }
}

fn era(from_unix: i64, offset_secs: i32, abbrev: &str, is_dst: bool) -> OffsetEra {
    OffsetEra {
        from_unix,
        offset_secs,
        abbrev: abbrev.to_string(),
        is_dst,
    }
}

/// Unix seconds for a UTC civil instant, for building the
/// sample histories. Inputs here are constants.
fn utc(year: i64, month: u32, day: u32, hour: u32) -> i64 {
    crate::time::days_from_civil(year, month, day) * 86_400 + hour as i64 * 3600
}

/// Curated sample zone histories (well-documented eras;
/// transition instants rounded to the UTC hour where the
/// exact minute is not the point). Names: "America/New_York",
/// "Europe/London", "Pacific/Apia", "Asia/Kathmandu",
/// "Australia/Lord_Howe". This is a teaching sample, not a
/// timezone database — `leap9::parse_tzif` reads the real
/// thing.
pub fn sample_zone_history(name: &str) -> Option<ZoneHistory> {
    if name.chars().count() > 64 {
        return None;
    }
    let eras = match name {
        // LMT -4:56:02 until the 1883 railroad standard;
        // War Time 1942-45; modern DST from 1967 (the sample
        // keeps the current-rule era as one EST/EDT pair per
        // the last rule change in 2007 rather than every year).
        "America/New_York" => vec![
            era(i64::MIN / 2, -17_762, "LMT", false),
            era(utc(1883, 11, 18, 17), -18_000, "EST", false),
            era(utc(1918, 3, 31, 7), -14_400, "EDT", true),
            era(utc(1918, 10, 27, 6), -18_000, "EST", false),
            era(utc(1942, 2, 9, 7), -14_400, "EWT", true),
            era(utc(1945, 9, 30, 6), -18_000, "EST", false),
            era(utc(1967, 4, 30, 7), -14_400, "EDT", true),
            era(utc(1967, 10, 29, 6), -18_000, "EST", false),
            era(utc(2007, 3, 11, 7), -14_400, "EDT", true),
            era(utc(2007, 11, 4, 6), -18_000, "EST", false),
        ],
        // LMT -0:01:15, GMT from 1847, BST from 1916, Double
        // Summer Time (+2) in the 1941-45 summers, and the
        // 1968-71 year-round BST experiment.
        "Europe/London" => vec![
            era(i64::MIN / 2, -75, "LMT", false),
            era(utc(1847, 12, 1, 0), 0, "GMT", false),
            era(utc(1916, 5, 21, 2), 3600, "BST", true),
            era(utc(1916, 10, 1, 2), 0, "GMT", false),
            era(utc(1941, 5, 4, 2), 7200, "BDST", true),
            era(utc(1945, 7, 15, 2), 3600, "BST", true),
            era(utc(1945, 9, 16, 2), 0, "GMT", false),
            era(utc(1968, 4, 18, 2), 3600, "BST", true),
            era(utc(1971, 10, 31, 2), 0, "GMT", false),
            era(utc(2024, 3, 31, 1), 3600, "BST", true),
            era(utc(2024, 10, 27, 1), 0, "GMT", false),
        ],
        // The 2011 date-line skip: UTC-11 (DST -10) straight
        // to UTC+13 (DST +14), deleting 30 December 2011.
        "Pacific/Apia" => vec![
            era(i64::MIN / 2, -41_184, "LMT", false),
            era(utc(1911, 1, 1, 0), -39_600, "-11", false),
            era(utc(2011, 9, 24, 14), -36_000, "-10", true),
            era(utc(2011, 12, 30, 10), 50_400, "+14", true),
            era(utc(2012, 4, 1, 14), 46_800, "+13", false),
        ],
        // +5:30 until 1986, then the famous +5:45.
        "Asia/Kathmandu" => vec![
            era(i64::MIN / 2, 20_476, "LMT", false),
            era(utc(1920, 1, 1, 0), 19_800, "+0530", false),
            era(utc(1985, 12, 31, 18), 20_700, "NPT", false),
        ],
        // Half-hour DST: +10:30 standard, +11 daylight.
        "Australia/Lord_Howe" => vec![
            era(i64::MIN / 2, 37_646, "LMT", false),
            era(utc(1895, 2, 1, 0), 36_000, "+10", false),
            era(utc(1981, 2, 1, 0), 37_800, "LHST", false),
            era(utc(2024, 10, 5, 15), 39_600, "LHDT", true),
            era(utc(2025, 4, 5, 15), 37_800, "LHST", false),
        ],
        _ => return None,
    };
    ZoneHistory::new(name, eras).ok()
}

/// Names with a bundled sample history.
pub const SAMPLE_ZONE_HISTORIES: &[&str] = &[
    "America/New_York",
    "Europe/London",
    "Pacific/Apia",
    "Asia/Kathmandu",
    "Australia/Lord_Howe",
];

// ---------- shift-roster fatigue rules ----------

/// One worked shift as absolute minutes (any epoch; only
/// differences matter). `night` marks a shift covering the
/// small hours (caller decides the convention, e.g. any
/// work between 00:00 and 05:00 local).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShiftSpan {
    pub start_min: i64,
    pub end_min: i64,
    pub night: bool,
}

impl ShiftSpan {
    pub fn length_min(&self) -> i64 {
        self.end_min.saturating_sub(self.start_min)
    }
}

/// Convert `leap7` roster days into absolute-minute spans
/// (days since epoch × 1440 + local minutes). A shift is
/// flagged `night` when it starts at/after 18:00 or runs
/// past midnight. Rest days are skipped.
pub fn roster_spans(roster: &[RosterDay]) -> Vec<ShiftSpan> {
    if roster.len() > MAX_ROSTER_SHIFTS {
        return Vec::new();
    }
    // Forged days (invalid date, shift outside the
    // expand_roster bounds, duplicate/out-of-order dates)
    // spanned into absolute minutes readers trusted
    // (proof 21). Refuse the whole roster, like the
    // oversized case.
    let mut prev_days: Option<i64> = None;
    for day in roster {
        if !day.date.is_valid() {
            return Vec::new();
        }
        let days = day.date.to_days();
        if prev_days.is_some_and(|prev| days <= prev) {
            return Vec::new();
        }
        prev_days = Some(days);
        if let Some((start, end)) = day.shift_min {
            if start >= 1440 || end <= start || end > start + 24 * 60 {
                return Vec::new();
            }
        }
    }
    roster
        .iter()
        .filter_map(|day| {
            let (start, end) = day.shift_min?;
            let base = day.date.to_days().saturating_mul(1440);
            Some(ShiftSpan {
                start_min: base + start as i64,
                end_min: base + end as i64,
                night: start >= 18 * 60 || end > 1440,
            })
        })
        .collect()
}

/// Fatigue / working-time rules to evaluate a roster
/// against. Defaults follow common guidance (11h daily
/// rest, 48h average week, at most 3 consecutive nights);
/// they are planning heuristics, not a legal opinion —
/// rules differ by jurisdiction and sector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FatigueRules {
    pub max_shift_min: i64,
    pub min_rest_min: i64,
    pub max_consecutive_days: usize,
    pub max_consecutive_nights: usize,
    /// Rolling 7-day work cap, minutes.
    pub max_weekly_min: i64,
    /// Rest below this (but at/above `min_rest_min`) counts
    /// as a "quick return" warning.
    pub quick_return_min: i64,
}

impl Default for FatigueRules {
    fn default() -> Self {
        Self {
            max_shift_min: 12 * 60,
            min_rest_min: 11 * 60,
            max_consecutive_days: 6,
            max_consecutive_nights: 3,
            max_weekly_min: 48 * 60,
            quick_return_min: 12 * 60,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViolationKind {
    ShiftTooLong,
    RestTooShort,
    QuickReturn,
    TooManyConsecutiveDays,
    TooManyConsecutiveNights,
    WeeklyHoursExceeded,
    OverlappingShifts,
}

impl ViolationKind {
    pub fn label(self) -> &'static str {
        match self {
            ViolationKind::ShiftTooLong => "shift too long",
            ViolationKind::RestTooShort => "rest too short",
            ViolationKind::QuickReturn => "quick return",
            ViolationKind::TooManyConsecutiveDays => "too many consecutive days",
            ViolationKind::TooManyConsecutiveNights => "too many consecutive nights",
            ViolationKind::WeeklyHoursExceeded => "weekly hours exceeded",
            ViolationKind::OverlappingShifts => "overlapping shifts",
        }
    }
    /// Hard violations break a stated limit; quick returns
    /// are warnings.
    pub fn is_hard(self) -> bool {
        self != ViolationKind::QuickReturn
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RosterViolation {
    pub kind: ViolationKind,
    /// Index (in start-sorted order) of the shift at fault.
    pub shift_index: usize,
    /// Measured value in minutes (or days for consecutive
    /// rules, encoded as days × 1440 for one unit).
    pub measured_min: i64,
    pub limit_min: i64,
}

/// Roster evaluation summary.
#[derive(Clone, Debug, PartialEq)]
pub struct RosterFatigue {
    pub shifts: usize,
    pub total_work_min: i64,
    pub night_shifts: usize,
    pub longest_shift_min: i64,
    pub min_rest_min: Option<i64>,
    pub quick_returns: usize,
    pub longest_stretch_days: usize,
    pub longest_night_stretch: usize,
    /// Worst rolling 7-day work total, minutes.
    pub max_rolling_week_min: i64,
    pub violations: Vec<RosterViolation>,
    /// 0 (fresh) .. 100 (exhausted) heuristic score.
    pub fatigue_score: u32,
}

impl RosterFatigue {
    pub fn hard_violations(&self) -> usize {
        self.violations.iter().filter(|v| v.kind.is_hard()).count()
    }
    pub fn is_compliant(&self) -> bool {
        self.hard_violations() == 0
    }
}

/// Evaluate shifts against fatigue rules. Input is sorted
/// by start; invalid spans (end ≤ start, absurd lengths
/// over 48h) and oversized inputs are refused (`None`).
/// Consecutive-day stretches count calendar days touched
/// by work with no full rest day between (gap between one
/// shift's end and the next start under 24h keeps a stretch
/// alive only when it also crosses no untouched day — the
/// day-set computation below is exact).
pub fn evaluate_roster(shifts: &[ShiftSpan], rules: &FatigueRules) -> Option<RosterFatigue> {
    if shifts.len() > MAX_ROSTER_SHIFTS {
        return None;
    }
    // Rules are bounded to what a week can contain: a
    // zero/huge cap fabricated violations (or hid every
    // one) under a compliant-looking report (proof 21).
    if !(1..=48 * 60).contains(&rules.max_shift_min)
        || !(0..=7 * 24 * 60).contains(&rules.min_rest_min)
        || !(1..=7 * 24 * 60).contains(&rules.max_weekly_min)
        || rules.quick_return_min < rules.min_rest_min
        || rules.quick_return_min > 7 * 24 * 60
        || !(1..=366).contains(&rules.max_consecutive_days)
        || !(1..=366).contains(&rules.max_consecutive_nights)
    {
        return None;
    }
    let mut sorted: Vec<ShiftSpan> = shifts.to_vec();
    sorted.sort_by_key(|s| (s.start_min, s.end_min));
    for s in &sorted {
        let len = s.length_min();
        if len <= 0 || len > 48 * 60 {
            return None;
        }
    }
    let mut violations = Vec::new();
    let total_work_min: i64 = sorted.iter().map(|s| s.length_min()).sum();
    let night_shifts = sorted.iter().filter(|s| s.night).count();
    let longest_shift_min = sorted.iter().map(|s| s.length_min()).max().unwrap_or(0);
    let mut min_rest: Option<i64> = None;
    let mut quick_returns = 0usize;
    // Rest/overlap is measured from the latest end so far:
    // a shift nested inside an earlier long shift overlaps
    // even when it starts after its immediate predecessor
    // ends (proof round 13).
    let mut latest_end: Option<i64> = None;
    for (i, s) in sorted.iter().enumerate() {
        if s.length_min() > rules.max_shift_min {
            violations.push(RosterViolation {
                kind: ViolationKind::ShiftTooLong,
                shift_index: i,
                measured_min: s.length_min(),
                limit_min: rules.max_shift_min,
            });
        }
        if let Some(prev_end) = latest_end {
            let rest = s.start_min.saturating_sub(prev_end);
            if rest < 0 {
                violations.push(RosterViolation {
                    kind: ViolationKind::OverlappingShifts,
                    shift_index: i,
                    measured_min: rest,
                    limit_min: 0,
                });
            } else {
                min_rest = Some(min_rest.map_or(rest, |m: i64| m.min(rest)));
                if rest < rules.min_rest_min {
                    violations.push(RosterViolation {
                        kind: ViolationKind::RestTooShort,
                        shift_index: i,
                        measured_min: rest,
                        limit_min: rules.min_rest_min,
                    });
                } else if rest < rules.quick_return_min {
                    quick_returns += 1;
                    violations.push(RosterViolation {
                        kind: ViolationKind::QuickReturn,
                        shift_index: i,
                        measured_min: rest,
                        limit_min: rules.quick_return_min,
                    });
                }
            }
        }
        latest_end = Some(latest_end.map_or(s.end_min, |e: i64| e.max(s.end_min)));
    }
    // Consecutive calendar days touched by work.
    let mut days: Vec<i64> = Vec::new();
    for s in &sorted {
        let first = s.start_min.div_euclid(1440);
        let last = (s.end_min - 1).div_euclid(1440);
        let mut d = first;
        while d <= last && days.len() <= MAX_ROSTER_SHIFTS * 3 {
            if days.last() != Some(&d) {
                days.push(d);
            }
            d += 1;
        }
    }
    days.sort_unstable();
    days.dedup();
    let mut longest_stretch = 0usize;
    let mut stretch = 0usize;
    let mut prev_day: Option<i64> = None;
    for &d in &days {
        stretch = if prev_day == Some(d - 1) {
            stretch + 1
        } else {
            1
        };
        longest_stretch = longest_stretch.max(stretch);
        prev_day = Some(d);
    }
    if longest_stretch > rules.max_consecutive_days {
        violations.push(RosterViolation {
            kind: ViolationKind::TooManyConsecutiveDays,
            shift_index: sorted.len().saturating_sub(1),
            measured_min: longest_stretch as i64 * 1440,
            limit_min: rules.max_consecutive_days as i64 * 1440,
        });
    }
    // Consecutive night shifts (back-to-back, rest < 36h).
    let mut longest_nights = 0usize;
    let mut night_run = 0usize;
    for (i, s) in sorted.iter().enumerate() {
        if s.night {
            let continues = i > 0
                && sorted[i - 1].night
                && s.start_min.saturating_sub(sorted[i - 1].end_min) < 36 * 60;
            night_run = if continues { night_run + 1 } else { 1 };
            longest_nights = longest_nights.max(night_run);
            if night_run == rules.max_consecutive_nights.saturating_add(1) {
                violations.push(RosterViolation {
                    kind: ViolationKind::TooManyConsecutiveNights,
                    shift_index: i,
                    measured_min: night_run as i64 * 1440,
                    limit_min: rules.max_consecutive_nights as i64 * 1440,
                });
            }
        } else {
            night_run = 0;
        }
    }
    // Rolling 7-day work: for each shift, sum work starting
    // in [start, start + 7d).
    let mut max_week = 0i64;
    let mut max_week_index = 0usize;
    for (i, s) in sorted.iter().enumerate() {
        let window_end = s.start_min.saturating_add(7 * 1440);
        let sum: i64 = sorted[i..]
            .iter()
            .take_while(|t| t.start_min < window_end)
            .map(|t| t.length_min())
            .sum();
        if sum > max_week {
            max_week = sum;
            max_week_index = i;
        }
    }
    // Attribute the measured worst window to the shift it
    // starts at, not to the first over-cap window.
    if max_week > rules.max_weekly_min {
        let i = max_week_index;
        violations.push(RosterViolation {
            kind: ViolationKind::WeeklyHoursExceeded,
            shift_index: i,
            measured_min: max_week,
            limit_min: rules.max_weekly_min,
        });
    }
    // Heuristic fatigue score: weekly load, nights, quick
    // returns, stretch length, hard violations.
    let mut score = 0f64;
    score += (max_week as f64 / (60.0 * 60.0)).min(1.0) * 35.0;
    if !sorted.is_empty() {
        score += (night_shifts as f64 / sorted.len() as f64) * 20.0;
    }
    score += (quick_returns as f64 * 6.0).min(18.0);
    score += ((longest_stretch.saturating_sub(4)) as f64 * 4.0).min(16.0);
    score += (longest_nights.saturating_sub(2) as f64 * 4.0).min(12.0);
    let hard = violations.iter().filter(|v| v.kind.is_hard()).count();
    score += (hard as f64 * 5.0).min(20.0);
    Some(RosterFatigue {
        shifts: sorted.len(),
        total_work_min,
        night_shifts,
        longest_shift_min,
        min_rest_min: min_rest,
        quick_returns,
        longest_stretch_days: longest_stretch,
        longest_night_stretch: longest_nights,
        max_rolling_week_min: max_week,
        violations,
        fatigue_score: score.round().clamp(0.0, 100.0) as u32,
    })
}

/// Rotation direction of a sequence of shift start times
/// (local minutes of day): forward (starts move later —
/// day→evening→night, the circadian-friendly direction),
/// backward (starts move earlier), or mixed/fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rotation {
    Forward,
    Backward,
    Fixed,
    Mixed,
}

pub fn rotation_direction(starts_min_of_day: &[u32]) -> Option<Rotation> {
    // No starts at all is not a fixed rotation (proof 21).
    if starts_min_of_day.is_empty()
        || starts_min_of_day.len() > MAX_ROSTER_SHIFTS
        || starts_min_of_day.iter().any(|&s| s >= 1440)
    {
        return None;
    }
    let mut forward = 0usize;
    let mut backward = 0usize;
    for w in starts_min_of_day.windows(2) {
        // Signed shortest step around the clock face.
        let mut step = w[1] as i32 - w[0] as i32;
        if step > 720 {
            step -= 1440;
        } else if step < -720 {
            step += 1440;
        }
        if step > 0 {
            forward += 1;
        } else if step < 0 {
            backward += 1;
        }
    }
    Some(match (forward, backward) {
        (0, 0) => Rotation::Fixed,
        (_, 0) => Rotation::Forward,
        (0, _) => Rotation::Backward,
        _ => Rotation::Mixed,
    })
}

/// Well-known roster patterns as symbol strings for
/// `leap7::expand_roster` (`D` day, `E` evening, `N` night,
/// `-` off). Returned with a plain-language description.
pub fn roster_pattern(name: &str) -> Option<(&'static str, &'static str)> {
    if name.chars().count() > 64 {
        return None;
    }
    let key: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    Some(match key.as_str() {
        "223" | "pitman" => ("DD--NNN--DD---NN--", "2-2-3 / Pitman (14-day cycle)"),
        "dupont" => ("NNNN---DDD-NNN----DDDD---", "DuPont (28-day, 12h shifts)"),
        "panama" => ("DD--DDD--DD--DDD-", "Panama 2-2-3 variant (days)"),
        "44" | "4on4off" => ("DDDD----", "4 on, 4 off"),
        "continental" => ("DDEENN--", "Continental 2-2-2 fast forward rotation"),
        "weekday" => ("DDDDD--", "Monday-Friday days"),
        "nights" => ("NNN----", "3 nights, 4 off"),
        _ => return None,
    })
}

/// Fairness across workers: total/night/weekend minutes per
/// worker and the spread. Weekend minutes need the epoch
/// day-of-week: pass `epoch_weekday` (0=Sunday) for minute
/// zero's day. Bounded worker count.
#[derive(Clone, Debug, PartialEq)]
pub struct WorkerLoad {
    pub total_min: i64,
    pub night_min: i64,
    pub weekend_min: i64,
    pub shifts: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RosterFairness {
    pub workers: Vec<WorkerLoad>,
    /// Max minus min total minutes across workers.
    pub total_spread_min: i64,
    /// Coefficient of variation of totals (0 = perfectly
    /// even); `None` when nobody worked.
    pub total_cv: Option<f64>,
}

pub fn roster_fairness(workers: &[Vec<ShiftSpan>], epoch_weekday: u32) -> Option<RosterFairness> {
    if workers.len() > 256 || epoch_weekday > 6 {
        return None;
    }
    let mut loads = Vec::with_capacity(workers.len());
    for shifts in workers {
        if shifts.len() > MAX_ROSTER_SHIFTS {
            return None;
        }
        // Overlapping shifts double-counted the worker's
        // minutes in the spread (proof 21).
        let mut sorted: Vec<ShiftSpan> = shifts.clone();
        sorted.sort_by_key(|s| (s.start_min, s.end_min));
        let mut latest_end: Option<i64> = None;
        for shift in &sorted {
            if latest_end.is_some_and(|end| shift.start_min < end) {
                return None;
            }
            latest_end = Some(latest_end.map_or(shift.end_min, |e: i64| e.max(shift.end_min)));
        }
        let mut load = WorkerLoad {
            total_min: 0,
            night_min: 0,
            weekend_min: 0,
            shifts: shifts.len(),
        };
        for s in shifts {
            let len = s.length_min();
            if len <= 0 || len > 48 * 60 {
                return None;
            }
            load.total_min += len;
            if s.night {
                load.night_min += len;
            }
            // Attribute the shift to its start day.
            let day = s.start_min.div_euclid(1440);
            let weekday = (epoch_weekday as i64 + day).rem_euclid(7);
            if weekday == 0 || weekday == 6 {
                load.weekend_min += len;
            }
        }
        loads.push(load);
    }
    let totals: Vec<i64> = loads.iter().map(|l| l.total_min).collect();
    let spread = match (totals.iter().max(), totals.iter().min()) {
        (Some(hi), Some(lo)) => hi - lo,
        _ => 0,
    };
    let cv = if totals.is_empty() {
        None
    } else {
        let mean = totals.iter().sum::<i64>() as f64 / totals.len() as f64;
        if mean <= 0.0 {
            None
        } else {
            let var = totals
                .iter()
                .map(|t| (*t as f64 - mean).powi(2))
                .sum::<f64>()
                / totals.len() as f64;
            Some(var.sqrt() / mean)
        }
    };
    Some(RosterFairness {
        workers: loads,
        total_spread_min: spread,
        total_cv: cv,
    })
}

/// Recovery days conventionally advised after a run of
/// nights before flipping back to days: at least one full
/// day, two after 3+ nights (planning heuristic).
pub fn recovery_days_after_nights(consecutive_nights: usize) -> usize {
    match consecutive_nights {
        0 => 0,
        1 | 2 => 1,
        _ => 2,
    }
}

// ---------- stopwatch lap analytics ----------

fn valid_laps(laps_ms: &[i64]) -> bool {
    !laps_ms.is_empty()
        && laps_ms.len() <= MAX_LAP_SAMPLES
        && laps_ms
            .iter()
            // A zero-ms lap is not a lap the stopwatch can
            // record; it read as a fastest lap of 0
            // (proof 20).
            .all(|&l| (1..=7 * 24 * 3600 * 1000).contains(&l))
}

/// Deep lap analytics beyond `model::LapInsights`
/// (median/p90/trend): distribution shape, regression
/// projection, segments, and outliers. All times ms.
#[derive(Clone, Debug, PartialEq)]
pub struct LapAnalytics {
    pub count: usize,
    pub total_ms: i64,
    pub mean_ms: f64,
    pub median_ms: f64,
    pub stdev_ms: f64,
    /// Coefficient of variation (stdev/mean); 0 = metronome.
    pub cv: f64,
    pub fastest_ms: i64,
    pub slowest_ms: i64,
    /// Index of the fastest / slowest lap (first occurrence).
    pub fastest_index: usize,
    pub slowest_index: usize,
    pub q1_ms: f64,
    pub q3_ms: f64,
    pub iqr_ms: f64,
    /// Least-squares slope of lap time vs lap number
    /// (ms per lap; positive = slowing down).
    pub slope_ms_per_lap: f64,
    /// R² of that regression (0..1); how linear the drift is.
    pub slope_r2: f64,
    /// Second-half mean / first-half mean (>1 = faded).
    pub fade_ratio: Option<f64>,
    /// Indices outside the 1.5×IQR fences.
    pub outlier_indices: Vec<usize>,
}

/// Percentile (0..=100) of lap times, linear interpolation
/// between closest ranks (the common "type 7" method).
pub fn lap_percentile(laps_ms: &[i64], percentile: f64) -> Option<f64> {
    if !valid_laps(laps_ms) || !percentile.is_finite() || !(0.0..=100.0).contains(&percentile) {
        return None;
    }
    let mut sorted: Vec<i64> = laps_ms.to_vec();
    sorted.sort_unstable();
    Some(percentile_sorted(&sorted, percentile))
}

fn percentile_sorted(sorted: &[i64], percentile: f64) -> f64 {
    if sorted.len() == 1 {
        return sorted[0] as f64;
    }
    let rank = percentile / 100.0 * (sorted.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    let frac = rank - lo as f64;
    sorted[lo] as f64 + frac * (sorted[hi] - sorted[lo]) as f64
}

/// Full analytics for a lap series. `None` for empty,
/// oversized, or negative-lap input.
pub fn lap_analytics(laps_ms: &[i64]) -> Option<LapAnalytics> {
    if !valid_laps(laps_ms) {
        return None;
    }
    let n = laps_ms.len();
    let total: i128 = laps_ms.iter().map(|&l| l as i128).sum();
    let mean = total as f64 / n as f64;
    let mut sorted: Vec<i64> = laps_ms.to_vec();
    sorted.sort_unstable();
    let median = percentile_sorted(&sorted, 50.0);
    let q1 = percentile_sorted(&sorted, 25.0);
    let q3 = percentile_sorted(&sorted, 75.0);
    let iqr = q3 - q1;
    let variance = laps_ms
        .iter()
        .map(|&l| (l as f64 - mean).powi(2))
        .sum::<f64>()
        / n as f64;
    let stdev = variance.sqrt();
    let (mut fastest_index, mut slowest_index) = (0usize, 0usize);
    for (i, &l) in laps_ms.iter().enumerate() {
        if l < laps_ms[fastest_index] {
            fastest_index = i;
        }
        if l > laps_ms[slowest_index] {
            slowest_index = i;
        }
    }
    // Least-squares slope vs lap index.
    let (slope, r2) = if n >= 2 {
        let x_mean = (n - 1) as f64 / 2.0;
        let mut sxy = 0f64;
        let mut sxx = 0f64;
        let mut syy = 0f64;
        for (i, &l) in laps_ms.iter().enumerate() {
            let dx = i as f64 - x_mean;
            let dy = l as f64 - mean;
            sxy += dx * dy;
            sxx += dx * dx;
            syy += dy * dy;
        }
        if sxx > 0.0 {
            let slope = sxy / sxx;
            let r2 = if syy > 0.0 {
                (sxy * sxy / (sxx * syy)).clamp(0.0, 1.0)
            } else {
                0.0
            };
            (slope, r2)
        } else {
            (0.0, 0.0)
        }
    } else {
        (0.0, 0.0)
    };
    let fade_ratio = if n >= 2 {
        let half = n / 2;
        let first: f64 = laps_ms[..half].iter().map(|&l| l as f64).sum::<f64>() / half as f64;
        let second: f64 =
            laps_ms[half..].iter().map(|&l| l as f64).sum::<f64>() / (n - half) as f64;
        if first > 0.0 {
            Some(second / first)
        } else {
            None
        }
    } else {
        None
    };
    let (lo_fence, hi_fence) = (q1 - 1.5 * iqr, q3 + 1.5 * iqr);
    let outlier_indices: Vec<usize> = laps_ms
        .iter()
        .enumerate()
        .filter(|(_, &l)| (l as f64) < lo_fence || (l as f64) > hi_fence)
        .map(|(i, _)| i)
        .collect();
    Some(LapAnalytics {
        count: n,
        total_ms: total.min(i64::MAX as i128) as i64,
        mean_ms: mean,
        median_ms: median,
        stdev_ms: stdev,
        cv: if mean > 0.0 { stdev / mean } else { 0.0 },
        fastest_ms: laps_ms[fastest_index],
        slowest_ms: laps_ms[slowest_index],
        fastest_index,
        slowest_index,
        q1_ms: q1,
        q3_ms: q3,
        iqr_ms: iqr,
        slope_ms_per_lap: slope,
        slope_r2: r2,
        fade_ratio,
        outlier_indices,
    })
}

/// Cumulative split times (running total after each lap).
pub fn lap_splits_ms(laps_ms: &[i64]) -> Vec<i64> {
    if !valid_laps(laps_ms) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(laps_ms.len());
    let mut total: i128 = 0;
    for &l in laps_ms {
        total += l as i128;
        out.push(total.min(i64::MAX as i128) as i64);
    }
    out
}

/// Rolling mean over a trailing window of `window` laps
/// (shorter windows at the start use what's available).
pub fn lap_rolling_mean_ms(laps_ms: &[i64], window: usize) -> Vec<f64> {
    if !valid_laps(laps_ms) || window == 0 || window > MAX_LAP_SAMPLES {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(laps_ms.len());
    let mut sum: i128 = 0;
    for (i, &l) in laps_ms.iter().enumerate() {
        sum += l as i128;
        if i >= window {
            sum -= laps_ms[i - window] as i128;
        }
        let count = (i + 1).min(window) as f64;
        out.push(sum as f64 / count);
    }
    out
}

/// Fastest run of `k` consecutive laps: (start index, total
/// ms). The "best segment" a coach looks for.
pub fn fastest_segment(laps_ms: &[i64], k: usize) -> Option<(usize, i64)> {
    if !valid_laps(laps_ms) || k == 0 || k > laps_ms.len() {
        return None;
    }
    let mut sum: i128 = laps_ms[..k].iter().map(|&l| l as i128).sum();
    let mut best = (0usize, sum);
    for i in k..laps_ms.len() {
        sum += laps_ms[i] as i128 - laps_ms[i - k] as i128;
        if sum < best.1 {
            best = (i + 1 - k, sum);
        }
    }
    Some((best.0, best.1.min(i64::MAX as i128) as i64))
}

/// Slowest run of `k` consecutive laps: (start index, total).
pub fn slowest_segment(laps_ms: &[i64], k: usize) -> Option<(usize, i64)> {
    if !valid_laps(laps_ms) || k == 0 || k > laps_ms.len() {
        return None;
    }
    let mut sum: i128 = laps_ms[..k].iter().map(|&l| l as i128).sum();
    let mut best = (0usize, sum);
    for i in k..laps_ms.len() {
        sum += laps_ms[i] as i128 - laps_ms[i - k] as i128;
        if sum > best.1 {
            best = (i + 1 - k, sum);
        }
    }
    Some((best.0, best.1.min(i64::MAX as i128) as i64))
}

/// Projected total for `target_laps` laps by extrapolating
/// the regression line (never below the already-banked
/// total, never projecting a negative lap). Returns
/// (projected total ms, projected next-lap ms).
pub fn project_finish(laps_ms: &[i64], target_laps: usize) -> Option<(i64, i64)> {
    let analytics = lap_analytics(laps_ms)?;
    if target_laps == 0 || target_laps > MAX_LAP_SAMPLES {
        return None;
    }
    let n = laps_ms.len();
    if target_laps <= n {
        let total: i128 = laps_ms[..target_laps].iter().map(|&l| l as i128).sum();
        return Some((total as i64, laps_ms[target_laps - 1]));
    }
    // Regression line through (x_mean, mean) with the slope.
    let x_mean = (n - 1) as f64 / 2.0;
    let lap_at = |i: usize| -> f64 {
        (analytics.mean_ms + analytics.slope_ms_per_lap * (i as f64 - x_mean)).max(0.0)
    };
    let mut total = analytics.total_ms as f64;
    for i in n..target_laps {
        total += lap_at(i);
    }
    Some((total.round() as i64, lap_at(n).round() as i64))
}

/// Pace needed over the remaining laps to hit a goal total:
/// (required average lap ms, feasible) where feasible means
/// the required average is positive and no more than 20%
/// faster than the fastest lap so far (a stated heuristic).
pub fn required_pace(
    laps_ms: &[i64],
    target_laps: usize,
    goal_total_ms: i64,
) -> Option<(f64, bool)> {
    if !valid_laps(laps_ms) || goal_total_ms <= 0 || target_laps <= laps_ms.len() {
        return None;
    }
    if target_laps > MAX_LAP_SAMPLES {
        return None;
    }
    let done: i128 = laps_ms.iter().map(|&l| l as i128).sum();
    let remaining = (target_laps - laps_ms.len()) as f64;
    let required = (goal_total_ms as i128 - done) as f64 / remaining;
    let fastest = laps_ms.iter().min().copied().unwrap_or(0) as f64;
    let feasible = required > 0.0 && required >= fastest * 0.8;
    Some((required, feasible))
}

/// Per-lap delta to the best lap and to the mean, ms
/// (positive = slower than reference).
pub fn lap_deltas(laps_ms: &[i64]) -> Vec<(i64, f64)> {
    let Some(analytics) = lap_analytics(laps_ms) else {
        return Vec::new();
    };
    laps_ms
        .iter()
        .map(|&l| (l - analytics.fastest_ms, l as f64 - analytics.mean_ms))
        .collect()
}

/// Histogram of lap times into `buckets` equal-width bins
/// between fastest and slowest: (bin low edge ms, count).
/// A single distinct value yields one bin.
pub fn lap_histogram(laps_ms: &[i64], buckets: usize) -> Vec<(f64, usize)> {
    let Some(analytics) = lap_analytics(laps_ms) else {
        return Vec::new();
    };
    if buckets == 0 || buckets > 64 {
        return Vec::new();
    }
    let (lo, hi) = (analytics.fastest_ms as f64, analytics.slowest_ms as f64);
    if hi <= lo {
        return vec![(lo, laps_ms.len())];
    }
    let width = (hi - lo) / buckets as f64;
    let mut counts = vec![0usize; buckets];
    for &l in laps_ms {
        let idx = (((l as f64 - lo) / width) as usize).min(buckets - 1);
        counts[idx] += 1;
    }
    (0..buckets)
        .map(|i| (lo + i as f64 * width, counts[i]))
        .collect()
}

/// Pace per unit distance: given each lap covers
/// `lap_distance_m` metres, mean pace as seconds per
/// kilometre and km/h speed.
pub fn lap_pace(laps_ms: &[i64], lap_distance_m: f64) -> Option<(f64, f64)> {
    if !valid_laps(laps_ms) || !lap_distance_m.is_finite() || lap_distance_m <= 0.0 {
        return None;
    }
    let total_ms: i128 = laps_ms.iter().map(|&l| l as i128).sum();
    let total_s = total_ms as f64 / 1000.0;
    let total_km = lap_distance_m * laps_ms.len() as f64 / 1000.0;
    if total_s <= 0.0 || total_km <= 0.0 {
        return None;
    }
    let pace = total_s / total_km;
    let speed = total_km / (total_s / 3600.0);
    // Finite inputs can still overflow/underflow the
    // outputs (1e308 m laps, 1e-308 m laps): refuse rather
    // than report an infinite speed inside Some.
    (pace.is_finite() && speed.is_finite()).then_some((pace, speed))
}

/// Even/negative/positive split classification from the
/// fade ratio, with a ±1% deadband.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitKind {
    Negative,
    Even,
    Positive,
}

pub fn split_kind(laps_ms: &[i64]) -> Option<SplitKind> {
    let fade = lap_analytics(laps_ms)?.fade_ratio?;
    Some(if fade < 0.99 {
        SplitKind::Negative
    } else if fade > 1.01 {
        SplitKind::Positive
    } else {
        SplitKind::Even
    })
}

// ---------- countdown / event planning ----------

/// A planned event with an optional preparation start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedEvent {
    pub name: String,
    pub target_unix: i64,
    /// When preparation began (for percent-elapsed); must
    /// not be after the target.
    pub start_unix: Option<i64>,
}

impl PlannedEvent {
    pub fn new(
        name: impl Into<String>,
        target_unix: i64,
        start_unix: Option<i64>,
    ) -> Result<PlannedEvent, String> {
        let name = name.into();
        if name.trim().is_empty()
            || name.trim() != name
            || name.len() > 4 * MAX_EVENT_NAME_CHARS
            || name.chars().count() > MAX_EVENT_NAME_CHARS
        {
            return Err("event name empty or too long".into());
        }
        if name.chars().any(|c| c.is_control() || is_format_char(c)) {
            return Err("event name has control characters".into());
        }
        if let Some(start) = start_unix {
            if start > target_unix {
                return Err("event start after target".into());
            }
        }
        Ok(PlannedEvent {
            name,
            target_unix,
            start_unix,
        })
    }

    /// Whether the (public) fields form an event readers
    /// can trust: the same name/start rules
    /// [`PlannedEvent::new`] enforces. Hand-built values
    /// that fail yield `None`/empty/`Err` from every
    /// reader instead of checkpoints for a nameless event
    /// whose preparation starts after it ends (proof 21).
    pub fn is_valid(&self) -> bool {
        !self.name.trim().is_empty()
            && self.name.trim() == self.name
            && self.name.len() <= 4 * MAX_EVENT_NAME_CHARS
            && self.name.chars().count() <= MAX_EVENT_NAME_CHARS
            && !self
                .name
                .chars()
                .any(|c| c.is_control() || is_format_char(c))
            && self
                .start_unix
                .is_none_or(|start| start <= self.target_unix)
    }

    /// Seconds until the event (negative once past).
    pub fn seconds_until(&self, now_unix: i64) -> i64 {
        self.target_unix.saturating_sub(now_unix)
    }

    /// Fraction of the preparation window elapsed at `now`
    /// (0..1, clamped); `None` without a start.
    pub fn elapsed_fraction(&self, now_unix: i64) -> Option<f64> {
        if !self.is_valid() {
            return None;
        }
        let start = self.start_unix?;
        let span = self.target_unix.saturating_sub(start);
        if span <= 0 {
            return Some(if now_unix >= self.target_unix {
                1.0
            } else {
                0.0
            });
        }
        let done = now_unix.saturating_sub(start) as f64 / span as f64;
        Some(done.clamp(0.0, 1.0))
    }
}

/// A T-minus checkpoint: fire `offset_secs` before the
/// event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub label: String,
    pub at_unix: i64,
    pub offset_secs: i64,
}

/// Default reminder offsets: 30d, 7d, 1d, 12h, 1h, 10m.
pub const DEFAULT_REMINDER_OFFSETS_SECS: &[i64] =
    &[30 * 86_400, 7 * 86_400, 86_400, 12 * 3600, 3600, 600];

fn offset_label(offset_secs: i64) -> String {
    if offset_secs % 86_400 == 0 && offset_secs >= 86_400 {
        format!("{}d before", offset_secs / 86_400)
    } else if offset_secs % 3600 == 0 && offset_secs >= 3600 {
        format!("{}h before", offset_secs / 3600)
    } else if offset_secs % 60 == 0 && offset_secs >= 60 {
        format!("{}m before", offset_secs / 60)
    } else {
        format!("{offset_secs}s before")
    }
}

/// Reminder/checkpoint schedule for an event from explicit
/// T-minus offsets: deduplicated, soonest first, past
/// checkpoints (at or before `now_unix`) dropped when
/// `future_only`. Offsets must be positive and bounded.
pub fn checkpoint_schedule(
    event: &PlannedEvent,
    offsets_secs: &[i64],
    now_unix: i64,
    future_only: bool,
) -> Vec<Checkpoint> {
    if offsets_secs.len() > MAX_CHECKPOINTS || !event.is_valid() {
        return Vec::new();
    }
    let mut offsets: Vec<i64> = offsets_secs
        .iter()
        .copied()
        .filter(|&o| o > 0 && o <= 3660 * 86_400)
        .collect();
    offsets.sort_unstable();
    offsets.dedup();
    // Soonest checkpoint = largest offset first.
    offsets.reverse();
    offsets
        .into_iter()
        .map(|offset| Checkpoint {
            label: offset_label(offset),
            at_unix: event.target_unix.saturating_sub(offset),
            offset_secs: offset,
        })
        .filter(|c| !future_only || c.at_unix > now_unix)
        .collect()
}

/// Checkpoints at fractions of the preparation window
/// (e.g. 0.25/0.5/0.75/0.9 elapsed): "quarter-way" reviews
/// rather than fixed T-minus reminders. Needs a start.
pub fn fraction_checkpoints(event: &PlannedEvent, fractions: &[f64]) -> Vec<Checkpoint> {
    if !event.is_valid() {
        return Vec::new();
    }
    let Some(start) = event.start_unix else {
        return Vec::new();
    };
    if fractions.len() > MAX_CHECKPOINTS {
        return Vec::new();
    }
    let span = event.target_unix.saturating_sub(start) as f64;
    let mut valid: Vec<f64> = fractions
        .iter()
        .copied()
        .filter(|f| f.is_finite() && *f > 0.0 && *f < 1.0)
        .collect();
    valid.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    valid.dedup_by(|a, b| (*a - *b).abs() < 1e-9);
    valid
        .into_iter()
        .map(|f| {
            let at = start + (span * f).round() as i64;
            Checkpoint {
                label: format!("{}% elapsed", (f * 100.0).round() as i64),
                at_unix: at,
                offset_secs: event.target_unix.saturating_sub(at),
            }
        })
        .collect()
}

/// One preparation task with a lead time: it must be done
/// `lead_secs` before the event and takes `duration_secs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventTask {
    pub name: String,
    pub lead_secs: i64,
    pub duration_secs: i64,
    pub done: bool,
}

/// A task placed on the timeline relative to `now`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledTask {
    pub name: String,
    /// Latest finish that still meets the lead time.
    pub deadline_unix: i64,
    /// Latest start (= deadline - duration).
    pub latest_start_unix: i64,
    /// Seconds from now until the latest start (negative =
    /// already late to start).
    pub slack_secs: i64,
    pub overdue: bool,
    pub done: bool,
}

/// Place preparation tasks for an event: deadlines, latest
/// starts, and slack against `now`, most urgent first.
/// Invalid tasks (negative lead/duration, oversized names)
/// refuse the whole plan.
pub fn schedule_event_tasks(
    event: &PlannedEvent,
    tasks: &[EventTask],
    now_unix: i64,
) -> Result<Vec<ScheduledTask>, String> {
    if tasks.len() > MAX_EVENT_TASKS {
        return Err("too many tasks".into());
    }
    if !event.is_valid() {
        return Err("event is invalid".into());
    }
    let mut out = Vec::with_capacity(tasks.len());
    for task in tasks {
        if task.name.trim().is_empty()
            || task.name.chars().count() > MAX_EVENT_NAME_CHARS
            || task.name.chars().any(|c| c.is_control())
        {
            return Err("task name invalid".into());
        }
        if !(0..=3660 * 86_400).contains(&task.lead_secs)
            || !(0..=366 * 86_400).contains(&task.duration_secs)
        {
            return Err("task lead/duration out of bounds".into());
        }
        let deadline = event.target_unix.saturating_sub(task.lead_secs);
        let latest_start = deadline.saturating_sub(task.duration_secs);
        out.push(ScheduledTask {
            name: task.name.clone(),
            deadline_unix: deadline,
            latest_start_unix: latest_start,
            slack_secs: latest_start.saturating_sub(now_unix),
            overdue: !task.done && now_unix > deadline,
            done: task.done,
        });
    }
    out.sort_by_key(|t| (t.done, t.latest_start_unix));
    Ok(out)
}

/// Readiness summary over scheduled tasks.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EventReadiness {
    pub tasks: usize,
    pub done: usize,
    pub overdue: usize,
    /// Tasks whose latest start has passed but whose
    /// deadline has not (start now or slip).
    pub must_start_now: usize,
    /// Smallest slack among unfinished tasks, seconds.
    pub min_slack_secs: Option<i64>,
    /// Done fraction 0..1 (1 when there are no tasks).
    pub done_fraction: f64,
}

pub fn event_readiness(scheduled: &[ScheduledTask], now_unix: i64) -> EventReadiness {
    // Forged tasks (latest start after the deadline,
    // blank/spoofed names) never read as ready: the
    // summary reports nothing done and no slack, rather
    // than a done fraction over impossible state
    // (proof 21).
    if scheduled.iter().any(|t| {
        t.latest_start_unix > t.deadline_unix
            || t.name.trim().is_empty()
            || t.name.trim() != t.name
            || t.name.len() > 4 * MAX_EVENT_NAME_CHARS
            || t.name.chars().count() > MAX_EVENT_NAME_CHARS
            || t.name.chars().any(|c| c.is_control() || is_format_char(c))
    }) {
        return EventReadiness {
            tasks: scheduled.len(),
            done: 0,
            overdue: 0,
            must_start_now: 0,
            min_slack_secs: None,
            done_fraction: 0.0,
        };
    }
    let tasks = scheduled.len();
    let done = scheduled.iter().filter(|t| t.done).count();
    // `slack_secs` / `overdue` on a task are snapshots from
    // when it was scheduled; readiness is asked at
    // `now_unix`, which may be much later, so recompute
    // both from the deadlines instead of trusting the
    // stored snapshot (same definitions as
    // `schedule_event_tasks`).
    let is_overdue = |t: &ScheduledTask| !t.done && now_unix > t.deadline_unix;
    let overdue = scheduled.iter().filter(|t| is_overdue(t)).count();
    let must_start_now = scheduled
        .iter()
        .filter(|t| !t.done && !is_overdue(t) && now_unix >= t.latest_start_unix)
        .count();
    let min_slack = scheduled
        .iter()
        .filter(|t| !t.done)
        .map(|t| t.latest_start_unix.saturating_sub(now_unix))
        .min();
    EventReadiness {
        tasks,
        done,
        overdue,
        must_start_now,
        min_slack_secs: min_slack,
        done_fraction: if tasks == 0 {
            1.0
        } else {
            done as f64 / tasks as f64
        },
    }
}

/// Events sorted by target with countdowns from `now`:
/// (event index in input order, seconds until). Bounded.
pub fn event_timeline(events: &[PlannedEvent], now_unix: i64) -> Vec<(usize, i64)> {
    if events.len() > MAX_EVENTS || events.iter().any(|e| !e.is_valid()) {
        return Vec::new();
    }
    let mut out: Vec<(usize, i64)> = events
        .iter()
        .enumerate()
        .map(|(i, e)| (i, e.seconds_until(now_unix)))
        .collect();
    out.sort_by_key(|&(_, until)| until);
    out
}

/// The next event at or after `now`, if any.
pub fn next_event<'a>(events: &'a [PlannedEvent], now_unix: i64) -> Option<&'a PlannedEvent> {
    if events.len() > MAX_EVENTS || events.iter().any(|e| !e.is_valid()) {
        return None;
    }
    events
        .iter()
        .filter(|e| e.target_unix >= now_unix)
        .min_by_key(|e| e.target_unix)
}

/// Pairs of events closer than `within_secs` (clashes /
/// double-bookings), as input index pairs in time order
/// (earlier event first), bounded output. Every pair is
/// reported, not just time-adjacent ones: three events
/// inside one window clash three ways (proof round 8).
/// Output is capped at [`MAX_EVENTS`] pairs, earliest
/// first.
pub fn event_clashes(events: &[PlannedEvent], within_secs: i64) -> Vec<(usize, usize, i64)> {
    if events.len() > MAX_EVENTS || within_secs < 0 || events.iter().any(|e| !e.is_valid()) {
        return Vec::new();
    }
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by_key(|&i| events[i].target_unix);
    let mut out = Vec::new();
    for (a, &i) in order.iter().enumerate() {
        for &j in &order[a + 1..] {
            let gap = events[j].target_unix.saturating_sub(events[i].target_unix);
            if gap > within_secs {
                break; // sorted: later events only get farther
            }
            out.push((i, j, gap));
            if out.len() >= MAX_EVENTS {
                return out;
            }
        }
    }
    out
}

/// Longest quiet gap between consecutive events (seconds)
/// and where it starts; `None` with fewer than two events.
pub fn longest_event_gap(events: &[PlannedEvent]) -> Option<(i64, i64)> {
    if events.len() < 2 || events.len() > MAX_EVENTS || events.iter().any(|e| !e.is_valid()) {
        return None;
    }
    let mut targets: Vec<i64> = events.iter().map(|e| e.target_unix).collect();
    targets.sort_unstable();
    targets
        .windows(2)
        .map(|w| (w[0], w[1].saturating_sub(w[0])))
        .max_by_key(|&(_, gap)| gap)
}

/// Countdown decomposition aimed at display: whole weeks,
/// days, hours, minutes, seconds remaining (all zero once
/// past, with `past` set and `overdue_secs` counting up).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CountdownParts {
    pub weeks: i64,
    pub days: i64,
    pub hours: i64,
    pub minutes: i64,
    pub seconds: i64,
    pub past: bool,
    pub overdue_secs: i64,
}

pub fn countdown_parts(target_unix: i64, now_unix: i64) -> CountdownParts {
    let delta = target_unix.saturating_sub(now_unix);
    if delta < 0 {
        return CountdownParts {
            weeks: 0,
            days: 0,
            hours: 0,
            minutes: 0,
            seconds: 0,
            past: true,
            overdue_secs: delta.saturating_neg(),
        };
    }
    CountdownParts {
        weeks: delta / (7 * 86_400),
        days: (delta % (7 * 86_400)) / 86_400,
        hours: (delta % 86_400) / 3600,
        minutes: (delta % 3600) / 60,
        seconds: delta % 60,
        past: false,
        overdue_secs: 0,
    }
}

/// Business-day countdown: whole business days (Mon-Fri at
/// a fixed offset, holidays excluded) from `now`'s local
/// date to the target's local date. Negative when the
/// target date is before today's. Bounded span (10 years).
pub fn business_days_until(
    target_unix: i64,
    now_unix: i64,
    offset_min: i32,
    holidays: &[CivilDate],
) -> Option<i64> {
    if !(MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min)
        || holidays.len() > 4096
        // An invalid holiday date silently never matched
        // (proof 21).
        || holidays.iter().any(|d| !d.is_valid())
    {
        return None;
    }
    let to_date = |unix: i64| -> Option<CivilDate> {
        let local = unix.checked_add(offset_min as i64 * 60)?;
        CivilDate::from_days(local.div_euclid(86_400))
    };
    let from = to_date(now_unix)?;
    let to = to_date(target_unix)?;
    let span = to.to_days() - from.to_days();
    if span.unsigned_abs() > 3660 {
        return None;
    }
    if span == 0 {
        return Some(0);
    }
    let (lo, hi, sign) = if span > 0 {
        (from, to, 1i64)
    } else {
        (to, from, -1i64)
    };
    let mut count = 0i64;
    let mut day = lo;
    while day.to_days() < hi.to_days() {
        day = day.add_days(1)?;
        let weekday = day.weekday();
        if (1..=5).contains(&weekday) && !holidays.contains(&day) {
            count += 1;
        }
    }
    Some(sign * count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }

    // London-ish coords, BST offset in June.
    fn london_june() -> PrayerTimes {
        prayer_times_at(
            51.5074,
            -0.1278,
            date(2026, 6, 21),
            60,
            &PrayerOptions::default(),
        )
        .unwrap()
    }

    #[test]
    fn prayer_ordering_and_ranges() {
        // Cairo in March: all angles reachable.
        let t = prayer_times_at(
            30.0444,
            31.2357,
            date(2026, 3, 20),
            120,
            &PrayerOptions::default(),
        )
        .unwrap();
        let fajr = t.fajr_min.unwrap();
        let sunrise = t.sunrise_min.unwrap();
        let asr = t.asr_min.unwrap();
        let maghrib = t.maghrib_min.unwrap();
        let isha = t.isha_min.unwrap();
        assert!(fajr < sunrise && sunrise < t.dhuhr_min);
        assert!(t.dhuhr_min < asr && asr < maghrib && maghrib < isha);
        assert!(!t.estimated);
        // Dhuhr near local noon (Cairo lon 31E at +2 => ~12:05).
        assert!((t.dhuhr_min - 725.0).abs() < 25.0, "dhuhr {}", t.dhuhr_min);
        let fasting = t.fasting_minutes().unwrap();
        assert!(fasting > 600.0 && fasting < 900.0);
    }

    #[test]
    fn prayer_methods_differ() {
        let at = |method| {
            prayer_times_at(
                40.7128,
                -74.0060,
                date(2026, 1, 15),
                -300,
                &PrayerOptions {
                    method,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let mwl = at(PrayerMethod::MuslimWorldLeague);
        let isna = at(PrayerMethod::Isna);
        // ISNA's shallower 15-degree Fajr is later than MWL 18.
        assert!(isna.fajr_min.unwrap() > mwl.fajr_min.unwrap());
        assert!(isna.isha_min.unwrap() < mwl.isha_min.unwrap());
        // Makkah Isha is exactly Maghrib + 90.
        let makkah = at(PrayerMethod::UmmAlQura);
        let diff = makkah.isha_min.unwrap() - makkah.maghrib_min.unwrap();
        assert!((diff - 90.0).abs() < 0.01);
        // Ramadan override: +120.
        let ramadan = prayer_times_at(
            21.4225,
            39.8262,
            date(2026, 2, 20),
            180,
            &PrayerOptions {
                method: PrayerMethod::UmmAlQura,
                isha_interval_override_min: Some(120.0),
                ..Default::default()
            },
        )
        .unwrap();
        let diff = ramadan.isha_min.unwrap() - ramadan.maghrib_min.unwrap();
        assert!((diff - 120.0).abs() < 0.01);
        // Tehran Maghrib is after sunset (4.5-degree angle).
        let tehran = at(PrayerMethod::Tehran);
        assert!(tehran.maghrib_min.unwrap() > mwl.maghrib_min.unwrap());
    }

    #[test]
    fn asr_hanafi_is_later() {
        let opts = |asr| PrayerOptions {
            asr,
            ..Default::default()
        };
        let std_t = prayer_times_at(
            24.8608,
            67.0011,
            date(2026, 4, 10),
            300,
            &opts(AsrFactor::Standard),
        )
        .unwrap();
        let hanafi = prayer_times_at(
            24.8608,
            67.0011,
            date(2026, 4, 10),
            300,
            &opts(AsrFactor::Hanafi),
        )
        .unwrap();
        assert!(hanafi.asr_min.unwrap() > std_t.asr_min.unwrap() + 20.0);
    }

    #[test]
    fn high_latitude_estimation() {
        // London solstice: sun never reaches -18 degrees.
        let none_rule = prayer_times_at(
            51.5074,
            -0.1278,
            date(2026, 6, 21),
            60,
            &PrayerOptions {
                high_latitude: HighLatitudeRule::None,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(none_rule.fajr_min.is_none());
        let estimated = london_june();
        assert!(estimated.estimated);
        assert!(estimated.fajr_min.is_some() && estimated.isha_min.is_some());
        // One-seventh rule: Fajr = sunrise - night/7.
        let seventh = prayer_times_at(
            51.5074,
            -0.1278,
            date(2026, 6, 21),
            60,
            &PrayerOptions {
                high_latitude: HighLatitudeRule::OneSeventh,
                ..Default::default()
            },
        )
        .unwrap();
        let night = seventh.night_minutes().unwrap();
        let expected = seventh.sunrise_min.unwrap() - night / 7.0;
        assert!((seventh.fajr_min.unwrap() - expected).abs() < 0.01);
    }

    #[test]
    fn prayer_hostile_inputs() {
        let d = date(2026, 1, 1);
        assert!(prayer_times_at(f64::NAN, 0.0, d, 0, &PrayerOptions::default()).is_none());
        assert!(prayer_times_at(91.0, 0.0, d, 0, &PrayerOptions::default()).is_none());
        assert!(prayer_times_at(0.0, 0.0, d, 9999, &PrayerOptions::default()).is_none());
        let bad_custom = PrayerOptions {
            method: PrayerMethod::Custom {
                fajr_angle: 45.0,
                isha: TwilightRule::Angle(17.0),
                maghrib_angle: None,
            },
            ..Default::default()
        };
        assert!(prayer_times_at(0.0, 0.0, d, 0, &bad_custom).is_none());
        // Adjustments clamp instead of exploding.
        let adjusted = prayer_times_at(
            30.0,
            31.0,
            d,
            120,
            &PrayerOptions {
                adjustments_min: [10_000.0; 6],
                ..Default::default()
            },
        )
        .unwrap();
        let plain = prayer_times_at(30.0, 31.0, d, 120, &PrayerOptions::default()).unwrap();
        assert!((adjusted.fajr_min.unwrap() - plain.fajr_min.unwrap() - 60.0).abs() < 0.01);
    }

    #[test]
    fn next_and_current_prayer() {
        let today = prayer_times_at(
            30.0444,
            31.2357,
            date(2026, 3, 20),
            120,
            &PrayerOptions::default(),
        )
        .unwrap();
        let tomorrow = prayer_times_at(
            30.0444,
            31.2357,
            date(2026, 3, 21),
            120,
            &PrayerOptions::default(),
        )
        .unwrap();
        // Just before Fajr: next is Fajr, current is none.
        let before_fajr = today.fajr_min.unwrap() - 30.0;
        let (p, until, is_tomorrow) = next_prayer(&today, Some(&tomorrow), before_fajr).unwrap();
        assert_eq!(p, Prayer::Fajr);
        assert!((until - 30.0).abs() < 0.01 && !is_tomorrow);
        assert!(current_prayer(&today, before_fajr).is_none());
        // Mid-afternoon: current Dhuhr or Asr, next Asr/Maghrib.
        let (p, since) = current_prayer(&today, today.dhuhr_min + 10.0).unwrap();
        assert_eq!(p, Prayer::Dhuhr);
        assert!((since - 10.0).abs() < 0.01);
        // After Isha: next is tomorrow's Fajr.
        let late = today.isha_min.unwrap() + 30.0;
        let (p, until, is_tomorrow) = next_prayer(&today, Some(&tomorrow), late).unwrap();
        assert_eq!(p, Prayer::Fajr);
        assert!(is_tomorrow && until > 0.0);
        assert!(next_prayer(&today, None, late).is_none());
        assert!(next_prayer(&today, Some(&tomorrow), f64::NAN).is_none());
    }

    #[test]
    fn prayer_calendar_and_night_thirds() {
        let cal = prayer_calendar_at(
            30.0,
            31.0,
            date(2026, 3, 1),
            31,
            120,
            &PrayerOptions::default(),
        );
        assert_eq!(cal.len(), 31);
        assert_eq!(cal[0].date, date(2026, 3, 1));
        assert_eq!(cal[30].date, date(2026, 3, 31));
        // Cap respected.
        let capped = prayer_calendar_at(
            30.0,
            31.0,
            date(2026, 1, 1),
            100_000,
            120,
            &PrayerOptions::default(),
        );
        assert_eq!(capped.len(), MAX_PRAYER_CALENDAR_DAYS);
        let (midnight, last_third) = cal[0].night_thirds().unwrap();
        // Last third starts after Islamic midnight (mod wrap).
        let diff = (last_third - midnight).rem_euclid(1440.0);
        assert!(diff > 0.0 && diff < 720.0);
    }

    #[test]
    fn qibla_known_bearings() {
        // New York qibla is roughly 58 degrees (north-east,
        // the famous great-circle surprise).
        let ny = qibla_bearing_deg(40.7128, -74.0060).unwrap();
        assert!((ny - 58.5).abs() < 2.0, "ny {ny}");
        // London roughly 119 degrees.
        let london = qibla_bearing_deg(51.5074, -0.1278).unwrap();
        assert!((london - 119.0).abs() < 2.0, "london {london}");
        // Jakarta roughly 295 degrees.
        let jakarta = qibla_bearing_deg(-6.2, 106.85).unwrap();
        assert!((jakarta - 295.0).abs() < 2.0, "jakarta {jakarta}");
        let dist = qibla_distance_km(40.7128, -74.0060).unwrap();
        assert!(dist > 10_000.0 && dist < 10_600.0, "dist {dist}");
        assert!(qibla_bearing_deg(f64::NAN, 0.0).is_none());
        assert_eq!(compass_point(ny), Some("ENE"));
        assert_eq!(compass_point(0.0), Some("N"));
        assert_eq!(compass_point(359.0), Some("N"));
        assert_eq!(compass_point(180.0), Some("S"));
        assert!(compass_point(f64::INFINITY).is_none());
    }

    #[test]
    fn method_name_parsing() {
        assert_eq!(
            PrayerMethod::from_name("MWL"),
            Some(PrayerMethod::MuslimWorldLeague)
        );
        assert_eq!(
            PrayerMethod::from_name("Umm al-Qura"),
            Some(PrayerMethod::UmmAlQura)
        );
        assert_eq!(
            PrayerMethod::from_name("makkah"),
            Some(PrayerMethod::UmmAlQura)
        );
        assert_eq!(
            PrayerMethod::from_name("Turkey"),
            Some(PrayerMethod::Diyanet)
        );
        assert!(PrayerMethod::from_name("nope").is_none());
        assert!(PrayerMethod::from_name(&"x".repeat(100)).is_none());
    }

    #[test]
    fn abbrev_ambiguity_is_explicit() {
        assert!(abbrev_is_ambiguous("IST"));
        assert_eq!(abbrev_meanings("ist").len(), 3);
        assert!(abbrev_is_ambiguous("CST"));
        assert!(!abbrev_is_ambiguous("EST"));
        assert!(abbrev_meanings("ZZZZ").is_empty());
        assert!(abbrev_meanings(&"A".repeat(100)).is_empty());
        // Resolution needs a region hint when ambiguous.
        assert!(resolve_abbrev("IST", "").is_none());
        assert_eq!(resolve_abbrev("IST", "India").unwrap().offset_min, 330);
        assert_eq!(resolve_abbrev("IST", "Ireland").unwrap().offset_min, 60);
        assert_eq!(resolve_abbrev("EST", "").unwrap().offset_min, -300);
        // Offset lookup finds both IST-at-+2 style entries.
        let at_plus2 = abbrevs_at_offset(120, None);
        assert!(at_plus2
            .iter()
            .any(|e| e.abbrev == "CET" || e.abbrev == "CEST" || e.abbrev == "EET"));
        assert!(abbrevs_at_offset(9999, None).is_empty());
        let dst_only = abbrevs_at_offset(60, Some(true));
        assert!(dst_only.iter().all(|e| e.is_dst));
        assert!(dst_only.iter().any(|e| e.abbrev == "BST"));
    }

    #[test]
    fn mean_time_offsets() {
        // Greenwich longitude 0 => LMT 0.
        assert_eq!(local_mean_time_offset_min(0.0), Some(0.0));
        // Kathmandu lon 85.32 => +341.28 min; clock +345.
        let diff = offset_vs_mean_time_min(85.32, 345).unwrap();
        assert!((diff - 3.72).abs() < 0.01);
        // Kashgar (75.99E) on Beijing +480: ~3h ahead of sun.
        let diff = offset_vs_mean_time_min(75.99, 480).unwrap();
        assert!(diff > 170.0);
        assert!(local_mean_time_offset_min(181.0).is_none());
        assert!(offset_vs_mean_time_min(0.0, 9999).is_none());
    }

    #[test]
    fn zone_history_model() {
        let ny = sample_zone_history("America/New_York").unwrap();
        // LMT before 1883, EST after, War Time in 1943.
        assert_eq!(ny.era_at(utc(1800, 1, 1, 0)).unwrap().abbrev, "LMT");
        assert_eq!(ny.offset_secs_at(utc(1900, 6, 1, 0)), Some(-18_000));
        assert_eq!(ny.era_at(utc(1943, 6, 1, 0)).unwrap().abbrev, "EWT");
        assert!(ny.next_change(utc(1943, 6, 1, 0)).is_some());
        assert!(ny.abbreviations_used().contains(&"EWT"));
        // DST seconds in 1943 (all year War Time) = full year.
        let dst = ny.dst_seconds_between(utc(1943, 1, 1, 0), utc(1944, 1, 1, 0));
        assert_eq!(dst, 365 * 86_400);
        assert_eq!(ny.dst_seconds_between(100, 50), 0);
        // Apia's jump is +24h.
        let apia = sample_zone_history("Pacific/Apia").unwrap();
        assert_eq!(apia.largest_jump_secs(), Some(86_400));
        // Kathmandu +5:45 now, +5:30 in 1980.
        let ktm = sample_zone_history("Asia/Kathmandu").unwrap();
        assert_eq!(ktm.offset_secs_at(utc(2026, 1, 1, 0)), Some(20_700));
        assert_eq!(ktm.offset_secs_at(utc(1980, 1, 1, 0)), Some(19_800));
        assert!(sample_zone_history("Nowhere/Special").is_none());
        // Validation refuses disorder.
        assert!(
            ZoneHistory::new("X", vec![era(10, 0, "A", false), era(5, 0, "B", false)]).is_err()
        );
        assert!(ZoneHistory::new("X", vec![]).is_err());
        assert!(ZoneHistory::new("X", vec![era(0, 999_999, "A", false)]).is_err());
    }

    fn shift(day: i64, start_h: i64, len_h: i64, night: bool) -> ShiftSpan {
        ShiftSpan {
            start_min: day * 1440 + start_h * 60,
            end_min: day * 1440 + (start_h + len_h) * 60,
            night,
        }
    }

    #[test]
    fn roster_clean_week_passes() {
        // Mon-Fri 9-5.
        let shifts: Vec<ShiftSpan> = (0..5).map(|d| shift(d, 9, 8, false)).collect();
        let eval = evaluate_roster(&shifts, &FatigueRules::default()).unwrap();
        assert!(eval.is_compliant(), "{:?}", eval.violations);
        assert_eq!(eval.total_work_min, 5 * 480);
        assert_eq!(eval.longest_stretch_days, 5);
        assert_eq!(eval.min_rest_min, Some(16 * 60));
        assert!(eval.fatigue_score < 40);
    }

    #[test]
    fn roster_violations_detected() {
        // Night shift ending 07:00, back at 15:00 same day:
        // 8h rest breaks the 11h rule; 14h shift too long.
        let shifts = vec![
            ShiftSpan {
                start_min: 19 * 60,
                end_min: 1440 + 7 * 60,
                night: true,
            },
            shift(1, 15, 14, false),
        ];
        let eval = evaluate_roster(&shifts, &FatigueRules::default()).unwrap();
        assert!(!eval.is_compliant());
        assert!(eval
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::RestTooShort));
        assert!(eval
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::ShiftTooLong));
        // Quick return: 11.5h rest is a warning, not hard.
        let shifts = vec![shift(0, 7, 12, false), shift(1, 6, 12, false)];
        // rest = 11h exactly: meets the minimum but is under
        // the 12h quick-return threshold, so it warns.
        let eval = evaluate_roster(&shifts, &FatigueRules::default()).unwrap();
        assert_eq!(eval.quick_returns, 1);
        assert!(eval.is_compliant());
        let shifts = vec![
            ShiftSpan {
                start_min: 7 * 60,
                end_min: 18 * 60 + 30,
                night: false,
            },
            shift(1, 6, 8, false),
        ];
        let eval = evaluate_roster(&shifts, &FatigueRules::default()).unwrap();
        assert_eq!(eval.quick_returns, 1);
        assert!(eval.is_compliant());
    }

    #[test]
    fn roster_nights_and_weekly_cap() {
        // 5 consecutive nights breaks the 3-night rule.
        let shifts: Vec<ShiftSpan> = (0..5).map(|d| shift(d, 19, 12, true)).collect();
        let eval = evaluate_roster(&shifts, &FatigueRules::default()).unwrap();
        assert_eq!(eval.longest_night_stretch, 5);
        assert!(eval
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::TooManyConsecutiveNights));
        // 5 x 12h = 60h week breaks 48h.
        assert!(eval
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::WeeklyHoursExceeded));
        assert_eq!(eval.max_rolling_week_min, 60 * 60);
        assert!(eval.fatigue_score > 50);
        // Overlapping shifts flagged; invalid refused.
        let overlap = vec![shift(0, 9, 8, false), shift(0, 12, 8, false)];
        let eval = evaluate_roster(&overlap, &FatigueRules::default()).unwrap();
        assert!(eval
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::OverlappingShifts));
        assert!(evaluate_roster(&[shift(0, 9, 0, false)], &FatigueRules::default()).is_none());
        assert!(evaluate_roster(
            &vec![shift(0, 9, 8, false); MAX_ROSTER_SHIFTS + 1],
            &FatigueRules::default()
        )
        .is_none());
    }

    #[test]
    fn roster_from_leap7_days_and_patterns() {
        let (pattern, _) = roster_pattern("continental").unwrap();
        assert_eq!(pattern, "DDEENN--");
        let roster = crate::leap7::expand_roster(
            pattern,
            &[
                ('D', 7 * 60, 15 * 60),
                ('E', 15 * 60, 23 * 60),
                ('N', 23 * 60, 31 * 60),
            ],
            date(2026, 1, 5),
            8,
        )
        .unwrap();
        let spans = roster_spans(&roster);
        assert_eq!(spans.len(), 6);
        assert_eq!(spans.iter().filter(|s| s.night).count(), 2);
        // Six shifts touch seven calendar days (the last
        // night crosses midnight), so the default 6-day cap
        // fires; with a 7-day cap the pattern is compliant
        // (rests are 16-24h).
        let eval = evaluate_roster(&spans, &FatigueRules::default()).unwrap();
        assert_eq!(eval.longest_stretch_days, 7);
        let rules = FatigueRules {
            max_consecutive_days: 7,
            ..Default::default()
        };
        let eval = evaluate_roster(&spans, &rules).unwrap();
        assert!(eval.is_compliant(), "{:?}", eval.violations);
        assert!(roster_pattern("nope").is_none());
        assert_eq!(recovery_days_after_nights(0), 0);
        assert_eq!(recovery_days_after_nights(2), 1);
        assert_eq!(recovery_days_after_nights(4), 2);
    }

    #[test]
    fn rotation_and_fairness() {
        assert_eq!(
            rotation_direction(&[7 * 60, 15 * 60, 23 * 60]),
            Some(Rotation::Forward)
        );
        assert_eq!(
            rotation_direction(&[23 * 60, 15 * 60, 7 * 60]),
            Some(Rotation::Backward)
        );
        assert_eq!(rotation_direction(&[9 * 60, 9 * 60]), Some(Rotation::Fixed));
        assert_eq!(
            rotation_direction(&[7 * 60, 15 * 60, 7 * 60]),
            Some(Rotation::Mixed)
        );
        assert!(rotation_direction(&[1440]).is_none());
        // Two workers, one with double the hours.
        let a = vec![shift(0, 9, 8, false), shift(1, 9, 8, false)];
        let b = vec![shift(0, 9, 8, false)];
        let fairness = roster_fairness(&[a, b], 1).unwrap();
        assert_eq!(fairness.total_spread_min, 480);
        assert!(fairness.total_cv.unwrap() > 0.3);
        // Even split => cv 0.
        let even = roster_fairness(
            &[vec![shift(0, 9, 8, false)], vec![shift(0, 9, 8, false)]],
            1,
        )
        .unwrap();
        assert_eq!(even.total_cv, Some(0.0));
        assert!(roster_fairness(&[vec![]], 7).is_none());
    }

    #[test]
    fn lap_analytics_basics() {
        let laps = [60_000, 61_000, 59_000, 60_500, 59_500];
        let a = lap_analytics(&laps).unwrap();
        assert_eq!(a.count, 5);
        assert_eq!(a.total_ms, 300_000);
        assert_eq!(a.mean_ms, 60_000.0);
        assert_eq!(a.median_ms, 60_000.0);
        assert_eq!(a.fastest_ms, 59_000);
        assert_eq!(a.fastest_index, 2);
        assert!(a.cv > 0.0 && a.cv < 0.02);
        assert!(a.outlier_indices.is_empty());
        assert_eq!(lap_percentile(&laps, 50.0), Some(60_000.0));
        assert_eq!(lap_percentile(&laps, 0.0), Some(59_000.0));
        assert_eq!(lap_percentile(&laps, 100.0), Some(61_000.0));
        assert!(lap_percentile(&laps, 101.0).is_none());
        assert!(lap_analytics(&[]).is_none());
        assert!(lap_analytics(&[-1]).is_none());
    }

    #[test]
    fn lap_outliers_and_segments() {
        let mut laps = vec![60_000; 9];
        laps.push(120_000); // a pit stop
        let a = lap_analytics(&laps).unwrap();
        assert_eq!(a.outlier_indices, vec![9]);
        assert_eq!(fastest_segment(&laps, 3), Some((0, 180_000)));
        assert_eq!(slowest_segment(&laps, 3), Some((7, 240_000)));
        assert!(fastest_segment(&laps, 0).is_none());
        assert!(fastest_segment(&laps, 11).is_none());
        assert_eq!(lap_splits_ms(&[1000, 2000, 3000]), vec![1000, 3000, 6000]);
        let rolling = lap_rolling_mean_ms(&[60_000, 62_000, 64_000], 2);
        assert_eq!(rolling, vec![60_000.0, 61_000.0, 63_000.0]);
        let hist = lap_histogram(&laps, 4);
        assert_eq!(hist.iter().map(|h| h.1).sum::<usize>(), 10);
        assert_eq!(lap_histogram(&[5000, 5000], 4), vec![(5000.0, 2)]);
    }

    #[test]
    fn lap_projection_and_pace() {
        // Slowing by exactly 1s per lap: perfect regression.
        let laps: Vec<i64> = (0..10).map(|i| 60_000 + i * 1000).collect();
        let a = lap_analytics(&laps).unwrap();
        assert!((a.slope_ms_per_lap - 1000.0).abs() < 0.01);
        assert!((a.slope_r2 - 1.0).abs() < 0.001);
        assert!(a.fade_ratio.unwrap() > 1.05);
        assert_eq!(split_kind(&laps), Some(SplitKind::Positive));
        let (total, next) = project_finish(&laps, 12).unwrap();
        assert_eq!(next, 70_000);
        assert_eq!(total, laps.iter().sum::<i64>() + 70_000 + 71_000);
        // Required pace: goal needs 55s laps, fastest is 60s
        // => within 20% band, feasible; 40s laps not.
        let done: i64 = laps.iter().sum();
        let (pace, feasible) = required_pace(&laps, 12, done + 110_000).unwrap();
        assert_eq!(pace, 55_000.0);
        assert!(feasible);
        let (_, feasible) = required_pace(&laps, 12, done + 80_000).unwrap();
        assert!(!feasible);
        assert!(required_pace(&laps, 10, done).is_none());
        // Pace: 10 laps of 400m in 645s.
        let (sec_per_km, kmh) = lap_pace(&laps, 400.0).unwrap();
        assert!((sec_per_km - 161.25).abs() < 0.01);
        assert!(kmh > 22.0 && kmh < 22.6);
        let deltas = lap_deltas(&laps);
        assert_eq!(deltas[0].0, 0);
        assert_eq!(deltas[9].0, 9000);
    }

    #[test]
    fn event_planning_flow() {
        let now = utc(2026, 1, 1, 0);
        let event = PlannedEvent::new("Launch", now + 30 * 86_400, Some(now)).unwrap();
        assert_eq!(event.seconds_until(now), 30 * 86_400);
        assert_eq!(event.elapsed_fraction(now + 15 * 86_400), Some(0.5));
        assert!(PlannedEvent::new("", now, None).is_err());
        assert!(PlannedEvent::new("X", now, Some(now + 1)).is_err());
        let schedule = checkpoint_schedule(&event, DEFAULT_REMINDER_OFFSETS_SECS, now, true);
        // 30d checkpoint is exactly now => dropped future-only.
        assert_eq!(schedule.len(), 5);
        assert_eq!(schedule[0].label, "7d before");
        let fractions = fraction_checkpoints(&event, &[0.5, 0.25, 0.5, 2.0]);
        assert_eq!(fractions.len(), 2);
        assert_eq!(fractions[0].at_unix, now + 7 * 86_400 + 43_200);
        let parts = countdown_parts(event.target_unix, now);
        assert_eq!((parts.weeks, parts.days), (4, 2));
        let past = countdown_parts(now - 3600, now);
        assert!(past.past && past.overdue_secs == 3600);
    }

    #[test]
    fn event_tasks_and_readiness() {
        let now = utc(2026, 1, 1, 0);
        let event = PlannedEvent::new("Exam", now + 10 * 86_400, None).unwrap();
        let tasks = vec![
            EventTask {
                name: "Book venue".into(),
                lead_secs: 7 * 86_400,
                duration_secs: 3600,
                done: true,
            },
            EventTask {
                name: "Revise".into(),
                lead_secs: 86_400,
                duration_secs: 2 * 86_400,
                done: false,
            },
            EventTask {
                name: "Late task".into(),
                lead_secs: 11 * 86_400,
                duration_secs: 3600,
                done: false,
            },
        ];
        let scheduled = schedule_event_tasks(&event, &tasks, now).unwrap();
        // Done last; most urgent first.
        assert_eq!(scheduled[0].name, "Late task");
        assert!(scheduled[0].overdue);
        assert_eq!(scheduled[2].name, "Book venue");
        let readiness = event_readiness(&scheduled, now);
        assert_eq!(readiness.done, 1);
        assert_eq!(readiness.overdue, 1);
        assert!((readiness.done_fraction - 1.0 / 3.0).abs() < 0.001);
        assert!(schedule_event_tasks(
            &event,
            &[EventTask {
                name: "Bad".into(),
                lead_secs: -1,
                duration_secs: 0,
                done: false,
            }],
            now
        )
        .is_err());
    }

    #[test]
    fn event_timeline_clashes_gaps() {
        let now = utc(2026, 1, 1, 0);
        let events = vec![
            PlannedEvent::new("B", now + 3600, None).unwrap(),
            PlannedEvent::new("A", now + 1800, None).unwrap(),
            PlannedEvent::new("C", now + 30 * 86_400, None).unwrap(),
            PlannedEvent::new("Past", now - 60, None).unwrap(),
        ];
        let timeline = event_timeline(&events, now);
        assert_eq!(timeline[0].0, 3); // past first (most negative)
        assert_eq!(next_event(&events, now).unwrap().name, "A");
        let clashes = event_clashes(&events, 1800);
        assert_eq!(clashes.len(), 1);
        assert_eq!(clashes[0].2, 1800);
        let (gap_start, gap) = longest_event_gap(&events).unwrap();
        assert_eq!(gap_start, now + 3600);
        assert!(gap > 29 * 86_400);
        assert!(longest_event_gap(&events[..1]).is_none());
    }

    #[test]
    fn business_days_countdown() {
        // 2026-01-01 is a Thursday. To Thu 2026-01-08: Fri,
        // Mon, Tue, Wed, Thu = 5 business days.
        let now = utc(2026, 1, 1, 12);
        let target = utc(2026, 1, 8, 12);
        assert_eq!(business_days_until(target, now, 0, &[]), Some(5));
        assert_eq!(business_days_until(now, target, 0, &[]), Some(-5));
        assert_eq!(business_days_until(now, now, 0, &[]), Some(0));
        // Holiday on Friday removes one.
        assert_eq!(
            business_days_until(target, now, 0, &[date(2026, 1, 2)]),
            Some(4)
        );
        assert!(business_days_until(target, now, 9999, &[]).is_none());
    }
}
