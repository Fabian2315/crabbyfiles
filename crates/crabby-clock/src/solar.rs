//! Sunrise/sunset estimate for world-clock cities, from the
//! standard NOAA solar-position approximation (fractional
//! year, equation of time, declination, hour angle at the
//! conventional 90.833-degree zenith that accounts for
//! refraction and the solar disc).
//!
//! Accuracy is a few minutes for the listed city-centre
//! coordinates; the UI labels the times as approximate.
//! [`daylight_summary`] adds civil dawn/dusk and solar noon
//! from the same approximation. Polar day/night (the sun
//! never crosses the horizon that
//! day) is reported honestly instead of a fake time. No
//! listed city is inside the polar circles, but Reykjavik
//! in midsummer has no true night and the estimate still
//! returns a (very late/early) crossing.

use crate::model::WorldCity;
use crate::time::days_from_civil;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SunTimes {
    /// Minutes after local midnight, always wrapped into
    /// 0..1440 (extreme longitude/offset pairings such as
    /// Kiritimati UTC+14 at longitude -157 would otherwise
    /// report a sunrise near minute 1829 and read as night
    /// all day). Sunset may be less than sunrise when the
    /// daylight interval crosses local midnight.
    RiseSet { sunrise_min: f64, sunset_min: f64 },
    /// Sun stays above the horizon all day.
    PolarDay,
    /// Sun stays below the horizon all day.
    PolarNight,
}

impl SunTimes {
    pub fn day_length_min(&self) -> Option<f64> {
        match *self {
            SunTimes::RiseSet {
                sunrise_min,
                sunset_min,
            } => {
                // A hand-built RiseSet outside the wrapped
                // 0..1440 contract has no honest length:
                // NaN used to yield Some(NaN), and
                // 0..10000 a 10000-minute day.
                let ok = |m: f64| m.is_finite() && (0.0..1440.0).contains(&m);
                // Equal rise/set is ambiguous (zero-length
                // day vs polar day wrapping to the same
                // minute), not a 0-minute day (proof 18).
                if !ok(sunrise_min) || !ok(sunset_min) || sunrise_min == sunset_min {
                    return None;
                }
                Some(if sunset_min >= sunrise_min {
                    sunset_min - sunrise_min
                } else {
                    sunset_min - sunrise_min + 1440.0
                })
            }
            SunTimes::PolarDay => Some(1440.0),
            SunTimes::PolarNight => Some(0.0),
        }
    }

    /// Whether local minute-of-day falls between sunrise
    /// and sunset (for the day/night marker).
    pub fn is_daylight(&self, minute_of_day: f64) -> bool {
        // Not a minute of day: refuse instead of wrapping
        // into a plausible answer (proof 18).
        if !minute_of_day.is_finite() || !(0.0..1440.0).contains(&minute_of_day) {
            return false;
        }
        match *self {
            SunTimes::RiseSet {
                sunrise_min,
                sunset_min,
            } => {
                if !minute_of_day.is_finite() || self.day_length_min().is_none() {
                    return false;
                }
                let m = minute_of_day;
                if sunset_min >= sunrise_min {
                    m >= sunrise_min && m < sunset_min
                } else {
                    // Daylight interval crosses local midnight.
                    m >= sunrise_min || m < sunset_min
                }
            }
            SunTimes::PolarDay => true,
            SunTimes::PolarNight => false,
        }
    }
}

/// Sunrise/sunset for a city on a local civil date, given
/// the UTC offset (minutes) in force that day.
pub fn sun_times(city: &WorldCity, year: i64, month: u32, day: u32, offset_min: i32) -> SunTimes {
    sun_times_at(city.lat_deg, city.lon_deg, year, month, day, offset_min)
}

/// Shared NOAA fractional-year terms for one date: solar noon
/// (minutes after local midnight, unwrapped) and declination
/// (radians). Callers wrap minutes into the day.
pub(crate) fn solar_terms(
    lon_deg: f64,
    year: i64,
    month: u32,
    day: u32,
    offset_min: i32,
) -> (f64, f64) {
    let doy = (days_from_civil(year, month, day) - days_from_civil(year, 1, 1) + 1) as f64;
    // Fractional year at local noon, radians.
    let gamma = 2.0 * std::f64::consts::PI / 365.0 * (doy - 1.0 + 0.5);
    // Equation of time, minutes.
    let eqtime = 229.18
        * (0.000075 + 0.001868 * gamma.cos()
            - 0.032077 * gamma.sin()
            - 0.014615 * (2.0 * gamma).cos()
            - 0.040849 * (2.0 * gamma).sin());
    // Solar declination, radians.
    let decl = 0.006918 - 0.399912 * gamma.cos() + 0.070257 * gamma.sin()
        - 0.006758 * (2.0 * gamma).cos()
        + 0.000907 * (2.0 * gamma).sin()
        - 0.002697 * (3.0 * gamma).cos()
        + 0.00148 * (3.0 * gamma).sin();
    // Solar noon in minutes after local midnight; longitude
    // east positive, offset east positive.
    let noon_min = 720.0 - 4.0 * lon_deg - eqtime + offset_min as f64;
    (noon_min, decl)
}

/// Where the sun sits relative to a zenith angle all day.
pub(crate) enum ZenithCrossing {
    /// Crosses twice: half-day span in minutes either side of
    /// solar noon.
    Twice(f64),
    /// Never sinks to the zenith (polar day / white night).
    AlwaysAbove,
    /// Never climbs to the zenith (polar night / no dawn).
    AlwaysBelow,
}

pub(crate) fn zenith_crossing(lat_deg: f64, decl: f64, zenith_deg: f64) -> ZenithCrossing {
    let lat = lat_deg.to_radians();
    let cos_ha =
        (zenith_deg.to_radians().cos() / (lat.cos() * decl.cos())) - lat.tan() * decl.tan();
    if cos_ha <= -1.0 {
        ZenithCrossing::AlwaysAbove
    } else if cos_ha >= 1.0 {
        ZenithCrossing::AlwaysBelow
    } else {
        ZenithCrossing::Twice(cos_ha.acos().to_degrees() * 4.0)
    }
}

pub fn sun_times_at(
    lat_deg: f64,
    lon_deg: f64,
    year: i64,
    month: u32,
    day: u32,
    offset_min: i32,
) -> SunTimes {
    // Same impossibility gate as daylight_summary_at:
    // longitude/offset/date outside the real ranges used to
    // wrap into plausible minutes, and lon 1e308 produced
    // RiseSet { NaN, NaN } (proof round 3).
    if !lat_deg.is_finite()
        || !lon_deg.is_finite()
        || lat_deg.abs() > 90.0
        || lon_deg.abs() > 180.0
        || !(-720..=840).contains(&offset_min)
        || !(0..=9999).contains(&year)
        || !crate::time::is_valid_date(year, month, day)
    {
        return SunTimes::PolarNight;
    }
    let (noon_min, decl) = solar_terms(lon_deg, year, month, day, offset_min);
    // Hour angle at sunrise/sunset (zenith 90.833 degrees).
    match zenith_crossing(lat_deg, decl, 90.833) {
        ZenithCrossing::AlwaysAbove => SunTimes::PolarDay,
        ZenithCrossing::AlwaysBelow => SunTimes::PolarNight,
        ZenithCrossing::Twice(half_day_min) => SunTimes::RiseSet {
            sunrise_min: (noon_min - half_day_min).rem_euclid(1440.0),
            sunset_min: (noon_min + half_day_min).rem_euclid(1440.0),
        },
    }
}

/// Full daylight picture for one local date: civil dawn/dusk
/// (sun 6 degrees below the horizon, zenith 96 degrees),
/// sunrise/sunset, solar noon and day length. Minutes after
/// local midnight, wrapped into 0..1440. A field is `None`
/// when the sun never crosses that zenith that day (polar
/// day/night, or a white night with no civil dusk) instead of
/// a fabricated time; solar noon is always reported because
/// the sun culminates even in polar night.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DaylightSummary {
    pub dawn_min: Option<f64>,
    pub sunrise_min: Option<f64>,
    pub solar_noon_min: f64,
    pub sunset_min: Option<f64>,
    pub dusk_min: Option<f64>,
    pub day_length_min: Option<f64>,
}

/// [`DaylightSummary`] for a world city on a local civil date
/// at the offset in force that day. `None` for an invalid
/// date (unlike the lenient [`sun_times`], which normalises).
pub fn daylight_summary(
    city: &WorldCity,
    year: i64,
    month: u32,
    day: u32,
    offset_min: i32,
) -> Option<DaylightSummary> {
    daylight_summary_at(city.lat_deg, city.lon_deg, year, month, day, offset_min)
}

/// Checked coordinate form: refuses non-finite or out-of-range
/// latitude/longitude, offsets outside UTC-12:00..=+14:00,
/// invalid dates and years outside 0..=9999 rather than
/// extrapolating the approximation into nonsense.
pub fn daylight_summary_at(
    lat_deg: f64,
    lon_deg: f64,
    year: i64,
    month: u32,
    day: u32,
    offset_min: i32,
) -> Option<DaylightSummary> {
    if !lat_deg.is_finite()
        || !lon_deg.is_finite()
        || lat_deg.abs() > 90.0
        || lon_deg.abs() > 180.0
        || !(-720..=840).contains(&offset_min)
        || !(0..=9999).contains(&year)
        || !crate::time::is_valid_date(year, month, day)
    {
        return None;
    }
    let (noon_min, decl) = solar_terms(lon_deg, year, month, day, offset_min);
    let pair = |zenith_deg: f64| match zenith_crossing(lat_deg, decl, zenith_deg) {
        ZenithCrossing::Twice(half) => (
            Some((noon_min - half).rem_euclid(1440.0)),
            Some((noon_min + half).rem_euclid(1440.0)),
            Some(half * 2.0),
        ),
        ZenithCrossing::AlwaysAbove => (None, None, Some(1440.0)),
        ZenithCrossing::AlwaysBelow => (None, None, Some(0.0)),
    };
    let (sunrise_min, sunset_min, day_length_min) = pair(90.833);
    let (dawn_min, dusk_min, _) = pair(96.0);
    Some(DaylightSummary {
        dawn_min,
        sunrise_min,
        solar_noon_min: noon_min.rem_euclid(1440.0),
        sunset_min,
        dusk_min,
        day_length_min,
    })
}

/// Format minutes-after-midnight as `HH:MM` (24-hour, wraps
/// into the day) for compact display.
pub fn format_sun_minute(minute: f64) -> String {
    // Non-finite input has no honest HH:MM: NaN used to print
    // "00:00" and +inf a plausible "18:07" (proof round 3).
    // Finite-but-absurd minutes saturate the i64 cast into
    // a plausible clock time; only a bounded wrap is honest.
    if !minute.is_finite() || minute.abs() > 1440.0 * 31.0 {
        return "--:--".to_string();
    }
    let total = minute.round() as i64;
    let wrapped = total.rem_euclid(1440);
    format!("{:02}:{:02}", wrapped / 60, wrapped % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daylight_summary_dawn_noon_dusk() {
        // London midsummer (BST): dawn before sunrise before
        // noon before sunset before dusk, all wrapped in-day.
        let day = daylight_summary(city("London"), 2026, 6, 21, 60).unwrap();
        let (dawn, rise, noon, set, dusk) = (
            day.dawn_min.unwrap(),
            day.sunrise_min.unwrap(),
            day.solar_noon_min,
            day.sunset_min.unwrap(),
            day.dusk_min.unwrap(),
        );
        assert!(
            dawn < rise && rise < noon && noon < set && set < dusk,
            "{day:?}"
        );
        close(noon, 13.0 * 60.0 + 2.0, 10.0, "london solar noon BST");
        close(day.day_length_min.unwrap(), set - rise, 1.0, "day length");
        // Summary agrees with the plain sunrise/sunset API.
        match sun_times(city("London"), 2026, 6, 21, 60) {
            SunTimes::RiseSet {
                sunrise_min,
                sunset_min,
            } => {
                close(rise, sunrise_min, 0.001, "summary sunrise");
                close(set, sunset_min, 0.001, "summary sunset");
            }
            other => panic!("expected RiseSet, got {other:?}"),
        }
        // Winter: shorter twilight span, noon near 12:00 GMT.
        let winter = daylight_summary(city("London"), 2026, 12, 21, 0).unwrap();
        assert!(winter.dusk_min.unwrap() - winter.dawn_min.unwrap() < dusk - dawn);
        close(
            winter.solar_noon_min,
            12.0 * 60.0,
            10.0,
            "london winter noon",
        );
    }

    #[test]
    fn daylight_summary_white_night_polar_and_hostile() {
        // Reykjavik midsummer: sun sets briefly but never sinks
        // 6 degrees, so no civil dawn/dusk exists to report.
        let reykjavik = daylight_summary(city("Reykjavik"), 2026, 6, 21, 0).unwrap();
        assert!(reykjavik.sunrise_min.is_some(), "{reykjavik:?}");
        assert_eq!(reykjavik.dawn_min, None);
        assert_eq!(reykjavik.dusk_min, None);
        // Polar day/night: no rise/set, honest day length, but
        // solar noon (culmination) is still reported.
        let polar_day = daylight_summary_at(85.0, 0.0, 2026, 6, 21, 0).unwrap();
        assert_eq!(polar_day.sunrise_min, None);
        assert_eq!(polar_day.day_length_min, Some(1440.0));
        let polar_night = daylight_summary_at(85.0, 0.0, 2026, 12, 21, 0).unwrap();
        assert_eq!(polar_night.sunset_min, None);
        assert_eq!(polar_night.day_length_min, Some(0.0));
        assert!((0.0..1440.0).contains(&polar_night.solar_noon_min));
        // Hostile inputs are refused, not extrapolated.
        for args in [
            (f64::NAN, 0.0, 2026, 6, 21, 0),
            (91.0, 0.0, 2026, 6, 21, 0),
            (0.0, f64::INFINITY, 2026, 6, 21, 0),
            (0.0, 181.0, 2026, 6, 21, 0),
            (0.0, 0.0, 2026, 2, 30, 0),
            (0.0, 0.0, 2026, 13, 1, 0),
            (0.0, 0.0, 10_000, 1, 1, 0),
            (0.0, 0.0, 2026, 6, 21, 841),
            (0.0, 0.0, 2026, 6, 21, -721),
        ] {
            assert_eq!(
                daylight_summary_at(args.0, args.1, args.2, args.3, args.4, args.5),
                None,
                "{args:?}"
            );
        }
        // Dateline city stays wrapped into the local day.
        let kiritimati = daylight_summary(city("Kiritimati"), 2026, 12, 21, 840).unwrap();
        for minute in [
            kiritimati.dawn_min,
            kiritimati.sunrise_min,
            Some(kiritimati.solar_noon_min),
            kiritimati.sunset_min,
            kiritimati.dusk_min,
        ] {
            assert!((0.0..1440.0).contains(&minute.unwrap()), "{kiritimati:?}");
        }
    }
    use crate::model::WORLD_CITIES;

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }

    fn close(actual: f64, expected: f64, tol: f64, what: &str) {
        assert!(
            (actual - expected).abs() <= tol,
            "{what}: got {actual}, expected {expected} +/- {tol}"
        );
    }

    #[test]
    fn london_midsummer_and_midwinter() {
        // London 2026-06-21: sunrise ~04:43 BST, sunset ~21:21 BST.
        match sun_times(city("London"), 2026, 6, 21, 60) {
            SunTimes::RiseSet {
                sunrise_min,
                sunset_min,
            } => {
                close(sunrise_min, 4.0 * 60.0 + 43.0, 6.0, "london june sunrise");
                close(sunset_min, 21.0 * 60.0 + 21.0, 6.0, "london june sunset");
            }
            other => panic!("expected RiseSet, got {other:?}"),
        }
        // London 2026-12-21: sunrise ~08:04 GMT, sunset ~15:53 GMT.
        match sun_times(city("London"), 2026, 12, 21, 0) {
            SunTimes::RiseSet {
                sunrise_min,
                sunset_min,
            } => {
                close(sunrise_min, 8.0 * 60.0 + 4.0, 6.0, "london dec sunrise");
                close(sunset_min, 15.0 * 60.0 + 53.0, 6.0, "london dec sunset");
            }
            other => panic!("expected RiseSet, got {other:?}"),
        }
    }

    #[test]
    fn equator_and_southern_hemisphere() {
        // Singapore near equinox: ~07:02 rise, ~19:09 set (UTC+8).
        match sun_times(city("Singapore"), 2026, 3, 20, 480) {
            SunTimes::RiseSet {
                sunrise_min,
                sunset_min,
            } => {
                close(sunrise_min, 7.0 * 60.0 + 2.0, 8.0, "singapore sunrise");
                close(sunset_min, 19.0 * 60.0 + 9.0, 8.0, "singapore sunset");
                let len = sunset_min - sunrise_min;
                assert!(
                    (12.0 * 60.0..12.5 * 60.0).contains(&len),
                    "day length {len}"
                );
            }
            other => panic!("expected RiseSet, got {other:?}"),
        }
        // Sydney December day is long, June day is short.
        let dec = sun_times(city("Sydney"), 2026, 12, 21, 660)
            .day_length_min()
            .unwrap();
        let jun = sun_times(city("Sydney"), 2026, 6, 21, 600)
            .day_length_min()
            .unwrap();
        assert!(dec > 14.0 * 60.0, "sydney dec day {dec}");
        assert!(jun < 10.5 * 60.0, "sydney jun day {jun}");
    }

    #[test]
    fn polar_and_daylight() {
        assert_eq!(sun_times_at(85.0, 0.0, 2026, 6, 21, 0), SunTimes::PolarDay);
        assert_eq!(
            sun_times_at(85.0, 0.0, 2026, 12, 21, 0),
            SunTimes::PolarNight
        );
        let t = SunTimes::RiseSet {
            sunrise_min: 360.0,
            sunset_min: 1080.0,
        };
        assert!(t.is_daylight(720.0));
        assert!(!t.is_daylight(300.0));
        assert_eq!(format_sun_minute(1500.0), "01:00");
        assert_eq!(format_sun_minute(-30.0), "23:30");
    }

    #[test]
    fn extreme_longitude_offset_wraps_into_day() {
        // Kiritimati (UTC+14, lon -157.4) and Apia (UTC+13,
        // lon -171.75) sit across the dateline: unwrapped
        // solar noon lands near minute 2190, so sunrise used
        // to report ~1829 and is_daylight was false all day.
        for (name, offset) in [("Kiritimati", 840), ("Apia", 780)] {
            let t = sun_times(city(name), 2026, 12, 21, offset);
            match t {
                SunTimes::RiseSet {
                    sunrise_min,
                    sunset_min,
                } => {
                    assert!(
                        (0.0..1440.0).contains(&sunrise_min),
                        "{name} sunrise {sunrise_min}"
                    );
                    assert!(
                        (0.0..1440.0).contains(&sunset_min),
                        "{name} sunset {sunset_min}"
                    );
                    // Equatorial: roughly 06:xx rise, 18:xx set.
                    close(sunrise_min, 6.5 * 60.0, 60.0, "dateline sunrise");
                    close(sunset_min, 18.5 * 60.0, 60.0, "dateline sunset");
                }
                other => panic!("{name}: expected RiseSet, got {other:?}"),
            }
            assert!(t.is_daylight(12.0 * 60.0), "{name} noon is daylight");
            assert!(!t.is_daylight(0.0), "{name} midnight is night");
            let len = t.day_length_min().unwrap();
            assert!(
                (11.0 * 60.0..13.0 * 60.0).contains(&len),
                "{name} day {len}"
            );
        }
        // Daylight crossing local midnight (sunset wraps
        // below sunrise) still reads correctly.
        let t = SunTimes::RiseSet {
            sunrise_min: 1400.0,
            sunset_min: 260.0,
        };
        assert!(t.is_daylight(1430.0));
        assert!(t.is_daylight(100.0));
        assert!(!t.is_daylight(720.0));
        assert_eq!(t.day_length_min(), Some(300.0));
    }
}
