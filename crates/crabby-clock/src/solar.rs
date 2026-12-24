//! Sunrise and sunset estimates using the equation of time and
//! declination from the NOAA Solar Calculator's Meeus model.
//! The apparent horizon is at a 90.833-degree zenith to account
//! for refraction and the solar disc.
//!
//! Accuracy is a few minutes for the listed city-centre
//! coordinates; the UI labels the times as approximate.
//! [`daylight_summary`] adds civil dawn/dusk and solar noon
//! from the same solar position. The day model distinguishes
//! polar day, polar night, and paired horizon crossings. It
//! approximates the transition at latitudes and dates with
//! only one horizon crossing.

use crate::model::WorldCity;
use crate::time::days_from_civil;

const APPARENT_HORIZON_DEG: f64 = 90.833;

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

/// Shared solar transit terms for one date: solar noon
/// (minutes after local midnight, unwrapped) and declination
/// (radians). Callers wrap minutes into the day.
pub(crate) fn solar_terms(
    lon_deg: f64,
    year: i64,
    month: u32,
    day: u32,
    offset_min: i32,
) -> (f64, f64) {
    SolarDay::new(lon_deg, year, month, day, offset_min).transit()
}

struct SolarDay {
    j2000_days_at_midnight: f64,
    mean_noon_min: f64,
}

impl SolarDay {
    fn new(lon_deg: f64, year: i64, month: u32, day: u32, offset_min: i32) -> Self {
        let offset_min = f64::from(offset_min);
        Self {
            // J2000 is 2000-01-01 at 12:00 UTC, 10957.5 days after Unix midnight.
            j2000_days_at_midnight: days_from_civil(year, month, day) as f64
                - 10_957.5
                - offset_min / 1440.0,
            // Normalize before evaluating the ephemeris. A western longitude
            // with UTC+14 has its local noon on the preceding UTC date.
            mean_noon_min: (720.0 - 4.0 * lon_deg + offset_min).rem_euclid(1440.0),
        }
    }

    fn transit(&self) -> (f64, f64) {
        let (eqtime, _) = self.terms_at(self.mean_noon_min);
        let (eqtime, decl) = self.terms_at(self.mean_noon_min - eqtime);
        (self.mean_noon_min - eqtime, decl)
    }

    /// Equation of time (minutes) and solar declination (radians) for a
    /// candidate event, using Julian centuries of elapsed time.
    /// https://gml.noaa.gov/grad/solcalc/calcdetails.html
    fn terms_at(&self, minute: f64) -> (f64, f64) {
        let t = (self.j2000_days_at_midnight + minute / 1440.0) / 36_525.0;
        let mean_longitude = (280.46646 + t * (36000.76983 + t * 0.0003032)).to_radians();
        let mean_anomaly = (357.52911 + t * (35999.05029 - t * 0.0001537)).to_radians();
        let eccentricity = 0.016708634 - t * (0.000042037 + t * 0.0000001267);
        let node = (125.04 - 1934.136 * t).to_radians();
        let obliquity_seconds = 21.448 - t * (46.815 + t * (0.00059 - t * 0.001813));
        let obliquity =
            (23.0 + (26.0 + obliquity_seconds / 60.0) / 60.0 + 0.00256 * node.cos()).to_radians();
        let sin_anomaly = mean_anomaly.sin();
        let sin_double_anomaly = (2.0 * mean_anomaly).sin();
        let center = (1.914602 - t * (0.004817 + t * 0.000014)) * sin_anomaly
            + (0.019993 - t * 0.000101) * sin_double_anomaly
            + 0.000289 * (3.0 * mean_anomaly).sin();
        let apparent_longitude =
            mean_longitude + (center - 0.00569 - 0.00478 * node.sin()).to_radians();
        let declination = (obliquity.sin() * apparent_longitude.sin()).asin();
        let y = (obliquity / 2.0).tan().powi(2);
        let (sin_double_longitude, cos_double_longitude) = (2.0 * mean_longitude).sin_cos();
        let equation = y * sin_double_longitude - 2.0 * eccentricity * sin_anomaly
            + 4.0 * eccentricity * y * sin_anomaly * cos_double_longitude
            - y * y * sin_double_longitude * cos_double_longitude
            - 1.25 * eccentricity * eccentricity * sin_double_anomaly;
        (4.0 * equation.to_degrees(), declination)
    }

    fn horizon_times(&self, lat_deg: f64, noon_min: f64, noon_decl: f64) -> SunTimes {
        match zenith_crossing(lat_deg, noon_decl, APPARENT_HORIZON_DEG) {
            ZenithCrossing::AlwaysAbove => SunTimes::PolarDay,
            ZenithCrossing::AlwaysBelow => SunTimes::PolarNight,
            ZenithCrossing::Twice(half_day) => {
                let crossing = |direction: f64| {
                    let estimate = noon_min + direction * half_day;
                    let (eqtime, decl) = self.terms_at(estimate);
                    // Re-evaluate the solar position at each crossing. Near a
                    // polar transition the paired model can lose a crossing;
                    // retain the transit-based estimate in that case.
                    let minute = match zenith_crossing(lat_deg, decl, APPARENT_HORIZON_DEG) {
                        ZenithCrossing::Twice(half) => {
                            self.mean_noon_min - eqtime + direction * half
                        }
                        _ => estimate,
                    };
                    minute.rem_euclid(1440.0)
                };
                SunTimes::RiseSet {
                    sunrise_min: crossing(-1.0),
                    sunset_min: crossing(1.0),
                }
            }
        }
    }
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
    let solar_day = SolarDay::new(lon_deg, year, month, day, offset_min);
    let (noon_min, decl) = solar_day.transit();
    solar_day.horizon_times(lat_deg, noon_min, decl)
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
    let solar_day = SolarDay::new(lon_deg, year, month, day, offset_min);
    let (noon_min, decl) = solar_day.transit();
    let times = solar_day.horizon_times(lat_deg, noon_min, decl);
    let (sunrise_min, sunset_min) = match times {
        SunTimes::RiseSet {
            sunrise_min,
            sunset_min,
        } => (Some(sunrise_min), Some(sunset_min)),
        _ => (None, None),
    };
    let (dawn_min, dusk_min) = match zenith_crossing(lat_deg, decl, 96.0) {
        ZenithCrossing::Twice(half) => (
            Some((noon_min - half).rem_euclid(1440.0)),
            Some((noon_min + half).rem_euclid(1440.0)),
        ),
        _ => (None, None),
    };
    Some(DaylightSummary {
        dawn_min,
        sunrise_min,
        solar_noon_min: noon_min.rem_euclid(1440.0),
        sunset_min,
        dusk_min,
        day_length_min: times.day_length_min(),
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

    // Reference accessed 2026-12-23. The NOAA web calculator is documented at
    // https://gml.noaa.gov/grad/solcalc/calcdetails.html. Its interactive script
    // was inaccessible from the test environment. These are NOAA-based estimates
    // from the independent Sming C++ port of the calculator, not browser output:
    // https://github.com/mikee47/SolarCalculator/tree/942afd61d6ad7da40c03bca691b108fe0eedec32
    // Run the port's Julian-day and two-pass crossing terms in double precision.
    // Use its equation of time for solar noon and its declination to classify
    // absent crossings. Select the transit on the given civil date before
    // applying the fixed UTC offset and wrapping the times. Longitudes and
    // offsets are east-positive; each offset already includes any DST.
    // Times are rounded to the nearest second, in sunrise/noon/sunset order.
    struct NoaaSite {
        name: &'static str,
        coordinates: (f64, f64),
        cases: &'static [NoaaCase],
    }

    struct NoaaCase {
        date: (i64, u32, u32),
        offset_min: i32,
        noon_sec: u32,
        daylight: NoaaDaylight,
    }

    enum NoaaDaylight {
        Crossings {
            sunrise_sec: u32,
            sunset_sec: u32,
        },
        Polar {
            state: SunTimes,
            has_civil_twilight: bool,
        },
    }

    const fn noaa_crossings(
        date: (i64, u32, u32),
        offset_min: i32,
        sunrise_sec: u32,
        noon_sec: u32,
        sunset_sec: u32,
    ) -> NoaaCase {
        NoaaCase {
            date,
            offset_min,
            noon_sec,
            daylight: NoaaDaylight::Crossings {
                sunrise_sec,
                sunset_sec,
            },
        }
    }

    const fn noaa_polar(
        date: (i64, u32, u32),
        offset_min: i32,
        noon_sec: u32,
        state: SunTimes,
        has_civil_twilight: bool,
    ) -> NoaaCase {
        NoaaCase {
            date,
            offset_min,
            noon_sec,
            daylight: NoaaDaylight::Polar {
                state,
                has_civil_twilight,
            },
        }
    }

    const NOAA_SITES: &[NoaaSite] = &[
        NoaaSite {
            name: "London",
            coordinates: (51.5074, -0.1278),
            cases: &[
                noaa_crossings((2024, 2, 29), 0, 24416, 43976, 63588),
                noaa_crossings((2026, 3, 20), 0, 21802, 43677, 65611),
                noaa_crossings((2026, 6, 21), 60, 16985, 46940, 76895),
                noaa_crossings((2026, 12, 21), 0, 29025, 43115, 57205),
            ],
        },
        NoaaSite {
            name: "Singapore",
            coordinates: (1.3521, 103.8198),
            cases: &[
                noaa_crossings((2024, 2, 29), 480, 26077, 47831, 69587),
                noaa_crossings((2026, 3, 20), 480, 25740, 47534, 69329),
                noaa_crossings((2026, 9, 23), 480, 24838, 46633, 68426),
            ],
        },
        NoaaSite {
            name: "Sydney",
            coordinates: (-33.8688, 151.2093),
            cases: &[
                noaa_crossings((2026, 3, 20), 660, 25077, 46963, 68817),
                noaa_crossings((2026, 6, 21), 600, 25197, 43014, 60830),
                noaa_crossings((2026, 12, 21), 660, 20439, 46382, 72326),
            ],
        },
        NoaaSite {
            name: "Reykjavik",
            coordinates: (64.1466, -21.9426),
            cases: &[
                noaa_crossings((2024, 3, 20), 0, 26813, 48902, 71092),
                noaa_crossings((2026, 6, 21), 0, 10509, 48576, 242),
                noaa_crossings((2026, 9, 23), 0, 26012, 48008, 69906),
                noaa_crossings((2026, 12, 21), 0, 40940, 48353, 55765),
            ],
        },
        NoaaSite {
            name: "Tromsø",
            coordinates: (69.6492, 18.9553),
            cases: &[
                noaa_crossings((2026, 3, 20), 60, 20632, 42698, 64893),
                noaa_crossings((2026, 5, 15), 120, 6190, 45633, 85705),
                noaa_polar((2026, 6, 21), 120, 45960, SunTimes::PolarDay, false),
                noaa_polar((2026, 12, 21), 60, 42134, SunTimes::PolarNight, true),
            ],
        },
        NoaaSite {
            name: "Cape Town",
            coordinates: (-33.9249, 18.4241),
            cases: &[
                noaa_crossings((2026, 6, 21), 120, 28279, 46087, 63895),
                noaa_crossings((2026, 9, 23), 120, 23675, 45523, 67402),
            ],
        },
        NoaaSite {
            name: "Quito",
            coordinates: (-0.1807, -78.4678),
            cases: &[
                noaa_crossings((2026, 3, 20), -300, 22679, 44474, 66270),
                noaa_crossings((2026, 12, 21), -300, 22079, 43923, 65768),
            ],
        },
        NoaaSite {
            name: "New York",
            coordinates: (40.7128, -74.0060),
            cases: &[
                noaa_crossings((2024, 11, 3), -300, 23358, 41972, 60556),
                noaa_crossings((2026, 6, 21), -240, 19501, 46674, 73846),
                noaa_crossings((2026, 9, 23), -240, 24277, 46100, 67883),
            ],
        },
        NoaaSite {
            name: "Kathmandu",
            coordinates: (27.7172, 85.3240),
            cases: &[
                noaa_crossings((2024, 2, 29), 345, 23341, 44170, 65022),
                noaa_crossings((2026, 9, 23), 345, 21150, 42971, 64766),
            ],
        },
        NoaaSite {
            name: "Kiritimati",
            coordinates: (1.8721, -157.4278),
            cases: &[
                noaa_crossings((2026, 3, 20), 840, 23646, 45439, 67233),
                noaa_crossings((2026, 12, 21), 840, 23220, 44851, 66481),
            ],
        },
        NoaaSite {
            name: "Waitangi (Chatham Islands)",
            coordinates: (-43.9510, -176.5570),
            cases: &[
                noaa_crossings((2026, 6, 21), 765, 29172, 45176, 61181),
                noaa_crossings((2026, 12, 21), 825, 20671, 48543, 76416),
            ],
        },
        NoaaSite {
            name: "Pago Pago",
            coordinates: (-14.2756, -170.7020),
            cases: &[noaa_crossings((2026, 9, 23), -660, 22284, 44102, 65932)],
        },
        NoaaSite {
            name: "McMurdo Station",
            coordinates: (-77.8419, 166.6863),
            cases: &[
                noaa_polar((2026, 6, 21), 720, 46499, SunTimes::PolarNight, false),
                noaa_polar((2026, 12, 21), 780, 49866, SunTimes::PolarDay, false),
            ],
        },
    ];

    fn close_to_noaa(actual_min: f64, expected_sec: u32, context: &str, event: &str) {
        const TOLERANCE_MIN: f64 = 2.0;
        let expected_min = f64::from(expected_sec) / 60.0;
        let forward = (actual_min - expected_min).rem_euclid(1440.0);
        let deviation = forward.min(1440.0 - forward);
        assert!(
            (0.0..1440.0).contains(&actual_min) && deviation <= TOLERANCE_MIN,
            "{context} {event}: expected {expected_min:.3} min, got {actual_min:.3} min, \
             deviation {deviation:.3} min (tolerance {TOLERANCE_MIN:.1} min)"
        );
    }

    #[test]
    fn solar_times_match_noaa_reference() {
        for site in NOAA_SITES {
            let (lat, lon) = site.coordinates;
            for case in site.cases {
                let (year, month, day) = case.date;
                let context = format!("{} {year:04}-{month:02}-{day:02}", site.name);
                let times = sun_times_at(lat, lon, year, month, day, case.offset_min);
                let summary = daylight_summary_at(lat, lon, year, month, day, case.offset_min)
                    .unwrap_or_else(|| panic!("{context}: expected daylight summary"));
                close_to_noaa(
                    summary.solar_noon_min,
                    case.noon_sec,
                    &context,
                    "solar noon",
                );
                match case.daylight {
                    NoaaDaylight::Crossings {
                        sunrise_sec,
                        sunset_sec,
                    } => {
                        let SunTimes::RiseSet {
                            sunrise_min,
                            sunset_min,
                        } = times
                        else {
                            panic!("{context}: expected sunrise and sunset, got {times:?}");
                        };
                        close_to_noaa(sunrise_min, sunrise_sec, &context, "sunrise");
                        close_to_noaa(sunset_min, sunset_sec, &context, "sunset");
                        assert_eq!(
                            summary.sunrise_min,
                            Some(sunrise_min),
                            "{context} summary sunrise"
                        );
                        assert_eq!(
                            summary.sunset_min,
                            Some(sunset_min),
                            "{context} summary sunset"
                        );
                    }
                    NoaaDaylight::Polar {
                        state,
                        has_civil_twilight,
                    } => {
                        assert_eq!(times, state, "{context} polar state");
                        assert_eq!(summary.sunrise_min, None, "{context} polar sunrise");
                        assert_eq!(summary.sunset_min, None, "{context} polar sunset");
                        assert_eq!(
                            summary.day_length_min,
                            state.day_length_min(),
                            "{context} polar day length"
                        );
                        assert_eq!(
                            summary.dawn_min.is_some(),
                            has_civil_twilight,
                            "{context} civil dawn"
                        );
                        assert_eq!(
                            summary.dusk_min.is_some(),
                            has_civil_twilight,
                            "{context} civil dusk"
                        );
                    }
                }
            }
        }
    }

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
