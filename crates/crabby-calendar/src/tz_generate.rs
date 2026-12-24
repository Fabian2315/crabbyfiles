//! Calendar Leap-29: VTIMEZONE *generation* from the embedded
//! zone table ([`crate::tz`]) plus the observance engine
//! surface the event editor uses.
//!
//! Before this module, export only emitted a `VTIMEZONE` when
//! the zone carried an imported definition; a Crabby-created
//! `America/New_York` event exported `TZID=` with no definition,
//! leaving strict importers to guess. Now every built-in zone
//! generates STANDARD/DAYLIGHT observances (RRULE
//! `FREQ=YEARLY;BYMONTH=..;BYDAY=2SU` / `-1SU` forms, RDATE
//! onset for the fixed case) and export includes them for
//! non-UTC named zones.
//!
//! Honest scope: generated observances encode *current* civil
//! rules projected from 1970, exactly like the embedded table.
//! Historical rule changes and future government changes need
//! a table update; nothing here fetches a tz authority.
//!
//! Wall-time policies (selectable, documented): a spring-
//! forward gap shifts forward by default (RFC 5545 section
//! 3.3.5: read under the pre-transition offset); a fall-back
//! overlap resolves to the earlier instant by default. Both
//! can be overridden per conversion.

use crate::datetime::{Date, DateTime, GapPolicy, OverlapPolicy};
use crate::model::{Frequency, RecurrenceRule, WeekdayRule};
use crate::tz::{
    known_zone_ids, offset_at_utc, resolve_wall, zone_rule, NthWeekday, Transition,
    TransitionBasis, WallResolution, ZoneOffset,
};
use crate::vtimezone::{Observance, ObservanceKind, VTimeZone};

/// Zones guaranteed generatable (the Leap-29 required set).
pub const REQUIRED_ZONES: &[&str] = &[
    "UTC",
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    "Europe/London",
    "Europe/Paris",
    "Europe/Berlin",
    "Asia/Kolkata",
    "Asia/Tokyo",
    "Asia/Shanghai",
    "Australia/Sydney",
    "Pacific/Auckland",
];

fn ordinal(nth: NthWeekday) -> i8 {
    match nth {
        NthWeekday::First => 1,
        NthWeekday::Second => 2,
        NthWeekday::Third => 3,
        NthWeekday::Fourth => 4,
        NthWeekday::Last => -1,
    }
}

/// Wall-clock onset of a transition in `year`, expressed under
/// the offset in force *before* it (the VTIMEZONE DTSTART
/// convention). EU rules are stated in UTC, so Paris spring
/// onset wall is 02:00 CET for a 01:00 UTC transition.
fn onset_wall(
    transition: &Transition,
    year: i32,
    offset_from_minutes: i32,
    basis_offset_minutes: i32,
) -> DateTime {
    // Date of the nth weekday: reuse the same arithmetic as
    // tz::transition_date via a probe through transitions is
    // not exposed, so compute directly.
    let first = Date::new(year, transition.month, 1).expect("valid month");
    let delta = (transition.weekday.index() - first.weekday().index()).rem_euclid(7);
    let first_occurrence = 1 + delta as u32;
    let day = match transition.nth {
        NthWeekday::First => first_occurrence,
        NthWeekday::Second => first_occurrence + 7,
        NthWeekday::Third => first_occurrence + 14,
        NthWeekday::Fourth => first_occurrence + 21,
        NthWeekday::Last => {
            let mut d = first_occurrence;
            while d + 7 <= crate::datetime::days_in_month(year, transition.month) {
                d += 7;
            }
            d
        }
    };
    let date = Date::new(year, transition.month, day).expect("nth weekday exists");
    DateTime::midnight(date)
        .add_minutes(transition.at_minutes + i64::from(offset_from_minutes - basis_offset_minutes))
}

fn yearly_rule(transition: &Transition) -> RecurrenceRule {
    let mut rule = RecurrenceRule::new(Frequency::Yearly);
    rule.by_month = vec![transition.month as u8];
    rule.by_weekday = vec![WeekdayRule::nth(
        ordinal(transition.nth),
        transition.weekday,
    )];
    rule
}

/// Generate the `VTIMEZONE` definition for a built-in zone.
/// `UTC`/`Etc/UTC` generate a single zero STANDARD observance
/// (export normally omits it; generation stays total so the
/// agent verb and tests can ask for any required zone).
/// Unknown zones return `None` — never a guessed definition.
pub fn generate_vtimezone(zone_id: &str) -> Option<VTimeZone> {
    if zone_id == "UTC" || zone_id == "Etc/UTC" {
        let mut obs = Observance::new(
            ObservanceKind::Standard,
            DateTime::midnight(Date::new(1970, 1, 1).unwrap()),
            0,
            0,
        );
        obs.names = vec!["UTC".into()];
        obs.rdates = vec![DateTime::midnight(Date::new(1970, 1, 1).unwrap())];
        return Some(VTimeZone::new("UTC", vec![obs]));
    }
    let rule = zone_rule(zone_id)?;
    let std_secs = rule.std_offset_minutes * 60;
    match &rule.dst {
        None => {
            let mut obs = Observance::new(
                ObservanceKind::Standard,
                DateTime::midnight(Date::new(1970, 1, 1).unwrap()),
                std_secs,
                std_secs,
            );
            obs.names = vec![rule.std_abbr.into()];
            obs.rdates = vec![DateTime::midnight(Date::new(1970, 1, 1).unwrap())];
            Some(VTimeZone::new(rule.id, vec![obs]))
        }
        Some(dst) => {
            let dst_secs = dst.dst_offset_minutes * 60;
            let basis = |t: &Transition| match t.basis {
                TransitionBasis::Utc => 0,
                TransitionBasis::StandardWall => rule.std_offset_minutes,
                TransitionBasis::DaylightWall => dst.dst_offset_minutes,
            };
            let mut daylight = Observance::new(
                ObservanceKind::Daylight,
                onset_wall(&dst.start, 1970, rule.std_offset_minutes, basis(&dst.start)),
                std_secs,
                dst_secs,
            );
            daylight.names = vec![dst.dst_abbr.into()];
            daylight.rrule = Some(yearly_rule(&dst.start));
            let mut standard = Observance::new(
                ObservanceKind::Standard,
                onset_wall(&dst.end, 1970, dst.dst_offset_minutes, basis(&dst.end)),
                dst_secs,
                std_secs,
            );
            standard.names = vec![rule.std_abbr.into()];
            standard.rrule = Some(yearly_rule(&dst.end));
            Some(VTimeZone::new(rule.id, vec![standard, daylight]))
        }
    }
}

/// Every zone id with a generatable definition, UTC first.
pub fn generatable_zone_ids() -> Vec<&'static str> {
    let mut ids = vec!["UTC"];
    ids.extend(known_zone_ids());
    ids
}

/// Offset in force in `zone_id` at a UTC instant (editor and
/// agent surface; `None` for unknown zones).
pub fn zone_offset_at_utc(zone_id: &str, utc: DateTime) -> Option<ZoneOffset> {
    if zone_id == "UTC" || zone_id == "Etc/UTC" {
        return Some(ZoneOffset {
            minutes: 0,
            abbr: "UTC",
            is_dst: false,
        });
    }
    offset_at_utc(zone_id, utc)
}

/// Convert a UTC instant to wall time in `zone_id`.
pub fn utc_to_local(zone_id: &str, utc: DateTime) -> Option<(DateTime, ZoneOffset)> {
    let offset = zone_offset_at_utc(zone_id, utc)?;
    Some((utc.add_minutes(i64::from(offset.minutes)), offset))
}

/// Convert wall time in `zone_id` to UTC under selectable
/// gap/overlap policies. Defaults (documented): gap shifts
/// forward, overlap takes the earlier instant. `Reject`
/// policies return `None` for gap/overlap wall times.
pub fn local_to_utc(
    zone_id: &str,
    wall: DateTime,
    gap: GapPolicy,
    overlap: OverlapPolicy,
) -> Option<DateTime> {
    if zone_id == "UTC" || zone_id == "Etc/UTC" {
        return Some(wall);
    }
    let rule = zone_rule(zone_id)?;
    match resolve_wall(zone_id, wall)? {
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
            GapPolicy::ShiftBackward => {
                // Read under the post-transition (daylight)
                // offset: lands before the gap.
                let dst_minutes = rule.dst.map(|d| d.dst_offset_minutes)?;
                Some(wall.add_minutes(-i64::from(dst_minutes)))
            }
            GapPolicy::Reject => None,
        },
    }
}

/// Editor label: zone id plus the offset/abbr in force at the
/// event's wall time, e.g. `America/New_York (EDT, UTC-04:00)`.
pub fn zone_label_at(zone_id: &str, wall: DateTime) -> String {
    if zone_id == "UTC" || zone_id == "Etc/UTC" {
        return "UTC".into();
    }
    let Some(utc) = local_to_utc(
        zone_id,
        wall,
        GapPolicy::ShiftForward,
        OverlapPolicy::Earlier,
    ) else {
        return format!("{zone_id} (offset unresolved)");
    };
    match zone_offset_at_utc(zone_id, utc) {
        Some(off) => {
            let sign = if off.minutes < 0 { '-' } else { '+' };
            let abs = off.minutes.abs();
            format!(
                "{zone_id} ({}, UTC{sign}{:02}:{:02})",
                off.abbr,
                abs / 60,
                abs % 60
            )
        }
        None => format!("{zone_id} (offset unresolved)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime {
        DateTime::at(Date::new(y, mo, d).unwrap(), h, mi)
    }

    #[test]
    fn required_zones_all_generate() {
        for zone in REQUIRED_ZONES {
            let def = generate_vtimezone(zone).unwrap_or_else(|| panic!("{zone}"));
            assert!(!def.observances.is_empty(), "{zone}");
            assert!(def.validate().is_empty(), "{zone}: {:?}", def.validate());
        }
        assert!(generate_vtimezone("Mars/Olympus").is_none());
    }

    #[test]
    fn generated_observances_match_embedded_offsets_2024_2027() {
        // Sample every required DST zone monthly plus around
        // transitions: generated VTIMEZONE offset must equal
        // the embedded table offset at the same UTC instant.
        for zone in REQUIRED_ZONES {
            let def = generate_vtimezone(zone).unwrap();
            for year in 2024..=2027 {
                for month in 1..=12u32 {
                    for day in [1u32, 8, 15, 22] {
                        let utc = dt(year, month, day, 12, 0);
                        let embedded = zone_offset_at_utc(zone, utc).unwrap();
                        let generated = def
                            .offset_at_utc(utc)
                            .unwrap_or_else(|| panic!("{zone} {utc}"));
                        assert_eq!(
                            generated.offset_seconds,
                            embedded.minutes * 60,
                            "{zone} at {utc}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn dst_gap_and_overlap_policies() {
        // New York spring forward 2026-03-08 02:30 does not exist.
        let gap_wall = dt(2026, 3, 8, 2, 30);
        let forward = local_to_utc(
            "America/New_York",
            gap_wall,
            GapPolicy::ShiftForward,
            OverlapPolicy::Earlier,
        )
        .unwrap();
        // Shifted forward: displays back as 03:30 EDT.
        assert_eq!(
            utc_to_local("America/New_York", forward).unwrap().0,
            dt(2026, 3, 8, 3, 30)
        );
        assert!(local_to_utc(
            "America/New_York",
            gap_wall,
            GapPolicy::Reject,
            OverlapPolicy::Earlier
        )
        .is_none());
        // Fall back 2026-11-01 01:30 happens twice.
        let overlap_wall = dt(2026, 11, 1, 1, 30);
        let earlier = local_to_utc(
            "America/New_York",
            overlap_wall,
            GapPolicy::ShiftForward,
            OverlapPolicy::Earlier,
        )
        .unwrap();
        let later = local_to_utc(
            "America/New_York",
            overlap_wall,
            GapPolicy::ShiftForward,
            OverlapPolicy::Later,
        )
        .unwrap();
        assert_eq!(earlier.seconds_until(later), 3600);
        assert!(local_to_utc(
            "America/New_York",
            overlap_wall,
            GapPolicy::ShiftForward,
            OverlapPolicy::Reject
        )
        .is_none());
    }

    #[test]
    fn fixed_and_southern_zones_convert() {
        // Kolkata +05:30 year-round.
        let utc = local_to_utc(
            "Asia/Kolkata",
            dt(2026, 6, 1, 12, 0),
            GapPolicy::ShiftForward,
            OverlapPolicy::Earlier,
        )
        .unwrap();
        assert_eq!(utc, dt(2026, 6, 1, 6, 30));
        // Sydney is on AEDT (+11) in January, AEST (+10) in July.
        assert_eq!(
            zone_offset_at_utc("Australia/Sydney", dt(2026, 1, 15, 0, 0))
                .unwrap()
                .minutes,
            660
        );
        assert_eq!(
            zone_offset_at_utc("Australia/Sydney", dt(2026, 7, 15, 0, 0))
                .unwrap()
                .minutes,
            600
        );
        assert!(zone_label_at("America/New_York", dt(2026, 7, 1, 9, 0)).contains("EDT"));
        assert!(zone_label_at("America/New_York", dt(2026, 1, 1, 9, 0)).contains("EST"));
    }

    #[test]
    fn generated_vtimezone_round_trips_through_ics_text() {
        for zone in [
            "America/New_York",
            "Europe/Paris",
            "Australia/Sydney",
            "Asia/Kolkata",
        ] {
            let def = generate_vtimezone(zone).unwrap();
            let text = crate::ics::write_vtimezone(&def);
            assert!(text.contains("BEGIN:VTIMEZONE"), "{zone}");
            if zone != "Asia/Kolkata" {
                assert!(text.contains("BYDAY="), "{zone}: {text}");
            }
            let back = crate::ics::parse_vtimezone(&text).unwrap();
            assert_eq!(back.tzid, def.tzid);
            assert_eq!(back.observances.len(), def.observances.len());
        }
    }
}
