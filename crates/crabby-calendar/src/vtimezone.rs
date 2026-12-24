//! `VTIMEZONE` definitions (RFC 5545 §3.6.5): the observance rules
//! an ICS/CalDAV document carries for a `TZID` that may not exist in
//! the embedded IANA table ([`crate::tz`]) — Outlook's
//! `Customized Time Zone`, historical rules, or a zone the sender
//! redefined. Before this module such components were skipped and
//! their `TZID`s stayed offset-unresolved even though the file
//! itself defined them.
//!
//! Model: a [`VTimeZone`] is a list of [`Observance`]s (`STANDARD` /
//! `DAYLIGHT` subcomponents). Each observance onsets at its
//! `DTSTART` local wall time — expressed under `TZOFFSETFROM`, the
//! offset in force *before* the transition — plus the onsets its
//! `RRULE` / `RDATE` generate (minus any `EXDATE`, a non-standard
//! but harmless extension some producers emit), and from each onset
//! `TZOFFSETTO` is in force. Onset expansion reuses the event
//! recurrence engine ([`crate::model::Event::occurrences_between`])
//! so `COUNT` / `UNTIL` / `BYDAY` / `BYMONTHDAY` / `BYMONTH`
//! semantics match event recurrence exactly; RRULE parts outside
//! that supported subset are reported at import and the observance
//! keeps its `DTSTART`/`RDATE` onsets only (never a guessed rule).
//!
//! Offsets are seconds east of UTC, so historical offsets with a
//! seconds component (`-045602`) survive; the legacy minute-based
//! [`crate::tz::ZoneOffset`] view of such a zone is only offered
//! when the offset in force is minute-aligned (see
//! [`crate::datetime::TimeZone::offset_at_utc`]).
//!
//! Wall-time resolution policies follow RFC 5545 §3.3.5 by default:
//! an ambiguous fall-back wall time is read under the offset in
//! force before the transition (the earlier UTC instant), and a
//! spring-forward gap wall time is read under the pre-transition
//! offset (landing shifted forward past the gap). Callers may pick
//! the other side, or reject, via [`GapPolicy`] / [`OverlapPolicy`].

use crate::datetime::{DateTime, GapPolicy, OverlapPolicy};
use crate::model::{Event, RecurrenceRule};
use std::collections::BTreeSet;

/// Whether an observance is a `STANDARD` or `DAYLIGHT` subcomponent.
/// This is the producer's label; the actual offset change comes from
/// `TZOFFSETFROM` -> `TZOFFSETTO` (a "daylight" observance with a
/// smaller offset, as in negative-DST zones, works as written).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObservanceKind {
    Standard,
    Daylight,
}

impl ObservanceKind {
    pub fn ics_name(self) -> &'static str {
        match self {
            ObservanceKind::Standard => "STANDARD",
            ObservanceKind::Daylight => "DAYLIGHT",
        }
    }
    pub fn is_daylight(self) -> bool {
        matches!(self, ObservanceKind::Daylight)
    }
}

/// One `STANDARD`/`DAYLIGHT` subcomponent.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Observance {
    pub kind: ObservanceKind,
    /// First onset, local wall time under `offset_from_seconds`.
    pub dtstart: DateTime,
    /// `TZOFFSETFROM`: offset in force before each onset.
    pub offset_from_seconds: i32,
    /// `TZOFFSETTO`: offset in force from each onset.
    pub offset_to_seconds: i32,
    /// `TZNAME` values (usually one, e.g. `EST`); first is displayed.
    pub names: Vec<String>,
    /// `RRULE` generating further onsets from `dtstart`.
    pub rrule: Option<RecurrenceRule>,
    /// `RDATE` extra onsets (local wall, under `offset_from_seconds`).
    pub rdates: Vec<DateTime>,
    /// `EXDATE` onsets to remove (extension; not in RFC 5545 §3.6.5).
    pub exdates: Vec<DateTime>,
}

impl Observance {
    pub fn new(
        kind: ObservanceKind,
        dtstart: DateTime,
        offset_from_seconds: i32,
        offset_to_seconds: i32,
    ) -> Observance {
        Observance {
            kind,
            dtstart,
            offset_from_seconds,
            offset_to_seconds,
            names: Vec::new(),
            rrule: None,
            rdates: Vec::new(),
            exdates: Vec::new(),
        }
    }

    pub fn name(&self) -> Option<&str> {
        self.names.first().map(|s| s.as_str())
    }

    /// Onset wall times in `[wall_start, wall_end)`, chronological,
    /// deduplicated, `EXDATE`s removed. `DTSTART` is always an
    /// onset (RFC 5545 recurrence-set rule), even when it does not
    /// match the `RRULE`.
    pub fn onsets_between(&self, wall_start: DateTime, wall_end: DateTime) -> Vec<DateTime> {
        // Reuse the event recurrence engine with a 1-second dummy
        // event so COUNT is counted from DTSTART exactly as for
        // events. Query a padded window, then filter precisely:
        // occurrences_between keeps occurrences *overlapping* the
        // window, which would drop an onset exactly at wall_start
        // for a zero-duration dummy and keep one just before it.
        let mut dummy = Event::new(
            "vtimezone-onset",
            "",
            "",
            self.dtstart,
            self.dtstart.add_seconds(1),
        );
        dummy.recurrence = self.rrule.clone();
        dummy.rdates = self.rdates.clone();
        dummy.exdates = self.exdates.clone();
        let mut onsets: Vec<DateTime> = dummy
            .occurrences_between(wall_start.add_days(-2), wall_end.add_days(2))
            .into_iter()
            .map(|o| o.start)
            .filter(|s| *s >= wall_start && *s < wall_end)
            .collect();
        onsets.sort();
        onsets.dedup();
        onsets
    }
}

/// A parsed `VTIMEZONE` component.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VTimeZone {
    pub tzid: String,
    pub observances: Vec<Observance>,
    /// `LAST-MODIFIED` when present (UTC instant as written).
    pub last_modified: Option<DateTime>,
}

/// The offset in force at one instant under a [`VTimeZone`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VtzOffset {
    pub offset_seconds: i32,
    /// `TZNAME` of the observance in force, when it declared one.
    pub name: Option<String>,
    pub is_daylight: bool,
}

impl VtzOffset {
    /// Whole minutes, only when the offset is minute-aligned.
    pub fn offset_minutes(&self) -> Option<i32> {
        (self.offset_seconds % 60 == 0).then_some(self.offset_seconds / 60)
    }
}

/// One observance onset as a UTC transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VtzTransition {
    /// UTC instant the new offset takes force.
    pub utc: DateTime,
    /// Onset wall time as written (under the pre-transition offset).
    pub onset_wall: DateTime,
    pub kind: ObservanceKind,
    /// Declared `TZOFFSETFROM` (in a consistent definition this is
    /// the previous transition's `offset_after_seconds`).
    pub offset_before_seconds: i32,
    /// `TZOFFSETTO`, in force from `utc`.
    pub offset_after_seconds: i32,
    pub name_after: Option<String>,
}

/// How a wall time maps into a [`VTimeZone`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VtzWallResolution {
    Unique {
        utc: DateTime,
        offset: VtzOffset,
    },
    /// Fall-back overlap: the wall time happens more than once
    /// (twice in every sane definition). `earlier` is under the
    /// pre-transition offset, per RFC 5545 §3.3.5.
    Ambiguous {
        earlier_utc: DateTime,
        later_utc: DateTime,
        earlier_offset: VtzOffset,
        later_offset: VtzOffset,
    },
    /// Spring-forward gap: the wall time never happens.
    /// `forward_utc` reads it under the pre-transition offset
    /// (RFC 5545 §3.3.5; displayed back it lands past the gap),
    /// `backward_utc` under the post-transition offset (displayed
    /// back it lands before the gap).
    Gap {
        forward_utc: DateTime,
        backward_utc: DateTime,
        offset_before_seconds: i32,
        offset_after_seconds: i32,
    },
}

impl VtzWallResolution {
    /// The UTC instant under the given policies; `None` only when
    /// the matching policy is `Reject`.
    pub fn utc_with_policies(&self, gap: GapPolicy, overlap: OverlapPolicy) -> Option<DateTime> {
        match self {
            VtzWallResolution::Unique { utc, .. } => Some(*utc),
            VtzWallResolution::Ambiguous {
                earlier_utc,
                later_utc,
                ..
            } => match overlap {
                OverlapPolicy::Earlier => Some(*earlier_utc),
                OverlapPolicy::Later => Some(*later_utc),
                OverlapPolicy::Reject => None,
            },
            VtzWallResolution::Gap {
                forward_utc,
                backward_utc,
                ..
            } => match gap {
                GapPolicy::ShiftForward => Some(*forward_utc),
                GapPolicy::ShiftBackward => Some(*backward_utc),
                GapPolicy::Reject => None,
            },
        }
    }

    /// RFC 5545 default: earlier occurrence, gap shifted forward.
    pub fn utc(&self) -> DateTime {
        self.utc_with_policies(GapPolicy::ShiftForward, OverlapPolicy::Earlier)
            .expect("default policies never reject")
    }
}

impl VTimeZone {
    pub fn new(tzid: impl Into<String>, observances: Vec<Observance>) -> VTimeZone {
        VTimeZone {
            tzid: tzid.into(),
            observances,
            last_modified: None,
        }
    }

    /// Structural problems, empty when the definition is usable.
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.tzid.trim().is_empty() {
            problems.push("VTIMEZONE without TZID".into());
        }
        if self.observances.is_empty() {
            problems.push(format!("VTIMEZONE {:?} has no observances", self.tzid));
        }
        for obs in &self.observances {
            for (what, secs) in [
                ("TZOFFSETFROM", obs.offset_from_seconds),
                ("TZOFFSETTO", obs.offset_to_seconds),
            ] {
                if secs.abs() >= 24 * 3600 {
                    problems.push(format!(
                        "VTIMEZONE {:?} {} {what} {} is not a UTC offset (< 24h)",
                        self.tzid,
                        obs.kind.ics_name(),
                        format_utc_offset(secs)
                    ));
                } else if !(-12 * 3600..=14 * 3600).contains(&secs) {
                    // Grammar-valid but absurd: no civil zone, past
                    // or present (LMT included), sits outside
                    // -12:00..=+14:00. Kept exactly as written —
                    // never clamped — but named, so a hostile or
                    // garbled definition cannot shift events
                    // silently (#827).
                    problems.push(format!(
                        "VTIMEZONE {:?} {} {what} {} is outside the civil UTC-offset range (-12:00..=+14:00); kept as written",
                        self.tzid,
                        obs.kind.ics_name(),
                        format_utc_offset(secs)
                    ));
                }
            }
        }
        problems
    }

    /// Distinct `TZNAME`s in observance order (e.g. `["EST", "EDT"]`).
    pub fn names(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for obs in &self.observances {
            if let Some(name) = obs.name() {
                if !out.contains(&name) {
                    out.push(name);
                }
            }
        }
        out
    }

    /// The standard observance's offset (legacy display offset), or
    /// the first observance's when there is no `STANDARD`.
    pub fn standard_offset_seconds(&self) -> Option<i32> {
        self.observances
            .iter()
            .find(|o| o.kind == ObservanceKind::Standard)
            .or_else(|| self.observances.first())
            .map(|o| o.offset_to_seconds)
    }

    fn earliest_onset_wall(&self) -> Option<DateTime> {
        self.observances
            .iter()
            .flat_map(|o| std::iter::once(o.dtstart).chain(o.rdates.iter().copied()))
            .min()
    }

    /// All transitions with UTC instant in `[utc_start, utc_end)`,
    /// chronological. When two onsets land on the same UTC instant
    /// (duplicated definitions), the later observance in the
    /// component wins, deterministically.
    pub fn transitions_between(
        &self,
        utc_start: DateTime,
        utc_end: DateTime,
    ) -> Vec<VtzTransition> {
        if self.observances.is_empty() || utc_end <= utc_start {
            return Vec::new();
        }
        // onset_wall = utc + offset_from, offsets are < 24h, so a
        // 2-day pad on the wall window cannot miss an onset whose
        // UTC instant is in range.
        let wall_start = utc_start.add_days(-2);
        let wall_end = utc_end.add_days(2);
        let mut out: Vec<(usize, VtzTransition)> = Vec::new();
        for (index, obs) in self.observances.iter().enumerate() {
            for onset in obs.onsets_between(wall_start, wall_end) {
                let utc = onset.add_seconds(-(obs.offset_from_seconds as i64));
                if utc >= utc_start && utc < utc_end {
                    out.push((
                        index,
                        VtzTransition {
                            utc,
                            onset_wall: onset,
                            kind: obs.kind,
                            offset_before_seconds: obs.offset_from_seconds,
                            offset_after_seconds: obs.offset_to_seconds,
                            name_after: obs.name().map(|s| s.to_string()),
                        },
                    ));
                }
            }
        }
        out.sort_by_key(|(index, t)| (t.utc, *index));
        // Same-instant duplicates: keep the last (highest observance
        // index, per the sort), drop the rest.
        let mut deduped: Vec<VtzTransition> = Vec::with_capacity(out.len());
        for (_, t) in out {
            if let Some(last) = deduped.last_mut() {
                if last.utc == t.utc {
                    *last = t;
                    continue;
                }
            }
            deduped.push(t);
        }
        deduped
    }

    /// Transitions whose UTC instant falls in `year`. Years
    /// outside the representable date range yield none rather
    /// than panicking on a hostile or careless query.
    pub fn transitions_for_year(&self, year: i32) -> Vec<VtzTransition> {
        let (Some(start), Some(end)) = (
            crate::datetime::Date::new(year, 1, 1),
            crate::datetime::Date::new(year.saturating_add(1), 1, 1),
        ) else {
            return Vec::new();
        };
        self.transitions_between(DateTime::midnight(start), DateTime::midnight(end))
    }

    /// Offset in force at UTC instant `utc`. Before the first onset
    /// the earliest observance's `TZOFFSETFROM` is used (the offset
    /// that observance declares was in force before it), with no
    /// name — the definition says nothing more about that era.
    /// `None` only for a definition with no observances.
    pub fn offset_at_utc(&self, utc: DateTime) -> Option<VtzOffset> {
        if self.observances.is_empty() {
            return None;
        }
        // Fast path: a recent window. Accepted only when the latest
        // transition in it is more than 2 days after the window
        // start, so no pre-window onset (UTC within 24h of its wall
        // time) could supersede it. This keeps Outlook-style
        // DTSTART-in-1601 definitions cheap to query, while rules
        // that ended long ago (COUNT/UNTIL) fall through to the
        // full expansion below.
        let window_start = utc.add_days(-3 * 366);
        if let Some(t) = self
            .transitions_between(window_start, utc.add_seconds(1))
            .into_iter()
            .last()
        {
            if t.utc > window_start.add_days(2) {
                return Some(VtzOffset {
                    offset_seconds: t.offset_after_seconds,
                    name: t.name_after,
                    is_daylight: t.kind.is_daylight(),
                });
            }
        }
        let floor = self
            .earliest_onset_wall()
            .map(|w| w.add_days(-3))
            .unwrap_or(utc);
        let transitions = self.transitions_between(floor, utc.add_seconds(1));
        match transitions.last() {
            Some(t) => Some(VtzOffset {
                offset_seconds: t.offset_after_seconds,
                name: t.name_after.clone(),
                is_daylight: t.kind.is_daylight(),
            }),
            None => {
                // Before every onset: earliest onset's TZOFFSETFROM.
                let earliest = self
                    .observances
                    .iter()
                    .min_by_key(|o| {
                        std::iter::once(o.dtstart)
                            .chain(o.rdates.iter().copied())
                            .min()
                            .unwrap_or(o.dtstart)
                    })
                    .expect("observances non-empty");
                Some(VtzOffset {
                    offset_seconds: earliest.offset_from_seconds,
                    name: None,
                    is_daylight: false,
                })
            }
        }
    }

    /// Resolve a wall time in this zone: unique, ambiguous
    /// (fall-back overlap), or gap (spring-forward).
    pub fn resolve_wall(&self, wall: DateTime) -> Option<VtzWallResolution> {
        if self.observances.is_empty() {
            return None;
        }
        let mut offsets: BTreeSet<i32> = BTreeSet::new();
        for obs in &self.observances {
            offsets.insert(obs.offset_to_seconds);
            offsets.insert(obs.offset_from_seconds);
        }
        let mut candidates: Vec<(DateTime, VtzOffset)> = Vec::new();
        for secs in offsets {
            let utc = wall.add_seconds(-(secs as i64));
            if let Some(in_force) = self.offset_at_utc(utc) {
                if in_force.offset_seconds == secs && !candidates.iter().any(|(u, _)| *u == utc) {
                    candidates.push((utc, in_force));
                }
            }
        }
        candidates.sort_by_key(|(utc, _)| *utc);
        Some(match candidates.len() {
            1 => {
                let (utc, offset) = candidates.into_iter().next().unwrap();
                VtzWallResolution::Unique { utc, offset }
            }
            n if n >= 2 => {
                let (earlier_utc, earlier_offset) = candidates.first().unwrap().clone();
                let (later_utc, later_offset) = candidates.last().unwrap().clone();
                VtzWallResolution::Ambiguous {
                    earlier_utc,
                    later_utc,
                    earlier_offset,
                    later_offset,
                }
            }
            _ => {
                // Gap: find the transition whose skipped wall
                // interval [utc+before, utc+after) contains `wall`.
                let near = self.transitions_between(wall.add_days(-3), wall.add_days(3));
                for t in &near {
                    let gap_start = t.utc.add_seconds(t.offset_before_seconds as i64);
                    let gap_end = t.utc.add_seconds(t.offset_after_seconds as i64);
                    if t.offset_after_seconds > t.offset_before_seconds
                        && wall >= gap_start
                        && wall < gap_end
                    {
                        return Some(VtzWallResolution::Gap {
                            forward_utc: wall.add_seconds(-(t.offset_before_seconds as i64)),
                            backward_utc: wall.add_seconds(-(t.offset_after_seconds as i64)),
                            offset_before_seconds: t.offset_before_seconds,
                            offset_after_seconds: t.offset_after_seconds,
                        });
                    }
                }
                // Inconsistent definition (no transition explains
                // the gap): fall back to the offset in force at the
                // wall time read as UTC, both shifts equal, rather
                // than inventing a transition.
                let secs = self
                    .offset_at_utc(wall)
                    .map(|o| o.offset_seconds)
                    .unwrap_or(0);
                let utc = wall.add_seconds(-(secs as i64));
                VtzWallResolution::Gap {
                    forward_utc: utc,
                    backward_utc: utc,
                    offset_before_seconds: secs,
                    offset_after_seconds: secs,
                }
            }
        })
    }

    /// Wall time -> UTC under the given gap/overlap policies.
    pub fn wall_to_utc_with_policies(
        &self,
        wall: DateTime,
        gap: GapPolicy,
        overlap: OverlapPolicy,
    ) -> Option<DateTime> {
        self.resolve_wall(wall)?.utc_with_policies(gap, overlap)
    }

    /// Wall time -> UTC, RFC 5545 defaults (earlier overlap
    /// occurrence, gap shifted forward).
    pub fn wall_to_utc(&self, wall: DateTime) -> Option<DateTime> {
        self.resolve_wall(wall).map(|r| r.utc())
    }

    /// UTC instant -> wall time in this zone.
    pub fn utc_to_wall(&self, utc: DateTime) -> Option<DateTime> {
        let offset = self.offset_at_utc(utc)?;
        Some(utc.add_seconds(offset.offset_seconds as i64))
    }
}

/// Parse an RFC 5545 `utc-offset`: `+HHMM`, `-HHMMSS`, ...
/// Returns seconds east of UTC; magnitude must be < 24h.
pub fn parse_utc_offset(value: &str) -> Option<i32> {
    let v = value.trim();
    let (sign, digits) = match v.strip_prefix('+') {
        Some(rest) => (1i32, rest),
        None => (-1i32, v.strip_prefix('-')?),
    };
    if !(digits.len() == 4 || digits.len() == 6) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: i32 = digits[..2].parse().ok()?;
    let m: i32 = digits[2..4].parse().ok()?;
    let s: i32 = if digits.len() == 6 {
        digits[4..6].parse().ok()?
    } else {
        0
    };
    if h > 23 || m > 59 || s > 59 {
        return None;
    }
    Some(sign * (h * 3600 + m * 60 + s))
}

/// Format seconds east of UTC as an RFC 5545 `utc-offset`
/// (`-0500`, `+0530`, `-045602` when seconds are present).
pub fn format_utc_offset(seconds: i32) -> String {
    let sign = if seconds < 0 { '-' } else { '+' };
    let abs = seconds.unsigned_abs();
    let (h, m, s) = (abs / 3600, (abs % 3600) / 60, abs % 60);
    if s == 0 {
        format!("{sign}{h:02}{m:02}")
    } else {
        format!("{sign}{h:02}{m:02}{s:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::{Date, Weekday};
    use crate::model::{Frequency, WeekdayRule};

    fn dt(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime {
        DateTime::at(Date::new(y, mo, d).unwrap(), h, mi)
    }

    fn yearly(month: u8, ordinal: i8) -> RecurrenceRule {
        let mut r = RecurrenceRule::new(Frequency::Yearly);
        r.by_month = vec![month];
        r.by_weekday = vec![WeekdayRule::nth(ordinal, Weekday::Sun)];
        r
    }

    /// US-Eastern-shaped custom zone (not an IANA name), Outlook
    /// style: DTSTART in 1601, yearly BYDAY rules.
    fn custom_eastern() -> VTimeZone {
        let mut daylight = Observance::new(
            ObservanceKind::Daylight,
            dt(1601, 3, 11, 2, 0),
            -5 * 3600,
            -4 * 3600,
        );
        daylight.names = vec!["EDT".into()];
        daylight.rrule = Some(yearly(3, 2));
        let mut standard = Observance::new(
            ObservanceKind::Standard,
            dt(1601, 11, 4, 2, 0),
            -4 * 3600,
            -5 * 3600,
        );
        standard.names = vec!["EST".into()];
        standard.rrule = Some(yearly(11, 1));
        VTimeZone::new("Customized Time Zone", vec![standard, daylight])
    }

    #[test]
    fn spring_gap_and_fall_overlap() {
        let zone = custom_eastern();
        assert!(zone.validate().is_empty());
        // 2026 transitions: Sun Mar 8 02:00 EST -> EDT (07:00Z),
        // Sun Nov 1 02:00 EDT -> EST (06:00Z).
        let tr = zone.transitions_for_year(2026);
        assert_eq!(tr.len(), 2);
        assert_eq!(tr[0].utc.iso(), "2026-03-08 07:00");
        assert_eq!(tr[0].name_after.as_deref(), Some("EDT"));
        assert_eq!(tr[1].utc.iso(), "2026-11-01 06:00");
        assert_eq!(tr[1].offset_after_seconds, -5 * 3600);

        // Gap: 2026-03-08 02:30 never happens.
        match zone.resolve_wall(dt(2026, 3, 8, 2, 30)).unwrap() {
            VtzWallResolution::Gap {
                forward_utc,
                backward_utc,
                ..
            } => {
                assert_eq!(forward_utc.iso(), "2026-03-08 07:30"); // displays 03:30 EDT
                assert_eq!(backward_utc.iso(), "2026-03-08 06:30"); // displays 01:30 EST
            }
            other => panic!("expected gap, got {other:?}"),
        }
        assert_eq!(
            zone.wall_to_utc(dt(2026, 3, 8, 2, 30)).unwrap().iso(),
            "2026-03-08 07:30"
        );
        assert!(zone
            .wall_to_utc_with_policies(
                dt(2026, 3, 8, 2, 30),
                GapPolicy::Reject,
                OverlapPolicy::Earlier
            )
            .is_none());

        // Overlap: 2026-11-01 01:30 happens twice.
        match zone.resolve_wall(dt(2026, 11, 1, 1, 30)).unwrap() {
            VtzWallResolution::Ambiguous {
                earlier_utc,
                later_utc,
                earlier_offset,
                later_offset,
            } => {
                assert_eq!(earlier_utc.iso(), "2026-11-01 05:30");
                assert_eq!(later_utc.iso(), "2026-11-01 06:30");
                assert_eq!(earlier_offset.name.as_deref(), Some("EDT"));
                assert_eq!(later_offset.name.as_deref(), Some("EST"));
            }
            other => panic!("expected ambiguous, got {other:?}"),
        }
        assert_eq!(
            zone.wall_to_utc_with_policies(
                dt(2026, 11, 1, 1, 30),
                GapPolicy::ShiftForward,
                OverlapPolicy::Later
            )
            .unwrap()
            .iso(),
            "2026-11-01 06:30"
        );

        // Ordinary wall times either side of the year.
        assert_eq!(
            zone.wall_to_utc(dt(2026, 1, 15, 9, 0)).unwrap().iso(),
            "2026-01-15 14:00"
        );
        assert_eq!(
            zone.wall_to_utc(dt(2026, 7, 15, 9, 0)).unwrap().iso(),
            "2026-07-15 13:00"
        );
        assert_eq!(
            zone.utc_to_wall(dt(2026, 7, 15, 13, 0)).unwrap().iso(),
            "2026-07-15 09:00"
        );
        assert_eq!(zone.names(), vec!["EST", "EDT"]);
    }

    #[test]
    fn southern_hemisphere_dst_spans_year_boundary() {
        // Sydney-shaped: AEDT +11 from 1st Sun Oct 02:00 AEST,
        // back to AEST +10 1st Sun Apr 03:00 AEDT.
        let mut daylight = Observance::new(
            ObservanceKind::Daylight,
            dt(1970, 10, 4, 2, 0),
            10 * 3600,
            11 * 3600,
        );
        daylight.names = vec!["AEDT".into()];
        daylight.rrule = Some(yearly(10, 1));
        let mut standard = Observance::new(
            ObservanceKind::Standard,
            dt(1970, 4, 5, 3, 0),
            11 * 3600,
            10 * 3600,
        );
        standard.names = vec!["AEST".into()];
        standard.rrule = Some(yearly(4, 1));
        let zone = VTimeZone::new("Custom/Sydney", vec![standard, daylight]);

        // January is daylight (onset was the previous October).
        let jan = zone.offset_at_utc(dt(2026, 1, 15, 0, 0)).unwrap();
        assert_eq!(jan.offset_seconds, 11 * 3600);
        assert!(jan.is_daylight);
        assert_eq!(
            zone.offset_at_utc(dt(2026, 7, 15, 0, 0))
                .unwrap()
                .offset_seconds,
            10 * 3600
        );
        // 2026: DST ends Apr 5 03:00 AEDT = Apr 4 16:00Z, starts
        // Oct 4 02:00 AEST = Oct 3 16:00Z.
        let tr = zone.transitions_for_year(2026);
        assert_eq!(tr[0].utc.iso(), "2026-04-04 16:00");
        assert_eq!(tr[1].utc.iso(), "2026-10-03 16:00");
        // Fall-back overlap Apr 5 02:30 (AEDT then AEST).
        match zone.resolve_wall(dt(2026, 4, 5, 2, 30)).unwrap() {
            VtzWallResolution::Ambiguous {
                earlier_utc,
                later_utc,
                ..
            } => {
                assert_eq!(earlier_utc.iso(), "2026-04-04 15:30");
                assert_eq!(later_utc.iso(), "2026-04-04 16:30");
            }
            other => panic!("expected ambiguous, got {other:?}"),
        }
        // Spring gap Oct 4 02:30.
        assert!(matches!(
            zone.resolve_wall(dt(2026, 10, 4, 2, 30)).unwrap(),
            VtzWallResolution::Gap { .. }
        ));
    }

    #[test]
    fn rdate_onsets_count_until_and_exdate() {
        // Fixed-offset zone defined by RDATE onsets only, then a
        // one-off offset change via a second observance.
        let mut base = Observance::new(ObservanceKind::Standard, dt(2020, 1, 1, 0, 0), 3600, 3600);
        base.names = vec!["XST".into()];
        let mut shifted = Observance::new(
            ObservanceKind::Standard,
            dt(2026, 6, 1, 0, 0),
            3600,
            2 * 3600,
        );
        shifted.names = vec!["XST+1".into()];
        shifted.rdates = vec![dt(2027, 6, 1, 0, 0)];
        let zone = VTimeZone::new("Custom/Shift", vec![base, shifted]);
        assert_eq!(
            zone.offset_at_utc(dt(2026, 5, 31, 12, 0))
                .unwrap()
                .offset_seconds,
            3600
        );
        // Onset Jun 1 00:00 under +01:00 = May 31 23:00Z.
        assert_eq!(
            zone.offset_at_utc(dt(2026, 5, 31, 23, 30))
                .unwrap()
                .offset_seconds,
            2 * 3600
        );

        // COUNT-bounded yearly rule: onsets stop, last offset stays.
        let mut obs = Observance::new(
            ObservanceKind::Daylight,
            dt(2024, 3, 10, 2, 0),
            -5 * 3600,
            -4 * 3600,
        );
        let mut rule = yearly(3, 2);
        rule.count = Some(2);
        obs.rrule = Some(rule);
        let zone = VTimeZone::new("Custom/Counted", vec![obs]);
        let tr = zone.transitions_between(dt(2024, 1, 1, 0, 0), dt(2030, 1, 1, 0, 0));
        assert_eq!(tr.len(), 2);
        assert_eq!(tr[1].utc.iso(), "2025-03-09 07:00");
        // Long after the rule ended the fast path must not lose the
        // final offset.
        assert_eq!(
            zone.offset_at_utc(dt(2030, 6, 1, 0, 0))
                .unwrap()
                .offset_seconds,
            -4 * 3600
        );
        // Before the first onset: TZOFFSETFROM, unnamed.
        let before = zone.offset_at_utc(dt(2020, 6, 1, 0, 0)).unwrap();
        assert_eq!(before.offset_seconds, -5 * 3600);
        assert_eq!(before.name, None);

        // EXDATE removes a generated onset.
        let mut obs = Observance::new(
            ObservanceKind::Daylight,
            dt(2024, 3, 10, 2, 0),
            -5 * 3600,
            -4 * 3600,
        );
        obs.rrule = Some(yearly(3, 2));
        obs.exdates = vec![dt(2025, 3, 9, 2, 0)];
        let zone = VTimeZone::new("Custom/Exdate", vec![obs]);
        let tr = zone.transitions_between(dt(2024, 1, 1, 0, 0), dt(2027, 1, 1, 0, 0));
        assert_eq!(tr.len(), 2); // 2024 and 2026, not 2025
    }

    #[test]
    fn utc_offset_parse_format_with_seconds() {
        assert_eq!(parse_utc_offset("-0500"), Some(-5 * 3600));
        assert_eq!(parse_utc_offset("+0530"), Some(5 * 3600 + 1800));
        assert_eq!(parse_utc_offset("-045602"), Some(-(4 * 3600 + 56 * 60 + 2)));
        assert_eq!(parse_utc_offset("0500"), None);
        assert_eq!(parse_utc_offset("+2400"), None);
        assert_eq!(parse_utc_offset("+0560"), None);
        assert_eq!(format_utc_offset(-5 * 3600), "-0500");
        assert_eq!(format_utc_offset(5 * 3600 + 1800), "+0530");
        assert_eq!(format_utc_offset(-(4 * 3600 + 56 * 60 + 2)), "-045602");
        // Seconds offset round-trips through wall conversion.
        let obs = Observance::new(
            ObservanceKind::Standard,
            dt(1900, 1, 1, 0, 0),
            -(4 * 3600 + 56 * 60 + 2),
            -(4 * 3600 + 56 * 60 + 2),
        );
        let zone = VTimeZone::new("Custom/LMT", vec![obs]);
        let wall = dt(1900, 6, 1, 12, 0);
        let utc = zone.wall_to_utc(wall).unwrap();
        assert_eq!(utc.time.second, 2);
        assert_eq!(zone.utc_to_wall(utc).unwrap(), wall);
        assert_eq!(
            zone.offset_at_utc(utc).unwrap().offset_minutes(),
            None,
            "seconds offset is not minute-aligned"
        );
    }

    #[test]
    fn empty_definition_is_none_not_guessed() {
        let zone = VTimeZone::new("Custom/Empty", Vec::new());
        assert!(!zone.validate().is_empty());
        assert!(zone.offset_at_utc(dt(2026, 1, 1, 0, 0)).is_none());
        assert!(zone.resolve_wall(dt(2026, 1, 1, 0, 0)).is_none());
        assert!(zone.transitions_for_year(2026).is_empty());
    }
}
