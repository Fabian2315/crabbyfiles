//! Daylight-saving rules for the world-clock cities.
//!
//! This is a small rule engine, not a timezone database: each
//! city carries the rule family its jurisdiction uses, and
//! the offset in force at any instant is computed from the
//! encoded rules. Rules are era-aware where a family's dates
//! changed in living memory (verified against the IANA tz
//! database transitions for each listed city):
//!
//! - US/Canada (Anchorage..Toronto): second Sunday of March
//!   02:00 standard to first Sunday of November 02:00
//!   daylight since 2007; first Sunday of April to last
//!   Sunday of October for 1987..=2006.
//! - EU/UK (London/Berlin/Paris): last Sunday of March
//!   01:00 UTC to last Sunday of October 01:00 UTC since
//!   1996 (before that the UK and continental end dates
//!   differed, so earlier years are not modelled).
//! - Australia (Sydney; Perth has no DST): first Sunday of
//!   October 02:00 standard to first Sunday of April 03:00
//!   daylight for seasons starting 2008+; the 2007 season
//!   still started on the last Sunday of October.
//! - New Zealand (Auckland): last Sunday of September 02:00
//!   standard to first Sunday of April 03:00 daylight for
//!   seasons starting 2007+.
//! - Egypt (Cairo): last Friday of April 00:00 standard to
//!   last Thursday of October 24:00 daylight since DST was
//!   reintroduced in 2023; no DST 2015..=2022.
//! - Mexico (Mexico City): first Sunday of April 02:00
//!   standard to last Sunday of October 02:00 daylight for
//!   1996..=2022 (2001 was a one-off: first Sunday of May
//!   to last Sunday of September), abolished after 2022.
//! - Brazil (Sao Paulo): third Sunday of October 00:00
//!   standard to third Sunday of February 00:00 daylight
//!   for the 2015..=2017 seasons, first Sunday of November
//!   start for 2018, abolished after February 2019.
//! - Israel (Jerusalem): Friday before the last Sunday of
//!   March 02:00 standard to last Sunday of October 02:00
//!   daylight, the fixed dates in law since 2013.
//! - Chile (Santiago): first Saturday of September 24:00
//!   standard to first Saturday of April 24:00 daylight,
//!   seasons starting 2020+ (the 2022 start was delayed a
//!   week by decree; that one-off is not modelled).
//! - Cuba (Havana): second Sunday of March 00:00 standard
//!   to first Sunday of November 01:00 daylight, modelled
//!   from 2024 (2022-23 stayed on daylight time by decree).
//! - Ukraine (Kyiv): last Sunday of March 03:00 standard to
//!   last Sunday of October 04:00 daylight (both 01:00 UTC,
//!   the EU instants) since 1997; the 2024 abolition law was
//!   never signed, so DST still observes. Kept as its own
//!   family because Kyiv can diverge from the EU by decree.
//! - Paraguay (Asuncion): first Sunday of October 00:00
//!   standard (-04) to fourth Sunday of March 00:00 daylight
//!   (-03) for seasons starting 2016..=2023; from the
//!   October 2024 transition -03 is the permanent standard
//!   offset (no further transitions, DST flag off).
//! - Greenland (Nuuk): standard time moved -03 -> -02 on
//!   2023-03-26, and DST (-01) observes on the EU instants
//!   (last Sundays of March/October, 01:00 UTC) from 2024;
//!   coverage starts at the 2023 standard-offset change.
//! - Every other listed city uses no DST rule: either its
//!   jurisdiction does not observe DST (Phoenix, Regina,
//!   Brisbane, Perth, Honolulu, Johannesburg, Dubai,
//!   Mumbai, Singapore, Tokyo, Seoul, ...) or abolished it
//!   before the catalogue era (Montevideo, Suva, Apia).
//!   Morocco (Casablanca) is not listed: its Ramadan
//!   negative-DST transitions are set by annual decree, so
//!   any encoded date would be a guess dressed as a rule.
//!
//! Instants before a family's modelled era (see
//! [`is_dst_checked`]) are outside coverage: the legacy
//! infallible helpers treat them as standard time, which is
//! NOT a historical claim. One-off government decisions
//! outside the eras above and historical standard-offset
//! changes are not modelled. Future years extrapolate the
//! current rules, which governments can change. The UI
//! labels this honestly.

use crate::model::WorldCity;
use crate::time::{civil_from_unix, days_from_civil, days_in_month, weekday_from_days};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DstRule {
    None,
    Us,
    Eu,
    Australia,
    NewZealand,
    Egypt,
    Mexico,
    Brazil,
    Israel,
    Chile,
    Cuba,
    Ukraine,
    Paraguay,
    Greenland,
}

/// The rule family for a world-clock city, by name.
pub fn rule_for_city(city: &WorldCity) -> DstRule {
    match city.name {
        "Anchorage" | "Los Angeles" | "Vancouver" | "Denver" | "Edmonton" | "Chicago"
        | "Winnipeg" | "New York" | "Toronto" | "Halifax" | "St. John's" => DstRule::Us,
        "Azores" | "London" | "Dublin" | "Lisbon" | "Berlin" | "Paris" | "Madrid" | "Rome"
        | "Amsterdam" | "Stockholm" | "Warsaw" | "Athens" | "Helsinki" => DstRule::Eu,
        "Cairo" => DstRule::Egypt,
        "Sydney" | "Hobart" | "Adelaide" => DstRule::Australia,
        "Auckland" | "Wellington" => DstRule::NewZealand,
        "Mexico City" => DstRule::Mexico,
        "Sao Paulo" => DstRule::Brazil,
        "Jerusalem" => DstRule::Israel,
        "Santiago" => DstRule::Chile,
        "Havana" => DstRule::Cuba,
        "Kyiv" => DstRule::Ukraine,
        "Asuncion" => DstRule::Paraguay,
        "Nuuk" => DstRule::Greenland,
        _ => DstRule::None,
    }
}

/// Day-of-month of the n-th `weekday` (0=Sunday) of a month.
fn nth_weekday(year: i64, month: u32, weekday: u32, n: u32) -> u32 {
    let first = days_from_civil(year, month, 1);
    let offset = (weekday as i64 - weekday_from_days(first) as i64).rem_euclid(7) as u32;
    1 + offset + (n - 1) * 7
}

/// Day-of-month of the last `weekday` of a month.
fn last_weekday(year: i64, month: u32, weekday: u32) -> u32 {
    let last_day = days_in_month(year, month);
    let last = days_from_civil(year, month, last_day);
    let back = (weekday_from_days(last) as i64 - weekday as i64).rem_euclid(7) as u32;
    last_day - back
}

/// Unix time of a local wall-clock moment at a fixed offset.
fn local_unix(year: i64, month: u32, day: u32, hour: i64, offset_min: i32) -> i64 {
    days_from_civil(year, month, day) * 86_400 + hour * 3600 - offset_min as i64 * 60
}

/// (DST start, DST end) instants for the DST season that begins
/// in `year`, for a city whose standard offset is `std_min`.
/// Southern-hemisphere seasons end in `year + 1`. Returns None
/// for years outside the family's modelled era (including
/// abolished years, where there is genuinely no season).
fn season(rule: DstRule, std_min: i32, year: i64) -> Option<(i64, i64)> {
    let dst_min = std_min.saturating_add(60);
    match rule {
        DstRule::None => None,
        DstRule::Us => {
            if year >= 2007 {
                Some((
                    local_unix(year, 3, nth_weekday(year, 3, 0, 2), 2, std_min),
                    local_unix(year, 11, nth_weekday(year, 11, 0, 1), 2, dst_min),
                ))
            } else if year >= 1987 {
                // 1987..=2006 federal/Canadian dates.
                Some((
                    local_unix(year, 4, nth_weekday(year, 4, 0, 1), 2, std_min),
                    local_unix(year, 10, last_weekday(year, 10, 0), 2, dst_min),
                ))
            } else {
                None
            }
        }
        DstRule::Eu | DstRule::Ukraine | DstRule::Greenland => {
            let era_start = match rule {
                DstRule::Eu => 1996,
                DstRule::Ukraine => 1997,
                _ => 2024,
            };
            if year >= era_start {
                Some((
                    local_unix(year, 3, last_weekday(year, 3, 0), 1, 0),
                    local_unix(year, 10, last_weekday(year, 10, 0), 1, 0),
                ))
            } else {
                None
            }
        }
        DstRule::Australia => {
            if year >= 2008 {
                Some((
                    local_unix(year, 10, nth_weekday(year, 10, 0, 1), 2, std_min),
                    local_unix(year + 1, 4, nth_weekday(year + 1, 4, 0, 1), 3, dst_min),
                ))
            } else if year == 2007 {
                // Transition season: old start, new end.
                Some((
                    local_unix(year, 10, last_weekday(year, 10, 0), 2, std_min),
                    local_unix(year + 1, 4, nth_weekday(year + 1, 4, 0, 1), 3, dst_min),
                ))
            } else {
                None
            }
        }
        DstRule::Egypt => {
            if year >= 2023 {
                Some((
                    // Last Friday of April at 00:00 standard time.
                    local_unix(year, 4, last_weekday(year, 4, 5), 0, std_min),
                    // Last Thursday of October at 24:00 daylight
                    // time (= Friday 00:00 daylight; the day may
                    // roll to 1 November, which the civil math
                    // handles linearly).
                    local_unix(year, 10, last_weekday(year, 10, 4) + 1, 0, dst_min),
                ))
            } else {
                // Abolished 2015..=2022; earlier years (with
                // Ramadan pauses and decree changes) unmodelled.
                None
            }
        }
        DstRule::NewZealand => {
            if year >= 2007 {
                Some((
                    local_unix(year, 9, last_weekday(year, 9, 0), 2, std_min),
                    local_unix(year + 1, 4, nth_weekday(year + 1, 4, 0, 1), 3, dst_min),
                ))
            } else {
                None
            }
        }
        DstRule::Mexico => {
            if year == 2001 {
                // One-off delayed season.
                Some((
                    local_unix(year, 5, nth_weekday(year, 5, 0, 1), 2, std_min),
                    local_unix(year, 9, last_weekday(year, 9, 0), 2, dst_min),
                ))
            } else if (1996..=2022).contains(&year) {
                Some((
                    local_unix(year, 4, nth_weekday(year, 4, 0, 1), 2, std_min),
                    local_unix(year, 10, last_weekday(year, 10, 0), 2, dst_min),
                ))
            } else {
                None
            }
        }
        DstRule::Brazil => {
            if (2015..=2017).contains(&year) {
                Some((
                    local_unix(year, 10, nth_weekday(year, 10, 0, 3), 0, std_min),
                    local_unix(year + 1, 2, nth_weekday(year + 1, 2, 0, 3), 0, dst_min),
                ))
            } else if year == 2018 {
                // Final season: November start after the 2018
                // decree, abolished before the 2019 season.
                Some((
                    local_unix(year, 11, nth_weekday(year, 11, 0, 1), 0, std_min),
                    local_unix(year + 1, 2, nth_weekday(year + 1, 2, 0, 3), 0, dst_min),
                ))
            } else {
                None
            }
        }
        DstRule::Israel => {
            if year >= 2013 {
                // Friday before the last Sunday of March.
                let friday = last_weekday(year, 3, 0) - 2;
                Some((
                    local_unix(year, 3, friday, 2, std_min),
                    local_unix(year, 10, last_weekday(year, 10, 0), 2, dst_min),
                ))
            } else {
                None
            }
        }
        DstRule::Chile => {
            if year >= 2020 {
                // First Saturday 24:00 = Sunday 00:00 wall time.
                Some((
                    local_unix(year, 9, nth_weekday(year, 9, 6, 1) + 1, 0, std_min),
                    local_unix(year + 1, 4, nth_weekday(year + 1, 4, 6, 1) + 1, 0, dst_min),
                ))
            } else {
                None
            }
        }
        DstRule::Cuba => {
            if year >= 2024 {
                Some((
                    local_unix(year, 3, nth_weekday(year, 3, 0, 2), 0, std_min),
                    local_unix(year, 11, nth_weekday(year, 11, 0, 1), 1, dst_min),
                ))
            } else {
                None
            }
        }
        DstRule::Paraguay => {
            if (2016..=2023).contains(&year) {
                Some((
                    local_unix(year, 10, nth_weekday(year, 10, 0, 1), 0, std_min),
                    local_unix(year + 1, 3, nth_weekday(year + 1, 3, 0, 4), 0, dst_min),
                ))
            } else if year == 2024 {
                // Final spring-forward; -03 then became the
                // permanent standard offset (see
                // `permanent_std_from`), so this season has no
                // end transition. The far-future end keeps
                // `next_transition` from inventing one (it
                // filters ends beyond year 9999).
                Some((
                    local_unix(year, 10, nth_weekday(year, 10, 0, 1), 0, std_min),
                    i64::MAX,
                ))
            } else {
                None
            }
        }
    }
}

/// Instants the legacy helpers will compute on. Outside this
/// range the civil math in `time` can overflow, so helpers
/// refuse (None) or report standard time instead of panicking
/// in debug or wrapping in release.
const MIN_UNIX: i64 = -62_167_219_200; // 0000-01-01T00:00:00Z
const MAX_UNIX: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z

fn in_range(unix: i64) -> bool {
    (MIN_UNIX..=MAX_UNIX).contains(&unix)
}

/// First instant from which [`is_dst_checked`] answers for a
/// family: the start of its modelled era. Southern families
/// are covered from their first modelled season's start (the
/// preceding winter is standard time in reality, but is
/// reported as outside coverage rather than guessed from a
/// season this engine does not encode).
fn coverage_start(rule: DstRule, std_min: i32) -> i64 {
    let jan1 = |year: i64| days_from_civil(year, 1, 1) * 86_400;
    match rule {
        DstRule::None => jan1(2010),
        DstRule::Us => jan1(1987),
        DstRule::Eu => jan1(1996),
        DstRule::Australia | DstRule::NewZealand | DstRule::Brazil => {
            let first = match rule {
                DstRule::Brazil => 2015,
                _ => 2007,
            };
            season(rule, std_min, first)
                .map(|(start, _)| start)
                .unwrap_or(i64::MAX)
        }
        DstRule::Egypt => jan1(2015),
        DstRule::Mexico => jan1(1996),
        DstRule::Israel => jan1(2013),
        DstRule::Cuba => jan1(2024),
        DstRule::Chile => season(rule, std_min, 2020)
            .map(|(start, _)| start)
            .unwrap_or(i64::MAX),
        DstRule::Ukraine => jan1(1997),
        DstRule::Paraguay => season(rule, std_min, 2016)
            .map(|(start, _)| start)
            .unwrap_or(i64::MAX),
        // 2023-03-26 01:00 UTC: standard time -03 -> -02.
        DstRule::Greenland => local_unix(2023, 3, 26, 1, 0),
    }
}

/// Cities with no DST rule whose *current* fixed offset was
/// not in force in 2010 (late abolitions and standard-offset
/// changes, zdump-verified): the instant from which the
/// catalogue offset/flag claim holds for that city.
fn coverage_override(city: &WorldCity) -> Option<i64> {
    Some(match city.name {
        "Montevideo" => local_unix(2015, 3, 8, 4, 0),
        "Suva" => local_unix(2021, 1, 16, 14, 0),
        "Apia" => local_unix(2021, 4, 3, 14, 0),
        "Almaty" => local_unix(2024, 2, 29, 18, 0),
        "Caracas" => local_unix(2016, 5, 1, 7, 0),
        "Istanbul" => local_unix(2016, 9, 6, 21, 0),
        "Moscow" => local_unix(2014, 10, 25, 22, 0),
        "Tehran" => local_unix(2022, 9, 22, 19, 0) + 1800,
        "Baku" => local_unix(2015, 10, 25, 0, 0),
        // Perth ran a DST trial 2006..2009; the fixed
        // +08:00 catalogue claim only holds from 2010, and
        // analytics must not present 2007 as fixed-offset
        // (proof 16).
        "Perth" => days_from_civil(2010, 1, 1) * 86_400,
        _ => return None,
    })
}

/// First instant from which checked answers hold for `city`.
pub(crate) fn coverage_start_for_city(city: &WorldCity) -> i64 {
    coverage_override(city).unwrap_or_else(|| coverage_start(rule_for_city(city), city.offset_min))
}

/// Coverage bound for whole-year/timeline analytics: `Some`
/// for DST-rule and late-abolition cities (whose pre-era
/// offsets this engine cannot claim), `None` for fixed-offset
/// cities whose offset is not era-dependent in the catalogue.
pub(crate) fn analytics_coverage_start(city: &WorldCity) -> Option<i64> {
    // Align with the checked bound: a fixed-offset city's
    // catalogue offset is only claimed from 2010 (Buenos
    // Aires was on DST in Jan 2008; presenting it as fixed
    // -03 in aggregates was standard time as fact, proof
    // 18). Overrides keep their later instants.
    Some(coverage_start_for_city(city))
}

/// A real standard offset for `rule`. Hand-built
/// cities/rules outside this range are refused by the
/// checked/resolution helpers instead of overflowing the
/// +60 DST shift -- and a DST rule's standard offset is
/// capped at +13:00 so daylight time cannot exceed the
/// last real offset, +14:00 (proof round 3: a hand-built
/// New Zealand city at std +840 reported checked UTC+15:00).
pub(crate) fn valid_std_offset(rule: DstRule, std_min: i32) -> bool {
    let max = if rule == DstRule::None { 840 } else { 780 };
    (-720..=max).contains(&std_min)
}

/// A hand-built city borrowing a catalogue name must carry
/// that city's catalogue standard offset: the name alone
/// selects the DST rule, so "London" at +13:00 otherwise
/// reported checked UTC+14:00 in summer (proof 18).
/// Unknown (custom) names are not catalogue identities
/// and stay rule-free.
pub(crate) fn catalogue_offset_mismatch(city: &WorldCity) -> bool {
    crate::model::WORLD_CITIES
        .iter()
        .find(|c| c.name == city.name)
        .is_some_and(|c| c.offset_min != city.offset_min)
}

/// A jurisdiction that adopted its daylight offset as the new
/// permanent standard offset: `(from_instant, new_std_min)`.
/// After `from_instant` the offset is `new_std_min` year-round
/// and the DST flag is off (the tz database reclassifies it
/// the same way), so a world clock must not badge it as DST
/// forever.
fn permanent_std_from(rule: DstRule, std_min: i32) -> Option<(i64, i32)> {
    match rule {
        DstRule::Paraguay => {
            season(rule, std_min, 2024).map(|(start, _)| (start, std_min.saturating_add(60)))
        }
        _ => None,
    }
}

/// Whether DST is in force at `unix` under `rule`.
pub fn is_dst(rule: DstRule, std_min: i32, unix: i64) -> bool {
    if rule == DstRule::None || !in_range(unix) || !valid_std_offset(rule, std_min) {
        return false;
    }
    if let Some((from, _)) = permanent_std_from(rule, std_min) {
        if unix >= from {
            return false;
        }
    }
    // Check seasons starting this year and last year (the latter
    // covers southern-hemisphere seasons spanning New Year).
    let year = civil_from_unix(unix, 0).year;
    for y in [year - 1, year] {
        if let Some((start, end)) = season(rule, std_min, y) {
            if unix >= start && unix < end {
                return true;
            }
        }
    }
    false
}

/// Whether DST is in force, or None when `unix` is before
/// the family's modelled era (or beyond year 9999), where
/// this engine cannot honestly answer. Abolished years
/// inside coverage (Egypt 2015..=2022, Mexico after 2022,
/// Brazil after February 2019) answer Some(false).
pub fn is_dst_checked(rule: DstRule, std_min: i32, unix: i64) -> Option<bool> {
    if !in_range(unix) || !valid_std_offset(rule, std_min) || unix < coverage_start(rule, std_min) {
        return None;
    }
    Some(is_dst(rule, std_min, unix))
}

/// Effective offset (minutes east of UTC) and DST flag for a
/// city at an instant. Before the modelled era this reports
/// standard time; use [`effective_offset_checked`] to tell
/// that apart from a genuinely standard-time instant.
pub fn effective_offset(city: &WorldCity, unix: i64) -> (i32, bool) {
    let rule = rule_for_city(city);
    if in_range(unix) {
        if let Some((from, new_std)) = permanent_std_from(rule, city.offset_min) {
            if unix >= from {
                return (new_std, false);
            }
        }
    }
    let dst = is_dst(rule, city.offset_min, unix);
    (
        city.offset_min.saturating_add(if dst { 60 } else { 0 }),
        dst,
    )
}

/// [`effective_offset`] with coverage honesty: None before
/// the city's modelled era or beyond year 9999.
pub fn effective_offset_checked(city: &WorldCity, unix: i64) -> Option<(i32, bool)> {
    if !in_range(unix)
        || !valid_std_offset(rule_for_city(city), city.offset_min)
        || catalogue_offset_mismatch(city)
        || unix < coverage_start_for_city(city)
    {
        return None;
    }
    Some(effective_offset(city, unix))
}

/// Next DST transition after `unix`: (instant, dst_after).
/// None for no-DST and abolished cities, before the modelled
/// era (earlier transitions exist but are not encoded, so
/// claiming the first modelled one is "next" would lie), and
/// beyond year 9999. The search spans enough years to cross
/// Egypt's 2015..=2022 abolition gap.
pub fn next_transition(city: &WorldCity, unix: i64) -> Option<(i64, bool)> {
    let rule = rule_for_city(city);
    if rule == DstRule::None
        || !in_range(unix)
        || !valid_std_offset(rule, city.offset_min)
        || catalogue_offset_mismatch(city)
        || unix < coverage_start_for_city(city)
    {
        return None;
    }
    let year = civil_from_unix(unix, 0).year;
    let mut best: Option<(i64, bool)> = None;
    for y in year - 1..=year + 12 {
        if let Some((start, end)) = season(rule, city.offset_min, y) {
            for (instant, after) in [(start, true), (end, false)] {
                // The permanent-standard adoption (Paraguay
                // 2024) raises the offset but is not DST
                // starting; report the flag that will hold.
                let after = after
                    && permanent_std_from(rule, city.offset_min)
                        .map(|(from, _)| from != instant)
                        .unwrap_or(true);
                if instant > unix
                    && instant <= MAX_UNIX
                    && best.map(|(b, _)| instant < b).unwrap_or(true)
                {
                    best = Some((instant, after));
                }
            }
        }
    }
    best
}

/// How a local wall-clock time maps to real instants in a city.
/// Spring-forward gaps and fall-back repeats are real; callers
/// (alarm editors, meeting planners) must not silently pick one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalResolution {
    /// Exactly one instant has this wall time.
    Unique(i64),
    /// Fall-back: the wall time occurs twice (earlier, later),
    /// one hour apart, daylight first.
    Ambiguous(i64, i64),
    /// Spring-forward: the wall time never occurs. The value
    /// is the transition instant (first valid moment after).
    Nonexistent(i64),
}

/// Resolve a local date/time in `city` to Unix instant(s).
/// `hour` 0..=23, `minute`/`second` 0..=59; invalid fields
/// return None.
pub fn resolve_local(
    city: &WorldCity,
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<LocalResolution> {
    if hour > 23
        || minute > 59
        || second > 59
        || !(1..=12).contains(&month)
        || !(0..=9999).contains(&year)
    {
        return None;
    }
    if day < 1
        || day > days_in_month(year, month)
        || !valid_std_offset(rule_for_city(city), city.offset_min)
    {
        return None;
    }
    let wall = days_from_civil(year, month, day) * 86_400
        + hour as i64 * 3600
        + minute as i64 * 60
        + second as i64;
    // Candidate instants under standard and daylight offsets;
    // keep those whose effective offset matches the assumption.
    let mut valid = Vec::new();
    for offset in [city.offset_min, city.offset_min.saturating_add(60)] {
        let instant = wall - offset as i64 * 60;
        if effective_offset(city, instant).0 == offset && !valid.contains(&instant) {
            valid.push(instant);
        }
    }
    valid.sort_unstable();
    match valid.len() {
        1 => Some(LocalResolution::Unique(valid[0])),
        2 => Some(LocalResolution::Ambiguous(valid[0], valid[1])),
        _ => {
            // In the gap: name the exact transition whose jump
            // skips this wall time. Searching the seasons
            // directly (not next_transition) keeps the first
            // modelled season's gap exact even though the
            // probe instant is before coverage.
            let rule = rule_for_city(city);
            let mut transition = None;
            for y in year - 1..=year + 1 {
                if let Some((start, end)) = season(rule, city.offset_min, y) {
                    for t in [start, end] {
                        if t == i64::MAX {
                            continue;
                        }
                        let before = effective_offset(city, t - 1).0 as i64;
                        let after = effective_offset(city, t).0 as i64;
                        if after > before && wall >= t + before * 60 && wall < t + after * 60 {
                            transition = Some(t);
                        }
                    }
                }
            }
            let transition = transition.unwrap_or_else(|| {
                let probe = wall - city.offset_min as i64 * 60 - 7200;
                next_transition(city, probe)
                    .map(|(t, _)| t)
                    .unwrap_or(wall - city.offset_min as i64 * 60)
            });
            Some(LocalResolution::Nonexistent(transition))
        }
    }
}

/// Offset in force just before a [`coverage_override`]
/// city's coverage instant (the DST or old standard offset
/// the abolition/change fell back from, or sprang forward
/// from for Caracas; Istanbul was already on +03 DST).
/// The wall-clock fold/gap at the coverage boundary is
/// invisible to the fixed-offset catalogue model, so the
/// checked resolver needs it explicitly.
fn pre_coverage_offset(city: &WorldCity) -> Option<i32> {
    Some(match city.name {
        "Montevideo" => -120,
        "Suva" => 780,
        "Apia" => 840,
        "Almaty" => 360,
        "Caracas" => -270,
        "Istanbul" => 180,
        "Moscow" => 240,
        "Tehran" => 270,
        "Baku" => 300,
        _ => return None,
    })
}

/// [`resolve_local`] with coverage honesty: None (the outer
/// Option) when the requested wall time is before the city's
/// modelled era, instead of silently resolving it at
/// standard time. Invalid fields also return None.
pub fn resolve_local_checked(
    city: &WorldCity,
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<LocalResolution> {
    let resolved = resolve_local(city, year, month, day, hour, minute, second)?;
    let approx = match resolved {
        LocalResolution::Unique(t) => t,
        LocalResolution::Ambiguous(a, _) => a,
        LocalResolution::Nonexistent(t) => t,
    };
    // A wall time near the year-9999 edge at a western
    // offset resolves past MAX_UNIX (into year 10000 UTC);
    // the checked resolver must not hand back instants
    // outside the supported range.
    let instants = match resolved {
        LocalResolution::Unique(t) | LocalResolution::Nonexistent(t) => [t, t],
        LocalResolution::Ambiguous(a, b) => [a, b],
    };
    if instants.iter().any(|t| !in_range(*t)) {
        return None;
    }
    let coverage = coverage_start_for_city(city);
    if approx < coverage {
        return None;
    }
    // A wall time inside the fold (or gap) created by the
    // offset change at the coverage instant itself also
    // occurred (or never occurred) before coverage: the
    // fixed-offset model reports its second occurrence as
    // Unique, which is not a checked answer.
    if let Some(before) = pre_coverage_offset(city) {
        let after = effective_offset(city, coverage).0;
        let wall = days_from_civil(year, month, day) * 86_400
            + hour as i64 * 3600
            + minute as i64 * 60
            + second as i64;
        let (lo, hi) = if before > after {
            (coverage + after as i64 * 60, coverage + before as i64 * 60)
        } else {
            (coverage + before as i64 * 60, coverage + after as i64 * 60)
        };
        if before != after && wall >= lo && wall < hi {
            return None;
        }
    }
    Some(resolved)
}

/// Minutes until the next DST transition, for "clocks go back
/// in 12 days" labels. None for no-DST cities.
pub fn minutes_until_transition(city: &WorldCity, unix: i64) -> Option<i64> {
    next_transition(city, unix).map(|(t, _)| (t - unix) / 60)
}

/// Overlap window (Unix start, end) on the UTC day containing
/// `day_unix` where every city in `cities` is inside local
/// business hours [start_hour, end_hour). Computed at 15-minute
/// resolution against DST-effective offsets, so a transition
/// day is handled by the offsets actually in force. Returns
/// the longest contiguous overlap, or None if there is none.
/// Honest limit: business hours are the caller's convention,
/// weekends/holidays are not modelled.
pub fn business_overlap(
    cities: &[&WorldCity],
    day_unix: i64,
    start_hour: u32,
    end_hour: u32,
) -> Option<(i64, i64)> {
    if cities.is_empty()
        || cities.len() > 64
        || start_hour >= end_hour
        || end_hour > 24
        || !in_range(day_unix)
        // Real zone offsets are quarter-hour multiples; a
        // forged +00:07 would make the 15-minute sampling
        // grid report a window running past local close.
        || cities
            .iter()
            .any(|c| !valid_std_offset(rule_for_city(c), c.offset_min) || c.offset_min % 15 != 0)
        // Before a city's modelled era the unchecked offset
        // is standard time presented as fact (London in
        // June 1950 was on BST); refuse the whole day.
        || cities.iter().any(|c| {
            analytics_coverage_start(c)
                .is_some_and(|start| day_unix.div_euclid(86_400) * 86_400 < start)
        })
    {
        return None;
    }
    let day_start = day_unix.div_euclid(86_400) * 86_400;
    let step = 900i64; // 15 minutes
    let mut best: Option<(i64, i64)> = None;
    let mut run_start: Option<i64> = None;
    for i in 0..=(86_400 / step) {
        let t = day_start + i * step;
        let ok = i < 86_400 / step
            && cities.iter().all(|city| {
                let (offset, _) = effective_offset(city, t);
                let hour = civil_from_unix(t, offset).hour;
                hour >= start_hour && hour < end_hour
            });
        match (ok, run_start) {
            (true, None) => run_start = Some(t),
            (false, Some(start)) => {
                if best.map(|(a, b)| t - start > b - a).unwrap_or(true) {
                    best = Some((start, t));
                }
                run_start = None;
            }
            _ => {}
        }
    }
    best
}

/// Cities sorted by effective offset at `unix` (west to east),
/// for a world list that stays ordered across DST changes.
pub fn cities_by_offset<'a>(cities: &[&'a WorldCity], unix: i64) -> Vec<&'a WorldCity> {
    // Bounded like business_overlap/conversion_table, and
    // coverage-honest: sorting pre-era or forged offsets
    // presented standard time as fact (proof 16). Empty
    // is the refusal, as in conversion_table.
    if cities.len() > 64
        || !in_range(unix)
        || cities
            .iter()
            .any(|c| effective_offset_checked(c, unix).is_none())
    {
        return Vec::new();
    }
    let mut out = cities.to_vec();
    out.sort_by_key(|c| effective_offset(c, unix).0);
    out
}

/// The next `count` DST transitions after `unix`, soonest
/// first: `(instant, dst_after)` pairs, strictly increasing.
/// `count` is capped at 24 (twelve years of twice-yearly
/// changes); no-DST/abolished cities and pre-era instants
/// yield whatever [`next_transition`] yields — possibly
/// fewer than `count`, possibly none — rather than invented
/// transitions.
pub fn next_transitions(city: &WorldCity, unix: i64, count: usize) -> Vec<(i64, bool)> {
    let count = count.min(24);
    let mut out = Vec::new();
    let mut cursor = unix;
    while out.len() < count {
        let Some((instant, after)) = next_transition(city, cursor) else {
            break;
        };
        if instant <= cursor {
            break; // defensive: transitions must move forward
        }
        out.push((instant, after));
        cursor = instant;
    }
    out
}

/// DST transitions in `(from_unix, to_unix]`, soonest first,
/// capped at 64 entries. An empty or reversed window yields
/// nothing. Same coverage honesty as [`next_transition`]: a
/// window starting before the modelled era reports no
/// transitions rather than guessing the pre-era ones.
/// [`transitions_between`] with refusal honesty: `None`
/// for a reversed/empty window, a window starting before
/// the modelled era or outside the supported range, a
/// forged city, or a window holding more than the
/// 64-entry cap — truncation, refusal and a checked
/// empty answer were indistinguishable (proof 17).
/// `Some([])` only for a covered window with no
/// transitions.
pub fn transitions_between_checked(
    city: &WorldCity,
    from_unix: i64,
    to_unix: i64,
) -> Option<Vec<(i64, bool)>> {
    if to_unix <= from_unix
        || !in_range(from_unix)
        || !in_range(to_unix)
        || effective_offset_checked(city, from_unix).is_none()
    {
        return None;
    }
    let mut out = Vec::new();
    let mut cursor = from_unix;
    loop {
        let Some((instant, after)) = next_transition(city, cursor) else {
            break;
        };
        if instant <= cursor || instant > to_unix {
            break;
        }
        if out.len() >= 64 {
            return None;
        }
        out.push((instant, after));
        cursor = instant;
    }
    Some(out)
}

pub fn transitions_between(city: &WorldCity, from_unix: i64, to_unix: i64) -> Vec<(i64, bool)> {
    let mut out = Vec::new();
    if to_unix <= from_unix {
        return out;
    }
    let mut cursor = from_unix;
    while out.len() < 64 {
        let Some((instant, after)) = next_transition(city, cursor) else {
            break;
        };
        if instant <= cursor || instant > to_unix {
            break;
        }
        out.push((instant, after));
        cursor = instant;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kyiv_asuncion_nuuk_against_tzdata() {
        // Transition instants cross-checked against the IANA
        // tz database (zdump, tzdata 2026e).
        let kyiv = city("Kyiv");
        assert_eq!(effective_offset(kyiv, utc(2026, 1, 15, 12)), (120, false));
        assert_eq!(effective_offset(kyiv, utc(2026, 7, 15, 12)), (180, true));
        // 2026: Sun 29 Mar 01:00 UTC on, Sun 25 Oct 01:00 UTC off.
        assert_eq!(effective_offset(kyiv, utc(2026, 3, 29, 0)).1, false);
        assert_eq!(effective_offset(kyiv, utc(2026, 3, 29, 1)).1, true);
        assert_eq!(effective_offset(kyiv, utc(2026, 10, 25, 0)).1, true);
        assert_eq!(effective_offset(kyiv, utc(2026, 10, 25, 1)).1, false);
        // 1996 start was 00:00 UTC (pre-era); checked refuses.
        assert_eq!(effective_offset_checked(kyiv, utc(1996, 6, 1, 12)), None);
        assert!(effective_offset_checked(kyiv, utc(1997, 6, 1, 12)).is_some());

        let asuncion = city("Asuncion");
        // Southern summer DST -03, winter -04, until 2024.
        assert_eq!(
            effective_offset(asuncion, utc(2023, 1, 15, 12)),
            (-180, true)
        );
        assert_eq!(
            effective_offset(asuncion, utc(2023, 7, 15, 12)),
            (-240, false)
        );
        // Final season: on Sun 1 Oct 2023 04:00 UTC, off
        // Sun 24 Mar 2024 03:00 UTC (fourth Sunday).
        assert_eq!(effective_offset(asuncion, utc(2023, 10, 1, 3)).1, false);
        assert_eq!(effective_offset(asuncion, utc(2023, 10, 1, 4)).1, true);
        assert_eq!(effective_offset(asuncion, utc(2024, 3, 24, 2)).1, true);
        assert_eq!(effective_offset(asuncion, utc(2024, 3, 24, 3)).1, false);
        // Permanent -03 from Sun 6 Oct 2024 04:00 UTC: offset
        // stays -180 in every later season, DST flag off, and
        // no further transition is invented.
        assert_eq!(
            effective_offset(asuncion, utc(2024, 10, 6, 3)),
            (-240, false)
        );
        assert_eq!(
            effective_offset(asuncion, utc(2024, 10, 6, 4)),
            (-180, false)
        );
        assert_eq!(
            effective_offset(asuncion, utc(2030, 7, 15, 12)),
            (-180, false)
        );
        assert_eq!(next_transition(asuncion, utc(2024, 10, 6, 4)), None);
        assert_eq!(
            next_transition(asuncion, utc(2024, 6, 1, 0)),
            Some((utc(2024, 10, 6, 4), false))
        );
        // The 2024 spring-forward gap (00:00-01:00 local on
        // 6 Oct) is nonexistent; a post-permanent wall time
        // resolves uniquely at -03.
        assert!(matches!(
            resolve_local(asuncion, 2024, 10, 6, 0, 30, 0),
            Some(LocalResolution::Nonexistent(_))
        ));
        assert_eq!(
            resolve_local(asuncion, 2030, 7, 15, 12, 0, 0),
            Some(LocalResolution::Unique(utc(2030, 7, 15, 15)))
        );
        // Pre-era (before the 2016 season) checked refuses.
        assert_eq!(
            effective_offset_checked(asuncion, utc(2015, 1, 15, 12)),
            None
        );

        let nuuk = city("Nuuk");
        // Standard -02 since 2023-03-26, DST -01 on EU
        // instants from 2024.
        assert_eq!(effective_offset(nuuk, utc(2023, 7, 15, 12)), (-120, false));
        assert_eq!(effective_offset(nuuk, utc(2026, 1, 15, 12)), (-120, false));
        assert_eq!(effective_offset(nuuk, utc(2026, 7, 15, 12)), (-60, true));
        assert_eq!(effective_offset(nuuk, utc(2026, 3, 29, 0)).1, false);
        assert_eq!(effective_offset(nuuk, utc(2026, 3, 29, 1)).1, true);
        assert_eq!(effective_offset(nuuk, utc(2026, 10, 25, 1)).1, false);
        // Before the 2023 standard-offset change the -03/-02
        // regime is outside coverage.
        assert_eq!(effective_offset_checked(nuuk, utc(2022, 7, 15, 12)), None);
        assert!(effective_offset_checked(nuuk, utc(2023, 7, 15, 12)).is_some());
    }

    #[test]
    fn transition_lists() {
        let london = city("London");
        let jan_2026 = utc(2026, 1, 15, 12);
        let next = next_transitions(london, jan_2026, 4);
        assert_eq!(next.len(), 4);
        // EU rule: last Sun of Mar / Oct, 01:00 UTC.
        assert_eq!(next[0], (utc(2026, 3, 29, 1), true));
        assert_eq!(next[1], (utc(2026, 10, 25, 1), false));
        assert_eq!(next[2], (utc(2027, 3, 28, 1), true));
        assert!(next.windows(2).all(|w| w[0].0 < w[1].0));
        // Cap and zero count.
        assert_eq!(next_transitions(london, jan_2026, usize::MAX).len(), 24);
        assert!(next_transitions(london, jan_2026, 0).is_empty());
        // No-DST city: empty, not invented transitions.
        assert!(next_transitions(city("Tokyo"), jan_2026, 4).is_empty());
        // Southern hemisphere alternates the other way round.
        let sydney = next_transitions(city("Sydney"), jan_2026, 2);
        assert_eq!(sydney.len(), 2);
        assert!(!sydney[0].1 && sydney[1].1, "{sydney:?}");

        // Window form: (from, to] — inclusive end, exclusive start.
        let window = transitions_between(london, jan_2026, utc(2026, 12, 31, 0));
        assert_eq!(window, next[..2].to_vec());
        assert_eq!(
            transitions_between(london, utc(2026, 3, 29, 1), utc(2026, 10, 25, 1)),
            vec![(utc(2026, 10, 25, 1), false)]
        );
        assert!(transitions_between(london, jan_2026, jan_2026).is_empty());
        assert!(transitions_between(london, utc(2027, 1, 1, 0), jan_2026).is_empty());
        assert!(transitions_between(city("Tokyo"), jan_2026, utc(2030, 1, 1, 0)).is_empty());
        // Pre-era start: honest empty rather than guessed history.
        assert!(transitions_between(london, utc(1980, 1, 1, 0), utc(2030, 1, 1, 0)).is_empty());
    }
    use crate::model::WORLD_CITIES;
    use crate::time::Civil;

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }
    fn utc(y: i64, m: u32, d: u32, h: u32) -> i64 {
        crate::time::unix_from_civil(
            &Civil {
                year: y,
                month: m,
                day: d,
                hour: h,
                minute: 0,
                second: 0,
                weekday: 0,
            },
            0,
        )
    }

    #[test]
    fn us_dst_2026() {
        let ny = city("New York");
        // Winter: EST (-5). Summer: EDT (-4).
        assert_eq!(effective_offset(ny, utc(2026, 1, 15, 12)), (-300, false));
        assert_eq!(effective_offset(ny, utc(2026, 7, 15, 12)), (-240, true));
        // 2026 spring forward: Sun 8 Mar 02:00 EST = 07:00 UTC.
        assert_eq!(effective_offset(ny, utc(2026, 3, 8, 6)).1, false);
        assert_eq!(effective_offset(ny, utc(2026, 3, 8, 7)).1, true);
        // Fall back: Sun 1 Nov 02:00 EDT = 06:00 UTC.
        assert_eq!(effective_offset(ny, utc(2026, 11, 1, 5)).1, true);
        assert_eq!(effective_offset(ny, utc(2026, 11, 1, 6)).1, false);
        // Honolulu never observes DST.
        assert_eq!(
            effective_offset(city("Honolulu"), utc(2026, 7, 15, 12)),
            (-600, false)
        );
    }

    #[test]
    fn eu_and_southern_hemisphere() {
        let london = city("London");
        assert_eq!(effective_offset(london, utc(2026, 1, 15, 12)), (0, false));
        assert_eq!(effective_offset(london, utc(2026, 7, 15, 12)), (60, true));
        // BST starts last Sun of Mar (29th) 01:00 UTC.
        assert_eq!(effective_offset(london, utc(2026, 3, 29, 0)).1, false);
        assert_eq!(effective_offset(london, utc(2026, 3, 29, 1)).1, true);
        assert_eq!(
            effective_offset(city("Berlin"), utc(2026, 7, 15, 12)),
            (120, true)
        );
        // Sydney: DST in January (+11), standard in July (+10).
        assert_eq!(
            effective_offset(city("Sydney"), utc(2026, 1, 15, 12)),
            (660, true)
        );
        assert_eq!(
            effective_offset(city("Sydney"), utc(2026, 7, 15, 12)),
            (600, false)
        );
        // Auckland: +13 in January, +12 in July.
        assert_eq!(
            effective_offset(city("Auckland"), utc(2026, 1, 15, 12)),
            (780, true)
        );
        assert_eq!(
            effective_offset(city("Auckland"), utc(2026, 7, 15, 12)),
            (720, false)
        );
        // No-DST cities stay fixed.
        assert_eq!(
            effective_offset(city("Mumbai"), utc(2026, 7, 15, 12)),
            (330, false)
        );
        assert_eq!(
            effective_offset(city("Sao Paulo"), utc(2026, 1, 15, 12)),
            (-180, false)
        );
    }

    #[test]
    fn next_transition_is_the_coming_change() {
        let ny = city("New York");
        let (when, after) = next_transition(ny, utc(2026, 1, 15, 12)).unwrap();
        assert!(after);
        assert_eq!(when, utc(2026, 3, 8, 7));
        let (when, after) = next_transition(ny, utc(2026, 7, 15, 12)).unwrap();
        assert!(!after);
        assert_eq!(when, utc(2026, 11, 1, 6));
        assert_eq!(next_transition(city("Tokyo"), utc(2026, 7, 15, 12)), None);
    }

    #[test]
    fn egypt_dst_2026() {
        let cairo = city("Cairo");
        // Winter +2, summer +3 (DST since 2023).
        assert_eq!(effective_offset(cairo, utc(2026, 1, 15, 12)), (120, false));
        assert_eq!(effective_offset(cairo, utc(2026, 7, 15, 12)), (180, true));
        // Starts last Fri of Apr 2026 (24th) 00:00 +2 = 23 Apr 22:00 UTC.
        assert_eq!(effective_offset(cairo, utc(2026, 4, 23, 21)).1, false);
        assert_eq!(effective_offset(cairo, utc(2026, 4, 23, 22)).1, true);
        // Ends last Thu of Oct 2026 (29th) 24:00 +3 = 29 Oct 21:00 UTC.
        assert_eq!(effective_offset(cairo, utc(2026, 10, 29, 20)).1, true);
        assert_eq!(effective_offset(cairo, utc(2026, 10, 29, 21)).1, false);
    }

    #[test]
    fn egypt_dst_edge_years() {
        let cairo = city("Cairo");
        // 2024: last Thursday of October is the 31st, so the
        // season end rolls into 1 Nov local daylight time;
        // 31 Oct 24:00 +3 = 31 Oct 21:00 UTC.
        assert_eq!(effective_offset(cairo, utc(2024, 10, 31, 20)), (180, true));
        assert_eq!(effective_offset(cairo, utc(2024, 10, 31, 21)), (120, false));
        // 2024 start: last Fri of Apr (26th) 00:00 +2 =
        // 25 Apr 22:00 UTC.
        assert_eq!(effective_offset(cairo, utc(2024, 4, 25, 21)).1, false);
        assert_eq!(effective_offset(cairo, utc(2024, 4, 25, 22)).1, true);
        // 2023, the first year of the reintroduced rule:
        // 28 Apr 00:00 +2 = 27 Apr 22:00 UTC start, and
        // 26 Oct 24:00 +3 = 26 Oct 21:00 UTC end.
        assert_eq!(effective_offset(cairo, utc(2023, 4, 27, 22)), (180, true));
        assert_eq!(effective_offset(cairo, utc(2023, 10, 26, 21)), (120, false));
        // Second precision at both 2026 boundaries: the
        // start instant is already DST, the end instant is
        // already standard time.
        assert_eq!(effective_offset(cairo, utc(2026, 4, 23, 22) - 1).1, false);
        assert_eq!(effective_offset(cairo, utc(2026, 4, 23, 22)).1, true);
        assert_eq!(effective_offset(cairo, utc(2026, 10, 29, 21) - 1).1, true);
        assert_eq!(effective_offset(cairo, utc(2026, 10, 29, 21)).1, false);
    }

    #[test]
    fn egypt_local_resolution() {
        let cairo = city("Cairo");
        // Ordinary summer time is unique (12:00 +3 = 09:00 UTC).
        match resolve_local(cairo, 2026, 7, 15, 12, 0, 0).unwrap() {
            LocalResolution::Unique(t) => assert_eq!(t, utc(2026, 7, 15, 9)),
            other => panic!("{other:?}"),
        }
        // 24 Apr 2026 00:30 never happens: clocks jump from
        // 00:00 +2 straight to 01:00 +3 that Friday.
        match resolve_local(cairo, 2026, 4, 24, 0, 30, 0).unwrap() {
            LocalResolution::Nonexistent(t) => assert_eq!(t, utc(2026, 4, 23, 22)),
            other => panic!("{other:?}"),
        }
        // 29 Oct 2026 23:30 happens twice (EEST then EET) as
        // clocks fall back at 24:00 daylight time.
        match resolve_local(cairo, 2026, 10, 29, 23, 30, 0).unwrap() {
            LocalResolution::Ambiguous(a, b) => {
                assert_eq!(a, utc(2026, 10, 29, 20) + 1800);
                assert_eq!(b - a, 3600);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn egypt_next_transition() {
        let cairo = city("Cairo");
        let (when, after) = next_transition(cairo, utc(2026, 1, 15, 12)).unwrap();
        assert!(after);
        assert_eq!(when, utc(2026, 4, 23, 22));
        let (when, after) = next_transition(cairo, utc(2026, 7, 15, 12)).unwrap();
        assert!(!after);
        assert_eq!(when, utc(2026, 10, 29, 21));
    }

    #[test]
    fn local_resolution_gap_and_repeat() {
        let ny = city("New York");
        // Ordinary time is unique.
        match resolve_local(ny, 2026, 7, 15, 12, 0, 0).unwrap() {
            LocalResolution::Unique(t) => assert_eq!(t, utc(2026, 7, 15, 16)),
            other => panic!("{other:?}"),
        }
        // 8 Mar 2026 02:30 never happens in New York.
        match resolve_local(ny, 2026, 3, 8, 2, 30, 0).unwrap() {
            LocalResolution::Nonexistent(t) => assert_eq!(t, utc(2026, 3, 8, 7)),
            other => panic!("{other:?}"),
        }
        // 1 Nov 2026 01:30 happens twice (EDT then EST).
        match resolve_local(ny, 2026, 11, 1, 1, 30, 0).unwrap() {
            LocalResolution::Ambiguous(a, b) => {
                assert_eq!(a, utc(2026, 11, 1, 5) + 1800);
                assert_eq!(b - a, 3600);
            }
            other => panic!("{other:?}"),
        }
        // No-DST city is always unique; invalid fields rejected.
        assert!(matches!(
            resolve_local(city("Tokyo"), 2026, 3, 8, 2, 30, 0),
            Some(LocalResolution::Unique(_))
        ));
        assert!(resolve_local(ny, 2026, 2, 30, 12, 0, 0).is_none());
        assert!(resolve_local(ny, 2026, 1, 1, 24, 0, 0).is_none());
    }

    #[test]
    fn business_overlap_and_ordering() {
        let ny = city("New York");
        let london = city("London");
        let tokyo = city("Tokyo");
        // NY + London 9-17 in January: 14:00-17:00 UTC.
        let (a, b) = business_overlap(&[ny, london], utc(2026, 1, 15, 0), 9, 17).unwrap();
        assert_eq!((a, b), (utc(2026, 1, 15, 14), utc(2026, 1, 15, 17)));
        // NY + Tokyo business hours never overlap on a UTC day.
        assert!(business_overlap(&[ny, tokyo], utc(2026, 1, 15, 0), 9, 17).is_none());
        // Summer DST shifts London: overlap starts 13:00 UTC.
        let (a, _) = business_overlap(&[ny, london], utc(2026, 7, 15, 0), 9, 17).unwrap();
        assert_eq!(a, utc(2026, 7, 15, 13));
        let ordered = cities_by_offset(&[tokyo, ny, london], utc(2026, 1, 15, 12));
        assert_eq!(
            ordered.iter().map(|c| c.name).collect::<Vec<_>>(),
            vec!["New York", "London", "Tokyo"]
        );
        assert!(minutes_until_transition(ny, utc(2026, 1, 15, 12)).unwrap() > 0);
        assert_eq!(minutes_until_transition(tokyo, utc(2026, 1, 15, 12)), None);
    }

    #[test]
    fn era_boundaries_match_tz_database() {
        // US/Canada pre-2007 dates: first Sunday of April to
        // last Sunday of October (2006: 2 Apr 07:00Z to
        // 29 Oct 06:00Z in New York).
        let ny = city("New York");
        assert_eq!(effective_offset(ny, utc(2006, 4, 2, 6)).1, false);
        assert_eq!(effective_offset(ny, utc(2006, 4, 2, 7)).1, true);
        assert_eq!(effective_offset(ny, utc(2006, 10, 29, 5)).1, true);
        assert_eq!(effective_offset(ny, utc(2006, 10, 29, 6)).1, false);
        assert_eq!(effective_offset(ny, utc(1987, 4, 5, 7)).1, true);
        // EU harmonised end date from 1996 (31 Mar / 27 Oct
        // 01:00Z for both London and Berlin).
        for name in ["London", "Berlin", "Paris"] {
            assert_eq!(effective_offset(city(name), utc(1996, 3, 31, 0)).1, false);
            assert_eq!(effective_offset(city(name), utc(1996, 3, 31, 1)).1, true);
            assert_eq!(effective_offset(city(name), utc(1996, 10, 27, 0)).1, true);
            assert_eq!(effective_offset(city(name), utc(1996, 10, 27, 1)).1, false);
        }
        // Sydney transition season: last-Sunday-October start
        // in 2007 (27 Oct 16:00Z), first-Sunday-April end in
        // 2008 (5 Apr 16:00Z); first-Sunday start from 2008.
        let sydney = city("Sydney");
        assert_eq!(effective_offset(sydney, utc(2007, 10, 27, 15)).1, false);
        assert_eq!(effective_offset(sydney, utc(2007, 10, 27, 16)).1, true);
        assert_eq!(effective_offset(sydney, utc(2008, 4, 5, 15)).1, true);
        assert_eq!(effective_offset(sydney, utc(2008, 4, 5, 16)).1, false);
        assert_eq!(effective_offset(sydney, utc(2008, 10, 4, 16)).1, true);
        // Auckland extended season from 2007 (29 Sep 14:00Z
        // to 5 Apr 2008 14:00Z).
        let auckland = city("Auckland");
        assert_eq!(effective_offset(auckland, utc(2007, 9, 29, 13)).1, false);
        assert_eq!(effective_offset(auckland, utc(2007, 9, 29, 14)).1, true);
        assert_eq!(effective_offset(auckland, utc(2008, 4, 5, 13)).1, true);
        assert_eq!(effective_offset(auckland, utc(2008, 4, 5, 14)).1, false);
    }

    #[test]
    fn abolished_dst_mexico_brazil_egypt() {
        // Mexico: final season 2022, standard time after.
        let mexico = city("Mexico City");
        assert_eq!(effective_offset(mexico, utc(2022, 4, 3, 7)), (-360, false));
        assert_eq!(effective_offset(mexico, utc(2022, 4, 3, 8)), (-300, true));
        assert_eq!(effective_offset(mexico, utc(2022, 10, 30, 6)).1, true);
        assert_eq!(effective_offset(mexico, utc(2022, 10, 30, 7)).1, false);
        assert_eq!(
            effective_offset(mexico, utc(2023, 7, 15, 12)),
            (-360, false)
        );
        assert_eq!(next_transition(mexico, utc(2023, 1, 15, 12)), None);
        // 2001 one-off: May-to-September season, so mid-April
        // 2001 was still standard time.
        assert_eq!(effective_offset(mexico, utc(2001, 4, 15, 12)).1, false);
        assert_eq!(effective_offset(mexico, utc(2001, 5, 6, 8)).1, true);
        assert_eq!(effective_offset(mexico, utc(2001, 9, 30, 6)).1, true);
        assert_eq!(effective_offset(mexico, utc(2001, 9, 30, 7)).1, false);
        // Brazil: 2017 October start, 2018 November start,
        // final end 17 Feb 2019 02:00Z, abolished after.
        let sao_paulo = city("Sao Paulo");
        assert_eq!(effective_offset(sao_paulo, utc(2017, 10, 15, 2)).1, false);
        assert_eq!(effective_offset(sao_paulo, utc(2017, 10, 15, 3)).1, true);
        assert_eq!(effective_offset(sao_paulo, utc(2018, 2, 18, 1)).1, true);
        assert_eq!(effective_offset(sao_paulo, utc(2018, 2, 18, 2)).1, false);
        assert_eq!(effective_offset(sao_paulo, utc(2018, 10, 21, 12)).1, false);
        assert_eq!(
            effective_offset(sao_paulo, utc(2018, 11, 4, 3)),
            (-120, true)
        );
        assert_eq!(effective_offset(sao_paulo, utc(2019, 2, 17, 1)).1, true);
        assert_eq!(effective_offset(sao_paulo, utc(2019, 2, 17, 2)).1, false);
        assert_eq!(
            effective_offset(sao_paulo, utc(2019, 12, 15, 12)),
            (-180, false)
        );
        assert_eq!(next_transition(sao_paulo, utc(2019, 3, 1, 12)), None);
        // Egypt abolition gap: standard time, and the next
        // transition search crosses the gap to 2023.
        let cairo = city("Cairo");
        assert_eq!(effective_offset(cairo, utc(2020, 7, 15, 12)), (120, false));
        assert_eq!(
            next_transition(cairo, utc(2020, 1, 15, 12)),
            Some((utc(2023, 4, 27, 22), true))
        );
    }

    #[test]
    fn checked_coverage_is_honest() {
        // Before the modelled era: no answer, not a guess.
        assert_eq!(
            effective_offset_checked(city("New York"), utc(1986, 7, 15, 12)),
            None
        );
        assert_eq!(
            effective_offset_checked(city("New York"), utc(1987, 7, 15, 12)),
            Some((-240, true))
        );
        assert_eq!(
            effective_offset_checked(city("Berlin"), utc(1995, 7, 15, 12)),
            None
        );
        assert_eq!(
            effective_offset_checked(city("Sydney"), utc(2007, 7, 15, 12)),
            None
        );
        assert_eq!(
            effective_offset_checked(city("Cairo"), utc(2014, 7, 15, 12)),
            None
        );
        assert_eq!(
            effective_offset_checked(city("Cairo"), utc(2020, 7, 15, 12)),
            Some((120, false))
        );
        assert_eq!(
            effective_offset_checked(city("Mexico City"), utc(2023, 7, 15, 12)),
            Some((-360, false))
        );
        // Perth observed DST in the 2006..2009 trial, so the
        // no-DST answer is only claimed from 2010.
        assert_eq!(
            effective_offset_checked(city("Perth"), utc(2007, 1, 15, 12)),
            None
        );
        assert_eq!(
            effective_offset_checked(city("Perth"), utc(2026, 1, 15, 12)),
            Some((480, false))
        );
        assert_eq!(
            is_dst_checked(DstRule::Us, -300, utc(1980, 7, 15, 12)),
            None
        );
        // Checked local resolution refuses pre-era wall times.
        assert!(resolve_local_checked(city("New York"), 1980, 7, 15, 12, 0, 0).is_none());
        assert!(resolve_local_checked(city("New York"), 2026, 7, 15, 12, 0, 0).is_some());
        // Next transition before coverage is unknown, not the
        // first modelled transition.
        assert_eq!(
            next_transition(city("New York"), utc(1980, 1, 15, 12)),
            None
        );
    }

    #[test]
    fn southern_and_eu_local_resolution() {
        // Sydney springs forward 4 Oct 2026 02:00 AEST
        // (3 Oct 16:00Z): 02:30 never happens; falls back
        // 5 Apr 2026 03:00 AEDT: 02:30 happens twice.
        let sydney = city("Sydney");
        match resolve_local(sydney, 2026, 10, 4, 2, 30, 0).unwrap() {
            LocalResolution::Nonexistent(t) => assert_eq!(t, utc(2026, 10, 3, 16)),
            other => panic!("{other:?}"),
        }
        match resolve_local(sydney, 2026, 4, 5, 2, 30, 0).unwrap() {
            LocalResolution::Ambiguous(a, b) => {
                assert_eq!(a, utc(2026, 4, 4, 15) + 1800);
                assert_eq!(b - a, 3600);
            }
            other => panic!("{other:?}"),
        }
        // Auckland: gap 27 Sep 2026 02:30, repeat 5 Apr 2026.
        let auckland = city("Auckland");
        match resolve_local(auckland, 2026, 9, 27, 2, 30, 0).unwrap() {
            LocalResolution::Nonexistent(t) => assert_eq!(t, utc(2026, 9, 26, 14)),
            other => panic!("{other:?}"),
        }
        match resolve_local(auckland, 2026, 4, 5, 2, 30, 0).unwrap() {
            LocalResolution::Ambiguous(a, b) => {
                assert_eq!(a, utc(2026, 4, 4, 13) + 1800);
                assert_eq!(b - a, 3600);
            }
            other => panic!("{other:?}"),
        }
        // Berlin gap/repeat are 02:30; London's are 01:30,
        // both at the shared 01:00Z transition.
        match resolve_local(city("Berlin"), 2026, 3, 29, 2, 30, 0).unwrap() {
            LocalResolution::Nonexistent(t) => assert_eq!(t, utc(2026, 3, 29, 1)),
            other => panic!("{other:?}"),
        }
        match resolve_local(city("Berlin"), 2026, 10, 25, 2, 30, 0).unwrap() {
            LocalResolution::Ambiguous(a, b) => {
                assert_eq!(a, utc(2026, 10, 25, 0) + 1800);
                assert_eq!(b - a, 3600);
            }
            other => panic!("{other:?}"),
        }
        match resolve_local(city("London"), 2026, 3, 29, 1, 30, 0).unwrap() {
            LocalResolution::Nonexistent(t) => assert_eq!(t, utc(2026, 3, 29, 1)),
            other => panic!("{other:?}"),
        }
        match resolve_local(city("London"), 2026, 10, 25, 1, 30, 0).unwrap() {
            LocalResolution::Ambiguous(a, b) => {
                assert_eq!(a, utc(2026, 10, 25, 0) + 1800);
                assert_eq!(b - a, 3600);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn extremes_do_not_overflow() {
        let ny = city("New York");
        assert!(!is_dst(DstRule::Us, -300, i64::MAX));
        assert!(!is_dst(DstRule::Us, -300, i64::MIN));
        assert_eq!(is_dst_checked(DstRule::Us, -300, i64::MAX), None);
        assert_eq!(next_transition(ny, i64::MAX), None);
        assert_eq!(next_transition(ny, i64::MIN), None);
        assert_eq!(minutes_until_transition(ny, i64::MAX), None);
        assert!(resolve_local(ny, 10_000, 1, 1, 12, 0, 0).is_none());
        assert!(resolve_local(ny, -1, 1, 1, 12, 0, 0).is_none());
        assert!(business_overlap(&[ny], i64::MAX, 9, 17).is_none());
        // At the exact transition instant the *next* change
        // is the following one; minutes are exact.
        assert_eq!(
            next_transition(ny, utc(2026, 3, 8, 7)),
            Some((utc(2026, 11, 1, 6), false))
        );
        assert_eq!(minutes_until_transition(ny, utc(2026, 3, 8, 6)), Some(60));
    }

    #[test]
    fn business_overlap_half_hour_and_transition_day() {
        // Mumbai (+5:30) 9-17 IST is 03:30-11:30Z; with
        // London in January the overlap is 09:00-11:30Z.
        let (a, b) = business_overlap(
            &[city("Mumbai"), city("London")],
            utc(2026, 1, 15, 0),
            9,
            17,
        )
        .unwrap();
        assert_eq!((a, b), (utc(2026, 1, 15, 9), utc(2026, 1, 15, 11) + 1800));
        // US spring-forward day (8 Mar 2026): New York is on
        // EDT while London is still GMT, so 9-17 overlap is
        // 13:00-17:00Z, an hour earlier than in January.
        let (a, b) = business_overlap(
            &[city("New York"), city("London")],
            utc(2026, 3, 8, 0),
            9,
            17,
        )
        .unwrap();
        assert_eq!((a, b), (utc(2026, 3, 8, 13), utc(2026, 3, 8, 17)));
    }
    #[test]
    fn israel_chile_cuba_rules() {
        // Jerusalem 2026: DST Fri 27 Mar 02:00 IST (00:00Z)
        // to Sun 25 Oct 02:00 IDT (23:00Z 24 Oct).
        let j = city("Jerusalem");
        assert_eq!(effective_offset(j, utc(2026, 3, 26, 12)), (120, false));
        assert_eq!(effective_offset(j, utc(2026, 3, 27, 1)), (180, true));
        assert_eq!(effective_offset(j, utc(2026, 10, 24, 12)), (180, true));
        assert_eq!(effective_offset(j, utc(2026, 10, 25, 12)), (120, false));
        // Santiago 2026: DST from Sun 6 Sep 00:00 -04 (04:00Z),
        // ends Sun 5 Apr 2026 00:00 -03 (03:00Z) for the
        // 2025 season; modelled seasons start 2020.
        let st = city("Santiago");
        assert_eq!(effective_offset(st, utc(2026, 1, 15, 12)), (-180, true));
        assert_eq!(effective_offset(st, utc(2026, 6, 15, 12)), (-240, false));
        assert_eq!(effective_offset(st, utc(2026, 9, 7, 12)), (-180, true));
        // Havana 2026: DST Sun 8 Mar 00:00 -05 to Sun 1 Nov
        // 01:00 -04.
        let h = city("Havana");
        assert_eq!(effective_offset(h, utc(2026, 1, 15, 12)), (-300, false));
        assert_eq!(effective_offset(h, utc(2026, 6, 15, 12)), (-240, true));
        assert_eq!(effective_offset(h, utc(2026, 11, 2, 12)), (-300, false));
    }

    #[test]
    fn expanded_catalogue_rules() {
        // No-DST jurisdictions inside DST countries stay put
        // in July while neighbours spring forward.
        for (name, off) in [
            ("Phoenix", -420),
            ("Regina", -360),
            ("Brisbane", 600),
            ("Perth", 480),
        ] {
            assert_eq!(
                effective_offset(city(name), utc(2026, 7, 15, 12)),
                (off, false),
                "{name} july"
            );
            assert_eq!(
                effective_offset(city(name), utc(2026, 1, 15, 12)),
                (off, false),
                "{name} jan"
            );
        }
        // Denver (same standard offset as Phoenix) does move.
        assert_eq!(
            effective_offset(city("Denver"), utc(2026, 7, 15, 12)),
            (-360, true)
        );
        // Adelaide half-hour DST; Hobart like Sydney.
        assert_eq!(
            effective_offset(city("Adelaide"), utc(2026, 1, 15, 12)),
            (630, true)
        );
        assert_eq!(
            effective_offset(city("Adelaide"), utc(2026, 6, 15, 12)),
            (570, false)
        );
        assert_eq!(
            effective_offset(city("Hobart"), utc(2026, 1, 15, 12)),
            (660, true)
        );
        // St. John's half-hour US/Canada rule.
        assert_eq!(
            effective_offset(city("St. John's"), utc(2026, 1, 15, 12)),
            (-210, false)
        );
        assert_eq!(
            effective_offset(city("St. John's"), utc(2026, 7, 15, 12)),
            (-150, true)
        );
        // EU family incl. Azores (-1/+0) and Athens (+2/+3).
        assert_eq!(
            effective_offset(city("Azores"), utc(2026, 7, 15, 12)),
            (0, true)
        );
        assert_eq!(
            effective_offset(city("Athens"), utc(2026, 7, 15, 12)),
            (180, true)
        );
        assert_eq!(
            effective_offset(city("Dublin"), utc(2026, 1, 15, 12)),
            (0, false)
        );
        // Wellington follows Auckland.
        assert_eq!(
            effective_offset(city("Wellington"), utc(2026, 1, 15, 12)),
            (780, true)
        );
        // Istanbul permanent +3, Moscow +3, Tehran +3:30 fixed.
        assert_eq!(
            effective_offset(city("Istanbul"), utc(2026, 7, 15, 12)),
            (180, false)
        );
        assert_eq!(
            effective_offset(city("Tehran"), utc(2026, 7, 15, 12)),
            (210, false)
        );
    }
}

// ---------- Leap-3: meeting finder + conversion table ----------

/// First business-hours overlap (see [`business_overlap`])
/// that has not yet ended, scanning UTC days from the day
/// containing `from_unix` up to `days_ahead` days (clamped
/// 1..=31). The returned window is the full overlap, which
/// may already be in progress at `from_unix`. `None` when no
/// day in range overlaps — e.g. New York + Tokyo 9-17 never
/// does, however far ahead you look.
pub fn next_business_overlap(
    cities: &[&WorldCity],
    from_unix: i64,
    days_ahead: u32,
    start_hour: u32,
    end_hour: u32,
) -> Option<(i64, i64)> {
    if cities.is_empty() || !in_range(from_unix) || !(1..=31).contains(&days_ahead) {
        return None;
    }
    let first_day = from_unix.div_euclid(86_400) * 86_400;
    for ahead in 0..days_ahead as i64 {
        let day = first_day.checked_add(ahead * 86_400)?;
        if let Some((start, end)) = business_overlap(cities, day, start_hour, end_hour) {
            if end > from_unix {
                return Some((start, end));
            }
        }
    }
    None
}

/// One row of a conversion table: a UTC hour and what the
/// clock reads in each city then. `day_shift` is -1/0/+1
/// relative to the UTC date (the date line made visible).
#[derive(Clone, Debug, PartialEq)]
pub struct ConversionRow {
    pub utc_hour: u32,
    /// `(city name, local hour, local minute, day shift)` in
    /// the order the cities were passed in.
    pub local: Vec<(&'static str, u32, u32, i32)>,
}

/// Hour-by-hour conversion table for the UTC day containing
/// `day_unix`: 24 rows, effective offsets (DST applied) at
/// each hour, so a transition day shows the jump. Empty for
/// no cities or an out-of-range instant.
pub fn conversion_table(cities: &[&WorldCity], day_unix: i64) -> Vec<ConversionRow> {
    // Same 64-city bound as `business_overlap`: without it
    // a hostile slice forces 24 rows of unbounded width,
    // and a forged offset produced day shifts far outside
    // the documented -1..=1.
    if cities.is_empty()
        || cities.len() > 64
        || !in_range(day_unix)
        || cities
            .iter()
            .any(|c| !valid_std_offset(rule_for_city(c), c.offset_min))
        // Same pre-coverage honesty as `business_overlap`.
        || cities.iter().any(|c| {
            analytics_coverage_start(c)
                .is_some_and(|start| day_unix.div_euclid(86_400) * 86_400 < start)
        })
    {
        return Vec::new();
    }
    let day_start = day_unix.div_euclid(86_400) * 86_400;
    (0..24u32)
        .map(|utc_hour| {
            let t = day_start + utc_hour as i64 * 3600;
            ConversionRow {
                utc_hour,
                local: cities
                    .iter()
                    .map(|city| {
                        let (offset, _) = effective_offset(city, t);
                        let local = civil_from_unix(t, offset);
                        let local_day = t.saturating_add(offset as i64 * 60).div_euclid(86_400);
                        let day_shift = (local_day - day_start.div_euclid(86_400)) as i32;
                        (city.name, local.hour, local.minute, day_shift)
                    })
                    .collect(),
            }
        })
        .collect()
}

/// Effective offset difference `b - a` in minutes at `unix`
/// (positive: `b` is ahead). DST-aware, so the answer can
/// change across the year for the same pair.
pub fn offset_difference_min(a: &WorldCity, b: &WorldCity, unix: i64) -> i32 {
    effective_offset(b, unix)
        .0
        .saturating_sub(effective_offset(a, unix).0)
}

/// [`offset_difference_min`] with coverage honesty:
/// `None` pre-era or for a forged city, instead of
/// standard time presented as fact (proof 17).
pub fn offset_difference_min_checked(a: &WorldCity, b: &WorldCity, unix: i64) -> Option<i32> {
    let (off_a, _) = effective_offset_checked(a, unix)?;
    let (off_b, _) = effective_offset_checked(b, unix)?;
    Some(off_b.saturating_sub(off_a))
}

/// `Tokyo is 14h ahead of New York`: the label names `b`
/// relative to `a`. Same-offset pairs read `X and Y show the
/// same time`. Half/quarter hours are spelled out (`5h 30m`).
pub fn offset_difference_label(a: &WorldCity, b: &WorldCity, unix: i64) -> String {
    if !valid_std_offset(rule_for_city(a), a.offset_min)
        || !valid_std_offset(rule_for_city(b), b.offset_min)
        // Pre-coverage offsets are standard time presented
        // as fact; label them unknown (proof 16).
        || effective_offset_checked(a, unix).is_none()
        || effective_offset_checked(b, unix).is_none()
    {
        return format!(
            "{} and {} have an unknown offset difference",
            a.name, b.name
        );
    }
    let diff = offset_difference_min(a, b, unix);
    if diff == 0 {
        return format!("{} and {} show the same time", a.name, b.name);
    }
    let abs = diff.unsigned_abs();
    let span = if abs % 60 == 0 {
        format!("{}h", abs / 60)
    } else if abs < 60 {
        format!("{abs}m")
    } else {
        format!("{}h {:02}m", abs / 60, abs % 60)
    };
    let direction = if diff > 0 { "ahead of" } else { "behind" };
    format!("{} is {span} {direction} {}", b.name, a.name)
}

#[cfg(test)]
mod leap3_tests {
    use super::*;
    use crate::model::WORLD_CITIES;

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }

    fn utc(y: i64, m: u32, d: u32, h: u32) -> i64 {
        days_from_civil(y, m, d) * 86_400 + h as i64 * 3600
    }

    #[test]
    fn next_overlap_scans_ahead_and_skips_ended_windows() {
        let ny = city("New York");
        let london = city("London");
        // Before today's window: today 14:00-17:00 UTC (January).
        assert_eq!(
            next_business_overlap(&[ny, london], utc(2026, 1, 15, 9), 7, 9, 17),
            Some((utc(2026, 1, 15, 14), utc(2026, 1, 15, 17)))
        );
        // Inside the window: the in-progress window is returned.
        assert_eq!(
            next_business_overlap(&[ny, london], utc(2026, 1, 15, 15), 7, 9, 17),
            Some((utc(2026, 1, 15, 14), utc(2026, 1, 15, 17)))
        );
        // After it ended: tomorrow's window.
        assert_eq!(
            next_business_overlap(&[ny, london], utc(2026, 1, 15, 18), 7, 9, 17),
            Some((utc(2026, 1, 16, 14), utc(2026, 1, 16, 17)))
        );
        // NY + Tokyo never overlaps, even a month out; empty
        // city list and inverted hours find nothing.
        let tokyo = city("Tokyo");
        assert_eq!(
            next_business_overlap(&[ny, tokyo], utc(2026, 1, 15, 0), 31, 9, 17),
            None
        );
        assert_eq!(
            next_business_overlap(&[], utc(2026, 1, 15, 0), 7, 9, 17),
            None
        );
        assert_eq!(
            next_business_overlap(&[ny], utc(2026, 1, 15, 0), 7, 17, 9),
            None
        );
    }

    #[test]
    fn conversion_table_shows_offsets_and_date_line() {
        let ny = city("New York");
        let tokyo = city("Tokyo");
        let table = conversion_table(&[ny, tokyo], utc(2026, 1, 15, 12));
        assert_eq!(table.len(), 24);
        // 00:00 UTC = 19:00 previous day in NY, 09:00 in Tokyo.
        assert_eq!(table[0].local[0], ("New York", 19, 0, -1));
        assert_eq!(table[0].local[1], ("Tokyo", 9, 0, 0));
        // 15:00 UTC = 10:00 NY, 00:00 next day in Tokyo.
        assert_eq!(table[15].local[0], ("New York", 10, 0, 0));
        assert_eq!(table[15].local[1], ("Tokyo", 0, 0, 1));
        assert!(conversion_table(&[], utc(2026, 1, 15, 0)).is_empty());
        // Half-hour city keeps its minutes.
        let mumbai = city("Mumbai");
        let table = conversion_table(&[mumbai], utc(2026, 1, 15, 0));
        assert_eq!(table[0].local[0], ("Mumbai", 5, 30, 0));
    }

    #[test]
    fn offset_difference_labels() {
        let ny = city("New York");
        let tokyo = city("Tokyo");
        let london = city("London");
        assert_eq!(offset_difference_min(ny, tokyo, utc(2026, 1, 15, 12)), 840);
        assert_eq!(
            offset_difference_label(ny, tokyo, utc(2026, 1, 15, 12)),
            "Tokyo is 14h ahead of New York"
        );
        assert_eq!(
            offset_difference_label(london, ny, utc(2026, 1, 15, 12)),
            "New York is 5h behind London"
        );
        // DST changes the gap: in July London is on BST.
        assert_eq!(offset_difference_min(ny, london, utc(2026, 7, 15, 12)), 300);
        let mumbai = city("Mumbai");
        assert_eq!(
            offset_difference_label(london, mumbai, utc(2026, 1, 15, 12)),
            "Mumbai is 5h 30m ahead of London"
        );
        assert_eq!(
            offset_difference_label(ny, ny, utc(2026, 1, 15, 12)),
            "New York and New York show the same time"
        );
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;
    use crate::model::WORLD_CITIES;
    use crate::time::{civil_from_unix, Civil};

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }
    fn utc(y: i64, m: u32, d: u32, h: u32) -> i64 {
        crate::time::unix_from_civil(
            &Civil {
                year: y,
                month: m,
                day: d,
                hour: h,
                minute: 0,
                second: 0,
                weekday: 0,
            },
            0,
        )
    }
    /// Deterministic LCG so the corpus is seeded, not flaky.
    fn seeded(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *seed >> 33
    }

    #[test]
    fn proof_hostile_std_offset_never_overflows() {
        let t = utc(2026, 7, 15, 12);
        for std_min in [i32::MIN, i32::MAX, -10_000, 10_000, 841, -721] {
            assert!(!is_dst(DstRule::Us, std_min, t), "{std_min}");
            assert_eq!(is_dst_checked(DstRule::Us, std_min, t), None, "{std_min}");
        }
        // A hand-built city with a hostile offset: no panic in
        // any helper, and local resolution refuses it.
        let hostile = WorldCity {
            name: "New York",
            country: "X",
            offset_min: i32::MAX,
            lat_deg: 0.0,
            lon_deg: 0.0,
            aliases: "",
        };
        assert_eq!(effective_offset(&hostile, t), (i32::MAX, false));
        assert_eq!(resolve_local(&hostile, 2026, 7, 15, 12, 0, 0), None);
        let hostile2 = WorldCity {
            offset_min: i32::MIN,
            ..hostile
        };
        let _ = offset_difference_min(&hostile, &hostile2, t);
        let _ = offset_difference_label(&hostile, &hostile2, t);
        let _ = business_overlap(&[&hostile], t, 9, 17);
        let _ = conversion_table(&[&hostile], t);
        assert_eq!(next_transition(&hostile, t), None);
    }

    #[test]
    fn proof_checked_coverage_refuses_late_abolitions() {
        // Cities whose current fixed offset was NOT in force in
        // 2010..2024 (late DST abolitions / standard-offset
        // changes, zdump-verified): checked answers must refuse
        // the earlier regime instead of claiming standard time.
        for (name, y, m, d) in [
            ("Montevideo", 2014, 12, 15), // DST -02 until Mar 2015
            ("Suva", 2020, 12, 25),       // DST +13 until Jan 2021
            ("Apia", 2020, 12, 15),       // DST +14 until Apr 2021
            ("Almaty", 2023, 6, 15),      // +06 until Feb 2024
            ("Caracas", 2015, 6, 15),     // -04:30 until May 2016
            ("Istanbul", 2016, 6, 15),    // DST flag until Sep 2016
            ("Moscow", 2014, 6, 15),      // +04 until Oct 2014
            ("Tehran", 2022, 6, 15),      // DST +04:30 until Sep 2022
            ("Baku", 2015, 6, 15),        // DST +05 until Oct 2015
        ] {
            assert_eq!(
                effective_offset_checked(city(name), utc(y, m, d, 12)),
                None,
                "{name} {y}-{m}-{d}"
            );
            // And the current regime answers.
            assert!(
                effective_offset_checked(city(name), utc(2026, 6, 15, 12)).is_some(),
                "{name}"
            );
        }
    }

    #[test]
    fn proof_first_season_gap_transition_is_exact() {
        // Sydney's first modelled season starts 2007-10-28
        // 02:00 AEST = 2007-10-27T16:00Z; the gap resolution
        // must name that instant, not wall-minus-offset.
        match resolve_local(city("Sydney"), 2007, 10, 28, 2, 30, 0).unwrap() {
            LocalResolution::Nonexistent(t) => assert_eq!(t, utc(2007, 10, 27, 16)),
            other => panic!("{other:?}"),
        }
        // Asuncion's first modelled season: 2016-10-02 00:00
        // -04 = 04:00Z, gap 00:00..01:00 local.
        match resolve_local(city("Asuncion"), 2016, 10, 2, 0, 30, 0).unwrap() {
            LocalResolution::Nonexistent(t) => assert_eq!(t, utc(2016, 10, 2, 4)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn proof_kyiv_asuncion_nuuk_gap_and_fold() {
        // Kyiv: gap 03:00..04:00 on 29 Mar 2026, fold
        // 03:00..04:00 on 25 Oct 2026 (EU instants, +02/+03).
        match resolve_local(city("Kyiv"), 2026, 3, 29, 3, 30, 0).unwrap() {
            LocalResolution::Nonexistent(t) => assert_eq!(t, utc(2026, 3, 29, 1)),
            other => panic!("{other:?}"),
        }
        match resolve_local(city("Kyiv"), 2026, 10, 25, 3, 30, 0).unwrap() {
            LocalResolution::Ambiguous(a, b) => {
                assert_eq!(
                    (a, b),
                    (utc(2026, 10, 25, 0) + 1800, utc(2026, 10, 25, 1) + 1800)
                );
            }
            other => panic!("{other:?}"),
        }
        // Asuncion final fold: 23:30 on 23 Mar 2024 twice;
        // permanent-offset gap 00:30 on 6 Oct 2024 never.
        match resolve_local(city("Asuncion"), 2024, 3, 23, 23, 30, 0).unwrap() {
            LocalResolution::Ambiguous(a, b) => assert_eq!(b - a, 3600),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            resolve_local(city("Asuncion"), 2024, 10, 6, 0, 30, 0),
            Some(LocalResolution::Nonexistent(t)) if t == utc(2024, 10, 6, 4)
        ));
        // Nuuk: gap is 23:00..24:00 on 28 Mar 2026 (01:00Z
        // transition at -02), fold 23:00..24:00 on 24 Oct.
        match resolve_local(city("Nuuk"), 2026, 3, 28, 23, 30, 0).unwrap() {
            LocalResolution::Nonexistent(t) => assert_eq!(t, utc(2026, 3, 29, 1)),
            other => panic!("{other:?}"),
        }
        match resolve_local(city("Nuuk"), 2026, 10, 24, 23, 30, 0).unwrap() {
            LocalResolution::Ambiguous(a, b) => {
                assert_eq!(
                    (a, b),
                    (utc(2026, 10, 25, 0) + 1800, utc(2026, 10, 25, 1) + 1800)
                );
            }
            other => panic!("{other:?}"),
        }
        // Checked resolution refuses pre-era wall times for all
        // three single-pass cities.
        assert!(resolve_local_checked(city("Kyiv"), 1996, 7, 15, 12, 0, 0).is_none());
        assert!(resolve_local_checked(city("Asuncion"), 2015, 7, 15, 12, 0, 0).is_none());
        assert!(resolve_local_checked(city("Nuuk"), 2022, 7, 15, 12, 0, 0).is_none());
        assert!(resolve_local_checked(city("Nuuk"), 2023, 3, 25, 22, 30, 0).is_none());
    }

    #[test]
    fn proof_seeded_invariants_all_cities() {
        let mut seed = 0xC0FF_EE12_3456_789Au64;
        for c in WORLD_CITIES {
            // Sampled instants: offset is std or std+60 (or the
            // Paraguay permanent -180), flag agrees.
            for _ in 0..40 {
                let year = 1997 + (seeded(&mut seed) % 60) as i64;
                let t = utc(year, 1 + (seeded(&mut seed) % 12) as u32, 15, 12);
                let (off, dst) = effective_offset(c, t);
                if c.name == "Asuncion" && t >= utc(2024, 10, 6, 4) {
                    assert_eq!((off, dst), (-180, false));
                } else {
                    assert_eq!(
                        off,
                        c.offset_min + if dst { 60 } else { 0 },
                        "{} {t}",
                        c.name
                    );
                }
                if let Some((next, after)) = next_transition(c, t) {
                    assert!(next > t, "{} {t}", c.name);
                    assert_eq!(effective_offset(c, next).1, after, "{} {next}", c.name);
                    assert_ne!(effective_offset(c, next - 1).1, after, "{} {next}", c.name);
                    assert_eq!(next_transition(c, next - 1).map(|(n, _)| n), Some(next));
                }
            }
            // Transitions strictly increase and alternate, with
            // the single Paraguay permanent-adoption exception.
            let trans = next_transitions(c, utc(2026, 1, 1, 0), 24);
            assert!(trans.windows(2).all(|w| w[0].0 < w[1].0), "{}", c.name);
            if c.name != "Asuncion" {
                assert!(trans.windows(2).all(|w| w[0].1 != w[1].1), "{}", c.name);
            }
            // Sampled wall times resolve consistently: every
            // returned instant reads back as the requested wall
            // time (gap instants read as the first valid time).
            for _ in 0..30 {
                let year = 2024 + (seeded(&mut seed) % 8) as i64;
                let month = 1 + (seeded(&mut seed) % 12) as u32;
                let day = 1 + (seeded(&mut seed) % 28) as u32;
                let hour = (seeded(&mut seed) % 24) as u32;
                let minute = (seeded(&mut seed) % 60) as u32;
                let Some(res) = resolve_local(c, year, month, day, hour, minute, 0) else {
                    panic!("{} {year}-{month}-{day}", c.name);
                };
                let check = |t: i64| {
                    let (off, _) = effective_offset(c, t);
                    let local = civil_from_unix(t, off);
                    (local.year, local.month, local.day, local.hour, local.minute)
                };
                match res {
                    LocalResolution::Unique(t) => {
                        assert_eq!(check(t), (year, month, day, hour, minute), "{}", c.name)
                    }
                    LocalResolution::Ambiguous(a, b) => {
                        assert_eq!(b - a, 3600, "{}", c.name);
                        assert_eq!(check(a), (year, month, day, hour, minute), "{}", c.name);
                        assert_eq!(check(b), (year, month, day, hour, minute), "{}", c.name);
                    }
                    LocalResolution::Nonexistent(t) => {
                        // First valid instant: one second earlier
                        // is before the requested wall time.
                        assert!(check(t) > (year, month, day, hour, minute), "{}", c.name);
                    }
                }
            }
        }
        // Extremes never panic and refuse honestly.
        for c in WORLD_CITIES {
            for t in [i64::MIN, i64::MIN + 1, -1, 0, i64::MAX - 1, i64::MAX] {
                let _ = effective_offset(c, t);
                assert_eq!(
                    effective_offset_checked(c, t).is_some(),
                    (MIN_UNIX..=MAX_UNIX).contains(&t) && effective_offset_checked(c, t).is_some()
                );
                let _ = next_transition(c, t);
                let _ = minutes_until_transition(c, t);
                let _ = business_overlap(&[c], t, 9, 17);
                assert!(transitions_between(c, t, i64::MAX).len() <= 64);
                assert!(next_transitions(c, t, usize::MAX).len() <= 24);
            }
        }
    }
}
