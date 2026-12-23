//! Leap-17 depth: longwave radio time signals (DCF77,
//! WWVB and JJY minute-frame encode/decode with BCD fields
//! and parity/marker validation — earlier leaps did NTP
//! wire packets and NMEA, not broadcast time codes);
//! distributed logical clocks (Lamport timestamps, vector
//! clocks with causal comparison, hybrid logical clocks,
//! TrueTime-style uncertainty intervals, version-vector
//! pruning — Leap-13/15/16 disciplined physical clocks,
//! not causal order); time-ordered identifiers (UUID
//! versions 1/6/7, ULID, KSUID and Snowflake layouts with
//! timestamp extraction and a monotonic generator with
//! clock-rollback policies); the Chinese lunisolar
//! calendar (packed 1900–2100 year table, leap months,
//! festival dates — Leap-8 did only the sexagenary cycle);
//! EDTF / ISO 8601-2 dates (uncertain/approximate
//! qualifiers, unspecified digits, seasons, extended
//! years, choice sets, with earliest/latest bounds); and
//! MIDI musical time (tempo maps in both directions,
//! PPQ/SMPTE division words, metronome accent/swing
//! schedules and polyrhythm merging — Leap-8 did SMPTE
//! timecode labels, not tempo maps).
//!
//! Everything is pure and deterministic: callers pass
//! frames, counters, bytes, dates and text in; hostile
//! inputs (oversized slices/text, non-finite floats,
//! forged date structs re-validated through their
//! constructors, instants near the `i64` extremes —
//! `unsigned_abs` bound checks so `i64::MIN` is refused,
//! never wrapped, and `i128` widening where a difference
//! of two `i64`s is taken) are refused or capped instead
//! of panicking; arithmetic on caller-controlled values
//! is checked or saturating and every list result and
//! simulation loop is bounded by the caps below. Honest
//! limits: the radio codecs model the published minute
//! frames (DCF77 weather bits 1–14 and JJY service bits
//! are carried as opaque flags, not decoded; no RF
//! reception is modelled); the Chinese calendar is the
//! standard packed-table arithmetic calendar for
//! 1900–2100 and refuses dates outside it rather than
//! extrapolating an astronomical lunisolar rule; EDTF
//! bounds for seasons use the northern-hemisphere
//! convention and choice sets return the union bound,
//! not a set algebra; the ID generators take caller-
//! supplied entropy/randomness words — they are codecs
//! and monotonicity policies, not a CSPRNG.

use crate::planner::CivilDate;
use crate::time::{days_from_civil, days_in_month, is_leap_year};

/// Most nodes in one vector/version clock.
pub const MAX_CLOCK_NODES17: usize = 256;
/// Most events in one causal-history check.
pub const MAX_CAUSAL_EVENTS17: usize = 4_096;
/// Most identifiers one monotonic-generator run emits.
pub const MAX_GENERATED_IDS17: usize = 65_536;
/// Longest EDTF / identifier text accepted, characters.
pub const MAX_TEXT17: usize = 256;
/// Most alternatives in one EDTF choice set.
pub const MAX_EDTF_CHOICES17: usize = 32;
/// Most tempo events in one MIDI tempo map.
pub const MAX_TEMPO_EVENTS17: usize = 4_096;
/// Most beats one metronome/polyrhythm schedule emits.
pub const MAX_BEATS17: usize = 65_536;
/// Instants with magnitude beyond this are refused by the
/// identifier entry points (about ±31,700 years).
pub const MAX_UNIX_MAGNITUDE17: i64 = 1_000_000_000_000;
/// Millisecond counterpart of [`MAX_UNIX_MAGNITUDE17`]
/// (about ±31,700 years in ms; the current epoch-ms value
/// is ~1.7e12, well inside).
pub const MAX_UNIX_MS17: i64 = 1_000_000_000_000_000;

fn bounded_unix_ms17(ms: i64) -> bool {
    ms.unsigned_abs() <= MAX_UNIX_MS17 as u64
}
/// First/last Gregorian years the Chinese table covers.
pub const CHINESE_FIRST_YEAR17: i64 = 1900;
pub const CHINESE_LAST_YEAR17: i64 = 2100;

fn finite_in17(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

/// A `CivilDate` built through its public fields can be
/// forged (year `i64::MAX`, month 13, 30 February); every
/// entry point taking one re-validates it before doing
/// year arithmetic on it, so `year + 1` can never overflow.
fn valid_civil17(date: CivilDate) -> bool {
    CivilDate::new(date.year, date.month, date.day) == Some(date)
}

// ---------------------------------------------------------------------
// 1. Longwave radio time signals: DCF77, WWVB, JJY
// ---------------------------------------------------------------------

/// Which broadcast frame a bit vector claims to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RadioSignal17 {
    Dcf77,
    Wwvb,
    Jjy,
}

/// The civil time a radio frame carries. `weekday` is
/// Monday=1 .. Sunday=7 where the signal carries it
/// (DCF77, JJY); WWVB carries day-of-year instead and
/// reports the derived weekday. Bits are 0/1, with 2 for
/// the WWVB/JJY position markers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadioTime17 {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub weekday: u32,
    pub day_of_year: u32,
    pub dst_in_effect: bool,
    pub dst_change_announced: bool,
    pub leap_second_announced: bool,
    pub leap_year: bool,
}

fn bcd_encode17(bits: &mut [u8], start: usize, weights: &[u32], mut value: u32) {
    // Greedy over the weights in descending order (callers
    // pass them in bit order, which for DCF77 is ascending);
    // for canonical BCD weight sets this yields the digit
    // encoding (59 -> 40+10+8+1).
    let mut order: Vec<usize> = (0..weights.len()).collect();
    order.sort_unstable_by_key(|&i| std::cmp::Reverse(weights[i]));
    for i in order {
        if value >= weights[i] {
            bits[start + i] = 1;
            value -= weights[i];
        }
    }
}

fn bcd_decode17(bits: &[u8], start: usize, weights: &[u32]) -> Option<u32> {
    let mut total: u32 = 0;
    // Canonical BCD: the digit at each decimal place
    // (units, tens, hundreds) must itself be at most 9.
    // Summing the weights alone would accept e.g. a
    // minute units digit of 8+4+2+1 = 15 (carrying into
    // the tens in disguise) or a year tens digit of
    // 8+2 = 10 (year 2100 from a two-digit field), which
    // no encoder here can produce and a receiver must
    // reject rather than reinterpret.
    let mut digit_by_place = [0u32; 3]; // units, tens, hundreds
    for (i, &w) in weights.iter().enumerate() {
        match bits.get(start + i) {
            Some(0) => {}
            Some(1) => {
                total = total.checked_add(w)?;
                let (place, digit) = if w % 100 == 0 {
                    (2, w / 100)
                } else if w % 10 == 0 {
                    (1, w / 10)
                } else {
                    (0, w)
                };
                if digit > 9 {
                    return None;
                }
                digit_by_place[place] += digit;
                if digit_by_place[place] > 9 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(total)
}

/// Even parity bit over `bits[lo..=hi]` (the parity bit
/// itself excluded): 1 when the covered ones are odd.
fn even_parity17(bits: &[u8], lo: usize, hi: usize) -> u8 {
    let ones: u32 = bits[lo..=hi].iter().map(|&b| u32::from(b == 1)).sum();
    (ones % 2) as u8
}

fn day_of_year17(year: i64, month: u32, day: u32) -> u32 {
    let mut total = day;
    let mut m = 1;
    while m < month {
        total += days_in_month(year, m);
        m += 1;
    }
    total
}

fn date_from_day_of_year17(year: i64, doy: u32) -> Option<(u32, u32)> {
    if !(1900..=2100).contains(&year) || doy == 0 {
        return None;
    }
    let year_days = if is_leap_year(year) { 366 } else { 365 };
    if doy > year_days {
        return None;
    }
    let mut rest = doy;
    let mut month = 1;
    loop {
        let dim = days_in_month(year, month);
        if rest <= dim {
            return Some((month, rest));
        }
        rest -= dim;
        month += 1;
    }
}

/// Weekday Monday=1..Sunday=7 for a validated date.
fn weekday_mon1_17(date: CivilDate) -> u32 {
    // CivilDate::weekday is Sunday=0..Saturday=6.
    (date.weekday() + 6) % 7 + 1
}

fn validate_radio_time17(t: &RadioTime17, signal: RadioSignal17) -> Option<CivilDate> {
    // Two-digit years on air: only 2000..=2099 round-trips.
    if !(2000..=2099).contains(&t.year) || t.hour > 23 || t.minute > 59 {
        return None;
    }
    let date = CivilDate::new(t.year, t.month, t.day)?;
    if t.weekday != weekday_mon1_17(date) || t.day_of_year != day_of_year17(t.year, t.month, t.day)
    {
        return None;
    }
    if t.leap_year != is_leap_year(t.year) {
        return None;
    }
    let _ = signal;
    Some(date)
}

/// Build the [`RadioTime17`] for a civil date/time, deriving
/// weekday, day-of-year and the leap-year flag. `None` for a
/// forged date, a year outside 2000..=2099 (the two-digit
/// on-air year would not round-trip), or a bad hour/minute.
pub fn radio_time17(
    date: CivilDate,
    hour: u32,
    minute: u32,
    dst_in_effect: bool,
    dst_change_announced: bool,
    leap_second_announced: bool,
) -> Option<RadioTime17> {
    if !valid_civil17(date) || !(2000..=2099).contains(&date.year) || hour > 23 || minute > 59 {
        return None;
    }
    Some(RadioTime17 {
        year: date.year,
        month: date.month,
        day: date.day,
        hour,
        minute,
        weekday: weekday_mon1_17(date),
        day_of_year: day_of_year17(date.year, date.month, date.day),
        dst_in_effect,
        dst_change_announced,
        leap_second_announced,
        leap_year: is_leap_year(date.year),
    })
}

/// Encode a DCF77 minute frame: 59 bits (seconds 0–58; the
/// missing 59th pulse is the minute marker). Bit 0 is 0,
/// bits 1–14 (weather) are zero, 15 backup-antenna, 16 DST
/// change announced, 17/18 CEST/CET, 19 leap announced,
/// 20 start-of-time = 1, then BCD minute/hour/day/weekday/
/// month/year with even parity at 28, 35 and 58.
pub fn dcf77_encode17(t: &RadioTime17) -> Option<Vec<u8>> {
    validate_radio_time17(t, RadioSignal17::Dcf77)?;
    let mut bits = vec![0u8; 59];
    bits[16] = u8::from(t.dst_change_announced);
    bits[17] = u8::from(t.dst_in_effect);
    bits[18] = u8::from(!t.dst_in_effect);
    bits[19] = u8::from(t.leap_second_announced);
    bits[20] = 1;
    bcd_encode17(&mut bits, 21, &[1, 2, 4, 8, 10, 20, 40], t.minute);
    bits[28] = even_parity17(&bits, 21, 27);
    bcd_encode17(&mut bits, 29, &[1, 2, 4, 8, 10, 20], t.hour);
    bits[35] = even_parity17(&bits, 29, 34);
    bcd_encode17(&mut bits, 36, &[1, 2, 4, 8, 10, 20], t.day);
    bcd_encode17(&mut bits, 42, &[1, 2, 4], t.weekday);
    bcd_encode17(&mut bits, 45, &[1, 2, 4, 8, 10], t.month);
    bcd_encode17(
        &mut bits,
        50,
        &[1, 2, 4, 8, 10, 20, 40, 80],
        (t.year - 2000) as u32,
    );
    bits[58] = even_parity17(&bits, 36, 57);
    Some(bits)
}

/// Decode and fully validate a DCF77 frame: length, fixed
/// bits, all three parities, BCD ranges, and that the
/// weekday agrees with the date. Any failure is `None` —
/// a receiver must reject, not guess.
pub fn dcf77_decode17(bits: &[u8]) -> Option<RadioTime17> {
    if bits.len() != 59 || bits.iter().any(|&b| b > 1) {
        return None;
    }
    if bits[0] != 0 || bits[20] != 1 || bits[17] == bits[18] {
        return None;
    }
    if bits[28] != even_parity17(bits, 21, 27)
        || bits[35] != even_parity17(bits, 29, 34)
        || bits[58] != even_parity17(bits, 36, 57)
    {
        return None;
    }
    let minute = bcd_decode17(bits, 21, &[1, 2, 4, 8, 10, 20, 40])?;
    let hour = bcd_decode17(bits, 29, &[1, 2, 4, 8, 10, 20])?;
    let day = bcd_decode17(bits, 36, &[1, 2, 4, 8, 10, 20])?;
    let weekday = bcd_decode17(bits, 42, &[1, 2, 4])?;
    let month = bcd_decode17(bits, 45, &[1, 2, 4, 8, 10])?;
    let year = 2000 + i64::from(bcd_decode17(bits, 50, &[1, 2, 4, 8, 10, 20, 40, 80])?);
    let date = CivilDate::new(year, month, day)?;
    if !(2000..=2099).contains(&year)
        || hour > 23
        || minute > 59
        || weekday != weekday_mon1_17(date)
    {
        return None;
    }
    Some(RadioTime17 {
        year,
        month,
        day,
        hour,
        minute,
        weekday,
        day_of_year: day_of_year17(year, month, day),
        dst_in_effect: bits[17] == 1,
        dst_change_announced: bits[16] == 1,
        leap_second_announced: bits[19] == 1,
        leap_year: is_leap_year(year),
    })
}

const MARKERS17: [usize; 7] = [0, 9, 19, 29, 39, 49, 59];

/// Encode a WWVB minute frame: 60 symbols, 2 = position
/// marker at 0/9/19/29/39/49/59, BCD minute, hour,
/// day-of-year and two-digit year, leap-year indicator
/// (55), leap-second warning (56) and the two DST bits
/// (57 = DST at end of day, 58 = DST at start of day;
/// both set = DST in effect, both clear = standard, mixed
/// = transition day — here `dst_change_announced` with
/// `dst_in_effect` selects the spring/fall mixed form).
pub fn wwvb_encode17(t: &RadioTime17) -> Option<Vec<u8>> {
    validate_radio_time17(t, RadioSignal17::Wwvb)?;
    let mut bits = vec![0u8; 60];
    for &m in &MARKERS17 {
        bits[m] = 2;
    }
    bcd_encode17(&mut bits, 1, &[40, 20, 10], t.minute / 10 * 10);
    bcd_encode17(&mut bits, 5, &[8, 4, 2, 1], t.minute % 10);
    bcd_encode17(&mut bits, 12, &[20, 10], t.hour / 10 * 10);
    bcd_encode17(&mut bits, 15, &[8, 4, 2, 1], t.hour % 10);
    bcd_encode17(&mut bits, 22, &[200, 100], t.day_of_year / 100 * 100);
    bcd_encode17(
        &mut bits,
        25,
        &[80, 40, 20, 10],
        (t.day_of_year % 100) / 10 * 10,
    );
    bcd_encode17(&mut bits, 30, &[8, 4, 2, 1], t.day_of_year % 10);
    let yy = (t.year - 2000) as u32;
    bcd_encode17(&mut bits, 45, &[80, 40, 20, 10], yy / 10 * 10);
    bcd_encode17(&mut bits, 50, &[8, 4, 2, 1], yy % 10);
    bits[55] = u8::from(t.leap_year);
    bits[56] = u8::from(t.leap_second_announced);
    // (end-of-day, start-of-day): DST (1,1), standard (0,0),
    // spring-forward day (1,0), fall-back day (0,1).
    let (end, start) = match (t.dst_in_effect, t.dst_change_announced) {
        (true, false) => (1, 1),
        (false, false) => (0, 0),
        (false, true) => (1, 0),
        (true, true) => (0, 1),
    };
    bits[57] = end;
    bits[58] = start;
    Some(bits)
}

/// Decode and validate a WWVB frame: markers, unused bits
/// zero, BCD ranges, day-of-year within the (leap) year,
/// and the leap-year indicator agreeing with the year.
pub fn wwvb_decode17(bits: &[u8]) -> Option<RadioTime17> {
    if bits.len() != 60 || bits.iter().any(|&b| b > 2) {
        return None;
    }
    for (i, &b) in bits.iter().enumerate() {
        if MARKERS17.contains(&i) {
            if b != 2 {
                return None;
            }
        } else if b == 2 {
            return None;
        }
    }
    // Unused bits must be zero in a clean frame.
    for &i in &[
        4usize, 10, 11, 14, 20, 21, 24, 34, 35, 36, 37, 38, 40, 41, 42, 43, 44, 54,
    ] {
        if bits[i] != 0 {
            return None;
        }
    }
    let minute = bcd_decode17(bits, 1, &[40, 20, 10])? + bcd_decode17(bits, 5, &[8, 4, 2, 1])?;
    let hour = bcd_decode17(bits, 12, &[20, 10])? + bcd_decode17(bits, 15, &[8, 4, 2, 1])?;
    let doy = bcd_decode17(bits, 22, &[200, 100])?
        + bcd_decode17(bits, 25, &[80, 40, 20, 10])?
        + bcd_decode17(bits, 30, &[8, 4, 2, 1])?;
    let year = 2000
        + i64::from(
            bcd_decode17(bits, 45, &[80, 40, 20, 10])? + bcd_decode17(bits, 50, &[8, 4, 2, 1])?,
        );
    if !(2000..=2099).contains(&year)
        || hour > 23
        || minute > 59
        || (bits[55] == 1) != is_leap_year(year)
    {
        return None;
    }
    let (month, day) = date_from_day_of_year17(year, doy)?;
    let date = CivilDate::new(year, month, day)?;
    let (dst_in_effect, dst_change_announced) = match (bits[57], bits[58]) {
        (1, 1) => (true, false),
        (0, 0) => (false, false),
        (1, 0) => (false, true),
        _ => (true, true),
    };
    Some(RadioTime17 {
        year,
        month,
        day,
        hour,
        minute,
        weekday: weekday_mon1_17(date),
        day_of_year: doy,
        dst_in_effect,
        dst_change_announced,
        leap_second_announced: bits[56] == 1,
        leap_year: bits[55] == 1,
    })
}

/// Encode a JJY minute frame (Japan, no DST): markers as
/// WWVB, BCD minute/hour/day-of-year, even parity over the
/// hour bits (36) and minute bits (37), two-digit year at
/// 41–48, weekday Sunday=0..Saturday=6 at 50–52, and the
/// leap-second bits 53/54 (insert = 1,0; delete = 1,1).
pub fn jjy_encode17(t: &RadioTime17) -> Option<Vec<u8>> {
    validate_radio_time17(t, RadioSignal17::Jjy)?;
    if t.dst_in_effect || t.dst_change_announced {
        return None; // JJY carries no DST; refuse to drop it silently.
    }
    let mut bits = vec![0u8; 60];
    for &m in &MARKERS17 {
        bits[m] = 2;
    }
    bcd_encode17(&mut bits, 1, &[40, 20, 10], t.minute / 10 * 10);
    bcd_encode17(&mut bits, 5, &[8, 4, 2, 1], t.minute % 10);
    bcd_encode17(&mut bits, 12, &[20, 10], t.hour / 10 * 10);
    bcd_encode17(&mut bits, 15, &[8, 4, 2, 1], t.hour % 10);
    bcd_encode17(&mut bits, 22, &[200, 100], t.day_of_year / 100 * 100);
    bcd_encode17(
        &mut bits,
        25,
        &[80, 40, 20, 10],
        (t.day_of_year % 100) / 10 * 10,
    );
    bcd_encode17(&mut bits, 30, &[8, 4, 2, 1], t.day_of_year % 10);
    // PA1: even parity over hour bits 12-18; PA2: minute 1-8.
    let hour_ones: u32 = (12..=18).map(|i| u32::from(bits[i] == 1)).sum();
    let min_ones: u32 = (1..=8).map(|i| u32::from(bits[i] == 1)).sum();
    bits[36] = (hour_ones % 2) as u8;
    bits[37] = (min_ones % 2) as u8;
    let yy = (t.year - 2000) as u32;
    bcd_encode17(&mut bits, 41, &[80, 40, 20, 10], yy / 10 * 10);
    bcd_encode17(&mut bits, 45, &[8, 4, 2, 1], yy % 10);
    bcd_encode17(&mut bits, 50, &[4, 2, 1], t.weekday % 7);
    if t.leap_second_announced {
        bits[53] = 1;
    }
    Some(bits)
}

/// Decode and validate a JJY frame (markers, parity,
/// ranges, weekday agreement). A delete-leap-second frame
/// (53=1, 54=1) decodes with `leap_second_announced` set;
/// distinguishing insert/delete is
/// [`jjy_leap_second_kind17`].
pub fn jjy_decode17(bits: &[u8]) -> Option<RadioTime17> {
    if bits.len() != 60 || bits.iter().any(|&b| b > 2) {
        return None;
    }
    for (i, &b) in bits.iter().enumerate() {
        if MARKERS17.contains(&i) {
            if b != 2 {
                return None;
            }
        } else if b == 2 {
            return None;
        }
    }
    for &i in &[
        4usize, 10, 11, 14, 20, 21, 24, 34, 35, 38, 40, 55, 56, 57, 58,
    ] {
        if bits[i] != 0 {
            return None;
        }
    }
    let hour_ones: u32 = (12..=18).map(|i| u32::from(bits[i] == 1)).sum();
    let min_ones: u32 = (1..=8).map(|i| u32::from(bits[i] == 1)).sum();
    if bits[36] != (hour_ones % 2) as u8 || bits[37] != (min_ones % 2) as u8 {
        return None;
    }
    let minute = bcd_decode17(bits, 1, &[40, 20, 10])? + bcd_decode17(bits, 5, &[8, 4, 2, 1])?;
    let hour = bcd_decode17(bits, 12, &[20, 10])? + bcd_decode17(bits, 15, &[8, 4, 2, 1])?;
    let doy = bcd_decode17(bits, 22, &[200, 100])?
        + bcd_decode17(bits, 25, &[80, 40, 20, 10])?
        + bcd_decode17(bits, 30, &[8, 4, 2, 1])?;
    let year = 2000
        + i64::from(
            bcd_decode17(bits, 41, &[80, 40, 20, 10])? + bcd_decode17(bits, 45, &[8, 4, 2, 1])?,
        );
    let weekday_sun0 = bcd_decode17(bits, 50, &[4, 2, 1])?;
    if !(2000..=2099).contains(&year) || hour > 23 || minute > 59 || weekday_sun0 > 6 {
        return None;
    }
    let (month, day) = date_from_day_of_year17(year, doy)?;
    let date = CivilDate::new(year, month, day)?;
    if weekday_sun0 != date.weekday() {
        return None;
    }
    Some(RadioTime17 {
        year,
        month,
        day,
        hour,
        minute,
        weekday: weekday_mon1_17(date),
        day_of_year: doy,
        dst_in_effect: false,
        dst_change_announced: false,
        leap_second_announced: bits[53] == 1,
        leap_year: is_leap_year(year),
    })
}

/// JJY leap-second bits: `Some(true)` insert, `Some(false)`
/// delete, `None` no announcement (or a malformed frame).
/// The whole frame must decode first: reading bits 53/54
/// of an otherwise garbage frame would fabricate an
/// announcement no transmitter sent.
pub fn jjy_leap_second_kind17(bits: &[u8]) -> Option<bool> {
    jjy_decode17(bits)?;
    match (bits[53], bits[54]) {
        (1, 0) => Some(true),
        (1, 1) => Some(false),
        _ => None,
    }
}

/// Pulse width in milliseconds for one symbol of a signal:
/// DCF77 100/200 ms dips; WWVB 200/500/800 ms reductions;
/// JJY 800/500/200 ms pulses (marker is the short one).
/// `None` for a symbol the signal never sends.
pub fn radio_pulse_ms17(signal: RadioSignal17, symbol: u8) -> Option<u32> {
    match (signal, symbol) {
        (RadioSignal17::Dcf77, 0) => Some(100),
        (RadioSignal17::Dcf77, 1) => Some(200),
        (RadioSignal17::Wwvb, 0) => Some(200),
        (RadioSignal17::Wwvb, 1) => Some(500),
        (RadioSignal17::Wwvb, 2) => Some(800),
        (RadioSignal17::Jjy, 0) => Some(800),
        (RadioSignal17::Jjy, 1) => Some(500),
        (RadioSignal17::Jjy, 2) => Some(200),
        _ => None,
    }
}

/// Classify a measured pulse width (ms) back to a symbol,
/// with a ±40% tolerance band around each nominal width;
/// ambiguous or out-of-band widths are `None`.
pub fn radio_symbol_from_pulse17(signal: RadioSignal17, width_ms: f64) -> Option<u8> {
    if !finite_in17(width_ms, 1.0, 2_000.0) {
        return None;
    }
    // An exact nominal width is that symbol, even when it
    // also falls inside a wider symbol's tolerance band
    // (WWVB/JJY 500 ms sits in the 800 ms band; proof 12).
    for symbol in 0..=2u8 {
        if radio_pulse_ms17(signal, symbol).is_some_and(|n| width_ms == f64::from(n)) {
            return Some(symbol);
        }
    }
    let mut found: Option<u8> = None;
    for symbol in 0..=2u8 {
        if let Some(nominal) = radio_pulse_ms17(signal, symbol) {
            let n = f64::from(nominal);
            if width_ms >= n * 0.6 && width_ms <= n * 1.4 {
                if found.is_some() {
                    return None; // ambiguous overlap
                }
                found = Some(symbol);
            }
        }
    }
    found
}

/// The instant a frame *announces*: radio frames sent
/// during minute M carry the time of minute M+1. Given the
/// frame's decoded time and a fixed UTC offset, the Unix
/// second at which that minute begins. Checked throughout.
pub fn radio_frame_unix17(t: &RadioTime17, offset_min: i32) -> Option<i64> {
    validate_radio_time17(t, RadioSignal17::Dcf77)?;
    if !(-14 * 60..=14 * 60).contains(&offset_min) {
        return None;
    }
    let days = days_from_civil(t.year, t.month, t.day);
    let local = days
        .checked_mul(86_400)?
        .checked_add(i64::from(t.hour) * 3_600 + i64::from(t.minute) * 60)?;
    local.checked_sub(i64::from(offset_min) * 60)
}

// ---------------------------------------------------------------------
// 2. Distributed logical clocks
// ---------------------------------------------------------------------

/// Causal relation between two logical timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Causal17 {
    Before,
    After,
    Equal,
    Concurrent,
}

/// Lamport clock: a single counter; local/send events tick,
/// receive takes `max(local, received) + 1`. Saturates at
/// `u64::MAX` rather than wrapping (a wrapped Lamport
/// clock silently breaks causality).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lamport17 {
    pub counter: u64,
    pub node: u32,
}

impl Lamport17 {
    pub fn new(node: u32) -> Self {
        Self { counter: 0, node }
    }
    pub fn tick(&mut self) -> u64 {
        self.counter = self.counter.saturating_add(1);
        self.counter
    }
    pub fn receive(&mut self, received: u64) -> u64 {
        self.counter = self.counter.max(received).saturating_add(1);
        self.counter
    }
    /// Total order: counter, then node id as tie-break.
    pub fn order(&self, other: &Lamport17) -> std::cmp::Ordering {
        self.counter
            .cmp(&other.counter)
            .then(self.node.cmp(&other.node))
    }
}

/// A vector clock over `n` nodes (1..=[`MAX_CLOCK_NODES17`]).
/// Forged clocks (empty/oversized counter vectors) are
/// refused by every operation via [`VectorClock17::valid`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VectorClock17 {
    pub counters: Vec<u64>,
}

impl VectorClock17 {
    pub fn new(nodes: usize) -> Option<Self> {
        if nodes == 0 || nodes > MAX_CLOCK_NODES17 {
            return None;
        }
        Some(Self {
            counters: vec![0; nodes],
        })
    }
    pub fn valid(&self) -> bool {
        !self.counters.is_empty() && self.counters.len() <= MAX_CLOCK_NODES17
    }
    pub fn tick(&mut self, node: usize) -> Option<u64> {
        if !self.valid() {
            return None;
        }
        let slot = self.counters.get_mut(node)?;
        *slot = slot.saturating_add(1);
        Some(*slot)
    }
    /// Element-wise maximum (the merge / least upper bound).
    /// `None` on length mismatch or forged clocks.
    pub fn merge(&self, other: &VectorClock17) -> Option<VectorClock17> {
        if !self.valid() || !other.valid() || self.counters.len() != other.counters.len() {
            return None;
        }
        Some(VectorClock17 {
            counters: self
                .counters
                .iter()
                .zip(&other.counters)
                .map(|(&a, &b)| a.max(b))
                .collect(),
        })
    }
    /// Receive a message stamped `other` at `node`: merge,
    /// then tick the receiving node.
    pub fn receive(&mut self, other: &VectorClock17, node: usize) -> Option<()> {
        let mut merged = self.merge(other)?;
        merged.tick(node)?;
        *self = merged;
        Some(())
    }
    pub fn compare(&self, other: &VectorClock17) -> Option<Causal17> {
        if !self.valid() || !other.valid() || self.counters.len() != other.counters.len() {
            return None;
        }
        let mut less = false;
        let mut greater = false;
        for (&a, &b) in self.counters.iter().zip(&other.counters) {
            less |= a < b;
            greater |= a > b;
        }
        Some(match (less, greater) {
            (false, false) => Causal17::Equal,
            (true, false) => Causal17::Before,
            (false, true) => Causal17::After,
            (true, true) => Causal17::Concurrent,
        })
    }
    /// Sum of counters (event count), saturating.
    pub fn total_events(&self) -> u64 {
        if !self.valid() {
            return 0;
        }
        self.counters.iter().fold(0u64, |a, &b| a.saturating_add(b))
    }
}

/// One event in a causal-history check: the vector clock
/// stamped on it and, optionally, the index of the event
/// whose message it received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CausalEvent17 {
    pub clock: VectorClock17,
    pub node: usize,
    pub received_from: Option<usize>,
}

/// Verify a claimed causal history: each event's clock must
/// be exactly its node's previous clock ticked (merged with
/// the sender's clock first when `received_from` is set).
/// Returns the index of the first inconsistent event, or
/// `None` when the whole history is consistent. Bounded by
/// [`MAX_CAUSAL_EVENTS17`]; an oversized history reports
/// `Some(usize::MAX)` rather than running unbounded.
pub fn causal_history_first_violation17(events: &[CausalEvent17]) -> Option<usize> {
    if events.len() > MAX_CAUSAL_EVENTS17 {
        return Some(usize::MAX);
    }
    let Some(first) = events.first() else {
        return None;
    };
    let nodes = first.clock.counters.len();
    if !first.clock.valid() {
        return Some(0);
    }
    let mut current: Vec<VectorClock17> = match VectorClock17::new(nodes) {
        Some(zero) => vec![zero; nodes],
        None => return Some(0),
    };
    for (i, event) in events.iter().enumerate() {
        if !event.clock.valid() || event.clock.counters.len() != nodes || event.node >= nodes {
            return Some(i);
        }
        let mut expected = current[event.node].clone();
        if let Some(sender) = event.received_from {
            if sender >= i {
                return Some(i); // cannot receive from the future
            }
            match expected.merge(&events[sender].clock) {
                Some(merged) => expected = merged,
                None => return Some(i),
            }
        }
        if expected.tick(event.node).is_none() || expected != event.clock {
            return Some(i);
        }
        current[event.node] = event.clock.clone();
    }
    None
}

/// Hybrid logical clock timestamp: physical milliseconds
/// plus a logical counter for events within the same
/// millisecond (Kulkarni et al.). Bounded: physical values
/// beyond ±[`MAX_UNIX_MAGNITUDE17`] ms are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hlc17 {
    pub physical_ms: i64,
    pub logical: u32,
    pub node: u32,
}

impl Hlc17 {
    pub fn new(node: u32) -> Self {
        Self {
            physical_ms: 0,
            logical: 0,
            node,
        }
    }
    fn bounded(&self) -> bool {
        bounded_unix_ms17(self.physical_ms)
    }
    /// Local/send event at wall time `now_ms`. Never moves
    /// backwards even if the wall clock does.
    pub fn tick(&mut self, now_ms: i64) -> Option<Hlc17> {
        if !self.bounded() || !bounded_unix_ms17(now_ms) {
            return None;
        }
        if now_ms > self.physical_ms {
            self.physical_ms = now_ms;
            self.logical = 0;
        } else {
            // Wall clock stalled or stepped back: logical part
            // carries monotonicity; overflow spills into the
            // physical part (checked, so it cannot wrap).
            match self.logical.checked_add(1) {
                Some(next) => self.logical = next,
                None => {
                    // Validate the candidate before assigning:
                    // a refused spill must not poison the
                    // clock into a permanently unbounded state.
                    let next_physical = self.physical_ms.checked_add(1)?;
                    if !bounded_unix_ms17(next_physical) {
                        return None;
                    }
                    self.physical_ms = next_physical;
                    self.logical = 0;
                }
            }
        }
        Some(*self)
    }
    /// Receive a message stamped `remote` at wall `now_ms`.
    pub fn receive(&mut self, remote: Hlc17, now_ms: i64) -> Option<Hlc17> {
        if !self.bounded() || !remote.bounded() || !bounded_unix_ms17(now_ms) {
            return None;
        }
        let max_physical = self.physical_ms.max(remote.physical_ms).max(now_ms);
        let logical = if max_physical == self.physical_ms && max_physical == remote.physical_ms {
            self.logical.max(remote.logical).checked_add(1)
        } else if max_physical == self.physical_ms {
            self.logical.checked_add(1)
        } else if max_physical == remote.physical_ms {
            remote.logical.checked_add(1)
        } else {
            Some(0)
        };
        match logical {
            Some(l) => {
                self.physical_ms = max_physical;
                self.logical = l;
            }
            None => {
                let next_physical = max_physical.checked_add(1)?;
                if !bounded_unix_ms17(next_physical) {
                    return None;
                }
                self.physical_ms = next_physical;
                self.logical = 0;
            }
        }
        Some(*self)
    }
    /// Pack into 96 bits (physical ms biased, logical, node)
    /// for storage; `None` when out of the packable range.
    pub fn pack(&self) -> Option<u128> {
        if !self.bounded() {
            return None;
        }
        let biased = (self.physical_ms as i128 + MAX_UNIX_MS17 as i128) as u128;
        Some((biased << 64) | (u128::from(self.logical) << 32) | u128::from(self.node))
    }
    pub fn unpack(packed: u128) -> Option<Hlc17> {
        let biased = (packed >> 64) as i128;
        let physical = biased.checked_sub(MAX_UNIX_MS17 as i128)?;
        if physical.unsigned_abs() > MAX_UNIX_MS17 as u128 {
            return None;
        }
        Some(Hlc17 {
            physical_ms: physical as i64,
            logical: ((packed >> 32) & 0xffff_ffff) as u32,
            node: (packed & 0xffff_ffff) as u32,
        })
    }
}

/// TrueTime-style uncertainty interval `[earliest, latest]`
/// (Unix ms): the true time is guaranteed inside. Forged
/// intervals (earliest > latest, extremes) are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrueTime17 {
    pub earliest_ms: i64,
    pub latest_ms: i64,
}

impl TrueTime17 {
    pub fn new(earliest_ms: i64, latest_ms: i64) -> Option<Self> {
        if earliest_ms > latest_ms
            || !bounded_unix_ms17(earliest_ms)
            || !bounded_unix_ms17(latest_ms)
        {
            return None;
        }
        Some(Self {
            earliest_ms,
            latest_ms,
        })
    }
    pub fn around(center_ms: i64, epsilon_ms: i64) -> Option<Self> {
        if epsilon_ms < 0 || !bounded_unix_ms17(epsilon_ms) {
            return None;
        }
        Self::new(
            center_ms.checked_sub(epsilon_ms)?,
            center_ms.checked_add(epsilon_ms)?,
        )
    }
    pub fn valid(&self) -> bool {
        Self::new(self.earliest_ms, self.latest_ms) == Some(*self)
    }
    pub fn width_ms(&self) -> Option<i64> {
        if !self.valid() {
            return None;
        }
        // i128 widening: latest - earliest cannot overflow.
        i64::try_from(self.latest_ms as i128 - self.earliest_ms as i128).ok()
    }
    /// `self` definitely happened before `other` (disjoint,
    /// self entirely earlier) — the commit-wait test.
    pub fn definitely_before(&self, other: &TrueTime17) -> bool {
        self.valid() && other.valid() && self.latest_ms < other.earliest_ms
    }
    pub fn overlaps(&self, other: &TrueTime17) -> bool {
        self.valid()
            && other.valid()
            && self.earliest_ms <= other.latest_ms
            && other.earliest_ms <= self.latest_ms
    }
    /// Intersection, when the two readings agree.
    pub fn intersect(&self, other: &TrueTime17) -> Option<TrueTime17> {
        if !self.overlaps(other) {
            return None;
        }
        TrueTime17::new(
            self.earliest_ms.max(other.earliest_ms),
            self.latest_ms.min(other.latest_ms),
        )
    }
    /// How long to wait (ms) before a timestamp taken now is
    /// certainly in the past: the interval width.
    pub fn commit_wait_ms(&self) -> Option<i64> {
        self.width_ms()
    }
}

/// A version vector entry: (node, counter) pairs, sparse
/// form of [`VectorClock17`] for replica metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionVector17 {
    pub entries: Vec<(u32, u64)>,
}

impl VersionVector17 {
    /// Normalise: sort by node, keep the max counter per
    /// node, drop zeros. `None` when oversized.
    pub fn normalised(entries: &[(u32, u64)]) -> Option<Self> {
        if entries.len() > MAX_CLOCK_NODES17 * 4 {
            return None;
        }
        let mut sorted: Vec<(u32, u64)> = entries.iter().copied().filter(|&(_, c)| c > 0).collect();
        sorted.sort_unstable();
        let mut out: Vec<(u32, u64)> = Vec::new();
        for (node, counter) in sorted {
            match out.last_mut() {
                Some((n, c)) if *n == node => *c = (*c).max(counter),
                _ => out.push((node, counter)),
            }
        }
        if out.len() > MAX_CLOCK_NODES17 {
            return None;
        }
        Some(Self { entries: out })
    }
    pub fn valid(&self) -> bool {
        // Exactly the normalised form, checked in O(n)
        // without cloning/sorting: at most
        // MAX_CLOCK_NODES17 entries, node ids strictly
        // increasing (sorted, no duplicates), and no zero
        // counters (normalisation drops those). Anything
        // else would change under `normalised`, so this is
        // equivalent to comparing against it — but cheap
        // enough to run once per vector in bulk operations
        // instead of once per pair.
        self.entries.len() <= MAX_CLOCK_NODES17
            && self.entries.iter().all(|&(_, counter)| counter > 0)
            && self.entries.windows(2).all(|pair| pair[0].0 < pair[1].0)
    }
    pub fn get(&self, node: u32) -> u64 {
        // A forged (non-normalised) vector reads 0 rather
        // than the first duplicate's counter, and the
        // length cap is charged before any scan (proof 23).
        if !self.valid() {
            return 0;
        }
        self.entries
            .iter()
            .find(|&&(n, _)| n == node)
            .map_or(0, |&(_, c)| c)
    }
    pub fn increment(&mut self, node: u32) -> Option<u64> {
        if !self.valid() {
            return None;
        }
        // Saturation claimed a new version that did not
        // advance; refuse at u64::MAX instead.
        let next = self.get(node).checked_add(1)?;
        let mut entries = self.entries.clone();
        entries.push((node, next));
        *self = VersionVector17::normalised(&entries)?;
        Some(next)
    }
    pub fn merge(&self, other: &VersionVector17) -> Option<VersionVector17> {
        if !self.valid() || !other.valid() {
            return None;
        }
        let mut entries = self.entries.clone();
        entries.extend_from_slice(&other.entries);
        VersionVector17::normalised(&entries)
    }
    pub fn compare(&self, other: &VersionVector17) -> Option<Causal17> {
        if !self.valid() || !other.valid() {
            return None;
        }
        // Both entry lists are sorted by node (validity),
        // so one merge pass replaces a linear `get` scan
        // per entry: O(n + m), not O(n * m).
        let mut less = false;
        let mut greater = false;
        let (mut i, mut j) = (0, 0);
        while i < self.entries.len() && j < other.entries.len() {
            let (node, counter) = self.entries[i];
            let (other_node, other_counter) = other.entries[j];
            match node.cmp(&other_node) {
                std::cmp::Ordering::Less => {
                    greater = true; // counter > 0 = absent
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    less = true; // absent = 0 < other_counter
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    less |= counter < other_counter;
                    greater |= counter > other_counter;
                    i += 1;
                    j += 1;
                }
            }
            if less && greater {
                return Some(Causal17::Concurrent);
            }
        }
        greater |= i < self.entries.len();
        less |= j < other.entries.len();
        Some(match (less, greater) {
            (false, false) => Causal17::Equal,
            (true, false) => Causal17::Before,
            (false, true) => Causal17::After,
            (true, true) => Causal17::Concurrent,
        })
    }
    /// Prune entries dominated by a floor vector (every
    /// replica has passed them): entries at or below the
    /// floor for their node are dropped. This is the
    /// tombstone-GC rule; pruning above the floor would
    /// lose causality, so it is not offered.
    pub fn prune_below(&self, floor: &VersionVector17) -> Option<VersionVector17> {
        if !self.valid() || !floor.valid() {
            return None;
        }
        let kept: Vec<(u32, u64)> = self
            .entries
            .iter()
            .copied()
            .filter(|&(node, counter)| counter > floor.get(node))
            .collect();
        VersionVector17::normalised(&kept)
    }
    /// Sibling resolution helper: of several versions, the
    /// indices not causally dominated by any other.
    pub fn maximal_indices17(versions: &[VersionVector17]) -> Option<Vec<usize>> {
        if versions.len() > MAX_CLOCK_NODES17 {
            return None;
        }
        // Validate each vector once, up front. Comparing
        // every pair through `compare` revalidated (and
        // previously cloned/sorted) both vectors per pair:
        // 256 versions of 256 entries was ~65k validations
        // of 256 entries each.
        if versions.iter().any(|v| !v.valid()) {
            return None;
        }
        // A dominator must have a strictly larger counter
        // sum, so process versions in descending-sum
        // groups: a version can only be dominated by a
        // maximal version from an earlier (larger-sum)
        // group — domination is transitive, so checking
        // the maximals found so far suffices, and versions
        // within one sum group never dominate each other
        // (equal sums plus componentwise <= means equal).
        // The all-equal case therefore needs no pair
        // comparisons at all.
        let sums: Vec<u128> = versions
            .iter()
            .map(|v| v.entries.iter().map(|&(_, c)| u128::from(c)).sum())
            .collect();
        let mut order: Vec<usize> = (0..versions.len()).collect();
        order.sort_unstable_by_key(|&i| std::cmp::Reverse(sums[i]));
        // `v` componentwise <= `other`; with the caller's
        // strictly larger sum for `other` that is exactly
        // `v` causally Before `other`. Both lists are
        // sorted, so this is one merge pass with early
        // exit on the first counter `other` cannot cover.
        let dominated_by = |v: &VersionVector17, other: &VersionVector17| {
            let mut j = 0;
            for &(node, counter) in &v.entries {
                while j < other.entries.len() && other.entries[j].0 < node {
                    j += 1;
                }
                match other.entries.get(j) {
                    Some(&(other_node, other_counter))
                        if other_node == node && other_counter >= counter => {}
                    _ => return false,
                }
            }
            true
        };
        let mut maximal = vec![false; versions.len()];
        let mut earlier_maximals: Vec<usize> = Vec::new();
        let mut start = 0;
        while start < order.len() {
            let mut end = start + 1;
            while end < order.len() && sums[order[end]] == sums[order[start]] {
                end += 1;
            }
            let mut group_maximals = Vec::new();
            for &i in &order[start..end] {
                let dominated = earlier_maximals
                    .iter()
                    .any(|&j| dominated_by(&versions[i], &versions[j]));
                if !dominated {
                    maximal[i] = true;
                    group_maximals.push(i);
                }
            }
            earlier_maximals.extend(group_maximals);
            start = end;
        }
        Some(
            maximal
                .iter()
                .enumerate()
                .filter_map(|(i, &is_maximal)| is_maximal.then_some(i))
                .collect(),
        )
    }
}

// ---------------------------------------------------------------------
// 3. Time-ordered identifiers: UUID v1/v6/v7, ULID, KSUID, Snowflake
// ---------------------------------------------------------------------

/// 100-ns intervals between the UUID epoch (1582-10-15)
/// and the Unix epoch.
pub const UUID_EPOCH_OFFSET_100NS17: i64 = 122_192_928_000_000_000;

fn hex_val17(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parse a canonical hyphenated UUID (any version) or a
/// bare 32-hex-digit form. Oversized/non-hex text refused.
pub fn uuid_parse17(text: &str) -> Option<[u8; 16]> {
    if text.len() > MAX_TEXT17 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut digits = [0u8; 32];
    let mut n = 0usize;
    for (i, &c) in bytes.iter().enumerate() {
        if c == b'-' {
            // Hyphens only at canonical positions of a
            // 36-char form.
            if text.len() != 36 || ![8, 13, 18, 23].contains(&i) {
                return None;
            }
            continue;
        }
        if n >= 32 {
            return None;
        }
        digits[n] = hex_val17(c)?;
        n += 1;
    }
    if n != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (digits[2 * i] << 4) | digits[2 * i + 1];
    }
    Some(out)
}

/// Canonical lowercase hyphenated rendering.
pub fn uuid_format17(bytes: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    for (i, &b) in bytes.iter().enumerate() {
        if [4, 6, 8, 10].contains(&i) {
            s.push('-');
        }
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Version nibble (byte 6 high nibble) and RFC variant
/// check (byte 8 top bits `10`).
pub fn uuid_version17(bytes: &[u8; 16]) -> Option<u8> {
    if bytes[8] & 0xc0 != 0x80 {
        return None;
    }
    Some(bytes[6] >> 4)
}

/// Unix milliseconds embedded in a v1, v6 or v7 UUID.
/// Other versions (or a bad variant) are `None`. The
/// 60-bit Gregorian timestamp is widened through `i128`
/// so pre-1970 values cannot overflow.
pub fn uuid_unix_ms17(bytes: &[u8; 16]) -> Option<i64> {
    match uuid_version17(bytes)? {
        1 => {
            let low = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
            let mid = u16::from_be_bytes([bytes[4], bytes[5]]) as u64;
            let high = u16::from_be_bytes([bytes[6] & 0x0f, bytes[7]]) as u64;
            let ticks = (high << 48) | (mid << 32) | low;
            let unix_100ns = ticks as i128 - UUID_EPOCH_OFFSET_100NS17 as i128;
            i64::try_from(unix_100ns.div_euclid(10_000)).ok()
        }
        6 => {
            let mut ticks: u64 = 0;
            for &b in &bytes[0..6] {
                ticks = (ticks << 8) | u64::from(b);
            }
            ticks = (ticks << 4) | u64::from(bytes[6] & 0x0f);
            ticks = (ticks << 8) | u64::from(bytes[7]);
            let unix_100ns = ticks as i128 - UUID_EPOCH_OFFSET_100NS17 as i128;
            i64::try_from(unix_100ns.div_euclid(10_000)).ok()
        }
        7 => {
            let mut ms: u64 = 0;
            for &b in &bytes[0..6] {
                ms = (ms << 8) | u64::from(b);
            }
            i64::try_from(ms).ok().filter(|&v| bounded_unix_ms17(v))
        }
        _ => None,
    }
}

/// Build a UUIDv7 (RFC 9562): 48-bit Unix ms, version/
/// variant bits, 12-bit `rand_a` (usable as a sub-ms
/// counter) and 62 bits of caller randomness.
pub fn uuid_v7_17(unix_ms: i64, rand_a: u16, rand_b: u64) -> Option<[u8; 16]> {
    if !(0..=(1i64 << 48) - 1).contains(&unix_ms) || rand_a > 0x0fff || rand_b >> 62 != 0 {
        return None;
    }
    let ms = unix_ms as u64;
    let mut out = [0u8; 16];
    for i in 0..6 {
        out[i] = (ms >> (40 - 8 * i)) as u8;
    }
    out[6] = 0x70 | (rand_a >> 8) as u8;
    out[7] = rand_a as u8;
    let rb = rand_b;
    out[8] = 0x80 | (rb >> 56) as u8;
    for i in 0..7 {
        out[9 + i] = (rb >> (48 - 8 * i)) as u8;
    }
    Some(out)
}

/// Build a UUIDv6: the v1 Gregorian timestamp reordered
/// big-endian so byte order sorts by time. `clock_seq` is
/// 14 bits, `node` 48 bits.
pub fn uuid_v6_17(unix_ms: i64, sub_ms_100ns: u32, clock_seq: u16, node: u64) -> Option<[u8; 16]> {
    if !bounded_unix_ms17(unix_ms)
        || sub_ms_100ns >= 10_000
        || clock_seq > 0x3fff
        || node >> 48 != 0
    {
        return None;
    }
    let ticks =
        unix_ms as i128 * 10_000 + i128::from(sub_ms_100ns) + UUID_EPOCH_OFFSET_100NS17 as i128;
    if !(0..(1i128 << 60)).contains(&ticks) {
        return None;
    }
    let ticks = ticks as u64;
    let mut out = [0u8; 16];
    for i in 0..6 {
        out[i] = (ticks >> (52 - 8 * i)) as u8;
    }
    out[6] = 0x60 | ((ticks >> 8) & 0x0f) as u8;
    out[7] = ticks as u8;
    out[8] = 0x80 | (clock_seq >> 8) as u8;
    out[9] = clock_seq as u8;
    for i in 0..6 {
        out[10 + i] = (node >> (40 - 8 * i)) as u8;
    }
    Some(out)
}

/// Convert a v1 UUID to its v6 form (same timestamp,
/// clock sequence and node, sortable layout), and back.
pub fn uuid_v1_to_v6_17(bytes: &[u8; 16]) -> Option<[u8; 16]> {
    if uuid_version17(bytes)? != 1 {
        return None;
    }
    let low = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64;
    let mid = u16::from_be_bytes([bytes[4], bytes[5]]) as u64;
    let high = u16::from_be_bytes([bytes[6] & 0x0f, bytes[7]]) as u64;
    let ticks = (high << 48) | (mid << 32) | low;
    let mut out = *bytes;
    for i in 0..6 {
        out[i] = (ticks >> (52 - 8 * i)) as u8;
    }
    out[6] = 0x60 | ((ticks >> 8) & 0x0f) as u8;
    out[7] = ticks as u8;
    Some(out)
}

pub fn uuid_v6_to_v1_17(bytes: &[u8; 16]) -> Option<[u8; 16]> {
    if uuid_version17(bytes)? != 6 {
        return None;
    }
    let mut ticks: u64 = 0;
    for &b in &bytes[0..6] {
        ticks = (ticks << 8) | u64::from(b);
    }
    ticks = (ticks << 4) | u64::from(bytes[6] & 0x0f);
    ticks = (ticks << 8) | u64::from(bytes[7]);
    let mut out = *bytes;
    out[0..4].copy_from_slice(&(ticks as u32).to_be_bytes());
    out[4..6].copy_from_slice(&((ticks >> 32) as u16).to_be_bytes());
    out[6] = 0x10 | ((ticks >> 56) & 0x0f) as u8;
    out[7] = (ticks >> 48) as u8;
    Some(out)
}

const CROCKFORD17: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn crockford_val17(c: u8) -> Option<u8> {
    // ULID alphabet, case-insensitive. I/L/O are not in
    // it; the Crockford aliases (I/L->1, O->0) would
    // silently decode a corrupt identifier as a
    // different valid one.
    let up = c.to_ascii_uppercase();
    CROCKFORD17.iter().position(|&x| x == up).map(|p| p as u8)
}

/// Encode a ULID: 48-bit Unix ms + 80-bit randomness as
/// 26 Crockford base32 characters (lexicographically
/// time-ordered).
pub fn ulid_encode17(unix_ms: i64, randomness: u128) -> Option<String> {
    if !(0..=(1i64 << 48) - 1).contains(&unix_ms) || randomness >> 80 != 0 {
        return None;
    }
    let value = ((unix_ms as u128) << 80) | randomness;
    let mut s = String::with_capacity(26);
    for i in (0..26).rev() {
        let idx = ((value >> (5 * i)) & 0x1f) as usize;
        s.push(CROCKFORD17[idx] as char);
    }
    Some(s)
}

/// Decode a ULID to (unix_ms, randomness). The first
/// character must be `0`–`7` (128-bit overflow guard).
pub fn ulid_decode17(text: &str) -> Option<(i64, u128)> {
    if text.len() != 26 {
        return None;
    }
    // 26*5 = 130 bits; the first digit must be 0..=7 so
    // the value fits in 128 bits without wrapping.
    if crockford_val17(text.as_bytes()[0])? > 7 {
        return None;
    }
    let mut value: u128 = 0;
    for &c in text.as_bytes() {
        value = (value << 5) | u128::from(crockford_val17(c)?);
    }
    let ms = i64::try_from(value >> 80).ok()?;
    Some((ms, value & ((1u128 << 80) - 1)))
}

/// KSUID: 32-bit seconds since 2014-05-13 (epoch
/// 1_400_000_000) + 128-bit payload, 27 base62 chars.
pub const KSUID_EPOCH17: i64 = 1_400_000_000;
const BASE62_17: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub fn ksuid_encode17(unix_secs: i64, payload: u128) -> Option<String> {
    let rel = unix_secs.checked_sub(KSUID_EPOCH17)?;
    if !(0..=i64::from(u32::MAX)).contains(&rel) {
        return None;
    }
    let mut bytes = [0u8; 20];
    bytes[0..4].copy_from_slice(&(rel as u32).to_be_bytes());
    bytes[4..20].copy_from_slice(&payload.to_be_bytes());
    // Base62 of the 160-bit value, zero-padded to 27.
    let mut digits = [0u8; 27];
    let mut work = bytes;
    for pos in (0..27).rev() {
        let mut rem: u32 = 0;
        for byte in work.iter_mut() {
            let cur = rem * 256 + u32::from(*byte);
            *byte = (cur / 62) as u8;
            rem = cur % 62;
        }
        digits[pos] = BASE62_17[rem as usize];
    }
    if work.iter().any(|&b| b != 0) {
        return None; // unreachable for 160-bit input
    }
    String::from_utf8(digits.to_vec()).ok()
}

pub fn ksuid_decode17(text: &str) -> Option<(i64, u128)> {
    if text.len() != 27 {
        return None;
    }
    let mut bytes = [0u8; 20];
    for &c in text.as_bytes() {
        let digit = BASE62_17.iter().position(|&x| x == c)? as u32;
        let mut carry = digit;
        for byte in bytes.iter_mut().rev() {
            let cur = u32::from(*byte) * 62 + carry;
            *byte = (cur & 0xff) as u8;
            carry = cur >> 8;
        }
        if carry != 0 {
            return None; // overflowed 160 bits
        }
    }
    let rel = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let mut payload = [0u8; 16];
    payload.copy_from_slice(&bytes[4..20]);
    Some((KSUID_EPOCH17 + i64::from(rel), u128::from_be_bytes(payload)))
}

/// A Snowflake layout: millisecond timestamp bits above
/// worker and sequence bits, from a custom epoch.
/// Forged layouts (bit widths that overflow 63 bits,
/// zero sequence/worker widths) are refused everywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnowflakeLayout17 {
    pub epoch_ms: i64,
    pub worker_bits: u32,
    pub sequence_bits: u32,
}

impl SnowflakeLayout17 {
    /// Twitter: epoch 2010-11-04, 10 worker bits, 12 sequence.
    pub const TWITTER: Self = Self {
        epoch_ms: 1_288_834_974_657,
        worker_bits: 10,
        sequence_bits: 12,
    };
    /// Discord: epoch 2015-01-01, 5+5 worker/process bits
    /// (modelled as 10), 12 sequence.
    pub const DISCORD: Self = Self {
        epoch_ms: 1_420_070_400_000,
        worker_bits: 10,
        sequence_bits: 12,
    };
    pub fn valid(&self) -> bool {
        // Bound each width before summing: forged
        // u32::MAX widths overflowed the sum (panic in
        // debug, wrap-to-valid in release) in the very
        // function meant to refuse them (proof 23).
        self.worker_bits >= 1
            && self.sequence_bits >= 1
            && self.worker_bits <= 40
            && self.sequence_bits <= 40
            && self.worker_bits + self.sequence_bits <= 40
            && bounded_unix_ms17(self.epoch_ms)
    }
    pub fn timestamp_bits(&self) -> Option<u32> {
        if self.valid() {
            Some(63 - self.worker_bits - self.sequence_bits)
        } else {
            None
        }
    }
    pub fn compose(&self, unix_ms: i64, worker: u64, sequence: u64) -> Option<u64> {
        let ts_bits = self.timestamp_bits()?;
        let rel = unix_ms.checked_sub(self.epoch_ms)?;
        if rel < 0 || rel >= (1i64 << ts_bits.min(62)) {
            return None;
        }
        if worker >> self.worker_bits != 0 || sequence >> self.sequence_bits != 0 {
            return None;
        }
        Some(
            ((rel as u64) << (self.worker_bits + self.sequence_bits))
                | (worker << self.sequence_bits)
                | sequence,
        )
    }
    pub fn decompose(&self, id: u64) -> Option<(i64, u64, u64)> {
        if !self.valid() || id >> 63 != 0 {
            return None;
        }
        let sequence = id & ((1u64 << self.sequence_bits) - 1);
        let worker = (id >> self.sequence_bits) & ((1u64 << self.worker_bits) - 1);
        let rel = id >> (self.worker_bits + self.sequence_bits);
        let unix_ms = self.epoch_ms.checked_add(i64::try_from(rel).ok()?)?;
        Some((unix_ms, worker, sequence))
    }
    /// First/last id of a millisecond (range-scan bounds).
    pub fn ms_range(&self, unix_ms: i64) -> Option<(u64, u64)> {
        let lo = self.compose(unix_ms, 0, 0)?;
        let hi = lo | ((1u64 << (self.worker_bits + self.sequence_bits)) - 1);
        Some((lo, hi))
    }
}

/// What a monotonic generator does when the wall clock
/// moves backwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollbackPolicy17 {
    /// Refuse to mint until the clock catches up.
    Refuse,
    /// Keep minting at the last timestamp (borrowed time),
    /// incrementing the sequence; refuse when it exhausts.
    Borrow,
}

/// Monotonic Snowflake generator over caller-supplied wall
/// readings: strictly increasing ids or an explicit
/// refusal, never a duplicate. Sequence exhaustion within
/// one millisecond also refuses (the caller waits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnowflakeGenerator17 {
    pub layout: SnowflakeLayout17,
    pub worker: u64,
    pub policy: RollbackPolicy17,
    pub last_ms: i64,
    pub sequence: u64,
    pub minted: u64,
}

impl SnowflakeGenerator17 {
    pub fn new(layout: SnowflakeLayout17, worker: u64, policy: RollbackPolicy17) -> Option<Self> {
        if !layout.valid() || worker >> layout.worker_bits != 0 {
            return None;
        }
        Some(Self {
            layout,
            worker,
            policy,
            last_ms: i64::MIN,
            sequence: 0,
            minted: 0,
        })
    }
    pub fn next_id(&mut self, now_ms: i64) -> Option<u64> {
        // A forged generator (invalid layout, worker wider
        // than the layout) is refused before any shift by
        // its bit widths — and, like every refusal below,
        // without mutating state.
        if !self.layout.valid() || self.worker >> self.layout.worker_bits != 0 {
            return None;
        }
        if !bounded_unix_ms17(now_ms) || self.minted >= MAX_GENERATED_IDS17 as u64 {
            return None;
        }
        // Compute the candidate (timestamp, sequence)
        // without touching `self`, and commit only once
        // `compose` has accepted it. Mutating first meant
        // a refused mint (e.g. a timestamp beyond the
        // layout's range, which reset the sequence to 0)
        // left the generator able to reissue an id it had
        // already minted at the previous timestamp.
        let (effective, sequence) = if now_ms > self.last_ms {
            (now_ms, 0)
        } else if now_ms == self.last_ms || self.policy == RollbackPolicy17::Borrow {
            // Same ms, or borrowed time under rollback.
            let sequence = self.sequence.checked_add(1)?;
            if sequence >> self.layout.sequence_bits != 0 {
                return None; // exhausted; caller waits a ms
            }
            (self.last_ms, sequence)
        } else {
            return None; // rollback under Refuse
        };
        let id = self.layout.compose(effective, self.worker, sequence)?;
        self.last_ms = effective;
        self.sequence = sequence;
        self.minted += 1;
        Some(id)
    }
}

// ---------------------------------------------------------------------
// 4. Chinese lunisolar calendar (packed table, 1900-2100)
// ---------------------------------------------------------------------

/// Packed year data, 1900..=2100: low nibble = leap month
/// (0 = none), bit 16 = leap month has 30 days (else 29),
/// bits 15..4 = month lengths (1 = 30 days, 0 = 29) for
/// months 1..12. The standard arithmetic-calendar table.
const CHINESE_YEAR_INFO17: [u32; 201] = [
    0x04bd8, 0x04ae0, 0x0a570, 0x054d5, 0x0d260, 0x0d950, 0x16554, 0x056a0, 0x09ad0, 0x055d2,
    0x04ae0, 0x0a5b6, 0x0a4d0, 0x0d250, 0x1d255, 0x0b540, 0x0d6a0, 0x0ada2, 0x095b0, 0x14977,
    0x04970, 0x0a4b0, 0x0b4b5, 0x06a50, 0x06d40, 0x1ab54, 0x02b60, 0x09570, 0x052f2, 0x04970,
    0x06566, 0x0d4a0, 0x0ea50, 0x06e95, 0x05ad0, 0x02b60, 0x186e3, 0x092e0, 0x1c8d7, 0x0c950,
    0x0d4a0, 0x1d8a6, 0x0b550, 0x056a0, 0x1a5b4, 0x025d0, 0x092d0, 0x0d2b2, 0x0a950, 0x0b557,
    0x06ca0, 0x0b550, 0x15355, 0x04da0, 0x0a5b0, 0x14573, 0x052b0, 0x0a9a8, 0x0e950, 0x06aa0,
    0x0aea6, 0x0ab50, 0x04b60, 0x0aae4, 0x0a570, 0x05260, 0x0f263, 0x0d950, 0x05b57, 0x056a0,
    0x096d0, 0x04dd5, 0x04ad0, 0x0a4d0, 0x0d4d4, 0x0d250, 0x0d558, 0x0b540, 0x0b6a0, 0x195a6,
    0x095b0, 0x049b0, 0x0a974, 0x0a4b0, 0x0b27a, 0x06a50, 0x06d40, 0x0af46, 0x0ab60, 0x09570,
    0x04af5, 0x04970, 0x064b0, 0x074a3, 0x0ea50, 0x06b58, 0x055c0, 0x0ab60, 0x096d5, 0x092e0,
    0x0c960, 0x0d954, 0x0d4a0, 0x0da50, 0x07552, 0x056a0, 0x0abb7, 0x025d0, 0x092d0, 0x0cab5,
    0x0a950, 0x0b4a0, 0x0baa4, 0x0ad50, 0x055d9, 0x04ba0, 0x0a5b0, 0x15176, 0x052b0, 0x0a930,
    0x07954, 0x06aa0, 0x0ad50, 0x05b52, 0x04b60, 0x0a6e6, 0x0a4e0, 0x0d260, 0x0ea65, 0x0d530,
    0x05aa0, 0x076a3, 0x096d0, 0x04afb, 0x04ad0, 0x0a4d0, 0x1d0b6, 0x0d250, 0x0d520, 0x0dd45,
    0x0b5a0, 0x056d0, 0x055b2, 0x049b0, 0x0a577, 0x0a4b0, 0x0aa50, 0x1b255, 0x06d20, 0x0ada0,
    0x14b63, 0x09370, 0x049f8, 0x04970, 0x064b0, 0x168a6, 0x0ea50, 0x06b20, 0x1a6c4, 0x0aae0,
    0x0a2e0, 0x0d2e3, 0x0c960, 0x0d557, 0x0d4a0, 0x0da50, 0x05d55, 0x056a0, 0x0a6d0, 0x055d4,
    0x052d0, 0x0a9b8, 0x0a950, 0x0b4a0, 0x0b6a6, 0x0ad50, 0x055a0, 0x0aba4, 0x0a5b0, 0x052b0,
    0x0b273, 0x06930, 0x07337, 0x06aa0, 0x0ad50, 0x14b55, 0x04b60, 0x0a570, 0x054e4, 0x0d160,
    0x0e968, 0x0d520, 0x0daa0, 0x16aa6, 0x056d0, 0x04ae0, 0x0a9d4, 0x0a2d0, 0x0d150, 0x0f252,
    0x0d520,
];

fn chinese_info17(year: i64) -> Option<u32> {
    if !(CHINESE_FIRST_YEAR17..=CHINESE_LAST_YEAR17).contains(&year) {
        return None;
    }
    CHINESE_YEAR_INFO17
        .get((year - CHINESE_FIRST_YEAR17) as usize)
        .copied()
}

/// Leap month of a Chinese year (1–12), or 0 for none.
/// `None` outside 1900–2100.
pub fn chinese_leap_month17(year: i64) -> Option<u32> {
    Some(chinese_info17(year)? & 0xf)
}

/// Days in a Chinese month; `leap` selects the leap month
/// of that number (refused when the year has no such leap).
pub fn chinese_month_days17(year: i64, month: u32, leap: bool) -> Option<u32> {
    let info = chinese_info17(year)?;
    if !(1..=12).contains(&month) {
        return None;
    }
    if leap {
        if info & 0xf != month {
            return None;
        }
        return Some(if info & 0x1_0000 != 0 { 30 } else { 29 });
    }
    Some(if info & (0x1_0000 >> month) != 0 {
        30
    } else {
        29
    })
}

/// Days in a Chinese year (353–355, or 383–385 with leap).
pub fn chinese_year_days17(year: i64) -> Option<u32> {
    let info = chinese_info17(year)?;
    let leap_days = match chinese_leap_month17(year)? {
        0 => 0,
        m => chinese_month_days17(year, m, true)?,
    };
    // 12 months of 29 = 348, plus one per 30-day month.
    Some(348 + (info & 0xfff0).count_ones() + leap_days)
}

/// A Chinese lunisolar date. Public fields can be forged;
/// every consumer re-validates through
/// [`ChineseDate17::valid`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChineseDate17 {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub leap_month: bool,
}

impl ChineseDate17 {
    pub fn new(year: i64, month: u32, day: u32, leap_month: bool) -> Option<Self> {
        let date = Self {
            year,
            month,
            day,
            leap_month,
        };
        if date.valid() {
            Some(date)
        } else {
            None
        }
    }
    pub fn valid(&self) -> bool {
        match chinese_month_days17(self.year, self.month, self.leap_month) {
            Some(days) => self.day >= 1 && self.day <= days,
            None => false,
        }
    }
}

/// Gregorian date of Chinese New Year (lunar 1/1) for a
/// Chinese year. The table anchors at 1900-01-31 = lunar
/// 1900-01-01; summation is bounded by the 201-year table.
pub fn chinese_new_year17(year: i64) -> Option<CivilDate> {
    chinese_info17(year)?;
    let mut days = days_from_civil(1900, 1, 31);
    let mut y = CHINESE_FIRST_YEAR17;
    while y < year {
        days = days.checked_add(i64::from(chinese_year_days17(y)?))?;
        y += 1;
    }
    CivilDate::from_days(days)
}

/// Gregorian → Chinese. `None` for a forged date or one
/// outside 1900-01-31 ..= end of lunar 2100.
pub fn chinese_from_gregorian17(date: CivilDate) -> Option<ChineseDate17> {
    if !valid_civil17(date) {
        return None;
    }
    let anchor = days_from_civil(1900, 1, 31);
    let mut offset = days_from_civil(date.year, date.month, date.day).checked_sub(anchor)?;
    if offset < 0 {
        return None;
    }
    let mut year = CHINESE_FIRST_YEAR17;
    loop {
        let year_days = i64::from(chinese_year_days17(year)?);
        if offset < year_days {
            break;
        }
        offset -= year_days;
        year += 1;
        if year > CHINESE_LAST_YEAR17 {
            return None;
        }
    }
    let leap = chinese_leap_month17(year)?;
    let mut month = 1;
    loop {
        let days = i64::from(chinese_month_days17(year, month, false)?);
        if offset < days {
            return ChineseDate17::new(year, month, (offset + 1) as u32, false);
        }
        offset -= days;
        if month == leap {
            let leap_days = i64::from(chinese_month_days17(year, month, true)?);
            if offset < leap_days {
                return ChineseDate17::new(year, month, (offset + 1) as u32, true);
            }
            offset -= leap_days;
        }
        month += 1;
        if month > 12 {
            return None;
        }
    }
}

/// Chinese → Gregorian, re-validating the (possibly
/// forged) Chinese date first.
pub fn gregorian_from_chinese17(date: ChineseDate17) -> Option<CivilDate> {
    if !date.valid() {
        return None;
    }
    let mut days = chinese_new_year17(date.year)?.to_days();
    let leap = chinese_leap_month17(date.year)?;
    let mut month = 1;
    while month < date.month {
        days += i64::from(chinese_month_days17(date.year, month, false)?);
        if month == leap {
            days += i64::from(chinese_month_days17(date.year, month, true)?);
        }
        month += 1;
    }
    if date.leap_month {
        days += i64::from(chinese_month_days17(date.year, date.month, false)?);
    }
    days += i64::from(date.day) - 1;
    CivilDate::from_days(days)
}

pub const CHINESE_ZODIAC17: [&str; 12] = [
    "Rat", "Ox", "Tiger", "Rabbit", "Dragon", "Snake", "Horse", "Goat", "Monkey", "Rooster", "Dog",
    "Pig",
];
pub const CHINESE_STEMS17: [&str; 10] = [
    "Jia", "Yi", "Bing", "Ding", "Wu", "Ji", "Geng", "Xin", "Ren", "Gui",
];
pub const CHINESE_BRANCHES17: [&str; 12] = [
    "Zi", "Chou", "Yin", "Mao", "Chen", "Si", "Wu", "Wei", "Shen", "You", "Xu", "Hai",
];

/// Zodiac animal and sexagenary stem-branch of a Chinese
/// year (2024 = Jia-Chen, Dragon). Any year is accepted —
/// the cycle is arithmetic — but extremes are refused so
/// the `year - 4` shift cannot overflow.
pub fn chinese_year_name17(year: i64) -> Option<(&'static str, &'static str, &'static str)> {
    if year.unsigned_abs() > 1_000_000 {
        return None;
    }
    let idx = (year - 4).rem_euclid(60);
    Some((
        CHINESE_STEMS17[(idx % 10) as usize],
        CHINESE_BRANCHES17[(idx % 12) as usize],
        CHINESE_ZODIAC17[(idx % 12) as usize],
    ))
}

/// Gregorian dates of the major lunar festivals of a
/// Chinese year: New Year (1/1), Lantern (1/15), Dragon
/// Boat (5/5), Qixi (7/7), Mid-Autumn (8/15), Double
/// Ninth (9/9) and Laba (12/8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChineseFestivals17 {
    pub new_year: CivilDate,
    pub lantern: CivilDate,
    pub dragon_boat: CivilDate,
    pub qixi: CivilDate,
    pub mid_autumn: CivilDate,
    pub double_ninth: CivilDate,
    pub laba: CivilDate,
}

pub fn chinese_festivals17(year: i64) -> Option<ChineseFestivals17> {
    let festival = |month: u32, day: u32| {
        gregorian_from_chinese17(ChineseDate17::new(year, month, day, false)?)
    };
    Some(ChineseFestivals17 {
        new_year: festival(1, 1)?,
        lantern: festival(1, 15)?,
        dragon_boat: festival(5, 5)?,
        qixi: festival(7, 7)?,
        mid_autumn: festival(8, 15)?,
        double_ninth: festival(9, 9)?,
        laba: festival(12, 8)?,
    })
}

/// Add `months` Chinese months (leap months count as
/// months; landing day clamps to the target month's
/// length). Bounded to ±2400 months and to the table.
pub fn chinese_add_months17(date: ChineseDate17, months: i64) -> Option<ChineseDate17> {
    if !date.valid() || months.unsigned_abs() > 2_400 {
        return None;
    }
    // Ordinal month index counting leap months: walk the
    // table (at most 201*13 steps — bounded by construction).
    let mut sequence: Vec<(i64, u32, bool)> = Vec::new();
    for year in CHINESE_FIRST_YEAR17..=CHINESE_LAST_YEAR17 {
        let leap = chinese_leap_month17(year)?;
        for month in 1..=12 {
            sequence.push((year, month, false));
            if month == leap {
                sequence.push((year, month, true));
            }
        }
    }
    let pos = sequence
        .iter()
        .position(|&entry| entry == (date.year, date.month, date.leap_month))?;
    let target = i64::try_from(pos).ok()?.checked_add(months)?;
    let (year, month, leap) = *sequence.get(usize::try_from(target).ok()?)?;
    let days = chinese_month_days17(year, month, leap)?;
    ChineseDate17::new(year, month, date.day.min(days), leap)
}

// ---------------------------------------------------------------------
// 5. EDTF / ISO 8601-2 dates
// ---------------------------------------------------------------------

/// Precision of an EDTF date.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdtfPrecision17 {
    Year,
    Month,
    Day,
    Season,
}

/// A parsed EDTF date (levels 0–2 subset): a possibly
/// qualified, possibly partially unspecified date, or a
/// season, or an extended (`Y`) year. `earliest`/`latest`
/// are the inclusive Gregorian bounds the expression can
/// denote; qualifiers (`?` uncertain, `~` approximate,
/// `%` both) do not widen the bounds — they are metadata,
/// as in the standard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdtfDate17 {
    pub precision: EdtfPrecision17,
    pub uncertain: bool,
    pub approximate: bool,
    pub earliest: CivilDate,
    pub latest: CivilDate,
    /// Season code 21–24 when `precision` is Season.
    pub season: Option<u32>,
}

fn edtf_year_bounds17(year: i64) -> Option<(CivilDate, CivilDate)> {
    // CivilDate supports -9999..=9999; year±1 never computed
    // on an unvalidated value.
    Some((CivilDate::new(year, 1, 1)?, CivilDate::new(year, 12, 31)?))
}

/// Strip one component qualifier (`?` uncertain, `~`
/// approximate, `%` both) prefixing a date component, as
/// in `1985-?04-12`. Stacked qualifiers are refused.
fn strip_component_qualifier17<'a>(
    part: &'a str,
    uncertain: &mut bool,
    approximate: &mut bool,
) -> Option<&'a str> {
    let mut chars = part.chars();
    match chars.next() {
        Some('?') => *uncertain = true,
        Some('~') => *approximate = true,
        Some('%') => {
            *uncertain = true;
            *approximate = true;
        }
        _ => return Some(part),
    }
    let rest = chars.as_str();
    if rest.starts_with(['?', '~', '%']) {
        return None;
    }
    Some(rest)
}

fn parse_digits17(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 12 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<i64>().ok()
}

/// Parse one EDTF date (not an interval/set; see
/// [`edtf_parse_interval17`] / [`edtf_parse_set17`]).
/// Supported: `YYYY`, `YYYY-MM`, `YYYY-MM-DD`, negative
/// and `Y`-prefixed extended years (bounded to the
/// `CivilDate` range), qualifiers `?`/`~`/`%` at the end
/// or before a component, unspecified digits (`198X`,
/// `19XX`, `1985-XX`, `1985-04-XX`), and seasons
/// `YYYY-21`..`YYYY-24` (spring..winter, northern bounds).
pub fn edtf_parse17(text: &str) -> Option<EdtfDate17> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_TEXT17 {
        return None;
    }
    let mut uncertain = false;
    let mut approximate = false;
    let mut body = text;
    // Trailing qualifier applies to the whole date.
    if let Some(stripped) = body.strip_suffix('?') {
        uncertain = true;
        body = stripped;
    } else if let Some(stripped) = body.strip_suffix('~') {
        approximate = true;
        body = stripped;
    } else if let Some(stripped) = body.strip_suffix('%') {
        uncertain = true;
        approximate = true;
        body = stripped;
    }
    if body.ends_with(['?', '~', '%']) {
        return None; // stacked qualifiers
    }
    // A qualifier before the year component (?1985-04-12).
    body = strip_component_qualifier17(body, &mut uncertain, &mut approximate)?;
    // Extended year: Y-12345 / Y12345 (sign optional).
    if let Some(rest) = body.strip_prefix('Y') {
        let (sign, digits) = match rest.strip_prefix('-') {
            Some(d) => (-1i64, d),
            None => (1i64, rest.strip_prefix('+').unwrap_or(rest)),
        };
        let year = sign.checked_mul(parse_digits17(digits)?)?;
        let (earliest, latest) = edtf_year_bounds17(year)?;
        return Some(EdtfDate17 {
            precision: EdtfPrecision17::Year,
            uncertain,
            approximate,
            earliest,
            latest,
            season: None,
        });
    }
    // Split sign, then YYYY[-MM[-DD]] with X allowed in the
    // year (trailing digits) and whole-component XX.
    let (sign, rest) = match body.strip_prefix('-') {
        Some(d) => (-1i64, d),
        None => (1i64, body),
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() > 3 {
        return None;
    }
    let year_part = parts[0].trim_end_matches(['?', '~', '%']);
    if parts[0].len() - year_part.len() > 1 {
        return None; // stacked component qualifiers
    }
    if parts[0].len() != year_part.len() {
        uncertain |= parts[0].contains('?') || parts[0].contains('%');
        approximate |= parts[0].contains('~') || parts[0].contains('%');
    }
    if year_part.len() != 4 {
        return None;
    }
    // Unspecified trailing year digits widen the range.
    let x_count = year_part.bytes().filter(|&b| b == b'X').count();
    if x_count > 0 {
        if !year_part
            .bytes()
            .take(4 - x_count)
            .all(|b| b.is_ascii_digit())
            || !year_part.bytes().skip(4 - x_count).all(|b| b == b'X')
            || parts.len() > 1
        {
            return None;
        }
        let prefix: i64 = if x_count == 4 {
            0
        } else {
            parse_digits17(&year_part[..4 - x_count])?
        };
        let span = 10i64.checked_pow(x_count as u32)?;
        let lo = sign * prefix * span;
        let hi = sign * (prefix * span + span - 1);
        let (first, last) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        return Some(EdtfDate17 {
            precision: EdtfPrecision17::Year,
            uncertain,
            approximate,
            earliest: CivilDate::new(first, 1, 1)?,
            latest: CivilDate::new(last, 12, 31)?,
            season: None,
        });
    }
    let year = sign.checked_mul(parse_digits17(year_part)?)?;
    if parts.len() == 1 {
        let (earliest, latest) = edtf_year_bounds17(year)?;
        return Some(EdtfDate17 {
            precision: EdtfPrecision17::Year,
            uncertain,
            approximate,
            earliest,
            latest,
            season: None,
        });
    }
    let month_part = strip_component_qualifier17(parts[1], &mut uncertain, &mut approximate)?;
    if month_part == "XX" {
        if parts.len() > 2 {
            return None;
        }
        let (earliest, latest) = edtf_year_bounds17(year)?;
        return Some(EdtfDate17 {
            precision: EdtfPrecision17::Month,
            uncertain,
            approximate,
            earliest,
            latest,
            season: None,
        });
    }
    if month_part.len() != 2 {
        return None;
    }
    let month = u32::try_from(parse_digits17(month_part)?).ok()?;
    if (21..=24).contains(&month) {
        if parts.len() > 2 {
            return None;
        }
        // Northern-hemisphere season bounds; winter crosses
        // into year+1, guarded so 9999-24 is refused, not
        // wrapped.
        let (earliest, latest) = match month {
            21 => (CivilDate::new(year, 3, 1)?, CivilDate::new(year, 5, 31)?),
            22 => (CivilDate::new(year, 6, 1)?, CivilDate::new(year, 8, 31)?),
            23 => (CivilDate::new(year, 9, 1)?, CivilDate::new(year, 11, 30)?),
            _ => (
                CivilDate::new(year, 12, 1)?,
                CivilDate::new(
                    year.checked_add(1)?,
                    2,
                    days_in_month(year.checked_add(1)?, 2),
                )?,
            ),
        };
        return Some(EdtfDate17 {
            precision: EdtfPrecision17::Season,
            uncertain,
            approximate,
            earliest,
            latest,
            season: Some(month),
        });
    }
    if !(1..=12).contains(&month) {
        return None;
    }
    if parts.len() == 2 {
        return Some(EdtfDate17 {
            precision: EdtfPrecision17::Month,
            uncertain,
            approximate,
            earliest: CivilDate::new(year, month, 1)?,
            latest: CivilDate::new(year, month, days_in_month(year, month))?,
            season: None,
        });
    }
    let day_part = strip_component_qualifier17(parts[2], &mut uncertain, &mut approximate)?;
    if day_part == "XX" {
        return Some(EdtfDate17 {
            precision: EdtfPrecision17::Day,
            uncertain,
            approximate,
            earliest: CivilDate::new(year, month, 1)?,
            latest: CivilDate::new(year, month, days_in_month(year, month))?,
            season: None,
        });
    }
    if day_part.len() != 2 {
        return None;
    }
    let day = u32::try_from(parse_digits17(day_part)?).ok()?;
    let date = CivilDate::new(year, month, day)?;
    Some(EdtfDate17 {
        precision: EdtfPrecision17::Day,
        uncertain,
        approximate,
        earliest: date,
        latest: date,
        season: None,
    })
}

/// An EDTF interval `start/end`; either end may be open
/// (`..`) or unknown (empty), represented as `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdtfInterval17 {
    pub start: Option<EdtfDate17>,
    pub end: Option<EdtfDate17>,
}

pub fn edtf_parse_interval17(text: &str) -> Option<EdtfInterval17> {
    let text = text.trim();
    if text.len() > MAX_TEXT17 {
        return None;
    }
    let (a, b) = text.split_once('/')?;
    let parse_end = |part: &str| -> Option<Option<EdtfDate17>> {
        let part = part.trim();
        if part.is_empty() || part == ".." {
            return Some(None);
        }
        edtf_parse17(part).map(Some)
    };
    let start = parse_end(a)?;
    let end = parse_end(b)?;
    if start.is_none() && end.is_none() {
        return None; // open at both ends denotes nothing
    }
    if let (Some(s), Some(e)) = (start, end) {
        if s.earliest.to_days() > e.latest.to_days() {
            return None; // ends before it starts
        }
    }
    Some(EdtfInterval17 { start, end })
}

/// An EDTF choice set: `[1985, 1986]` (one of) or
/// `{1985, 1986}` (all of). Returns the alternatives and
/// whether it is a one-of set; bounded alternatives.
pub fn edtf_parse_set17(text: &str) -> Option<(Vec<EdtfDate17>, bool)> {
    let text = text.trim();
    if text.len() > MAX_TEXT17 {
        return None;
    }
    let (inner, one_of) =
        if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
            (inner, true)
        } else if let Some(inner) = text.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
            (inner, false)
        } else {
            return None;
        };
    let parts: Vec<&str> = inner.split(',').collect();
    if parts.is_empty() || parts.len() > MAX_EDTF_CHOICES17 {
        return None;
    }
    let mut out: Vec<EdtfDate17> = Vec::new();
    for part in parts {
        let parsed = edtf_parse17(part.trim())?;
        if out.contains(&parsed) {
            return None; // duplicate alternative
        }
        out.push(parsed);
    }
    Some((out, one_of))
}

/// A forged `EdtfDate17` (public fields) must satisfy
/// the parser's invariants: ordered valid bounds whose
/// shape matches the precision (a year is Jan 1..Dec 31
/// of one year or an unspecified-digit span, a month is
/// one month or a whole year, a day is one day or one
/// month, a season is exactly its season bounds), and a
/// season code present exactly for seasons.
fn edtf_valid17(date: &EdtfDate17) -> bool {
    if !valid_civil17(date.earliest)
        || !valid_civil17(date.latest)
        || date.earliest.to_days() > date.latest.to_days()
    {
        return false;
    }
    let (e, l) = (date.earliest, date.latest);
    let month_end = |d: CivilDate| d.day == days_in_month(d.year, d.month);
    match date.precision {
        EdtfPrecision17::Year => {
            date.season.is_none()
                && (e.month, e.day) == (1, 1)
                && (l.month, l.day) == (12, 31)
                && edtf_year_span17(e.year, l.year).is_some()
        }
        EdtfPrecision17::Month => {
            date.season.is_none()
                && e.day == 1
                && month_end(l)
                && ((e.year, e.month) == (l.year, l.month)
                    || (e.year == l.year && e.month == 1 && l.month == 12))
        }
        EdtfPrecision17::Day => {
            date.season.is_none()
                && (e == l
                    || (e.day == 1 && month_end(l) && (e.year, e.month) == (l.year, l.month)))
        }
        EdtfPrecision17::Season => {
            let Some(season) = date.season else {
                return false;
            };
            let bounds = match season {
                21 => (CivilDate::new(e.year, 3, 1), CivilDate::new(e.year, 5, 31)),
                22 => (CivilDate::new(e.year, 6, 1), CivilDate::new(e.year, 8, 31)),
                23 => (CivilDate::new(e.year, 9, 1), CivilDate::new(e.year, 11, 30)),
                24 => (
                    CivilDate::new(e.year, 12, 1),
                    e.year
                        .checked_add(1)
                        .and_then(|y| CivilDate::new(y, 2, days_in_month(y, 2))),
                ),
                _ => return false,
            };
            bounds.0 == Some(e) && bounds.1 == Some(l)
        }
    }
}

/// Unspecified-digit count for a year span: `Some(0)` for
/// one year, `Some(n)` for an aligned 10^n-year span
/// (`198X`, `19XX`, ...; negative spans run downward).
fn edtf_year_span17(first: i64, last: i64) -> Option<u32> {
    if first == last {
        return Some(0);
    }
    if (first, last) == (0, 9999) || (first, last) == (-9999, 0) {
        return Some(4); // XXXX / -XXXX
    }
    for x_count in 1..=4u32 {
        let span = 10i64.pow(x_count);
        // Positive: 1980..=1989 (including 0..=999 for
        // "0XXX"). Negative: -1989..=-1980 (including
        // -999..=0 for "-0XXX"). The old signum check
        // rejected every span touching year zero, so the
        // parser's own output was refused by consumers
        // (proof round 12).
        let aligned = if first >= 0 {
            first.rem_euclid(span) == 0
        } else if last <= 0 {
            last.rem_euclid(span) == 0
        } else {
            false
        };
        if last - first == span - 1 && aligned {
            return Some(x_count);
        }
    }
    None
}

fn edtf_format_year17(year: i64) -> String {
    if year < 0 {
        format!("-{:04}", year.unsigned_abs())
    } else {
        format!("{year:04}")
    }
}

/// Union bound of a set of EDTF dates (earliest of the
/// earliests, latest of the latests).
pub fn edtf_union_bound17(dates: &[EdtfDate17]) -> Option<(CivilDate, CivilDate)> {
    if dates.is_empty() || dates.len() > MAX_EDTF_CHOICES17 {
        return None;
    }
    let mut earliest = dates[0].earliest;
    let mut latest = dates[0].latest;
    for date in dates {
        if !edtf_valid17(date) {
            return None;
        }
        if date.earliest.to_days() < earliest.to_days() {
            earliest = date.earliest;
        }
        if date.latest.to_days() > latest.to_days() {
            latest = date.latest;
        }
    }
    Some((earliest, latest))
}

/// Does an EDTF date possibly / definitely contain a
/// Gregorian day? Possible = inside the bounds; definite =
/// the bounds are that single day.
pub fn edtf_contains17(date: &EdtfDate17, day: CivilDate) -> Option<(bool, bool)> {
    if !valid_civil17(day) || !edtf_valid17(date) {
        return None;
    }
    let d = day.to_days();
    let possible = date.earliest.to_days() <= d && d <= date.latest.to_days();
    let definite = possible && date.earliest == date.latest;
    Some((possible, definite))
}

/// Render an EDTF date back to canonical text at its
/// precision, including the unspecified-digit forms
/// (`198X`, `1985-XX`, `1985-04-XX`) its bounds denote.
/// Forged bounds that match no precision are refused.
pub fn edtf_format17(date: &EdtfDate17) -> Option<String> {
    if !edtf_valid17(date) {
        return None;
    }
    let qualifier = match (date.uncertain, date.approximate) {
        (true, true) => "%",
        (true, false) => "?",
        (false, true) => "~",
        (false, false) => "",
    };
    let (e, l) = (date.earliest, date.latest);
    let body = match date.precision {
        EdtfPrecision17::Year => {
            let x_count = edtf_year_span17(e.year, l.year)?;
            if x_count == 0 {
                edtf_format_year17(e.year)
            } else {
                // 1980..=1989 renders 198X (and the
                // negative span -1989..=-1980 as -198X),
                // not the first year of the span.
                let anchor = if e.year < 0 { l.year } else { e.year };
                let digits = format!("{:04}", anchor.unsigned_abs());
                let keep = 4 - x_count as usize;
                format!(
                    "{}{}{}",
                    if e.year < 0 { "-" } else { "" },
                    &digits[..keep],
                    "X".repeat(x_count as usize)
                )
            }
        }
        EdtfPrecision17::Month => {
            if e.month == 1 && l.month == 12 && e.year == l.year {
                format!("{}-XX", edtf_format_year17(e.year))
            } else {
                format!("{}-{:02}", edtf_format_year17(e.year), e.month)
            }
        }
        EdtfPrecision17::Day => {
            if e == l {
                format!("{}-{:02}-{:02}", edtf_format_year17(e.year), e.month, e.day)
            } else {
                format!("{}-{:02}-XX", edtf_format_year17(e.year), e.month)
            }
        }
        EdtfPrecision17::Season => {
            format!("{}-{:02}", edtf_format_year17(e.year), date.season?)
        }
    };
    Some(format!("{body}{qualifier}"))
}

// ---------------------------------------------------------------------
// 6. MIDI musical time: tempo maps, divisions, metronome, polyrhythm
// ---------------------------------------------------------------------

/// Microseconds per quarter note <-> BPM. The MIDI default
/// tempo is 500_000 µs/qn = 120 BPM.
pub fn midi_bpm_from_us_per_quarter17(us_per_quarter: u32) -> Option<f64> {
    if us_per_quarter == 0 {
        return None;
    }
    Some(60_000_000.0 / f64::from(us_per_quarter))
}

pub fn midi_us_per_quarter_from_bpm17(bpm: f64) -> Option<u32> {
    if !finite_in17(bpm, 1.0, 1_000.0) {
        return None;
    }
    let us = (60_000_000.0 / bpm).round();
    if !(1.0..=16_777_215.0).contains(&us) {
        return None; // tempo meta-event is 24-bit
    }
    Some(us as u32)
}

/// MIDI header division word: positive = ticks per quarter
/// note (PPQ); negative high byte = SMPTE frames/sec
/// (24, 25, 29.97 drop, 30) with ticks per frame.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum MidiDivision17 {
    Ppq(u16),
    Smpte { fps: f64, ticks_per_frame: u8 },
}

pub fn midi_parse_division17(word: u16) -> Option<MidiDivision17> {
    if word & 0x8000 == 0 {
        if word == 0 {
            return None;
        }
        return Some(MidiDivision17::Ppq(word));
    }
    let fps_code = (word >> 8) as i8; // negative: -24, -25, -29, -30
    let ticks_per_frame = (word & 0xff) as u8;
    if ticks_per_frame == 0 {
        return None;
    }
    let fps = match fps_code {
        -24 => 24.0,
        -25 => 25.0,
        -29 => 29.97,
        -30 => 30.0,
        _ => return None,
    };
    Some(MidiDivision17::Smpte {
        fps,
        ticks_per_frame,
    })
}

pub fn midi_format_division17(division: MidiDivision17) -> Option<u16> {
    match division {
        MidiDivision17::Ppq(ppq) => {
            if ppq == 0 || ppq & 0x8000 != 0 {
                None
            } else {
                Some(ppq)
            }
        }
        MidiDivision17::Smpte {
            fps,
            ticks_per_frame,
        } => {
            if ticks_per_frame == 0 {
                return None;
            }
            let code: i8 = if (fps - 24.0).abs() < 0.01 {
                -24
            } else if (fps - 25.0).abs() < 0.01 {
                -25
            } else if (fps - 29.97).abs() < 0.01 {
                -29
            } else if (fps - 30.0).abs() < 0.01 {
                -30
            } else {
                return None;
            };
            Some(((code as u8 as u16) << 8) | u16::from(ticks_per_frame))
        }
    }
}

/// One tempo-map event: at `tick`, tempo becomes
/// `us_per_quarter` until the next event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TempoEvent17 {
    pub tick: u64,
    pub us_per_quarter: u32,
}

/// A validated tempo map (strictly increasing ticks,
/// first event at tick 0, bounded length).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TempoMap17 {
    pub ppq: u16,
    pub events: Vec<TempoEvent17>,
}

impl TempoMap17 {
    pub fn new(ppq: u16, events: Vec<TempoEvent17>) -> Option<Self> {
        if ppq == 0 || ppq & 0x8000 != 0 || events.is_empty() || events.len() > MAX_TEMPO_EVENTS17 {
            return None;
        }
        if events[0].tick != 0 {
            return None;
        }
        for pair in events.windows(2) {
            if pair[1].tick <= pair[0].tick {
                return None;
            }
        }
        if events
            .iter()
            .any(|e| e.us_per_quarter == 0 || e.us_per_quarter > 16_777_215)
        {
            return None;
        }
        Some(Self { ppq, events })
    }
    pub fn valid(&self) -> bool {
        // Check the cap before touching the events: the
        // previous form cloned the whole vec into `new`
        // first, so a forged oversized map paid an
        // unbounded clone to be told it was invalid
        // (proof 24).
        self.ppq != 0
            && self.ppq & 0x8000 == 0
            && !self.events.is_empty()
            && self.events.len() <= MAX_TEMPO_EVENTS17
            && self.events[0].tick == 0
            && self
                .events
                .windows(2)
                .all(|pair| pair[1].tick > pair[0].tick)
            && self
                .events
                .iter()
                .all(|e| e.us_per_quarter != 0 && e.us_per_quarter <= 16_777_215)
    }
    /// Seconds at a tick: sum over segments, each segment
    /// `ticks * us_per_quarter / ppq` microseconds. Segment
    /// count is bounded by the map cap; tick differences
    /// are `u64` subtractions of ordered values.
    pub fn tick_to_secs(&self, tick: u64) -> Option<f64> {
        if !self.valid() {
            return None;
        }
        let mut micros: f64 = 0.0;
        for (i, event) in self.events.iter().enumerate() {
            if tick <= event.tick {
                break;
            }
            let seg_end = self
                .events
                .get(i + 1)
                .map_or(tick, |next| next.tick.min(tick));
            let seg_ticks = seg_end - event.tick;
            micros += seg_ticks as f64 * f64::from(event.us_per_quarter) / f64::from(self.ppq);
            if seg_end == tick {
                break;
            }
        }
        let secs = micros / 1_000_000.0;
        // Bounded to the secs_to_tick domain: an unbounded
        // tick otherwise read as a finite-but-absurd 1e26 s
        // that cannot round-trip (proof 24).
        if finite_in17(secs, 0.0, 1e12) {
            Some(secs)
        } else {
            None
        }
    }
    /// Inverse: tick at a time in seconds (rounded down to
    /// the tick containing it). Negative/non-finite refused.
    pub fn secs_to_tick(&self, secs: f64) -> Option<u64> {
        if !self.valid() || !finite_in17(secs, 0.0, 1e12) {
            return None;
        }
        let mut remaining_micros = secs * 1_000_000.0;
        for (i, event) in self.events.iter().enumerate() {
            let us_per_tick = f64::from(event.us_per_quarter) / f64::from(self.ppq);
            match self.events.get(i + 1) {
                Some(next) => {
                    let seg_ticks = next.tick - event.tick;
                    let seg_micros = seg_ticks as f64 * us_per_tick;
                    if remaining_micros < seg_micros - 1e-6 {
                        let within = ((remaining_micros + 1e-6) / us_per_tick).floor();
                        return event.tick.checked_add(within as u64);
                    }
                    remaining_micros -= seg_micros;
                }
                None => {
                    let within = ((remaining_micros + 1e-6) / us_per_tick).floor();
                    if within > u64::MAX as f64 {
                        return None;
                    }
                    return event.tick.checked_add(within as u64);
                }
            }
        }
        None
    }
    /// Tempo (BPM) in effect at a tick.
    pub fn bpm_at_tick(&self, tick: u64) -> Option<f64> {
        if !self.valid() {
            return None;
        }
        let mut current = self.events[0].us_per_quarter;
        for event in &self.events {
            if event.tick <= tick {
                current = event.us_per_quarter;
            } else {
                break;
            }
        }
        midi_bpm_from_us_per_quarter17(current)
    }
    /// Bar/beat position: (bar, beat-in-bar, tick-in-beat)
    /// for a time signature of `beats_per_bar` quarter-note
    /// beats (compound signatures are the caller's scaling).
    pub fn bar_beat(&self, tick: u64, beats_per_bar: u32) -> Option<(u64, u32, u64)> {
        if !self.valid() || beats_per_bar == 0 || beats_per_bar > 64 {
            return None;
        }
        let ticks_per_bar = u64::from(self.ppq) * u64::from(beats_per_bar);
        let bar = tick / ticks_per_bar;
        let within = tick % ticks_per_bar;
        let beat = (within / u64::from(self.ppq)) as u32;
        Some((bar, beat, within % u64::from(self.ppq)))
    }
}

/// Note-value durations in ticks at a PPQ: whole = 4
/// quarters. `dots` adds half/quarter/...; a triplet of
/// the value takes 2/3. Exact integer results only —
/// `None` when the PPQ cannot represent it exactly.
pub fn midi_note_ticks17(ppq: u16, denominator: u32, dots: u32, triplet: bool) -> Option<u64> {
    if ppq == 0
        || ppq & 0x8000 != 0
        || !denominator.is_power_of_two()
        || denominator > 128
        || dots > 3
    {
        return None;
    }
    // Whole note = 4*ppq ticks; value = whole / denominator.
    let whole = u64::from(ppq) * 4;
    if whole % u64::from(denominator) != 0 {
        return None;
    }
    let mut ticks = whole / u64::from(denominator);
    let mut add = ticks;
    for _ in 0..dots {
        if add % 2 != 0 {
            return None;
        }
        add /= 2;
        ticks = ticks.checked_add(add)?;
    }
    if triplet {
        if ticks % 3 != 0 {
            return None;
        }
        ticks = ticks / 3 * 2;
    }
    Some(ticks)
}

/// One metronome click.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MetronomeClick17 {
    pub index: u64,
    pub at_secs: f64,
    pub accent: bool,
    pub beat_in_bar: u32,
}

/// Metronome schedule: `beats` clicks at `bpm`, accent on
/// beat 0 of each `beats_per_bar`, optional swing delaying
/// off-beats (odd eighth positions when `subdivision` = 2)
/// by `swing` fraction of a subdivision (0..=0.75; 0.5 is
/// triplet swing). Bounded by [`MAX_BEATS17`].
pub fn metronome_schedule17(
    bpm: f64,
    beats_per_bar: u32,
    subdivision: u32,
    swing: f64,
    beats: usize,
) -> Option<Vec<MetronomeClick17>> {
    if !finite_in17(bpm, 1.0, 1_000.0)
        || beats_per_bar == 0
        || beats_per_bar > 64
        || subdivision == 0
        || subdivision > 16
        || !finite_in17(swing, 0.0, 0.75)
        || beats == 0
        || beats > MAX_BEATS17
    {
        return None;
    }
    let beat_secs = 60.0 / bpm;
    let sub_secs = beat_secs / f64::from(subdivision);
    let total = beats.checked_mul(subdivision as usize)?;
    if total > MAX_BEATS17 {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    for i in 0..total {
        let beat = i / subdivision as usize;
        let sub = i % subdivision as usize;
        let mut at = i as f64 * sub_secs;
        if sub % 2 == 1 {
            at += swing * sub_secs;
        }
        out.push(MetronomeClick17 {
            index: i as u64,
            at_secs: at,
            accent: sub == 0 && (beat as u32) % beats_per_bar == 0,
            beat_in_bar: (beat as u32) % beats_per_bar,
        });
    }
    Some(out)
}

/// Tap-tempo estimate: BPM from tap instants (seconds,
/// strictly increasing, at least 3 taps), using the median
/// inter-tap interval so one bad tap cannot skew it.
pub fn tap_tempo_bpm17(taps_secs: &[f64]) -> Option<f64> {
    if taps_secs.len() < 3 || taps_secs.len() > MAX_BEATS17 {
        return None;
    }
    let mut intervals: Vec<f64> = Vec::with_capacity(taps_secs.len() - 1);
    for pair in taps_secs.windows(2) {
        if !pair[0].is_finite() || !pair[1].is_finite() || pair[1] <= pair[0] {
            return None;
        }
        intervals.push(pair[1] - pair[0]);
    }
    intervals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = intervals[intervals.len() / 2];
    let bpm = 60.0 / median;
    if finite_in17(bpm, 1.0, 1_000.0) {
        Some(bpm)
    } else {
        None
    }
}

/// One hit in a merged polyrhythm.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PolyrhythmHit17 {
    pub at_secs: f64,
    /// Which voice (0 or 1).
    pub voice: u32,
    pub index_in_voice: u64,
}

/// Merge two voices playing `a` against `b` hits per cycle
/// of `cycle_secs`, for `cycles` cycles. Hits are sorted
/// by time (voice 0 first on ties — the downbeat unison).
/// Total hits bounded by [`MAX_BEATS17`].
pub fn polyrhythm17(a: u32, b: u32, cycle_secs: f64, cycles: u32) -> Option<Vec<PolyrhythmHit17>> {
    if a == 0 || b == 0 || a > 64 || b > 64 || cycles == 0 {
        return None;
    }
    if !finite_in17(cycle_secs, 0.001, 3_600.0) {
        return None;
    }
    let total = (u64::from(a) + u64::from(b)).checked_mul(u64::from(cycles))?;
    if total > MAX_BEATS17 as u64 {
        return None;
    }
    let mut hits = Vec::with_capacity(total as usize);
    for cycle in 0..u64::from(cycles) {
        let base = cycle as f64 * cycle_secs;
        for i in 0..u64::from(a) {
            hits.push(PolyrhythmHit17 {
                at_secs: base + i as f64 * cycle_secs / f64::from(a),
                voice: 0,
                index_in_voice: cycle * u64::from(a) + i,
            });
        }
        for i in 0..u64::from(b) {
            hits.push(PolyrhythmHit17 {
                at_secs: base + i as f64 * cycle_secs / f64::from(b),
                voice: 1,
                index_in_voice: cycle * u64::from(b) + i,
            });
        }
    }
    hits.sort_by(|x, y| {
        x.at_secs
            .partial_cmp(&y.at_secs)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(x.voice.cmp(&y.voice))
    });
    Some(hits)
}

/// Quantise a time (seconds) to the nearest grid step,
/// with strength 0..=1 (0 = unchanged, 1 = fully snapped)
/// and optional swing on odd steps. The grid is anchored
/// at 0; negative times are refused.
pub fn quantise_time17(at_secs: f64, grid_secs: f64, strength: f64, swing: f64) -> Option<f64> {
    if !finite_in17(at_secs, 0.0, 1e12)
        || !finite_in17(grid_secs, 1e-6, 3_600.0)
        || !finite_in17(strength, 0.0, 1.0)
        || !finite_in17(swing, 0.0, 0.75)
    {
        return None;
    }
    if strength == 0.0 {
        return Some(at_secs);
    }
    // Remainder form: step * grid loses the snap entirely
    // once the step count passes 2^53 (a 1e-6 grid at
    // 1e12 s), and refusing those inputs made strength 0
    // fail too. Parity for swing comes from the rounded
    // step index, whose f64 value is an exact integer.
    let step = (at_secs / grid_secs).round();
    let rem = at_secs.rem_euclid(grid_secs);
    let mut snapped = at_secs - rem;
    if rem >= grid_secs / 2.0 {
        snapped += grid_secs;
    }
    if step % 2.0 != 0.0 {
        snapped += swing * grid_secs;
    }
    Some(at_secs + (snapped - at_secs) * strength)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }

    // ---- radio ----

    #[test]
    fn dcf77_round_trip_and_parity() {
        // 2026-12-19 was a Saturday.
        let t = radio_time17(date(2026, 12, 19), 14, 35, false, false, false).unwrap();
        assert_eq!(t.weekday, 6);
        let bits = dcf77_encode17(&t).unwrap();
        assert_eq!(bits.len(), 59);
        assert_eq!(bits[20], 1);
        assert_eq!(dcf77_decode17(&bits), Some(t));
        // Flip any covered bit: parity or weekday must reject.
        for i in [21usize, 29, 36, 42, 50, 28, 35, 58] {
            let mut bad = bits.clone();
            bad[i] ^= 1;
            assert_eq!(dcf77_decode17(&bad), None, "bit {i}");
        }
        // DST form.
        let summer = radio_time17(date(2026, 7, 1), 2, 59, true, true, true).unwrap();
        let bits = dcf77_encode17(&summer).unwrap();
        assert_eq!((bits[16], bits[17], bits[18], bits[19]), (1, 1, 0, 1));
        assert_eq!(dcf77_decode17(&bits), Some(summer));
    }

    #[test]
    fn wwvb_round_trip_dst_forms() {
        for (dst, change) in [(false, false), (true, false), (false, true), (true, true)] {
            let t = radio_time17(date(2024, 2, 29), 23, 59, dst, change, true).unwrap();
            assert_eq!(t.day_of_year, 60);
            assert!(t.leap_year);
            let bits = wwvb_encode17(&t).unwrap();
            assert_eq!(bits.len(), 60);
            assert_eq!(bits[0], 2);
            assert_eq!(wwvb_decode17(&bits), Some(t), "{dst} {change}");
        }
        let t = radio_time17(date(2026, 1, 1), 0, 0, false, false, false).unwrap();
        let mut bits = wwvb_encode17(&t).unwrap();
        bits[9] = 0; // marker destroyed
        assert_eq!(wwvb_decode17(&bits), None);
        let mut bits = wwvb_encode17(&t).unwrap();
        bits[55] = 1; // 2026 is not a leap year
        assert_eq!(wwvb_decode17(&bits), None);
        let mut bits = wwvb_encode17(&t).unwrap();
        bits[40] = 1; // unused bit set
        assert_eq!(wwvb_decode17(&bits), None);
    }

    #[test]
    fn jjy_round_trip_and_leap_kinds() {
        let t = radio_time17(date(2025, 6, 15), 12, 34, false, false, true).unwrap();
        let bits = jjy_encode17(&t).unwrap();
        assert_eq!(jjy_decode17(&bits), Some(t));
        assert_eq!(jjy_leap_second_kind17(&bits), Some(true));
        let mut delete = bits.clone();
        delete[54] = 1;
        assert_eq!(jjy_leap_second_kind17(&delete), Some(false));
        // DST cannot be represented: encode refuses.
        let dst = radio_time17(date(2025, 6, 15), 12, 34, true, false, false).unwrap();
        assert_eq!(jjy_encode17(&dst), None);
        // Parity flip rejected.
        let mut bad = bits.clone();
        bad[37] ^= 1;
        assert_eq!(jjy_decode17(&bad), None);
    }

    #[test]
    fn radio_pulses_and_unix() {
        assert_eq!(radio_pulse_ms17(RadioSignal17::Dcf77, 1), Some(200));
        assert_eq!(radio_pulse_ms17(RadioSignal17::Dcf77, 2), None);
        assert_eq!(
            radio_symbol_from_pulse17(RadioSignal17::Wwvb, 790.0),
            Some(2)
        );
        assert_eq!(
            radio_symbol_from_pulse17(RadioSignal17::Jjy, 210.0),
            Some(2)
        );
        assert_eq!(radio_symbol_from_pulse17(RadioSignal17::Wwvb, 290.0), None);
        assert_eq!(
            radio_symbol_from_pulse17(RadioSignal17::Wwvb, f64::NAN),
            None
        );
        let t = radio_time17(date(1970 + 56, 1, 1), 1, 0, false, false, false).unwrap();
        // 2026-01-01 01:00 at +60 == 2026-01-01 00:00 UTC.
        let utc = radio_time17(date(2026, 1, 1), 0, 0, false, false, false).unwrap();
        assert_eq!(radio_frame_unix17(&t, 60), radio_frame_unix17(&utc, 0));
        assert_eq!(radio_frame_unix17(&t, 10_000), None);
    }

    // ---- logical clocks ----

    #[test]
    fn lamport_and_vector_causality() {
        let mut a = Lamport17::new(1);
        let mut b = Lamport17::new(2);
        assert_eq!(a.tick(), 1);
        assert_eq!(b.receive(a.counter), 2);
        assert_eq!(a.order(&b), std::cmp::Ordering::Less);
        let mut saturated = Lamport17 {
            counter: u64::MAX,
            node: 0,
        };
        assert_eq!(saturated.tick(), u64::MAX); // saturates, never wraps

        let mut v1 = VectorClock17::new(3).unwrap();
        let mut v2 = VectorClock17::new(3).unwrap();
        v1.tick(0).unwrap();
        v2.tick(1).unwrap();
        assert_eq!(v1.compare(&v2), Some(Causal17::Concurrent));
        v2.receive(&v1, 1).unwrap();
        assert_eq!(v1.compare(&v2), Some(Causal17::Before));
        assert_eq!(v2.compare(&v1), Some(Causal17::After));
        assert_eq!(v2.compare(&v2.clone()), Some(Causal17::Equal));
        assert_eq!(v2.total_events(), 3);
        assert_eq!(VectorClock17::new(0), None);
        assert_eq!(VectorClock17::new(MAX_CLOCK_NODES17 + 1), None);
        assert_eq!(v1.tick(99), None);
        let wrong_len = VectorClock17::new(2).unwrap();
        assert_eq!(v1.compare(&wrong_len), None);
        assert_eq!(v1.merge(&wrong_len), None);
    }

    #[test]
    fn causal_history_validation() {
        let mk = |counters: Vec<u64>, node: usize, from: Option<usize>| CausalEvent17 {
            clock: VectorClock17 { counters },
            node,
            received_from: from,
        };
        let good = vec![
            mk(vec![1, 0], 0, None),
            mk(vec![0, 1], 1, None),
            mk(vec![1, 2], 1, Some(0)),
            mk(vec![2, 2], 0, Some(2)),
        ];
        assert_eq!(causal_history_first_violation17(&good), None);
        let mut bad = good.clone();
        bad[2] = mk(vec![0, 2], 1, Some(0)); // forgot the merge
        assert_eq!(causal_history_first_violation17(&bad), Some(2));
        let mut future = good.clone();
        future[1] = mk(vec![1, 1], 1, Some(3));
        assert_eq!(causal_history_first_violation17(&future), Some(1));
        assert_eq!(causal_history_first_violation17(&[]), None);
        let huge: Vec<CausalEvent17> = (0..=MAX_CAUSAL_EVENTS17)
            .map(|_| mk(vec![1], 0, None))
            .collect();
        assert_eq!(causal_history_first_violation17(&huge), Some(usize::MAX));
    }

    #[test]
    fn hlc_monotonic_under_rollback() {
        let mut h = Hlc17::new(7);
        let t1 = h.tick(1_000).unwrap();
        let t2 = h.tick(500).unwrap(); // wall stepped back
        assert!(t2 > t1);
        assert_eq!(t2.physical_ms, 1_000);
        assert_eq!(t2.logical, 1);
        let remote = Hlc17 {
            physical_ms: 2_000,
            logical: 5,
            node: 9,
        };
        let t3 = h.receive(remote, 600).unwrap();
        assert_eq!((t3.physical_ms, t3.logical), (2_000, 6));
        let packed = t3.pack().unwrap();
        assert_eq!(Hlc17::unpack(packed), Some(t3));
        assert_eq!(Hlc17::unpack(u128::MAX), None);
        assert_eq!(h.tick(i64::MIN), None);
        assert_eq!(h.tick(i64::MAX), None);
        // Logical overflow spills into physical, checked.
        let mut edge = Hlc17 {
            physical_ms: 10,
            logical: u32::MAX,
            node: 0,
        };
        let spilled = edge.tick(10).unwrap();
        assert_eq!((spilled.physical_ms, spilled.logical), (11, 0));
    }

    #[test]
    fn truetime_and_version_vectors() {
        let a = TrueTime17::around(1_000, 10).unwrap();
        let b = TrueTime17::around(2_000, 10).unwrap();
        assert!(a.definitely_before(&b));
        assert!(!a.overlaps(&b));
        assert_eq!(a.commit_wait_ms(), Some(20));
        let c = TrueTime17::around(1_005, 10).unwrap();
        assert_eq!(a.intersect(&c), Some(TrueTime17::new(995, 1_010).unwrap()));
        assert_eq!(TrueTime17::new(10, 5), None);
        assert_eq!(TrueTime17::around(i64::MAX, 10), None);
        assert_eq!(TrueTime17::around(0, -1), None);

        let v1 = VersionVector17::normalised(&[(2, 1), (1, 3), (1, 2), (3, 0)]).unwrap();
        assert_eq!(v1.entries, vec![(1, 3), (2, 1)]);
        let mut v2 = v1.clone();
        v2.increment(2).unwrap();
        assert_eq!(v1.compare(&v2), Some(Causal17::Before));
        let concurrent = VersionVector17::normalised(&[(1, 4)]).unwrap();
        assert_eq!(v1.compare(&concurrent), Some(Causal17::Concurrent));
        let floor = VersionVector17::normalised(&[(1, 3)]).unwrap();
        assert_eq!(v2.prune_below(&floor).unwrap().entries, vec![(2, 2)]);
        let maximal =
            VersionVector17::maximal_indices17(&[v1.clone(), v2.clone(), concurrent]).unwrap();
        assert_eq!(maximal, vec![1, 2]);
    }

    // ---- identifiers ----

    #[test]
    fn uuid_v7_v6_round_trips() {
        let id = uuid_v7_17(1_700_000_000_000, 0xabc, 0x1234_5678_9abc_def0).unwrap();
        assert_eq!(uuid_version17(&id), Some(7));
        assert_eq!(uuid_unix_ms17(&id), Some(1_700_000_000_000));
        let text = uuid_format17(&id);
        assert_eq!(uuid_parse17(&text), Some(id));
        assert_eq!(uuid_parse17(&text.replace('-', "")), Some(id));
        assert_eq!(uuid_parse17(&text.to_uppercase()), Some(id));
        assert_eq!(uuid_v7_17(-1, 0, 0), None);
        assert_eq!(uuid_v7_17(0, 0x1000, 0), None);

        let v6 = uuid_v6_17(1_700_000_000_000, 5_000, 0x1234, 0x1122_3344_5566).unwrap();
        assert_eq!(uuid_version17(&v6), Some(6));
        assert_eq!(uuid_unix_ms17(&v6), Some(1_700_000_000_000));
        let v1 = uuid_v6_to_v1_17(&v6).unwrap();
        assert_eq!(uuid_version17(&v1), Some(1));
        assert_eq!(uuid_unix_ms17(&v1), Some(1_700_000_000_000));
        assert_eq!(uuid_v1_to_v6_17(&v1), Some(v6));
        // v6 sorts by time; v1 does not (the point of v6).
        let earlier = uuid_v6_17(1_699_000_000_000, 0, 0, 0).unwrap();
        assert!(earlier < v6);
        assert_eq!(uuid_parse17("not-a-uuid"), None);
        assert_eq!(uuid_parse17("018c2f3e-0000-7000-8000-00000000000g"), None);
        assert_eq!(uuid_parse17(&"a".repeat(300)), None);
    }

    #[test]
    fn ulid_ksuid_round_trips() {
        let ulid = ulid_encode17(1_700_000_000_000, 0x0123_4567_89ab_cdef_0123).unwrap();
        assert_eq!(ulid.len(), 26);
        assert_eq!(
            ulid_decode17(&ulid),
            Some((1_700_000_000_000, 0x0123_4567_89ab_cdef_0123))
        );
        assert_eq!(
            ulid_decode17(&ulid.to_lowercase()).map(|x| x.0),
            Some(1_700_000_000_000)
        );
        // First char beyond '7' overflows 128 bits.
        let mut bad = ulid.clone();
        bad.replace_range(0..1, "8");
        assert_eq!(ulid_decode17(&bad), None);
        assert_eq!(ulid_decode17("01ARZ3NDEKTSV4RRFFQ69G5FA"), None); // short
        assert_eq!(ulid_encode17(-5, 0), None);
        assert_eq!(ulid_encode17(0, 1 << 80), None);

        let ksuid = ksuid_encode17(1_700_000_000, 0xdead_beef).unwrap();
        assert_eq!(ksuid.len(), 27);
        assert_eq!(ksuid_decode17(&ksuid), Some((1_700_000_000, 0xdead_beef)));
        let zero = ksuid_encode17(KSUID_EPOCH17, 0).unwrap();
        assert_eq!(zero, "0".repeat(27));
        assert_eq!(ksuid_decode17(&zero), Some((KSUID_EPOCH17, 0)));
        assert_eq!(ksuid_encode17(KSUID_EPOCH17 - 1, 0), None);
        assert_eq!(ksuid_decode17(&"z".repeat(27)), None); // overflow
        assert_eq!(ksuid_decode17("short"), None);
    }

    #[test]
    fn snowflake_layouts_and_generator() {
        let layout = SnowflakeLayout17::TWITTER;
        let id = layout.compose(1_700_000_000_000, 42, 7).unwrap();
        assert_eq!(layout.decompose(id), Some((1_700_000_000_000, 42, 7)));
        let (lo, hi) = layout.ms_range(1_700_000_000_000).unwrap();
        assert!(lo <= id && id <= hi);
        assert_eq!(layout.compose(layout.epoch_ms - 1, 0, 0), None);
        assert_eq!(layout.compose(1_700_000_000_000, 1024, 0), None);
        assert_eq!(layout.decompose(1 << 63), None);
        let forged = SnowflakeLayout17 {
            epoch_ms: i64::MIN,
            worker_bits: 60,
            sequence_bits: 60,
        };
        assert_eq!(forged.compose(0, 0, 0), None);
        assert_eq!(forged.decompose(0), None);

        // Borrow policy: rollback keeps minting, strictly up.
        let mut gen = SnowflakeGenerator17::new(layout, 1, RollbackPolicy17::Borrow).unwrap();
        let a = gen.next_id(1_700_000_000_000).unwrap();
        let b = gen.next_id(1_699_999_999_000).unwrap();
        let c = gen.next_id(1_699_999_999_000).unwrap();
        assert!(a < b && b < c);
        assert_eq!(layout.decompose(c).unwrap().0, 1_700_000_000_000);
        // Refuse policy.
        let mut gen = SnowflakeGenerator17::new(layout, 1, RollbackPolicy17::Refuse).unwrap();
        gen.next_id(1_700_000_000_000).unwrap();
        assert_eq!(gen.next_id(1_699_999_999_999), None);
        assert!(gen.next_id(1_700_000_000_001).is_some());
        assert_eq!(gen.next_id(i64::MIN), None);
        // Sequence exhaustion within one ms (2-bit sequence).
        let tiny = SnowflakeLayout17 {
            epoch_ms: 0,
            worker_bits: 1,
            sequence_bits: 2,
        };
        let mut gen = SnowflakeGenerator17::new(tiny, 0, RollbackPolicy17::Borrow).unwrap();
        for _ in 0..4 {
            assert!(gen.next_id(1_000).is_some());
        }
        assert_eq!(gen.next_id(1_000), None);
        assert!(gen.next_id(1_001).is_some());
    }

    // ---- Chinese calendar ----

    #[test]
    fn chinese_known_dates() {
        // Chinese New Year dates (well-known).
        for (year, m, d) in [
            (2000, 2, 5),
            (2020, 1, 25),
            (2023, 1, 22),
            (2024, 2, 10),
            (2025, 1, 29),
            (2026, 2, 17),
        ] {
            assert_eq!(chinese_new_year17(year), Some(date(year, m, d)), "{year}");
            let lunar = chinese_from_gregorian17(date(year, m, d)).unwrap();
            assert_eq!(lunar, ChineseDate17::new(year, 1, 1, false).unwrap());
        }
        // Mid-Autumn 2024-09-17, Dragon Boat 2024-06-10.
        let festivals = chinese_festivals17(2024).unwrap();
        assert_eq!(festivals.mid_autumn, date(2024, 9, 17));
        assert_eq!(festivals.dragon_boat, date(2024, 6, 10));
        assert_eq!(festivals.lantern, date(2024, 2, 24));
        // 2023 had a leap 2nd month; 2025 a leap 6th.
        assert_eq!(chinese_leap_month17(2023), Some(2));
        assert_eq!(chinese_leap_month17(2025), Some(6));
        assert_eq!(chinese_leap_month17(2024), Some(0));
        assert_eq!(chinese_year_days17(2023), Some(384));
        assert_eq!(chinese_year_days17(2024), Some(354));
        // Zodiac / stem-branch.
        assert_eq!(chinese_year_name17(2024), Some(("Jia", "Chen", "Dragon")));
        assert_eq!(chinese_year_name17(2025), Some(("Yi", "Si", "Snake")));
        assert_eq!(chinese_year_name17(i64::MIN), None);
    }

    #[test]
    fn chinese_round_trip_sweep() {
        // Every day of 2023-2026 round-trips.
        let start = days_from_civil(2023, 1, 1);
        for offset in 0..1461 {
            let gregorian = CivilDate::from_days(start + offset).unwrap();
            let lunar = chinese_from_gregorian17(gregorian).unwrap();
            assert_eq!(gregorian_from_chinese17(lunar), Some(gregorian));
        }
        // Leap-month day round-trips and is distinct.
        let leap_day = ChineseDate17::new(2023, 2, 15, true).unwrap();
        let gregorian = gregorian_from_chinese17(leap_day).unwrap();
        assert_eq!(chinese_from_gregorian17(gregorian), Some(leap_day));
        // Forged / out-of-table refused.
        assert_eq!(ChineseDate17::new(2024, 2, 1, true), None); // no leap 2 in 2024
        assert_eq!(ChineseDate17::new(2024, 1, 31, false), None);
        assert_eq!(chinese_from_gregorian17(date(1900, 1, 30)), None);
        assert_eq!(chinese_from_gregorian17(date(2101, 6, 1)), None);
        assert_eq!(
            gregorian_from_chinese17(ChineseDate17 {
                year: i64::MAX,
                month: 1,
                day: 1,
                leap_month: false
            }),
            None
        );
        // Month arithmetic across a leap month and year end.
        let before_leap = ChineseDate17::new(2023, 2, 10, false).unwrap();
        assert_eq!(
            chinese_add_months17(before_leap, 1),
            ChineseDate17::new(2023, 2, 10, true)
        );
        assert_eq!(
            chinese_add_months17(before_leap, 2),
            ChineseDate17::new(2023, 3, 10, false)
        );
        assert_eq!(chinese_add_months17(before_leap, 100_000), None);
    }

    // ---- EDTF ----

    #[test]
    fn edtf_levels() {
        let day = edtf_parse17("1985-04-12").unwrap();
        assert_eq!(day.precision, EdtfPrecision17::Day);
        assert_eq!(day.earliest, date(1985, 4, 12));
        let month = edtf_parse17("1985-04").unwrap();
        assert_eq!(
            (month.earliest, month.latest),
            (date(1985, 4, 1), date(1985, 4, 30))
        );
        let year = edtf_parse17("1985").unwrap();
        assert_eq!(
            (year.earliest, year.latest),
            (date(1985, 1, 1), date(1985, 12, 31))
        );
        let uncertain = edtf_parse17("1985-04-12?").unwrap();
        assert!(uncertain.uncertain && !uncertain.approximate);
        let both = edtf_parse17("1985%").unwrap();
        assert!(both.uncertain && both.approximate);
        let approx = edtf_parse17("1985-04~").unwrap();
        assert!(approx.approximate);
        // Unspecified digits.
        let decade = edtf_parse17("198X").unwrap();
        assert_eq!(
            (decade.earliest, decade.latest),
            (date(1980, 1, 1), date(1989, 12, 31))
        );
        let century = edtf_parse17("19XX").unwrap();
        assert_eq!(century.latest, date(1999, 12, 31));
        let unspecified_month = edtf_parse17("1985-XX").unwrap();
        assert_eq!(unspecified_month.latest, date(1985, 12, 31));
        let unspecified_day = edtf_parse17("1985-04-XX").unwrap();
        assert_eq!(unspecified_day.latest, date(1985, 4, 30));
        // Seasons.
        let spring = edtf_parse17("1985-21").unwrap();
        assert_eq!(
            (spring.earliest, spring.latest),
            (date(1985, 3, 1), date(1985, 5, 31))
        );
        let winter = edtf_parse17("1985-24").unwrap();
        assert_eq!(winter.latest, date(1986, 2, 28));
        // Extended / negative years within range.
        assert_eq!(edtf_parse17("Y1985").unwrap().earliest, date(1985, 1, 1));
        assert_eq!(edtf_parse17("-0044-03-15").unwrap().earliest.year, -44);
        // Round-trip rendering.
        assert_eq!(edtf_format17(&day).unwrap(), "1985-04-12");
        assert_eq!(edtf_format17(&uncertain).unwrap(), "1985-04-12?");
        assert_eq!(edtf_format17(&spring).unwrap(), "1985-21");
    }

    #[test]
    fn edtf_intervals_sets_and_hostile() {
        let interval = edtf_parse_interval17("1985-04-12/1985-04-20").unwrap();
        assert!(interval.start.is_some() && interval.end.is_some());
        let open = edtf_parse_interval17("1985-04-12/..").unwrap();
        assert!(open.end.is_none());
        let unknown = edtf_parse_interval17("/1985").unwrap();
        assert!(unknown.start.is_none());
        assert_eq!(edtf_parse_interval17("1986/1985"), None);
        let (choices, one_of) = edtf_parse_set17("[1985, 1986, 1987]").unwrap();
        assert!(one_of && choices.len() == 3);
        let (all, one_of) = edtf_parse_set17("{1985, 1986}").unwrap();
        assert!(!one_of && all.len() == 2);
        assert_eq!(
            edtf_union_bound17(&choices),
            Some((date(1985, 1, 1), date(1987, 12, 31)))
        );
        let day = edtf_parse17("1985-04-12").unwrap();
        assert_eq!(edtf_contains17(&day, date(1985, 4, 12)), Some((true, true)));
        let month = edtf_parse17("1985-04").unwrap();
        assert_eq!(
            edtf_contains17(&month, date(1985, 4, 12)),
            Some((true, false))
        );
        assert_eq!(
            edtf_contains17(&month, date(1985, 5, 1)),
            Some((false, false))
        );
        // Hostile / malformed.
        for bad in [
            "",
            "1985-13-01",
            "1985-02-30",
            "1985-25",
            "19X5",
            "1985-4-12",
            "Y99999",
            "9999-24", // winter would need year 10000
            "abcd",
            "1985-04-12T25:00",
        ] {
            assert_eq!(edtf_parse17(bad), None, "{bad}");
        }
        assert_eq!(edtf_parse17(&"1".repeat(300)), None);
        assert_eq!(edtf_parse_set17("[1985"), None);
        assert_eq!(
            edtf_contains17(
                &day,
                CivilDate {
                    year: i64::MAX,
                    month: 1,
                    day: 1
                }
            ),
            None
        );
    }

    // ---- MIDI ----

    #[test]
    fn midi_tempo_and_division() {
        assert_eq!(midi_bpm_from_us_per_quarter17(500_000), Some(120.0));
        assert_eq!(midi_us_per_quarter_from_bpm17(120.0), Some(500_000));
        assert_eq!(midi_us_per_quarter_from_bpm17(f64::NAN), None);
        assert_eq!(midi_bpm_from_us_per_quarter17(0), None);
        assert_eq!(midi_parse_division17(480), Some(MidiDivision17::Ppq(480)));
        assert_eq!(midi_parse_division17(0), None);
        // SMPTE 25 fps, 40 ticks/frame: 0xE728.
        let smpte = midi_parse_division17(0xe728).unwrap();
        assert_eq!(
            smpte,
            MidiDivision17::Smpte {
                fps: 25.0,
                ticks_per_frame: 40
            }
        );
        assert_eq!(midi_format_division17(smpte), Some(0xe728));
        assert_eq!(midi_parse_division17(0xe300), None); // 0 ticks/frame
    }

    #[test]
    fn tempo_map_both_directions() {
        // 480 ppq; 120 BPM for 4 beats, then 60 BPM.
        let map = TempoMap17::new(
            480,
            vec![
                TempoEvent17 {
                    tick: 0,
                    us_per_quarter: 500_000,
                },
                TempoEvent17 {
                    tick: 1920,
                    us_per_quarter: 1_000_000,
                },
            ],
        )
        .unwrap();
        assert_eq!(map.tick_to_secs(0), Some(0.0));
        assert_eq!(map.tick_to_secs(1920), Some(2.0));
        assert_eq!(map.tick_to_secs(2400), Some(3.0));
        assert_eq!(map.secs_to_tick(2.0), Some(1920));
        assert_eq!(map.secs_to_tick(3.0), Some(2400));
        assert_eq!(map.secs_to_tick(2.5), Some(2160));
        assert_eq!(map.bpm_at_tick(0), Some(120.0));
        assert_eq!(map.bpm_at_tick(5000), Some(60.0));
        assert_eq!(map.bar_beat(1920 + 480, 4), Some((1, 1, 0)));
        assert_eq!(map.secs_to_tick(-1.0), None);
        assert_eq!(map.secs_to_tick(f64::INFINITY), None);
        // Forged maps refused.
        assert_eq!(TempoMap17::new(480, vec![]), None);
        assert_eq!(
            TempoMap17::new(
                480,
                vec![TempoEvent17 {
                    tick: 10,
                    us_per_quarter: 500_000
                }]
            ),
            None
        );
        let forged = TempoMap17 {
            ppq: 480,
            events: vec![
                TempoEvent17 {
                    tick: 0,
                    us_per_quarter: 500_000,
                },
                TempoEvent17 {
                    tick: 0,
                    us_per_quarter: 400_000,
                },
            ],
        };
        assert_eq!(forged.tick_to_secs(100), None);
    }

    #[test]
    fn metronome_polyrhythm_quantise() {
        assert_eq!(midi_note_ticks17(480, 4, 0, false), Some(480));
        assert_eq!(midi_note_ticks17(480, 4, 1, false), Some(720));
        assert_eq!(midi_note_ticks17(480, 8, 0, true), Some(160));
        assert_eq!(midi_note_ticks17(100, 128, 0, false), None); // inexact
        assert_eq!(midi_note_ticks17(480, 3, 0, false), None);

        let clicks = metronome_schedule17(120.0, 4, 2, 0.5, 4).unwrap();
        assert_eq!(clicks.len(), 8);
        assert!(clicks[0].accent);
        assert!(!clicks[2].accent);
        // Swing delays the off-eighth by half a subdivision.
        assert!((clicks[1].at_secs - 0.375).abs() < 1e-9);
        assert_eq!(
            metronome_schedule17(120.0, 4, 1, 0.0, MAX_BEATS17 + 1),
            None
        );
        assert_eq!(metronome_schedule17(f64::NAN, 4, 1, 0.0, 4), None);

        // 3 against 2 in 2 s: hits at 0, 2/3, 1, 4/3 (+unison 0).
        let hits = polyrhythm17(3, 2, 2.0, 1).unwrap();
        assert_eq!(hits.len(), 5);
        assert_eq!((hits[0].at_secs, hits[0].voice), (0.0, 0));
        assert_eq!((hits[1].at_secs, hits[1].voice), (0.0, 1));
        assert!((hits[2].at_secs - 2.0 / 3.0).abs() < 1e-9);
        assert_eq!(polyrhythm17(64, 64, 1.0, 100_000), None);
        assert_eq!(polyrhythm17(0, 2, 1.0, 1), None);

        assert_eq!(tap_tempo_bpm17(&[0.0, 0.5, 1.0, 1.5]), Some(120.0));
        assert_eq!(tap_tempo_bpm17(&[0.0, 0.5, 0.4]), None);
        assert_eq!(quantise_time17(1.04, 0.25, 1.0, 0.0), Some(1.0));
        assert_eq!(quantise_time17(1.04, 0.25, 0.5, 0.0), Some(1.02));
        assert_eq!(quantise_time17(-1.0, 0.25, 1.0, 0.0), None);
    }

    // ---- hostile regressions across sections ----

    #[test]
    fn hostile_inputs_refused_not_panicking() {
        // Forged RadioTime (weekday/day-of-year lying).
        let forged = RadioTime17 {
            year: i64::MAX,
            month: 13,
            day: 40,
            hour: 99,
            minute: 99,
            weekday: 9,
            day_of_year: 999,
            dst_in_effect: false,
            dst_change_announced: false,
            leap_second_announced: false,
            leap_year: false,
        };
        assert_eq!(dcf77_encode17(&forged), None);
        assert_eq!(wwvb_encode17(&forged), None);
        assert_eq!(jjy_encode17(&forged), None);
        assert_eq!(radio_frame_unix17(&forged, 0), None);
        assert_eq!(dcf77_decode17(&[2u8; 59]), None);
        assert_eq!(wwvb_decode17(&[1u8; 60]), None); // no markers
        assert_eq!(jjy_decode17(&[]), None);
        assert_eq!(
            radio_time17(
                CivilDate {
                    year: i64::MIN,
                    month: 1,
                    day: 1
                },
                0,
                0,
                false,
                false,
                false
            ),
            None
        );
        // Forged vector clock / version vector.
        let forged_vc = VectorClock17 { counters: vec![] };
        assert_eq!(forged_vc.compare(&forged_vc.clone()), None);
        let forged_vv = VersionVector17 {
            entries: vec![(1, 1), (1, 2)],
        };
        assert_eq!(forged_vv.compare(&forged_vv.clone()), None);
        // Identifier extremes.
        assert_eq!(uuid_v6_17(i64::MIN, 0, 0, 0), None);
        assert_eq!(uuid_v6_17(i64::MAX, 0, 0, 0), None);
        assert_eq!(ksuid_encode17(i64::MAX, 0), None);
        assert_eq!(ulid_encode17(i64::MAX, 0), None);
        // Chinese extremes.
        assert_eq!(chinese_new_year17(i64::MIN), None);
        assert_eq!(chinese_month_days17(2024, 13, false), None);
        assert_eq!(chinese_festivals17(1899), None);
    }
}
