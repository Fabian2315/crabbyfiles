//! Excel securities / bond financial functions (chief lane 4,
//! 2026-12-22): `DAYS360`, `YEARFRAC`, the `COUP*` coupon
//! schedule family, `ACCRINT`/`ACCRINTM`,
//! `PRICE`/`PRICEDISC`/`PRICEMAT`,
//! `YIELD`/`YIELDDISC`/`YIELDMAT`, `DURATION`/`MDURATION`,
//! `DISC`/`INTRATE`/`RECEIVED`, the `TBILL*` family,
//! `AMORLINC`, and (chief lane 4, 2026-12-22 16:41 EST)
//! the odd-coupon family `ODDFPRICE`/`ODDFYIELD`/
//! `ODDLPRICE`/`ODDLYIELD` plus `AMORDEGRC`.
//!
//! All 25 names were entirely absent (zero occurrences in
//! this crate), so fixed-income workbooks imported them as
//! dead names. This module is the pure value-in / value-out
//! layer (like [`crate::groupby`]); `sheet.rs` evaluates the
//! arguments (keeping missing `(,,)` arguments missing so
//! arity refuses honestly) and delegates here. Every name
//! broadcasts elementwise over array arguments via the
//! elementwise path in `sheet.rs`.
//!
//! Semantics follow Microsoft's documented contract:
//! - Day-count `basis`: 0 US (NASD) 30/360, 1 actual/actual,
//!   2 actual/360, 3 actual/365, 4 European 30/360.
//!   `YEARFRAC` basis 1 is the ISDA actual/actual split by
//!   calendar year; Excel's own basis-1 quirks are unverified
//!   against real Excel/LibreOffice (testing backlog).
//! - Coupon schedules are anchored on the maturity date,
//!   stepping back `12 / frequency` months (frequency 1, 2
//!   or 4); a maturity on the last day of its month keeps
//!   every coupon date on the last day of its month.
//! - `PRICE` uses Excel's special one-coupon-period formula
//!   when settlement is within one period of maturity;
//!   `YIELD` inverts the same price function by bisection
//!   (never an invented rate: no bracket, `#NUM!`).
//! - Dates are Excel 1900-system serials (truncated, as in
//!   Excel) or ISO `yyyy-mm-dd` text; other text is an honest
//!   `#VALUE!`, not a guessed parse. Invalid dates,
//!   frequency, basis, or non-positive rate/price/redemption
//!   where Excel refuses are `#NUM!`.
//!
//! Odd coupons use one quasi-coupon cashflow model
//! (see `quasi_fraction`): odd-short and odd-long first
//! coupons are the same construction, `ODDFYIELD`
//! inverts `ODDFPRICE` by bisection, and the odd-last
//! pair uses Excel's simple-interest final-period
//! discount with its algebraic inverse. `AMORDEGRC`
//! applies the French life-band coefficient (by
//! rounded-up life) to a declining book with whole-unit
//! rounding and 50%/100% final-period rates.
//!
//! Honest limits: Excel/LibreOffice recalculation of the
//! edge semantics (basis-1 denominators, `TBILLEQ` beyond
//! 182 days, February 30/360 corners, `ACCRINT`
//! calc-method corners, odd-coupon quasi-period corners
//! at month ends, `AMORDEGRC` salvage interaction in the
//! final periods) is unverified (testing backlog); no
//! GUI function-picker entry.

use crate::sheet::CellValue;

type R = Result<CellValue, String>;

fn num(v: &CellValue) -> Result<f64, String> {
    let n = v.as_number()?;
    if n.is_finite() {
        Ok(n)
    } else {
        Err("#NUM!".into())
    }
}

fn arity(values: &[CellValue], min: usize, max: usize) -> Result<(), String> {
    if values.len() < min || values.len() > max {
        Err("#VALUE!".into())
    } else {
        Ok(())
    }
}

/// Excel serial day (1900 system), truncated toward zero as
/// Excel truncates date arguments. ISO text dates are
/// accepted like the EDATE family accepts them; anything
/// else textual is `#VALUE!`.
fn date(v: &CellValue) -> Result<i64, String> {
    let serial = match v {
        CellValue::Text(t) => {
            let t = t.trim();
            if let Some(s) = parse_iso_date(t) {
                s as f64
            } else {
                t.parse::<f64>()
                    .ok()
                    .filter(|n| n.is_finite())
                    .ok_or_else(|| "#VALUE!".to_string())?
            }
        }
        other => num(other)?,
    };
    let day = serial.trunc() as i64;
    if (1..=2_958_465).contains(&day) {
        Ok(day)
    } else {
        Err("#NUM!".into())
    }
}

fn parse_iso_date(t: &str) -> Option<i64> {
    let mut parts = t.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    ymd_to_serial(y, m, d)
}

fn basis(values: &[CellValue], idx: usize) -> Result<i64, String> {
    match values.get(idx) {
        None => Ok(0),
        Some(v) => {
            let b = num(v)?.trunc() as i64;
            if (0..=4).contains(&b) {
                Ok(b)
            } else {
                Err("#NUM!".into())
            }
        }
    }
}

fn frequency(v: &CellValue) -> Result<i64, String> {
    let f = num(v)?.trunc() as i64;
    if matches!(f, 1 | 2 | 4) {
        Ok(f)
    } else {
        Err("#NUM!".into())
    }
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's days-from-civil.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Excel 1900-system serial for a real calendar date,
/// including the fictitious 1900-02-29 shift (serial 60).
fn ymd_to_serial(y: i64, m: u32, d: u32) -> Option<i64> {
    if (y, m, d) == (1900, 2, 29) {
        return Some(60);
    }
    if d == 0 || d > days_in_month(y, m) {
        return None;
    }
    let mut serial = days_from_civil(y, m, d) + 25_568;
    if serial >= 60 {
        serial += 1;
    }
    if (1..=2_958_465).contains(&serial) {
        Some(serial)
    } else {
        None
    }
}

fn ymd(serial: i64) -> (i64, u32, u32) {
    crate::sheet::excel_serial_ymd(serial)
}

fn is_last_day(serial: i64) -> bool {
    let (y, m, d) = ymd(serial);
    d == days_in_month(y, m)
}

/// US (NASD) 30/360 day count, as `DAYS360` method FALSE:
/// a start on the last day of its month counts as the 30th;
/// an end on the last day of its month counts as the 1st of
/// the next month when the (adjusted) start is before the
/// 30th, else as the 30th.
fn days360_us(start: i64, end: i64) -> i64 {
    let (y1, m1, mut d1) = ymd(start);
    let (mut y2, mut m2, mut d2) = ymd(end);
    if is_last_day(start) {
        d1 = 30;
    }
    if is_last_day(end) {
        if d1 < 30 {
            d2 = 1;
            m2 += 1;
            if m2 == 13 {
                m2 = 1;
                y2 += 1;
            }
        } else {
            d2 = 30;
        }
    }
    (y2 - y1) * 360 + (m2 as i64 - m1 as i64) * 30 + (d2 as i64 - d1 as i64)
}

/// European 30/360: 31sts count as the 30th.
fn days360_eu(start: i64, end: i64) -> i64 {
    let (y1, m1, d1) = ymd(start);
    let (y2, m2, d2) = ymd(end);
    (y2 - y1) * 360 + (m2 as i64 - m1 as i64) * 30 + (d2.min(30) as i64 - d1.min(30) as i64)
}

/// `YEARFRAC` basis-0 (US) numerator: the NASD adjustments
/// Excel documents for YEARFRAC, which differ from
/// `DAYS360` at month ends (February last days count as
/// the 30th; a 31st end counts as the 30th only when the
/// start is the 30th/31st).
fn yearfrac_us_days(start: i64, end: i64) -> i64 {
    let (y1, m1, mut d1) = ymd(start);
    let (y2, m2, mut d2) = ymd(end);
    let start_feb_last = m1 == 2 && is_last_day(start);
    let end_feb_last = m2 == 2 && is_last_day(end);
    if start_feb_last && end_feb_last {
        d2 = 30;
    }
    if start_feb_last {
        d1 = 30;
    }
    if d1 == 31 {
        d1 = 30;
    }
    if d1 == 30 && d2 == 31 {
        d2 = 30;
    }
    (y2 - y1) * 360 + (m2 as i64 - m1 as i64) * 30 + (d2 as i64 - d1 as i64)
}

/// Day-count numerator between two serials under a basis:
/// 30/360 counts for bases 0/4, actual days otherwise.
fn day_count(start: i64, end: i64, basis: i64) -> f64 {
    match basis {
        0 => days360_us(start, end) as f64,
        4 => days360_eu(start, end) as f64,
        _ => (end - start) as f64,
    }
}

/// Days in the year (the `B` denominator) for the discount
/// family: 360 for bases 0/2/4, 365 for basis 3, and for
/// basis 1 366 when the span covers a February 29, else 365.
fn year_days(start: i64, end: i64, basis: i64) -> f64 {
    match basis {
        3 => 365.0,
        1 => {
            let (y1, _, _) = ymd(start);
            let (y2, _, _) = ymd(end);
            let covers_leap_day =
                (y1..=y2).any(|y| ymd_to_serial(y, 2, 29).is_some_and(|s| s > start && s <= end));
            if covers_leap_day {
                366.0
            } else {
                365.0
            }
        }
        _ => 360.0,
    }
}

fn yearfrac(start: i64, end: i64, basis: i64) -> Result<f64, String> {
    if start > end {
        return Err("#NUM!".into());
    }
    if start == end {
        return Ok(0.0);
    }
    Ok(match basis {
        0 => yearfrac_us_days(start, end) as f64 / 360.0,
        4 => days360_eu(start, end) as f64 / 360.0,
        2 => (end - start) as f64 / 360.0,
        3 => (end - start) as f64 / 365.0,
        _ => {
            // Basis 1, ISDA actual/actual: split the span at
            // calendar-year boundaries, each portion over
            // the length of its own year.
            let mut total = 0.0;
            let mut cursor = start;
            while cursor < end {
                let (y, _, _) = ymd(cursor);
                let next_year = ymd_to_serial(y + 1, 1, 1).unwrap_or(end);
                let segment_end = next_year.min(end);
                let year_len = if days_in_month(y, 2) == 29 {
                    366.0
                } else {
                    365.0
                };
                total += (segment_end - cursor) as f64 / year_len;
                cursor = segment_end;
            }
            total
        }
    })
}

/// Coupon date `months` away from the anchor (maturity or
/// first-interest date), preserving the anchor day clamped
/// to the target month, or the last day of the target month
/// when the anchor is itself a month end.
fn anchored_date(anchor: i64, months: i64) -> Option<i64> {
    let (y, m, d) = ymd(anchor);
    let total = y.checked_mul(12)?.checked_add(m as i64 - 1 + months)?;
    let ny = total.div_euclid(12);
    let nm = (total.rem_euclid(12) + 1) as u32;
    let nd = if d == days_in_month(y, m) {
        days_in_month(ny, nm)
    } else {
        d.min(days_in_month(ny, nm))
    };
    ymd_to_serial(ny, nm, nd)
}

struct Schedule {
    /// Previous coupon date (on or before settlement).
    pcd: i64,
    /// Next coupon date (after settlement).
    ncd: i64,
    /// Coupons payable after settlement, maturity included.
    num: i64,
    /// Days in the coupon period containing settlement (`E`).
    e: f64,
    /// Days from `pcd` to settlement (`A`).
    a: f64,
    /// Days from settlement to `ncd` (`DSC = E - A`).
    dsc: f64,
}

fn schedule(settlement: i64, maturity: i64, freq: i64, basis: i64) -> Result<Schedule, String> {
    if settlement >= maturity {
        return Err("#NUM!".into());
    }
    let step = 12 / freq;
    // Count coupon dates after settlement, anchored on
    // maturity. Bounded: at most ~32k quarterly coupons in
    // Excel's whole date range.
    let mut num = 0i64;
    loop {
        let candidate = anchored_date(maturity, -num * step).ok_or_else(|| "#NUM!".to_string())?;
        if candidate <= settlement {
            break;
        }
        num += 1;
        if num > 40_000 {
            return Err("#NUM!".into());
        }
    }
    let ncd = anchored_date(maturity, -(num - 1) * step).ok_or_else(|| "#NUM!".to_string())?;
    let pcd = anchored_date(maturity, -num * step).ok_or_else(|| "#NUM!".to_string())?;
    let e = match basis {
        1 => (ncd - pcd) as f64,
        3 => 365.0 / freq as f64,
        _ => 360.0 / freq as f64,
    };
    let a = day_count(pcd, settlement, basis);
    Ok(Schedule {
        pcd,
        ncd,
        num,
        e,
        a,
        dsc: e - a,
    })
}

/// Clean price per 100 face from yield, Excel's formula
/// (special one-coupon-period form when `num == 1`).
fn price_from_yield(sched: &Schedule, rate: f64, yld: f64, redemption: f64, freq: i64) -> f64 {
    let coupon = 100.0 * rate / freq as f64;
    let w = sched.dsc / sched.e;
    if sched.num == 1 {
        return (redemption + coupon) / (1.0 + (yld / freq as f64) * w)
            - coupon * (sched.a / sched.e);
    }
    let base = 1.0 + yld / freq as f64;
    let mut price = redemption / base.powf(sched.num as f64 - 1.0 + w);
    for k in 1..=sched.num {
        price += coupon / base.powf(k as f64 - 1.0 + w);
    }
    price - coupon * (sched.a / sched.e)
}

/// Fraction of a coupon period spanned by `[from, to]`,
/// measured over the quasi-coupon periods anchored on
/// `anchor` (the first-coupon date for `ODDF*`, the
/// last-interest date for `ODDL*`): each overlapped
/// quasi period contributes its overlapped day count over
/// its normal length `NL` (actual length for basis 1,
/// `365/frequency` for basis 3, `360/frequency`
/// otherwise), and a fully overlapped quasi period
/// contributes exactly 1. This is Excel's
/// `sum(DCi/NLi)` / `sum(Ai/NLi)` construction; it
/// reduces to `DFC/E`, `A/E` and `DSC/E` for an odd
/// short first coupon and to `Nq + DSC/E` for an odd
/// long one, so one cashflow model covers both.
fn quasi_fraction(anchor: i64, freq: i64, from: i64, to: i64, basis: i64) -> Result<f64, String> {
    if from >= to {
        return Ok(0.0);
    }
    let step = 12 / freq;
    let (ay, am, _) = ymd(anchor);
    let (fy, fm, _) = ymd(from);
    // Start one quasi period before the estimate so the
    // period containing `from` is never skipped.
    let mut k = ((fy - ay) * 12 + fm as i64 - am as i64).div_euclid(step) - 1;
    let mut total = 0.0;
    for _ in 0..40_000 {
        let p_start = anchored_date(anchor, k * step).ok_or_else(|| "#NUM!".to_string())?;
        if p_start >= to {
            return Ok(total);
        }
        let p_end = anchored_date(anchor, (k + 1) * step).ok_or_else(|| "#NUM!".to_string())?;
        if p_end > from {
            let nl = match basis {
                1 => (p_end - p_start) as f64,
                3 => 365.0 / freq as f64,
                _ => 360.0 / freq as f64,
            };
            let overlap_start = from.max(p_start);
            let overlap_end = to.min(p_end);
            if overlap_start == p_start && overlap_end == p_end {
                total += 1.0;
            } else if overlap_end > overlap_start {
                total += day_count(overlap_start, overlap_end, basis) / nl;
            }
        }
        k += 1;
    }
    Err("#NUM!".into())
}

/// Clean price for an odd first coupon (`ODDFPRICE`):
/// the first coupon is scaled by the quasi-coupon
/// fraction from issue to first coupon, regular coupons
/// follow on the first-coupon-anchored schedule to
/// maturity, every cashflow is discounted by its
/// quasi-coupon fraction from settlement, and accrued
/// interest (issue to settlement, same fraction) is
/// subtracted. A maturity off the regular schedule pays
/// a final coupon scaled by the fraction from the
/// previous regular coupon date.
#[allow(clippy::too_many_arguments)]
fn oddf_price(
    settlement: i64,
    maturity: i64,
    issue: i64,
    first: i64,
    rate: f64,
    yld: f64,
    redemption: f64,
    freq: i64,
    basis: i64,
) -> Result<f64, String> {
    let coupon = 100.0 * rate / freq as f64;
    let first_amount = coupon * quasi_fraction(first, freq, issue, first, basis)?;
    let accrued = coupon * quasi_fraction(first, freq, issue, settlement, basis)?;
    let w = quasi_fraction(first, freq, settlement, first, basis)?;
    let step = 12 / freq;
    let base = 1.0 + yld / freq as f64;
    let mut price = -accrued;
    let mut k = 0i64;
    loop {
        if k > 40_000 {
            return Err("#NUM!".into());
        }
        let pay = anchored_date(first, k * step).ok_or_else(|| "#NUM!".to_string())?;
        if pay >= maturity {
            // Final cashflow at maturity: a regular coupon
            // when maturity is on the schedule, otherwise a
            // coupon scaled by the stub fraction from the
            // previous regular date (or the first coupon
            // date itself when maturity precedes the second
            // regular date).
            let (amount, exponent) = if pay == maturity {
                (
                    if k == 0 { first_amount } else { coupon } + redemption,
                    w + k as f64,
                )
            } else {
                let prev = if k == 0 {
                    first
                } else {
                    anchored_date(first, (k - 1) * step).ok_or_else(|| "#NUM!".to_string())?
                };
                let stub = quasi_fraction(first, freq, prev, maturity, basis)?;
                (coupon * stub + redemption, w + (k - 1).max(0) as f64 + stub)
            };
            price += amount / base.powf(exponent);
            return Ok(price);
        }
        let amount = if k == 0 { first_amount } else { coupon };
        price += amount / base.powf(w + k as f64);
        k += 1;
    }
}

/// Clean price for an odd last coupon (`ODDLPRICE`):
/// settlement is inside the final odd period, so the
/// only cashflow is redemption plus a final coupon
/// scaled by the quasi-coupon fraction from last
/// interest to maturity, discounted with Excel's
/// simple-interest final-period form
/// `1 + (yld/frequency) * remaining_fraction`, minus
/// accrued interest from last interest to settlement.
#[allow(clippy::too_many_arguments)]
fn oddl_price(
    settlement: i64,
    maturity: i64,
    last: i64,
    rate: f64,
    yld: f64,
    redemption: f64,
    freq: i64,
    basis: i64,
) -> Result<f64, String> {
    let coupon = 100.0 * rate / freq as f64;
    let final_amount = coupon * quasi_fraction(last, freq, last, maturity, basis)?;
    let accrued = coupon * quasi_fraction(last, freq, last, settlement, basis)?;
    let remaining = quasi_fraction(last, freq, settlement, maturity, basis)?;
    let denom = 1.0 + (yld / freq as f64) * remaining;
    if denom <= 0.0 {
        return Err("#NUM!".into());
    }
    Ok((redemption + final_amount) / denom - accrued)
}

/// Invert a decreasing price-from-yield function by
/// bisection (the `YIELD`/`ODDFYIELD` construction):
/// no bracket, `#NUM!`, never an invented rate.
fn yield_by_bisection(
    freq: i64,
    target_price: f64,
    price_at: impl Fn(f64) -> Result<f64, String>,
) -> Result<f64, String> {
    let mut lo = -(freq as f64) + 1e-9;
    let mut hi = 1.0f64;
    while price_at(hi)? > target_price {
        hi *= 2.0;
        if hi > 1e9 {
            return Err("#NUM!".into());
        }
    }
    if price_at(lo)? < target_price {
        return Err("#NUM!".into());
    }
    for _ in 0..200 {
        let mid = (lo + hi) / 2.0;
        if price_at(mid)? > target_price {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok((lo + hi) / 2.0)
}

fn finite(n: f64) -> R {
    if n.is_finite() {
        Ok(CellValue::Number(n))
    } else {
        Err("#NUM!".into())
    }
}

pub fn eval_bond_family(name: &str, values: &[CellValue]) -> R {
    match name {
        "DAYS360" => {
            arity(values, 2, 3)?;
            let start = date(&values[0])?;
            let end = date(&values[1])?;
            let european = match values.get(2) {
                None => false,
                Some(v) => v.truthy()?,
            };
            let days = if european {
                days360_eu(start, end)
            } else {
                days360_us(start, end)
            };
            finite(days as f64)
        }
        "YEARFRAC" => {
            arity(values, 2, 3)?;
            let start = date(&values[0])?;
            let end = date(&values[1])?;
            finite(yearfrac(start, end, basis(values, 2)?)?)
        }
        "COUPDAYBS" | "COUPDAYS" | "COUPDAYSNC" | "COUPNCD" | "COUPNUM" | "COUPPCD" => {
            arity(values, 3, 4)?;
            let settlement = date(&values[0])?;
            let maturity = date(&values[1])?;
            let freq = frequency(&values[2])?;
            let sched = schedule(settlement, maturity, freq, basis(values, 3)?)?;
            finite(match name {
                "COUPDAYBS" => sched.a,
                "COUPDAYS" => sched.e,
                "COUPDAYSNC" => sched.dsc,
                "COUPNCD" => sched.ncd as f64,
                "COUPNUM" => sched.num as f64,
                _ => sched.pcd as f64,
            })
        }
        "ACCRINT" => {
            // ACCRINT(issue, first_interest, settlement, rate,
            // par, frequency, [basis], [calc_method])
            arity(values, 6, 8)?;
            let issue = date(&values[0])?;
            let first = date(&values[1])?;
            let settlement = date(&values[2])?;
            let rate = num(&values[3])?;
            let par = num(&values[4])?;
            let freq = frequency(&values[5])?;
            let basis = basis(values, 6)?;
            let calc_total = match values.get(7) {
                None => true,
                Some(v) => v.truthy()?,
            };
            if rate <= 0.0 || par <= 0.0 || settlement <= issue || first <= issue {
                return Err("#NUM!".into());
            }
            let start = if calc_total { issue } else { first };
            if settlement < start {
                return Err("#NUM!".into());
            }
            if settlement == start {
                return finite(0.0);
            }
            // Quasi-coupon periods anchored on first_interest:
            // each overlapped period contributes
            // (accrued days / period days) of one coupon.
            let step = 12 / freq;
            let mut periods_back = 0i64;
            while anchored_date(first, -periods_back * step).is_some_and(|d| d > start) {
                periods_back += 1;
                if periods_back > 40_000 {
                    return Err("#NUM!".into());
                }
            }
            let mut fraction = 0.0;
            let mut offset = -periods_back;
            loop {
                let p_start =
                    anchored_date(first, offset * step).ok_or_else(|| "#NUM!".to_string())?;
                if p_start >= settlement {
                    break;
                }
                let p_end =
                    anchored_date(first, (offset + 1) * step).ok_or_else(|| "#NUM!".to_string())?;
                let e = match basis {
                    1 => (p_end - p_start) as f64,
                    3 => 365.0 / freq as f64,
                    _ => 360.0 / freq as f64,
                };
                let overlap_start = start.max(p_start);
                let overlap_end = settlement.min(p_end);
                if overlap_end > overlap_start {
                    let accrued = if overlap_start == p_start && overlap_end == p_end {
                        e
                    } else {
                        day_count(overlap_start, overlap_end, basis)
                    };
                    fraction += accrued / e;
                }
                offset += 1;
                if offset > 40_000 {
                    return Err("#NUM!".into());
                }
            }
            finite(par * rate / freq as f64 * fraction)
        }
        "ACCRINTM" => {
            arity(values, 4, 5)?;
            let issue = date(&values[0])?;
            let maturity = date(&values[1])?;
            let rate = num(&values[2])?;
            let par = num(&values[3])?;
            if rate <= 0.0 || par <= 0.0 || maturity <= issue {
                return Err("#NUM!".into());
            }
            finite(par * rate * yearfrac(issue, maturity, basis(values, 4)?)?)
        }
        "PRICE" | "YIELD" => {
            // PRICE(settlement, maturity, rate, yld, redemption,
            // frequency, [basis]); YIELD swaps yld for price.
            arity(values, 6, 7)?;
            let settlement = date(&values[0])?;
            let maturity = date(&values[1])?;
            let rate = num(&values[2])?;
            let fourth = num(&values[3])?;
            let redemption = num(&values[4])?;
            let freq = frequency(&values[5])?;
            let sched = schedule(settlement, maturity, freq, basis(values, 6)?)?;
            if rate < 0.0 || redemption <= 0.0 {
                return Err("#NUM!".into());
            }
            if name == "PRICE" {
                if fourth < 0.0 {
                    return Err("#NUM!".into());
                }
                finite(price_from_yield(&sched, rate, fourth, redemption, freq))
            } else {
                if fourth <= 0.0 {
                    return Err("#NUM!".into());
                }
                // Price falls as yield rises; bisect on
                // (-frequency, hi], expanding hi until the
                // price drops below the target.
                let price_at = |y: f64| price_from_yield(&sched, rate, y, redemption, freq);
                let mut lo = -(freq as f64) + 1e-9;
                let mut hi = 1.0f64;
                while price_at(hi) > fourth {
                    hi *= 2.0;
                    if hi > 1e9 {
                        return Err("#NUM!".into());
                    }
                }
                if price_at(lo) < fourth {
                    return Err("#NUM!".into());
                }
                for _ in 0..200 {
                    let mid = (lo + hi) / 2.0;
                    if price_at(mid) > fourth {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                finite((lo + hi) / 2.0)
            }
        }
        "DURATION" | "MDURATION" => {
            arity(values, 5, 6)?;
            let settlement = date(&values[0])?;
            let maturity = date(&values[1])?;
            let rate = num(&values[2])?;
            let yld = num(&values[3])?;
            let freq = frequency(&values[4])?;
            let sched = schedule(settlement, maturity, freq, basis(values, 5)?)?;
            if rate < 0.0 || yld < 0.0 {
                return Err("#NUM!".into());
            }
            let coupon = 100.0 * rate / freq as f64;
            let w = sched.dsc / sched.e;
            let base = 1.0 + yld / freq as f64;
            let (mut weighted, mut total) = (0.0, 0.0);
            for k in 1..=sched.num {
                let cf = if k == sched.num {
                    coupon + 100.0
                } else {
                    coupon
                };
                let periods = k as f64 - 1.0 + w;
                let pv = cf / base.powf(periods);
                weighted += (periods / freq as f64) * pv;
                total += pv;
            }
            if total <= 0.0 {
                return Err("#NUM!".into());
            }
            let duration = weighted / total;
            finite(if name == "DURATION" {
                duration
            } else {
                duration / base
            })
        }
        "PRICEDISC" | "YIELDDISC" | "DISC" | "INTRATE" | "RECEIVED" => {
            // All share (settlement, maturity, x, y, [basis])
            // over DSM (settlement-to-maturity day count) and
            // B (days in the year).
            arity(values, 4, 5)?;
            let settlement = date(&values[0])?;
            let maturity = date(&values[1])?;
            let x = num(&values[2])?;
            let y = num(&values[3])?;
            let basis = basis(values, 4)?;
            if settlement >= maturity {
                return Err("#NUM!".into());
            }
            let dsm = day_count(settlement, maturity, basis);
            let b = year_days(settlement, maturity, basis);
            if dsm <= 0.0 {
                return Err("#NUM!".into());
            }
            match name {
                // PRICEDISC(settlement, maturity, discount,
                // redemption): redemption * (1 - discount*DSM/B)
                "PRICEDISC" => {
                    if x <= 0.0 || y <= 0.0 {
                        return Err("#NUM!".into());
                    }
                    finite(y * (1.0 - x * dsm / b))
                }
                // YIELDDISC(settlement, maturity, pr, redemption)
                "YIELDDISC" => {
                    if x <= 0.0 || y <= 0.0 {
                        return Err("#NUM!".into());
                    }
                    finite((y - x) / x * b / dsm)
                }
                // DISC(settlement, maturity, pr, redemption)
                "DISC" => {
                    if x <= 0.0 || y <= 0.0 {
                        return Err("#NUM!".into());
                    }
                    finite((y - x) / y * b / dsm)
                }
                // INTRATE(settlement, maturity, investment,
                // redemption)
                "INTRATE" => {
                    if x <= 0.0 || y <= 0.0 {
                        return Err("#NUM!".into());
                    }
                    finite((y - x) / x * b / dsm)
                }
                // RECEIVED(settlement, maturity, investment,
                // discount)
                _ => {
                    if x <= 0.0 || y <= 0.0 {
                        return Err("#NUM!".into());
                    }
                    let denom = 1.0 - y * dsm / b;
                    if denom <= 0.0 {
                        return Err("#NUM!".into());
                    }
                    finite(x / denom)
                }
            }
        }
        "PRICEMAT" | "YIELDMAT" => {
            // PRICEMAT(settlement, maturity, issue, rate, yld,
            // [basis]); YIELDMAT swaps yld for price. Interest
            // is paid only at maturity.
            arity(values, 5, 6)?;
            let settlement = date(&values[0])?;
            let maturity = date(&values[1])?;
            let issue = date(&values[2])?;
            let rate = num(&values[3])?;
            let fifth = num(&values[4])?;
            let basis = basis(values, 5)?;
            if rate < 0.0 || issue >= settlement || settlement >= maturity {
                return Err("#NUM!".into());
            }
            let dsm = day_count(settlement, maturity, basis);
            let dim = day_count(issue, maturity, basis);
            let a = day_count(issue, settlement, basis);
            let b = year_days(issue, maturity, basis);
            if dsm <= 0.0 {
                return Err("#NUM!".into());
            }
            let maturity_value = 100.0 + dim / b * rate * 100.0;
            let accrued = a / b * rate * 100.0;
            if name == "PRICEMAT" {
                if fifth < 0.0 {
                    return Err("#NUM!".into());
                }
                finite(maturity_value / (1.0 + dsm / b * fifth) - accrued)
            } else {
                if fifth <= 0.0 {
                    return Err("#NUM!".into());
                }
                finite((maturity_value / (fifth + accrued) - 1.0) * b / dsm)
            }
        }
        "TBILLEQ" | "TBILLPRICE" | "TBILLYIELD" => {
            arity(values, 3, 3)?;
            let settlement = date(&values[0])?;
            let maturity = date(&values[1])?;
            let third = num(&values[2])?;
            let dsm = maturity - settlement;
            if dsm <= 0 || dsm > 365 {
                return Err("#NUM!".into());
            }
            let dsm = dsm as f64;
            match name {
                // TBILLPRICE(settlement, maturity, discount)
                "TBILLPRICE" => {
                    if third <= 0.0 {
                        return Err("#NUM!".into());
                    }
                    let price = 100.0 * (1.0 - third * dsm / 360.0);
                    if price <= 0.0 {
                        return Err("#NUM!".into());
                    }
                    finite(price)
                }
                // TBILLYIELD(settlement, maturity, pr)
                "TBILLYIELD" => {
                    if third <= 0.0 {
                        return Err("#NUM!".into());
                    }
                    finite((100.0 - third) / third * 360.0 / dsm)
                }
                // TBILLEQ(settlement, maturity, discount):
                // bond-equivalent yield; simple form up to
                // 182 days, semiannual-compounding quadratic
                // beyond (see module docs).
                _ => {
                    if third <= 0.0 {
                        return Err("#NUM!".into());
                    }
                    if dsm <= 182.0 {
                        let denom = 360.0 - third * dsm;
                        if denom <= 0.0 {
                            return Err("#NUM!".into());
                        }
                        finite(365.0 * third / denom)
                    } else {
                        let price_ratio = 1.0 - third * dsm / 360.0;
                        if price_ratio <= 0.0 {
                            return Err("#NUM!".into());
                        }
                        let u = dsm / 365.0;
                        let r = 1.0 / price_ratio;
                        let disc = u * u - (2.0 * u - 1.0) * (1.0 - r);
                        if disc < 0.0 {
                            return Err("#NUM!".into());
                        }
                        finite((-2.0 * u + 2.0 * disc.sqrt()) / (2.0 * u - 1.0))
                    }
                }
            }
        }
        "ODDFPRICE" | "ODDFYIELD" => {
            // ODDFPRICE(settlement, maturity, issue,
            // first_coupon, rate, yld, redemption,
            // frequency, [basis]); ODDFYIELD swaps yld for
            // price. Excel requires
            // maturity > first_coupon > settlement > issue.
            arity(values, 8, 9)?;
            let settlement = date(&values[0])?;
            let maturity = date(&values[1])?;
            let issue = date(&values[2])?;
            let first = date(&values[3])?;
            let rate = num(&values[4])?;
            let sixth = num(&values[5])?;
            let redemption = num(&values[6])?;
            let freq = frequency(&values[7])?;
            let basis = basis(values, 8)?;
            if rate < 0.0
                || redemption <= 0.0
                || !(maturity > first && first > settlement && settlement > issue)
            {
                return Err("#NUM!".into());
            }
            if name == "ODDFPRICE" {
                if sixth < 0.0 {
                    return Err("#NUM!".into());
                }
                finite(oddf_price(
                    settlement, maturity, issue, first, rate, sixth, redemption, freq, basis,
                )?)
            } else {
                if sixth <= 0.0 {
                    return Err("#NUM!".into());
                }
                finite(yield_by_bisection(freq, sixth, |y| {
                    oddf_price(
                        settlement, maturity, issue, first, rate, y, redemption, freq, basis,
                    )
                })?)
            }
        }
        "ODDLPRICE" | "ODDLYIELD" => {
            // ODDLPRICE(settlement, maturity, last_interest,
            // rate, yld, redemption, frequency, [basis]);
            // ODDLYIELD swaps yld for price. Excel requires
            // maturity > settlement > last_interest.
            arity(values, 7, 8)?;
            let settlement = date(&values[0])?;
            let maturity = date(&values[1])?;
            let last = date(&values[2])?;
            let rate = num(&values[3])?;
            let fifth = num(&values[4])?;
            let redemption = num(&values[5])?;
            let freq = frequency(&values[6])?;
            let basis = basis(values, 7)?;
            if rate < 0.0 || redemption <= 0.0 || !(maturity > settlement && settlement > last) {
                return Err("#NUM!".into());
            }
            if name == "ODDLPRICE" {
                if fifth < 0.0 {
                    return Err("#NUM!".into());
                }
                finite(oddl_price(
                    settlement, maturity, last, rate, fifth, redemption, freq, basis,
                )?)
            } else {
                if fifth <= 0.0 {
                    return Err("#NUM!".into());
                }
                // Algebraic inverse of the simple-interest
                // final-period discount (Excel's ODDLYIELD
                // form); a price at or below negative
                // accrued interest has no yield.
                let coupon = 100.0 * rate / freq as f64;
                let final_amount = coupon * quasi_fraction(last, freq, last, maturity, basis)?;
                let accrued = coupon * quasi_fraction(last, freq, last, settlement, basis)?;
                let remaining = quasi_fraction(last, freq, settlement, maturity, basis)?;
                if fifth + accrued <= 0.0 || remaining <= 0.0 {
                    return Err("#NUM!".into());
                }
                finite(
                    ((redemption + final_amount) / (fifth + accrued) - 1.0) * freq as f64
                        / remaining,
                )
            }
        }
        "AMORLINC" => {
            // AMORLINC(cost, date_purchased, first_period,
            // salvage, period, rate, [basis]): linear
            // depreciation prorated over the first period.
            arity(values, 6, 7)?;
            let cost = num(&values[0])?;
            let purchased = date(&values[1])?;
            let first_period = date(&values[2])?;
            let salvage = num(&values[3])?;
            let period = num(&values[4])?.trunc() as i64;
            let rate = num(&values[5])?;
            let basis = basis(values, 6)?;
            if cost < 0.0
                || salvage < 0.0
                || salvage > cost
                || period < 0
                || rate <= 0.0
                || first_period <= purchased
            {
                return Err("#NUM!".into());
            }
            let depreciable = cost - salvage;
            let first_amount = cost * rate * yearfrac(purchased, first_period, basis)?;
            if period == 0 {
                return finite(first_amount.min(depreciable));
            }
            let annual = cost * rate;
            let already = first_amount + (period - 1) as f64 * annual;
            finite(annual.min(depreciable - already).max(0.0))
        }
        "AMORDEGRC" => {
            // AMORDEGRC(cost, date_purchased, first_period,
            // salvage, period, rate, [basis]): French
            // degressive depreciation. The coefficient is
            // set by the rounded-up life `ceil(1/rate)`:
            // 1.5 for 3-4 years, 2 for 5-6, 2.5 beyond 6;
            // a life rounding to under 3 years (rate above
            // 1/2) is `#NUM!`, as is basis 2 (Excel's table
            // for this function has no actual/360). Period
            // 0 is prorated over the first period; later
            // periods take the boosted rate of the declining
            // book value, every charge rounded to whole
            // units; the rate grows to 50% of book for the
            // period preceding the last and 100% for the
            // last (period `ceil(1/rate) - 1`), so total
            // depreciation can exceed cost minus salvage;
            // periods past the last return 0.
            arity(values, 6, 7)?;
            let cost = num(&values[0])?;
            let purchased = date(&values[1])?;
            let first_period = date(&values[2])?;
            let salvage = num(&values[3])?;
            let period = num(&values[4])?.trunc() as i64;
            let rate = num(&values[5])?;
            let basis = basis(values, 6)?;
            if cost < 0.0
                || salvage < 0.0
                || salvage > cost
                || period < 0
                || rate <= 0.0
                || basis == 2
                || first_period <= purchased
            {
                return Err("#NUM!".into());
            }
            let life = (1.0 / rate).ceil();
            if !life.is_finite() || life < 3.0 || life > 40_000.0 {
                return Err("#NUM!".into());
            }
            let life = life as i64;
            let coefficient = match life {
                3..=4 => 1.5,
                5..=6 => 2.0,
                _ => 2.5,
            };
            let boosted = rate * coefficient;
            if period >= life {
                return finite(0.0);
            }
            let mut book = cost;
            let mut charge = 0.0;
            for p in 0..=period {
                charge = if p == 0 {
                    (cost * boosted * yearfrac(purchased, first_period, basis)?).round()
                } else if p == life - 1 {
                    book.round()
                } else if p == life - 2 {
                    (book * 0.5).round()
                } else {
                    (book * boosted).round()
                };
                book -= charge;
            }
            finite(charge)
        }
        _ => Err("#NAME?".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(x: f64) -> CellValue {
        CellValue::Number(x)
    }
    fn d(y: i64, m: u32, day: u32) -> CellValue {
        n(ymd_to_serial(y, m, day).unwrap() as f64)
    }
    fn eval(name: &str, values: &[CellValue]) -> f64 {
        match eval_bond_family(name, values) {
            Ok(CellValue::Number(x)) => x,
            other => panic!("{name}: {other:?}"),
        }
    }
    fn approx(got: f64, want: f64) {
        assert!((got - want).abs() < 1e-6, "got {got}, want {want}");
    }

    #[test]
    fn days360_and_yearfrac_examples() {
        // Microsoft's documented examples.
        approx(eval("DAYS360", &[d(2011, 1, 30), d(2011, 2, 1)]), 1.0);
        // US method: Dec 31 end with start before the 30th
        // counts as Jan 1 of the next year.
        approx(eval("DAYS360", &[d(2011, 1, 1), d(2011, 12, 31)]), 360.0);
        // European method: the 31st counts as the 30th.
        approx(
            eval(
                "DAYS360",
                &[d(2011, 1, 1), d(2011, 12, 31), CellValue::Bool(true)],
            ),
            359.0,
        );
        approx(
            eval("YEARFRAC", &[d(2012, 1, 1), d(2012, 7, 30)]),
            0.580555556,
        );
        approx(
            eval("YEARFRAC", &[d(2012, 1, 1), d(2013, 1, 1), n(1.0)]),
            1.0,
        );
        approx(
            eval("YEARFRAC", &[d(2012, 1, 1), d(2012, 7, 1), n(2.0)]),
            182.0 / 360.0,
        );
        approx(
            eval("YEARFRAC", &[d(2012, 1, 1), d(2012, 7, 1), n(3.0)]),
            182.0 / 365.0,
        );
        approx(
            eval("YEARFRAC", &[d(2011, 1, 1), d(2011, 12, 31), n(4.0)]),
            359.0 / 360.0,
        );
        // Refusals, never silent wrong results.
        assert_eq!(
            eval_bond_family("YEARFRAC", &[d(2012, 7, 1), d(2012, 1, 1)]),
            Err("#NUM!".into())
        );
        assert_eq!(
            eval_bond_family("YEARFRAC", &[d(2012, 1, 1), d(2012, 7, 1), n(5.0)]),
            Err("#NUM!".into())
        );
        assert_eq!(
            eval_bond_family("DAYS360", &[d(2011, 1, 1)]),
            Err("#VALUE!".into())
        );
    }

    #[test]
    fn coupon_schedule_examples() {
        // Microsoft's COUP* examples: settlement 2007-01-25,
        // maturity 2007-11-15, semiannual, basis 1.
        let args = [d(2007, 1, 25), d(2007, 11, 15), n(2.0), n(1.0)];
        approx(eval("COUPDAYBS", &args), 71.0);
        approx(eval("COUPDAYS", &args), 181.0);
        approx(eval("COUPDAYSNC", &args), 110.0);
        approx(eval("COUPNUM", &args), 2.0);
        approx(
            eval("COUPNCD", &args),
            ymd_to_serial(2007, 5, 15).unwrap() as f64,
        );
        approx(
            eval("COUPPCD", &args),
            ymd_to_serial(2006, 11, 15).unwrap() as f64,
        );
        // Settlement exactly on a coupon date: that coupon is
        // the previous one, accrued days are zero.
        let on_coupon = [d(2007, 5, 15), d(2007, 11, 15), n(2.0), n(1.0)];
        approx(eval("COUPNUM", &on_coupon), 1.0);
        approx(eval("COUPDAYBS", &on_coupon), 0.0);
        approx(
            eval("COUPPCD", &on_coupon),
            ymd_to_serial(2007, 5, 15).unwrap() as f64,
        );
        // Month-end maturity keeps month-end coupons
        // (Aug 31 semiannual -> Feb 28/29).
        let eom = [d(2023, 9, 1), d(2024, 8, 31), n(2.0), n(1.0)];
        approx(
            eval("COUPNCD", &eom),
            ymd_to_serial(2024, 2, 29).unwrap() as f64,
        );
        // Basis 0 period length is 360/frequency.
        approx(
            eval(
                "COUPDAYS",
                &[d(2007, 1, 25), d(2007, 11, 15), n(4.0), n(0.0)],
            ),
            90.0,
        );
        // Refusals.
        assert_eq!(
            eval_bond_family("COUPNUM", &[d(2007, 11, 15), d(2007, 11, 15), n(2.0)]),
            Err("#NUM!".into())
        );
        assert_eq!(
            eval_bond_family("COUPNUM", &[d(2007, 1, 25), d(2007, 11, 15), n(3.0)]),
            Err("#NUM!".into())
        );
    }

    #[test]
    fn accrued_interest_examples() {
        // Microsoft: ACCRINT(2008-03-01, 2008-08-31,
        // 2008-05-01, 10%, 1000, 2, 0) = 16.66666667.
        approx(
            eval(
                "ACCRINT",
                &[
                    d(2008, 3, 1),
                    d(2008, 8, 31),
                    d(2008, 5, 1),
                    n(0.1),
                    n(1000.0),
                    n(2.0),
                    n(0.0),
                ],
            ),
            16.66666667,
        );
        // calc_method FALSE accrues from first_interest:
        // 2008-08-31 to 2008-11-30 is 90 US 30/360 days
        // (both month ends count as the 30th) of a 180-day
        // quasi period at 1000 * 10% / 2.
        approx(
            eval(
                "ACCRINT",
                &[
                    d(2008, 3, 1),
                    d(2008, 8, 31),
                    d(2008, 11, 30),
                    n(0.1),
                    n(1000.0),
                    n(2.0),
                    n(0.0),
                    CellValue::Bool(false),
                ],
            ),
            50.0 * 90.0 / 180.0,
        );
        // A full quasi period of accrual is exactly one
        // coupon.
        approx(
            eval(
                "ACCRINT",
                &[
                    d(2008, 2, 29),
                    d(2008, 8, 31),
                    d(2008, 8, 31),
                    n(0.1),
                    n(1000.0),
                    n(2.0),
                    n(1.0),
                ],
            ),
            50.0,
        );
        // Microsoft: ACCRINTM(2008-04-01, 2008-06-15, 10%,
        // 1000, 3) = 20.54794521.
        approx(
            eval(
                "ACCRINTM",
                &[d(2008, 4, 1), d(2008, 6, 15), n(0.1), n(1000.0), n(3.0)],
            ),
            20.54794521,
        );
        assert_eq!(
            eval_bond_family(
                "ACCRINT",
                &[
                    d(2008, 5, 1),
                    d(2008, 8, 31),
                    d(2008, 5, 1),
                    n(0.1),
                    n(1000.0),
                    n(2.0),
                ],
            ),
            Err("#NUM!".into())
        );
    }

    #[test]
    fn price_yield_duration_examples() {
        // Microsoft: PRICE(2008-02-15, 2017-11-15, 5.75%,
        // 6.5%, 100, 2, 0) = 94.63436167 and YIELD inverts it.
        let price = eval(
            "PRICE",
            &[
                d(2008, 2, 15),
                d(2017, 11, 15),
                n(0.0575),
                n(0.065),
                n(100.0),
                n(2.0),
                n(0.0),
            ],
        );
        approx(price, 94.63436167);
        approx(
            eval(
                "YIELD",
                &[
                    d(2008, 2, 15),
                    d(2017, 11, 15),
                    n(0.0575),
                    n(price),
                    n(100.0),
                    n(2.0),
                    n(0.0),
                ],
            ),
            0.065,
        );
        // Par bond: coupon rate equals yield on a coupon
        // date, price is redemption.
        approx(
            eval(
                "PRICE",
                &[
                    d(2008, 5, 15),
                    d(2017, 11, 15),
                    n(0.06),
                    n(0.06),
                    n(100.0),
                    n(2.0),
                    n(0.0),
                ],
            ),
            100.0,
        );
        // One coupon period left (Excel's special formula):
        // settlement 2008-02-15, maturity 2008-05-15, basis 0:
        // A = 90, E = 180, DSC = 90.
        approx(
            eval(
                "PRICE",
                &[
                    d(2008, 2, 15),
                    d(2008, 5, 15),
                    n(0.06),
                    n(0.08),
                    n(100.0),
                    n(2.0),
                    n(0.0),
                ],
            ),
            103.0 / 1.02 - 1.5,
        );
        // Microsoft: DURATION(2008-01-01, 2016-01-01, 8%,
        // 9%, 2, 1) = 5.993775713, MDURATION = 5.735670...
        let duration = eval(
            "DURATION",
            &[
                d(2008, 1, 1),
                d(2016, 1, 1),
                n(0.08),
                n(0.09),
                n(2.0),
                n(1.0),
            ],
        );
        approx(duration, 5.993775713);
        approx(
            eval(
                "MDURATION",
                &[
                    d(2008, 1, 1),
                    d(2016, 1, 1),
                    n(0.08),
                    n(0.09),
                    n(2.0),
                    n(1.0),
                ],
            ),
            duration / 1.045,
        );
        // Refusals.
        assert_eq!(
            eval_bond_family(
                "PRICE",
                &[
                    d(2008, 2, 15),
                    d(2017, 11, 15),
                    n(0.0575),
                    n(-0.065),
                    n(100.0),
                    n(2.0),
                ],
            ),
            Err("#NUM!".into())
        );
        assert_eq!(
            eval_bond_family(
                "YIELD",
                &[
                    d(2008, 2, 15),
                    d(2017, 11, 15),
                    n(0.0575),
                    n(0.0),
                    n(100.0),
                    n(2.0),
                ],
            ),
            Err("#NUM!".into())
        );
    }

    #[test]
    fn discount_and_tbill_examples() {
        // Microsoft's documented examples.
        approx(
            eval(
                "PRICEDISC",
                &[d(2008, 2, 16), d(2008, 3, 1), n(0.0525), n(100.0), n(2.0)],
            ),
            99.79583333,
        );
        approx(
            eval(
                "YIELDDISC",
                &[d(2008, 2, 16), d(2008, 3, 1), n(99.795), n(100.0), n(2.0)],
            ),
            0.052823,
        );
        approx(
            eval(
                "DISC",
                &[d(2007, 1, 25), d(2007, 6, 15), n(97.975), n(100.0), n(1.0)],
            ),
            0.05242021367,
        );
        approx(
            eval(
                "INTRATE",
                &[
                    d(2008, 2, 15),
                    d(2008, 5, 15),
                    n(1_000_000.0),
                    n(1_014_420.0),
                    n(2.0),
                ],
            ),
            0.05768,
        );
        approx(
            eval(
                "RECEIVED",
                &[
                    d(2008, 2, 15),
                    d(2008, 5, 15),
                    n(1_000_000.0),
                    n(0.0575),
                    n(2.0),
                ],
            ),
            1_014_584.6544071021,
        );
        approx(
            eval(
                "PRICEMAT",
                &[
                    d(2008, 2, 15),
                    d(2008, 4, 13),
                    d(2007, 11, 11),
                    n(0.061),
                    n(0.061),
                    n(0.0),
                ],
            ),
            99.98449888,
        );
        approx(
            eval(
                "YIELDMAT",
                &[
                    d(2008, 2, 15),
                    d(2008, 4, 13),
                    d(2007, 11, 11),
                    n(0.061),
                    n(99.98449888),
                    n(0.0),
                ],
            ),
            0.061,
        );
        approx(
            eval("TBILLPRICE", &[d(2008, 3, 31), d(2008, 6, 1), n(0.09)]),
            98.45,
        );
        approx(
            eval("TBILLYIELD", &[d(2008, 3, 31), d(2008, 6, 1), n(98.45)]),
            0.091416,
        );
        approx(
            eval("TBILLEQ", &[d(2008, 3, 31), d(2008, 6, 1), n(0.0914)]),
            0.094151,
        );
        // TBILLEQ beyond 182 days: the semiannual form must
        // reprice the bill (dirty price identity).
        let settle = d(2008, 1, 1);
        let maturity = d(2008, 12, 1);
        let eq = eval("TBILLEQ", &[settle.clone(), maturity.clone(), n(0.05)]);
        let dsm = 335.0;
        let repriced = 100.0 / ((1.0 + eq / 2.0) * (1.0 + eq * (dsm / 365.0 - 0.5)));
        approx(repriced, 100.0 * (1.0 - 0.05 * dsm / 360.0));
        // Refusals: T-bill maturity over a year, non-positive
        // discount/price.
        assert_eq!(
            eval_bond_family("TBILLPRICE", &[d(2008, 1, 1), d(2009, 6, 1), n(0.05)]),
            Err("#NUM!".into())
        );
        assert_eq!(
            eval_bond_family(
                "PRICEDISC",
                &[d(2008, 2, 16), d(2008, 3, 1), n(0.0), n(100.0)]
            ),
            Err("#NUM!".into())
        );
    }

    #[test]
    fn odd_coupon_examples() {
        // Microsoft: ODDFPRICE(2008-11-11, 2021-03-01,
        // 2008-10-15, 2009-03-01, 7.85%, 6.25%, 100, 2, 1)
        // = 113.60 (odd short first coupon, basis 1).
        let price = eval(
            "ODDFPRICE",
            &[
                d(2008, 11, 11),
                d(2021, 3, 1),
                d(2008, 10, 15),
                d(2009, 3, 1),
                n(0.0785),
                n(0.0625),
                n(100.0),
                n(2.0),
                n(1.0),
            ],
        );
        assert!((price - 113.59771747).abs() < 1e-6, "got {price}");
        // ODDFYIELD inverts it at the same yield.
        approx(
            eval(
                "ODDFYIELD",
                &[
                    d(2008, 11, 11),
                    d(2021, 3, 1),
                    d(2008, 10, 15),
                    d(2009, 3, 1),
                    n(0.0785),
                    n(price),
                    n(100.0),
                    n(2.0),
                    n(1.0),
                ],
            ),
            0.0625,
        );
        // Microsoft: ODDFYIELD(2008-11-11, 2021-03-01,
        // 2008-10-15, 2009-03-01, 5.75%, 84.50, 100, 2, 0)
        // = 7.72%.
        let yld = eval(
            "ODDFYIELD",
            &[
                d(2008, 11, 11),
                d(2021, 3, 1),
                d(2008, 10, 15),
                d(2009, 3, 1),
                n(0.0575),
                n(84.5),
                n(100.0),
                n(2.0),
                n(0.0),
            ],
        );
        assert!((yld - 0.07724554).abs() < 1e-6, "got {yld}");
        // Odd long first coupon, basis 0: issue 2008-01-15,
        // settlement 2008-06-15, first coupon 2009-03-01
        // (quasi periods Sep/Mar), maturity 2011-03-01,
        // 6% coupon at 6% yield. First coupon is scaled by
        // 46/180 + 2 quasi periods, accrued is 2.50, and
        // settlement is 76/180 + 1 periods before the first
        // coupon; the cashflow sum is 99.87131870.
        approx(
            eval(
                "ODDFPRICE",
                &[
                    d(2008, 6, 15),
                    d(2011, 3, 1),
                    d(2008, 1, 15),
                    d(2009, 3, 1),
                    n(0.06),
                    n(0.06),
                    n(100.0),
                    n(2.0),
                    n(0.0),
                ],
            ),
            99.87131870,
        );
        // Microsoft: ODDLPRICE(2008-02-07, 2008-06-15,
        // 2007-10-15, 3.75%, 4.05%, 100, 2, 0) = 99.88.
        approx(
            eval(
                "ODDLPRICE",
                &[
                    d(2008, 2, 7),
                    d(2008, 6, 15),
                    d(2007, 10, 15),
                    n(0.0375),
                    n(0.0405),
                    n(100.0),
                    n(2.0),
                    n(0.0),
                ],
            ),
            99.87828601,
        );
        // Microsoft: ODDLYIELD(2008-04-20, 2008-06-15,
        // 2007-12-24, 3.75%, 99.875, 100, 2, 0) = 4.52%
        // (0.04519).
        approx(
            eval(
                "ODDLYIELD",
                &[
                    d(2008, 4, 20),
                    d(2008, 6, 15),
                    d(2007, 12, 24),
                    n(0.0375),
                    n(99.875),
                    n(100.0),
                    n(2.0),
                    n(0.0),
                ],
            ),
            0.04519224,
        );
        // Odd long last coupon, basis 0: last interest
        // 2007-10-15, settlement 2008-07-15, maturity
        // 2009-01-15, 6% coupon at 4% yield. Final coupon
        // scaled by 450/180, accrued 4.50, one full quasi
        // period remaining: 107.50/1.02 - 4.50.
        approx(
            eval(
                "ODDLPRICE",
                &[
                    d(2008, 7, 15),
                    d(2009, 1, 15),
                    d(2007, 10, 15),
                    n(0.06),
                    n(0.04),
                    n(100.0),
                    n(2.0),
                    n(0.0),
                ],
            ),
            107.5 / 1.02 - 4.5,
        );
        // A regular first period reduces to PRICE: issue
        // exactly one quasi period before the first coupon
        // and settlement after issue.
        let odd = eval(
            "ODDFPRICE",
            &[
                d(2008, 2, 15),
                d(2017, 11, 15),
                d(2007, 11, 15),
                d(2008, 5, 15),
                n(0.0575),
                n(0.065),
                n(100.0),
                n(2.0),
                n(0.0),
            ],
        );
        approx(
            odd,
            eval(
                "PRICE",
                &[
                    d(2008, 2, 15),
                    d(2017, 11, 15),
                    n(0.0575),
                    n(0.065),
                    n(100.0),
                    n(2.0),
                    n(0.0),
                ],
            ),
        );
        // Refusals: date order, negative rate/yield,
        // non-positive price/redemption, bad frequency.
        for (name, args) in [
            (
                "ODDFPRICE",
                vec![
                    d(2009, 3, 1),
                    d(2021, 3, 1),
                    d(2008, 10, 15),
                    d(2008, 11, 11),
                    n(0.0785),
                    n(0.0625),
                    n(100.0),
                    n(2.0),
                ],
            ),
            (
                "ODDFYIELD",
                vec![
                    d(2008, 11, 11),
                    d(2021, 3, 1),
                    d(2008, 10, 15),
                    d(2009, 3, 1),
                    n(0.0575),
                    n(0.0),
                    n(100.0),
                    n(2.0),
                ],
            ),
            (
                "ODDLPRICE",
                vec![
                    d(2007, 10, 15),
                    d(2008, 6, 15),
                    d(2007, 10, 15),
                    n(0.0375),
                    n(0.0405),
                    n(100.0),
                    n(2.0),
                ],
            ),
            (
                "ODDLYIELD",
                vec![
                    d(2008, 4, 20),
                    d(2008, 6, 15),
                    d(2007, 12, 24),
                    n(-0.0375),
                    n(99.875),
                    n(100.0),
                    n(2.0),
                ],
            ),
            (
                "ODDLPRICE",
                vec![
                    d(2008, 2, 7),
                    d(2008, 6, 15),
                    d(2007, 10, 15),
                    n(0.0375),
                    n(0.0405),
                    n(100.0),
                    n(3.0),
                ],
            ),
        ] {
            assert_eq!(eval_bond_family(name, &args), Err("#NUM!".into()), "{name}");
        }
        assert_eq!(
            eval_bond_family(
                "ODDFPRICE",
                &[
                    d(2008, 11, 11),
                    d(2021, 3, 1),
                    d(2008, 10, 15),
                    d(2009, 3, 1),
                    n(0.0785),
                    n(0.0625),
                    n(100.0),
                ],
            ),
            Err("#VALUE!".into())
        );
    }

    #[test]
    fn amordegrc_examples() {
        // Microsoft: cost 2400, purchased 2008-08-19, first
        // period ends 2008-12-31, salvage 300, rate 15%,
        // basis 1. Life 6.67 years rounds to 7, coefficient
        // 2.5, boosted rate 37.5%. Period 0 is prorated
        // 134/366 and rounded; period 1 is Microsoft's 776.
        let at = |period: f64, rate: f64, basis: f64| {
            eval(
                "AMORDEGRC",
                &[
                    n(2400.0),
                    d(2008, 8, 19),
                    d(2008, 12, 31),
                    n(300.0),
                    n(period),
                    n(rate),
                    n(basis),
                ],
            )
        };
        approx(at(0.0, 0.15, 1.0), 330.0);
        approx(at(1.0, 0.15, 1.0), 776.0);
        approx(at(2.0, 0.15, 1.0), 485.0);
        approx(at(3.0, 0.15, 1.0), 303.0);
        approx(at(4.0, 0.15, 1.0), 190.0);
        // Preceding-last period takes 50% of book, last
        // takes 100%; past the last period is zero. Total
        // (2400) exceeds cost minus salvage, as documented
        // for the final-period rules.
        approx(at(5.0, 0.15, 1.0), 158.0);
        approx(at(6.0, 0.15, 1.0), 158.0);
        approx(at(7.0, 0.15, 1.0), 0.0);
        approx(at(20.0, 0.15, 1.0), 0.0);
        // Rate 30%: life 3.33 rounds to 4, coefficient 1.5.
        approx(at(1.0, 0.30, 1.0), 902.0);
        // Rate 40%: life 2.5 rounds to 3, coefficient 1.5,
        // and period 1 is already the preceding-last
        // period at 50% of book (Excel-reported 937).
        approx(at(1.0, 0.40, 1.0), 937.0);
        // Five-year life, salvage 0, half-year first
        // period: the full schedule sums to cost.
        let schedule: Vec<f64> = (0..6)
            .map(|p| {
                eval(
                    "AMORDEGRC",
                    &[
                        n(10_000.0),
                        d(2025, 7, 1),
                        d(2026, 1, 1),
                        n(0.0),
                        n(p as f64),
                        n(0.2),
                        n(0.0),
                    ],
                )
            })
            .collect();
        assert_eq!(schedule, vec![2000.0, 3200.0, 1920.0, 1440.0, 1440.0, 0.0]);
        // Refusals: basis 2, life rounding under 3 years
        // (rate 50%), negative period, salvage over cost.
        for args in [
            vec![
                n(2400.0),
                d(2008, 8, 19),
                d(2008, 12, 31),
                n(300.0),
                n(1.0),
                n(0.15),
                n(2.0),
            ],
            vec![
                n(2400.0),
                d(2008, 8, 19),
                d(2008, 12, 31),
                n(300.0),
                n(1.0),
                n(0.5),
                n(1.0),
            ],
            vec![
                n(2400.0),
                d(2008, 8, 19),
                d(2008, 12, 31),
                n(300.0),
                n(-1.0),
                n(0.15),
                n(1.0),
            ],
            vec![
                n(2400.0),
                d(2008, 8, 19),
                d(2008, 12, 31),
                n(3000.0),
                n(1.0),
                n(0.15),
                n(1.0),
            ],
        ] {
            assert_eq!(eval_bond_family("AMORDEGRC", &args), Err("#NUM!".into()));
        }
    }

    #[test]
    fn amorlinc_and_date_inputs() {
        // Cost 2400, salvage 300, rate 15%: first period
        // prorated actual/actual (134 of 366 days in 2008),
        // then 360 a period until the 2100 depreciable base
        // is exhausted, then zero.
        let base = [n(2400.0), d(2008, 8, 19), d(2008, 12, 31), n(300.0)];
        let at = |period: f64| {
            let mut args = base.to_vec();
            args.extend([n(period), n(0.15), n(1.0)]);
            eval("AMORLINC", &args)
        };
        approx(at(0.0), 2400.0 * 0.15 * 134.0 / 366.0);
        approx(at(1.0), 360.0);
        approx(
            at(6.0),
            2100.0 - 2400.0 * 0.15 * 134.0 / 366.0 - 5.0 * 360.0,
        );
        approx(at(7.0), 0.0);
        // ISO text dates are accepted; other text refuses.
        approx(
            eval(
                "DAYS360",
                &[
                    CellValue::Text("2011-01-30".into()),
                    CellValue::Text("2011-02-01".into()),
                ],
            ),
            1.0,
        );
        assert_eq!(
            eval_bond_family(
                "DAYS360",
                &[CellValue::Text("Jan 30".into()), d(2011, 2, 1),],
            ),
            Err("#VALUE!".into())
        );
        // Serial 60 is the fictitious 1900-02-29 and must
        // round-trip through the calendar helpers.
        assert_eq!(ymd(60), (1900, 2, 29));
        assert_eq!(ymd_to_serial(1900, 3, 1), Some(61));
    }
}
