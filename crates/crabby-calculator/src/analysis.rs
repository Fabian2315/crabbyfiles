//! Statistics, date arithmetic and everyday finance for Crabby
//! Calculator. Pure functions over plain data, deterministic and
//! unit-tested; the GUI tabs are thin views over these.
//!
//! Honest limits: dates are proleptic Gregorian calendar dates
//! (no time zones, no Julian cutover), statistics use the
//! type-7 (linear interpolation) quantile definition, and loan
//! maths assumes a fixed rate with equal monthly payments.
//! Inputs are capped (see the `MAX_*` constants) and
//! non-finite inputs are refused rather than propagated;
//! results that truly exceed f64 range are reported as
//! infinity only where the return type has no `None` channel
//! for them (sum/range/variance), never as NaN.

use crate::numeric::ScaledFloat;

/// Most values accepted from a typed dataset. The GUI field is
/// far smaller; this bounds pasted/agent-supplied input so a
/// huge paste cannot force an unbounded allocation/sort.
pub const MAX_DATASET_VALUES: usize = 10_000;
/// Most values the summary/regression helpers will process.
pub const MAX_ANALYSIS_VALUES: usize = 100_000;

/// Parse a dataset typed by the user: numbers separated by
/// commas, semicolons, spaces or newlines. Empty input and
/// non-numeric tokens are errors naming the token (truncated,
/// so a hostile token cannot flood the error message).
/// Non-finite spellings (`inf`, `NaN`, overflow literals such
/// as `1e999`) are rejected, as are datasets over
/// [`MAX_DATASET_VALUES`].
pub fn parse_dataset(input: &str) -> Result<Vec<f64>, String> {
    // Bound the scan itself: 10k numbers need far less than
    // this, and an unbounded paste was split/trimmed whole
    // before the value cap ever ran.
    if input.len() > 1024 * 1024 {
        return Err("dataset is too large".into());
    }
    let mut out = Vec::new();
    for tok in input.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        if out.len() >= MAX_DATASET_VALUES {
            return Err(format!(
                "dataset is limited to {MAX_DATASET_VALUES} numbers"
            ));
        }
        match tok.parse::<f64>() {
            Ok(v) if v.is_finite() => out.push(v),
            _ => {
                let shown: String = tok.chars().take(32).collect();
                let suffix = if tok.chars().count() > 32 { "..." } else { "" };
                return Err(format!("{shown:?}{suffix} is not a number"));
            }
        }
    }
    if out.is_empty() {
        return Err("enter at least one number".into());
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Summary {
    pub count: usize,
    pub sum: f64,
    pub mean: f64,
    pub median: f64,
    /// Most frequent value(s); empty when every value is unique.
    pub modes: Vec<f64>,
    pub min: f64,
    pub max: f64,
    pub range: f64,
    pub variance_population: f64,
    /// None for a single value.
    pub variance_sample: Option<f64>,
    pub stdev_population: f64,
    pub stdev_sample: Option<f64>,
    pub q1: f64,
    pub q3: f64,
    pub iqr: f64,
}

/// Type-7 quantile of an ascending-sorted slice (p in 0..=1).
pub fn quantile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let pos = p.clamp(0.0, 1.0) * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let frac = pos - lo as f64;
    if lo + 1 >= sorted.len() {
        sorted[lo]
    } else {
        let (a, b) = (sorted[lo], sorted[lo + 1]);
        let diff = b - a;
        if diff.is_finite() {
            a + frac * diff
        } else {
            // Opposite-signed extremes: b - a overflowed, but the
            // interpolated value itself is representable
            // (e.g. the median of [-1e308, 1e308] is 0).
            a * (1.0 - frac) + b * frac
        }
    }
}

/// Exact sum of finite values, correctly rounded (ties to
/// even), honestly infinite only when the true sum rounds
/// out of f64 range. A compensated (Kahan/Neumaier) sum
/// still loses terms when a partial sum overflows and the
/// values are halved to recover: halving flushes a subnormal
/// term such as 5e-324 to zero, so
/// [1e308, 1e308, -1e308, -1e308, 5e-324] summed to 0
/// instead of 5e-324. Accumulating the exact integer
/// mantissas (each finite f64 is an integer multiple of
/// 2^-1074) in a wide fixed-point accumulator avoids every
/// intermediate rounding; the result is rounded once.
fn compensated_sum(values: &[f64]) -> f64 {
    if values.iter().any(|v| !v.is_finite()) {
        // Callers refuse non-finite input; propagate plainly
        // rather than inventing a value if one ever slips in.
        return values.iter().sum();
    }
    // 36 words = 2304 bits: the largest finite magnitude is
    // below 2^2098 in units of 2^-1074, and the analysis
    // caps keep the term count far below 2^200.
    let mut pos = vec![0u64; 36];
    let mut neg = vec![0u64; 36];
    fn add_shifted(acc: &mut Vec<u64>, mantissa: u64, shift: usize) {
        let word = shift / 64;
        let bit = shift % 64;
        let mut carry: u128 = 0;
        let mut i = word;
        let mut addend = (mantissa as u128) << bit;
        while addend != 0 || carry != 0 {
            if i >= acc.len() {
                acc.push(0);
            }
            let total = acc[i] as u128 + (addend as u64) as u128 + carry;
            acc[i] = total as u64;
            carry = total >> 64;
            addend >>= 64;
            i += 1;
        }
    }
    for v in values {
        let bits = v.to_bits();
        let exp_field = ((bits >> 52) & 0x7ff) as usize;
        let frac = bits & ((1u64 << 52) - 1);
        let (mantissa, shift) = if exp_field == 0 {
            (frac, 0)
        } else {
            (frac | (1u64 << 52), exp_field - 1)
        };
        if mantissa == 0 {
            continue;
        }
        if bits >> 63 != 0 {
            add_shifted(&mut neg, mantissa, shift);
        } else {
            add_shifted(&mut pos, mantissa, shift);
        }
    }
    let cmp = pos.iter().rev().cmp(neg.iter().rev());
    if cmp == std::cmp::Ordering::Equal {
        return 0.0;
    }
    let (big, small, negative) = if cmp == std::cmp::Ordering::Greater {
        (pos, neg, false)
    } else {
        (neg, pos, true)
    };
    // magnitude = big - small (big > small, so no final borrow).
    let mut mag = vec![0u64; big.len()];
    let mut borrow: i128 = 0;
    for i in 0..big.len() {
        let d = big[i] as i128 - small.get(i).copied().unwrap_or(0) as i128 - borrow;
        if d < 0 {
            mag[i] = (d + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            mag[i] = d as u64;
            borrow = 0;
        }
    }
    let top = mag
        .iter()
        .rposition(|w| *w != 0)
        .expect("nonzero magnitude");
    let highest = top * 64 + (63 - mag[top].leading_zeros() as usize);
    let sign_bit = if negative { 1u64 << 63 } else { 0 };
    if highest < 53 {
        // Exact: in units of 2^-1074 the bit pattern of the
        // result is the integer itself (subnormal below
        // 2^52, exponent field 1 from 2^52 up).
        return f64::from_bits(sign_bit | mag[0]);
    }
    let bit_at = |i: usize| -> u64 { (mag[i / 64] >> (i % 64)) & 1 };
    let mut shift = highest - 52;
    let mut mantissa: u64 = 0;
    for i in 0..53 {
        mantissa |= bit_at(shift + i) << i;
    }
    // Round to nearest, ties to even, on the dropped bits.
    let round_bit = bit_at(shift - 1);
    let sticky = (0..shift - 1).any(|i| bit_at(i) != 0);
    if round_bit != 0 && (sticky || mantissa % 2 != 0) {
        mantissa += 1;
        if mantissa == 1u64 << 53 {
            mantissa >>= 1;
            shift += 1;
        }
    }
    let exp_field = (shift + 1) as u64;
    if exp_field >= 0x7ff {
        return if negative {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    f64::from_bits(sign_bit | (exp_field << 52) | (mantissa - (1u64 << 52)))
}

/// Multiply by 2^e in chunks, so e may exceed the f64
/// exponent range (the scale itself need not be
/// representable). Exact unless the result over/underflows.
fn scalbn(x: f64, e: i32) -> f64 {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    let mut result = x;
    let mut e = e;
    while e > 0 {
        let step = e.min(512);
        result *= (step as f64).exp2();
        e -= step;
        if !result.is_finite() {
            break;
        }
    }
    while e < 0 {
        let step = (-e).min(512);
        result *= (-step as f64).exp2();
        e += step;
        if result == 0.0 {
            break;
        }
    }
    result
}

/// floor(log2(|v|)) for finite nonzero v.
fn exponent_of(v: f64) -> i32 {
    let bits = v.to_bits();
    let exp_field = ((bits >> 52) & 0x7ff) as i32;
    if exp_field != 0 {
        exp_field - 1023
    } else {
        let frac = bits & ((1u64 << 52) - 1);
        63 - frac.leading_zeros() as i32 - 1074
    }
}

/// Mean of finite values, always finite: when the plain sum
/// overflows (e.g. [1e308, 1e308]) each term is divided by the
/// count first, which bounds every partial sum by max |value|.
fn stable_mean(values: &[f64]) -> f64 {
    let sum = compensated_sum(values);
    if sum.is_finite() {
        sum / values.len() as f64
    } else {
        let n = values.len() as f64;
        compensated_sum(&values.iter().map(|v| v / n).collect::<Vec<_>>())
    }
}

/// Deviations from the mean, scaled by a power of two,
/// plus that power's exponent: true deviation = dev * 2^exp.
/// Squaring raw deviations overflows for spreads above
/// ~1e154 even though the stdev itself is representable,
/// and a deviation itself can overflow for opposite-signed
/// values near f64::MAX ([-1.7e308, 1.7e308, 1.7e308] has
/// deviations past the f64 range but a finite stdev). The
/// scale is therefore carried as an exponent, never as an
/// f64 that could itself overflow to infinity; scaling by a
/// power of two is exact, so no precision is lost either.
/// Centering is shifted by the first value before averaging:
/// for a tight cluster at huge magnitude (points one ulp
/// apart at 1e308) the rounded mean is a whole ulp away
/// from the true centre, which would corrupt every
/// deviation; differences from a reference point are exact
/// there, and their mean is small and accurate.
fn scaled_deviations(values: &[f64]) -> (Vec<f64>, i32) {
    let scale_base = values.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    if scale_base == 0.0 || !scale_base.is_finite() || values.is_empty() {
        return (vec![0.0; values.len()], 0);
    }
    let exp = exponent_of(scale_base) + 1;
    let reference = scalbn(values[0], -exp);
    let shifted: Vec<f64> = values
        .iter()
        .map(|v| scalbn(*v, -exp) - reference)
        .collect();
    let centre = compensated_sum(&shifted) / values.len() as f64;
    (shifted.iter().map(|d| d - centre).collect(), exp)
}

/// Summary statistics. `None` for empty, non-finite, or
/// over-[`MAX_ANALYSIS_VALUES`] input. `sum`, `range`, `iqr`
/// and the variances may be infinite when the true value
/// exceeds f64 range; `mean`, `median`, quartiles and stdevs
/// stay finite for finite input.
pub fn summarize(values: &[f64]) -> Option<Summary> {
    if values.is_empty()
        || values.len() > MAX_ANALYSIS_VALUES
        || values.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let count = values.len();
    let sum = compensated_sum(values);
    let mean = stable_mean(values);
    let (devs, exp) = scaled_deviations(values);
    let sq_scaled: f64 = devs.iter().map(|d| d * d).sum();
    let stdev_population = scalbn((sq_scaled / count as f64).sqrt(), exp);
    let stdev_sample = if count > 1 {
        Some(scalbn((sq_scaled / (count - 1) as f64).sqrt(), exp))
    } else {
        None
    };
    // Variance is stdev^2 and honestly overflows to infinity
    // when the true variance exceeds f64 range.
    let variance_population = stdev_population * stdev_population;
    let variance_sample = stdev_sample.map(|sd| sd * sd);
    // Modes: longest runs in the sorted data.
    let mut modes = Vec::new();
    let mut best = 1usize;
    let mut run = 1usize;
    for i in 1..=count {
        if i < count && sorted[i] == sorted[i - 1] {
            run += 1;
        } else {
            if run > best {
                best = run;
                modes = vec![sorted[i - 1] + 0.0];
            } else if run == best && run > 1 {
                modes.push(sorted[i - 1] + 0.0);
            }
            run = 1;
        }
    }
    if best <= 1 {
        modes.clear();
    }
    let q1 = quantile_sorted(&sorted, 0.25);
    let q3 = quantile_sorted(&sorted, 0.75);
    Some(Summary {
        count,
        sum,
        mean,
        median: quantile_sorted(&sorted, 0.5),
        modes,
        min: sorted[0],
        max: sorted[count - 1],
        range: sorted[count - 1] - sorted[0],
        variance_population,
        variance_sample,
        stdev_population,
        stdev_sample,
        q1,
        q3,
        iqr: q3 - q1,
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Regression {
    pub slope: f64,
    pub intercept: f64,
    /// Pearson correlation, -1..=1. `None` when y is constant:
    /// correlation is undefined there, not zero.
    pub r: Option<f64>,
    pub r_squared: Option<f64>,
}

/// Ordinary least-squares line y = slope*x + intercept.
/// Needs at least two points with non-constant x. `None` for
/// mismatched/over-cap lengths, any non-finite input, or a
/// slope/intercept that overflows f64 (never a NaN result).
/// Deviations are scaled before squaring, so huge-but-finite
/// coordinates do not overflow the sums of squares.
pub fn linear_regression(xs: &[f64], ys: &[f64]) -> Option<Regression> {
    if xs.len() != ys.len()
        || xs.len() < 2
        || xs.len() > MAX_ANALYSIS_VALUES
        || xs.iter().chain(ys.iter()).any(|v| !v.is_finite())
    {
        return None;
    }
    let (mx, my) = (stable_mean(xs), stable_mean(ys));
    let (dx, ex) = scaled_deviations(xs);
    let (dy, ey) = scaled_deviations(ys);
    let sxx: f64 = dx.iter().map(|d| d * d).sum();
    let syy: f64 = dy.iter().map(|d| d * d).sum();
    let sxy: f64 = dx.iter().zip(dy.iter()).map(|(a, b)| a * b).sum();
    if sxx == 0.0 {
        return None;
    }
    let slope = scalbn(sxy / sxx, ey - ex);
    // intercept = my - slope*mx, evaluated in scaled space:
    // slope*mx can overflow (slope 2 at mx 1e308) although
    // the difference is a modest finite number. Scaling by
    // powers of two is exact, so this loses nothing.
    let intercept = if slope == 0.0 || mx == 0.0 {
        my
    } else if !slope.is_finite() {
        slope
    } else {
        let e_slope = exponent_of(slope);
        let e_term = e_slope + exponent_of(mx) + 1;
        let e = if my == 0.0 {
            e_term
        } else {
            e_term.max(exponent_of(my))
        };
        let term = scalbn(slope, -e_slope - 1) * scalbn(mx, e_slope + 1 - e);
        scalbn(scalbn(my, -e) - term, e)
    };
    if !slope.is_finite() || !intercept.is_finite() {
        return None;
    }
    let r = if syy == 0.0 {
        None
    } else {
        Some((sxy / (sxx.sqrt() * syy.sqrt())).clamp(-1.0, 1.0))
    };
    Some(Regression {
        slope,
        intercept,
        r,
        r_squared: r.map(|r| r * r),
    })
}

// ---------- dates ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    pub year: i64,
    pub month: u32, // 1..=12
    pub day: u32,   // 1..=31
}

pub fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

pub fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Largest |year| [`Date::new`] accepts. Far beyond any GUI
/// use; keeps day-count arithmetic far from i64 overflow.
pub const MAX_DATE_YEAR: i64 = 999_999_999;

impl Date {
    pub fn new(year: i64, month: u32, day: u32) -> Option<Date> {
        let d = Date { year, month, day };
        // unsigned_abs: i64::MIN.abs() panics/wraps.
        if year.unsigned_abs() <= MAX_DATE_YEAR as u64
            && (1..=12).contains(&month)
            && day >= 1
            && day <= days_in_month(year, month)
        {
            Some(d)
        } else {
            None
        }
    }

    /// Days since 1970-01-01 (Howard Hinnant's civil algorithm).
    /// Computed in i128 and clamped, so even a struct-literal
    /// date outside [`MAX_DATE_YEAR`] cannot overflow/panic.
    pub fn to_days(self) -> i64 {
        let y: i128 = if self.month <= 2 {
            self.year as i128 - 1
        } else {
            self.year as i128
        };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = if self.month > 2 {
            self.month - 3
        } else {
            self.month + 9
        } as i128;
        let doy = (153 * mp + 2) / 5 + self.day as i128 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        (era * 146_097 + doe - 719_468).clamp(i64::MIN as i128, i64::MAX as i128) as i64
    }

    /// Inverse of [`Date::to_days`]. Inputs beyond roughly
    /// +/-1e9 years are clamped to that range instead of
    /// overflowing.
    pub fn from_days(days: i64) -> Date {
        const MAX_DAYS: i64 = 365_242_500_000; // ~1e9 years
        let days = days.clamp(-MAX_DAYS, MAX_DAYS);
        let z = days + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        Date {
            year: if month <= 2 { y + 1 } else { y },
            month,
            day,
        }
    }

    /// 0 = Sunday .. 6 = Saturday.
    pub fn weekday(self) -> u32 {
        // rem_euclid first: to_days() can clamp to i64::MAX
        // for struct-literal years, where +4 would overflow.
        (self.to_days().rem_euclid(7) + 4).rem_euclid(7) as u32
    }

    pub fn weekday_name(self) -> &'static str {
        [
            "Sunday",
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
        ][self.weekday() as usize]
    }

    pub fn add_days(self, days: i64) -> Date {
        Date::from_days(self.to_days().saturating_add(days))
    }

    /// Add calendar months, clamping the day to the target
    /// month's length (31 Jan + 1 month = 28/29 Feb, the usual
    /// calendar convention). Saturates at the supported year
    /// range instead of overflowing.
    pub fn add_months(self, months: i64) -> Date {
        // Clamp the total month count, not just the year:
        // clamping the year alone kept the wrapped month, so
        // Dec of the last supported year + 1 month landed in
        // Jan of the same year, eleven months backwards.
        let total = ((self.year as i128) * 12 + (self.month as i128 - 1) + months as i128).clamp(
            -(MAX_DATE_YEAR as i128) * 12,
            MAX_DATE_YEAR as i128 * 12 + 11,
        );
        let year = total.div_euclid(12) as i64;
        let month = total.rem_euclid(12) as u32 + 1;
        let day = self.day.min(days_in_month(year, month)).max(1);
        Date { year, month, day }
    }

    pub fn add_years(self, years: i64) -> Date {
        self.add_months(years.saturating_mul(12))
    }

    /// Day of year, 1-based (1 Jan = 1).
    pub fn day_of_year(self) -> u32 {
        let jan1 = Date {
            year: self.year,
            month: 1,
            day: 1,
        };
        (self
            .to_days()
            .saturating_sub(jan1.to_days())
            .saturating_add(1))
        .clamp(1, 366) as u32
    }

    /// ISO-8601 week date: (ISO year, week 1..=53, weekday
    /// 1=Mon..7=Sun). Weeks start Monday; week 1 contains the
    /// year's first Thursday.
    pub fn iso_week(self) -> (i64, u32, u32) {
        let weekday = (self.weekday() + 6) % 7 + 1; // Mon=1..Sun=7
                                                    // Thursday of this week determines the ISO year.
        let thursday = self.add_days(4 - weekday as i64);
        let iso_year = thursday.year;
        let jan1 = Date {
            year: iso_year,
            month: 1,
            day: 1,
        };
        // Thursday of week 1: first Thursday on/after Jan 1.
        let jan1_wd = (jan1.weekday() + 6) % 7 + 1;
        let first_thursday = jan1.add_days((4 - jan1_wd as i64).rem_euclid(7));
        let week = ((thursday.to_days() - first_thursday.to_days()) / 7 + 1) as u32;
        (iso_year, week, weekday)
    }

    /// Signed days from `self` to `other`.
    pub fn days_until(self, other: Date) -> i64 {
        other.to_days().saturating_sub(self.to_days())
    }

    /// Move by `n` business days (Mon-Fri), counting only
    /// business days stepped onto, so the result is always a
    /// business day for `n != 0` (starting on a weekend first
    /// steps to the nearest business day in that direction).
    /// `n == 0` returns `self` unchanged, weekend or not. No
    /// holiday calendar, matching [`business_days_between`]:
    /// holidays are locale data this app does not invent.
    /// Whole weeks are jumped in O(1), so huge `n` saturates
    /// at the supported date range instead of looping.
    pub fn add_business_days(self, n: i64) -> Date {
        if n == 0 {
            return self;
        }
        let dir: i64 = if n > 0 { 1 } else { -1 };
        let mut remaining = (n as i128).abs();
        let mut cur = self;
        // Step onto a business day first (at most 2 steps),
        // after which whole weeks preserve the weekday.
        while remaining > 0 && !(1..=5).contains(&cur.weekday()) {
            let next = cur.add_days(dir);
            if next == cur {
                // Saturated at the supported-range clamp on a
                // weekend: stepping cannot move, so return
                // instead of looping forever.
                return cur;
            }
            cur = next;
            if (1..=5).contains(&cur.weekday()) {
                remaining -= 1;
            }
        }
        if remaining >= 5 {
            let weeks = remaining / 5;
            remaining -= weeks * 5;
            // Cap the jump inside from_days' clamp range.
            let jump = (weeks * 7).min(800_000_000_000) as i64;
            cur = cur.add_days(dir * jump);
        }
        while remaining > 0 {
            let next = cur.add_days(dir);
            if next == cur {
                // Saturated at the clamp (see above).
                return cur;
            }
            cur = next;
            if (1..=5).contains(&cur.weekday()) {
                remaining -= 1;
            }
        }
        cur
    }

    /// Julian Day Number of this calendar date (the integer
    /// Julian day beginning at noon; 1970-01-01 is 2440588,
    /// 2000-01-01 is 2451545). Exact inverse of
    /// [`Date::from_julian_day_number`] within the supported
    /// range.
    pub fn julian_day_number(self) -> i64 {
        self.to_days().saturating_add(2_440_588)
    }

    pub fn from_julian_day_number(jdn: i64) -> Date {
        Date::from_days(jdn.saturating_sub(2_440_588))
    }

    pub fn label(self) -> String {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        // Struct-literal dates can carry an out-of-range month;
        // label them instead of panicking on the index.
        let month = MONTHS
            .get(self.month.wrapping_sub(1) as usize)
            .copied()
            .unwrap_or("???");
        format!("{} {} {}", self.day, month, self.year)
    }
}

/// Whole years/months/days between two dates (age-style), for
/// `from <= to`. Returns None when `from > to`.
pub fn breakdown_between(from: Date, to: Date) -> Option<(i64, i64, i64)> {
    // Struct-literal dates can be invalid (day u32::MAX,
    // month 13); borrowing months to cover a bogus day
    // would loop for billions of iterations. Refuse any
    // date that is not a real calendar date. The year is
    // not range-checked here, only the month/day shape.
    let valid = |d: Date| {
        (1..=12).contains(&d.month) && d.day >= 1 && d.day <= days_in_month(d.year, d.month)
    };
    if !valid(from) || !valid(to) || from > to {
        return None;
    }
    let mut years = to.year.saturating_sub(from.year);
    let mut months = to.month as i64 - from.month as i64;
    let mut days = to.day as i64 - from.day as i64;
    // Borrow whole months until days is non-negative. One
    // borrow is not always enough: 31 Jan -> 1 Mar borrows
    // February's 28 days and is still negative, so borrow
    // January too (result 0y 0m 29d, never negative days).
    let (mut py, mut pm) = (to.year, to.month);
    while days < 0 {
        months -= 1;
        if pm == 1 {
            py = py.saturating_sub(1);
            pm = 12;
        } else {
            pm -= 1;
        }
        days += days_in_month(py, pm) as i64;
    }
    if months < 0 {
        years -= 1;
        months += 12;
    }
    Some((years, months, days))
}

/// The `n`-th occurrence of `weekday` (0 = Sunday .. 6 =
/// Saturday) in a month: `n` in 1..=5, or -1 for the last
/// one. `None` when the month has no such day (a 5th Monday
/// that does not exist is refused, not rolled into the next
/// month) or the arguments are out of range. This is the
/// "third Thursday / last Friday" rule behind most recurring
/// calendar events.
pub fn nth_weekday_of_month(year: i64, month: u32, weekday: u32, n: i32) -> Option<Date> {
    if weekday > 6 || !(n == -1 || (1..=5).contains(&n)) {
        return None;
    }
    let first = Date::new(year, month, 1)?;
    if n == -1 {
        let last = Date::new(year, month, days_in_month(year, month))?;
        let back = (last.weekday() as i64 - weekday as i64).rem_euclid(7);
        return Some(last.add_days(-back));
    }
    let forward = (weekday as i64 - first.weekday() as i64).rem_euclid(7);
    let day = 1 + forward + 7 * (n as i64 - 1);
    if day > days_in_month(year, month) as i64 {
        return None;
    }
    Date::new(year, month, day as u32)
}

/// Western (Gregorian computus) Easter Sunday for `year`.
/// `None` for year < 1: the computus is stated for positive
/// years, and this is the Western date only — Orthodox Easter
/// follows the Julian computus and can differ by weeks, so it
/// is deliberately not silently substituted.
pub fn western_easter(year: i64) -> Option<Date> {
    if !(1..=MAX_DATE_YEAR).contains(&year) {
        return None;
    }
    // Anonymous Gregorian algorithm; all divisions are exact
    // integer divisions on non-negative values for year >= 1.
    let a = year % 19;
    let b = year / 100;
    let c = year % 100;
    let d = b / 4;
    let e = b % 4;
    let f = (b + 8) / 25;
    let g = (b - f + 1) / 3;
    let h = (19 * a + b - d - g + 15) % 30;
    let i = c / 4;
    let k = c % 4;
    let l = (32 + 2 * e + 2 * i - h - k) % 7;
    let m = (a + 11 * h + 22 * l) / 451;
    let month = (h + l - 7 * m + 114) / 31;
    let day = (h + l - 7 * m + 114) % 31 + 1;
    Date::new(year, month as u32, day as u32)
}

// ---------- finance ----------

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Loan {
    pub monthly_payment: f64,
    pub total_paid: f64,
    pub total_interest: f64,
}

/// Longest loan term accepted: 1000 years of months. Bounds
/// the exponent arithmetic; the GUI offers at most decades.
pub const MAX_LOAN_MONTHS: u32 = 12_000;

/// Fixed-rate loan with equal monthly payments.
/// `annual_rate_percent` is e.g. 6.5 for 6.5%. `None` for
/// negative or non-finite principal/rate, zero or
/// over-[`MAX_LOAN_MONTHS`] term, or a payment/total that
/// overflows f64 (never a NaN/infinite result). The
/// denominator uses log1p/expm1 so tiny rates do not lose
/// the payment to cancellation in `1 - (1+r)^-n`.
pub fn loan(principal: f64, annual_rate_percent: f64, months: u32) -> Option<Loan> {
    if !principal.is_finite()
        || !annual_rate_percent.is_finite()
        || principal < 0.0
        || months == 0
        || months > MAX_LOAN_MONTHS
        || annual_rate_percent < 0.0
    {
        return None;
    }
    let r = annual_rate_percent / 100.0 / 12.0;
    let payment = if r == 0.0 {
        principal / months as f64
    } else {
        let denom = -(-(months as f64) * r.ln_1p()).exp_m1();
        principal * r / denom
    };
    let total = payment * months as f64;
    if !payment.is_finite() || !total.is_finite() {
        return None;
    }
    Some(Loan {
        monthly_payment: payment,
        total_paid: total,
        // Mathematically >= 0; clamp rounding dust at tiny rates.
        total_interest: (total - principal).max(0.0),
    })
}

/// Future value with monthly compounding of a lump sum plus a
/// fixed monthly contribution. Closed form (log1p/expm1), so
/// any `months` is O(1) instead of a per-month loop a huge
/// term could stall. Non-finite inputs propagate; overflow
/// of the true balance yields infinity. A monthly rate of
/// exactly -100% leaves just the last contribution, matching
/// the month-by-month recurrence.
pub fn compound_growth(
    principal: f64,
    monthly_contribution: f64,
    annual_rate_percent: f64,
    months: u32,
) -> f64 {
    if months == 0 {
        return principal;
    }
    let r = annual_rate_percent / 100.0 / 12.0;
    if r == 0.0 {
        return principal + monthly_contribution * months as f64;
    }
    let n = months as f64;
    // Exact fixed point: principal = -c/r stays -c/r under
    // the recurrence for any term, however large the growth
    // factor (where the direct form below is inf - inf).
    let q = monthly_contribution / r;
    if q.is_finite() && principal + q == 0.0 {
        return -q;
    }
    // Growth factor (1+r)^n; powf handles r <= -1 where log1p
    // is undefined, matching the recurrence's sign flips.
    let factor = if r > -1.0 {
        (n * r.ln_1p()).exp()
    } else {
        (1.0 + r).powf(n)
    };
    let grown = if principal == 0.0 {
        0.0
    } else {
        principal * factor
    };
    let contributed = if monthly_contribution == 0.0 {
        0.0
    } else if r > -1.0 {
        // c * ((1+r)^n - 1) / r, expm1-accurate for tiny r.
        monthly_contribution * (n * r.ln_1p()).exp_m1() / r
    } else {
        monthly_contribution * (factor - 1.0) / r
    };
    let balance = grown + contributed;
    if balance.is_finite() {
        return balance;
    }
    // Overflowed terms can still cancel: balance is
    // (principal + c/r) * factor - c/r, and when the
    // coefficient vanishes (principal = -c/r, the fixed
    // point of the recurrence) the balance is exactly
    // -c/r however large the factor, not inf - inf = NaN.
    // The rearranged form is only a fallback: the direct
    // form above keeps expm1 accuracy for tiny rates.
    let q = monthly_contribution / r;
    let coeff = principal + q;
    if coeff == 0.0 {
        return -q;
    }
    let rearranged = coeff * factor - q;
    if rearranged.is_finite() {
        return rearranged;
    }
    // Scaled fallback: coeff * factor overflowed although
    // the product is representable (coeff = 2^-53, factor
    // = 2^1025: balance 2^972 - 1 read NaN). Form the
    // factor as mantissa * 2^k in scaled arithmetic.
    if coeff.is_finite() && q.is_finite() {
        let log_factor = if r > -1.0 {
            n * r.ln_1p()
        } else {
            n * (1.0 + r).abs().ln()
        };
        if log_factor.is_finite() {
            let k = (log_factor / std::f64::consts::LN_2).floor();
            let mantissa = (log_factor - k * std::f64::consts::LN_2).exp();
            let sign = if r <= -1.0 && months % 2 == 1 {
                -1.0
            } else {
                1.0
            };
            let scaled = ScaledFloat::from_f64(coeff)
                .mul_f64(sign * mantissa)
                .shifted(k as i64)
                .sub(ScaledFloat::from_f64(q));
            if let Some(v) = scaled.to_f64() {
                return v;
            }
            // True balance overflows: honest signed infinity.
            return if scaled.is_negative() {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            };
        }
    }
    balance
}

// ---------- deeper statistics ----------

/// Shape of a distribution: Fisher skewness and excess
/// kurtosis (population moments; 0/0 for a normal curve).
/// `None` for empty, non-finite, or constant data.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Shape {
    pub skewness: f64,
    pub excess_kurtosis: f64,
    /// Coefficient of variation (stdev / |mean|); None if mean 0.
    pub coefficient_of_variation: Option<f64>,
}

pub fn shape(values: &[f64]) -> Option<Shape> {
    let s = summarize(values)?;
    if s.stdev_population == 0.0 {
        return None;
    }
    // Moments of the z-scores, not raw deviations: skewness
    // and kurtosis are scale-invariant, and raw cubes/fourth
    // powers overflow for spreads above ~1e77 even though the
    // shape itself is a small finite number. Z-scores are
    // formed in scaled space so the subtraction cannot
    // overflow either.
    let (devs, exp) = scaled_deviations(values);
    let sd_scaled = scalbn(s.stdev_population, -exp);
    let n = values.len() as f64;
    let m3: f64 = devs.iter().map(|d| (d / sd_scaled).powi(3)).sum::<f64>() / n;
    let m4: f64 = devs.iter().map(|d| (d / sd_scaled).powi(4)).sum::<f64>() / n;
    if !m3.is_finite() || !m4.is_finite() {
        return None;
    }
    let cv = if s.mean != 0.0 {
        let v = s.stdev_population / s.mean.abs();
        if v.is_finite() {
            Some(v)
        } else {
            None
        }
    } else {
        None
    };
    Some(Shape {
        skewness: m3,
        excess_kurtosis: m4 - 3.0,
        coefficient_of_variation: cv,
    })
}

/// Tukey outliers: values outside [q1 - 1.5*IQR, q3 + 1.5*IQR],
/// in input order. Empty for fewer than 4 values (quartiles
/// are not meaningful). Zero IQR still flags values outside
/// [q1, q3]: [1,1,1,1,100] has 100 outside the fence [1,1].
pub fn outliers(values: &[f64]) -> Vec<f64> {
    if values.len() < 4 {
        return Vec::new();
    }
    let Some(s) = summarize(values) else {
        return Vec::new();
    };
    // An infinite IQR (opposite-signed extremes) makes the
    // fences infinite, i.e. no outliers; NaN fences (only
    // from a NaN quartile, impossible for finite input) also
    // yield none rather than filtering on NaN comparisons.
    let (lo, hi) = (s.q1 - 1.5 * s.iqr, s.q3 + 1.5 * s.iqr);
    if lo.is_nan() || hi.is_nan() {
        return Vec::new();
    }
    values
        .iter()
        .copied()
        .filter(|v| *v < lo || *v > hi)
        .collect()
}

/// One histogram bin [lo, hi); the last bin includes hi.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Bin {
    pub lo: f64,
    pub hi: f64,
    pub count: usize,
}

/// Histogram with Freedman-Diaconis bin width (2*IQR/n^(1/3)),
/// falling back to Sturges' rule when IQR is zero, capped at
/// 50 bins. Constant data yields a single bin.
pub fn histogram(values: &[f64]) -> Vec<Bin> {
    let Some(s) = summarize(values) else {
        return Vec::new();
    };
    if s.range == 0.0 {
        return vec![Bin {
            lo: s.min,
            hi: s.max,
            count: s.count,
        }];
    }
    if !s.range.is_finite() {
        // Opposite-signed extremes near f64::MAX: bin in
        // scaled space, then map the edges back (clamped to
        // the data range, endpoints exact).
        let scale = s.min.abs().max(s.max.abs());
        let scaled: Vec<f64> = values.iter().map(|v| v / scale).collect();
        let mut bins = histogram(&scaled);
        let last = bins.len().saturating_sub(1);
        for (i, b) in bins.iter_mut().enumerate() {
            b.lo = (b.lo * scale).clamp(s.min, s.max);
            b.hi = (b.hi * scale).clamp(s.min, s.max);
            if i == 0 {
                b.lo = s.min;
            }
            if i == last {
                b.hi = s.max;
            }
        }
        return bins;
    }
    let n = values.len() as f64;
    let fd_width = 2.0 * s.iqr / n.cbrt();
    let width = if s.iqr > 0.0 && fd_width.is_finite() && fd_width > 0.0 {
        fd_width
    } else {
        s.range / (n.log2().ceil() + 1.0).max(1.0)
    };
    if !(width > 0.0) || !width.is_finite() {
        // Subnormal-scale range: bin width underflowed.
        return vec![Bin {
            lo: s.min,
            hi: s.max,
            count: s.count,
        }];
    }
    let bins = ((s.range / width).ceil() as usize).clamp(1, 50);
    let width = s.range / bins as f64;
    if !(width > 0.0) {
        return vec![Bin {
            lo: s.min,
            hi: s.max,
            count: s.count,
        }];
    }
    let mut out: Vec<Bin> = (0..bins)
        .map(|i| Bin {
            lo: s.min + width * i as f64,
            hi: s.min + width * (i + 1) as f64,
            count: 0,
        })
        .collect();
    for v in values {
        let idx = (((v - s.min) / width) as usize).min(bins - 1);
        out[idx].count += 1;
    }
    out
}

/// Percentile rank of `value` within `values`: percentage of
/// data below it, ties counting half. 0..=100.
pub fn percentile_rank(values: &[f64], value: f64) -> Option<f64> {
    if values.is_empty()
        || values.len() > MAX_ANALYSIS_VALUES
        || !value.is_finite()
        || values.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    let below = values.iter().filter(|v| **v < value).count() as f64;
    let ties = values.iter().filter(|v| **v == value).count() as f64;
    Some((below + 0.5 * ties) / values.len() as f64 * 100.0)
}

/// Z-score of `value` against a dataset (population stdev).
pub fn z_score(values: &[f64], value: f64) -> Option<f64> {
    if !value.is_finite() {
        return None;
    }
    let s = summarize(values)?;
    if s.stdev_population == 0.0 {
        return None;
    }
    // Divide before subtracting so value - mean cannot
    // overflow when they are opposite-signed extremes (the
    // z-score itself is then a small finite number).
    let scale = value.abs().max(s.mean.abs()).max(s.stdev_population);
    let z = (value / scale - s.mean / scale) / (s.stdev_population / scale);
    if z.is_finite() {
        Some(z)
    } else {
        None
    }
}

/// Covariance (population and sample) of paired data.
/// `None` for mismatched/empty/over-cap lengths, any
/// non-finite input, or a covariance that overflows f64.
/// Deviations are scaled before multiplying, so the product
/// sum cannot overflow ahead of the true result.
pub fn covariance(xs: &[f64], ys: &[f64]) -> Option<(f64, Option<f64>)> {
    if xs.len() != ys.len()
        || xs.is_empty()
        || xs.len() > MAX_ANALYSIS_VALUES
        || xs.iter().chain(ys.iter()).any(|v| !v.is_finite())
    {
        return None;
    }
    let n = xs.len() as f64;
    let (dx, ex) = scaled_deviations(xs);
    let (dy, ey) = scaled_deviations(ys);
    let scaled: f64 = dx.iter().zip(dy.iter()).map(|(a, b)| a * b).sum();
    let pop = scalbn(scaled / n, ex + ey);
    if !pop.is_finite() {
        return None;
    }
    let sample = if xs.len() > 1 {
        let v = scalbn(scaled / (n - 1.0), ex + ey);
        if !v.is_finite() {
            return None;
        }
        Some(v)
    } else {
        None
    };
    Some((pop, sample))
}

/// Standard normal CDF, computed from the complementary
/// error function so the tails keep relative accuracy: the
/// old Abramowitz-Stegun erf approximation (|error| up to
/// 1.5e-7 absolute) saturated beyond about 6 sigma, and that
/// absolute dust multiplied by a 1e308 forward in Black-76
/// pricing swamped the true price by seven orders of
/// magnitude. NaN in stays NaN, +/-infinity saturate to 1/0.
pub fn normal_cdf(z: f64) -> f64 {
    if z.is_nan() {
        return f64::NAN;
    }
    let x = z / std::f64::consts::SQRT_2;
    let cdf = if x >= 0.0 {
        1.0 - 0.5 * erfc_nonneg(x)
    } else {
        0.5 * erfc_nonneg(-x)
    };
    cdf.clamp(0.0, 1.0)
}

/// `erfc(x)` for x >= 0: Taylor series for erf below 1.5,
/// continued fraction for the regularized upper incomplete
/// gamma `Q(1/2, x^2)` above it (same algorithm as the
/// engine's erf/erfc, which keeps full relative accuracy
/// far into the tail).
fn erfc_nonneg(x: f64) -> f64 {
    if x <= 1.5 {
        // erf Taylor series with Neumaier compensation.
        let mut term = x;
        let mut sum = x;
        let mut compensation = 0.0f64;
        for n in 1..=100u32 {
            term *= -x * x / n as f64;
            let add = term / (2 * n + 1) as f64;
            let total = sum + add;
            if sum.abs() >= add.abs() {
                compensation += (sum - total) + add;
            } else {
                compensation += (add - total) + sum;
            }
            sum = total;
            if add.abs() <= sum.abs() * 1e-18 {
                break;
            }
        }
        return 1.0 - (2.0 / std::f64::consts::PI.sqrt()) * (sum + compensation);
    }
    if x > 30.0 {
        return 0.0;
    }
    let big_x = x * x;
    const TINY: f64 = 1e-300;
    let mut b = big_x + 0.5;
    let mut c = 1.0 / TINY;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..=1000u32 {
        let i = i as f64;
        let an = -i * (i - 0.5);
        b += 2.0;
        d = an * d + b;
        if d.abs() < TINY {
            d = TINY;
        }
        c = b + an / c;
        if c.abs() < TINY {
            c = TINY;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 1e-16 {
            break;
        }
    }
    let residual = x.mul_add(x, -big_x);
    let coeff = x / std::f64::consts::PI.sqrt() * h * (1.0 - residual);
    if big_x > 600.0 {
        (-big_x + 700.0).exp() * coeff * (-700.0f64).exp()
    } else {
        (-big_x).exp() * coeff
    }
}

/// Trial count past which the binomial helpers switch from
/// the O(n) recurrence / log-sum to O(1) KL/Stirling and
/// incomplete-beta forms. (Formerly a refusal cap: Bin(1e6,
/// 1/2) at the mode refused although the probability is
/// ordinary. The O(1) forms keep hostile n = u32::MAX from
/// stalling, which was the cap's purpose.)
pub const MAX_BINOMIAL_N: u32 = 100_000;

/// ln P(X = k) for X ~ Bin(n, p), 0 < p < 1, in KL form:
/// -n KL(k/n || p) - (1/2) ln(2 pi n q (1-q)) + Stirling
/// corrections. The log-coefficient sum and the lgamma
/// difference both cancel ~n-magnitude terms at the mode
/// for large n. Small k or n-k goes through ln_beta, whose
/// small-parameter expansion stays accurate there.
fn ln_binomial_pmf(n: u32, k: u32, p: f64) -> Option<f64> {
    let (nf, kf) = (n as f64, k as f64);
    if k == 0 {
        return Some(nf * (-p).ln_1p());
    }
    if k == n {
        return Some(nf * p.ln());
    }
    if k.min(n - k) < 32 {
        return Some(
            -crate::applied::ln_beta(kf + 1.0, nf - kf + 1.0)? - (nf + 1.0).ln()
                + kf * p.ln()
                + (nf - kf) * (-p).ln_1p(),
        );
    }
    let q = kf / nf;
    // KL(q || p) with ln1p ratios so q ~ p stays accurate.
    let kl = q * ((q - p) / p).ln_1p() + (1.0 - q) * ((p - q) / (1.0 - p)).ln_1p();
    let corr = 1.0 / (12.0 * nf) - 1.0 / (12.0 * kf) - 1.0 / (12.0 * (nf - kf));
    Some(-nf * kl - 0.5 * (2.0 * std::f64::consts::PI * nf * q * (1.0 - q)).ln() + corr)
}

/// Binomial probability of exactly `k` successes in `n` trials
/// with success probability `p`. Log-space coefficient, so
/// large n does not overflow; `None` for invalid inputs.
/// Probabilities too small for f64 underflow to 0.
pub fn binomial_pmf(n: u32, k: u32, p: f64) -> Option<f64> {
    if k > n || !(0.0..=1.0).contains(&p) {
        return None;
    }
    if n > MAX_BINOMIAL_N && p > 0.0 && p < 1.0 {
        return Some(ln_binomial_pmf(n, k, p)?.exp().clamp(0.0, 1.0));
    }
    if p == 0.0 {
        return Some(if k == 0 { 1.0 } else { 0.0 });
    }
    if p == 1.0 {
        return Some(if k == n { 1.0 } else { 0.0 });
    }
    let small = k.min(n - k);
    let ln_coeff: f64 = (1..=small)
        .map(|i| ((n - small + i) as f64).ln() - (i as f64).ln())
        .sum();
    Some(
        (ln_coeff + k as f64 * p.ln() + (n - k) as f64 * (-p).ln_1p())
            .exp()
            .clamp(0.0, 1.0),
    )
}

/// Binomial CDF: probability of at most `k` successes.
/// Walks the PMF recurrence away from the mode (downward
/// when `k` is below it, upper-tail subtraction above it),
/// so it is O(n) with every ratio <= 1: no overflow, and an
/// underflowed starting term correctly means 0 or 1.
pub fn binomial_cdf(n: u32, k: u32, p: f64) -> Option<f64> {
    if !(0.0..=1.0).contains(&p) {
        return None;
    }
    if n > MAX_BINOMIAL_N && k < n && p > 0.0 && p < 1.0 {
        // P(X <= k) = I_{1-p}(n-k, k+1), O(1) in n.
        return regularized_beta_xy(1.0 - p, p, (n - k) as f64, (k + 1) as f64);
    }
    if k >= n {
        return Some(1.0);
    }
    if p == 0.0 {
        return Some(1.0);
    }
    if p == 1.0 {
        return Some(0.0);
    }
    let mode = ((n as f64 + 1.0) * p).floor() as u32;
    if k < mode {
        let mut term = binomial_pmf(n, k, p)?;
        let mut total = term;
        let ratio = (1.0 - p) / p;
        for i in (1..=k).rev() {
            term *= i as f64 / (n - i + 1) as f64 * ratio;
            total += term;
        }
        Some(total.clamp(0.0, 1.0))
    } else {
        let mut term = binomial_pmf(n, k + 1, p)?;
        let mut tail = term;
        let ratio = p / (1.0 - p);
        for i in (k + 1)..n {
            term *= (n - i) as f64 / (i + 1) as f64 * ratio;
            tail += term;
        }
        Some((1.0 - tail).clamp(0.0, 1.0))
    }
}

fn sorted_finite(values: &[f64]) -> Option<Vec<f64>> {
    if values.is_empty()
        || values.len() > MAX_ANALYSIS_VALUES
        || values.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    Some(sorted)
}

/// Percentile value (type-7, same definition as quartiles):
/// `percentile(values, 90.0)` is the 90th percentile. `None`
/// for empty/non-finite data or p outside 0..=100.
pub fn percentile(values: &[f64], p: f64) -> Option<f64> {
    if !(0.0..=100.0).contains(&p) {
        return None;
    }
    let sorted = sorted_finite(values)?;
    Some(quantile_sorted(&sorted, p / 100.0))
}

/// Trimmed mean: mean after dropping `proportion` of values
/// from each tail (0.1 drops the lowest and highest 10%,
/// floor per tail). `None` unless 0 <= proportion < 0.5 and
/// at least one value remains.
pub fn trimmed_mean(values: &[f64], proportion: f64) -> Option<f64> {
    if !(0.0..0.5).contains(&proportion) {
        return None;
    }
    let sorted = sorted_finite(values)?;
    let trim = (sorted.len() as f64 * proportion).floor() as usize;
    let kept = &sorted[trim..sorted.len() - trim];
    if kept.is_empty() {
        return None;
    }
    Some(stable_mean(kept))
}

/// Median absolute deviation (raw MAD, not scaled by 1.4826):
/// median of |value - median|. Robust spread companion to IQR.
pub fn median_absolute_deviation(values: &[f64]) -> Option<f64> {
    let sorted = sorted_finite(values)?;
    let median = quantile_sorted(&sorted, 0.5);
    // Halved deviations cannot overflow (v - median can, for
    // opposite-signed extremes, even when the median deviation
    // itself is small); MAD is twice their median.
    let deviations: Vec<f64> = values
        .iter()
        .map(|v| (v / 2.0 - median / 2.0).abs())
        .collect();
    let deviations = sorted_finite(&deviations)?;
    let mad = quantile_sorted(&deviations, 0.5) * 2.0;
    mad.is_finite().then_some(mad)
}

/// Standard error of the mean: sample stdev / sqrt(count).
/// `None` for fewer than two values.
pub fn standard_error_mean(values: &[f64]) -> Option<f64> {
    let s = summarize(values)?;
    s.stdev_sample.map(|sd| sd / (s.count as f64).sqrt())
}

/// Weighted mean with non-negative weights and positive total
/// weight. Lengths must match; all inputs finite.
pub fn weighted_mean(values: &[f64], weights: &[f64]) -> Option<f64> {
    if values.is_empty()
        || values.len() != weights.len()
        || values.len() > MAX_ANALYSIS_VALUES
        || values.iter().any(|v| !v.is_finite())
        || weights.iter().any(|w| !w.is_finite() || *w < 0.0)
    {
        return None;
    }
    // Scale weights by their max and values by their max
    // magnitude before multiplying: the weighted mean lies
    // within [min, max] of the values, so neither huge weights
    // nor huge values may overflow it into inf/NaN.
    let w_max = weights.iter().fold(0.0f64, |m, w| m.max(*w));
    if w_max <= 0.0 {
        return None;
    }
    let v_max = values.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    if v_max == 0.0 {
        return Some(0.0);
    }
    // Exact (compensated) summation of the scaled terms:
    // in input order [1, 1e308, -1e308] scaled to
    // [1e-308, 1, -1], and the 1e-308 was absorbed by the
    // 1 before the -1 cancelled it, reporting mean 0
    // instead of 1/3.
    let terms: Vec<f64> = values
        .iter()
        .zip(weights.iter())
        .map(|(v, w)| (v / v_max) * (w / w_max))
        .collect();
    let scaled_weights: Vec<f64> = weights.iter().map(|w| w / w_max).collect();
    let num = compensated_sum(&terms);
    let den = compensated_sum(&scaled_weights);
    let result = v_max * (num / den);
    result.is_finite().then_some(result)
}

fn average_ranks(values: &[f64]) -> Vec<f64> {
    let mut order: Vec<usize> = (0..values.len()).collect();
    order.sort_by(|&a, &b| {
        values[a]
            .partial_cmp(&values[b])
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut ranks = vec![0.0; values.len()];
    let mut i = 0;
    while i < order.len() {
        let mut j = i + 1;
        while j < order.len() && values[order[j]] == values[order[i]] {
            j += 1;
        }
        // Average of the 1-based ranks i+1..=j for the tie group.
        let rank = (i + 1 + j) as f64 / 2.0;
        for &idx in &order[i..j] {
            ranks[idx] = rank;
        }
        i = j;
    }
    ranks
}

/// Spearman rank correlation (-1..=1), average ranks for ties.
/// `None` for mismatched/short/non-finite data or when either
/// side is constant (ranks have zero variance).
pub fn spearman_correlation(xs: &[f64], ys: &[f64]) -> Option<f64> {
    if xs.len() != ys.len() || xs.len() < 2 || xs.iter().chain(ys.iter()).any(|v| !v.is_finite()) {
        return None;
    }
    let (rx, ry) = (average_ranks(xs), average_ranks(ys));
    if xs.len() > MAX_ANALYSIS_VALUES {
        return None;
    }
    let reg = linear_regression(&rx, &ry)?;
    // Constant ranks on either side: correlation undefined.
    reg.r
}

/// Geometric mean; `None` unless every value is positive.
pub fn geometric_mean(values: &[f64]) -> Option<f64> {
    if values.is_empty()
        || values.len() > MAX_ANALYSIS_VALUES
        || values.iter().any(|v| *v <= 0.0 || !v.is_finite())
    {
        return None;
    }
    // Log-space mean: the product itself would overflow long
    // before the mean does. Result lies within [min, max].
    let mean_ln =
        compensated_sum(&values.iter().map(|v| v.ln()).collect::<Vec<_>>()) / values.len() as f64;
    Some(mean_ln.exp())
}

/// Harmonic mean; `None` unless every value is positive.
pub fn harmonic_mean(values: &[f64]) -> Option<f64> {
    if values.is_empty()
        || values.len() > MAX_ANALYSIS_VALUES
        || values.iter().any(|v| *v <= 0.0 || !v.is_finite())
    {
        return None;
    }
    // Scale by the minimum: 1/v overflows for subnormal v
    // (giving a false 0 mean), while min/v stays in (0, 1].
    let min = values.iter().fold(f64::INFINITY, |m, v| m.min(*v));
    let scaled: f64 = values.iter().map(|v| min / v).sum();
    Some(min * (values.len() as f64 / scaled))
}

/// Business days (Mon-Fri) in `[from, to)`; negative when
/// `to < from` (counted symmetrically). No holiday calendar:
/// holidays are locale data this app does not invent.
pub fn business_days_between(from: Date, to: Date) -> i64 {
    if to < from {
        return business_days_between(to, from).saturating_neg();
    }
    // i128 internally: struct-literal extreme dates clamp
    // to_days() to i64 extremes, where weeks * 5 overflowed.
    let days = from.days_until(to) as i128;
    let weeks = days / 7;
    let mut count = weeks * 5;
    let start = from.add_days((weeks * 7).clamp(i64::MIN as i128, i64::MAX as i128) as i64);
    for i in 0..(days % 7) as i64 {
        let wd = start.add_days(i).weekday();
        if (1..=5).contains(&wd) {
            count += 1;
        }
    }
    count.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// One month of an amortisation schedule.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AmortRow {
    pub month: u32,
    pub payment: f64,
    pub interest: f64,
    pub principal: f64,
    pub balance: f64,
}

/// Full amortisation schedule for [`loan`]: equal payments,
/// last payment adjusted so the balance ends at exactly 0.
/// `None` on the same terms as `loan`.
pub fn amortization_schedule(
    principal: f64,
    annual_rate_percent: f64,
    months: u32,
) -> Option<Vec<AmortRow>> {
    let loan = loan(principal, annual_rate_percent, months)?;
    let r = annual_rate_percent / 100.0 / 12.0;
    let mut balance = principal;
    let mut rows = Vec::with_capacity(months as usize);
    for month in 1..=months {
        let interest = balance * r;
        let (payment, principal_paid) = if month == months {
            (balance + interest, balance)
        } else {
            (loan.monthly_payment, loan.monthly_payment - interest)
        };
        balance = (balance - principal_paid).max(0.0);
        rows.push(AmortRow {
            month,
            payment,
            interest,
            principal: principal_paid,
            balance,
        });
    }
    Some(rows)
}

/// Net present value of periodic cash flows at a per-period
/// rate (decimal, e.g. 0.05): sum of cf_t / (1+r)^t, t from 0.
/// `None` for empty/over-cap/non-finite input or r <= -1.
pub fn npv(rate: f64, cash_flows: &[f64]) -> Option<f64> {
    if cash_flows.is_empty()
        || cash_flows.len() > MAX_ANALYSIS_VALUES
        || !rate.is_finite()
        || rate <= -1.0
        || cash_flows.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    // Horner from the last flow: stable and O(n). The
    // accumulator is a scaled float (mantissa plus a wide
    // exponent) because a suffix partial sum can overflow
    // f64 although later flows cancel it back into range:
    // [1e308, 1e308, -1e308, -1e308] at rate 0 is exactly
    // 0, not a refusal. A result that truly overflows
    // still converts to `None`.
    let mut acc = ScaledFloat::zero();
    for cf in cash_flows.iter().rev() {
        acc = acc.div_f64(1.0 + rate).add(ScaledFloat::from_f64(*cf));
    }
    acc.to_f64()
}

/// Internal rate of return: the per-period rate where NPV is
/// zero, by bisection on (-0.9999, 10]. `None` when the flows
/// never change sign or no root is bracketed (honest refusal
/// instead of a guessed rate).
pub fn irr(cash_flows: &[f64]) -> Option<f64> {
    if cash_flows.len() < 2
        || cash_flows.len() > MAX_ANALYSIS_VALUES
        || cash_flows.iter().any(|v| !v.is_finite())
        || !cash_flows.iter().any(|v| *v > 0.0)
        || !cash_flows.iter().any(|v| *v < 0.0)
    {
        return None;
    }
    let (mut lo, mut hi) = (-0.9999f64, 10.0f64);
    let (flo, fhi) = (npv(lo, cash_flows)?, npv(hi, cash_flows)?);
    if flo == 0.0 {
        return Some(lo);
    }
    if fhi == 0.0 {
        return Some(hi);
    }
    if (flo > 0.0) == (fhi > 0.0) {
        return None;
    }
    for _ in 0..200 {
        let mid = (lo + hi) / 2.0;
        let fmid = npv(mid, cash_flows)?;
        if fmid == 0.0 || (hi - lo) < 1e-12 {
            return Some(mid);
        }
        if (fmid > 0.0) == (flo > 0.0) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some((lo + hi) / 2.0)
}

/// Effective annual rate (percent) from a nominal annual rate
/// (percent) compounded `per_year` times.
pub fn effective_annual_rate(nominal_percent: f64, per_year: u32) -> Option<f64> {
    if !nominal_percent.is_finite() || per_year == 0 || per_year > 365 {
        return None;
    }
    let r = nominal_percent / 100.0 / per_year as f64;
    if r <= -1.0 {
        return None;
    }
    let ear = ((per_year as f64) * r.ln_1p()).exp_m1() * 100.0;
    ear.is_finite().then_some(ear)
}

/// Standard normal PDF.
pub fn normal_pdf(z: f64) -> f64 {
    if !z.is_finite() {
        return 0.0;
    }
    (-0.5 * z * z).exp() / (2.0 * std::f64::consts::PI).sqrt()
}

/// Inverse standard normal CDF (Acklam's rational
/// approximation, |error| < 1.15e-9 in z). `None` outside
/// the open interval (0, 1).
pub fn normal_inverse_cdf(p: f64) -> Option<f64> {
    if !(p > 0.0 && p < 1.0) {
        return None;
    }
    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_690e2,
        -3.066_479_806_614_716e1,
        2.506_628_277_459_239,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e1,
        1.615_858_368_580_409e2,
        -1.556_989_798_598_866e2,
        6.680_131_188_771_972e1,
        -1.328_068_155_288_572e1,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-3,
        -3.223_964_580_411_365e-1,
        -2.400_758_277_161_838,
        -2.549_732_539_343_734,
        4.374_664_141_464_968,
        2.938_163_982_698_783,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-3,
        3.224_671_290_700_398e-1,
        2.445_134_137_142_996,
        3.754_408_661_907_416,
    ];
    let p_low = 0.02425;
    let z = if p < p_low {
        let q = (-2.0 * p.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p <= 1.0 - p_low {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (-p).ln_1p()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    };
    z.is_finite().then_some(z)
}

/// Poisson PMF/CDF for mean `lambda`. Log-space PMF; CDF by
/// recurrence from k downward/upward like the binomial,
/// switching to KL / incomplete-gamma forms past the caps
/// below (formerly refusals: Poisson(1e6) at the mode
/// refused although the probability is ordinary).
/// `None` for invalid inputs.
pub const MAX_POISSON_LAMBDA: f64 = 100_000.0;

pub fn poisson_pmf(lambda: f64, k: u32) -> Option<f64> {
    if !lambda.is_finite() || lambda < 0.0 {
        return None;
    }
    if lambda == 0.0 {
        return Some(if k == 0 { 1.0 } else { 0.0 });
    }
    if lambda > MAX_POISSON_LAMBDA || k > MAX_BINOMIAL_N {
        // KL/Stirling form: -lambda + k ln lambda -
        // lgamma(k+1) cancels ~k ln k terms at the mode
        // for large k. ln pmf = -(lambda-k) + k ln(lambda/k)
        // - (1/2) ln(2 pi k) - 1/(12k) + 1/(360 k^3).
        let kf = k as f64;
        let ln_pmf = if k < 32 {
            -lambda + kf * lambda.ln() - ln_gamma(kf + 1.0)?
        } else {
            -(lambda - kf) + kf * (lambda.ln() - kf.ln())
                - 0.5 * (2.0 * std::f64::consts::PI * kf).ln()
                - 1.0 / (12.0 * kf)
                + 1.0 / (360.0 * kf * kf * kf)
        };
        return Some(ln_pmf.exp().clamp(0.0, 1.0));
    }
    let ln_fact = ln_gamma(k as f64 + 1.0)?;
    Some(
        (-lambda + k as f64 * lambda.ln() - ln_fact)
            .exp()
            .clamp(0.0, 1.0),
    )
}

pub fn poisson_cdf(lambda: f64, k: u32) -> Option<f64> {
    if !lambda.is_finite() || lambda < 0.0 {
        return None;
    }
    if lambda == 0.0 {
        return Some(1.0);
    }
    if lambda > MAX_POISSON_LAMBDA || k > MAX_BINOMIAL_N {
        // P(X <= k) = Q(k+1, lambda), O(1) in k.
        return crate::applied::regularized_gamma_q(k as f64 + 1.0, lambda);
    }
    if (k as f64) < lambda {
        let mut term = poisson_pmf(lambda, k)?;
        let mut total = term;
        for i in (1..=k).rev() {
            term *= i as f64 / lambda;
            total += term;
        }
        Some(total.clamp(0.0, 1.0))
    } else {
        // pmf(k + 1) by recurrence from pmf(k): k may sit at
        // the PMF cap, where evaluating pmf(k + 1) directly
        // would refuse the whole CDF.
        let mut term = poisson_pmf(lambda, k)? * lambda / (k as f64 + 1.0);
        let mut tail = term;
        let mut i = k + 1;
        // Tail terms shrink once i > lambda. Bound the walk
        // by steps, not by the PMF cap: at lambda ~ k ~ cap
        // half the mass lies past the cap index, and stopping
        // there reported cdf(99999, 99999) ~= 0.999.
        let mut steps = 0u32;
        while term > 1e-18 && steps < 300_000 {
            i += 1;
            steps += 1;
            term *= lambda / i as f64;
            tail += term;
        }
        Some((1.0 - tail).clamp(0.0, 1.0))
    }
}

// ---------- statistical inference ----------
//
// Student-t and chi-square distributions via the regularised
// incomplete beta / gamma functions (continued fractions,
// Numerical Recipes style), on top of the engine's Lanczos
// lgamma. Two-sided p-values throughout; degenerate samples
// (zero variance) are refused rather than reported as
// infinite statistics.

fn ln_gamma(x: f64) -> Option<f64> {
    crate::engine::lgamma(x).ok()
}

/// I_x(a, b) with y = 1 - x formed accurately by the caller
/// (see applied::regularized_incomplete_beta_xy).
fn regularized_beta_xy(x: f64, y: f64, a: f64, b: f64) -> Option<f64> {
    crate::applied::regularized_incomplete_beta_xy(x, y, a, b)
}

/// Student-t CDF at `t` with `df` degrees of freedom
/// (df need not be an integer, as Welch's test requires).
/// `None` for non-finite `t` or non-positive/non-finite df.
pub fn student_t_cdf(t: f64, df: f64) -> Option<f64> {
    if !t.is_finite() || !(df > 0.0 && df.is_finite()) {
        return None;
    }
    if t == 0.0 {
        return Some(0.5);
    }
    if df >= 1e6 && t * t <= 0.01 * df {
        // Large-df expansion around the normal:
        // F(t) = Phi(t) - phi(t) [g1/df + g2/df^2 + g3/df^3]
        // with g1 = (t^3+t)/4, g2 = (5t^5+16t^3+3t)/96,
        // g3 = (3t^7+19t^5+17t^3-15t)/384. The beta route
        // loses this regime: x = 1/(1+t^2/df) rounds near 1
        // and a * ln x (a = df/2) amplifies the rounding to
        // ~1e-5 in the log front factor at df = 1e12, and
        // the old df cap refused it outright.
        let t2 = t * t;
        let g1 = (t2 * t + t) / 4.0;
        let g2 = (5.0 * t2 * t2 * t + 16.0 * t2 * t + 3.0 * t) / 96.0;
        let g3 = (3.0 * t2 * t2 * t2 * t + 19.0 * t2 * t2 * t + 17.0 * t2 * t - 15.0 * t) / 384.0;
        let value =
            normal_cdf(t) - normal_pdf(t) * (g1 / df + g2 / (df * df) + g3 / (df * df * df));
        return Some(value.clamp(0.0, 1.0));
    }
    // x = 1 / (1 + (t/sqrt(df))^2) in log form: t*t
    // overflowed at |t| > 1e154, zeroing representable
    // tails (student_t_cdf(-1e200, 1) ~ 3.18e-201).
    let log_ratio = 2.0 * (t.abs().ln() - 0.5 * df.ln());
    // x and y = 1 - x = (t^2/df) / (1 + t^2/df) both formed
    // accurately: at tiny t x rounds to exactly 1 and the
    // CDF read exactly 0.5, losing the pdf(0) * t offset.
    let (x, y) = if log_ratio > 0.0 {
        let u = (-log_ratio).exp();
        (u / (1.0 + u), 1.0 / (1.0 + u))
    } else {
        let u = log_ratio.exp();
        (1.0 / (1.0 + u), u / (1.0 + u))
    };
    let ib = if x < 1e-8 {
        // I_x(a, 1/2) ~ x^a / (a B(a, 1/2)) for tiny x, in
        // log form: x itself underflows for |t| > 1e154
        // although the tail probability is representable.
        let a = df / 2.0;
        let ln_x = if log_ratio > 0.0 {
            -log_ratio - (-log_ratio).exp().ln_1p()
        } else {
            -log_ratio.exp().ln_1p()
        };
        // ln_beta's expansions, not the raw lgamma
        // difference: lgamma(a) overflows at huge df.
        let ln_beta = crate::applied::ln_beta(a, 0.5)?;
        (a * ln_x - a.ln() - ln_beta).exp()
    } else if y < 0.5 {
        // I_x(a, 1/2) = 1 - I_y(1/2, a): form the small
        // complement directly so 1 - ib/2 (or ib/2 below
        // 0.5) does not cancel the offset from 0.5.
        let complement = regularized_beta_xy(y, x, 0.5, df / 2.0)?;
        return Some(if t > 0.0 {
            0.5 + 0.5 * complement
        } else {
            0.5 - 0.5 * complement
        });
    } else {
        regularized_beta_xy(x, y, df / 2.0, 0.5)?
    };
    Some(if t > 0.0 { 1.0 - 0.5 * ib } else { 0.5 * ib })
}

/// Inverse Student-t CDF by bisection on [`student_t_cdf`]
/// with an expanding bracket. `None` outside p in (0, 1) or
/// non-positive/non-finite df.
pub fn student_t_inverse_cdf(p: f64, df: f64) -> Option<f64> {
    if !(p > 0.0 && p < 1.0) || !(df > 0.0 && df.is_finite()) {
        return None;
    }
    if p == 0.5 {
        return Some(0.0);
    }
    // Bisect on the tail probability q = min(p, 1-p) via
    // cdf(-t): recursing on 1 - p rounded to 1 for
    // p = 1e-17 (refusing a Cauchy quantile of -3.18e16),
    // and the old hi cap refused p = 1 - 1e-13 outright.
    // 1 - p is exact for p > 1/2 (Sterbenz), so q is exact.
    let (q, sign) = if p < 0.5 { (p, -1.0) } else { (1.0 - p, 1.0) };
    let (mut lo, mut hi) = (0.0f64, 1.0f64);
    while student_t_cdf(-hi, df)? > q {
        lo = hi;
        if hi > f64::MAX / 2.0 {
            hi = f64::MAX;
            if student_t_cdf(-hi, df)? > q {
                return None;
            }
            break;
        }
        hi *= 2.0;
    }
    for _ in 0..200 {
        let mid = lo + 0.5 * (hi - lo);
        if student_t_cdf(-mid, df)? > q {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(sign * (lo + 0.5 * (hi - lo)))
}

/// Chi-square CDF at `x` with `df` degrees of freedom.
/// `None` for non-finite `x`/`df`, `x < 0`, or `df <= 0`.
pub fn chi_square_cdf(x: f64, df: f64) -> Option<f64> {
    if !x.is_finite() || x < 0.0 || !(df > 0.0 && df.is_finite()) {
        return None;
    }
    if x == 0.0 {
        return Some(0.0);
    }
    if df / 2.0 == 0.0 || x / 2.0 == 0.0 {
        // A halved argument underflowed: P(a, z) with
        // a = df/2, z = x/2 in log form,
        // exp(a ln z - lgamma(a+1)), covers subnormal df
        // (CDF ~1 at any positive x) and subnormal x with
        // tiny df, where the kernel would see a zero
        // argument and report the wrong endpoint.
        let a = df / 2.0;
        let ln_z = x.ln() - std::f64::consts::LN_2;
        return Some((a * ln_z - ln_gamma(a + 1.0)?).exp().clamp(0.0, 1.0));
    }
    // Delegate to the hardened applied kernel: the local
    // copy's 1000-term series truncated at large df
    // (chi_square_cdf(999998, 1e6) read 0.4213 for 0.4996),
    // and its Wilson-Hilferty path covers df past the old
    // 1e6 cap.
    crate::applied::regularized_gamma_p(df / 2.0, x / 2.0)
}

/// Two-sided t confidence interval for the mean at the given
/// confidence level in (0, 1) (0.95 for 95%). Needs at least
/// two values; a constant sample gives the degenerate
/// interval at its mean. `None` on invalid input or a margin
/// that overflows f64.
pub fn mean_confidence_interval(values: &[f64], confidence: f64) -> Option<(f64, f64)> {
    if !(confidence > 0.0 && confidence < 1.0) || values.len() < 2 {
        return None;
    }
    let s = summarize(values)?;
    let sd = s.stdev_sample?;
    if sd == 0.0 {
        return Some((s.mean, s.mean));
    }
    let tcrit = student_t_inverse_cdf(0.5 + confidence / 2.0, (values.len() - 1) as f64)?;
    // Scaled arithmetic for the margin and endpoints:
    // tcrit * sd overflows for sd ~ 1e308 although dividing
    // by sqrt(n) brings the margin back into range (and a
    // huge tcrit with a tiny sd is the mirror image). An
    // endpoint that truly overflows still refuses.
    let margin = ScaledFloat::from_f64(tcrit)
        .mul(ScaledFloat::from_f64(sd))
        .div_f64((values.len() as f64).sqrt());
    let mean = ScaledFloat::from_f64(s.mean);
    let lo = mean.sub(margin).to_f64()?;
    let hi = mean.add(margin).to_f64()?;
    Some((lo, hi))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TTest {
    pub statistic: f64,
    pub degrees_of_freedom: f64,
    /// Two-sided p-value.
    pub p_value: f64,
    /// Sample mean minus the hypothesised / other mean.
    pub mean_difference: f64,
}

fn t_test_result(statistic: f64, df: f64, mean_difference: f64) -> Option<TTest> {
    if !statistic.is_finite() || !mean_difference.is_finite() {
        return None;
    }
    // Tail form: 1 - CDF rounded to 0 for strong effects.
    let p = 2.0 * student_t_cdf(-statistic.abs(), df)?;
    Some(TTest {
        statistic,
        degrees_of_freedom: df,
        p_value: p.clamp(0.0, 1.0),
        mean_difference,
    })
}

/// One-sample t test of `values` against hypothesised mean
/// `mu`. `None` for fewer than two values, non-finite input,
/// or a constant sample (the statistic is 0/0 or infinite
/// there; neither is reported as a number).
pub fn one_sample_t_test(values: &[f64], mu: f64) -> Option<TTest> {
    if values.len() < 2 || !mu.is_finite() {
        return None;
    }
    // Scale by an exact power of two first: the statistic is
    // scale-invariant, but the sample sd overflows at 1e200
    // scale and underflows to zero at 1e-200.
    let max_abs = values.iter().fold(mu.abs(), |m, v| m.max(v.abs()));
    if !max_abs.is_finite() {
        return None;
    }
    let exp = if max_abs > 0.0 {
        exponent_of(max_abs)
    } else {
        0
    };
    let scaled: Vec<f64> = values.iter().map(|v| scalbn(*v, -exp)).collect();
    let s = summarize(&scaled)?;
    let sd = s.stdev_sample?;
    if sd == 0.0 {
        return None;
    }
    let diff = s.mean - scalbn(mu, -exp);
    let t = diff / (sd / (values.len() as f64).sqrt());
    t_test_result(t, (values.len() - 1) as f64, scalbn(diff, exp))
}

/// Welch's two-sample t test (unequal variances), with the
/// Welch-Satterthwaite degrees of freedom. `None` when either
/// sample has fewer than two values or both are constant.
pub fn welch_t_test(a: &[f64], b: &[f64]) -> Option<TTest> {
    if a.len() < 2 || b.len() < 2 {
        return None;
    }
    // Common exact power-of-two scale for both samples: the
    // statistic/df are scale-invariant, but sample variances
    // overflow at 1e200 scale and underflow to zero at
    // 1e-200, refusing identical samples.
    let max_abs = a.iter().chain(b.iter()).fold(0.0f64, |m, v| m.max(v.abs()));
    if !max_abs.is_finite() {
        return None;
    }
    let exp = if max_abs > 0.0 {
        exponent_of(max_abs)
    } else {
        0
    };
    let scaled_a: Vec<f64> = a.iter().map(|v| scalbn(*v, -exp)).collect();
    let scaled_b: Vec<f64> = b.iter().map(|v| scalbn(*v, -exp)).collect();
    let (sa, sb) = (summarize(&scaled_a)?, summarize(&scaled_b)?);
    let (va, vb) = (sa.variance_sample?, sb.variance_sample?);
    if !va.is_finite() || !vb.is_finite() || (va == 0.0 && vb == 0.0) {
        return None;
    }
    let (na, nb) = (a.len() as f64, b.len() as f64);
    let (qa, qb) = (va / na, vb / nb);
    let se2 = qa + qb;
    let diff = sa.mean - sb.mean;
    let t = diff / se2.sqrt();
    let df = se2 * se2 / (qa * qa / (na - 1.0) + qb * qb / (nb - 1.0));
    t_test_result(t, df, scalbn(diff, exp))
}

/// Chi-square goodness-of-fit: returns (statistic, df,
/// upper-tail p-value) for observed vs expected counts.
/// Expected counts must be positive, observed non-negative,
/// at least two categories. Degrees of freedom are
/// categories - 1, i.e. no parameters estimated from the data;
/// if parameters were fitted, this p-value does not apply.
pub fn chi_square_goodness_of_fit(observed: &[f64], expected: &[f64]) -> Option<(f64, f64, f64)> {
    if observed.len() != expected.len()
        || observed.len() < 2
        || observed.len() > MAX_ANALYSIS_VALUES
        || observed.iter().any(|v| !v.is_finite() || *v < 0.0)
        || expected.iter().any(|v| !v.is_finite() || *v <= 0.0)
    {
        return None;
    }
    let statistic: f64 = observed
        .iter()
        .zip(expected.iter())
        // Divide before squaring: (1e200)^2 overflows
        // although (o-e)^2/e = 1e200 is representable.
        .map(|(o, e)| (o - e) * ((o - e) / e))
        .sum();
    if !statistic.is_finite() {
        return None;
    }
    let df = (observed.len() - 1) as f64;
    // Survival form: 1 - CDF rounded to 0 (statistic 1000,
    // df 1 has p ~ 1.8e-219, not 0).
    let p = crate::applied::regularized_gamma_q(df / 2.0, statistic / 2.0)?;
    Some((statistic, df, p.clamp(0.0, 1.0)))
}

// ---------- more distributions, ANOVA, quadratic ----------
//
// Geometric / negative-binomial / hypergeometric (discrete)
// and exponential / lognormal / Weibull (continuous), plus
// the F distribution and one-way ANOVA on top of the same
// regularised incomplete beta the t/chi-square code uses.
// Every helper validates its parameters and returns `None`
// for nonsense instead of a NaN probability; discrete CDFs
// walk a PMF recurrence with a bounded step count.

/// Count past which the discrete helpers below switch to
/// O(1) / truncated forms (same bound as the binomial
/// helpers; formerly a refusal cap).
pub const MAX_DISTRIBUTION_N: u32 = 100_000;

fn valid_probability(p: f64) -> bool {
    (0.0..=1.0).contains(&p)
}

/// Geometric PMF: probability the first success is on trial
/// `k` (k >= 1) with per-trial success probability `p`.
pub fn geometric_pmf(k: u32, p: f64) -> Option<f64> {
    if k == 0 || !valid_probability(p) {
        return None;
    }
    if p == 0.0 {
        return Some(0.0);
    }
    if p == 1.0 {
        return Some(if k == 1 { 1.0 } else { 0.0 });
    }
    Some(
        (p.ln() + (k - 1) as f64 * (-p).ln_1p())
            .exp()
            .clamp(0.0, 1.0),
    )
}

/// Geometric CDF: probability the first success is on or
/// before trial `k`. Closed form `1 - (1-p)^k`, computed via
/// expm1/log1p so tiny p does not cancel to zero.
pub fn geometric_cdf(k: u32, p: f64) -> Option<f64> {
    if !valid_probability(p) {
        return None;
    }
    if k == 0 || p == 0.0 {
        return Some(0.0);
    }
    if p == 1.0 {
        return Some(1.0);
    }
    Some((-((k as f64) * (-p).ln_1p()).exp_m1()).clamp(0.0, 1.0))
}

/// Negative-binomial PMF: probability of exactly `k` failures
/// before the `r`-th success (r >= 1), per-trial success `p`.
/// Log-space coefficient, like the binomial PMF.
pub fn negative_binomial_pmf(k: u32, r: u32, p: f64) -> Option<f64> {
    if r == 0 || !valid_probability(p) {
        return None;
    }
    if p == 0.0 {
        return Some(0.0);
    }
    if p == 1.0 {
        return Some(if k == 0 { 1.0 } else { 0.0 });
    }
    let (kf, rf) = (k as f64, r as f64);
    let ln_pmf = if r > MAX_DISTRIBUTION_N || k > MAX_DISTRIBUTION_N {
        if k.min(r) < 32 {
            // C(k+r-1, k) = 1 / ((k+r) B(r, k+1)).
            -crate::applied::ln_beta(rf, kf + 1.0)? - (kf + rf).ln()
                + rf * p.ln()
                + kf * (-p).ln_1p()
        } else {
            // KL form over N = k+r-1 trials (see
            // ln_binomial_pmf): ln pmf = -N KL(k/N || 1-p)
            // - (1/2) ln(2 pi N q (1-q)) + corr + ln p.
            let nf = kf + rf - 1.0;
            let q = kf / nf;
            let prob = 1.0 - p;
            let kl = q * ((q - prob) / prob).ln_1p() + (1.0 - q) * ((prob - q) / p).ln_1p();
            let corr = 1.0 / (12.0 * nf) - 1.0 / (12.0 * kf) - 1.0 / (12.0 * (nf - kf));
            -nf * kl - 0.5 * (2.0 * std::f64::consts::PI * nf * q * (1.0 - q)).ln() + corr + p.ln()
        }
    } else {
        let ln_coeff = ln_gamma(kf + rf)? - ln_gamma(rf)? - ln_gamma(kf + 1.0)?;
        ln_coeff + rf * p.ln() + kf * (-p).ln_1p()
    };
    Some(ln_pmf.exp().clamp(0.0, 1.0))
}

/// Negative-binomial CDF: at most `k` failures before the
/// `r`-th success, via the regularised incomplete beta
/// identity P(X <= k) = I_p(r, k + 1).
pub fn negative_binomial_cdf(k: u32, r: u32, p: f64) -> Option<f64> {
    if r == 0 || !valid_probability(p) {
        return None;
    }
    if p == 0.0 {
        return Some(0.0);
    }
    if p == 1.0 {
        return Some(1.0);
    }
    regularized_beta_xy(p, 1.0 - p, r as f64, k as f64 + 1.0)
}

fn ln_choose(n: u32, k: u32) -> Option<f64> {
    if k > n {
        return None;
    }
    Some(ln_gamma((n + 1) as f64)? - ln_gamma((k + 1) as f64)? - ln_gamma((n - k + 1) as f64)?)
}

/// Hypergeometric PMF: drawing `draws` items without
/// replacement from a population of `population` containing
/// `successes` marked items, probability of exactly `k`
/// marked items in the draw. `k` outside the attainable
/// range is probability 0; impossible parameters are `None`.
pub fn hypergeometric_pmf(k: u32, population: u32, successes: u32, draws: u32) -> Option<f64> {
    if successes > population || draws > population {
        return None;
    }
    let lo = draws.saturating_sub(population - successes);
    let hi = draws.min(successes);
    if k < lo || k > hi {
        return Some(0.0);
    }
    if population > MAX_DISTRIBUTION_N {
        // KL/Stirling form over the 2x2 table (cells k,
        // successes-k, draws-k, population-successes-draws+k
        // against independence expectations): the three
        // ln_choose lgamma differences cancel ~population
        // terms at the mode. Small cells go through ln_beta
        // ln_choose, whose expansion stays accurate there.
        let (nf, sf, df, kf) = (population as f64, successes as f64, draws as f64, k as f64);
        let cells = [kf, sf - kf, df - kf, nf - sf - df + kf];
        if cells.iter().all(|c| *c >= 32.0) {
            let expected = [
                sf * df / nf,
                sf * (nf - df) / nf,
                (nf - sf) * df / nf,
                (nf - sf) * (nf - df) / nf,
            ];
            let kl: f64 = cells
                .iter()
                .zip(&expected)
                .map(|(c, e)| c * ((c - e) / e).ln_1p())
                .sum();
            // Stirling prefactors of the three ln_choose.
            let pref = |n: f64, kk: f64| {
                -0.5 * (2.0 * std::f64::consts::PI * kk * (n - kk) / n).ln() + 1.0 / (12.0 * n)
                    - 1.0 / (12.0 * kk)
                    - 1.0 / (12.0 * (n - kk))
            };
            let ln = -kl + pref(sf, kf) + pref(nf - sf, df - kf) - pref(nf, df);
            return Some(ln.exp().clamp(0.0, 1.0));
        }
        let ln_choose_beta = |n: u32, kk: u32| -> Option<f64> {
            Some(
                -crate::applied::ln_beta(kk as f64 + 1.0, (n - kk) as f64 + 1.0)?
                    - (n as f64 + 1.0).ln(),
            )
        };
        let ln = ln_choose_beta(successes, k)? + ln_choose_beta(population - successes, draws - k)?
            - ln_choose_beta(population, draws)?;
        return Some(ln.exp().clamp(0.0, 1.0));
    }
    let ln = ln_choose(successes, k)? + ln_choose(population - successes, draws - k)?
        - ln_choose(population, draws)?;
    Some(ln.exp().clamp(0.0, 1.0))
}

/// Hypergeometric CDF: at most `k` marked items, summed from
/// the nearer tail by PMF recurrence (bounded steps).
pub fn hypergeometric_cdf(k: u32, population: u32, successes: u32, draws: u32) -> Option<f64> {
    if successes > population || draws > population {
        return None;
    }
    let lo = draws.saturating_sub(population - successes);
    let hi = draws.min(successes);
    if k < lo {
        return Some(0.0);
    }
    if k >= hi {
        return Some(1.0);
    }
    // Recurrence P(X = i+1) / P(X = i) =
    // ((successes - i)(draws - i)) / ((i + 1)(population - successes - draws + i + 1)).
    let ratio = |i: u32| -> f64 {
        // Denominator term in i64: population - successes -
        // draws is negative when lo > 0, before i compensates.
        let denom_tail = population as i64 - successes as i64 - draws as i64 + i as i64 + 1;
        ((successes - i) as f64 * (draws - i) as f64) / ((i + 1) as f64 * denom_tail as f64)
    };
    if population > MAX_DISTRIBUTION_N {
        // Walk from k toward the nearer tail, truncating
        // once the geometric tail bound is negligible: the
        // full range can be ~u32::MAX/2 steps, but terms
        // decay Gaussianly with sd <= sqrt(population)/2.
        let mode = (((draws as u64 + 1) * (successes as u64 + 1)) / (population as u64 + 2)) as u32;
        if k < mode {
            let mut term = hypergeometric_pmf(k, population, successes, draws)?;
            let mut total = term;
            let mut i = k;
            while i > lo {
                // P(X=i-1)/P(X=i) = 1/ratio(i-1).
                let down = 1.0 / ratio(i - 1);
                term *= down;
                total += term;
                i -= 1;
                if down < 1.0 && term * down / (1.0 - down) < 1e-17 {
                    break;
                }
            }
            return Some(total.clamp(0.0, 1.0));
        }
        let mut term = hypergeometric_pmf(k + 1, population, successes, draws)?;
        let mut tail = term;
        let mut i = k + 1;
        while i < hi {
            let up = ratio(i);
            term *= up;
            tail += term;
            i += 1;
            if up < 1.0 && term * up / (1.0 - up) < 1e-17 {
                break;
            }
        }
        return Some((1.0 - tail).clamp(0.0, 1.0));
    }
    if k - lo <= hi - k {
        let mut term = hypergeometric_pmf(lo, population, successes, draws)?;
        let mut total = term;
        for i in lo..k {
            term *= ratio(i);
            total += term;
        }
        Some(total.clamp(0.0, 1.0))
    } else {
        let mut term = hypergeometric_pmf(k + 1, population, successes, draws)?;
        let mut tail = term;
        for i in (k + 1)..hi {
            term *= ratio(i);
            tail += term;
        }
        Some((1.0 - tail).clamp(0.0, 1.0))
    }
}

/// Exponential CDF with rate `lambda` > 0: P(X <= x) for
/// x >= 0 (0 below). Via expm1 so small lambda*x is accurate.
pub fn exponential_cdf(x: f64, lambda: f64) -> Option<f64> {
    if !x.is_finite() || !lambda.is_finite() || lambda <= 0.0 {
        return None;
    }
    if x <= 0.0 {
        return Some(0.0);
    }
    Some((-(-lambda * x).exp_m1()).clamp(0.0, 1.0))
}

/// Lognormal CDF: ln X ~ Normal(mu, sigma), sigma > 0.
/// P(X <= x) is 0 for x <= 0. Uses the same labelled
/// erf approximation as [`normal_cdf`].
pub fn lognormal_cdf(x: f64, mu: f64, sigma: f64) -> Option<f64> {
    if !x.is_finite() || !mu.is_finite() || !sigma.is_finite() || sigma <= 0.0 {
        return None;
    }
    if x <= 0.0 {
        return Some(0.0);
    }
    let diff = x.ln() - mu;
    // Cancellation regime: ln(x) and mu are large and nearly
    // equal, so the f64 spacing of ln(x) (~1.4e-14 at
    // mu = 100) swamps a tiny sigma's z (proof20). Recompute
    // ln(x) - mu in BigFloat arithmetic there; elsewhere the
    // f64 difference is already relatively accurate.
    let scale = x.ln().abs().max(mu.abs());
    if diff.abs() <= 0.01 * scale && scale > 1.0 {
        use crate::leap14::{bigfloat_ln, BigFloat};
        let prec = 320;
        if let Some(z) = (|| {
            let ln_x = bigfloat_ln(&BigFloat::from_f64(x, prec)?)?;
            ln_x.sub(&BigFloat::from_f64(mu, prec)?)?
                .div(&BigFloat::from_f64(sigma, prec)?)?
                .to_f64()
        })() {
            return Some(normal_cdf(z));
        }
    }
    Some(normal_cdf(diff / sigma))
}

/// Weibull CDF with shape `k` > 0 and scale `lambda` > 0:
/// P(X <= x) = 1 - exp(-(x/lambda)^k) for x >= 0.
pub fn weibull_cdf(x: f64, shape: f64, scale: f64) -> Option<f64> {
    if !x.is_finite() || !shape.is_finite() || !scale.is_finite() || shape <= 0.0 || scale <= 0.0 {
        return None;
    }
    if x <= 0.0 {
        return Some(0.0);
    }
    let ratio = x / scale;
    let t = if ratio > 0.0 && ratio.is_finite() {
        ratio.powf(shape)
    } else {
        // x / scale itself over/underflowed, but a tiny
        // shape can still rescue a moderate (x/scale)^shape:
        // x = 1e308, scale = 5e-324, shape = 1e-300 gives
        // t ~ 1 and a CDF of 1 - 1/e. Form t in log space.
        // (A log t past the exp range saturates the CDF at
        // 1 or 0, which the clamp below reports honestly.)
        (shape * (x.ln() - scale.ln())).exp()
    };
    if !t.is_finite() {
        return Some(1.0);
    }
    Some((-(-t).exp_m1()).clamp(0.0, 1.0))
}

/// F-distribution CDF P(F <= f) with `d1`/`d2` degrees of
/// freedom (both > 0), via the regularised incomplete beta.
pub fn f_cdf(f: f64, d1: f64, d2: f64) -> Option<f64> {
    if !f.is_finite() || !d1.is_finite() || !d2.is_finite() || d1 <= 0.0 || d2 <= 0.0 {
        return None;
    }
    if f <= 0.0 {
        return Some(0.0);
    }
    // x = d1 f / (d1 f + d2) via the log ratio: (d2/d1)/f
    // overflowed to inf (x read 0) for small d1 and tiny f,
    // although x itself is a representable subnormal and
    // the CDF is moderate.
    let e = d2.ln() - d1.ln() - f.ln();
    // x and y = 1 - x both accurate: x alone rounds to 1
    // when d2 << d1 f, although with d2/2 tiny the CDF is
    // ~1e-7, not 1 (f_cdf(1, 1e8, 1e-8)).
    let (x, y) = if e > 0.0 {
        let t = (-e).exp();
        (t / (1.0 + t), 1.0 / (1.0 + t))
    } else {
        let t = e.exp();
        (1.0 / (1.0 + t), t / (1.0 + t))
    };
    regularized_beta_xy(x, y, d1 / 2.0, d2 / 2.0)
}

/// One-way ANOVA result: F statistic, degrees of freedom
/// (between, within), and the upper-tail p-value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Anova {
    pub f_statistic: f64,
    pub df_between: f64,
    pub df_within: f64,
    pub p_value: f64,
    /// Eta-squared: share of total variance between groups.
    pub eta_squared: f64,
}

/// One-way analysis of variance over two or more groups.
/// `None` for fewer than two groups, any empty/non-finite
/// group, no within-group degrees of freedom (every group a
/// singleton), or zero within-group variance (F would be
/// infinite or 0/0; neither is reported as a number). Sums of
/// squares are computed on mean-centred, scale-normalised
/// values so huge/tiny data does not overflow the squares.
pub fn one_way_anova(groups: &[&[f64]]) -> Option<Anova> {
    if groups.len() < 2 || groups.len() > 10_000 {
        return None;
    }
    let total_n: usize = groups.iter().map(|g| g.len()).sum();
    if total_n > MAX_ANALYSIS_VALUES
        || groups
            .iter()
            .any(|g| g.is_empty() || g.iter().any(|v| !v.is_finite()))
        || total_n <= groups.len()
    {
        return None;
    }
    let summaries: Vec<Summary> = groups.iter().map(|g| summarize(g)).collect::<Option<_>>()?;
    // Grand mean as a count-weighted mean of group means,
    // divided first so the weighting cannot overflow.
    let grand: f64 = summaries
        .iter()
        .map(|s| s.mean * (s.count as f64 / total_n as f64))
        .sum();
    if !grand.is_finite() {
        return None;
    }
    // Scale by the largest deviation so squares stay in range;
    // F and eta-squared are scale-invariant. Deviations are
    // formed on halved values: v - grand itself overflows
    // for opposite-signed extremes (v = -1.7e308 against a
    // positive grand mean), which refused a computable F.
    // Halving is exact and the common factor cancels in
    // both F and eta-squared.
    let scale = groups
        .iter()
        .flat_map(|g| g.iter())
        .map(|v| (v / 2.0 - grand / 2.0).abs())
        .fold(0.0f64, f64::max);
    if scale == 0.0 || !scale.is_finite() {
        return None;
    }
    let mut ss_between = 0.0f64;
    let mut ss_within = 0.0f64;
    for (g, s) in groups.iter().zip(summaries.iter()) {
        let dm = (s.mean / 2.0 - grand / 2.0) / scale;
        ss_between += s.count as f64 * dm * dm;
        for v in *g {
            let d = (v / 2.0 - s.mean / 2.0) / scale;
            ss_within += d * d;
        }
    }
    if ss_within == 0.0 || !ss_between.is_finite() || !ss_within.is_finite() {
        return None;
    }
    let df_between = (groups.len() - 1) as f64;
    let df_within = (total_n - groups.len()) as f64;
    let f_statistic = (ss_between / df_between) / (ss_within / df_within);
    if !f_statistic.is_finite() {
        return None;
    }
    // F survival via the complementary incomplete beta:
    // 1 - f_cdf rounded to 0 for strong effects.
    let e = df_between.ln() + f_statistic.ln() - df_within.ln();
    let (x, y) = if e > 0.0 {
        let t = (-e).exp();
        (t / (1.0 + t), 1.0 / (1.0 + t))
    } else {
        let t = e.exp();
        (1.0 / (1.0 + t), t / (1.0 + t))
    };
    let p = regularized_beta_xy(x, y, df_within / 2.0, df_between / 2.0)?;
    Some(Anova {
        f_statistic,
        df_between,
        df_within,
        p_value: p.clamp(0.0, 1.0),
        eta_squared: ss_between / (ss_between + ss_within),
    })
}

/// Roots of a*x^2 + b*x + c = 0, honestly typed: complex
/// roots are reported as a conjugate pair, never as NaN, and
/// the degenerate linear/constant cases are distinct.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum QuadraticRoots {
    /// Two distinct real roots, ascending.
    TwoReal(f64, f64),
    /// One repeated real root (discriminant exactly 0).
    Double(f64),
    /// Complex conjugate pair re +/- im*i, im > 0.
    Complex { re: f64, im: f64 },
    /// a == 0, b != 0: the single linear root -c/b.
    Linear(f64),
    /// a == b == 0, c != 0: no solution.
    NoSolution,
    /// a == b == c == 0: every x solves it.
    Identity,
}

/// Solve a quadratic with the cancellation-safe form
/// (q = -(b + sign(b)*sqrt(disc))/2, roots q/a and c/q), so
/// the small root of e.g. x^2 + 1e8 x + 1 survives. `None`
/// for non-finite coefficients or roots past f64 range.
pub fn quadratic_roots(a: f64, b: f64, c: f64) -> Option<QuadraticRoots> {
    if !a.is_finite() || !b.is_finite() || !c.is_finite() {
        return None;
    }
    if a == 0.0 {
        if b == 0.0 {
            return Some(if c == 0.0 {
                QuadraticRoots::Identity
            } else {
                QuadraticRoots::NoSolution
            });
        }
        let r = -c / b;
        return r.is_finite().then_some(QuadraticRoots::Linear(r));
    }
    // Discriminant and roots in scaled arithmetic
    // (mantissa plus a wide exponent): a common-factor
    // rescaling cannot cover coefficients at disparate
    // scales, where 4ac underflows to -0 and fabricates a
    // double root (a = 5e-324, c = -1e-100 has roots near
    // +/-4.5e111), or one coefficient flushes to zero when
    // the others are scaled down. Scaled products keep
    // every coefficient's mantissa intact, so textbook
    // cases keep their exact roots, and a root that truly
    // overflows f64 still refuses.
    let (sa, sb, sc) = (
        ScaledFloat::from_f64(a),
        ScaledFloat::from_f64(b),
        ScaledFloat::from_f64(c),
    );
    let disc = sb.mul(sb).sub(sa.mul(sc).mul_f64(4.0));
    if disc.is_zero() {
        let r = sb.neg().div(sa.mul_f64(2.0)).to_f64()?;
        Some(QuadraticRoots::Double(r))
    } else if !disc.is_negative() {
        let sqrt_disc = disc.sqrt();
        // Cancellation-safe q, as before.
        let q = if b >= 0.0 {
            sb.add(sqrt_disc)
        } else {
            sb.sub(sqrt_disc)
        }
        .mul_f64(-0.5);
        let r1 = q.div(sa).to_f64()?;
        let r2 = sc.div(q).to_f64()?;
        Some(QuadraticRoots::TwoReal(r1.min(r2), r1.max(r2)))
    } else {
        let re = sb.neg().div(sa.mul_f64(2.0)).to_f64()?;
        let im = disc.neg().sqrt().div(sa.abs().mul_f64(2.0)).to_f64()?;
        Some(QuadraticRoots::Complex { re, im })
    }
}

/// Root mean square of a dataset. Computed on values scaled
/// by the largest magnitude, so RMS of [1e308, 1e308] is
/// 1e308, not infinity. `None` for empty/non-finite data.
pub fn root_mean_square(values: &[f64]) -> Option<f64> {
    if values.is_empty()
        || values.len() > MAX_ANALYSIS_VALUES
        || values.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    let scale = values.iter().map(|v| v.abs()).fold(0.0f64, f64::max);
    if scale == 0.0 {
        return Some(0.0);
    }
    let mean_sq: f64 = values
        .iter()
        .map(|v| (v / scale) * (v / scale))
        .sum::<f64>()
        / values.len() as f64;
    let rms = scale * mean_sq.sqrt();
    rms.is_finite().then_some(rms)
}

// ---------- rational approximation ----------

/// Continued-fraction terms of `x` (floor form, so negatives
/// work: -1.25 = [-2; 1, 3]), at most `max_terms` (capped at
/// 64). Stops early when the remainder is negligible or the
/// next term would leave the exact-integer range. `None` for
/// non-finite `x` or zero terms requested.
pub fn continued_fraction(x: f64, max_terms: usize) -> Option<Vec<i64>> {
    if !x.is_finite() || max_terms == 0 {
        return None;
    }
    let mut terms = Vec::new();
    let mut v = x;
    for _ in 0..max_terms.min(64) {
        let a = v.floor();
        if a.abs() > 9_007_199_254_740_992.0 {
            break;
        }
        terms.push(a as i64);
        let frac = v - a;
        if frac < 1e-12 {
            break;
        }
        v = 1.0 / frac;
        if !v.is_finite() {
            break;
        }
    }
    (!terms.is_empty()).then_some(terms)
}

/// Best rational approximation `p/q` to `x` with
/// `1 <= q <= max_denominator` (capped at 1e12), by continued
/// fractions including the best semiconvergent when the next
/// convergent's denominator overshoots the cap. Returns
/// (numerator, denominator) with a positive denominator.
/// `None` for non-finite `x` or a zero cap.
pub fn best_rational(x: f64, max_denominator: u64) -> Option<(i64, i64)> {
    if !x.is_finite() || max_denominator == 0 {
        return None;
    }
    let cap = max_denominator.min(1_000_000_000_000) as i128;
    let sign: i128 = if x < 0.0 { -1 } else { 1 };
    let target = x.abs();
    // Convergents p/q built in i128; (p_prev2, p_prev1) etc.
    let (mut p2, mut p1) = (0i128, 1i128);
    let (mut q2, mut q1) = (1i128, 0i128);
    let mut v = target;
    loop {
        let a = v.floor();
        if a > 9_007_199_254_740_992.0 {
            break;
        }
        let a = a as i128;
        let p = a * p1 + p2;
        let q = a * q1 + q2;
        if q > cap {
            // Best semiconvergent within the cap:
            // k = floor((cap - q2) / q1) (the + form
            // overshot the cap: 3/8 for a cap of 5), candidate
            // (k*p1 + p2) / (k*q1 + q2); keep whichever of it
            // and the last convergent is closer to x.
            if q1 > 0 {
                let k = (cap - q2) / q1;
                if k >= 1 {
                    let (sp, sq) = (k * p1 + p2, k * q1 + q2);
                    // Clamp the numerator to the i64 range
                    // before comparing: an unclamped
                    // semiconvergent past i64 used to return
                    // None although a representable answer
                    // exists.
                    let limit = if sign < 0 {
                        (i64::MAX as i128) + 1
                    } else {
                        i64::MAX as i128
                    };
                    let sp = sp.min(limit);
                    let err_conv = (target - p1 as f64 / q1 as f64).abs();
                    let err_semi = (target - sp as f64 / sq as f64).abs();
                    if err_semi < err_conv {
                        return i64::try_from(sign * sp).ok().zip(i64::try_from(sq).ok());
                    }
                }
            }
            break;
        }
        (p2, p1) = (p1, p);
        (q2, q1) = (q1, q);
        let frac = v - a as f64;
        if frac < 1e-15 {
            break;
        }
        v = 1.0 / frac;
        if !v.is_finite() {
            break;
        }
    }
    if q1 == 0 {
        // x itself is past the exact-integer range. The best
        // representable p/q is the nearest integer over 1,
        // clamped to the i64 numerator range (the negative
        // side reaches one further, to i64::MIN): returning
        // None here contradicted the documented contract
        // (None only for non-finite x / zero cap) although
        // (i64::MAX, 1) is the closest answer the return
        // type can express for e.g. x = 1e19.
        let limit = if sign < 0 {
            (i64::MAX as i128) + 1
        } else {
            i64::MAX as i128
        };
        let p = (target.round() as i128).min(limit);
        return i64::try_from(sign * p).ok().map(|p| (p, 1));
    }
    // A convergent numerator past i64 (huge x with a small
    // denominator cap) clamps the same way instead of
    // refusing: q is already within the cap.
    let limit = if sign < 0 {
        (i64::MAX as i128) + 1
    } else {
        i64::MAX as i128
    };
    let p = p1.min(limit);
    i64::try_from(sign * p).ok().zip(i64::try_from(q1).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-9, "{a} != {b}");
    }

    #[test]
    fn dataset_parsing() {
        assert_eq!(
            parse_dataset("1, 2;3  4\n5").unwrap(),
            vec![1.0, 2.0, 3.0, 4.0, 5.0]
        );
        assert!(parse_dataset("").is_err());
        assert!(parse_dataset("1, two, 3").unwrap_err().contains("two"));
    }

    #[test]
    fn summary_statistics() {
        // Classic textbook set: mean 5, population stdev 2.
        let s = summarize(&[2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]).unwrap();
        assert_eq!(s.count, 8);
        close(s.mean, 5.0);
        close(s.median, 4.5);
        assert_eq!(s.modes, vec![4.0]);
        close(s.stdev_population, 2.0);
        close(s.variance_sample.unwrap(), 32.0 / 7.0);
        close(s.q1, 4.0);
        close(s.q3, 5.5);
        close(s.iqr, 1.5);
        close(s.range, 7.0);
        let single = summarize(&[3.0]).unwrap();
        assert_eq!(single.variance_sample, None);
        assert!(summarize(&[]).is_none());
        assert!(summarize(&[1.0, f64::NAN]).is_none());
        // No mode when all unique; two modes when tied.
        assert!(summarize(&[1.0, 2.0, 3.0]).unwrap().modes.is_empty());
        assert_eq!(
            summarize(&[1.0, 1.0, 2.0, 2.0]).unwrap().modes,
            vec![1.0, 2.0]
        );
    }

    #[test]
    fn regression_exact_and_noisy() {
        let r = linear_regression(&[1.0, 2.0, 3.0, 4.0], &[3.0, 5.0, 7.0, 9.0]).unwrap();
        close(r.slope, 2.0);
        close(r.intercept, 1.0);
        close(r.r.unwrap(), 1.0);
        assert!(linear_regression(&[1.0, 1.0], &[2.0, 3.0]).is_none());
        assert!(linear_regression(&[1.0], &[2.0]).is_none());
    }

    #[test]
    fn date_arithmetic() {
        let a = Date::new(2026, 12, 15).unwrap();
        assert_eq!(a.weekday_name(), "Tuesday");
        assert_eq!(a.add_days(17), Date::new(2027, 1, 1).unwrap());
        assert_eq!(a.days_until(Date::new(2027, 12, 15).unwrap()), 365);
        // Leap years.
        assert!(Date::new(2024, 2, 29).is_some());
        assert!(Date::new(2026, 2, 29).is_none());
        assert!(Date::new(2000, 2, 29).is_some());
        assert!(Date::new(1900, 2, 29).is_none());
        assert_eq!(
            Date::new(2024, 2, 28).unwrap().add_days(1),
            Date::new(2024, 2, 29).unwrap()
        );
        // Roundtrip across a wide range.
        for days in (-100_000..=100_000).step_by(997) {
            assert_eq!(Date::from_days(days).to_days(), days);
        }
        assert_eq!(
            breakdown_between(
                Date::new(2000, 1, 31).unwrap(),
                Date::new(2026, 12, 15).unwrap()
            ),
            Some((26, 10, 14))
        );
        assert_eq!(breakdown_between(a, Date::new(2020, 1, 1).unwrap()), None);
    }

    #[test]
    fn finance_math() {
        // $200k, 6% APR, 30 years -> $1,199.10/month (standard table).
        let l = loan(200_000.0, 6.0, 360).unwrap();
        assert!(
            (l.monthly_payment - 1199.10).abs() < 0.05,
            "{}",
            l.monthly_payment
        );
        assert!(l.total_interest > 230_000.0);
        let free = loan(1200.0, 0.0, 12).unwrap();
        close(free.monthly_payment, 100.0);
        close(free.total_interest, 0.0);
        assert!(loan(100.0, 5.0, 0).is_none());
        // No growth without rate/contribution; contribution adds up.
        close(compound_growth(1000.0, 0.0, 0.0, 12), 1000.0);
        close(compound_growth(0.0, 100.0, 0.0, 12), 1200.0);
        assert!(compound_growth(1000.0, 100.0, 12.0, 12) > 2350.0);
    }

    #[test]
    fn shape_outliers_histogram() {
        // Right-skewed data has positive skewness.
        let sh = shape(&[1.0, 1.0, 1.0, 2.0, 3.0, 10.0]).unwrap();
        assert!(sh.skewness > 1.0, "{}", sh.skewness);
        assert!(shape(&[5.0, 5.0, 5.0]).is_none());
        let sym = shape(&[2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]).unwrap();
        assert!(sym.coefficient_of_variation.unwrap() > 0.0);
        // Tukey: 100 is far outside the fence.
        let data = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 100.0];
        assert_eq!(outliers(&data), vec![100.0]);
        assert!(outliers(&[1.0, 2.0, 100.0]).is_empty());
        let bins = histogram(&data);
        assert_eq!(bins.iter().map(|b| b.count).sum::<usize>(), 8);
        assert!(bins.len() <= 50);
        assert_eq!(histogram(&[3.0, 3.0]).len(), 1);
        assert!(histogram(&[]).is_empty());
    }

    #[test]
    fn ranks_z_and_covariance() {
        let data = [10.0, 20.0, 30.0, 40.0];
        close(percentile_rank(&data, 30.0).unwrap(), 62.5);
        close(percentile_rank(&data, 5.0).unwrap(), 0.0);
        // mean 25, pop stdev ~11.18; z of 25 is 0.
        close(z_score(&data, 25.0).unwrap(), 0.0);
        assert!(z_score(&[2.0, 2.0], 2.0).is_none());
        let (pop, sample) = covariance(&[1.0, 2.0, 3.0], &[2.0, 4.0, 6.0]).unwrap();
        close(pop, 4.0 / 3.0);
        close(sample.unwrap(), 2.0);
        assert!(covariance(&[1.0], &[1.0, 2.0]).is_none());
    }

    #[test]
    fn normal_and_binomial() {
        close(normal_cdf(0.0), 0.5);
        assert!((normal_cdf(1.96) - 0.975).abs() < 0.001);
        assert!((normal_cdf(-1.0) - 0.1587).abs() < 0.001);
        // Fair coin, exactly 5 heads in 10: 252/1024.
        close(binomial_pmf(10, 5, 0.5).unwrap(), 252.0 / 1024.0);
        close(binomial_cdf(10, 10, 0.5).unwrap(), 1.0);
        assert!((binomial_cdf(10, 5, 0.5).unwrap() - 0.623).abs() < 0.001);
        assert!(binomial_pmf(10, 11, 0.5).is_none());
        assert!(binomial_pmf(10, 5, 1.5).is_none());
        // PMF sums to 1 even for larger n.
        let total: f64 = (0..=100).map(|k| binomial_pmf(100, k, 0.3).unwrap()).sum();
        assert!((total - 1.0).abs() < 1e-9, "{total}");
        close(geometric_mean(&[2.0, 8.0]).unwrap(), 4.0);
        assert!(harmonic_mean(&[0.0, 1.0]).is_none());
        close(harmonic_mean(&[2.0, 2.0]).unwrap(), 2.0);
        assert!(geometric_mean(&[1.0, -1.0]).is_none());
    }

    #[test]
    fn percentiles_trimmed_mad_sem_weighted_spearman() {
        let one_to_ten: Vec<f64> = (1..=10).map(|v| v as f64).collect();
        // Type-7: p90 position 8.1 -> 9.1, p10 -> 1.9.
        close(percentile(&one_to_ten, 90.0).unwrap(), 9.1);
        close(percentile(&one_to_ten, 10.0).unwrap(), 1.9);
        close(percentile(&one_to_ten, 50.0).unwrap(), 5.5);
        close(percentile(&one_to_ten, 0.0).unwrap(), 1.0);
        close(percentile(&one_to_ten, 100.0).unwrap(), 10.0);
        assert!(percentile(&one_to_ten, 100.1).is_none());
        assert!(percentile(&[], 50.0).is_none());
        assert!(percentile(&[1.0, f64::NAN], 50.0).is_none());

        // 10% trim of 11 values drops 1 and 100, mean of 2..=10.
        let mut with_outlier = one_to_ten.clone();
        with_outlier.push(100.0);
        close(trimmed_mean(&with_outlier, 0.1).unwrap(), 6.0);
        close(trimmed_mean(&with_outlier, 0.0).unwrap(), 155.0 / 11.0);
        assert!(trimmed_mean(&with_outlier, 0.5).is_none());
        assert!(trimmed_mean(&with_outlier, -0.1).is_none());

        // Textbook set: median 4.5, median |deviation| 0.5.
        close(
            median_absolute_deviation(&[2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]).unwrap(),
            0.5,
        );
        close(median_absolute_deviation(&[7.0]).unwrap(), 0.0);
        assert!(median_absolute_deviation(&[]).is_none());

        // Sample stdev sqrt(32/7) over sqrt(8) = sqrt(4/7).
        close(
            standard_error_mean(&[2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]).unwrap(),
            (4.0f64 / 7.0).sqrt(),
        );
        assert!(standard_error_mean(&[3.0]).is_none());

        close(weighted_mean(&[10.0, 20.0], &[3.0, 1.0]).unwrap(), 12.5);
        close(weighted_mean(&[10.0, 20.0], &[0.0, 2.0]).unwrap(), 20.0);
        assert!(weighted_mean(&[10.0], &[0.0]).is_none());
        assert!(weighted_mean(&[10.0, 20.0], &[1.0, -1.0]).is_none());
        assert!(weighted_mean(&[10.0], &[1.0, 1.0]).is_none());

        // Monotonic but nonlinear: Spearman 1 where Pearson < 1.
        close(
            spearman_correlation(&[1.0, 2.0, 3.0, 4.0], &[1.0, 4.0, 9.0, 16.0]).unwrap(),
            1.0,
        );
        close(
            spearman_correlation(&[1.0, 2.0, 3.0], &[3.0, 2.0, 1.0]).unwrap(),
            -1.0,
        );
        // Ties get average ranks: r = 4.5 / sqrt(4.5 * 5).
        close(
            spearman_correlation(&[1.0, 2.0, 2.0, 3.0], &[1.0, 2.0, 3.0, 4.0]).unwrap(),
            4.5 / 22.5f64.sqrt(),
        );
        assert!(spearman_correlation(&[1.0, 1.0], &[1.0, 2.0]).is_none());
        assert!(spearman_correlation(&[1.0, 2.0], &[2.0, 2.0]).is_none());
        assert!(spearman_correlation(&[1.0], &[1.0]).is_none());
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn close(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-9, "{a} != {b}");
    }

    #[test]
    fn dataset_caps_and_non_finite_tokens() {
        assert!(parse_dataset("1, inf, 3").is_err());
        assert!(parse_dataset("1, NaN").is_err());
        assert!(parse_dataset("1e999").is_err());
        let big = vec!["1"; MAX_DATASET_VALUES + 1].join(",");
        assert!(parse_dataset(&big).unwrap_err().contains("limited"));
        let long_token = "x".repeat(500);
        let err = parse_dataset(&long_token).unwrap_err();
        assert!(err.len() < 80, "{err}");
        assert!(err.contains("..."));
    }

    #[test]
    fn summary_extreme_magnitudes_stay_finite_where_representable() {
        // Sum overflows honestly, mean/median/stdev do not.
        let s = summarize(&[1e308, 1e308]).unwrap();
        assert!(s.sum.is_infinite());
        assert_eq!(s.mean, 1e308);
        assert_eq!(s.median, 1e308);
        assert_eq!(s.stdev_population, 0.0);
        // Opposite extremes: median 0, stdev 1e308, variance
        // and range truly exceed f64 and say so.
        let s = summarize(&[-1e308, 1e308]).unwrap();
        assert_eq!(s.mean, 0.0);
        assert_eq!(s.median, 0.0);
        assert!((s.stdev_population - 1e308).abs() / 1e308 < 1e-12);
        assert!(s.variance_population.is_infinite());
        assert!(s.range.is_infinite());
        assert_eq!(s.q1, -5e307);
        assert_eq!(s.q3, 5e307);
        // Large spread: squaring raw deviations would overflow.
        let s = summarize(&[0.0, 1e200]).unwrap();
        assert!((s.stdev_population - 5e199).abs() / 5e199 < 1e-12);
        // Cancellation: Kahan keeps the small term.
        let s = summarize(&[1e16, 1.0, -1e16]).unwrap();
        assert_eq!(s.sum, 1.0);
        assert_eq!(summarize(&[1e308, 1e308, -1e308]).unwrap().sum, 1e308);
        // Over-cap and non-finite refused.
        assert!(summarize(&vec![1.0; MAX_ANALYSIS_VALUES + 1]).is_none());
        assert!(summarize(&[f64::INFINITY]).is_none());
    }

    #[test]
    fn regression_and_covariance_refuse_non_finite_and_scale() {
        assert!(linear_regression(&[1.0, f64::NAN], &[1.0, 2.0]).is_none());
        assert!(linear_regression(&[1.0, 2.0], &[1.0, f64::INFINITY]).is_none());
        assert!(covariance(&[1.0, f64::NAN], &[1.0, 2.0]).is_none());
        // Huge coordinates: raw squared deviations overflow.
        let r = linear_regression(&[0.0, 1e200, 2e200], &[0.0, 2e200, 4e200]).unwrap();
        assert!((r.slope - 2.0).abs() < 1e-12);
        assert!((r.r.unwrap() - 1.0).abs() < 1e-12);
        let (pop, _) = covariance(&[0.0, 1e150], &[0.0, 1e150]).unwrap();
        assert!((pop - 2.5e299).abs() / 2.5e299 < 1e-12);
        // Covariance beyond f64 range is None, not infinity.
        assert!(covariance(&[0.0, 1e200], &[0.0, 1e200]).is_none());
    }

    #[test]
    fn shape_histogram_z_at_extremes() {
        // Scale-invariant shape at magnitudes where raw fourth
        // powers overflow.
        let sh = shape(&[1e100, 1e100, 1e100, 2e100, 3e100, 1e101]).unwrap();
        assert!(sh.skewness > 1.0 && sh.skewness.is_finite());
        assert!(sh.excess_kurtosis.is_finite());
        let bins = histogram(&[-1e308, 0.0, 1e308]);
        assert_eq!(bins.iter().map(|b| b.count).sum::<usize>(), 3);
        assert_eq!(bins.first().unwrap().lo, -1e308);
        assert_eq!(bins.last().unwrap().hi, 1e308);
        assert!(bins.iter().all(|b| b.lo.is_finite() && b.hi.is_finite()));
        // Subnormal range does not divide by a zero width.
        let bins = histogram(&[0.0, 5e-324]);
        assert_eq!(bins.iter().map(|b| b.count).sum::<usize>(), 2);
        assert!(z_score(&[1.0, 2.0], f64::NAN).is_none());
        let z = z_score(&[-1e308, 1e308], 1e308).unwrap();
        assert!((z - 1.0).abs() < 1e-12);
        assert!(percentile_rank(&[1.0, f64::NAN], 1.0).is_none());
        assert!(outliers(&[-1e308, -1e308, 1e308, 1e308]).is_empty());
    }

    #[test]
    fn date_extremes_do_not_panic() {
        assert!(Date::new(MAX_DATE_YEAR + 1, 1, 1).is_none());
        assert!(Date::new(2026, 13, 1).is_none());
        let far = Date::from_days(i64::MAX);
        assert!(far.year <= MAX_DATE_YEAR + 2_000);
        let near = Date::from_days(i64::MIN);
        assert!(near.year >= -MAX_DATE_YEAR - 2_000);
        let d = Date::new(2026, 1, 31).unwrap();
        assert_eq!(d.add_days(i64::MAX).year, far.year);
        // Repeated-borrow breakdown never yields negative days.
        assert_eq!(
            breakdown_between(d, Date::new(2026, 3, 1).unwrap()),
            Some((0, 0, 29))
        );
        assert_eq!(
            breakdown_between(d, Date::new(2026, 2, 28).unwrap()),
            Some((0, 0, 28))
        );
        // Struct-literal invalid month labels instead of panicking.
        assert!(Date {
            year: 2026,
            month: 13,
            day: 1
        }
        .label()
        .contains("???"));
        assert!(
            Date {
                year: i64::MAX,
                month: 1,
                day: 1
            }
            .to_days()
                > 0
        );
    }

    #[test]
    fn finance_refuses_non_finite_and_tiny_rates() {
        assert!(loan(f64::NAN, 5.0, 12).is_none());
        assert!(loan(1000.0, f64::INFINITY, 12).is_none());
        assert!(loan(1000.0, 5.0, MAX_LOAN_MONTHS + 1).is_none());
        assert!(loan(1e308, 1e6, 12).is_none());
        // Tiny rate: payment is principal/months plus a hair,
        // not cancellation garbage.
        let l = loan(1200.0, 1e-9, 12).unwrap();
        assert!((l.monthly_payment - 100.0).abs() < 1e-6);
        assert!(l.total_interest >= 0.0);
        // Closed-form growth matches the recurrence and is O(1)
        // for absurd terms.
        let mut bal = 1000.0;
        for _ in 0..36 {
            bal = bal * (1.0 + 0.12 / 12.0) + 50.0;
        }
        assert!((compound_growth(1000.0, 50.0, 12.0, 36) - bal).abs() < 1e-6);
        assert_eq!(compound_growth(0.0, 0.0, 12.0, u32::MAX), 0.0);
        assert!(compound_growth(1000.0, 0.0, 12.0, u32::MAX).is_infinite());
        // -100%/month leaves the last contribution.
        assert_eq!(compound_growth(1000.0, 50.0, -1200.0, 12), 50.0);
    }

    #[test]
    fn binomial_caps_and_cdf_recurrence() {
        // Past the former cap the O(1) forms answer:
        // Bin(100001, 1/2) at k = 0 underflows to 0.
        assert_eq!(binomial_pmf(MAX_BINOMIAL_N + 1, 0, 0.5), Some(0.0));
        assert_eq!(binomial_cdf(MAX_BINOMIAL_N + 1, 0, 0.5), Some(0.0));
        assert!(binomial_pmf(10, 5, f64::NAN).is_none());
        // CDF recurrence agrees with summing the PMF.
        for (n, p) in [(20u32, 0.3f64), (50, 0.7), (100, 0.05)] {
            for k in 0..n {
                let summed: f64 = (0..=k).map(|i| binomial_pmf(n, i, p).unwrap()).sum();
                let cdf = binomial_cdf(n, k, p).unwrap();
                assert!((cdf - summed.min(1.0)).abs() < 1e-9, "n={n} k={k}");
            }
        }
        // Far-tail CDFs saturate honestly instead of NaN.
        assert_eq!(binomial_cdf(100_000, 0, 0.5), Some(0.0));
        assert_eq!(binomial_cdf(100_000, 99_999, 0.5), Some(1.0));
        assert!((normal_cdf(f64::INFINITY) - 1.0).abs() < 1e-12);
        assert!(normal_cdf(f64::NAN).is_nan());
    }

    #[test]
    fn means_at_extremes() {
        // Subnormal harmonic mean is not flushed to zero.
        assert_eq!(harmonic_mean(&[5e-324, 5e-324]), Some(5e-324));
        let hm = harmonic_mean(&[1e308, 1e308]).unwrap();
        assert!((hm - 1e308).abs() / 1e308 < 1e-12);
        let gm = geometric_mean(&[1e308, 1e308]).unwrap();
        assert!((gm - 1e308).abs() / 1e308 < 1e-12);
        let gm = geometric_mean(&[5e-324, 5e-324]).unwrap();
        assert!(gm > 0.0 && gm < 1e-320);
    }
    #[test]
    fn overflow_regressions_trimmed_weighted_mad() {
        close(trimmed_mean(&[1e308, 1e308], 0.0).unwrap(), 1e308);
        close(weighted_mean(&[1e308, 1e308], &[1.0, 1.0]).unwrap(), 1e308);
        close(weighted_mean(&[1.0, 3.0], &[1e308, 1e308]).unwrap(), 2.0);
        close(
            median_absolute_deviation(&[-1e308, 1e308, 1e308]).unwrap(),
            0.0,
        );
        // Caps apply to the sorted helpers too.
        let big = vec![1.0; MAX_ANALYSIS_VALUES + 1];
        assert!(percentile(&big, 50.0).is_none());
        assert!(trimmed_mean(&big, 0.1).is_none());
        assert!(weighted_mean(&big, &big).is_none());
        assert!(spearman_correlation(&big, &big).is_none());
    }

    #[test]
    fn outliers_zero_iqr_and_regression_constant_y() {
        assert_eq!(outliers(&[1.0, 1.0, 1.0, 1.0, 100.0]), vec![100.0]);
        let r = linear_regression(&[1.0, 2.0, 3.0], &[5.0, 5.0, 5.0]).unwrap();
        close(r.slope, 0.0);
        assert_eq!(r.r, None);
        assert_eq!(r.r_squared, None);
    }

    #[test]
    fn date_months_business_iso() {
        assert_eq!(
            Date::new(2026, 1, 31).unwrap().add_months(1),
            Date::new(2026, 2, 28).unwrap()
        );
        assert_eq!(
            Date::new(2024, 1, 31).unwrap().add_months(1),
            Date::new(2024, 2, 29).unwrap()
        );
        assert_eq!(
            Date::new(2026, 12, 15).unwrap().add_years(1),
            Date::new(2027, 12, 15).unwrap()
        );
        // 15 Dec 2026 is a Tuesday; to 22 Dec is 5 business days.
        assert_eq!(
            business_days_between(
                Date::new(2026, 12, 15).unwrap(),
                Date::new(2026, 12, 22).unwrap()
            ),
            5
        );
        assert_eq!(
            business_days_between(
                Date::new(2026, 12, 22).unwrap(),
                Date::new(2026, 12, 15).unwrap()
            ),
            -5
        );
        assert_eq!(Date::new(2026, 12, 31).unwrap().day_of_year(), 365);
        assert_eq!(Date::new(2024, 12, 31).unwrap().day_of_year(), 366);
        // 1 Jan 2027 is a Friday: ISO 2026-W53-5.
        assert_eq!(Date::new(2027, 1, 1).unwrap().iso_week(), (2026, 53, 5));
        assert_eq!(Date::new(2026, 12, 15).unwrap().iso_week(), (2026, 51, 2));
    }

    #[test]
    fn finance_and_distributions_depth() {
        let rows = amortization_schedule(200_000.0, 6.0, 360).unwrap();
        assert_eq!(rows.len(), 360);
        close(rows[359].balance, 0.0);
        assert!(rows[0].interest > 999.0 && rows[0].interest < 1001.0);
        close(
            npv(0.1, &[-1000.0, 500.0, 600.0]).unwrap(),
            -49.5867768595042,
        );
        let r = irr(&[-1000.0, 500.0, 600.0]).unwrap();
        assert!(
            (npv(r, &[-1000.0, 500.0, 600.0]).unwrap()).abs() < 1e-6,
            "{r}"
        );
        assert!(irr(&[100.0, 200.0]).is_none());
        close(effective_annual_rate(12.0, 12).unwrap(), 12.682503013196978);
        close(normal_pdf(0.0), 0.3989422804014327);
        assert!((normal_inverse_cdf(0.975).unwrap() - 1.959963984540054).abs() < 1e-8);
        close(normal_inverse_cdf(0.5).unwrap(), 0.0);
        assert!(normal_inverse_cdf(1.0).is_none());
        close(poisson_pmf(3.0, 2).unwrap(), 0.22404180765538775);
        close(poisson_cdf(3.0, 2).unwrap(), 0.4231900811268435);
        assert!(poisson_pmf(-1.0, 0).is_none());
    }

    #[test]
    fn inference_distributions_and_tests() {
        let close = |a: f64, b: f64, tol: f64| assert!((a - b).abs() < tol, "{a} vs {b}");
        // t CDF reference values.
        close(student_t_cdf(0.0, 10.0).unwrap(), 0.5, 1e-15);
        close(
            student_t_cdf(2.2281388519649385, 10.0).unwrap(),
            0.975,
            1e-9,
        );
        close(
            student_t_cdf(-2.2281388519649385, 10.0).unwrap(),
            0.025,
            1e-9,
        );
        close(student_t_cdf(1.0, 1.0).unwrap(), 0.75, 1e-12); // Cauchy
        assert!(student_t_cdf(1.0, 0.0).is_none());
        assert!(student_t_cdf(f64::INFINITY, 5.0).is_none());
        close(
            student_t_inverse_cdf(0.975, 10.0).unwrap(),
            2.2281388519649385,
            1e-9,
        );
        close(
            student_t_inverse_cdf(0.025, 10.0).unwrap(),
            -2.2281388519649385,
            1e-9,
        );
        close(student_t_inverse_cdf(0.5, 3.0).unwrap(), 0.0, 1e-15);
        // Chi-square reference values.
        close(chi_square_cdf(3.841458820694124, 1.0).unwrap(), 0.95, 1e-9);
        close(
            chi_square_cdf(18.307038053275146, 10.0).unwrap(),
            0.95,
            1e-9,
        );
        close(chi_square_cdf(0.0, 5.0).unwrap(), 0.0, 1e-15);
        // Large df: CDF at the mean sits just above 1/2.
        let big = chi_square_cdf(1000.0, 1000.0).unwrap();
        assert!((0.50..0.51).contains(&big), "{big}");
        // Mean CI: classic dataset, mean 5, sd 2.138, n 8.
        let data = [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0];
        let (lo, hi) = mean_confidence_interval(&data, 0.95).unwrap();
        close(lo, 3.2125, 1e-3);
        close(hi, 6.7875, 1e-3);
        assert_eq!(
            mean_confidence_interval(&[3.0, 3.0], 0.95),
            Some((3.0, 3.0))
        );
        assert!(mean_confidence_interval(&data, 1.0).is_none());
        assert!(mean_confidence_interval(&[1.0], 0.95).is_none());
        // One-sample t: t = (5-4) / (2.138/sqrt(8)) = 1.323, p ~ 0.227.
        let t = one_sample_t_test(&data, 4.0).unwrap();
        close(t.statistic, 1.3229, 1e-3);
        close(t.degrees_of_freedom, 7.0, 1e-12);
        close(t.p_value, 0.2275, 2e-3);
        assert!(one_sample_t_test(&[2.0, 2.0], 2.0).is_none());
        // Welch: clearly separated samples give a tiny p.
        let w = welch_t_test(&[10.0, 11.0, 10.5, 11.5], &[1.0, 2.0, 1.5, 2.5]).unwrap();
        assert!(w.statistic > 10.0 && w.p_value < 0.001, "{w:?}");
        assert!(w.degrees_of_freedom > 5.0 && w.degrees_of_freedom <= 6.0);
        let same = welch_t_test(&data, &data).unwrap();
        close(same.statistic, 0.0, 1e-12);
        close(same.p_value, 1.0, 1e-12);
        assert!(welch_t_test(&[1.0, 1.0], &[2.0, 2.0]).is_none());
        // Goodness of fit: fair die, perfect fit then skewed.
        let (stat, df, p) = chi_square_goodness_of_fit(&[10.0; 6], &[10.0; 6]).unwrap();
        close(stat, 0.0, 1e-12);
        close(df, 5.0, 1e-12);
        close(p, 1.0, 1e-12);
        let (_, _, p) =
            chi_square_goodness_of_fit(&[30.0, 10.0, 10.0, 10.0, 10.0, 10.0], &[13.333; 6])
                .unwrap();
        assert!(p < 0.01, "{p}");
        assert!(chi_square_goodness_of_fit(&[1.0], &[1.0]).is_none());
        assert!(chi_square_goodness_of_fit(&[1.0, 2.0], &[1.0, 0.0]).is_none());
    }

    #[test]
    fn rational_approximation() {
        assert_eq!(continued_fraction(1.25, 10), Some(vec![1, 4]));
        assert_eq!(continued_fraction(-1.25, 10), Some(vec![-2, 1, 3]));
        let pi_terms = continued_fraction(std::f64::consts::PI, 5).unwrap();
        assert_eq!(pi_terms, vec![3, 7, 15, 1, 292]);
        assert!(continued_fraction(f64::NAN, 5).is_none());
        assert_eq!(best_rational(std::f64::consts::PI, 10), Some((22, 7)));
        assert_eq!(best_rational(std::f64::consts::PI, 100), Some((311, 99)));
        assert_eq!(best_rational(std::f64::consts::PI, 1000), Some((355, 113)));
        assert_eq!(best_rational(2.0f64.sqrt(), 100), Some((140, 99)));
        assert_eq!(best_rational(0.333, 10), Some((1, 3)));
        assert_eq!(best_rational(-1.5, 10), Some((-3, 2)));
        assert_eq!(best_rational(0.0, 10), Some((0, 1)));
        assert_eq!(best_rational(7.0, 1), Some((7, 1)));
        assert!(best_rational(1.5, 0).is_none());
        assert!(best_rational(f64::INFINITY, 10).is_none());
        // Approximation error shrinks as the cap grows.
        let (p, q) = best_rational(std::f64::consts::E, 10_000).unwrap();
        assert!((p as f64 / q as f64 - std::f64::consts::E).abs() < 1e-8);
    }

    #[test]
    fn date_depth_business_easter_julian() {
        let d = |y, m, day| Date::new(y, m, day).unwrap();
        // 2026-12-17 is a Thursday.
        assert_eq!(d(2026, 12, 17).add_business_days(1), d(2026, 12, 18));
        assert_eq!(d(2026, 12, 18).add_business_days(1), d(2026, 12, 21)); // Fri -> Mon
        assert_eq!(d(2026, 12, 21).add_business_days(-1), d(2026, 12, 18));
        assert_eq!(d(2026, 12, 19).add_business_days(1), d(2026, 12, 21)); // Sat -> Mon
        assert_eq!(d(2026, 12, 20).add_business_days(-1), d(2026, 12, 18)); // Sun -> Fri
        assert_eq!(d(2026, 12, 19).add_business_days(0), d(2026, 12, 19));
        assert_eq!(d(2026, 12, 17).add_business_days(5), d(2026, 12, 24));
        assert_eq!(d(2026, 12, 17).add_business_days(260), d(2027, 12, 16));
        // Round trip and consistency with business_days_between.
        let start = d(2026, 1, 5); // Monday
        let end = start.add_business_days(37);
        assert_eq!(business_days_between(start, end), 37);
        assert_eq!(end.add_business_days(-37), start);
        // nth weekday: US Thanksgiving 2026 = 4th Thursday of Nov.
        assert_eq!(nth_weekday_of_month(2026, 11, 4, 4), Some(d(2026, 11, 26)));
        // Last Friday of Dec 2026.
        assert_eq!(nth_weekday_of_month(2026, 12, 5, -1), Some(d(2026, 12, 25)));
        assert_eq!(nth_weekday_of_month(2026, 2, 1, 5), None); // no 5th Monday
        assert_eq!(nth_weekday_of_month(2026, 13, 1, 1), None);
        // Easter Sundays (Western).
        assert_eq!(western_easter(2024), Some(d(2024, 3, 31)));
        assert_eq!(western_easter(2025), Some(d(2025, 4, 20)));
        assert_eq!(western_easter(2026), Some(d(2026, 4, 5)));
        assert_eq!(western_easter(2000), Some(d(2000, 4, 23)));
        assert_eq!(western_easter(0), None);
        for y in 1900..2100 {
            assert_eq!(western_easter(y).unwrap().weekday(), 0, "{y}");
        }
        // Julian day numbers.
        assert_eq!(d(1970, 1, 1).julian_day_number(), 2_440_588);
        assert_eq!(d(2000, 1, 1).julian_day_number(), 2_451_545);
        assert_eq!(Date::from_julian_day_number(2_451_545), d(2000, 1, 1));
        assert_eq!(
            Date::from_julian_day_number(d(1582, 10, 15).julian_day_number()),
            d(1582, 10, 15)
        );
    }

    #[test]
    fn more_distributions() {
        let close = |a: Option<f64>, b: f64| {
            let a = a.unwrap();
            assert!((a - b).abs() < 1e-9, "{a} != {b}");
        };
        // Geometric: first success on trial k.
        close(geometric_pmf(1, 0.25), 0.25);
        close(geometric_pmf(3, 0.25), 0.140625);
        close(geometric_cdf(3, 0.25), 1.0 - 0.75f64.powi(3));
        close(geometric_cdf(0, 0.25), 0.0);
        close(geometric_pmf(1, 1.0), 1.0);
        close(geometric_pmf(2, 0.0), 0.0);
        assert_eq!(geometric_pmf(0, 0.5), None);
        assert_eq!(geometric_cdf(3, 1.5), None);
        // Past the former cap the closed form answers.
        assert_eq!(geometric_cdf(u32::MAX, 0.5), Some(1.0));
        // Negative binomial: failures before r-th success.
        close(negative_binomial_pmf(0, 3, 0.5), 0.125);
        close(negative_binomial_pmf(2, 3, 0.5), 6.0 / 32.0);
        close(
            negative_binomial_cdf(2, 3, 0.5),
            (0..=2)
                .map(|k| negative_binomial_pmf(k, 3, 0.5).unwrap())
                .sum(),
        );
        assert_eq!(negative_binomial_pmf(0, 0, 0.5), None);
        // Hypergeometric: 2 aces in 5 cards from 52 (4 aces).
        // C(4,2)C(48,3)/C(52,5) = 103776/2598960.
        close(hypergeometric_pmf(2, 52, 4, 5), 103_776.0 / 2_598_960.0);
        close(hypergeometric_pmf(5, 52, 4, 5), 0.0);
        let total: f64 = (0..=4)
            .map(|k| hypergeometric_pmf(k, 52, 4, 5).unwrap())
            .sum();
        close(Some(total), 1.0);
        close(
            hypergeometric_cdf(1, 52, 4, 5),
            hypergeometric_pmf(0, 52, 4, 5).unwrap() + hypergeometric_pmf(1, 52, 4, 5).unwrap(),
        );
        close(hypergeometric_cdf(4, 52, 4, 5), 1.0);
        // Forced draws: population 10, 8 marked, draw 5 -> at
        // least 3 marked (lo > 0 exercises the recurrence).
        close(hypergeometric_cdf(2, 10, 8, 5), 0.0);
        let forced: f64 = (3..=5)
            .map(|k| hypergeometric_pmf(k, 10, 8, 5).unwrap())
            .sum();
        close(Some(forced), 1.0);
        close(
            hypergeometric_cdf(4, 10, 8, 5),
            1.0 - hypergeometric_pmf(5, 10, 8, 5).unwrap(),
        );
        assert_eq!(hypergeometric_pmf(0, 10, 11, 5), None);
        assert_eq!(hypergeometric_cdf(0, 10, 5, 11), None);
        // Continuous.
        close(exponential_cdf(1.0, 1.0), 1.0 - (-1.0f64).exp());
        close(exponential_cdf(-1.0, 1.0), 0.0);
        assert_eq!(exponential_cdf(1.0, 0.0), None);
        close(lognormal_cdf(1.0, 0.0, 1.0), 0.5);
        close(lognormal_cdf(0.0, 0.0, 1.0), 0.0);
        assert_eq!(lognormal_cdf(1.0, 0.0, -1.0), None);
        close(weibull_cdf(1.0, 1.0, 1.0), 1.0 - (-1.0f64).exp());
        close(weibull_cdf(2.0, 2.0, 2.0), 1.0 - (-1.0f64).exp());
        assert_eq!(weibull_cdf(1.0, 0.0, 1.0), None);
        // F distribution: median of F(1,1) is 1; F(2,10) 95th
        // percentile is about 4.1028.
        close(f_cdf(1.0, 1.0, 1.0), 0.5);
        let p95 = f_cdf(4.1028, 2.0, 10.0).unwrap();
        assert!((p95 - 0.95).abs() < 1e-3, "{p95}");
        close(f_cdf(0.0, 2.0, 10.0), 0.0);
        assert_eq!(f_cdf(1.0, 0.0, 10.0), None);
        assert_eq!(f_cdf(f64::NAN, 2.0, 10.0), None);
    }

    #[test]
    fn anova_and_quadratic_and_rms() {
        // Textbook groups with clearly different means.
        let a = one_way_anova(&[&[1.0, 2.0, 3.0], &[4.0, 5.0, 6.0], &[7.0, 8.0, 9.0]]).unwrap();
        assert!((a.f_statistic - 27.0).abs() < 1e-9, "{}", a.f_statistic);
        assert_eq!((a.df_between, a.df_within), (2.0, 6.0));
        assert!(a.p_value < 0.01, "{}", a.p_value);
        assert!((a.eta_squared - 0.9).abs() < 1e-9);
        // Identical groups: F = 0, p = 1.
        let same = one_way_anova(&[&[1.0, 2.0, 3.0], &[1.0, 2.0, 3.0]]).unwrap();
        assert!(same.f_statistic.abs() < 1e-12 && same.p_value > 0.99);
        // Huge scale does not overflow the squares.
        let huge = one_way_anova(&[&[1e300, 2e300], &[3e300, 4e300]]).unwrap();
        assert!(huge.f_statistic.is_finite());
        assert_eq!(one_way_anova(&[&[1.0, 2.0]]), None);
        assert_eq!(one_way_anova(&[&[1.0], &[2.0]]), None); // no within df
        assert_eq!(one_way_anova(&[&[1.0, 1.0], &[2.0, 2.0]]), None); // zero within var
        assert_eq!(one_way_anova(&[&[1.0, f64::NAN], &[2.0, 3.0]]), None);
        assert_eq!(one_way_anova(&[&[], &[2.0, 3.0]]), None);

        assert_eq!(
            quadratic_roots(1.0, -3.0, 2.0),
            Some(QuadraticRoots::TwoReal(1.0, 2.0))
        );
        assert_eq!(
            quadratic_roots(1.0, 2.0, 1.0),
            Some(QuadraticRoots::Double(-1.0))
        );
        assert_eq!(
            quadratic_roots(1.0, 0.0, 1.0),
            Some(QuadraticRoots::Complex { re: 0.0, im: 1.0 })
        );
        assert_eq!(
            quadratic_roots(0.0, 2.0, -4.0),
            Some(QuadraticRoots::Linear(2.0))
        );
        assert_eq!(
            quadratic_roots(0.0, 0.0, 5.0),
            Some(QuadraticRoots::NoSolution)
        );
        assert_eq!(
            quadratic_roots(0.0, 0.0, 0.0),
            Some(QuadraticRoots::Identity)
        );
        // Cancellation-safe small root: x^2 + 1e8x + 1.
        match quadratic_roots(1.0, 1e8, 1.0) {
            Some(QuadraticRoots::TwoReal(lo, hi)) => {
                assert!((lo + 1e8).abs() < 1e-6, "{lo}");
                assert!((hi + 1e-8).abs() < 1e-16, "{hi}");
            }
            other => panic!("{other:?}"),
        }
        // Huge coefficients scale instead of overflowing
        // (roots then carry ordinary f64 rounding).
        match quadratic_roots(1e300, -3e300, 2e300) {
            Some(QuadraticRoots::TwoReal(lo, hi)) => {
                assert!((lo - 1.0).abs() < 1e-12 && (hi - 2.0).abs() < 1e-12);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(quadratic_roots(f64::INFINITY, 1.0, 1.0), None);

        assert_eq!(root_mean_square(&[3.0, 4.0]), Some((12.5f64).sqrt()));
        assert_eq!(root_mean_square(&[1e308, 1e308]), Some(1e308));
        assert_eq!(root_mean_square(&[0.0, 0.0]), Some(0.0));
        assert_eq!(root_mean_square(&[]), None);
        assert_eq!(root_mean_square(&[f64::NAN]), None);
    }
}
