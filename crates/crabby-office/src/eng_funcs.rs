//! Excel engineering functions, completion (chief lane 4,
//! 2026-12-23): the Bessel family `BESSELI` / `BESSELJ` /
//! `BESSELK` / `BESSELY` and the bitwise family `BITAND` /
//! `BITOR` / `BITXOR` / `BITLSHIFT` / `BITRSHIFT`.
//!
//! All nine names were entirely absent (zero occurrences in
//! this crate), so engineering workbooks imported them as
//! dead names; with `COMPLEX`/`IM*`, the base conversions,
//! `CONVERT`, `DELTA` and `GESTEP` already present, this
//! completes Excel's engineering category. This module is
//! the pure value-in / value-out layer (like
//! [`crate::bond_funcs`]); `sheet.rs` evaluates the
//! arguments (keeping missing `(,,)` arguments missing so
//! arity refuses honestly) and delegates here. Every name
//! broadcasts elementwise over array arguments via the
//! elementwise path in `sheet.rs`.
//!
//! Semantics follow Microsoft's documented contract:
//! - Bessel order `n` is truncated to an integer; a
//!   negative order is `#NUM!`. `BESSELK` / `BESSELY` of a
//!   non-positive `x` are `#NUM!` (the functions are
//!   singular at zero and complex below it);
//!   `BESSELI` / `BESSELJ` of a negative `x` take the
//!   parity sign `(-1)^n`. A result beyond the finite
//!   `f64` range is `#NUM!`, never an infinity cell.
//! - Bitwise operands are truncated to integers and must
//!   lie in `0..=2^48-1` (`#NUM!` outside, as in Excel).
//!   Shift counts are truncated; a negative shift shifts
//!   the other way. A left shift whose result would pass
//!   `2^48-1` is `#NUM!`; a right shift past the width
//!   is 0.
//!
//! Numerics (pure Rust, no dependencies): `J_n` by Miller
//! backward recurrence normalised with
//! `J_0 + 2*sum J_{2k} = 1` (Hankel asymptotic expansion
//! for very large `x` at small order); `I_n` by its
//! positive power series summed in log space so neither
//! the tiny first term at large order nor the huge peak
//! term at large `x` over/underflows the sum; `Y_n` and
//! `K_n` from the logarithmic `Y_0/Y_1` / `K_0/K_1`
//! series at small `x`, Hankel asymptotics at large `x`,
//! then the (stable) forward recurrence. Series and
//! recurrences are bounded; an order/argument combination
//! past the bound (order and `x` both beyond 2,000,000 in
//! the transition region, where neither recurrence nor
//! asymptotic is honest) refuses `#NUM!` rather than
//! running unbounded or returning a guessed value.
//!
//! Honest limits: Excel/LibreOffice recalculation of the
//! edge semantics (negative-order truncation corner,
//! `BESSELY(0,0)`, shift counts beyond the width, extreme
//! orders) is unverified (testing backlog); no GUI
//! function-picker entry.

use crate::sheet::CellValue;

type R = Result<CellValue, String>;

const EULER_GAMMA: f64 = 0.577_215_664_901_532_9;
/// Bound on recurrence/series steps (see module docs).
const MAX_STEPS: u64 = 2_000_000;
/// Excel's bitwise ceiling: 2^48 - 1.
const BIT_MAX: u64 = (1u64 << 48) - 1;

fn num(v: &CellValue) -> Result<f64, String> {
    let n = v.as_number()?;
    if n.is_finite() {
        Ok(n)
    } else {
        Err("#NUM!".into())
    }
}

fn arity(values: &[CellValue], want: usize) -> Result<(), String> {
    if values.len() == want {
        Ok(())
    } else {
        Err("#VALUE!".into())
    }
}

fn finite(v: f64) -> R {
    if v.is_finite() {
        Ok(CellValue::Number(v))
    } else {
        Err("#NUM!".into())
    }
}

/// ln(n!) for integer n: direct sum at small n, Stirling
/// series (through the 1/n^5 term) beyond, where it is
/// accurate to far below f64 resolution.
fn ln_factorial(n: f64) -> f64 {
    if n < 50.0 {
        let mut s = 0.0;
        let mut k = 2.0;
        while k <= n {
            s += k.ln();
            k += 1.0;
        }
        s
    } else {
        let inv = 1.0 / n;
        let inv2 = inv * inv;
        n * n.ln() - n
            + 0.5 * (2.0 * std::f64::consts::PI * n).ln()
            + inv * (1.0 / 12.0 - inv2 * (1.0 / 360.0 - inv2 / 1260.0))
    }
}

/// Hankel asymptotic P/Q sums for J/Y at order n, x large.
/// Terms are added only while they shrink (optimal
/// truncation of the divergent series).
fn hankel_pq(n: f64, x: f64) -> (f64, f64) {
    let mut p = 1.0;
    let mut q = 0.0;
    let mut u = 1.0f64; // u_k, k = 0
    let mut prev = f64::INFINITY;
    for k in 1..=200u64 {
        let kf = k as f64;
        u *= (4.0 * n * n - (2.0 * kf - 1.0).powi(2)) / (8.0 * kf * x);
        if u.abs() >= prev {
            break;
        }
        prev = u.abs();
        if k % 2 == 0 {
            if (k / 2) % 2 == 0 {
                p += u;
            } else {
                p -= u;
            }
        } else if ((k - 1) / 2) % 2 == 0 {
            q += u;
        } else {
            q -= u;
        }
        if u.abs() < 1e-19 {
            break;
        }
    }
    (p, q)
}

/// J_n(x) for x > 0, integer n >= 0.
fn bessel_j(x: f64, n: u64) -> Result<f64, String> {
    if n as f64 > x && n > MAX_STEPS {
        // Series first term dominates entirely at this
        // separation; log space decides underflow honestly.
        let nf = n as f64;
        let log_t0 = nf * (x / 2.0).ln() - ln_factorial(nf);
        return Ok(if log_t0 < -745.0 { 0.0 } else { log_t0.exp() });
    }
    if x > 2000.0 && (n as f64) < x / 4.0 {
        let (p, q) = hankel_pq(n as f64, x);
        let theta = x - (2.0 * n as f64 + 1.0) * std::f64::consts::PI / 4.0;
        let (s, c) = theta.sin_cos();
        return Ok((2.0 / (std::f64::consts::PI * x)).sqrt() * (p * c - q * s));
    }
    if n > MAX_STEPS || x > MAX_STEPS as f64 {
        return Err("#NUM!".into());
    }
    // Miller backward recurrence from well past both the
    // order and the argument, normalised by the identity
    // J_0 + 2*(J_2 + J_4 + ...) = 1.
    let top = n.max(x.ceil() as u64);
    let m = (top + 60 + (top as f64).sqrt() as u64) as usize;
    let mut j = vec![0.0f64; m + 2];
    j[m] = 1.0;
    for k in (1..=m).rev() {
        j[k - 1] = 2.0 * k as f64 / x * j[k] - j[k + 1];
        if j[k - 1].abs() > 1e250 {
            for v in j.iter_mut().skip(k - 1) {
                *v *= 1e-250;
            }
        }
    }
    let mut norm = j[0];
    let mut k = 2;
    while k <= m {
        norm += 2.0 * j[k];
        k += 2;
    }
    if norm == 0.0 || !norm.is_finite() {
        return Err("#NUM!".into());
    }
    Ok(j[n as usize] / norm)
}

/// I_n(x) for x > 0, integer n >= 0, via the positive
/// series summed in log space (two passes: peak, then sum).
fn bessel_i(x: f64, n: u64) -> Result<f64, String> {
    let nf = n as f64;
    let half = x / 2.0;
    let log_ratio_base = 2.0 * half.ln();
    let log_t0 = nf * half.ln() - ln_factorial(nf);
    // Pass 1: peak log-term and term count. The ratio
    // t_{k+1}/t_k = (x/2)^2 / ((k+1)(n+k+1)) falls
    // monotonically, so terms rise then fall exactly once.
    let mut log_t = log_t0;
    let mut peak = log_t;
    let mut count = 1u64;
    loop {
        let k = count as f64; // next term index
        let ratio_log = log_ratio_base - k.ln() - (nf + k).ln();
        if ratio_log < 0.0 && log_t < peak - 60.0 {
            break;
        }
        log_t += ratio_log;
        if log_t > peak {
            peak = log_t;
        }
        count += 1;
        if count > MAX_STEPS {
            return Err("#NUM!".into());
        }
    }
    // Pass 2: sum exp(log_t - peak).
    let mut log_t = log_t0;
    let mut sum = (log_t - peak).exp();
    for k in 1..count {
        let kf = k as f64;
        log_t += log_ratio_base - kf.ln() - (nf + kf).ln();
        sum += (log_t - peak).exp();
    }
    let log_result = peak + sum.ln();
    if log_result > 709.0 {
        Err("#NUM!".into())
    } else if log_result < -745.0 {
        Ok(0.0)
    } else {
        Ok(log_result.exp())
    }
}

/// Logarithmic series for Y_0/Y_1 (x <= 8) — see module
/// docs. Harmonic numbers accumulate alongside the terms.
fn bessel_y01_series(x: f64) -> (f64, f64) {
    let t = x * x / 4.0;
    let ln_half = (x / 2.0).ln();
    let j0 = bessel_j(x, 0).unwrap_or(0.0);
    let j1 = bessel_j(x, 1).unwrap_or(0.0);
    // Y_0 = (2/pi)[(ln(x/2)+gamma) J_0
    //        + sum_{k>=1} (-1)^{k+1} H_k t^k/(k!^2)]
    let mut term = 1.0f64; // t^k/(k!^2), k = 0
    let mut harmonic = 0.0f64;
    let mut s0 = 0.0f64;
    for k in 1..=10_000u64 {
        let kf = k as f64;
        term *= t / (kf * kf);
        harmonic += 1.0 / kf;
        let add = harmonic * term;
        if k % 2 == 1 {
            s0 += add;
        } else {
            s0 -= add;
        }
        if add.abs() < 1e-18 {
            break;
        }
    }
    let y0 = 2.0 / std::f64::consts::PI * ((ln_half + EULER_GAMMA) * j0 + s0);
    // Y_1 = -2/(pi x) + (2/pi) ln(x/2) J_1
    //       - (1/pi) sum_k (-1)^k (psi(k+1)+psi(k+2))
    //             (x/2)^{1+2k} / (k! (k+1)!)
    // psi(k+1) = H_k - gamma, psi(k+2) = H_{k+1} - gamma.
    let mut term = x / 2.0; // k = 0 term magnitude
    let mut harmonic = 0.0f64; // H_k
    let mut s1 = 0.0f64;
    for k in 0..=10_000u64 {
        let kf = k as f64;
        if k > 0 {
            term *= t / (kf * (kf + 1.0));
            harmonic += 1.0 / kf;
        }
        let psi_sum = 2.0 * harmonic + 1.0 / (kf + 1.0) - 2.0 * EULER_GAMMA;
        let add = psi_sum * term;
        if k % 2 == 0 {
            s1 += add;
        } else {
            s1 -= add;
        }
        if k > 0 && add.abs() < 1e-18 {
            break;
        }
    }
    let y1 = -2.0 / (std::f64::consts::PI * x) + 2.0 / std::f64::consts::PI * ln_half * j1
        - s1 / std::f64::consts::PI;
    (y0, y1)
}

/// Y_0/Y_1 by Hankel asymptotics (x > 8).
fn bessel_y01_asymptotic(x: f64) -> (f64, f64) {
    let amp = (2.0 / (std::f64::consts::PI * x)).sqrt();
    let y = |n: f64| {
        let (p, q) = hankel_pq(n, x);
        let theta = x - (2.0 * n + 1.0) * std::f64::consts::PI / 4.0;
        let (s, c) = theta.sin_cos();
        amp * (p * s + q * c)
    };
    (y(0.0), y(1.0))
}

/// Y_n(x) for x > 0: seed pair plus forward recurrence
/// (stable for Y). Overflow is `#NUM!`.
fn bessel_y(x: f64, n: u64) -> Result<f64, String> {
    if n > MAX_STEPS {
        return Err("#NUM!".into());
    }
    let (y0, y1) = if x <= 8.0 {
        bessel_y01_series(x)
    } else {
        bessel_y01_asymptotic(x)
    };
    match n {
        0 => Ok(y0),
        1 => Ok(y1),
        _ => {
            let (mut prev, mut cur) = (y0, y1);
            for k in 1..n {
                let next = 2.0 * k as f64 / x * cur - prev;
                if !next.is_finite() || next.abs() > 1e308 {
                    return Err("#NUM!".into());
                }
                prev = cur;
                cur = next;
            }
            Ok(cur)
        }
    }
}

/// Logarithmic series for K_0/K_1 (x <= 6; beyond that
/// cancellation against I_0/I_1 would eat the result).
fn bessel_k01_series(x: f64) -> Result<(f64, f64), String> {
    let t = x * x / 4.0;
    let ln_half = (x / 2.0).ln();
    let i0 = bessel_i(x, 0)?;
    let i1 = bessel_i(x, 1)?;
    // K_0 = -(ln(x/2)+gamma) I_0 + sum_{k>=1} H_k t^k/(k!^2)
    let mut term = 1.0f64;
    let mut harmonic = 0.0f64;
    let mut s0 = 0.0f64;
    for k in 1..=10_000u64 {
        let kf = k as f64;
        term *= t / (kf * kf);
        harmonic += 1.0 / kf;
        let add = harmonic * term;
        s0 += add;
        if add.abs() < 1e-18 {
            break;
        }
    }
    let k0 = -(ln_half + EULER_GAMMA) * i0 + s0;
    // K_1 = 1/x + ln(x/2) I_1
    //       - (1/2) sum_k (psi(k+1)+psi(k+2))
    //             (x/2)^{1+2k} / (k! (k+1)!)
    let mut term = x / 2.0;
    let mut harmonic = 0.0f64;
    let mut s1 = 0.0f64;
    for k in 0..=10_000u64 {
        let kf = k as f64;
        if k > 0 {
            term *= t / (kf * (kf + 1.0));
            harmonic += 1.0 / kf;
        }
        let psi_sum = 2.0 * harmonic + 1.0 / (kf + 1.0) - 2.0 * EULER_GAMMA;
        let add = psi_sum * term;
        s1 += add;
        if k > 0 && add.abs() < 1e-18 {
            break;
        }
    }
    let k1 = 1.0 / x + ln_half * i1 - 0.5 * s1;
    Ok((k0, k1))
}

/// K_0/K_1 by the Hankel asymptotic series (x > 6):
/// sqrt(pi/(2x)) e^-x * sum u_k, u as in `hankel_pq`
/// without alternation, optimally truncated.
fn bessel_k01_asymptotic(x: f64) -> (f64, f64) {
    let amp = (std::f64::consts::PI / (2.0 * x)).sqrt() * (-x).exp();
    let k = |n: f64| {
        let mut sum = 1.0;
        let mut u = 1.0f64;
        let mut prev = f64::INFINITY;
        for step in 1..=200u64 {
            let kf = step as f64;
            u *= (4.0 * n * n - (2.0 * kf - 1.0).powi(2)) / (8.0 * kf * x);
            if u.abs() >= prev {
                break;
            }
            prev = u.abs();
            sum += u;
            if u.abs() < 1e-19 {
                break;
            }
        }
        amp * sum
    };
    (k(0.0), k(1.0))
}

/// K_n(x) for x > 0: seed pair plus forward recurrence
/// (stable for K). Overflow is `#NUM!`; underflow at
/// large x is an honest 0.
fn bessel_k(x: f64, n: u64) -> Result<f64, String> {
    if n > MAX_STEPS {
        return Err("#NUM!".into());
    }
    let (k0, k1) = if x <= 6.0 {
        bessel_k01_series(x)?
    } else {
        bessel_k01_asymptotic(x)
    };
    match n {
        0 => Ok(k0),
        1 => Ok(k1),
        _ => {
            let (mut prev, mut cur) = (k0, k1);
            for step in 1..n {
                let next = prev + 2.0 * step as f64 / x * cur;
                if !next.is_finite() || next.abs() > 1e308 {
                    return Err("#NUM!".into());
                }
                prev = cur;
                cur = next;
            }
            Ok(cur)
        }
    }
}

fn bessel(name: &str, values: &[CellValue]) -> R {
    arity(values, 2)?;
    let x = num(&values[0])?;
    let order = num(&values[1])?.trunc();
    if order < 0.0 {
        return Err("#NUM!".into());
    }
    // Orders past u64 range still take the log-space /
    // refusal paths inside each family via a saturated cap.
    let n = if order > 9.0e18 {
        u64::MAX
    } else {
        order as u64
    };
    match name {
        "BESSELJ" | "BESSELI" => {
            if x == 0.0 {
                return finite(if n == 0 { 1.0 } else { 0.0 });
            }
            let sign = if x < 0.0 && n % 2 == 1 { -1.0 } else { 1.0 };
            let v = if name == "BESSELJ" {
                bessel_j(x.abs(), n)?
            } else {
                bessel_i(x.abs(), n)?
            };
            finite(sign * v)
        }
        "BESSELY" => {
            if x <= 0.0 {
                return Err("#NUM!".into());
            }
            finite(bessel_y(x, n)?)
        }
        _ => {
            // BESSELK
            if x <= 0.0 {
                return Err("#NUM!".into());
            }
            finite(bessel_k(x, n)?)
        }
    }
}

fn bit_operand(v: &CellValue) -> Result<u64, String> {
    let n = num(v)?.trunc();
    if n < 0.0 || n > BIT_MAX as f64 {
        return Err("#NUM!".into());
    }
    Ok(n as u64)
}

fn bit_shift(name: &str, values: &[CellValue]) -> R {
    arity(values, 2)?;
    let number = bit_operand(&values[0])?;
    let shift = num(&values[1])?.trunc();
    // Effective left-shift amount (negative = right).
    let left = if name == "BITLSHIFT" { shift } else { -shift };
    if left >= 0.0 {
        if number == 0 {
            return finite(0.0);
        }
        if left >= 49.0 {
            return Err("#NUM!".into());
        }
        let result = (number as u128) << (left as u32);
        if result > BIT_MAX as u128 {
            return Err("#NUM!".into());
        }
        finite(result as f64)
    } else {
        let right = -left;
        if right >= 49.0 {
            return finite(0.0);
        }
        finite((number >> (right as u32)) as f64)
    }
}

/// Evaluate one engineering-family call. `name` is the
/// upper-case function name; `values` are the evaluated
/// arguments (missing `(,,)` arguments never reach here —
/// the caller refuses them as `#VALUE!`).
pub fn eval_eng_family(name: &str, values: &[CellValue]) -> R {
    match name {
        "BESSELI" | "BESSELJ" | "BESSELK" | "BESSELY" => bessel(name, values),
        "BITAND" | "BITOR" | "BITXOR" => {
            arity(values, 2)?;
            let a = bit_operand(&values[0])?;
            let b = bit_operand(&values[1])?;
            let result = match name {
                "BITAND" => a & b,
                "BITOR" => a | b,
                _ => a ^ b,
            };
            finite(result as f64)
        }
        "BITLSHIFT" | "BITRSHIFT" => bit_shift(name, values),
        _ => Err("#NAME?".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(name: &str, a: f64, b: f64) -> Result<f64, String> {
        match eval_eng_family(name, &[CellValue::Number(a), CellValue::Number(b)])? {
            CellValue::Number(n) => Ok(n),
            other => Err(format!("{other:?}")),
        }
    }

    fn close(name: &str, a: f64, b: f64, want: f64, tol: f64) {
        let got = eval(name, a, b).unwrap_or_else(|e| panic!("{name}({a},{b}) = {e}"));
        assert!(
            (got - want).abs() <= tol,
            "{name}({a},{b}) = {got}, want {want} (tol {tol})"
        );
    }

    #[test]
    fn microsoft_documented_examples() {
        // BESSELI(1.5,1), BESSELJ(1.9,2), BESSELK(1.5,1),
        // BESSELY(2.5,1) from Microsoft's function pages.
        close("BESSELI", 1.5, 1.0, 0.981_666_428, 1e-9);
        close("BESSELJ", 1.9, 2.0, 0.329_925_727_692_387, 1e-12);
        close("BESSELK", 1.5, 1.0, 0.277_387_800_456_844, 1e-12);
        close("BESSELY", 2.5, 1.0, 0.145_918_138, 1e-9);
        // BITAND(1,5), BITOR(23,10), BITXOR(5,3),
        // BITLSHIFT(4,2), BITRSHIFT(13,2).
        close("BITAND", 1.0, 5.0, 1.0, 0.0);
        close("BITOR", 23.0, 10.0, 31.0, 0.0);
        close("BITXOR", 5.0, 3.0, 6.0, 0.0);
        close("BITLSHIFT", 4.0, 2.0, 16.0, 0.0);
        close("BITRSHIFT", 13.0, 2.0, 3.0, 0.0);
    }

    #[test]
    fn known_values_across_regimes() {
        // Series regime (x = 1).
        close("BESSELJ", 1.0, 0.0, 0.765_197_686_557_966_6, 1e-13);
        close("BESSELJ", 1.0, 1.0, 0.440_050_585_744_933_5, 1e-13);
        close("BESSELY", 1.0, 0.0, 0.088_256_964_215_676_96, 1e-12);
        close("BESSELY", 1.0, 1.0, -0.781_212_821_300_288_7, 1e-12);
        close("BESSELI", 1.0, 0.0, 1.266_065_877_752_008_4, 1e-13);
        close("BESSELI", 1.0, 1.0, 0.565_159_103_992_485, 1e-13);
        close("BESSELK", 1.0, 0.0, 0.421_024_438_240_708_33, 1e-12);
        close("BESSELK", 1.0, 1.0, 0.601_907_230_197_234_6, 1e-12);
        // Recurrence regime (higher orders).
        close("BESSELJ", 5.0, 3.0, 0.364_831_230_613_667_1, 1e-12);
        close("BESSELY", 5.0, 3.0, 0.146_267_162_693_192_76, 1e-11);
        close("BESSELI", 5.0, 3.0, 10.331_150_169_151_138, 1e-10);
        close("BESSELK", 5.0, 3.0, 0.008_291_768_415_230_933, 1e-13);
        // Asymptotic regime (x = 20).
        close("BESSELJ", 20.0, 0.0, 0.167_024_664_340_583_66, 1e-12);
        close("BESSELY", 20.0, 0.0, 0.062_640_596_809_383_83, 1e-11);
        close("BESSELK", 20.0, 0.0, 5.741_237_815_336_524e-10, 1e-20);
        close("BESSELI", 20.0, 0.0, 4.355_828_255_955_353_5e7, 1e-1);
    }

    #[test]
    fn wronskian_and_recurrence_identities() {
        // J_{n+1} Y_n - J_n Y_{n+1} = 2/(pi x).
        for (x, n) in [(0.5, 0.0), (3.0, 2.0), (12.0, 5.0), (40.0, 1.0)] {
            let w = eval("BESSELJ", x, n + 1.0).unwrap() * eval("BESSELY", x, n).unwrap()
                - eval("BESSELJ", x, n).unwrap() * eval("BESSELY", x, n + 1.0).unwrap();
            let want = 2.0 / (std::f64::consts::PI * x);
            assert!((w - want).abs() < 1e-11, "x={x} n={n}: {w} vs {want}");
        }
        // I_{n-1} - I_{n+1} = 2n/x I_n; K_{n+1} - K_{n-1}
        // = 2n/x K_n.
        for (x, n) in [(2.0, 3.0), (9.0, 1.0)] {
            let lhs = eval("BESSELI", x, n - 1.0).unwrap() - eval("BESSELI", x, n + 1.0).unwrap();
            let rhs = 2.0 * n / x * eval("BESSELI", x, n).unwrap();
            assert!((lhs - rhs).abs() < 1e-9 * rhs.abs().max(1.0));
            let lhs = eval("BESSELK", x, n + 1.0).unwrap() - eval("BESSELK", x, n - 1.0).unwrap();
            let rhs = 2.0 * n / x * eval("BESSELK", x, n).unwrap();
            assert!((lhs - rhs).abs() < 1e-11 * rhs.abs().max(1.0));
        }
    }

    #[test]
    fn domains_truncation_and_parity() {
        // Order truncates; negative order refuses.
        close("BESSELJ", 1.9, 2.9, 0.329_925_727_692_387, 1e-12);
        assert_eq!(eval("BESSELJ", 1.0, -1.0), Err("#NUM!".into()));
        // K/Y non-positive x refuse; J/I take parity sign.
        assert_eq!(eval("BESSELK", 0.0, 0.0), Err("#NUM!".into()));
        assert_eq!(eval("BESSELY", -1.0, 0.0), Err("#NUM!".into()));
        close("BESSELJ", -1.0, 1.0, -0.440_050_585_744_933_5, 1e-13);
        close("BESSELJ", -1.0, 2.0, 0.114_903_484_931_900_48, 1e-13);
        close("BESSELI", -1.0, 1.0, -0.565_159_103_992_485, 1e-13);
        // Zero argument.
        close("BESSELJ", 0.0, 0.0, 1.0, 0.0);
        close("BESSELJ", 0.0, 3.0, 0.0, 0.0);
        close("BESSELI", 0.0, 0.0, 1.0, 0.0);
        // Overflow refuses, underflow is 0.
        assert_eq!(eval("BESSELI", 1000.0, 0.0), Err("#NUM!".into()));
        close("BESSELK", 1000.0, 0.0, 0.0, 0.0);
        close("BESSELJ", 1.0, 1.0e9, 0.0, 0.0);
        // Arity.
        assert_eq!(
            eval_eng_family("BESSELJ", &[CellValue::Number(1.0)]),
            Err("#VALUE!".into())
        );
    }

    #[test]
    fn bitwise_bounds_and_shifts() {
        // Truncation of operands and shift counts.
        close("BITAND", 5.9, 3.9, 1.0, 0.0);
        close("BITLSHIFT", 4.0, 2.9, 16.0, 0.0);
        // Ceiling 2^48-1.
        close(
            "BITOR",
            281_474_976_710_655.0,
            0.0,
            281_474_976_710_655.0,
            0.0,
        );
        assert_eq!(
            eval("BITAND", 281_474_976_710_656.0, 1.0),
            Err("#NUM!".into())
        );
        assert_eq!(eval("BITAND", -1.0, 1.0), Err("#NUM!".into()));
        // Negative shift reverses direction.
        close("BITLSHIFT", 13.0, -2.0, 3.0, 0.0);
        close("BITRSHIFT", 4.0, -2.0, 16.0, 0.0);
        // Left shift past the ceiling refuses; right shift
        // past the width is 0; shifting 0 stays 0.
        assert_eq!(eval("BITLSHIFT", 1.0, 48.0), Err("#NUM!".into()));
        close("BITLSHIFT", 1.0, 47.0, 140_737_488_355_328.0, 0.0);
        close("BITRSHIFT", 281_474_976_710_655.0, 100.0, 0.0, 0.0);
        close("BITLSHIFT", 0.0, 100.0, 0.0, 0.0);
        assert_eq!(eval("BITRSHIFT", 1.0, -48.0), Err("#NUM!".into()));
    }
}
