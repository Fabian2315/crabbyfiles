//! Excel probability-distribution functions (chief lane 4,
//! 2026-12-22 23:11 EST): the modern (2010+) names
//! `NORM.DIST`/`NORM.S.DIST`/`NORM.INV`/`NORM.S.INV`,
//! `LOGNORM.DIST`/`LOGNORM.INV`, `EXPON.DIST`,
//! `WEIBULL.DIST`, `BINOM.DIST`/`BINOM.INV`/
//! `BINOM.DIST.RANGE`, `POISSON.DIST`, `HYPGEOM.DIST`,
//! `NEGBINOM.DIST`, `GAMMA.DIST`/`GAMMA.INV`/
//! `GAMMALN.PRECISE`, `BETA.DIST`/`BETA.INV`,
//! `CHISQ.DIST`/`CHISQ.DIST.RT`/`CHISQ.INV`/
//! `CHISQ.INV.RT`, `F.DIST`/`F.DIST.RT`/`F.INV`/
//! `F.INV.RT`, `T.DIST`/`T.DIST.2T`/`T.DIST.RT`/`T.INV`/
//! `T.INV.2T`, `CONFIDENCE.NORM`/`CONFIDENCE.T`,
//! `ERF.PRECISE`/`ERFC.PRECISE`, plus the legacy
//! compatibility names (`NORMDIST`, `NORMSDIST`,
//! `NORMINV`, `NORMSINV`, `LOGNORMDIST`, `EXPONDIST`,
//! `WEIBULL`, `BINOMDIST`, `CRITBINOM`, `POISSON`,
//! `HYPGEOMDIST`, `NEGBINOMDIST`, `GAMMADIST`,
//! `GAMMAINV`, `GAMMALN`, `BETADIST`, `BETAINV`,
//! `CHIDIST`, `CHIINV`, `FDIST`, `FINV`, `TDIST`, `TINV`,
//! `CONFIDENCE`, `ERF`, `ERFC`), plus the hypothesis-test
//! family (`T.TEST`/`TTEST`, `F.TEST`/`FTEST`,
//! `CHISQ.TEST`/`CHITEST`, `Z.TEST`/`ZTEST`; chief lane 4,
//! 2026-12-23) in [`eval_test_family`] below.
//!
//! The whole family was entirely absent (zero occurrences
//! in this crate), so statistical workbooks imported these
//! as dead names. This module is the pure value-in /
//! value-out layer (like [`crate::bond_funcs`]); `sheet.rs`
//! evaluates the arguments (keeping missing `(,,)`
//! arguments missing so arity refuses honestly) and
//! delegates here. Every name broadcasts elementwise over
//! array arguments via the elementwise path in `sheet.rs`.
//!
//! Numerics are pure Rust, no dependencies: Lanczos
//! log-gamma, regularized incomplete gamma (series /
//! continued fraction, tail-accurate on both sides),
//! regularized incomplete beta (continued fraction with
//! the symmetry switch), erf/erfc through the incomplete
//! gamma, the normal CDF through erfc and its inverse by
//! a rational approximation refined with Halley steps,
//! and gamma/beta/chi-square/F/t inverses by bisection
//! on the monotone CDF (never an invented value: no
//! bracket, `#NUM!`).
//!
//! Semantics follow Microsoft's documented contract:
//! count / degrees-of-freedom arguments truncate toward
//! zero, cumulative flags are logical, and out-of-domain
//! arguments (non-positive scale, probability outside
//! the open unit interval for inverses, negative `x`
//! where the support starts at zero, impossible
//! hypergeometric counts) refuse `#NUM!` rather than
//! returning a plausible wrong number.
//!
//! Honest limits: `HYPGEOM.DIST` cumulative sums the pmf
//! recurrence and refuses `#NUM!` past a bounded number
//! of terms (documented in GAPS.md) instead of running
//! unbounded on a hostile population; extreme-tail
//! probabilities underflow to 0 exactly as f64 dictates;
//! Excel/LibreOffice recalculation of edge semantics is
//! unverified (testing backlog); no GUI function-picker
//! entry.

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

fn finite(x: f64) -> R {
    if x.is_finite() {
        Ok(CellValue::Number(x))
    } else {
        Err("#NUM!".into())
    }
}

fn num_err<T>() -> Result<T, String> {
    Err("#NUM!".into())
}

/// Truncated count argument (Excel truncates counts and
/// degrees of freedom toward zero).
fn count(v: &CellValue) -> Result<i64, String> {
    let n = num(v)?.trunc();
    if n.abs() > 9.0e15 {
        return num_err();
    }
    Ok(n as i64)
}

fn cumulative(v: &CellValue) -> Result<bool, String> {
    v.truthy()
}

// ----------------------------------------------------------------
// Special functions
// ----------------------------------------------------------------

/// Lanczos log-gamma (g = 7, 9 coefficients), reflection
/// for x < 0.5. Accurate to ~1e-15 relative on x > 0.
fn ln_gamma(x: f64) -> f64 {
    const C: [f64; 9] = [
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7,
    ];
    if x < 0.5 {
        // Reflection: Gamma(x) Gamma(1-x) = pi / sin(pi x).
        let s = (std::f64::consts::PI * x).sin();
        (std::f64::consts::PI / s).ln() - ln_gamma(1.0 - x)
    } else {
        let x = x - 1.0;
        let mut acc = C[0];
        for (i, c) in C.iter().enumerate().skip(1) {
            acc += c / (x + i as f64);
        }
        let t = x + 7.5;
        0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + acc.ln()
    }
}

const EPS: f64 = 3.0e-16;
const FPMIN: f64 = 1.0e-300;
const ITMAX: usize = 100_000;

/// Regularized lower incomplete gamma P(a, x), series
/// form (used where x < a + 1, where it converges fast
/// and the complement is not tiny).
fn gamma_p_series(a: f64, x: f64) -> f64 {
    let mut ap = a;
    let mut sum = 1.0 / a;
    let mut del = sum;
    for _ in 0..ITMAX {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if del.abs() < sum.abs() * EPS {
            break;
        }
    }
    sum * (-x + a * x.ln() - ln_gamma(a)).exp()
}

/// Regularized upper incomplete gamma Q(a, x), continued
/// fraction (used where x >= a + 1, tail-accurate).
fn gamma_q_cf(a: f64, x: f64) -> f64 {
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / FPMIN;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..ITMAX {
        let an = -(i as f64) * (i as f64 - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = b + an / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < EPS {
            break;
        }
    }
    (-x + a * x.ln() - ln_gamma(a)).exp() * h
}

/// P(a, x) for a > 0, x >= 0.
fn gamma_p(a: f64, x: f64) -> f64 {
    if x == 0.0 {
        0.0
    } else if x < a + 1.0 {
        gamma_p_series(a, x)
    } else {
        1.0 - gamma_q_cf(a, x)
    }
}

/// Q(a, x) = 1 - P(a, x), computed on the accurate side.
fn gamma_q(a: f64, x: f64) -> f64 {
    if x == 0.0 {
        1.0
    } else if x < a + 1.0 {
        1.0 - gamma_p_series(a, x)
    } else {
        gamma_q_cf(a, x)
    }
}

/// Continued fraction for the incomplete beta function.
fn beta_cf(a: f64, b: f64, x: f64) -> f64 {
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..ITMAX {
        let m = m as f64;
        let m2 = 2.0 * m;
        let mut aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < EPS {
            break;
        }
    }
    h
}

/// Regularized incomplete beta I_x(a, b), a,b > 0,
/// 0 <= x <= 1.
fn beta_inc(a: f64, b: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let bt = (ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln()).exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        bt * beta_cf(a, b, x) / a
    } else {
        1.0 - bt * beta_cf(b, a, 1.0 - x) / b
    }
}

fn erf(x: f64) -> f64 {
    if x < 0.0 {
        -gamma_p(0.5, x * x)
    } else {
        gamma_p(0.5, x * x)
    }
}

fn erfc(x: f64) -> f64 {
    if x < 0.0 {
        2.0 - gamma_q(0.5, x * x)
    } else {
        gamma_q(0.5, x * x)
    }
}

fn norm_pdf(z: f64) -> f64 {
    (-0.5 * z * z).exp() / (2.0 * std::f64::consts::PI).sqrt()
}

fn norm_cdf(z: f64) -> f64 {
    0.5 * erfc(-z / std::f64::consts::SQRT_2)
}

/// Inverse standard normal CDF for 0 < p < 1: Acklam's
/// rational approximation refined by two Halley steps
/// against our own CDF, so NORM.S.INV inverts
/// NORM.S.DIST to machine precision.
fn norm_inv(p: f64) -> f64 {
    const A: [f64; 6] = [
        -3.969683028665376e+01,
        2.209460984245205e+02,
        -2.759285984469534e+02,
        1.383577518672690e+02,
        -3.066479806614716e+01,
        2.506628277459239e+00,
    ];
    const B: [f64; 5] = [
        -5.447609879822406e+01,
        1.615858368580409e+02,
        -1.556989798598866e+02,
        6.680131188771972e+01,
        -1.328068155288572e+01,
    ];
    const C: [f64; 6] = [
        -7.784894002430293e-03,
        -3.223964580411365e-01,
        -2.400758277161838e+00,
        -2.549732539343734e+00,
        4.374664141464968e+00,
        2.938163982698783e+00,
    ];
    const D: [f64; 4] = [
        7.784695709041462e-03,
        3.224671290700398e-01,
        2.445134137142996e+00,
        3.754408661907416e+00,
    ];
    const P_LOW: f64 = 0.02425;
    let mut z = if p < P_LOW {
        let q = (-2.0 * p.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p <= 1.0 - P_LOW {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (1.0 - p).ln()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    };
    for _ in 0..2 {
        let e = norm_cdf(z) - p;
        let pdf = norm_pdf(z);
        if pdf == 0.0 {
            break;
        }
        // Halley step for Phi(z) = p.
        let u = e / pdf;
        z -= u / (1.0 + 0.5 * z * u);
    }
    z
}

/// Invert a monotone increasing CDF on [lo, hi] by
/// bisection. The caller guarantees cdf(lo) <= p <=
/// cdf(hi) up to the ends; 200 iterations always reach
/// f64 resolution on any bracket we construct.
fn invert_cdf(p: f64, mut lo: f64, mut hi: f64, cdf: impl Fn(f64) -> f64) -> f64 {
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if mid == lo || mid == hi {
            break;
        }
        if cdf(mid) < p {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    0.5 * (lo + hi)
}

/// Gamma quantile: smallest x with P(alpha, x/beta) >= p,
/// for 0 < p < 1. Bracket expands from the mean.
fn gamma_inv(p: f64, alpha: f64, beta: f64) -> f64 {
    let mut hi = (alpha * beta).max(beta);
    while gamma_p(alpha, hi / beta) < p {
        hi *= 2.0;
        if !hi.is_finite() {
            return f64::INFINITY;
        }
    }
    invert_cdf(p, 0.0, hi, |x| gamma_p(alpha, x / beta))
}

/// Beta quantile on the unit interval.
fn beta_inv(p: f64, a: f64, b: f64) -> f64 {
    invert_cdf(p, 0.0, 1.0, |x| beta_inc(a, b, x))
}

fn ln_comb(n: f64, k: f64) -> f64 {
    ln_gamma(n + 1.0) - ln_gamma(k + 1.0) - ln_gamma(n - k + 1.0)
}

// ----------------------------------------------------------------
// Family evaluation
// ----------------------------------------------------------------

fn prob_open(p: f64) -> Result<f64, String> {
    if p > 0.0 && p < 1.0 {
        Ok(p)
    } else {
        num_err()
    }
}

fn df(v: &CellValue) -> Result<f64, String> {
    let d = count(v)?;
    if d < 1 {
        return num_err();
    }
    Ok(d as f64)
}

fn binom_pmf(k: i64, n: i64, p: f64) -> f64 {
    if p == 0.0 {
        return if k == 0 { 1.0 } else { 0.0 };
    }
    if p == 1.0 {
        return if k == n { 1.0 } else { 0.0 };
    }
    (ln_comb(n as f64, k as f64) + k as f64 * p.ln() + (n - k) as f64 * (1.0 - p).ln()).exp()
}

fn binom_cdf(k: i64, n: i64, p: f64) -> f64 {
    if k < 0 {
        return 0.0;
    }
    if k >= n {
        return 1.0;
    }
    if p == 0.0 {
        return 1.0;
    }
    if p == 1.0 {
        return 0.0;
    }
    // P(X <= k) = I_{1-p}(n-k, k+1).
    beta_inc((n - k) as f64, (k + 1) as f64, 1.0 - p)
}

fn check_binom(k: i64, n: i64, p: f64) -> Result<(), String> {
    if n < 0 || k < 0 || k > n || !(0.0..=1.0).contains(&p) {
        num_err()
    } else {
        Ok(())
    }
}

pub fn eval_dist_family(name: &str, values: &[CellValue]) -> R {
    match name {
        "NORM.DIST" | "NORMDIST" => {
            arity(values, 4, 4)?;
            let (x, mean, sd) = (num(&values[0])?, num(&values[1])?, num(&values[2])?);
            if sd <= 0.0 {
                return num_err();
            }
            let z = (x - mean) / sd;
            finite(if cumulative(&values[3])? {
                norm_cdf(z)
            } else {
                norm_pdf(z) / sd
            })
        }
        "NORM.S.DIST" => {
            arity(values, 2, 2)?;
            let z = num(&values[0])?;
            finite(if cumulative(&values[1])? {
                norm_cdf(z)
            } else {
                norm_pdf(z)
            })
        }
        "NORMSDIST" => {
            arity(values, 1, 1)?;
            finite(norm_cdf(num(&values[0])?))
        }
        "NORM.INV" | "NORMINV" => {
            arity(values, 3, 3)?;
            let p = prob_open(num(&values[0])?)?;
            let (mean, sd) = (num(&values[1])?, num(&values[2])?);
            if sd <= 0.0 {
                return num_err();
            }
            finite(mean + sd * norm_inv(p))
        }
        "NORM.S.INV" | "NORMSINV" => {
            arity(values, 1, 1)?;
            finite(norm_inv(prob_open(num(&values[0])?)?))
        }
        "LOGNORM.DIST" => {
            arity(values, 4, 4)?;
            let (x, mean, sd) = (num(&values[0])?, num(&values[1])?, num(&values[2])?);
            if x <= 0.0 || sd <= 0.0 {
                return num_err();
            }
            let z = (x.ln() - mean) / sd;
            finite(if cumulative(&values[3])? {
                norm_cdf(z)
            } else {
                norm_pdf(z) / (x * sd)
            })
        }
        "LOGNORMDIST" => {
            arity(values, 3, 3)?;
            let (x, mean, sd) = (num(&values[0])?, num(&values[1])?, num(&values[2])?);
            if x <= 0.0 || sd <= 0.0 {
                return num_err();
            }
            finite(norm_cdf((x.ln() - mean) / sd))
        }
        "LOGNORM.INV" => {
            arity(values, 3, 3)?;
            let p = prob_open(num(&values[0])?)?;
            let (mean, sd) = (num(&values[1])?, num(&values[2])?);
            if sd <= 0.0 {
                return num_err();
            }
            finite((mean + sd * norm_inv(p)).exp())
        }
        "EXPON.DIST" | "EXPONDIST" => {
            arity(values, 3, 3)?;
            let (x, lambda) = (num(&values[0])?, num(&values[1])?);
            if x < 0.0 || lambda <= 0.0 {
                return num_err();
            }
            finite(if cumulative(&values[2])? {
                -(-lambda * x).exp_m1()
            } else {
                lambda * (-lambda * x).exp()
            })
        }
        "WEIBULL.DIST" | "WEIBULL" => {
            arity(values, 4, 4)?;
            let (x, alpha, beta) = (num(&values[0])?, num(&values[1])?, num(&values[2])?);
            if x < 0.0 || alpha <= 0.0 || beta <= 0.0 {
                return num_err();
            }
            if cumulative(&values[3])? {
                finite(-(-(x / beta).powf(alpha)).exp_m1())
            } else if x == 0.0 {
                // pdf(0): 0 for alpha > 1, 1/beta for
                // alpha = 1, unbounded for alpha < 1.
                if alpha > 1.0 {
                    finite(0.0)
                } else if alpha == 1.0 {
                    finite(1.0 / beta)
                } else {
                    num_err()
                }
            } else {
                finite(
                    (alpha / beta) * (x / beta).powf(alpha - 1.0) * (-(x / beta).powf(alpha)).exp(),
                )
            }
        }
        "BINOM.DIST" | "BINOMDIST" => {
            arity(values, 4, 4)?;
            let (k, n, p) = (count(&values[0])?, count(&values[1])?, num(&values[2])?);
            check_binom(k, n, p)?;
            finite(if cumulative(&values[3])? {
                binom_cdf(k, n, p)
            } else {
                binom_pmf(k, n, p)
            })
        }
        "BINOM.DIST.RANGE" => {
            arity(values, 3, 4)?;
            let (n, p, k1) = (count(&values[0])?, num(&values[1])?, count(&values[2])?);
            let k2 = match values.get(3) {
                Some(v) => count(v)?,
                None => k1,
            };
            check_binom(k1, n, p)?;
            if k2 < k1 || k2 > n {
                return num_err();
            }
            finite(binom_cdf(k2, n, p) - binom_cdf(k1 - 1, n, p))
        }
        "BINOM.INV" | "CRITBINOM" => {
            arity(values, 3, 3)?;
            let (n, p, alpha) = (count(&values[0])?, num(&values[1])?, num(&values[2])?);
            if n < 0 || !(0.0..=1.0).contains(&p) || !(0.0..=1.0).contains(&alpha) {
                return num_err();
            }
            // Smallest k in [0, n] with CDF(k) >= alpha;
            // CDF(n) = 1 always brackets it.
            let (mut lo, mut hi) = (0i64, n);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if binom_cdf(mid, n, p) >= alpha {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            finite(lo as f64)
        }
        "POISSON.DIST" | "POISSON" => {
            arity(values, 3, 3)?;
            let (k, mean) = (count(&values[0])?, num(&values[1])?);
            if k < 0 || mean < 0.0 {
                return num_err();
            }
            if cumulative(&values[2])? {
                // P(X <= k) = Q(k+1, mean).
                finite(gamma_q(k as f64 + 1.0, mean))
            } else if mean == 0.0 {
                finite(if k == 0 { 1.0 } else { 0.0 })
            } else {
                finite((-mean + k as f64 * mean.ln() - ln_gamma(k as f64 + 1.0)).exp())
            }
        }
        "HYPGEOM.DIST" | "HYPGEOMDIST" => {
            let modern = name == "HYPGEOM.DIST";
            arity(
                values,
                if modern { 5 } else { 4 },
                if modern { 5 } else { 4 },
            )?;
            let k = count(&values[0])?;
            let draws = count(&values[1])?;
            let successes = count(&values[2])?;
            let population = count(&values[3])?;
            if population <= 0
                || successes < 0
                || successes > population
                || draws < 0
                || draws > population
                || k < 0
                || k > draws.min(successes)
                || k < (draws - (population - successes)).max(0)
            {
                return num_err();
            }
            let pmf = |j: i64| -> f64 {
                (ln_comb(successes as f64, j as f64)
                    + ln_comb((population - successes) as f64, (draws - j) as f64)
                    - ln_comb(population as f64, draws as f64))
                .exp()
            };
            if modern && cumulative(&values[4])? {
                let lo = (draws - (population - successes)).max(0);
                // Bounded recurrence sum; a hostile
                // population refuses instead of running
                // unbounded (honest gap, GAPS.md).
                if k - lo > 2_000_000 {
                    return num_err();
                }
                // Recurrence from the lower support end so
                // each term is one multiply.
                let mut term = pmf(lo);
                let mut sum = term;
                let mut j = lo;
                while j < k {
                    // pmf(j+1)/pmf(j) =
                    // ((S-j)(n-j)) / ((j+1)(N-S-n+j+1))
                    let ratio = ((successes - j) as f64 * (draws - j) as f64)
                        / ((j + 1) as f64 * (population - successes - draws + j + 1) as f64);
                    term *= ratio;
                    sum += term;
                    j += 1;
                }
                finite(sum.min(1.0))
            } else {
                finite(pmf(k))
            }
        }
        "NEGBINOM.DIST" | "NEGBINOMDIST" => {
            let modern = name == "NEGBINOM.DIST";
            arity(
                values,
                if modern { 4 } else { 3 },
                if modern { 4 } else { 3 },
            )?;
            let (k, r, p) = (count(&values[0])?, count(&values[1])?, num(&values[2])?);
            if k < 0 || r < 1 || p <= 0.0 || p > 1.0 {
                return num_err();
            }
            if modern && cumulative(&values[3])? {
                // P(X <= k) = I_p(r, k+1).
                finite(beta_inc(r as f64, k as f64 + 1.0, p))
            } else if p == 1.0 {
                finite(if k == 0 { 1.0 } else { 0.0 })
            } else {
                finite(
                    (ln_comb((k + r - 1) as f64, k as f64)
                        + r as f64 * p.ln()
                        + k as f64 * (1.0 - p).ln())
                    .exp(),
                )
            }
        }
        "GAMMA.DIST" | "GAMMADIST" => {
            arity(values, 4, 4)?;
            let (x, alpha, beta) = (num(&values[0])?, num(&values[1])?, num(&values[2])?);
            if x < 0.0 || alpha <= 0.0 || beta <= 0.0 {
                return num_err();
            }
            if cumulative(&values[3])? {
                finite(gamma_p(alpha, x / beta))
            } else if x == 0.0 {
                if alpha > 1.0 {
                    finite(0.0)
                } else if alpha == 1.0 {
                    finite(1.0 / beta)
                } else {
                    num_err()
                }
            } else {
                finite(
                    ((alpha - 1.0) * x.ln() - x / beta - ln_gamma(alpha) - alpha * beta.ln()).exp(),
                )
            }
        }
        "GAMMA.INV" | "GAMMAINV" => {
            arity(values, 3, 3)?;
            let p = prob_open(num(&values[0])?)?;
            let (alpha, beta) = (num(&values[1])?, num(&values[2])?);
            if alpha <= 0.0 || beta <= 0.0 {
                return num_err();
            }
            finite(gamma_inv(p, alpha, beta))
        }
        "GAMMALN" | "GAMMALN.PRECISE" => {
            arity(values, 1, 1)?;
            let x = num(&values[0])?;
            if x <= 0.0 {
                return num_err();
            }
            finite(ln_gamma(x))
        }
        "BETA.DIST" | "BETADIST" => {
            let modern = name == "BETA.DIST";
            arity(values, if modern { 4 } else { 3 }, 6)?;
            let x = num(&values[0])?;
            let (alpha, beta) = (num(&values[1])?, num(&values[2])?);
            let (cum, rest) = if modern {
                (cumulative(&values[3])?, &values[4..])
            } else {
                (true, &values[3..])
            };
            let a = match rest.first() {
                Some(v) => num(v)?,
                None => 0.0,
            };
            let b = match rest.get(1) {
                Some(v) => num(v)?,
                None => 1.0,
            };
            if alpha <= 0.0 || beta <= 0.0 || a == b || x < a.min(b) || x > a.max(b) {
                return num_err();
            }
            let y = (x - a) / (b - a);
            if cum {
                finite(beta_inc(alpha, beta, y))
            } else if y == 0.0 || y == 1.0 {
                // Endpoint density: finite only when the
                // corresponding shape is >= 1.
                let shape = if y == 0.0 { alpha } else { beta };
                if shape > 1.0 {
                    finite(0.0)
                } else if shape == 1.0 {
                    finite(
                        (ln_gamma(alpha + beta) - ln_gamma(alpha) - ln_gamma(beta)).exp()
                            / (b - a).abs(),
                    )
                } else {
                    num_err()
                }
            } else {
                finite(
                    (ln_gamma(alpha + beta) - ln_gamma(alpha) - ln_gamma(beta)
                        + (alpha - 1.0) * y.ln()
                        + (beta - 1.0) * (1.0 - y).ln())
                    .exp()
                        / (b - a).abs(),
                )
            }
        }
        "BETA.INV" | "BETAINV" => {
            arity(values, 3, 5)?;
            let p = prob_open(num(&values[0])?)?;
            let (alpha, beta) = (num(&values[1])?, num(&values[2])?);
            let a = match values.get(3) {
                Some(v) => num(v)?,
                None => 0.0,
            };
            let b = match values.get(4) {
                Some(v) => num(v)?,
                None => 1.0,
            };
            if alpha <= 0.0 || beta <= 0.0 || a == b {
                return num_err();
            }
            finite(a + (b - a) * beta_inv(p, alpha, beta))
        }
        "CHISQ.DIST" => {
            arity(values, 3, 3)?;
            let (x, d) = (num(&values[0])?, df(&values[1])?);
            if x < 0.0 {
                return num_err();
            }
            if cumulative(&values[2])? {
                finite(gamma_p(d / 2.0, x / 2.0))
            } else if x == 0.0 {
                if d > 2.0 {
                    finite(0.0)
                } else if d == 2.0 {
                    finite(0.5)
                } else {
                    num_err()
                }
            } else {
                finite(
                    ((d / 2.0 - 1.0) * x.ln()
                        - x / 2.0
                        - ln_gamma(d / 2.0)
                        - (d / 2.0) * 2.0f64.ln())
                    .exp(),
                )
            }
        }
        "CHISQ.DIST.RT" | "CHIDIST" => {
            arity(values, 2, 2)?;
            let (x, d) = (num(&values[0])?, df(&values[1])?);
            if x < 0.0 {
                return num_err();
            }
            finite(gamma_q(d / 2.0, x / 2.0))
        }
        "CHISQ.INV" => {
            arity(values, 2, 2)?;
            let p = prob_open(num(&values[0])?)?;
            finite(gamma_inv(p, df(&values[1])? / 2.0, 2.0))
        }
        "CHISQ.INV.RT" | "CHIINV" => {
            arity(values, 2, 2)?;
            let p = prob_open(num(&values[0])?)?;
            finite(gamma_inv(1.0 - p, df(&values[1])? / 2.0, 2.0))
        }
        "F.DIST" => {
            arity(values, 4, 4)?;
            let (x, d1, d2) = (num(&values[0])?, df(&values[1])?, df(&values[2])?);
            if x < 0.0 {
                return num_err();
            }
            if cumulative(&values[3])? {
                finite(beta_inc(d1 / 2.0, d2 / 2.0, d1 * x / (d1 * x + d2)))
            } else if x == 0.0 {
                if d1 > 2.0 {
                    finite(0.0)
                } else if d1 == 2.0 {
                    finite(1.0)
                } else {
                    num_err()
                }
            } else {
                finite(
                    (ln_gamma((d1 + d2) / 2.0) - ln_gamma(d1 / 2.0) - ln_gamma(d2 / 2.0)
                        + (d1 / 2.0) * (d1 / d2).ln()
                        + (d1 / 2.0 - 1.0) * x.ln()
                        - ((d1 + d2) / 2.0) * (1.0 + d1 * x / d2).ln())
                    .exp(),
                )
            }
        }
        "F.DIST.RT" | "FDIST" => {
            arity(values, 3, 3)?;
            let (x, d1, d2) = (num(&values[0])?, df(&values[1])?, df(&values[2])?);
            if x < 0.0 {
                return num_err();
            }
            // Right tail on the accurate side of the beta.
            finite(beta_inc(d2 / 2.0, d1 / 2.0, d2 / (d1 * x + d2)))
        }
        "F.INV" => {
            arity(values, 3, 3)?;
            let p = prob_open(num(&values[0])?)?;
            let (d1, d2) = (df(&values[1])?, df(&values[2])?);
            let y = beta_inv(p, d1 / 2.0, d2 / 2.0);
            finite(d2 * y / (d1 * (1.0 - y)))
        }
        "F.INV.RT" | "FINV" => {
            arity(values, 3, 3)?;
            let p = prob_open(num(&values[0])?)?;
            let (d1, d2) = (df(&values[1])?, df(&values[2])?);
            let y = beta_inv(1.0 - p, d1 / 2.0, d2 / 2.0);
            finite(d2 * y / (d1 * (1.0 - y)))
        }
        "T.DIST" => {
            arity(values, 3, 3)?;
            let (x, d) = (num(&values[0])?, df(&values[1])?);
            if cumulative(&values[2])? {
                finite(t_cdf(x, d))
            } else {
                finite(t_pdf(x, d))
            }
        }
        "T.DIST.RT" => {
            arity(values, 2, 2)?;
            let (x, d) = (num(&values[0])?, df(&values[1])?);
            finite(1.0 - t_cdf(x, d))
        }
        "T.DIST.2T" => {
            arity(values, 2, 2)?;
            let (x, d) = (num(&values[0])?, df(&values[1])?);
            if x < 0.0 {
                return num_err();
            }
            finite(2.0 * (1.0 - t_cdf(x, d)))
        }
        "TDIST" => {
            arity(values, 3, 3)?;
            let (x, d, tails) = (num(&values[0])?, df(&values[1])?, count(&values[2])?);
            if x < 0.0 || !(1..=2).contains(&tails) {
                return num_err();
            }
            finite(tails as f64 * (1.0 - t_cdf(x, d)))
        }
        "T.INV" => {
            arity(values, 2, 2)?;
            let p = prob_open(num(&values[0])?)?;
            finite(t_inv(p, df(&values[1])?))
        }
        "T.INV.2T" | "TINV" => {
            arity(values, 2, 2)?;
            let p = prob_open(num(&values[0])?)?;
            finite(t_inv(1.0 - p / 2.0, df(&values[1])?))
        }
        "CONFIDENCE.NORM" | "CONFIDENCE" => {
            arity(values, 3, 3)?;
            let (alpha, sd, size) = (num(&values[0])?, num(&values[1])?, count(&values[2])?);
            if !(0.0 < alpha && alpha < 1.0) || sd <= 0.0 || size < 1 {
                return num_err();
            }
            finite(norm_inv(1.0 - alpha / 2.0) * sd / (size as f64).sqrt())
        }
        "CONFIDENCE.T" => {
            arity(values, 3, 3)?;
            let (alpha, sd, size) = (num(&values[0])?, num(&values[1])?, count(&values[2])?);
            if !(0.0 < alpha && alpha < 1.0) || sd <= 0.0 || size < 2 {
                return num_err();
            }
            finite(t_inv(1.0 - alpha / 2.0, (size - 1) as f64) * sd / (size as f64).sqrt())
        }
        "ERF" => {
            arity(values, 1, 2)?;
            let lower = num(&values[0])?;
            match values.get(1) {
                Some(v) => finite(erf(num(v)?) - erf(lower)),
                None => finite(erf(lower)),
            }
        }
        "ERF.PRECISE" => {
            arity(values, 1, 1)?;
            finite(erf(num(&values[0])?))
        }
        "ERFC" | "ERFC.PRECISE" => {
            arity(values, 1, 1)?;
            finite(erfc(num(&values[0])?))
        }
        _ => Err("#NAME?".into()),
    }
}

fn t_pdf(x: f64, d: f64) -> f64 {
    (ln_gamma((d + 1.0) / 2.0)
        - ln_gamma(d / 2.0)
        - 0.5 * (d * std::f64::consts::PI).ln()
        - ((d + 1.0) / 2.0) * (1.0 + x * x / d).ln())
    .exp()
}

fn t_cdf(x: f64, d: f64) -> f64 {
    let ib = beta_inc(d / 2.0, 0.5, d / (d + x * x));
    if x > 0.0 {
        1.0 - 0.5 * ib
    } else if x < 0.0 {
        0.5 * ib
    } else {
        0.5
    }
}

fn t_inv(p: f64, d: f64) -> f64 {
    if p == 0.5 {
        return 0.0;
    }
    let tail = 2.0 * p.min(1.0 - p);
    let y = beta_inv(tail, d / 2.0, 0.5);
    let x = (d * (1.0 - y) / y).sqrt();
    if p < 0.5 {
        -x
    } else {
        x
    }
}

// ----------------------------------------------------------------
// Hypothesis tests (chief lane 4, 2026-12-23)
//
// `T.TEST`/`TTEST`, `F.TEST`/`FTEST`, `CHISQ.TEST`/`CHITEST`
// and `Z.TEST`/`ZTEST` were the documented remainder of the
// statistical family (GAPS.md: "hypothesis-test functions
// remain absent"), so workbooks using them imported dead
// names. `sheet.rs` evaluates the array arguments (and, for
// `CHISQ.TEST`, their grid dimensions, which fix the degrees
// of freedom) and delegates here; the tail probabilities reuse
// this module's incomplete-beta / incomplete-gamma / erfc
// numerics on the accurate side, so no new dependency and no
// cancellation in small p-values.
//
// Semantics follow Microsoft's documented contract: text,
// logical and empty cells in the arrays are ignored and errors
// propagate (as in the paired-statistics family in
// `sheet.rs`); `tails`/`type` truncate toward zero and refuse
// `#NUM!` outside 1..=2 / 1..=3; a paired test over arrays of
// different lengths is `#N/A`; too few numeric points, or a
// zero standard error (constant differences / both samples
// constant), is `#DIV/0!` rather than an invented p-value.
// One-tailed `T.TEST` is half the two-tailed probability, as
// in Excel, regardless of the sign of the statistic. The
// unequal-variance (type 3) test uses the exact Welch
// degrees of freedom (not truncated); Excel/LibreOffice
// recalculation of that corner is unverified (testing
// backlog).
// ----------------------------------------------------------------

/// Numeric points of an array argument: numbers kept (a
/// non-finite number refuses `#NUM!`), errors propagate,
/// text/logical/empty ignored.
fn numeric_points(values: &[CellValue]) -> Result<Vec<f64>, String> {
    let mut out = Vec::new();
    for v in values {
        match v {
            CellValue::Number(n) if n.is_finite() => out.push(*n),
            CellValue::Number(_) => return num_err(),
            CellValue::Error(e) => return Err(e.clone()),
            _ => {}
        }
    }
    Ok(out)
}

fn mean(xs: &[f64]) -> f64 {
    xs.iter().sum::<f64>() / xs.len() as f64
}

/// Sample variance (n - 1 denominator); caller ensures
/// at least two points.
fn sample_variance(xs: &[f64]) -> f64 {
    let m = mean(xs);
    xs.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (xs.len() - 1) as f64
}

/// Two-tailed t probability P(|T| >= |t|) on `d` degrees of
/// freedom, on the accurate (incomplete-beta) side.
fn t_two_tail(t: f64, d: f64) -> f64 {
    beta_inc(d / 2.0, 0.5, d / (d + t * t))
}

fn div_zero<T>() -> Result<T, String> {
    Err("#DIV/0!".into())
}

/// Evaluate one hypothesis-test function. `first`/`second`
/// are the flattened array arguments (`second` is `None` for
/// `Z.TEST`), `dims` carries the `(rows, cols)` of both
/// arrays for `CHISQ.TEST` (whose degrees of freedom depend
/// on the grid shape) and is ignored otherwise, and
/// `scalars` are the evaluated scalar arguments after the
/// arrays (`tails, type` for `T.TEST`; `x[, sigma]` for
/// `Z.TEST`; empty for `F.TEST`/`CHISQ.TEST`).
pub fn eval_test_family(
    name: &str,
    first: &[CellValue],
    second: Option<&[CellValue]>,
    dims: Option<((usize, usize), (usize, usize))>,
    scalars: &[CellValue],
) -> R {
    match name {
        "T.TEST" | "TTEST" => {
            arity(scalars, 2, 2)?;
            let tails = count(&scalars[0])?;
            let kind = count(&scalars[1])?;
            if !(1..=2).contains(&tails) || !(1..=3).contains(&kind) {
                return num_err();
            }
            let second = second.ok_or_else(|| "#VALUE!".to_string())?;
            let (t, d) = if kind == 1 {
                // Paired: raw lengths must agree (#N/A), then
                // pairs with a non-numeric side are ignored.
                if first.len() != second.len() {
                    return Err("#N/A".into());
                }
                let mut diffs = Vec::new();
                for (a, b) in first.iter().zip(second) {
                    if let (CellValue::Error(e), _) | (_, CellValue::Error(e)) = (a, b) {
                        return Err(e.clone());
                    }
                    match (a, b) {
                        (CellValue::Number(x), CellValue::Number(y))
                            if x.is_finite() && y.is_finite() =>
                        {
                            diffs.push(x - y)
                        }
                        (CellValue::Number(_), _) | (_, CellValue::Number(_)) => {
                            // A non-finite number on either side
                            // of a would-be pair refuses; a
                            // finite number beside text/empty is
                            // an ignored pair, handled below.
                            let bad = [a, b]
                                .iter()
                                .any(|v| matches!(v, CellValue::Number(n) if !n.is_finite()));
                            if bad {
                                return num_err();
                            }
                        }
                        _ => {}
                    }
                }
                if diffs.len() < 2 {
                    return div_zero();
                }
                let var = sample_variance(&diffs);
                if var == 0.0 {
                    return div_zero();
                }
                let t = mean(&diffs) / (var / diffs.len() as f64).sqrt();
                (t, (diffs.len() - 1) as f64)
            } else {
                let xs = numeric_points(first)?;
                let ys = numeric_points(second)?;
                if xs.len() < 2 || ys.len() < 2 {
                    return div_zero();
                }
                let (n1, n2) = (xs.len() as f64, ys.len() as f64);
                let (v1, v2) = (sample_variance(&xs), sample_variance(&ys));
                if kind == 2 {
                    // Equal variance: pooled estimate.
                    let pooled = ((n1 - 1.0) * v1 + (n2 - 1.0) * v2) / (n1 + n2 - 2.0);
                    if pooled == 0.0 {
                        return div_zero();
                    }
                    let t = (mean(&xs) - mean(&ys)) / (pooled * (1.0 / n1 + 1.0 / n2)).sqrt();
                    (t, n1 + n2 - 2.0)
                } else {
                    // Unequal variance: Welch statistic and
                    // Welch-Satterthwaite degrees of freedom.
                    let (a, b) = (v1 / n1, v2 / n2);
                    if a + b == 0.0 {
                        return div_zero();
                    }
                    let t = (mean(&xs) - mean(&ys)) / (a + b).sqrt();
                    let d = (a + b) * (a + b) / (a * a / (n1 - 1.0) + b * b / (n2 - 1.0));
                    (t, d)
                }
            };
            if !t.is_finite() || !d.is_finite() || d <= 0.0 {
                return num_err();
            }
            let p = t_two_tail(t, d);
            finite(if tails == 1 { p / 2.0 } else { p })
        }
        "F.TEST" | "FTEST" => {
            arity(scalars, 0, 0)?;
            let second = second.ok_or_else(|| "#VALUE!".to_string())?;
            let xs = numeric_points(first)?;
            let ys = numeric_points(second)?;
            if xs.len() < 2 || ys.len() < 2 {
                return div_zero();
            }
            let (v1, v2) = (sample_variance(&xs), sample_variance(&ys));
            if v1 == 0.0 && v2 == 0.0 {
                return div_zero();
            }
            if v1 == 0.0 || v2 == 0.0 {
                // F is 0 or infinite: the two-tailed
                // probability is 0.
                return finite(0.0);
            }
            let f = v1 / v2;
            let (d1, d2) = ((xs.len() - 1) as f64, (ys.len() - 1) as f64);
            // Both tails on their accurate beta side.
            let lower = beta_inc(d1 / 2.0, d2 / 2.0, d1 * f / (d1 * f + d2));
            let upper = beta_inc(d2 / 2.0, d1 / 2.0, d2 / (d1 * f + d2));
            finite((2.0 * lower.min(upper)).min(1.0))
        }
        "CHISQ.TEST" | "CHITEST" => {
            arity(scalars, 0, 0)?;
            let second = second.ok_or_else(|| "#VALUE!".to_string())?;
            let ((r1, c1), (r2, c2)) = dims.ok_or_else(|| "#VALUE!".to_string())?;
            if (r1, c1) != (r2, c2) || first.len() != second.len() {
                return Err("#N/A".into());
            }
            let mut chi = 0.0f64;
            let mut pairs = 0usize;
            for (a, e) in first.iter().zip(second) {
                match (a, e) {
                    (CellValue::Number(actual), CellValue::Number(expected)) => {
                        if !actual.is_finite() || !expected.is_finite() {
                            return num_err();
                        }
                        if *expected == 0.0 {
                            return div_zero();
                        }
                        if *expected < 0.0 || *actual < 0.0 {
                            return num_err();
                        }
                        let diff = actual - expected;
                        chi += diff * diff / expected;
                        pairs += 1;
                    }
                    (CellValue::Error(e), _) | (_, CellValue::Error(e)) => return Err(e.clone()),
                    _ => {}
                }
            }
            if pairs < 2 || !chi.is_finite() {
                return if pairs < 2 {
                    Err("#N/A".into())
                } else {
                    num_err()
                };
            }
            // A one-dimensional table has n - 1 degrees of
            // freedom; a genuine r x c table (r - 1)(c - 1).
            let d = if r1 == 1 || c1 == 1 {
                (r1 * c1 - 1) as f64
            } else {
                ((r1 - 1) * (c1 - 1)) as f64
            };
            if d < 1.0 {
                return Err("#N/A".into());
            }
            finite(gamma_q(d / 2.0, chi / 2.0))
        }
        "Z.TEST" | "ZTEST" => {
            arity(scalars, 1, 2)?;
            let x = num(&scalars[0])?;
            let xs = numeric_points(first)?;
            if xs.is_empty() {
                return div_zero();
            }
            let sigma = match scalars.get(1) {
                Some(v) => {
                    let s = num(v)?;
                    if s <= 0.0 {
                        return num_err();
                    }
                    s
                }
                None => {
                    if xs.len() < 2 {
                        return div_zero();
                    }
                    let sd = sample_variance(&xs).sqrt();
                    if sd == 0.0 {
                        return div_zero();
                    }
                    sd
                }
            };
            let z = (mean(&xs) - x) / (sigma / (xs.len() as f64).sqrt());
            // 1 - Phi(z) on the accurate erfc side.
            finite(0.5 * erfc(z / std::f64::consts::SQRT_2))
        }
        _ => Err("#NAME?".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(name: &str, args: &[f64]) -> f64 {
        let values: Vec<CellValue> = args.iter().map(|n| CellValue::Number(*n)).collect();
        match eval_dist_family(name, &values) {
            Ok(CellValue::Number(n)) => n,
            other => panic!("{name}{args:?} -> {other:?}"),
        }
    }

    fn eval_cum(name: &str, args: &[f64], cum: bool) -> f64 {
        let mut values: Vec<CellValue> = args.iter().map(|n| CellValue::Number(*n)).collect();
        values.push(CellValue::Bool(cum));
        match eval_dist_family(name, &values) {
            Ok(CellValue::Number(n)) => n,
            other => panic!("{name}{args:?},{cum} -> {other:?}"),
        }
    }

    fn close(got: f64, want: f64, tol: f64, what: &str) {
        assert!((got - want).abs() <= tol, "{what}: got {got}, want {want}");
    }

    #[test]
    fn microsoft_documented_examples() {
        // Normal family.
        close(
            eval_cum("NORM.DIST", &[42.0, 40.0, 1.5], true),
            0.9087888,
            1e-6,
            "NORM.DIST cum",
        );
        close(
            eval_cum("NORM.DIST", &[42.0, 40.0, 1.5], false),
            0.1093400,
            1e-6,
            "NORM.DIST pdf",
        );
        close(eval("NORMSDIST", &[1.333333]), 0.9087887, 1e-6, "NORMSDIST");
        close(
            eval("NORMINV", &[0.9087888, 40.0, 1.5]),
            42.0,
            1e-4,
            "NORMINV",
        );
        close(eval("NORMSINV", &[0.9087888]), 1.333333, 1e-5, "NORMSINV");
        close(
            eval_cum("NORM.S.DIST", &[1.333333], false),
            0.1640100,
            1e-6,
            "NORM.S.DIST pdf",
        );
        // Lognormal / exponential / Weibull.
        close(
            eval("LOGNORMDIST", &[4.0, 3.5, 1.2]),
            0.039084,
            1e-6,
            "LOGNORMDIST",
        );
        close(
            eval("LOGNORM.INV", &[0.039084, 3.5, 1.2]),
            4.0,
            1e-4,
            "LOGNORM.INV",
        );
        close(
            eval_cum("EXPON.DIST", &[0.2, 10.0], true),
            0.8646647,
            1e-7,
            "EXPON cum",
        );
        close(
            eval_cum("EXPON.DIST", &[0.2, 10.0], false),
            1.353353,
            1e-6,
            "EXPON pdf",
        );
        close(
            eval_cum("WEIBULL", &[105.0, 20.0, 100.0], true),
            0.929581,
            1e-6,
            "WEIBULL cum",
        );
        close(
            eval_cum("WEIBULL", &[105.0, 20.0, 100.0], false),
            0.035589,
            1e-6,
            "WEIBULL pdf",
        );
        // Discrete family.
        close(
            eval_cum("BINOM.DIST", &[6.0, 10.0, 0.5], false),
            0.205078,
            1e-6,
            "BINOM pmf",
        );
        close(
            eval_cum("BINOM.DIST", &[6.0, 10.0, 0.5], true),
            0.828125,
            1e-9,
            "BINOM cum",
        );
        close(
            eval("BINOM.DIST.RANGE", &[10.0, 0.5, 3.0, 5.0]),
            0.568359,
            1e-6,
            "BINOM range",
        );
        close(eval("CRITBINOM", &[6.0, 0.5, 0.75]), 4.0, 0.0, "CRITBINOM");
        close(
            eval_cum("POISSON", &[2.0, 5.0], false),
            0.084224,
            1e-6,
            "POISSON pmf",
        );
        close(
            eval_cum("POISSON", &[2.0, 5.0], true),
            0.124652,
            1e-6,
            "POISSON cum",
        );
        close(
            eval("HYPGEOMDIST", &[1.0, 4.0, 8.0, 20.0]),
            0.363261,
            1e-6,
            "HYPGEOM pmf",
        );
        close(
            eval("NEGBINOMDIST", &[10.0, 5.0, 0.25]),
            0.055049,
            1e-6,
            "NEGBINOM pmf",
        );
        // Gamma / beta.
        close(
            eval_cum("GAMMADIST", &[10.0, 9.0, 2.0], false),
            0.032639,
            1e-6,
            "GAMMA pdf",
        );
        close(
            eval_cum("GAMMADIST", &[10.0, 9.0, 2.0], true),
            0.068094,
            1e-6,
            "GAMMA cum",
        );
        close(
            eval("GAMMAINV", &[0.068094, 9.0, 2.0]),
            10.0,
            1e-3,
            "GAMMAINV",
        );
        close(eval("GAMMALN", &[4.0]), 1.791759, 1e-6, "GAMMALN");
        close(
            eval("BETADIST", &[2.0, 8.0, 10.0, 1.0, 3.0]),
            0.6854706,
            1e-6,
            "BETADIST",
        );
        close(
            eval("BETAINV", &[0.6854706, 8.0, 10.0, 1.0, 3.0]),
            2.0,
            1e-5,
            "BETAINV",
        );
        // Chi-square / F / t.
        close(eval("CHIDIST", &[18.307, 10.0]), 0.05, 1e-4, "CHIDIST");
        close(eval("CHIINV", &[0.05, 10.0]), 18.307, 1e-3, "CHIINV");
        close(
            eval_cum("CHISQ.DIST", &[18.307, 10.0], true),
            0.95,
            1e-4,
            "CHISQ.DIST cum",
        );
        close(eval("FDIST", &[15.20675, 6.0, 4.0]), 0.01, 1e-5, "FDIST");
        close(eval("FINV", &[0.01, 6.0, 4.0]), 15.20675, 1e-3, "FINV");
        close(
            eval_cum("F.DIST", &[15.20675, 6.0, 4.0], true),
            0.99,
            1e-5,
            "F.DIST cum",
        );
        close(eval("TINV", &[0.054645, 60.0]), 1.96, 1e-3, "TINV");
        close(
            eval("T.DIST.2T", &[1.96, 60.0]),
            0.054645,
            1e-5,
            "T.DIST.2T",
        );
        close(
            eval_cum("T.DIST", &[1.96, 60.0], true),
            0.9726775,
            1e-6,
            "T.DIST cum",
        );
        close(eval("TDIST", &[1.96, 10.0, 2.0]), 0.078436, 1e-5, "TDIST");
        // Confidence / erf.
        close(
            eval("CONFIDENCE", &[0.05, 2.5, 50.0]),
            0.692951,
            1e-6,
            "CONFIDENCE",
        );
        close(
            eval("CONFIDENCE.T", &[0.05, 1.0, 50.0]),
            0.284196,
            1e-6,
            "CONFIDENCE.T",
        );
        close(eval("ERF", &[0.745]), 0.707928, 1e-6, "ERF");
        close(eval("ERFC", &[1.0]), 0.157299, 1e-6, "ERFC");
        close(eval("ERF", &[1.0, 2.0]), 0.152621, 1e-6, "ERF range");
    }

    #[test]
    fn inverse_round_trips_and_identities() {
        for p in [1e-6, 0.001, 0.1, 0.5, 0.9, 0.999, 1.0 - 1e-6] {
            close(norm_cdf(norm_inv(p)), p, 1e-12, "norm round trip");
        }
        for (x, a, b) in [(0.5, 2.0, 3.0), (10.0, 9.0, 2.0), (100.0, 50.0, 2.0)] {
            let p = eval_cum("GAMMA.DIST", &[x, a, b], true);
            close(
                eval("GAMMA.INV", &[p, a, b]),
                x,
                1e-6 * x.max(1.0),
                "gamma round trip",
            );
        }
        for (x, a, b) in [(0.2, 2.0, 5.0), (0.7, 8.0, 10.0)] {
            let p = eval_cum("BETA.DIST", &[x, a, b], true);
            close(eval("BETA.INV", &[p, a, b]), x, 1e-9, "beta round trip");
        }
        // CDF + RT = 1 on both tails; T symmetric.
        close(
            eval_cum("CHISQ.DIST", &[3.0, 5.0], true) + eval("CHISQ.DIST.RT", &[3.0, 5.0]),
            1.0,
            1e-12,
            "chisq split",
        );
        close(
            eval_cum("F.DIST", &[2.0, 5.0, 10.0], true) + eval("F.DIST.RT", &[2.0, 5.0, 10.0]),
            1.0,
            1e-12,
            "F split",
        );
        close(
            eval_cum("T.DIST", &[-1.5, 7.0], true) + eval_cum("T.DIST", &[1.5, 7.0], true),
            1.0,
            1e-12,
            "t symmetry",
        );
        close(eval("T.INV", &[0.5, 7.0]), 0.0, 0.0, "T.INV median");
        // Discrete CDFs reach 1 and match pmf sums.
        let mut sum = 0.0;
        for k in 0..=10 {
            sum += eval_cum("BINOM.DIST", &[k as f64, 10.0, 0.3], false);
        }
        close(sum, 1.0, 1e-12, "binom pmf sum");
        close(
            eval_cum("HYPGEOM.DIST", &[4.0, 4.0, 8.0, 20.0], true),
            1.0,
            1e-12,
            "hypergeom full cum",
        );
        close(
            eval_cum("NEGBINOM.DIST", &[10.0, 5.0, 0.25], true),
            (0..=10)
                .map(|k| eval_cum("NEGBINOM.DIST", &[k as f64, 5.0, 0.25], false))
                .sum::<f64>(),
            1e-12,
            "negbinom cum vs pmf sum",
        );
        // Degrees of freedom truncate (Excel contract).
        close(
            eval("CHIDIST", &[18.307, 10.9]),
            eval("CHIDIST", &[18.307, 10.0]),
            0.0,
            "df truncation",
        );
    }

    #[test]
    fn hostile_domains_refuse_num() {
        let bad: &[(&str, &[f64])] = &[
            ("NORMSINV", &[0.0]),
            ("NORMSINV", &[1.0]),
            ("NORMSINV", &[1.5]),
            ("GAMMALN", &[0.0]),
            ("GAMMALN", &[-2.0]),
            ("CHIDIST", &[-1.0, 10.0]),
            ("CHIDIST", &[1.0, 0.5]),
            ("FDIST", &[-1.0, 6.0, 4.0]),
            ("TDIST", &[-1.0, 10.0, 2.0]),
            ("TDIST", &[1.0, 10.0, 3.0]),
            ("T.DIST.2T", &[-1.0, 10.0]),
            ("CONFIDENCE", &[0.0, 2.5, 50.0]),
            ("CONFIDENCE", &[0.05, 0.0, 50.0]),
            ("CONFIDENCE.T", &[0.05, 1.0, 1.0]),
            ("CRITBINOM", &[6.0, 0.5, 1.5]),
            ("HYPGEOMDIST", &[5.0, 4.0, 8.0, 20.0]),
            ("HYPGEOMDIST", &[1.0, 4.0, 25.0, 20.0]),
            ("NEGBINOMDIST", &[10.0, 0.0, 0.25]),
            ("NEGBINOMDIST", &[10.0, 5.0, 0.0]),
            ("BETAINV", &[0.5, 8.0, 10.0, 3.0, 3.0]),
            ("BINOM.DIST.RANGE", &[10.0, 0.5, 5.0, 3.0]),
        ];
        for (name, args) in bad {
            let values: Vec<CellValue> = args.iter().map(|n| CellValue::Number(*n)).collect();
            assert_eq!(
                eval_dist_family(name, &values),
                Err("#NUM!".to_string()),
                "{name}{args:?}"
            );
        }
        // Cumulative-flag domain refusals.
        for (name, args) in [
            ("NORM.DIST", &[42.0, 40.0, 0.0][..]),
            ("LOGNORM.DIST", &[0.0, 3.5, 1.2][..]),
            ("EXPON.DIST", &[-0.2, 10.0][..]),
            ("WEIBULL.DIST", &[105.0, 0.0, 100.0][..]),
            ("BINOM.DIST", &[11.0, 10.0, 0.5][..]),
            ("BINOM.DIST", &[6.0, 10.0, 1.5][..]),
            ("POISSON.DIST", &[-1.0, 5.0][..]),
            ("GAMMA.DIST", &[10.0, 0.0, 2.0][..]),
            ("BETA.DIST", &[1.5, 8.0, 10.0][..]),
        ] {
            let mut values: Vec<CellValue> = args.iter().map(|n| CellValue::Number(*n)).collect();
            values.push(CellValue::Bool(true));
            assert_eq!(
                eval_dist_family(name, &values),
                Err("#NUM!".to_string()),
                "{name}{args:?}"
            );
        }
        // Hostile hypergeometric cumulative width refuses
        // instead of summing unboundedly.
        let values = vec![
            CellValue::Number(3_000_000.0),
            CellValue::Number(4_000_000.0),
            CellValue::Number(4_000_000.0),
            CellValue::Number(8_000_000.0),
            CellValue::Bool(true),
        ];
        assert_eq!(
            eval_dist_family("HYPGEOM.DIST", &values),
            Err("#NUM!".to_string())
        );
        // Wrong arity is #VALUE!, unknown name #NAME?.
        assert_eq!(
            eval_dist_family("NORMSDIST", &[]),
            Err("#VALUE!".to_string())
        );
        assert_eq!(eval_dist_family("NOPE", &[]), Err("#NAME?".to_string()));
    }
    #[test]
    fn hypothesis_test_family() {
        fn nums(xs: &[f64]) -> Vec<CellValue> {
            xs.iter().map(|n| CellValue::Number(*n)).collect()
        }
        fn p_of(r: R) -> f64 {
            match r {
                Ok(CellValue::Number(n)) => n,
                other => panic!("expected number, got {other:?}"),
            }
        }
        // Microsoft's documented T.TEST example arrays;
        // expected values cross-checked against an
        // independent implementation (SciPy ttest_rel /
        // ttest_ind) offline.
        let a = nums(&[3.0, 4.0, 5.0, 8.0, 9.0, 1.0, 2.0, 4.0, 5.0]);
        let b = nums(&[6.0, 19.0, 3.0, 2.0, 14.0, 4.0, 5.0, 17.0, 1.0]);
        for (kind, want) in [
            (1.0, 0.19601578492528215),
            (2.0, 0.19199588676039628),
            (3.0, 0.2022939233686779),
        ] {
            let two = p_of(eval_test_family(
                "T.TEST",
                &a,
                Some(&b),
                None,
                &nums(&[2.0, kind]),
            ));
            assert!((two - want).abs() < 1e-12, "type {kind}: {two} vs {want}");
            // One-tailed is exactly half, legacy name agrees,
            // tails/type truncate.
            let one = p_of(eval_test_family(
                "TTEST",
                &a,
                Some(&b),
                None,
                &nums(&[1.9, kind + 0.5]),
            ));
            assert!((one - want / 2.0).abs() < 1e-12, "type {kind} one-tail");
        }
        // Identical samples: p = 1 unpaired, constant paired
        // differences refuse #DIV/0!.
        assert_eq!(
            p_of(eval_test_family(
                "T.TEST",
                &a,
                Some(&a),
                None,
                &nums(&[2.0, 2.0])
            )),
            1.0
        );
        assert_eq!(
            eval_test_family("T.TEST", &a, Some(&a), None, &nums(&[2.0, 1.0])),
            Err("#DIV/0!".to_string())
        );
        // Paired length mismatch #N/A; bad tails/type #NUM!;
        // text/empty ignored, errors propagate.
        assert_eq!(
            eval_test_family("T.TEST", &a, Some(&b[..8]), None, &nums(&[2.0, 1.0])),
            Err("#N/A".to_string())
        );
        for scalars in [&[3.0, 1.0][..], &[2.0, 4.0][..], &[0.0, 1.0][..]] {
            assert_eq!(
                eval_test_family("T.TEST", &a, Some(&b), None, &nums(scalars)),
                Err("#NUM!".to_string())
            );
        }
        let mut mixed = a.clone();
        mixed.push(CellValue::Text("x".into()));
        mixed.push(CellValue::Empty);
        let mut mixed_b = b.clone();
        mixed_b.push(CellValue::Bool(true));
        mixed_b.push(CellValue::Empty);
        let p = p_of(eval_test_family(
            "T.TEST",
            &mixed,
            Some(&mixed_b),
            None,
            &nums(&[2.0, 1.0]),
        ));
        assert!((p - 0.19601578492528215).abs() < 1e-12);
        let mut err = a.clone();
        err[0] = CellValue::Error("#REF!".into());
        assert_eq!(
            eval_test_family("F.TEST", &err, Some(&b), None, &[]),
            Err("#REF!".to_string())
        );

        // Microsoft's documented F.TEST example.
        let fa = nums(&[6.0, 7.0, 9.0, 15.0, 21.0]);
        let fb = nums(&[20.0, 28.0, 31.0, 38.0, 40.0]);
        let p = p_of(eval_test_family("F.TEST", &fa, Some(&fb), None, &[]));
        assert!((p - 0.6483178467861745).abs() < 1e-12, "{p}");
        assert_eq!(
            p_of(eval_test_family("FTEST", &fa, Some(&fa), None, &[])),
            1.0
        );
        assert_eq!(
            eval_test_family("F.TEST", &fa[..1], Some(&fb), None, &[]),
            Err("#DIV/0!".to_string())
        );
        // One constant sample: p = 0; both constant: #DIV/0!.
        assert_eq!(
            p_of(eval_test_family(
                "F.TEST",
                &nums(&[5.0, 5.0, 5.0]),
                Some(&fb),
                None,
                &[]
            )),
            0.0
        );
        assert_eq!(
            eval_test_family(
                "F.TEST",
                &nums(&[5.0, 5.0]),
                Some(&nums(&[7.0, 7.0])),
                None,
                &[]
            ),
            Err("#DIV/0!".to_string())
        );

        // CHISQ.TEST: 2x4 table (df 3) and one-row table
        // (df n - 1); expected values cross-checked offline
        // against SciPy chi2.sf.
        let act = nums(&[58.0, 35.0, 14.0, 5.0, 62.0, 45.0, 20.0, 10.0]);
        let exp = nums(&[45.0, 55.0, 17.0, 5.0, 70.0, 35.0, 23.0, 11.0]);
        let p = p_of(eval_test_family(
            "CHISQ.TEST",
            &act,
            Some(&exp),
            Some(((2, 4), (2, 4))),
            &[],
        ));
        assert!((p - 0.0012395789163474784).abs() < 1e-12, "{p}");
        let p = p_of(eval_test_family(
            "CHITEST",
            &act[..4],
            Some(&exp[..4]),
            Some(((1, 4), (1, 4))),
            &[],
        ));
        assert!((p - 0.009062612570740891).abs() < 1e-12, "{p}");
        // Perfect fit p = 1; shape mismatch #N/A; zero
        // expected #DIV/0!; negative counts #NUM!.
        assert_eq!(
            p_of(eval_test_family(
                "CHISQ.TEST",
                &act,
                Some(&act),
                Some(((2, 4), (2, 4))),
                &[]
            )),
            1.0
        );
        assert_eq!(
            eval_test_family("CHISQ.TEST", &act, Some(&exp), Some(((2, 4), (4, 2))), &[]),
            Err("#N/A".to_string())
        );
        let mut zero_exp = exp.clone();
        zero_exp[0] = CellValue::Number(0.0);
        assert_eq!(
            eval_test_family(
                "CHISQ.TEST",
                &act,
                Some(&zero_exp),
                Some(((2, 4), (2, 4))),
                &[]
            ),
            Err("#DIV/0!".to_string())
        );

        // Microsoft's documented Z.TEST example array.
        let z = nums(&[3.0, 6.0, 7.0, 8.0, 6.0, 5.0, 4.0, 2.0, 1.0, 9.0]);
        let p = p_of(eval_test_family("Z.TEST", &z, None, None, &nums(&[4.0])));
        assert!((p - 0.09057419685136381).abs() < 1e-12, "{p}");
        let p = p_of(eval_test_family(
            "ZTEST",
            &z,
            None,
            None,
            &nums(&[4.0, 1.9]),
        ));
        assert!((p - 0.03356577283200601).abs() < 1e-12, "{p}");
        assert_eq!(
            eval_test_family("Z.TEST", &z, None, None, &nums(&[4.0, 0.0])),
            Err("#NUM!".to_string())
        );
        assert_eq!(
            eval_test_family("Z.TEST", &z[..1], None, None, &nums(&[4.0])),
            Err("#DIV/0!".to_string())
        );
        assert_eq!(
            eval_test_family("NOPE", &z, None, None, &[]),
            Err("#NAME?".to_string())
        );
    }
}
