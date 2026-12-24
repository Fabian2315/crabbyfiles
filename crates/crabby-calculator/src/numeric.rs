//! Exact and bounded numerics (Leap-4): interval arithmetic
//! with directed-rounding bounds, exact rational arithmetic,
//! complex arithmetic, small dense matrices, polynomial
//! evaluation/fitting, and safeguarded root finding. Leap-5 adds applied
//! numerics: QR/Cholesky/symmetric-eigen factorisations,
//! polynomial arithmetic and real-root isolation,
//! interpolation, one-dimensional optimisation, and
//! FFT-based convolution.
//!
//! Everything here is pure `std`, allocation-bounded, and
//! hostile-input safe: non-finite values, overflow, singular
//! systems and oversized inputs produce `None`/`Err`, never a
//! panic. Caps are explicit constants so callers (GUI, agent
//! facade) can state the limits honestly.

use crate::engine::{evaluate_with_x, AngleMode};

/// Largest matrix dimension (rows or columns) accepted.
pub const MAX_MATRIX_DIM: usize = 32;
/// Largest polynomial degree accepted for evaluation/fitting.
pub const MAX_POLY_DEGREE: usize = 64;
/// Largest degree for least-squares polynomial regression.
pub const MAX_REGRESSION_DEGREE: usize = 10;
/// Largest dataset accepted by polynomial regression.
pub const MAX_REGRESSION_POINTS: usize = 10_000;
/// Iteration cap for safeguarded root finding.
pub const MAX_ROOT_ITERATIONS: usize = 200;
/// Largest |exponent| for exact rational / interval powers.
pub const MAX_POWER_EXPONENT: i32 = 64;
/// Longest rational literal accepted by [`Rational::parse`].
pub const MAX_RATIONAL_LITERAL_BYTES: usize = 128;

// ---------- scaled (extended-exponent) arithmetic ----------
//
// Several operations below have finite true results even
// though a naive f64 intermediate overflows: `1e308 + 1e308
// - 1e308`, `(2e308) - 1e308` inside Horner, a determinant
// whose pivots are `1e308, 1e308, 1e-308`, an integral whose
// width or integrand sum overflows but whose product does
// not. `ScaledFloat` carries a value as an f64 mantissa in
// `[0.5, 1)` (sign included) times a power of two with an
// `i64` exponent, so addition/multiplication round the
// mantissa exactly as f64 arithmetic would, but the exponent
// range is effectively unbounded for the bounded inputs
// here. Converting back with [`ScaledFloat::to_f64`] is the
// single place that decides finite-vs-overflow, so a result
// is `None` only when the true value is out of f64 range
// (underflow to zero/subnormal is a finite result).

/// Split a finite nonzero f64 into `(mantissa, exponent)`
/// with `v = mantissa * 2^exponent` and `|mantissa|` in
/// `[0.5, 1)`. Exact: only the exponent field changes.
fn frexp(v: f64) -> (f64, i64) {
    if v == 0.0 || !v.is_finite() {
        return (v, 0);
    }
    let mut x = v;
    let mut adjust = 0i64;
    if x.abs() < f64::MIN_POSITIVE {
        // Subnormal: scale into the normal range first
        // (exact, it only shifts the significand up).
        x *= f64::from_bits((64 + 1023) << 52); // 2^64
        adjust = -64;
    }
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i64 - 1022;
    let mantissa = f64::from_bits((bits & !(0x7ffu64 << 52)) | (1022u64 << 52));
    (mantissa, exp + adjust)
}

/// `v * 2^e`, computed in exact power-of-two chunks so the
/// only rounding is the final one (including subnormal
/// underflow). Overflow yields infinity with `v`'s sign.
fn scale_pow2(v: f64, mut e: i64) -> f64 {
    if v == 0.0 || !v.is_finite() || e == 0 {
        return v;
    }
    if e > 2200 {
        return v.signum() * f64::INFINITY;
    }
    if e < -2200 {
        return v.signum() * 0.0;
    }
    let mut v = v;
    while e > 1023 {
        v *= f64::from_bits(2046u64 << 52); // 2^1023
        e -= 1023;
    }
    while e < -1022 {
        v *= f64::from_bits(1u64 << 52); // 2^-1022
        e += 1022;
    }
    v * f64::from_bits(((e + 1023) as u64) << 52)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ScaledFloat {
    mantissa: f64,
    exponent: i64,
}

impl ScaledFloat {
    pub(crate) fn from_f64(v: f64) -> ScaledFloat {
        let (mantissa, exponent) = frexp(v);
        ScaledFloat { mantissa, exponent }
    }

    pub(crate) fn zero() -> ScaledFloat {
        ScaledFloat {
            mantissa: 0.0,
            exponent: 0,
        }
    }

    fn normalized(mantissa: f64, exponent: i64) -> ScaledFloat {
        if mantissa == 0.0 || !mantissa.is_finite() {
            return ScaledFloat {
                mantissa,
                exponent: 0,
            };
        }
        let (m, e) = frexp(mantissa);
        ScaledFloat {
            mantissa: m,
            exponent: exponent + e,
        }
    }

    /// Nearest f64, or `None` when the true magnitude
    /// overflows the f64 range.
    pub(crate) fn to_f64(self) -> Option<f64> {
        let v = scale_pow2(self.mantissa, self.exponent);
        v.is_finite().then_some(v)
    }

    pub(crate) fn is_finite(self) -> bool {
        self.mantissa.is_finite()
    }

    pub(crate) fn is_zero(self) -> bool {
        self.mantissa == 0.0
    }

    pub(crate) fn is_negative(self) -> bool {
        self.mantissa < 0.0
    }

    pub(crate) fn abs(self) -> ScaledFloat {
        ScaledFloat {
            mantissa: self.mantissa.abs(),
            exponent: self.exponent,
        }
    }

    pub(crate) fn neg(self) -> ScaledFloat {
        ScaledFloat {
            mantissa: -self.mantissa,
            exponent: self.exponent,
        }
    }

    /// Multiply by `2^delta` (exact exponent shift).
    pub(crate) fn shifted(self, delta: i64) -> ScaledFloat {
        if self.is_zero() {
            self
        } else {
            ScaledFloat {
                mantissa: self.mantissa,
                exponent: self.exponent + delta,
            }
        }
    }

    pub(crate) fn exponent(self) -> i64 {
        self.exponent
    }

    /// (mantissa, exponent) with value = mantissa * 2^exponent
    /// and |mantissa| in [0.5, 1) (or zero).
    pub(crate) fn frexp_pair(self) -> (f64, i32) {
        (self.mantissa, self.exponent as i32)
    }

    /// Natural log of the magnitude (``-inf`` for zero):
    /// representable even when the value itself is far
    /// outside the f64 range.
    pub(crate) fn ln_abs(self) -> f64 {
        if self.mantissa == 0.0 {
            return f64::NEG_INFINITY;
        }
        self.mantissa.abs().ln() + self.exponent as f64 * std::f64::consts::LN_2
    }

    /// Compare magnitudes: `|self|` vs `|other|`.
    pub(crate) fn cmp_abs(self, other: ScaledFloat) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (self.is_zero(), other.is_zero()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.exponent.cmp(&other.exponent).then_with(|| {
                self.mantissa
                    .abs()
                    .partial_cmp(&other.mantissa.abs())
                    .unwrap_or(Ordering::Equal)
            }),
        }
    }

    pub(crate) fn add(self, other: ScaledFloat) -> ScaledFloat {
        if self.is_zero() {
            return other;
        }
        if other.is_zero() {
            return self;
        }
        // Align to the larger exponent. A term more than 64
        // binades smaller cannot move the f64 mantissa.
        let (big, small) = if self.exponent >= other.exponent {
            (self, other)
        } else {
            (other, self)
        };
        let diff = small.exponent - big.exponent;
        if diff < -64 {
            return big;
        }
        let m = big.mantissa + scale_pow2(small.mantissa, diff);
        ScaledFloat::normalized(m, big.exponent)
    }

    pub(crate) fn sub(self, other: ScaledFloat) -> ScaledFloat {
        self.add(other.neg())
    }

    pub(crate) fn mul(self, other: ScaledFloat) -> ScaledFloat {
        if self.is_zero() || other.is_zero() {
            // Preserve the sign of zero as f64 multiplication
            // would, unless the other side is non-finite.
            let m = self.mantissa * other.mantissa;
            return ScaledFloat {
                mantissa: m,
                exponent: 0,
            };
        }
        ScaledFloat::normalized(
            self.mantissa * other.mantissa,
            self.exponent + other.exponent,
        )
    }

    pub(crate) fn div(self, other: ScaledFloat) -> ScaledFloat {
        if other.is_zero() {
            return ScaledFloat {
                mantissa: self.mantissa / other.mantissa,
                exponent: 0,
            };
        }
        if self.is_zero() {
            return ScaledFloat {
                mantissa: self.mantissa / other.mantissa,
                exponent: 0,
            };
        }
        ScaledFloat::normalized(
            self.mantissa / other.mantissa,
            self.exponent - other.exponent,
        )
    }

    pub(crate) fn mul_f64(self, v: f64) -> ScaledFloat {
        self.mul(ScaledFloat::from_f64(v))
    }

    pub(crate) fn div_f64(self, v: f64) -> ScaledFloat {
        self.div(ScaledFloat::from_f64(v))
    }

    pub(crate) fn cbrt(self) -> ScaledFloat {
        if self.is_zero() || !self.mantissa.is_finite() {
            return ScaledFloat {
                mantissa: self.mantissa.cbrt(),
                exponent: 0,
            };
        }
        // value = mantissa * 2^exponent, exponent = 3k + r:
        // cbrt = cbrt(mantissa * 2^r) * 2^k, sign preserved
        // by f64::cbrt on the signed mantissa.
        let k = self.exponent.div_euclid(3);
        let r = self.exponent.rem_euclid(3);
        ScaledFloat::normalized((self.mantissa * (1u32 << r) as f64).cbrt(), k)
    }

    pub(crate) fn sqrt(self) -> ScaledFloat {
        if self.is_zero() || self.mantissa < 0.0 {
            return ScaledFloat {
                mantissa: self.mantissa.sqrt(),
                exponent: 0,
            };
        }
        // Make the exponent even, folding a factor of two
        // into the mantissa.
        let (m, e) = if self.exponent % 2 != 0 {
            (self.mantissa * 2.0, self.exponent - 1)
        } else {
            (self.mantissa, self.exponent)
        };
        ScaledFloat::normalized(m.sqrt(), e / 2)
    }
}

/// Sum of scaled terms (empty sum is zero).
fn scaled_sum(terms: impl IntoIterator<Item = ScaledFloat>) -> ScaledFloat {
    terms
        .into_iter()
        .fold(ScaledFloat::zero(), |acc, t| acc.add(t))
}

impl ScaledFloat {
    /// Signed 53-bit mantissa integer: `self = int *
    /// 2^(exponent - 53)`, with `|int|` in `[2^52, 2^53)`
    /// for nonzero values.
    pub(crate) fn mantissa_int(self) -> i128 {
        if self.mantissa == 0.0 {
            return 0;
        }
        let bits = self.mantissa.to_bits();
        let int = ((1u64 << 52) | (bits & ((1u64 << 52) - 1))) as i128;
        if self.mantissa < 0.0 {
            -int
        } else {
            int
        }
    }
}

/// Secant-line intercept `(b*fa - a*fb) / (b - a)` computed
/// exactly enough that product rounding does not swamp the
/// cancellation: each product of two 53-bit mantissas is an
/// exact 106-bit integer in i128, the difference is formed
/// in integers (aligning exponents, discarding only bits
/// more than 120 binades below the larger term), and one
/// final division rounds to f64. At magnitudes near 1e308
/// the naive scaled products each round at ~1e292 absolute
/// in the intercept, which is larger than the intercept
/// tolerance such a tangent line can reasonably be held to.
pub(crate) fn secant_intercept(a: f64, b: f64, fa: f64, fb: f64) -> ScaledFloat {
    let term = |x: f64, y: f64| {
        let (sx, sy) = (ScaledFloat::from_f64(x), ScaledFloat::from_f64(y));
        (
            sx.mantissa_int() * sy.mantissa_int(),
            sx.exponent + sy.exponent - 106,
        )
    };
    let (p1, q1) = term(b, fa);
    let (p2, q2) = term(a, fb);
    // Numerator n * 2^q_align = p1 * 2^q1 - p2 * 2^q2.
    let q_align = q1.max(q2) - 20;
    let shift_term = |p: i128, q: i64| {
        let s = q - q_align;
        if s >= 0 {
            p << s
        } else if s <= -127 {
            0
        } else {
            p >> (-s)
        }
    };
    let n = shift_term(p1, q1) - shift_term(p2, q2);
    if n == 0 {
        return ScaledFloat::zero();
    }
    let run = ScaledFloat::from_f64(b).sub(ScaledFloat::from_f64(a));
    let mr = run.mantissa_int();
    if mr == 0 {
        return ScaledFloat::from_f64(f64::INFINITY);
    }
    let quotient = n / mr;
    let remainder = n % mr;
    let value = quotient as f64 + remainder as f64 / mr as f64;
    ScaledFloat::from_f64(value).shifted(q_align - (run.exponent - 53))
}

/// Dot product `sum a_i * b_i` with no intermediate
/// overflow; `None` only if the true result overflows.
fn scaled_dot(a: &[f64], b: &[f64]) -> Option<f64> {
    scaled_sum(
        a.iter()
            .zip(b)
            .map(|(x, y)| ScaledFloat::from_f64(*x).mul(ScaledFloat::from_f64(*y))),
    )
    .to_f64()
}

// ---------- directed rounding helpers ----------

/// Next representable f64 strictly above `v` (toward +inf).
/// `next_up(inf) = inf`, `next_up(NaN) = NaN`.
pub fn next_up(v: f64) -> f64 {
    if v.is_nan() || v == f64::INFINITY {
        return v;
    }
    if v == 0.0 {
        return f64::from_bits(1); // smallest positive subnormal
    }
    let bits = v.to_bits();
    // Sign-magnitude layout: for positive floats the next value
    // up is bits+1; for negative floats it is bits-1.
    if v > 0.0 {
        f64::from_bits(bits + 1)
    } else {
        f64::from_bits(bits - 1)
    }
}

/// Next representable f64 strictly below `v` (toward -inf).
pub fn next_down(v: f64) -> f64 {
    -next_up(-v)
}

fn widen_down(v: f64, steps: u32) -> f64 {
    let mut v = v;
    for _ in 0..steps {
        v = next_down(v);
    }
    v
}

fn widen_up(v: f64, steps: u32) -> f64 {
    let mut v = v;
    for _ in 0..steps {
        v = next_up(v);
    }
    v
}

// ---------- interval arithmetic ----------

/// A closed interval `[lo, hi]` with `lo <= hi`, both finite.
///
/// Arithmetic widens each result outward by one ulp on each
/// side (directed rounding), so the true real-valued result
/// of an operation on any points in the operands is contained
/// in the returned interval, up to the correctly-rounded
/// assumption for the underlying f64 operation. Monotonic
/// transcendentals (`exp`, `ln`, `sqrt`) widen by two ulps
/// because libm results are not guaranteed correctly rounded.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Interval {
    pub lo: f64,
    pub hi: f64,
}

impl Interval {
    /// `None` unless both bounds are finite and `lo <= hi`.
    pub fn new(lo: f64, hi: f64) -> Option<Interval> {
        (lo.is_finite() && hi.is_finite() && lo <= hi).then_some(Interval { lo, hi })
    }

    /// Degenerate interval `[v, v]`; `None` if `v` non-finite.
    pub fn point(v: f64) -> Option<Interval> {
        Interval::new(v, v)
    }

    /// Interval of radius `radius` around `center` (a
    /// measurement with an error bound). Bounds are widened
    /// outward so the stated radius is honoured exactly.
    pub fn around(center: f64, radius: f64) -> Option<Interval> {
        if !center.is_finite() || !radius.is_finite() || radius < 0.0 {
            return None;
        }
        Interval::new(next_down(center - radius), next_up(center + radius))
    }

    /// Fields are pub, so a forged literal can bypass
    /// `new`; every operation re-checks validity rather
    /// than laundering a reversed/NaN interval into a
    /// plausible result.
    fn is_valid(self) -> bool {
        self.lo.is_finite() && self.hi.is_finite() && self.lo <= self.hi
    }

    fn nan() -> Interval {
        Interval {
            lo: f64::NAN,
            hi: f64::NAN,
        }
    }

    pub fn width(self) -> f64 {
        if self.is_valid() {
            self.hi - self.lo
        } else {
            f64::NAN
        }
    }

    /// Overflow-safe midpoint.
    pub fn mid(self) -> f64 {
        if self.is_valid() {
            self.lo / 2.0 + self.hi / 2.0
        } else {
            f64::NAN
        }
    }

    pub fn contains(self, v: f64) -> bool {
        self.is_valid() && v.is_finite() && self.lo <= v && v <= self.hi
    }

    pub fn contains_zero(self) -> bool {
        self.is_valid() && self.lo <= 0.0 && 0.0 <= self.hi
    }

    /// Smallest interval containing both operands.
    pub fn hull(self, other: Interval) -> Interval {
        if !self.is_valid() || !other.is_valid() {
            return Interval::nan();
        }
        Interval {
            lo: self.lo.min(other.lo),
            hi: self.hi.max(other.hi),
        }
    }

    /// Intersection, or `None` when disjoint.
    pub fn intersect(self, other: Interval) -> Option<Interval> {
        if !self.is_valid() || !other.is_valid() {
            return None;
        }
        Interval::new(self.lo.max(other.lo), self.hi.min(other.hi))
    }

    fn bounded(lo: f64, hi: f64) -> Option<Interval> {
        // Overflow to +/-inf is an honest failure, not a bound
        // we can state with finite endpoints.
        Interval::new(next_down(lo), next_up(hi))
    }

    pub fn add(self, other: Interval) -> Option<Interval> {
        if !self.is_valid() || !other.is_valid() {
            return None;
        }
        Interval::bounded(self.lo + other.lo, self.hi + other.hi)
    }

    pub fn sub(self, other: Interval) -> Option<Interval> {
        if !self.is_valid() || !other.is_valid() {
            return None;
        }
        Interval::bounded(self.lo - other.hi, self.hi - other.lo)
    }

    pub fn neg(self) -> Interval {
        if !self.is_valid() {
            return Interval::nan();
        }
        Interval {
            lo: -self.hi,
            hi: -self.lo,
        }
    }

    pub fn mul(self, other: Interval) -> Option<Interval> {
        if !self.is_valid() || !other.is_valid() {
            return None;
        }
        let products = [
            self.lo * other.lo,
            self.lo * other.hi,
            self.hi * other.lo,
            self.hi * other.hi,
        ];
        if products.iter().any(|p| p.is_nan()) {
            return None;
        }
        let lo = products.iter().copied().fold(f64::INFINITY, f64::min);
        let hi = products.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        Interval::bounded(lo, hi)
    }

    /// `None` when the divisor contains zero (the quotient is
    /// then unbounded / two rays, not one finite interval).
    pub fn div(self, other: Interval) -> Option<Interval> {
        if other.contains_zero() {
            return None;
        }
        self.mul(other.reciprocal()?)
    }

    pub fn reciprocal(self) -> Option<Interval> {
        if !self.is_valid() || self.contains_zero() {
            return None;
        }
        Interval::bounded(1.0 / self.hi, 1.0 / self.lo)
    }

    pub fn abs(self) -> Interval {
        if !self.is_valid() {
            return Interval::nan();
        }
        if self.contains_zero() {
            Interval {
                lo: 0.0,
                hi: self.lo.abs().max(self.hi.abs()),
            }
        } else {
            Interval {
                lo: self.lo.abs().min(self.hi.abs()),
                hi: self.lo.abs().max(self.hi.abs()),
            }
        }
    }

    /// Integer power. Negative exponents go through the
    /// reciprocal, so a zero-containing base fails honestly.
    pub fn pow_int(self, n: i32) -> Option<Interval> {
        if !self.is_valid() || n.unsigned_abs() > MAX_POWER_EXPONENT as u32 {
            return None;
        }
        if n == 0 {
            return Interval::point(1.0);
        }
        if n < 0 {
            return self.pow_int(-n)?.reciprocal();
        }
        let (lo, hi) = if n % 2 == 1 {
            (self.lo.powi(n), self.hi.powi(n))
        } else if self.contains_zero() {
            (0.0, self.lo.powi(n).max(self.hi.powi(n)))
        } else {
            let a = self.lo.powi(n);
            let b = self.hi.powi(n);
            (a.min(b), a.max(b))
        };
        Interval::bounded(lo, hi)
    }

    /// `None` when any part of the interval is negative.
    pub fn sqrt(self) -> Option<Interval> {
        if !self.is_valid() || self.lo < 0.0 {
            return None;
        }
        Interval::new(widen_down(self.lo.sqrt(), 2), widen_up(self.hi.sqrt(), 2))
    }

    pub fn exp(self) -> Option<Interval> {
        if !self.is_valid() {
            return None;
        }
        Interval::new(widen_down(self.lo.exp(), 2), widen_up(self.hi.exp(), 2))
    }

    /// `None` unless the whole interval is positive.
    pub fn ln(self) -> Option<Interval> {
        if !self.is_valid() || self.lo <= 0.0 {
            return None;
        }
        Interval::new(widen_down(self.lo.ln(), 2), widen_up(self.hi.ln(), 2))
    }

    /// Evaluate `expr` (in `x`) over this interval by sampling
    /// is NOT sound, so this is deliberately absent; see
    /// [`Interval::sin`] for the one periodic case we bound.
    pub fn sin(self) -> Option<Interval> {
        if !self.is_valid() {
            return None;
        }
        // Width >= one full period covers the whole range.
        if self.width() >= std::f64::consts::TAU {
            return Interval::new(-1.0, 1.0);
        }
        let mut lo = self.lo.sin().min(self.hi.sin());
        let mut hi = self.lo.sin().max(self.hi.sin());
        // Interior extrema at pi/2 + k*pi.
        let start = ((self.lo - std::f64::consts::FRAC_PI_2) / std::f64::consts::PI).ceil();
        let end = ((self.hi - std::f64::consts::FRAC_PI_2) / std::f64::consts::PI).floor();
        if start <= end {
            // At least one extremum inside; parity decides which.
            // Two or more cover both.
            if end - start >= 1.0 {
                lo = -1.0;
                hi = 1.0;
            } else if (start as i64).rem_euclid(2) == 0 {
                hi = 1.0;
            } else {
                lo = -1.0;
            }
        }
        Interval::new(widen_down(lo.max(-1.0), 2), widen_up(hi.min(1.0), 2)).map(|i| Interval {
            lo: i.lo.max(-1.0),
            hi: i.hi.min(1.0),
        })
    }
}

// ---------- exact rational arithmetic ----------

fn gcd_i128(mut a: i128, mut b: i128) -> i128 {
    a = a.unsigned_abs() as i128;
    b = b.unsigned_abs() as i128;
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

/// An exact rational `num / den`, always normalised:
/// `den > 0`, `gcd(|num|, den) = 1`, zero is `0/1`.
///
/// Backed by `i128`; every operation is checked and returns
/// `None` on overflow rather than wrapping. Cross-cancelling
/// before multiplying keeps intermediate values small, so
/// overflow only happens when the reduced result itself is
/// near the `i128` range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rational {
    num: i128,
    den: i128,
}

// Minimal unsigned 256-bit arithmetic for exact Rational
// add/mediant/cmp: cross products of i128 values overflow
// i128 long before the reduced result does (MAX/2 + 1/2 =
// 2^126 was refused; MAX/(MAX-1) vs (MAX-1)/(MAX-2)
// compared Equal via an f64 fallback).
type U256 = (u128, u128); // (hi, lo)

fn mul_u128(a: u128, b: u128) -> U256 {
    let (a_lo, a_hi) = (a as u64 as u128, a >> 64);
    let (b_lo, b_hi) = (b as u64 as u128, b >> 64);
    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;
    let mid = (ll >> 64) + (lh as u64 as u128) + (hl as u64 as u128);
    let lo = (mid << 64) | (ll as u64 as u128);
    let hi = hh + (lh >> 64) + (hl >> 64) + (mid >> 64);
    (hi, lo)
}

fn cmp_u256(a: U256, b: U256) -> std::cmp::Ordering {
    a.0.cmp(&b.0).then(a.1.cmp(&b.1))
}

fn sub_u256(a: U256, b: U256) -> U256 {
    // Requires a >= b.
    let (lo, borrow) = a.1.overflowing_sub(b.1);
    (a.0 - b.0 - borrow as u128, lo)
}

fn add_u256(a: U256, b: U256) -> U256 {
    let (lo, carry) = a.1.overflowing_add(b.1);
    (a.0 + b.0 + carry as u128, lo)
}

fn divmod_u256(a: U256, b: U256) -> (U256, U256) {
    // Bit long division; b != 0. 256 iterations, only on
    // the exact-rational path.
    let mut quotient: U256 = (0, 0);
    let mut remainder: U256 = (0, 0);
    for i in (0..256).rev() {
        let bit = if i >= 128 {
            (a.0 >> (i - 128)) & 1
        } else {
            (a.1 >> i) & 1
        };
        remainder = (
            (remainder.0 << 1) | (remainder.1 >> 127),
            (remainder.1 << 1) | bit,
        );
        if cmp_u256(remainder, b) != std::cmp::Ordering::Less {
            remainder = sub_u256(remainder, b);
            if i >= 128 {
                quotient.0 |= 1 << (i - 128);
            } else {
                quotient.1 |= 1 << i;
            }
        }
    }
    (quotient, remainder)
}

fn gcd_u256(mut a: U256, mut b: U256) -> U256 {
    while b != (0, 0) {
        let r = divmod_u256(a, b).1;
        a = b;
        b = r;
    }
    a
}

/// Build a Rational from a signed 256-bit numerator
/// magnitude and positive 256-bit denominator, reducing
/// first; `None` only if the reduced pair does not fit.
fn rational_from_u256(negative: bool, num: U256, den: U256) -> Option<Rational> {
    if num == (0, 0) {
        return Some(Rational { num: 0, den: 1 });
    }
    let g = gcd_u256(num, den);
    let num = divmod_u256(num, g).0;
    let den = divmod_u256(den, g).0;
    if den.0 != 0 || den.1 > i128::MAX as u128 || num.0 != 0 {
        return None;
    }
    let mag = num.1;
    let signed = if negative {
        if mag == (i128::MAX as u128) + 1 {
            i128::MIN
        } else if mag <= i128::MAX as u128 {
            -(mag as i128)
        } else {
            return None;
        }
    } else if mag <= i128::MAX as u128 {
        mag as i128
    } else {
        return None;
    };
    Some(Rational {
        num: signed,
        den: den.1 as i128,
    })
}

impl Rational {
    pub fn new(num: i128, den: i128) -> Option<Rational> {
        if den == 0 {
            return None;
        }
        if num == 0 {
            return Some(Rational { num: 0, den: 1 });
        }
        let g = gcd_i128(num, den);
        let (mut n, mut d) = (num / g, den / g);
        if d < 0 {
            n = n.checked_neg()?;
            d = d.checked_neg()?;
        }
        Some(Rational { num: n, den: d })
    }

    pub fn from_int(v: i128) -> Rational {
        Rational { num: v, den: 1 }
    }

    pub fn numerator(self) -> i128 {
        self.num
    }

    pub fn denominator(self) -> i128 {
        self.den
    }

    pub fn is_integer(self) -> bool {
        self.den == 1
    }

    pub fn is_zero(self) -> bool {
        self.num == 0
    }

    /// Parse `"p/q"`, an integer, or a finite decimal with an
    /// optional exponent (`"-1.25"`, `"3e-2"`, `".5"`). The
    /// decimal form is exact: `0.1` parses to `1/10`, not to
    /// the binary approximation. Input is length-capped and
    /// digit-capped; anything else returns `None`.
    pub fn parse(text: &str) -> Option<Rational> {
        // Cap before trimming: whitespace padding must not
        // bypass the bound (callers echo the literal into
        // audit details).
        if text.len() > MAX_RATIONAL_LITERAL_BYTES {
            return None;
        }
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        if let Some((p, q)) = text.split_once('/') {
            // Strip zero padding before parsing: `000...01/2`
            // is 1/2, not an i128 overflow.
            let strip_zeros = |s: &str| -> String {
                let s = s.trim();
                let (sign, digits) = match s.strip_prefix('-') {
                    Some(rest) => ("-", rest),
                    None => ("", s.strip_prefix('+').unwrap_or(s)),
                };
                let digits = digits.trim_start_matches('0');
                if digits.is_empty() {
                    "0".to_string()
                } else {
                    format!("{sign}{digits}")
                }
            };
            let num: i128 = strip_zeros(p).parse().ok()?;
            let den: i128 = strip_zeros(q).parse().ok()?;
            return Rational::new(num, den);
        }
        let (mantissa, exp) = match text.split_once(['e', 'E']) {
            Some((m, e)) => (m, e.parse::<i32>().ok()?),
            None => (text, 0),
        };
        // unsigned_abs: i32::MIN.abs() panics/wraps.
        if exp.unsigned_abs() > 36 {
            return None;
        }
        let (sign, digits_part) = match mantissa.strip_prefix('-') {
            Some(rest) => (-1i128, rest),
            None => (1i128, mantissa.strip_prefix('+').unwrap_or(mantissa)),
        };
        let (int_part, frac_part) = match digits_part.split_once('.') {
            Some((i, f)) => (i, f),
            None => (digits_part, ""),
        };
        if int_part.is_empty() && frac_part.is_empty() {
            return None;
        }
        if !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        // Zero padding is spelling, not magnitude: strip
        // leading zeros and trailing zeros (adjusting the
        // scale) before the digit cap, so `000...01`,
        // `1.000...0` and `1000...0e-36` parse to the small
        // values they denote instead of refusing.
        let digits = format!("{int_part}{frac_part}");
        let digits = digits.trim_start_matches('0');
        let trailing_zeros = digits.len() - digits.trim_end_matches('0').len();
        let digits = digits.trim_end_matches('0');
        if digits.is_empty() {
            return Rational::new(0, 1);
        }
        if digits.len() > 38 {
            return None;
        }
        let mut num: i128 = digits.parse().ok()?;
        num = num.checked_mul(sign)?;
        // value = num * 10^(exp - frac_len + trailing_zeros)
        let scale = exp - frac_part.len() as i32 + trailing_zeros as i32;
        if scale >= 0 {
            let mul = 10i128.checked_pow(scale as u32)?;
            Rational::new(num.checked_mul(mul)?, 1)
        } else {
            // Cancel factors of 2 and 5 against 10^k first:
            // `625e-41` is 1/1.6e38, representable, although
            // 10^41 itself is not.
            let k = (-scale) as u32;
            let mut num = num;
            let mut twos = k;
            while twos > 0 && num % 2 == 0 {
                num /= 2;
                twos -= 1;
            }
            let mut fives = k;
            while fives > 0 && num % 5 == 0 {
                num /= 5;
                fives -= 1;
            }
            let den = 2i128
                .checked_pow(twos)?
                .checked_mul(5i128.checked_pow(fives)?)?;
            Rational::new(num, den)
        }
    }

    /// Nearest f64 (may overflow to infinity for huge values
    /// near the i128 range; that is reported, not hidden).
    pub fn to_f64(self) -> f64 {
        self.num as f64 / self.den as f64
    }

    pub fn neg(self) -> Option<Rational> {
        Some(Rational {
            num: self.num.checked_neg()?,
            den: self.den,
        })
    }

    pub fn abs(self) -> Option<Rational> {
        Some(Rational {
            num: self.num.checked_abs()?,
            den: self.den,
        })
    }

    pub fn reciprocal(self) -> Option<Rational> {
        Rational::new(self.den, self.num)
    }

    pub fn add(self, other: Rational) -> Option<Rational> {
        self.add_signed(other, false)
    }

    pub fn sub(self, other: Rational) -> Option<Rational> {
        // Flip the sign in the 256-bit path instead of
        // negating first: -1 - i128::MIN = i128::MAX is
        // representable but neg(MIN) is not.
        self.add_signed(other, true)
    }

    fn add_signed(self, other: Rational, negate_other: bool) -> Option<Rational> {
        // Exact sum over the lcm of the denominators, in
        // 256-bit: MAX/2 + 1/2 = 2^126 and MAX/2 + MAX/2 =
        // MAX are representable but every i128 intermediate
        // overflowed before reduction.
        let g = gcd_i128(self.den, other.den);
        let (d1, d2) = (self.den / g, other.den / g);
        let t1 = mul_u128(self.num.unsigned_abs(), d2 as u128);
        let t2 = mul_u128(other.num.unsigned_abs(), d1 as u128);
        let neg1 = self.num < 0;
        let neg2 = (other.num < 0) != negate_other;
        let (negative, num) = if neg1 == neg2 {
            (neg1, add_u256(t1, t2))
        } else {
            match cmp_u256(t1, t2) {
                std::cmp::Ordering::Greater => (neg1, sub_u256(t1, t2)),
                std::cmp::Ordering::Less => (neg2, sub_u256(t2, t1)),
                std::cmp::Ordering::Equal => (false, (0, 0)),
            }
        };
        let den = mul_u128(d1 as u128, other.den as u128);
        rational_from_u256(negative, num, den)
    }

    pub fn mul(self, other: Rational) -> Option<Rational> {
        // Cross-cancel first: num1 with den2, num2 with den1.
        let g1 = gcd_i128(self.num, other.den);
        let g2 = gcd_i128(other.num, self.den);
        let num = (self.num / g1).checked_mul(other.num / g2)?;
        let den = (self.den / g2).checked_mul(other.den / g1)?;
        Rational::new(num, den)
    }

    pub fn div(self, other: Rational) -> Option<Rational> {
        self.mul(other.reciprocal()?)
    }

    pub fn pow_int(self, n: i32) -> Option<Rational> {
        if n.unsigned_abs() > MAX_POWER_EXPONENT as u32 {
            return None;
        }
        if n < 0 {
            return self.reciprocal()?.pow_int(-n);
        }
        Rational::new(
            self.num.checked_pow(n as u32)?,
            self.den.checked_pow(n as u32)?,
        )
    }

    /// Floor (greatest integer <= self). `None` only for the
    /// unrepresentable `i128::MIN`-adjacent corner, which the
    /// normal form cannot actually produce; kept checked.
    pub fn floor(self) -> Option<i128> {
        let q = self.num.div_euclid(self.den);
        Some(q)
    }

    pub fn ceil(self) -> Option<i128> {
        let q = self.num.div_euclid(self.den);
        if self.num.rem_euclid(self.den) == 0 {
            Some(q)
        } else {
            q.checked_add(1)
        }
    }

    /// Mediant `(a+c)/(b+d)` — lies strictly between two
    /// distinct rationals; the Farey/Stern-Brocot step.
    pub fn mediant(self, other: Rational) -> Option<Rational> {
        // 256-bit sums: mediant(MAX, MAX) = MAX, but both
        // i128 sums overflowed.
        let t1: U256 = (0, self.num.unsigned_abs());
        let t2: U256 = (0, other.num.unsigned_abs());
        let (negative, num) = if (self.num < 0) == (other.num < 0) {
            (self.num < 0, add_u256(t1, t2))
        } else {
            match cmp_u256(t1, t2) {
                std::cmp::Ordering::Greater => (self.num < 0, sub_u256(t1, t2)),
                std::cmp::Ordering::Less => (other.num < 0, sub_u256(t2, t1)),
                std::cmp::Ordering::Equal => (false, (0, 0)),
            }
        };
        let den = add_u256((0, self.den as u128), (0, other.den as u128));
        rational_from_u256(negative, num, den)
    }

    /// Decimal expansion to `places` digits after the point,
    /// truncated (not rounded), computed exactly by long
    /// division. `places` is capped at 200.
    pub fn to_decimal_string(self, places: usize) -> Option<String> {
        if places > 200 {
            return None;
        }
        let sign = if self.num < 0 { "-" } else { "" };
        // Work in u128 so even `i128::MIN` has an absolute
        // value, and never form `rem * 10`: with a denominator
        // near `i128::MAX` that product overflows both i128
        // and u128. Instead each digit is found by adding
        // `rem` to an accumulator ten times, subtracting
        // `den` whenever it fits; the subtraction count is
        // the digit and the accumulator is the new remainder.
        // Every intermediate stays below `2 * den <=
        // 2 * i128::MAX < u128::MAX`.
        let n = self.num.unsigned_abs();
        let den = self.den as u128;
        let int_part = n / den;
        let mut rem = n % den;
        if places == 0 {
            return Some(format!("{sign}{int_part}"));
        }
        let mut frac = String::with_capacity(places);
        for _ in 0..places {
            let mut digit = 0u32;
            let mut acc = 0u128;
            for _ in 0..10 {
                acc += rem;
                if acc >= den {
                    acc -= den;
                    digit += 1;
                }
            }
            frac.push(char::from_digit(digit, 10)?);
            rem = acc;
        }
        Some(format!("{sign}{int_part}.{frac}"))
    }
}

impl PartialOrd for Rational {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Rational {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Exact cross products in 256-bit. The previous
        // i128 product with f64 fallback compared
        // MAX/(MAX-1) and (MAX-1)/(MAX-2) Equal (both
        // round to 1.0); they differ.
        let lhs = mul_u128(self.num.unsigned_abs(), other.den as u128);
        let rhs = mul_u128(other.num.unsigned_abs(), self.den as u128);
        match (self.num < 0, other.num < 0) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => cmp_u256(lhs, rhs),
            (true, true) => cmp_u256(rhs, lhs),
        }
    }
}

impl std::fmt::Display for Rational {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.den == 1 {
            write!(f, "{}", self.num)
        } else {
            write!(f, "{}/{}", self.num, self.den)
        }
    }
}

// ---------- complex arithmetic ----------

/// A complex number with finite parts. Operations return
/// `None` when the result would be non-finite, instead of
/// silently propagating inf/NaN.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Complex {
    pub re: f64,
    pub im: f64,
}

impl Complex {
    pub fn new(re: f64, im: f64) -> Option<Complex> {
        (re.is_finite() && im.is_finite()).then_some(Complex { re, im })
    }

    pub fn from_polar(r: f64, theta: f64) -> Option<Complex> {
        if !r.is_finite() || !theta.is_finite() || r < 0.0 {
            return None;
        }
        Complex::new(r * theta.cos(), r * theta.sin())
    }

    fn finite(re: f64, im: f64) -> Option<Complex> {
        Complex::new(re, im)
    }

    pub fn add(self, o: Complex) -> Option<Complex> {
        Complex::finite(self.re + o.re, self.im + o.im)
    }

    pub fn sub(self, o: Complex) -> Option<Complex> {
        Complex::finite(self.re - o.re, self.im - o.im)
    }

    pub fn mul(self, o: Complex) -> Option<Complex> {
        // Scaled products: `s * s` for the square root of a
        // huge value, or cancelling products like
        // `1e308 * 2 - 1e308 * 2`, must not overflow through
        // the individual terms when the component is finite.
        let term = |a: f64, b: f64| ScaledFloat::from_f64(a).mul(ScaledFloat::from_f64(b));
        Complex::finite(
            term(self.re, o.re).sub(term(self.im, o.im)).to_f64()?,
            term(self.re, o.im).add(term(self.im, o.re)).to_f64()?,
        )
    }

    /// Division via Smith's algorithm, with numerator and
    /// denominator first scaled by (separate) powers of two
    /// so neither `o.re + o.im * r` nor the numerator sums
    /// overflow: `z / z` is 1 even at `1e308 + 1e308i`, where
    /// Smith's denominator alone is `2e308`.
    pub fn div(self, o: Complex) -> Option<Complex> {
        if o.re == 0.0 && o.im == 0.0 {
            return None;
        }
        let scale_exp = |z: Complex| frexp(z.re.abs().max(z.im.abs())).1;
        let (e_num, e_den) = (scale_exp(self), scale_exp(o));
        let scaled = |v: f64, e: i64| ScaledFloat::from_f64(v).shifted(-e).to_f64().unwrap_or(0.0);
        let (a, b) = (scaled(self.re, e_num), scaled(self.im, e_num));
        let (c, d) = (scaled(o.re, e_den), scaled(o.im, e_den));
        let (re, im) = if c.abs() >= d.abs() {
            let r = d / c;
            let denom = c + d * r;
            ((a + b * r) / denom, (b - a * r) / denom)
        } else {
            let r = c / d;
            let denom = d + c * r;
            ((a * r + b) / denom, (b * r - a) / denom)
        };
        let shift = e_num - e_den;
        Complex::finite(
            ScaledFloat::from_f64(re).shifted(shift).to_f64()?,
            ScaledFloat::from_f64(im).shifted(shift).to_f64()?,
        )
    }

    pub fn conj(self) -> Complex {
        Complex {
            re: self.re,
            im: -self.im,
        }
    }

    /// Modulus via `hypot` (no spurious overflow).
    pub fn abs(self) -> f64 {
        self.re.hypot(self.im)
    }

    /// Principal argument in (-pi, pi].
    pub fn arg(self) -> f64 {
        self.im.atan2(self.re)
    }

    pub fn pow_int(self, n: i32) -> Option<Complex> {
        if n.unsigned_abs() > MAX_POWER_EXPONENT as u32 {
            return None;
        }
        if n == 0 {
            return Complex::new(1.0, 0.0);
        }
        if n < 0 {
            return Complex::new(1.0, 0.0)?.div(self.pow_int(-n)?);
        }
        // Binary exponentiation.
        let mut result = Complex::new(1.0, 0.0)?;
        let mut base = self;
        let mut e = n as u32;
        while e > 0 {
            if e & 1 == 1 {
                result = result.mul(base)?;
            }
            e >>= 1;
            if e > 0 {
                base = base.mul(base)?;
            }
        }
        Some(result)
    }

    pub fn exp(self) -> Option<Complex> {
        if self.re < 710.0 {
            let r = self.re.exp();
            return Complex::finite(r * self.im.cos(), r * self.im.sin());
        }
        // `exp(re)` itself overflows past ~709.78, but a
        // component can still be finite when cos/sin shrink
        // it (exp(710 + i*pi/4) has components ~1.65e308).
        // Factor out a power of two: exp(re) = exp(reduced)
        // * 2^e with reduced in [0, ln 2), using a hi/lo
        // split of ln 2 so the reduction stays accurate.
        // Past re = 10000 even the smaller component (at
        // least exp(re)/sqrt(2) in magnitude for the larger
        // of cos/sin) is far out of range.
        if self.re > 10_000.0 {
            return None;
        }
        const LN2_HI: f64 = 6.931_471_803_691_238e-1;
        const LN2_LO: f64 = 1.908_214_929_270_587_7e-10;
        let e = (self.re / std::f64::consts::LN_2).floor() as i64;
        let reduced = (self.re - e as f64 * LN2_HI) - e as f64 * LN2_LO;
        let r = reduced.exp();
        Complex::finite(
            ScaledFloat::from_f64(r * self.im.cos())
                .shifted(e)
                .to_f64()?,
            ScaledFloat::from_f64(r * self.im.sin())
                .shifted(e)
                .to_f64()?,
        )
    }

    /// `ln |z|` without forming `|z|`, which overflows for
    /// components near 1e308 even though the logarithm is
    /// only ~710. `None` at zero.
    fn log_abs(self) -> Option<f64> {
        let m = self.re.abs().max(self.im.abs());
        if m == 0.0 {
            return None;
        }
        let h = (self.re / m).hypot(self.im / m);
        Some(m.ln() + h.ln())
    }

    /// Principal logarithm; `None` at zero.
    pub fn ln(self) -> Option<Complex> {
        Complex::finite(self.log_abs()?, self.arg())
    }

    /// Principal square root. The value is scaled by an even
    /// power of two first, so `|z|` never has to be formed:
    /// sqrt(1.3e308 + 1.3e308i) is finite although `|z|`
    /// overflows.
    pub fn sqrt(self) -> Option<Complex> {
        let m = self.re.abs().max(self.im.abs());
        if m == 0.0 {
            return Complex::new(0.0, 0.0);
        }
        let mut e = frexp(m).1;
        if e % 2 != 0 {
            e -= 1;
        }
        let scaled = |v: f64| ScaledFloat::from_f64(v).shifted(-e).to_f64().unwrap_or(0.0);
        let r = scaled(self.re).hypot(scaled(self.im)).sqrt();
        let half = self.arg() / 2.0;
        Complex::finite(
            ScaledFloat::from_f64(r * half.cos())
                .shifted(e / 2)
                .to_f64()?,
            ScaledFloat::from_f64(r * half.sin())
                .shifted(e / 2)
                .to_f64()?,
        )
    }

    /// The `n` distinct n-th roots, principal root first.
    /// `n` capped at 360 (a full turn of roots is plenty for
    /// a calculator display). The root magnitude is built
    /// from a scaled `|z|` (mantissa and exponent divided
    /// separately), so huge and subnormal values root
    /// correctly instead of through an overflowing `|z|`.
    pub fn nth_roots(self, n: u32) -> Option<Vec<Complex>> {
        if n == 0 || n > 360 {
            return None;
        }
        let m = self.re.abs().max(self.im.abs());
        if m == 0.0 {
            return Some(vec![Complex { re: 0.0, im: 0.0 }; n as usize]);
        }
        // |z| = base * 2^e with base in [0.5, sqrt(2)).
        let (mantissa, e) = frexp(m);
        let base = mantissa * (self.re / m).hypot(self.im / m);
        let n_i = n as i64;
        let (q, rem) = (e.div_euclid(n_i), e.rem_euclid(n_i));
        let r = base.powf(1.0 / n as f64) * (rem as f64 / n as f64).exp2();
        let angle = self.arg() / n as f64;
        let step = std::f64::consts::TAU / n as f64;
        let mut roots = Vec::with_capacity(n as usize);
        for k in 0..n {
            let theta = angle + step * k as f64;
            roots.push(Complex::finite(
                ScaledFloat::from_f64(r * theta.cos()).shifted(q).to_f64()?,
                ScaledFloat::from_f64(r * theta.sin()).shifted(q).to_f64()?,
            )?);
        }
        Some(roots)
    }
}

impl std::fmt::Display for Complex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.im == 0.0 {
            write!(f, "{}", self.re)
        } else if self.re == 0.0 {
            write!(f, "{}i", self.im)
        } else if self.im < 0.0 {
            write!(f, "{} - {}i", self.re, -self.im)
        } else {
            write!(f, "{} + {}i", self.re, self.im)
        }
    }
}

// ---------- small dense matrices ----------

/// Row-major dense matrix. Construction validates shape,
/// finiteness and the dimension cap, so every operation can
/// assume a rectangular finite matrix.
#[derive(Clone, Debug, PartialEq)]
pub struct Matrix {
    rows: usize,
    cols: usize,
    data: Vec<f64>,
}

impl Matrix {
    pub fn from_rows(rows: &[&[f64]]) -> Option<Matrix> {
        if rows.is_empty() || rows.len() > MAX_MATRIX_DIM {
            return None;
        }
        let cols = rows[0].len();
        if cols == 0 || cols > MAX_MATRIX_DIM {
            return None;
        }
        let mut data = Vec::with_capacity(rows.len() * cols);
        for row in rows {
            if row.len() != cols || row.iter().any(|v| !v.is_finite()) {
                return None;
            }
            data.extend_from_slice(row);
        }
        Some(Matrix {
            rows: rows.len(),
            cols,
            data,
        })
    }

    pub fn identity(n: usize) -> Option<Matrix> {
        if n == 0 || n > MAX_MATRIX_DIM {
            return None;
        }
        let mut data = vec![0.0; n * n];
        for i in 0..n {
            data[i * n + i] = 1.0;
        }
        Some(Matrix {
            rows: n,
            cols: n,
            data,
        })
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn cols(&self) -> usize {
        self.cols
    }

    pub fn get(&self, r: usize, c: usize) -> Option<f64> {
        (r < self.rows && c < self.cols).then(|| self.data[r * self.cols + c])
    }

    pub fn transpose(&self) -> Matrix {
        let mut data = vec![0.0; self.data.len()];
        for r in 0..self.rows {
            for c in 0..self.cols {
                data[c * self.rows + r] = self.data[r * self.cols + c];
            }
        }
        Matrix {
            rows: self.cols,
            cols: self.rows,
            data,
        }
    }

    pub fn add(&self, other: &Matrix) -> Option<Matrix> {
        if self.rows != other.rows || self.cols != other.cols {
            return None;
        }
        let data: Vec<f64> = self
            .data
            .iter()
            .zip(&other.data)
            .map(|(a, b)| a + b)
            .collect();
        data.iter().all(|v| v.is_finite()).then_some(Matrix {
            rows: self.rows,
            cols: self.cols,
            data,
        })
    }

    pub fn mul(&self, other: &Matrix) -> Option<Matrix> {
        if self.cols != other.rows {
            return None;
        }
        // Each entry is a scaled dot product, so cancelling
        // huge products do not overflow through the terms.
        let mut data = vec![0.0; self.rows * other.cols];
        for r in 0..self.rows {
            for c in 0..other.cols {
                let column: Vec<f64> = (0..self.cols)
                    .map(|k| other.data[k * other.cols + c])
                    .collect();
                data[r * other.cols + c] =
                    scaled_dot(&self.data[r * self.cols..(r + 1) * self.cols], &column)?;
            }
        }
        Some(Matrix {
            rows: self.rows,
            cols: other.cols,
            data,
        })
    }

    pub fn mul_vec(&self, v: &[f64]) -> Option<Vec<f64>> {
        if v.len() != self.cols || v.iter().any(|x| !x.is_finite()) {
            return None;
        }
        let mut out = Vec::with_capacity(self.rows);
        for r in 0..self.rows {
            out.push(scaled_dot(
                &self.data[r * self.cols..(r + 1) * self.cols],
                v,
            )?);
        }
        Some(out)
    }

    pub fn trace(&self) -> Option<f64> {
        if self.rows != self.cols {
            return None;
        }
        // Scaled sum: diag(1e308, 1e308, -1e308) traces to
        // 1e308, not infinity.
        scaled_sum((0..self.rows).map(|i| ScaledFloat::from_f64(self.data[i * self.cols + i])))
            .to_f64()
    }

    /// Gaussian elimination with partial pivoting on an
    /// augmented copy, in scaled arithmetic after row and
    /// column equilibration by powers of two.
    ///
    /// Equilibration is what makes the pivot tolerance
    /// meaningful at extreme scales: a global tolerance
    /// would call diag(1e308, 1e308, 1e-308) rank 2 (its
    /// third pivot is negligible next to 1e308), and plain
    /// f64 elimination overflows forming `-1e308 - 1e308`
    /// for [[1e308, 1e308], [1e308, -1e308]] although the
    /// solution is (0.5, 0.5). Each row is scaled so its
    /// largest matrix entry is in [0.5, 1), then each column
    /// likewise; the transformed system is
    /// `D_row * A * D_col * y = D_row * b` with
    /// `x = D_col * y`, and `det(A)` picks up the inverse
    /// of both scalings. The returned exponents let callers
    /// undo the transformation exactly. A pivot is treated
    /// as zero when negligible relative to the equilibrated
    /// scale (~1), which makes near-singular systems fail
    /// honestly instead of returning garbage amplified by
    /// 1e-300.
    fn eliminate(&self, rhs_cols: usize, rhs: &[f64]) -> Elimination {
        let n = self.rows;
        let width = self.cols + rhs_cols;
        let mut a: Vec<ScaledFloat> = Vec::with_capacity(n * width);
        for r in 0..n {
            a.extend(
                self.data[r * self.cols..(r + 1) * self.cols]
                    .iter()
                    .map(|v| ScaledFloat::from_f64(*v)),
            );
            a.extend(
                rhs[r * rhs_cols..(r + 1) * rhs_cols]
                    .iter()
                    .map(|v| ScaledFloat::from_f64(*v)),
            );
        }
        // Row equilibration (rhs entries scale with their
        // equation; scaled arithmetic keeps them exact even
        // when the shifted exponent leaves the f64 range).
        let mut row_exp_sum = 0i64;
        for r in 0..n {
            let row_max = (0..self.cols)
                .map(|c| a[r * width + c])
                .max_by(|x, y| x.cmp_abs(*y))
                .unwrap_or_else(ScaledFloat::zero);
            if row_max.is_zero() {
                continue;
            }
            let e = row_max.exponent();
            row_exp_sum += e;
            for c in 0..width {
                a[r * width + c] = a[r * width + c].shifted(-e);
            }
        }
        // Column equilibration (matrix columns only).
        let mut col_exps = vec![0i64; self.cols];
        for c in 0..self.cols {
            let col_max = (0..n)
                .map(|r| a[r * width + c])
                .max_by(|x, y| x.cmp_abs(*y))
                .unwrap_or_else(ScaledFloat::zero);
            if col_max.is_zero() {
                continue;
            }
            let e = col_max.exponent();
            col_exps[c] = e;
            for r in 0..n {
                a[r * width + c] = a[r * width + c].shifted(-e);
            }
        }
        let tol = ScaledFloat::from_f64(f64::EPSILON * (n.max(self.cols) as f64) * 4.0);
        let mut sign = 1.0;
        let mut rank = 0usize;
        for col in 0..self.cols {
            if rank >= n {
                break;
            }
            // Partial pivot: largest magnitude in this column.
            let mut pivot = rank;
            for r in rank + 1..n {
                if a[r * width + col].cmp_abs(a[pivot * width + col]) == std::cmp::Ordering::Greater
                {
                    pivot = r;
                }
            }
            if a[pivot * width + col].cmp_abs(tol) != std::cmp::Ordering::Greater {
                continue;
            }
            if pivot != rank {
                for c in 0..width {
                    a.swap(rank * width + c, pivot * width + c);
                }
                sign = -sign;
            }
            let piv = a[rank * width + col];
            for r in rank + 1..n {
                let factor = a[r * width + col].div(piv);
                if factor.is_zero() {
                    continue;
                }
                for c in col..width {
                    let update = factor.mul(a[rank * width + c]);
                    a[r * width + c] = a[r * width + c].sub(update);
                }
            }
            rank += 1;
        }
        Elimination {
            a,
            width,
            sign,
            rank,
            row_exp_sum,
            col_exps,
        }
    }

    /// Rank under the same relative pivot tolerance as solve.
    pub fn rank(&self) -> usize {
        self.eliminate(0, &[]).rank
    }

    /// Determinant via elimination: sign times the product
    /// of the pivots, with the equilibration exponents
    /// restored. The pivot product is scaled, so pivots of
    /// 1e308, 1e308 and 1e-308 multiply to 1e308 instead of
    /// overflowing at the second factor. `None` if
    /// non-square or the true determinant overflows.
    pub fn determinant(&self) -> Option<f64> {
        if self.rows != self.cols {
            return None;
        }
        let elim = self.eliminate(0, &[]);
        if elim.rank < self.rows {
            return Some(0.0);
        }
        let mut det = ScaledFloat::from_f64(elim.sign);
        for i in 0..self.rows {
            det = det.mul(elim.a[i * elim.width + i]);
        }
        let restore = elim.row_exp_sum + elim.col_exps.iter().sum::<i64>();
        det.shifted(restore).to_f64()
    }

    /// Solve `A x = b` by Gaussian elimination with partial
    /// pivoting and back-substitution. `None` when A is
    /// non-square, singular (within tolerance), or the
    /// solution is non-finite.
    pub fn solve(&self, b: &[f64]) -> Option<Vec<f64>> {
        if self.rows != self.cols || b.len() != self.rows {
            return None;
        }
        if b.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let n = self.rows;
        let elim = self.eliminate(1, b);
        if elim.rank < n {
            return None;
        }
        let (a, width) = (&elim.a, elim.width);
        // Back-substitution for the equilibrated variable
        // y, then x_i = 2^(-col_exp_i) * y_i.
        let mut y = vec![ScaledFloat::zero(); n];
        for i in (0..n).rev() {
            let mut sum = a[i * width + n];
            for c in i + 1..n {
                sum = sum.sub(a[i * width + c].mul(y[c]));
            }
            y[i] = sum.div(a[i * width + i]);
        }
        y.iter()
            .enumerate()
            .map(|(i, yi)| yi.shifted(-elim.col_exps[i]).to_f64())
            .collect()
    }

    /// Inverse via solving against each identity column.
    /// `None` when singular/non-square.
    pub fn inverse(&self) -> Option<Matrix> {
        if self.rows != self.cols {
            return None;
        }
        let n = self.rows;
        let mut data = vec![0.0; n * n];
        for col in 0..n {
            let mut e = vec![0.0; n];
            e[col] = 1.0;
            let x = self.solve(&e)?;
            for r in 0..n {
                data[r * n + col] = x[r];
            }
        }
        Some(Matrix {
            rows: n,
            cols: n,
            data,
        })
    }

    /// Infinity-norm condition estimate `||A|| * ||A^-1||`.
    /// Large values warn that solve/inverse results lose
    /// roughly `log10(cond)` decimal digits.
    pub fn condition_inf(&self) -> Option<f64> {
        let inv = self.inverse()?;
        let norm = |m: &Matrix| {
            (0..m.rows)
                .map(|r| {
                    scaled_sum(
                        (0..m.cols).map(|c| ScaledFloat::from_f64(m.data[r * m.cols + c]).abs()),
                    )
                })
                .max_by(|x, y| x.cmp_abs(*y))
                .unwrap_or_else(ScaledFloat::zero)
        };
        norm(self).mul(norm(&inv)).to_f64()
    }
}

/// Result of [`Matrix::eliminate`]: the reduced augmented
/// matrix in scaled form plus the equilibration exponents
/// needed to undo the row/column scaling.
struct Elimination {
    a: Vec<ScaledFloat>,
    width: usize,
    sign: f64,
    rank: usize,
    row_exp_sum: i64,
    col_exps: Vec<i64>,
}

// ---------- polynomials ----------

fn check_coeffs(coeffs: &[f64]) -> Option<()> {
    if coeffs.is_empty() || coeffs.len() > MAX_POLY_DEGREE + 1 {
        return None;
    }
    coeffs.iter().all(|c| c.is_finite()).then_some(())
}

/// Evaluate a polynomial with coefficients in ascending
/// order (`coeffs[i]` multiplies `x^i`) by Horner's rule.
pub fn poly_eval(coeffs: &[f64], x: f64) -> Option<f64> {
    check_coeffs(coeffs)?;
    if !x.is_finite() {
        return None;
    }
    // Scaled Horner: the running value may pass through
    // magnitudes past the f64 range on its way to a finite
    // result (`-1e308 + 1e308 x` at x = 2, or `1e308 - x^2`
    // at x = 1e154), so overflow is judged only at the end.
    let x = ScaledFloat::from_f64(x);
    let mut acc = ScaledFloat::zero();
    for c in coeffs.iter().rev() {
        acc = acc.mul(x).add(ScaledFloat::from_f64(*c));
    }
    acc.to_f64()
}

/// Derivative coefficients (ascending order). The derivative
/// of a constant is `[0]`.
pub fn poly_derivative(coeffs: &[f64]) -> Option<Vec<f64>> {
    check_coeffs(coeffs)?;
    if coeffs.len() == 1 {
        return Some(vec![0.0]);
    }
    let out: Vec<f64> = coeffs
        .iter()
        .enumerate()
        .skip(1)
        .map(|(i, c)| c * i as f64)
        .collect();
    out.iter().all(|c| c.is_finite()).then_some(out)
}

/// Antiderivative coefficients with zero constant term.
pub fn poly_integral(coeffs: &[f64]) -> Option<Vec<f64>> {
    check_coeffs(coeffs)?;
    if coeffs.len() > MAX_POLY_DEGREE {
        return None;
    }
    let mut out = vec![0.0];
    out.extend(coeffs.iter().enumerate().map(|(i, c)| c / (i + 1) as f64));
    Some(out)
}

/// Result of a least-squares polynomial fit.
#[derive(Clone, Debug, PartialEq)]
pub struct PolyFit {
    /// Coefficients in ascending order.
    pub coeffs: Vec<f64>,
    /// Coefficient of determination; 1.0 for an exact fit,
    /// and also 1.0 when all y are equal and fit exactly.
    pub r_squared: f64,
    /// Root-mean-square residual.
    pub rmse: f64,
    /// Largest absolute residual.
    pub max_abs_residual: f64,
}

/// Least-squares polynomial regression of the given degree.
///
/// The fit is done in a centred/scaled variable
/// `u = (x - mean) / scale` so the normal equations stay
/// conditioned for large-offset x (years, timestamps), then
/// coefficients are converted back to the original x basis.
/// `None` on mismatched/short/non-finite data, degree above
/// [`MAX_REGRESSION_DEGREE`], fewer points than parameters,
/// or a singular system (e.g. all x equal with degree > 0).
pub fn polynomial_regression(xs: &[f64], ys: &[f64], degree: usize) -> Option<PolyFit> {
    if xs.len() != ys.len()
        || xs.len() > MAX_REGRESSION_POINTS
        || degree > MAX_REGRESSION_DEGREE
        || xs.len() < degree + 1
    {
        return None;
    }
    if xs.iter().chain(ys).any(|v| !v.is_finite()) {
        return None;
    }
    let n = xs.len() as f64;
    // Means and deviations in scaled arithmetic: the mean
    // of [1e308, 1e308] is 1e308 (the plain sum overflows),
    // and a deviation from the mean can itself exceed the
    // f64 range when the data spans opposite extremes.
    let mean_of =
        |values: &[f64]| scaled_sum(values.iter().map(|v| ScaledFloat::from_f64(*v))).div_f64(n);
    let mean_x = mean_of(xs);
    let deviations: Vec<ScaledFloat> = xs
        .iter()
        .map(|x| ScaledFloat::from_f64(*x).sub(mean_x))
        .collect();
    let scale = deviations
        .iter()
        .copied()
        .max_by(|a, b| a.cmp_abs(*b))
        .unwrap_or_else(ScaledFloat::zero)
        .abs();
    if degree > 0 && scale.is_zero() {
        return None;
    }
    let scale = if scale.is_zero() {
        ScaledFloat::from_f64(1.0)
    } else {
        scale
    };
    let p = degree + 1;
    // Normal equations in u, where u in [-1, 1] by
    // construction. `ata` entries are bounded by the point
    // count; `aty` is accumulated scaled, since cancelling
    // huge y values (or a huge mean y) overflow a plain sum
    // although the fit coefficients are finite.
    let mut ata = vec![vec![0.0; p]; p];
    let mut aty = vec![ScaledFloat::zero(); p];
    for (dev, y) in deviations.iter().zip(ys) {
        let u = dev.div(scale).to_f64().unwrap_or(0.0);
        let mut powers = vec![1.0; 2 * degree + 1];
        for i in 1..powers.len() {
            powers[i] = powers[i - 1] * u;
        }
        for i in 0..p {
            aty[i] = aty[i].add(ScaledFloat::from_f64(*y).mul_f64(powers[i]));
            for j in 0..p {
                ata[i][j] += powers[i + j];
            }
        }
    }
    // Solve with `aty` scaled by a common power of two,
    // then restore that factor on the coefficients.
    let aty_exp = aty
        .iter()
        .copied()
        .max_by(|a, b| a.cmp_abs(*b))
        .map(|m| if m.is_zero() { 0 } else { m.exponent() })
        .unwrap_or(0);
    let aty_scaled: Vec<f64> = aty
        .iter()
        .map(|v| v.shifted(-aty_exp).to_f64().unwrap_or(0.0))
        .collect();
    let ata_refs: Vec<&[f64]> = ata.iter().map(|r| r.as_slice()).collect();
    let u_coeffs: Vec<ScaledFloat> = Matrix::from_rows(&ata_refs)?
        .solve(&aty_scaled)?
        .iter()
        .map(|c| ScaledFloat::from_f64(*c).shifted(aty_exp))
        .collect();
    // Convert sum_k c_k ((x-m)/s)^k back to ascending x basis
    // by repeated polynomial multiplication by (x-m)/s, all
    // scaled: basis coefficients like (m/s)^k overflow f64
    // for large-offset x at higher degrees even when the
    // converted coefficients are finite.
    let ratio = mean_x.div(scale); // m / s
    let inv_scale = ScaledFloat::from_f64(1.0).div(scale);
    let mut coeffs = vec![ScaledFloat::zero(); p];
    let mut basis = vec![ScaledFloat::from_f64(1.0)]; // ((x-m)/s)^0
    for (k, c) in u_coeffs.iter().enumerate() {
        for (i, b) in basis.iter().enumerate() {
            coeffs[i] = coeffs[i].add(c.mul(*b));
        }
        if k < degree {
            // basis *= (x - m)/s
            let mut next = vec![ScaledFloat::zero(); basis.len() + 1];
            for (i, b) in basis.iter().enumerate() {
                next[i] = next[i].add(b.mul(ratio).neg());
                next[i + 1] = next[i + 1].add(b.mul(inv_scale));
            }
            basis = next;
        }
    }
    let coeffs: Vec<f64> = coeffs.iter().map(|c| c.to_f64()).collect::<Option<_>>()?;
    // Residual sums of squares scaled: residuals near
    // 1e308 square past the f64 range, but rmse and the
    // r-squared ratio are still finite.
    let mean_y = mean_of(ys);
    let (mut ss_res, mut ss_tot) = (ScaledFloat::zero(), ScaledFloat::zero());
    let mut max_abs = ScaledFloat::zero();
    for (x, y) in xs.iter().zip(ys) {
        let pred = poly_eval(&coeffs, *x)?;
        let res = ScaledFloat::from_f64(*y).sub(ScaledFloat::from_f64(pred));
        ss_res = ss_res.add(res.mul(res));
        let dev_y = ScaledFloat::from_f64(*y).sub(mean_y);
        ss_tot = ss_tot.add(dev_y.mul(dev_y));
        if res.cmp_abs(max_abs) == std::cmp::Ordering::Greater {
            max_abs = res.abs();
        }
    }
    let r_squared = if ss_tot.is_zero() {
        if ss_res.is_zero() {
            1.0
        } else {
            0.0
        }
    } else {
        1.0 - ss_res.div(ss_tot).to_f64()?
    };
    if !r_squared.is_finite() {
        return None;
    }
    Some(PolyFit {
        coeffs,
        r_squared,
        rmse: ss_res.div_f64(n).sqrt().to_f64()?,
        max_abs_residual: max_abs.to_f64()?,
    })
}

// ---------- safeguarded root finding & quadrature ----------

/// A located root with its residual and iteration count, so
/// callers can judge quality instead of trusting blindly.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RootResult {
    pub root: f64,
    pub residual: f64,
    pub iterations: usize,
}

fn eval_expr(expr: &str, x: f64) -> Option<f64> {
    evaluate_with_x(expr, AngleMode::Rad, x)
        .ok()
        .filter(|v| v.is_finite())
}

fn check_bracket(expr: &str, lo: f64, hi: f64) -> Option<(f64, f64)> {
    if expr.is_empty() || expr.len() > 4096 || !lo.is_finite() || !hi.is_finite() || lo >= hi {
        return None;
    }
    let flo = eval_expr(expr, lo)?;
    let fhi = eval_expr(expr, hi)?;
    Some((flo, fhi))
}

/// Bisection on a sign-changing bracket. Guaranteed to keep
/// the root bracketed; stops when the bracket is within
/// `tol` (absolute, or relative for large roots) or f(mid)
/// is exactly zero. `None` when the bracket does not straddle
/// a sign change or evaluation fails inside it.
pub fn bisect_root(expr: &str, lo: f64, hi: f64, tol: f64) -> Option<RootResult> {
    if !tol.is_finite() || tol <= 0.0 {
        return None;
    }
    let (mut flo, fhi) = check_bracket(expr, lo, hi)?;
    if flo == 0.0 {
        return Some(RootResult {
            root: lo,
            residual: 0.0,
            iterations: 0,
        });
    }
    if fhi == 0.0 {
        return Some(RootResult {
            root: hi,
            residual: 0.0,
            iterations: 0,
        });
    }
    if (flo < 0.0) == (fhi < 0.0) {
        return None;
    }
    let (mut a, mut b) = (lo, hi);
    for i in 1..=MAX_ROOT_ITERATIONS {
        let mid = a / 2.0 + b / 2.0;
        if mid == a || mid == b {
            // Bracket exhausted at f64 resolution.
            let root = if flo.abs() < fhi.abs() { a } else { b };
            return Some(RootResult {
                root,
                residual: eval_expr(expr, root)?,
                iterations: i,
            });
        }
        let fm = eval_expr(expr, mid)?;
        if fm == 0.0 || (b - a) / 2.0 <= tol.max(mid.abs() * f64::EPSILON * 4.0) {
            return Some(RootResult {
                root: mid,
                residual: fm,
                iterations: i,
            });
        }
        if (fm < 0.0) == (flo < 0.0) {
            a = mid;
            flo = fm;
        } else {
            b = mid;
        }
    }
    // Iteration cap exhausted: only report the midpoint if
    // the bracket actually shrank to tolerance. A huge
    // bracket ([-1e308, 1e308]) needs ~1100 halvings, so 200
    // iterations leave a ~1e248-wide bracket whose midpoint
    // is not a root in any sense; refuse instead of dressing
    // the unconverged iterate up as one.
    let mid = a / 2.0 + b / 2.0;
    if (b - a) / 2.0 > tol.max(mid.abs() * f64::EPSILON * 4.0) {
        return None;
    }
    Some(RootResult {
        root: mid,
        residual: eval_expr(expr, mid)?,
        iterations: MAX_ROOT_ITERATIONS,
    })
}

/// Illinois false-position: secant-speed convergence while
/// keeping a sign-changing bracket (the retained endpoint's
/// function value is halved to break one-sided stagnation).
/// Same bracket contract as [`bisect_root`].
pub fn illinois_root(expr: &str, lo: f64, hi: f64, tol: f64) -> Option<RootResult> {
    if !tol.is_finite() || tol <= 0.0 {
        return None;
    }
    let (mut flo, mut fhi) = check_bracket(expr, lo, hi)?;
    if flo == 0.0 {
        return Some(RootResult {
            root: lo,
            residual: 0.0,
            iterations: 0,
        });
    }
    if fhi == 0.0 {
        return Some(RootResult {
            root: hi,
            residual: 0.0,
            iterations: 0,
        });
    }
    if (flo < 0.0) == (fhi < 0.0) {
        return None;
    }
    let (mut a, mut b) = (lo, hi);
    let mut side = 0i32;
    for i in 1..=MAX_ROOT_ITERATIONS {
        // False-position intercept; fall back to midpoint if
        // it lands outside the bracket (rounding).
        let mut x = (a * fhi - b * flo) / (fhi - flo);
        if !x.is_finite() || x <= a.min(b) || x >= a.max(b) {
            x = a / 2.0 + b / 2.0;
        }
        let fx = eval_expr(expr, x)?;
        if fx == 0.0 || (b - a).abs() <= tol.max(x.abs() * f64::EPSILON * 4.0) {
            return Some(RootResult {
                root: x,
                residual: fx,
                iterations: i,
            });
        }
        if (fx < 0.0) == (fhi < 0.0) {
            b = x;
            fhi = fx;
            if side == 1 {
                flo *= 0.5;
            }
            side = 1;
        } else if (fx < 0.0) == (flo < 0.0) {
            a = x;
            flo = fx;
            if side == -1 {
                fhi *= 0.5;
            }
            side = -1;
        } else {
            return Some(RootResult {
                root: x,
                residual: fx,
                iterations: i,
            });
        }
    }
    // Same honesty rule as bisect_root: an unconverged
    // bracket at the iteration cap is a refusal, not a root.
    let mid = a / 2.0 + b / 2.0;
    if (b - a) > tol.max(mid.abs() * f64::EPSILON * 4.0) {
        return None;
    }
    Some(RootResult {
        root: mid,
        residual: eval_expr(expr, mid)?,
        iterations: MAX_ROOT_ITERATIONS,
    })
}

/// Newton iteration with a numerical derivative, safeguarded
/// by a sign-changing bracket: any Newton step that leaves
/// the bracket (or a near-zero derivative) falls back to
/// bisection, so it cannot diverge the way raw Newton can.
pub fn newton_root_bracketed(expr: &str, lo: f64, hi: f64, tol: f64) -> Option<RootResult> {
    if !tol.is_finite() || tol <= 0.0 {
        return None;
    }
    let (mut flo, mut fhi) = check_bracket(expr, lo, hi)?;
    if flo == 0.0 {
        return Some(RootResult {
            root: lo,
            residual: 0.0,
            iterations: 0,
        });
    }
    if fhi == 0.0 {
        return Some(RootResult {
            root: hi,
            residual: 0.0,
            iterations: 0,
        });
    }
    if (flo < 0.0) == (fhi < 0.0) {
        return None;
    }
    let (mut a, mut b) = (lo, hi);
    let mut x = a / 2.0 + b / 2.0;
    for i in 1..=MAX_ROOT_ITERATIONS {
        let fx = eval_expr(expr, x)?;
        if fx == 0.0 {
            return Some(RootResult {
                root: x,
                residual: fx,
                iterations: i,
            });
        }
        if (fx < 0.0) == (flo < 0.0) {
            a = x;
            flo = fx;
        } else {
            b = x;
            fhi = fx;
        }
        if (b - a) <= tol.max(x.abs() * f64::EPSILON * 4.0) {
            return Some(RootResult {
                root: x,
                residual: fx,
                iterations: i,
            });
        }
        // Central-difference derivative, step scaled to x.
        let h = (x.abs().max(1.0)) * 1e-6;
        let deriv = match (eval_expr(expr, x + h), eval_expr(expr, x - h)) {
            (Some(fp), Some(fm)) => (fp - fm) / (2.0 * h),
            _ => f64::NAN,
        };
        let newton = if deriv.is_finite() && deriv != 0.0 {
            x - fx / deriv
        } else {
            f64::NAN
        };
        x = if newton.is_finite() && newton > a && newton < b {
            newton
        } else {
            a / 2.0 + b / 2.0
        };
        let _ = fhi;
    }
    // Same honesty rule as bisect_root: refuse an
    // unconverged bracket instead of reporting the last
    // iterate as a root.
    if (b - a) > tol.max(x.abs() * f64::EPSILON * 4.0) {
        return None;
    }
    Some(RootResult {
        root: x,
        residual: eval_expr(expr, x)?,
        iterations: MAX_ROOT_ITERATIONS,
    })
}

/// Composite Simpson integral with a Richardson error
/// estimate (comparing `n` and `2n` panels). Distinct from
/// the graph module's adaptive Simpson: fixed panel count,
/// explicit error estimate, honest `None` if the integrand
/// is non-finite anywhere on the grid. `panels` must be even
/// and is capped at 100_000.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Quadrature {
    pub value: f64,
    pub error_estimate: f64,
    pub panels: usize,
}

/// Grid point `lo + (hi - lo) * t` in the overflow-safe
/// interpolation form: the width itself overflows for
/// opposite-signed huge bounds, the points do not.
fn grid_point(lo: f64, hi: f64, i: usize, panels: usize) -> f64 {
    if i == 0 {
        lo
    } else if i == panels {
        hi
    } else {
        let t = i as f64 / panels as f64;
        lo * (1.0 - t) + hi * t
    }
}

fn simpson(expr: &str, lo: f64, hi: f64, panels: usize) -> Option<ScaledFloat> {
    // Weighted sum and width both scaled: a tiny constant
    // over [-1e308, 1e308] integrates to 2 although the
    // width overflows, and a huge constant over a narrow
    // range integrates finitely although the weighted sum
    // overflows.
    let mut sum = ScaledFloat::from_f64(eval_expr(expr, lo)?)
        .add(ScaledFloat::from_f64(eval_expr(expr, hi)?));
    for i in 1..panels {
        let coeff = if i % 2 == 1 { 4.0 } else { 2.0 };
        let v = eval_expr(expr, grid_point(lo, hi, i, panels))?;
        sum = sum.add(ScaledFloat::from_f64(v).mul_f64(coeff));
    }
    let width = ScaledFloat::from_f64(hi).sub(ScaledFloat::from_f64(lo));
    Some(sum.mul(width).div_f64(3.0 * panels as f64))
}

pub fn simpson_integral(expr: &str, lo: f64, hi: f64, panels: usize) -> Option<Quadrature> {
    if expr.is_empty()
        || expr.len() > 4096
        || !lo.is_finite()
        || !hi.is_finite()
        || lo == hi
        || panels < 2
        || panels % 2 == 1
        || panels > 100_000
    {
        return None;
    }
    let coarse = simpson(expr, lo, hi, panels)?;
    let fine = simpson(expr, lo, hi, panels * 2)?;
    // Simpson is 4th order: error(fine) ~= (fine-coarse)/15.
    let error = fine.sub(coarse).div_f64(15.0);
    Some(Quadrature {
        value: fine.add(error).to_f64()?,
        error_estimate: error.abs().to_f64()?,
        panels: panels * 2,
    })
}

/// Composite trapezoid integral with Richardson error
/// estimate (2nd order: error ~= (fine-coarse)/3). Useful
/// for periodic integrands where trapezoid excels.
pub fn trapezoid_integral(expr: &str, lo: f64, hi: f64, panels: usize) -> Option<Quadrature> {
    if expr.is_empty()
        || expr.len() > 4096
        || !lo.is_finite()
        || !hi.is_finite()
        || lo == hi
        || panels == 0
        || panels > 100_000
    {
        return None;
    }
    let trap = |n: usize| -> Option<ScaledFloat> {
        let mut sum = ScaledFloat::from_f64(eval_expr(expr, lo)?)
            .add(ScaledFloat::from_f64(eval_expr(expr, hi)?))
            .mul_f64(0.5);
        for i in 1..n {
            let v = eval_expr(expr, grid_point(lo, hi, i, n))?;
            sum = sum.add(ScaledFloat::from_f64(v));
        }
        let width = ScaledFloat::from_f64(hi).sub(ScaledFloat::from_f64(lo));
        Some(sum.mul(width).div_f64(n as f64))
    };
    let coarse = trap(panels)?;
    let fine = trap(panels * 2)?;
    let error = fine.sub(coarse).div_f64(3.0);
    Some(Quadrature {
        value: fine.add(error).to_f64()?,
        error_estimate: error.abs().to_f64()?,
        panels: panels * 2,
    })
}

// ---------- Leap-5: applied numerics depth ----------
//
// Matrix factorisations (QR, Cholesky, symmetric eigen),
// polynomial arithmetic and real-root isolation,
// interpolation (Newton, barycentric, natural cubic spline),
// one-dimensional optimisation (golden section, Brent), and
// FFT-based convolution. Same contract as the rest of this
// module: caps are explicit, non-finite / singular /
// rank-deficient / oversized inputs return `None`, never a
// panic or a silently wrong number.

/// Largest interpolation dataset accepted.
pub const MAX_INTERPOLATION_POINTS: usize = 1_000;
/// Largest FFT length accepted (must be a power of two).
pub const MAX_FFT_LEN: usize = 65_536;
/// Largest naive DFT length accepted.
pub const MAX_DFT_LEN: usize = 1_024;
/// Iteration cap for optimisation searches.
pub const MAX_OPTIMIZE_ITERATIONS: usize = 500;

/// Least-squares result: solution, residual norm `||Ax-b||`,
/// and the numerical rank that was verified full.
#[derive(Clone, Debug, PartialEq)]
pub struct LeastSquares {
    pub x: Vec<f64>,
    pub residual_norm: f64,
    pub rank: usize,
}

/// Symmetric eigendecomposition: eigenvalues sorted
/// descending, eigenvectors as the columns of `vectors`
/// (orthonormal; sign normalised so each column's largest
/// component is positive).
#[derive(Clone, Debug, PartialEq)]
pub struct EigenDecomposition {
    pub values: Vec<f64>,
    pub vectors: Matrix,
}

impl Matrix {
    pub fn sub(&self, other: &Matrix) -> Option<Matrix> {
        if self.rows != other.rows || self.cols != other.cols {
            return None;
        }
        let data: Vec<f64> = self
            .data
            .iter()
            .zip(&other.data)
            .map(|(a, b)| a - b)
            .collect();
        data.iter().all(|v| v.is_finite()).then_some(Matrix {
            rows: self.rows,
            cols: self.cols,
            data,
        })
    }

    pub fn scale(&self, factor: f64) -> Option<Matrix> {
        if !factor.is_finite() {
            return None;
        }
        let data: Vec<f64> = self.data.iter().map(|v| v * factor).collect();
        data.iter().all(|v| v.is_finite()).then_some(Matrix {
            rows: self.rows,
            cols: self.cols,
            data,
        })
    }

    /// Frobenius norm, overflow-safe via `hypot` folding
    /// (entries near 1e308 give a finite norm when the true
    /// norm is representable, `None` only past that).
    pub fn norm_frobenius(&self) -> Option<f64> {
        let n = self.data.iter().copied().fold(0.0, f64::hypot);
        n.is_finite().then_some(n)
    }

    /// Maximum absolute column sum.
    pub fn norm_one(&self) -> Option<f64> {
        let mut best = 0.0f64;
        for c in 0..self.cols {
            let s: f64 = (0..self.rows)
                .map(|r| self.data[r * self.cols + c].abs())
                .sum();
            if !s.is_finite() {
                return None;
            }
            best = best.max(s);
        }
        Some(best)
    }

    /// Maximum absolute row sum.
    pub fn norm_inf(&self) -> Option<f64> {
        let mut best = 0.0f64;
        for r in 0..self.rows {
            let s: f64 = (0..self.cols)
                .map(|c| self.data[r * self.cols + c].abs())
                .sum();
            if !s.is_finite() {
                return None;
            }
            best = best.max(s);
        }
        Some(best)
    }

    /// Symmetry within a relative tolerance (exact equality
    /// is too strict for matrices built by arithmetic).
    pub fn is_symmetric(&self) -> bool {
        if self.rows != self.cols {
            return false;
        }
        // Per-pair relative tolerance: a global scale waved
        // through [[1e308, 1], [0, 1]], and Cholesky/eigen
        // then read a symmetrised matrix the caller did not
        // supply.
        (0..self.rows).all(|r| {
            (r + 1..self.cols).all(|c| {
                let (x, y) = (self.data[r * self.cols + c], self.data[c * self.cols + r]);
                (x - y).abs() <= 1e-10 * x.abs().max(y.abs())
            })
        })
    }

    /// Cholesky factor `L` with `A = L L^T`. `None` unless
    /// `A` is symmetric positive definite: a non-positive
    /// pivot (indefinite or merely semidefinite input) fails
    /// honestly instead of taking `sqrt` of a negative.
    pub fn cholesky(&self) -> Option<Matrix> {
        if self.rows != self.cols || !self.is_symmetric() {
            return None;
        }
        let n = self.rows;
        // Diagonal equilibration B = D A D with D a power of
        // two per row so B_ii = O(1): a global pivot
        // tolerance called diag(1e308, 1) semidefinite
        // (second pivot 1 << scale * eps). L = D^-1 L_B.
        let mut row_exp = vec![0i64; n];
        for i in 0..n {
            let d = self.data[i * n + i];
            if !(d > 0.0) {
                return None; // PD requires positive diagonal
            }
            row_exp[i] = -(frexp(d).1.div_euclid(2));
        }
        let mut b = vec![0.0; n * n];
        for i in 0..n {
            for j in 0..n {
                b[i * n + j] = ScaledFloat::from_f64(self.data[i * n + j])
                    .shifted(row_exp[i] + row_exp[j])
                    .to_f64()?;
            }
        }
        let scale = b.iter().fold(0.0f64, |m, v| m.max(v.abs()));
        let tol = scale * f64::EPSILON * n as f64 * 4.0;
        let mut l = vec![0.0; n * n];
        for i in 0..n {
            for j in 0..=i {
                let mut sum = b[i * n + j];
                for k in 0..j {
                    sum -= l[i * n + k] * l[j * n + k];
                }
                if i == j {
                    if !sum.is_finite() || sum <= tol {
                        return None;
                    }
                    l[i * n + i] = sum.sqrt();
                } else {
                    l[i * n + j] = sum / l[j * n + j];
                    if !l[i * n + j].is_finite() {
                        return None;
                    }
                }
            }
        }
        for i in 0..n {
            for j in 0..=i {
                l[i * n + j] = ScaledFloat::from_f64(l[i * n + j])
                    .shifted(-row_exp[i])
                    .to_f64()?;
            }
        }
        Some(Matrix {
            rows: n,
            cols: n,
            data: l,
        })
    }

    /// Solve `A x = b` for symmetric positive definite `A`
    /// via Cholesky forward/back substitution (about twice
    /// as fast and more stable than general elimination when
    /// it applies; `None` when it does not).
    pub fn cholesky_solve(&self, b: &[f64]) -> Option<Vec<f64>> {
        if b.len() != self.rows || b.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let l = self.cholesky()?;
        let n = self.rows;
        // Forward: L y = b.
        let mut y = vec![0.0; n];
        for i in 0..n {
            let mut sum = b[i];
            for k in 0..i {
                sum -= l.data[i * n + k] * y[k];
            }
            y[i] = sum / l.data[i * n + i];
            if !y[i].is_finite() {
                return None;
            }
        }
        // Back: L^T x = y.
        let mut x = vec![0.0; n];
        for i in (0..n).rev() {
            let mut sum = y[i];
            for k in i + 1..n {
                sum -= l.data[k * n + i] * x[k];
            }
            x[i] = sum / l.data[i * n + i];
            if !x[i].is_finite() {
                return None;
            }
        }
        Some(x)
    }

    /// Householder QR: `A = Q R` with `Q` orthogonal
    /// (m x m) and `R` upper trapezoidal (m x n). Requires
    /// `rows >= cols`; wide matrices are refused rather than
    /// silently transposed into a different problem.
    pub fn qr(&self) -> Option<(Matrix, Matrix)> {
        let (m, n) = (self.rows, self.cols);
        if m < n {
            return None;
        }
        // Equilibrate each column by a power of two so its
        // largest entry is O(1): unscaled, a column norm can
        // overflow to inf and the reflector was skipped
        // (Q = I, R = A returned as a decomposition), while
        // a single global prescale flushed a 1e-200 column
        // next to a 1e200 column to zero. Q is invariant
        // under column scaling; R columns are scaled back
        // at the end, and a true R entry past f64 range
        // refuses honestly.
        let mut col_exp = vec![0i64; n];
        for c in 0..n {
            let max_abs = (0..m)
                .map(|row| self.data[row * n + c].abs())
                .fold(0.0, f64::max);
            if max_abs > 0.0 {
                col_exp[c] = frexp(max_abs).1;
            }
        }
        let mut r: Vec<f64> = self
            .data
            .iter()
            .enumerate()
            .map(|(idx, &x)| scale_pow2(x, -col_exp[idx % n]))
            .collect();
        let mut q = vec![0.0; m * m];
        for i in 0..m {
            q[i * m + i] = 1.0;
        }
        for k in 0..n {
            // Reflector for the column segment R[k..m][k].
            let norm = (k..m).map(|i| r[i * n + k]).fold(0.0, f64::hypot);
            if norm == 0.0 {
                continue; // already zero below the diagonal
            }
            let alpha = if r[k * n + k] >= 0.0 { -norm } else { norm };
            let mut v: Vec<f64> = (k..m).map(|i| r[i * n + k]).collect();
            v[0] -= alpha;
            let vnorm = v.iter().copied().fold(0.0, f64::hypot);
            if vnorm == 0.0 || !vnorm.is_finite() {
                continue;
            }
            for x in &mut v {
                *x /= vnorm;
            }
            // R[k..][k..] -= 2 v (v^T R[k..][k..])
            for c in k..n {
                let dot: f64 = (0..m - k).map(|i| v[i] * r[(k + i) * n + c]).sum();
                for i in 0..m - k {
                    r[(k + i) * n + c] -= 2.0 * v[i] * dot;
                }
            }
            // Q[:, k..] -= 2 (Q[:, k..] v) v^T  (builds
            // Q = H_0 H_1 ... so that A = Q R).
            for row in 0..m {
                let dot: f64 = (0..m - k).map(|i| q[row * m + k + i] * v[i]).sum();
                for i in 0..m - k {
                    q[row * m + k + i] -= 2.0 * dot * v[i];
                }
            }
            // Exact zeros below the diagonal (rounding dust
            // there would break triangular solves).
            r[k * n + k] = alpha;
            for i in k + 1..m {
                r[i * n + k] = 0.0;
            }
        }
        for (idx, x) in r.iter_mut().enumerate() {
            *x = scale_pow2(*x, col_exp[idx % n]);
        }
        if r.iter().chain(&q).any(|v| !v.is_finite()) {
            return None;
        }
        Some((
            Matrix {
                rows: m,
                cols: m,
                data: q,
            },
            Matrix {
                rows: m,
                cols: n,
                data: r,
            },
        ))
    }

    /// Least-squares solution of `A x ~= b` (rows >= cols)
    /// via Householder QR — no normal equations, so the
    /// condition number is not squared. `None` when `A` is
    /// rank-deficient within a relative pivot tolerance:
    /// returning one arbitrary minimiser would hide that the
    /// problem has infinitely many.
    pub fn least_squares(&self, b: &[f64]) -> Option<LeastSquares> {
        if b.len() != self.rows || b.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let (m, n) = (self.rows, self.cols);
        let (q, r) = self.qr()?;
        // Rank tolerance per column, relative to that
        // column's norm: a global tolerance called
        // diag(1e200, 1) rank deficient.
        for i in 0..n {
            let col_norm = (0..m)
                .map(|row| self.data[row * n + i])
                .fold(0.0, f64::hypot);
            let tol = col_norm * f64::EPSILON * m.max(n) as f64 * 8.0;
            if r.data[i * n + i].abs() <= tol {
                return None; // rank deficient
            }
        }
        // y = Q^T b, then back-substitute R[0..n] x = y[0..n],
        // in scaled arithmetic so huge b / R entries do not
        // overflow through intermediate sums.
        let y: Vec<ScaledFloat> = (0..m)
            .map(|c| {
                (0..m).fold(ScaledFloat::zero(), |acc, row| {
                    acc.add(
                        ScaledFloat::from_f64(q.data[row * m + c])
                            .mul(ScaledFloat::from_f64(b[row])),
                    )
                })
            })
            .collect();
        let mut x_sf = vec![ScaledFloat::zero(); n];
        for i in (0..n).rev() {
            let mut sum = y[i];
            for c in i + 1..n {
                sum = sum.sub(ScaledFloat::from_f64(r.data[i * n + c]).mul(x_sf[c]));
            }
            x_sf[i] = sum.div_f64(r.data[i * n + i]);
        }
        let x: Vec<f64> = x_sf
            .iter()
            .map(|v| v.to_f64())
            .collect::<Option<Vec<_>>>()?;
        let fitted = self.mul_vec(&x)?;
        let residual_norm = fitted
            .iter()
            .zip(b)
            .map(|(f, b)| f - b)
            .fold(0.0, f64::hypot);
        residual_norm.is_finite().then_some(LeastSquares {
            x,
            residual_norm,
            rank: n,
        })
    }

    /// Eigendecomposition of a symmetric matrix by cyclic
    /// Jacobi rotations. `None` for non-square or
    /// non-symmetric input, or if the sweeps fail to
    /// converge (they do not for finite symmetric input at
    /// these sizes, but the cap is honest).
    pub fn symmetric_eigen(&self) -> Option<EigenDecomposition> {
        if self.rows != self.cols || !self.is_symmetric() {
            return None;
        }
        let n = self.rows;
        // Jacobi in scaled arithmetic with a relative
        // (Demmel-Veselic) stopping criterion: a global
        // prescale flushed diag(1e308, 1e-308)'s small
        // eigenvalue to 0, and a global off-diagonal
        // tolerance stopped [[1e200, 1], [1, 0]] before the
        // rotation that produces its -1e-200 eigenvalue.
        // Symmetrise exactly first (is_symmetric allows a
        // relative tolerance; Jacobi assumes exact symmetry).
        let mut a: Vec<ScaledFloat> = self
            .data
            .iter()
            .map(|x| ScaledFloat::from_f64(*x))
            .collect();
        for r in 0..n {
            for c in r + 1..n {
                let avg = a[r * n + c].add(a[c * n + r]).mul_f64(0.5);
                a[r * n + c] = avg;
                a[c * n + r] = avg;
            }
        }
        let mut v = vec![0.0; n * n];
        for i in 0..n {
            v[i * n + i] = 1.0;
        }
        // Pair (p, q) needs rotation unless |a_pq| is
        // negligible against sqrt(|a_pp * a_qq|).
        let needs_rotation = |a: &[ScaledFloat], p: usize, q: usize, tol: f64| -> bool {
            let apq = a[p * n + q].abs();
            if apq.is_zero() {
                return false;
            }
            let bound = a[p * n + p]
                .abs()
                .mul(a[q * n + q].abs())
                .sqrt()
                .mul_f64(tol);
            apq.cmp_abs(bound) == std::cmp::Ordering::Greater
        };
        let mut converged = false;
        for _sweep in 0..100 {
            if (0..n).all(|p| (p + 1..n).all(|q| !needs_rotation(&a, p, q, 1e-15))) {
                converged = true;
                break;
            }
            for p in 0..n {
                for q in p + 1..n {
                    if !needs_rotation(&a, p, q, 1e-17) {
                        continue;
                    }
                    let apq = a[p * n + q];
                    // Stable Jacobi rotation (Golub & Van Loan):
                    // tau = (a_qq - a_pp) / (2 a_pq),
                    // t = sign(tau) / (|tau| + sqrt(1 + tau^2)).
                    let tau = a[q * n + q].sub(a[p * n + p]).div(apq.mul_f64(2.0));
                    let sign = if tau.is_negative() { -1.0 } else { 1.0 };
                    let t = ScaledFloat::from_f64(sign).div(
                        tau.abs()
                            .add(ScaledFloat::from_f64(1.0).add(tau.mul(tau)).sqrt()),
                    );
                    let c = ScaledFloat::from_f64(1.0)
                        .div(ScaledFloat::from_f64(1.0).add(t.mul(t)).sqrt());
                    let s_rot = t.mul(c);
                    // Diagonal updates in the t form preserve
                    // small eigenvalues: a_qq += t * a_pq.
                    let app = a[p * n + p].sub(t.mul(apq));
                    let aqq = a[q * n + q].add(t.mul(apq));
                    for k in 0..n {
                        if k == p || k == q {
                            continue;
                        }
                        let akp = a[k * n + p];
                        let akq = a[k * n + q];
                        let new_kp = c.mul(akp).sub(s_rot.mul(akq));
                        let new_kq = s_rot.mul(akp).add(c.mul(akq));
                        a[k * n + p] = new_kp;
                        a[p * n + k] = new_kp;
                        a[k * n + q] = new_kq;
                        a[q * n + k] = new_kq;
                    }
                    a[p * n + p] = app;
                    a[q * n + q] = aqq;
                    a[p * n + q] = ScaledFloat::zero();
                    a[q * n + p] = ScaledFloat::zero();
                    let (cf, sf) = (c.to_f64().unwrap_or(1.0), s_rot.to_f64().unwrap_or(0.0));
                    for k in 0..n {
                        let (vkp, vkq) = (v[k * n + p], v[k * n + q]);
                        v[k * n + p] = cf * vkp - sf * vkq;
                        v[k * n + q] = sf * vkp + cf * vkq;
                    }
                }
            }
            if v.iter().any(|x| !x.is_finite()) {
                return None;
            }
        }
        if !converged && (0..n).any(|p| (p + 1..n).any(|q| needs_rotation(&a, p, q, 1e-12))) {
            return None;
        }
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&i, &j| {
            let (x, y) = (a[i * n + i], a[j * n + j]);
            match (x.is_negative(), y.is_negative()) {
                (true, false) => std::cmp::Ordering::Greater,
                (false, true) => std::cmp::Ordering::Less,
                (false, false) => y.cmp_abs(x),
                (true, true) => x.cmp_abs(y),
            }
        });
        let values: Vec<f64> = order
            .iter()
            .map(|&i| a[i * n + i].to_f64())
            .collect::<Option<Vec<_>>>()?;
        let mut vectors = vec![0.0; n * n];
        for (new_col, &old_col) in order.iter().enumerate() {
            // Sign-normalise: largest component positive.
            let pivot = (0..n)
                .max_by(|&r1, &r2| {
                    v[r1 * n + old_col]
                        .abs()
                        .partial_cmp(&v[r2 * n + old_col].abs())
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .unwrap_or(0);
            let sign = if v[pivot * n + old_col] < 0.0 {
                -1.0
            } else {
                1.0
            };
            for r in 0..n {
                vectors[r * n + new_col] = sign * v[r * n + old_col];
            }
        }
        Some(EigenDecomposition {
            values,
            vectors: Matrix {
                rows: n,
                cols: n,
                data: vectors,
            },
        })
    }
}

// ---------- polynomial arithmetic & real roots ----------

fn poly_trim(coeffs: &[f64]) -> Vec<f64> {
    let mut end = coeffs.len();
    while end > 1 && coeffs[end - 1] == 0.0 {
        end -= 1;
    }
    coeffs[..end].to_vec()
}

/// Sum of two ascending-coefficient polynomials.
pub fn poly_add(a: &[f64], b: &[f64]) -> Option<Vec<f64>> {
    check_coeffs(a)?;
    check_coeffs(b)?;
    let mut out = vec![0.0; a.len().max(b.len())];
    for (i, c) in a.iter().enumerate() {
        out[i] += c;
    }
    for (i, c) in b.iter().enumerate() {
        out[i] += c;
    }
    out.iter().all(|c| c.is_finite()).then(|| poly_trim(&out))
}

/// Product of two polynomials; `None` past the degree cap
/// or on coefficient overflow.
pub fn poly_mul(a: &[f64], b: &[f64]) -> Option<Vec<f64>> {
    check_coeffs(a)?;
    check_coeffs(b)?;
    if a.len() + b.len() - 2 > MAX_POLY_DEGREE {
        return None;
    }
    let mut out = vec![0.0; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            out[i + j] += x * y;
            if !out[i + j].is_finite() {
                return None;
            }
        }
    }
    Some(poly_trim(&out))
}

/// Polynomial long division: `(quotient, remainder)` with
/// `a = quotient * b + remainder`, `deg remainder < deg b`.
/// `None` when `b` is the zero polynomial.
pub fn poly_divmod(a: &[f64], b: &[f64]) -> Option<(Vec<f64>, Vec<f64>)> {
    check_coeffs(a)?;
    check_coeffs(b)?;
    let b = poly_trim(b);
    if b.len() == 1 && b[0] == 0.0 {
        return None;
    }
    let mut rem = poly_trim(a);
    if rem.len() < b.len() {
        return Some((vec![0.0], rem));
    }
    let mut quot = vec![0.0; rem.len() - b.len() + 1];
    let lead = b[b.len() - 1];
    while rem.len() >= b.len() && !(rem.len() == 1 && rem[0] == 0.0) {
        let shift = rem.len() - b.len();
        let factor = rem[rem.len() - 1] / lead;
        if !factor.is_finite() {
            return None;
        }
        quot[shift] = factor;
        for i in 0..b.len() {
            rem[shift + i] -= factor * b[i];
        }
        rem = poly_trim(&rem);
        // Rounding dust in the eliminated leading term can
        // keep the length from shrinking; force progress.
        if rem.len() >= b.len() && rem[rem.len() - 1].abs() <= f64::EPSILON * lead.abs() {
            rem.pop();
            if rem.is_empty() {
                rem = vec![0.0];
            }
        }
    }
    if quot.iter().chain(&rem).any(|c| !c.is_finite()) {
        return None;
    }
    Some((poly_trim(&quot), poly_trim(&rem)))
}

/// Composition `outer(inner(x))`, degree-capped.
pub fn poly_compose(outer: &[f64], inner: &[f64]) -> Option<Vec<f64>> {
    check_coeffs(outer)?;
    check_coeffs(inner)?;
    let outer = poly_trim(outer);
    let inner = poly_trim(inner);
    if (outer.len() - 1) * (inner.len() - 1).max(1) > MAX_POLY_DEGREE && outer.len() > 1 {
        return None;
    }
    // Horner in polynomial arithmetic.
    let mut acc = vec![*outer.last()?];
    for c in outer.iter().rev().skip(1) {
        acc = poly_mul(&acc, &inner)?;
        acc[0] += c;
        if !acc[0].is_finite() {
            return None;
        }
    }
    Some(poly_trim(&acc))
}

fn poly_term_scale(coeffs: &[f64], x: f64) -> f64 {
    // No |x| >= 1 floor: at a critical point near 0 the
    // floor inflated the scale by the high-degree
    // coefficients, mistaking (x^2 - 1e-12)(x - 10)'s
    // critical point 0 for a tangential root.
    let ax = x.abs();
    coeffs
        .iter()
        .enumerate()
        .map(|(i, c)| c.abs() * ax.powi(i as i32))
        .sum()
}

fn poly_bisect(coeffs: &[f64], mut lo: f64, mut hi: f64, mut flo: f64) -> f64 {
    for _ in 0..200 {
        let mid = lo / 2.0 + hi / 2.0;
        if mid == lo || mid == hi {
            break;
        }
        let fm = match poly_eval(coeffs, mid) {
            Some(v) => v,
            None => break,
        };
        if fm == 0.0 {
            return mid;
        }
        if (fm < 0.0) == (flo < 0.0) {
            lo = mid;
            flo = fm;
        } else {
            hi = mid;
        }
    }
    lo / 2.0 + hi / 2.0
}

fn poly_roots_rec(coeffs: &[f64]) -> Vec<f64> {
    let coeffs = poly_trim(coeffs);
    match coeffs.len() {
        0 | 1 => Vec::new(), // constant (zero poly: every x; report none)
        2 => {
            let r = -coeffs[0] / coeffs[1];
            if r.is_finite() {
                vec![r]
            } else {
                Vec::new()
            }
        }
        3 => {
            let (c, b, a) = (coeffs[0], coeffs[1], coeffs[2]);
            let disc = b * b - 4.0 * a * c;
            if disc < 0.0 {
                // Tolerate rounding dust on a double root:
                // a few ulps, not 1e-12 relative — the loose
                // tolerance fabricated a double root for
                // (x-1)^2 + 1e-12, whose discriminant is
                // genuinely negative.
                if disc >= -8.0 * f64::EPSILON * (b * b + (4.0 * a * c).abs()) {
                    vec![-b / (2.0 * a)]
                } else {
                    Vec::new()
                }
            } else if disc == 0.0 {
                vec![-b / (2.0 * a)]
            } else {
                // Cancellation-safe form.
                let q = -0.5 * (b + b.signum() * disc.sqrt());
                let mut roots = vec![q / a, c / q];
                roots.sort_by(|x, y| x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal));
                roots
            }
        }
        _ => {
            // Roots of the derivative partition the line into
            // monotonic segments; each segment holds at most
            // one root, found by sign change / bisection.
            // Tangential (even-multiplicity) roots sit exactly
            // at critical points and are caught by value.
            let deriv = match poly_derivative(&coeffs) {
                Some(d) => d,
                None => return Vec::new(),
            };
            let crits = poly_roots_rec(&deriv);
            // Cauchy bound: every root has |x| <= bound.
            let lead = coeffs[coeffs.len() - 1].abs();
            let bound = 1.0
                + coeffs[..coeffs.len() - 1]
                    .iter()
                    .map(|c| (c / lead).abs())
                    .fold(0.0, f64::max);
            if !bound.is_finite() {
                return Vec::new();
            }
            let mut points = vec![-bound];
            points.extend(crits.iter().copied().filter(|c| c.abs() < bound));
            points.push(bound);
            // Tangential roots at critical points first (see
            // below): segment sign changes within rounding
            // distance of one are the same root seen through
            // an approximate critical point, not neighbours.
            let mut tangential = Vec::new();
            for &c in &crits {
                if let Some(fc) = poly_eval(&coeffs, c) {
                    if fc.abs() <= 1e-10 * poly_term_scale(&coeffs, c) {
                        tangential.push(c);
                    }
                }
            }
            let mut roots = Vec::new();
            for w in points.windows(2) {
                let (lo, hi) = (w[0], w[1]);
                let (flo, fhi) = match (poly_eval(&coeffs, lo), poly_eval(&coeffs, hi)) {
                    (Some(a), Some(b)) => (a, b),
                    _ => continue,
                };
                if flo == 0.0 {
                    roots.push(lo);
                } else if (flo < 0.0) != (fhi < 0.0) && fhi != 0.0 {
                    roots.push(poly_bisect(&coeffs, lo, hi, flo));
                }
            }
            roots.retain(|r| {
                !tangential
                    .iter()
                    .any(|c| (r - c).abs() <= 1e-6 * c.abs().max(bound * 1e-6))
            });
            roots.extend(tangential);
            roots.sort_by(|x, y| x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal));
            // No absolute floor: it merged distinct roots
            // 1e-12 apart. Bound-scaled like the retain above.
            roots.dedup_by(|a, b| (*a - *b).abs() <= 1e-9 * a.abs().max(b.abs()).max(bound * 1e-6));
            roots
        }
    }
}

/// Distinct real roots of a polynomial (ascending
/// coefficients), sorted ascending. Derivative-partition
/// isolation: no grid, so narrow root pairs are not missed
/// the way sampling misses them; even-multiplicity roots
/// are reported once. `None` on hostile coefficients; a
/// constant polynomial (including zero) has no isolated
/// roots and returns an empty vec.
pub fn poly_real_roots(coeffs: &[f64]) -> Option<Vec<f64>> {
    check_coeffs(coeffs)?;
    let trimmed = poly_trim(coeffs);
    // Normalise by the largest coefficient so evaluation
    // near the Cauchy bound cannot overflow spuriously.
    let scale = trimmed.iter().fold(0.0f64, |m, c| m.max(c.abs()));
    if scale == 0.0 {
        return Some(Vec::new());
    }
    let normed: Vec<f64> = trimmed.iter().map(|c| c / scale).collect();
    // Cauchy bound overflow: 1e-320 x^4 - 1 reported an
    // empty root set although roots +-1e80 are
    // representable. Rescale the variable x = s*t with s
    // balancing lead against the largest other coefficient,
    // solve in t, and scale roots back.
    let deg = trimmed.len() - 1;
    if deg >= 2 {
        let lead = trimmed[deg].abs();
        let max_other = trimmed[..deg].iter().fold(0.0f64, |m, c| m.max(c.abs()));
        let bound = 1.0 + max_other / lead;
        if !bound.is_finite() && max_other > 0.0 {
            let log_s = (max_other.ln() - lead.ln()) / deg as f64;
            let k = (log_s / std::f64::consts::LN_2).floor();
            let s_scaled =
                ScaledFloat::from_f64((log_s - k * std::f64::consts::LN_2).exp()).shifted(k as i64);
            let mut transformed: Vec<ScaledFloat> = Vec::with_capacity(trimmed.len());
            let mut s_pow = ScaledFloat::from_f64(1.0);
            for c in &trimmed {
                transformed.push(ScaledFloat::from_f64(*c).mul(s_pow));
                s_pow = s_pow.mul(s_scaled);
            }
            let max_exp = transformed.iter().map(|c| c.exponent()).max().unwrap_or(0);
            let coeffs_t: Vec<f64> = transformed
                .iter()
                .map(|c| c.shifted(-max_exp).to_f64().unwrap_or(0.0))
                .collect();
            let roots_t = poly_roots_rec(&coeffs_t);
            let roots: Option<Vec<f64>> = roots_t
                .iter()
                .map(|t| ScaledFloat::from_f64(*t).mul(s_scaled).to_f64())
                .collect();
            return roots;
        }
    }
    let roots = poly_roots_rec(&normed);
    roots.iter().all(|r| r.is_finite()).then_some(roots)
}

// ---------- interpolation ----------

fn check_nodes(xs: &[f64], ys: &[f64]) -> Option<()> {
    if xs.len() != ys.len() || xs.len() < 2 || xs.len() > MAX_INTERPOLATION_POINTS {
        return None;
    }
    if xs.iter().chain(ys).any(|v| !v.is_finite()) {
        return None;
    }
    // Strictly increasing nodes: duplicates make divided
    // differences divide by zero, and unsorted input is a
    // caller bug we refuse to guess at.
    xs.windows(2).all(|w| w[1] > w[0]).then_some(())
}

/// Whether the f64 Newton path can lose a node or cancel
/// catastrophically: a node flushed to a duplicate under
/// power-of-two scaling, or a node gap more than 80 binades
/// below the span (divided differences then cancel ~that
/// many bits in evaluation).
fn newton_needs_bigfloat(xs: &[f64]) -> bool {
    let gaps: Vec<i64> = xs
        .windows(2)
        .map(|w| {
            ScaledFloat::from_f64(w[1])
                .sub(ScaledFloat::from_f64(w[0]))
                .exponent()
        })
        .collect();
    let span = ScaledFloat::from_f64(xs[xs.len() - 1])
        .sub(ScaledFloat::from_f64(xs[0]))
        .exponent();
    gaps.iter().any(|g| *g < span - 80)
}

/// Newton divided differences in BigFloat at spread-derived
/// precision (proof21): scaling nodes by the largest
/// magnitude flushed a 5e-324 node (or 1e-300 beside 1e300)
/// to a duplicate 0 and refused an ordinary interpolant.
fn newton_coefficients_bigfloat(xs: &[f64], ys: &[f64]) -> Option<Vec<crate::leap14::BigFloat>> {
    use crate::leap14::BigFloat;
    let exps: Vec<i64> = xs
        .iter()
        .chain(ys)
        .filter(|v| **v != 0.0)
        .map(|v| ScaledFloat::from_f64(*v).exponent())
        .collect();
    let spread = exps.iter().max().unwrap_or(&0) - exps.iter().min().unwrap_or(&0);
    let prec = (spread + 256).clamp(256, 2048) as usize;
    let bx: Vec<BigFloat> = xs
        .iter()
        .map(|v| BigFloat::from_f64(*v, prec))
        .collect::<Option<Vec<_>>>()?;
    let mut coef: Vec<BigFloat> = ys
        .iter()
        .map(|v| BigFloat::from_f64(*v, prec))
        .collect::<Option<Vec<_>>>()?;
    for j in 1..xs.len() {
        for i in (j..xs.len()).rev() {
            coef[i] = coef[i].sub(&coef[i - 1])?.div(&bx[i].sub(&bx[i - j])?)?;
        }
    }
    Some(coef)
}

/// Newton divided-difference coefficients for the nodes.
/// Evaluating with [`interpolate_newton`] extrapolates
/// outside the node range (that is what the polynomial
/// does); callers who must not extrapolate should range
/// check, or use [`CubicSpline`], which refuses.
pub fn newton_coefficients(xs: &[f64], ys: &[f64]) -> Option<Vec<f64>> {
    check_nodes(xs, ys)?;
    if newton_needs_bigfloat(xs) {
        return newton_coefficients_bigfloat(xs, ys)?
            .iter()
            .map(|c| c.to_f64())
            .collect();
    }
    // Scale nodes by a power of two: xs[i] - xs[i-j]
    // overflowed for [-1e308, 1e308], zeroing the slope.
    // Scaled coefficients convert back by 2^(-e*j).
    let max_abs = xs.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    let e = if max_abs > 0.0 {
        ScaledFloat::from_f64(max_abs).exponent()
    } else {
        0
    };
    let scaled_xs: Vec<f64> = xs
        .iter()
        .map(|v| {
            ScaledFloat::from_f64(*v)
                .shifted(-e)
                .to_f64()
                .unwrap_or(0.0)
        })
        .collect();
    let mut coef = ys.to_vec();
    for j in 1..xs.len() {
        for i in (j..xs.len()).rev() {
            coef[i] = (coef[i] - coef[i - 1]) / (scaled_xs[i] - scaled_xs[i - j]);
            if !coef[i].is_finite() {
                return None;
            }
        }
    }
    coef.iter()
        .enumerate()
        .map(|(j, c)| ScaledFloat::from_f64(*c).shifted(-e * j as i64).to_f64())
        .collect()
}

pub fn interpolate_newton(xs: &[f64], ys: &[f64], x: f64) -> Option<f64> {
    if !x.is_finite() {
        return None;
    }
    check_nodes(xs, ys)?;
    if newton_needs_bigfloat(xs) {
        use crate::leap14::BigFloat;
        let coef = newton_coefficients_bigfloat(xs, ys)?;
        let prec = 2048usize;
        let bx = BigFloat::from_f64(x, prec)?;
        let mut acc = coef.last()?.clone();
        for i in (0..coef.len() - 1).rev() {
            let node = BigFloat::from_f64(xs[i], prec)?;
            acc = acc.mul(&bx.sub(&node)?)?.add(&coef[i])?;
        }
        return acc.to_f64();
    }
    // Evaluate in power-of-two scaled coordinates (same
    // polynomial value): x - xs[i] overflowed for opposite
    // extremes although the midpoint value is ordinary.
    let max_abs = xs.iter().fold(x.abs(), |m, v| m.max(v.abs()));
    let e = if max_abs > 0.0 {
        ScaledFloat::from_f64(max_abs).exponent()
    } else {
        0
    };
    let scaled_xs: Vec<f64> = xs
        .iter()
        .map(|v| {
            ScaledFloat::from_f64(*v)
                .shifted(-e)
                .to_f64()
                .unwrap_or(0.0)
        })
        .collect();
    let scaled_x = ScaledFloat::from_f64(x).shifted(-e).to_f64()?;
    let mut coef = ys.to_vec();
    for j in 1..xs.len() {
        for i in (j..xs.len()).rev() {
            coef[i] = (coef[i] - coef[i - 1]) / (scaled_xs[i] - scaled_xs[i - j]);
            if !coef[i].is_finite() {
                return None;
            }
        }
    }
    let mut acc = *coef.last()?;
    for i in (0..coef.len() - 1).rev() {
        acc = acc * (scaled_x - scaled_xs[i]) + coef[i];
        if !acc.is_finite() {
            return None;
        }
    }
    Some(acc)
}

/// Barycentric weights for Lagrange interpolation (the
/// numerically stable form for arbitrary nodes).
pub fn barycentric_weights(xs: &[f64]) -> Option<Vec<f64>> {
    if xs.len() < 2 || xs.len() > MAX_INTERPOLATION_POINTS {
        return None;
    }
    if xs.iter().any(|v| !v.is_finite()) || xs.windows(2).any(|w| w[1] <= w[0]) {
        return None;
    }
    // Scaled products, then a common power-of-two
    // rescaling (weights are defined up to a shared
    // factor): raw products overflowed at the 1000-node
    // cap (999!) although interpolation is ordinary.
    let mut scaled_weights: Vec<ScaledFloat> = Vec::with_capacity(xs.len());
    for i in 0..xs.len() {
        let mut prod = ScaledFloat::from_f64(1.0);
        for j in 0..xs.len() {
            if i != j {
                prod = prod.mul(ScaledFloat::from_f64(xs[i]).sub(ScaledFloat::from_f64(xs[j])));
            }
        }
        if prod.is_zero() {
            return None;
        }
        scaled_weights.push(ScaledFloat::from_f64(1.0).div(prod));
    }
    let max_exp = scaled_weights
        .iter()
        .map(|w| w.exponent())
        .max()
        .unwrap_or(0);
    // Refuse rather than flush: a weight more than ~1074
    // binades below the largest became exactly 0.0, silently
    // dropping its node for any caller using the weights
    // (proof21). interpolate_barycentric does not need the
    // f64 weights in that regime and routes around this.
    scaled_weights
        .iter()
        .map(|w| match w.shifted(-max_exp).to_f64() {
            Some(v) if v != 0.0 => Some(v),
            _ => None,
        })
        .collect()
}

pub fn interpolate_barycentric(xs: &[f64], ys: &[f64], x: f64) -> Option<f64> {
    if !x.is_finite() {
        return None;
    }
    check_nodes(xs, ys)?;
    // Exact node hit: return the value, do not divide by 0.
    if let Some(i) = xs.iter().position(|&node| node == x) {
        return Some(ys[i]);
    }
    // Terms accumulated in BigFloat, not via the
    // common-scaled f64 weights: a weight more than ~1074
    // binades below the largest flushed to 0 there and
    // dropped its node from the interpolant (clustered
    // nodes at 0, 5e-324, 1 read 0 at x = 1/2 for y = x^2
    // instead of 1/4, proof20). ScaledFloat terms are not
    // enough either: the cluster terms cancel ~1078 bits
    // against each other, so the working precision is set
    // from the term exponent spread. Spreads past the
    // BigFloat cap refuse rather than guess.
    let mut scaled_terms: Vec<ScaledFloat> = Vec::with_capacity(xs.len());
    for i in 0..xs.len() {
        let mut prod = ScaledFloat::from_f64(1.0);
        for j in 0..xs.len() {
            if i != j {
                prod = prod.mul(ScaledFloat::from_f64(xs[i]).sub(ScaledFloat::from_f64(xs[j])));
            }
        }
        if prod.is_zero() {
            return None;
        }
        scaled_terms.push(
            ScaledFloat::from_f64(1.0)
                .div(prod)
                .div(ScaledFloat::from_f64(x).sub(ScaledFloat::from_f64(xs[i]))),
        );
    }
    let exps: Vec<i64> = scaled_terms
        .iter()
        .filter(|t| !t.is_zero())
        .map(|t| t.exponent())
        .collect();
    let spread = exps.iter().max().unwrap_or(&0) - exps.iter().min().unwrap_or(&0);
    if spread <= 1024 {
        // No term flushes under a common f64 scaling, so try
        // the ordinary f64 weight path (O(n^2) cheap; the
        // BigFloat path at the 1000-node cap took over a
        // minute in debug) — but only keep its answer when
        // neither sum cancels catastrophically. Clustered
        // nodes [0, 2^-500, 1] have term spread ~501, inside
        // this gate, yet the denominator cancels 501 bits
        // and the f64 path read 1.0 for 0.25 (proof21).
        if let Some(weights) = barycentric_weights(xs) {
            let (mut num, mut den) = (0.0, 0.0);
            let (mut num_abs, mut den_abs) = (0.0, 0.0);
            for i in 0..xs.len() {
                let term = weights[i] / (x - xs[i]);
                num += term * ys[i];
                den += term;
                num_abs += (term * ys[i]).abs();
                den_abs += term.abs();
            }
            let cancels =
                |sum: f64, abs_sum: f64| abs_sum > 0.0 && sum.abs() <= abs_sum * 2f64.powi(-40);
            if !cancels(num, num_abs) && !cancels(den, den_abs) {
                let value = num / den;
                return value.is_finite().then_some(value);
            }
        }
    }
    if spread > 1888 {
        return None;
    }
    let prec = (spread + 192).clamp(192, 2048) as usize;
    use crate::leap14::BigFloat;
    let mut num = BigFloat::zero(prec)?;
    let mut den = BigFloat::zero(prec)?;
    for i in 0..xs.len() {
        let mut prod = BigFloat::one(prec)?;
        for j in 0..xs.len() {
            if i != j {
                prod = prod.mul(
                    &BigFloat::from_f64(xs[i], prec)?.sub(&BigFloat::from_f64(xs[j], prec)?)?,
                )?;
            }
        }
        if prod.is_zero() {
            return None;
        }
        let term = BigFloat::one(prec)?
            .div(&prod)?
            .div(&BigFloat::from_f64(x, prec)?.sub(&BigFloat::from_f64(xs[i], prec)?)?)?;
        num = num.add(&term.mul(&BigFloat::from_f64(ys[i], prec)?)?)?;
        den = den.add(&term)?;
    }
    if den.is_zero() {
        return None;
    }
    num.div(&den)?.to_f64()
}

/// Natural cubic spline (zero second derivative at the
/// ends). Unlike the polynomial interpolants it refuses to
/// extrapolate: evaluation outside the node range is
/// `None`, because a spline extension is invention.
///
/// Nodes, gaps and second derivatives are kept in
/// `ScaledFloat` (proof21): power-of-two node scaling
/// flushed the middle node of [0, 1e-300, 1e300] onto 0,
/// and its second derivative 3e-600 is itself below f64
/// range although M*h^2 = 3 moves the value. Scaled
/// arithmetic carries both without a common scale.
#[derive(Clone, Debug, PartialEq)]
pub struct CubicSpline {
    xs: Vec<f64>,
    ys: Vec<f64>,
    second: Vec<ScaledFloat>,
}

impl CubicSpline {
    pub fn new(xs: &[f64], ys: &[f64]) -> Option<CubicSpline> {
        check_nodes(xs, ys)?;
        let n = xs.len();
        let sf = ScaledFloat::from_f64;
        let h: Vec<ScaledFloat> = xs.windows(2).map(|w| sf(w[1]).sub(sf(w[0]))).collect();
        // Tridiagonal system for interior second derivatives,
        // solved with the Thomas algorithm (diagonally
        // dominant by construction, no pivoting needed), in
        // scaled arithmetic throughout.
        let mut second = vec![ScaledFloat::zero(); n];
        if n > 2 {
            let m = n - 2;
            let (mut a, mut b, mut c, mut d) = (
                vec![ScaledFloat::zero(); m],
                vec![ScaledFloat::zero(); m],
                vec![ScaledFloat::zero(); m],
                vec![ScaledFloat::zero(); m],
            );
            for i in 0..m {
                a[i] = h[i];
                b[i] = h[i].add(h[i + 1]).mul_f64(2.0);
                c[i] = h[i + 1];
                let slope_hi = sf(ys[i + 2]).sub(sf(ys[i + 1])).div(h[i + 1]);
                let slope_lo = sf(ys[i + 1]).sub(sf(ys[i])).div(h[i]);
                d[i] = slope_hi.sub(slope_lo).mul_f64(6.0);
                if !d[i].is_finite() {
                    return None;
                }
            }
            for i in 1..m {
                let factor = a[i].div(b[i - 1]);
                b[i] = b[i].sub(factor.mul(c[i - 1]));
                d[i] = d[i].sub(factor.mul(d[i - 1]));
                if b[i].is_zero() || !b[i].is_finite() || !d[i].is_finite() {
                    return None;
                }
            }
            let mut interior = vec![ScaledFloat::zero(); m];
            for i in (0..m).rev() {
                let next = if i + 1 < m {
                    interior[i + 1]
                } else {
                    ScaledFloat::zero()
                };
                interior[i] = d[i].sub(c[i].mul(next)).div(b[i]);
                if !interior[i].is_finite() {
                    return None;
                }
            }
            second[1..n - 1].copy_from_slice(&interior);
        }
        Some(CubicSpline {
            xs: xs.to_vec(),
            ys: ys.to_vec(),
            second,
        })
    }

    fn segment(&self, x: f64) -> Option<usize> {
        if !x.is_finite() || x < self.xs[0] || x > self.xs[self.xs.len() - 1] {
            return None;
        }
        let idx = self.xs.partition_point(|&node| node <= x);
        Some(idx.saturating_sub(1).min(self.xs.len() - 2))
    }

    /// `(a, b, h)` for segment `i` at `x`, scaled: `a + b = 1`
    /// are the barycentric weights within the segment.
    fn weights(&self, i: usize, x: f64) -> (ScaledFloat, ScaledFloat, ScaledFloat) {
        let sf = ScaledFloat::from_f64;
        let h = sf(self.xs[i + 1]).sub(sf(self.xs[i]));
        let a = sf(self.xs[i + 1]).sub(sf(x)).div(h);
        let b = sf(x).sub(sf(self.xs[i])).div(h);
        (a, b, h)
    }

    pub fn eval(&self, x: f64) -> Option<f64> {
        let i = self.segment(x)?;
        let (a, b, h) = self.weights(i, x);
        let cube = |v: ScaledFloat| v.mul(v).mul(v);
        let value = a.mul_f64(self.ys[i]).add(b.mul_f64(self.ys[i + 1])).add(
            cube(a)
                .sub(a)
                .mul(self.second[i])
                .add(cube(b).sub(b).mul(self.second[i + 1]))
                .mul(h)
                .mul(h)
                .div_f64(6.0),
        );
        value.to_f64()
    }

    pub fn derivative(&self, x: f64) -> Option<f64> {
        let i = self.segment(x)?;
        let (a, b, h) = self.weights(i, x);
        let sf = ScaledFloat::from_f64;
        let value = sf(self.ys[i + 1]).sub(sf(self.ys[i])).div(h).add(
            b.mul(b)
                .mul_f64(3.0)
                .sub(sf(1.0))
                .mul(self.second[i + 1])
                .sub(a.mul(a).mul_f64(3.0).sub(sf(1.0)).mul(self.second[i]))
                .mul(h)
                .div_f64(6.0),
        );
        value.to_f64()
    }

    /// Exact integral of the spline over `[lo, hi]`, which
    /// must lie inside the node range.
    pub fn integral(&self, lo: f64, hi: f64) -> Option<f64> {
        if !lo.is_finite() || !hi.is_finite() || lo > hi {
            return None;
        }
        let (first, last) = (self.segment(lo)?, self.segment(hi)?);
        // Antiderivative within segment i at point x, scaled.
        let anti = |i: usize, x: f64| -> ScaledFloat {
            let (a, b, h) = self.weights(i, x);
            let sf = ScaledFloat::from_f64;
            let a2 = a.mul(a);
            let b2 = b.mul(b);
            h.mul(
                sf(self.ys[i])
                    .mul(sf(1.0).sub(a2))
                    .div_f64(2.0)
                    .add(sf(self.ys[i + 1]).mul(b2).div_f64(2.0))
                    .add(
                        h.mul(h).div_f64(6.0).mul(
                            self.second[i]
                                .mul(a2.div_f64(2.0).sub(a2.mul(a2).div_f64(4.0)))
                                .add(
                                    self.second[i + 1]
                                        .mul(b2.mul(b2).div_f64(4.0).sub(b2.div_f64(2.0))),
                                ),
                        ),
                    ),
            )
        };
        let mut total = ScaledFloat::zero();
        for i in first..=last {
            let seg_lo = if i == first { lo } else { self.xs[i] };
            let seg_hi = if i == last { hi } else { self.xs[i + 1] };
            total = total.add(anti(i, seg_hi).sub(anti(i, seg_lo)));
            if !total.is_finite() {
                return None;
            }
        }
        total.to_f64()
    }
}

// ---------- one-dimensional optimisation ----------

/// A located optimum with its value and iteration count.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Optimum {
    pub x: f64,
    pub fx: f64,
    pub iterations: usize,
}

fn check_optimize(expr: &str, lo: f64, hi: f64, tol: f64) -> Option<()> {
    if expr.is_empty()
        || expr.len() > 4096
        || !lo.is_finite()
        || !hi.is_finite()
        || lo >= hi
        || !tol.is_finite()
        || tol <= 0.0
    {
        return None;
    }
    Some(())
}

/// Reject an "optimum" that is really a pole: neighbours on
/// both sides with opposite signs and magnitudes dwarfing
/// the endpoint scale mean the search slid into a
/// discontinuity (e.g. minimising `1/x` across 0), where
/// reporting a huge finite value would be a lie.
fn optimum_is_pole(expr: &str, x: f64, lo: f64, hi: f64) -> bool {
    let endpoint_scale = [lo, hi]
        .iter()
        .filter_map(|&e| eval_expr(expr, e))
        .map(|v| v.abs())
        .fold(1.0f64, f64::max);
    let h = 1e-6 * (1.0 + x.abs());
    if x - h <= lo || x + h >= hi {
        return false;
    }
    match (eval_expr(expr, x - h), eval_expr(expr, x + h)) {
        (Some(left), Some(right)) => {
            (left < 0.0) != (right < 0.0)
                && left.abs() > 100.0 * endpoint_scale
                && right.abs() > 100.0 * endpoint_scale
        }
        _ => true,
    }
}

/// Golden-section minimisation of an expression in `x` on
/// `[lo, hi]`. Assumes unimodality on the interval (with
/// several local minima it finds one of them); endpoints
/// are honoured, so a monotone function minimises at the
/// correct end. `None` if evaluation fails anywhere probed.
pub fn golden_minimize(expr: &str, lo: f64, hi: f64, tol: f64) -> Option<Optimum> {
    check_optimize(expr, lo, hi, tol)?;
    golden_minimize_sign(expr, lo, hi, tol, 1.0)
}

pub fn golden_maximize(expr: &str, lo: f64, hi: f64, tol: f64) -> Option<Optimum> {
    check_optimize(expr, lo, hi, tol)?;
    golden_minimize_sign(expr, lo, hi, tol, -1.0)
}

fn golden_minimize_sign(expr: &str, lo: f64, hi: f64, tol: f64, sign: f64) -> Option<Optimum> {
    let f = |x: f64| eval_expr(expr, x).map(|v| sign * v);
    let inv_phi = (5.0f64.sqrt() - 1.0) / 2.0;
    let (mut a, mut b) = (lo, hi);
    let mut c = b - inv_phi * (b - a);
    let mut d = a + inv_phi * (b - a);
    let (mut fc, mut fd) = (f(c)?, f(d)?);
    // Track the best probed point too: on a discontinuous
    // function the bracket can walk away from a pole it
    // probed, and reporting a tame endpoint would hide it.
    let mut probed = if fc <= fd { (c, fc) } else { (d, fd) };
    let mut iterations = 0;
    while (b - a) > tol.max(a.abs().max(b.abs()) * f64::EPSILON * 4.0)
        && iterations < MAX_OPTIMIZE_ITERATIONS
    {
        iterations += 1;
        if fc <= fd {
            b = d;
            d = c;
            fd = fc;
            c = b - inv_phi * (b - a);
            fc = f(c)?;
            if fc < probed.1 {
                probed = (c, fc);
            }
        } else {
            a = c;
            c = d;
            fc = fd;
            d = a + inv_phi * (b - a);
            fd = f(d)?;
            if fd < probed.1 {
                probed = (d, fd);
            }
        }
    }
    // Compare the bracket midpoint against both endpoints so
    // monotone functions report the true end, not near it.
    let mid = a / 2.0 + b / 2.0;
    let mut best = (mid, f(mid)?);
    if probed.1 < best.1 {
        best = probed;
    }
    for x in [lo, hi] {
        let fx = f(x)?;
        if fx < best.1 {
            best = (x, fx);
        }
    }
    if optimum_is_pole(expr, best.0, lo, hi) {
        return None;
    }
    Some(Optimum {
        x: best.0,
        fx: sign * best.1,
        iterations,
    })
}

/// Brent minimisation: inverse parabolic interpolation with
/// golden-section fallback, converging superlinearly on
/// smooth functions while never leaving `[lo, hi]`. Same
/// unimodality caveat as [`golden_minimize`].
pub fn brent_minimize(expr: &str, lo: f64, hi: f64, tol: f64) -> Option<Optimum> {
    check_optimize(expr, lo, hi, tol)?;
    brent_minimize_sign(expr, lo, hi, tol, 1.0)
}

pub fn brent_maximize(expr: &str, lo: f64, hi: f64, tol: f64) -> Option<Optimum> {
    check_optimize(expr, lo, hi, tol)?;
    brent_minimize_sign(expr, lo, hi, tol, -1.0)
}

fn brent_minimize_sign(expr: &str, lo: f64, hi: f64, tol: f64, sign: f64) -> Option<Optimum> {
    let f = |x: f64| eval_expr(expr, x).map(|v| sign * v);
    let inv_phi2 = (3.0 - 5.0f64.sqrt()) / 2.0; // 1 - 1/phi
    let (mut a, mut b) = (lo, hi);
    let mut x = a + inv_phi2 * (b - a);
    let (mut w, mut v) = (x, x);
    let (mut fx, mut fw, mut fv) = (f(x)?, f(x)?, f(x)?);
    let (mut d, mut e) = (0.0f64, 0.0f64);
    let mut iterations = 0;
    for _ in 0..MAX_OPTIMIZE_ITERATIONS {
        iterations += 1;
        let mid = a / 2.0 + b / 2.0;
        let tol1 = tol.max(x.abs() * f64::EPSILON * 4.0);
        if (x - mid).abs() <= 2.0 * tol1 - (b - a) / 2.0 {
            break;
        }
        let mut parabolic = false;
        if e.abs() > tol1 {
            // Inverse parabolic step through (v,fv),(w,fw),(x,fx).
            let r = (x - w) * (fx - fv);
            let mut q = (x - v) * (fx - fw);
            let mut p = (x - v) * q - (x - w) * r;
            q = 2.0 * (q - r);
            if q > 0.0 {
                p = -p;
            }
            q = q.abs();
            let etemp = e;
            e = d;
            if p.abs() < (0.5 * q * etemp).abs() && p > q * (a - x) && p < q * (b - x) && q != 0.0 {
                d = p / q;
                parabolic = true;
                if (x + d - a) < 2.0 * tol1 || (b - x - d) < 2.0 * tol1 {
                    d = if mid >= x { tol1 } else { -tol1 };
                }
            }
        }
        if !parabolic {
            e = if x >= mid { a - x } else { b - x };
            d = inv_phi2 * e;
        }
        let u = if d.abs() >= tol1 {
            x + d
        } else if d > 0.0 {
            x + tol1
        } else {
            x - tol1
        };
        if u <= a.min(b) || u >= a.max(b) || !u.is_finite() {
            break;
        }
        let fu = f(u)?;
        if fu <= fx {
            if u >= x {
                a = x;
            } else {
                b = x;
            }
            v = w;
            fv = fw;
            w = x;
            fw = fx;
            x = u;
            fx = fu;
        } else {
            if u < x {
                a = u;
            } else {
                b = u;
            }
            if fu <= fw || w == x {
                v = w;
                fv = fw;
                w = u;
                fw = fu;
            } else if fu <= fv || v == x || v == w {
                v = u;
                fv = fu;
            }
        }
    }
    let mut best = (x, fx);
    for end in [lo, hi] {
        let fe = f(end)?;
        if fe < best.1 {
            best = (end, fe);
        }
    }
    if optimum_is_pole(expr, best.0, lo, hi) {
        return None;
    }
    Some(Optimum {
        x: best.0,
        fx: sign * best.1,
        iterations,
    })
}

// ---------- FFT / convolution ----------

fn check_complex_slice(values: &[Complex]) -> Option<()> {
    values
        .iter()
        .all(|z| z.re.is_finite() && z.im.is_finite())
        .then_some(())
}

/// Power-of-two down-scaling exponent for a transform of
/// length `n` whose largest input component is `max_abs`:
/// zero unless the unscaled sums/butterflies could overflow
/// (so ordinary and subnormal inputs keep their exact old
/// arithmetic), otherwise just enough that even a fully
/// coherent sum of `n` terms stays inside f64 range. The
/// caller scales the output back up by the same power of
/// two, which is exact; a genuinely overflowing bin then
/// still refuses instead of wrapping through infinity.
/// This is what lets the inverse transform of
/// `[1e308, 1e308]` return `[1e308, 0]` instead of
/// overflowing in the butterfly before the `1/n` division.
fn transform_scale_exp(max_abs: f64, n: usize) -> i64 {
    if max_abs == 0.0 {
        return 0;
    }
    // max_abs in [2^(e-1), 2^e); n <= 2^bits.
    let e = frexp(max_abs).1;
    let bits = (usize::BITS - (n - 1).leading_zeros()) as i64;
    // Scaled terms are below 2^(1022-bits), so a coherent
    // sum of n of them (with the sqrt(2) from a complex
    // magnitude) stays below 2^1023.
    (e + bits + 2 - 1024).max(0)
}

fn scaled_complex_slice(values: &[Complex], exp: i64) -> Vec<Complex> {
    if exp == 0 {
        return values.to_vec();
    }
    values
        .iter()
        .map(|z| Complex {
            re: scale_pow2(z.re, -exp),
            im: scale_pow2(z.im, -exp),
        })
        .collect()
}

/// Naive DFT for arbitrary lengths (capped); the reference
/// the FFT is tested against, and the honest route for
/// non-power-of-two lengths.
pub fn dft(values: &[Complex], inverse: bool) -> Option<Vec<Complex>> {
    if values.is_empty() || values.len() > MAX_DFT_LEN {
        return None;
    }
    check_complex_slice(values)?;
    let n = values.len();
    let max_abs = values
        .iter()
        .fold(0.0f64, |m, z| m.max(z.re.abs()).max(z.im.abs()));
    let scale_exp = transform_scale_exp(max_abs, n);
    let values = scaled_complex_slice(values, scale_exp);
    let sign = if inverse { 1.0 } else { -1.0 };
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        let (mut re, mut im) = (0.0, 0.0);
        for (j, z) in values.iter().enumerate() {
            let angle = sign * std::f64::consts::TAU * (k * j) as f64 / n as f64;
            let (c, s) = (angle.cos(), angle.sin());
            re += z.re * c - z.im * s;
            im += z.re * s + z.im * c;
        }
        if inverse {
            re /= n as f64;
            im /= n as f64;
        }
        out.push(Complex::new(
            scale_pow2(re, scale_exp),
            scale_pow2(im, scale_exp),
        )?);
    }
    Some(out)
}

/// Iterative radix-2 FFT. Length must be a power of two up
/// to [`MAX_FFT_LEN`]; anything else is `None` (use
/// [`dft`], or zero-pad deliberately — padding changes bin
/// spacing, so we do not do it silently).
pub fn fft(values: &[Complex], inverse: bool) -> Option<Vec<Complex>> {
    let n = values.len();
    if n == 0 || n > MAX_FFT_LEN || !n.is_power_of_two() {
        return None;
    }
    check_complex_slice(values)?;
    let max_abs = values
        .iter()
        .fold(0.0f64, |m, z| m.max(z.re.abs()).max(z.im.abs()));
    let scale_exp = transform_scale_exp(max_abs, n);
    let mut a = scaled_complex_slice(values, scale_exp);
    // Bit-reversal permutation.
    let bits = n.trailing_zeros();
    if bits > 0 {
        for i in 0..n {
            let j = (i as u32).reverse_bits() >> (32 - bits);
            let j = j as usize;
            if j > i {
                a.swap(i, j);
            }
        }
    }
    let sign = if inverse { 1.0 } else { -1.0 };
    let mut len = 2;
    while len <= n {
        let angle = sign * std::f64::consts::TAU / len as f64;
        let wlen = Complex::new(angle.cos(), angle.sin())?;
        for chunk in a.chunks_mut(len) {
            let mut w = Complex::new(1.0, 0.0)?;
            for i in 0..len / 2 {
                let u = chunk[i];
                let v = chunk[i + len / 2].mul(w)?;
                chunk[i] = u.add(v)?;
                chunk[i + len / 2] = u.sub(v)?;
                w = w.mul(wlen)?;
            }
        }
        len *= 2;
    }
    if inverse {
        for z in &mut a {
            z.re /= n as f64;
            z.im /= n as f64;
        }
    }
    if scale_exp != 0 {
        for z in &mut a {
            z.re = scale_pow2(z.re, scale_exp);
            z.im = scale_pow2(z.im, scale_exp);
        }
    }
    check_complex_slice(&a)?;
    Some(a)
}

/// Linear convolution of two real sequences. Small inputs
/// are summed directly in scaled arithmetic, so cancelling
/// products such as `1e308 - 1e308` stay exact and never
/// overflow through the individual terms; larger inputs
/// use the zero-padded FFT with both sequences scaled by
/// powers of two first, so transform bins and their
/// products cannot overflow when the convolution itself is
/// representable. `None` on empty/non-finite input, when
/// the padded length would exceed [`MAX_FFT_LEN`], or when
/// a true output value overflows f64.
pub fn convolution(a: &[f64], b: &[f64]) -> Option<Vec<f64>> {
    if a.is_empty() || b.is_empty() {
        return None;
    }
    if a.iter().chain(b).any(|v| !v.is_finite()) {
        return None;
    }
    let need = a.len().checked_add(b.len())?.checked_sub(1)?;
    if need > MAX_FFT_LEN {
        return None;
    }
    let n = need.next_power_of_two();
    // Direct route: exact where the FFT route only has
    // relative accuracy (its rounding at 1e308 scale is
    // ~1e292 absolute, so a cancelling middle term would
    // not come out as the exact 0).
    if a.len().checked_mul(b.len()).is_some_and(|p| p <= 262_144) {
        let mut out = Vec::with_capacity(need);
        for k in 0..need {
            let lo = k.saturating_sub(b.len() - 1);
            let hi = k.min(a.len() - 1);
            let sum = scaled_sum(
                (lo..=hi).map(|i| ScaledFloat::from_f64(a[i]).mul(ScaledFloat::from_f64(b[k - i]))),
            );
            out.push(sum.to_f64()?);
        }
        return Some(out);
    }
    // FFT route. Scale each sequence down by a power of
    // two, but only by as much as the bin/product bound
    // requires, so ordinary magnitudes are untouched.
    let max_of = |seq: &[f64]| seq.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    let (max_a, max_b) = (max_of(a), max_of(b));
    let exp_of = |m: f64| if m == 0.0 { 0 } else { frexp(m).1 };
    let (ea, eb) = (exp_of(max_a), exp_of(max_b));
    let bits = n.trailing_zeros() as i64;
    // Bins are bounded by n * max, so bin products by
    // 2^(ea + eb + 2*bits); keep that below 2^1022.
    let excess = ea + eb + 2 * bits + 2 - 1024;
    let (scale_a, scale_b) = if excess <= 0 {
        (0, 0)
    } else {
        // Split the down-scaling between the sequences
        // without pushing either maximum into the
        // subnormal range (which would flush it to zero).
        let lo = (excess - (eb + 1000)).max(0);
        let hi = excess.min(ea + 1000);
        let scale_a = (excess / 2).clamp(lo, hi.max(lo));
        (scale_a, excess - scale_a)
    };
    let pad = |seq: &[f64], scale_exp: i64| -> Vec<Complex> {
        let mut v: Vec<Complex> = seq
            .iter()
            .map(|&re| Complex {
                re: scale_pow2(re, -scale_exp),
                im: 0.0,
            })
            .collect();
        v.resize(n, Complex { re: 0.0, im: 0.0 });
        v
    };
    let fa = fft(&pad(a, scale_a), false)?;
    let fb = fft(&pad(b, scale_b), false)?;
    let product: Vec<Complex> = fa
        .iter()
        .zip(&fb)
        .map(|(x, y)| x.mul(*y))
        .collect::<Option<_>>()?;
    let back = fft(&product, true)?;
    let out: Vec<f64> = back[..need]
        .iter()
        .map(|z| scale_pow2(z.re, scale_a + scale_b))
        .collect();
    out.iter().all(|v| v.is_finite()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iv(lo: f64, hi: f64) -> Interval {
        Interval::new(lo, hi).unwrap()
    }

    #[test]
    fn directed_rounding_steps() {
        assert!(next_up(1.0) > 1.0);
        assert!(next_down(1.0) < 1.0);
        assert_eq!(next_up(next_down(1.0)), 1.0);
        assert!(next_up(0.0) > 0.0 && next_up(0.0) < 1e-300);
        assert!(next_down(0.0) < 0.0);
        assert_eq!(next_up(f64::INFINITY), f64::INFINITY);
        assert!(next_up(f64::NAN).is_nan());
        assert!(next_up(-1.0) > -1.0 && next_up(-1.0) < 0.0);
        assert_eq!(next_down(-1.0), -next_up(1.0));
    }

    #[test]
    fn interval_construction_rejects_hostile() {
        assert!(Interval::new(2.0, 1.0).is_none());
        assert!(Interval::new(f64::NAN, 1.0).is_none());
        assert!(Interval::new(0.0, f64::INFINITY).is_none());
        assert!(Interval::around(1.0, -0.5).is_none());
        assert!(Interval::around(f64::NAN, 1.0).is_none());
        let a = Interval::around(10.0, 0.5).unwrap();
        assert!(a.lo <= 9.5 && a.hi >= 10.5 && a.contains(10.0));
    }

    #[test]
    fn interval_arithmetic_contains_truth() {
        // (1..2) + (3..4) contains [4,6]; (1..2)*( -3..4)
        // contains [-6, 8]; division by zero-containing fails.
        let s = iv(1.0, 2.0).add(iv(3.0, 4.0)).unwrap();
        assert!(s.lo <= 4.0 && s.hi >= 6.0);
        let d = iv(1.0, 2.0).sub(iv(3.0, 4.0)).unwrap();
        assert!(d.lo <= -3.0 && d.hi >= -1.0);
        let m = iv(1.0, 2.0).mul(iv(-3.0, 4.0)).unwrap();
        assert!(m.lo <= -6.0 && m.hi >= 8.0);
        let q = iv(1.0, 2.0).div(iv(2.0, 4.0)).unwrap();
        assert!(q.lo <= 0.25 && q.hi >= 1.0);
        assert!(iv(1.0, 2.0).div(iv(-1.0, 1.0)).is_none());
        assert!(iv(-1.0, 1.0).reciprocal().is_none());
        // Overflow is an honest failure.
        assert!(iv(1e308, 1.7e308).add(iv(1e308, 1.7e308)).is_none());
        assert!(iv(1e200, 1e200).mul(iv(1e200, 1e200)).is_none());
        // 0.1 + 0.2 interval contains the exact 0.3 even
        // though f64 0.1+0.2 != 0.3.
        let exact = iv(0.1, 0.1).add(iv(0.2, 0.2)).unwrap();
        assert!(exact.lo <= 0.3 && exact.hi >= 0.3 && exact.contains(0.3));
    }

    #[test]
    fn interval_pow_sqrt_exp_ln_sin() {
        let sq = iv(-2.0, 3.0).pow_int(2).unwrap();
        assert!(sq.lo <= 0.0 && sq.hi >= 9.0);
        let cube = iv(-2.0, 3.0).pow_int(3).unwrap();
        assert!(cube.lo <= -8.0 && cube.hi >= 27.0);
        let inv = iv(2.0, 4.0).pow_int(-1).unwrap();
        assert!(inv.lo <= 0.25 && inv.hi >= 0.5);
        assert!(iv(-1.0, 1.0).pow_int(-2).is_none());
        assert!(iv(1.0, 2.0).pow_int(1000).is_none());
        assert_eq!(iv(5.0, 6.0).pow_int(0), Interval::point(1.0));
        let r = iv(4.0, 9.0).sqrt().unwrap();
        assert!(r.lo <= 2.0 && r.hi >= 3.0);
        assert!(iv(-1.0, 9.0).sqrt().is_none());
        let e = iv(0.0, 1.0).exp().unwrap();
        assert!(e.lo <= 1.0 && e.hi >= std::f64::consts::E);
        assert!(iv(700.0, 800.0).exp().is_none());
        let l = iv(1.0, std::f64::consts::E).ln().unwrap();
        assert!(l.lo <= 0.0 && l.hi >= 1.0);
        assert!(iv(0.0, 1.0).ln().is_none());
        // sin over a range containing pi/2 reaches 1.
        let s = iv(0.0, std::f64::consts::PI).sin().unwrap();
        assert!(s.hi >= 1.0 - 1e-12 && s.lo <= 0.0);
        let full = iv(0.0, 100.0).sin().unwrap();
        assert_eq!((full.lo, full.hi), (-1.0, 1.0));
        let neg = iv(std::f64::consts::PI, std::f64::consts::TAU)
            .sin()
            .unwrap();
        assert!(neg.lo <= -1.0 + 1e-12);
    }

    #[test]
    fn interval_hull_intersect_abs() {
        assert_eq!(iv(1.0, 2.0).hull(iv(5.0, 6.0)), iv(1.0, 6.0));
        assert_eq!(iv(1.0, 3.0).intersect(iv(2.0, 4.0)), Some(iv(2.0, 3.0)));
        assert!(iv(1.0, 2.0).intersect(iv(3.0, 4.0)).is_none());
        assert_eq!(iv(-3.0, 1.0).abs(), iv(0.0, 3.0));
        assert_eq!(iv(-3.0, -1.0).abs(), iv(1.0, 3.0));
        assert_eq!(iv(1.0, 2.0).neg(), iv(-2.0, -1.0));
        assert!((iv(1.0, 3.0).mid() - 2.0).abs() < 1e-15);
        assert_eq!(iv(1.0, 3.0).width(), 2.0);
    }

    fn rat(n: i128, d: i128) -> Rational {
        Rational::new(n, d).unwrap()
    }

    #[test]
    fn rational_normalisation_and_parse() {
        assert_eq!(rat(6, -8).to_string(), "-3/4");
        assert_eq!(rat(0, 99).to_string(), "0");
        assert!(Rational::new(1, 0).is_none());
        assert_eq!(Rational::parse("22/7"), Some(rat(22, 7)));
        assert_eq!(Rational::parse("-1.25"), Some(rat(-5, 4)));
        assert_eq!(Rational::parse("0.1"), Some(rat(1, 10)));
        assert_eq!(Rational::parse("3e-2"), Some(rat(3, 100)));
        assert_eq!(Rational::parse(".5"), Some(rat(1, 2)));
        assert_eq!(Rational::parse("42"), Some(rat(42, 1)));
        assert!(Rational::parse("").is_none());
        assert!(Rational::parse("1/0").is_none());
        assert!(Rational::parse("abc").is_none());
        assert!(Rational::parse("1.2.3").is_none());
        assert!(Rational::parse(&"9".repeat(200)).is_none());
        assert!(Rational::parse("1e999").is_none());
        assert!(Rational::parse("--1").is_none());
    }

    #[test]
    fn rational_arithmetic_exact() {
        // The classic: 1/10 + 2/10 = 3/10 exactly.
        assert_eq!(rat(1, 10).add(rat(2, 10)), Some(rat(3, 10)));
        assert_eq!(rat(1, 2).sub(rat(3, 4)), Some(rat(-1, 4)));
        assert_eq!(rat(2, 3).mul(rat(9, 4)), Some(rat(3, 2)));
        assert_eq!(rat(2, 3).div(rat(4, 9)), Some(rat(3, 2)));
        assert!(rat(1, 2).div(rat(0, 1)).is_none());
        assert_eq!(rat(2, 3).pow_int(3), Some(rat(8, 27)));
        assert_eq!(rat(2, 3).pow_int(-2), Some(rat(9, 4)));
        assert_eq!(rat(5, 7).pow_int(0), Some(rat(1, 1)));
        assert!(rat(10, 1).pow_int(64).is_none()); // overflow
        assert!(rat(2, 1).pow_int(1000).is_none()); // cap
                                                    // Cross-cancellation saves big-but-reducible products.
        let big = rat(1i128 << 100, 3);
        assert_eq!(big.mul(rat(3, 1i128 << 100)), Some(rat(1, 1)));
    }

    #[test]
    fn rational_order_floor_decimal_mediant() {
        assert!(rat(1, 3) < rat(1, 2));
        assert!(rat(-7, 2) < rat(-3, 1));
        assert_eq!(rat(7, 2).floor(), Some(3));
        assert_eq!(rat(-7, 2).floor(), Some(-4));
        assert_eq!(rat(-7, 2).ceil(), Some(-3));
        assert_eq!(rat(6, 3).ceil(), Some(2));
        assert_eq!(rat(1, 7).to_decimal_string(6).unwrap(), "0.142857");
        assert_eq!(rat(-22, 7).to_decimal_string(4).unwrap(), "-3.1428");
        assert!(rat(1, 7).to_decimal_string(201).is_none());
        let m = rat(1, 3).mediant(rat(1, 2)).unwrap();
        assert_eq!(m, rat(2, 5));
        assert!(rat(1, 3) < m && m < rat(1, 2));
        assert!((rat(1, 3).to_f64() - 1.0 / 3.0).abs() < 1e-16);
    }

    #[test]
    fn complex_arithmetic() {
        let a = Complex::new(3.0, 4.0).unwrap();
        let b = Complex::new(1.0, -2.0).unwrap();
        assert_eq!(a.abs(), 5.0);
        assert_eq!(a.add(b), Complex::new(4.0, 2.0));
        assert_eq!(a.mul(b), Complex::new(11.0, -2.0));
        let q = a.div(b).unwrap();
        assert!((q.re + 1.0).abs() < 1e-12 && (q.im - 2.0).abs() < 1e-12);
        assert!(a.div(Complex::new(0.0, 0.0).unwrap()).is_none());
        assert!(Complex::new(f64::NAN, 0.0).is_none());
        assert!(Complex::new(1e308, 1e308)
            .unwrap()
            .mul(Complex::new(1e308, 0.0).unwrap())
            .is_none());
        let i = Complex::new(0.0, 1.0).unwrap();
        assert_eq!(i.pow_int(2), Complex::new(-1.0, 0.0));
        assert_eq!(i.pow_int(4), Complex::new(1.0, 0.0));
        assert_eq!(i.pow_int(-1), Complex::new(0.0, -1.0));
        assert!(i.pow_int(1000).is_none());
    }

    #[test]
    fn complex_transcendentals_and_roots() {
        // e^(i pi) = -1
        let e = Complex::new(0.0, std::f64::consts::PI)
            .unwrap()
            .exp()
            .unwrap();
        assert!((e.re + 1.0).abs() < 1e-12 && e.im.abs() < 1e-12);
        let l = Complex::new(-1.0, 0.0).unwrap().ln().unwrap();
        assert!(l.re.abs() < 1e-12 && (l.im - std::f64::consts::PI).abs() < 1e-12);
        assert!(Complex::new(0.0, 0.0).unwrap().ln().is_none());
        let s = Complex::new(-4.0, 0.0).unwrap().sqrt().unwrap();
        assert!(s.re.abs() < 1e-12 && (s.im - 2.0).abs() < 1e-12);
        let roots = Complex::new(1.0, 0.0).unwrap().nth_roots(4).unwrap();
        assert_eq!(roots.len(), 4);
        for r in &roots {
            let p = r.pow_int(4).unwrap();
            assert!((p.re - 1.0).abs() < 1e-9 && p.im.abs() < 1e-9);
        }
        assert!(Complex::new(1.0, 0.0).unwrap().nth_roots(0).is_none());
        assert!(Complex::new(1.0, 0.0).unwrap().nth_roots(10_000).is_none());
        assert_eq!(Complex::new(3.0, -4.0).unwrap().to_string(), "3 - 4i");
    }

    fn mat(rows: &[&[f64]]) -> Matrix {
        Matrix::from_rows(rows).unwrap()
    }

    #[test]
    fn matrix_construction_rejects_hostile() {
        assert!(Matrix::from_rows(&[]).is_none());
        assert!(Matrix::from_rows(&[&[1.0], &[1.0, 2.0]]).is_none());
        assert!(Matrix::from_rows(&[&[f64::NAN]]).is_none());
        assert!(Matrix::from_rows(&[&[f64::INFINITY]]).is_none());
        let wide = vec![1.0; MAX_MATRIX_DIM + 1];
        assert!(Matrix::from_rows(&[&wide]).is_none());
        assert!(Matrix::identity(0).is_none());
    }

    #[test]
    fn matrix_ops() {
        let a = mat(&[&[1.0, 2.0], &[3.0, 4.0]]);
        let b = mat(&[&[5.0, 6.0], &[7.0, 8.0]]);
        let p = a.mul(&b).unwrap();
        assert_eq!(p.get(0, 0), Some(19.0));
        assert_eq!(p.get(1, 1), Some(50.0));
        assert!(a.mul(&mat(&[&[1.0]])).is_none());
        assert_eq!(a.transpose().get(0, 1), Some(3.0));
        assert_eq!(a.add(&b).unwrap().get(1, 1), Some(12.0));
        assert_eq!(a.trace(), Some(5.0));
        assert_eq!(a.mul_vec(&[1.0, 1.0]), Some(vec![3.0, 7.0]));
        assert!(a.mul_vec(&[f64::NAN, 1.0]).is_none());
        assert_eq!(a.determinant(), Some(-2.0));
        assert_eq!(mat(&[&[2.0, 0.0], &[0.0, 3.0]]).determinant(), Some(6.0));
        // Row swap flips the sign.
        assert_eq!(mat(&[&[0.0, 1.0], &[1.0, 0.0]]).determinant(), Some(-1.0));
        assert_eq!(mat(&[&[1.0, 2.0], &[2.0, 4.0]]).determinant(), Some(0.0));
    }

    #[test]
    fn matrix_solve_inverse_rank_condition() {
        let a = mat(&[&[2.0, 1.0], &[1.0, 3.0]]);
        let x = a.solve(&[5.0, 10.0]).unwrap();
        assert!((x[0] - 1.0).abs() < 1e-12 && (x[1] - 3.0).abs() < 1e-12);
        let inv = a.inverse().unwrap();
        let prod = a.mul(&inv).unwrap();
        assert!((prod.get(0, 0).unwrap() - 1.0).abs() < 1e-12);
        assert!(prod.get(0, 1).unwrap().abs() < 1e-12);
        // Singular / near-singular systems fail honestly.
        let sing = mat(&[&[1.0, 2.0], &[2.0, 4.0]]);
        assert!(sing.solve(&[1.0, 2.0]).is_none());
        assert!(sing.inverse().is_none());
        assert_eq!(sing.rank(), 1);
        assert_eq!(a.rank(), 2);
        let cond = Matrix::identity(3).unwrap().condition_inf().unwrap();
        assert!((cond - 1.0).abs() < 1e-12);
        assert!(a.solve(&[1.0]).is_none());
        assert!(a.solve(&[f64::NAN, 1.0]).is_none());
        // 3x3 with known solution x = (1, -2, 3).
        let a3 = mat(&[&[3.0, 2.0, -1.0], &[2.0, -2.0, 4.0], &[-1.0, 0.5, -1.0]]);
        let x3 = a3.solve(&[-4.0, 18.0, -5.0]).unwrap();
        assert!((x3[0] - 1.0).abs() < 1e-9);
        assert!((x3[1] + 2.0).abs() < 1e-9);
        assert!((x3[2] - 3.0).abs() < 1e-9);
    }

    #[test]
    fn polynomial_eval_derivative_integral() {
        // 1 + 2x + 3x^2 at x=2 is 17.
        assert_eq!(poly_eval(&[1.0, 2.0, 3.0], 2.0), Some(17.0));
        assert_eq!(poly_derivative(&[1.0, 2.0, 3.0]), Some(vec![2.0, 6.0]));
        assert_eq!(poly_derivative(&[5.0]), Some(vec![0.0]));
        assert_eq!(poly_integral(&[2.0, 6.0]), Some(vec![0.0, 2.0, 3.0]));
        assert!(poly_eval(&[], 1.0).is_none());
        assert!(poly_eval(&[1.0], f64::NAN).is_none());
        assert!(poly_eval(&[1e308, 1e308], 10.0).is_none());
        assert!(poly_eval(&vec![1.0; MAX_POLY_DEGREE + 2], 1.0).is_none());
    }

    #[test]
    fn polynomial_regression_exact_and_noisy() {
        // y = 1 + 2x + 3x^2 exactly.
        let xs: Vec<f64> = (0..8).map(|i| i as f64).collect();
        let ys: Vec<f64> = xs.iter().map(|x| 1.0 + 2.0 * x + 3.0 * x * x).collect();
        let fit = polynomial_regression(&xs, &ys, 2).unwrap();
        assert!((fit.coeffs[0] - 1.0).abs() < 1e-6);
        assert!((fit.coeffs[1] - 2.0).abs() < 1e-6);
        assert!((fit.coeffs[2] - 3.0).abs() < 1e-6);
        assert!(fit.r_squared > 0.999999);
        assert!(fit.rmse < 1e-6);
        // Linear fit through noisy data: slope near 2.
        let fit1 = polynomial_regression(&[0.0, 1.0, 2.0, 3.0, 4.0], &[1.1, 2.9, 5.2, 6.8, 9.1], 1)
            .unwrap();
        assert!((fit1.coeffs[1] - 2.0).abs() < 0.1);
        assert!(fit1.r_squared > 0.98 && fit1.r_squared <= 1.0);
        // Large-offset x (years) stays conditioned.
        let years: Vec<f64> = (2020..2030).map(|y| y as f64).collect();
        let vals: Vec<f64> = years.iter().map(|y| 3.0 * (y - 2020.0) + 7.0).collect();
        let fit_y = polynomial_regression(&years, &vals, 1).unwrap();
        assert!((fit_y.coeffs[1] - 3.0).abs() < 1e-6);
        // Constant fit.
        let fit0 = polynomial_regression(&[1.0, 2.0, 3.0], &[4.0, 4.0, 4.0], 0).unwrap();
        assert!((fit0.coeffs[0] - 4.0).abs() < 1e-12);
        assert_eq!(fit0.r_squared, 1.0);
    }

    #[test]
    fn polynomial_regression_rejects_hostile() {
        assert!(polynomial_regression(&[1.0], &[1.0, 2.0], 1).is_none());
        assert!(polynomial_regression(&[1.0, 2.0], &[1.0, 2.0], 5).is_none());
        assert!(polynomial_regression(&[1.0, 2.0], &[1.0, f64::NAN], 1).is_none());
        // All x equal, degree > 0: singular.
        assert!(polynomial_regression(&[2.0, 2.0, 2.0], &[1.0, 2.0, 3.0], 1).is_none());
        assert!(polynomial_regression(&[], &[], 0).is_none());
    }

    #[test]
    fn root_finding_methods_agree() {
        for solver in [bisect_root, illinois_root, newton_root_bracketed] {
            let r = solver("x^2 - 2", 0.0, 2.0, 1e-12).unwrap();
            assert!((r.root - 2.0f64.sqrt()).abs() < 1e-9, "{r:?}");
            assert!(r.residual.abs() < 1e-6);
            assert!(r.iterations <= MAX_ROOT_ITERATIONS);
        }
        // Illinois / Newton converge in far fewer steps than
        // bisection on a smooth problem.
        let b = bisect_root("x^2 - 2", 0.0, 2.0, 1e-12).unwrap();
        let i = illinois_root("x^2 - 2", 0.0, 2.0, 1e-12).unwrap();
        assert!(i.iterations < b.iterations);
        // cos(x) = x (Dottie number).
        let d = newton_root_bracketed("cos(x) - x", 0.0, 1.0, 1e-13).unwrap();
        assert!((d.root - 0.7390851332151607).abs() < 1e-9);
        // Endpoint root.
        let e = bisect_root("x - 1", 1.0, 5.0, 1e-9).unwrap();
        assert_eq!(e.root, 1.0);
    }

    #[test]
    fn root_finding_rejects_hostile() {
        // No sign change.
        assert!(bisect_root("x^2 + 1", -1.0, 1.0, 1e-9).is_none());
        assert!(illinois_root("x^2 + 1", -1.0, 1.0, 1e-9).is_none());
        assert!(newton_root_bracketed("x^2 + 1", -1.0, 1.0, 1e-9).is_none());
        // Bad bracket / tolerance / expression.
        assert!(bisect_root("x", 2.0, 1.0, 1e-9).is_none());
        assert!(bisect_root("x", 0.0, 1.0, 0.0).is_none());
        assert!(bisect_root("x", 0.0, f64::INFINITY, 1e-9).is_none());
        assert!(bisect_root("not a function!!", 0.0, 1.0, 1e-9).is_none());
        assert!(bisect_root("", 0.0, 1.0, 1e-9).is_none());
        // Singularity inside the bracket: 1/x straddles but
        // evaluation blows up near 0; must not panic and any
        // returned root must be near the pole, residual large
        // or evaluation failure -> None. Either is honest.
        if let Some(r) = bisect_root("1/x", -1.0, 1.0, 1e-12) {
            assert!(r.root.abs() < 1e-6);
        }
    }

    #[test]
    fn quadrature_with_error_estimates() {
        // Integral of sin over [0, pi] is 2.
        let s = simpson_integral("sin(x)", 0.0, std::f64::consts::PI, 100).unwrap();
        assert!((s.value - 2.0).abs() < 1e-8);
        assert!(s.error_estimate < 1e-6);
        assert_eq!(s.panels, 200);
        // Integral of x^2 over [0,1] is 1/3; Simpson is exact
        // for quadratics, error estimate ~0.
        let q = simpson_integral("x^2", 0.0, 1.0, 10).unwrap();
        assert!((q.value - 1.0 / 3.0).abs() < 1e-12);
        assert!(q.error_estimate < 1e-12);
        // Reversed limits negate.
        let r = simpson_integral("x^2", 1.0, 0.0, 10).unwrap();
        assert!((r.value + 1.0 / 3.0).abs() < 1e-12);
        // Trapezoid on a periodic integrand over a full period.
        let t = trapezoid_integral("sin(x)", 0.0, std::f64::consts::TAU, 64).unwrap();
        assert!(t.value.abs() < 1e-9);
        // Hostile inputs.
        assert!(simpson_integral("x", 0.0, 1.0, 3).is_none()); // odd
        assert!(simpson_integral("x", 0.0, 1.0, 0).is_none());
        assert!(simpson_integral("x", 0.0, 1.0, 1_000_000).is_none());
        assert!(simpson_integral("1/x", -1.0, 1.0, 100).is_none());
        assert!(trapezoid_integral("x", 1.0, 1.0, 10).is_none());
        assert!(trapezoid_integral("x", 0.0, f64::NAN, 10).is_none());
    }

    #[test]
    fn matrix_norms_sub_scale_symmetry() {
        let a = mat(&[&[1.0, 2.0], &[3.0, 4.0]]);
        assert!((a.norm_frobenius().unwrap() - 30.0f64.sqrt()).abs() < 1e-12);
        assert_eq!(a.norm_one(), Some(6.0));
        assert_eq!(a.norm_inf(), Some(7.0));
        assert!(!a.is_symmetric());
        assert!(mat(&[&[2.0, 1.0], &[1.0, 2.0]]).is_symmetric());
        assert_eq!(a.sub(&a).unwrap().norm_frobenius(), Some(0.0));
        assert!(a.sub(&mat(&[&[1.0]])).is_none());
        assert_eq!(a.scale(2.0).unwrap().get(1, 1), Some(8.0));
        assert!(a.scale(f64::INFINITY).is_none());
        assert!(a.scale(1e308).is_none()); // overflow refused
                                           // Frobenius stays finite where sum-of-squares overflows.
        let big = mat(&[&[1e308, 1e308]]);
        assert!(big.norm_frobenius().unwrap().is_finite());
    }

    #[test]
    fn cholesky_factor_and_solve() {
        let a = mat(&[&[4.0, 2.0], &[2.0, 3.0]]);
        let l = a.cholesky().unwrap();
        let rebuilt = l.mul(&l.transpose()).unwrap();
        for r in 0..2 {
            for c in 0..2 {
                assert!((rebuilt.get(r, c).unwrap() - a.get(r, c).unwrap()).abs() < 1e-12);
            }
        }
        let x = a.cholesky_solve(&[6.0, 5.0]).unwrap();
        assert!((x[0] - 1.0).abs() < 1e-12 && (x[1] - 1.0).abs() < 1e-12);
        // Indefinite, semidefinite, asymmetric, zero: refused.
        assert!(mat(&[&[1.0, 2.0], &[2.0, 1.0]]).cholesky().is_none());
        assert!(mat(&[&[1.0, 1.0], &[1.0, 1.0]]).cholesky().is_none());
        assert!(mat(&[&[4.0, 2.0], &[0.0, 3.0]]).cholesky().is_none());
        assert!(mat(&[&[0.0]]).cholesky().is_none());
        assert!(a.cholesky_solve(&[1.0]).is_none());
        assert!(a.cholesky_solve(&[f64::NAN, 1.0]).is_none());
    }

    #[test]
    fn qr_and_least_squares() {
        let a = mat(&[&[1.0, 1.0], &[1.0, 2.0], &[1.0, 3.0], &[1.0, 4.0]]);
        let (q, r) = a.qr().unwrap();
        // Q orthonormal, R upper trapezoidal, A = Q R.
        let qtq = q.transpose().mul(&q).unwrap();
        for i in 0..4 {
            for j in 0..4 {
                let want = if i == j { 1.0 } else { 0.0 };
                assert!((qtq.get(i, j).unwrap() - want).abs() < 1e-12);
            }
        }
        assert_eq!(r.get(2, 0), Some(0.0));
        assert_eq!(r.get(3, 1), Some(0.0));
        let qr_prod = q.mul(&r).unwrap();
        for i in 0..4 {
            for j in 0..2 {
                assert!((qr_prod.get(i, j).unwrap() - a.get(i, j).unwrap()).abs() < 1e-12);
            }
        }
        // Fit y = 1 + 2x exactly, then with noise.
        let exact = a.least_squares(&[3.0, 5.0, 7.0, 9.0]).unwrap();
        assert!((exact.x[0] - 1.0).abs() < 1e-12 && (exact.x[1] - 2.0).abs() < 1e-12);
        assert!(exact.residual_norm < 1e-12);
        assert_eq!(exact.rank, 2);
        let noisy = a.least_squares(&[3.1, 4.9, 7.2, 8.8]).unwrap();
        assert!(noisy.residual_norm > 0.0 && noisy.residual_norm < 0.5);
        // Residual is orthogonal to the column space (normal eqs).
        let fitted = a.mul_vec(&noisy.x).unwrap();
        let resid: Vec<f64> = fitted
            .iter()
            .zip([3.1, 4.9, 7.2, 8.8])
            .map(|(f, b)| b - f)
            .collect();
        assert!(resid.iter().sum::<f64>().abs() < 1e-9);
        let weighted: f64 = resid
            .iter()
            .enumerate()
            .map(|(i, r)| (i as f64 + 1.0) * r)
            .sum();
        assert!(weighted.abs() < 1e-9);
        // Rank-deficient and wide matrices refused.
        let deficient = mat(&[&[1.0, 2.0], &[2.0, 4.0], &[3.0, 6.0]]);
        assert!(deficient.least_squares(&[1.0, 2.0, 3.0]).is_none());
        assert!(mat(&[&[1.0, 2.0, 3.0]]).qr().is_none());
        assert!(a.least_squares(&[1.0]).is_none());
        assert!(a.least_squares(&[1.0, 2.0, 3.0, f64::INFINITY]).is_none());
    }

    #[test]
    fn symmetric_eigen_jacobi() {
        let a = mat(&[&[2.0, 1.0], &[1.0, 2.0]]);
        let eig = a.symmetric_eigen().unwrap();
        assert!((eig.values[0] - 3.0).abs() < 1e-12);
        assert!((eig.values[1] - 1.0).abs() < 1e-12);
        // A v = lambda v for each column; vectors orthonormal.
        for col in 0..2 {
            let vec: Vec<f64> = (0..2).map(|r| eig.vectors.get(r, col).unwrap()).collect();
            let av = a.mul_vec(&vec).unwrap();
            for r in 0..2 {
                assert!((av[r] - eig.values[col] * vec[r]).abs() < 1e-12);
            }
            assert!((vec.iter().map(|v| v * v).sum::<f64>() - 1.0).abs() < 1e-12);
        }
        // 3x3 with known spectrum: diag-dominant tridiagonal
        // 2,-1 has eigenvalues 2-2cos(k pi/4) = 2-sqrt2, 2, 2+sqrt2.
        let t = mat(&[&[2.0, -1.0, 0.0], &[-1.0, 2.0, -1.0], &[0.0, -1.0, 2.0]]);
        let eig = t.symmetric_eigen().unwrap();
        let s = 2.0f64.sqrt();
        assert!((eig.values[0] - (2.0 + s)).abs() < 1e-12);
        assert!((eig.values[1] - 2.0).abs() < 1e-12);
        assert!((eig.values[2] - (2.0 - s)).abs() < 1e-12);
        // Trace = sum of eigenvalues; det = product.
        assert!((eig.values.iter().sum::<f64>() - t.trace().unwrap()).abs() < 1e-12);
        // Repeated eigenvalues and zero matrix.
        let eig = Matrix::identity(3).unwrap().symmetric_eigen().unwrap();
        assert!(eig.values.iter().all(|v| (v - 1.0).abs() < 1e-12));
        let eig = mat(&[&[0.0, 0.0], &[0.0, 0.0]]).symmetric_eigen().unwrap();
        assert_eq!(eig.values, vec![0.0, 0.0]);
        // Non-symmetric refused.
        assert!(mat(&[&[1.0, 2.0], &[0.0, 1.0]]).symmetric_eigen().is_none());
        assert!(mat(&[&[1.0, 2.0, 3.0], &[4.0, 5.0, 6.0]])
            .symmetric_eigen()
            .is_none());
    }

    #[test]
    fn polynomial_arithmetic() {
        // (1 + x)(1 - x) = 1 - x^2
        assert_eq!(
            poly_mul(&[1.0, 1.0], &[1.0, -1.0]).unwrap(),
            vec![1.0, 0.0, -1.0]
        );
        assert_eq!(poly_add(&[1.0, 2.0], &[3.0]).unwrap(), vec![4.0, 2.0]);
        // (x^2 - 1) / (x - 1) = x + 1 remainder 0
        let (q, r) = poly_divmod(&[-1.0, 0.0, 1.0], &[-1.0, 1.0]).unwrap();
        assert_eq!(q, vec![1.0, 1.0]);
        assert_eq!(r, vec![0.0]);
        // (x^2 + 1) / (x + 1) = x - 1 remainder 2
        let (q, r) = poly_divmod(&[1.0, 0.0, 1.0], &[1.0, 1.0]).unwrap();
        assert_eq!(q, vec![-1.0, 1.0]);
        assert_eq!(r, vec![2.0]);
        // Identity a = q b + r on a non-trivial case.
        let a = [3.0, -2.0, 0.0, 5.0, 1.0];
        let b = [1.0, 2.0, 1.0];
        let (q, r) = poly_divmod(&a, &b).unwrap();
        let rebuilt = poly_add(&poly_mul(&q, &b).unwrap(), &r).unwrap();
        for (got, want) in rebuilt.iter().zip(a.iter()) {
            assert!((got - want).abs() < 1e-9);
        }
        assert!(poly_divmod(&a, &[0.0]).is_none());
        // Compose: (x^2) o (x + 1) = x^2 + 2x + 1
        assert_eq!(
            poly_compose(&[0.0, 0.0, 1.0], &[1.0, 1.0]).unwrap(),
            vec![1.0, 2.0, 1.0]
        );
        assert!(poly_mul(&[f64::NAN], &[1.0]).is_none());
        assert!(poly_mul(&vec![1.0; 40], &vec![1.0; 40]).is_none()); // degree cap
    }

    #[test]
    fn polynomial_real_roots_isolation() {
        // (x-1)(x-2)(x-3) = x^3 - 6x^2 + 11x - 6
        let roots = poly_real_roots(&[-6.0, 11.0, -6.0, 1.0]).unwrap();
        assert_eq!(roots.len(), 3);
        for (got, want) in roots.iter().zip([1.0, 2.0, 3.0]) {
            assert!((got - want).abs() < 1e-9, "{got} vs {want}");
        }
        // Double root reported once, plus a simple root:
        // (x-1)^2 (x+2) = x^3 - 3x + 2... expand: (x^2-2x+1)(x+2)
        // = x^3 + 0x^2 - 3x + 2
        let roots = poly_real_roots(&[2.0, -3.0, 0.0, 1.0]).unwrap();
        assert_eq!(roots.len(), 2, "{roots:?}");
        assert!((roots[0] + 2.0).abs() < 1e-9 && (roots[1] - 1.0).abs() < 1e-9);
        // No real roots; near miss is not a root.
        assert!(poly_real_roots(&[1.0, 0.0, 1.0]).unwrap().is_empty());
        assert!(poly_real_roots(&[1e-6, 0.0, 1.0]).unwrap().is_empty());
        // x^4 - 5x^2 + 4 = (x^2-1)(x^2-4): four roots.
        let roots = poly_real_roots(&[4.0, 0.0, -5.0, 0.0, 1.0]).unwrap();
        assert_eq!(roots.len(), 4);
        for (got, want) in roots.iter().zip([-2.0, -1.0, 1.0, 2.0]) {
            assert!((got - want).abs() < 1e-9);
        }
        // Large coefficients normalised away.
        let roots = poly_real_roots(&[-6e200, 11e200, -6e200, 1e200]).unwrap();
        assert_eq!(roots.len(), 3);
        // Constant / zero / hostile.
        assert!(poly_real_roots(&[5.0]).unwrap().is_empty());
        assert!(poly_real_roots(&[0.0]).unwrap().is_empty());
        assert!(poly_real_roots(&[f64::INFINITY, 1.0]).is_none());
        assert!(poly_real_roots(&[]).is_none());
        // Root residual check on a quintic with irrational roots.
        let coeffs = [-1.0, -1.0, 0.0, 0.0, 0.0, 1.0]; // x^5 - x - 1
        let roots = poly_real_roots(&coeffs).unwrap();
        assert_eq!(roots.len(), 1);
        assert!(poly_eval(&coeffs, roots[0]).unwrap().abs() < 1e-9);
    }

    #[test]
    fn interpolation_newton_barycentric_spline() {
        let xs = [0.0, 1.0, 2.0, 3.0];
        let ys = [1.0, 3.0, 7.0, 13.0]; // x^2 + x + 1
        for x in [0.5, 1.5, 2.25] {
            let want = x * x + x + 1.0;
            assert!((interpolate_newton(&xs, &ys, x).unwrap() - want).abs() < 1e-12);
            assert!((interpolate_barycentric(&xs, &ys, x).unwrap() - want).abs() < 1e-12);
        }
        assert_eq!(interpolate_barycentric(&xs, &ys, 2.0), Some(7.0));
        // Hostile nodes.
        assert!(interpolate_newton(&[0.0, 0.0], &[1.0, 2.0], 0.5).is_none());
        assert!(interpolate_newton(&[1.0, 0.0], &[1.0, 2.0], 0.5).is_none());
        assert!(interpolate_newton(&xs, &[1.0], 0.5).is_none());
        assert!(interpolate_barycentric(&xs, &ys, f64::NAN).is_none());

        // Natural spline through sin samples: nodes exact,
        // interior close, extrapolation refused.
        let n = 17;
        let xs: Vec<f64> = (0..n)
            .map(|i| i as f64 * std::f64::consts::PI / 8.0)
            .collect();
        let ys: Vec<f64> = xs.iter().map(|x| x.sin()).collect();
        let spline = CubicSpline::new(&xs, &ys).unwrap();
        for (x, y) in xs.iter().zip(&ys) {
            assert!((spline.eval(*x).unwrap() - y).abs() < 1e-12);
        }
        assert!((spline.eval(1.0).unwrap() - 1.0f64.sin()).abs() < 1e-4);
        assert!((spline.derivative(0.0).unwrap() - 1.0).abs() < 0.05);
        // Integral of sin over [0, 2pi] is 0; over [0, pi] is 2.
        assert!(spline.integral(0.0, std::f64::consts::TAU).unwrap().abs() < 1e-3);
        assert!((spline.integral(0.0, std::f64::consts::PI).unwrap() - 2.0).abs() < 1e-3);
        assert!(spline.eval(-0.1).is_none());
        assert!(spline.eval(7.0).is_none());
        assert!(spline.integral(0.0, 7.0).is_none());
        assert!(spline.integral(2.0, 1.0).is_none());
        // Two-point spline is the straight line.
        let line = CubicSpline::new(&[0.0, 2.0], &[1.0, 5.0]).unwrap();
        assert_eq!(line.eval(1.0), Some(3.0));
        assert_eq!(line.derivative(1.0), Some(2.0));
        assert_eq!(line.integral(0.0, 2.0), Some(6.0));
        assert!(CubicSpline::new(&[0.0, 0.0], &[1.0, 2.0]).is_none());
    }

    #[test]
    fn optimisation_golden_and_brent() {
        // (x-2)^2 + 1: minimum 1 at x=2.
        for opt in [
            golden_minimize("(x-2)^2 + 1", -5.0, 5.0, 1e-12).unwrap(),
            brent_minimize("(x-2)^2 + 1", -5.0, 5.0, 1e-12).unwrap(),
        ] {
            assert!((opt.x - 2.0).abs() < 1e-6, "{opt:?}");
            assert!((opt.fx - 1.0).abs() < 1e-9);
        }
        // Brent converges in far fewer iterations on smooth f.
        let g = golden_minimize("cos(x)", 0.0, 6.0, 1e-12).unwrap();
        let b = brent_minimize("cos(x)", 0.0, 6.0, 1e-12).unwrap();
        assert!((g.x - std::f64::consts::PI).abs() < 1e-6);
        assert!((b.x - std::f64::consts::PI).abs() < 1e-8);
        assert!(
            b.iterations < g.iterations,
            "{} vs {}",
            b.iterations,
            g.iterations
        );
        // Maximise, and monotone endpoints.
        let m = brent_maximize("-(x-1)^2", -3.0, 4.0, 1e-12).unwrap();
        assert!((m.x - 1.0).abs() < 1e-6 && m.fx.abs() < 1e-9);
        let m = golden_maximize("x", 0.0, 3.0, 1e-12).unwrap();
        assert_eq!(m.x, 3.0);
        let m = brent_minimize("x", 0.0, 3.0, 1e-12).unwrap();
        assert_eq!(m.x, 0.0);
        // Hostile.
        assert!(golden_minimize("x", 1.0, 1.0, 1e-9).is_none());
        assert!(brent_minimize("x", 0.0, 1.0, 0.0).is_none());
        assert!(brent_minimize("1/x", -1.0, 1.0, 1e-9).is_none()); // pole, not a minimum
        assert!(golden_minimize("1/x", -1.0, 1.0, 1e-9).is_none());
        assert!(golden_minimize("", 0.0, 1.0, 1e-9).is_none());
    }

    #[test]
    fn fft_dft_convolution() {
        let z = |re: f64, im: f64| Complex { re, im };
        // FFT agrees with naive DFT on a non-trivial signal.
        let signal: Vec<Complex> = (0..16)
            .map(|i| z((i as f64 * 0.7).sin(), (i as f64 * 1.3).cos() * 0.5))
            .collect();
        let fast = fft(&signal, false).unwrap();
        let slow = dft(&signal, false).unwrap();
        for (f, s) in fast.iter().zip(&slow) {
            assert!((f.re - s.re).abs() < 1e-10 && (f.im - s.im).abs() < 1e-10);
        }
        // Round trip.
        let back = fft(&fast, true).unwrap();
        for (got, want) in back.iter().zip(&signal) {
            assert!((got.re - want.re).abs() < 1e-12 && (got.im - want.im).abs() < 1e-12);
        }
        // Delta -> flat spectrum; constant -> single DC bin.
        let delta = fft(&[z(1.0, 0.0), z(0.0, 0.0), z(0.0, 0.0), z(0.0, 0.0)], false).unwrap();
        assert!(delta
            .iter()
            .all(|v| (v.re - 1.0).abs() < 1e-12 && v.im.abs() < 1e-12));
        let dc = fft(&[z(1.0, 0.0); 4], false).unwrap();
        assert!((dc[0].re - 4.0).abs() < 1e-12);
        assert!(dc[1..].iter().all(|v| v.abs() < 1e-12));
        // Hostile lengths / values.
        assert!(fft(&[z(1.0, 0.0); 3], false).is_none());
        assert!(fft(&[], false).is_none());
        assert!(fft(&[z(f64::NAN, 0.0), z(0.0, 0.0)], false).is_none());
        assert!(dft(&vec![z(0.0, 0.0); MAX_DFT_LEN + 1], false).is_none());
        // Convolution: [1,2,3] * [1,1] = [1,3,5,3].
        let conv = convolution(&[1.0, 2.0, 3.0], &[1.0, 1.0]).unwrap();
        assert_eq!(conv.len(), 4);
        for (got, want) in conv.iter().zip([1.0, 3.0, 5.0, 3.0]) {
            assert!((got - want).abs() < 1e-9);
        }
        // Polynomial product via convolution agrees with poly_mul.
        let conv = convolution(&[1.0, -2.0, 3.0], &[4.0, 5.0]).unwrap();
        let poly = poly_mul(&[1.0, -2.0, 3.0], &[4.0, 5.0]).unwrap();
        for (got, want) in conv.iter().zip(&poly) {
            assert!((got - want).abs() < 1e-9);
        }
        assert!(convolution(&[], &[1.0]).is_none());
        assert!(convolution(&[f64::INFINITY], &[1.0]).is_none());
        assert!(convolution(&vec![1.0; 40_000], &vec![1.0; 40_000]).is_none());
    }
}
