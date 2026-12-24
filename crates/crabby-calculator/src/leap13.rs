//! Leap-13 depth: arbitrary-precision decimal arithmetic
//! (exact add/sub/mul on the Leap-12 [`BigInt`], division and
//! square roots to a caller-chosen scale with six rounding
//! modes, integer powers, quantise/floor/ceil, and `exp`/`ln`
//! by argument reduction plus Taylor series at guard-digit
//! precision), symbolic calculus over an expression AST
//! (parser, simplifier, differentiation, elementary
//! integration, Taylor coefficients, definite integrals by
//! antiderivative), dense linear-algebra depth (LU with
//! partial pivoting and iterative refinement, one-sided
//! Jacobi SVD with pseudoinverse / rank / null-space, and
//! the matrix exponential by scaling-and-squaring Padé), and
//! stiff ODE integration (adaptive implicit trapezoidal rule
//! and variable-step BDF2, both with a finite-difference
//! Jacobian and bounded Newton iteration).
//! None of these duplicate Leap-2..12 (checked: Leap-12 has
//! integers but no scaled decimal type; Leap-9 symbolic code
//! is rational polynomials only and Leap-7 dual numbers are
//! numeric forward-mode, neither parses/differentiates/
//! integrates general expressions; `numeric` has QR /
//! Cholesky / symmetric eigen but no LU factorisation object,
//! no SVD (Leap-9 returns singular values only, for PCA), no
//! pseudoinverse/null-space and no matrix exponential; Leap-9
//! ODEs are explicit RK4/RK45, which are not stiff-stable).
//!
//! Everything is pure and deterministic: no clock, no OS
//! RNG, no I/O. Hostile inputs — oversized digit strings,
//! scales/precisions past the caps, non-finite floats,
//! singular matrices, divergent Newton iteration, step
//! budgets that would do unbounded work — are refused
//! (`None`) instead of panicking; every list result is
//! bounded by the `MAX_*` constants below, parser and
//! simplifier recursion is depth-capped, and every
//! float-to-integer conversion is range-checked in `f64`
//! first (the Leap-9 #663 lesson). Honest limits: decimal
//! `exp`/`ln` are correctly rounded only to within a few ulp
//! at the requested scale (guard digits make the last place
//! reliable in practice, but this is not a correctly-rounded
//! libm); symbolic integration covers the elementary table
//! documented on [`Expr::integrate`] and refuses the rest
//! rather than guessing; the SVD is one-sided Jacobi, which
//! is accurate but O(sweeps · m · n²); the stiff solvers use
//! a finite-difference Jacobian, so very ill-scaled systems
//! may need the caller to rescale.

use crate::leap12::BigInt;
use std::cmp::Ordering;

/// Most significant decimal digits in a [`BigDecimal`]
/// coefficient.
pub const MAX_DECIMAL_DIGITS: usize = 2_000;
/// Largest absolute decimal scale (digits after the point,
/// or negative for trailing zeros) accepted.
pub const MAX_DECIMAL_SCALE: i32 = 10_000;
/// Largest scale/precision a caller may request from
/// division, roots and transcendentals.
pub const MAX_DECIMAL_PRECISION: usize = 1_000;
/// Most characters in a symbolic expression.
pub const MAX_EXPR_BYTES: usize = 4_096;
/// Deepest symbolic AST (parser and transforms refuse past
/// this, so recursion is bounded).
pub const MAX_EXPR_DEPTH: usize = 64;
/// Most AST nodes after parsing / differentiation.
pub const MAX_EXPR_NODES: usize = 4_096;
/// Largest matrix dimension for LU / SVD / matrix exp.
pub const MAX_LEAP13_MATRIX_DIM: usize = 64;
/// Most Jacobi sweeps for the SVD.
pub const MAX_SVD_SWEEPS: usize = 100;
/// Largest ODE system dimension for the stiff solvers.
pub const MAX_STIFF_DIM: usize = 64;
/// Most accepted+rejected steps in a stiff solve.
pub const MAX_STIFF_STEPS: usize = 200_000;
/// Most Newton iterations per implicit step.
pub const MAX_NEWTON_ITERATIONS: usize = 50;
/// Combined stiff-solve work budget, in units of one
/// Newton iteration's dense linear algebra (`dim³ + 64`).
/// Bounds total work across steps × iterations × dimension,
/// which the per-step caps alone do not (200k steps of a
/// 64-dim system would otherwise run for minutes).
pub const MAX_STIFF_WORK: u64 = 100_000_000;

// ---------------------------------------------------------------------
// Arbitrary-precision decimal
// ---------------------------------------------------------------------

/// How a result that must drop digits is rounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundingMode {
    /// Round half to even (banker's rounding).
    HalfEven,
    /// Round half away from zero.
    HalfUp,
    /// Truncate toward zero.
    Down,
    /// Away from zero whenever anything is dropped.
    Up,
    /// Toward negative infinity.
    Floor,
    /// Toward positive infinity.
    Ceiling,
}

fn pow10(n: u32) -> Option<BigInt> {
    BigInt::from_i64(10).pow(n)
}

fn decimal_digits(v: &BigInt) -> usize {
    if v.is_zero() {
        1
    } else {
        v.abs().to_decimal_string().len()
    }
}

/// Arbitrary-precision decimal: `coeff · 10^-scale`, kept
/// normalised (no trailing coefficient zeros; zero has
/// scale 0). Add/sub/mul are exact; division, roots and
/// transcendentals take an explicit output scale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigDecimal {
    coeff: BigInt,
    scale: i32,
}

impl BigDecimal {
    fn normalised(coeff: BigInt, scale: i32) -> Option<BigDecimal> {
        BigDecimal::normalised_capped(coeff, scale, MAX_DECIMAL_DIGITS)
    }

    fn normalised_capped(coeff: BigInt, scale: i32, max_digits: usize) -> Option<BigDecimal> {
        // Range check, not `scale.abs()`: `i32::MIN.abs()`
        // panics in debug and wraps in release.
        if !(-MAX_DECIMAL_SCALE..=MAX_DECIMAL_SCALE).contains(&scale) {
            return None;
        }
        if coeff.is_zero() {
            return Some(BigDecimal {
                coeff: BigInt::zero(),
                scale: 0,
            });
        }
        if decimal_digits(&coeff) > max_digits {
            return None;
        }
        let mut coeff = coeff;
        let mut scale = scale;
        let ten = BigInt::from_i64(10);
        loop {
            let (q, r) = coeff.divmod(&ten)?;
            if !r.is_zero() {
                break;
            }
            coeff = q;
            scale = scale.checked_sub(1)?;
            if !(-MAX_DECIMAL_SCALE..=MAX_DECIMAL_SCALE).contains(&scale) {
                return None;
            }
        }
        Some(BigDecimal { coeff, scale })
    }

    pub fn zero() -> BigDecimal {
        BigDecimal {
            coeff: BigInt::zero(),
            scale: 0,
        }
    }

    pub fn one() -> BigDecimal {
        BigDecimal {
            coeff: BigInt::one(),
            scale: 0,
        }
    }

    pub fn from_i64(v: i64) -> BigDecimal {
        BigDecimal::normalised(BigInt::from_i64(v), 0).unwrap_or_else(BigDecimal::zero)
    }

    /// Parse `[-]digits[.digits][e[-]digits]` (also `.5`,
    /// `5.`). Digit count and final scale are capped.
    pub fn parse(text: &str) -> Option<BigDecimal> {
        // Cap before trimming: whitespace padding must not
        // bypass the length limit (100k spaces + "1" parsed).
        if text.len() > MAX_DECIMAL_DIGITS + 32 {
            return None;
        }
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        let (mantissa, exp) = match text.find(['e', 'E']) {
            Some(i) => {
                let exp: i64 = text[i + 1..].parse().ok()?;
                // Range check: `i64::MIN.abs()` panics/wraps.
                if !(-(MAX_DECIMAL_SCALE as i64)..=(MAX_DECIMAL_SCALE as i64)).contains(&exp) {
                    return None;
                }
                (&text[..i], exp)
            }
            None => (text, 0),
        };
        let (sign, mantissa) = match mantissa.strip_prefix('-') {
            Some(rest) => (-1i64, rest),
            None => (1, mantissa.strip_prefix('+').unwrap_or(mantissa)),
        };
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((a, b)) => (a, b),
            None => (mantissa, ""),
        };
        if int_part.is_empty() && frac_part.is_empty() {
            return None;
        }
        if !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let digits = format!("{int_part}{frac_part}");
        if digits.len() > MAX_DECIMAL_DIGITS {
            return None;
        }
        let coeff = BigInt::parse_decimal(&digits)?;
        let coeff = if sign < 0 { coeff.neg() } else { coeff };
        let scale = (frac_part.len() as i64).checked_sub(exp)?;
        if !(-(MAX_DECIMAL_SCALE as i64)..=(MAX_DECIMAL_SCALE as i64)).contains(&scale) {
            return None;
        }
        BigDecimal::normalised(coeff, scale as i32)
    }

    pub fn coeff(&self) -> &BigInt {
        &self.coeff
    }

    pub fn scale(&self) -> i32 {
        self.scale
    }

    pub fn signum(&self) -> i8 {
        self.coeff.signum()
    }

    pub fn is_zero(&self) -> bool {
        self.coeff.is_zero()
    }

    pub fn neg(&self) -> BigDecimal {
        BigDecimal {
            coeff: self.coeff.neg(),
            scale: self.scale,
        }
    }

    pub fn abs(&self) -> BigDecimal {
        BigDecimal {
            coeff: self.coeff.abs(),
            scale: self.scale,
        }
    }

    /// Plain (non-scientific) decimal text. Bounded: the
    /// scale cap keeps this under ~12k characters.
    pub fn to_plain_string(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let sign = if self.signum() < 0 { "-" } else { "" };
        let digits = self.coeff.abs().to_decimal_string();
        if self.scale <= 0 {
            let zeros = "0".repeat((-self.scale) as usize);
            return format!("{sign}{digits}{zeros}");
        }
        let scale = self.scale as usize;
        if digits.len() > scale {
            let split = digits.len() - scale;
            format!("{sign}{}.{}", &digits[..split], &digits[split..])
        } else {
            let zeros = "0".repeat(scale - digits.len());
            format!("{sign}0.{zeros}{digits}")
        }
    }

    /// Scientific text `d.dddde<exp>` with trailing zeros
    /// trimmed (the coefficient is already normalised).
    pub fn to_scientific_string(&self) -> String {
        if self.is_zero() {
            return "0e0".to_string();
        }
        let sign = if self.signum() < 0 { "-" } else { "" };
        let digits = self.coeff.abs().to_decimal_string();
        let exp = digits.len() as i64 - 1 - self.scale as i64;
        if digits.len() == 1 {
            format!("{sign}{digits}e{exp}")
        } else {
            format!("{sign}{}.{}e{exp}", &digits[..1], &digits[1..])
        }
    }

    /// Nearest `f64` approximation (may overflow to `None`
    /// for huge magnitudes).
    pub fn to_f64_approx(&self) -> Option<f64> {
        let v: f64 = self.to_scientific_string().parse().ok()?;
        v.is_finite().then_some(v)
    }

    fn aligned(&self, scale: i32) -> Option<BigInt> {
        self.aligned_capped(scale, MAX_DECIMAL_DIGITS)
    }

    fn aligned_capped(&self, scale: i32, max_digits: usize) -> Option<BigInt> {
        let shift = scale.checked_sub(self.scale)?;
        if shift < 0 {
            return None;
        }
        if shift == 0 {
            return Some(self.coeff.clone());
        }
        if self.is_zero() {
            return Some(BigInt::zero());
        }
        // Refuse before allocating a coefficient past the cap.
        if decimal_digits(&self.coeff) + shift as usize > max_digits {
            return None;
        }
        self.coeff.mul(&pow10(shift as u32)?)
    }

    /// Exact sum; `None` if the exact result needs more
    /// than [`MAX_DECIMAL_DIGITS`] digits.
    pub fn add(&self, other: &BigDecimal) -> Option<BigDecimal> {
        self.add_capped(other, MAX_DECIMAL_DIGITS)
    }

    /// Sum with a caller-supplied coefficient digit cap, for
    /// guard-precision intermediates in the transcendentals
    /// (exp's work value carries int_digits + scale + 20
    /// coefficient digits, past the public cap, although the
    /// requested result is well inside it).
    fn add_capped(&self, other: &BigDecimal, max_digits: usize) -> Option<BigDecimal> {
        let scale = self.scale.max(other.scale);
        let a = self.aligned_capped(scale, max_digits)?;
        let b = other.aligned_capped(scale, max_digits)?;
        BigDecimal::normalised_capped(a.add(&b)?, scale, max_digits)
    }

    pub fn sub(&self, other: &BigDecimal) -> Option<BigDecimal> {
        self.add(&other.neg())
    }

    /// Exact product (scales add).
    pub fn mul(&self, other: &BigDecimal) -> Option<BigDecimal> {
        self.mul_capped(other, MAX_DECIMAL_DIGITS)
    }

    /// Product with a caller-supplied coefficient digit
    /// cap, for guard-precision intermediates in the
    /// transcendentals (squaring a 1020-digit work value
    /// must not refuse when the caller asked for exactly
    /// [`MAX_DECIMAL_PRECISION`] digits; the result is
    /// quantised back down immediately).
    fn mul_capped(&self, other: &BigDecimal, max_digits: usize) -> Option<BigDecimal> {
        if decimal_digits(&self.coeff) + decimal_digits(&other.coeff) > max_digits + 1 {
            return None;
        }
        let scale = self.scale.checked_add(other.scale)?;
        BigDecimal::normalised_capped(self.coeff.mul(&other.coeff)?, scale, max_digits)
    }

    /// Round to exactly `scale` fractional digits (the
    /// result may normalise to fewer). Negative scales round
    /// to tens/hundreds/…
    pub fn quantize(&self, scale: i32, mode: RoundingMode) -> Option<BigDecimal> {
        self.quantize_capped(scale, mode, MAX_DECIMAL_DIGITS)
    }

    fn quantize_capped(
        &self,
        scale: i32,
        mode: RoundingMode,
        max_digits: usize,
    ) -> Option<BigDecimal> {
        if !(-MAX_DECIMAL_SCALE..=MAX_DECIMAL_SCALE).contains(&scale) {
            return None;
        }
        if self.scale <= scale {
            // Already at most that many fractional digits;
            // padding is representation-only, normal form is
            // unchanged.
            return Some(self.clone());
        }
        let drop = (self.scale - scale) as u32;
        if drop as usize > decimal_digits(&self.coeff) {
            // |value| is under 0.1 of the last kept place, so
            // the half-way point is unreachable; decide
            // directly instead of materialising 10^drop (the
            // BigInt limb cap refuses it for floor(1e-10000)).
            let sign = self.signum() as i64;
            let rounded = match mode {
                RoundingMode::Down | RoundingMode::HalfEven | RoundingMode::HalfUp => 0,
                RoundingMode::Up => sign,
                RoundingMode::Floor => i64::from(sign < 0) * -1,
                RoundingMode::Ceiling => i64::from(sign > 0),
            };
            return BigDecimal::normalised_capped(BigInt::from_i64(rounded), scale, max_digits);
        }
        let divisor = pow10(drop)?;
        let rounded = round_div(&self.coeff, &divisor, mode)?;
        BigDecimal::normalised_capped(rounded, scale, max_digits)
    }

    /// Quotient rounded to `scale` fractional digits.
    /// `None` for a zero divisor or a scale past the cap.
    pub fn div(&self, other: &BigDecimal, scale: usize, mode: RoundingMode) -> Option<BigDecimal> {
        self.div_capped(other, scale, mode, MAX_DECIMAL_PRECISION)
    }

    /// Division with a caller-supplied precision cap, so
    /// transcendentals can work at guard precision past
    /// [`MAX_DECIMAL_PRECISION`] when the caller asked for
    /// exactly the cap (e.g. `decimal_pi(1000)`).
    fn div_capped(
        &self,
        other: &BigDecimal,
        scale: usize,
        mode: RoundingMode,
        cap: usize,
    ) -> Option<BigDecimal> {
        self.div_capped_digits(other, scale, mode, cap, MAX_DECIMAL_DIGITS)
    }

    fn div_capped_digits(
        &self,
        other: &BigDecimal,
        scale: usize,
        mode: RoundingMode,
        cap: usize,
        max_digits: usize,
    ) -> Option<BigDecimal> {
        if other.is_zero() || scale > cap {
            return None;
        }
        // coeff_result = round(a.coeff · 10^(b.scale - a.scale
        // + scale) / b.coeff)
        let shift = other.scale as i64 - self.scale as i64 + scale as i64;
        if shift > MAX_DECIMAL_DIGITS as i64 {
            // The quotient coefficient needs about
            // shift + digits(a) - digits(b) digits: when the
            // divisor coefficient is itself thousands of
            // digits, a representable non-terminating
            // quotient was refused for shift alone. Take the
            // direct path when the estimated coefficient (and
            // the materialised numerator) fit; otherwise the
            // exact quotient may still terminate with trailing
            // zeros that normalisation folds into the scale:
            // 1 / 1e-10000 = 1e10000 is coeff 1, scale -10000,
            // well inside the caps.
            let est = shift + decimal_digits(&self.coeff) as i64
                - decimal_digits(&other.coeff) as i64
                + 1;
            let numerator_digits = shift + decimal_digits(&self.coeff) as i64;
            if est > max_digits as i64 || numerator_digits > 4_500 {
                return self.div_exact_terminating(other, scale, mode);
            }
        }
        if shift < 0 {
            let t = -shift;
            let da = decimal_digits(&self.coeff) as i64;
            // |q| < 10^(da - t): once t > da the quotient is
            // under a tenth of the last kept place and the
            // rounding decision is direct (1e-10000 / 1 at
            // scale 1000 is rounded zero, not a refusal).
            // Materialising 10^t for t up to 20000 would
            // also blow the BigInt limb cap.
            if t > da {
                let sign = (self.signum() * other.signum()) as i64;
                let rounded = match mode {
                    RoundingMode::Down | RoundingMode::HalfEven | RoundingMode::HalfUp => 0,
                    RoundingMode::Up => sign,
                    RoundingMode::Floor => i64::from(sign < 0) * -1,
                    RoundingMode::Ceiling => i64::from(sign > 0),
                };
                return BigDecimal::normalised(BigInt::from_i64(rounded), scale as i32);
            }
        }
        let (num, den) = if shift >= 0 {
            (self.coeff.mul(&pow10(shift as u32)?)?, other.coeff.clone())
        } else {
            (
                self.coeff.clone(),
                other.coeff.mul(&pow10((-shift) as u32)?)?,
            )
        };
        let q = round_div(&num, &den, mode)?;
        BigDecimal::normalised_capped(q, scale as i32, max_digits)
    }

    /// Exact quotient when it terminates in decimal (the
    /// reduced denominator has only factors 2 and 5),
    /// quantised to `scale`. Used for shifts too large to
    /// materialise, where the normalised result can still
    /// be small. `None` if the quotient does not terminate
    /// (its coefficient genuinely exceeds the digit cap).
    fn div_exact_terminating(
        &self,
        other: &BigDecimal,
        scale: usize,
        mode: RoundingMode,
    ) -> Option<BigDecimal> {
        if self.is_zero() {
            return Some(BigDecimal::zero());
        }
        let g = self.coeff.abs().gcd(&other.coeff.abs())?;
        let num = self.coeff.divmod(&g)?.0;
        let mut den = other.coeff.divmod(&g)?.0.abs();
        // Strip factors 2 and 5 from the denominator,
        // counting how many of each must be balanced in
        // the numerator to reach a power of ten.
        let (mut twos, mut fives) = (0i64, 0i64);
        for (factor, count) in [(2i64, &mut twos), (5i64, &mut fives)] {
            let f = BigInt::from_i64(factor);
            loop {
                let (q, r) = den.divmod(&f)?;
                if !r.is_zero() {
                    break;
                }
                den = q;
                *count += 1;
                if *count > 20_000 {
                    return None;
                }
            }
        }
        if den != BigInt::one() {
            return None;
        }
        let places = twos.max(fives);
        let mut coeff = num;
        if places > twos {
            coeff = coeff.mul(&BigInt::from_i64(2).pow((places - twos) as u32)?)?;
        }
        if places > fives {
            coeff = coeff.mul(&BigInt::from_i64(5).pow((places - fives) as u32)?)?;
        }
        // value = coeff * 10^-(places + self.scale - other.scale)
        let exact_scale = places + self.scale as i64 - other.scale as i64;
        if !(-(MAX_DECIMAL_SCALE as i64)..=(MAX_DECIMAL_SCALE as i64)).contains(&exact_scale) {
            return None;
        }
        let exact = BigDecimal::normalised(coeff, exact_scale as i32)?;
        exact.quantize(scale as i32, mode)
    }

    /// `1/self` to `scale` fractional digits.
    pub fn reciprocal(&self, scale: usize, mode: RoundingMode) -> Option<BigDecimal> {
        BigDecimal::one().div(self, scale, mode)
    }

    /// Integer power. Negative exponents divide at `scale`
    /// fractional digits; non-negative are exact.
    pub fn pow_int(&self, exp: i32, scale: usize, mode: RoundingMode) -> Option<BigDecimal> {
        if exp.unsigned_abs() > 10_000 {
            return None;
        }
        if exp == 0 {
            return Some(BigDecimal::one());
        }
        if self.is_zero() {
            return (exp > 0).then(BigDecimal::zero);
        }
        let n = exp.unsigned_abs();
        // Estimate result digits before doing the work.
        // The coefficient is normalised (no trailing
        // zeros), so coeff +/-1 powers stay one digit at
        // any exponent: 1^10000 and 10^10000 (coeff 1,
        // scale -10000) are representable and were refused
        // by charging the full digit count per power.
        // (digits-1)*n+1 is the tight bound, as in
        // BigInt::pow.
        let est = (decimal_digits(&self.coeff) as u64 - 1) * n as u64 + 1;
        if est > MAX_DECIMAL_DIGITS as u64 {
            return None;
        }
        // Result scale must also fit before doing the work.
        let result_scale_pre = self.scale.checked_mul(n as i32)?;
        if !(-MAX_DECIMAL_SCALE..=MAX_DECIMAL_SCALE).contains(&result_scale_pre) {
            return None;
        }
        let coeff = self.coeff.pow(n)?;
        let result_scale = self.scale.checked_mul(n as i32)?;
        let positive = BigDecimal::normalised(coeff, result_scale)?;
        if exp > 0 {
            Some(positive)
        } else {
            positive.reciprocal(scale, mode)
        }
    }

    /// Square root to `scale` fractional digits, by integer
    /// Newton (via [`BigInt::isqrt`]) on the scaled
    /// coefficient, then one rounding step decided by
    /// comparing squares — no floating point involved.
    pub fn sqrt(&self, scale: usize, mode: RoundingMode) -> Option<BigDecimal> {
        if self.signum() < 0 || scale > MAX_DECIMAL_PRECISION {
            return None;
        }
        if self.is_zero() {
            return Some(BigDecimal::zero());
        }
        // Want q ≈ sqrt(coeff · 10^(2·scale - self.scale)).
        // A very negative self.scale (huge integer part)
        // makes q itself huge: past the coefficient digit
        // cap the root is representable only when it is
        // exact with a small coefficient, e.g.
        // sqrt(1e10000) = 1e5000 (coeff 1, scale -5000).
        // Factoring a power of ten out and rooting the
        // reduced value at the requested scale instead
        // discarded integer precision: sqrt(1000) read 30,
        // because the reduced root needs `scale + t`
        // fractional digits, not `scale`.
        let shift = 2 * scale as i64 - self.scale as i64;
        if shift >= 0 {
            let q_digits = (decimal_digits(&self.coeff) + shift as usize).div_ceil(2);
            if q_digits > MAX_DECIMAL_DIGITS {
                // q = sqrt(coeff)·10^(shift/2) for even
                // shift, sqrt(10·coeff)·10^((shift-1)/2)
                // for odd; exact only for a perfect square.
                let (radicand, half) = if shift % 2 == 0 {
                    (self.coeff.clone(), shift / 2)
                } else {
                    (self.coeff.mul(&BigInt::from_i64(10))?, (shift - 1) / 2)
                };
                let root = radicand.isqrt()?;
                if root.mul(&root)? != radicand {
                    return None; // coefficient would exceed the cap
                }
                return BigDecimal::normalised(root, (scale as i64 - half) as i32);
            }
        }
        // Work with one guard digit, then round down a digit
        // with the requested mode using exact remainder info:
        // compute r = isqrt(coeff · 10^(shift+2)) so the true
        // root is r/10 plus a fraction in [0, 1/10).
        let guard_shift = shift + 2;
        // The divmod remainder on the negative-shift path is
        // part of the true scaled value: dropping it loses
        // the sticky bit and mis-rounds (sqrt(6.251) at scale
        // 0 came out 2 instead of 3, since 2.50019… > 2.5).
        let (scaled, dropped) = if guard_shift >= 0 {
            // Allow the guard form past the coefficient digit
            // cap so sqrt(2) at the maximum scale works: the
            // scaled integer is an intermediate, and the
            // result is still digit-capped below. The
            // q_digits check above bounds the scaled integer
            // to about twice the coefficient cap.
            if decimal_digits(&self.coeff) + guard_shift as usize > 2 * MAX_DECIMAL_DIGITS + 2 {
                return None;
            }
            (self.coeff.mul(&pow10(guard_shift as u32)?)?, false)
        } else if (-guard_shift) as usize > decimal_digits(&self.coeff) {
            // coeff / 10^(-guard_shift) is a proper fraction:
            // scaled is 0 and everything was dropped. Avoids
            // materialising 10^9998 for tiny inputs.
            (BigInt::zero(), !self.coeff.is_zero())
        } else {
            let divisor = pow10((-guard_shift) as u32)?;
            let (q, r) = self.coeff.divmod(&divisor)?;
            (q, !r.is_zero())
        };
        let root = scaled.isqrt()?;
        // root = floor(10 · true_q). Decide rounding of
        // root/10 through round_div on root/10 with a sticky
        // bit: any remainder in scaled - root², or any
        // dropped divmod remainder, means the true value
        // exceeds root/10.
        let rem = scaled.sub(&root.mul(&root)?)?;
        let sticky = !rem.is_zero() || dropped;
        let q = round_div_sticky(&root, &BigInt::from_i64(10), mode, sticky, true)?;
        // Rounding may carry q to a power of ten one digit
        // past the cap; normalising strips those zeros, so
        // cap the stripped coefficient, not the raw q.
        let result = BigDecimal::normalised_capped(q, scale as i32, MAX_DECIMAL_DIGITS + 1)?;
        (decimal_digits(&result.coeff) <= MAX_DECIMAL_DIGITS).then_some(result)
    }

    pub fn floor(&self) -> Option<BigDecimal> {
        self.quantize(0, RoundingMode::Floor)
    }

    pub fn ceil(&self) -> Option<BigDecimal> {
        self.quantize(0, RoundingMode::Ceiling)
    }

    pub fn trunc(&self) -> Option<BigDecimal> {
        self.quantize(0, RoundingMode::Down)
    }

    /// Fractional part `self - trunc(self)` (sign follows
    /// `self`).
    pub fn fract(&self) -> Option<BigDecimal> {
        self.sub(&self.trunc()?)
    }

    /// `e^self` to `scale` fractional digits. Argument
    /// reduction by repeated halving, Taylor series at
    /// guard precision, then squaring back.
    pub fn exp(&self, scale: usize) -> Option<BigDecimal> {
        self.exp_capped(scale, MAX_DECIMAL_PRECISION)
    }

    fn exp_capped(&self, scale: usize, cap: usize) -> Option<BigDecimal> {
        if scale > cap {
            return None;
        }
        let approx = self.to_f64_approx()?;
        if approx.abs() > 2_300.0 {
            return None; // result would exceed the digit cap
        }
        // Guard digits must cover the integer part too:
        // exp(100) at scale 0 needs ~44 integer digits
        // correct, and 20 fractional guard digits left it
        // wrong after ~24 digits.
        let int_digits = if approx > 0.0 {
            (approx / std::f64::consts::LN_10).floor() as usize + 1
        } else {
            0
        };
        let work = scale + int_digits + 20;
        let mut halvings = 0u32;
        let mut x = self.clone();
        let half = BigDecimal::parse("0.5")?;
        while x.abs().cmp(&BigDecimal::parse("0.25")?) == Ordering::Greater {
            x = x.mul(&half)?;
            halvings += 1;
            if halvings > 64 {
                return None;
            }
        }
        // Taylor: sum x^k/k! until terms vanish at work scale.
        let mut sum = BigDecimal::one();
        let mut term = BigDecimal::one();
        for k in 1..=10_000i64 {
            term = term.mul_capped(&x, 4_096)?.div_capped_digits(
                &BigDecimal::from_i64(k),
                work,
                RoundingMode::HalfEven,
                work.max(cap + 20),
                4_096,
            )?;
            if term.is_zero() {
                break;
            }
            sum = sum.add_capped(&term, 4_096)?;
            if k == 10_000 {
                return None;
            }
        }
        for _ in 0..halvings {
            sum = sum.mul_capped(&sum, 4_096)?.quantize_capped(
                work as i32,
                RoundingMode::HalfEven,
                4_096,
            )?;
        }
        sum.quantize(scale as i32, RoundingMode::HalfEven)
    }

    /// Natural log to `scale` fractional digits, for
    /// `self > 0`. Range-reduces by powers of two (using a
    /// high-precision ln 2 computed from the atanh series
    /// ln 2 = 2·atanh(1/3)), then `ln(m) = 2·atanh((m-1)/(m+1))`.
    pub fn ln(&self, scale: usize) -> Option<BigDecimal> {
        self.ln_capped(scale, MAX_DECIMAL_PRECISION)
    }

    fn ln_capped(&self, scale: usize, cap: usize) -> Option<BigDecimal> {
        if self.signum() <= 0 || scale > cap {
            return None;
        }
        let work = scale + 20;
        // Reduce self = m · 2^k with m in [0.75, 1.5).
        let mut m = self.clone();
        let mut k: i64 = 0;
        let two = BigDecimal::from_i64(2);
        let lo = BigDecimal::parse("0.75")?;
        let hi = BigDecimal::parse("1.5")?;
        while m.cmp(&hi) != Ordering::Less {
            m = m.div_capped(&two, work, RoundingMode::HalfEven, cap + 20)?;
            k += 1;
            if k > 100_000 {
                return None;
            }
        }
        while m.cmp(&lo) == Ordering::Less {
            // Quantise to work precision each step: exact
            // doubling of 1e-10000 grows the coefficient by
            // a digit every few steps and blows the digit
            // cap long before reaching [0.75, 1.5), while
            // the downward reduction (division at work
            // scale) never did — ln(1e-10000) refused,
            // ln(1e10000) worked.
            m = m.mul_capped(&two, 4_096)?;
            // Keep work+5 significant digits (quantising
            // to `work` fractional digits would round a
            // tiny m to zero outright).
            let digits = decimal_digits(&m.coeff) as i32;
            let keep = work as i32 + 5;
            if digits > keep {
                m = m.quantize(m.scale - (digits - keep), RoundingMode::HalfEven)?;
            }
            k -= 1;
            if k < -100_000 {
                return None;
            }
        }
        let ln_m = atanh2(&m, work)?;
        let ln2 = {
            // 2·atanh(1/3): m' with (m'-1)/(m'+1) = 1/3 is 2.
            atanh2(&two, work)?
        };
        let total = ln_m.add(&ln2.mul(&BigDecimal::from_i64(k))?)?;
        total.quantize(scale as i32, RoundingMode::HalfEven)
    }

    /// `self^exp` for a decimal exponent via `exp(exp·ln
    /// self)`, `self > 0`, to `scale` fractional digits.
    pub fn pow_decimal(&self, exp: &BigDecimal, scale: usize) -> Option<BigDecimal> {
        if scale > MAX_DECIMAL_PRECISION {
            return None;
        }
        let work = scale + 20;
        let l = self.ln_capped(work, MAX_DECIMAL_PRECISION + 20)?;
        // Trim the exponent to work+25 significant digits
        // (and scale): 2^(1e-10000) rounds to 1 at scale
        // 1000, but the guard multiply produced scale 11020
        // and refused before quantize could bring it back.
        // |ln self| < 30000, so digits past work+25 cannot
        // move the product at work precision.
        let keep = work + 25;
        let exp_trim = if exp.scale > keep as i32 {
            exp.quantize(keep as i32, RoundingMode::HalfEven)?
        } else if decimal_digits(&exp.coeff) > keep {
            let drop = decimal_digits(&exp.coeff) - keep;
            exp.quantize(exp.scale - drop as i32, RoundingMode::HalfEven)?
        } else {
            exp.clone()
        };
        let product = l.mul_capped(&exp_trim, 4_096)?.quantize_capped(
            work as i32,
            RoundingMode::HalfEven,
            4_096,
        )?;
        product.exp(scale)
    }
}

/// `2·atanh((m-1)/(m+1)) = ln m`, series in
/// `t = (m-1)/(m+1)`, `|t| ≤ 1/5` for the reduced range and
/// `t = 1/3` for ln 2.
fn atanh2(m: &BigDecimal, work: usize) -> Option<BigDecimal> {
    let one = BigDecimal::one();
    let t = m.sub(&one)?.div_capped(
        &m.add(&one)?,
        work,
        RoundingMode::HalfEven,
        MAX_DECIMAL_PRECISION + 40,
    )?;
    let t2 = t
        .mul_capped(&t, 4_096)?
        .quantize(work as i32, RoundingMode::HalfEven)?;
    let mut sum = t.clone();
    let mut term = t.clone();
    for k in 1..=100_000i64 {
        term = term
            .mul_capped(&t2, 4_096)?
            .quantize(work as i32, RoundingMode::HalfEven)?;
        let add = term.div_capped(
            &BigDecimal::from_i64(2 * k + 1),
            work,
            RoundingMode::HalfEven,
            MAX_DECIMAL_PRECISION + 40,
        )?;
        if add.is_zero() {
            break;
        }
        sum = sum.add(&add)?;
        if k == 100_000 {
            return None;
        }
    }
    sum.mul(&BigDecimal::from_i64(2))?
        .quantize(work as i32, RoundingMode::HalfEven)
}

/// Integer division rounded per `mode`.
fn round_div(num: &BigInt, den: &BigInt, mode: RoundingMode) -> Option<BigInt> {
    round_div_sticky(num, den, mode, false, false)
}

/// As [`round_div`], but `sticky` says the true quotient
/// magnitude is slightly larger than `num/den` (used by
/// sqrt, where a dropped remainder exists). `positive`
/// states the true sign when `num` could be zero.
fn round_div_sticky(
    num: &BigInt,
    den: &BigInt,
    mode: RoundingMode,
    sticky: bool,
    positive: bool,
) -> Option<BigInt> {
    if den.is_zero() {
        return None;
    }
    let (q, r) = num.divmod(den)?; // truncated toward zero
    if r.is_zero() && !sticky {
        return Some(q);
    }
    let sign = if num.signum() != 0 {
        num.signum() * den.signum()
    } else if positive {
        1
    } else {
        -1
    };
    // Compare 2|r| with |den| (sticky pushes a tie over).
    let twice = r.abs().mul(&BigInt::from_i64(2))?;
    let cmp = twice.cmp(&den.abs());
    let over_half = cmp == Ordering::Greater || (cmp == Ordering::Equal && sticky);
    let exact_half = cmp == Ordering::Equal && !sticky;
    let bump = match mode {
        RoundingMode::Down => false,
        RoundingMode::Up => true,
        RoundingMode::Floor => sign < 0,
        RoundingMode::Ceiling => sign > 0,
        RoundingMode::HalfUp => over_half || exact_half,
        RoundingMode::HalfEven => over_half || (exact_half && q.is_even() == false),
    };
    if bump {
        q.add(&BigInt::from_i64(sign as i64))
    } else {
        Some(q)
    }
}

impl Ord for BigDecimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let (a, b) = (self.signum(), other.signum());
        if a != b {
            return a.cmp(&b);
        }
        if a == 0 {
            return Ordering::Equal;
        }
        // Compare magnitudes via adjusted exponent, then
        // aligned coefficients.
        let adj = |d: &BigDecimal| decimal_digits(&d.coeff) as i64 - d.scale as i64;
        let (ea, eb) = (adj(self), adj(other));
        let mag = if ea != eb {
            ea.cmp(&eb)
        } else {
            let scale = self.scale.max(other.scale);
            match (self.aligned(scale), other.aligned(scale)) {
                (Some(x), Some(y)) => x.abs().cmp(&y.abs()),
                // Alignment can only fail past the digit cap;
                // equal adjusted exponents with huge scale gap
                // cannot both be normalised within caps, so
                // fall back to digit-string comparison.
                _ => self
                    .coeff
                    .abs()
                    .to_decimal_string()
                    .cmp(&other.coeff.abs().to_decimal_string()),
            }
        };
        if a > 0 {
            mag
        } else {
            mag.reverse()
        }
    }
}

impl PartialOrd for BigDecimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// π to `scale` fractional digits by Machin's formula
/// `16·atan(1/5) − 4·atan(1/239)` with the alternating
/// Taylor series at guard precision.
pub fn decimal_pi(scale: usize) -> Option<BigDecimal> {
    if scale > MAX_DECIMAL_PRECISION {
        return None;
    }
    let work = scale + 20;
    let a = atan_reciprocal(5, work)?;
    let b = atan_reciprocal(239, work)?;
    let pi = a
        .mul(&BigDecimal::from_i64(16))?
        .sub(&b.mul(&BigDecimal::from_i64(4))?)?;
    pi.quantize(scale as i32, RoundingMode::HalfEven)
}

fn atan_reciprocal(n: i64, work: usize) -> Option<BigDecimal> {
    // atan(1/n) = sum (-1)^k / ((2k+1) n^(2k+1))
    let inv = BigDecimal::one().div_capped(
        &BigDecimal::from_i64(n),
        work,
        RoundingMode::HalfEven,
        MAX_DECIMAL_PRECISION + 20,
    )?;
    let inv2 = inv
        .mul_capped(&inv, 4_096)?
        .quantize(work as i32, RoundingMode::HalfEven)?;
    let mut sum = inv.clone();
    let mut term = inv;
    for k in 1..=100_000i64 {
        term = term
            .mul_capped(&inv2, 4_096)?
            .quantize(work as i32, RoundingMode::HalfEven)?;
        let add = term.div_capped(
            &BigDecimal::from_i64(2 * k + 1),
            work,
            RoundingMode::HalfEven,
            MAX_DECIMAL_PRECISION + 40,
        )?;
        if add.is_zero() {
            break;
        }
        sum = if k % 2 == 1 {
            sum.sub(&add)?
        } else {
            sum.add(&add)?
        };
        if k == 100_000 {
            return None;
        }
    }
    Some(sum)
}

/// `e` to `scale` fractional digits.
pub fn decimal_e(scale: usize) -> Option<BigDecimal> {
    BigDecimal::one().exp(scale)
}

// ---------------------------------------------------------------------
// Symbolic calculus
// ---------------------------------------------------------------------

use crate::numeric::Rational;

/// Elementary functions understood by the symbolic engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuncKind {
    Sin,
    Cos,
    Tan,
    Asin,
    Acos,
    Atan,
    Sinh,
    Cosh,
    Tanh,
    Exp,
    Ln,
    Log10,
    Sqrt,
    Abs,
}

impl FuncKind {
    fn name(self) -> &'static str {
        match self {
            FuncKind::Sin => "sin",
            FuncKind::Cos => "cos",
            FuncKind::Tan => "tan",
            FuncKind::Asin => "asin",
            FuncKind::Acos => "acos",
            FuncKind::Atan => "atan",
            FuncKind::Sinh => "sinh",
            FuncKind::Cosh => "cosh",
            FuncKind::Tanh => "tanh",
            FuncKind::Exp => "exp",
            FuncKind::Ln => "ln",
            FuncKind::Log10 => "log10",
            FuncKind::Sqrt => "sqrt",
            FuncKind::Abs => "abs",
        }
    }

    fn from_name(name: &str) -> Option<FuncKind> {
        Some(match name {
            "sin" => FuncKind::Sin,
            "cos" => FuncKind::Cos,
            "tan" => FuncKind::Tan,
            "asin" => FuncKind::Asin,
            "acos" => FuncKind::Acos,
            "atan" => FuncKind::Atan,
            "sinh" => FuncKind::Sinh,
            "cosh" => FuncKind::Cosh,
            "tanh" => FuncKind::Tanh,
            "exp" => FuncKind::Exp,
            "ln" => FuncKind::Ln,
            "log10" | "log" => FuncKind::Log10,
            "sqrt" => FuncKind::Sqrt,
            "abs" => FuncKind::Abs,
            _ => return None,
        })
    }

    fn eval(self, v: f64) -> f64 {
        match self {
            FuncKind::Sin => v.sin(),
            FuncKind::Cos => v.cos(),
            FuncKind::Tan => v.tan(),
            FuncKind::Asin => v.asin(),
            FuncKind::Acos => v.acos(),
            FuncKind::Atan => v.atan(),
            FuncKind::Sinh => v.sinh(),
            FuncKind::Cosh => v.cosh(),
            FuncKind::Tanh => v.tanh(),
            FuncKind::Exp => v.exp(),
            FuncKind::Ln => v.ln(),
            FuncKind::Log10 => v.log10(),
            FuncKind::Sqrt => v.sqrt(),
            FuncKind::Abs => v.abs(),
        }
    }
}

/// Symbolic expression in the single variable `x`, with
/// exact rational constants (plus `pi`/`e` as named
/// constants). Construct via [`Expr::parse`] or the
/// constructor helpers; transforms return simplified trees.
/// `Clone` and `Drop` are manual and iterative: a hand-built
/// tree can be far deeper than `MAX_EXPR_DEPTH` (the variants
/// are public), and derived clone/drop recursed until the
/// process aborted -- including inside `simplify`'s own
/// depth guard. `Debug` and `PartialEq` are likewise manual
/// and iterative (proof18): derived versions aborted when a
/// deep tree was formatted or compared, e.g. inside an
/// `assert_eq!` failure message. `Debug` matches the derived
/// compact form; the alternate `{:#?}` form prints the same
/// compact text rather than pretty-printing.
pub enum Expr {
    Const(Rational),
    Pi,
    E,
    Var,
    Neg(Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    Div(Box<Expr>, Box<Expr>),
    Pow(Box<Expr>, Box<Expr>),
    Func(FuncKind, Box<Expr>),
}

impl Clone for Expr {
    fn clone(&self) -> Expr {
        // Iterative post-order rebuild.
        let mut stack: Vec<(&Expr, bool)> = vec![(self, false)];
        let mut done: Vec<Expr> = Vec::new();
        while let Some((e, visited)) = stack.pop() {
            if visited {
                let rebuilt = match e {
                    Expr::Neg(_) => Expr::Neg(Box::new(done.pop().unwrap_or(Expr::Var))),
                    Expr::Func(kind, _) => {
                        Expr::Func(*kind, Box::new(done.pop().unwrap_or(Expr::Var)))
                    }
                    Expr::Add(_, _) => {
                        let b = done.pop().unwrap_or(Expr::Var);
                        let a = done.pop().unwrap_or(Expr::Var);
                        Expr::Add(Box::new(a), Box::new(b))
                    }
                    Expr::Sub(_, _) => {
                        let b = done.pop().unwrap_or(Expr::Var);
                        let a = done.pop().unwrap_or(Expr::Var);
                        Expr::Sub(Box::new(a), Box::new(b))
                    }
                    Expr::Mul(_, _) => {
                        let b = done.pop().unwrap_or(Expr::Var);
                        let a = done.pop().unwrap_or(Expr::Var);
                        Expr::Mul(Box::new(a), Box::new(b))
                    }
                    Expr::Div(_, _) => {
                        let b = done.pop().unwrap_or(Expr::Var);
                        let a = done.pop().unwrap_or(Expr::Var);
                        Expr::Div(Box::new(a), Box::new(b))
                    }
                    Expr::Pow(_, _) => {
                        let b = done.pop().unwrap_or(Expr::Var);
                        let a = done.pop().unwrap_or(Expr::Var);
                        Expr::Pow(Box::new(a), Box::new(b))
                    }
                    leaf => leaf.clone_shallow(),
                };
                done.push(rebuilt);
                continue;
            }
            match e {
                Expr::Neg(a) | Expr::Func(_, a) => {
                    stack.push((e, true));
                    stack.push((a, false));
                }
                Expr::Add(a, b)
                | Expr::Sub(a, b)
                | Expr::Mul(a, b)
                | Expr::Div(a, b)
                | Expr::Pow(a, b) => {
                    stack.push((e, true));
                    stack.push((b, false));
                    stack.push((a, false));
                }
                leaf => done.push(leaf.clone_shallow()),
            }
        }
        done.pop().unwrap_or(Expr::Var)
    }
}

impl Expr {
    fn clone_shallow(&self) -> Expr {
        match self {
            Expr::Const(c) => Expr::Const(*c),
            Expr::Pi => Expr::Pi,
            Expr::E => Expr::E,
            // Internal nodes never reach here; Var is the
            // harmless placeholder.
            _ => Expr::Var,
        }
    }

    /// Move this node's children into `stack`, leaving `Var`
    /// placeholders, for iterative drop.
    fn take_children(&mut self, stack: &mut Vec<Box<Expr>>) {
        match self {
            Expr::Neg(a) | Expr::Func(_, a) => {
                stack.push(std::mem::replace(a, Box::new(Expr::Var)));
            }
            Expr::Add(a, b)
            | Expr::Sub(a, b)
            | Expr::Mul(a, b)
            | Expr::Div(a, b)
            | Expr::Pow(a, b) => {
                stack.push(std::mem::replace(a, Box::new(Expr::Var)));
                stack.push(std::mem::replace(b, Box::new(Expr::Var)));
            }
            _ => {}
        }
    }
}

impl Drop for Expr {
    fn drop(&mut self) {
        let mut stack: Vec<Box<Expr>> = Vec::new();
        self.take_children(&mut stack);
        while let Some(mut boxed) = stack.pop() {
            boxed.take_children(&mut stack);
            // `boxed` now holds only Var placeholders and
            // drops shallowly.
        }
    }
}

impl std::fmt::Debug for Expr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Iterative pre-order walk with an explicit action
        // stack, emitting the derived compact form.
        enum Act<'a> {
            Node(&'a Expr),
            Text(&'static str),
        }
        let mut stack: Vec<Act<'_>> = vec![Act::Node(self)];
        while let Some(act) = stack.pop() {
            match act {
                Act::Text(t) => f.write_str(t)?,
                Act::Node(e) => match e {
                    Expr::Const(c) => write!(f, "Const({c:?})")?,
                    Expr::Pi => f.write_str("Pi")?,
                    Expr::E => f.write_str("E")?,
                    Expr::Var => f.write_str("Var")?,
                    Expr::Neg(a) => {
                        stack.push(Act::Text(")"));
                        stack.push(Act::Node(a));
                        stack.push(Act::Text("Neg("));
                    }
                    Expr::Func(kind, a) => {
                        stack.push(Act::Text(")"));
                        stack.push(Act::Node(a));
                        // Derived form: Func(Sin, Var).
                        write!(f, "Func({kind:?}, ")?;
                    }
                    Expr::Add(a, b)
                    | Expr::Sub(a, b)
                    | Expr::Mul(a, b)
                    | Expr::Div(a, b)
                    | Expr::Pow(a, b) => {
                        let name = match e {
                            Expr::Add(..) => "Add(",
                            Expr::Sub(..) => "Sub(",
                            Expr::Mul(..) => "Mul(",
                            Expr::Div(..) => "Div(",
                            _ => "Pow(",
                        };
                        stack.push(Act::Text(")"));
                        stack.push(Act::Node(b));
                        stack.push(Act::Text(", "));
                        stack.push(Act::Node(a));
                        stack.push(Act::Text(name));
                    }
                },
            }
        }
        Ok(())
    }
}

impl PartialEq for Expr {
    fn eq(&self, other: &Self) -> bool {
        // Iterative pairwise walk.
        let mut stack: Vec<(&Expr, &Expr)> = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            match (a, b) {
                (Expr::Const(x), Expr::Const(y)) => {
                    if x != y {
                        return false;
                    }
                }
                (Expr::Pi, Expr::Pi) | (Expr::E, Expr::E) | (Expr::Var, Expr::Var) => {}
                (Expr::Neg(x), Expr::Neg(y)) => stack.push((x, y)),
                (Expr::Func(kx, x), Expr::Func(ky, y)) => {
                    if kx != ky {
                        return false;
                    }
                    stack.push((x, y));
                }
                (Expr::Add(x1, x2), Expr::Add(y1, y2))
                | (Expr::Sub(x1, x2), Expr::Sub(y1, y2))
                | (Expr::Mul(x1, x2), Expr::Mul(y1, y2))
                | (Expr::Div(x1, x2), Expr::Div(y1, y2))
                | (Expr::Pow(x1, x2), Expr::Pow(y1, y2)) => {
                    stack.push((x1, y1));
                    stack.push((x2, y2));
                }
                _ => return false,
            }
        }
        true
    }
}

fn rat(v: i128) -> Rational {
    Rational::from_int(v)
}

impl Expr {
    pub fn constant(v: Rational) -> Expr {
        Expr::Const(v)
    }

    pub fn int(v: i128) -> Expr {
        Expr::Const(rat(v))
    }

    pub fn var() -> Expr {
        Expr::Var
    }

    fn is_const(&self, v: i128) -> bool {
        matches!(self, Expr::Const(c) if *c == rat(v))
    }

    fn as_const(&self) -> Option<Rational> {
        match self {
            Expr::Const(c) => Some(*c),
            _ => None,
        }
    }

    /// Node count, refusing to walk past the cap (returns
    /// `MAX_EXPR_NODES + 1` as soon as it is exceeded).
    /// Iterative, so a hand-built deep tree cannot overflow
    /// the stack here.
    pub fn node_count(&self) -> usize {
        let mut count = 0usize;
        let mut stack = vec![self];
        while let Some(e) = stack.pop() {
            count += 1;
            if count > MAX_EXPR_NODES {
                return MAX_EXPR_NODES + 1;
            }
            match e {
                Expr::Neg(a) | Expr::Func(_, a) => stack.push(a),
                Expr::Add(a, b)
                | Expr::Sub(a, b)
                | Expr::Mul(a, b)
                | Expr::Div(a, b)
                | Expr::Pow(a, b) => {
                    stack.push(a);
                    stack.push(b);
                }
                _ => {}
            }
        }
        count
    }

    /// Tree depth (leaf = 1), capped reporting: values past
    /// `MAX_EXPR_DEPTH + 1` are reported as that cap.
    /// Iterative (explicit stack), like [`Expr::node_count`].
    pub fn depth(&self) -> usize {
        let mut deepest = 0usize;
        let mut stack = vec![(self, 1usize)];
        while let Some((e, d)) = stack.pop() {
            deepest = deepest.max(d);
            if deepest > MAX_EXPR_DEPTH {
                return MAX_EXPR_DEPTH + 1;
            }
            match e {
                Expr::Neg(a) | Expr::Func(_, a) => stack.push((a, d + 1)),
                Expr::Add(a, b)
                | Expr::Sub(a, b)
                | Expr::Mul(a, b)
                | Expr::Div(a, b)
                | Expr::Pow(a, b) => {
                    stack.push((a, d + 1));
                    stack.push((b, d + 1));
                }
                _ => {}
            }
        }
        deepest
    }

    fn within_caps(&self) -> bool {
        self.depth() <= MAX_EXPR_DEPTH && self.node_count() <= MAX_EXPR_NODES
    }

    /// Parse an expression in `x`: `+ - * / ^` (right
    /// associative), parentheses, implicit multiplication
    /// (`2x`, `3(x+1)`, `2sin(x)`), rational/decimal
    /// constants, `pi`, `e`, and the [`FuncKind`] functions.
    /// Length, depth and node caps are enforced.
    pub fn parse(text: &str) -> Option<Expr> {
        if text.len() > MAX_EXPR_BYTES || text.trim().is_empty() {
            return None;
        }
        let chars: Vec<char> = text.chars().collect();
        let mut parser = Parser { chars, pos: 0 };
        let expr = parser.parse_expr(0)?;
        parser.skip_ws();
        if parser.pos != parser.chars.len() {
            return None;
        }
        let expr = expr.simplify();
        expr.within_caps().then_some(expr)
    }

    /// Evaluate at `x`; `None` if non-finite anywhere
    /// (domain error or overflow).
    pub fn eval(&self, x: f64) -> Option<f64> {
        if !x.is_finite() || !self.within_caps() {
            return None;
        }
        fn go(e: &Expr, x: f64) -> Option<f64> {
            let v = match e {
                Expr::Const(c) => c.to_f64(),
                Expr::Pi => std::f64::consts::PI,
                Expr::E => std::f64::consts::E,
                Expr::Var => x,
                Expr::Neg(a) => -go(a, x)?,
                Expr::Add(a, b) => go(a, x)? + go(b, x)?,
                Expr::Sub(a, b) => go(a, x)? - go(b, x)?,
                Expr::Mul(a, b) => go(a, x)? * go(b, x)?,
                Expr::Div(a, b) => go(a, x)? / go(b, x)?,
                Expr::Pow(a, b) => {
                    let (base, exp) = (go(a, x)?, go(b, x)?);
                    if base == 0.0 && exp == 0.0 {
                        return None; // 0^0 is undefined, not 1
                    }
                    base.powf(exp)
                }
                Expr::Func(kind, a) => kind.eval(go(a, x)?),
            };
            v.is_finite().then_some(v)
        }
        go(self, x)
    }

    /// True if the tree does not mention `x`. Iterative.
    pub fn is_constant(&self) -> bool {
        let mut stack = vec![self];
        while let Some(e) = stack.pop() {
            match e {
                Expr::Const(_) | Expr::Pi | Expr::E => {}
                Expr::Var => return false,
                Expr::Neg(a) | Expr::Func(_, a) => stack.push(a),
                Expr::Add(a, b)
                | Expr::Sub(a, b)
                | Expr::Mul(a, b)
                | Expr::Div(a, b)
                | Expr::Pow(a, b) => {
                    stack.push(a);
                    stack.push(b);
                }
            }
        }
        true
    }

    /// Simplify: constant folding over the rationals,
    /// identity/annihilator rules, like-term collection in
    /// sums, coefficient and same-base power collection in
    /// products, and `ln(exp u) → u`. Simplification is
    /// domain-preserving: rules that would widen the domain
    /// (`0/0 → 0`, `0^0 → 1`, `sqrt(u)^2 → u`,
    /// `(u^2)^(1/2) → u`, `exp(ln u) → u`, `u/u → 1`) are
    /// *not* applied, so evaluation still reports the domain
    /// error. Not a full CAS normal form —
    /// e.g. no trig identities beyond `sin²+cos²` when both
    /// appear as like-shaped terms is *not* attempted.
    pub fn simplify(&self) -> Expr {
        if self.depth() > MAX_EXPR_DEPTH {
            return self.clone();
        }
        let simplified = match self {
            Expr::Neg(a) => {
                let mut a = a.simplify();
                match &a {
                    Expr::Const(c) => {
                        let c = *c;
                        c.neg().map(Expr::Const).unwrap_or(Expr::Neg(Box::new(a)))
                    }
                    // Expr implements Drop, so move the inner
                    // tree out by replacement, not by value.
                    Expr::Neg(_) => {
                        let mut stack = Vec::new();
                        a.take_children(&mut stack);
                        *stack.pop().unwrap_or_else(|| Box::new(Expr::Var))
                    }
                    _ => Expr::Neg(Box::new(a)),
                }
            }
            Expr::Add(a, b) => simplify_sum(&a.simplify(), &b.simplify(), false),
            Expr::Sub(a, b) => simplify_sum(&a.simplify(), &b.simplify(), true),
            Expr::Mul(a, b) => simplify_product(&a.simplify(), &b.simplify()),
            Expr::Div(a, b) => simplify_quotient(&a.simplify(), &b.simplify()),
            Expr::Pow(a, b) => simplify_power(&a.simplify(), &b.simplify()),
            Expr::Func(kind, a) => {
                let a = a.simplify();
                match (kind, &a) {
                    // exp(ln u) is NOT simplified to u: that
                    // would erase the u > 0 domain restriction.
                    // ln(exp u) = u holds for every real u.
                    (FuncKind::Ln, Expr::Func(FuncKind::Exp, inner)) => (**inner).clone(),
                    (FuncKind::Sqrt, Expr::Pow(inner, exp)) if exp.is_const(2) => {
                        Expr::Func(FuncKind::Abs, inner.clone())
                    }
                    (FuncKind::Abs, Expr::Func(FuncKind::Abs, inner)) => {
                        Expr::Func(FuncKind::Abs, inner.clone())
                    }
                    _ => Expr::Func(*kind, Box::new(a)),
                }
            }
            leaf => leaf.clone(),
        };
        simplified
    }

    /// Symbolic derivative d/dx, simplified. `None` only if
    /// the result would exceed the node/depth caps (abs is
    /// differentiated as `u/|u| · u'`, undefined at 0, which
    /// evaluation reports honestly).
    pub fn differentiate(&self) -> Option<Expr> {
        if !self.within_caps() {
            return None;
        }
        let d = self.derive()?;
        let d = d.simplify();
        d.within_caps().then_some(d)
    }

    fn derive(&self) -> Option<Expr> {
        let zero = || Expr::int(0);
        let one = || Expr::int(1);
        Some(match self {
            Expr::Const(_) | Expr::Pi | Expr::E => zero(),
            Expr::Var => one(),
            Expr::Neg(a) => Expr::Neg(Box::new(a.derive()?)),
            Expr::Add(a, b) => Expr::Add(Box::new(a.derive()?), Box::new(b.derive()?)),
            Expr::Sub(a, b) => Expr::Sub(Box::new(a.derive()?), Box::new(b.derive()?)),
            Expr::Mul(a, b) => Expr::Add(
                Box::new(Expr::Mul(Box::new(a.derive()?), b.clone())),
                Box::new(Expr::Mul(a.clone(), Box::new(b.derive()?))),
            ),
            Expr::Div(a, b) => Expr::Div(
                Box::new(Expr::Sub(
                    Box::new(Expr::Mul(Box::new(a.derive()?), b.clone())),
                    Box::new(Expr::Mul(a.clone(), Box::new(b.derive()?))),
                )),
                Box::new(Expr::Pow(b.clone(), Box::new(Expr::int(2)))),
            ),
            Expr::Pow(a, b) => {
                if let Some(n) = b.as_const() {
                    // d u^n = n·u^(n-1)·u'
                    let n_minus_1 = n.sub(rat(1))?;
                    Expr::Mul(
                        Box::new(Expr::Mul(
                            Box::new(Expr::Const(n)),
                            Box::new(Expr::Pow(a.clone(), Box::new(Expr::Const(n_minus_1)))),
                        )),
                        Box::new(a.derive()?),
                    )
                } else if a.is_constant() {
                    // d c^u = c^u · ln(c) · u'
                    Expr::Mul(
                        Box::new(Expr::Mul(
                            Box::new(self.clone()),
                            Box::new(Expr::Func(FuncKind::Ln, a.clone())),
                        )),
                        Box::new(b.derive()?),
                    )
                } else {
                    // d f^g = f^g · (g'·ln f + g·f'/f)
                    Expr::Mul(
                        Box::new(self.clone()),
                        Box::new(Expr::Add(
                            Box::new(Expr::Mul(
                                Box::new(b.derive()?),
                                Box::new(Expr::Func(FuncKind::Ln, a.clone())),
                            )),
                            Box::new(Expr::Div(
                                Box::new(Expr::Mul(b.clone(), Box::new(a.derive()?))),
                                a.clone(),
                            )),
                        )),
                    )
                }
            }
            Expr::Func(kind, a) => {
                let du = a.derive()?;
                let outer = match kind {
                    FuncKind::Sin => Expr::Func(FuncKind::Cos, a.clone()),
                    FuncKind::Cos => Expr::Neg(Box::new(Expr::Func(FuncKind::Sin, a.clone()))),
                    FuncKind::Tan => Expr::Div(
                        Box::new(one()),
                        Box::new(Expr::Pow(
                            Box::new(Expr::Func(FuncKind::Cos, a.clone())),
                            Box::new(Expr::int(2)),
                        )),
                    ),
                    FuncKind::Asin => Expr::Div(
                        Box::new(one()),
                        Box::new(Expr::Func(
                            FuncKind::Sqrt,
                            Box::new(Expr::Sub(
                                Box::new(one()),
                                Box::new(Expr::Pow(a.clone(), Box::new(Expr::int(2)))),
                            )),
                        )),
                    ),
                    FuncKind::Acos => Expr::Neg(Box::new(Expr::Div(
                        Box::new(one()),
                        Box::new(Expr::Func(
                            FuncKind::Sqrt,
                            Box::new(Expr::Sub(
                                Box::new(one()),
                                Box::new(Expr::Pow(a.clone(), Box::new(Expr::int(2)))),
                            )),
                        )),
                    ))),
                    FuncKind::Atan => Expr::Div(
                        Box::new(one()),
                        Box::new(Expr::Add(
                            Box::new(one()),
                            Box::new(Expr::Pow(a.clone(), Box::new(Expr::int(2)))),
                        )),
                    ),
                    FuncKind::Sinh => Expr::Func(FuncKind::Cosh, a.clone()),
                    FuncKind::Cosh => Expr::Func(FuncKind::Sinh, a.clone()),
                    FuncKind::Tanh => Expr::Div(
                        Box::new(one()),
                        Box::new(Expr::Pow(
                            Box::new(Expr::Func(FuncKind::Cosh, a.clone())),
                            Box::new(Expr::int(2)),
                        )),
                    ),
                    FuncKind::Exp => self.clone(),
                    FuncKind::Ln => Expr::Div(Box::new(one()), a.clone()),
                    FuncKind::Log10 => Expr::Div(
                        Box::new(one()),
                        Box::new(Expr::Mul(
                            a.clone(),
                            Box::new(Expr::Func(FuncKind::Ln, Box::new(Expr::int(10)))),
                        )),
                    ),
                    FuncKind::Sqrt => Expr::Div(
                        Box::new(one()),
                        Box::new(Expr::Mul(Box::new(Expr::int(2)), Box::new(self.clone()))),
                    ),
                    FuncKind::Abs => Expr::Div(a.clone(), Box::new(self.clone())),
                };
                Expr::Mul(Box::new(outer), Box::new(du))
            }
        })
    }

    /// `n`-th derivative (n ≤ 32), simplified at each step.
    pub fn differentiate_n(&self, n: usize) -> Option<Expr> {
        if n > 32 {
            return None;
        }
        let mut current = self.simplify();
        for _ in 0..n {
            current = current.differentiate()?;
        }
        // n = 0 must not launder an over-cap hand-built
        // tree past the caps simplify() declines to check.
        current.within_caps().then_some(current)
    }

    /// Elementary antiderivative (without `+C`), simplified.
    /// Covers: constants, `x^n` (rational n ≠ −1), `1/x`,
    /// sums/differences/constant multiples, `sin/cos/tan/
    /// sinh/cosh/exp` of a linear argument `a·x+b`,
    /// `c/(a·x+b)`, `1/(1+x²)`, `1/(x²+a²)` for rational
    /// `a`, `1/sqrt(1−x²)`, `ln x`, `sqrt(x)`, constant-base
    /// `a^x`, and integration-by-parts forms `x·sin x`,
    /// `x·cos x`, `x·exp x`, `x·ln x`. Anything else is
    /// `None` — refused, never guessed. Note `∫tan = −ln(cos
    /// x)` is returned without absolute value, so it is the
    /// real antiderivative where `cos x > 0`.
    pub fn integrate(&self) -> Option<Expr> {
        if !self.within_caps() {
            return None;
        }
        let result = integrate_inner(&self.simplify())?;
        let result = result.simplify();
        result.within_caps().then_some(result)
    }

    /// Definite integral by antiderivative: `F(hi) − F(lo)`.
    /// `None` if no elementary antiderivative is known,
    /// evaluation fails at an endpoint, or the integrand
    /// has a singularity / domain break strictly inside the
    /// interval — an antiderivative difference across a
    /// pole is not the integral (∫₋₁¹ dx/x² is divergent,
    /// not −2). Singularities are detected analytically
    /// for the forms [`Expr::integrate`] supports (linear
    /// denominators/bases/arguments, tan poles, quadratic
    /// denominators) plus an interior sampling backstop for
    /// domain breaks. An integrable endpoint singularity
    /// (∫₀¹ x^(-1/2) dx) is still accepted when the
    /// antiderivative is finite there.
    pub fn definite_integral(&self, lo: f64, hi: f64) -> Option<f64> {
        if !lo.is_finite() || !hi.is_finite() {
            return None;
        }
        let anti = self.integrate()?;
        let (a, b) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        if a < b {
            if has_interior_singularity(&self.simplify(), a, b) {
                return None;
            }
            // Backstop: integrand and antiderivative must be
            // finite at interior sample points (catches
            // domain breaks the analytic pass does not model,
            // e.g. ln of a quadratic going negative).
            const SAMPLES: usize = 512;
            for i in 0..SAMPLES {
                // Convex combination: b - a overflows to
                // inf on [-1e308, 1e308], sampling at
                // non-finite points and refusing even
                // integral of 0.
                let t = (i as f64 + 0.5) / SAMPLES as f64;
                let x = a * (1.0 - t) + b * t;
                if self.eval(x).is_none() || anti.eval(x).is_none() {
                    return None;
                }
            }
        }
        let v = anti.eval(hi)? - anti.eval(lo)?;
        v.is_finite().then_some(v)
    }

    /// Taylor coefficients `[f(a), f'(a), f''(a)/2!, …]`
    /// up to `order` (≤ 32) by repeated symbolic
    /// differentiation and evaluation.
    pub fn taylor_coefficients(&self, center: f64, order: usize) -> Option<Vec<f64>> {
        if order > 32 || !center.is_finite() {
            return None;
        }
        let mut coeffs = Vec::with_capacity(order + 1);
        let mut current = self.simplify();
        let mut factorial = 1.0f64;
        for k in 0..=order {
            if k > 0 {
                factorial *= k as f64;
                current = current.differentiate()?;
            }
            coeffs.push(current.eval(center)? / factorial);
        }
        Some(coeffs)
    }

    /// Evaluate the Taylor polynomial of the given order at
    /// `x` (Horner in `x − center`).
    pub fn taylor_eval(&self, center: f64, order: usize, x: f64) -> Option<f64> {
        if !x.is_finite() {
            return None;
        }
        let coeffs = self.taylor_coefficients(center, order)?;
        let d = x - center;
        let mut acc = 0.0;
        for c in coeffs.iter().rev() {
            acc = acc * d + c;
            if !acc.is_finite() {
                return None;
            }
        }
        Some(acc)
    }
}

/// True if `e` is defined for every real `x` (so dropping
/// it, or a zero multiple of it, cannot widen a domain).
/// Conservative: anything with a denominator, a fractional
/// or negative power, or a restricted-domain function is
/// not everywhere defined.
fn everywhere_defined(e: &Expr) -> bool {
    match e {
        Expr::Const(_) | Expr::Pi | Expr::E | Expr::Var => true,
        Expr::Neg(a) => everywhere_defined(a),
        Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) => {
            everywhere_defined(a) && everywhere_defined(b)
        }
        Expr::Div(..) => false,
        Expr::Pow(a, b) => {
            // Positive integer powers of an everywhere-
            // defined base; u^0 is excluded (0^0 undefined).
            everywhere_defined(a)
                && matches!(b.as_const(), Some(n) if n.is_integer() && n.numerator() > 0)
        }
        Expr::Func(kind, a) => {
            everywhere_defined(a)
                && matches!(
                    kind,
                    FuncKind::Sin
                        | FuncKind::Cos
                        | FuncKind::Atan
                        | FuncKind::Sinh
                        | FuncKind::Cosh
                        | FuncKind::Tanh
                        | FuncKind::Exp
                        | FuncKind::Abs
                )
        }
    }
}

/// Split a term into `(rational coefficient, rest)`.
fn split_coeff(e: &Expr) -> (Rational, Expr) {
    match e {
        Expr::Const(c) => (*c, Expr::int(1)),
        Expr::Neg(a) => {
            let (c, rest) = split_coeff(a);
            match c.neg() {
                Some(neg) => (neg, rest),
                // -(i128::MIN) is unrepresentable: keep the
                // Neg node intact instead of silently keeping
                // the un-negated coefficient.
                None => (rat(1), e.clone()),
            }
        }
        Expr::Mul(a, b) => {
            if let Some(c) = a.as_const() {
                let (c2, rest) = split_coeff(b);
                if let Some(product) = c.mul(c2) {
                    return (product, rest);
                }
            }
            if let Some(c) = b.as_const() {
                let (c2, rest) = split_coeff(a);
                if let Some(product) = c.mul(c2) {
                    return (product, rest);
                }
            }
            (rat(1), e.clone())
        }
        Expr::Div(a, b) => {
            if let Some(c) = b.as_const() {
                if !c.is_zero() {
                    let (c2, rest) = split_coeff(a);
                    if let Some(q) = c2.div(c) {
                        return (q, rest);
                    }
                }
            }
            (rat(1), e.clone())
        }
        _ => (rat(1), e.clone()),
    }
}

fn flatten_sum(e: &Expr, sign: i128, out: &mut Vec<(Rational, Expr)>) {
    match e {
        Expr::Add(a, b) => {
            flatten_sum(a, sign, out);
            flatten_sum(b, sign, out);
        }
        Expr::Sub(a, b) => {
            flatten_sum(a, sign, out);
            flatten_sum(b, -sign, out);
        }
        Expr::Neg(a) => flatten_sum(a, -sign, out),
        _ => {
            let (c, rest) = split_coeff(e);
            if sign < 0 {
                match c.neg() {
                    Some(neg) => out.push((neg, rest)),
                    // Unrepresentable negation: keep the whole
                    // term under an explicit Neg node.
                    None => {
                        let term = if rest == Expr::int(1) {
                            Expr::Const(c)
                        } else {
                            Expr::Mul(Box::new(Expr::Const(c)), Box::new(rest))
                        };
                        out.push((rat(1), Expr::Neg(Box::new(term))));
                    }
                }
            } else {
                out.push((c, rest));
            }
        }
    }
}

fn simplify_sum(a: &Expr, b: &Expr, subtract: bool) -> Expr {
    let mut terms: Vec<(Rational, Expr)> = Vec::new();
    flatten_sum(a, 1, &mut terms);
    flatten_sum(b, if subtract { -1 } else { 1 }, &mut terms);
    if terms.len() > 512 {
        // Keep the binary form rather than doing quadratic
        // grouping on a huge sum.
        return if subtract {
            Expr::Sub(Box::new(a.clone()), Box::new(b.clone()))
        } else {
            Expr::Add(Box::new(a.clone()), Box::new(b.clone()))
        };
    }
    // Group like terms (same non-constant part).
    let mut grouped: Vec<(Rational, Expr)> = Vec::new();
    for (coeff, rest) in terms {
        if coeff.is_zero() && everywhere_defined(&rest) {
            continue;
        }
        match grouped.iter_mut().find(|(_, r)| *r == rest) {
            Some((existing, _)) => match existing.add(coeff) {
                Some(sum) => *existing = sum,
                None => grouped.push((coeff, rest)),
            },
            None => grouped.push((coeff, rest)),
        }
    }
    // A cancelled term (ln x - ln x) may only be dropped if
    // it is defined everywhere; otherwise keep 0·rest so
    // evaluation still reports the domain error.
    grouped.retain(|(c, rest)| !c.is_zero() || !everywhere_defined(rest));
    if grouped.is_empty() {
        return Expr::int(0);
    }
    // Constant term last for readability.
    grouped.sort_by_key(|(_, rest)| rest.is_const(1));
    if grouped.len() == 2 && grouped[1].0.numerator() < 0 {
        // Keep the plain `a - b` shape for display.
        let (c0, r0) = grouped[0].clone();
        let (c1, r1) = grouped[1].clone();
        if let Some(positive) = c1.neg() {
            return Expr::Sub(
                Box::new(term_expr(c0, r0)),
                Box::new(term_expr(positive, r1)),
            );
        }
    }
    let leaves: Vec<Expr> = grouped
        .into_iter()
        .map(|(coeff, rest)| term_expr(coeff, rest))
        .collect();
    balanced(leaves, Expr::Add)
}

fn term_expr(coeff: Rational, rest: Expr) -> Expr {
    if rest.is_const(1) {
        return Expr::Const(coeff);
    }
    if coeff == rat(1) {
        return rest;
    }
    if coeff == rat(-1) {
        return Expr::Neg(Box::new(rest));
    }
    Expr::Mul(Box::new(Expr::Const(coeff)), Box::new(rest))
}

fn flatten_product(e: &Expr, out: &mut Vec<Expr>) {
    match e {
        Expr::Mul(a, b) => {
            flatten_product(a, out);
            flatten_product(b, out);
        }
        _ => out.push(e.clone()),
    }
}

fn simplify_product(a: &Expr, b: &Expr) -> Expr {
    let mut factors = Vec::new();
    flatten_product(a, &mut factors);
    flatten_product(b, &mut factors);
    if factors.len() > 512 {
        return Expr::Mul(Box::new(a.clone()), Box::new(b.clone()));
    }
    let mut coeff = rat(1);
    // (base, rational exponent, mergeable) groups; non-power
    // factors are base^1. Same-base powers are merged only
    // when every exponent is a positive integer: merging
    // x·x^-1 → 1 or x^(1/2)·x^(1/2) → x would erase the
    // domain restriction at/below zero, and merging a
    // base^0 factor into a positive power (x^0·x^2 → x^2)
    // would erase the 0^0 undefinedness at base = 0. (The
    // → above is a plain arrow in a comment.)
    let mut groups: Vec<(Expr, Rational, bool)> = Vec::new();
    for factor in factors {
        let (c, rest) = split_coeff(&factor);
        match coeff.mul(c) {
            Some(p) => coeff = p,
            None => groups.push((Expr::Const(c), rat(1), false)),
        }
        if rest.is_const(1) {
            continue;
        }
        let (base, exp) = match &rest {
            Expr::Pow(base, exp) => match exp.as_const() {
                Some(e) => ((**base).clone(), e),
                None => (rest.clone(), rat(1)),
            },
            _ => (rest.clone(), rat(1)),
        };
        let mergeable = exp.is_integer() && exp.numerator() > 0;
        let found = if mergeable {
            groups.iter_mut().find(|(g, _, m)| *m && *g == base)
        } else {
            None
        };
        match found {
            Some((_, existing, _)) => match existing.add(exp) {
                Some(sum) => *existing = sum,
                None => groups.push((base, exp, mergeable)),
            },
            None => groups.push((base, exp, mergeable)),
        }
    }
    // A zero-exponent group is kept as base^0 unless the
    // base is a known-nonzero constant: base^0 is
    // undefined wherever base = 0 (0^0), even when the
    // base itself is defined everywhere (x^0·1 at x = 0),
    // and likewise wherever the base is restricted.
    groups
        .retain(|(base, e, _)| !e.is_zero() || !matches!(base.as_const(), Some(c) if !c.is_zero()));
    // 0·u is 0 only where u is defined: keep the factors
    // when any of them is domain-restricted (0·(1/x) at 0
    // must stay undefined). Definedness is tested on the
    // full base^exp factor, not the base alone: x is
    // defined everywhere, but x^-1, x^(1/2) and x^0 are
    // not, so 0·x^-1 at 0 and 0·x^(1/2) at -1 must stay
    // undefined.
    if coeff.is_zero()
        && groups
            .iter()
            .all(|(base, e, _)| everywhere_defined(base) && e.is_integer() && e.numerator() > 0)
    {
        return Expr::int(0);
    }
    let mut parts: Vec<Expr> = Vec::new();
    if coeff != rat(1) || groups.is_empty() {
        parts.push(Expr::Const(coeff));
    }
    for (base, exp, _) in groups {
        if exp == rat(1) {
            parts.push(base);
        } else {
            parts.push(Expr::Pow(Box::new(base), Box::new(Expr::Const(exp))));
        }
    }
    if parts.is_empty() {
        return Expr::int(1);
    }
    balanced(parts, Expr::Mul)
}

fn simplify_quotient(a: &Expr, b: &Expr) -> Expr {
    // 0/b is 0 only for a known-nonzero constant b: 0/0 and
    // 0/x (at x = 0) must stay undefined.
    if a.is_const(0) && matches!(b.as_const(), Some(c) if !c.is_zero()) {
        return Expr::int(0);
    }
    if b.is_const(1) {
        return a.clone();
    }
    if let (Some(x), Some(y)) = (a.as_const(), b.as_const()) {
        if let Some(q) = x.div(y) {
            return Expr::Const(q);
        }
    }
    // u/u is 1 only where u is defined and nonzero; only
    // fold for a known-nonzero constant (x/x at 0 and 0/0
    // stay undefined).
    if a == b && matches!(a.as_const(), Some(c) if !c.is_zero()) {
        return Expr::int(1);
    }
    // c / x^n and (c·u)/d style coefficient extraction.
    let (ca, rest_a) = split_coeff(a);
    let (cb, rest_b) = split_coeff(b);
    if let Some(q) = ca.div(cb) {
        if rest_b.is_const(1) {
            return term_expr(q, rest_a);
        }
        if rest_a.is_const(1) {
            let denom = term_expr(rat(1), rest_b);
            return if q == rat(1) {
                Expr::Div(Box::new(Expr::int(1)), Box::new(denom))
            } else {
                Expr::Div(Box::new(Expr::Const(q)), Box::new(denom))
            };
        }
        // u/v with a folded coefficient.
        let quotient = Expr::Div(Box::new(rest_a), Box::new(rest_b));
        return term_expr(q, quotient);
    }
    Expr::Div(Box::new(a.clone()), Box::new(b.clone()))
}

fn simplify_power(a: &Expr, b: &Expr) -> Expr {
    // u^0 is 1 only for a known-nonzero constant u: 0^0 and
    // x^0 at x = 0 are undefined.
    if b.is_const(0) && matches!(a.as_const(), Some(c) if !c.is_zero()) {
        return Expr::int(1);
    }
    if b.is_const(1) {
        return a.clone();
    }
    if a.is_const(0) {
        // 0^positive = 0; 0^negative/0^0 stay symbolic so
        // evaluation reports the domain error.
        if let Some(e) = b.as_const() {
            if e.numerator() > 0 {
                return Expr::int(0);
            }
        }
        return Expr::Pow(Box::new(a.clone()), Box::new(b.clone()));
    }
    // 1^u is 1 only when u is a constant (1^(1/x) at x = 0
    // must stay undefined).
    if a.is_const(1) && b.as_const().is_some() {
        return Expr::int(1);
    }
    if let (Some(base), Some(exp)) = (a.as_const(), b.as_const()) {
        // unsigned_abs: i128::MIN.abs() panics in debug and
        // wraps in release (x^(i128::MIN) folded to 1).
        if exp.is_integer() && exp.numerator().unsigned_abs() <= 1_000 {
            if let Some(v) = base.pow_int(exp.numerator() as i32) {
                return Expr::Const(v);
            }
        }
    }
    // (u^m)^n = u^(m·n) only when that cannot widen the
    // domain: m a non-zero integer and n a positive
    // integer. (x^2)^(1/2) is |x|, not x, and (x^(1/2))^2
    // is x only for x ≥ 0, so fractional exponents never
    // collapse. sqrt(u)^2 and e^(ln u) likewise stay as-is.
    if let Expr::Pow(inner, m) = a {
        if let (Some(m), Some(n)) = (m.as_const(), b.as_const()) {
            if m.is_integer() && m.numerator() != 0 && n.is_integer() && n.numerator() > 0 {
                if let Some(product) = m.mul(n) {
                    return simplify_power(inner, &Expr::Const(product));
                }
            }
        }
    }
    Expr::Pow(Box::new(a.clone()), Box::new(b.clone()))
}

/// Roots of `e` that are recognisable in closed form:
/// linear `a·x + b`, `x² + c`-style quadratics with no
/// linear term, and roots inherited through products,
/// powers, negation, `sqrt` and `abs`.
fn recognisable_roots(e: &Expr, out: &mut Vec<f64>) {
    if let Some((slope, intercept)) = linear_arg(e) {
        let root = -intercept.to_f64() / slope.to_f64();
        if root.is_finite() {
            out.push(root);
        }
        return;
    }
    match e {
        Expr::Neg(a) => recognisable_roots(a, out),
        Expr::Mul(a, b) => {
            recognisable_roots(a, out);
            recognisable_roots(b, out);
        }
        Expr::Pow(base, _) => recognisable_roots(base, out),
        Expr::Func(FuncKind::Sqrt | FuncKind::Abs, a) => recognisable_roots(a, out),
        _ => {
            // a·x² + c with a·c < 0: roots ±sqrt(-c/a).
            let mut terms = Vec::new();
            flatten_sum(e, 1, &mut terms);
            let (mut quad, mut constant) = (None, None);
            let mut ok = terms.len() == 2;
            for (coeff, rest) in terms {
                if rest.is_const(1) {
                    constant = Some(coeff);
                } else if matches!(&rest, Expr::Pow(base, exp)
                    if **base == Expr::Var && exp.is_const(2))
                {
                    quad = Some(coeff);
                } else {
                    ok = false;
                }
            }
            if ok {
                if let (Some(q), Some(c)) = (quad, constant) {
                    if let Some(ratio) = c.div(q).and_then(|r| r.neg()) {
                        let v = ratio.to_f64();
                        if v > 0.0 && v.is_finite() {
                            out.push(v.sqrt());
                            out.push(-v.sqrt());
                        }
                    }
                }
            }
        }
    }
}

/// True if `e` (the integrand) is singular or undefined
/// somewhere strictly inside `(lo, hi)`: a denominator
/// root, a negative/fractional power base root, a
/// non-positive `ln`/`log10` or negative `sqrt` argument
/// (linear arguments checked exactly), a `tan` pole, or
/// an `asin`/`acos` argument outside [-1, 1].
fn has_interior_singularity(e: &Expr, lo: f64, hi: f64) -> bool {
    let interior = |x: f64| x > lo && x < hi;
    let root_inside = |arg: &Expr| {
        let mut roots = Vec::new();
        recognisable_roots(arg, &mut roots);
        roots.iter().any(|&r| interior(r))
    };
    // For a linear argument, the extreme values on [lo, hi]
    // are at the endpoints; a sign/domain violation in the
    // interior shows up there (touching zero exactly at an
    // endpoint is an integrable-endpoint question, left to
    // the antiderivative evaluation).
    let linear_range = |arg: &Expr| -> Option<(f64, f64)> {
        let (slope, intercept) = linear_arg(arg)?;
        let (s, i) = (slope.to_f64(), intercept.to_f64());
        let (v_lo, v_hi) = (s * lo + i, s * hi + i);
        Some((v_lo.min(v_hi), v_lo.max(v_hi)))
    };
    match e {
        Expr::Div(a, b) => {
            root_inside(b)
                || has_interior_singularity(a, lo, hi)
                || has_interior_singularity(b, lo, hi)
        }
        Expr::Pow(base, exp) => {
            let restricted = match exp.as_const() {
                Some(n) => n.numerator() < 0 || !n.is_integer(),
                None => true,
            };
            (restricted && root_inside(base))
                || has_interior_singularity(base, lo, hi)
                || has_interior_singularity(exp, lo, hi)
        }
        Expr::Func(kind, arg) => {
            let own = match kind {
                FuncKind::Ln | FuncKind::Log10 => {
                    root_inside(arg) || matches!(linear_range(arg), Some((min, _)) if min < 0.0)
                }
                FuncKind::Sqrt => {
                    matches!(linear_range(arg), Some((min, _)) if min < 0.0)
                }
                FuncKind::Tan => match linear_arg(arg) {
                    Some((slope, intercept)) => {
                        let (s, i) = (slope.to_f64(), intercept.to_f64());
                        // Poles where s·x + i = π/2 + kπ.
                        let (v_lo, v_hi) = (s * lo + i, s * hi + i);
                        let (v_min, v_max) = (v_lo.min(v_hi), v_lo.max(v_hi));
                        // Work in f64 throughout: casting a
                        // huge quotient to i64 saturates and
                        // the +/-1 then overflows (panic in
                        // debug) for intervals near 1e20,
                        // which span thousands of poles. A
                        // span of more than one period
                        // certainly contains a pole; narrower
                        // spans iterate the few candidate k.
                        if !(v_max - v_min).is_finite() || v_max - v_min > std::f64::consts::PI {
                            return true;
                        }
                        let k_first =
                            ((v_min - std::f64::consts::FRAC_PI_2) / std::f64::consts::PI).floor()
                                - 1.0;
                        let k_last = ((v_max - std::f64::consts::FRAC_PI_2) / std::f64::consts::PI)
                            .ceil()
                            + 1.0;
                        let mut k = k_first;
                        let mut found = false;
                        while k <= k_last {
                            let pole =
                                (std::f64::consts::FRAC_PI_2 + k * std::f64::consts::PI - i) / s;
                            if interior(pole) {
                                found = true;
                                break;
                            }
                            k += 1.0;
                        }
                        found
                    }
                    None => false,
                },
                FuncKind::Asin | FuncKind::Acos => {
                    matches!(linear_range(arg), Some((min, max)) if min < -1.0 || max > 1.0)
                }
                _ => false,
            };
            own || has_interior_singularity(arg, lo, hi)
        }
        Expr::Neg(a) => has_interior_singularity(a, lo, hi),
        Expr::Add(a, b) | Expr::Sub(a, b) | Expr::Mul(a, b) => {
            has_interior_singularity(a, lo, hi) || has_interior_singularity(b, lo, hi)
        }
        _ => false,
    }
}

/// Recognise `a·x + b` (a ≠ 0) in simplified form.
fn linear_arg(e: &Expr) -> Option<(Rational, Rational)> {
    let mut terms = Vec::new();
    flatten_sum(e, 1, &mut terms);
    let (mut a, mut b) = (rat(0), rat(0));
    for (coeff, rest) in terms {
        if rest == Expr::Var {
            a = a.add(coeff)?;
        } else if rest.is_const(1) {
            b = b.add(coeff)?;
        } else {
            return None;
        }
    }
    if a.is_zero() {
        None
    } else {
        Some((a, b))
    }
}

fn integrate_inner(e: &Expr) -> Option<Expr> {
    match e {
        Expr::Const(c) => Some(Expr::Mul(Box::new(Expr::Const(*c)), Box::new(Expr::Var))),
        Expr::Pi | Expr::E => Some(Expr::Mul(Box::new(e.clone()), Box::new(Expr::Var))),
        Expr::Var => Some(Expr::Div(
            Box::new(Expr::Pow(Box::new(Expr::Var), Box::new(Expr::int(2)))),
            Box::new(Expr::int(2)),
        )),
        Expr::Neg(a) => Some(Expr::Neg(Box::new(integrate_inner(a)?))),
        Expr::Add(a, b) => Some(Expr::Add(
            Box::new(integrate_inner(a)?),
            Box::new(integrate_inner(b)?),
        )),
        Expr::Sub(a, b) => Some(Expr::Sub(
            Box::new(integrate_inner(a)?),
            Box::new(integrate_inner(b)?),
        )),
        Expr::Mul(a, b) => {
            let (coeff, rest) = split_coeff(e);
            if coeff != rat(1) || rest != *e {
                if rest.is_const(1) {
                    return integrate_inner(&Expr::Const(coeff));
                }
                let inner = integrate_inner(&rest)?;
                return Some(term_expr(coeff, inner));
            }
            // Integration-by-parts table: x·f(x).
            let (x_side, other) = if **a == Expr::Var {
                (a, b)
            } else if **b == Expr::Var {
                (b, a)
            } else {
                return None;
            };
            let _ = x_side;
            match &**other {
                Expr::Func(FuncKind::Sin, arg) if **arg == Expr::Var => Some(Expr::Sub(
                    Box::new(Expr::Neg(Box::new(Expr::Mul(
                        Box::new(Expr::Var),
                        Box::new(Expr::Func(FuncKind::Cos, Box::new(Expr::Var))),
                    )))),
                    Box::new(Expr::Neg(Box::new(Expr::Func(
                        FuncKind::Sin,
                        Box::new(Expr::Var),
                    )))),
                )),
                Expr::Func(FuncKind::Cos, arg) if **arg == Expr::Var => Some(Expr::Add(
                    Box::new(Expr::Mul(
                        Box::new(Expr::Var),
                        Box::new(Expr::Func(FuncKind::Sin, Box::new(Expr::Var))),
                    )),
                    Box::new(Expr::Func(FuncKind::Cos, Box::new(Expr::Var))),
                )),
                Expr::Func(FuncKind::Exp, arg) if **arg == Expr::Var => Some(Expr::Mul(
                    Box::new(Expr::Sub(Box::new(Expr::Var), Box::new(Expr::int(1)))),
                    Box::new(Expr::Func(FuncKind::Exp, Box::new(Expr::Var))),
                )),
                Expr::Func(FuncKind::Ln, arg) if **arg == Expr::Var => {
                    // ∫x ln x = x²/2·ln x − x²/4
                    let x2 = || Expr::Pow(Box::new(Expr::Var), Box::new(Expr::int(2)));
                    Some(Expr::Sub(
                        Box::new(Expr::Mul(
                            Box::new(Expr::Div(Box::new(x2()), Box::new(Expr::int(2)))),
                            Box::new(Expr::Func(FuncKind::Ln, Box::new(Expr::Var))),
                        )),
                        Box::new(Expr::Div(Box::new(x2()), Box::new(Expr::int(4)))),
                    ))
                }
                _ => None,
            }
        }
        Expr::Div(a, b) => {
            let (coeff, rest) = split_coeff(e);
            if coeff != rat(1) {
                // Rebuild as coeff · (rest) and retry, but
                // only if rest is a plain quotient shape.
                if let Expr::Div(..) = rest {
                    let inner = integrate_inner(&rest)?;
                    return Some(term_expr(coeff, inner));
                }
            }
            // 1/(a·x+b) → ln|a·x+b|/a ; covers 1/x. The
            // absolute value matters: ln(x) alone made
            // definite integrals on negative intervals
            // refuse (∫[-2,-1] dx/x = -ln 2).
            if a.is_const(1) {
                if let Some((slope, _)) = linear_arg(b) {
                    let ln =
                        Expr::Func(FuncKind::Ln, Box::new(Expr::Func(FuncKind::Abs, b.clone())));
                    let inv = slope.reciprocal()?;
                    return Some(term_expr(inv, ln));
                }
                // 1/(1+x²) → atan x ; 1/(x²+a²) → atan(x/a)/a
                if let Some(a2) = quadratic_constant(b) {
                    if a2 == rat(1) {
                        return Some(Expr::Func(FuncKind::Atan, Box::new(Expr::Var)));
                    }
                    if let Some(root) = rational_sqrt(a2) {
                        if root.numerator() > 0 {
                            let scaled =
                                Expr::Div(Box::new(Expr::Var), Box::new(Expr::Const(root)));
                            let inv = root.reciprocal()?;
                            return Some(term_expr(
                                inv,
                                Expr::Func(FuncKind::Atan, Box::new(scaled)),
                            ));
                        }
                    }
                }
                // 1/sqrt(1−x²) → asin x
                if let Expr::Func(FuncKind::Sqrt, inner) = &**b {
                    let mut terms = Vec::new();
                    flatten_sum(inner, 1, &mut terms);
                    let is_one_minus_x2 = terms.len() == 2
                        && terms.iter().any(|(c, r)| *c == rat(1) && r.is_const(1))
                        && terms.iter().any(|(c, r)| {
                            *c == rat(-1)
                                && matches!(r, Expr::Pow(base, exp)
                                    if **base == Expr::Var && exp.is_const(2))
                        });
                    if is_one_minus_x2 {
                        return Some(Expr::Func(FuncKind::Asin, Box::new(Expr::Var)));
                    }
                }
            }
            // u / const handled by split_coeff above; u/v
            // with constant numerator over a power of x:
            // c/x^n = c·x^(−n).
            if let Expr::Pow(base, exp) = &**b {
                if **base == Expr::Var {
                    if let (Some(c), Some(n)) = (a.as_const(), exp.as_const()) {
                        let neg_n = n.neg()?;
                        return integrate_inner(&term_expr(
                            c,
                            Expr::Pow(Box::new(Expr::Var), Box::new(Expr::Const(neg_n))),
                        ));
                    }
                }
            }
            None
        }
        Expr::Pow(a, b) => {
            if **a == Expr::Var {
                if let Some(n) = b.as_const() {
                    if n == rat(-1) {
                        return Some(Expr::Func(
                            FuncKind::Ln,
                            Box::new(Expr::Func(FuncKind::Abs, Box::new(Expr::Var))),
                        ));
                    }
                    let n1 = n.add(rat(1))?;
                    let inv = n1.reciprocal()?;
                    return Some(term_expr(
                        inv,
                        Expr::Pow(Box::new(Expr::Var), Box::new(Expr::Const(n1))),
                    ));
                }
                return None;
            }
            // a^x for constant a > 0, a ≠ 1: a^x / ln a.
            if a.is_constant() && **b == Expr::Var {
                if let Some(base) = a.as_const() {
                    if base.numerator() > 0 && base != rat(1) {
                        return Some(Expr::Div(
                            Box::new(e.clone()),
                            Box::new(Expr::Func(FuncKind::Ln, a.clone())),
                        ));
                    }
                }
                if **a == Expr::E {
                    return Some(e.clone());
                }
            }
            // (a·x+b)^n for rational n ≠ −1.
            if let (Some((slope, _)), Some(n)) = (linear_arg(a), b.as_const()) {
                if n != rat(-1) {
                    let n1 = n.add(rat(1))?;
                    let coeff = n1.mul(slope)?.reciprocal()?;
                    return Some(term_expr(
                        coeff,
                        Expr::Pow(a.clone(), Box::new(Expr::Const(n1))),
                    ));
                }
            }
            None
        }
        Expr::Func(kind, arg) => {
            // Functions of a linear argument a·x+b.
            let (slope, _) = linear_arg(arg)?;
            let inv_slope = slope.reciprocal()?;
            let u = (**arg).clone();
            let body = match kind {
                FuncKind::Sin => Expr::Neg(Box::new(Expr::Func(FuncKind::Cos, Box::new(u)))),
                FuncKind::Cos => Expr::Func(FuncKind::Sin, Box::new(u)),
                FuncKind::Tan => Expr::Neg(Box::new(Expr::Func(
                    FuncKind::Ln,
                    Box::new(Expr::Func(FuncKind::Cos, Box::new(u))),
                ))),
                FuncKind::Sinh => Expr::Func(FuncKind::Cosh, Box::new(u)),
                FuncKind::Cosh => Expr::Func(FuncKind::Sinh, Box::new(u)),
                FuncKind::Exp => Expr::Func(FuncKind::Exp, Box::new(u)),
                FuncKind::Sqrt => {
                    // ∫sqrt(a x+b) = (2/(3a))·(a x+b)^(3/2)
                    let coeff = Rational::new(2, 3)?.mul(inv_slope)?;
                    return Some(term_expr(
                        coeff,
                        Expr::Pow(Box::new(u), Box::new(Expr::Const(Rational::new(3, 2)?))),
                    ));
                }
                FuncKind::Ln => {
                    // ∫ln(a x+b) dx = ((a x+b)·ln(a x+b) − (a x+b))/a
                    if slope == rat(1) {
                        let ln = Expr::Func(FuncKind::Ln, Box::new(u.clone()));
                        return Some(Expr::Sub(
                            Box::new(Expr::Mul(Box::new(u.clone()), Box::new(ln))),
                            Box::new(u),
                        ));
                    }
                    return None;
                }
                _ => return None,
            };
            Some(term_expr(inv_slope, body))
        }
    }
}

/// If `e` is `x² + c` (c rational), return c.
fn quadratic_constant(e: &Expr) -> Option<Rational> {
    let mut terms = Vec::new();
    flatten_sum(e, 1, &mut terms);
    let mut constant = None;
    let mut has_x2 = false;
    for (coeff, rest) in terms {
        if rest.is_const(1) {
            constant = Some(coeff);
        } else if coeff == rat(1)
            && matches!(&rest, Expr::Pow(base, exp) if **base == Expr::Var && exp.is_const(2))
        {
            has_x2 = true;
        } else {
            return None;
        }
    }
    if has_x2 {
        constant
    } else {
        None
    }
}

fn rational_sqrt(v: Rational) -> Option<Rational> {
    if v.numerator() < 0 {
        return None;
    }
    let n = BigInt::from_i128(v.numerator());
    let d = BigInt::from_i128(v.denominator());
    let rn = n.isqrt()?;
    let rd = d.isqrt()?;
    if rn.mul(&rn)? == n && rd.mul(&rd)? == d {
        Rational::new(rn.to_i128()?, rd.to_i128()?)
    } else {
        None
    }
}

impl std::fmt::Display for Expr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn prec(e: &Expr) -> u8 {
            match e {
                Expr::Add(..) | Expr::Sub(..) => 1,
                Expr::Mul(..) | Expr::Div(..) => 2,
                // A fractional constant prints as `2/3`, a
                // division, and a negative one as `-2`:
                // `(2/3)^x` printed bare as `2/3^x` reparsed
                // to a different function. Give both the
                // precedence of the operator they print with.
                Expr::Const(c) if !c.is_integer() || c.numerator() < 0 => 2,
                Expr::Neg(_) => 3,
                Expr::Pow(..) => 4,
                _ => 5,
            }
        }
        fn write(
            e: &Expr,
            parent: u8,
            depth: usize,
            f: &mut std::fmt::Formatter<'_>,
        ) -> std::fmt::Result {
            if depth > MAX_EXPR_DEPTH {
                // Hand-built tree past the cap: elide rather
                // than recursing without bound.
                return write!(f, "…");
            }
            let p = prec(e);
            let parens = p < parent;
            if parens {
                write!(f, "(")?;
            }
            match e {
                Expr::Const(c) => {
                    if c.is_integer() {
                        write!(f, "{}", c.numerator())?;
                    } else {
                        write!(f, "{}/{}", c.numerator(), c.denominator())?;
                    }
                }
                Expr::Pi => write!(f, "pi")?,
                Expr::E => write!(f, "e")?,
                Expr::Var => write!(f, "x")?,
                Expr::Neg(a) => {
                    write!(f, "-")?;
                    write(a, 3, depth + 1, f)?;
                }
                Expr::Add(..) | Expr::Sub(..) => {
                    // Flatten the sum chain (balanced trees
                    // and Neg terms included) so it prints
                    // as `a - b + c`, not `a + -b + (c)`.
                    fn collect<'a>(
                        e: &'a Expr,
                        negative: bool,
                        depth: usize,
                        out: &mut Vec<(bool, &'a Expr)>,
                    ) {
                        if depth > MAX_EXPR_DEPTH {
                            out.push((negative, e));
                            return;
                        }
                        match e {
                            Expr::Add(a, b) => {
                                collect(a, negative, depth + 1, out);
                                collect(b, negative, depth + 1, out);
                            }
                            Expr::Sub(a, b) => {
                                collect(a, negative, depth + 1, out);
                                collect(b, !negative, depth + 1, out);
                            }
                            Expr::Neg(a) => collect(a, !negative, depth + 1, out),
                            _ => out.push((negative, e)),
                        }
                    }
                    let mut terms = Vec::new();
                    collect(e, false, depth, &mut terms);
                    for (i, (negative, term)) in terms.into_iter().enumerate() {
                        // A negative constant term prints as
                        // subtraction of its absolute value.
                        let (negative, term) = match term {
                            Expr::Const(c) if c.numerator() < 0 => {
                                (!negative, Expr::Const(c.neg().unwrap_or(*c)))
                            }
                            _ => (negative, term.clone()),
                        };
                        if i == 0 {
                            if negative {
                                write!(f, "-")?;
                            }
                        } else if negative {
                            write!(f, " - ")?;
                        } else {
                            write!(f, " + ")?;
                        }
                        write(&term, 2, depth + 1, f)?;
                    }
                }
                Expr::Mul(a, b) => {
                    write(a, 2, depth + 1, f)?;
                    write!(f, "*")?;
                    write(b, 3, depth + 1, f)?;
                }
                Expr::Div(a, b) => {
                    write(a, 2, depth + 1, f)?;
                    write!(f, "/")?;
                    write(b, 3, depth + 1, f)?;
                }
                Expr::Pow(a, b) => {
                    write(a, 5, depth + 1, f)?;
                    write!(f, "^")?;
                    // A fractional exponent printed bare
                    // reparses wrong: x^(1/2) printed x^1/2,
                    // which is (x^1)/2. Parenthesise
                    // fractional and negative exponents.
                    let paren_exp = matches!(&**b, Expr::Const(c)
                        if !c.is_integer() || c.numerator() < 0);
                    if paren_exp {
                        write!(f, "(")?;
                        write(b, 0, depth + 1, f)?;
                        write!(f, ")")?;
                    } else {
                        write(b, 4, depth + 1, f)?;
                    }
                }
                Expr::Func(kind, a) => {
                    write!(f, "{}(", kind.name())?;
                    write(a, 0, depth + 1, f)?;
                    write!(f, ")")?;
                }
            }
            if parens {
                write!(f, ")")?;
            }
            Ok(())
        }
        write(self, 0, 0, f)
    }
}

/// Combine leaves into a balanced binary tree, so a long
/// `x + x + …` chain parses to O(log n) depth instead of
/// building a ~2048-deep left-leaning tree before the depth
/// cap is checked (which also made simplify/drop recursion
/// as deep as the input).
fn balanced(mut leaves: Vec<Expr>, combine: fn(Box<Expr>, Box<Expr>) -> Expr) -> Expr {
    debug_assert!(!leaves.is_empty());
    while leaves.len() > 1 {
        let mut next = Vec::with_capacity(leaves.len().div_ceil(2));
        let mut iter = leaves.into_iter();
        while let Some(a) = iter.next() {
            match iter.next() {
                Some(b) => next.push(combine(Box::new(a), Box::new(b))),
                None => next.push(a),
            }
        }
        leaves = next;
    }
    leaves.pop().unwrap()
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<char> {
        self.skip_ws();
        self.chars.get(self.pos).copied()
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_expr(&mut self, depth: usize) -> Option<Expr> {
        // Depth is charged only where the AST (or parser
        // recursion through parentheses/functions) actually
        // deepens — Neg, Pow exponent, paren, function
        // argument — not at every grammar level. Charging
        // per level refused 16 nested parentheses whose
        // AST depth is 17, far under the cap of 64.
        if depth > MAX_EXPR_DEPTH {
            return None;
        }
        let first = self.parse_term(depth)?;
        // Collect signed terms, then build a balanced tree.
        // The two-term case keeps the plain `Sub` shape.
        let mut terms = vec![first];
        let mut signs = Vec::new();
        loop {
            if self.eat('+') {
                signs.push(false);
                terms.push(self.parse_term(depth)?);
            } else if self.eat('-') {
                signs.push(true);
                terms.push(self.parse_term(depth)?);
            } else {
                break;
            }
            if terms.len() > MAX_EXPR_NODES {
                return None;
            }
        }
        if terms.len() == 2 && signs[0] {
            let mut iter = terms.into_iter();
            let a = iter.next().unwrap();
            let b = iter.next().unwrap();
            return Some(Expr::Sub(Box::new(a), Box::new(b)));
        }
        let leaves: Vec<Expr> = terms
            .into_iter()
            .enumerate()
            .map(|(i, term)| {
                if i > 0 && signs[i - 1] {
                    Expr::Neg(Box::new(term))
                } else {
                    term
                }
            })
            .collect();
        Some(balanced(leaves, Expr::Add))
    }

    fn parse_term(&mut self, depth: usize) -> Option<Expr> {
        if depth > MAX_EXPR_DEPTH {
            return None;
        }
        // (is_division, factor) in source order; the first
        // factor's flag is unused.
        let mut factors = vec![(false, self.parse_factor(depth)?)];
        loop {
            if self.eat('*') {
                factors.push((false, self.parse_factor(depth)?));
            } else if self.eat('/') {
                factors.push((true, self.parse_factor(depth)?));
            } else if matches!(self.peek(), Some(c) if c == '(' || c.is_ascii_alphabetic()) {
                // Implicit multiplication: 2x, 3(x+1), x sin(x).
                factors.push((false, self.parse_factor(depth)?));
            } else {
                break;
            }
            if factors.len() > MAX_EXPR_NODES {
                return None;
            }
        }
        if !factors.iter().any(|(is_div, _)| *is_div) {
            let leaves: Vec<Expr> = factors.into_iter().map(|(_, f)| f).collect();
            return Some(balanced(leaves, Expr::Mul));
        }
        // * and / associate left: a / b / c is (a / b) / c,
        // not a / (b·c) — grouping the denominators can
        // overflow them (x/x/x at x = 1e308: b·c is inf,
        // while (x/x)/x = 1/x is finite) and likewise
        // grouping numerators across a division. A plain
        // left-deep tree would blow the depth cap on a
        // long chain, so build left-associative chunks of
        // at most 16 factors (later chunks start from 1)
        // and combine the chunks in a balanced product;
        // ordinary terms are a single chunk, hence exact
        // left associativity.
        const CHUNK: usize = 16;
        let mut chunks: Vec<Expr> = Vec::new();
        let mut iter = factors.into_iter().peekable();
        while iter.peek().is_some() {
            let mut chunk: Option<Expr> = None;
            for _ in 0..CHUNK {
                let Some((is_div, factor)) = iter.next() else {
                    break;
                };
                chunk = Some(match chunk {
                    None if chunks.is_empty() => factor,
                    None => {
                        if is_div {
                            Expr::Div(Box::new(Expr::int(1)), Box::new(factor))
                        } else {
                            factor
                        }
                    }
                    Some(acc) => {
                        if is_div {
                            Expr::Div(Box::new(acc), Box::new(factor))
                        } else {
                            Expr::Mul(Box::new(acc), Box::new(factor))
                        }
                    }
                });
            }
            if let Some(chunk) = chunk {
                chunks.push(chunk);
            }
        }
        Some(balanced(chunks, Expr::Mul))
    }

    fn parse_factor(&mut self, depth: usize) -> Option<Expr> {
        if depth > MAX_EXPR_DEPTH {
            return None;
        }
        // Unary minus binds *looser* than power: -x^2 is
        // -(x^2), not (-x)^2 (and -2^2 = -4). The exponent
        // itself may be unary (x^-2), which the recursive
        // parse_factor on the right provides.
        if self.eat('-') {
            return Some(Expr::Neg(Box::new(self.parse_factor(depth + 1)?)));
        }
        if self.eat('+') {
            return self.parse_factor(depth + 1);
        }
        let base = self.parse_primary(depth)?;
        if self.eat('^') {
            // Right-associative; exponent may be unary.
            let exp = self.parse_factor(depth + 1)?;
            return Some(Expr::Pow(Box::new(base), Box::new(exp)));
        }
        Some(base)
    }

    fn parse_primary(&mut self, depth: usize) -> Option<Expr> {
        if depth > MAX_EXPR_DEPTH {
            return None;
        }
        let c = self.peek()?;
        if c == '(' {
            self.pos += 1;
            let inner = self.parse_expr(depth + 1)?;
            if !self.eat(')') {
                return None;
            }
            return Some(inner);
        }
        if c.is_ascii_digit() || c == '.' {
            let start = self.pos;
            let mut seen_dot = false;
            while self.pos < self.chars.len() {
                let ch = self.chars[self.pos];
                if ch.is_ascii_digit() {
                    self.pos += 1;
                } else if ch == '.' && !seen_dot {
                    seen_dot = true;
                    self.pos += 1;
                } else {
                    break;
                }
            }
            // Scientific notation only if digits follow e[+-].
            if self.pos < self.chars.len()
                && (self.chars[self.pos] == 'e' || self.chars[self.pos] == 'E')
            {
                let mut look = self.pos + 1;
                if look < self.chars.len() && (self.chars[look] == '+' || self.chars[look] == '-') {
                    look += 1;
                }
                if look < self.chars.len() && self.chars[look].is_ascii_digit() {
                    self.pos = look;
                    while self.pos < self.chars.len() && self.chars[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
            }
            let text: String = self.chars[start..self.pos].iter().collect();
            return Rational::parse(&text).map(Expr::Const);
        }
        if c.is_ascii_alphabetic() {
            let start = self.pos;
            while self.pos < self.chars.len() && (self.chars[self.pos].is_ascii_alphanumeric()) {
                self.pos += 1;
            }
            let name: String = self.chars[start..self.pos].iter().collect();
            match name.as_str() {
                "x" => return Some(Expr::Var),
                "pi" => return Some(Expr::Pi),
                "e" => return Some(Expr::E),
                _ => {}
            }
            let kind = FuncKind::from_name(&name)?;
            if !self.eat('(') {
                return None;
            }
            let arg = self.parse_expr(depth + 1)?;
            if !self.eat(')') {
                return None;
            }
            return Some(Expr::Func(kind, Box::new(arg)));
        }
        None
    }
}

// ---------------------------------------------------------------------
// Dense linear algebra depth: LU, SVD, matrix exponential
// ---------------------------------------------------------------------

fn validate_matrix(a: &[Vec<f64>]) -> Option<(usize, usize)> {
    if a.is_empty() || a.len() > MAX_LEAP13_MATRIX_DIM {
        return None;
    }
    let cols = a[0].len();
    if cols == 0 || cols > MAX_LEAP13_MATRIX_DIM {
        return None;
    }
    if a.iter()
        .any(|row| row.len() != cols || row.iter().any(|v| !v.is_finite()))
    {
        return None;
    }
    Some((a.len(), cols))
}

fn validate_vector(v: &[f64], n: usize) -> bool {
    v.len() == n && v.iter().all(|x| x.is_finite())
}

fn mat_mul(a: &[Vec<f64>], b: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let (m, k) = validate_matrix(a)?;
    let (k2, n) = validate_matrix(b)?;
    if k != k2 {
        return None;
    }
    let mut out = vec![vec![0.0; n]; m];
    for i in 0..m {
        for p in 0..k {
            let aip = a[i][p];
            if aip == 0.0 {
                continue;
            }
            for j in 0..n {
                out[i][j] += aip * b[p][j];
                if !out[i][j].is_finite() {
                    return None;
                }
            }
        }
    }
    Some(out)
}

fn mat_vec(a: &[Vec<f64>], x: &[f64]) -> Option<Vec<f64>> {
    let (m, n) = validate_matrix(a)?;
    if !validate_vector(x, n) {
        return None;
    }
    let mut out = Vec::with_capacity(m);
    for row in a {
        let mut sum = 0.0;
        for (aij, xj) in row.iter().zip(x) {
            sum += aij * xj;
        }
        if !sum.is_finite() {
            return None;
        }
        out.push(sum);
    }
    Some(out)
}

fn transpose(a: &[Vec<f64>]) -> Vec<Vec<f64>> {
    let (m, n) = (a.len(), a[0].len());
    (0..n).map(|j| (0..m).map(|i| a[i][j]).collect()).collect()
}

fn identity(n: usize) -> Vec<Vec<f64>> {
    (0..n)
        .map(|i| (0..n).map(|j| if i == j { 1.0 } else { 0.0 }).collect())
        .collect()
}

/// LU factorisation with partial pivoting: `P·A = L·U`
/// with unit-diagonal `L` stored below the diagonal of
/// `lu`, `U` on/above it, and `perm` the row permutation
/// (`(P·A)[i] = A[perm[i]]`).
#[derive(Debug, Clone, PartialEq)]
pub struct LuFactorization {
    lu: Vec<Vec<f64>>,
    perm: Vec<usize>,
    sign: f64,
    n: usize,
    /// Row equilibration exponents: the factorised matrix
    /// is `D·A` with `D = diag(2^row_exp)`.
    row_exp: Vec<i32>,
}

/// `v * 2^e` in chunks (e can exceed the powi range).
fn scale_pow2(mut v: f64, mut e: i32) -> f64 {
    while e != 0 {
        let chunk = e.clamp(-512, 512);
        v *= 2f64.powi(chunk);
        e -= chunk;
    }
    v
}

/// Factor a square matrix. `None` if non-square, oversized,
/// non-finite, or exactly singular at pivot precision
/// (pivot ≤ 1e-300 relative checks are *not* applied: a
/// tiny-but-nonzero pivot still factors, and callers can
/// judge conditioning via [`LuFactorization::condition_inf`]).
pub fn lu_factor(a: &[Vec<f64>]) -> Option<LuFactorization> {
    let (m, n) = validate_matrix(a)?;
    if m != n {
        return None;
    }
    // Row equilibration by exact powers of two: without
    // it the elimination factor 1e-308/1e308 underflowed
    // to 0 and the row was never eliminated, solving
    // [[1e308,1e308],[1e-308,-1e-308]] x = [1e308,0] as
    // [1, 0] instead of [1/2, 1/2] (det -1, not -2).
    // Scaling rows by 2^e is exact and leaves the solution
    // unchanged; determinant/condition adjust for it.
    let mut row_exp = vec![0i32; n];
    let mut lu = a.to_vec();
    for (i, row) in lu.iter_mut().enumerate() {
        let max_abs = row.iter().fold(0.0f64, |m, v| m.max(v.abs()));
        if max_abs > 0.0 {
            let e = -max_abs.log2().floor() as i32;
            row_exp[i] = e;
            for v in row.iter_mut() {
                *v = scale_pow2(*v, e);
            }
        }
    }
    let mut perm: Vec<usize> = (0..n).collect();
    let mut sign = 1.0;
    for k in 0..n {
        // Partial pivot: largest magnitude in column k.
        let mut pivot = k;
        for i in k + 1..n {
            if lu[i][k].abs() > lu[pivot][k].abs() {
                pivot = i;
            }
        }
        if lu[pivot][k] == 0.0 || !lu[pivot][k].is_finite() {
            return None;
        }
        if pivot != k {
            lu.swap(k, pivot);
            perm.swap(k, pivot);
            sign = -sign;
        }
        for i in k + 1..n {
            let factor = lu[i][k] / lu[k][k];
            if !factor.is_finite() {
                return None;
            }
            lu[i][k] = factor;
            for j in k + 1..n {
                lu[i][j] -= factor * lu[k][j];
                if !lu[i][j].is_finite() {
                    return None;
                }
            }
        }
    }
    Some(LuFactorization {
        lu,
        perm,
        sign,
        n,
        row_exp,
    })
}

impl LuFactorization {
    pub fn dimension(&self) -> usize {
        self.n
    }

    /// Solve `A·x = b` by forward/back substitution.
    pub fn solve(&self, b: &[f64]) -> Option<Vec<f64>> {
        if !validate_vector(b, self.n) {
            return None;
        }
        // Apply permutation and row equilibration (the
        // factorised system is D·A·x = D·b), then unit-L
        // forward substitution.
        let mut y: Vec<f64> = self
            .perm
            .iter()
            .map(|&i| scale_pow2(b[i], self.row_exp[i]))
            .collect();
        for i in 0..self.n {
            for j in 0..i {
                y[i] -= self.lu[i][j] * y[j];
            }
            if !y[i].is_finite() {
                return None;
            }
        }
        // U back substitution.
        let mut x = vec![0.0; self.n];
        for i in (0..self.n).rev() {
            let mut sum = y[i];
            for j in i + 1..self.n {
                sum -= self.lu[i][j] * x[j];
            }
            x[i] = sum / self.lu[i][i];
            if !x[i].is_finite() {
                return None;
            }
        }
        Some(x)
    }

    /// Solve for several right-hand sides (columns of the
    /// result correspond to entries of `bs`).
    pub fn solve_many(&self, bs: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
        if bs.len() > MAX_LEAP13_MATRIX_DIM {
            return None;
        }
        bs.iter().map(|b| self.solve(b)).collect()
    }

    /// Determinant: sign of permutation × product of U's
    /// diagonal. `None` on overflow to non-finite.
    pub fn determinant(&self) -> Option<f64> {
        // Mantissa/exponent accumulation: the plain
        // product underflows/overflows on the way to a
        // representable determinant (diag(1e-200, 1e-200,
        // 1e200, 1e200) gave 0, reversed gave None; the
        // determinant is 1).
        let mut mantissa = self.sign;
        let mut exponent: i32 = 0;
        for i in 0..self.n {
            let pivot = self.lu[i][i];
            if pivot == 0.0 {
                return Some(0.0);
            }
            if !pivot.is_finite() {
                return None;
            }
            let e = pivot.abs().log2().floor() as i32;
            // pivot / 2^e in chunks (e can be -1074..1023).
            let mut scaled = pivot;
            let mut remaining = -e;
            while remaining != 0 {
                let chunk = remaining.clamp(-512, 512);
                scaled *= 2f64.powi(chunk);
                remaining -= chunk;
            }
            mantissa *= scaled;
            exponent += e;
            // Renormalise mantissa into [1, 2) (sign kept).
            let me = mantissa.abs().log2().floor() as i32;
            if me != 0 {
                mantissa /= 2f64.powi(me);
                exponent += me;
            }
        }
        // Scale back in chunks; overflow/underflow past
        // f64 range is a refusal, not inf/0 laundering —
        // except a true subnormal/zero rounding, which
        // the chunked multiply produces naturally.
        // Undo the row equilibration: det(D·A) =
        // 2^(sum row_exp) det(A).
        exponent -= self.row_exp.iter().sum::<i32>();
        let mut det = mantissa;
        let mut remaining = exponent;
        while remaining != 0 {
            let chunk = remaining.clamp(-512, 512);
            det *= 2f64.powi(chunk);
            if !det.is_finite() {
                return None;
            }
            remaining -= chunk;
        }
        Some(det)
    }

    /// Explicit inverse, column by column.
    pub fn inverse(&self) -> Option<Vec<Vec<f64>>> {
        let columns = self.solve_many(&identity(self.n))?;
        // columns[j] is column j of A^-1; transpose to rows.
        Some(transpose(&columns))
    }

    /// Infinity-norm condition number `‖A‖∞·‖A⁻¹‖∞` given
    /// the original matrix.
    pub fn condition_inf(&self, a: &[Vec<f64>]) -> Option<f64> {
        let (m, n) = validate_matrix(a)?;
        if m != self.n || n != self.n {
            return None;
        }
        // The supplied matrix must be the factorised one:
        // combining ||a|| with ||A^-1|| for a different a
        // certifies a meaningless number (identity LU with
        // a = diag(1, 1e-10) reported condition 1).
        // Verify P*a = L*U entrywise with a tolerance
        // relative to the product terms.
        for i in 0..self.n {
            for j in 0..self.n {
                let mut prod = 0.0;
                let mut scale = 0.0;
                for k in 0..self.n {
                    let l = if k < i {
                        self.lu[i][k]
                    } else if k == i {
                        1.0
                    } else {
                        0.0
                    };
                    let u = if k <= j { self.lu[k][j] } else { 0.0 };
                    prod += l * u;
                    scale += (l * u).abs();
                }
                let want = scale_pow2(a[self.perm[i]][j], self.row_exp[self.perm[i]]);
                if !prod.is_finite()
                    || (prod - want).abs() > 1e-9 * scale.max(want.abs()).max(1e-300)
                {
                    return None;
                }
            }
        }
        // Scaled infinity norms: row sums overflow for
        // [[1e308, 1e308], [0, 1e308]] although the
        // condition number is small.
        let norm = |mat: &[Vec<f64>]| -> (f64, f64) {
            let max_abs = mat
                .iter()
                .flat_map(|row| row.iter())
                .map(|v| v.abs())
                .fold(0.0, f64::max);
            if max_abs == 0.0 {
                return (0.0, 1.0);
            }
            let scaled = mat
                .iter()
                .map(|row| row.iter().map(|v| v.abs() / max_abs).sum::<f64>())
                .fold(0.0, f64::max);
            (scaled, max_abs)
        };
        let (na, ma) = norm(a);
        let (ni, mi) = norm(&self.inverse()?);
        // (na*ma)*(ni*mi), smallest factors first.
        let mut factors = [na, ma, ni, mi];
        factors.sort_by(|x, y| x.partial_cmp(y).unwrap_or(Ordering::Equal));
        let cond = factors.iter().product::<f64>();
        cond.is_finite().then_some(cond)
    }

    /// One step of iterative refinement for `A·x = b`:
    /// solves `A·δ = b − A·x` and returns `x + δ`. The
    /// residual is accumulated in `f64`; refinement still
    /// typically gains a digit or two on ill-conditioned
    /// systems, and never makes a converged solution worse
    /// than the correction size it reports through the
    /// returned vector.
    pub fn refine(&self, a: &[Vec<f64>], b: &[f64], x: &[f64]) -> Option<Vec<f64>> {
        if !validate_vector(b, self.n) || !validate_vector(x, self.n) {
            return None;
        }
        // `a` must be the square factorised matrix shape:
        // a taller `a` was silently truncated by the zip
        // in the residual (extra rows ignored).
        let (m, n) = validate_matrix(a)?;
        if m != self.n || n != self.n {
            return None;
        }
        let ax = mat_vec(a, x)?;
        let residual: Vec<f64> = b.iter().zip(&ax).map(|(bi, axi)| bi - axi).collect();
        let delta = self.solve(&residual)?;
        let refined: Vec<f64> = x.iter().zip(&delta).map(|(xi, di)| xi + di).collect();
        refined.iter().all(|v| v.is_finite()).then_some(refined)
    }
}

/// Thin SVD `A = U·diag(s)·Vᵀ` by one-sided Jacobi
/// rotations. For `m ≥ n`: `u` is m×n with orthonormal
/// columns, `s` has n entries in descending order, `v` is
/// n×n orthogonal. For `m < n` the factorisation of `Aᵀ`
/// is transposed back, so `u` is m×m, `s` has m entries
/// and `v` is n×m. Zero singular values have arbitrary
/// (but orthonormal where the algorithm provides them)
/// singular vectors; [`Svd::null_space`] is the reliable
/// route to the kernel.
#[derive(Debug, Clone, PartialEq)]
pub struct Svd {
    pub u: Vec<Vec<f64>>,
    pub s: Vec<f64>,
    pub v: Vec<Vec<f64>>,
    rows: usize,
    cols: usize,
}

/// Compute the SVD. `None` for invalid/oversized input or
/// if the Jacobi sweeps do not converge within
/// [`MAX_SVD_SWEEPS`] (refused rather than approximate).
pub fn svd(a: &[Vec<f64>]) -> Option<Svd> {
    let (m, n) = validate_matrix(a)?;
    if m < n {
        let inner = svd(&transpose(a))?;
        // Aᵀ = U S Vᵀ  ⇒  A = V S Uᵀ.
        return Some(Svd {
            u: inner.v,
            s: inner.s,
            v: inner.u,
            rows: m,
            cols: n,
        });
    }
    // Prescale by a power of two so the largest entry is
    // O(1): the unscaled column sums of squares underflow
    // to zero for tiny matrices (diag(1e-200, 2e-200) gave
    // singular values [0, 0]) and overflow for huge ones.
    // Power-of-two scaling is exact; singular values are
    // scaled back at the end, U and V are unchanged.
    let max_abs = a
        .iter()
        .flat_map(|row| row.iter())
        .map(|v| v.abs())
        .fold(0.0, f64::max);
    let scale_exp: i32 = if max_abs > 0.0 {
        max_abs.log2().floor() as i32
    } else {
        0
    };
    // Apply 2^(-scale_exp) in chunks so subnormal/huge
    // exponents never materialise an infinite factor.
    let apply_pow2 = |v: f64, exp: i32| -> f64 {
        let mut v = v;
        let mut remaining = exp;
        while remaining != 0 {
            let chunk = remaining.clamp(-512, 512);
            v *= 2f64.powi(chunk);
            remaining -= chunk;
        }
        v
    };
    // One-sided Jacobi: orthogonalise columns of `w = A·V`.
    let mut w: Vec<Vec<f64>> = a
        .iter()
        .map(|row| row.iter().map(|&v| apply_pow2(v, -scale_exp)).collect())
        .collect();
    let mut v = identity(n);
    let tol = 1e-15;
    let mut converged = false;
    for _sweep in 0..MAX_SVD_SWEEPS {
        let mut rotated = false;
        for p in 0..n {
            for q in p + 1..n {
                // Scaled inner products: with disparate
                // column scales (diag(1e308, 1)) the small
                // column's sum of squares underflows to 0
                // after global prescaling, and its singular
                // value came out 0 instead of 1.
                let mp = (0..m).map(|i| w[i][p].abs()).fold(0.0, f64::max);
                let mq = (0..m).map(|i| w[i][q].abs()).fold(0.0, f64::max);
                if mp == 0.0 || mq == 0.0 {
                    continue;
                }
                let (mut alpha, mut beta, mut gamma) = (0.0, 0.0, 0.0);
                for i in 0..m {
                    let wp = w[i][p] / mp;
                    let wq = w[i][q] / mq;
                    alpha += wp * wp;
                    beta += wq * wq;
                    gamma += wp * wq;
                }
                if gamma.abs() <= tol * (alpha * beta).sqrt() {
                    continue;
                }
                rotated = true;
                // zeta = (beta*mq^2 - alpha*mp^2) /
                // (2*gamma*mp*mq), divided through by mp*mq.
                let r = mq / mp;
                let zeta = if r.is_finite() && r > 0.0 {
                    (beta * r - alpha / r) / (2.0 * gamma)
                } else if r == 0.0 {
                    f64::NEG_INFINITY * gamma.signum()
                } else {
                    f64::INFINITY * gamma.signum()
                };
                let t = zeta.signum() / (zeta.abs() + (1.0 + zeta * zeta).sqrt());
                let c = 1.0 / (1.0 + t * t).sqrt();
                let s = c * t;
                for i in 0..m {
                    let (wp, wq) = (w[i][p], w[i][q]);
                    w[i][p] = c * wp - s * wq;
                    w[i][q] = s * wp + c * wq;
                }
                for i in 0..n {
                    let (vp, vq) = (v[i][p], v[i][q]);
                    v[i][p] = c * vp - s * vq;
                    v[i][q] = s * vp + c * vq;
                }
            }
        }
        if !rotated {
            converged = true;
            break;
        }
    }
    if !converged {
        return None;
    }
    // Column norms by hypot folding, not sum of squares:
    // a column at 1e-308 relative scale squares to zero.
    let col_norm = |j: usize| -> f64 { (0..m).fold(0.0f64, |acc, i| acc.hypot(w[i][j])) };
    let mut s: Vec<f64> = (0..n).map(|j| apply_pow2(col_norm(j), scale_exp)).collect();
    if s.iter().any(|v| !v.is_finite()) {
        return None;
    }
    // Sort descending, permuting w columns and v columns.
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&i, &j| s[j].partial_cmp(&s[i]).unwrap_or(Ordering::Equal));
    let sorted_s: Vec<f64> = order.iter().map(|&j| s[j]).collect();
    s = sorted_s;
    let u: Vec<Vec<f64>> = (0..m)
        .map(|i| {
            order
                .iter()
                .map(|&j| {
                    if s[order.iter().position(|&x| x == j).unwrap()] > 0.0 {
                        w[i][j] / col_norm(j)
                    } else {
                        0.0
                    }
                })
                .collect()
        })
        .collect();
    let v_sorted: Vec<Vec<f64>> = (0..n)
        .map(|i| order.iter().map(|&j| v[i][j]).collect())
        .collect();
    Some(Svd {
        u,
        s,
        v: v_sorted,
        rows: m,
        cols: n,
    })
}

impl Svd {
    /// Validate the public fields against the private
    /// shape: singular values finite, non-negative and
    /// descending, `u` rows×k and `v` cols×k with finite
    /// entries. A mutated/forged `Svd` must refuse rather
    /// than certify (s = [1, 100] gave condition 0.01;
    /// s = [inf, 1] gave a pseudoinverse).
    fn validate(&self) -> Option<()> {
        let k = self.s.len();
        // The constructor always produces k = min(rows,
        // cols) components; a truncated s/u/v was certified
        // as the whole factorisation (condition 1 for
        // diag(2, 1) cut to its first component).
        if k == 0 || k != self.rows.min(self.cols) {
            return None;
        }
        if self.s.iter().any(|v| !v.is_finite() || *v < 0.0)
            || self.s.windows(2).any(|w| w[0] < w[1])
        {
            return None;
        }
        let shape_ok = |mat: &[Vec<f64>], rows: usize| {
            mat.len() == rows
                && mat
                    .iter()
                    .all(|row| row.len() == k && row.iter().all(|v| v.is_finite()))
        };
        if !shape_ok(&self.u, self.rows) || !shape_ok(&self.v, self.cols) {
            return None;
        }
        // Orthonormality: shape/finiteness alone let a
        // forged u column of norm 100 through, and the
        // pseudoinverse certified it. Columns at zero
        // singular values may be zero (the constructor's
        // convention) or unit; every other column must be
        // unit, and distinct columns orthogonal.
        let tol = 1e-9;
        let columns_ok = |mat: &[Vec<f64>], allow_zero: bool| -> bool {
            let norms: Vec<f64> = (0..k)
                .map(|j| mat.iter().fold(0.0f64, |acc, row| acc.hypot(row[j])))
                .collect();
            for j in 0..k {
                let unit = (norms[j] - 1.0).abs() <= tol;
                let zero = norms[j] <= tol;
                if !unit && !(allow_zero && zero && self.s[j] == 0.0) {
                    return false;
                }
            }
            for a in 0..k {
                for b in a + 1..k {
                    let dot: f64 = mat.iter().map(|row| row[a] * row[b]).sum();
                    if !dot.is_finite() || dot.abs() > tol {
                        return false;
                    }
                }
            }
            true
        };
        // Right singular vectors are always unit in a
        // genuine factorisation; a zero v column at a zero
        // singular value was returned as a null-space
        // basis vector. Only u columns may be zero there.
        if !columns_ok(&self.u, true) || !columns_ok(&self.v, false) {
            return None;
        }
        Some(())
    }

    fn threshold(&self, tol: f64) -> Option<f64> {
        if !tol.is_finite() || tol < 0.0 {
            return None;
        }
        self.validate()?;
        let s_max = self.s.first().copied().unwrap_or(0.0);
        Some(tol.max((self.rows.max(self.cols) as f64) * f64::EPSILON * s_max))
    }

    /// Numerical rank: singular values above
    /// `max(m,n)·eps·s_max` (or a caller tolerance if
    /// larger).
    pub fn rank(&self, tol: f64) -> usize {
        // Invalid tolerance or forged fields: rank 0
        // rather than counting against a NaN threshold.
        let Some(threshold) = self.threshold(tol) else {
            return 0;
        };
        self.s.iter().filter(|&&sv| sv > threshold).count()
    }

    /// 2-norm condition number `s_max / s_min`; `None` if
    /// (numerically) singular.
    pub fn condition(&self) -> Option<f64> {
        self.validate()?;
        let s_max = *self.s.first()?;
        let s_min = *self.s.last()?;
        if s_min <= 0.0 || self.rows != self.cols {
            return None;
        }
        let cond = s_max / s_min;
        cond.is_finite().then_some(cond)
    }

    /// Moore–Penrose pseudoinverse `V·S⁺·Uᵀ` (cols×rows),
    /// treating singular values at/below the rank threshold
    /// as zero.
    pub fn pseudoinverse(&self, tol: f64) -> Option<Vec<Vec<f64>>> {
        let threshold = self.threshold(tol)?;
        // result[i][j] = sum_k v[i][k] · (1/s_k) · u[j][k]
        let k_max = self.s.len();
        let mut out = vec![vec![0.0; self.rows]; self.cols];
        for k in 0..k_max {
            if self.s[k] <= threshold {
                continue;
            }
            let inv = 1.0 / self.s[k];
            for i in 0..self.cols {
                // v is cols×k_max in the m≥n case and
                // cols×rows(=k_max) in the transposed case.
                let vik = *self.v.get(i)?.get(k)?;
                if vik == 0.0 {
                    continue;
                }
                for j in 0..self.rows {
                    let ujk = *self.u.get(j)?.get(k)?;
                    out[i][j] += vik * inv * ujk;
                    if !out[i][j].is_finite() {
                        return None;
                    }
                }
            }
        }
        Some(out)
    }

    /// Minimum-norm least-squares solution of `A·x ≈ b`
    /// via the pseudoinverse.
    pub fn least_squares(&self, b: &[f64], tol: f64) -> Option<Vec<f64>> {
        if !validate_vector(b, self.rows) {
            return None;
        }
        mat_vec(&self.pseudoinverse(tol)?, b)
    }

    /// Orthonormal basis for the null space `{x : A·x = 0}`
    /// (right singular vectors at/below the rank
    /// threshold). Empty when `A` has full column rank.
    /// For wide matrices (`m < n`) the thin SVD does not
    /// span the whole kernel, so this returns `None` rather
    /// than a partial basis — transpose the problem or use
    /// the pseudoinverse.
    pub fn null_space(&self, tol: f64) -> Option<Vec<Vec<f64>>> {
        if self.rows < self.cols {
            return None;
        }
        let threshold = self.threshold(tol)?;
        let mut basis = Vec::new();
        for k in 0..self.s.len() {
            if self.s[k] <= threshold {
                // `u`/`s`/`v` are pub: a mutated shape must
                // refuse, not panic on indexing.
                let mut vector = Vec::with_capacity(self.cols);
                for i in 0..self.cols {
                    vector.push(*self.v.get(i)?.get(k)?);
                }
                basis.push(vector);
            }
        }
        Some(basis)
    }

    /// Best rank-`k` approximation (Eckart–Young):
    /// `U_k·diag(s_k)·V_kᵀ`.
    pub fn rank_k_approximation(&self, k: usize) -> Option<Vec<Vec<f64>>> {
        self.validate()?;
        if k > self.s.len() {
            return None;
        }
        let mut out = vec![vec![0.0; self.cols]; self.rows];
        for comp in 0..k {
            for i in 0..self.rows {
                let uik = *self.u.get(i)?.get(comp)?;
                for j in 0..self.cols {
                    let vjk = *self.v.get(j)?.get(comp)?;
                    out[i][j] += self.s[comp] * uik * vjk;
                    if !out[i][j].is_finite() {
                        return None;
                    }
                }
            }
        }
        Some(out)
    }
}

/// Matrix exponential `e^A` by scaling-and-squaring with a
/// Taylor series: scale `A/2^s` to infinity-norm ≤ 1/2,
/// sum the series to convergence, square `s` times.
/// `None` for non-square/oversized/non-finite input or
/// norms so large that squaring overflows. Honest limit:
/// for matrices with huge norm but tiny exponential
/// (e.g. large nilpotent-plus-decay mixes) the squaring
/// phase can lose accuracy; norms above ~700 are refused.
pub fn matrix_exp(a: &[Vec<f64>]) -> Option<Vec<Vec<f64>>> {
    let (m, n) = validate_matrix(a)?;
    if m != n {
        return None;
    }
    let norm_inf = a
        .iter()
        .map(|row| row.iter().map(|v| v.abs()).sum::<f64>())
        .fold(0.0, f64::max);
    if norm_inf > 700.0 {
        return None;
    }
    let mut squarings = 0u32;
    let mut scaled_norm = norm_inf;
    while scaled_norm > 0.5 {
        scaled_norm /= 2.0;
        squarings += 1;
        if squarings > 64 {
            return None;
        }
    }
    let scale = 2f64.powi(-(squarings as i32));
    let scaled: Vec<Vec<f64>> = a
        .iter()
        .map(|row| row.iter().map(|v| v * scale).collect())
        .collect();
    // Taylor sum with term recurrence.
    let mut sum = identity(n);
    let mut term = identity(n);
    for k in 1..=200usize {
        term = mat_mul(&term, &scaled)?;
        let inv_k = 1.0 / k as f64;
        let mut max_term = 0.0f64;
        for i in 0..n {
            for j in 0..n {
                term[i][j] *= inv_k;
                sum[i][j] += term[i][j];
                max_term = max_term.max(term[i][j].abs());
            }
        }
        if max_term < 1e-18 {
            break;
        }
        if k == 200 {
            return None;
        }
    }
    let mut result = sum;
    for _ in 0..squarings {
        result = mat_mul(&result, &result)?;
    }
    result
        .iter()
        .all(|row| row.iter().all(|v| v.is_finite()))
        .then_some(result)
}

// ---------------------------------------------------------------------
// Stiff ODE integration
// ---------------------------------------------------------------------

/// Result of a stiff solve: sampled trajectory plus work
/// counters.
#[derive(Debug, Clone, PartialEq)]
pub struct StiffSolution {
    pub ts: Vec<f64>,
    pub ys: Vec<Vec<f64>>,
    pub accepted_steps: usize,
    pub rejected_steps: usize,
    pub newton_iterations: usize,
}

type OdeRhs<'a> = dyn Fn(f64, &[f64]) -> Option<Vec<f64>> + 'a;

fn check_ode_inputs(t0: f64, y0: &[f64], t_end: f64, atol: f64, rtol: f64) -> Option<usize> {
    if !t0.is_finite() || !t_end.is_finite() || t_end == t0 {
        return None;
    }
    if y0.is_empty() || y0.len() > MAX_STIFF_DIM || y0.iter().any(|v| !v.is_finite()) {
        return None;
    }
    if !(atol > 0.0 && atol.is_finite() && rtol > 0.0 && rtol.is_finite()) {
        return None;
    }
    Some(y0.len())
}

/// Finite-difference Jacobian of `f` at `(t, y)`.
fn numeric_jacobian(f: &OdeRhs, t: f64, y: &[f64], f0: &[f64]) -> Option<Vec<Vec<f64>>> {
    let n = y.len();
    let mut jac = vec![vec![0.0; n]; n];
    for j in 0..n {
        let step = (f64::EPSILON.sqrt()) * y[j].abs().max(1.0);
        let mut perturbed = y.to_vec();
        perturbed[j] += step;
        let fp = f(t, &perturbed)?;
        if fp.len() != n || fp.iter().any(|v| !v.is_finite()) {
            return None;
        }
        for i in 0..n {
            jac[i][j] = (fp[i] - f0[i]) / step;
            if !jac[i][j].is_finite() {
                return None;
            }
        }
    }
    Some(jac)
}

fn scaled_norm(v: &[f64], reference: &[f64], atol: f64, rtol: f64) -> f64 {
    let mut sum = 0.0;
    for (vi, ri) in v.iter().zip(reference) {
        let scale = atol + rtol * ri.abs();
        sum += (vi / scale) * (vi / scale);
    }
    (sum / v.len() as f64).sqrt()
}

/// Solve one implicit step `y − α·f(t_new, y) = rhs` by
/// Newton iteration with a finite-difference Jacobian
/// (refreshed each iteration; systems here are small).
/// Returns the solution and iteration count.
fn implicit_solve(
    f: &OdeRhs,
    t_new: f64,
    alpha: f64,
    rhs: &[f64],
    guess: &[f64],
    atol: f64,
    rtol: f64,
    work: &std::cell::Cell<u64>,
) -> Option<(Vec<f64>, usize)> {
    let n = rhs.len();
    let mut y = guess.to_vec();
    // The final pass is a convergence check only, so an
    // update made on the last allowed iteration can still
    // be accepted.
    for iteration in 1..=MAX_NEWTON_ITERATIONS + 1 {
        // Charge the dense Jacobian/LU work against the
        // combined budget before doing it.
        let cost = (n as u64).pow(3) + 64;
        if work.get() < cost {
            work.set(0);
            return None;
        }
        work.set(work.get() - cost);
        let fy = f(t_new, &y)?;
        if fy.len() != n || fy.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let residual: Vec<f64> = (0..n).map(|i| y[i] - alpha * fy[i] - rhs[i]).collect();
        let jac = numeric_jacobian(f, t_new, &y, &fy)?;
        let mut system = identity(n);
        for i in 0..n {
            for j in 0..n {
                system[i][j] -= alpha * jac[i][j];
            }
        }
        let delta = lu_factor(&system)?.solve(&residual)?;
        // Converged only when BOTH the residual and the
        // Newton correction are small. Residual alone can
        // be tiny far from the root when I - alpha·J is
        // near-singular (alpha·eigenvalue near 1), which
        // previously reported false convergence.
        if scaled_norm(&residual, &y, atol, rtol) < 0.3 && scaled_norm(&delta, &y, atol, rtol) < 0.3
        {
            return Some((y, iteration.min(MAX_NEWTON_ITERATIONS)));
        }
        if iteration > MAX_NEWTON_ITERATIONS {
            return None;
        }
        // Damped update: halve while the residual grows.
        let base_norm = scaled_norm(&residual, &y, atol, rtol);
        let mut damping = 1.0;
        let mut accepted = None;
        for _ in 0..20 {
            let candidate: Vec<f64> = y
                .iter()
                .zip(&delta)
                .map(|(yi, di)| yi - damping * di)
                .collect();
            if candidate.iter().all(|v| v.is_finite()) {
                if let Some(fc) = f(t_new, &candidate) {
                    if fc.len() == n && fc.iter().all(|v| v.is_finite()) {
                        let cand_residual: Vec<f64> = (0..n)
                            .map(|i| candidate[i] - alpha * fc[i] - rhs[i])
                            .collect();
                        if scaled_norm(&cand_residual, &candidate, atol, rtol) < base_norm
                            || damping < 1e-4
                        {
                            accepted = Some(candidate);
                            break;
                        }
                    }
                }
            }
            damping /= 2.0;
        }
        y = accepted?;
    }
    None
}

/// Adaptive implicit trapezoidal rule (A-stable, second
/// order) with step-doubling error estimation and local
/// extrapolation. Suitable for stiff decay problems where
/// explicit RK45 would need stability-limited steps.
/// `initial_step` is a magnitude; direction follows
/// `t_end − t0`. Refuses (`None`) on invalid input, Newton
/// divergence, or exhausting [`MAX_STIFF_STEPS`].
pub fn stiff_trapezoidal(
    f: &OdeRhs,
    t0: f64,
    y0: &[f64],
    t_end: f64,
    atol: f64,
    rtol: f64,
    initial_step: f64,
) -> Option<StiffSolution> {
    let n = check_ode_inputs(t0, y0, t_end, atol, rtol)?;
    if !(initial_step > 0.0 && initial_step.is_finite()) {
        return None;
    }
    let direction = (t_end - t0).signum();
    let work = std::cell::Cell::new(MAX_STIFF_WORK);
    let mut t = t0;
    let mut y = y0.to_vec();
    let mut h = direction * initial_step.min((t_end - t0).abs());
    let mut ts = vec![t0];
    let mut ys = vec![y.clone()];
    let (mut accepted, mut rejected, mut newton_total) = (0usize, 0usize, 0usize);
    while (t_end - t) * direction > 0.0 {
        if accepted + rejected >= MAX_STIFF_STEPS {
            return None;
        }
        if (t + h - t_end) * direction > 0.0 {
            h = t_end - t;
        }
        let f0 = f(t, &y)?;
        if f0.len() != n || f0.iter().any(|v| !v.is_finite()) {
            return None;
        }
        // One full step and two half steps (trapezoidal:
        // y_new − (h/2)·f(t+h, y_new) = y + (h/2)·f0).
        let step =
            |t_from: f64, y_from: &[f64], f_from: &[f64], hh: f64| -> Option<(Vec<f64>, usize)> {
                let rhs: Vec<f64> = (0..n).map(|i| y_from[i] + 0.5 * hh * f_from[i]).collect();
                let guess: Vec<f64> = (0..n).map(|i| y_from[i] + hh * f_from[i]).collect();
                implicit_solve(f, t_from + hh, 0.5 * hh, &rhs, &guess, atol, rtol, &work)
            };
        let attempt = (|| {
            let (full, it1) = step(t, &y, &f0, h)?;
            let (half, it2) = step(t, &y, &f0, h / 2.0)?;
            let f_half = f(t + h / 2.0, &half)?;
            if f_half.len() != n || f_half.iter().any(|v| !v.is_finite()) {
                return None;
            }
            let (two_half, it3) = step(t + h / 2.0, &half, &f_half, h / 2.0)?;
            Some((full, two_half, it1 + it2 + it3))
        })();
        let (full, two_half, iterations) = match attempt {
            Some(v) => v,
            None => {
                if work.get() == 0 {
                    return None; // combined work budget spent
                }
                // Newton failed: shrink and retry.
                rejected += 1;
                h /= 4.0;
                if h.abs() < 1e-14 * (1.0 + t.abs()) {
                    return None;
                }
                continue;
            }
        };
        newton_total += iterations;
        // Trapezoidal is order 2: error in two_half ≈
        // (two_half − full)/(2² − 1); extrapolated value
        // two_half + that correction is order 3 locally.
        let error_vec: Vec<f64> = two_half
            .iter()
            .zip(&full)
            .map(|(a, b)| (a - b) / 3.0)
            .collect();
        let error = scaled_norm(&error_vec, &two_half, atol, rtol);
        if error <= 1.0 {
            let extrapolated: Vec<f64> = two_half
                .iter()
                .zip(&error_vec)
                .map(|(a, e)| a + e)
                .collect();
            if extrapolated.iter().any(|v| !v.is_finite()) {
                return None;
            }
            t += h;
            y = extrapolated;
            accepted += 1;
            ts.push(t);
            ys.push(y.clone());
        } else {
            rejected += 1;
        }
        // Step-size control (error ~ h³ for the extrapolated
        // pair, exponent 1/3 with safety factor).
        let factor = if error == 0.0 {
            4.0
        } else {
            (0.9 * error.powf(-1.0 / 3.0)).clamp(0.2, 4.0)
        };
        h *= factor;
        if h.abs() < 1e-14 * (1.0 + t.abs()) && (t_end - t) * direction > 0.0 {
            return None;
        }
    }
    Some(StiffSolution {
        ts,
        ys,
        accepted_steps: accepted,
        rejected_steps: rejected,
        newton_iterations: newton_total,
    })
}

/// Fixed-step BDF2 (A-stable, L-stable, second order) with
/// an L-stable SDIRK2 first step. `steps` is the
/// number of equal steps (≤ [`MAX_STIFF_STEPS`]); the
/// trajectory includes both endpoints. L-stability makes
/// this the better choice for very stiff decay where the
/// trapezoidal rule rings.
pub fn stiff_bdf2(
    f: &OdeRhs,
    t0: f64,
    y0: &[f64],
    t_end: f64,
    steps: usize,
    atol: f64,
    rtol: f64,
) -> Option<StiffSolution> {
    let n = check_ode_inputs(t0, y0, t_end, atol, rtol)?;
    if steps == 0 || steps > MAX_STIFF_STEPS {
        return None;
    }
    let h = (t_end - t0) / steps as f64;
    let mut ts = Vec::with_capacity(steps + 1);
    let mut ys = Vec::with_capacity(steps + 1);
    ts.push(t0);
    ys.push(y0.to_vec());
    let mut newton_total = 0usize;
    let work = std::cell::Cell::new(MAX_STIFF_WORK);
    if steps == 1 {
        // Single implicit Euler step.
        let guess = y0.to_vec();
        let (y1, it) = implicit_solve(f, t_end, h, y0, &guess, atol, rtol, &work)?;
        ts.push(t_end);
        ys.push(y1);
        return Some(StiffSolution {
            ts,
            ys,
            accepted_steps: 1,
            rejected_steps: 0,
            newton_iterations: it,
        });
    }
    // First step: two-stage SDIRK (Alexander, gamma =
    // (2-sqrt(2))/2), second order and L-stable, so the
    // starter does not ring on stiff decay the way an
    // implicit-trapezoidal first step would.
    let gamma = (2.0 - 2.0f64.sqrt()) / 2.0;
    let (stage1, it) = implicit_solve(f, t0 + gamma * h, gamma * h, y0, y0, atol, rtol, &work)?;
    newton_total += it;
    let k1 = f(t0 + gamma * h, &stage1)?;
    if k1.len() != n || k1.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let rhs: Vec<f64> = (0..n)
        .map(|i| y0[i] + h * (1.0 - 2.0 * gamma) * k1[i])
        .collect();
    let (stage2, it) = implicit_solve(
        f,
        t0 + (1.0 - gamma) * h,
        gamma * h,
        &rhs,
        &stage1,
        atol,
        rtol,
        &work,
    )?;
    newton_total += it;
    let k2 = f(t0 + (1.0 - gamma) * h, &stage2)?;
    if k2.len() != n || k2.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let y1: Vec<f64> = (0..n).map(|i| y0[i] + 0.5 * h * (k1[i] + k2[i])).collect();
    if y1.iter().any(|v| !v.is_finite()) {
        return None;
    }
    ts.push(t0 + h);
    ys.push(y1);
    // BDF2: y_{k+1} − (2h/3)·f(t_{k+1}, y_{k+1})
    //     = (4/3)·y_k − (1/3)·y_{k−1}.
    for k in 1..steps {
        let t_new = t0 + (k + 1) as f64 * h;
        let (y_prev, y_curr) = (&ys[k - 1], &ys[k]);
        // Grouped as y_curr + (y_curr - y_prev)/3 and
        // y_curr + (y_curr - y_prev): the direct forms
        // overflowed for a constant huge solution
        // (y = 1.7e308), refusing the whole solve.
        let rhs: Vec<f64> = (0..n)
            .map(|i| y_curr[i] + (y_curr[i] - y_prev[i]) / 3.0)
            .collect();
        let guess: Vec<f64> = (0..n)
            .map(|i| y_curr[i] + (y_curr[i] - y_prev[i]))
            .collect();
        let (y_new, it) = implicit_solve(f, t_new, 2.0 * h / 3.0, &rhs, &guess, atol, rtol, &work)?;
        newton_total += it;
        ts.push(t_new);
        ys.push(y_new);
    }
    Some(StiffSolution {
        ts,
        ys,
        accepted_steps: steps,
        rejected_steps: 0,
        newton_iterations: newton_total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(s: &str) -> BigDecimal {
        BigDecimal::parse(s).unwrap()
    }

    fn expr(s: &str) -> Expr {
        Expr::parse(s).unwrap()
    }

    fn close(a: f64, b: f64, tol: f64) {
        assert!((a - b).abs() < tol, "{a} vs {b}");
    }

    // --- BigDecimal ---

    #[test]
    fn decimal_parse_and_format() {
        assert_eq!(dec("123.4500").to_plain_string(), "123.45");
        assert_eq!(dec("-0.001").to_plain_string(), "-0.001");
        assert_eq!(dec("1.5e3").to_plain_string(), "1500");
        assert_eq!(dec("1.5e-3").to_plain_string(), "0.0015");
        assert_eq!(dec(".5").to_plain_string(), "0.5");
        assert_eq!(dec("5.").to_plain_string(), "5");
        assert_eq!(dec("0.000").to_plain_string(), "0");
        assert_eq!(dec("12345").to_scientific_string(), "1.2345e4");
        assert_eq!(dec("0.00123").to_scientific_string(), "1.23e-3");
        assert!(BigDecimal::parse("").is_none());
        assert!(BigDecimal::parse("1.2.3").is_none());
        assert!(BigDecimal::parse("abc").is_none());
        assert!(BigDecimal::parse("1e99999").is_none());
        assert!(BigDecimal::parse(&"9".repeat(MAX_DECIMAL_DIGITS + 1)).is_none());
    }

    #[test]
    fn decimal_exact_arithmetic() {
        // The classic 0.1 + 0.2 case is exact here.
        assert_eq!(
            dec("0.1").add(&dec("0.2")).unwrap().to_plain_string(),
            "0.3"
        );
        assert_eq!(
            dec("1.005").mul(&dec("100")).unwrap().to_plain_string(),
            "100.5"
        );
        assert_eq!(
            dec("100000000000000000000")
                .add(&dec("1"))
                .unwrap()
                .to_plain_string(),
            "100000000000000000001"
        );
        assert_eq!(
            dec("5").sub(&dec("7.25")).unwrap().to_plain_string(),
            "-2.25"
        );
        assert_eq!(
            dec("1.1").pow_int(10, 50, RoundingMode::HalfEven).unwrap(),
            dec("2.5937424601")
        );
        assert_eq!(
            dec("2").pow_int(-10, 20, RoundingMode::HalfEven).unwrap(),
            dec("0.0009765625")
        );
        assert!(dec("0").pow_int(-1, 10, RoundingMode::HalfEven).is_none());
        assert!(dec("99999")
            .pow_int(10_000, 10, RoundingMode::HalfEven)
            .is_none());
    }

    #[test]
    fn decimal_division_rounding_modes() {
        let third = dec("1").div(&dec("3"), 30, RoundingMode::HalfEven).unwrap();
        assert_eq!(third.to_plain_string(), "0.333333333333333333333333333333");
        // Half-even vs half-up at exact ties.
        assert_eq!(
            dec("2.5").quantize(0, RoundingMode::HalfEven).unwrap(),
            dec("2")
        );
        assert_eq!(
            dec("3.5").quantize(0, RoundingMode::HalfEven).unwrap(),
            dec("4")
        );
        assert_eq!(
            dec("2.5").quantize(0, RoundingMode::HalfUp).unwrap(),
            dec("3")
        );
        assert_eq!(
            dec("-2.5").quantize(0, RoundingMode::HalfUp).unwrap(),
            dec("-3")
        );
        assert_eq!(
            dec("-1.1").quantize(0, RoundingMode::Floor).unwrap(),
            dec("-2")
        );
        assert_eq!(
            dec("-1.1").quantize(0, RoundingMode::Ceiling).unwrap(),
            dec("-1")
        );
        assert_eq!(
            dec("-1.9").quantize(0, RoundingMode::Down).unwrap(),
            dec("-1")
        );
        assert_eq!(dec("1.1").quantize(0, RoundingMode::Up).unwrap(), dec("2"));
        assert_eq!(
            dec("1234.5").quantize(-2, RoundingMode::HalfEven).unwrap(),
            dec("1200")
        );
        assert!(dec("1")
            .div(&dec("0"), 10, RoundingMode::HalfEven)
            .is_none());
        assert!(dec("1")
            .div(&dec("3"), MAX_DECIMAL_PRECISION + 1, RoundingMode::HalfEven)
            .is_none());
    }

    #[test]
    fn decimal_sqrt_exact_rounding() {
        assert_eq!(
            dec("2")
                .sqrt(30, RoundingMode::HalfEven)
                .unwrap()
                .to_plain_string(),
            "1.41421356237309504880168872421"
        );
        assert_eq!(
            dec("144").sqrt(10, RoundingMode::HalfEven).unwrap(),
            dec("12")
        );
        assert_eq!(
            dec("0.25").sqrt(10, RoundingMode::HalfEven).unwrap(),
            dec("0.5")
        );
        assert_eq!(dec("2").sqrt(0, RoundingMode::Floor).unwrap(), dec("1"));
        assert_eq!(dec("2").sqrt(0, RoundingMode::Ceiling).unwrap(), dec("2"));
        assert!(dec("-1").sqrt(10, RoundingMode::HalfEven).is_none());
        // sqrt(x)^2 recovers x at working precision.
        let r = dec("12345.678").sqrt(40, RoundingMode::HalfEven).unwrap();
        let back = r
            .mul(&r)
            .unwrap()
            .quantize(6, RoundingMode::HalfEven)
            .unwrap();
        assert_eq!(back, dec("12345.678"));
    }

    #[test]
    fn decimal_exp_ln_pi_e() {
        assert_eq!(
            decimal_pi(50).unwrap().to_plain_string(),
            "3.14159265358979323846264338327950288419716939937511"
        );
        assert_eq!(
            decimal_e(50).unwrap().to_plain_string(),
            "2.71828182845904523536028747135266249775724709369996"
        );
        assert_eq!(dec("1").exp(30).unwrap(), decimal_e(30).unwrap());
        assert_eq!(
            dec("2").ln(30).unwrap().to_plain_string(),
            "0.693147180559945309417232121458"
        );
        assert_eq!(
            dec("10").ln(30).unwrap().to_plain_string(),
            "2.302585092994045684017991454684"
        );
        // exp(ln x) roundtrip.
        let x = dec("123.456");
        let back = x.ln(50).unwrap().exp(40).unwrap();
        assert_eq!(back.quantize(9, RoundingMode::HalfEven).unwrap(), x);
        assert!(dec("0").ln(10).is_none());
        assert!(dec("-5").ln(10).is_none());
        assert_eq!(
            dec("2").pow_decimal(&dec("0.5"), 30).unwrap(),
            dec("2").sqrt(30, RoundingMode::HalfEven).unwrap()
        );
        assert_eq!(dec("0").exp(20).unwrap(), dec("1"));
    }

    #[test]
    fn decimal_compare_floor_ceil_fract() {
        assert!(dec("1.10") == dec("1.1"));
        assert!(dec("-5") < dec("0.001"));
        assert!(dec("1e100") > dec("9.99e99"));
        assert!(dec("0.0001") < dec("0.001"));
        assert_eq!(dec("-1.5").floor().unwrap(), dec("-2"));
        assert_eq!(dec("-1.5").ceil().unwrap(), dec("-1"));
        assert_eq!(dec("-1.5").trunc().unwrap(), dec("-1"));
        assert_eq!(dec("-1.5").fract().unwrap(), dec("-0.5"));
        close(dec("3.14159").to_f64_approx().unwrap(), 3.14159, 1e-12);
        assert!(dec("1e10000").to_f64_approx().is_none());
    }

    // --- Symbolic ---

    #[test]
    fn symbolic_parse_eval_display() {
        close(expr("2x + 3(x - 1)").eval(4.0).unwrap(), 17.0, 1e-12);
        close(expr("x^2^3").eval(2.0).unwrap(), 256.0, 1e-9);
        close(expr("sin(pi/2)").eval(0.0).unwrap(), 1.0, 1e-12);
        close(
            expr("2sin(x)").eval(0.5).unwrap(),
            2.0 * 0.5f64.sin(),
            1e-12,
        );
        assert_eq!(expr("x + x").to_string(), "2*x");
        assert_eq!(expr("3x - x + 5 - 2").to_string(), "2*x + 3");
        assert_eq!(expr("x*x*x").to_string(), "x^3");
        assert_eq!(expr("(x+1)(x+1)").eval(2.0).unwrap(), 9.0);
        assert!(Expr::parse("").is_none());
        assert!(Expr::parse("x +").is_none());
        assert!(Expr::parse("foo(x)").is_none());
        assert!(Expr::parse(&"(".repeat(200)).is_none());
        assert!(Expr::parse(&"x+".repeat(3000)).is_none());
        assert!(expr("1/x").eval(0.0).is_none());
        assert!(expr("ln(x)").eval(-1.0).is_none());
    }

    #[test]
    fn symbolic_differentiation() {
        assert_eq!(
            expr("x^3 + 2x").differentiate().unwrap().to_string(),
            "3*x^2 + 2"
        );
        assert_eq!(
            expr("sin(x^2)").differentiate().unwrap().eval(1.3).unwrap(),
            2.0 * 1.3 * (1.3f64 * 1.3).cos()
        );
        // Product, quotient, general power checked numerically
        // against central differences.
        for text in [
            "x^2 * exp(x)",
            "(x+1)/(x^2+1)",
            "x^x",
            "ln(x^2+1)",
            "sqrt(x) + tan(x)",
            "asin(x/2)",
            "2^x",
            "sinh(x) * cos(x)",
        ] {
            let f = expr(text);
            let d = f.differentiate().unwrap();
            for x in [0.4, 1.1] {
                let h = 1e-6;
                let numeric = (f.eval(x + h).unwrap() - f.eval(x - h).unwrap()) / (2.0 * h);
                close(d.eval(x).unwrap(), numeric, 1e-5);
            }
        }
        assert_eq!(expr("x^4").differentiate_n(4).unwrap().to_string(), "24");
        assert!(expr("x").differentiate_n(33).is_none());
    }

    #[test]
    fn symbolic_integration() {
        // Verify by differentiating the antiderivative back
        // and by definite values.
        for text in [
            "x^3 + 2x - 5",
            "1/x",
            "sin(3x + 1)",
            "exp(-x)",
            "cos(x)",
            "1/(2x + 3)",
            "1/(1 + x^2)",
            "1/(x^2 + 4)",
            "1/sqrt(1 - x^2)",
            "ln(x)",
            "sqrt(x)",
            "x*sin(x)",
            "x*cos(x)",
            "x*exp(x)",
            "x*ln(x)",
            "2^x",
            "(x+1)^5",
            "tan(x)",
            "sinh(x)",
            "3/x^2",
        ] {
            let f = expr(text);
            let anti = f
                .integrate()
                .unwrap_or_else(|| panic!("no antiderivative for {text}"));
            let back = anti.differentiate().unwrap();
            for x in [0.3, 0.7] {
                if let (Some(got), Some(want)) = (back.eval(x), f.eval(x)) {
                    close(got, want, 1e-9);
                }
            }
        }
        close(expr("x^2").definite_integral(0.0, 3.0).unwrap(), 9.0, 1e-12);
        close(
            expr("sin(x)")
                .definite_integral(0.0, std::f64::consts::PI)
                .unwrap(),
            2.0,
            1e-12,
        );
        close(
            expr("1/(1+x^2)").definite_integral(0.0, 1.0).unwrap(),
            std::f64::consts::FRAC_PI_4,
            1e-12,
        );
        // Honest refusals.
        assert!(expr("exp(x^2)").integrate().is_none());
        assert!(expr("sin(x^2)").integrate().is_none());
        assert!(expr("x^x").integrate().is_none());
    }

    #[test]
    fn symbolic_taylor() {
        let coeffs = expr("exp(x)").taylor_coefficients(0.0, 5).unwrap();
        for (k, c) in coeffs.iter().enumerate() {
            let fact: f64 = (1..=k).map(|i| i as f64).product();
            close(*c, 1.0 / fact, 1e-12);
        }
        close(
            expr("sin(x)").taylor_eval(0.0, 11, 0.5).unwrap(),
            0.5f64.sin(),
            1e-10,
        );
        close(
            expr("ln(x)").taylor_eval(1.0, 12, 1.4).unwrap(),
            1.4f64.ln(),
            1e-6,
        );
        assert!(expr("exp(x)").taylor_coefficients(0.0, 33).is_none());
    }

    // --- LU / SVD / matrix exp ---

    fn mat(rows: &[&[f64]]) -> Vec<Vec<f64>> {
        rows.iter().map(|r| r.to_vec()).collect()
    }

    #[test]
    fn lu_solve_det_inverse_refine() {
        let a = mat(&[&[2.0, 1.0, -1.0], &[-3.0, -1.0, 2.0], &[-2.0, 1.0, 2.0]]);
        let lu = lu_factor(&a).unwrap();
        let x = lu.solve(&[8.0, -11.0, -3.0]).unwrap();
        close(x[0], 2.0, 1e-12);
        close(x[1], 3.0, 1e-12);
        close(x[2], -1.0, 1e-12);
        close(lu.determinant().unwrap(), -1.0, 1e-12);
        let inv = lu.inverse().unwrap();
        let product = mat_mul(&a, &inv).unwrap();
        for i in 0..3 {
            for j in 0..3 {
                close(product[i][j], if i == j { 1.0 } else { 0.0 }, 1e-12);
            }
        }
        // Pivoting required (zero leading entry).
        let swap = mat(&[&[0.0, 1.0], &[1.0, 0.0]]);
        let lu2 = lu_factor(&swap).unwrap();
        assert_eq!(lu2.solve(&[3.0, 4.0]).unwrap(), vec![4.0, 3.0]);
        close(lu2.determinant().unwrap(), -1.0, 1e-12);
        // Singular / invalid refused.
        assert!(lu_factor(&mat(&[&[1.0, 2.0], &[2.0, 4.0]])).is_none());
        assert!(lu_factor(&mat(&[&[1.0, 2.0]])).is_none());
        assert!(lu_factor(&mat(&[&[f64::NAN]])).is_none());
        assert!(lu.solve(&[1.0]).is_none());
        // Hilbert matrix: refinement does not hurt.
        let hilbert: Vec<Vec<f64>> = (0..6)
            .map(|i| (0..6).map(|j| 1.0 / (i + j + 1) as f64).collect())
            .collect();
        let lu_h = lu_factor(&hilbert).unwrap();
        let ones = vec![1.0; 6];
        let b = mat_vec(&hilbert, &ones).unwrap();
        let x0 = lu_h.solve(&b).unwrap();
        let x1 = lu_h.refine(&hilbert, &b, &x0).unwrap();
        let err = |x: &[f64]| x.iter().map(|v| (v - 1.0).abs()).fold(0.0, f64::max);
        assert!(err(&x1) <= err(&x0) + 1e-12, "{} vs {}", err(&x1), err(&x0));
        assert!(lu_h.condition_inf(&hilbert).unwrap() > 1e6);
    }

    #[test]
    fn svd_reconstruction_and_rank() {
        let a = mat(&[&[1.0, 2.0], &[3.0, 4.0], &[5.0, 6.0]]);
        let s = svd(&a).unwrap();
        assert_eq!(s.s.len(), 2);
        assert!(s.s[0] >= s.s[1] && s.s[1] > 0.0);
        let rebuilt = s.rank_k_approximation(2).unwrap();
        for i in 0..3 {
            for j in 0..2 {
                close(rebuilt[i][j], a[i][j], 1e-10);
            }
        }
        assert_eq!(s.rank(0.0), 2);
        assert!(s.null_space(0.0).unwrap().is_empty());
        // Rank-1 matrix.
        let rank1 = mat(&[&[1.0, 2.0], &[2.0, 4.0], &[3.0, 6.0]]);
        let s1 = svd(&rank1).unwrap();
        assert_eq!(s1.rank(0.0), 1);
        close(s1.s[0], 70.0f64.sqrt(), 1e-10);
        let null = s1.null_space(0.0).unwrap();
        assert_eq!(null.len(), 1);
        let image = mat_vec(&rank1, &null[0]).unwrap();
        assert!(image.iter().all(|v| v.abs() < 1e-10));
        // Wide matrix.
        let wide = mat(&[&[1.0, 0.0, 2.0], &[0.0, 1.0, 1.0]]);
        let sw = svd(&wide).unwrap();
        let rebuilt = sw.rank_k_approximation(2).unwrap();
        for i in 0..2 {
            for j in 0..3 {
                close(rebuilt[i][j], wide[i][j], 1e-10);
            }
        }
        assert!(sw.null_space(0.0).is_none());
        // Diagonal singular values are sorted.
        let diag = svd(&mat(&[&[1.0, 0.0], &[0.0, -5.0]])).unwrap();
        close(diag.s[0], 5.0, 1e-12);
        close(diag.s[1], 1.0, 1e-12);
        close(diag.condition().unwrap(), 5.0, 1e-12);
        assert!(svd(&mat(&[&[f64::INFINITY]])).is_none());
    }

    #[test]
    fn svd_pseudoinverse_least_squares() {
        // Overdetermined consistent-ish system.
        let a = mat(&[&[1.0, 1.0], &[1.0, 2.0], &[1.0, 3.0]]);
        let s = svd(&a).unwrap();
        let x = s.least_squares(&[1.0, 2.0, 2.0], 0.0).unwrap();
        // Normal equations: slope 1/2, intercept 2/3.
        close(x[0], 2.0 / 3.0, 1e-10);
        close(x[1], 0.5, 1e-10);
        // Pseudoinverse of a full-rank square is the inverse.
        let sq = mat(&[&[4.0, 7.0], &[2.0, 6.0]]);
        let pinv = svd(&sq).unwrap().pseudoinverse(0.0).unwrap();
        let inv = lu_factor(&sq).unwrap().inverse().unwrap();
        for i in 0..2 {
            for j in 0..2 {
                close(pinv[i][j], inv[i][j], 1e-10);
            }
        }
        // Minimum-norm solution of an underdetermined system:
        // x + y = 2 → (1, 1).
        let under = mat(&[&[1.0, 1.0]]);
        let x = svd(&under).unwrap().least_squares(&[2.0], 0.0).unwrap();
        close(x[0], 1.0, 1e-10);
        close(x[1], 1.0, 1e-10);
    }

    #[test]
    fn matrix_exp_cases() {
        // Diagonal.
        let e = matrix_exp(&mat(&[&[1.0, 0.0], &[0.0, -2.0]])).unwrap();
        close(e[0][0], std::f64::consts::E, 1e-12);
        close(e[1][1], (-2.0f64).exp(), 1e-12);
        // Nilpotent: exp = I + A.
        let e = matrix_exp(&mat(&[&[0.0, 1.0], &[0.0, 0.0]])).unwrap();
        close(e[0][1], 1.0, 1e-14);
        close(e[1][1], 1.0, 1e-14);
        // Rotation generator.
        let theta = 0.7;
        let e = matrix_exp(&mat(&[&[0.0, -theta], &[theta, 0.0]])).unwrap();
        close(e[0][0], theta.cos(), 1e-12);
        close(e[0][1], -theta.sin(), 1e-12);
        close(e[1][0], theta.sin(), 1e-12);
        // exp(A)·exp(−A) = I for a non-normal matrix.
        let a = mat(&[&[1.0, 2.0], &[0.0, -1.0]]);
        let neg_a = mat(&[&[-1.0, -2.0], &[0.0, 1.0]]);
        let product = mat_mul(&matrix_exp(&a).unwrap(), &matrix_exp(&neg_a).unwrap()).unwrap();
        close(product[0][0], 1.0, 1e-10);
        close(product[0][1], 0.0, 1e-10);
        close(product[1][1], 1.0, 1e-10);
        // Stiff decay diagonal.
        let e = matrix_exp(&mat(&[&[-30.0, 0.0], &[0.0, -1.0]])).unwrap();
        close(e[0][0], (-30.0f64).exp(), 1e-20);
        assert!(matrix_exp(&mat(&[&[1.0, 2.0]])).is_none());
        assert!(matrix_exp(&mat(&[&[1000.0]])).is_none());
    }

    // --- Stiff ODEs ---

    #[test]
    fn stiff_trapezoidal_decay() {
        // y' = -1000(y - cos t) - sin t, y(0)=2 → y = cos t + e^{-1000t}
        let f = |t: f64, y: &[f64]| Some(vec![-1000.0 * (y[0] - t.cos()) - t.sin()]);
        let sol = stiff_trapezoidal(&f, 0.0, &[2.0], 2.0, 1e-10, 1e-8, 1e-4).unwrap();
        let last = sol.ys.last().unwrap()[0];
        close(last, 2.0f64.cos(), 1e-6);
        assert!(sol.accepted_steps < 5_000, "steps {}", sol.accepted_steps);
        // Pure stiff decay to zero.
        let decay = |_t: f64, y: &[f64]| Some(vec![-500.0 * y[0]]);
        let sol = stiff_trapezoidal(&decay, 0.0, &[1.0], 1.0, 1e-12, 1e-10, 0.01).unwrap();
        assert!(sol.ys.last().unwrap()[0].abs() < 1e-9);
        // Invalid inputs refused.
        assert!(stiff_trapezoidal(&decay, 0.0, &[1.0], 0.0, 1e-9, 1e-9, 0.1).is_none());
        assert!(stiff_trapezoidal(&decay, 0.0, &[], 1.0, 1e-9, 1e-9, 0.1).is_none());
        assert!(stiff_trapezoidal(&decay, 0.0, &[1.0], 1.0, -1.0, 1e-9, 0.1).is_none());
    }

    #[test]
    fn stiff_bdf2_robertson_and_decay() {
        // Robertson chemistry (classic stiff test), short horizon.
        let robertson = |_t: f64, y: &[f64]| {
            Some(vec![
                -0.04 * y[0] + 1e4 * y[1] * y[2],
                0.04 * y[0] - 1e4 * y[1] * y[2] - 3e7 * y[1] * y[1],
                3e7 * y[1] * y[1],
            ])
        };
        let sol = stiff_bdf2(&robertson, 0.0, &[1.0, 0.0, 0.0], 0.4, 400, 1e-12, 1e-9).unwrap();
        let last = sol.ys.last().unwrap();
        // Mass conservation and known approximate values at 0.4.
        close(last[0] + last[1] + last[2], 1.0, 1e-8);
        close(last[0], 0.98517, 1e-3);
        close(last[2], 0.01459, 1e-3);
        // L-stable decay with huge steps.
        let decay = |_t: f64, y: &[f64]| Some(vec![-1000.0 * y[0]]);
        let sol = stiff_bdf2(&decay, 0.0, &[1.0], 1.0, 10, 1e-12, 1e-10).unwrap();
        // Floor is set by the Newton atol (1e-12), not stability.
        assert!(sol.ys.last().unwrap()[0].abs() < 1e-9);
        assert!(stiff_bdf2(&decay, 0.0, &[1.0], 1.0, 0, 1e-9, 1e-9).is_none());
        assert!(stiff_bdf2(&decay, 0.0, &[1.0], 1.0, MAX_STIFF_STEPS + 1, 1e-9, 1e-9).is_none());
    }

    #[test]
    fn stiff_linear_system_matches_matrix_exp() {
        // y' = A y with A = [[-10, 1], [0, -1]]; compare
        // against exp(A·t)·y0 from matrix_exp.
        let a = mat(&[&[-10.0, 1.0], &[0.0, -1.0]]);
        let f = |_t: f64, y: &[f64]| Some(vec![-10.0 * y[0] + y[1], -y[1]]);
        let sol = stiff_trapezoidal(&f, 0.0, &[1.0, 2.0], 1.5, 1e-12, 1e-10, 0.01).unwrap();
        let scaled: Vec<Vec<f64>> = a
            .iter()
            .map(|row| row.iter().map(|v| v * 1.5).collect())
            .collect();
        let expected = mat_vec(&matrix_exp(&scaled).unwrap(), &[1.0, 2.0]).unwrap();
        let last = sol.ys.last().unwrap();
        close(last[0], expected[0], 1e-7);
        close(last[1], expected[1], 1e-7);
    }
    // --- Glint Leap-13 review regressions ---

    #[test]
    fn regression_sqrt_sticky_remainder() {
        // sqrt(6.251) = 2.50019… must round to 3 at scale 0
        // (the dropped divmod remainder is the sticky bit).
        assert_eq!(
            dec("6.251").sqrt(0, RoundingMode::HalfEven).unwrap(),
            dec("3")
        );
        assert_eq!(
            dec("6.251").sqrt(0, RoundingMode::HalfUp).unwrap(),
            dec("3")
        );
        // Exact tie still rounds half-even: sqrt(6.25) = 2.5.
        assert_eq!(
            dec("6.25").sqrt(0, RoundingMode::HalfEven).unwrap(),
            dec("2")
        );
        assert_eq!(dec("6.25").sqrt(0, RoundingMode::HalfUp).unwrap(), dec("3"));
        // Tiny inputs: no 10^9998 materialisation, correct 0.
        assert_eq!(
            dec("1e-10000").sqrt(0, RoundingMode::HalfEven).unwrap(),
            dec("0")
        );
        assert_eq!(
            dec("1e-10000").sqrt(0, RoundingMode::Ceiling).unwrap(),
            dec("1")
        );
    }

    #[test]
    fn regression_svd_tiny_and_huge_matrices() {
        // Unscaled sums of squares underflowed to [0, 0].
        let s = svd(&mat(&[&[1e-200, 0.0], &[0.0, 2e-200]])).unwrap();
        assert!((s.s[0] / 2e-200 - 1.0).abs() < 1e-12, "{}", s.s[0]);
        assert!((s.s[1] / 1e-200 - 1.0).abs() < 1e-12, "{}", s.s[1]);
        assert_eq!(s.rank(0.0), 2);
        // And overflowed for huge entries.
        let s = svd(&mat(&[&[1e200, 0.0], &[0.0, 2e200]])).unwrap();
        assert!((s.s[0] / 2e200 - 1.0).abs() < 1e-12, "{}", s.s[0]);
        assert!((s.s[1] / 1e200 - 1.0).abs() < 1e-12, "{}", s.s[1]);
        // Non-diagonal tiny matrix reconstructs relatively.
        let a = mat(&[&[3e-180, 1e-180], &[1e-180, 2e-180]]);
        let s = svd(&a).unwrap();
        let rebuilt = s.rank_k_approximation(2).unwrap();
        for i in 0..2 {
            for j in 0..2 {
                assert!(
                    (rebuilt[i][j] / a[i][j] - 1.0).abs() < 1e-10,
                    "{} vs {}",
                    rebuilt[i][j],
                    a[i][j]
                );
            }
        }
        // Mutated pub fields refuse instead of panicking.
        let mut bad = svd(&mat(&[&[1.0, 0.0], &[0.0, 0.0]])).unwrap();
        bad.v = vec![vec![1.0]];
        assert!(bad.null_space(0.0).is_none());
    }

    #[test]
    fn regression_unary_minus_binds_looser_than_power() {
        close(expr("-x^2").eval(3.0).unwrap(), -9.0, 1e-12);
        close(expr("-2^2").eval(0.0).unwrap(), -4.0, 1e-12);
        close(expr("(-x)^2").eval(3.0).unwrap(), 9.0, 1e-12);
        close(expr("(-2)^2").eval(0.0).unwrap(), 4.0, 1e-12);
        close(expr("x^-2").eval(2.0).unwrap(), 0.25, 1e-12);
        close(expr("-x^-2").eval(2.0).unwrap(), -0.25, 1e-12);
        close(expr("2^-2").eval(0.0).unwrap(), 0.25, 1e-12);
        close(expr("--x").eval(5.0).unwrap(), 5.0, 1e-12);
        close(expr("-x^2 + 1").eval(3.0).unwrap(), -8.0, 1e-12);
        // Display round-trips through the parser.
        let e = expr("-x^2");
        close(expr(&e.to_string()).eval(3.0).unwrap(), -9.0, 1e-12);
    }

    #[test]
    fn regression_min_value_overflow_refused_not_panic() {
        // i64::MIN exponent: .abs() panicked/wrapped.
        assert!(BigDecimal::parse("1e-9223372036854775808").is_none());
        assert!(BigDecimal::parse("1e9223372036854775807").is_none());
        // i32::MIN quantize scale.
        assert!(dec("1.5")
            .quantize(i32::MIN, RoundingMode::HalfEven)
            .is_none());
        assert!(dec("1.5")
            .quantize(i32::MAX, RoundingMode::HalfEven)
            .is_none());
        // x^(i128::MIN) must not fold to 1.
        let e = Expr::Pow(
            Box::new(Expr::Var),
            Box::new(Expr::Const(Rational::from_int(i128::MIN))),
        )
        .simplify();
        assert!(matches!(e, Expr::Pow(..)), "{e}");
    }

    #[test]
    fn regression_domain_preserving_simplification() {
        // Each of these is undefined at the probe point and
        // must stay undefined after simplification.
        assert!(expr("0/0").eval(1.0).is_none());
        assert!(expr("0/x").eval(0.0).is_none());
        assert!(expr("x/x").eval(0.0).is_none());
        assert!(expr("0^0").eval(1.0).is_none());
        assert!(expr("x^0").eval(0.0).is_none());
        assert!(expr("sqrt(x)^2").eval(-1.0).is_none());
        close(expr("sqrt(x)^2").eval(4.0).unwrap(), 4.0, 1e-12);
        // (x^2)^(1/2) is |x|, not x.
        close(expr("(x^2)^(1/2)").eval(-3.0).unwrap(), 3.0, 1e-12);
        assert!(expr("exp(ln(x))").eval(-1.0).is_none());
        close(expr("exp(ln(x))").eval(2.0).unwrap(), 2.0, 1e-12);
        assert!(expr("e^(ln(x))").eval(-1.0).is_none());
        // Closely analogous erasures.
        assert!(expr("0*(1/x)").eval(0.0).is_none());
        assert!(expr("ln(x) - ln(x)").eval(-1.0).is_none());
        assert!(expr("x*x^-1").eval(0.0).is_none());
        assert!(expr("x^(1/2)*x^(1/2)").eval(-1.0).is_none());
        assert!(expr("1^(1/x)").eval(0.0).is_none());
        // A base^0 factor must not be dropped or merged
        // away: 0^0 is undefined even inside a product.
        assert!(expr("x^0*1").eval(0.0).is_none());
        close(expr("x^0*1").eval(2.0).unwrap(), 1.0, 1e-12);
        assert!(expr("x^0*x^2").eval(0.0).is_none());
        close(expr("x^0*x^2").eval(2.0).unwrap(), 4.0, 1e-12);
        // 0·u must test the whole power factor, not just
        // its base: x^-1 and x^(1/2) are domain-restricted
        // even though x itself is defined everywhere.
        assert!(expr("0*x^-1").eval(0.0).is_none());
        close(expr("0*x^-1").eval(2.0).unwrap(), 0.0, 1e-12);
        assert!(expr("0*x^(1/2)").eval(-1.0).is_none());
        close(expr("0*x^(1/2)").eval(4.0).unwrap(), 0.0, 1e-12);
        // a/b/c associates left: grouping it as a/(b·c)
        // overflows the denominator here (1e308·1e308),
        // while (x/x)/x = 1/x is finite.
        close(expr("x/x/x").eval(1e308).unwrap(), 1e-308, 1e-320);
        close(expr("x/x*x").eval(1e308).unwrap(), 1e308, 1e292);
        assert!(expr("0*x^0").eval(0.0).is_none());
        // ln(exp x) = x everywhere is still simplified.
        close(expr("ln(exp(x))").eval(-3.0).unwrap(), -3.0, 1e-12);
        // Ordinary simplifications still happen.
        assert_eq!(expr("x + x").to_string(), "2*x");
        assert_eq!(expr("x - x").to_string(), "0");
        assert_eq!(expr("0*x").to_string(), "0");
        assert_eq!(
            expr("x - sin(x) - cos(x)").to_string(),
            "x - sin(x) - cos(x)"
        );
        close(expr("x/x").eval(2.0).unwrap(), 1.0, 1e-12);
    }

    #[test]
    fn regression_definite_integral_across_poles() {
        // Divergent: was Some(-2).
        assert!(expr("1/x^2").definite_integral(-1.0, 1.0).is_none());
        assert!(expr("1/x^2").definite_integral(-1.0, 2.0).is_none());
        assert!(expr("3/x^2").definite_integral(-1.0, 1.0).is_none());
        assert!(expr("x^-2").definite_integral(-1.0, 1.0).is_none());
        assert!(expr("1/x").definite_integral(-1.0, 1.0).is_none());
        // Pole at x = 1/3 (not a sample point).
        assert!(expr("(3x - 1)^-2").definite_integral(0.0, 1.0).is_none());
        assert!(expr("1/(2x + 3)").definite_integral(-2.0, 0.0).is_none());
        // tan pole at pi/2.
        assert!(expr("tan(x)").definite_integral(0.0, 2.0).is_none());
        // Domain break: ln x over a negative stretch.
        assert!(expr("ln(x)").definite_integral(-1.0, 1.0).is_none());
        assert!(expr("sqrt(x)").definite_integral(-1.0, 1.0).is_none());
        // Same integrands on pole-free intervals still work.
        close(
            expr("1/x^2").definite_integral(1.0, 2.0).unwrap(),
            0.5,
            1e-12,
        );
        close(
            expr("1/x")
                .definite_integral(1.0, std::f64::consts::E)
                .unwrap(),
            1.0,
            1e-12,
        );
        close(
            expr("tan(x)").definite_integral(0.0, 1.0).unwrap(),
            -1.0f64.cos().ln(),
            1e-12,
        );
        // Integrable endpoint singularity still accepted.
        close(
            expr("x^(-1/2)").definite_integral(0.0, 1.0).unwrap(),
            2.0,
            1e-12,
        );
        close(
            expr("1/sqrt(1 - x^2)")
                .definite_integral(-1.0, 1.0)
                .unwrap(),
            std::f64::consts::PI,
            1e-12,
        );
        // Reversed limits keep the sign convention.
        close(
            expr("x^2").definite_integral(3.0, 0.0).unwrap(),
            -9.0,
            1e-12,
        );
        assert!(expr("1/x^2").definite_integral(1.0, -1.0).is_none());
    }

    #[test]
    fn regression_precision_cap_boundary_and_floor_tiny() {
        // Exactly at the cap must work (guard digits are
        // internal).
        let pi = decimal_pi(MAX_DECIMAL_PRECISION).unwrap();
        assert!(pi.to_plain_string().starts_with("3.14159265358979323846"));
        assert_eq!(pi.to_plain_string().len(), MAX_DECIMAL_PRECISION + 2);
        let root = dec("2")
            .sqrt(MAX_DECIMAL_PRECISION, RoundingMode::HalfEven)
            .unwrap();
        assert!(root.to_plain_string().starts_with("1.41421356237309504880"));
        assert_eq!(root.to_plain_string().len(), MAX_DECIMAL_PRECISION + 2);
        // Past the cap still refused.
        assert!(decimal_pi(MAX_DECIMAL_PRECISION + 1).is_none());
        // floor/ceil/trunc of tiny magnitudes.
        assert_eq!(dec("1e-10000").floor().unwrap(), dec("0"));
        assert_eq!(dec("-1e-10000").floor().unwrap(), dec("-1"));
        assert_eq!(dec("1e-10000").ceil().unwrap(), dec("1"));
        assert_eq!(dec("-1e-10000").ceil().unwrap(), dec("0"));
        assert_eq!(dec("1e-10000").trunc().unwrap(), dec("0"));
    }

    #[test]
    fn regression_long_parser_chain_and_deep_expr() {
        // ~2000-term chain: balanced tree, no deep recursion.
        let text = vec!["x"; 1500].join("+");
        let e = Expr::parse(&text).unwrap();
        close(e.eval(1.0).unwrap(), 1500.0, 1e-9);
        let text = vec!["1"; 1500].join("*");
        assert!(Expr::parse(&text).is_some());
        // Long division chain: chunked left associativity
        // keeps the depth bounded too.
        let text = vec!["x"; 1500].join("/");
        let e = Expr::parse(&text).unwrap();
        close(e.eval(1.0).unwrap(), 1.0, 1e-12);
        // Hand-built deep tree: capped reporting, no stack
        // overflow in depth/node_count/is_constant/Display.
        let mut deep = Expr::Var;
        for _ in 0..500 {
            deep = Expr::Neg(Box::new(deep));
        }
        assert_eq!(deep.depth(), MAX_EXPR_DEPTH + 1);
        assert!(deep.node_count() <= MAX_EXPR_NODES);
        assert!(!deep.is_constant());
        assert!(deep.eval(1.0).is_none());
        assert!(deep.to_string().contains('…'));
        // Avoid recursive drop of the 500-deep tree in the
        // test itself by forgetting it (test-only leak).
        std::mem::forget(deep);
    }

    #[test]
    fn regression_stiff_work_budget_and_newton_correction() {
        // Combined work: 64-dim system, 200k BDF2 steps must
        // be refused by the budget, not run unbounded.
        let n = MAX_STIFF_DIM;
        let f = |_t: f64, y: &[f64]| Some(y.iter().map(|v| -v).collect::<Vec<_>>());
        let y0 = vec![1.0; n];
        assert!(stiff_bdf2(&f, 0.0, &y0, 1.0, MAX_STIFF_STEPS, 1e-9, 1e-9).is_none());
        // A modest 64-dim solve still succeeds.
        let sol = stiff_bdf2(&f, 0.0, &y0, 1.0, 20, 1e-10, 1e-8).unwrap();
        assert!(sol.ys.last().unwrap()[0] > 0.0);
        // Newton correction check: y' = 100y (unstable) with a
        // step where alpha·lambda is near 1 makes the
        // residual-only test accept far-from-root iterates;
        // the trapezoidal result must still track e^(100t)
        // growth over a short horizon or refuse honestly.
        let growth = |_t: f64, y: &[f64]| Some(vec![100.0 * y[0]]);
        if let Some(sol) = stiff_trapezoidal(&growth, 0.0, &[1.0], 0.05, 1e-12, 1e-10, 0.01) {
            let last = sol.ys.last().unwrap()[0];
            let expected = (100.0f64 * 0.05).exp();
            assert!((last / expected - 1.0).abs() < 1e-4, "{last} vs {expected}");
        }
    }
}
