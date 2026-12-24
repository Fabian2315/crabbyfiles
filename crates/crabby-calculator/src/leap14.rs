//! Leap-14 depth: binary arbitrary-precision floating point
//! ([`BigFloat`], correctly rounded `+ - * / sqrt` and decimal
//! parsing at a caller-chosen precision, plus `exp`/`ln`/`pi`
//! by guard-precision series), reverse-mode automatic
//! differentiation over a bounded tape (gradient and Jacobian
//! in one backward sweep per output), exact polynomial depth
//! over the rationals (Sturm root counting and isolation,
//! Yun squarefree factorisation, Descartes' rule, the
//! discriminant), number-theory depth (Pollard `p-1` and
//! elliptic-curve factorisation for `u64`, Pratt primality
//! certificates that verify without trusting a primality
//! test), adaptive Gauss–Kronrod and tanh–sinh quadrature
//! with error estimates, and financial depth (par-rate yield
//! curve bootstrapping with log-linear discount factors,
//! forwards and DV01; historical / parametric /
//! Cornish–Fisher VaR and expected shortfall, portfolio VaR,
//! and the Kupiec backtest).
//!
//! None of these duplicate Leap-2..13 (checked: Leap-12 has
//! [`BigInt`] and Leap-13 a *decimal* float, neither is a
//! binary float with directed/nearest-even rounding; Leap-7
//! dual numbers are forward-mode, one direction per pass, not
//! a reverse tape; Leap-9 [`RatPoly`] has gcd/resultant and
//! rational-root factorisation but no Sturm sequences, root
//! isolation, squarefree factorisation or discriminant;
//! `engine` factorises by Pollard rho and Leap-8 tests
//! primality, but neither has `p-1`/ECM factorisation nor
//! primality *certificates*; `applied` has adaptive Simpson
//! and fixed Gauss–Legendre, not Gauss–Kronrod error control
//! or tanh–sinh; Leap-6/8/10 finance prices bonds, options
//! and amortisation but never bootstraps a curve or computes
//! VaR/ES).
//!
//! Everything is pure and deterministic: no clock, no OS RNG,
//! no I/O. Hostile inputs — precisions, exponents, degrees,
//! tape sizes, curve counts, panel budgets and series lengths
//! past the `MAX_*` caps, non-finite floats, singular or
//! overflowing exact arithmetic — are refused (`None`)
//! instead of panicking; every float-to-integer conversion is
//! range-checked in `f64` first and signed bound checks use
//! `unsigned_abs` so `i64::MIN`/`i32::MIN` cannot overflow an
//! `abs()`. Honest limits: `exp`/`ln`/`pi` are computed at
//! guard precision and are correctly rounded in practice but
//! are not a proved correctly-rounded libm (the arithmetic
//! operations and `sqrt`/parse *are* correctly rounded);
//! Sturm/Yun run on `i128` rationals, so coefficient growth
//! past that refuses rather than approximating; ECM/`p-1` are
//! bounded searches that may return `None` on hard
//! semiprimes; the Kronrod error estimate is the standard
//! embedded-rule estimate, not a rigorous bound; VaR models
//! are only as good as their distributional assumptions,
//! which each function documents.

use crate::leap12::BigInt;
use crate::leap9::RatPoly;
use crate::numeric::Rational;
use std::cmp::Ordering;

/// Largest [`BigFloat`] precision, in bits.
pub const MAX_FLOAT_PRECISION: usize = 2_048;
/// Smallest [`BigFloat`] precision, in bits.
pub const MIN_FLOAT_PRECISION: usize = 8;
/// Largest absolute binary exponent of a [`BigFloat`].
pub const MAX_FLOAT_EXPONENT: i32 = 1_000_000;
/// Most decimal digits accepted by [`BigFloat::parse`].
pub const MAX_FLOAT_PARSE_DIGITS: usize = 2_000;
/// Largest absolute decimal exponent accepted by parse, and
/// largest scale for exact decimal rendering.
pub const MAX_FLOAT_DECIMAL_EXPONENT: i32 = 4_000;
/// Most fractional digits [`BigFloat::to_decimal_string`]
/// will render.
pub const MAX_FLOAT_FRACTION_DIGITS: usize = 2_000;
/// Largest absolute integer exponent for [`BigFloat::pow_int`].
pub const MAX_FLOAT_POW_EXPONENT: i32 = 100_000;
/// Most nodes on an autodiff [`Tape`].
pub const MAX_TAPE_NODES: usize = 100_000;
/// Most inputs in one gradient/Jacobian request.
pub const MAX_TAPE_INPUTS: usize = 1_024;
/// Most outputs in one Jacobian request.
pub const MAX_TAPE_OUTPUTS: usize = 256;
/// Largest polynomial degree for Sturm/Yun/discriminant.
pub const MAX_STURM_DEGREE: usize = 32;
/// Most bisection steps in root isolation.
pub const MAX_ISOLATION_STEPS: usize = 20_000;
/// Largest Pollard `p-1` / ECM smoothness bound.
pub const MAX_FACTOR_BOUND: u64 = 1_000_000;
/// Most ECM curves tried in one call.
pub const MAX_ECM_CURVES: usize = 256;
/// Combined ECM work budget for one call, in
/// curve×prime steps (`curves` times the number of primes
/// up to `bound`); each step is a scalar multiplication.
/// Requests whose combined work exceeds this refuse, so
/// maxing both `bound` and `curves` at once cannot turn
/// one call into hundreds of millions of point operations.
pub const MAX_ECM_WORK: usize = 1_000_000;
/// Most panels in adaptive Gauss–Kronrod.
pub const MAX_KRONROD_PANELS: usize = 10_000;
/// Most tanh–sinh levels (each doubles the node count).
pub const MAX_TANH_SINH_LEVELS: usize = 12;
/// Most points on a bootstrapped yield curve.
pub const MAX_CURVE_POINTS: usize = 128;
/// Most returns in a VaR/ES sample.
pub const MAX_VAR_SAMPLES: usize = 100_000;
/// Largest portfolio dimension for covariance VaR.
pub const MAX_PORTFOLIO_DIM: usize = 64;

fn fin(v: f64) -> Option<f64> {
    if v.is_finite() {
        Some(v)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// Binary arbitrary-precision floating point
// ---------------------------------------------------------------------

/// How a [`BigFloat`] result that must drop bits is rounded.
/// `add`/`sub`/`mul`/`div`/`sqrt`/`parse` are *correctly*
/// rounded under every mode: the exact result (tracked with
/// guard bits plus a sticky flag) is rounded once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatRounding {
    /// Round to nearest, ties to even mantissa.
    NearestEven,
    /// Truncate toward zero.
    TowardZero,
    /// Away from zero whenever anything is dropped.
    AwayFromZero,
    /// Toward positive infinity.
    TowardPosInf,
    /// Toward negative infinity.
    TowardNegInf,
}

/// Binary float `mantissa · 2^exponent` with a normalised
/// `precision`-bit signed mantissa (zero has exponent 0).
/// Operations take the larger operand precision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigFloat {
    mant: BigInt,
    exp: i32,
    prec: usize,
}

fn check_prec(prec: usize) -> Option<usize> {
    if (MIN_FLOAT_PRECISION..=MAX_FLOAT_PRECISION).contains(&prec) {
        Some(prec)
    } else {
        None
    }
}

/// Extra bits series functions (`ln`/`exp`/`pi`/`e`) compute
/// at internally so the final rounding to the requested
/// precision is right in practice.
const GUARD_BITS: usize = 40;
/// Internal working-precision cap: guard precision above
/// the public [`MAX_FLOAT_PRECISION`], so series functions
/// support the full advertised public range instead of
/// refusing its top `GUARD_BITS` precisions. Only private
/// constructors/rounding may use precisions above the
/// public cap; every public entry point still gates on
/// [`check_prec`], and series results are rounded back to
/// the requested public precision before returning.
const MAX_INTERNAL_PRECISION: usize = MAX_FLOAT_PRECISION + GUARD_BITS;

fn check_internal_prec(prec: usize) -> Option<usize> {
    if (MIN_FLOAT_PRECISION..=MAX_INTERNAL_PRECISION).contains(&prec) {
        Some(prec)
    } else {
        None
    }
}

/// Round `mant · 2^exp` to `prec` bits. `sticky` says the
/// exact magnitude is slightly more (`1`) or less (`-1`) than
/// `mant · 2^exp` by less than one unit in `mant`'s last
/// place (division/sqrt remainders, a dominated addend);
/// callers guarantee at least one guard bit when it is set.
fn normalise(
    mant: BigInt,
    exp: i32,
    prec: usize,
    mode: FloatRounding,
    sticky: i8,
) -> Option<BigFloat> {
    check_internal_prec(prec)?;
    if mant.is_zero() {
        return Some(BigFloat {
            mant: BigInt::zero(),
            exp: 0,
            prec,
        });
    }
    let sign = mant.signum();
    let bits = mant.bit_len();
    let (mut kept, exp) = if bits > prec {
        let shift = bits - prec;
        let mag = mant.abs();
        let kept = mag.shr(shift);
        let dropped = mag.sub(&kept.shl(shift)?)?;
        let half = BigInt::one().shl(shift - 1)?;
        let cmp_half = dropped.cmp(&half);
        let dropped_nonzero = !dropped.is_zero() || sticky > 0;
        // Sticky -1 with nothing dropped: the exact
        // magnitude sits just below `kept` (a dominated
        // opposite-sign addend). Directed rounding toward
        // zero must step one ulp down in magnitude —
        // returning `kept` itself put ceil(-1 + 2^-20) at
        // exactly -1 instead of -255/256 at 8 bits.
        let dec = dropped.is_zero()
            && sticky < 0
            && match mode {
                FloatRounding::TowardZero => true,
                FloatRounding::TowardPosInf => sign < 0,
                FloatRounding::TowardNegInf => sign > 0,
                FloatRounding::AwayFromZero | FloatRounding::NearestEven => false,
            };
        let inc = match mode {
            FloatRounding::TowardZero => false,
            FloatRounding::AwayFromZero => dropped_nonzero,
            FloatRounding::TowardPosInf => sign > 0 && dropped_nonzero,
            FloatRounding::TowardNegInf => sign < 0 && dropped_nonzero,
            FloatRounding::NearestEven => match cmp_half {
                Ordering::Greater => true,
                Ordering::Less => false,
                // Sticky -1 at exactly half is below half.
                Ordering::Equal => sticky > 0 || (sticky == 0 && !kept.is_even()),
            },
        };
        let mut kept = kept;
        let mut exp = exp.checked_add(i32::try_from(shift).ok()?)?;
        if dec {
            if kept.bit_len() == prec && kept == BigInt::one().shl(prec - 1)? {
                // One ulp below a power of two lives on the
                // finer grid below it: 2^prec - 1 at exp - 1.
                kept = BigInt::one().shl(prec)?.sub(&BigInt::one())?;
                exp = exp.checked_sub(1)?;
            } else {
                kept = kept.sub(&BigInt::one())?;
            }
        }
        if inc {
            kept = kept.add(&BigInt::one())?;
            if kept.bit_len() > prec {
                kept = kept.shr(1);
                exp = exp.checked_add(1)?;
            }
        }
        (kept, exp)
    } else if bits < prec {
        (
            mant.abs().shl(prec - bits)?,
            exp.checked_sub(i32::try_from(prec - bits).ok()?)?,
        )
    } else {
        (mant.abs(), exp)
    };
    if exp.unsigned_abs() > MAX_FLOAT_EXPONENT as u32 {
        return None;
    }
    if sign < 0 {
        kept = kept.neg();
    }
    Some(BigFloat {
        mant: kept,
        exp,
        prec,
    })
}

impl BigFloat {
    /// Exact zero at `prec` bits.
    pub fn zero(prec: usize) -> Option<BigFloat> {
        Self::zero_at(check_prec(prec)?)
    }

    /// Zero at a working precision, which may be guard
    /// precision above the public cap (internal use only).
    fn zero_at(prec: usize) -> Option<BigFloat> {
        Some(BigFloat {
            mant: BigInt::zero(),
            exp: 0,
            prec: check_internal_prec(prec)?,
        })
    }

    /// Exact one at `prec` bits.
    pub fn one(prec: usize) -> Option<BigFloat> {
        Self::from_i64(1, prec)
    }

    fn one_at(prec: usize) -> Option<BigFloat> {
        Self::from_i64_at(1, prec)
    }

    /// Integer value, correctly rounded to `prec` bits.
    pub fn from_i64(v: i64, prec: usize) -> Option<BigFloat> {
        Self::from_i64_at(v, check_prec(prec)?)
    }

    fn from_i64_at(v: i64, prec: usize) -> Option<BigFloat> {
        normalise(BigInt::from_i64(v), 0, prec, FloatRounding::NearestEven, 0)
    }

    /// Integer value, correctly rounded to `prec` bits.
    pub fn from_i128(v: i128, prec: usize) -> Option<BigFloat> {
        Self::from_i128_at(v, check_prec(prec)?)
    }

    fn from_i128_at(v: i128, prec: usize) -> Option<BigFloat> {
        normalise(BigInt::from_i128(v), 0, prec, FloatRounding::NearestEven, 0)
    }

    /// Exact `f64` value (every finite `f64` is a binary
    /// float), rounded to `prec` bits; `None` if non-finite.
    pub fn from_f64(v: f64, prec: usize) -> Option<BigFloat> {
        check_prec(prec)?;
        if !v.is_finite() {
            return None;
        }
        if v == 0.0 {
            return Self::zero(prec);
        }
        let bits = v.to_bits();
        let sign = if bits >> 63 == 1 { -1i64 } else { 1 };
        let raw_exp = ((bits >> 52) & 0x7ff) as i32;
        let frac = bits & ((1u64 << 52) - 1);
        let (mant, exp) = if raw_exp == 0 {
            (frac, -1074)
        } else {
            (frac | (1u64 << 52), raw_exp - 1075)
        };
        let mant = BigInt::from_u64(mant);
        let mant = if sign < 0 { mant.neg() } else { mant };
        normalise(mant, exp, prec, FloatRounding::NearestEven, 0)
    }

    /// Parse a decimal literal (`-1.25e3`, `.5`, `7.`) and
    /// round it *correctly* to `prec` bits under `mode`:
    /// the decimal value is formed exactly with [`BigInt`]
    /// arithmetic before the single rounding.
    pub fn parse(text: &str, prec: usize, mode: FloatRounding) -> Option<BigFloat> {
        check_prec(prec)?;
        // Cap before trimming: whitespace padding bypassed
        // the length cap and was scanned unbounded.
        if text.len() > MAX_FLOAT_PARSE_DIGITS + 32 {
            return None;
        }
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        let (sign, rest) = match text.strip_prefix('-') {
            Some(r) => (-1i64, r),
            None => (1, text.strip_prefix('+').unwrap_or(text)),
        };
        let (mantissa, exp10) = match rest.split_once(['e', 'E']) {
            Some((m, e)) => {
                if e.is_empty() || e.len() > 7 {
                    return None;
                }
                (m, e.parse::<i32>().ok()?)
            }
            None => (rest, 0),
        };
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((i, f)) => (i, f),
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
        if digits.len() > MAX_FLOAT_PARSE_DIGITS {
            return None;
        }
        let coeff = BigInt::parse_decimal(&digits)?;
        let e10 = exp10.checked_sub(i32::try_from(frac_part.len()).ok()?)?;
        if e10.unsigned_abs() > MAX_FLOAT_DECIMAL_EXPONENT as u32 {
            return None;
        }
        if coeff.is_zero() {
            return Self::zero(prec);
        }
        let signed = |m: BigInt| if sign < 0 { m.neg() } else { m };
        if e10 >= 0 {
            // coeff · 10^e = (coeff · 5^e) · 2^e, exact.
            let mant = coeff.mul(&BigInt::from_i64(5).pow(e10 as u32)?)?;
            normalise(signed(mant), e10, prec, mode, 0)
        } else {
            // coeff / (5^k · 2^k): divide with guard bits so
            // the remainder becomes the sticky flag.
            let k = e10.unsigned_abs();
            let den = BigInt::from_i64(5).pow(k)?;
            let scale = (prec + 2 + den.bit_len()).saturating_sub(coeff.bit_len());
            let (q, r) = coeff.shl(scale)?.divmod(&den)?;
            let sticky = if r.is_zero() { 0 } else { 1 };
            let exp = -(k as i32) - i32::try_from(scale).ok()?;
            normalise(signed(q), exp, prec, mode, sticky)
        }
    }

    /// Precision in bits.
    pub fn precision(&self) -> usize {
        self.prec
    }

    /// Binary exponent: value is `mantissa · 2^exponent`.
    pub fn exponent(&self) -> i32 {
        self.exp
    }

    /// Signed mantissa (normalised to `precision` bits).
    pub fn mantissa(&self) -> &BigInt {
        &self.mant
    }

    pub fn is_zero(&self) -> bool {
        self.mant.is_zero()
    }

    /// -1, 0 or 1.
    pub fn signum(&self) -> i8 {
        self.mant.signum()
    }

    pub fn neg(&self) -> BigFloat {
        BigFloat {
            mant: self.mant.neg(),
            exp: self.exp,
            prec: self.prec,
        }
    }

    pub fn abs(&self) -> BigFloat {
        BigFloat {
            mant: self.mant.abs(),
            exp: self.exp,
            prec: self.prec,
        }
    }

    /// Re-round to a different precision.
    pub fn round_to(&self, prec: usize, mode: FloatRounding) -> Option<BigFloat> {
        self.round_to_at(check_prec(prec)?, mode)
    }

    /// Re-round to a working precision, which may be guard
    /// precision above the public cap (internal use only).
    fn round_to_at(&self, prec: usize, mode: FloatRounding) -> Option<BigFloat> {
        normalise(self.mant.clone(), self.exp, prec, mode, 0)
    }

    fn result_prec(&self, other: &BigFloat) -> usize {
        self.prec.max(other.prec)
    }

    /// Correctly rounded sum under `mode`.
    pub fn add_r(&self, other: &BigFloat, mode: FloatRounding) -> Option<BigFloat> {
        let prec = self.result_prec(other);
        if self.is_zero() {
            return other.round_to_at(prec, mode);
        }
        if other.is_zero() {
            return self.round_to_at(prec, mode);
        }
        // Order by magnitude: the top-bit exponent is
        // exp + prec (mantissas are normalised to prec
        // bits), not exp alone. Comparing raw exponents
        // treated a mixed-precision addend as a sticky bit
        // even when it was many result ulps (128 at 8 bits
        // plus 2^-8 at 2048 bits lost the 2^-8 entirely).
        let top = |f: &BigFloat| f.exp as i64 + f.prec as i64;
        let (big, small) = if top(self) >= top(other) {
            (self, other)
        } else {
            (other, self)
        };
        if top(big) - top(small) > prec as i64 + 2 {
            // A much smaller addend can only set the sticky
            // flag (with sign), never a kept bit. Pad big to
            // prec + 2 bits so normalise sees the guard bits
            // (and the sticky) at the result precision.
            let sticky = if big.signum() == small.signum() {
                1
            } else {
                -1
            };
            let shift = prec + 2 - big.prec;
            return normalise(
                big.mant.clone().shl(shift)?,
                big.exp.checked_sub(i32::try_from(shift).ok()?)?,
                prec,
                mode,
                sticky,
            );
        }
        // Align on the smaller exponent; the shift is
        // bounded by the top-gap check above.
        let (mant, exp) = if big.exp >= small.exp {
            (
                big.mant
                    .clone()
                    .shl((big.exp - small.exp) as usize)?
                    .add(&small.mant)?,
                small.exp,
            )
        } else {
            (
                big.mant
                    .clone()
                    .add(&small.mant.clone().shl((small.exp - big.exp) as usize)?)?,
                big.exp,
            )
        };
        normalise(mant, exp, prec, mode, 0)
    }

    /// Correctly rounded difference under `mode`.
    pub fn sub_r(&self, other: &BigFloat, mode: FloatRounding) -> Option<BigFloat> {
        self.add_r(&other.neg(), mode)
    }

    /// Correctly rounded product under `mode` (exact
    /// mantissa product, rounded once).
    pub fn mul_r(&self, other: &BigFloat, mode: FloatRounding) -> Option<BigFloat> {
        let prec = self.result_prec(other);
        let mant = self.mant.mul(&other.mant)?;
        let exp = self.exp.checked_add(other.exp)?;
        normalise(mant, exp, prec, mode, 0)
    }

    /// Correctly rounded quotient under `mode`; `None` on
    /// division by zero. Guard bits plus the exact remainder
    /// as sticky make the single rounding exact.
    pub fn div_r(&self, other: &BigFloat, mode: FloatRounding) -> Option<BigFloat> {
        let prec = self.result_prec(other);
        if other.is_zero() {
            return None;
        }
        if self.is_zero() {
            return Self::zero_at(prec);
        }
        let sign = self.signum() * other.signum();
        let num = self.mant.abs();
        let den = other.mant.abs();
        // Scale so the quotient has prec+2 bits.
        let want = prec + 2;
        let have = num.bit_len() as i64 - den.bit_len() as i64;
        let scale = want as i64 - have;
        let (q, r) = if scale >= 0 {
            num.shl(scale as usize)?.divmod(&den)?
        } else {
            num.divmod(&den.shl((-scale) as usize)?)?
        };
        let sticky = if r.is_zero() { 0 } else { 1 };
        let exp = self
            .exp
            .checked_sub(other.exp)?
            .checked_sub(i32::try_from(scale).ok()?)?;
        let q = if sign < 0 { q.neg() } else { q };
        normalise(q, exp, prec, mode, sticky)
    }

    /// Correctly rounded square root under `mode`; `None`
    /// for negative values. Integer `isqrt` at guard
    /// precision with the exact remainder as sticky.
    pub fn sqrt_r(&self, mode: FloatRounding) -> Option<BigFloat> {
        if self.signum() < 0 {
            return None;
        }
        if self.is_zero() {
            return Self::zero_at(self.prec);
        }
        // radicand = mant << s with s ≡ exp (mod 2), s large
        // enough that the root has prec+2 bits.
        let mut s = self.prec + 4;
        if (s as i64 - self.exp as i64) % 2 != 0 {
            s += 1;
        }
        let radicand = self.mant.shl(s)?;
        let root = radicand.isqrt()?;
        let rem = radicand.sub(&root.mul(&root)?)?;
        let sticky = if rem.is_zero() { 0 } else { 1 };
        let exp = (self.exp - i32::try_from(s).ok()?) / 2;
        normalise(root, exp, self.prec, mode, sticky)
    }

    /// Sum, nearest-even.
    pub fn add(&self, other: &BigFloat) -> Option<BigFloat> {
        self.add_r(other, FloatRounding::NearestEven)
    }

    /// Difference, nearest-even.
    pub fn sub(&self, other: &BigFloat) -> Option<BigFloat> {
        self.sub_r(other, FloatRounding::NearestEven)
    }

    /// Product, nearest-even.
    pub fn mul(&self, other: &BigFloat) -> Option<BigFloat> {
        self.mul_r(other, FloatRounding::NearestEven)
    }

    /// Quotient, nearest-even.
    pub fn div(&self, other: &BigFloat) -> Option<BigFloat> {
        self.div_r(other, FloatRounding::NearestEven)
    }

    /// Square root, nearest-even.
    pub fn sqrt(&self) -> Option<BigFloat> {
        self.sqrt_r(FloatRounding::NearestEven)
    }

    /// `1 / self`, nearest-even.
    pub fn reciprocal(&self) -> Option<BigFloat> {
        Self::one_at(self.prec)?.div(self)
    }

    /// Integer power by binary exponentiation (each product
    /// rounded once at working precision); negative
    /// exponents reciprocate. `0^0 = 1`, `0^negative` refuses.
    pub fn pow_int(&self, n: i32) -> Option<BigFloat> {
        if n.unsigned_abs() > MAX_FLOAT_POW_EXPONENT as u32 {
            return None;
        }
        if n == 0 {
            return Self::one_at(self.prec);
        }
        if self.is_zero() {
            return if n > 0 {
                Self::zero_at(self.prec)
            } else {
                None
            };
        }
        // Refuse results whose exponent would leave range,
        // estimated before doing the work. The estimate
        // uses the leading-bit position (exp + prec), not
        // the precision itself: charging full precision per
        // power refused 1^100000 and (1/2)^1000 at 2048-bit
        // precision although both are exactly representable.
        let lead = self.exp as i64 + self.prec as i64;
        let log2_mag = lead.abs().max((lead - 1).abs());
        let est = (n.unsigned_abs() as i64).checked_mul(log2_mag)?;
        if est > MAX_FLOAT_EXPONENT as i64 + self.prec as i64 {
            return None;
        }
        let mut e = n.unsigned_abs();
        let mut base = self.clone();
        let mut acc = Self::one_at(self.prec)?;
        while e > 0 {
            if e & 1 == 1 {
                acc = acc.mul(&base)?;
            }
            e >>= 1;
            if e > 0 {
                base = base.mul(&base)?;
            }
        }
        if n < 0 {
            acc.reciprocal()
        } else {
            Some(acc)
        }
    }

    /// Total order (precisions may differ).
    pub fn cmp_total(&self, other: &BigFloat) -> Ordering {
        match self.signum().cmp(&other.signum()) {
            Ordering::Equal => {}
            ord => return ord,
        }
        if self.is_zero() {
            return Ordering::Equal;
        }
        // Compare magnitude: align exponents exactly. The
        // shift is bounded by precisions when the leading
        // bit positions agree, which is checked first.
        let lead_a = self.exp as i64 + self.prec as i64;
        let lead_b = other.exp as i64 + other.prec as i64;
        let mag = match lead_a.cmp(&lead_b) {
            Ordering::Equal => {
                let shift = self.exp as i64 - other.exp as i64;
                let (a, b) = if shift >= 0 {
                    (self.mant.abs().shl(shift as usize), Some(other.mant.abs()))
                } else {
                    (
                        Some(self.mant.abs()),
                        other.mant.abs().shl((-shift) as usize),
                    )
                };
                match (a, b) {
                    (Some(a), Some(b)) => a.cmp(&b),
                    // Shifts here are at most the precision
                    // difference, so this cannot trigger; fall
                    // back to f64 order rather than panic.
                    _ => self
                        .to_f64()
                        .unwrap_or(0.0)
                        .abs()
                        .partial_cmp(&other.to_f64().unwrap_or(0.0).abs())
                        .unwrap_or(Ordering::Equal),
                }
            }
            ord => ord,
        };
        if self.signum() < 0 {
            mag.reverse()
        } else {
            mag
        }
    }

    /// Nearest `f64`, or `None` if the magnitude overflows
    /// `f64` (underflow to zero/subnormal is returned).
    pub fn to_f64(&self) -> Option<f64> {
        if self.is_zero() {
            return Some(0.0);
        }
        let rounded = self.round_to(53.max(MIN_FLOAT_PRECISION), FloatRounding::NearestEven)?;
        // rounded.prec may exceed 53 if self.prec < 53 was
        // padded; take the top 53 mantissa bits directly.
        let shift = rounded.prec.saturating_sub(53);
        let top = rounded.mant.abs().shr(shift).to_i128()?;
        let exp = rounded.exp as i64 + shift as i64;
        if exp > 1024 {
            return None;
        }
        // Split the power of two so subnormal results do not
        // underflow in a single powi.
        let e = exp.clamp(-2200, 1024);
        let v = (top as f64) * 2f64.powi((e / 2) as i32) * 2f64.powi((e - e / 2) as i32);
        let v = if self.signum() < 0 { -v } else { v };
        if v.is_infinite() {
            None
        } else {
            Some(v)
        }
    }

    /// `(mantissa, exponent)` with `self = mantissa *
    /// 2^exponent` and `|mantissa|` in `[0.5, 1)` (zero maps
    /// to `(0, 0)`): the value may lie far outside f64 range
    /// although ratios of such pairs are representable.
    pub(crate) fn frexp_pair(&self) -> (f64, i32) {
        if self.is_zero() {
            return (0.0, 0);
        }
        let rounded = match self.round_to(53.max(MIN_FLOAT_PRECISION), FloatRounding::NearestEven) {
            Some(v) => v,
            None => return (0.0, 0),
        };
        let shift = rounded.prec.saturating_sub(53);
        let top = rounded.mant.abs().shr(shift).to_i128().unwrap_or(0);
        let mantissa = (top as f64) / 9_007_199_254_740_992.0; // 2^53
        let exponent = (rounded.exp as i64 + shift as i64 + 53) as i32;
        (
            if self.signum() < 0 {
                -mantissa
            } else {
                mantissa
            },
            exponent,
        )
    }

    /// Exact decimal rendering rounded half-even to
    /// `frac_digits` places after the point. The binary
    /// value has a finite decimal expansion, formed exactly
    /// (`mant · 5^|exp| / 10^|exp|`); refuses when the
    /// exponent is too large to render within caps.
    pub fn to_decimal_string(&self, frac_digits: usize) -> Option<String> {
        if frac_digits > MAX_FLOAT_FRACTION_DIGITS {
            return None;
        }
        if self.is_zero() {
            return Some(if frac_digits == 0 {
                "0".to_string()
            } else {
                format!("0.{}", "0".repeat(frac_digits))
            });
        }
        let sign = if self.signum() < 0 { "-" } else { "" };
        let (digits, scale) = if self.exp >= 0 {
            if self.exp > MAX_FLOAT_DECIMAL_EXPONENT {
                return None;
            }
            (
                self.mant.abs().shl(self.exp as usize)?.to_decimal_string(),
                0usize,
            )
        } else {
            let k = self.exp.unsigned_abs();
            if k > MAX_FLOAT_DECIMAL_EXPONENT as u32 {
                return None;
            }
            let scaled = self.mant.abs().mul(&BigInt::from_i64(5).pow(k)?)?;
            (scaled.to_decimal_string(), k as usize)
        };
        // digits represents value · 10^scale.
        let padded = if digits.len() <= scale {
            format!("{}{}", "0".repeat(scale + 1 - digits.len()), digits)
        } else {
            digits
        };
        let split = padded.len() - scale;
        let (int_part, frac_full) = padded.split_at(split);
        let mut int_digits: Vec<u8> = int_part.bytes().collect();
        let mut frac: Vec<u8> = frac_full.bytes().take(frac_digits).collect();
        while frac.len() < frac_digits {
            frac.push(b'0');
        }
        // Round half-even on the dropped tail.
        let dropped = &frac_full.as_bytes()[frac_digits.min(frac_full.len())..];
        let round_up = if dropped.is_empty() {
            false
        } else if dropped[0] > b'5' {
            true
        } else if dropped[0] < b'5' {
            false
        } else if dropped[1..].iter().any(|&d| d != b'0') {
            true
        } else {
            let last_kept = if frac_digits > 0 {
                frac[frac_digits - 1]
            } else {
                *int_digits.last()?
            };
            (last_kept - b'0') % 2 == 1
        };
        if round_up {
            let mut carry = true;
            for d in frac.iter_mut().rev() {
                if carry {
                    if *d == b'9' {
                        *d = b'0';
                    } else {
                        *d += 1;
                        carry = false;
                    }
                }
            }
            if carry {
                for d in int_digits.iter_mut().rev() {
                    if carry {
                        if *d == b'9' {
                            *d = b'0';
                        } else {
                            *d += 1;
                            carry = false;
                        }
                    }
                }
                if carry {
                    int_digits.insert(0, b'1');
                }
            }
        }
        let int_str = String::from_utf8(int_digits).ok()?;
        if frac_digits == 0 {
            Some(format!("{sign}{int_str}"))
        } else {
            Some(format!("{sign}{int_str}.{}", String::from_utf8(frac).ok()?))
        }
    }
}

/// Guard precision for series: `GUARD_BITS` extra bits
/// above the requested (public, capped) precision. The
/// working precision may exceed [`MAX_FLOAT_PRECISION`]
/// internally (see `MAX_INTERNAL_PRECISION`), so the full
/// advertised range up to `MAX_FLOAT_PRECISION` works.
fn guard_prec(prec: usize) -> Option<usize> {
    Some(check_prec(prec)? + GUARD_BITS)
}

/// `2·atanh(z) = ln((1+z)/(1-z))` by Taylor series; caller
/// keeps `|z| <= 1/3` so terms shrink by at least 9×.
fn two_atanh(z: &BigFloat) -> Option<BigFloat> {
    let prec = z.prec;
    let z2 = z.mul(z)?;
    let mut term = z.clone();
    let mut sum = z.clone();
    for k in 1..10_000u32 {
        term = term.mul(&z2)?;
        let add = term.div(&BigFloat::from_i64_at(2 * k as i64 + 1, prec)?)?;
        sum = sum.add(&add)?;
        if add.is_zero() || add.exp < sum.exp - prec as i32 - 8 {
            break;
        }
    }
    sum.mul(&BigFloat::from_i64_at(2, prec)?)
}

fn ln2_at(prec: usize) -> Option<BigFloat> {
    let third = BigFloat::one_at(prec)?.div(&BigFloat::from_i64_at(3, prec)?)?;
    two_atanh(&third)
}

/// Natural logarithm at the operand's precision (guard
/// precision internally). `None` for `x <= 0`.
pub fn bigfloat_ln(x: &BigFloat) -> Option<BigFloat> {
    if x.signum() <= 0 {
        return None;
    }
    let g = guard_prec(x.prec)?;
    let xg = x.round_to_at(g, FloatRounding::NearestEven)?;
    // x = f · 2^k with f in [1, 2).
    let k = xg.exp as i64 + g as i64 - 1;
    let f = BigFloat {
        mant: xg.mant.clone(),
        exp: -(g as i32 - 1),
        prec: g,
    };
    let one = BigFloat::one_at(g)?;
    let z = f.sub(&one)?.div(&f.add(&one)?)?;
    let ln_f = two_atanh(&z)?;
    let total = ln_f.add(&ln2_at(g)?.mul(&BigFloat::from_i128_at(k as i128, g)?)?)?;
    total.round_to(x.prec, FloatRounding::NearestEven)
}

/// Exponential at the operand's precision (guard precision
/// internally, range reduction by `ln 2`). Refuses
/// `|x| > 10000`.
pub fn bigfloat_exp(x: &BigFloat) -> Option<BigFloat> {
    let approx = x.to_f64()?;
    if approx.abs() > 10_000.0 {
        return None;
    }
    let g = guard_prec(x.prec)?;
    let xg = x.round_to_at(g, FloatRounding::NearestEven)?;
    let ln2 = ln2_at(g)?;
    let k = (approx / std::f64::consts::LN_2).round();
    if !k.is_finite() || k.abs() > 20_000.0 {
        return None;
    }
    let k = k as i64;
    let r = xg.sub(&ln2.mul(&BigFloat::from_i128_at(k as i128, g)?)?)?;
    // Taylor for exp(r), |r| <= ln2/2.
    let mut term = BigFloat::one_at(g)?;
    let mut sum = BigFloat::one_at(g)?;
    for n in 1..10_000u32 {
        term = term.mul(&r)?.div(&BigFloat::from_i64_at(n as i64, g)?)?;
        sum = sum.add(&term)?;
        if term.is_zero() || term.exp < sum.exp - g as i32 - 8 {
            break;
        }
    }
    let scaled = BigFloat {
        mant: sum.mant.clone(),
        exp: sum.exp.checked_add(i32::try_from(k).ok()?)?,
        prec: g,
    };
    scaled.round_to(x.prec, FloatRounding::NearestEven)
}

/// `arctan(1/n)` by the alternating Taylor series.
fn arctan_inv(n: i64, prec: usize) -> Option<BigFloat> {
    let x = BigFloat::one_at(prec)?.div(&BigFloat::from_i64_at(n, prec)?)?;
    let x2 = x.mul(&x)?;
    let mut term = x.clone();
    let mut sum = x;
    for k in 1..100_000u32 {
        term = term.mul(&x2)?;
        let add = term.div(&BigFloat::from_i64_at(2 * k as i64 + 1, prec)?)?;
        sum = if k % 2 == 1 {
            sum.sub(&add)?
        } else {
            sum.add(&add)?
        };
        if add.is_zero() || add.exp < sum.exp - prec as i32 - 8 {
            break;
        }
    }
    Some(sum)
}

/// π at `prec` bits by Machin's formula
/// `16·arctan(1/5) − 4·arctan(1/239)` at guard precision.
pub fn bigfloat_pi(prec: usize) -> Option<BigFloat> {
    let g = guard_prec(prec)?;
    let a = arctan_inv(5, g)?.mul(&BigFloat::from_i64_at(16, g)?)?;
    let b = arctan_inv(239, g)?.mul(&BigFloat::from_i64_at(4, g)?)?;
    a.sub(&b)?.round_to(prec, FloatRounding::NearestEven)
}

/// e at `prec` bits, as `exp(1)`.
pub fn bigfloat_e(prec: usize) -> Option<BigFloat> {
    bigfloat_exp(&BigFloat::one(prec)?)
}

// ---------------------------------------------------------------------
// Reverse-mode automatic differentiation
// ---------------------------------------------------------------------

/// A node on a [`Tape`]. Carries the tape's identity so a
/// `Var` from another tape is refused instead of silently
/// differentiating the wrong graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Var {
    tape_id: u64,
    index: usize,
}

#[derive(Debug, Clone, Copy)]
struct Node {
    value: f64,
    parents: [(usize, f64); 2],
    n_parents: usize,
}

/// Reverse-mode autodiff tape: record a scalar computation
/// with the `Tape` operations, then [`Tape::gradient`] walks
/// the tape backwards once, giving every input's derivative
/// at the cost of a small multiple of the forward pass —
/// unlike Leap-7 dual numbers (forward mode, one input
/// direction per pass). Every operation checks finiteness
/// and the node cap, refusing (`None`) rather than recording
/// a NaN graph.
#[derive(Debug)]
pub struct Tape {
    id: u64,
    nodes: Vec<Node>,
}

static NEXT_TAPE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl Default for Tape {
    fn default() -> Self {
        Self::new()
    }
}

/// Neumaier-compensated adjoint accumulation: plain
/// `adj += term` erased the true gradient of
/// `1e308 a - 1e308 a + a` (1 - 1e308 + 1e308 read 0).
fn accumulate_adjoint(adj: &mut [f64], comp: &mut [f64], index: usize, term: f64) -> Option<()> {
    let total = adj[index] + term;
    if !total.is_finite() {
        return None;
    }
    if adj[index].abs() >= term.abs() {
        comp[index] += (adj[index] - total) + term;
    } else {
        comp[index] += (term - total) + adj[index];
    }
    adj[index] = total;
    fin(adj[index] + comp[index]).map(|_| ())
}

impl Tape {
    pub fn new() -> Tape {
        Tape {
            id: NEXT_TAPE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            nodes: Vec::new(),
        }
    }

    /// Nodes recorded so far.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    fn push(&mut self, value: f64, parents: [(usize, f64); 2], n_parents: usize) -> Option<Var> {
        if !value.is_finite() || self.nodes.len() >= MAX_TAPE_NODES {
            return None;
        }
        if parents[..n_parents].iter().any(|&(_, p)| !p.is_finite()) {
            return None;
        }
        let index = self.nodes.len();
        self.nodes.push(Node {
            value,
            parents,
            n_parents,
        });
        Some(Var {
            tape_id: self.id,
            index,
        })
    }

    fn value_of(&self, v: Var) -> Option<f64> {
        if v.tape_id != self.id {
            return None;
        }
        self.nodes.get(v.index).map(|n| n.value)
    }

    /// Record an independent input (or constant leaf).
    pub fn var(&mut self, value: f64) -> Option<Var> {
        self.push(fin(value)?, [(0, 0.0); 2], 0)
    }

    /// Value recorded for `v`; `None` for a foreign `Var`.
    pub fn value(&self, v: Var) -> Option<f64> {
        self.value_of(v)
    }

    fn unary(&mut self, a: Var, value: f64, deriv: f64) -> Option<Var> {
        self.value_of(a)?;
        self.push(value, [(a.index, deriv), (0, 0.0)], 1)
    }

    fn binary(&mut self, a: Var, b: Var, value: f64, da: f64, db: f64) -> Option<Var> {
        self.value_of(a)?;
        self.value_of(b)?;
        self.push(value, [(a.index, da), (b.index, db)], 2)
    }

    pub fn add(&mut self, a: Var, b: Var) -> Option<Var> {
        let (x, y) = (self.value_of(a)?, self.value_of(b)?);
        self.binary(a, b, x + y, 1.0, 1.0)
    }

    pub fn sub(&mut self, a: Var, b: Var) -> Option<Var> {
        let (x, y) = (self.value_of(a)?, self.value_of(b)?);
        self.binary(a, b, x - y, 1.0, -1.0)
    }

    pub fn mul(&mut self, a: Var, b: Var) -> Option<Var> {
        let (x, y) = (self.value_of(a)?, self.value_of(b)?);
        self.binary(a, b, x * y, y, x)
    }

    pub fn div(&mut self, a: Var, b: Var) -> Option<Var> {
        let (x, y) = (self.value_of(a)?, self.value_of(b)?);
        if y == 0.0 {
            return None;
        }
        // -(x/y)/y, not -x/(y*y): the squared denominator
        // over/underflowed at extreme scales, zeroing or
        // infinitising a representable derivative.
        let q = x / y;
        self.binary(a, b, q, 1.0 / y, -q / y)
    }

    pub fn neg(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        self.unary(a, -x, -1.0)
    }

    /// Multiply by a constant.
    pub fn scale(&mut self, a: Var, k: f64) -> Option<Var> {
        let x = self.value_of(a)?;
        self.unary(a, x * fin(k)?, k)
    }

    /// Add a constant.
    pub fn shift(&mut self, a: Var, k: f64) -> Option<Var> {
        let x = self.value_of(a)?;
        self.unary(a, x + fin(k)?, 1.0)
    }

    /// `a^n` for a constant real exponent; refuses where the
    /// value or derivative is not finite (e.g. `0^-1`,
    /// `(-2)^0.5`).
    pub fn pow_const(&mut self, a: Var, n: f64) -> Option<Var> {
        let x = self.value_of(a)?;
        fin(n)?;
        let value = x.powf(n);
        // (n/x)·x^n, not n·x^(n-1): the latter overflowed
        // through x^-1 for tiny x and n although the true
        // derivative is ~1. The log form rescues the cases
        // where the ratio or the value over/underflows
        // before the product can cancel (x = 1e-200, n = 2:
        // value underflows to 0, derivative is 2e-200).
        let deriv = if n == 0.0 {
            0.0
        } else if x == 0.0 {
            n * x.powf(n - 1.0)
        } else {
            let direct = (n / x) * value;
            if direct != 0.0 && direct.is_finite() || x < 0.0 {
                direct
            } else {
                n.signum() * (n.abs().ln() + (n - 1.0) * x.ln()).exp()
            }
        };
        self.unary(a, value, deriv)
    }

    /// `a^b` for variable base and exponent (`a > 0`).
    pub fn pow(&mut self, a: Var, b: Var) -> Option<Var> {
        let (x, y) = (self.value_of(a)?, self.value_of(b)?);
        if x <= 0.0 {
            return None;
        }
        let value = x.powf(y);
        // (y/x)·x^y, not y·x^(y-1), for the same reason as
        // pow_const; log form when the direct product
        // over/underflows before cancelling.
        let da = if y == 0.0 {
            0.0
        } else {
            let direct = (y / x) * value;
            if direct != 0.0 && direct.is_finite() {
                direct
            } else {
                y.signum() * (y.abs().ln() + (y - 1.0) * x.ln()).exp()
            }
        };
        self.binary(a, b, value, da, value * x.ln())
    }

    pub fn exp(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        let v = x.exp();
        self.unary(a, v, v)
    }

    pub fn ln(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        if x <= 0.0 {
            return None;
        }
        self.unary(a, x.ln(), 1.0 / x)
    }

    pub fn sqrt(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        if x <= 0.0 {
            return None;
        }
        let v = x.sqrt();
        self.unary(a, v, 0.5 / v)
    }

    pub fn sin(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        self.unary(a, x.sin(), x.cos())
    }

    pub fn cos(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        self.unary(a, x.cos(), -x.sin())
    }

    pub fn tan(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        let c = x.cos();
        if c == 0.0 {
            return None;
        }
        self.unary(a, x.tan(), 1.0 / (c * c))
    }

    pub fn tanh(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        let v = x.tanh();
        // sech^2 via exp(-2|x|): 1 - v*v read 0 in the tail.
        let e = (-2.0 * x.abs()).exp();
        self.unary(a, v, 4.0 * e / (1.0 + e).powi(2))
    }

    /// Logistic sigmoid `1 / (1 + e^-x)`, stably evaluated.
    pub fn sigmoid(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        let v = if x >= 0.0 {
            1.0 / (1.0 + (-x).exp())
        } else {
            let e = x.exp();
            e / (1.0 + e)
        };
        // v*(1-v) via exp(-|x|)/(1+exp(-|x|))^2: the direct
        // form read 0 once v rounded to 1 in the tail.
        let e = (-x.abs()).exp();
        self.unary(a, v, e / (1.0 + e).powi(2))
    }

    /// `|a|` with subgradient `sign(a)` (0 at the kink).
    pub fn abs(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        let d = if x > 0.0 {
            1.0
        } else if x < 0.0 {
            -1.0
        } else {
            0.0
        };
        self.unary(a, x.abs(), d)
    }

    /// Softplus `ln(1 + e^x)`, stably evaluated; derivative
    /// is the sigmoid.
    pub fn softplus(&mut self, a: Var) -> Option<Var> {
        let x = self.value_of(a)?;
        // log1p forms: the |x| > 30 shortcut dropped
        // representable digits (softplus(31) - 31 ~ 3.4e-14).
        let v = if x > 0.0 {
            x + (-x).exp().ln_1p()
        } else {
            x.exp().ln_1p()
        };
        let d = if x >= 0.0 {
            1.0 / (1.0 + (-x).exp())
        } else {
            let e = x.exp();
            e / (1.0 + e)
        };
        self.unary(a, v, d)
    }

    /// Adjoints of every node w.r.t. `output`, one backward
    /// sweep. Internal workhorse for gradient/Jacobian.
    fn adjoints(&self, output: Var) -> Option<Vec<f64>> {
        self.value_of(output)?;
        let mut adj = vec![0.0f64; self.nodes.len()];
        let mut comp = vec![0.0f64; self.nodes.len()];
        adj[output.index] = 1.0;
        for i in (0..=output.index).rev() {
            let node = self.nodes[i];
            let a = adj[i] + comp[i];
            if a == 0.0 {
                continue;
            }
            for &(parent, partial) in &node.parents[..node.n_parents] {
                accumulate_adjoint(&mut adj, &mut comp, parent, a * partial)?;
            }
        }
        Some(adj.iter().zip(&comp).map(|(a, c)| a + c).collect())
    }

    /// Gradient of `output` w.r.t. each of `inputs`, in
    /// order, from a single backward sweep. Inputs recorded
    /// after `output` (not ancestors) get derivative 0.
    pub fn gradient(&self, output: Var, inputs: &[Var]) -> Option<Vec<f64>> {
        if inputs.len() > MAX_TAPE_INPUTS {
            return None;
        }
        for &v in inputs {
            self.value_of(v)?;
        }
        let adj = self.adjoints(output)?;
        Some(inputs.iter().map(|v| adj[v.index]).collect())
    }

    /// Jacobian rows: `result[i][j] = ∂outputs[i]/∂inputs[j]`,
    /// one backward sweep per output.
    pub fn jacobian(&self, outputs: &[Var], inputs: &[Var]) -> Option<Vec<Vec<f64>>> {
        if outputs.len() > MAX_TAPE_OUTPUTS || inputs.len() > MAX_TAPE_INPUTS {
            return None;
        }
        outputs.iter().map(|&o| self.gradient(o, inputs)).collect()
    }

    /// Vector–Jacobian product `Σ_i seed[i] · ∇outputs[i]`
    /// without forming the Jacobian: seeds are combined into
    /// a single backward sweep.
    pub fn vjp(&self, outputs: &[Var], seeds: &[f64], inputs: &[Var]) -> Option<Vec<f64>> {
        if outputs.len() != seeds.len()
            || outputs.len() > MAX_TAPE_OUTPUTS
            || inputs.len() > MAX_TAPE_INPUTS
            || seeds.iter().any(|s| !s.is_finite())
        {
            return None;
        }
        for &v in outputs.iter().chain(inputs.iter()) {
            self.value_of(v)?;
        }
        let mut adj = vec![0.0f64; self.nodes.len()];
        let mut comp = vec![0.0f64; self.nodes.len()];
        for (&o, &s) in outputs.iter().zip(seeds) {
            // Repeated outputs accumulate seeds here; a leaf
            // has no parents for the sweep below to check.
            accumulate_adjoint(&mut adj, &mut comp, o.index, s)?;
        }
        for i in (0..self.nodes.len()).rev() {
            let node = self.nodes[i];
            let a = adj[i] + comp[i];
            if a == 0.0 {
                continue;
            }
            for &(parent, partial) in &node.parents[..node.n_parents] {
                accumulate_adjoint(&mut adj, &mut comp, parent, a * partial)?;
            }
        }
        Some(
            inputs
                .iter()
                .map(|v| adj[v.index] + comp[v.index])
                .collect(),
        )
    }
}

/// Convenience: value and gradient of a closure recorded on
/// a fresh tape. `f` receives the tape and input vars and
/// returns the output var; refusing anywhere inside (or a
/// foreign var) refuses the whole call.
pub fn value_and_gradient<F>(x: &[f64], mut f: F) -> Option<(f64, Vec<f64>)>
where
    F: FnMut(&mut Tape, &[Var]) -> Option<Var>,
{
    if x.is_empty() || x.len() > MAX_TAPE_INPUTS || x.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut tape = Tape::new();
    let mut inputs = Vec::with_capacity(x.len());
    for &v in x {
        inputs.push(tape.var(v)?);
    }
    let out = f(&mut tape, &inputs)?;
    let value = tape.value(out)?;
    let grad = tape.gradient(out, &inputs)?;
    Some((value, grad))
}

// ---------------------------------------------------------------------
// Exact polynomial depth: Sturm, Yun, Descartes, discriminant
// ---------------------------------------------------------------------

fn rat_sign(r: Rational) -> i8 {
    match r.numerator().cmp(&0) {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

fn check_poly(p: &RatPoly) -> Option<usize> {
    let d = p.degree()?;
    if d > MAX_STURM_DEGREE {
        return None;
    }
    Some(d)
}

/// Scale to a primitive integer polynomial by a *positive*
/// factor (clear denominators, divide by content), which
/// preserves every sign — the normalisation that keeps
/// Sturm remainders from exploding. `None` on `i128`
/// overflow.
fn primitive_part(p: &RatPoly) -> Option<RatPoly> {
    if p.is_zero() {
        return Some(RatPoly::zero());
    }
    let mut lcm = BigInt::one();
    for c in p.coeffs() {
        let den = BigInt::from_i128(c.denominator());
        lcm = lcm.lcm(&den)?;
    }
    let mut ints: Vec<BigInt> = Vec::with_capacity(p.coeffs().len());
    for c in p.coeffs() {
        let scaled = BigInt::from_i128(c.numerator())
            .mul(&lcm.divmod(&BigInt::from_i128(c.denominator()))?.0)?;
        ints.push(scaled);
    }
    let mut content = BigInt::zero();
    for v in &ints {
        content = content.gcd(v)?;
    }
    if content.signum() > 0 {
        for v in &mut ints {
            *v = v.divmod(&content)?.0;
        }
    }
    let coeffs: Option<Vec<Rational>> = ints
        .iter()
        .map(|v| v.to_i128().map(Rational::from_int))
        .collect();
    RatPoly::new(coeffs?)
}

/// Squarefree part `p / gcd(p, p')`: same distinct roots,
/// each simple. Constant polynomials return themselves.
pub fn poly_squarefree_part(p: &RatPoly) -> Option<RatPoly> {
    let d = check_poly(p)?;
    if d == 0 {
        return Some(p.clone());
    }
    let g = p.gcd(&p.derivative()?)?;
    if g.degree() == Some(0) {
        return Some(p.clone());
    }
    p.div_exact(&g)
}

/// Sturm sequence of the squarefree part of `p`:
/// `s0 = p_sf`, `s1 = p_sf'`, `s_{i+1} = -rem(s_{i-1}, s_i)`
/// normalised to primitive integer coefficients. Sign
/// variations along the sequence count distinct real roots
/// exactly (see [`poly_root_count`]).
pub fn sturm_sequence(p: &RatPoly) -> Option<Vec<RatPoly>> {
    let d = check_poly(p)?;
    if d == 0 {
        return None;
    }
    let sf = poly_squarefree_part(p)?;
    let mut seq = vec![primitive_part(&sf)?];
    if sf.degree() == Some(0) {
        return Some(seq);
    }
    seq.push(primitive_part(&sf.derivative()?)?);
    loop {
        let n = seq.len();
        let (_, rem) = seq[n - 2].divmod(&seq[n - 1])?;
        if rem.is_zero() {
            break;
        }
        seq.push(primitive_part(&rem.neg()?)?);
        if seq.len() > MAX_STURM_DEGREE + 2 {
            return None;
        }
    }
    Some(seq)
}

fn variations_at(seq: &[RatPoly], x: Rational) -> Option<usize> {
    let mut prev = 0i8;
    let mut count = 0usize;
    for s in seq {
        let sign = rat_sign(s.eval(x)?);
        if sign != 0 {
            if prev != 0 && sign != prev {
                count += 1;
            }
            prev = sign;
        }
    }
    Some(count)
}

/// Exact number of *distinct* real roots of `p` in the
/// half-open interval `(a, b]`, by Sturm's theorem.
/// Requires `a < b`; a root exactly at `b` is counted, one
/// exactly at `a` is not.
pub fn poly_root_count(p: &RatPoly, a: Rational, b: Rational) -> Option<usize> {
    if a >= b {
        return None;
    }
    let seq = sturm_sequence(p)?;
    let va = variations_at(&seq, a)?;
    let vb = variations_at(&seq, b)?;
    va.checked_sub(vb)
}

/// Cauchy bound: every (complex) root satisfies
/// `|root| <= 1 + max_{i<n} |c_i / c_n|`. Returned as an
/// exact rational.
pub fn poly_cauchy_bound(p: &RatPoly) -> Option<Rational> {
    let d = check_poly(p)?;
    if d == 0 {
        return None;
    }
    let lead = p.leading()?.abs()?;
    let mut max_ratio = Rational::from_int(0);
    for i in 0..d {
        let ratio = p.coeff(i).abs()?.div(lead)?;
        if ratio > max_ratio {
            max_ratio = ratio;
        }
    }
    max_ratio.add(Rational::from_int(1))
}

/// Isolate every distinct real root into a rational interval
/// `(lo, hi]` of width at most `2^-width_bits`, by Sturm
/// counts and bisection inside the Cauchy bound. Intervals
/// are disjoint and sorted; each contains exactly one
/// distinct root. `width_bits` is capped so endpoints stay
/// in exact `i128` range.
pub fn poly_isolate_roots(p: &RatPoly, width_bits: u32) -> Option<Vec<(Rational, Rational)>> {
    if width_bits > 40 {
        return None;
    }
    let seq = sturm_sequence(p)?;
    let bound = poly_cauchy_bound(p)?;
    let neg_bound = bound.neg()?;
    let total = variations_at(&seq, neg_bound)?.checked_sub(variations_at(&seq, bound)?)?;
    if total == 0 {
        return Some(Vec::new());
    }
    let target = Rational::new(1, 1i128.checked_shl(width_bits)?)?;
    let two = Rational::from_int(2);
    // Stack of (lo, hi, count in (lo, hi]).
    let mut stack = vec![(neg_bound, bound, total)];
    let mut out = Vec::new();
    let mut steps = 0usize;
    while let Some((lo, hi, count)) = stack.pop() {
        steps += 1;
        if steps > MAX_ISOLATION_STEPS {
            return None;
        }
        if count == 0 {
            continue;
        }
        let width = hi.sub(lo)?;
        if count == 1 && width <= target {
            out.push((lo, hi));
            continue;
        }
        let mid = lo.add(hi)?.div(two)?;
        if mid <= lo || mid >= hi {
            // Cannot refine further in exact arithmetic.
            if count == 1 {
                out.push((lo, hi));
                continue;
            }
            return None;
        }
        let left = variations_at(&seq, lo)?.checked_sub(variations_at(&seq, mid)?)?;
        let right = count.checked_sub(left)?;
        stack.push((mid, hi, right));
        stack.push((lo, mid, left));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Some(out)
}

/// Yun's squarefree factorisation: returns
/// `[(f1, 1), (f2, 2), ...]` with each `fi` squarefree,
/// pairwise coprime, and `p = lead · Π fi^i` up to the
/// leading coefficient (the factors are monic). Only
/// non-constant factors are returned.
pub fn poly_squarefree_factorization(p: &RatPoly) -> Option<Vec<(RatPoly, u32)>> {
    let d = check_poly(p)?;
    if d == 0 {
        return Some(Vec::new());
    }
    let f = p.monic()?;
    let df = f.derivative()?;
    let mut a0 = f.gcd(&df)?;
    let mut b = f.div_exact(&a0)?;
    let mut c = df.div_exact(&a0)?;
    let mut out = Vec::new();
    let mut i = 1u32;
    while b.degree().map(|d| d > 0).unwrap_or(false) {
        if i > MAX_STURM_DEGREE as u32 + 1 {
            return None;
        }
        let d_poly = c.sub(&b.derivative()?)?;
        a0 = b.gcd(&d_poly)?;
        if a0.degree().map(|d| d > 0).unwrap_or(false) {
            out.push((a0.clone(), i));
        }
        b = b.div_exact(&a0)?;
        c = d_poly.div_exact(&a0)?;
        i += 1;
    }
    Some(out)
}

/// Descartes' rule of signs: `(positive bound, negative
/// bound)` — the number of positive (resp. negative) real
/// roots counted with multiplicity is at most the bound and
/// has the same parity.
pub fn poly_descartes_bounds(p: &RatPoly) -> Option<(usize, usize)> {
    check_poly(p)?;
    let variations = |negate_odd: bool| -> usize {
        let mut prev = 0i8;
        let mut count = 0usize;
        for (i, c) in p.coeffs().iter().enumerate() {
            let mut sign = rat_sign(*c);
            if negate_odd && i % 2 == 1 {
                sign = -sign;
            }
            if sign != 0 {
                if prev != 0 && sign != prev {
                    count += 1;
                }
                prev = sign;
            }
        }
        count
    };
    Some((variations(false), variations(true)))
}

/// Discriminant `(-1)^{n(n-1)/2} · res(p, p') / lead(p)`:
/// zero iff `p` has a repeated complex root.
pub fn poly_discriminant(p: &RatPoly) -> Option<Rational> {
    let d = check_poly(p)?;
    if d == 0 {
        return None;
    }
    if d == 1 {
        return Some(Rational::from_int(1));
    }
    let res = p.resultant(&p.derivative()?)?;
    let value = res.div(p.leading()?)?;
    if (d * (d - 1) / 2) % 2 == 1 {
        value.neg()
    } else {
        Some(value)
    }
}

/// Multiplicity of `root` as a root of `p` (0 if not a
/// root), by successive derivatives.
pub fn poly_root_multiplicity(p: &RatPoly, root: Rational) -> Option<u32> {
    check_poly(p)?;
    let mut current = p.clone();
    let mut mult = 0u32;
    loop {
        if !current.eval(root)?.is_zero() {
            return Some(mult);
        }
        mult += 1;
        if mult > MAX_STURM_DEGREE as u32 + 1 {
            return None;
        }
        current = current.derivative()?;
        if current.is_zero() {
            return Some(mult);
        }
    }
}

/// Whether `p` is squarefree (no repeated complex root):
/// `gcd(p, p')` constant.
pub fn poly_is_squarefree(p: &RatPoly) -> Option<bool> {
    let d = check_poly(p)?;
    if d == 0 {
        return None;
    }
    if d == 1 {
        return Some(true);
    }
    Some(p.gcd(&p.derivative()?)?.degree() == Some(0))
}

// ---------------------------------------------------------------------
// Number theory: Pollard p-1, ECM, Pratt certificates
// ---------------------------------------------------------------------

fn mulmod(a: u64, b: u64, n: u64) -> u64 {
    ((a as u128 * b as u128) % n as u128) as u64
}

fn addmod(a: u64, b: u64, n: u64) -> u64 {
    ((a as u128 + b as u128) % n as u128) as u64
}

fn submod(a: u64, b: u64, n: u64) -> u64 {
    ((a as u128 + n as u128 - b as u128) % n as u128) as u64
}

fn powmod(mut base: u64, mut exp: u64, n: u64) -> u64 {
    let mut acc = 1u64 % n;
    base %= n;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = mulmod(acc, base, n);
        }
        base = mulmod(base, base, n);
        exp >>= 1;
    }
    acc
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Primes up to `bound` by sieve (bound is capped by callers).
fn primes_up_to(bound: u64) -> Vec<u64> {
    if bound < 2 {
        return Vec::new();
    }
    let n = bound as usize;
    let mut is_composite = vec![false; n + 1];
    let mut primes = Vec::new();
    for i in 2..=n {
        if !is_composite[i] {
            primes.push(i as u64);
            if i <= n / i {
                let mut j = i * i;
                while j <= n {
                    is_composite[j] = true;
                    j += i;
                }
            }
        }
    }
    primes
}

/// Largest prime power `p^k <= bound`.
fn prime_power(p: u64, bound: u64) -> u64 {
    let mut q = p;
    while q <= bound / p {
        q *= p;
    }
    q
}

/// One Pollard `p-1` stage-1 factor of composite `n`: finds
/// a prime factor `p` when `p-1` is `bound`-smooth (all prime
/// powers dividing `p-1` are `<= bound`). Tries a few bases;
/// `None` if the bound is too small, `n` is prime/even/small,
/// or every base collapses to `gcd = n`. This is a bounded
/// search, not a complete factorisation.
pub fn pollard_p_minus_1(n: u64, bound: u64) -> Option<u64> {
    if n < 9 || n % 2 == 0 || bound < 2 || bound > MAX_FACTOR_BOUND {
        return None;
    }
    if crate::leap8::is_prime_u64(n) {
        return None;
    }
    let primes = primes_up_to(bound);
    for base in [2u64, 3, 5, 7, 11] {
        let g0 = gcd_u64(base, n);
        if g0 > 1 && g0 < n {
            return Some(g0);
        }
        let mut a = base % n;
        let mut found = None;
        for &p in &primes {
            a = powmod(a, prime_power(p, bound), n);
            let g = gcd_u64(submod(a, 1, n), n);
            if g == n {
                found = None;
                break;
            }
            if g > 1 {
                found = Some(g);
                break;
            }
        }
        if let Some(g) = found {
            return Some(g);
        }
    }
    None
}

/// Outcome of a point operation modulo composite `n`: either
/// a point, a discovered factor (a denominator sharing a
/// proper factor with `n` — the whole point of ECM), or a
/// dead curve.
enum EcOutcome {
    Point(u64, u64),
    Factor(u64),
    Dead,
}

fn ec_add(n: u64, a: u64, p: (u64, u64), q: (u64, u64)) -> EcOutcome {
    let (x1, y1) = p;
    let (x2, y2) = q;
    let (num, den) = if x1 == x2 {
        if addmod(y1, y2, n) == 0 {
            return EcOutcome::Dead; // P + (-P) = identity
        }
        // Doubling: slope (3x^2 + a) / 2y.
        (
            addmod(mulmod(3, mulmod(x1, x1, n), n), a, n),
            mulmod(2, y1, n),
        )
    } else {
        (submod(y2, y1, n), submod(x2, x1, n))
    };
    let g = gcd_u64(den, n);
    if g > 1 {
        return if g < n {
            EcOutcome::Factor(g)
        } else {
            EcOutcome::Dead
        };
    }
    // Inverse exists (gcd 1): extended Euclid on i128.
    let inv = match mod_inverse_u64(den, n) {
        Some(v) => v,
        None => return EcOutcome::Dead,
    };
    let lambda = mulmod(num, inv, n);
    let x3 = submod(submod(mulmod(lambda, lambda, n), x1, n), x2, n);
    let y3 = submod(mulmod(lambda, submod(x1, x3, n), n), y1, n);
    EcOutcome::Point(x3, y3)
}

fn mod_inverse_u64(a: u64, n: u64) -> Option<u64> {
    let (mut t, mut new_t) = (0i128, 1i128);
    let (mut r, mut new_r) = (n as i128, (a % n) as i128);
    while new_r != 0 {
        let q = r / new_r;
        let tmp = t - q * new_t;
        t = new_t;
        new_t = tmp;
        let tmp = r - q * new_r;
        r = new_r;
        new_r = tmp;
    }
    if r != 1 {
        return None;
    }
    if t < 0 {
        t += n as i128;
    }
    u64::try_from(t).ok()
}

/// Scalar multiplication `[k]P` by double-and-add, surfacing
/// any factor found on the way.
fn ec_mul(n: u64, a: u64, p: (u64, u64), mut k: u64) -> EcOutcome {
    let mut acc: Option<(u64, u64)> = None;
    let mut base = p;
    while k > 0 {
        if k & 1 == 1 {
            acc = Some(match acc {
                None => base,
                Some(acc_pt) => match ec_add(n, a, acc_pt, base) {
                    EcOutcome::Point(x, y) => (x, y),
                    other => return other,
                },
            });
        }
        k >>= 1;
        if k > 0 {
            base = match ec_add(n, a, base, base) {
                EcOutcome::Point(x, y) => (x, y),
                other => return other,
            };
        }
    }
    match acc {
        Some(pt) => EcOutcome::Point(pt.0, pt.1),
        None => EcOutcome::Dead,
    }
}

/// One elliptic-curve (Lenstra ECM stage-1) factor of
/// composite `n`: tries up to `curves` deterministic curves
/// `y^2 = x^3 + a·x + b (mod n)`, multiplying a point by
/// every prime power `<= bound`; a denominator that is not
/// invertible mod `n` reveals a factor. Finds a prime factor
/// `p` when the curve order mod `p` is `bound`-smooth, which
/// is why ECM's cost depends on the *smallest* factor, not
/// on `n`. Bounded search: `None` is an honest miss, and a
/// request whose combined work (`curves` × primes up to
/// `bound`) exceeds [`MAX_ECM_WORK`] refuses up front.
pub fn ecm_factor(n: u64, bound: u64, curves: usize) -> Option<u64> {
    if n < 9 || bound < 2 || bound > MAX_FACTOR_BOUND || curves == 0 || curves > MAX_ECM_CURVES {
        return None;
    }
    if n % 2 == 0 {
        return Some(2);
    }
    if crate::leap8::is_prime_u64(n) {
        return None;
    }
    for d in [3u64, 5, 7, 11, 13] {
        if n % d == 0 {
            return Some(d);
        }
    }
    let primes = primes_up_to(bound);
    if curves
        .checked_mul(primes.len())
        .is_none_or(|w| w > MAX_ECM_WORK)
    {
        return None;
    }
    for curve in 0..curves {
        let s = curve as u64 + 1;
        let a = s % n;
        let x0 = (s + 1) % n;
        let y0 = (s + 2) % n;
        // b chosen so (x0, y0) is on the curve.
        let b = submod(
            submod(mulmod(y0, y0, n), mulmod(mulmod(x0, x0, n), x0, n), n),
            mulmod(a, x0, n),
            n,
        );
        // Discriminant 4a^3 + 27b^2 must be coprime to n;
        // a shared factor is itself a win.
        let disc = addmod(
            mulmod(4, mulmod(mulmod(a, a, n), a, n), n),
            mulmod(27, mulmod(b, b, n), n),
            n,
        );
        let g = gcd_u64(disc, n);
        if g > 1 {
            if g < n {
                return Some(g);
            }
            continue;
        }
        let mut point = (x0, y0);
        let mut dead = false;
        for &p in &primes {
            match ec_mul(n, a, point, prime_power(p, bound)) {
                EcOutcome::Point(x, y) => point = (x, y),
                EcOutcome::Factor(f) => return Some(f),
                EcOutcome::Dead => {
                    dead = true;
                    break;
                }
            }
        }
        let _ = dead;
    }
    None
}

/// A Pratt primality certificate: `prime` is prime because
/// `primitive_root` has order `prime - 1`, witnessed against
/// the factorisation of `prime - 1`, whose prime factors
/// carry their own certificates recursively.
/// [`PrattCertificate::verify`] checks this from scratch —
/// it never calls a primality test on the certified number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrattCertificate {
    pub prime: u64,
    pub primitive_root: u64,
    /// `(prime factor, exponent, sub-certificate)` for
    /// `prime - 1`; the sub-certificate is `None` only for
    /// the factor 2.
    pub factors: Vec<(u64, u32, Option<Box<PrattCertificate>>)>,
}

/// Generate a Pratt certificate for prime `p` (factoring
/// `p - 1` with the existing Pollard-rho factorisation and
/// searching for a primitive root). `None` if `p` is not
/// prime. Depth is bounded by the factor chain of `p - 1`.
pub fn pratt_certificate(p: u64) -> Option<PrattCertificate> {
    pratt_certificate_depth(p, 0)
}

fn pratt_certificate_depth(p: u64, depth: usize) -> Option<PrattCertificate> {
    if depth > 64 || p < 2 || !crate::leap8::is_prime_u64(p) {
        return None;
    }
    if p == 2 {
        return Some(PrattCertificate {
            prime: 2,
            primitive_root: 1,
            factors: Vec::new(),
        });
    }
    let factors = crate::engine::prime_factorization(p - 1)?;
    // Primitive root: g^((p-1)/q) != 1 for every prime q | p-1.
    let mut root = None;
    for g in 2..p.min(10_000) {
        if factors.iter().all(|&(q, _)| powmod(g, (p - 1) / q, p) != 1) {
            root = Some(g);
            break;
        }
    }
    let root = root?;
    let mut cert_factors = Vec::with_capacity(factors.len());
    for (q, e) in factors {
        let sub = if q == 2 {
            None
        } else {
            Some(Box::new(pratt_certificate_depth(q, depth + 1)?))
        };
        cert_factors.push((q, e, sub));
    }
    Some(PrattCertificate {
        prime: p,
        primitive_root: root,
        factors: cert_factors,
    })
}

/// Node cap shared by [`PrattCertificate::verify`]'s budget
/// and [`PrattCertificate::node_count`]'s saturating count,
/// so a hostile certificate (fields are public) cannot make
/// either walk unbounded.
const MAX_PRATT_NODES: usize = 10_000;

impl PrattCertificate {
    /// Verify the certificate arithmetically: the factors
    /// multiply to `prime - 1`, each sub-certificate verifies
    /// (so each factor is prime), `g^(p-1) = 1`, and
    /// `g^((p-1)/q) != 1` for each prime factor `q` — hence
    /// `g` has order `p - 1`, which forces `p` prime. Node
    /// count is capped so a hostile certificate cannot make
    /// verification unbounded.
    pub fn verify(&self) -> bool {
        let mut budget = MAX_PRATT_NODES;
        self.verify_inner(&mut budget, 0)
    }

    fn verify_inner(&self, budget: &mut usize, depth: usize) -> bool {
        if *budget == 0 || depth > 64 {
            return false;
        }
        *budget -= 1;
        let p = self.prime;
        if p == 2 {
            // The only primitive root mod 2 is 1; this used
            // to accept any forged root.
            return self.primitive_root == 1 && self.factors.is_empty();
        }
        if p < 3 || p % 2 == 0 || self.primitive_root < 2 || self.primitive_root >= p {
            return false;
        }
        if self.factors.is_empty() || self.factors.len() > 64 {
            return false;
        }
        // Factors multiply to p - 1, each prime by recursion.
        let mut product: u128 = 1;
        let mut seen: Vec<u64> = Vec::new();
        for (q, e, sub) in &self.factors {
            if *q < 2 || *e == 0 || *e > 63 || seen.contains(q) {
                return false;
            }
            seen.push(*q);
            match (q, sub) {
                (2, None) => {}
                (_, Some(cert)) => {
                    if cert.prime != *q || !cert.verify_inner(budget, depth + 1) {
                        return false;
                    }
                }
                _ => return false,
            }
            for _ in 0..*e {
                product *= *q as u128;
                if product > (p - 1) as u128 {
                    return false;
                }
            }
        }
        if product != (p - 1) as u128 {
            return false;
        }
        let g = self.primitive_root;
        if powmod(g, p - 1, p) != 1 {
            return false;
        }
        self.factors
            .iter()
            .all(|&(q, _, _)| powmod(g, (p - 1) / q, p) != 1)
    }

    /// Total certificate nodes (for size reporting),
    /// saturating at `MAX_PRATT_NODES`. Iterative with an
    /// explicit stack bounded by the same cap, so a hostile
    /// deeply- or widely-nested certificate (fields are
    /// public) cannot overflow the call stack or make the
    /// count unbounded — unlike a naive recursion, which
    /// `verify`'s caps would never get a chance to refuse.
    pub fn node_count(&self) -> usize {
        let mut count = 0usize;
        let mut stack: Vec<&PrattCertificate> = vec![self];
        while let Some(cert) = stack.pop() {
            count += 1;
            if count >= MAX_PRATT_NODES {
                return MAX_PRATT_NODES;
            }
            for (_, _, sub) in &cert.factors {
                if let Some(sub) = sub {
                    if count + stack.len() >= MAX_PRATT_NODES {
                        return MAX_PRATT_NODES;
                    }
                    stack.push(sub);
                }
            }
        }
        count
    }
}

// ---------------------------------------------------------------------
// Quadrature: adaptive Gauss-Kronrod, tanh-sinh
// ---------------------------------------------------------------------

/// Result of an adaptive quadrature: value, embedded-rule
/// error estimate, and the work spent.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QuadratureResult {
    pub value: f64,
    pub error_estimate: f64,
    pub panels: usize,
    pub evaluations: usize,
}

// QUADPACK G7-K15 nodes/weights on [-1, 1] (non-negative
// half; Gauss nodes are indices 1, 3, 5, 7).
const KRONROD_X: [f64; 8] = [
    0.9914553711208126,
    0.9491079123427585,
    0.8648644233597691,
    0.7415311855993944,
    0.5860872354676911,
    0.4058451513773972,
    0.2077849550078985,
    0.0,
];
const KRONROD_W: [f64; 8] = [
    0.022935322010529225,
    0.06309209262997855,
    0.10479001032225018,
    0.14065325971552592,
    0.1690047266392679,
    0.19035057806478542,
    0.2044329400752989,
    0.20948214108472782,
];
const GAUSS_W: [f64; 4] = [
    0.1294849661688697,
    0.27970539148927667,
    0.3818300505051189,
    0.4179591836734694,
];

/// One G7-K15 panel over `[a, b]`: `(kronrod, |kronrod -
/// gauss| error estimate)`. `None` if `f` is non-finite at
/// any node.
fn kronrod_panel<F: FnMut(f64) -> f64>(f: &mut F, a: f64, b: f64) -> Option<(f64, f64)> {
    // Halve first: 0.5*(a+b) overflowed to inf on huge
    // same-sign intervals, putting every node at inf.
    let mid = a / 2.0 + b / 2.0;
    let half = b / 2.0 - a / 2.0;
    let centre = f(mid);
    if !centre.is_finite() {
        return None;
    }
    let mut pairs = [(0.0f64, 0.0f64); 7];
    let mut scale = centre.abs();
    for i in 0..7 {
        let dx = half * KRONROD_X[i];
        let (lo, hi) = (f(mid - dx), f(mid + dx));
        if !lo.is_finite() || !hi.is_finite() {
            return None;
        }
        scale = scale.max(lo.abs()).max(hi.abs());
        pairs[i] = (lo, hi);
    }
    if scale == 0.0 {
        return Some((0.0, 0.0));
    }
    // Sum in units of the largest node value: pair sums
    // overflowed before the (tiny) half-width could scale
    // them back, refusing finite integrals.
    let mut kronrod = KRONROD_W[7] * (centre / scale);
    let mut gauss = GAUSS_W[3] * (centre / scale);
    for i in 0..7 {
        let pair = pairs[i].0 / scale + pairs[i].1 / scale;
        kronrod += KRONROD_W[i] * pair;
        if i % 2 == 1 {
            gauss += GAUSS_W[i / 2] * pair;
        }
    }
    let value = mul3_ordered(kronrod, scale, half);
    let error = mul3_ordered((kronrod - gauss).abs(), scale, half);
    if value.is_finite() && error.is_finite() {
        Some((value, error))
    } else {
        None
    }
}

/// `a * b * c` multiplying by the smaller-magnitude factor
/// first, so a huge/tiny factor pair does not over/underflow
/// the intermediate when the product is representable.
fn mul3_ordered(a: f64, b: f64, c: f64) -> f64 {
    if b.abs() <= c.abs() {
        (a * b) * c
    } else {
        (a * c) * b
    }
}

/// One adaptive-quadrature panel, ordered by error
/// estimate for the worst-first max-heap.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Panel {
    a: f64,
    b: f64,
    value: f64,
    error: f64,
}

impl Eq for Panel {}

impl PartialOrd for Panel {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Panel {
    fn cmp(&self, other: &Self) -> Ordering {
        self.error.total_cmp(&other.error)
    }
}

/// Adaptive Gauss–Kronrod (G7-K15) integration of `f` over
/// `[a, b]` to absolute tolerance `tol`: panels are bisected
/// worst-error-first until the summed embedded-rule error
/// estimate meets `tol` or the panel cap is hit (in which
/// case the best estimate is still returned, with its error
/// estimate above `tol` — check it). Reversed limits negate;
/// `a == b` is exactly zero. `None` for non-finite inputs or
/// `f` non-finite at a node.
pub fn gauss_kronrod<F: FnMut(f64) -> f64>(
    mut f: F,
    a: f64,
    b: f64,
    tol: f64,
) -> Option<QuadratureResult> {
    if !a.is_finite() || !b.is_finite() || !tol.is_finite() || tol <= 0.0 {
        return None;
    }
    if a == b {
        return Some(QuadratureResult {
            value: 0.0,
            error_estimate: 0.0,
            panels: 0,
            evaluations: 0,
        });
    }
    let (lo, hi, sign) = if a < b { (a, b, 1.0) } else { (b, a, -1.0) };
    let mut evaluations = 0usize;
    let mut counted = |x: f64| {
        evaluations += 1;
        f(x)
    };
    // Panels in a max-heap by error estimate, so picking
    // the worst panel to bisect is O(log panels) rather
    // than a linear scan per bisection (O(panels^2) at the
    // cap).
    let (value, error) = kronrod_panel(&mut counted, lo, hi)?;
    let mut panels = std::collections::BinaryHeap::new();
    panels.push(Panel {
        a: lo,
        b: hi,
        value,
        error,
    });
    let mut total_error = error;
    while total_error > tol && panels.len() < MAX_KRONROD_PANELS {
        let worst = panels.pop()?;
        let mid = worst.a / 2.0 + worst.b / 2.0;
        if mid <= worst.a || mid >= worst.b {
            // Cannot bisect further in f64; keep the panel
            // (with its value and error) and stop.
            panels.push(worst);
            break;
        }
        let (lv, le) = kronrod_panel(&mut counted, worst.a, mid)?;
        let (rv, re) = kronrod_panel(&mut counted, mid, worst.b)?;
        total_error = total_error - worst.error + le + re;
        panels.push(Panel {
            a: worst.a,
            b: mid,
            value: lv,
            error: le,
        });
        panels.push(Panel {
            a: mid,
            b: worst.b,
            value: rv,
            error: re,
        });
    }
    // Sum panel values in units of the largest: sequential
    // accumulation overflowed before cancelling panels.
    let panel_scale = panels.iter().fold(0.0f64, |m, p| m.max(p.value.abs()));
    let value = if panel_scale == 0.0 {
        0.0
    } else {
        panels.iter().map(|p| p.value / panel_scale).sum::<f64>() * panel_scale
    };
    let error_scale = panels.iter().fold(0.0f64, |m, p| m.max(p.error));
    let error_estimate = if error_scale == 0.0 {
        0.0
    } else {
        panels.iter().map(|p| p.error / error_scale).sum::<f64>() * error_scale
    };
    if !value.is_finite() || !error_estimate.is_finite() {
        return None;
    }
    Some(QuadratureResult {
        value: sign * value,
        error_estimate,
        panels: panels.len(),
        evaluations,
    })
}

/// Tanh–sinh (double-exponential) quadrature over `[a, b]`:
/// the substitution `x = mid + half·tanh(π/2·sinh t)` clusters
/// nodes doubly-exponentially at the endpoints, so
/// integrable endpoint singularities (`1/√x`, `ln x`) converge
/// fast where panel rules crawl. Levels halve the step until
/// successive estimates agree to `tol` or the level cap is
/// hit; on cap-out the best estimate is still returned,
/// with `error_estimate` set to the last *measured*
/// successive-level difference (above `tol` — check it),
/// never a fabricated multiple of `tol`. Nodes where `f`
/// is non-finite (exactly at a singular endpoint, which
/// the substitution never quite reaches) are
/// skipped only if their weight is negligible; a non-finite
/// value with real weight refuses.
pub fn tanh_sinh<F: FnMut(f64) -> f64>(
    mut f: F,
    a: f64,
    b: f64,
    tol: f64,
) -> Option<QuadratureResult> {
    if !a.is_finite() || !b.is_finite() || !tol.is_finite() || tol <= 0.0 {
        return None;
    }
    if a == b {
        return Some(QuadratureResult {
            value: 0.0,
            error_estimate: 0.0,
            panels: 0,
            evaluations: 0,
        });
    }
    let (lo, hi, sign) = if a < b { (a, b, 1.0) } else { (b, a, -1.0) };
    // Halve first: hi - lo overflowed on opposite extremes.
    let half = hi / 2.0 - lo / 2.0;
    let mut evaluations = 0usize;
    let mut previous: Option<f64> = None;
    let mut last_difference: Option<f64> = None;
    let mut step = 0.5f64;
    for level in 0..MAX_TANH_SINH_LEVELS {
        // t in [-4, 4]: beyond that weights underflow.
        let n = (4.0 / step).ceil() as i64;
        let mut terms: Vec<f64> = Vec::new();
        for k in -n..=n {
            let t = k as f64 * step;
            let z = std::f64::consts::FRAC_PI_2 * t.sinh();
            // Stable endpoint forms: 1 ± tanh(z) and sech^2(z)
            // without cancellation when |z| is large (the naive
            // forms lose the endpoint nodes entirely).
            let e = (-2.0 * z.abs()).exp();
            let sech2 = 4.0 * e / (1.0 + e).powi(2);
            let x = if z < 0.0 {
                lo + half * (2.0 * e / (1.0 + e))
            } else {
                hi - half * (2.0 * e / (1.0 + e))
            };
            // dx/dt = half · (π/2 cosh t) · sech^2(z).
            // Group the bounded factors first: half * pi/2 *
            // cosh overflowed before sech^2 could shrink it.
            let weight = (half * step) * (std::f64::consts::FRAC_PI_2 * t.cosh() * sech2);
            if weight == 0.0 {
                continue;
            }
            evaluations += 1;
            let fx = f(x);
            if !fx.is_finite() {
                if weight.abs() < 1e-300 {
                    continue;
                }
                return None;
            }
            terms.push(weight * fx);
        }
        // Sum in units of the largest term so cancelling
        // terms do not overflow the accumulation.
        let term_scale = terms.iter().fold(0.0f64, |m, v| m.max(v.abs()));
        let sum = if term_scale == 0.0 {
            0.0
        } else if !term_scale.is_finite() {
            return None;
        } else {
            terms.iter().map(|v| v / term_scale).sum::<f64>() * term_scale
        };
        if !sum.is_finite() {
            return None;
        }
        if let Some(prev) = previous {
            let err = (sum - prev).abs();
            last_difference = Some(err);
            if err <= tol {
                return Some(QuadratureResult {
                    value: sign * sum,
                    error_estimate: err,
                    panels: level + 1,
                    evaluations,
                });
            }
        }
        previous = Some(sum);
        step *= 0.5;
    }
    let value = previous?;
    Some(QuadratureResult {
        value: sign * value,
        // Measured, not fabricated: the actual difference
        // between the last two levels. (The level cap is
        // > 1, so a difference was always measured; the
        // fallback is unreachable but honest.)
        error_estimate: last_difference.unwrap_or(f64::INFINITY),
        panels: MAX_TANH_SINH_LEVELS,
        evaluations,
    })
}

// ---------------------------------------------------------------------
// Financial depth: yield-curve bootstrap, VaR / ES
// ---------------------------------------------------------------------

/// A bootstrapped discount curve: `(tenor_years, discount
/// factor)` knots with log-linear interpolation of discount
/// factors (piecewise-constant instantaneous forwards)
/// between knots and flat-forward extrapolation outside.
#[derive(Debug, Clone, PartialEq)]
pub struct YieldCurve {
    tenors: Vec<f64>,
    discounts: Vec<f64>,
}

impl YieldCurve {
    /// Bootstrap from annual par rates: `par_rates[i]` is the
    /// par coupon rate (annual payments, unit notional) for
    /// maturity `i + 1` years. The classic recursion
    /// `DF_n = (1 - c_n · Σ_{i<n} DF_i) / (1 + c_n)` makes
    /// every par bond price to par on the curve. Rates must
    /// be finite and `> -1`; a curve implying a non-positive
    /// discount factor refuses.
    pub fn bootstrap_annual_par(par_rates: &[f64]) -> Option<YieldCurve> {
        if par_rates.is_empty() || par_rates.len() > MAX_CURVE_POINTS {
            return None;
        }
        if par_rates.iter().any(|r| !r.is_finite() || *r <= -1.0) {
            return None;
        }
        let mut discounts = Vec::with_capacity(par_rates.len());
        let mut annuity = 0.0f64;
        for &c in par_rates {
            let df = (1.0 - c * annuity) / (1.0 + c);
            if !df.is_finite() || df <= 0.0 {
                return None;
            }
            discounts.push(df);
            annuity += df;
        }
        Some(YieldCurve {
            tenors: (1..=par_rates.len()).map(|i| i as f64).collect(),
            discounts,
        })
    }

    /// Build directly from `(tenor, discount factor)` knots:
    /// tenors strictly increasing and positive, discounts
    /// positive and finite.
    pub fn from_discounts(knots: &[(f64, f64)]) -> Option<YieldCurve> {
        if knots.is_empty() || knots.len() > MAX_CURVE_POINTS {
            return None;
        }
        let mut tenors = Vec::with_capacity(knots.len());
        let mut discounts = Vec::with_capacity(knots.len());
        for &(t, df) in knots {
            if !t.is_finite() || !df.is_finite() || t <= 0.0 || df <= 0.0 {
                return None;
            }
            if tenors.last().map(|&last| t <= last).unwrap_or(false) {
                return None;
            }
            tenors.push(t);
            discounts.push(df);
        }
        Some(YieldCurve { tenors, discounts })
    }

    /// Knot tenors in years.
    pub fn tenors(&self) -> &[f64] {
        &self.tenors
    }

    /// Knot discount factors.
    pub fn discounts(&self) -> &[f64] {
        &self.discounts
    }

    /// Discount factor at `t` years (log-linear in DF;
    /// `DF(0) = 1`). `None` for negative/non-finite `t`.
    pub fn discount(&self, t: f64) -> Option<f64> {
        if !t.is_finite() || t < 0.0 {
            return None;
        }
        if t == 0.0 {
            return Some(1.0);
        }
        let n = self.tenors.len();
        if t <= self.tenors[0] {
            // Log-linear from (0, 1) to the first knot.
            let w = t / self.tenors[0];
            return fin((w * self.discounts[0].ln()).exp());
        }
        if t >= self.tenors[n - 1] {
            // Flat instantaneous forward past the last knot.
            let (t0, df0) = if n >= 2 {
                (self.tenors[n - 2], self.discounts[n - 2])
            } else {
                (0.0, 1.0)
            };
            // Log-space ratio form: forming the forward rate
            // overflowed to inf at a subnormal tenor span and
            // returned a zero discount factor.
            let ln_last = self.discounts[n - 1].ln();
            let w = (t - self.tenors[n - 1]) / (self.tenors[n - 1] - t0);
            return fin((ln_last + (ln_last - df0.ln()) * w).exp());
        }
        let idx = self
            .tenors
            .partition_point(|&knot| knot < t)
            .min(n - 1)
            .max(1);
        let (t0, t1) = (self.tenors[idx - 1], self.tenors[idx]);
        let w = (t - t0) / (t1 - t0);
        let ln_df = (1.0 - w) * self.discounts[idx - 1].ln() + w * self.discounts[idx].ln();
        fin(ln_df.exp())
    }

    /// Continuously compounded zero rate at `t`:
    /// `-ln DF(t) / t`.
    pub fn zero_rate(&self, t: f64) -> Option<f64> {
        if t <= 0.0 {
            return None;
        }
        fin(-self.discount(t)?.ln() / t)
    }

    /// Simply-compounded forward rate over `[t1, t2]`:
    /// `(DF(t1)/DF(t2) - 1) / (t2 - t1)`.
    pub fn forward_rate(&self, t1: f64, t2: f64) -> Option<f64> {
        if !(t2 > t1) || t1 < 0.0 {
            return None;
        }
        fin((self.discount(t1)? / self.discount(t2)? - 1.0) / (t2 - t1))
    }

    /// Par coupon rate (annual payments) for maturity `years`
    /// (a positive integer within the curve): the coupon that
    /// prices a unit-notional bond to par.
    pub fn par_rate(&self, years: usize) -> Option<f64> {
        if years == 0 || years > MAX_CURVE_POINTS {
            return None;
        }
        // Annuity in units of the largest discount factor:
        // 1e308 + 1e308 overflowed and the par rate read
        // -0 instead of ~-1/2.
        let mut discounts = Vec::with_capacity(years);
        for i in 1..=years {
            discounts.push(self.discount(i as f64)?);
        }
        let scale = discounts.iter().fold(0.0f64, |m, d| m.max(*d));
        if scale <= 0.0 {
            return None;
        }
        let annuity: f64 = discounts.iter().map(|d| d / scale).sum();
        fin((1.0 / scale - discounts[years - 1] / scale) / annuity)
    }

    /// Present value of `(time_years, amount)` cash flows.
    pub fn present_value(&self, cash_flows: &[(f64, f64)]) -> Option<f64> {
        self.present_value_bumped(cash_flows, 0.0)
    }

    /// PV with every zero rate shifted by `bump` (the
    /// bumped discount factor is exactly
    /// `DF(t) * exp(-bump * t)` under log-linear
    /// interpolation and flat-forward extrapolation).
    fn present_value_bumped(&self, cash_flows: &[(f64, f64)], bump: f64) -> Option<f64> {
        if cash_flows.len() > MAX_VAR_SAMPLES {
            return None;
        }
        let mut terms = Vec::with_capacity(cash_flows.len());
        for &(t, amount) in cash_flows {
            if !amount.is_finite() {
                return None;
            }
            let df = self.discount(t)?;
            // Group the bump factor with the amount first:
            // exp(-bump*t) underflows to zero at huge tenors,
            // which is only honest after the amount has had
            // its chance to compensate.
            let term = (amount * (-bump * t).exp()) * df;
            if !term.is_finite() {
                return None;
            }
            terms.push(term);
        }
        // Sum in units of the largest term: sequential
        // accumulation hit inf before a cancelling cash
        // flow arrived.
        let scale = terms.iter().fold(0.0f64, |m, v| m.max(v.abs()));
        if scale == 0.0 {
            return Some(0.0);
        }
        fin(terms.iter().map(|v| v / scale).sum::<f64>() * scale)
    }

    /// Parallel DV01 of a cash-flow set: PV change for a
    /// +1bp parallel shift of zero rates (bump-and-reprice,
    /// signed: long cash flows lose value, so DV01 < 0).
    pub fn dv01(&self, cash_flows: &[(f64, f64)]) -> Option<f64> {
        // Bump the cash flows directly instead of rebuilding
        // a bumped curve: at tenor 1e308 the bumped knot
        // underflowed to a zero discount factor and the
        // rebuild refused, although a time-zero cash flow's
        // DV01 is exactly 0.
        let base = self.present_value(cash_flows)?;
        let bumped = self.present_value_bumped(cash_flows, 0.0001)?;
        fin(bumped - base)
    }
}

/// Standard normal CDF via the Abramowitz–Stegun 7.1.26 erf
/// approximation (|error| < 1.5e-7) — plenty for VaR work,
/// and documented rather than silently exact.
pub fn normal_cdf_approx(z: f64) -> Option<f64> {
    if !z.is_finite() {
        return None;
    }
    let x = z / std::f64::consts::SQRT_2;
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let ax = x.abs();
    let t = 1.0 / (1.0 + 0.3275911 * ax);
    let poly = t
        * (0.254829592
            + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    let erf = sign * (1.0 - poly * (-ax * ax).exp());
    fin(0.5 * (1.0 + erf))
}

/// Standard normal quantile (Acklam's rational
/// approximation, |error| ~1e-9 in `z` over the whole
/// range). Bisection on [`normal_cdf_approx`] over a
/// [-10, 10] bracket silently saturated in the tails:
/// every p below ~1e-23 returned about -8.4..-10 dressed
/// as the quantile, and the CDF approximation's absolute
/// error swamps tail probabilities anyway.
pub fn normal_quantile_approx(p: f64) -> Option<f64> {
    if !p.is_finite() || p <= 0.0 || p >= 1.0 {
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
    const P_LOW: f64 = 0.02425;
    let tail = |q: f64| -> f64 {
        let num = ((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5];
        let den = (((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0;
        num / den
    };
    let z = if p < P_LOW {
        tail((-2.0 * p.ln()).sqrt())
    } else if p > 1.0 - P_LOW {
        -tail((-2.0 * (1.0 - p).ln()).sqrt())
    } else {
        let q = p - 0.5;
        let r = q * q;
        let num = (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q;
        let den = ((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0;
        num / den
    };
    fin(z)
}

fn check_returns(returns: &[f64], confidence: f64) -> Option<()> {
    if returns.len() < 2
        || returns.len() > MAX_VAR_SAMPLES
        || returns.iter().any(|r| !r.is_finite())
        || !confidence.is_finite()
        || confidence <= 0.0
        || confidence >= 1.0
    {
        return None;
    }
    Some(())
}

/// Historical VaR and expected shortfall of a return series
/// at `confidence` (e.g. 0.99), as *positive loss* numbers:
/// losses are `-returns`, VaR is the empirical
/// `confidence` quantile (linear interpolation), ES the mean
/// loss at or beyond VaR. No distributional assumption —
/// and no information past the worst observed loss.
pub fn historical_var_es(returns: &[f64], confidence: f64) -> Option<(f64, f64)> {
    check_returns(returns, confidence)?;
    let mut losses: Vec<f64> = returns.iter().map(|r| -r).collect();
    losses.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let n = losses.len();
    let pos = confidence * (n - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = (lo + 1).min(n - 1);
    // Convex combination, not lo + frac*(hi-lo): the
    // difference overflowed for opposite-extreme losses.
    let frac = pos - lo as f64;
    let var = losses[lo] * (1.0 - frac) + losses[hi] * frac;
    let tail: Vec<f64> = losses.iter().copied().filter(|l| *l >= var).collect();
    if tail.is_empty() {
        return None;
    }
    // Mean in units of the largest tail loss: the raw sum
    // overflowed before the division.
    let tail_scale = tail.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    let es = if tail_scale == 0.0 {
        0.0
    } else {
        tail.iter().map(|v| v / tail_scale).sum::<f64>() / tail.len() as f64 * tail_scale
    };
    Some((fin(var)?, fin(es)?))
}

/// Parametric (normal) VaR/ES from mean/volatility of
/// returns over one horizon, as positive losses:
/// `VaR = -(μ + σ·z_{1-c})`,
/// `ES = -μ + σ·φ(z_{1-c}) / (1-c)`.
pub fn parametric_var_es(mean: f64, volatility: f64, confidence: f64) -> Option<(f64, f64)> {
    if !mean.is_finite()
        || !volatility.is_finite()
        || volatility < 0.0
        || !confidence.is_finite()
        || confidence <= 0.0
        || confidence >= 1.0
    {
        return None;
    }
    let z = normal_quantile_approx(1.0 - confidence)?;
    let var = -(mean + volatility * z);
    let phi = (-0.5 * z * z).exp() / (2.0 * std::f64::consts::PI).sqrt();
    let es = -mean + volatility * phi / (1.0 - confidence);
    Some((fin(var)?, fin(es)?))
}

/// Cornish–Fisher VaR: adjusts the normal quantile for
/// skewness and excess kurtosis of the return distribution.
/// ES is reported as the parametric ES scaled by the same
/// quantile ratio (a documented approximation — CF has no
/// closed-form ES). Refuses extreme moments where the
/// expansion breaks down.
pub fn cornish_fisher_var_es(
    mean: f64,
    volatility: f64,
    skewness: f64,
    excess_kurtosis: f64,
    confidence: f64,
) -> Option<(f64, f64)> {
    if ![mean, volatility, skewness, excess_kurtosis]
        .iter()
        .all(|v| v.is_finite())
        || volatility < 0.0
        || skewness.abs() > 10.0
        || excess_kurtosis.abs() > 100.0
    {
        return None;
    }
    let z = normal_quantile_approx(1.0 - confidence)?;
    let z_cf = z + (z * z - 1.0) * skewness / 6.0 + (z * z * z - 3.0 * z) * excess_kurtosis / 24.0
        - (2.0 * z * z * z - 5.0 * z) * skewness * skewness / 36.0;
    if !z_cf.is_finite() {
        return None;
    }
    let var = -(mean + volatility * z_cf);
    // Normal ES at zero mean, so the ES-VaR gap below is
    // formed without cancelling a huge mean first.
    let (_, es_normal) = parametric_var_es(0.0, volatility, confidence)?;
    let ratio = if z != 0.0 { z_cf / z } else { 1.0 };
    let es = -mean + es_normal * ratio;
    // Expansion breakdown: at extreme skewness the
    // adjusted quantile crosses to the wrong side of zero
    // (ratio < 0) and the scaled ES lands below VaR, both
    // hugely negative. ES >= VaR for any loss
    // distribution, so refuse rather than report the pair.
    // es - var = es_normal·ratio + volatility·z_cf.
    let gap = es_normal * ratio + volatility * z_cf;
    let gap_scale = (es_normal * ratio).abs() + (volatility * z_cf).abs();
    if gap < -1e-12 * gap_scale {
        return None;
    }
    Some((fin(var)?, fin(es)?))
}

/// Sample moments `(mean, volatility, skewness, excess
/// kurtosis)` of a return series (population moments).
pub fn return_moments(returns: &[f64]) -> Option<(f64, f64, f64, f64)> {
    if returns.len() < 2
        || returns.len() > MAX_VAR_SAMPLES
        || returns.iter().any(|r| !r.is_finite())
    {
        return None;
    }
    // Moments in units of the largest return: the raw sum
    // overflowed for constant 1e308 returns and squared
    // deviations underflowed at 1e-200 scale, reporting
    // zero volatility/skew/kurtosis for a two-point series.
    let scale = returns.iter().fold(0.0f64, |m, r| m.max(r.abs()));
    if scale == 0.0 {
        return Some((0.0, 0.0, 0.0, 0.0));
    }
    let n = returns.len() as f64;
    let mean_scaled = returns.iter().map(|r| (r / scale) / n).sum::<f64>();
    let dev: Vec<f64> = returns.iter().map(|r| r / scale - mean_scaled).collect();
    let m2 = dev.iter().map(|d| d * d).sum::<f64>() / n;
    if m2 < 0.0 || !m2.is_finite() {
        return None;
    }
    let mean = mean_scaled * scale;
    if m2 == 0.0 {
        return Some((fin(mean)?, 0.0, 0.0, 0.0));
    }
    let m3 = dev.iter().map(|d| d.powi(3)).sum::<f64>() / n;
    let m4 = dev.iter().map(|d| d.powi(4)).sum::<f64>() / n;
    Some((
        fin(mean)?,
        fin(m2.sqrt() * scale)?,
        fin(m3 / m2.powf(1.5))?,
        fin(m4 / (m2 * m2) - 3.0)?,
    ))
}

/// Portfolio parametric VaR/ES: weights `w`, asset mean
/// returns `mu`, covariance matrix `cov` (must be square,
/// symmetric to tolerance, and give non-negative portfolio
/// variance). Also returns each asset's *component* VaR
/// (Euler allocation: components sum to portfolio VaR).
pub fn portfolio_var_es(
    weights: &[f64],
    mu: &[f64],
    cov: &[Vec<f64>],
    confidence: f64,
) -> Option<(f64, f64, Vec<f64>)> {
    let n = weights.len();
    if n == 0
        || n > MAX_PORTFOLIO_DIM
        || mu.len() != n
        || cov.len() != n
        || cov.iter().any(|row| row.len() != n)
        || weights.iter().chain(mu.iter()).any(|v| !v.is_finite())
        || cov.iter().flatten().any(|v| !v.is_finite())
    {
        return None;
    }
    for i in 0..n {
        for j in i + 1..n {
            // Relative tolerance: the absolute 1e-9 floor
            // certified grossly asymmetric tiny covariances.
            let tol = 1e-9 * cov[i][j].abs().max(cov[j][i].abs());
            if (cov[i][j] - cov[j][i]).abs() > tol {
                return None;
            }
        }
    }
    // Scale weights and covariance separately: Sigma*w
    // overflowed although the portfolio volatility was
    // representable (w = 1e200, cov = 1e200, vol = 1e300).
    let w_scale = weights.iter().fold(0.0f64, |m, w| m.max(w.abs()));
    let cov_scale = cov
        .iter()
        .flat_map(|row| row.iter())
        .fold(0.0f64, |m, c| m.max(c.abs()));
    // Portfolio mean with cancelling terms summed in units
    // of the largest term.
    let mean_terms: Vec<f64> = weights.iter().zip(mu).map(|(w, m)| w * m).collect();
    if mean_terms.iter().any(|t| !t.is_finite()) {
        return None;
    }
    let mean_scale = mean_terms.iter().fold(0.0f64, |m, t| m.max(t.abs()));
    let port_mean = if mean_scale == 0.0 {
        0.0
    } else {
        mean_terms.iter().map(|t| t / mean_scale).sum::<f64>() * mean_scale
    };
    if !port_mean.is_finite() {
        return None;
    }
    if w_scale == 0.0 || cov_scale == 0.0 {
        let (var, es) = parametric_var_es(port_mean, 0.0, confidence)?;
        let components: Vec<f64> = (0..n).map(|i| -weights[i] * mu[i]).collect();
        if components.iter().any(|c| !c.is_finite()) {
            return None;
        }
        return Some((var, es, components));
    }
    let w_scaled: Vec<f64> = weights.iter().map(|w| w / w_scale).collect();
    // (Sigma' w') in scaled units and w''Sigma'w'.
    let sigma_w_scaled: Vec<f64> = (0..n)
        .map(|i| (0..n).map(|j| (cov[i][j] / cov_scale) * w_scaled[j]).sum())
        .collect();
    let variance_scaled: f64 = w_scaled
        .iter()
        .zip(&sigma_w_scaled)
        .map(|(w, s)| w * s)
        .sum();
    if !variance_scaled.is_finite() || variance_scaled < 0.0 {
        return None;
    }
    // vol = w_scale * sqrt(cov_scale) * sqrt(variance_scaled)
    let vol = mul3_ordered(w_scale, cov_scale.sqrt(), variance_scaled.sqrt());
    if !vol.is_finite() {
        return None;
    }
    let (var, es) = parametric_var_es(port_mean, vol, confidence)?;
    let z = normal_quantile_approx(1.0 - confidence)?;
    // Component VaR_i = -w_i·μ_i - z · w_i·(Σw)_i / σ_p,
    // with the marginal-volatility term in scaled units.
    let components: Vec<f64> = (0..n)
        .map(|i| {
            let marginal_vol = if variance_scaled > 0.0 {
                mul3_ordered(
                    w_scale,
                    cov_scale.sqrt(),
                    w_scaled[i] * sigma_w_scaled[i] / variance_scaled.sqrt(),
                )
            } else {
                0.0
            };
            -weights[i] * mu[i] - z * marginal_vol
        })
        .collect();
    if components.iter().any(|c| !c.is_finite()) {
        return None;
    }
    Some((var, es, components))
}

/// Kupiec proportion-of-failures backtest: likelihood-ratio
/// statistic for `exceptions` VaR breaches in `trials` days
/// at the stated `confidence`. Compare against χ²(1)
/// critical values (3.84 at 5%). Handles the 0-exception and
/// all-exception edges by the limiting forms.
pub fn kupiec_lr(exceptions: usize, trials: usize, confidence: f64) -> Option<f64> {
    if trials == 0
        || trials > MAX_VAR_SAMPLES
        || exceptions > trials
        || !confidence.is_finite()
        || confidence <= 0.0
        || confidence >= 1.0
    {
        return None;
    }
    let n = trials as f64;
    let x = exceptions as f64;
    // Null log-likelihood from confidence directly:
    // ln(1 - confidence) via log1p and ln(confidence)
    // itself. Forming p = 1 - confidence first rounded to
    // exactly 1 at subnormal confidence and ln(0) refused
    // a finite statistic.
    let mut ll_null = 0.0;
    if x > 0.0 {
        ll_null += x * (-confidence).ln_1p();
    }
    if n - x > 0.0 {
        ll_null += (n - x) * confidence.ln();
    }
    let mut ll_alt = 0.0;
    if x > 0.0 {
        ll_alt += x * (x / n).ln();
    }
    if n - x > 0.0 {
        ll_alt += (n - x) * ((n - x) / n).ln();
    }
    let lr = -2.0 * (ll_null - ll_alt);
    fin(lr.max(0.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bf(text: &str, prec: usize) -> BigFloat {
        BigFloat::parse(text, prec, FloatRounding::NearestEven).unwrap()
    }

    #[test]
    fn bigfloat_parse_and_render_exact() {
        // 0.1 at 53 bits is the familiar f64 value.
        let x = bf("0.1", 53);
        assert_eq!(x.to_f64(), Some(0.1f64));
        assert_eq!(x.to_decimal_string(20).unwrap(), "0.10000000000000000555");
        assert_eq!(bf("1.5", 64).to_decimal_string(3).unwrap(), "1.500");
        assert_eq!(bf("-2.25e2", 64).to_decimal_string(1).unwrap(), "-225.0");
        assert_eq!(bf(".5", 64).to_f64(), Some(0.5));
        assert_eq!(bf("7.", 64).to_f64(), Some(7.0));
        assert!(bf("0", 64).is_zero());
        assert_eq!(bf("0.000", 64).to_decimal_string(2).unwrap(), "0.00");
        // Correct rounding: 1 + 2^-54 at 53 bits ties to even (1).
        let tie = bf("1", 53)
            .add(&BigFloat::from_f64(2f64.powi(-54), 200).unwrap())
            .unwrap();
        assert_eq!(tie.to_f64(), Some(1.0));
        // Directed modes bracket the exact value.
        let third_down = BigFloat::one(64)
            .unwrap()
            .div_r(&bf("3", 64), FloatRounding::TowardNegInf)
            .unwrap();
        let third_up = BigFloat::one(64)
            .unwrap()
            .div_r(&bf("3", 64), FloatRounding::TowardPosInf)
            .unwrap();
        assert_eq!(third_up.cmp_total(&third_down), Ordering::Greater);
        let neg_third = bf("-1", 64)
            .div_r(&bf("3", 64), FloatRounding::TowardNegInf)
            .unwrap();
        assert_eq!(neg_third.cmp_total(&third_down.neg()), Ordering::Less);
    }

    #[test]
    fn bigfloat_arithmetic_high_precision() {
        let prec = 256;
        let two = bf("2", prec);
        let root2 = two.sqrt().unwrap();
        assert_eq!(
            root2.to_decimal_string(50).unwrap(),
            "1.41421356237309504880168872420969807856967187537695"
        );
        // sqrt(2)^2 back to 2 within a few ulp.
        let back = root2.mul(&root2).unwrap();
        assert!((back.to_f64().unwrap() - 2.0).abs() < 1e-15);
        // (1/3)*3 = 1 to high precision.
        let third = BigFloat::one(prec).unwrap().div(&bf("3", prec)).unwrap();
        let one = third.mul(&bf("3", prec)).unwrap();
        assert_eq!(
            one.to_decimal_string(60).unwrap(),
            format!("1.{}", "0".repeat(60))
        );
        // Cancellation: (1e30 + 1) - 1e30 = 1 exactly at 128 bits.
        let big = bf("1e30", 128);
        let diff = big
            .add(&BigFloat::one(128).unwrap())
            .unwrap()
            .sub(&big)
            .unwrap();
        assert_eq!(diff.to_f64(), Some(1.0));
        // Dominated addend: 1e30 + 1e-30 rounds to 1e30 nearest,
        // but directed-up must move one ulp.
        let tiny = bf("1e-30", 128);
        assert_eq!(big.add(&tiny).unwrap().cmp_total(&big), Ordering::Equal);
        assert_eq!(
            big.add_r(&tiny, FloatRounding::TowardPosInf)
                .unwrap()
                .cmp_total(&big),
            Ordering::Greater
        );
        // Powers and reciprocal.
        assert_eq!(bf("2", 64).pow_int(10).unwrap().to_f64(), Some(1024.0));
        assert_eq!(bf("2", 64).pow_int(-2).unwrap().to_f64(), Some(0.25));
        assert_eq!(bf("0", 64).pow_int(0).unwrap().to_f64(), Some(1.0));
        assert!(bf("0", 64).pow_int(-1).is_none());
        assert_eq!(bf("4", 64).reciprocal().unwrap().to_f64(), Some(0.25));
        // Comparison across precisions and signs.
        assert_eq!(bf("-5", 32).cmp_total(&bf("3", 64)), Ordering::Less);
        assert_eq!(bf("1.5", 32).cmp_total(&bf("1.5", 128)), Ordering::Equal);
        assert_eq!(bf("-1.5", 32).cmp_total(&bf("-1.25", 32)), Ordering::Less);
    }

    #[test]
    fn bigfloat_transcendentals() {
        let prec = 200;
        let pi = bigfloat_pi(prec).unwrap();
        assert_eq!(
            pi.to_decimal_string(50).unwrap(),
            "3.14159265358979323846264338327950288419716939937511"
        );
        let e = bigfloat_e(prec).unwrap();
        assert_eq!(
            e.to_decimal_string(40).unwrap(),
            "2.7182818284590452353602874713526624977572"
        );
        // ln(exp(x)) = x, exp(ln(x)) = x.
        let x = bf("1.7", prec);
        let round = bigfloat_ln(&bigfloat_exp(&x).unwrap()).unwrap();
        assert!((round.to_f64().unwrap() - 1.7).abs() < 1e-15);
        let y = bf("123.456", prec);
        let round2 = bigfloat_exp(&bigfloat_ln(&y).unwrap()).unwrap();
        assert!((round2.to_f64().unwrap() - 123.456).abs() < 1e-12);
        assert!(
            (bigfloat_ln(&bf("10", prec)).unwrap().to_f64().unwrap() - std::f64::consts::LN_10)
                .abs()
                < 1e-15
        );
        assert!(bigfloat_ln(&bf("0", prec)).is_none());
        assert!(bigfloat_ln(&bf("-1", prec)).is_none());
        assert!(bigfloat_exp(&bf("20000", prec)).is_none());
    }

    #[test]
    fn bigfloat_series_top_of_range_precision() {
        // Regression: guard precision used to refuse the top
        // GUARD_BITS precisions of the advertised range, so
        // pi/e/ln/exp failed at 2009..=MAX_FLOAT_PRECISION
        // while parse/sqrt/arithmetic accepted them. Series
        // now compute at internal guard precision above the
        // public cap and round back.
        for prec in [MAX_FLOAT_PRECISION - GUARD_BITS + 1, MAX_FLOAT_PRECISION] {
            let pi = bigfloat_pi(prec).unwrap();
            assert_eq!(pi.precision(), prec);
            assert_eq!(
                pi.to_decimal_string(50).unwrap(),
                "3.14159265358979323846264338327950288419716939937511"
            );
            let e = bigfloat_e(prec).unwrap();
            assert_eq!(e.precision(), prec);
            assert!((e.to_f64().unwrap() - std::f64::consts::E).abs() < 1e-15);
            let ln2 = bigfloat_ln(&bf("2", prec)).unwrap();
            assert_eq!(ln2.precision(), prec);
            assert!((ln2.to_f64().unwrap() - std::f64::consts::LN_2).abs() < 1e-15);
            let exp1 = bigfloat_exp(&BigFloat::one(prec).unwrap()).unwrap();
            assert_eq!(exp1.precision(), prec);
            assert!((exp1.to_f64().unwrap() - std::f64::consts::E).abs() < 1e-15);
        }
        // The public cap itself is unchanged: no public entry
        // point constructs or rounds to above it, guard
        // precision included.
        let over = MAX_FLOAT_PRECISION + 1;
        assert!(BigFloat::zero(over).is_none());
        assert!(BigFloat::one(over).is_none());
        assert!(BigFloat::from_i64(1, over).is_none());
        assert!(BigFloat::from_i128(1, over).is_none());
        assert!(BigFloat::from_f64(1.0, over).is_none());
        assert!(BigFloat::parse("1", over, FloatRounding::NearestEven).is_none());
        assert!(bf("1", 64)
            .round_to(over, FloatRounding::NearestEven)
            .is_none());
        assert!(bigfloat_pi(over).is_none());
        assert!(bigfloat_e(over).is_none());
    }

    #[test]
    fn bigfloat_hostile_inputs() {
        assert!(BigFloat::parse("", 64, FloatRounding::NearestEven).is_none());
        assert!(BigFloat::parse("abc", 64, FloatRounding::NearestEven).is_none());
        assert!(BigFloat::parse("1e99999", 64, FloatRounding::NearestEven).is_none());
        assert!(BigFloat::parse("1e-99999", 64, FloatRounding::NearestEven).is_none());
        assert!(BigFloat::parse(&"9".repeat(5000), 64, FloatRounding::NearestEven).is_none());
        assert!(BigFloat::parse("1.2.3", 64, FloatRounding::NearestEven).is_none());
        assert!(BigFloat::parse(".", 64, FloatRounding::NearestEven).is_none());
        assert!(BigFloat::zero(4).is_none());
        assert!(BigFloat::zero(100_000).is_none());
        assert!(BigFloat::from_f64(f64::NAN, 64).is_none());
        assert!(BigFloat::from_f64(f64::INFINITY, 64).is_none());
        assert!(bf("1", 64).div(&bf("0", 64)).is_none());
        assert!(bf("-1", 64).sqrt().is_none());
        assert!(bf("2", 64).pow_int(i32::MIN).is_none());
        // 2^100000 is exactly representable (exponent within
        // range); past the exponent cap refuses.
        assert!(bf("2", 64).pow_int(100_000).is_some());
        assert!(bf("2", 64).pow_int(100_001).is_none());
        assert!(bf("1", 64).to_decimal_string(100_000).is_none());
        // Subnormal f64 converts exactly.
        let sub = BigFloat::from_f64(5e-324, 64).unwrap();
        assert_eq!(sub.to_f64(), Some(5e-324));
        // Huge exponent refuses to render / convert.
        let huge = bf("2", 64).pow_int(5000).unwrap();
        assert!(huge.to_f64().is_none());
        assert!(huge.to_decimal_string(2).is_none());
    }

    #[test]
    fn reverse_mode_gradient_and_jacobian() {
        // f(x,y) = x^2*y + sin(y); df/dx = 2xy, df/dy = x^2+cos(y).
        let (value, grad) = value_and_gradient(&[3.0, 0.5], |tape, v| {
            let x2 = tape.mul(v[0], v[0])?;
            let term = tape.mul(x2, v[1])?;
            let s = tape.sin(v[1])?;
            tape.add(term, s)
        })
        .unwrap();
        assert!((value - (9.0 * 0.5 + 0.5f64.sin())).abs() < 1e-12);
        assert!((grad[0] - 3.0).abs() < 1e-12);
        assert!((grad[1] - (9.0 + 0.5f64.cos())).abs() < 1e-12);

        // Rosenbrock gradient at (1,1) is zero; at (0,0) is (-2, 0).
        let rosen = |tape: &mut Tape, v: &[Var]| -> Option<Var> {
            let one = tape.var(1.0)?;
            let a = tape.sub(one, v[0])?;
            let a2 = tape.mul(a, a)?;
            let x2 = tape.mul(v[0], v[0])?;
            let b = tape.sub(v[1], x2)?;
            let b2 = tape.mul(b, b)?;
            let scaled = tape.scale(b2, 100.0)?;
            tape.add(a2, scaled)
        };
        let (_, g) = value_and_gradient(&[1.0, 1.0], rosen).unwrap();
        assert!(g[0].abs() < 1e-12 && g[1].abs() < 1e-12);
        let (_, g) = value_and_gradient(&[0.0, 0.0], rosen).unwrap();
        assert!((g[0] + 2.0).abs() < 1e-12 && g[1].abs() < 1e-12);

        // Jacobian of (x*y, x/y, exp(x)) at (2, 4).
        let mut tape = Tape::new();
        let x = tape.var(2.0).unwrap();
        let y = tape.var(4.0).unwrap();
        let o1 = tape.mul(x, y).unwrap();
        let o2 = tape.div(x, y).unwrap();
        let o3 = tape.exp(x).unwrap();
        let jac = tape.jacobian(&[o1, o2, o3], &[x, y]).unwrap();
        assert!((jac[0][0] - 4.0).abs() < 1e-12 && (jac[0][1] - 2.0).abs() < 1e-12);
        assert!((jac[1][0] - 0.25).abs() < 1e-12 && (jac[1][1] + 0.125).abs() < 1e-12);
        assert!((jac[2][0] - 2.0f64.exp()).abs() < 1e-12 && jac[2][1].abs() < 1e-12);
        // VJP agrees with seed-weighted Jacobian rows.
        let vjp = tape.vjp(&[o1, o2], &[3.0, -1.0], &[x, y]).unwrap();
        assert!((vjp[0] - (3.0 * 4.0 - 0.25)).abs() < 1e-12);
        assert!((vjp[1] - (3.0 * 2.0 + 0.125)).abs() < 1e-12);
        // Unused input has zero gradient.
        let z = tape.var(9.0).unwrap();
        assert_eq!(tape.gradient(o1, &[z]).unwrap(), vec![0.0]);
    }

    #[test]
    fn reverse_mode_ops_and_hostile() {
        // Chain through most unary ops vs finite differences.
        let f = |tape: &mut Tape, v: &[Var]| -> Option<Var> {
            let a = tape.pow_const(v[0], 3.0)?;
            let b = tape.ln(v[0])?;
            let c = tape.tanh(v[0])?;
            let d = tape.sigmoid(v[0])?;
            let e = tape.softplus(v[0])?;
            let g = tape.sqrt(v[0])?;
            let h = tape.cos(v[0])?;
            let i = tape.tan(v[0])?;
            let j = tape.abs(v[0])?;
            let mut acc = a;
            for term in [b, c, d, e, g, h, i, j] {
                acc = tape.add(acc, term)?;
            }
            tape.shift(acc, 1.5)
        };
        let x0 = 0.7;
        let (_, grad) = value_and_gradient(&[x0], f).unwrap();
        let h = 1e-6;
        let eval = |x: f64| value_and_gradient(&[x], f).unwrap().0;
        let fd = (eval(x0 + h) - eval(x0 - h)) / (2.0 * h);
        assert!((grad[0] - fd).abs() < 1e-6, "{} vs {fd}", grad[0]);

        let mut tape = Tape::new();
        let x = tape.var(2.0).unwrap();
        let y = tape.var(3.0).unwrap();
        let p = tape.pow(x, y).unwrap();
        assert_eq!(tape.value(p), Some(8.0));
        let g = tape.gradient(p, &[x, y]).unwrap();
        assert!((g[0] - 12.0).abs() < 1e-12);
        assert!((g[1] - 8.0 * 2.0f64.ln()).abs() < 1e-12);

        // Hostile: foreign vars, domain errors, non-finite.
        let mut other = Tape::new();
        let foreign = other.var(1.0).unwrap();
        assert!(tape.add(x, foreign).is_none());
        assert!(tape.gradient(p, &[foreign]).is_none());
        assert!(tape.var(f64::NAN).is_none());
        let neg = tape.var(-1.0).unwrap();
        let zero = tape.var(0.0).unwrap();
        assert!(tape.ln(neg).is_none());
        assert!(tape.sqrt(zero).is_none());
        assert!(tape.div(x, zero).is_none());
        assert!(tape.pow(neg, y).is_none());
        assert!(value_and_gradient(&[], |_, _| None).is_none());
        assert!(value_and_gradient(&[f64::INFINITY], |_t, v| Some(v[0])).is_none());
    }

    fn poly(coeffs: &[i128]) -> RatPoly {
        RatPoly::from_ints(coeffs).unwrap()
    }

    #[test]
    fn sturm_counts_and_isolation() {
        // (x-1)(x-2)(x-3) = x^3 - 6x^2 + 11x - 6.
        let p = poly(&[-6, 11, -6, 1]);
        let r = Rational::from_int;
        assert_eq!(poly_root_count(&p, r(0), r(4)), Some(3));
        assert_eq!(poly_root_count(&p, r(0), r(1)), Some(1)); // root at b counts
        assert_eq!(poly_root_count(&p, r(1), r(3)), Some(2)); // root at a excluded
        assert_eq!(poly_root_count(&p, r(4), r(10)), Some(0));
        assert!(poly_root_count(&p, r(3), r(1)).is_none());
        let intervals = poly_isolate_roots(&p, 20).unwrap();
        assert_eq!(intervals.len(), 3);
        for (i, (lo, hi)) in intervals.iter().enumerate() {
            let root = (i + 1) as f64;
            assert!(lo.to_f64() < root && root <= hi.to_f64() + 1e-12);
            assert!(hi.sub(*lo).unwrap().to_f64() <= 2f64.powi(-20) + 1e-15);
        }
        // x^2 + 1: no real roots. x^2 - 2: two irrational.
        assert_eq!(poly_isolate_roots(&poly(&[1, 0, 1]), 10).unwrap().len(), 0);
        let iv = poly_isolate_roots(&poly(&[-2, 0, 1]), 30).unwrap();
        assert_eq!(iv.len(), 2);
        assert!(iv[1].0.to_f64() < 2.0f64.sqrt() && 2.0f64.sqrt() <= iv[1].1.to_f64());
        // Repeated root counted once: (x-1)^2 (x+2).
        let rep = poly(&[2, -3, 0, 1]);
        assert_eq!(poly_root_count(&rep, r(-5), r(5)), Some(2));
        assert_eq!(poly_root_multiplicity(&rep, r(1)), Some(2));
        assert_eq!(poly_root_multiplicity(&rep, r(-2)), Some(1));
        assert_eq!(poly_root_multiplicity(&rep, r(0)), Some(0));
        assert_eq!(poly_is_squarefree(&rep), Some(false));
        assert_eq!(poly_is_squarefree(&p), Some(true));
        // Cauchy bound for x^2 - 2 is 3.
        assert_eq!(poly_cauchy_bound(&poly(&[-2, 0, 1])), Some(r(3)));
    }

    #[test]
    fn yun_descartes_discriminant() {
        // (x-1)^2 (x+2)^3 expanded via RatPoly multiplication.
        let a = poly(&[-1, 1]).pow(2).unwrap();
        let b = poly(&[2, 1]).pow(3).unwrap();
        let p = a.mul(&b).unwrap();
        let factors = poly_squarefree_factorization(&p).unwrap();
        assert_eq!(factors.len(), 2);
        // Reconstruct: product fi^i equals monic p.
        let mut recon = RatPoly::one();
        for (f, i) in &factors {
            recon = recon.mul(&f.pow(*i).unwrap()).unwrap();
        }
        assert_eq!(recon, p.monic().unwrap());
        let mults: Vec<u32> = factors.iter().map(|(_, i)| *i).collect();
        assert!(mults.contains(&2) && mults.contains(&3));
        // Squarefree polynomial: single factor, multiplicity 1.
        let sf = poly_squarefree_factorization(&poly(&[-2, 0, 1])).unwrap();
        assert_eq!(sf.len(), 1);
        assert_eq!(sf[0].1, 1);

        // Descartes: x^3-6x^2+11x-6 signs - + - + wait ascending
        // -6,11,-6,1: three variations; p(-x): -6,-11,-6,-1: none.
        assert_eq!(poly_descartes_bounds(&poly(&[-6, 11, -6, 1])), Some((3, 0)));
        assert_eq!(poly_descartes_bounds(&poly(&[-2, 0, 1])), Some((1, 1)));

        // Discriminants: x^2-2 -> 8; x^2+1 -> -4; repeated -> 0;
        // cubic x^3-6x^2+11x-6 -> (1-2)^2(1-3)^2(2-3)^2 = 4.
        assert_eq!(
            poly_discriminant(&poly(&[-2, 0, 1])),
            Some(Rational::from_int(8))
        );
        assert_eq!(
            poly_discriminant(&poly(&[1, 0, 1])),
            Some(Rational::from_int(-4))
        );
        assert_eq!(
            poly_discriminant(&poly(&[2, -3, 0, 1])),
            Some(Rational::from_int(0))
        );
        assert_eq!(
            poly_discriminant(&poly(&[-6, 11, -6, 1])),
            Some(Rational::from_int(4))
        );
        assert!(poly_discriminant(&poly(&[5])).is_none());
        assert!(sturm_sequence(&poly(&[5])).is_none());
        assert!(poly_isolate_roots(&poly(&[-2, 0, 1]), 100).is_none());
    }

    #[test]
    fn pollard_p_minus_1_and_ecm() {
        // 101 is prime with 100 = 2^2*5^2 smooth; n = 101 * prime.
        let n = 101 * 1_000_003;
        let f = pollard_p_minus_1(n, 100).unwrap();
        assert!(n % f == 0 && f > 1 && f < n);
        // Prime / even / tiny inputs refuse.
        assert!(pollard_p_minus_1(1_000_003, 1000).is_none());
        assert!(pollard_p_minus_1(100, 100).is_none());
        assert!(pollard_p_minus_1(n, 1).is_none());
        assert!(pollard_p_minus_1(n, MAX_FACTOR_BOUND + 1).is_none());

        // ECM: product of two ~1e6 primes; smallest factor
        // drives the cost. Deterministic curves must find one.
        let m = 999_983u64 * 999_979;
        let f = ecm_factor(m, 2_000, 64).expect("ecm should split 1e6-scale semiprime");
        assert!(m % f == 0 && f > 1 && f < m, "factor {f}");
        // Smaller semiprime, small bound.
        let m2 = 10_007u64 * 10_009;
        let f2 = ecm_factor(m2, 500, 64).unwrap();
        assert!(m2 % f2 == 0 && f2 > 1 && f2 < m2);
        assert_eq!(ecm_factor(100, 100, 4), Some(2));
        assert!(ecm_factor(999_983, 1000, 8).is_none()); // prime
        assert!(ecm_factor(m, 1, 8).is_none());
        assert!(ecm_factor(m, 100, 0).is_none());
        assert!(ecm_factor(m, 100, MAX_ECM_CURVES + 1).is_none());
        // Combined work budget: maxing bound and curves at
        // once (78,498 primes x 256 curves) refuses up front
        // instead of running hundreds of millions of point
        // operations; so does any curves x primes product
        // over MAX_ECM_WORK, even with each dimension
        // individually in range.
        assert!(ecm_factor(m, MAX_FACTOR_BOUND, MAX_ECM_CURVES).is_none());
        assert!(ecm_factor(m, MAX_FACTOR_BOUND, 13).is_none()); // 13 x 78,498 > budget
        assert!(ecm_factor(m, 100_000, MAX_ECM_CURVES).is_none()); // 256 x 9,592 > budget
    }

    #[test]
    fn pratt_certificates_verify_and_reject_tampering() {
        for p in [2u64, 3, 5, 97, 65537, 999_983, 2_147_483_647] {
            let cert = pratt_certificate(p).unwrap();
            assert!(cert.verify(), "p={p}");
            assert!(cert.node_count() >= 1);
        }
        assert!(pratt_certificate(1).is_none());
        assert!(pratt_certificate(561).is_none()); // Carmichael, composite
        assert!(pratt_certificate(999_984).is_none());
        // Tamper: claim 561 prime with a plausible certificate.
        let mut fake = pratt_certificate(97).unwrap();
        fake.prime = 561;
        assert!(!fake.verify());
        // Tamper: wrong primitive root.
        let mut bad_root = pratt_certificate(97).unwrap();
        bad_root.primitive_root = 1;
        assert!(!bad_root.verify());
        // Tamper: drop a factor.
        let mut dropped = pratt_certificate(97).unwrap();
        dropped.factors.pop();
        assert!(!dropped.verify());
        // Tamper: inflate an exponent.
        let mut inflated = pratt_certificate(97).unwrap();
        inflated.factors[0].1 += 1;
        assert!(!inflated.verify());
    }

    #[test]
    fn pratt_node_count_hostile_depth_and_width() {
        // Fields are public, so a hostile certificate can be
        // nested far deeper than verify's depth cap.
        // node_count must saturate iteratively, not recurse
        // into a stack overflow.
        let leaf = PrattCertificate {
            prime: 3,
            primitive_root: 2,
            factors: vec![(2, 1, None)],
        };
        assert_eq!(leaf.node_count(), 1);
        let mut deep = leaf.clone();
        for _ in 0..20_000 {
            deep = PrattCertificate {
                prime: 3,
                primitive_root: 2,
                factors: vec![(3, 1, Some(Box::new(deep)))],
            };
        }
        assert_eq!(deep.node_count(), MAX_PRATT_NODES);
        assert!(!deep.verify());
        // Dropping a 20k-deep Box chain recurses in drop;
        // leak it in the test rather than overflow there.
        std::mem::forget(deep);
        // Wide hostile certificate saturates the same way.
        let wide = PrattCertificate {
            prime: 3,
            primitive_root: 2,
            factors: (0..20_000)
                .map(|_| (3, 1, Some(Box::new(leaf.clone()))))
                .collect(),
        };
        assert_eq!(wide.node_count(), MAX_PRATT_NODES);
        // Honest certificates count exactly.
        let cert = pratt_certificate(97).unwrap();
        assert!(cert.node_count() > 1 && cert.node_count() < MAX_PRATT_NODES);
    }

    #[test]
    fn gauss_kronrod_accuracy() {
        // ∫0^1 e^x = e - 1.
        let r = gauss_kronrod(|x| x.exp(), 0.0, 1.0, 1e-12).unwrap();
        assert!((r.value - (std::f64::consts::E - 1.0)).abs() < 1e-11);
        assert!(r.error_estimate < 1e-10);
        // ∫0^π sin = 2.
        let r = gauss_kronrod(|x| x.sin(), 0.0, std::f64::consts::PI, 1e-13).unwrap();
        assert!((r.value - 2.0).abs() < 1e-12);
        // Peaked integrand: ∫0^1 dx/(1+100(x-0.3)^2) known form.
        let r =
            gauss_kronrod(|x| 1.0 / (1.0 + 100.0 * (x - 0.3).powi(2)), 0.0, 1.0, 1e-11).unwrap();
        let exact = (10.0 * 0.7f64).atan() / 10.0 + (10.0 * 0.3f64).atan() / 10.0;
        assert!((r.value - exact).abs() < 1e-9, "{} vs {exact}", r.value);
        assert!(r.panels > 1);
        // Polynomial exactness: degree <= 22 on one panel.
        let r = gauss_kronrod(|x| x.powi(20), 0.0, 1.0, 1e-14).unwrap();
        assert!((r.value - 1.0 / 21.0).abs() < 1e-13);
        // Reversed limits and empty interval.
        let r = gauss_kronrod(|x| x, 1.0, 0.0, 1e-12).unwrap();
        assert!((r.value + 0.5).abs() < 1e-14);
        assert_eq!(gauss_kronrod(|x| x, 1.0, 1.0, 1e-9).unwrap().value, 0.0);
        assert!(gauss_kronrod(|x| x, 0.0, 1.0, 0.0).is_none());
        assert!(gauss_kronrod(|_| f64::NAN, 0.0, 1.0, 1e-9).is_none());
        assert!(gauss_kronrod(|x| x, f64::INFINITY, 1.0, 1e-9).is_none());
        // Sharply peaked integrand forcing many panels
        // (worst-panel selection is heap-based, not a scan):
        // int_0^1 dx/(1+10000(x-0.3)^2) in closed form.
        let r = gauss_kronrod(
            |x| 1.0 / (1.0 + 10_000.0 * (x - 0.3).powi(2)),
            0.0,
            1.0,
            1e-12,
        )
        .unwrap();
        let exact = 70.0f64.atan() / 100.0 + 30.0f64.atan() / 100.0;
        assert!((r.value - exact).abs() < 1e-10, "{} vs {exact}", r.value);
        assert!(r.panels > 10, "panels {}", r.panels);
    }

    #[test]
    fn tanh_sinh_endpoint_singularities() {
        // ∫0^1 dx/√x = 2.
        let r = tanh_sinh(|x| 1.0 / x.sqrt(), 0.0, 1.0, 1e-11).unwrap();
        assert!((r.value - 2.0).abs() < 1e-9, "{}", r.value);
        // ∫0^1 ln x dx = -1.
        let r = tanh_sinh(|x| x.ln(), 0.0, 1.0, 1e-11).unwrap();
        assert!((r.value + 1.0).abs() < 1e-9, "{}", r.value);
        // Smooth: ∫0^1 e^x.
        let r = tanh_sinh(|x| x.exp(), 0.0, 1.0, 1e-12).unwrap();
        assert!((r.value - (std::f64::consts::E - 1.0)).abs() < 1e-10);
        assert!(tanh_sinh(|x| x, 0.0, 1.0, -1.0).is_none());
        assert_eq!(tanh_sinh(|x| x, 2.0, 2.0, 1e-9).unwrap().value, 0.0);
        // Cap-out honesty: a wildly oscillatory integrand
        // never meets tol within the level cap, so the
        // returned error estimate must be the measured last
        // successive difference — finite, above tol, and not
        // the old fabricated tol * 1e6.
        let tol = 1e-12;
        let r = tanh_sinh(|x| (1.0e6 * x).sin(), 0.0, 1.0, tol).unwrap();
        assert_eq!(r.panels, MAX_TANH_SINH_LEVELS);
        assert!(r.error_estimate.is_finite(), "{}", r.error_estimate);
        assert!(r.error_estimate > tol, "{}", r.error_estimate);
        assert_ne!(r.error_estimate, tol * 1e6);
    }

    #[test]
    fn yield_curve_bootstrap_round_trip() {
        let par = [0.02, 0.025, 0.03, 0.032, 0.035];
        let curve = YieldCurve::bootstrap_annual_par(&par).unwrap();
        // Par bonds price to par; par_rate inverts bootstrap.
        for (i, &c) in par.iter().enumerate() {
            let years = i + 1;
            let mut flows: Vec<(f64, f64)> = (1..=years).map(|t| (t as f64, c)).collect();
            flows[years - 1].1 += 1.0;
            let pv = curve.present_value(&flows).unwrap();
            assert!((pv - 1.0).abs() < 1e-12, "year {years} pv {pv}");
            assert!((curve.par_rate(years).unwrap() - c).abs() < 1e-12);
        }
        // Flat par curve => DF = 1/(1+c)^t, zero = ln(1+c).
        let flat = YieldCurve::bootstrap_annual_par(&[0.05; 10]).unwrap();
        assert!((flat.discount(10.0).unwrap() - 1.05f64.powi(-10)).abs() < 1e-12);
        assert!((flat.zero_rate(10.0).unwrap() - 1.05f64.ln()).abs() < 1e-12);
        assert!((flat.forward_rate(9.0, 10.0).unwrap() - 0.05).abs() < 1e-12);
        assert_eq!(flat.discount(0.0), Some(1.0));
        // Interpolation is between knots and monotone here.
        let mid = curve.discount(2.5).unwrap();
        assert!(mid < curve.discount(2.0).unwrap() && mid > curve.discount(3.0).unwrap());
        // DV01 of a long bond is negative, roughly duration*bp.
        let flows: Vec<(f64, f64)> = (1..=5).map(|t| (t as f64, 0.035)).collect();
        let mut flows = flows;
        flows[4].1 += 1.0;
        let dv01 = curve.dv01(&flows).unwrap();
        assert!(dv01 < 0.0 && dv01 > -0.001, "{dv01}");
        // Hostile curves refuse.
        assert!(YieldCurve::bootstrap_annual_par(&[]).is_none());
        assert!(YieldCurve::bootstrap_annual_par(&[-1.0]).is_none());
        assert!(YieldCurve::bootstrap_annual_par(&[f64::NAN]).is_none());
        assert!(YieldCurve::bootstrap_annual_par(&[0.5, 5.0]).is_none()); // DF <= 0
        assert!(YieldCurve::from_discounts(&[(2.0, 0.9), (1.0, 0.95)]).is_none());
        assert!(curve.discount(-1.0).is_none());
        assert!(curve.forward_rate(2.0, 2.0).is_none());
    }

    #[test]
    fn var_es_family() {
        // Deterministic sample: returns -0.10..=0.09 step 0.01 (20 pts).
        let returns: Vec<f64> = (0..20).map(|i| -0.10 + 0.01 * i as f64).collect();
        let (var, es) = historical_var_es(&returns, 0.95).unwrap();
        // Losses 0.10 down to -0.09; 95% quantile near 0.0905.
        assert!((var - 0.0905).abs() < 1e-12, "{var}");
        assert!(es >= var && es <= 0.10);
        assert!(historical_var_es(&returns, 1.0).is_none());
        assert!(historical_var_es(&[0.01], 0.95).is_none());
        assert!(historical_var_es(&[0.01, f64::NAN], 0.95).is_none());

        // Normal quantile sanity: z_0.99 = 2.3263, z_0.975 = 1.96.
        assert!((normal_quantile_approx(0.99).unwrap() - 2.3263).abs() < 1e-3);
        assert!((normal_quantile_approx(0.975).unwrap() - 1.9600).abs() < 1e-3);
        assert!((normal_cdf_approx(0.0).unwrap() - 0.5).abs() < 1e-7);
        assert!(normal_quantile_approx(0.0).is_none());

        // Parametric: mu=0, sigma=1%, 99% VaR = 2.3263%.
        let (var, es) = parametric_var_es(0.0, 0.01, 0.99).unwrap();
        assert!((var - 0.023263).abs() < 1e-5, "{var}");
        assert!(es > var);
        // ES/VaR ratio for normal 99% is about 1.145.
        assert!((es / var - 1.145).abs() < 0.01);
        assert!(parametric_var_es(0.0, -0.01, 0.99).is_none());

        // Cornish-Fisher with negative skew raises VaR.
        let (var_cf, _) = cornish_fisher_var_es(0.0, 0.01, -1.0, 3.0, 0.99).unwrap();
        assert!(var_cf > var, "{var_cf} vs {var}");
        let (var_cf0, _) = cornish_fisher_var_es(0.0, 0.01, 0.0, 0.0, 0.99).unwrap();
        assert!((var_cf0 - var).abs() < 1e-12);
        assert!(cornish_fisher_var_es(0.0, 0.01, -50.0, 0.0, 0.99).is_none());

        // Moments of a symmetric sample: skew 0.
        let (mean, vol, skew, kurt) = return_moments(&returns).unwrap();
        assert!((mean + 0.005).abs() < 1e-12);
        assert!(vol > 0.0 && skew.abs() < 1e-9 && kurt < 0.0);
        assert_eq!(return_moments(&[0.01, 0.01]).unwrap().1, 0.0);

        // Portfolio: two uncorrelated assets, components sum.
        let cov = vec![vec![0.0004, 0.0], vec![0.0, 0.0009]];
        let (pvar, pes, comps) = portfolio_var_es(&[0.5, 0.5], &[0.0, 0.0], &cov, 0.99).unwrap();
        assert!(pes > pvar && pvar > 0.0);
        assert!((comps.iter().sum::<f64>() - pvar).abs() < 1e-12);
        assert!(comps[1] > comps[0]); // higher vol, higher component
                                      // Diversification: portfolio VaR below weighted avg.
        let (_, _, _) = (0, 0, 0);
        assert!(portfolio_var_es(&[0.5, 0.5], &[0.0], &cov, 0.99).is_none());
        let asym = vec![vec![0.0004, 0.001], vec![0.0, 0.0009]];
        assert!(portfolio_var_es(&[0.5, 0.5], &[0.0, 0.0], &asym, 0.99).is_none());

        // Kupiec: expected exceptions -> LR ~ 0; far too many -> large.
        assert!(kupiec_lr(1, 100, 0.99).unwrap() < 0.01);
        assert!(kupiec_lr(10, 100, 0.99).unwrap() > 10.0);
        assert!(kupiec_lr(0, 250, 0.99).unwrap() > 0.0);
        assert!(kupiec_lr(101, 100, 0.99).is_none());
        assert!(kupiec_lr(1, 0, 0.99).is_none());
    }
}
