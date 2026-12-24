//! Leap-12 depth: arbitrary-precision signed integers
//! (decimal/hex parse and format, add/sub/mul/divmod,
//! gcd/extended gcd/lcm, powers and modular powers/inverses,
//! exact factorial and binomial, integer square root, bit
//! operations, probable-prime testing and bounded prime
//! search), PDE finite differences (explicit and
//! Crank–Nicolson heat, explicit wave, upwind advection,
//! 2-D Laplace/Poisson by SOR, CFL/stability limits),
//! hidden Markov models (scaled forward/backward, posterior
//! state probabilities, expected transitions, log-space
//! Viterbi, Baum–Welch EM, seeded sampling), seeded global
//! optimisation (simulated annealing, differential
//! evolution, particle swarm, real-coded genetic algorithm
//! over box bounds), and time-series depth (ACF/PACF,
//! differencing, Yule–Walker and OLS autoregression with
//! forecasts and information criteria, Ljung–Box,
//! Holt–Winters additive seasonal smoothing, GARCH(1,1)
//! filtering/likelihood/forecasts, EWMA volatility, and
//! classical seasonal decomposition).
//! None of these duplicate Leap-2..11 (checked: no
//! arbitrary-precision integer, PDE, HMM, metaheuristic
//! optimiser, AR/GARCH/Holt–Winters code existed; the exact
//! rationals in `numeric` are i128-bounded, the Markov code
//! in `leap10` is fully observed, the optimisers in
//! `numeric`/`leap9` are local, and `applied` has only
//! single-lag autocorrelation plus simple/Holt smoothing).
//! The seeded `SplitMix64` from `leap8` and the chi-square
//! CDF from `analysis` are reused, not reimplemented.
//!
//! Everything is pure and deterministic: no clock, no OS
//! RNG, no I/O. Hostile inputs — non-finite floats,
//! oversized integers/grids/series, probabilities that do
//! not form stochastic rows, unstable PDE step sizes,
//! iteration/evaluation budgets that would do unbounded
//! work — are refused (`None`) instead of panicking; every
//! list result is bounded by the `MAX_*` constants below,
//! integer arithmetic is checked against the limb cap
//! before allocation, and every float-to-integer conversion
//! is range-checked in `f64` first (the Leap-9 #663
//! lesson). Honest limits: probable-prime testing uses the
//! first twelve prime bases, which is exact far beyond
//! 64-bit inputs but is not a primality proof for huge
//! ones; PDE schemes are first/second-order finite
//! differences on uniform grids, so accuracy is the
//! caller's grid choice; Baum–Welch finds a local optimum
//! of the likelihood; the global optimisers are seeded
//! heuristics with an evaluation budget, not certificates;
//! GARCH parameters are caller-supplied (filtering and
//! likelihood, not MLE fitting).

use crate::leap8::SplitMix64;
use std::cmp::Ordering;

/// Most 32-bit limbs in a [`BigInt`] (16,384 bits).
pub const MAX_BIGINT_LIMBS: usize = 512;
/// Most decimal digits accepted by [`BigInt::parse_decimal`].
pub const MAX_BIGINT_DIGITS: usize = 5_000;
/// Largest exponent accepted by [`BigInt::pow`].
pub const MAX_BIGINT_EXPONENT: u32 = 100_000;
/// Largest `n` for exact [`bigint_factorial`]/[`bigint_binomial`]
/// (the limb cap usually refuses far earlier).
pub const MAX_BIGINT_FACTORIAL_N: u32 = 10_000;
/// Most grid points in a 1-D PDE solve.
pub const MAX_PDE_POINTS: usize = 4_096;
/// Most time steps in a PDE solve.
pub const MAX_PDE_STEPS: usize = 200_000;
/// Largest side of a 2-D PDE grid.
pub const MAX_PDE_GRID_DIM: usize = 256;
/// Work budget for PDE/HMM solves, in elementary updates.
pub const MAX_LEAP12_WORK: u128 = 64_000_000;
/// Most hidden states in an [`Hmm`].
pub const MAX_HMM_STATES: usize = 64;
/// Most emission symbols in an [`Hmm`].
pub const MAX_HMM_SYMBOLS: usize = 1_024;
/// Longest observation sequence for HMM inference.
pub const MAX_HMM_OBSERVATIONS: usize = 100_000;
/// Most Baum–Welch EM iterations.
pub const MAX_HMM_EM_ITERATIONS: usize = 1_000;
/// Largest dimension for the global optimisers.
pub const MAX_GLOBAL_OPT_DIM: usize = 64;
/// Most objective evaluations in one global optimisation.
pub const MAX_GLOBAL_OPT_EVALUATIONS: usize = 200_000;
/// Longest time series handled.
pub const MAX_TS_LEN: usize = 100_000;
/// Largest ACF/PACF/Ljung–Box lag.
pub const MAX_TS_LAG: usize = 1_024;
/// Largest autoregression order.
pub const MAX_AR_ORDER: usize = 64;
/// Longest forecast horizon.
pub const MAX_FORECAST_HORIZON: usize = 10_000;
/// Largest seasonal period.
pub const MAX_SEASONAL_PERIOD: usize = 1_024;

fn fin(v: f64) -> Option<f64> {
    if v.is_finite() {
        Some(v)
    } else {
        None
    }
}

fn check_series(values: &[f64], min_len: usize) -> Option<()> {
    if values.len() < min_len || values.len() > MAX_TS_LEN || values.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    Some(())
}

/// Uniform in [0, 1) from the seeded generator (53 bits).
fn unit(rng: &mut SplitMix64) -> f64 {
    (rng.next_u64() >> 11) as f64 * (1.0 / 9_007_199_254_740_992.0)
}

/// Roughly standard-normal draw (Irwin–Hall, 12 uniforms):
/// bounded tails are a feature for proposals/mutations.
fn approx_normal(rng: &mut SplitMix64) -> f64 {
    (0..12).map(|_| unit(rng)).sum::<f64>() - 6.0
}

// ---------------------------------------------------------------------
// Arbitrary-precision signed integers
// ---------------------------------------------------------------------

/// Signed arbitrary-precision integer, sign-magnitude with
/// little-endian base-2^32 limbs, normalised (no leading
/// zero limbs; zero has sign 0 and no limbs). Every
/// operation that could exceed [`MAX_BIGINT_LIMBS`] limbs
/// refuses with `None` instead of allocating or wrapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BigInt {
    sign: i8,
    mag: Vec<u32>,
}

fn trim(mut mag: Vec<u32>) -> Vec<u32> {
    while mag.last() == Some(&0) {
        mag.pop();
    }
    mag
}

fn cmp_mag(a: &[u32], b: &[u32]) -> Ordering {
    if a.len() != b.len() {
        return a.len().cmp(&b.len());
    }
    for i in (0..a.len()).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    Ordering::Equal
}

fn add_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
    let (long, short) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    let mut out = Vec::with_capacity(long.len() + 1);
    let mut carry: u64 = 0;
    for i in 0..long.len() {
        let s = long[i] as u64 + short.get(i).copied().unwrap_or(0) as u64 + carry;
        out.push(s as u32);
        carry = s >> 32;
    }
    if carry != 0 {
        out.push(carry as u32);
    }
    trim(out)
}

/// `a - b` for magnitudes with `a >= b`.
fn sub_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow: i64 = 0;
    for i in 0..a.len() {
        let d = a[i] as i64 - b.get(i).copied().unwrap_or(0) as i64 - borrow;
        if d < 0 {
            out.push((d + (1i64 << 32)) as u32);
            borrow = 1;
        } else {
            out.push(d as u32);
            borrow = 0;
        }
    }
    trim(out)
}

fn mul_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u32; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        let mut carry: u64 = 0;
        for (j, &y) in b.iter().enumerate() {
            let cur = out[i + j] as u64 + x as u64 * y as u64 + carry;
            out[i + j] = cur as u32;
            carry = cur >> 32;
        }
        let mut k = i + b.len();
        while carry != 0 {
            let cur = out[k] as u64 + carry;
            out[k] = cur as u32;
            carry = cur >> 32;
            k += 1;
        }
    }
    trim(out)
}

fn mul_small_mag(a: &[u32], m: u32) -> Vec<u32> {
    if m == 0 || a.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry: u64 = 0;
    for &x in a {
        let cur = x as u64 * m as u64 + carry;
        out.push(cur as u32);
        carry = cur >> 32;
    }
    if carry != 0 {
        out.push(carry as u32);
    }
    trim(out)
}

fn add_small_mag(a: &[u32], v: u32) -> Vec<u32> {
    let mut out = a.to_vec();
    let mut carry = v as u64;
    let mut i = 0;
    while carry != 0 {
        if i == out.len() {
            out.push(0);
        }
        let cur = out[i] as u64 + carry;
        out[i] = cur as u32;
        carry = cur >> 32;
        i += 1;
    }
    trim(out)
}

/// Divide a magnitude by a small word: (quotient, remainder).
fn divmod_small_mag(a: &[u32], d: u32) -> (Vec<u32>, u32) {
    let mut out = vec![0u32; a.len()];
    let mut rem: u64 = 0;
    for i in (0..a.len()).rev() {
        let cur = (rem << 32) | a[i] as u64;
        out[i] = (cur / d as u64) as u32;
        rem = cur % d as u64;
    }
    (trim(out), rem as u32)
}

fn bit_len_mag(a: &[u32]) -> usize {
    match a.last() {
        None => 0,
        Some(&top) => (a.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
    }
}

fn test_bit_mag(a: &[u32], bit: usize) -> bool {
    a.get(bit / 32)
        .map(|limb| (limb >> (bit % 32)) & 1 == 1)
        .unwrap_or(false)
}

/// Magnitude division by Knuth's Algorithm D (TAOCP
/// 4.3.1): limb-at-a-time long division with quotient
/// estimation from the leading two limbs. The previous
/// bit-by-bit division shifted/subtracted the whole
/// remainder for every dividend bit, so Euclid's worst
/// case inside the limb cap (consecutive Fibonacci
/// numbers, ~16k bits) cost billions of limb operations
/// and `gcd`/`mod_inverse`/`is_probable_prime` inherited
/// the blowup; Algorithm D is O(n*m) limb operations.
fn divmod_mag(a: &[u32], b: &[u32]) -> (Vec<u32>, Vec<u32>) {
    if cmp_mag(a, b) == Ordering::Less {
        return (Vec::new(), a.to_vec());
    }
    if b.len() == 1 {
        let (q, r) = divmod_small_mag(a, b[0]);
        return (q, if r == 0 { Vec::new() } else { vec![r] });
    }
    let n = b.len();
    let m = a.len() - n;
    // Normalise so the divisor's top limb has its high bit
    // set; quotient estimates are then off by at most 2.
    let shift = b[n - 1].leading_zeros();
    let shl = |v: &[u32], extra: bool| -> Vec<u32> {
        if shift == 0 {
            let mut out = v.to_vec();
            if extra {
                out.push(0);
            }
            return out;
        }
        let mut out = Vec::with_capacity(v.len() + 1);
        let mut carry = 0u32;
        for &limb in v {
            out.push((limb << shift) | carry);
            carry = limb >> (32 - shift);
        }
        if extra || carry != 0 {
            out.push(carry);
        }
        out
    };
    let vn = shl(b, false);
    let mut un = shl(a, true);
    if un.len() == a.len() {
        un.push(0);
    }
    let mut q = vec![0u32; m + 1];
    let b32: u64 = 1 << 32;
    for j in (0..=m).rev() {
        let numer = ((un[j + n] as u64) << 32) | un[j + n - 1] as u64;
        let mut qhat = numer / vn[n - 1] as u64;
        let mut rhat = numer % vn[n - 1] as u64;
        loop {
            if qhat >= b32 || qhat * vn[n - 2] as u64 > ((rhat << 32) | un[j + n - 2] as u64) {
                qhat -= 1;
                rhat += vn[n - 1] as u64;
                if rhat < b32 {
                    continue;
                }
            }
            break;
        }
        // un[j..=j+n] -= qhat * vn
        let mut borrow: i64 = 0;
        let mut carry: u64 = 0;
        for i in 0..n {
            let prod = qhat * vn[i] as u64 + carry;
            carry = prod >> 32;
            let sub = un[j + i] as i64 - (prod as u32) as i64 - borrow;
            if sub < 0 {
                un[j + i] = (sub + (1i64 << 32)) as u32;
                borrow = 1;
            } else {
                un[j + i] = sub as u32;
                borrow = 0;
            }
        }
        let sub = un[j + n] as i64 - carry as i64 - borrow;
        if sub < 0 {
            // qhat was one too large: add the divisor back.
            un[j + n] = (sub + (1i64 << 32)) as u32;
            qhat -= 1;
            let mut carry2: u64 = 0;
            for i in 0..n {
                let sum = un[j + i] as u64 + vn[i] as u64 + carry2;
                un[j + i] = sum as u32;
                carry2 = sum >> 32;
            }
            un[j + n] = un[j + n].wrapping_add(carry2 as u32);
        } else {
            un[j + n] = sub as u32;
        }
        q[j] = qhat as u32;
    }
    // Denormalise the remainder.
    let mut rem = un[..n].to_vec();
    if shift > 0 {
        let mut carry = 0u32;
        for i in (0..n).rev() {
            let next = rem[i] << (32 - shift);
            rem[i] = (rem[i] >> shift) | carry;
            carry = next;
        }
    }
    (trim(q), trim(rem))
}

impl BigInt {
    fn from_parts(sign: i8, mag: Vec<u32>) -> Option<BigInt> {
        let mag = trim(mag);
        if mag.len() > MAX_BIGINT_LIMBS {
            return None;
        }
        Some(BigInt {
            sign: if mag.is_empty() { 0 } else { sign },
            mag,
        })
    }

    pub fn zero() -> BigInt {
        BigInt {
            sign: 0,
            mag: Vec::new(),
        }
    }

    pub fn one() -> BigInt {
        BigInt {
            sign: 1,
            mag: vec![1],
        }
    }

    pub fn from_i64(v: i64) -> BigInt {
        BigInt::from_i128(v as i128)
    }

    pub fn from_u64(v: u64) -> BigInt {
        let mag = trim(vec![v as u32, (v >> 32) as u32]);
        BigInt {
            sign: if mag.is_empty() { 0 } else { 1 },
            mag,
        }
    }

    pub fn from_i128(v: i128) -> BigInt {
        let u = v.unsigned_abs();
        let mag = trim(vec![
            u as u32,
            (u >> 32) as u32,
            (u >> 64) as u32,
            (u >> 96) as u32,
        ]);
        BigInt {
            sign: if mag.is_empty() {
                0
            } else if v < 0 {
                -1
            } else {
                1
            },
            mag,
        }
    }

    /// Parse a decimal integer: optional `+`/`-`, then digits
    /// (no separators, no whitespace inside; surrounding
    /// whitespace is trimmed). Refuses over-long input.
    pub fn parse_decimal(text: &str) -> Option<BigInt> {
        // Cap before trimming: whitespace padding bypassed
        // the digit cap and was scanned unbounded.
        if text.len() > MAX_BIGINT_DIGITS + 32 {
            return None;
        }
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_BIGINT_DIGITS + 1 {
            return None;
        }
        let (sign, digits) = match text.strip_prefix('-') {
            Some(rest) => (-1i8, rest),
            None => (1i8, text.strip_prefix('+').unwrap_or(text)),
        };
        if digits.is_empty()
            || digits.len() > MAX_BIGINT_DIGITS
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let bytes = digits.as_bytes();
        let mut mag: Vec<u32> = Vec::new();
        let mut i = 0;
        // First chunk may be short so the rest are 9 digits.
        let first = bytes.len() % 9;
        let mut take = if first == 0 { 9 } else { first };
        while i < bytes.len() {
            let chunk: u32 = digits[i..i + take].parse().ok()?;
            mag = add_small_mag(&mul_small_mag(&mag, 1_000_000_000), chunk);
            if mag.len() > MAX_BIGINT_LIMBS {
                return None;
            }
            i += take;
            take = 9;
        }
        BigInt::from_parts(sign, mag)
    }

    /// Parse hexadecimal: optional sign, optional `0x`.
    pub fn parse_hex(text: &str) -> Option<BigInt> {
        if text.len() > MAX_BIGINT_LIMBS * 8 + 32 {
            return None;
        }
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_BIGINT_LIMBS * 8 + 3 {
            return None;
        }
        let (sign, rest) = match text.strip_prefix('-') {
            Some(rest) => (-1i8, rest),
            None => (1i8, text.strip_prefix('+').unwrap_or(text)),
        };
        let digits = rest
            .strip_prefix("0x")
            .or_else(|| rest.strip_prefix("0X"))
            .unwrap_or(rest);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut mag = vec![0u32; digits.len().div_ceil(8)];
        for (pos, ch) in digits.bytes().rev().enumerate() {
            let v = (ch as char).to_digit(16)?;
            mag[pos / 8] |= v << ((pos % 8) * 4);
        }
        BigInt::from_parts(sign, mag)
    }

    pub fn to_decimal_string(&self) -> String {
        if self.sign == 0 {
            return "0".to_string();
        }
        let mut chunks: Vec<u32> = Vec::new();
        let mut mag = self.mag.clone();
        while !mag.is_empty() {
            let (q, r) = divmod_small_mag(&mag, 1_000_000_000);
            chunks.push(r);
            mag = q;
        }
        let mut out = String::new();
        if self.sign < 0 {
            out.push('-');
        }
        let mut iter = chunks.iter().rev();
        if let Some(first) = iter.next() {
            out.push_str(&first.to_string());
            for chunk in iter {
                out.push_str(&format!("{chunk:09}"));
            }
        }
        out
    }

    pub fn to_hex_string(&self) -> String {
        if self.sign == 0 {
            return "0".to_string();
        }
        let mut out = String::new();
        if self.sign < 0 {
            out.push('-');
        }
        let mut iter = self.mag.iter().rev();
        if let Some(first) = iter.next() {
            out.push_str(&format!("{first:x}"));
            for limb in iter {
                out.push_str(&format!("{limb:08x}"));
            }
        }
        out
    }

    pub fn signum(&self) -> i8 {
        self.sign
    }

    pub fn is_zero(&self) -> bool {
        self.sign == 0
    }

    pub fn is_even(&self) -> bool {
        self.mag.first().map(|l| l & 1 == 0).unwrap_or(true)
    }

    pub fn abs(&self) -> BigInt {
        BigInt {
            sign: if self.sign == 0 { 0 } else { 1 },
            mag: self.mag.clone(),
        }
    }

    pub fn neg(&self) -> BigInt {
        BigInt {
            sign: -self.sign,
            mag: self.mag.clone(),
        }
    }

    /// Number of bits in the magnitude (0 for zero).
    pub fn bit_len(&self) -> usize {
        bit_len_mag(&self.mag)
    }

    pub fn test_bit(&self, bit: usize) -> bool {
        test_bit_mag(&self.mag, bit)
    }

    pub fn to_i128(&self) -> Option<i128> {
        if self.mag.len() > 4 {
            return None;
        }
        let mut u: u128 = 0;
        for (i, &limb) in self.mag.iter().enumerate() {
            u |= (limb as u128) << (32 * i);
        }
        match self.sign {
            0 => Some(0),
            1 => i128::try_from(u).ok(),
            _ => {
                if u == (1u128 << 127) {
                    Some(i128::MIN)
                } else {
                    i128::try_from(u).ok().map(|v| -v)
                }
            }
        }
    }

    /// Nearest-magnitude `f64` approximation; refuses when
    /// the value overflows `f64` rather than returning inf.
    pub fn to_f64_approx(&self) -> Option<f64> {
        let mut value = 0.0f64;
        for &limb in self.mag.iter().rev() {
            value = value * 4_294_967_296.0 + limb as f64;
            if !value.is_finite() {
                return None;
            }
        }
        Some(value * self.sign as f64)
    }

    pub fn add(&self, other: &BigInt) -> Option<BigInt> {
        if self.sign == 0 {
            return Some(other.clone());
        }
        if other.sign == 0 {
            return Some(self.clone());
        }
        if self.sign == other.sign {
            BigInt::from_parts(self.sign, add_mag(&self.mag, &other.mag))
        } else {
            match cmp_mag(&self.mag, &other.mag) {
                Ordering::Equal => Some(BigInt::zero()),
                Ordering::Greater => BigInt::from_parts(self.sign, sub_mag(&self.mag, &other.mag)),
                Ordering::Less => BigInt::from_parts(other.sign, sub_mag(&other.mag, &self.mag)),
            }
        }
    }

    pub fn sub(&self, other: &BigInt) -> Option<BigInt> {
        self.add(&other.neg())
    }

    pub fn mul(&self, other: &BigInt) -> Option<BigInt> {
        if self.sign == 0 || other.sign == 0 {
            return Some(BigInt::zero());
        }
        // Refuse before allocating a product that cannot fit.
        if self.mag.len() + other.mag.len() - 1 > MAX_BIGINT_LIMBS {
            return None;
        }
        BigInt::from_parts(self.sign * other.sign, mul_mag(&self.mag, &other.mag))
    }

    /// Truncated division (like Rust integers): the quotient
    /// rounds toward zero and the remainder takes the
    /// dividend's sign. `None` for a zero divisor.
    pub fn divmod(&self, other: &BigInt) -> Option<(BigInt, BigInt)> {
        if other.sign == 0 {
            return None;
        }
        let (q, r) = divmod_mag(&self.mag, &other.mag);
        Some((
            BigInt::from_parts(self.sign * other.sign, q)?,
            BigInt::from_parts(self.sign, r)?,
        ))
    }

    /// Euclidean division: remainder always in `0..|other|`.
    pub fn divmod_euclid(&self, other: &BigInt) -> Option<(BigInt, BigInt)> {
        let (q, r) = self.divmod(other)?;
        if r.sign >= 0 {
            return Some((q, r));
        }
        let adjust = if other.sign > 0 {
            BigInt::from_i64(-1)
        } else {
            BigInt::one()
        };
        Some((q.add(&adjust)?, r.add(&other.abs())?))
    }

    pub fn rem_euclid(&self, other: &BigInt) -> Option<BigInt> {
        self.divmod_euclid(other).map(|(_, r)| r)
    }

    /// Left shift of the magnitude (sign preserved).
    pub fn shl(&self, bits: usize) -> Option<BigInt> {
        if self.sign == 0 {
            return Some(BigInt::zero());
        }
        if bits > MAX_BIGINT_LIMBS * 32 {
            return None;
        }
        let limb_shift = bits / 32;
        let bit_shift = (bits % 32) as u32;
        if self.mag.len() + limb_shift > MAX_BIGINT_LIMBS {
            return None;
        }
        let mut mag = vec![0u32; limb_shift];
        let mut carry = 0u32;
        for &limb in &self.mag {
            mag.push((limb << bit_shift) | carry);
            carry = if bit_shift == 0 {
                0
            } else {
                limb >> (32 - bit_shift)
            };
        }
        if carry != 0 {
            mag.push(carry);
        }
        BigInt::from_parts(self.sign, mag)
    }

    /// Right shift of the magnitude toward zero (sign
    /// preserved); shifting everything away yields zero.
    pub fn shr(&self, bits: usize) -> BigInt {
        let limb_shift = bits / 32;
        if limb_shift >= self.mag.len() {
            return BigInt::zero();
        }
        let bit_shift = (bits % 32) as u32;
        let mut mag = Vec::with_capacity(self.mag.len() - limb_shift);
        for i in limb_shift..self.mag.len() {
            let low = self.mag[i] >> bit_shift;
            let high = if bit_shift == 0 {
                0
            } else {
                self.mag.get(i + 1).copied().unwrap_or(0) << (32 - bit_shift)
            };
            mag.push(low | high);
        }
        BigInt {
            sign: if trim(mag.clone()).is_empty() {
                0
            } else {
                self.sign
            },
            mag: trim(mag),
        }
    }

    /// `self^exp`, refusing results past the limb cap
    /// (estimated up front so hostile exponents are cheap).
    pub fn pow(&self, exp: u32) -> Option<BigInt> {
        if exp > MAX_BIGINT_EXPONENT {
            return None;
        }
        if exp == 0 {
            return Some(BigInt::one());
        }
        if self.sign == 0 {
            return Some(BigInt::zero());
        }
        if self.mag == [1] {
            return Some(if self.sign < 0 && exp % 2 == 1 {
                BigInt::from_i64(-1)
            } else {
                BigInt::one()
            });
        }
        // Result bits <= (bit_len - 1) * exp + 1; charging
        // bit_len * exp refused 2^16383, which fits the cap
        // exactly.
        let est_bits = ((self.bit_len() - 1) as u128) * exp as u128 + 1;
        if est_bits > (MAX_BIGINT_LIMBS * 32) as u128 {
            return None;
        }
        let mut result = BigInt::one();
        let mut base = self.clone();
        let mut e = exp;
        while e > 0 {
            if e & 1 == 1 {
                result = result.mul(&base)?;
            }
            e >>= 1;
            if e > 0 {
                base = base.mul(&base)?;
            }
        }
        Some(result)
    }

    /// `self^exp mod modulus` for a positive modulus and
    /// non-negative exponent. Work is bounded: exponent
    /// bits × modulus limbs² must stay under the work cap,
    /// so a 16k-bit modulus with a 16k-bit exponent refuses
    /// instead of grinding.
    pub fn modpow(&self, exp: &BigInt, modulus: &BigInt) -> Option<BigInt> {
        if modulus.sign <= 0 || exp.sign < 0 {
            return None;
        }
        if modulus.mag == [1] {
            return Some(BigInt::zero());
        }
        // Each bit costs up to two multiplications and two
        // remainder divisions of modulus-sized operands, so
        // charge four n^2 units per bit, not one.
        let work =
            4u128 * exp.bit_len() as u128 * modulus.mag.len() as u128 * modulus.mag.len() as u128;
        if work > MAX_LEAP12_WORK {
            return None;
        }
        // Multiply two residues and reduce, working on raw
        // magnitudes: the unreduced product of two residues
        // can reach twice the modulus limb count and must not
        // be refused by the *result* limb cap that `mul`
        // enforces (that made moduli over ~8192 bits unusable
        // even for a two-bit exponent). The product is bounded
        // by (2 * MAX_BIGINT_LIMBS) limbs and the work budget
        // above.
        fn mul_mod(a: &BigInt, b: &BigInt, modulus: &BigInt) -> BigInt {
            let product = mul_mag(&a.mag, &b.mag);
            let (_, rem) = divmod_mag(&product, &modulus.mag);
            BigInt {
                sign: if rem.is_empty() { 0 } else { 1 },
                mag: rem,
            }
        }
        let mut result = BigInt::one();
        let mut base = self.rem_euclid(modulus)?;
        for bit in 0..exp.bit_len() {
            if exp.test_bit(bit) {
                result = mul_mod(&result, &base, modulus);
            }
            if bit + 1 < exp.bit_len() {
                base = mul_mod(&base, &base, modulus);
            }
        }
        Some(result)
    }

    /// Greatest common divisor (non-negative; gcd(0, 0) = 0).
    pub fn gcd(&self, other: &BigInt) -> Option<BigInt> {
        let mut a = self.abs();
        let mut b = other.abs();
        while !b.is_zero() {
            let r = a.rem_euclid(&b)?;
            a = b;
            b = r;
        }
        Some(a)
    }

    /// Extended gcd: `(g, x, y)` with `g = x*self + y*other`
    /// and `g >= 0`.
    pub fn extended_gcd(&self, other: &BigInt) -> Option<(BigInt, BigInt, BigInt)> {
        let (mut old_r, mut r) = (self.clone(), other.clone());
        let (mut old_s, mut s) = (BigInt::one(), BigInt::zero());
        let (mut old_t, mut t) = (BigInt::zero(), BigInt::one());
        // Euclidean steps are O(bits); cap defensively.
        for _ in 0..(MAX_BIGINT_LIMBS * 64) {
            if r.is_zero() {
                return if old_r.sign < 0 {
                    Some((old_r.neg(), old_s.neg(), old_t.neg()))
                } else {
                    Some((old_r, old_s, old_t))
                };
            }
            let (q, rem) = old_r.divmod(&r)?;
            let next_s = old_s.sub(&q.mul(&s)?)?;
            let next_t = old_t.sub(&q.mul(&t)?)?;
            old_r = r;
            r = rem;
            old_s = s;
            s = next_s;
            old_t = t;
            t = next_t;
        }
        None
    }

    /// Least common multiple (non-negative; 0 if either is 0).
    pub fn lcm(&self, other: &BigInt) -> Option<BigInt> {
        if self.is_zero() || other.is_zero() {
            return Some(BigInt::zero());
        }
        let g = self.gcd(other)?;
        self.divmod(&g)?.0.mul(other).map(|v| v.abs())
    }

    /// Inverse of `self` modulo a positive `modulus`, in
    /// `0..modulus`; `None` when not coprime.
    pub fn mod_inverse(&self, modulus: &BigInt) -> Option<BigInt> {
        if modulus.sign <= 0 {
            return None;
        }
        let (g, x, _) = self.extended_gcd(modulus)?;
        if g != BigInt::one() {
            return None;
        }
        x.rem_euclid(modulus)
    }

    /// Floor of the square root (non-negative inputs only),
    /// by Newton iteration from a power-of-two seed.
    pub fn isqrt(&self) -> Option<BigInt> {
        if self.sign < 0 {
            return None;
        }
        if self.sign == 0 {
            return Some(BigInt::zero());
        }
        let mut x = BigInt::one().shl(self.bit_len().div_ceil(2))?;
        for _ in 0..(self.bit_len() + 16) {
            let y = x.add(&self.divmod(&x)?.0)?.shr(1);
            if y >= x {
                // Converged from above; x is the floor root
                // (adjust defensively by at most a step).
                let mut root = x;
                // Compare squares on raw magnitudes: near the
                // limb cap, (root+1)^2 legitimately exceeds
                // MAX_BIGINT_LIMBS and the capped `mul` refused
                // the largest representable inputs outright.
                let square_cmp = |v: &BigInt| cmp_mag(&mul_mag(&v.mag, &v.mag), &self.mag);
                while square_cmp(&root) == Ordering::Greater {
                    root = root.sub(&BigInt::one())?;
                }
                loop {
                    let next = root.add(&BigInt::one())?;
                    if square_cmp(&next) == Ordering::Greater {
                        return Some(root);
                    }
                    root = next;
                }
            }
            x = y;
        }
        None
    }

    pub fn is_square(&self) -> Option<bool> {
        let root = self.isqrt()?;
        Some(cmp_mag(&mul_mag(&root.mag, &root.mag), &self.mag) == Ordering::Equal)
    }

    /// Miller–Rabin with the first twelve prime bases.
    /// Exact for all inputs below ~3×10^23 and a strong
    /// probable-prime test above that (never a proof for
    /// huge inputs, and named accordingly).
    pub fn is_probable_prime(&self) -> Option<bool> {
        const BASES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
        if self.sign <= 0 || *self == BigInt::one() {
            return Some(false);
        }
        for p in BASES {
            let prime = BigInt::from_u64(p);
            if *self == prime {
                return Some(true);
            }
            if self.rem_euclid(&prime)?.is_zero() {
                return Some(false);
            }
        }
        // self - 1 = d * 2^s with d odd.
        let n_minus_1 = self.sub(&BigInt::one())?;
        let mut d = n_minus_1.clone();
        let mut s = 0usize;
        while d.is_even() {
            d = d.shr(1);
            s += 1;
        }
        'bases: for p in BASES {
            let mut x = BigInt::from_u64(p).modpow(&d, self)?;
            if x == BigInt::one() || x == n_minus_1 {
                continue;
            }
            for _ in 1..s {
                x = x.mul(&x)?.rem_euclid(self)?;
                if x == n_minus_1 {
                    continue 'bases;
                }
            }
            return Some(false);
        }
        Some(true)
    }
}

impl Ord for BigInt {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.sign != other.sign {
            return self.sign.cmp(&other.sign);
        }
        match self.sign {
            1 => cmp_mag(&self.mag, &other.mag),
            -1 => cmp_mag(&other.mag, &self.mag),
            _ => Ordering::Equal,
        }
    }
}

impl PartialOrd for BigInt {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Exact `n!`, refusing once the result would pass the
/// limb cap.
pub fn bigint_factorial(n: u32) -> Option<BigInt> {
    if n > MAX_BIGINT_FACTORIAL_N {
        return None;
    }
    let mut mag = vec![1u32];
    for k in 2..=n {
        mag = mul_small_mag(&mag, k);
        if mag.len() > MAX_BIGINT_LIMBS {
            return None;
        }
    }
    BigInt::from_parts(1, mag)
}

/// Exact binomial coefficient C(n, k) (0 when k > n),
/// computed with exact division at every step so
/// intermediates stay minimal.
pub fn bigint_binomial(n: u32, k: u32) -> Option<BigInt> {
    if n > MAX_BIGINT_FACTORIAL_N {
        return None;
    }
    if k > n {
        return Some(BigInt::zero());
    }
    let k = k.min(n - k);
    let mut result = BigInt::one();
    for i in 1..=k {
        result = result.mul(&BigInt::from_u64((n - k + i) as u64))?;
        let (q, r) = result.divmod(&BigInt::from_u64(i as u64))?;
        if !r.is_zero() {
            return None; // unreachable mathematically
        }
        result = q;
    }
    Some(result)
}

/// First probable prime `>= start`, scanning at most
/// `max_candidates` odd candidates; refuses rather than
/// scanning without bound.
pub fn bigint_next_prime(start: &BigInt, max_candidates: u32) -> Option<BigInt> {
    if max_candidates == 0 || max_candidates > 1_000_000 {
        return None;
    }
    if start.sign <= 0 || *start <= BigInt::from_i64(2) {
        return Some(BigInt::from_i64(2));
    }
    let mut candidate = if start.is_even() {
        start.add(&BigInt::one())?
    } else {
        start.clone()
    };
    for _ in 0..max_candidates {
        if candidate.is_probable_prime()? {
            return Some(candidate);
        }
        candidate = candidate.add(&BigInt::from_i64(2))?;
    }
    None
}

// ---------------------------------------------------------------------
// PDE finite differences (uniform grids)
// ---------------------------------------------------------------------

/// Boundary condition for the 1-D PDE solvers.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Boundary {
    /// Fixed values at the left and right ends.
    Dirichlet(f64, f64),
    /// The grid wraps around.
    Periodic,
    /// Zero gradient (ghost point mirrors the edge value).
    NeumannZero,
}

/// Result of a 1-D PDE solve: final grid plus diagnostics.
#[derive(Clone, Debug, PartialEq)]
pub struct PdeSolution {
    pub values: Vec<f64>,
    pub dx: f64,
    pub dt: f64,
    pub steps: usize,
    pub max_abs: f64,
    /// Discrete L2 norm sqrt(dx * sum(u^2)).
    pub l2_norm: f64,
}

fn check_pde_grid(initial: &[f64], dx: f64, dt: f64, steps: usize) -> Option<()> {
    if initial.len() < 3
        || initial.len() > MAX_PDE_POINTS
        || initial.iter().any(|v| !v.is_finite())
        || !dx.is_finite()
        || dx <= 0.0
        || !dt.is_finite()
        || dt <= 0.0
        || steps > MAX_PDE_STEPS
        || (initial.len() as u128) * (steps as u128) > MAX_LEAP12_WORK
    {
        return None;
    }
    Some(())
}

fn apply_boundary(u: &mut [f64], boundary: Boundary) {
    if let Boundary::Dirichlet(left, right) = boundary {
        let n = u.len();
        u[0] = left;
        u[n - 1] = right;
    }
}

/// Neighbour values with the boundary rule applied.
fn neighbours(u: &[f64], i: usize, boundary: Boundary) -> (f64, f64) {
    let n = u.len();
    let left = if i == 0 {
        match boundary {
            Boundary::Periodic => u[n - 1],
            _ => u[0],
        }
    } else {
        u[i - 1]
    };
    let right = if i + 1 == n {
        match boundary {
            Boundary::Periodic => u[0],
            _ => u[n - 1],
        }
    } else {
        u[i + 1]
    };
    (left, right)
}

/// Product/quotient of positive finite factors via
/// mantissa/exponent decomposition, so intermediate
/// over/underflow cannot refuse or zero a representable
/// result (alpha*dt/dx^2 with all three at 1e-200 is 1,
/// not 0/0). Returns inf/0 only when the true result is
/// out of f64 range.
fn scaled_ratio(numerators: &[f64], denominators: &[f64]) -> f64 {
    // A zero numerator is exactly zero however extreme the
    // other factors: decompose(0) invented a mantissa and
    // exponent, and 0 * inf read as NaN (zero-speed
    // advection on an extreme grid refused).
    if numerators.iter().any(|v| *v == 0.0) {
        return 0.0;
    }
    fn decompose(v: f64) -> (f64, i32) {
        // v > 0 finite. Normalise subnormals first.
        let mut v = v;
        let mut adjust = 0i32;
        if v < f64::MIN_POSITIVE {
            v *= 2f64.powi(64);
            adjust = -64;
        }
        let bits = v.to_bits();
        let exp = ((bits >> 52) & 0x7ff) as i32 - 1023 + adjust;
        let mant = f64::from_bits((bits & ((1u64 << 52) - 1)) | (1023u64 << 52));
        (mant, exp)
    }
    let mut mant = 1.0f64;
    let mut exp = 0i32;
    for &v in numerators {
        let (m, e) = decompose(v);
        mant *= m;
        exp += e;
    }
    for &v in denominators {
        let (m, e) = decompose(v);
        mant /= m;
        exp -= e;
    }
    // mant is within [2^-4, 2^4] for the factor counts
    // used here; scale by 2^exp in chunks.
    let mut out = mant;
    let mut e = exp;
    while e > 0 {
        let step = e.min(512);
        out *= 2f64.powi(step);
        e -= step;
    }
    while e < 0 {
        let step = (-e).min(512);
        out *= 2f64.powi(-step);
        e += step;
    }
    out
}

fn pde_solution(values: Vec<f64>, dx: f64, dt: f64, steps: usize) -> Option<PdeSolution> {
    let max_abs = values.iter().fold(0.0f64, |a, v| a.max(v.abs()));
    // Scale before squaring so huge-but-finite grids do not
    // overflow the norm; order the final product by
    // magnitude so dx * scaled cannot overflow before the
    // square root (dx = 1.7e308, values O(1)).
    let l2_norm = if max_abs == 0.0 {
        0.0
    } else {
        let scaled: f64 = values.iter().map(|v| (v / max_abs).powi(2)).sum();
        // Three-factor product via exponent decomposition:
        // max_abs * sqrt(scaled) overflowed before the
        // tiny sqrt(dx) could shrink it (4096 values of
        // 1e308 at dx = 1e-300 refused).
        fin(scaled_ratio(&[max_abs, scaled.sqrt(), dx.sqrt()], &[]))?
    };
    Some(PdeSolution {
        values,
        dx,
        dt,
        steps,
        max_abs: fin(max_abs)?,
        l2_norm,
    })
}

/// Largest stable explicit-heat step: dx² / (2·alpha).
pub fn heat_stability_limit(alpha: f64, dx: f64) -> Option<f64> {
    if !alpha.is_finite() || alpha <= 0.0 || !dx.is_finite() || dx <= 0.0 {
        return None;
    }
    fin(scaled_ratio(&[dx, dx], &[2.0, alpha]))
}

/// Courant number c·dt/dx for wave/advection schemes.
pub fn courant_number(speed: f64, dx: f64, dt: f64) -> Option<f64> {
    if !speed.is_finite() || !dx.is_finite() || dx <= 0.0 || !dt.is_finite() || dt <= 0.0 {
        return None;
    }
    fin(scaled_ratio(&[speed.abs(), dt], &[dx]))
}

/// Discrete L2 norm sqrt(dx · Σu²), overflow-scaled.
pub fn discrete_l2_norm(values: &[f64], dx: f64) -> Option<f64> {
    if values.is_empty()
        || values.len() > MAX_PDE_POINTS
        || values.iter().any(|v| !v.is_finite())
        || !dx.is_finite()
        || dx <= 0.0
    {
        return None;
    }
    pde_solution(values.to_vec(), dx, 1.0, 0).map(|s| s.l2_norm)
}

/// Total variation Σ|u[i+1] − u[i]| (shock/sharpness meter).
pub fn total_variation(values: &[f64]) -> Option<f64> {
    if values.len() < 2 || values.len() > MAX_PDE_POINTS || values.iter().any(|v| !v.is_finite()) {
        return None;
    }
    fin(values.windows(2).map(|w| (w[1] - w[0]).abs()).sum())
}

/// Explicit FTCS heat equation u_t = alpha·u_xx. Refuses
/// the unstable regime r = alpha·dt/dx² > 1/2 rather than
/// returning oscillating garbage.
pub fn heat_explicit(
    initial: &[f64],
    alpha: f64,
    dx: f64,
    dt: f64,
    steps: usize,
    boundary: Boundary,
) -> Option<PdeSolution> {
    check_pde_grid(initial, dx, dt, steps)?;
    if !alpha.is_finite() || alpha <= 0.0 {
        return None;
    }
    if let Boundary::Dirichlet(l, r) = boundary {
        fin(l)?;
        fin(r)?;
    }
    let r = scaled_ratio(&[alpha, dt], &[dx, dx]);
    if !r.is_finite() || r > 0.5 {
        return None;
    }
    let n = initial.len();
    let mut u = initial.to_vec();
    apply_boundary(&mut u, boundary);
    let mut next = u.clone();
    for _ in 0..steps {
        for i in 0..n {
            if matches!(boundary, Boundary::Dirichlet(..)) && (i == 0 || i + 1 == n) {
                next[i] = u[i];
                continue;
            }
            let (l, rr) = neighbours(&u, i, boundary);
            // Convex combination (r <= 1/2): the Laplacian
            // form overflowed for opposite-extreme neighbours
            // although the update is a weighted average.
            next[i] = fin(r * l + (1.0 - 2.0 * r) * u[i] + r * rr)?;
        }
        std::mem::swap(&mut u, &mut next);
    }
    pde_solution(u, dx, dt, steps)
}

/// Crank–Nicolson heat equation (unconditionally stable,
/// second-order in time) via the Thomas algorithm.
/// Dirichlet and zero-gradient Neumann boundaries are
/// supported; periodic is refused here (the explicit
/// solver covers it) rather than silently approximated.
pub fn heat_crank_nicolson(
    initial: &[f64],
    alpha: f64,
    dx: f64,
    dt: f64,
    steps: usize,
    boundary: Boundary,
) -> Option<PdeSolution> {
    check_pde_grid(initial, dx, dt, steps)?;
    if !alpha.is_finite() || alpha <= 0.0 || matches!(boundary, Boundary::Periodic) {
        return None;
    }
    if let Boundary::Dirichlet(l, r) = boundary {
        fin(l)?;
        fin(r)?;
    }
    let r = scaled_ratio(&[alpha, dt], &[dx, dx]);
    if !r.is_finite() {
        return None;
    }
    // For r > 1 divide the whole tridiagonal system by r:
    // coefficients and RHS then stay O(1) instead of
    // cancelling (r/2) + (1-r) + (r/2) to zero at r ~ 1e308
    // for a constant grid.
    let inv_r = if r > 1.0 { 1.0 / r } else { 1.0 };
    let n = initial.len();
    let mut u = initial.to_vec();
    apply_boundary(&mut u, boundary);
    // Interior unknowns; Dirichlet ends are known constants,
    // Neumann ends are unknowns with a mirrored ghost point
    // (which doubles the single neighbour coefficient).
    let (lo, hi) = match boundary {
        Boundary::Dirichlet(..) => (1, n - 1),
        _ => (0, n),
    };
    let m = hi - lo;
    if m == 0 {
        return pde_solution(u, dx, dt, steps);
    }
    // Tridiagonal coefficients (constant across steps).
    let mut a = vec![-0.5 * r * inv_r; m]; // sub-diagonal
    let mut b = vec![(1.0 + r) * inv_r; m]; // diagonal
    let mut c = vec![-0.5 * r * inv_r; m]; // super-diagonal
    if matches!(boundary, Boundary::NeumannZero) {
        c[0] = -r * inv_r;
        a[m - 1] = -r * inv_r;
    }
    // Thomas forward sweep factors (reused every step).
    let mut c_star = vec![0.0; m];
    let mut denom = vec![0.0; m];
    denom[0] = b[0];
    if denom[0] == 0.0 {
        return None;
    }
    c_star[0] = c[0] / denom[0];
    for i in 1..m {
        denom[i] = b[i] - a[i] * c_star[i - 1];
        if denom[i] == 0.0 || !denom[i].is_finite() {
            return None;
        }
        c_star[i] = if i + 1 < m { c[i] / denom[i] } else { 0.0 };
    }
    let _ = (&mut a, &mut b, &mut c);
    let mut rhs = vec![0.0; m];
    let mut d_star = vec![0.0; m];
    for _ in 0..steps {
        for (k, i) in (lo..hi).enumerate() {
            let (l, rr) = neighbours(&u, i, boundary);
            // Neumann ghost mirrors the edge, so the explicit
            // side doubles the one real neighbour too.
            let (l, rr) = if matches!(boundary, Boundary::NeumannZero) {
                if i == 0 {
                    (u[1], u[1])
                } else if i + 1 == n {
                    (u[n - 2], u[n - 2])
                } else {
                    (l, rr)
                }
            } else {
                (l, rr)
            };
            // u + (r/2)(l - 2u + rr), scaled by inv_r and
            // grouped so a constant grid is exact at any r
            // and opposite extremes do not overflow the
            // Laplacian before scaling.
            let lap = (l / 2.0 - u[i]) + (rr / 2.0 - u[i]) + u[i]; // half-Laplacian
            let mut value = inv_r * u[i] + r * inv_r * lap;
            // Dirichlet neighbours are known constants, not
            // unknowns: their implicit-side coupling
            // (r/2)*boundary moves to the RHS. It was
            // missing entirely, so a constant grid with
            // nonzero boundaries decayed by 1/(1+r) per step
            // (zero-boundary tests could not see it).
            if matches!(boundary, Boundary::Dirichlet(..)) {
                if k == 0 {
                    value += 0.5 * r * inv_r * u[0];
                }
                if k + 1 == m {
                    value += 0.5 * r * inv_r * u[n - 1];
                }
            }
            rhs[k] = fin(value)?;
        }
        d_star[0] = rhs[0] / denom[0];
        for k in 1..m {
            d_star[k] = (rhs[k] - a[k] * d_star[k - 1]) / denom[k];
        }
        let mut x = vec![0.0; m];
        x[m - 1] = d_star[m - 1];
        for k in (0..m - 1).rev() {
            x[k] = d_star[k] - c_star[k] * x[k + 1];
        }
        for (k, i) in (lo..hi).enumerate() {
            u[i] = fin(x[k])?;
        }
        apply_boundary(&mut u, boundary);
    }
    pde_solution(u, dx, dt, steps)
}

/// Explicit wave equation u_tt = c²·u_xx from initial
/// displacement and velocity. Refuses CFL number > 1.
pub fn wave_explicit(
    initial: &[f64],
    velocity: &[f64],
    speed: f64,
    dx: f64,
    dt: f64,
    steps: usize,
    boundary: Boundary,
) -> Option<PdeSolution> {
    check_pde_grid(initial, dx, dt, steps)?;
    if velocity.len() != initial.len()
        || velocity.iter().any(|v| !v.is_finite())
        || !speed.is_finite()
        || speed <= 0.0
    {
        return None;
    }
    if let Boundary::Dirichlet(l, r) = boundary {
        fin(l)?;
        fin(r)?;
    }
    let cfl = scaled_ratio(&[speed, dt], &[dx]);
    if !cfl.is_finite() || cfl > 1.0 {
        return None;
    }
    let r2 = cfl * cfl;
    let n = initial.len();
    let mut prev = initial.to_vec();
    apply_boundary(&mut prev, boundary);
    if steps == 0 {
        return pde_solution(prev, dx, dt, 0);
    }
    // First step by Taylor: u¹ = u⁰ + dt·v⁰ + (r²/2)·δ²u⁰.
    let mut cur = prev.clone();
    for i in 0..n {
        if matches!(boundary, Boundary::Dirichlet(..)) && (i == 0 || i + 1 == n) {
            continue;
        }
        let (l, rr) = neighbours(&prev, i, boundary);
        let lap = (l / 2.0 - prev[i]) + (rr / 2.0 - prev[i]) + prev[i];
        cur[i] = fin(prev[i] + dt * velocity[i] + r2 * lap)?;
    }
    apply_boundary(&mut cur, boundary);
    for _ in 1..steps {
        let mut next = cur.clone();
        for i in 0..n {
            if matches!(boundary, Boundary::Dirichlet(..)) && (i == 0 || i + 1 == n) {
                continue;
            }
            let (l, rr) = neighbours(&cur, i, boundary);
            let lap = (l / 2.0 - cur[i]) + (rr / 2.0 - cur[i]) + cur[i];
            next[i] = fin(cur[i] + (cur[i] - prev[i]) + 2.0 * r2 * lap)?;
        }
        apply_boundary(&mut next, boundary);
        prev = cur;
        cur = next;
    }
    pde_solution(cur, dx, dt, steps)
}

/// Upwind advection u_t + a·u_x = 0 (first-order, monotone
/// under CFL ≤ 1, which is enforced). With Dirichlet ends
/// both are held fixed; use Periodic/NeumannZero for a
/// through-flow.
pub fn advection_upwind(
    initial: &[f64],
    velocity: f64,
    dx: f64,
    dt: f64,
    steps: usize,
    boundary: Boundary,
) -> Option<PdeSolution> {
    check_pde_grid(initial, dx, dt, steps)?;
    if !velocity.is_finite() {
        return None;
    }
    if let Boundary::Dirichlet(l, r) = boundary {
        fin(l)?;
        fin(r)?;
    }
    let cfl = velocity.signum() * scaled_ratio(&[velocity.abs(), dt], &[dx]);
    if !cfl.is_finite() || cfl.abs() > 1.0 {
        return None;
    }
    let n = initial.len();
    let mut u = initial.to_vec();
    apply_boundary(&mut u, boundary);
    let mut next = u.clone();
    for _ in 0..steps {
        for i in 0..n {
            if matches!(boundary, Boundary::Dirichlet(..)) && (i == 0 || i + 1 == n) {
                next[i] = u[i];
                continue;
            }
            let (l, rr) = neighbours(&u, i, boundary);
            // Convex combination form: u - cfl*(u-l)
            // overflows the difference at opposite extremes
            // although the update is a weighted average.
            next[i] = fin(if cfl >= 0.0 {
                (1.0 - cfl) * u[i] + cfl * l
            } else {
                (1.0 + cfl) * u[i] - cfl * rr
            })?;
        }
        std::mem::swap(&mut u, &mut next);
    }
    pde_solution(u, dx, dt, steps)
}

/// 2-D Poisson solve ∇²u = f on a square grid (spacing
/// `h`) by successive over-relaxation. `initial` supplies
/// the guess and the fixed Dirichlet boundary values;
/// `rhs` is f at every point (boundary entries ignored).
/// Returns (grid, iterations used, final max residual).
/// Refuses if `tol` is not reached within `max_iterations`
/// rather than returning an unconverged grid as if solved.
pub fn poisson_2d_sor(
    initial: &[Vec<f64>],
    rhs: &[Vec<f64>],
    h: f64,
    omega: f64,
    tol: f64,
    max_iterations: usize,
) -> Option<(Vec<Vec<f64>>, usize, f64)> {
    let rows = initial.len();
    if !(3..=MAX_PDE_GRID_DIM).contains(&rows) || rhs.len() != rows {
        return None;
    }
    let cols = initial[0].len();
    if !(3..=MAX_PDE_GRID_DIM).contains(&cols)
        || initial.iter().any(|r| r.len() != cols)
        || rhs.iter().any(|r| r.len() != cols)
        || initial.iter().flatten().any(|v| !v.is_finite())
        || rhs.iter().flatten().any(|v| !v.is_finite())
        || !h.is_finite()
        || h <= 0.0
        || !omega.is_finite()
        || omega <= 0.0
        || omega >= 2.0
        || !tol.is_finite()
        || tol <= 0.0
        || max_iterations == 0
        || max_iterations > MAX_PDE_STEPS
        || (rows as u128) * (cols as u128) * (max_iterations as u128) > MAX_LEAP12_WORK
    {
        return None;
    }
    let mut u = initial.to_vec();
    for iteration in 1..=max_iterations {
        let mut max_residual = 0.0f64;
        for i in 1..rows - 1 {
            for j in 1..cols - 1 {
                // Neighbour average grouped by quarters: the
                // raw sum overflowed on a constant huge grid
                // that is already the exact solution. The
                // h^2 * rhs term is formed by scaled_ratio
                // so tiny/huge h cannot over/underflow it.
                let source = if rhs[i][j] == 0.0 {
                    0.0
                } else {
                    rhs[i][j].signum() * scaled_ratio(&[h, h, rhs[i][j].abs()], &[4.0])
                };
                let target =
                    u[i - 1][j] / 4.0 + u[i + 1][j] / 4.0 + u[i][j - 1] / 4.0 + u[i][j + 1] / 4.0
                        - source;
                if !target.is_finite() {
                    return None;
                }
                // Convergence is judged on the residual
                // (target - u), not the update: with tiny
                // omega the update is below tol on the first
                // sweep although the grid is nowhere near
                // solved, and that was certified as success.
                let residual = target - u[i][j];
                max_residual = max_residual.max(residual.abs());
                let update = omega * target - omega * u[i][j];
                u[i][j] = fin(u[i][j] + update)?;
            }
        }
        if max_residual < tol {
            return Some((u, iteration, max_residual));
        }
        if iteration == max_iterations {
            return None;
        }
    }
    None
}

/// Laplace solve ∇²u = 0 (the `rhs = 0` Poisson case):
/// harmonic extension of the boundary values in `initial`.
pub fn laplace_2d(
    initial: &[Vec<f64>],
    omega: f64,
    tol: f64,
    max_iterations: usize,
) -> Option<(Vec<Vec<f64>>, usize, f64)> {
    let rows = initial.len();
    if rows == 0 {
        return None;
    }
    let cols = initial[0].len();
    let rhs = vec![vec![0.0; cols]; rows];
    poisson_2d_sor(initial, &rhs, 1.0, omega, tol, max_iterations)
}

// ---------------------------------------------------------------------
// Hidden Markov models
// ---------------------------------------------------------------------

/// Discrete-emission hidden Markov model. Construction
/// validates that the initial distribution and every
/// transition/emission row are stochastic (entries in
/// [0, 1], sums within 1e-6 of 1).
#[derive(Clone, Debug, PartialEq)]
pub struct Hmm {
    initial: Vec<f64>,
    transition: Vec<Vec<f64>>,
    emission: Vec<Vec<f64>>,
}

fn check_stochastic_row(row: &[f64]) -> Option<()> {
    if row.is_empty()
        || row.iter().any(|v| !v.is_finite() || *v < 0.0 || *v > 1.0)
        || (row.iter().sum::<f64>() - 1.0).abs() > 1e-6
    {
        return None;
    }
    Some(())
}

/// Scaled forward pass result. `alpha[t][i]` is
/// P(state_t = i | obs_0..=t); `scales[t]` is the
/// conditional likelihood of obs_t given the past, so the
/// log-likelihood is Σ ln scales[t].
#[derive(Clone, Debug, PartialEq)]
pub struct ForwardResult {
    pub log_likelihood: f64,
    pub alpha: Vec<Vec<f64>>,
    pub scales: Vec<f64>,
}

impl Hmm {
    pub fn new(
        initial: Vec<f64>,
        transition: Vec<Vec<f64>>,
        emission: Vec<Vec<f64>>,
    ) -> Option<Hmm> {
        let n = initial.len();
        if n == 0 || n > MAX_HMM_STATES {
            return None;
        }
        check_stochastic_row(&initial)?;
        if transition.len() != n
            || transition
                .iter()
                .any(|r| r.len() != n || check_stochastic_row(r).is_none())
        {
            return None;
        }
        if emission.len() != n {
            return None;
        }
        let symbols = emission[0].len();
        if symbols == 0 || symbols > MAX_HMM_SYMBOLS {
            return None;
        }
        if emission
            .iter()
            .any(|r| r.len() != symbols || check_stochastic_row(r).is_none())
        {
            return None;
        }
        Some(Hmm {
            initial,
            transition,
            emission,
        })
    }

    pub fn n_states(&self) -> usize {
        self.initial.len()
    }

    pub fn n_symbols(&self) -> usize {
        self.emission[0].len()
    }

    pub fn initial(&self) -> &[f64] {
        &self.initial
    }

    pub fn transition(&self) -> &[Vec<f64>] {
        &self.transition
    }

    pub fn emission(&self) -> &[Vec<f64>] {
        &self.emission
    }

    fn check_observations(&self, observations: &[usize]) -> Option<()> {
        if observations.is_empty()
            || observations.len() > MAX_HMM_OBSERVATIONS
            || observations.iter().any(|&o| o >= self.n_symbols())
            || (observations.len() as u128) * (self.n_states() as u128) * (self.n_states() as u128)
                > MAX_LEAP12_WORK
        {
            return None;
        }
        Some(())
    }

    /// Scaled forward algorithm. Refuses a zero-probability
    /// observation sequence (some scale would be 0).
    pub fn forward(&self, observations: &[usize]) -> Option<ForwardResult> {
        self.check_observations(observations)?;
        let n = self.n_states();
        let t_len = observations.len();
        let mut alpha = vec![vec![0.0; n]; t_len];
        let mut scales = vec![0.0; t_len];
        let mut log_likelihood = 0.0;
        for t in 0..t_len {
            let obs = observations[t];
            let mut sum = 0.0;
            for i in 0..n {
                let prior = if t == 0 {
                    self.initial[i]
                } else {
                    (0..n)
                        .map(|j| alpha[t - 1][j] * self.transition[j][i])
                        .sum()
                };
                alpha[t][i] = prior * self.emission[i][obs];
                sum += alpha[t][i];
            }
            if !sum.is_finite() || sum <= 0.0 {
                return None;
            }
            scales[t] = sum;
            log_likelihood += sum.ln();
            for v in alpha[t].iter_mut() {
                *v /= sum;
            }
        }
        Some(ForwardResult {
            log_likelihood: fin(log_likelihood)?,
            alpha,
            scales,
        })
    }

    pub fn log_likelihood(&self, observations: &[usize]) -> Option<f64> {
        self.forward(observations).map(|f| f.log_likelihood)
    }

    /// Scaled backward pass consistent with `forward`'s
    /// scales: beta[t][i] ∝ P(obs_{t+1..} | state_t = i),
    /// normalised by the product of later scales.
    pub fn backward(&self, observations: &[usize], scales: &[f64]) -> Option<Vec<Vec<f64>>> {
        self.check_observations(observations)?;
        if scales.len() != observations.len() || scales.iter().any(|s| !s.is_finite() || *s <= 0.0)
        {
            return None;
        }
        let n = self.n_states();
        let t_len = observations.len();
        let mut beta = vec![vec![0.0; n]; t_len];
        // fin(): 1/scales overflows for subnormal scales and
        // the last row returned inf as success.
        let last = fin(1.0 / scales[t_len - 1])?;
        for v in beta[t_len - 1].iter_mut() {
            *v = last;
        }
        for t in (0..t_len - 1).rev() {
            let obs = observations[t + 1];
            for i in 0..n {
                let sum: f64 = (0..n)
                    .map(|j| self.transition[i][j] * self.emission[j][obs] * beta[t + 1][j])
                    .sum();
                beta[t][i] = fin(sum / scales[t])?;
            }
        }
        Some(beta)
    }

    /// Row-normalised backward pass for internal use:
    /// gamma/xi renormalise per time step, so any per-row
    /// scale works. The public scaled `backward` refuses
    /// subnormal forward scales (1/scale = inf) although
    /// gamma is perfectly representable — posterior and
    /// expected transitions must not inherit that refusal.
    fn backward_normalised(&self, observations: &[usize]) -> Option<Vec<Vec<f64>>> {
        self.check_observations(observations)?;
        let n = self.n_states();
        let t_len = observations.len();
        let mut beta = vec![vec![1.0; n]; t_len];
        for t in (0..t_len - 1).rev() {
            let obs = observations[t + 1];
            let mut row_max = 0.0f64;
            for i in 0..n {
                let sum: f64 = (0..n)
                    .map(|j| self.transition[i][j] * self.emission[j][obs] * beta[t + 1][j])
                    .sum();
                if !sum.is_finite() {
                    return None;
                }
                beta[t][i] = sum;
                row_max = row_max.max(sum.abs());
            }
            if row_max > 0.0 {
                for v in beta[t].iter_mut() {
                    *v /= row_max;
                }
            }
        }
        Some(beta)
    }

    /// Posterior state probabilities gamma[t][i] =
    /// P(state_t = i | all observations).
    pub fn posterior(&self, observations: &[usize]) -> Option<Vec<Vec<f64>>> {
        let fwd = self.forward(observations)?;
        let beta = self.backward_normalised(observations)?;
        let mut gamma = vec![vec![0.0; self.n_states()]; observations.len()];
        for t in 0..observations.len() {
            let mut sum = 0.0;
            for i in 0..self.n_states() {
                gamma[t][i] = fwd.alpha[t][i] * beta[t][i];
                sum += gamma[t][i];
            }
            if !sum.is_finite() || sum <= 0.0 {
                return None;
            }
            for v in gamma[t].iter_mut() {
                *v /= sum;
            }
        }
        Some(gamma)
    }

    /// Summed expected transition counts ξ over the whole
    /// sequence: entry [i][j] is the expected number of
    /// i→j transitions (rows sum to the expected number of
    /// visits to i before the last time step).
    pub fn expected_transitions(&self, observations: &[usize]) -> Option<Vec<Vec<f64>>> {
        let fwd = self.forward(observations)?;
        let beta = self.backward_normalised(observations)?;
        let n = self.n_states();
        let mut xi_sum = vec![vec![0.0; n]; n];
        for t in 0..observations.len().saturating_sub(1) {
            let obs = observations[t + 1];
            let mut denom = 0.0;
            let mut xi = vec![vec![0.0; n]; n];
            for i in 0..n {
                for j in 0..n {
                    xi[i][j] = fwd.alpha[t][i]
                        * self.transition[i][j]
                        * self.emission[j][obs]
                        * beta[t + 1][j];
                    denom += xi[i][j];
                }
            }
            if !denom.is_finite() || denom <= 0.0 {
                return None;
            }
            for i in 0..n {
                for j in 0..n {
                    xi_sum[i][j] += xi[i][j] / denom;
                }
            }
        }
        Some(xi_sum)
    }

    /// Most likely state path (log-space Viterbi) and its
    /// joint log-probability with the observations.
    /// Refuses when every path has probability zero.
    pub fn viterbi(&self, observations: &[usize]) -> Option<(Vec<usize>, f64)> {
        self.check_observations(observations)?;
        let n = self.n_states();
        let t_len = observations.len();
        let log = |p: f64| if p > 0.0 { p.ln() } else { f64::NEG_INFINITY };
        let mut delta = vec![vec![f64::NEG_INFINITY; n]; t_len];
        let mut psi = vec![vec![0usize; n]; t_len];
        for i in 0..n {
            delta[0][i] = log(self.initial[i]) + log(self.emission[i][observations[0]]);
        }
        for t in 1..t_len {
            for j in 0..n {
                let mut best = f64::NEG_INFINITY;
                let mut arg = 0;
                for i in 0..n {
                    let cand = delta[t - 1][i] + log(self.transition[i][j]);
                    if cand > best {
                        best = cand;
                        arg = i;
                    }
                }
                delta[t][j] = best + log(self.emission[j][observations[t]]);
                psi[t][j] = arg;
            }
        }
        let mut last = 0;
        for i in 1..n {
            if delta[t_len - 1][i] > delta[t_len - 1][last] {
                last = i;
            }
        }
        let best = delta[t_len - 1][last];
        if !best.is_finite() {
            return None;
        }
        let mut path = vec![0usize; t_len];
        path[t_len - 1] = last;
        for t in (1..t_len).rev() {
            path[t - 1] = psi[t][path[t]];
        }
        Some((path, best))
    }

    /// Baum–Welch EM re-estimation. Returns the fitted
    /// model and the log-likelihood after each iteration
    /// (non-decreasing up to float noise). A state with
    /// zero expected occupancy keeps its previous
    /// transition/emission rows. Stops early when the
    /// log-likelihood gain falls below `tol`.
    pub fn baum_welch(
        &self,
        observations: &[usize],
        max_iterations: usize,
        tol: f64,
    ) -> Option<(Hmm, Vec<f64>)> {
        self.check_observations(observations)?;
        if max_iterations == 0
            || max_iterations > MAX_HMM_EM_ITERATIONS
            || !tol.is_finite()
            || tol < 0.0
            || (max_iterations as u128)
                * (observations.len() as u128)
                * (self.n_states() as u128)
                * (self.n_states() as u128)
                > MAX_LEAP12_WORK
        {
            return None;
        }
        let n = self.n_states();
        let symbols = self.n_symbols();
        let mut model = self.clone();
        let mut history = Vec::new();
        let mut previous = model.log_likelihood(observations)?;
        for _ in 0..max_iterations {
            let gamma = model.posterior(observations)?;
            let xi = model.expected_transitions(observations)?;
            let mut initial = gamma[0].clone();
            normalize_row(&mut initial)?;
            let mut transition = model.transition.clone();
            for i in 0..n {
                let denom: f64 = xi[i].iter().sum();
                if denom > 0.0 {
                    for j in 0..n {
                        transition[i][j] = xi[i][j] / denom;
                    }
                    normalize_row(&mut transition[i])?;
                }
            }
            let mut emission = model.emission.clone();
            for i in 0..n {
                let denom: f64 = gamma.iter().map(|g| g[i]).sum();
                if denom > 0.0 {
                    let mut row = vec![0.0; symbols];
                    for (t, &obs) in observations.iter().enumerate() {
                        row[obs] += gamma[t][i];
                    }
                    for v in row.iter_mut() {
                        *v /= denom;
                    }
                    normalize_row(&mut row)?;
                    emission[i] = row;
                }
            }
            model = Hmm::new(initial, transition, emission)?;
            let ll = model.log_likelihood(observations)?;
            history.push(ll);
            if ll - previous < tol {
                break;
            }
            previous = ll;
        }
        Some((model, history))
    }

    /// Seeded sample path: (states, observations), each of
    /// length `length`. Deterministic given `seed`.
    pub fn sample(&self, length: usize, seed: u64) -> Option<(Vec<usize>, Vec<usize>)> {
        if length == 0 || length > MAX_HMM_OBSERVATIONS {
            return None;
        }
        let mut rng = SplitMix64::new(seed);
        let draw = |rng: &mut SplitMix64, row: &[f64]| -> usize {
            let mut u = unit(rng);
            for (i, &p) in row.iter().enumerate() {
                if u < p {
                    return i;
                }
                u -= p;
            }
            row.len() - 1
        };
        let mut states = Vec::with_capacity(length);
        let mut observations = Vec::with_capacity(length);
        let mut state = draw(&mut rng, &self.initial);
        for t in 0..length {
            if t > 0 {
                state = draw(&mut rng, &self.transition[state]);
            }
            states.push(state);
            observations.push(draw(&mut rng, &self.emission[state]));
        }
        Some((states, observations))
    }
}

fn normalize_row(row: &mut [f64]) -> Option<()> {
    let sum: f64 = row.iter().sum();
    if !sum.is_finite() || sum <= 0.0 {
        return None;
    }
    for v in row.iter_mut() {
        *v /= sum;
    }
    Some(())
}

// ---------------------------------------------------------------------
// Seeded global optimisation over box bounds
// ---------------------------------------------------------------------

/// Outcome of a global optimisation run.
#[derive(Clone, Debug, PartialEq)]
pub struct GlobalOptimum {
    pub x: Vec<f64>,
    pub value: f64,
    pub evaluations: usize,
}

fn check_bounds(bounds: &[(f64, f64)], evaluations: usize) -> Option<()> {
    if bounds.is_empty()
        || bounds.len() > MAX_GLOBAL_OPT_DIM
        || bounds
            .iter()
            .any(|(lo, hi)| !lo.is_finite() || !hi.is_finite() || lo >= hi)
        || evaluations == 0
        || evaluations > MAX_GLOBAL_OPT_EVALUATIONS
    {
        return None;
    }
    Some(())
}

/// Objective wrapper: counts evaluations, maps non-finite
/// results to +∞ (a penalty, not a crash), tracks the best.
struct Objective<'a, F: FnMut(&[f64]) -> f64> {
    f: &'a mut F,
    evaluations: usize,
    best_x: Vec<f64>,
    best_value: f64,
}

impl<F: FnMut(&[f64]) -> f64> Objective<'_, F> {
    fn eval(&mut self, x: &[f64]) -> f64 {
        let raw = (self.f)(x);
        self.evaluations += 1;
        let value = if raw.is_finite() { raw } else { f64::INFINITY };
        if value < self.best_value {
            self.best_value = value;
            self.best_x = x.to_vec();
        }
        value
    }

    fn finish(self) -> Option<GlobalOptimum> {
        if !self.best_value.is_finite() {
            return None;
        }
        Some(GlobalOptimum {
            x: self.best_x,
            value: self.best_value,
            evaluations: self.evaluations,
        })
    }
}

fn random_point(rng: &mut SplitMix64, bounds: &[(f64, f64)]) -> Vec<f64> {
    bounds
        .iter()
        // Lerp form: hi - lo overflows for opposite-signed
        // huge bounds and the point landed at inf, outside
        // the box it claims to sample.
        .map(|(lo, hi)| {
            let u = unit(rng);
            lo * (1.0 - u) + hi * u
        })
        .collect()
}

fn clamp_point(x: &mut [f64], bounds: &[(f64, f64)]) {
    for (v, (lo, hi)) in x.iter_mut().zip(bounds) {
        *v = v.clamp(*lo, *hi);
    }
}

/// Simulated annealing with geometric cooling and a
/// shrinking Gaussian proposal. Temperature scale adapts
/// to the starting objective magnitude. Deterministic
/// given `seed`; uses at most `evaluations` evaluations.
pub fn simulated_annealing<F: FnMut(&[f64]) -> f64>(
    f: &mut F,
    bounds: &[(f64, f64)],
    seed: u64,
    evaluations: usize,
) -> Option<GlobalOptimum> {
    check_bounds(bounds, evaluations)?;
    let mut rng = SplitMix64::new(seed);
    let mut obj = Objective {
        f,
        evaluations: 0,
        best_x: Vec::new(),
        best_value: f64::INFINITY,
    };
    let mut x = random_point(&mut rng, bounds);
    let mut fx = obj.eval(&x);
    if evaluations == 1 {
        return obj.finish();
    }
    let t0 = if fx.is_finite() {
        (0.25 * (1.0 + fx.abs())).max(1e-12)
    } else {
        1.0
    };
    let t1 = t0 * 1e-6;
    let budget = evaluations - 1;
    for step in 0..budget {
        let frac = step as f64 / budget.max(1) as f64;
        let temperature = t0 * (t1 / t0).powf(frac);
        let sigma_frac = 0.30 * (1.0 - frac) + 0.001;
        let mut candidate = x.clone();
        for (v, (lo, hi)) in candidate.iter_mut().zip(bounds) {
            *v += approx_normal(&mut rng) * sigma_frac * (hi - lo);
        }
        clamp_point(&mut candidate, bounds);
        let fc = obj.eval(&candidate);
        let delta = fc - fx;
        if delta <= 0.0 || unit(&mut rng) < (-delta / temperature).exp() {
            x = candidate;
            fx = fc;
        }
    }
    obj.finish()
}

/// Differential evolution (rand/1/bin, F jittered in
/// [0.5, 1.0], CR = 0.9). Population is 15·dim clamped to
/// the budget; refuses a budget too small for 4 members.
pub fn differential_evolution<F: FnMut(&[f64]) -> f64>(
    f: &mut F,
    bounds: &[(f64, f64)],
    seed: u64,
    evaluations: usize,
) -> Option<GlobalOptimum> {
    check_bounds(bounds, evaluations)?;
    let dim = bounds.len();
    let pop_size = (15 * dim).min(evaluations);
    if pop_size < 4 {
        return None;
    }
    let mut rng = SplitMix64::new(seed);
    let mut obj = Objective {
        f,
        evaluations: 0,
        best_x: Vec::new(),
        best_value: f64::INFINITY,
    };
    let mut pop: Vec<Vec<f64>> = (0..pop_size)
        .map(|_| random_point(&mut rng, bounds))
        .collect();
    let mut fitness: Vec<f64> = pop.iter().map(|x| obj.eval(x)).collect();
    while obj.evaluations + pop_size <= evaluations {
        for i in 0..pop_size {
            // Three distinct donors, none equal to i.
            let mut donors = [0usize; 3];
            let mut picked = 0;
            while picked < 3 {
                let cand = (unit(&mut rng) * pop_size as f64) as usize % pop_size;
                if cand != i && !donors[..picked].contains(&cand) {
                    donors[picked] = cand;
                    picked += 1;
                }
            }
            let factor = 0.5 + 0.5 * unit(&mut rng);
            let j_rand = (unit(&mut rng) * dim as f64) as usize % dim;
            let mut trial = pop[i].clone();
            for d in 0..dim {
                if d == j_rand || unit(&mut rng) < 0.9 {
                    trial[d] = pop[donors[0]][d] + factor * (pop[donors[1]][d] - pop[donors[2]][d]);
                }
            }
            clamp_point(&mut trial, bounds);
            let ft = obj.eval(&trial);
            if ft <= fitness[i] {
                pop[i] = trial;
                fitness[i] = ft;
            }
            if obj.evaluations >= evaluations {
                break;
            }
        }
    }
    obj.finish()
}

/// Particle swarm optimisation (constriction-style
/// coefficients w = 0.729, c1 = c2 = 1.494, velocity
/// clamped to 20% of each bound width, positions clamped).
pub fn particle_swarm<F: FnMut(&[f64]) -> f64>(
    f: &mut F,
    bounds: &[(f64, f64)],
    seed: u64,
    evaluations: usize,
) -> Option<GlobalOptimum> {
    check_bounds(bounds, evaluations)?;
    let dim = bounds.len();
    if evaluations < 8 {
        return None;
    }
    let pop_size = (20 * dim).clamp(8, evaluations);
    let mut rng = SplitMix64::new(seed);
    let mut obj = Objective {
        f,
        evaluations: 0,
        best_x: Vec::new(),
        best_value: f64::INFINITY,
    };
    let mut pos: Vec<Vec<f64>> = (0..pop_size)
        .map(|_| random_point(&mut rng, bounds))
        .collect();
    let mut vel: Vec<Vec<f64>> = (0..pop_size)
        .map(|_| {
            bounds
                .iter()
                .map(|(lo, hi)| (unit(&mut rng) - 0.5) * 0.2 * (hi - lo))
                .collect()
        })
        .collect();
    let mut fitness: Vec<f64> = pos.iter().map(|x| obj.eval(x)).collect();
    let mut personal_best = pos.clone();
    let mut personal_fitness = fitness.clone();
    while obj.evaluations + pop_size <= evaluations {
        let global_best = obj.best_x.clone();
        for i in 0..pop_size {
            for d in 0..dim {
                let (lo, hi) = bounds[d];
                let vmax = 0.2 * (hi - lo);
                let r1 = unit(&mut rng);
                let r2 = unit(&mut rng);
                vel[i][d] = (0.729 * vel[i][d]
                    + 1.494 * r1 * (personal_best[i][d] - pos[i][d])
                    + 1.494 * r2 * (global_best[d] - pos[i][d]))
                    .clamp(-vmax, vmax);
                pos[i][d] = (pos[i][d] + vel[i][d]).clamp(lo, hi);
            }
            fitness[i] = obj.eval(&pos[i]);
            if fitness[i] < personal_fitness[i] {
                personal_fitness[i] = fitness[i];
                personal_best[i] = pos[i].clone();
            }
            if obj.evaluations >= evaluations {
                break;
            }
        }
    }
    obj.finish()
}

/// Real-coded genetic algorithm: tournament selection
/// (size 3), blend crossover, Gaussian mutation with
/// shrinking scale, elitism of the best two.
pub fn genetic_algorithm<F: FnMut(&[f64]) -> f64>(
    f: &mut F,
    bounds: &[(f64, f64)],
    seed: u64,
    evaluations: usize,
) -> Option<GlobalOptimum> {
    check_bounds(bounds, evaluations)?;
    let dim = bounds.len();
    if evaluations < 12 {
        return None;
    }
    let pop_size = (24 * dim).clamp(12, evaluations);
    let mut rng = SplitMix64::new(seed);
    let mut obj = Objective {
        f,
        evaluations: 0,
        best_x: Vec::new(),
        best_value: f64::INFINITY,
    };
    let mut pop: Vec<Vec<f64>> = (0..pop_size)
        .map(|_| random_point(&mut rng, bounds))
        .collect();
    let mut fitness: Vec<f64> = pop.iter().map(|x| obj.eval(x)).collect();
    let mut generation = 0usize;
    while obj.evaluations + pop_size <= evaluations {
        generation += 1;
        // Rank indices by fitness for elitism.
        let mut order: Vec<usize> = (0..pop_size).collect();
        order.sort_by(|&a, &b| {
            fitness[a]
                .partial_cmp(&fitness[b])
                .unwrap_or(Ordering::Equal)
        });
        let mut next_pop: Vec<Vec<f64>> = vec![pop[order[0]].clone(), pop[order[1]].clone()];
        let mutation_scale = 0.15 / (1.0 + 0.05 * generation as f64);
        let tournament = |rng: &mut SplitMix64, fitness: &[f64]| -> usize {
            let mut best = (unit(rng) * pop_size as f64) as usize % pop_size;
            for _ in 0..2 {
                let cand = (unit(rng) * pop_size as f64) as usize % pop_size;
                if fitness[cand] < fitness[best] {
                    best = cand;
                }
            }
            best
        };
        while next_pop.len() < pop_size {
            let p1 = tournament(&mut rng, &fitness);
            let p2 = tournament(&mut rng, &fitness);
            let mut child = vec![0.0; dim];
            for d in 0..dim {
                let blend = unit(&mut rng);
                child[d] = blend * pop[p1][d] + (1.0 - blend) * pop[p2][d];
                if unit(&mut rng) < 0.2 {
                    let (lo, hi) = bounds[d];
                    child[d] += approx_normal(&mut rng) * mutation_scale * (hi - lo);
                }
            }
            clamp_point(&mut child, bounds);
            next_pop.push(child);
        }
        pop = next_pop;
        fitness = pop.iter().map(|x| obj.eval(x)).collect();
    }
    obj.finish()
}

// ---------------------------------------------------------------------
// Time-series depth
// ---------------------------------------------------------------------

fn mean(values: &[f64]) -> f64 {
    // Scaled by the largest entry: the raw sum overflowed
    // for a constant 1e308 series.
    let scale = values.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    if scale == 0.0 {
        return 0.0;
    }
    let n = values.len() as f64;
    // Neumaier compensation: in input order the scaled
    // terms of [1, 1e308, -1e308] are [3e-309, 1/3, -1/3]
    // and the tiny term was absorbed by the 1/3 before
    // the -1/3 cancelled it, reporting mean 0 not 1/3.
    let (mut sum, mut compensation) = (0.0f64, 0.0f64);
    for v in values {
        let term = (v / scale) / n;
        let next = sum + term;
        if sum.abs() >= term.abs() {
            compensation += (sum - next) + term;
        } else {
            compensation += (term - next) + sum;
        }
        sum = next;
    }
    (sum + compensation) * scale
}

/// Centred series in units of its largest deviation, or
/// `None` for a constant series.
fn centred_deviations(values: &[f64]) -> Option<Vec<f64>> {
    let mu = mean(values);
    let scale = values
        .iter()
        .map(|v| (v / 2.0 - mu / 2.0).abs())
        .fold(0.0f64, f64::max);
    if scale == 0.0 || !scale.is_finite() {
        return None;
    }
    Some(
        values
            .iter()
            .map(|v| (v / 2.0 - mu / 2.0) / scale)
            .collect(),
    )
}

/// Autocorrelations at lags 0..=max_lag (biased estimator:
/// full-series mean, denominator Σ(x−x̄)², so lag 0 is 1).
/// Refuses a constant series (undefined correlation).
pub fn acf(values: &[f64], max_lag: usize) -> Option<Vec<f64>> {
    check_series(values, 3)?;
    if max_lag == 0 || max_lag > MAX_TS_LAG || max_lag >= values.len() {
        return None;
    }
    if (values.len() as u128) * (max_lag as u128) > MAX_LEAP12_WORK {
        return None;
    }
    // Autocorrelation is scale-invariant; compute it on
    // scaled deviations so squared terms cannot over/
    // underflow at extreme series scales.
    let dev = centred_deviations(values)?;
    let denom: f64 = dev.iter().map(|d| d * d).sum();
    if !denom.is_finite() || denom <= 0.0 {
        return None;
    }
    let mut out = Vec::with_capacity(max_lag + 1);
    for lag in 0..=max_lag {
        let numer: f64 = (lag..values.len()).map(|t| dev[t] * dev[t - lag]).sum();
        out.push(fin(numer / denom)?);
    }
    Some(out)
}

/// Partial autocorrelations at lags 1..=max_lag by the
/// Durbin–Levinson recursion on the sample ACF.
pub fn pacf(values: &[f64], max_lag: usize) -> Option<Vec<f64>> {
    let r = acf(values, max_lag)?;
    let mut phi: Vec<f64> = Vec::new(); // coefficients at current order
    let mut out = Vec::with_capacity(max_lag);
    for k in 1..=max_lag {
        let mut numer = r[k];
        let mut denom = 1.0;
        for j in 0..k - 1 {
            numer -= phi[j] * r[k - 1 - j];
            denom -= phi[j] * r[j + 1];
        }
        if !denom.is_finite() || denom.abs() < 1e-300 {
            return None;
        }
        let phi_kk = fin(numer / denom)?;
        let mut next = vec![0.0; k];
        for j in 0..k - 1 {
            next[j] = phi[j] - phi_kk * phi[k - 2 - j];
        }
        next[k - 1] = phi_kk;
        phi = next;
        out.push(phi_kk);
    }
    Some(out)
}

/// Lag-`lag` differencing applied `order` times
/// (order 0 returns a copy). Refuses when nothing remains.
pub fn difference(values: &[f64], lag: usize, order: usize) -> Option<Vec<f64>> {
    check_series(values, 1)?;
    if lag == 0 || lag > MAX_TS_LAG || order > 8 {
        return None;
    }
    let mut current = values.to_vec();
    for _ in 0..order {
        if current.len() <= lag {
            return None;
        }
        let mut next = Vec::with_capacity(current.len() - lag);
        for t in lag..current.len() {
            next.push(fin(current[t] - current[t - lag])?);
        }
        current = next;
    }
    Some(current)
}

/// Autoregression fit summary.
#[derive(Clone, Debug, PartialEq)]
pub struct ArFit {
    /// Coefficients phi_1..phi_p.
    pub coefficients: Vec<f64>,
    pub intercept: f64,
    /// One-step residuals over the fitted sample.
    pub residuals: Vec<f64>,
    /// Residual variance (MLE divisor, n).
    pub sigma2: f64,
    pub aic: f64,
    pub bic: f64,
    pub r_squared: f64,
}

/// Dense linear solve by Gaussian elimination with partial
/// pivoting (small systems: AR normal equations).
fn solve_small(a: &[Vec<f64>], b: &[f64]) -> Option<Vec<f64>> {
    let n = b.len();
    if n == 0 || a.len() != n || a.iter().any(|r| r.len() != n) {
        return None;
    }
    let mut m: Vec<Vec<f64>> = a.to_vec();
    let mut x: Vec<f64> = b.to_vec();
    for col in 0..n {
        let mut pivot = col;
        for r in col + 1..n {
            if m[r][col].abs() > m[pivot][col].abs() {
                pivot = r;
            }
        }
        if m[pivot][col].abs() < 1e-300 {
            return None;
        }
        m.swap(col, pivot);
        x.swap(col, pivot);
        let d = m[col][col];
        for r in col + 1..n {
            let f = m[r][col] / d;
            if f != 0.0 {
                for c in col..n {
                    m[r][c] -= f * m[col][c];
                }
                x[r] -= f * x[col];
            }
        }
    }
    let mut out = vec![0.0; n];
    for i in (0..n).rev() {
        let mut s = x[i];
        for c in i + 1..n {
            s -= m[i][c] * out[c];
        }
        out[i] = fin(s / m[i][i])?;
    }
    Some(out)
}

fn ar_fit_from(
    values: &[f64],
    order: usize,
    intercept: f64,
    coefficients: Vec<f64>,
) -> Option<ArFit> {
    let n = values.len() - order;
    let mut residuals = Vec::with_capacity(n);
    for t in order..values.len() {
        let mut predicted = intercept;
        for (j, phi) in coefficients.iter().enumerate() {
            predicted += phi * values[t - 1 - j];
        }
        residuals.push(fin(values[t] - predicted)?);
    }
    // SSE/SST in scaled units: squared residuals over/
    // underflowed at extreme series scales.
    let target = &values[order..];
    let mu = mean(target);
    let res_scale = residuals.iter().fold(0.0f64, |m, r| m.max(r.abs()));
    let dev_scale = target
        .iter()
        .map(|v| (v / 2.0 - mu / 2.0).abs())
        .fold(0.0f64, f64::max);
    let sse_scaled: f64 = if res_scale == 0.0 {
        0.0
    } else {
        residuals.iter().map(|r| (r / res_scale).powi(2)).sum()
    };
    let sst_scaled: f64 = if dev_scale == 0.0 {
        0.0
    } else {
        target
            .iter()
            .map(|v| ((v / 2.0 - mu / 2.0) / dev_scale).powi(2))
            .sum()
    };
    if !sse_scaled.is_finite() || !sst_scaled.is_finite() {
        return None;
    }
    // sigma2 = res_scale^2 * sse_scaled / n, ordered so a
    // representable result survives; it may still honestly
    // overflow/underflow when the variance itself is out
    // of f64 range, in which case the log form below is
    // what the criteria use.
    let sigma2 = (sse_scaled / n as f64 * res_scale) * res_scale;
    let r_squared = if sst_scaled > 0.0 && dev_scale > 0.0 {
        let ratio = (sse_scaled / sst_scaled) * (res_scale / (2.0 * dev_scale)).powi(2);
        1.0 - ratio
    } else {
        0.0
    };
    // Gaussian log-likelihood up to a constant; a perfect
    // fit (sigma2 = 0) reports -inf criteria honestly via
    // a floor instead of NaN.
    let log_sigma2 = if sse_scaled > 0.0 {
        (sse_scaled / n as f64).ln() + 2.0 * res_scale.ln()
    } else {
        -700.0
    };
    let params = (order + 2) as f64; // coefficients + intercept + sigma2
    Some(ArFit {
        coefficients,
        intercept,
        residuals,
        sigma2: fin(sigma2)?,
        aic: fin(n as f64 * log_sigma2 + 2.0 * params)?,
        bic: fin(n as f64 * log_sigma2 + params * (n as f64).ln())?,
        r_squared: fin(r_squared)?,
    })
}

/// Yule–Walker AR(p) fit: solves the Toeplitz system from
/// the sample autocorrelations; intercept centres the fit
/// on the series mean.
pub fn yule_walker_ar(values: &[f64], order: usize) -> Option<ArFit> {
    check_series(values, 4)?;
    if order == 0 || order > MAX_AR_ORDER || values.len() <= 2 * order {
        return None;
    }
    let r = acf(values, order)?;
    let mut a = vec![vec![0.0; order]; order];
    for i in 0..order {
        for j in 0..order {
            a[i][j] = r[i.abs_diff(j)];
        }
    }
    let coefficients = solve_small(&a, &r[1..])?;
    let mu = mean(values);
    let intercept = mu * (1.0 - coefficients.iter().sum::<f64>());
    ar_fit_from(values, order, fin(intercept)?, coefficients)
}

/// OLS AR(p) fit (conditional least squares), with or
/// without an intercept.
pub fn ar_ols_fit(values: &[f64], order: usize, intercept: bool) -> Option<ArFit> {
    check_series(values, 4)?;
    if order == 0 || order > MAX_AR_ORDER || values.len() <= 2 * order + 2 {
        return None;
    }
    let offset = usize::from(intercept);
    let k = order + offset;
    // Work budget: series length x order^2 normal-equation
    // inner iterations (100k x 64^2 was ~422M with a row
    // allocation per observation).
    if (values.len() as u128) * (k as u128) * (k as u128) > MAX_LEAP12_WORK {
        return None;
    }
    // Coefficients are scale-invariant; fit on the series
    // scaled by its largest entry so normal-equation
    // entries cannot over/underflow, then scale the
    // intercept back.
    let scale = values.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    if scale == 0.0 {
        return None;
    }
    let scaled: Vec<f64> = values.iter().map(|v| v / scale).collect();
    let mut xtx = vec![vec![0.0; k]; k];
    let mut xty = vec![0.0; k];
    let mut row = vec![0.0; k];
    for t in order..scaled.len() {
        if intercept {
            row[0] = 1.0;
        }
        for j in 0..order {
            row[offset + j] = scaled[t - 1 - j];
        }
        for i in 0..k {
            xty[i] += row[i] * scaled[t];
            for j in 0..k {
                xtx[i][j] += row[i] * row[j];
            }
        }
    }
    if xtx.iter().flatten().any(|v| !v.is_finite()) || xty.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let beta = solve_small(&xtx, &xty)?;
    let (intercept_value, coefficients) = if intercept {
        (fin(beta[0] * scale)?, beta[1..].to_vec())
    } else {
        (0.0, beta)
    };
    ar_fit_from(values, order, intercept_value, coefficients)
}

/// Recursive multi-step AR forecast from the tail of
/// `history` (which must hold at least `order` values).
/// Refuses if the recursion diverges to non-finite values.
pub fn ar_forecast(
    history: &[f64],
    intercept: f64,
    coefficients: &[f64],
    horizon: usize,
) -> Option<Vec<f64>> {
    check_series(history, 1)?;
    if coefficients.is_empty()
        || coefficients.len() > MAX_AR_ORDER
        || coefficients.iter().any(|v| !v.is_finite())
        || !intercept.is_finite()
        || history.len() < coefficients.len()
        || horizon == 0
        || horizon > MAX_FORECAST_HORIZON
    {
        return None;
    }
    let mut buffer: Vec<f64> = history.to_vec();
    let mut out = Vec::with_capacity(horizon);
    for _ in 0..horizon {
        let t = buffer.len();
        let mut predicted = intercept;
        for (j, phi) in coefficients.iter().enumerate() {
            predicted += phi * buffer[t - 1 - j];
        }
        let predicted = fin(predicted)?;
        buffer.push(predicted);
        out.push(predicted);
    }
    Some(out)
}

/// Ljung–Box portmanteau test: (Q, p-value) for residual
/// autocorrelation up to `lags`, with `model_df` fitted
/// parameters subtracted from the chi-square degrees of
/// freedom (0 for a raw series).
pub fn ljung_box(values: &[f64], lags: usize, model_df: usize) -> Option<(f64, f64)> {
    if lags == 0 || lags > MAX_TS_LAG || model_df >= lags {
        return None;
    }
    let r = acf(values, lags)?;
    let n = values.len() as f64;
    let mut q = 0.0;
    for (lag, &rho) in r.iter().enumerate().skip(1) {
        q += rho * rho / (n - lag as f64);
    }
    q *= n * (n + 2.0);
    let df = (lags - model_df) as f64;
    let p_value = 1.0 - crate::analysis::chi_square_cdf(q, df)?;
    Some((fin(q)?, fin(p_value.clamp(0.0, 1.0))?))
}

/// Holt–Winters additive-seasonal result.
#[derive(Clone, Debug, PartialEq)]
pub struct HoltWinters {
    /// One-step fitted values over the sample.
    pub fitted: Vec<f64>,
    pub forecast: Vec<f64>,
    pub level: f64,
    pub trend: f64,
    /// Final seasonal indices (length = period).
    pub seasonal: Vec<f64>,
}

/// Holt–Winters exponential smoothing with additive trend
/// and additive seasonality. Needs at least two full
/// seasons to initialise level/trend/seasonal indices.
pub fn holt_winters_additive(
    values: &[f64],
    period: usize,
    alpha: f64,
    beta: f64,
    gamma: f64,
    horizon: usize,
) -> Option<HoltWinters> {
    check_series(values, 4)?;
    if !(2..=MAX_SEASONAL_PERIOD).contains(&period)
        || values.len() < 2 * period
        || [alpha, beta, gamma]
            .iter()
            .any(|v| !v.is_finite() || *v < 0.0 || *v > 1.0)
        || horizon == 0
        || horizon > MAX_FORECAST_HORIZON
    {
        return None;
    }
    let first_mean = mean(&values[..period]);
    let second_mean = mean(&values[period..2 * period]);
    let mut level = first_mean;
    // Halved difference: second - first overflowed for
    // opposite-extreme season means although the trend
    // (divided by period) is representable.
    let mut trend = (second_mean / 2.0 - first_mean / 2.0) / (period as f64 / 2.0);
    let mut seasonal: Vec<f64> = values[..period].iter().map(|v| v - first_mean).collect();
    let mut fitted = Vec::with_capacity(values.len());
    for (t, &y) in values.iter().enumerate() {
        let s = seasonal[t % period];
        fitted.push(fin(level + trend + s)?);
        let new_level = alpha * (y - s) + (1.0 - alpha) * (level + trend);
        let new_trend = beta * (new_level - level) + (1.0 - beta) * trend;
        seasonal[t % period] = gamma * (y - new_level) + (1.0 - gamma) * s;
        level = fin(new_level)?;
        trend = fin(new_trend)?;
    }
    let n = values.len();
    let mut forecast = Vec::with_capacity(horizon);
    for h in 1..=horizon {
        let s = seasonal[(n + h - 1) % period];
        forecast.push(fin(level + h as f64 * trend + s)?);
    }
    Some(HoltWinters {
        fitted,
        forecast,
        level,
        trend,
        seasonal,
    })
}

fn check_garch(omega: f64, alpha: f64, beta: f64) -> Option<()> {
    if !omega.is_finite()
        || omega <= 0.0
        || !alpha.is_finite()
        || alpha < 0.0
        || !beta.is_finite()
        || beta < 0.0
        || alpha + beta >= 1.0
    {
        return None;
    }
    Some(())
}

/// GARCH(1,1) conditional variances σ²_t for a return
/// series (assumed zero-mean; demean first if needed),
/// starting from the unconditional variance unless
/// `initial_variance` is given. Stationarity
/// (alpha + beta < 1) is required.
pub fn garch11_variances(
    returns: &[f64],
    omega: f64,
    alpha: f64,
    beta: f64,
    initial_variance: Option<f64>,
) -> Option<Vec<f64>> {
    check_series(returns, 1)?;
    check_garch(omega, alpha, beta)?;
    let mut variance = match initial_variance {
        Some(v) => {
            if !v.is_finite() || v <= 0.0 {
                return None;
            }
            v
        }
        None => omega / (1.0 - alpha - beta),
    };
    let mut out = Vec::with_capacity(returns.len());
    for &r in returns {
        out.push(fin(variance)?);
        // (alpha*r)*r: alpha*r*r overflowed for tiny alpha
        // and huge r with a finite product.
        variance = omega + (alpha * r) * r + beta * variance;
        if !variance.is_finite() || variance <= 0.0 {
            return None;
        }
    }
    Some(out)
}

/// Gaussian log-likelihood of a return series under
/// GARCH(1,1) parameters (for caller-side fitting).
pub fn garch11_log_likelihood(returns: &[f64], omega: f64, alpha: f64, beta: f64) -> Option<f64> {
    let variances = garch11_variances(returns, omega, alpha, beta, None)?;
    let mut ll = 0.0;
    for (&r, &v) in returns.iter().zip(&variances) {
        // ln(2pi) + ln(v), not ln(2pi*v): the product
        // overflowed before the logarithm at huge variance.
        // (r/sqrt(v))^2 likewise avoids r*r overflow.
        let z = r / v.sqrt();
        ll += -0.5 * ((2.0 * std::f64::consts::PI).ln() + v.ln() + z * z);
    }
    fin(ll)
}

/// Multi-step GARCH(1,1) variance forecasts: step 1 uses
/// the last observed return, later steps mean-revert to
/// the unconditional variance.
pub fn garch11_forecast(
    returns: &[f64],
    omega: f64,
    alpha: f64,
    beta: f64,
    horizon: usize,
) -> Option<Vec<f64>> {
    check_series(returns, 1)?;
    check_garch(omega, alpha, beta)?;
    if horizon == 0 || horizon > MAX_FORECAST_HORIZON {
        return None;
    }
    let variances = garch11_variances(returns, omega, alpha, beta, None)?;
    let last_return = *returns.last()?;
    let last_variance = *variances.last()?;
    let unconditional = omega / (1.0 - alpha - beta);
    let mut out = Vec::with_capacity(horizon);
    let mut next = omega + (alpha * last_return) * last_return + beta * last_variance;
    for _ in 0..horizon {
        out.push(fin(next)?);
        next = unconditional + (alpha + beta) * (next - unconditional);
    }
    Some(out)
}

/// EWMA (RiskMetrics) volatility path: σ_t from returns
/// before t, seeded with the first squared return.
/// `lambda` in (0, 1); 0.94 is the daily RiskMetrics value.
pub fn ewma_volatility(returns: &[f64], lambda: f64) -> Option<Vec<f64>> {
    check_series(returns, 2)?;
    if !lambda.is_finite() || lambda <= 0.0 || lambda >= 1.0 {
        return None;
    }
    // Variance recursion in ScaledFloat: scaling by the
    // global max return flushed an early tiny return's
    // seeded variance to 0 when a huge return came later,
    // zeroing the early volatility path (proof20); raw
    // squares over/underflow at extreme scales.
    use crate::numeric::ScaledFloat;
    let first = ScaledFloat::from_f64(returns[0]);
    let mut variance = first.mul(first);
    let mut out = Vec::with_capacity(returns.len());
    for &r in returns {
        out.push(variance.sqrt().to_f64()?);
        let scaled = ScaledFloat::from_f64(r);
        variance = variance
            .mul_f64(lambda)
            .add(scaled.mul(scaled).mul_f64(1.0 - lambda));
        if !variance.is_finite() {
            return None;
        }
    }
    Some(out)
}

/// Classical additive seasonal decomposition.
#[derive(Clone, Debug, PartialEq)]
pub struct SeasonalDecomposition {
    /// Centred moving-average trend; `None` at the edges
    /// where the window does not fit.
    pub trend: Vec<Option<f64>>,
    /// Seasonal indices (length = period, summing to ~0).
    pub seasonal: Vec<f64>,
    /// Remainder where the trend exists.
    pub remainder: Vec<Option<f64>>,
}

/// Additive decomposition by centred moving average
/// (2×period MA for even periods).
pub fn seasonal_decompose_additive(values: &[f64], period: usize) -> Option<SeasonalDecomposition> {
    check_series(values, 4)?;
    if !(2..=MAX_SEASONAL_PERIOD).contains(&period) || values.len() < 2 * period {
        return None;
    }
    let n = values.len();
    let half = period / 2;
    // Decompose in units of the largest entry (the
    // decomposition is linear) with prefix sums: window
    // sums overflowed on a constant huge series, and
    // recomputing each centred window was O(n * period).
    let scale = values.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    if scale == 0.0 {
        return Some(SeasonalDecomposition {
            trend: (0..n)
                .map(|t| {
                    if t >= half && t + half < n {
                        Some(0.0)
                    } else {
                        None
                    }
                })
                .collect(),
            seasonal: vec![0.0; period],
            remainder: (0..n)
                .map(|t| {
                    if t >= half && t + half < n {
                        Some(0.0)
                    } else {
                        None
                    }
                })
                .collect(),
        });
    }
    let scaled: Vec<f64> = values.iter().map(|v| v / scale).collect();
    let mut prefix = vec![0.0f64; n + 1];
    for i in 0..n {
        prefix[i + 1] = prefix[i] + scaled[i];
    }
    let mut trend_scaled: Vec<Option<f64>> = vec![None; n];
    for t in half..n.saturating_sub(half) {
        // For even periods the centred window spans
        // period+1 points with half weights at the ends;
        // for odd periods a plain period window centred
        // at t (half = (period-1)/2 on each side).
        let value = if period % 2 == 0 {
            if t + half >= n {
                continue;
            }
            let window = prefix[t + half + 1] - prefix[t - half];
            (window - 0.5 * scaled[t - half] - 0.5 * scaled[t + half]) / period as f64
        } else {
            (prefix[t + half + 1] - prefix[t - half]) / period as f64
        };
        trend_scaled[t] = Some(fin(value)?);
    }
    let mut seasonal_scaled = vec![0.0; period];
    let mut counts = vec![0usize; period];
    for t in 0..n {
        if let Some(tr) = trend_scaled[t] {
            seasonal_scaled[t % period] += scaled[t] - tr;
            counts[t % period] += 1;
        }
    }
    if counts.iter().any(|&c| c == 0) {
        return None;
    }
    for (s, &c) in seasonal_scaled.iter_mut().zip(&counts) {
        *s /= c as f64;
    }
    let offset = mean(&seasonal_scaled);
    for s in seasonal_scaled.iter_mut() {
        *s -= offset;
    }
    let trend: Vec<Option<f64>> = trend_scaled
        .iter()
        .map(|tr| tr.map(|v| v * scale))
        .collect();
    let seasonal: Vec<f64> = seasonal_scaled.iter().map(|v| v * scale).collect();
    let remainder: Vec<Option<f64>> = (0..n)
        .map(|t| trend_scaled[t].map(|tr| (scaled[t] - tr - seasonal_scaled[t % period]) * scale))
        .collect();
    if trend.iter().flatten().any(|v| !v.is_finite())
        || seasonal.iter().any(|v| !v.is_finite())
        || remainder.iter().flatten().any(|v| !v.is_finite())
    {
        return None;
    }
    Some(SeasonalDecomposition {
        trend,
        seasonal,
        remainder,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64, tol: f64) {
        assert!((a - b).abs() <= tol, "{a} vs {b} (tol {tol})");
    }

    fn big(s: &str) -> BigInt {
        BigInt::parse_decimal(s).unwrap()
    }

    #[test]
    fn bigint_parse_format_roundtrip() {
        for s in [
            "0",
            "1",
            "-1",
            "123456789012345678901234567890",
            "-987654321098765432109876543210123456789",
            "100000000000000000000000000000000000000000000000000",
        ] {
            assert_eq!(big(s).to_decimal_string(), s);
        }
        assert_eq!(big("+42").to_decimal_string(), "42");
        assert_eq!(big("  -007 ").to_decimal_string(), "-7");
        assert_eq!(big("-0").signum(), 0);
        assert!(BigInt::parse_decimal("").is_none());
        assert!(BigInt::parse_decimal("12a3").is_none());
        assert!(BigInt::parse_decimal("1_000").is_none());
        assert!(BigInt::parse_decimal(&"9".repeat(MAX_BIGINT_DIGITS + 1)).is_none());
        let hex = BigInt::parse_hex("0xdeadBEEF").unwrap();
        assert_eq!(hex.to_decimal_string(), "3735928559");
        assert_eq!(hex.to_hex_string(), "deadbeef");
        assert_eq!(big("-255").to_hex_string(), "-ff");
        assert_eq!(BigInt::parse_hex("-0xff").unwrap(), big("-255"));
        assert!(BigInt::parse_hex("0xzz").is_none());
        assert_eq!(BigInt::from_i128(i128::MIN).to_i128(), Some(i128::MIN));
        assert_eq!(
            big("170141183460469231731687303715884105727").to_i128(),
            Some(i128::MAX)
        );
        assert!(big("170141183460469231731687303715884105728")
            .to_i128()
            .is_none());
        close(big("123456789").to_f64_approx().unwrap(), 123456789.0, 1.0);
    }

    #[test]
    fn bigint_arithmetic_exact() {
        let a = big("123456789012345678901234567890");
        let b = big("98765432109876543210");
        assert_eq!(
            a.add(&b).unwrap().to_decimal_string(),
            "123456789111111111011111111100"
        );
        assert_eq!(a.sub(&b).unwrap().add(&b).unwrap(), a);
        assert_eq!(
            big("99999999999999999999")
                .mul(&big("99999999999999999999"))
                .unwrap()
                .to_decimal_string(),
            "9999999999999999999800000000000000000001"
        );
        // (10^30 - 1) / (10^10 - 1) pattern and remainder.
        let (q, r) = big("1000000000000000000000000000000")
            .divmod(&big("9999999999"))
            .unwrap();
        assert_eq!(
            q.mul(&big("9999999999")).unwrap().add(&r).unwrap(),
            big("1000000000000000000000000000000")
        );
        assert!(r.signum() >= 0 && r < big("9999999999"));
        // Truncated vs Euclidean division signs.
        let (q, r) = big("-17").divmod(&big("5")).unwrap();
        assert_eq!((q.to_i128(), r.to_i128()), (Some(-3), Some(-2)));
        let (q, r) = big("-17").divmod_euclid(&big("5")).unwrap();
        assert_eq!((q.to_i128(), r.to_i128()), (Some(-4), Some(3)));
        let (q, r) = big("17").divmod_euclid(&big("-5")).unwrap();
        assert_eq!((q.to_i128(), r.to_i128()), (Some(-3), Some(2)));
        assert!(big("1").divmod(&BigInt::zero()).is_none());
        // Ordering across signs and magnitudes.
        assert!(big("-100000000000000000000") < big("-2"));
        assert!(big("-2") < BigInt::zero());
        assert!(big("100000000000000000000") > big("99999999999999999999"));
        // Shifts.
        assert_eq!(
            BigInt::one().shl(256).unwrap().to_decimal_string(),
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
        );
        assert_eq!(big("-1024").shr(3), big("-128"));
        assert_eq!(big("7").shr(100), BigInt::zero());
        assert!(BigInt::one().shl(MAX_BIGINT_LIMBS * 32).is_none());
        assert_eq!(big("0").bit_len(), 0);
        assert_eq!(big("255").bit_len(), 8);
        assert!(big("256").test_bit(8) && !big("256").test_bit(7));
    }

    #[test]
    fn bigint_number_theory() {
        assert_eq!(
            bigint_factorial(50).unwrap().to_decimal_string(),
            "30414093201713378043612608166064768844377641568960512000000000000"
        );
        let f100 = bigint_factorial(100).unwrap().to_decimal_string();
        assert_eq!(f100.len(), 158);
        assert!(f100.ends_with(&"0".repeat(24)));
        assert_eq!(
            bigint_binomial(100, 50).unwrap().to_decimal_string(),
            "100891344545564193334812497256"
        );
        assert_eq!(bigint_binomial(10, 20).unwrap(), BigInt::zero());
        assert_eq!(bigint_binomial(52, 5).unwrap(), big("2598960")); // poker hands
        assert_eq!(big("2").pow(256).unwrap(), BigInt::one().shl(256).unwrap());
        assert_eq!(big("-3").pow(5).unwrap(), big("-243"));
        assert_eq!(big("0").pow(0).unwrap(), BigInt::one());
        assert!(big("10").pow(100_000).is_none()); // past limb cap
        assert!(big("2").pow(MAX_BIGINT_EXPONENT + 1).is_none());
        // RSA textbook example: 65^17 mod 3233 = 2790, inverse exponent 2753.
        assert_eq!(
            big("65").modpow(&big("17"), &big("3233")).unwrap(),
            big("2790")
        );
        assert_eq!(
            big("2790").modpow(&big("2753"), &big("3233")).unwrap(),
            big("65")
        );
        assert_eq!(big("17").mod_inverse(&big("3120")).unwrap(), big("2753"));
        assert!(big("6").mod_inverse(&big("9")).is_none());
        let a = big("1234567891011121314151617181920");
        let b = big("987654321987654321");
        let (g, x, y) = a.extended_gcd(&b).unwrap();
        assert_eq!(g, a.gcd(&b).unwrap());
        assert_eq!(x.mul(&a).unwrap().add(&y.mul(&b).unwrap()).unwrap(), g);
        assert_eq!(big("48").lcm(&big("36")).unwrap(), big("144"));
        assert_eq!(big("0").lcm(&big("36")).unwrap(), BigInt::zero());
        // Integer square root.
        let n = big("15241578750190521"); // 123456789^2
        assert_eq!(n.isqrt().unwrap(), big("123456789"));
        assert_eq!(
            n.add(&BigInt::one()).unwrap().isqrt().unwrap(),
            big("123456789")
        );
        assert_eq!(n.is_square().unwrap(), true);
        assert_eq!(n.add(&BigInt::one()).unwrap().is_square().unwrap(), false);
        assert!(big("-4").isqrt().is_none());
        let huge = BigInt::one().shl(10_000).unwrap();
        assert_eq!(huge.isqrt().unwrap(), BigInt::one().shl(5_000).unwrap());
    }

    #[test]
    fn bigint_primality_and_hostile_caps() {
        assert_eq!(big("2").is_probable_prime().unwrap(), true);
        assert_eq!(big("561").is_probable_prime().unwrap(), false); // Carmichael
        assert_eq!(big("2047").is_probable_prime().unwrap(), false); // 23*89
        assert_eq!(big("1").is_probable_prime().unwrap(), false);
        assert_eq!(big("-7").is_probable_prime().unwrap(), false);
        // Mersenne prime 2^127 - 1 and a large composite.
        let m127 = BigInt::one().shl(127).unwrap().sub(&BigInt::one()).unwrap();
        assert_eq!(m127.is_probable_prime().unwrap(), true);
        let composite = m127.mul(&big("3")).unwrap();
        assert_eq!(composite.is_probable_prime().unwrap(), false);
        assert_eq!(bigint_next_prime(&big("100"), 100).unwrap(), big("101"));
        assert_eq!(
            bigint_next_prime(&big("1000000"), 100).unwrap(),
            big("1000003")
        );
        assert_eq!(bigint_next_prime(&big("-50"), 10).unwrap(), big("2"));
        assert!(bigint_next_prime(&big("100"), 0).is_none());
        // Multiplication past the cap refuses before allocating.
        let big_limb = BigInt::one().shl(16_000).unwrap();
        assert!(big_limb.mul(&big_limb).is_none());
        assert!(bigint_factorial(MAX_BIGINT_FACTORIAL_N).is_none());
        // Modular exponentiation work cap.
        let modulus = BigInt::one()
            .shl(16_000)
            .unwrap()
            .add(&BigInt::one())
            .unwrap();
        assert!(big("2").modpow(&modulus, &modulus).is_none());
        assert!(big("2").modpow(&big("-1"), &big("7")).is_none());
        assert!(big("2").modpow(&big("3"), &big("0")).is_none());
    }

    #[test]
    fn pde_heat_explicit_and_crank_nicolson() {
        let n = 101;
        let dx = 0.01;
        let initial: Vec<f64> = (0..n)
            .map(|i| (std::f64::consts::PI * i as f64 * dx).sin())
            .collect();
        // Exact: u(x,t) = exp(-pi^2 t) sin(pi x), alpha = 1.
        let dt = 0.4 * dx * dx;
        let steps = 2500; // t = 0.1
        let sol =
            heat_explicit(&initial, 1.0, dx, dt, steps, Boundary::Dirichlet(0.0, 0.0)).unwrap();
        let exact_mid = (-std::f64::consts::PI.powi(2) * 0.1).exp();
        close(sol.values[n / 2], exact_mid, 2e-3);
        close(sol.values[0], 0.0, 1e-15);
        // Crank-Nicolson with a much larger step agrees.
        let cn = heat_crank_nicolson(&initial, 1.0, dx, 0.001, 100, Boundary::Dirichlet(0.0, 0.0))
            .unwrap();
        close(cn.values[n / 2], exact_mid, 2e-3);
        // Unstable explicit step and periodic CN refuse.
        assert!(heat_explicit(&initial, 1.0, dx, dx * dx, 1, Boundary::Periodic).is_none());
        assert!(heat_crank_nicolson(&initial, 1.0, dx, dt, 1, Boundary::Periodic).is_none());
        close(heat_stability_limit(1.0, dx).unwrap(), dx * dx / 2.0, 1e-18);
        // Periodic heat conserves the mean and decays the max.
        let bump: Vec<f64> = (0..64)
            .map(|i| (-((i as f64 - 32.0) / 6.0).powi(2)).exp())
            .collect();
        let mean_before = mean(&bump);
        let diffused = heat_explicit(&bump, 0.1, 0.05, 0.001, 500, Boundary::Periodic).unwrap();
        close(mean(&diffused.values), mean_before, 1e-9);
        assert!(diffused.max_abs < 1.0 && diffused.max_abs > mean_before);
        // Neumann: total heat is conserved (trapezoidal
        // weighting, half-weight ends), profile flattens.
        let trap_mean = |v: &[f64]| {
            (v.iter().sum::<f64>() - 0.5 * (v[0] + v[v.len() - 1])) / (v.len() - 1) as f64
        };
        let flat =
            heat_crank_nicolson(&bump, 0.1, 0.05, 0.01, 2000, Boundary::NeumannZero).unwrap();
        close(trap_mean(&flat.values), trap_mean(&bump), 1e-9);
        assert!(total_variation(&flat.values).unwrap() < 0.01);
        // Hostile inputs.
        assert!(heat_explicit(&[1.0, f64::NAN, 0.0], 1.0, dx, dt, 1, Boundary::Periodic).is_none());
        assert!(
            heat_explicit(&initial, 1.0, dx, dt, MAX_PDE_STEPS + 1, Boundary::Periodic).is_none()
        );
        assert!(heat_explicit(
            &vec![0.0; MAX_PDE_POINTS + 1],
            1.0,
            dx,
            dt,
            1,
            Boundary::Periodic
        )
        .is_none());
    }

    #[test]
    fn pde_wave_and_advection() {
        let n = 101;
        let dx = 0.01;
        let initial: Vec<f64> = (0..n)
            .map(|i| (std::f64::consts::PI * i as f64 * dx).sin())
            .collect();
        let velocity = vec![0.0; n];
        // Standing wave: after half a period (t=1, c=1) the
        // profile flips sign.
        let sol = wave_explicit(
            &initial,
            &velocity,
            1.0,
            dx,
            0.005,
            200,
            Boundary::Dirichlet(0.0, 0.0),
        )
        .unwrap();
        close(sol.values[n / 2], -1.0, 0.02);
        // CFL violation refuses.
        assert!(wave_explicit(&initial, &velocity, 1.0, dx, 0.02, 1, Boundary::Periodic).is_none());
        close(courant_number(-2.0, 0.01, 0.005).unwrap(), 1.0, 1e-12);
        // Advection: a periodic sine travels right at speed a;
        // after t with a*t = 0.25 of the domain the peak has
        // moved a quarter domain, mass conserved.
        let m = 200;
        let dx2 = 1.0 / m as f64;
        let wave: Vec<f64> = (0..m)
            .map(|i| (2.0 * std::f64::consts::PI * i as f64 * dx2).sin())
            .collect();
        let adv = advection_upwind(&wave, 1.0, dx2, 0.5 * dx2, 100, Boundary::Periodic).unwrap();
        close(mean(&adv.values), mean(&wave), 1e-9);
        let peak = adv
            .values
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap())
            .map(|(i, _)| i)
            .unwrap();
        // Initial peak at i=50; shifted by 50 cells to ~100.
        assert!((peak as i64 - 100).abs() <= 2, "peak at {peak}");
        assert!(adv.max_abs <= 1.0 && adv.max_abs > 0.8);
        // Negative velocity travels left; CFL refuses.
        let left = advection_upwind(&wave, -1.0, dx2, 0.5 * dx2, 100, Boundary::Periodic).unwrap();
        let peak_left = left
            .values
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap())
            .map(|(i, _)| i)
            .unwrap();
        assert!(peak_left <= 2 || peak_left >= m - 2, "peak at {peak_left}");
        assert!(advection_upwind(&wave, 3.0, dx2, dx2, 1, Boundary::Periodic).is_none());
    }

    #[test]
    fn pde_poisson_and_laplace() {
        // Manufactured: u = sin(pi x) sin(pi y),
        // laplacian u = -2 pi^2 u, zero boundary.
        let n = 33;
        let h = 1.0 / (n - 1) as f64;
        let mut rhs = vec![vec![0.0; n]; n];
        for i in 0..n {
            for j in 0..n {
                let exact = (std::f64::consts::PI * i as f64 * h).sin()
                    * (std::f64::consts::PI * j as f64 * h).sin();
                rhs[i][j] = -2.0 * std::f64::consts::PI.powi(2) * exact;
            }
        }
        let initial = vec![vec![0.0; n]; n];
        let (u, iterations, residual) =
            poisson_2d_sor(&initial, &rhs, h, 1.8, 1e-11, 10_000).unwrap();
        close(u[n / 2][n / 2], 1.0, 5e-3);
        assert!(iterations > 0 && residual < 1e-11);
        // Laplace: top edge 1, others 0 -> centre 0.25 by symmetry.
        let mut boundary = vec![vec![0.0; 21]; 21];
        for v in boundary[0].iter_mut() {
            *v = 1.0;
        }
        let (u, _, _) = laplace_2d(&boundary, 1.7, 1e-12, 10_000).unwrap();
        close(u[10][10], 0.25, 1e-3);
        // Discrete maximum principle.
        assert!(u
            .iter()
            .flatten()
            .all(|v| *v >= -1e-12 && *v <= 1.0 + 1e-12));
        // Non-convergence and bad omega refuse.
        assert!(laplace_2d(&boundary, 1.7, 1e-15, 2).is_none());
        assert!(laplace_2d(&boundary, 2.0, 1e-9, 100).is_none());
        assert!(laplace_2d(&vec![vec![0.0; 300]; 300], 1.5, 1e-9, 10).is_none());
    }

    fn weather_hmm() -> Hmm {
        Hmm::new(
            vec![0.6, 0.4],
            vec![vec![0.7, 0.3], vec![0.4, 0.6]],
            vec![vec![0.9, 0.1], vec![0.2, 0.8]],
        )
        .unwrap()
    }

    #[test]
    fn hmm_forward_posterior_viterbi_vs_brute_force() {
        let model = weather_hmm();
        let obs = [0usize, 1, 1, 0, 1];
        // Brute force over all 32 state paths.
        let mut total = 0.0;
        let mut best = (0.0f64, Vec::new());
        let mut posterior0 = [0.0; 2];
        for mask in 0..32usize {
            let path: Vec<usize> = (0..5).map(|t| (mask >> t) & 1).collect();
            let mut p = model.initial()[path[0]] * model.emission()[path[0]][obs[0]];
            for t in 1..5 {
                p *= model.transition()[path[t - 1]][path[t]] * model.emission()[path[t]][obs[t]];
            }
            total += p;
            posterior0[path[0]] += p;
            if p > best.0 {
                best = (p, path);
            }
        }
        close(model.log_likelihood(&obs).unwrap(), total.ln(), 1e-12);
        let gamma = model.posterior(&obs).unwrap();
        for row in &gamma {
            close(row.iter().sum(), 1.0, 1e-12);
        }
        close(gamma[0][0], posterior0[0] / total, 1e-12);
        close(gamma[0][1], posterior0[1] / total, 1e-12);
        let (path, logp) = model.viterbi(&obs).unwrap();
        assert_eq!(path, best.1);
        close(logp, best.0.ln(), 1e-12);
        // Expected transitions: total mass = T - 1.
        let xi = model.expected_transitions(&obs).unwrap();
        close(xi.iter().flatten().sum(), 4.0, 1e-9);
        // Invalid models / observations refuse.
        assert!(Hmm::new(
            vec![0.5, 0.6],
            vec![vec![0.5, 0.5]; 2],
            vec![vec![0.5, 0.5]; 2]
        )
        .is_none());
        assert!(Hmm::new(vec![1.0], vec![vec![1.0]], vec![vec![1.0, 0.0]]).is_some());
        assert!(model.log_likelihood(&[2]).is_none());
        assert!(model.log_likelihood(&[]).is_none());
        // Zero-probability sequence refuses.
        let deterministic = Hmm::new(
            vec![1.0, 0.0],
            vec![vec![1.0, 0.0], vec![0.0, 1.0]],
            vec![vec![1.0, 0.0], vec![0.0, 1.0]],
        )
        .unwrap();
        assert!(deterministic.log_likelihood(&[1]).is_none());
        assert!(deterministic.viterbi(&[1]).is_none());
        close(
            deterministic.log_likelihood(&[0, 0, 0]).unwrap(),
            0.0,
            1e-15,
        );
    }

    #[test]
    fn hmm_baum_welch_and_sampling() {
        let truth = weather_hmm();
        let (states, obs) = truth.sample(600, 42).unwrap();
        assert_eq!(states.len(), 600);
        // Deterministic sampling.
        assert_eq!(truth.sample(600, 42).unwrap().1, obs);
        assert_ne!(truth.sample(600, 43).unwrap().1, obs);
        // Start from a perturbed model; EM must improve the
        // likelihood monotonically and stay stochastic.
        let start = Hmm::new(
            vec![0.5, 0.5],
            vec![vec![0.5, 0.5], vec![0.5, 0.5]],
            vec![vec![0.6, 0.4], vec![0.4, 0.6]],
        )
        .unwrap();
        let before = start.log_likelihood(&obs).unwrap();
        let (fitted, history) = start.baum_welch(&obs, 60, 1e-9).unwrap();
        assert!(!history.is_empty());
        for pair in history.windows(2) {
            assert!(pair[1] >= pair[0] - 1e-9, "EM decreased: {history:?}");
        }
        assert!(*history.last().unwrap() > before);
        for row in fitted.transition() {
            close(row.iter().sum(), 1.0, 1e-9);
        }
        for row in fitted.emission() {
            close(row.iter().sum(), 1.0, 1e-9);
        }
        // Fitted emissions separate the states (either label order).
        let separation = (fitted.emission()[0][0] - fitted.emission()[1][0]).abs();
        assert!(separation > 0.4, "separation {separation}");
        assert!(start.baum_welch(&obs, 0, 0.0).is_none());
        assert!(truth.sample(0, 1).is_none());
        assert!(truth.sample(MAX_HMM_OBSERVATIONS + 1, 1).is_none());
    }

    #[test]
    fn global_optimisers_find_known_minima() {
        let sphere = |x: &[f64]| x.iter().map(|v| v * v).sum::<f64>();
        let bounds5 = vec![(-5.0, 5.0); 5];
        let mut f = sphere;
        let de = differential_evolution(&mut f, &bounds5, 7, 20_000).unwrap();
        assert!(de.value < 1e-8, "DE sphere {}", de.value);
        assert!(de.evaluations <= 20_000);
        let mut f = sphere;
        let pso = particle_swarm(&mut f, &bounds5, 7, 20_000).unwrap();
        assert!(pso.value < 1e-6, "PSO sphere {}", pso.value);
        let mut f = sphere;
        let ga = genetic_algorithm(&mut f, &bounds5, 7, 30_000).unwrap();
        assert!(ga.value < 1e-3, "GA sphere {}", ga.value);
        let bounds2 = vec![(-5.0, 5.0); 2];
        let mut f = sphere;
        let sa = simulated_annealing(&mut f, &bounds2, 7, 20_000).unwrap();
        assert!(sa.value < 1e-3, "SA sphere {}", sa.value);
        // Rastrigin: many local minima, global 0 at origin.
        let rastrigin = |x: &[f64]| {
            10.0 * x.len() as f64
                + x.iter()
                    .map(|v| v * v - 10.0 * (2.0 * std::f64::consts::PI * v).cos())
                    .sum::<f64>()
        };
        let mut f = rastrigin;
        let de = differential_evolution(&mut f, &vec![(-5.12, 5.12); 3], 11, 40_000).unwrap();
        assert!(de.value < 0.05, "DE Rastrigin {}", de.value);
        // Rosenbrock valley, minimum 0 at (1, 1).
        let rosen = |x: &[f64]| (1.0 - x[0]).powi(2) + 100.0 * (x[1] - x[0] * x[0]).powi(2);
        let mut f = rosen;
        let de = differential_evolution(&mut f, &vec![(-2.0, 2.0); 2], 3, 20_000).unwrap();
        assert!(de.value < 0.01, "DE Rosenbrock {}", de.value);
        close(de.x[0], 1.0, 0.1);
        close(de.x[1], 1.0, 0.2);
        // Determinism and bounds respect.
        let mut f = sphere;
        let again = differential_evolution(&mut f, &bounds5, 7, 20_000).unwrap();
        let mut f = sphere;
        let first = differential_evolution(&mut f, &bounds5, 7, 20_000).unwrap();
        assert_eq!(again, first);
        assert!(first.x.iter().all(|v| (-5.0..=5.0).contains(v)));
        // Hostile inputs refuse.
        let mut f = sphere;
        assert!(differential_evolution(&mut f, &[(5.0, -5.0)], 1, 100).is_none());
        assert!(differential_evolution(&mut f, &bounds2, 1, 3).is_none());
        assert!(particle_swarm(&mut f, &bounds2, 1, 4).is_none());
        assert!(genetic_algorithm(&mut f, &bounds2, 1, 4).is_none());
        assert!(simulated_annealing(&mut f, &bounds2, 1, 0).is_none());
        assert!(simulated_annealing(&mut f, &bounds2, 1, MAX_GLOBAL_OPT_EVALUATIONS + 1).is_none());
        let mut nan = |_: &[f64]| f64::NAN;
        assert!(differential_evolution(&mut nan, &bounds2, 1, 1_000).is_none());
    }

    fn ar1_series(phi: f64, n: usize, seed: u64) -> Vec<f64> {
        let mut rng = SplitMix64::new(seed);
        let mut out = Vec::with_capacity(n);
        let mut x = 0.0;
        for _ in 0..n {
            x = phi * x + approx_normal(&mut rng);
            out.push(x);
        }
        out
    }

    #[test]
    fn time_series_acf_pacf_ar() {
        let values = ar1_series(0.8, 2_000, 99);
        let r = acf(&values, 5).unwrap();
        close(r[0], 1.0, 1e-12);
        close(r[1], 0.8, 0.06);
        close(r[2], 0.64, 0.09);
        let p = pacf(&values, 4).unwrap();
        close(p[0], 0.8, 0.06);
        assert!(p[1].abs() < 0.08, "pacf2 {}", p[1]);
        let ols = ar_ols_fit(&values, 1, true).unwrap();
        close(ols.coefficients[0], 0.8, 0.06);
        assert!(ols.r_squared > 0.5);
        assert!(ols.sigma2 > 0.5 && ols.sigma2 < 1.6);
        let yw = yule_walker_ar(&values, 1).unwrap();
        close(yw.coefficients[0], 0.8, 0.06);
        // AR(2) truth recovered by OLS.
        let mut rng = SplitMix64::new(5);
        let mut series = vec![0.0, 0.0];
        for _ in 0..3_000 {
            let next = 0.5 * series[series.len() - 1]
                + 0.3 * series[series.len() - 2]
                + approx_normal(&mut rng);
            series.push(next);
        }
        let fit2 = ar_ols_fit(&series, 2, false).unwrap();
        close(fit2.coefficients[0], 0.5, 0.06);
        close(fit2.coefficients[1], 0.3, 0.06);
        // Forecast decays toward the intercept-implied mean.
        let forecast = ar_forecast(&[10.0], 0.0, &[0.5], 4).unwrap();
        assert_eq!(forecast, vec![5.0, 2.5, 1.25, 0.625]);
        // Ljung-Box: residuals look white, raw series does not.
        let (_, p_raw) = ljung_box(&values, 10, 0).unwrap();
        assert!(p_raw < 0.001, "raw p {p_raw}");
        let (_, p_res) = ljung_box(&ols.residuals, 10, 1).unwrap();
        assert!(p_res > 0.01, "residual p {p_res}");
        // Differencing.
        assert_eq!(
            difference(&[1.0, 4.0, 9.0, 16.0], 1, 1).unwrap(),
            vec![3.0, 5.0, 7.0]
        );
        assert_eq!(
            difference(&[1.0, 4.0, 9.0, 16.0], 1, 2).unwrap(),
            vec![2.0, 2.0]
        );
        assert!(difference(&[1.0, 2.0], 2, 1).is_none());
        assert!(acf(&[1.0, 1.0, 1.0, 1.0], 2).is_none()); // constant
        assert!(ar_ols_fit(&values, 0, true).is_none());
        assert!(ar_forecast(&[1.0], 0.0, &[2.0], MAX_FORECAST_HORIZON).is_none());
    }

    #[test]
    fn time_series_holt_winters_garch_decompose() {
        // Trend + quarterly seasonality, no noise.
        let seasonal = [10.0, -5.0, -8.0, 3.0];
        let values: Vec<f64> = (0..40)
            .map(|t| 100.0 + 2.0 * t as f64 + seasonal[t % 4])
            .collect();
        let hw = holt_winters_additive(&values, 4, 0.4, 0.2, 0.4, 4).unwrap();
        for h in 0..4 {
            let expected = 100.0 + 2.0 * (40 + h) as f64 + seasonal[h];
            close(hw.forecast[h], expected, 3.0);
        }
        close(hw.trend, 2.0, 0.5);
        assert!(holt_winters_additive(&values, 4, 1.5, 0.2, 0.4, 4).is_none());
        assert!(holt_winters_additive(&values[..6], 4, 0.4, 0.2, 0.4, 4).is_none());
        // Decomposition recovers the seasonal pattern.
        let decomp = seasonal_decompose_additive(&values, 4).unwrap();
        for (got, want) in decomp.seasonal.iter().zip(seasonal) {
            close(*got, want, 1.5);
        }
        close(decomp.seasonal.iter().sum(), 0.0, 1e-9);
        for t in 0..values.len() {
            if let (Some(tr), Some(rem)) = (decomp.trend[t], decomp.remainder[t]) {
                close(tr + decomp.seasonal[t % 4] + rem, values[t], 1e-9);
            }
        }
        assert!(decomp.trend[0].is_none());
        // GARCH recursion checked by hand.
        let returns = [0.01, -0.02, 0.03, 0.0];
        let (omega, alpha, beta) = (0.00001, 0.1, 0.85);
        let variances = garch11_variances(&returns, omega, alpha, beta, None).unwrap();
        let unconditional = omega / (1.0 - alpha - beta);
        close(variances[0], unconditional, 1e-15);
        close(
            variances[1],
            omega + alpha * 0.01f64.powi(2) + beta * unconditional,
            1e-15,
        );
        let ll = garch11_log_likelihood(&returns, omega, alpha, beta).unwrap();
        assert!(ll.is_finite());
        // True-ish parameters beat badly wrong ones on
        // simulated clustered returns.
        let mut rng = SplitMix64::new(17);
        let mut sim = Vec::new();
        let mut var = unconditional;
        for _ in 0..2_000 {
            let r = approx_normal(&mut rng) * var.sqrt();
            sim.push(r);
            var = omega + alpha * r * r + beta * var;
        }
        let ll_true = garch11_log_likelihood(&sim, omega, alpha, beta).unwrap();
        let ll_wrong = garch11_log_likelihood(&sim, omega * 20.0, 0.01, 0.5).unwrap();
        assert!(ll_true > ll_wrong, "{ll_true} vs {ll_wrong}");
        let forecast = garch11_forecast(&sim, omega, alpha, beta, 200).unwrap();
        close(
            *forecast.last().unwrap(),
            unconditional,
            unconditional * 0.05,
        );
        assert!(garch11_variances(&returns, omega, 0.5, 0.5, None).is_none());
        assert!(garch11_variances(&returns, -1.0, alpha, beta, None).is_none());
        // EWMA by hand.
        let ewma = ewma_volatility(&[0.02, -0.01, 0.03], 0.94).unwrap();
        close(ewma[0], 0.02, 1e-15);
        close(ewma[1], (0.94f64 * 0.0004 + 0.06 * 0.0004).sqrt(), 1e-15);
        assert!(ewma_volatility(&[0.01, 0.02], 1.0).is_none());
    }
}
