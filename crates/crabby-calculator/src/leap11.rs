//! Leap-11 depth: survival analysis and reliability
//! (Kaplan–Meier with Greenwood variance, Nelson–Aalen,
//! log-rank, restricted mean survival, exponential/Weibull
//! fits with censoring, series/parallel/k-out-of-n system
//! reliability), game theory and decision criteria (pure and
//! mixed Nash equilibria, zero-sum 2×2 solution, dominance
//! elimination, Shapley/Banzhaf power indices, TU-game core
//! and convexity checks, Nash bargaining, uniform auctions,
//! minimax-regret/Hurwicz/Laplace decisions), iterative
//! linear algebra (Jacobi/Gauss–Seidel/SOR/conjugate-gradient/
//! BiCGSTAB solvers, CSR sparse matrices, Gershgorin discs,
//! Rayleigh quotients, inverse iteration, 1-norm condition),
//! control systems (Routh–Hurwitz stability with RHP pole
//! count, transfer-function algebra, Bode points/sweeps and
//! gain/phase margins, first/second-order step metrics, a
//! discrete PID with anti-windup driving a first-order
//! plant), error-correcting codes (Hamming(7,4), SECDED(8,4),
//! repetition, general binary linear codes, Reed–Solomon
//! over GF(2^8) with erasure and Welch–Berlekamp error
//! decoding, BSC/BEC capacity, packing bounds, block
//! interleaving), and approximation theory (Chebyshev
//! series: fit/Clenshaw/derivative/integral/conversions/
//! products, Padé approximants, Bernstein/de Casteljau).
//! None of these duplicate Leap-2..10 (checked: no survival,
//! game, iterative-solver, control, ECC, or Chebyshev code
//! existed; modular exponentiation, QR/Cholesky/symmetric
//! eigen, and GF(2^8) primitives from earlier leaps are
//! reused where noted, not reimplemented).
//!
//! Everything is pure and deterministic: no clock, no OS
//! RNG, no I/O. Hostile inputs — non-finite floats,
//! oversized matrices/games/codewords, probabilities outside
//! [0, 1], singular or divergent systems, iteration budgets
//! that would do unbounded work — are refused (`None`)
//! instead of panicking; every list result is bounded by
//! the `MAX_*` constants below, and every float-to-integer
//! conversion is range-checked in `f64` first (the Leap-9
//! #663 lesson). Honest limits: iterative solvers refuse
//! rather than returning an unconverged vector; the
//! Routh–Hurwitz zero-row case uses the auxiliary-polynomial
//! derivative and counts sign changes, so purely imaginary
//! poles report as not asymptotically stable; Bode phase is
//! the principal value per point (margins unwrap it along
//! the sweep); Reed–Solomon decoding corrects up to
//! ⌊(n−k)/2⌋ errors and refuses beyond that when the
//! Welch–Berlekamp solution does not verify by re-encoding;
//! Chebyshev fits are interpolatory at Gauss nodes, so
//! non-smooth functions converge slowly (Gibbs), which the
//! tail bound makes visible rather than hiding.

/// Most subjects in a survival dataset (per group).
pub const MAX_SURVIVAL_N: usize = 10_000;
/// Largest side of a game / decision payoff matrix.
pub const MAX_GAME_DIM: usize = 64;
/// Most players in an exact Shapley / TU-game computation
/// (2^12 = 4096 coalitions).
pub const MAX_SHAPLEY_PLAYERS: usize = 12;
/// Most voters in an exact Banzhaf swing count (2^20 subsets).
pub const MAX_BANZHAF_VOTERS: usize = 20;
/// Largest dimension of an iterative-solver / sparse system.
pub const MAX_ITER_DIM: usize = 256;
/// Most iterations in one iterative solve.
pub const MAX_ITER_SOLVER_ITERATIONS: usize = 100_000;
/// Work budget for iterative solves: dimension² × iterations
/// (dense) must stay under this many multiply-adds.
pub const MAX_SOLVER_WORK: u128 = 64_000_000;
/// Highest transfer-function / Routh polynomial order.
pub const MAX_CONTROL_ORDER: usize = 64;
/// Most points in a Bode sweep / PID simulation.
pub const MAX_CONTROL_POINTS: usize = 100_000;
/// Longest Reed–Solomon codeword (GF(2^8) evaluation points).
pub const MAX_RS_LEN: usize = 255;
/// Most bytes in a block interleaver input.
pub const MAX_INTERLEAVE_BYTES: usize = 65_536;
/// Highest Chebyshev degree / Padé order handled.
pub const MAX_CHEB_DEGREE: usize = 1024;
/// Most codewords enumerated for a general linear code.
pub const MAX_LINEAR_CODE_ENUM: usize = 1 << 20;

fn fin(v: f64) -> Option<f64> {
    if v.is_finite() {
        Some(v)
    } else {
        None
    }
}

fn prob(v: f64) -> Option<f64> {
    if v.is_finite() && (0.0..=1.0).contains(&v) {
        Some(v)
    } else {
        None
    }
}

fn positive(v: f64) -> Option<f64> {
    if v.is_finite() && v > 0.0 {
        Some(v)
    } else {
        None
    }
}

/// Validate a rectangular finite matrix with bounded sides.
fn check_matrix(m: &[Vec<f64>], max_dim: usize) -> Option<(usize, usize)> {
    if m.is_empty() || m.len() > max_dim {
        return None;
    }
    let cols = m[0].len();
    if cols == 0 || cols > max_dim {
        return None;
    }
    if m.iter()
        .any(|r| r.len() != cols || r.iter().any(|v| !v.is_finite()))
    {
        return None;
    }
    Some((m.len(), cols))
}

/// Exact sum of products of f64 factors, returned as a
/// (mantissa, exponent) pair. Terms are grouped into
/// exponent bands of width 1800 and each band is summed in
/// BigFloat at 2048-bit precision (exact: a band's terms
/// span 1800 binades plus 53 bits per factor plus log2 of
/// the term count), then band sums are added smallest
/// first. A single BigFloat sum at the 2048-bit precision
/// cap rounded away terms more than 2048 binades below the
/// largest even when the large terms cancelled exactly
/// (residual 2^-1060 beside cancelling 2^1000 terms read
/// 0, proof24); banding keeps those terms exact, and any
/// term dropped in the final band merge is >1800 binades
/// below a band sum that cannot cancel against another
/// band (band tops are separated by more than the width),
/// so the pair is correctly rounded to f64 mantissa.
fn exact_product_sum_pair(terms: &[(f64, f64, f64)]) -> Option<(f64, i32)> {
    use crate::leap14::BigFloat;
    let mut live: Vec<(i64, f64, f64, f64)> = terms
        .iter()
        .filter(|(a, b, c)| *a != 0.0 && *b != 0.0 && *c != 0.0)
        .map(|(a, b, c)| {
            (
                crate::numeric::ScaledFloat::from_f64(*a).exponent()
                    + crate::numeric::ScaledFloat::from_f64(*b).exponent()
                    + crate::numeric::ScaledFloat::from_f64(*c).exponent(),
                *a,
                *b,
                *c,
            )
        })
        .collect();
    if live.is_empty() {
        return Some((0.0, 0));
    }
    live.sort_by(|u, v| v.0.cmp(&u.0));
    const BAND: i64 = 1800;
    let mut band_sums: Vec<BigFloat> = Vec::new();
    let mut idx = 0;
    while idx < live.len() {
        let top = live[idx].0;
        let start = idx;
        while idx < live.len() && live[idx].0 >= top - BAND {
            idx += 1;
        }
        // Precision only needs to cover this band's actual
        // span plus factor bits and term count; running
        // every band at the 2048-bit cap made condition
        // numbers on 60x60 systems take tens of seconds.
        let span = (top - live[idx - 1].0).max(0) as usize;
        let prec = (span + 224).clamp(224, 2048);
        let mut sum = BigFloat::zero(prec)?;
        for &(_, a, b, c) in &live[start..idx] {
            let mut term = BigFloat::from_f64(a, prec)?.mul(&BigFloat::from_f64(b, prec)?)?;
            if c != 1.0 {
                term = term.mul(&BigFloat::from_f64(c, prec)?)?;
            }
            sum = sum.add(&term)?;
        }
        if !sum.is_zero() {
            band_sums.push(sum);
        }
    }
    if band_sums.is_empty() {
        return Some((0.0, 0));
    }
    // Smallest magnitude first, so a tiny band sum is added
    // before (not rounded against) a huge one; huge band
    // sums cannot cancel each other (see above).
    band_sums.sort_by_key(|v| v.frexp_pair().1);
    // Merge at the widest band precision (operations take
    // the larger operand precision).
    let mut total = band_sums[0].clone();
    for band in &band_sums[1..] {
        total = total.add(band)?;
    }
    Some(total.frexp_pair())
}

/// Solve `A x = b` by Gaussian elimination with partial
/// pivoting (private helper; Leap-10's solver is not public
/// across modules in a reusable shape). Square, bounded.
///
/// Proof24 hardening: the LU factors are kept and the
/// solution is iteratively refined against the exact
/// (banded BigFloat) residual whenever the componentwise
/// backward error is not already at rounding level.
/// Plain GEPP on a Wilkinson growth matrix (growth 2^59,
/// kappa_1 = 60) returned inverse columns with O(1)
/// errors and a condition number of 180; refinement with
/// the exact residual converges in a couple of steps
/// because the matrix is well conditioned. When a pivot
/// is suspiciously small relative to its row (the
/// signature of exact singularity masked by elimination
/// rounding: an exactly singular 3x3 read kappa =
/// 4.23e16), the system is re-solved in 2048-bit BigFloat
/// arithmetic and refused if a pivot there is below
/// 2^-500 relative to the matrix scale (exact singularity
/// or conditioning past any f64 meaning).
fn solve_dense(a: &[Vec<f64>], b: &[f64]) -> Option<Vec<f64>> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    if rows != cols || b.len() != rows || b.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let n = rows;
    // Row equilibration by exact powers of two: the pivot
    // floor below is absolute, so a uniformly tiny-scaled
    // system (Pade coefficients ~1e-320) refused as singular
    // although its solution is ordinary (proof20). Scaling
    // each row so its largest entry is ~1 makes the floor a
    // relative singularity test again.
    let mut m: Vec<Vec<f64>> = a.to_vec();
    for i in 0..n {
        let row_max = m[i].iter().fold(0.0f64, |acc, v| acc.max(v.abs()));
        if row_max > 0.0 {
            let e = crate::numeric::ScaledFloat::from_f64(row_max).exponent();
            for v in m[i].iter_mut() {
                *v = crate::numeric::ScaledFloat::from_f64(*v)
                    .shifted(-e)
                    .to_f64()
                    .unwrap_or(0.0);
            }
        }
    }
    // Column equilibration by exact powers of two as well
    // (proof22): row equilibration alone left a column-scaled
    // system ([[1e-305, 1], [1e-305, -1]], kappa_1 = 1e305)
    // hitting the absolute pivot floor and refusing. Scaling
    // column j by 2^-e_j solves for y_j = 2^e_j x_j.
    let mut col_shift = vec![0i64; n];
    for j in 0..n {
        let col_max = (0..n).fold(0.0f64, |acc, i| acc.max(m[i][j].abs()));
        if col_max > 0.0 {
            let e = crate::numeric::ScaledFloat::from_f64(col_max).exponent();
            col_shift[j] = e;
            for i in 0..n {
                m[i][j] = crate::numeric::ScaledFloat::from_f64(m[i][j])
                    .shifted(-e)
                    .to_f64()
                    .unwrap_or(0.0);
            }
        }
    }
    // LU factorisation with multipliers stored below the
    // diagonal and the row permutation recorded, so the
    // factors can be reused for refinement corrections.
    let mut perm: Vec<usize> = (0..n).collect();
    // Pivot sizes are judged against the equilibrated
    // matrix scale before elimination, not the current
    // row: Wilkinson growth inflates row entries to 2^59
    // while pivots stay ~1, and a row-relative ratio would
    // misread that growth as near-singularity.
    let eq_scale = m
        .iter()
        .flatten()
        .fold(0.0f64, |acc, v| acc.max(v.abs()))
        .max(1e-300);
    let mut min_pivot_ratio = f64::INFINITY;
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
        min_pivot_ratio = min_pivot_ratio.min(m[pivot][col].abs() / eq_scale);
        m.swap(col, pivot);
        perm.swap(col, pivot);
        let d = m[col][col];
        for r in col + 1..n {
            let f = m[r][col] / d;
            m[r][col] = f;
            if f != 0.0 {
                for c in col + 1..n {
                    m[r][c] -= f * m[col][c];
                }
            }
        }
    }
    if min_pivot_ratio < 1e-12 && n <= 80 {
        return solve_dense_bigfloat(a, b);
    }
    // Solve with the LU factors for an equilibrated rhs:
    // row scaling is re-derived from `a` (exact powers of
    // two), then permutation, forward and back substitution.
    let row_shift: Vec<i64> = (0..n)
        .map(|i| {
            let row_max = a[i].iter().fold(0.0f64, |acc, v| acc.max(v.abs()));
            if row_max > 0.0 {
                crate::numeric::ScaledFloat::from_f64(row_max).exponent()
            } else {
                0
            }
        })
        .collect();
    let lu_solve = |rhs: &[f64]| -> Option<Vec<f64>> {
        let mut x: Vec<f64> = (0..n)
            .map(|i| {
                crate::numeric::ScaledFloat::from_f64(rhs[perm[i]])
                    .shifted(-row_shift[perm[i]])
                    .to_f64()
            })
            .collect::<Option<Vec<f64>>>()?;
        for i in 0..n {
            for j in 0..i {
                x[i] -= m[i][j] * x[j];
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
        // Undo the column scaling: x_j = 2^-e_j y_j.
        for j in 0..n {
            out[j] = crate::numeric::ScaledFloat::from_f64(out[j])
                .shifted(-col_shift[j])
                .to_f64()?;
        }
        Some(out)
    };
    let mut x = lu_solve(b)?;
    // Iterative refinement against the exact residual,
    // only while the componentwise backward error is above
    // rounding level (the common case skips it entirely).
    for _ in 0..12 {
        let pairs = row_residual_pairs(a, &x, b)?;
        if backward_error_ok(a, &x, b, &pairs) {
            break;
        }
        // Scale the residual vector by a power of two so it
        // is representable, solve for the correction, and
        // scale the correction back in ScaledFloat.
        let emax = pairs
            .iter()
            .filter(|(mm, _)| *mm != 0.0)
            .map(|(_, e)| *e)
            .max()
            .unwrap_or(0);
        let rhs: Vec<f64> = pairs
            .iter()
            .map(|(mm, e)| scale_pow2(*mm, e - emax))
            .collect();
        let dx_scaled = lu_solve(&rhs)?;
        let mut changed = false;
        for i in 0..n {
            let dx = crate::numeric::ScaledFloat::from_f64(dx_scaled[i])
                .shifted(emax as i64)
                .to_f64()?;
            if dx != 0.0 {
                changed = true;
            }
            x[i] = fin(x[i] + dx)?;
        }
        if !changed {
            break;
        }
    }
    Some(x)
}

/// Componentwise backward error at rounding level:
/// |r_i| <= 512 * n * eps * (|A| |x| + |b|)_i for all i,
/// compared in scaled arithmetic.
fn backward_error_ok(a: &[Vec<f64>], x: &[f64], b: &[f64], pairs: &[(f64, i32)]) -> bool {
    use crate::numeric::ScaledFloat;
    let n = a.len();
    let factor = 512.0 * n as f64 * f64::EPSILON;
    for i in 0..n {
        let (rm, re) = pairs[i];
        if rm == 0.0 {
            continue;
        }
        let mut scale = ScaledFloat::from_f64(b[i].abs());
        for j in 0..n {
            scale = scale
                .add(ScaledFloat::from_f64(a[i][j].abs()).mul(ScaledFloat::from_f64(x[j].abs())));
        }
        let bound = scale.mul_f64(factor);
        let r = ScaledFloat::from_f64(rm).shifted(re as i64);
        if r.cmp_abs(bound) == std::cmp::Ordering::Greater {
            return false;
        }
    }
    true
}

/// Re-solve in 2048-bit BigFloat arithmetic for systems
/// whose f64 pivots are suspiciously small. Refuses when a
/// pivot is below 2^-500 relative to the largest matrix
/// entry: at 2048-bit precision an exactly singular matrix
/// shows a pivot at rounding level (~2^-2048 relative),
/// while a genuine pivot that small implies conditioning
/// beyond f64 meaning.
fn solve_dense_bigfloat(a: &[Vec<f64>], b: &[f64]) -> Option<Vec<f64>> {
    use crate::leap14::BigFloat;
    const PREC: usize = 2048;
    let n = a.len();
    let mut m: Vec<Vec<BigFloat>> = Vec::with_capacity(n);
    for row in a {
        let mut r = Vec::with_capacity(n);
        for v in row {
            r.push(BigFloat::from_f64(*v, PREC)?);
        }
        m.push(r);
    }
    let mut x: Vec<BigFloat> = Vec::with_capacity(n);
    for v in b {
        x.push(BigFloat::from_f64(*v, PREC)?);
    }
    let scale_exp = a
        .iter()
        .flatten()
        .filter(|v| **v != 0.0)
        .map(|v| crate::numeric::ScaledFloat::from_f64(*v).exponent())
        .max()?;
    for col in 0..n {
        let mut pivot = col;
        for r in col + 1..n {
            let (rm, re) = m[r][col].frexp_pair();
            let (pm, pe) = m[pivot][col].frexp_pair();
            if (re, rm.abs()) > (pe, pm.abs()) {
                pivot = r;
            }
        }
        let (pm, pe) = m[pivot][col].frexp_pair();
        if pm == 0.0 || pe as i64 <= scale_exp - 500 {
            return None;
        }
        m.swap(col, pivot);
        x.swap(col, pivot);
        for r in col + 1..n {
            if m[r][col].is_zero() {
                continue;
            }
            let f = m[r][col].div(&m[col][col])?;
            for c in col..n {
                let term = f.mul(&m[col][c])?;
                m[r][c] = m[r][c].sub(&term)?;
            }
            let term = f.mul(&x[col])?;
            x[r] = x[r].sub(&term)?;
        }
    }
    let mut out = vec![0.0; n];
    let mut sol: Vec<BigFloat> = (0..n).map(|_| BigFloat::zero(PREC).unwrap()).collect();
    for i in (0..n).rev() {
        let mut s = x[i].clone();
        for c in i + 1..n {
            let term = m[i][c].mul(&sol[c])?;
            s = s.sub(&term)?;
        }
        sol[i] = s.div(&m[i][i])?;
        out[i] = sol[i].to_f64()?;
        if !out[i].is_finite() {
            return None;
        }
    }
    Some(out)
}

fn dot(a: &[f64], b: &[f64]) -> Option<f64> {
    let (mantissa, exponent) = scaled_dot(a, b)?;
    fin(scale_pow2(mantissa, exponent))
}

fn norm2(v: &[f64]) -> Option<f64> {
    // Scale by the max magnitude so huge-but-finite entries
    // do not overflow the sum of squares.
    let m = v.iter().fold(0.0f64, |acc, x| acc.max(x.abs()));
    if !m.is_finite() {
        return None;
    }
    if m == 0.0 {
        return Some(0.0);
    }
    fin(m * v.iter().map(|x| (x / m) * (x / m)).sum::<f64>().sqrt())
}

/// Multiply by `2^e` in chunks, so exponents outside the
/// range of a single `powi` factor still scale exactly.
fn scale_pow2(v: f64, e: i32) -> f64 {
    let mut v = v;
    let mut e = e;
    while e > 0 {
        let step = e.min(512);
        v *= 2f64.powi(step);
        e -= step;
    }
    while e < 0 {
        let step = (-e).min(512);
        v /= 2f64.powi(step);
        e += step;
    }
    v
}

/// Dot product as `(mantissa, exponent)` with
/// `a·b = mantissa * 2^exponent` and `|mantissa|` in
/// `[0.5, 1)` (or zero): the value itself may underflow or
/// overflow f64 (a residual of 1e-200 squares to 0), but
/// ratios of such dots — CG's α and β — are representable.
/// Terms are summed in BigFloat at spread-derived precision,
/// largest first: dividing each side by its max (the old
/// form) flushed disparate terms, so
/// `[1e308, 1e-308] · [1e-308, 1e308]` read 0, not 2
/// (proof21), poisoning matvec/residual/CG alike.
fn scaled_dot(a: &[f64], b: &[f64]) -> Option<(f64, i32)> {
    if a.len() != b.len() {
        return None;
    }
    if a.iter().chain(b).any(|v| !v.is_finite()) {
        return None;
    }
    let terms: Vec<(f64, f64, f64)> = a.iter().zip(b).map(|(x, y)| (*x, *y, 1.0)).collect();
    exact_product_sum_pair(&terms)
}

/// Ratio of two `scaled_dot` values, refused when the ratio
/// itself is not representable.
fn scaled_ratio(num: (f64, i32), den: (f64, i32)) -> Option<f64> {
    if den.0 == 0.0 {
        return None;
    }
    if num.0 == 0.0 {
        return Some(0.0);
    }
    // Mantissas are in [0.5, 1) in magnitude, so their
    // quotient is within a factor of two of 1 and only the
    // exponent difference can overflow the result.
    fin(scale_pow2(num.0 / den.0, num.1 - den.1))
}

/// Dot product of scaled vectors, largest terms first.
fn dot_scaled_sf(
    a: &[crate::numeric::ScaledFloat],
    b: &[crate::numeric::ScaledFloat],
) -> crate::numeric::ScaledFloat {
    let mut terms: Vec<crate::numeric::ScaledFloat> =
        a.iter().zip(b).map(|(x, y)| x.mul(*y)).collect();
    terms.sort_by(|u, v| v.exponent().cmp(&u.exponent()));
    terms
        .into_iter()
        .fold(crate::numeric::ScaledFloat::zero(), |acc, t| acc.add(t))
}

// ---------------------------------------------------------------------
// Survival analysis and reliability
// ---------------------------------------------------------------------

/// One distinct event time of a Kaplan–Meier / Nelson–Aalen
/// estimate. `survival` is the estimate just after `time`;
/// `variance` is Greenwood's variance of `survival`;
/// `cum_hazard` is the Nelson–Aalen cumulative hazard.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SurvivalPoint {
    pub time: f64,
    pub at_risk: usize,
    pub events: usize,
    pub censored: usize,
    pub survival: f64,
    pub variance: f64,
    pub cum_hazard: f64,
}

fn check_survival(times: &[f64], events: &[bool]) -> Option<Vec<(f64, bool)>> {
    if times.is_empty() || times.len() > MAX_SURVIVAL_N || times.len() != events.len() {
        return None;
    }
    if times.iter().any(|t| !t.is_finite() || *t < 0.0) {
        return None;
    }
    let mut pairs: Vec<(f64, bool)> = times.iter().copied().zip(events.iter().copied()).collect();
    pairs.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    Some(pairs)
}

/// Kaplan–Meier product-limit estimate with Greenwood
/// variance and the Nelson–Aalen cumulative hazard at each
/// distinct event time. `events[i]` is true for an observed
/// event, false for right-censoring. Subjects censored at
/// exactly an event time are counted at risk for that time
/// (the standard convention). `None` on empty/mismatched/
/// negative/non-finite input. A dataset with no events gives
/// an empty curve (survival identically 1).
pub fn kaplan_meier(times: &[f64], events: &[bool]) -> Option<Vec<SurvivalPoint>> {
    let pairs = check_survival(times, events)?;
    let mut out = Vec::new();
    let mut survival = 1.0f64;
    let mut greenwood_sum = 0.0f64;
    let mut cum_hazard = 0.0f64;
    let mut i = 0usize;
    while i < pairs.len() {
        let t = pairs[i].0;
        let at_risk = pairs.len() - i;
        let mut d = 0usize;
        let mut c = 0usize;
        while i < pairs.len() && pairs[i].0 == t {
            if pairs[i].1 {
                d += 1;
            } else {
                c += 1;
            }
            i += 1;
        }
        if d == 0 {
            continue;
        }
        let n = at_risk as f64;
        let df = d as f64;
        survival *= 1.0 - df / n;
        cum_hazard += df / n;
        if at_risk > d {
            greenwood_sum += df / (n * (n - df));
        }
        // When d == n survival hits 0 and Greenwood's term is
        // undefined (division by n-d); variance is then 0 by
        // the S^2 factor convention used here.
        let variance = if survival == 0.0 {
            0.0
        } else {
            survival * survival * greenwood_sum
        };
        out.push(SurvivalPoint {
            time: t,
            at_risk,
            events: d,
            censored: c,
            survival: fin(survival)?,
            variance: fin(variance)?,
            cum_hazard: fin(cum_hazard)?,
        });
    }
    Some(out)
}

/// Nelson–Aalen cumulative hazard curve as `(time, H(t))`
/// pairs, with the implied survival `exp(-H)` available via
/// [`nelson_aalen_survival`].
pub fn nelson_aalen(times: &[f64], events: &[bool]) -> Option<Vec<(f64, f64)>> {
    Some(
        kaplan_meier(times, events)?
            .into_iter()
            .map(|p| (p.time, p.cum_hazard))
            .collect(),
    )
}

/// Survival implied by a Nelson–Aalen cumulative hazard.
pub fn nelson_aalen_survival(cum_hazard: f64) -> Option<f64> {
    if cum_hazard.is_finite() && cum_hazard >= 0.0 {
        fin((-cum_hazard).exp())
    } else {
        None
    }
}

/// Validate a caller-supplied curve against the invariants
/// `kaplan_meier` produces: forged points (survival > 1,
/// negative times, non-monotone steps) must not be dressed
/// up as RMST/quantile answers.
fn check_curve(curve: &[SurvivalPoint]) -> Option<()> {
    if curve.len() > MAX_SURVIVAL_N {
        return None;
    }
    let mut prev_time = 0.0f64;
    let mut prev_survival = 1.0f64;
    let mut prev_hazard = 0.0f64;
    for p in curve {
        if !p.time.is_finite()
            || p.time < prev_time
            || !(0.0..=1.0).contains(&p.survival)
            || p.survival > prev_survival
            || !p.variance.is_finite()
            || p.variance < 0.0
            || !p.cum_hazard.is_finite()
            || p.cum_hazard < prev_hazard
            || p.events == 0
            || p.events > p.at_risk
            || p.censored > p.at_risk - p.events
        {
            return None;
        }
        prev_time = p.time;
        prev_survival = p.survival;
        prev_hazard = p.cum_hazard;
    }
    Some(())
}

/// Right-continuous step evaluation of a Kaplan–Meier curve:
/// S(t) for `t` before the first event is 1.
pub fn survival_at(curve: &[SurvivalPoint], t: f64) -> Option<f64> {
    if !t.is_finite() || t < 0.0 {
        return None;
    }
    check_curve(curve)?;
    let mut s = 1.0;
    for p in curve {
        if p.time <= t {
            s = p.survival;
        } else {
            break;
        }
    }
    prob(s)
}

/// Smallest event time with S(t) ≤ 1 − q, for q in (0, 1).
/// `None` when the curve never drops that far (the quantile
/// is not identified under the censoring present).
pub fn survival_quantile(curve: &[SurvivalPoint], q: f64) -> Option<f64> {
    if !q.is_finite() || q <= 0.0 || q >= 1.0 {
        return None;
    }
    check_curve(curve)?;
    curve.iter().find(|p| p.survival <= 1.0 - q).map(|p| p.time)
}

/// Median survival time (the q = 0.5 quantile).
pub fn median_survival(curve: &[SurvivalPoint]) -> Option<f64> {
    survival_quantile(curve, 0.5)
}

/// Conditional survival P(T > t2 | T > t1) = S(t2)/S(t1)
/// from a Kaplan–Meier curve, `t2 ≥ t1`.
pub fn conditional_survival(curve: &[SurvivalPoint], t1: f64, t2: f64) -> Option<f64> {
    if t2 < t1 {
        return None;
    }
    let s1 = survival_at(curve, t1)?;
    let s2 = survival_at(curve, t2)?;
    if s1 <= 0.0 {
        return None;
    }
    prob(s2 / s1)
}

/// Restricted mean survival time ∫₀^tau S(t) dt of the
/// Kaplan–Meier step function. The curve is held flat after
/// its last event time up to `tau` (callers who consider
/// that extrapolation should pass tau at or before the last
/// observed time).
pub fn restricted_mean_survival(curve: &[SurvivalPoint], tau: f64) -> Option<f64> {
    if !tau.is_finite() || tau < 0.0 {
        return None;
    }
    check_curve(curve)?;
    let mut area = 0.0;
    let mut prev_t = 0.0;
    let mut prev_s = 1.0;
    for p in curve {
        if p.time > tau {
            break;
        }
        area += prev_s * (p.time - prev_t);
        prev_t = p.time;
        prev_s = p.survival;
    }
    area += prev_s * (tau - prev_t);
    fin(area)
}

/// Greenwood standard error at a curve point.
pub fn greenwood_se(point: &SurvivalPoint) -> Option<f64> {
    if point.variance.is_finite() && point.variance >= 0.0 {
        fin(point.variance.sqrt())
    } else {
        None
    }
}

/// Log-log transformed confidence interval for S at a curve
/// point (the standard `survfit` default), at z-value `z`
/// (1.96 for 95%). Keeps bounds inside [0, 1] unlike the
/// plain Wald interval. `None` when S is 0 or 1.
pub fn survival_ci_loglog(point: &SurvivalPoint, z: f64) -> Option<(f64, f64)> {
    let s = prob(point.survival)?;
    if s <= 0.0 || s >= 1.0 || !z.is_finite() || z <= 0.0 {
        return None;
    }
    let se = greenwood_se(point)?;
    // Var(log(-log S)) ≈ Var(S) / (S log S)^2.
    let sigma = se / (s * s.ln().abs());
    let theta = (-s.ln()).ln();
    let lo = (-(theta + z * sigma).exp()).exp();
    let hi = (-(theta - z * sigma).exp()).exp();
    Some((prob(lo)?, prob(hi)?))
}

/// Two-group log-rank test result.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LogRank {
    pub observed_a: f64,
    pub expected_a: f64,
    pub variance: f64,
    /// (O−E)/√V for group A; positive means A dies faster.
    pub z: f64,
    pub chi_square: f64,
    /// Two-sided p-value from the normal approximation
    /// (Abramowitz–Stegun CDF, as elsewhere in the crate).
    pub p_value: f64,
}

/// Log-rank (Mantel–Cox) test comparing two right-censored
/// groups. `None` when either group is invalid, there are no
/// events at all, or the variance is zero.
pub fn log_rank_test(
    times_a: &[f64],
    events_a: &[bool],
    times_b: &[f64],
    events_b: &[bool],
) -> Option<LogRank> {
    let a = check_survival(times_a, events_a)?;
    let b = check_survival(times_b, events_b)?;
    // Distinct pooled event times.
    let mut event_times: Vec<f64> = a
        .iter()
        .chain(b.iter())
        .filter(|p| p.1)
        .map(|p| p.0)
        .collect();
    event_times.sort_by(|x, y| x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal));
    event_times.dedup();
    if event_times.is_empty() {
        return None;
    }
    // Sweep the sorted groups once alongside the event
    // times: at-risk counts are the tails from the first
    // subject not yet past t, and each subject is scanned
    // for its own time's event count at most once. (Four
    // full filters per event time was O(n^2).)
    let (mut observed, mut expected, mut variance) = (0.0, 0.0, 0.0);
    let (mut ia, mut ib) = (0usize, 0usize);
    for t in event_times {
        while ia < a.len() && a[ia].0 < t {
            ia += 1;
        }
        while ib < b.len() && b[ib].0 < t {
            ib += 1;
        }
        let na = (a.len() - ia) as f64;
        let nb = (b.len() - ib) as f64;
        let da = a[ia..]
            .iter()
            .take_while(|p| p.0 == t)
            .filter(|p| p.1)
            .count() as f64;
        let db = b[ib..]
            .iter()
            .take_while(|p| p.0 == t)
            .filter(|p| p.1)
            .count() as f64;
        let n = na + nb;
        let d = da + db;
        if n <= 0.0 || d <= 0.0 {
            continue;
        }
        observed += da;
        expected += d * na / n;
        if n > 1.0 {
            variance += na * nb * d * (n - d) / (n * n * (n - 1.0));
        }
    }
    if variance <= 0.0 {
        return None;
    }
    let z = fin((observed - expected) / variance.sqrt())?;
    // Tail form: 1 - N(z) rounded to 0 at z ~ 9.95.
    let p = fin(2.0 * crate::analysis::normal_cdf(-z.abs()))?;
    Some(LogRank {
        observed_a: observed,
        expected_a: fin(expected)?,
        variance: fin(variance)?,
        z,
        chi_square: fin(z * z)?,
        p_value: prob(p.clamp(0.0, 1.0))?,
    })
}

/// Exponential MLE rate under right-censoring:
/// events / total time at risk. `None` with no events.
pub fn exponential_mle_rate(times: &[f64], events: &[bool]) -> Option<f64> {
    let pairs = check_survival(times, events)?;
    let d = pairs.iter().filter(|p| p.1).count() as f64;
    let total: f64 = pairs.iter().map(|p| p.0).sum();
    if d == 0.0 || total <= 0.0 {
        return None;
    }
    positive(d / total)
}

/// Weibull MLE `(shape k, scale λ)` under right-censoring,
/// by safeguarded Newton iteration on the profile score
/// equation for k (bounded: 200 iterations, k bracketed in
/// [1e-6, 1e6] by bisection fallback). Requires ≥ 2 events
/// at distinct positive times.
pub fn weibull_mle(times: &[f64], events: &[bool]) -> Option<(f64, f64)> {
    let pairs = check_survival(times, events)?;
    let d = pairs.iter().filter(|p| p.1).count() as f64;
    if d < 2.0 || pairs.iter().any(|p| p.0 <= 0.0) {
        return None;
    }
    // Work with log-times shifted by the largest one. The
    // shape is scale-invariant and the shift cancels in the
    // score, while the weights exp(k * shifted) stay in
    // (0, 1] at any time scale: t^k itself overflowed at
    // 1e200 and underflowed at 1e-200, refusing both.
    let log_max = pairs
        .iter()
        .map(|p| p.0.ln())
        .fold(f64::NEG_INFINITY, f64::max);
    let shifted: Vec<f64> = pairs.iter().map(|p| p.0.ln() - log_max).collect();
    let mean_shifted_event: f64 = pairs
        .iter()
        .zip(&shifted)
        .filter(|(p, _)| p.1)
        .map(|(_, l)| l)
        .sum::<f64>()
        / d;
    // Score g(k) = 1/k + mean(log t_events)
    //              - Σ t^k log t / Σ t^k  (over all subjects),
    // in shifted logs throughout. g decreases from +∞ to a
    // negative limit when event times are not all the
    // maximum; bracket and bisect.
    let score = |k: f64| -> Option<f64> {
        let mut sw = 0.0;
        let mut swl = 0.0;
        for l in &shifted {
            let w = (k * l).exp();
            sw += w;
            swl += w * l;
        }
        fin(1.0 / k + mean_shifted_event - swl / sw)
    };
    let (mut lo, mut hi) = (1e-6f64, 1.0f64);
    if score(lo)? <= 0.0 {
        return None;
    }
    while score(hi)? > 0.0 {
        hi *= 2.0;
        if hi > 1e6 {
            return None;
        }
    }
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if score(mid)? > 0.0 {
            lo = mid;
        } else {
            hi = mid;
        }
        if hi - lo < 1e-13 * (1.0 + mid) {
            break;
        }
    }
    let k = 0.5 * (lo + hi);
    // λ = (Σ t^k / d)^(1/k), formed in log space from the
    // shifted weights: log λ = log_max + (log Σ exp(k·l)
    // - log d) / k, so only a genuinely unrepresentable λ
    // is refused.
    let sw: f64 = shifted.iter().map(|l| (k * l).exp()).sum();
    let lambda = fin((log_max + (sw.ln() - d.ln()) / k).exp())?;
    Some((positive(k)?, positive(lambda)?))
}

/// Exponential reliability R(t) = exp(−λt).
pub fn exponential_reliability(rate: f64, t: f64) -> Option<f64> {
    if positive(rate).is_none() || !t.is_finite() || t < 0.0 {
        return None;
    }
    prob((-rate * t).exp())
}

/// Weibull reliability R(t) = exp(−(t/λ)^k).
pub fn weibull_reliability(shape: f64, scale: f64, t: f64) -> Option<f64> {
    if positive(shape).is_none() || positive(scale).is_none() || !t.is_finite() || t < 0.0 {
        return None;
    }
    if t == 0.0 {
        return Some(1.0);
    }
    // Log form: t/scale overflowed to inf (refused) or
    // underflowed to 0 (read reliability 1) although
    // (t/scale)^shape is ordinary at extreme ratios with
    // small shape. exp(-exp(y)) saturates honestly at
    // both ends.
    prob((-((shape * (t.ln() - scale.ln())).exp())).exp())
}

/// Weibull hazard h(t) = (k/λ)(t/λ)^(k−1); at t = 0 this is
/// 0 for k > 1, 1/λ for k = 1, and unbounded (refused) for
/// k < 1.
pub fn weibull_hazard(shape: f64, scale: f64, t: f64) -> Option<f64> {
    if positive(shape).is_none() || positive(scale).is_none() || !t.is_finite() || t < 0.0 {
        return None;
    }
    if t == 0.0 {
        return if shape > 1.0 {
            Some(0.0)
        } else if shape == 1.0 {
            fin(1.0 / scale)
        } else {
            None
        };
    }
    // Log form: t/scale overflowed to inf and
    // inf^(shape-1) annihilated the prefactor although
    // the hazard is representable.
    fin((shape.ln() - scale.ln() + (shape - 1.0) * (t.ln() - scale.ln())).exp())
}

/// Weibull mean λ·Γ(1 + 1/k) (Lanczos gamma from `engine`).
pub fn weibull_mean(shape: f64, scale: f64) -> Option<f64> {
    if positive(shape).is_none() || positive(scale).is_none() {
        return None;
    }
    fin(scale * crate::engine::gamma(1.0 + 1.0 / shape).ok()?)
}

/// Weibull quantile t_q = λ(−ln(1−q))^(1/k), q in [0, 1).
pub fn weibull_quantile(shape: f64, scale: f64, q: f64) -> Option<f64> {
    if positive(shape).is_none() || positive(scale).is_none() || prob(q).is_none() || q >= 1.0 {
        return None;
    }
    // ln_1p: 1 - q rounded to 1 for subnormal q, giving
    // quantile 0 instead of ~scale.
    fin(scale * (-(-q).ln_1p()).powf(1.0 / shape))
}

/// Series-system reliability: all components must work.
pub fn series_reliability(components: &[f64]) -> Option<f64> {
    if components.is_empty() || components.len() > MAX_SURVIVAL_N {
        return None;
    }
    let mut r = 1.0;
    for &c in components {
        r *= prob(c)?;
    }
    prob(r)
}

/// Parallel-system reliability: at least one must work.
pub fn parallel_reliability(components: &[f64]) -> Option<f64> {
    if components.is_empty() || components.len() > MAX_SURVIVAL_N {
        return None;
    }
    // -expm1(sum log1p(-p)): 1 - 1e-17 == 1 in f64, so a
    // direct product erased thousands of tiny components.
    let mut log_q = 0.0f64;
    for &c in components {
        let p = prob(c)?;
        if p == 1.0 {
            return Some(1.0);
        }
        log_q += (-p).ln_1p();
    }
    prob(-log_q.exp_m1())
}

/// k-out-of-n reliability for identical components with
/// reliability `p`, by exact DP over the binomial law
/// (n ≤ 10 000, DP is O(n·k) with k ≤ n; the work is
/// bounded by refusing n·k > 4·10^7).
pub fn k_out_of_n_reliability(k: usize, n: usize, p: f64) -> Option<f64> {
    let p = prob(p)?;
    if k == 0 || k > n || n > MAX_SURVIVAL_N {
        return None;
    }
    if (n as u128) * (k as u128) > 40_000_000 {
        return None;
    }
    // dp[j] = P(exactly j of the processed components work),
    // truncated above k (mass at k means "at least k").
    let mut dp = vec![0.0; k + 1];
    dp[0] = 1.0;
    for _ in 0..n {
        let mut next = vec![0.0; k + 1];
        for j in 0..=k {
            next[j] += dp[j] * (1.0 - p);
            if j < k {
                next[j + 1] += dp[j] * p;
            } else {
                next[k] += dp[j] * p;
            }
        }
        dp = next;
    }
    prob(dp[k].clamp(0.0, 1.0))
}

/// Steady-state availability MTBF / (MTBF + MTTR).
pub fn availability(mtbf: f64, mttr: f64) -> Option<f64> {
    if positive(mtbf).is_none() || !mttr.is_finite() || mttr < 0.0 {
        return None;
    }
    // Divide through by the larger term first: mtbf + mttr
    // overflows for equal huge values (availability read 0
    // instead of 1/2).
    let scale = mtbf.max(mttr);
    prob((mtbf / scale) / (mtbf / scale + mttr / scale))
}

/// Constant failure rate implied by an MTBF: 1/MTBF.
pub fn failure_rate_from_mtbf(mtbf: f64) -> Option<f64> {
    fin(1.0 / positive(mtbf)?)
}

/// Discrete hazard in an interval: events / at-risk, with
/// actuarial (half-censoring) adjustment when `actuarial`.
pub fn interval_hazard(
    events: usize,
    censored: usize,
    at_risk: usize,
    actuarial: bool,
) -> Option<f64> {
    if at_risk == 0 || events > at_risk || censored > at_risk {
        return None;
    }
    let denom = if actuarial {
        at_risk as f64 - 0.5 * censored as f64
    } else {
        at_risk as f64
    };
    if denom <= 0.0 {
        return None;
    }
    prob(events as f64 / denom)
}

// ---------------------------------------------------------------------
// Game theory and decision criteria
// ---------------------------------------------------------------------

fn check_game(row_pay: &[Vec<f64>], col_pay: &[Vec<f64>]) -> Option<(usize, usize)> {
    let (r, c) = check_matrix(row_pay, MAX_GAME_DIM)?;
    let (r2, c2) = check_matrix(col_pay, MAX_GAME_DIM)?;
    if r != r2 || c != c2 {
        return None;
    }
    Some((r, c))
}

fn check_mix(mix: &[f64], len: usize) -> Option<()> {
    if mix.len() != len || mix.iter().any(|v| !v.is_finite() || *v < -1e-12) {
        return None;
    }
    let s: f64 = mix.iter().sum();
    if (s - 1.0).abs() > 1e-9 {
        return None;
    }
    Some(())
}

/// Pure-strategy Nash equilibria `(row, col)` of a bimatrix
/// game: cells where each player's payoff is a best response
/// to the other's pure strategy (ties count).
pub fn pure_nash_equilibria(
    row_pay: &[Vec<f64>],
    col_pay: &[Vec<f64>],
) -> Option<Vec<(usize, usize)>> {
    let (rows, cols) = check_game(row_pay, col_pay)?;
    let mut out = Vec::new();
    for i in 0..rows {
        for j in 0..cols {
            let row_best = (0..rows).all(|r| row_pay[i][j] >= row_pay[r][j]);
            let col_best = (0..cols).all(|c| col_pay[i][j] >= col_pay[i][c]);
            if row_best && col_best {
                out.push((i, j));
            }
        }
    }
    Some(out)
}

/// Row player's pure best responses to a column mixed
/// strategy (all maximisers, ties included).
pub fn best_responses_row(pay: &[Vec<f64>], col_mix: &[f64]) -> Option<Vec<usize>> {
    let (rows, cols) = check_matrix(pay, MAX_GAME_DIM)?;
    check_mix(col_mix, cols)?;
    let values: Vec<f64> = (0..rows)
        .map(|i| dot(&pay[i], col_mix))
        .collect::<Option<_>>()?;
    let best = values.iter().fold(f64::NEG_INFINITY, |a, &b| a.max(b));
    // Tie tolerance relative to the payoff scale: an
    // absolute 1e-12 floor declared every response a best
    // response at 1e-300 payoff scale.
    let scale = values.iter().fold(0.0f64, |a, &b| a.max(b.abs()));
    Some(
        values
            .iter()
            .enumerate()
            .filter(|(_, v)| (*v - best).abs() <= 1e-12 * scale)
            .map(|(i, _)| i)
            .collect(),
    )
}

/// Column player's pure best responses to a row mixed
/// strategy, in a bimatrix game given by both payoff matrices.
pub fn best_responses_col(
    row_pay: &[Vec<f64>],
    col_pay: &[Vec<f64>],
    row_mix: &[f64],
) -> Option<Vec<usize>> {
    let (rows, cols) = check_game(row_pay, col_pay)?;
    check_mix(row_mix, rows)?;
    let mut values = Vec::with_capacity(cols);
    for j in 0..cols {
        let column: Vec<f64> = (0..rows).map(|i| col_pay[i][j]).collect();
        values.push(dot(row_mix, &column)?);
    }
    let best = values.iter().fold(f64::NEG_INFINITY, |a, &b| a.max(b));
    // Tie tolerance relative to the payoff scale: an
    // absolute 1e-12 floor declared every response a best
    // response at 1e-300 payoff scale.
    let scale = values.iter().fold(0.0f64, |a, &b| a.max(b.abs()));
    Some(
        values
            .iter()
            .enumerate()
            .filter(|(_, v)| (*v - best).abs() <= 1e-12 * scale)
            .map(|(j, _)| j)
            .collect(),
    )
}

/// Expected payoffs `(row, col)` under mixed strategies.
pub fn expected_payoffs(
    row_pay: &[Vec<f64>],
    col_pay: &[Vec<f64>],
    row_mix: &[f64],
    col_mix: &[f64],
) -> Option<(f64, f64)> {
    let (rows, cols) = check_game(row_pay, col_pay)?;
    check_mix(row_mix, rows)?;
    check_mix(col_mix, cols)?;
    let mut rp = 0.0;
    let mut cp = 0.0;
    for i in 0..rows {
        for j in 0..cols {
            let w = row_mix[i] * col_mix[j];
            rp += w * row_pay[i][j];
            cp += w * col_pay[i][j];
        }
    }
    Some((fin(rp)?, fin(cp)?))
}

/// Whether row `a` strictly dominates row `b` for the row
/// player (better against every column).
pub fn row_strictly_dominates(pay: &[Vec<f64>], a: usize, b: usize) -> Option<bool> {
    let (rows, _) = check_matrix(pay, MAX_GAME_DIM)?;
    if a >= rows || b >= rows || a == b {
        return None;
    }
    Some(pay[a].iter().zip(&pay[b]).all(|(x, y)| x > y))
}

/// Iterated elimination of strictly dominated pure strategies.
/// Returns `(surviving_rows, surviving_cols)` in original
/// indices. Strict dominance only, so the result is
/// order-independent.
pub fn eliminate_strictly_dominated(
    row_pay: &[Vec<f64>],
    col_pay: &[Vec<f64>],
) -> Option<(Vec<usize>, Vec<usize>)> {
    let (rows, cols) = check_game(row_pay, col_pay)?;
    let mut live_rows: Vec<usize> = (0..rows).collect();
    let mut live_cols: Vec<usize> = (0..cols).collect();
    loop {
        let mut changed = false;
        // Rows dominated within the live subgame.
        let dominated_row = live_rows.iter().copied().find(|&b| {
            live_rows
                .iter()
                .copied()
                .any(|a| a != b && live_cols.iter().all(|&j| row_pay[a][j] > row_pay[b][j]))
        });
        if let Some(b) = dominated_row {
            live_rows.retain(|&r| r != b);
            changed = true;
        }
        let dominated_col = live_cols.iter().copied().find(|&b| {
            live_cols
                .iter()
                .copied()
                .any(|a| a != b && live_rows.iter().all(|&i| col_pay[i][a] > col_pay[i][b]))
        });
        if let Some(b) = dominated_col {
            live_cols.retain(|&c| c != b);
            changed = true;
        }
        if !changed {
            break;
        }
    }
    Some((live_rows, live_cols))
}

/// Pure maximin (row) and minimax (column) values of a
/// zero-sum game, plus whether they meet (a saddle point in
/// pure strategies exists iff they are equal).
pub fn zero_sum_pure_bounds(pay: &[Vec<f64>]) -> Option<(f64, f64, bool)> {
    let (rows, cols) = check_matrix(pay, MAX_GAME_DIM)?;
    let maximin = (0..rows)
        .map(|i| pay[i].iter().fold(f64::INFINITY, |a, &b| a.min(b)))
        .fold(f64::NEG_INFINITY, |a, b| a.max(b));
    let minimax = (0..cols)
        .map(|j| {
            (0..rows)
                .map(|i| pay[i][j])
                .fold(f64::NEG_INFINITY, |a, b| a.max(b))
        })
        .fold(f64::INFINITY, |a, b| a.min(b));
    Some((fin(maximin)?, fin(minimax)?, maximin == minimax))
}

/// Saddle points of a zero-sum game (pure equilibria).
pub fn zero_sum_saddle_points(pay: &[Vec<f64>]) -> Option<Vec<(usize, usize)>> {
    let neg: Vec<Vec<f64>> = pay.iter().map(|r| r.iter().map(|v| -v).collect()).collect();
    pure_nash_equilibria(pay, &neg)
}

/// Fully mixed Nash equilibrium of a 2×2 bimatrix game, as
/// `(P(row plays row 0), P(col plays col 0))`, when the
/// interior solution exists (both probabilities strictly
/// between 0 and 1). `None` otherwise — including dominance-
/// solvable games, whose equilibria are pure or boundary.
pub fn mixed_nash_2x2(row_pay: &[Vec<f64>], col_pay: &[Vec<f64>]) -> Option<(f64, f64)> {
    let (rows, cols) = check_game(row_pay, col_pay)?;
    if rows != 2 || cols != 2 {
        return None;
    }
    // Column mixes q on col 0 to make the row player
    // indifferent: q(a-c) + (1-q)(b-d) = 0 in row payoffs
    // [[a,b],[c,d]].
    // Scale each matrix by its max magnitude first: payoff
    // differences overflowed to inf at 1e308 scale although
    // the mixes are scale-invariant.
    let scale = |pay: &[Vec<f64>]| pay.iter().flatten().fold(0.0f64, |m, v| m.max(v.abs()));
    let (rs, cs) = (scale(row_pay), scale(col_pay));
    if rs == 0.0 || cs == 0.0 {
        return None;
    }
    let (a, b, c, d) = (
        row_pay[0][0] / rs,
        row_pay[0][1] / rs,
        row_pay[1][0] / rs,
        row_pay[1][1] / rs,
    );
    let denom_q = (a - c) - (b - d);
    if denom_q == 0.0 {
        return None;
    }
    let q = (d - b) / denom_q;
    // Row mixes p on row 0 to make the column player
    // indifferent in column payoffs [[e,f],[g,h]].
    let (e, f, g, h) = (
        col_pay[0][0] / cs,
        col_pay[0][1] / cs,
        col_pay[1][0] / cs,
        col_pay[1][1] / cs,
    );
    let denom_p = (e - f) - (g - h);
    if denom_p == 0.0 {
        return None;
    }
    let p = (h - g) / denom_p;
    if !(0.0 < p && p < 1.0 && 0.0 < q && q < 1.0) {
        return None;
    }
    Some((fin(p)?, fin(q)?))
}

/// Solution of a 2×2 zero-sum game.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ZeroSum2x2 {
    /// P(row player plays row 0).
    pub row_mix: f64,
    /// P(column player plays column 0).
    pub col_mix: f64,
    pub value: f64,
}

/// Solve a 2×2 zero-sum game exactly: saddle point if one
/// exists (pure mixes), otherwise the unique fully mixed
/// equilibrium.
pub fn zero_sum_2x2(pay: &[Vec<f64>]) -> Option<ZeroSum2x2> {
    let (rows, cols) = check_matrix(pay, MAX_GAME_DIM)?;
    if rows != 2 || cols != 2 {
        return None;
    }
    if let Some(&(i, j)) = zero_sum_saddle_points(pay)?.first() {
        return Some(ZeroSum2x2 {
            row_mix: if i == 0 { 1.0 } else { 0.0 },
            col_mix: if j == 0 { 1.0 } else { 0.0 },
            value: pay[i][j],
        });
    }
    // Scale payoffs by their max: a*d overflowed at 1e200
    // although mixes and value are representable. Mixes are
    // scale-invariant; the value scales back.
    let scale = pay.iter().flatten().fold(0.0f64, |m, v| m.max(v.abs()));
    if scale == 0.0 {
        return None;
    }
    let (a, b, c, d) = (
        pay[0][0] / scale,
        pay[0][1] / scale,
        pay[1][0] / scale,
        pay[1][1] / scale,
    );
    let denom = a - b - c + d;
    if denom == 0.0 {
        return None;
    }
    let p = (d - c) / denom;
    let q = (d - b) / denom;
    if !(0.0..=1.0).contains(&p) || !(0.0..=1.0).contains(&q) {
        return None;
    }
    let value = fin(((a * d - b * c) / denom) * scale)?;
    Some(ZeroSum2x2 {
        row_mix: p,
        col_mix: q,
        value,
    })
}

fn check_coalition_values(values: &[f64], players: usize) -> Option<()> {
    if players == 0 || players > MAX_SHAPLEY_PLAYERS {
        return None;
    }
    // 2^players with players ≤ 12 cannot overflow.
    if values.len() != (1usize << players) || values.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(())
}

fn factorial_f64(n: usize) -> f64 {
    (1..=n).map(|i| i as f64).product()
}

/// Exact Shapley value of a TU game. `values[mask]` is the
/// worth of the coalition encoded by `mask` over `players`
/// players (bit i = player i). The values sum to
/// `values[full] − values[0]`-adjusted efficiency: with the
/// usual v(∅) = 0 they sum to v(N).
pub fn shapley_value(values: &[f64], players: usize) -> Option<Vec<f64>> {
    check_coalition_values(values, players)?;
    let n = players;
    let mut phi = vec![0.0; n];
    for mask in 0..(1usize << n) {
        let size = mask.count_ones() as usize;
        for i in 0..n {
            if mask & (1 << i) == 0 {
                // Weight |S|! (n-|S|-1)! / n! for S = mask.
                let w = factorial_f64(size) * factorial_f64(n - size - 1) / factorial_f64(n);
                phi[i] += w * (values[mask | (1 << i)] - values[mask]);
            }
        }
    }
    if phi.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(phi)
}

/// Banzhaf power indices (normalised) for a weighted voting
/// game: player i swings a coalition of others when adding i
/// reaches `quota` but the others alone do not. Exact count
/// over 2^(n−1) subsets per player, n ≤ 20.
pub fn banzhaf_indices(weights: &[f64], quota: f64) -> Option<Vec<f64>> {
    let n = weights.len();
    if n == 0 || n > MAX_BANZHAF_VOTERS || !quota.is_finite() || quota <= 0.0 {
        return None;
    }
    if weights.iter().any(|w| !w.is_finite() || *w < 0.0) {
        return None;
    }
    // Scale by the largest weight/quota: coalition totals
    // overflow at 1e308 weights though every comparison is
    // homogeneous.
    let scale = weights.iter().fold(quota, |m, w| m.max(*w));
    let weights: Vec<f64> = weights.iter().map(|w| w / scale).collect();
    let quota = quota / scale;
    let mut swings = vec![0u64; n];
    for mask in 0..(1usize << n) {
        let total: f64 = (0..n)
            .filter(|&i| mask & (1 << i) != 0)
            .map(|i| weights[i])
            .sum();
        if total >= quota {
            for i in 0..n {
                if mask & (1 << i) != 0 && total - weights[i] < quota {
                    swings[i] += 1;
                }
            }
        }
    }
    let total_swings: u64 = swings.iter().sum();
    if total_swings == 0 {
        return None;
    }
    Some(
        swings
            .iter()
            .map(|&s| s as f64 / total_swings as f64)
            .collect(),
    )
}

/// Whether an allocation lies in the core of a TU game:
/// efficient (sums to v(N)) and coalitionally rational
/// (every coalition gets at least its worth), to 1e-9.
pub fn in_core(values: &[f64], players: usize, allocation: &[f64]) -> Option<bool> {
    check_coalition_values(values, players)?;
    if allocation.len() != players || allocation.iter().any(|v| !v.is_finite()) {
        return None;
    }
    // Scale values and allocation together: the raw
    // allocation sum overflowed (1e308 + 1e308 - 1e308)
    // before cancellation, reading a valid core allocation
    // as inefficient. Core membership is homogeneous.
    let scale = values
        .iter()
        .chain(allocation.iter())
        .fold(0.0f64, |m, v| m.max(v.abs()));
    let (values_owned, allocation_owned);
    let (values, allocation): (&[f64], &[f64]) = if scale > 0.0 {
        values_owned = values.iter().map(|v| v / scale).collect::<Vec<_>>();
        allocation_owned = allocation.iter().map(|v| v / scale).collect::<Vec<_>>();
        (&values_owned, &allocation_owned)
    } else {
        (values, allocation)
    };
    let total: f64 = allocation.iter().sum();
    if !total.is_finite() {
        return Some(false);
    }
    if (total - values[(1usize << players) - 1]).abs() > 1e-9 * (1.0 + total.abs()) {
        return Some(false);
    }
    for mask in 0..(1usize << players) {
        let got: f64 = (0..players)
            .filter(|&i| mask & (1 << i) != 0)
            .map(|i| allocation[i])
            .sum();
        if got < values[mask] - 1e-9 * (1.0 + values[mask].abs()) {
            return Some(false);
        }
    }
    Some(true)
}

/// Coalition values divided by their max magnitude (the
/// convexity/superadditivity comparisons are homogeneous).
fn scaled_coalition_values(values: &[f64]) -> Vec<f64> {
    let scale = values.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    if scale == 0.0 {
        return values.to_vec();
    }
    values.iter().map(|v| v / scale).collect()
}

/// Whether a TU game is convex (supermodular): marginal
/// contributions grow with the coalition. Convex games have
/// non-empty cores containing the Shapley value.
pub fn is_convex_game(values: &[f64], players: usize) -> Option<bool> {
    check_coalition_values(values, players)?;
    // Scale first: lhs and the tolerance both overflowed to
    // inf at 1e308 values, and inf > inf is false, certifying
    // a non-convex game as convex.
    let values = &scaled_coalition_values(values);
    for s in 0..(1usize << players) {
        for t in 0..(1usize << players) {
            let lhs = values[s] + values[t];
            let rhs = values[s | t] + values[s & t];
            if lhs > rhs + 1e-9 * (1.0 + lhs.abs() + rhs.abs()) {
                return Some(false);
            }
        }
    }
    Some(true)
}

/// Whether a TU game is superadditive: disjoint coalitions
/// do at least as well merged.
pub fn is_superadditive_game(values: &[f64], players: usize) -> Option<bool> {
    check_coalition_values(values, players)?;
    let values = &scaled_coalition_values(values);
    for s in 0..(1usize << players) {
        for t in 0..(1usize << players) {
            if s & t == 0 {
                let lhs = values[s] + values[t];
                if lhs > values[s | t] + 1e-9 * (1.0 + lhs.abs()) {
                    return Some(false);
                }
            }
        }
    }
    Some(true)
}

/// Nash bargaining solution on a linear Pareto frontier
/// `a·x + b·y = c` (a, b > 0) with disagreement point
/// `(dx, dy)`: maximises (x−dx)(y−dy), splitting the surplus
/// in frontier-value terms equally.
pub fn nash_bargaining_linear(
    a: f64,
    b: f64,
    c: f64,
    disagreement: (f64, f64),
) -> Option<(f64, f64)> {
    if positive(a).is_none()
        || positive(b).is_none()
        || !c.is_finite()
        || !disagreement.0.is_finite()
        || !disagreement.1.is_finite()
    {
        return None;
    }
    let surplus = c - a * disagreement.0 - b * disagreement.1;
    if surplus < 0.0 {
        return None;
    }
    let x = disagreement.0 + surplus / (2.0 * a);
    let y = disagreement.1 + surplus / (2.0 * b);
    Some((fin(x)?, fin(y)?))
}

/// Expected revenue of a first- or second-price sealed-bid
/// auction with `bidders` i.i.d. Uniform[0, value] valuations
/// (revenue equivalence: both give (n−1)/(n+1)·value).
pub fn auction_expected_revenue_uniform(bidders: usize, value: f64) -> Option<f64> {
    if bidders == 0 || bidders > 1_000_000 || positive(value).is_none() {
        return None;
    }
    let n = bidders as f64;
    fin((n - 1.0) / (n + 1.0) * value)
}

/// Equilibrium bid in a first-price auction with `bidders`
/// Uniform[0, 1]-scaled valuations for a bidder valuing the
/// item at `valuation`: shade by the factor (n−1)/n.
pub fn first_price_bid_uniform(bidders: usize, valuation: f64) -> Option<f64> {
    if bidders == 0 || bidders > 1_000_000 || !valuation.is_finite() || valuation < 0.0 {
        return None;
    }
    let n = bidders as f64;
    fin(valuation * (n - 1.0) / n)
}

/// Minimax-regret decision: rows are acts, columns states of
/// nature, entries payoffs. Returns `(best_act, max_regret)`
/// with ties broken toward the lowest index.
pub fn minimax_regret_choice(payoffs: &[Vec<f64>]) -> Option<(usize, f64)> {
    let (rows, cols) = check_matrix(payoffs, MAX_GAME_DIM)?;
    let col_best: Vec<f64> = (0..cols)
        .map(|j| {
            (0..rows)
                .map(|i| payoffs[i][j])
                .fold(f64::NEG_INFINITY, |a, b| a.max(b))
        })
        .collect();
    let mut best: Option<(usize, f64)> = None;
    for i in 0..rows {
        let regret = (0..cols)
            .map(|j| col_best[j] - payoffs[i][j])
            .fold(f64::NEG_INFINITY, |a, b| a.max(b));
        if best.map_or(true, |(_, r)| regret < r) {
            best = Some((i, regret));
        }
    }
    let (act, regret) = best?;
    Some((act, fin(regret)?))
}

/// Hurwicz criterion choice: score = α·best + (1−α)·worst
/// per act, α in [0, 1] the optimism index. Returns
/// `(best_act, score)`.
pub fn hurwicz_choice(payoffs: &[Vec<f64>], alpha: f64) -> Option<(usize, f64)> {
    let (rows, _) = check_matrix(payoffs, MAX_GAME_DIM)?;
    let alpha = prob(alpha)?;
    let mut best: Option<(usize, f64)> = None;
    for i in 0..rows {
        let hi = payoffs[i].iter().fold(f64::NEG_INFINITY, |a, &b| a.max(b));
        let lo = payoffs[i].iter().fold(f64::INFINITY, |a, &b| a.min(b));
        let score = alpha * hi + (1.0 - alpha) * lo;
        if best.map_or(true, |(_, s)| score > s) {
            best = Some((i, score));
        }
    }
    let (act, score) = best?;
    Some((act, fin(score)?))
}

/// Laplace (equal-probability) criterion choice: highest
/// mean payoff per act. Returns `(best_act, mean)`.
pub fn laplace_choice(payoffs: &[Vec<f64>]) -> Option<(usize, f64)> {
    let (rows, cols) = check_matrix(payoffs, MAX_GAME_DIM)?;
    let mut best: Option<(usize, f64)> = None;
    for i in 0..rows {
        let mean = payoffs[i].iter().sum::<f64>() / cols as f64;
        if best.map_or(true, |(_, s)| mean > s) {
            best = Some((i, mean));
        }
    }
    let (act, mean) = best?;
    Some((act, fin(mean)?))
}

/// Maximin (Wald) criterion choice: highest worst-case
/// payoff. Returns `(best_act, worst_case)`.
pub fn maximin_choice(payoffs: &[Vec<f64>]) -> Option<(usize, f64)> {
    let (rows, _) = check_matrix(payoffs, MAX_GAME_DIM)?;
    let mut best: Option<(usize, f64)> = None;
    for i in 0..rows {
        let lo = payoffs[i].iter().fold(f64::INFINITY, |a, &b| a.min(b));
        if best.map_or(true, |(_, s)| lo > s) {
            best = Some((i, lo));
        }
    }
    let (act, lo) = best?;
    Some((act, fin(lo)?))
}

/// Expected value of perfect information for a decision
/// problem with state probabilities: E[max over acts] −
/// max over acts of E[payoff]. Always ≥ 0.
pub fn expected_value_perfect_information(
    payoffs: &[Vec<f64>],
    state_probs: &[f64],
) -> Option<f64> {
    let (rows, cols) = check_matrix(payoffs, MAX_GAME_DIM)?;
    check_mix(state_probs, cols)?;
    let with_info: f64 = (0..cols)
        .map(|j| {
            state_probs[j]
                * (0..rows)
                    .map(|i| payoffs[i][j])
                    .fold(f64::NEG_INFINITY, |a, b| a.max(b))
        })
        .sum();
    let without = (0..rows)
        .map(|i| dot(&payoffs[i], state_probs))
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .fold(f64::NEG_INFINITY, |a, b| a.max(b));
    let evpi = fin(with_info - without)?;
    if evpi < -1e-9 {
        return None;
    }
    Some(evpi.max(0.0))
}

// ---------------------------------------------------------------------
// Iterative linear algebra and sparse matrices
// ---------------------------------------------------------------------

/// Result of an iterative solve: the vector, iterations
/// actually used, and the final residual ‖b − Ax‖₂.
#[derive(Clone, Debug, PartialEq)]
pub struct IterSolution {
    pub x: Vec<f64>,
    pub iterations: usize,
    pub residual: f64,
}

fn check_system(a: &[Vec<f64>], b: &[f64], tol: f64, max_iter: usize) -> Option<usize> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    if rows != cols || b.len() != rows || b.iter().any(|v| !v.is_finite()) {
        return None;
    }
    if !tol.is_finite() || tol <= 0.0 || max_iter == 0 || max_iter > MAX_ITER_SOLVER_ITERATIONS {
        return None;
    }
    // Bound total dense work before starting (u128 math, no
    // overflow possible at these caps).
    if (rows as u128) * (rows as u128) * (max_iter as u128) > MAX_SOLVER_WORK {
        return None;
    }
    Some(rows)
}

fn matvec(a: &[Vec<f64>], x: &[f64]) -> Option<Vec<f64>> {
    // Exponent-scaled dots: raw products overflowed for
    // huge-but-cancelling rows although the result is
    // representable (proof20).
    a.iter()
        .map(|row| {
            let (mantissa, exponent) = scaled_dot(row, x)?;
            fin(scale_pow2(mantissa, exponent))
        })
        .collect()
}

/// Exact row residuals `b - Ax` as (mantissa, exponent)
/// pairs, formed in BigFloat at spread-derived precision:
/// raw Ax overflowed before the subtraction although the
/// residual itself is representable (proof22).
fn row_residual_pairs(a: &[Vec<f64>], x: &[f64], b: &[f64]) -> Option<Vec<(f64, i32)>> {
    let mut out = Vec::with_capacity(a.len());
    for (row, &bi) in a.iter().zip(b) {
        let mut terms: Vec<(f64, f64, f64)> = row
            .iter()
            .zip(x)
            .map(|(aij, xj)| (-aij, *xj, 1.0))
            .collect();
        terms.push((bi, 1.0, 1.0));
        out.push(exact_product_sum_pair(&terms)?);
    }
    Some(out)
}

/// Norm of (mantissa, exponent) pairs in scaled arithmetic;
/// `None` only when the norm itself overflows f64.
fn norm_of_pairs(pairs: &[(f64, i32)]) -> Option<f64> {
    let emax = pairs
        .iter()
        .filter(|(m, _)| *m != 0.0)
        .map(|(_, e)| *e)
        .max()?;
    let sum_sq: f64 = pairs
        .iter()
        .map(|(m, e)| {
            let scaled = scale_pow2(*m, e - emax);
            scaled * scaled
        })
        .sum();
    crate::numeric::ScaledFloat::from_f64(sum_sq.sqrt())
        .shifted(emax as i64)
        .to_f64()
}

/// Residual norm ‖b − Ax‖₂. Formed exactly (see
/// `row_residual_pairs`); refuses only when the norm itself
/// is unrepresentable.
pub fn residual_norm(a: &[Vec<f64>], x: &[f64], b: &[f64]) -> Option<f64> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    if x.len() != cols || b.len() != rows {
        return None;
    }
    if x.iter().chain(b).any(|v| !v.is_finite()) {
        return None;
    }
    let pairs = row_residual_pairs(a, x, b)?;
    if pairs.iter().all(|(m, _)| *m == 0.0) {
        return Some(0.0);
    }
    norm_of_pairs(&pairs)
}

/// Row-equilibrated residual norm: each row residual divided
/// by that row's largest |a_ij| (rows of zeros divide by 1).
/// This is the scale-free companion to [`residual_norm`] for
/// solver tolerance checks under row scaling (proof22).
fn equilibrated_residual_norm(a: &[Vec<f64>], x: &[f64], b: &[f64]) -> Option<f64> {
    let pairs = row_residual_pairs(a, x, b)?;
    let scaled: Vec<(f64, i32)> = pairs
        .iter()
        .zip(a)
        .map(|((m, e), row)| {
            let row_max = row.iter().fold(0.0f64, |acc, v| acc.max(v.abs()));
            if row_max == 0.0 || *m == 0.0 {
                (*m, *e)
            } else {
                let shift = crate::numeric::ScaledFloat::from_f64(row_max).exponent();
                // Divide by row_max = mantissa * 2^shift.
                let mant = crate::numeric::ScaledFloat::from_f64(row_max)
                    .shifted(-shift)
                    .to_f64()
                    .unwrap_or(1.0);
                (m / mant, e - shift as i32)
            }
        })
        .collect();
    if scaled.iter().all(|(m, _)| *m == 0.0) {
        return Some(0.0);
    }
    norm_of_pairs(&scaled)
}

/// Solver tolerance acceptance (proof24): the exact
/// row-equilibrated residual must meet `tol` AND at most
/// half its value at x = 0. Equilibrated-only acceptance
/// false-converged at x = 0 when `tol` was huge in original
/// units (tol = 1e190 against a 1e200-scale system:
/// equilibrated residual 1.5 at x = 0), while the old
/// original-OR-equilibrated rule left rows scaled below
/// `tol` unchecked. The halving requirement makes x = 0
/// (and any iterate that has not materially reduced the
/// equilibrated residual) unacceptable at every scale,
/// without reintroducing an absolute-residual leg that
/// refuses ulp-exact iterates on huge rows.
fn tol_met(eq_residual: Option<f64>, tol: f64, eq0: f64) -> bool {
    eq_residual.is_some_and(|r| r <= tol && r <= 0.5 * eq0)
}

/// Equilibrated residual at x = 0, for `tol_met`.
fn eq_residual_at_zero(a: &[Vec<f64>], b: &[f64]) -> f64 {
    equilibrated_residual_norm(a, &vec![0.0; b.len()], b).unwrap_or(f64::INFINITY)
}

/// Vector p-norm for p ≥ 1, and the ∞-norm for p = ∞.
/// Computed with max-scaling so huge entries do not overflow.
pub fn vector_p_norm(v: &[f64], p: f64) -> Option<f64> {
    if v.is_empty() || v.len() > MAX_SURVIVAL_N || v.iter().any(|x| !x.is_finite()) {
        return None;
    }
    let m = v.iter().fold(0.0f64, |acc, x| acc.max(x.abs()));
    if p == f64::INFINITY {
        return fin(m);
    }
    if !p.is_finite() || p < 1.0 {
        return None;
    }
    if m == 0.0 {
        return Some(0.0);
    }
    let s: f64 = v.iter().map(|x| (x / m).abs().powf(p)).sum();
    fin(m * s.powf(1.0 / p))
}

/// Exact sum of absolute values as a ScaledFloat: naive
/// sequential f64 summation read 2^53 for 2^53 + 1 + 1,
/// under-reporting norms/Gershgorin radii by ulps and
/// certifying equality rows as strictly dominant
/// (proof24).
fn exact_abs_sum(values: &[f64]) -> Option<crate::numeric::ScaledFloat> {
    let terms: Vec<(f64, f64, f64)> = values.iter().map(|v| (v.abs(), 1.0, 1.0)).collect();
    let (m, e) = exact_product_sum_pair(&terms)?;
    Some(crate::numeric::ScaledFloat::from_f64(m).shifted(e as i64))
}

/// Matrix 1-norm (max absolute column sum).
pub fn matrix_norm_one(a: &[Vec<f64>]) -> Option<f64> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    let mut best = crate::numeric::ScaledFloat::zero();
    for j in 0..cols {
        let col: Vec<f64> = (0..rows).map(|i| a[i][j]).collect();
        let s = exact_abs_sum(&col)?;
        if s.cmp_abs(best) == std::cmp::Ordering::Greater {
            best = s;
        }
    }
    best.to_f64()
}

/// Matrix ∞-norm (max absolute row sum).
pub fn matrix_norm_inf(a: &[Vec<f64>]) -> Option<f64> {
    check_matrix(a, MAX_ITER_DIM)?;
    let mut best = crate::numeric::ScaledFloat::zero();
    for row in a {
        let s = exact_abs_sum(row)?;
        if s.cmp_abs(best) == std::cmp::Ordering::Greater {
            best = s;
        }
    }
    best.to_f64()
}

/// Matrix Frobenius norm (max-scaled against overflow).
pub fn matrix_norm_frobenius(a: &[Vec<f64>]) -> Option<f64> {
    check_matrix(a, MAX_ITER_DIM)?;
    // Exact sum of squares, then one sqrt: max-scaled f64
    // summation dropped disparate squares and rounded the
    // dominant sum sequentially (proof24).
    let terms: Vec<(f64, f64, f64)> = a.iter().flatten().map(|v| (*v, *v, 1.0)).collect();
    let (m, e) = exact_product_sum_pair(&terms)?;
    if m == 0.0 {
        return Some(0.0);
    }
    let (mant, shift) = if e % 2 == 0 {
        (m.sqrt(), e / 2)
    } else {
        ((2.0 * m).sqrt(), (e - 1) / 2)
    };
    crate::numeric::ScaledFloat::from_f64(mant)
        .shifted(shift as i64)
        .to_f64()
}

/// Gershgorin discs `(centre, radius)` of a square matrix:
/// every eigenvalue lies in at least one disc.
pub fn gershgorin_discs(a: &[Vec<f64>]) -> Option<Vec<(f64, f64)>> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    if rows != cols {
        return None;
    }
    let mut out = Vec::with_capacity(rows);
    for i in 0..rows {
        let off: Vec<f64> = (0..cols).filter(|&j| j != i).map(|j| a[i][j]).collect();
        out.push((a[i][i], exact_abs_sum(&off)?.to_f64()?));
    }
    Some(out)
}

/// Gershgorin spectral-radius bound: max |centre| + radius.
pub fn spectral_radius_bound(a: &[Vec<f64>]) -> Option<f64> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    if rows != cols {
        return None;
    }
    // Exact row absolute sums (the discs' rounded radii
    // plus centre could round down, proof24).
    let mut best = crate::numeric::ScaledFloat::zero();
    for row in a {
        let s = exact_abs_sum(row)?;
        if s.cmp_abs(best) == std::cmp::Ordering::Greater {
            best = s;
        }
    }
    best.to_f64()
}

/// Rayleigh quotient (xᵀAx)/(xᵀx); for symmetric A this is
/// the eigenvalue estimate of an approximate eigenvector.
pub fn rayleigh_quotient(a: &[Vec<f64>], x: &[f64]) -> Option<f64> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    if rows != cols || x.len() != rows || x.iter().any(|v| !v.is_finite()) {
        return None;
    }
    // Exact triple-product numerator: forming Ax first
    // overflowed for A = diag(1e308, 1), x = [1e10, 0]
    // although the quotient 1e308 is representable
    // (proof24). Denominator as a scaled dot (x^T x
    // overflowed for x = [1e200, 1e-200], proof20).
    let mut terms: Vec<(f64, f64, f64)> = Vec::with_capacity(rows * rows);
    for i in 0..rows {
        for j in 0..rows {
            terms.push((x[i], a[i][j], x[j]));
        }
    }
    let numer = exact_product_sum_pair(&terms)?;
    let denom = scaled_dot(x, x)?;
    if denom.0 == 0.0 {
        return None;
    }
    scaled_ratio(numer, denom)
}

/// Strict diagonal dominance by rows (a sufficient condition
/// for Jacobi/Gauss–Seidel convergence and nonsingularity).
pub fn is_strictly_diagonally_dominant(a: &[Vec<f64>]) -> Option<bool> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    if rows != cols {
        return None;
    }
    for i in 0..rows {
        let off: Vec<f64> = (0..cols).filter(|&j| j != i).map(|j| a[i][j]).collect();
        let sum = exact_abs_sum(&off)?;
        let diag = crate::numeric::ScaledFloat::from_f64(a[i][i].abs());
        if diag.cmp_abs(sum) != std::cmp::Ordering::Greater {
            return Some(false);
        }
    }
    Some(true)
}

/// Whether a square matrix is symmetric positive definite,
/// by attempting a Cholesky factorisation (which exists iff
/// SPD, for exact arithmetic; near-semidefinite inputs may
/// refuse on rounding, which is the safe direction).
pub fn is_spd(a: &[Vec<f64>]) -> Option<bool> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    if rows != cols {
        return None;
    }
    for i in 0..rows {
        for j in i + 1..cols {
            // Relative symmetry test, scaled before
            // comparing (at extreme magnitudes both the
            // diff and an unscaled tolerance overflowed to
            // inf). The scale must not be floored at 1:
            // that made the test absolute below unit scale
            // and certified a grossly asymmetric tiny matrix
            // (upper 10x the diagonal, lower 0) as SPD
            // because Cholesky reads only the lower
            // triangle (proof24).
            let (x, y) = (a[i][j], a[j][i]);
            let s = x.abs().max(y.abs());
            if s > 0.0 && (x / s - y / s).abs() > 1e-10 {
                return Some(false);
            }
        }
    }
    // Diagonal equilibration by powers of two (congruence
    // preserves definiteness), then Cholesky with a relative
    // pivot tolerance (proof22): raw Cholesky certified the
    // singular [[1e300, 1e300], [1e300, 1e300]] as SPD because
    // s = 1e300 - (1e150)^2 rounds to +1.49e284 > 0.
    if (0..rows).any(|i| a[i][i] <= 0.0) {
        return Some(false);
    }
    let shifts: Vec<i64> = (0..rows)
        .map(|i| -crate::numeric::ScaledFloat::from_f64(a[i][i]).exponent() / 2)
        .collect();
    let mut a_eq = vec![vec![0.0; rows]; rows];
    for i in 0..rows {
        for j in 0..rows {
            match crate::numeric::ScaledFloat::from_f64(a[i][j])
                .shifted(shifts[i] + shifts[j])
                .to_f64()
            {
                Some(v) => a_eq[i][j] = v,
                // |a_ij| >> sqrt(a_ii a_jj): indefinite.
                None => return Some(false),
            }
        }
    }
    let mut l = vec![vec![0.0; rows]; rows];
    for i in 0..rows {
        for j in 0..=i {
            let mut s = a_eq[i][j];
            for k in 0..j {
                s -= l[i][k] * l[j][k];
            }
            if i == j {
                let tol = 8.0 * rows as f64 * f64::EPSILON * a_eq[i][i].abs().max(1.0);
                if s <= tol || !s.is_finite() {
                    return Some(false);
                }
                l[i][j] = s.sqrt();
            } else {
                l[i][j] = s / l[j][j];
                if !l[i][j].is_finite() {
                    return Some(false);
                }
            }
        }
    }
    Some(true)
}

/// 1-norm condition number κ₁(A) = ‖A‖₁·‖A⁻¹‖₁, via an
/// explicit Gauss–Jordan inverse. `None` if singular.
pub fn condition_number_one(a: &[Vec<f64>]) -> Option<f64> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    if rows != cols {
        return None;
    }
    let n = rows;
    let mut inv_cols = Vec::with_capacity(n);
    for j in 0..n {
        let mut e = vec![0.0; n];
        e[j] = 1.0;
        inv_cols.push(solve_dense(a, &e)?);
    }
    // inv_cols[j] is column j of A⁻¹; transpose to rows.
    let inv: Vec<Vec<f64>> = (0..n)
        .map(|i| (0..n).map(|j| inv_cols[j][i]).collect())
        .collect();
    // Scaled norm product (proof22): [[1e308, 1e308],
    // [0, 1e308]] has kappa_1 = 4 although ||A||_1 = 2e308
    // and ||A^-1||_1 = 2e-308 are separately unrepresentable
    // / subnormal-flushed in f64.
    fn norm_one_scaled(m: &[Vec<f64>]) -> crate::numeric::ScaledFloat {
        use crate::numeric::ScaledFloat;
        let mut best = ScaledFloat::zero();
        for j in 0..m[0].len() {
            let mut sum = ScaledFloat::zero();
            for row in m {
                sum = sum.add(ScaledFloat::from_f64(row[j].abs()));
            }
            if sum.cmp_abs(best) == std::cmp::Ordering::Greater {
                best = sum;
            }
        }
        best
    }
    norm_one_scaled(a).mul(norm_one_scaled(&inv)).to_f64()
}

fn stationary_solve(
    a: &[Vec<f64>],
    b: &[f64],
    tol: f64,
    max_iter: usize,
    omega: f64,
    gauss_seidel: bool,
) -> Option<IterSolution> {
    let n = check_system(a, b, tol, max_iter)?;
    if (0..n).any(|i| a[i][i] == 0.0) {
        return None;
    }
    let eq0 = eq_residual_at_zero(a, b);
    let mut x = vec![0.0; n];
    for iter in 1..=max_iter {
        let old = x.clone();
        for i in 0..n {
            // Scaled sum: a[i][j] * x[j] overflowed for
            // cancelling huge terms although the target is
            // ordinary (proof21).
            use crate::numeric::ScaledFloat;
            let mut s = ScaledFloat::from_f64(b[i]);
            for j in 0..n {
                if j != i {
                    // Gauss–Seidel uses the freshest values;
                    // Jacobi uses only the previous sweep.
                    s = s.sub(ScaledFloat::from_f64(a[i][j]).mul_f64(if gauss_seidel {
                        x[j]
                    } else {
                        old[j]
                    }));
                }
            }
            let target = s.div_f64(a[i][i]).to_f64()?;
            x[i] = fin(old[i] + omega * (target - old[i]))?;
        }
        // Tolerance is met on the row-equilibrated residual
        // only (proof24, superseding proof22's original-OR-
        // equilibrated): the equilibrated residual is
        // computed exactly on the original system, so it is
        // sound at every row scale, while the original
        // residual leg left any row scaled below tol
        // effectively unchecked (x = [1, 0] accepted with
        // equilibrated residual 1.0 for the exact [1, -1]).
        // The reported residual is the original one, which
        // may exceed tol (or overflow, reported infinity).
        let r = residual_norm(a, &x, b);
        if tol_met(equilibrated_residual_norm(a, &x, b), tol, eq0) {
            return Some(IterSolution {
                x,
                iterations: iter,
                residual: r.unwrap_or(f64::INFINITY),
            });
        }
    }
    None // did not converge within budget: refuse, don't guess
}

/// Jacobi iteration for Ax = b from x = 0. Converges for
/// strictly diagonally dominant / SPD-with-dominant-diagonal
/// systems; refuses if the residual stays above `tol` for
/// max_iter` sweeps or any diagonal entry is zero. As in
/// [`bicgstab_solve`], `tol` is met on the row-equilibrated
/// residual (proof24); the reported residual is the
/// original one.
pub fn jacobi_solve(a: &[Vec<f64>], b: &[f64], tol: f64, max_iter: usize) -> Option<IterSolution> {
    stationary_solve(a, b, tol, max_iter, 1.0, false)
}

/// Gauss–Seidel iteration for Ax = b from x = 0.
pub fn gauss_seidel_solve(
    a: &[Vec<f64>],
    b: &[f64],
    tol: f64,
    max_iter: usize,
) -> Option<IterSolution> {
    stationary_solve(a, b, tol, max_iter, 1.0, true)
}

/// Successive over-relaxation with relaxation `omega` in
/// (0, 2). ω = 1 is Gauss–Seidel.
pub fn sor_solve(
    a: &[Vec<f64>],
    b: &[f64],
    omega: f64,
    tol: f64,
    max_iter: usize,
) -> Option<IterSolution> {
    if !omega.is_finite() || omega <= 0.0 || omega >= 2.0 {
        return None;
    }
    stationary_solve(a, b, tol, max_iter, omega, true)
}

/// Outcome of one CG phase (see `cg_phase`).
enum CgOutcome {
    /// Exact acceptance met: original-coordinate x, iterations used.
    Accepted(Vec<f64>, usize),
    /// Recursive residual collapsed (or breakdown) without
    /// exact acceptance: original x, iterations used.
    Stalled(Vec<f64>, usize),
    /// Budget exhausted without acceptance.
    Exhausted,
}

/// One conjugate-gradient phase in a chosen coordinate
/// system (original or symmetrically equilibrated), with
/// ScaledFloat iterates. Acceptance is never on the
/// recursive residual alone (proof24): whenever it
/// collapses below `tol_sq` (and periodically otherwise)
/// the exact acceptance test on the original system
/// decides; on mismatch the phase restarts from the exact
/// residual a bounded number of times, then reports
/// `Stalled` so the caller can switch coordinates —
/// original-coordinate CG cannot make progress on
/// disparate-scale systems once the recursive residual has
/// dropped the small components, and equilibrated CG
/// cannot represent some disparate right-hand sides, so
/// the two phases cover each other's blind spot.
#[allow(clippy::too_many_arguments)]
fn cg_phase(
    matvec: &dyn Fn(&[crate::numeric::ScaledFloat]) -> Vec<crate::numeric::ScaledFloat>,
    mut x: Vec<crate::numeric::ScaledFloat>,
    mut r: Vec<crate::numeric::ScaledFloat>,
    tol_sq: crate::numeric::ScaledFloat,
    budget: usize,
    to_orig: &dyn Fn(&[crate::numeric::ScaledFloat]) -> Option<Vec<f64>>,
    exact_residual: &dyn Fn(&[f64]) -> Option<Vec<crate::numeric::ScaledFloat>>,
    accept: &dyn Fn(&[f64]) -> bool,
) -> Option<CgOutcome> {
    let n = x.len();
    let mut p = r.clone();
    let mut rs = dot_scaled_sf(&r, &r);
    let mut restarts = 0usize;
    for iter in 1..=budget {
        let ap = matvec(&p);
        let pap = dot_scaled_sf(&p, &ap);
        if pap.is_zero() || pap.is_negative() || !pap.is_finite() {
            let x_orig = to_orig(&x)?;
            return Some(CgOutcome::Stalled(x_orig, iter - 1));
        }
        let alpha = rs.div(pap);
        for i in 0..n {
            x[i] = x[i].add(alpha.mul(p[i]));
            r[i] = r[i].sub(alpha.mul(ap[i]));
        }
        let rs_new = dot_scaled_sf(&r, &r);
        let collapsed = rs_new.cmp_abs(tol_sq) != std::cmp::Ordering::Greater;
        if collapsed || iter % 32 == 0 {
            let x_orig = to_orig(&x)?;
            if accept(&x_orig) {
                return Some(CgOutcome::Accepted(x_orig, iter));
            }
            if collapsed {
                if restarts >= 4 || iter == budget {
                    return Some(CgOutcome::Stalled(x_orig, iter));
                }
                restarts += 1;
                r = exact_residual(&x_orig)?;
                rs = dot_scaled_sf(&r, &r);
                if rs.is_zero() {
                    return Some(CgOutcome::Accepted(x_orig, iter));
                }
                p = r.clone();
                continue;
            }
        }
        let beta = rs_new.div(rs);
        for i in 0..n {
            p[i] = r[i].add(beta.mul(p[i]));
        }
        rs = rs_new;
    }
    let x_orig = to_orig(&x)?;
    if accept(&x_orig) {
        return Some(CgOutcome::Accepted(x_orig, budget));
    }
    Some(CgOutcome::Exhausted)
}

/// Conjugate-gradient solve for symmetric positive definite
/// A (checked). Exact in ≤ n steps in exact arithmetic;
/// refuses on non-SPD input or non-convergence.
///
/// The iteration runs in scaled arithmetic (proof21:
/// diag(1e308, 1e-308) refused although x = [1, 1], because
/// the first matvec overflowed f64). Acceptance is on the
/// exact row-equilibrated residual, never the recursive
/// residual alone (proof24: it collapsed below tol after
/// one iteration on a disparate-scale SPD system whose
/// true residual was 0.5 against tol 1e-12, and the old
/// ||b|| <= tol shortcut returned x = 0 for a 100% unsolved
/// tiny system). When original-coordinate CG stalls that
/// way, a second phase runs in symmetrically equilibrated
/// coordinates from the current iterate. The reported
/// `residual` field is the exact original residual.
pub fn conjugate_gradient_solve(
    a: &[Vec<f64>],
    b: &[f64],
    tol: f64,
    max_iter: usize,
) -> Option<IterSolution> {
    use crate::numeric::ScaledFloat;
    let n = check_system(a, b, tol, max_iter)?;
    if (0..n).any(|i| a[i][i] <= 0.0) {
        return None;
    }
    // SPD check on the symmetrically equilibrated matrix
    // (congruence preserves definiteness; Cholesky on the
    // raw matrix over/underflows at disparate scales).
    let shifts: Vec<i64> = (0..n)
        .map(|i| -ScaledFloat::from_f64(a[i][i]).exponent() / 2)
        .collect();
    // An equilibrated entry that overflows means
    // |a_ij| >> sqrt(a_ii a_jj): indefinite, refuse rather
    // than flushing it to 0 and passing the gate (proof22).
    let mut a_eq: Vec<Vec<f64>> = Vec::with_capacity(n);
    for i in 0..n {
        let mut row = Vec::with_capacity(n);
        for j in 0..n {
            row.push(
                ScaledFloat::from_f64(a[i][j])
                    .shifted(shifts[i] + shifts[j])
                    .to_f64()?,
            );
        }
        a_eq.push(row);
    }
    if !is_spd(&a_eq)? {
        return None;
    }
    if b.iter().all(|v| *v == 0.0) {
        return Some(IterSolution {
            x: vec![0.0; n],
            iterations: 0,
            residual: 0.0,
        });
    }
    let tol_sq = ScaledFloat::from_f64(tol).mul_f64(tol);
    let eq0 = eq_residual_at_zero(a, b);
    let accept = |x: &[f64]| tol_met(equilibrated_residual_norm(a, x, b), tol, eq0);
    let finish = |x: Vec<f64>, iterations: usize| IterSolution {
        residual: residual_norm(a, &x, b).unwrap_or(f64::INFINITY),
        x,
        iterations,
    };
    // Phase A: original coordinates.
    let matvec_orig = |p: &[ScaledFloat]| -> Vec<ScaledFloat> {
        a.iter()
            .map(|row| {
                let row_sf: Vec<ScaledFloat> =
                    row.iter().map(|v| ScaledFloat::from_f64(*v)).collect();
                dot_scaled_sf(&row_sf, p)
            })
            .collect()
    };
    let to_orig_id = |x: &[ScaledFloat]| x.iter().map(|v| v.to_f64()).collect::<Option<Vec<f64>>>();
    let residual_orig = |x: &[f64]| -> Option<Vec<ScaledFloat>> {
        let pairs = row_residual_pairs(a, x, b)?;
        Some(
            pairs
                .iter()
                .map(|(mm, e)| ScaledFloat::from_f64(*mm).shifted(*e as i64))
                .collect(),
        )
    };
    let x0 = vec![ScaledFloat::zero(); n];
    let r0: Vec<ScaledFloat> = b.iter().map(|v| ScaledFloat::from_f64(*v)).collect();
    let (x_cur, used) = match cg_phase(
        &matvec_orig,
        x0,
        r0,
        tol_sq,
        max_iter,
        &to_orig_id,
        &residual_orig,
        &accept,
    )? {
        CgOutcome::Accepted(x, iter) => return Some(finish(x, iter)),
        CgOutcome::Exhausted => return None,
        CgOutcome::Stalled(x_orig, iter) => (x_orig, iter),
    };
    if used >= max_iter {
        return None;
    }
    // Phase B: symmetrically equilibrated coordinates
    // (a_eq = D A D, x = D y, r_eq = D r with
    // D = diag(2^shift_i)), starting from the phase-A
    // iterate. This is Jacobi-preconditioned CG; it makes
    // progress on disparate-scale systems where the
    // original-coordinate recursive residual dropped the
    // small components (proof24).
    let matvec_eq = |p: &[ScaledFloat]| -> Vec<ScaledFloat> {
        a_eq.iter()
            .map(|row| {
                let row_sf: Vec<ScaledFloat> =
                    row.iter().map(|v| ScaledFloat::from_f64(*v)).collect();
                dot_scaled_sf(&row_sf, p)
            })
            .collect()
    };
    let shifts_ref = &shifts;
    let to_orig_eq = move |y: &[ScaledFloat]| -> Option<Vec<f64>> {
        y.iter()
            .zip(shifts_ref)
            .map(|(v, s)| v.shifted(*s).to_f64())
            .collect::<Option<Vec<f64>>>()
    };
    let residual_eq = |x: &[f64]| -> Option<Vec<ScaledFloat>> {
        let pairs = row_residual_pairs(a, x, b)?;
        Some(
            pairs
                .iter()
                .zip(&shifts)
                .map(|((mm, e), s)| ScaledFloat::from_f64(*mm).shifted(*e as i64 + *s))
                .collect(),
        )
    };
    let y0: Vec<ScaledFloat> = x_cur
        .iter()
        .zip(&shifts)
        .map(|(v, s)| ScaledFloat::from_f64(*v).shifted(-*s))
        .collect();
    let r_eq0 = residual_eq(&x_cur)?;
    match cg_phase(
        &matvec_eq,
        y0,
        r_eq0,
        tol_sq,
        max_iter - used,
        &to_orig_eq,
        &residual_eq,
        &accept,
    )? {
        CgOutcome::Accepted(x, iter) => Some(finish(x, used + iter)),
        _ => None,
    }
}

/// BiCGSTAB solve for general (non-symmetric) square A.
/// Tolerance is met on the row-equilibrated residual only
/// (proof24, superseding proof22's original-OR-equilibrated:
/// the equilibrated residual is computed exactly on the
/// original system, so it is sound even when the iteration's
/// row equilibration flushed a nonzero entry — distrusting
/// it there rejected a 1-ulp-accurate iterate and then
/// broke down — while the original-residual leg left any
/// row scaled below `tol` effectively unchecked). The
/// reported `residual` is the original one and may exceed
/// `tol`. Shadow-residual breakdown (rho, r_hat.v, or omega
/// hitting zero, e.g. b^T A b = 0 for permutation/rotation
/// matrices) restarts from the current iterate with a
/// different deterministic shadow residual instead of
/// refusing a trivial system (proof24); refusal is only
/// for non-convergence within the total iteration budget
/// across restarts.
pub fn bicgstab_solve(
    a: &[Vec<f64>],
    b: &[f64],
    tol: f64,
    max_iter: usize,
) -> Option<IterSolution> {
    let n = check_system(a, b, tol, max_iter)?;
    let mut x = vec![0.0; n];
    // x = 0 shortcut only for an exactly zero rhs: ||b|| <=
    // tol false-converged with equations unsolved when the
    // rows themselves are tiny (proof22).
    if b.iter().all(|v| *v == 0.0) {
        return Some(IterSolution {
            x,
            iterations: 0,
            residual: 0.0,
        });
    }
    // Row-equilibrate the system (exact powers of two, same
    // solution): with A ~ 1e200 and b ~ 1e200 the first
    // matvec A*p overflowed although x is O(1) (proof20).
    // Entries far below the row scale flush to zero in the
    // iteration matrix; that only affects the iteration,
    // not the exact convergence test below.
    let (a_orig, b_orig) = (a, b);
    let (a, b) = {
        let mut a_scaled = a.to_vec();
        let mut b_scaled = b.to_vec();
        for i in 0..n {
            let row_max = a_scaled[i].iter().fold(0.0f64, |acc, v| acc.max(v.abs()));
            if row_max > 0.0 {
                let e = crate::numeric::ScaledFloat::from_f64(row_max).exponent();
                for v in a_scaled[i].iter_mut() {
                    *v = crate::numeric::ScaledFloat::from_f64(*v)
                        .shifted(-e)
                        .to_f64()
                        .unwrap_or(0.0);
                }
                b_scaled[i] = crate::numeric::ScaledFloat::from_f64(b_scaled[i])
                    .shifted(-e)
                    .to_f64()?;
            }
        }
        (a_scaled, b_scaled)
    };
    let eq0 = eq_residual_at_zero(a_orig, b_orig);
    let converged =
        |x: &[f64]| -> bool { tol_met(equilibrated_residual_norm(a_orig, x, b_orig), tol, eq0) };
    // Best iterate by exact equilibrated residual: breakdown
    // can leave x far worse than an earlier iterate (the
    // omega = 0 skew-system half-step overshoots by the
    // shadow amplification), so restarts resume from the
    // best, not the latest (proof24).
    let mut best_x = x.clone();
    let mut best_norm = equilibrated_residual_norm(a_orig, &x, b_orig).unwrap_or(f64::INFINITY);
    let note_best = |cand: &[f64], best_x: &mut Vec<f64>, best_norm: &mut f64| {
        if cand.iter().all(|v| v.is_finite()) {
            if let Some(rn) = equilibrated_residual_norm(a_orig, cand, b_orig) {
                if rn < *best_norm {
                    *best_norm = rn;
                    *best_x = cand.to_vec();
                }
            }
        }
    };
    let a = &a;
    let b_scaled = &b;
    let mut total_iter = 0usize;
    // Deterministic shadow residuals, tried in order on
    // breakdown. Attempt 0 is the classic r_hat = r0; the
    // weighted and A^T r variants break the b^T A b = 0
    // orthogonality that stalls permutation/rotation
    // systems; the sign pattern is a final fallback.
    for attempt in 0..4 {
        x = best_x.clone();
        // Residual of the current iterate in the scaled
        // system (exact on the first attempt, x = 0).
        let ax = matvec(a, &x)?;
        let mut r: Vec<f64> = b_scaled
            .iter()
            .zip(&ax)
            .map(|(bi, axi)| fin(bi - axi))
            .collect::<Option<Vec<f64>>>()?;
        if converged(&x) {
            return Some(IterSolution {
                x: x.clone(),
                iterations: total_iter,
                residual: residual_norm(a_orig, &x, b_orig).unwrap_or(f64::INFINITY),
            });
        }
        let r_hat: Vec<f64> = match attempt {
            0 => r.clone(),
            1 => r
                .iter()
                .enumerate()
                .map(|(i, v)| v * (1.0 + 0.1 * i as f64) + if i == 0 { 0.0 } else { r[0] * 0.01 })
                .collect(),
            2 => (0..n)
                .map(|j| {
                    let col: Vec<f64> = (0..n).map(|i| a[i][j]).collect();
                    dot(&col, &r).unwrap_or(0.0)
                })
                .collect(),
            _ => r
                .iter()
                .enumerate()
                .map(|(i, v)| if i % 2 == 0 { *v } else { -v * 0.37 })
                .collect(),
        };
        if r_hat.iter().all(|v| *v == 0.0) {
            continue;
        }
        // All inner products as exponent-scaled dots with
        // scaled ratios (as in CG): raw dots under/overflowed
        // at |b| ~ 1e+-200, refusing representable solutions
        // (proof20).
        let mut rho_old = (1.0, 0);
        let mut alpha = 1.0;
        let mut omega = 1.0;
        let mut v = vec![0.0; n];
        let mut p = vec![0.0; n];
        let mut first = true;
        let mut broke_down = false;
        while total_iter < max_iter {
            total_iter += 1;
            let rho = scaled_dot(&r_hat, &r)?;
            if rho.0 == 0.0 || omega == 0.0 {
                broke_down = true;
                break;
            }
            // First sweep p = r (beta multiplies p - omega*v
            // = 0); forming rho/rho_old with the conventional
            // rho_old = 1 overflowed for huge rho although
            // beta is moot.
            let beta = if first {
                0.0
            } else {
                fin(scaled_ratio(rho, rho_old)? * (alpha / omega))?
            };
            first = false;
            for i in 0..n {
                p[i] = fin(r[i] + beta * (p[i] - omega * v[i]))?;
            }
            v = matvec(a, &p)?;
            let denom = scaled_dot(&r_hat, &v)?;
            if denom.0 == 0.0 {
                broke_down = true;
                break;
            }
            alpha = scaled_ratio(rho, denom)?;
            let mut s = vec![0.0; n];
            for i in 0..n {
                s[i] = fin(r[i] - alpha * v[i])?;
            }
            let candidate: Vec<f64> = (0..n).map(|i| x[i] + alpha * p[i]).collect();
            note_best(&candidate, &mut best_x, &mut best_norm);
            if candidate.iter().all(|v| v.is_finite()) && converged(&candidate) {
                x = candidate;
                return Some(IterSolution {
                    x: x.clone(),
                    iterations: total_iter,
                    residual: residual_norm(a_orig, &x, b_orig).unwrap_or(f64::INFINITY),
                });
            }
            let t = matvec(a, &s)?;
            let tt = scaled_dot(&t, &t)?;
            if tt.0 == 0.0 {
                // A s = 0 with s != 0: keep the half-step if
                // it is the best available, then restart
                // with a new shadow residual.
                let _ = &candidate;
                broke_down = true;
                break;
            }
            omega = scaled_ratio(scaled_dot(&t, &s)?, tt)?;
            for i in 0..n {
                x[i] = fin(x[i] + alpha * p[i] + omega * s[i])?;
                r[i] = fin(s[i] - omega * t[i])?;
            }
            note_best(&x.clone(), &mut best_x, &mut best_norm);
            if converged(&x) {
                return Some(IterSolution {
                    x: x.clone(),
                    iterations: total_iter,
                    residual: residual_norm(a_orig, &x, b_orig).unwrap_or(f64::INFINITY),
                });
            }
            rho_old = rho;
        }
        if !broke_down {
            break;
        }
    }
    // Final fallback: CG on the normal equations of the
    // row-scaled system. BiCGSTAB breaks down structurally
    // on skew-symmetric systems (omega = t.s / t.t = 0
    // identically), where no shadow residual helps; the
    // normal matrix of the scaled system has O(1) entries
    // and is SPD for nonsingular A. The result is accepted
    // only if it meets the exact equilibrated tolerance on
    // the original system, so the squared conditioning can
    // cause refusal, never a false-ready answer (proof24).
    if tol_met(Some(best_norm), tol, eq0) {
        return Some(IterSolution {
            x: best_x.clone(),
            iterations: total_iter,
            residual: residual_norm(a_orig, &best_x, b_orig).unwrap_or(f64::INFINITY),
        });
    }
    let mut ata = vec![vec![0.0; n]; n];
    let mut atb = vec![0.0; n];
    for i in 0..n {
        for j in 0..n {
            let col_i: Vec<f64> = (0..n).map(|k| a[k][i]).collect();
            let col_j: Vec<f64> = (0..n).map(|k| a[k][j]).collect();
            ata[i][j] = dot(&col_i, &col_j)?;
        }
        let col_i: Vec<f64> = (0..n).map(|k| a[k][i]).collect();
        atb[i] = dot(&col_i, b_scaled)?;
    }
    if let Some(sol) = conjugate_gradient_solve(&ata, &atb, tol * 1e-3, max_iter) {
        if converged(&sol.x) {
            return Some(IterSolution {
                x: sol.x.clone(),
                iterations: total_iter + sol.iterations,
                residual: residual_norm(a_orig, &sol.x, b_orig).unwrap_or(f64::INFINITY),
            });
        }
    }
    None
}

/// Inverse iteration for the eigenvalue nearest `shift`:
/// repeatedly solves (A − shift·I) y = x and normalises.
/// Returns `(eigenvalue estimate, eigenvector)`; refuses if
/// the shifted matrix is singular at solve precision or the
/// Rayleigh quotient does not settle within `max_iter`.
///
/// Several deterministic starts are tried and the converged
/// eigenvalue closest to `shift` wins (proof24): a single
/// start can be exactly orthogonal to the nearest
/// eigenvector (the old [1, 1.1, ...] start was, to
/// rounding, the lambda = 10 eigenvector of a matrix whose
/// eigenvalue nearest shift 0 is 1, and it returned 10).
/// Any start with a component along the nearest eigenvector
/// converges to it, so exact orthogonality against every
/// start is the only failure mode left.
pub fn inverse_iteration(
    a: &[Vec<f64>],
    shift: f64,
    tol: f64,
    max_iter: usize,
) -> Option<(f64, Vec<f64>)> {
    let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
    if rows != cols || !shift.is_finite() || !tol.is_finite() || tol <= 0.0 {
        return None;
    }
    if max_iter == 0 || max_iter > 10_000 {
        return None;
    }
    let n = rows;
    let mut shifted = a.to_vec();
    for i in 0..n {
        shifted[i][i] -= shift;
        if !shifted[i][i].is_finite() {
            return None;
        }
    }
    let mut starts: Vec<Vec<f64>> = vec![
        (0..n).map(|i| 1.0 + 0.1 * i as f64).collect(),
        (0..n)
            .map(|i| {
                let s = if i % 2 == 0 { 1.0 } else { -1.0 };
                s * (1.0 + 0.37 * i as f64)
            })
            .collect(),
        (0..n).map(|i| 1.0 / (1.0 + i as f64)).collect(),
    ];
    // Unit-vector starts for small systems (bounded work:
    // each start costs max_iter dense solves).
    if n <= 32 {
        for i in 0..n {
            let mut e = vec![0.0; n];
            e[i] = 1.0;
            starts.push(e);
        }
    }
    let mut best: Option<(f64, Vec<f64>)> = None;
    for start in starts {
        let Some((lambda, x)) = inverse_iteration_from(a, &shifted, start, tol, max_iter) else {
            continue;
        };
        let better = match &best {
            None => true,
            Some((bl, _)) => (lambda - shift).abs() < (bl - shift).abs(),
        };
        if better {
            best = Some((lambda, x));
        }
    }
    best
}

fn inverse_iteration_from(
    a: &[Vec<f64>],
    shifted: &[Vec<f64>],
    start: Vec<f64>,
    tol: f64,
    max_iter: usize,
) -> Option<(f64, Vec<f64>)> {
    let n = a.len();
    let mut x = start;
    let nx = norm2(&x)?;
    if nx == 0.0 {
        return None;
    }
    for v in &mut x {
        *v /= nx;
    }
    let mut prev_lambda = f64::INFINITY;
    for _ in 0..max_iter {
        let y = solve_dense(shifted, &x)?;
        let ny = norm2(&y)?;
        if ny == 0.0 {
            return None;
        }
        x = y.iter().map(|v| v / ny).collect();
        let lambda = rayleigh_quotient(a, &x)?;
        // Eigen-residual check ||Ax - lambda x|| <=
        // tol * (1 + |lambda|), formed exactly: Ax and
        // lambda * x overflowed separately for large-norm
        // matrices although the residual is small (proof24).
        let mut pairs = Vec::with_capacity(n);
        for i in 0..n {
            let mut terms: Vec<(f64, f64, f64)> = (0..n).map(|j| (a[i][j], x[j], 1.0)).collect();
            terms.push((-lambda, x[i], 1.0));
            pairs.push(exact_product_sum_pair(&terms)?);
        }
        let bound = crate::numeric::ScaledFloat::from_f64(tol).mul(
            crate::numeric::ScaledFloat::from_f64(1.0)
                .add(crate::numeric::ScaledFloat::from_f64(lambda.abs())),
        );
        let res_ok = pairs.iter().all(|(m, e)| {
            *m == 0.0
                || crate::numeric::ScaledFloat::from_f64(*m)
                    .shifted(*e as i64)
                    .cmp_abs(bound)
                    != std::cmp::Ordering::Greater
        });
        if res_ok && (lambda - prev_lambda).abs() <= tol {
            return Some((lambda, x));
        }
        prev_lambda = lambda;
    }
    None
}

/// Compressed sparse row matrix. Invariants (checked by
/// [`CsrMatrix::new`]): `row_ptr` has `rows + 1` entries,
/// starts at 0, is non-decreasing, ends at `values.len()`;
/// column indices are in range and strictly increasing
/// within each row; values are finite.
#[derive(Clone, Debug, PartialEq)]
pub struct CsrMatrix {
    pub rows: usize,
    pub cols: usize,
    pub row_ptr: Vec<usize>,
    pub col_idx: Vec<usize>,
    pub values: Vec<f64>,
}

impl CsrMatrix {
    pub fn new(
        rows: usize,
        cols: usize,
        row_ptr: Vec<usize>,
        col_idx: Vec<usize>,
        values: Vec<f64>,
    ) -> Option<Self> {
        if rows == 0 || cols == 0 || rows > MAX_ITER_DIM * 16 || cols > MAX_ITER_DIM * 16 {
            return None;
        }
        if row_ptr.len() != rows + 1 || col_idx.len() != values.len() {
            return None;
        }
        if row_ptr[0] != 0 || row_ptr[rows] != values.len() {
            return None;
        }
        if values.len() > MAX_SOLVER_WORK as usize {
            return None;
        }
        for i in 0..rows {
            if row_ptr[i] > row_ptr[i + 1] {
                return None;
            }
            let mut prev: Option<usize> = None;
            for k in row_ptr[i]..row_ptr[i + 1] {
                if col_idx[k] >= cols || !values[k].is_finite() {
                    return None;
                }
                if prev.map_or(false, |p| col_idx[k] <= p) {
                    return None;
                }
                prev = Some(col_idx[k]);
            }
        }
        Some(Self {
            rows,
            cols,
            row_ptr,
            col_idx,
            values,
        })
    }

    /// Build from a dense matrix, dropping exact zeros.
    pub fn from_dense(a: &[Vec<f64>]) -> Option<Self> {
        let (rows, cols) = check_matrix(a, MAX_ITER_DIM)?;
        let mut row_ptr = vec![0usize];
        let mut col_idx = Vec::new();
        let mut values = Vec::new();
        for row in a {
            for (j, &v) in row.iter().enumerate() {
                if v != 0.0 {
                    col_idx.push(j);
                    values.push(v);
                }
            }
            row_ptr.push(values.len());
        }
        Self::new(rows, cols, row_ptr, col_idx, values)
    }

    pub fn nnz(&self) -> usize {
        self.values.len()
    }

    /// Structural validity, re-checked by every accessor:
    /// fields are pub, so a struct literal (or mutation) can
    /// bypass `new`'s invariants and must not panic indexers.
    fn is_valid(&self) -> bool {
        if self.rows == 0
            || self.cols == 0
            || self.rows > MAX_ITER_DIM * 16
            || self.cols > MAX_ITER_DIM * 16
            || self.row_ptr.len() != self.rows + 1
            || self.col_idx.len() != self.values.len()
            || self.values.len() > MAX_SOLVER_WORK as usize
            || self.row_ptr[0] != 0
            || self.row_ptr[self.rows] != self.values.len()
        {
            return false;
        }
        (0..self.rows).all(|i| {
            self.row_ptr[i] <= self.row_ptr[i + 1]
                && (self.row_ptr[i]..self.row_ptr[i + 1]).all(|k| {
                    self.col_idx[k] < self.cols
                        && self.values[k].is_finite()
                        && (k == self.row_ptr[i] || self.col_idx[k - 1] < self.col_idx[k])
                })
        })
    }

    /// Sparsity density nnz / (rows·cols) in [0, 1].
    pub fn density(&self) -> f64 {
        if !self.is_valid() {
            return 0.0;
        }
        self.values.len() as f64 / (self.rows as f64 * self.cols as f64)
    }

    pub fn to_dense(&self) -> Vec<Vec<f64>> {
        if !self.is_valid() {
            return Vec::new();
        }
        let mut out = vec![vec![0.0; self.cols]; self.rows];
        for i in 0..self.rows {
            for k in self.row_ptr[i]..self.row_ptr[i + 1] {
                out[i][self.col_idx[k]] = self.values[k];
            }
        }
        out
    }

    pub fn matvec(&self, x: &[f64]) -> Option<Vec<f64>> {
        if !self.is_valid() || x.len() != self.cols || x.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let mut out = Vec::with_capacity(self.rows);
        for i in 0..self.rows {
            // Scaled dot, as in the dense matvec: raw products
            // overflowed/flushed for disparate terms (proof21).
            let row_vals: Vec<f64> = (self.row_ptr[i]..self.row_ptr[i + 1])
                .map(|k| self.values[k])
                .collect();
            let row_x: Vec<f64> = (self.row_ptr[i]..self.row_ptr[i + 1])
                .map(|k| x[self.col_idx[k]])
                .collect();
            let (mantissa, exponent) = scaled_dot(&row_vals, &row_x)?;
            out.push(fin(scale_pow2(mantissa, exponent))?);
        }
        Some(out)
    }

    /// Transpose, via counting sort on column indices.
    pub fn transpose(&self) -> Option<Self> {
        if !self.is_valid() {
            return None;
        }
        let mut row_ptr = vec![0usize; self.cols + 1];
        for &j in &self.col_idx {
            row_ptr[j + 1] += 1;
        }
        for j in 0..self.cols {
            row_ptr[j + 1] += row_ptr[j];
        }
        let mut col_idx = vec![0usize; self.values.len()];
        let mut values = vec![0.0; self.values.len()];
        let mut next = row_ptr[..self.cols].to_vec();
        for i in 0..self.rows {
            for k in self.row_ptr[i]..self.row_ptr[i + 1] {
                let j = self.col_idx[k];
                let pos = next[j];
                col_idx[pos] = i;
                values[pos] = self.values[k];
                next[j] += 1;
            }
        }
        Self::new(self.cols, self.rows, row_ptr, col_idx, values)
    }

    /// Diagonal entries (0 where structurally absent); square
    /// matrices only.
    pub fn diagonal(&self) -> Option<Vec<f64>> {
        if !self.is_valid() || self.rows != self.cols {
            return None;
        }
        let mut out = vec![0.0; self.rows];
        for i in 0..self.rows {
            for k in self.row_ptr[i]..self.row_ptr[i + 1] {
                if self.col_idx[k] == i {
                    out[i] = self.values[k];
                }
            }
        }
        Some(out)
    }

    /// Entry lookup (binary search within the row).
    pub fn get(&self, i: usize, j: usize) -> Option<f64> {
        if !self.is_valid() || i >= self.rows || j >= self.cols {
            return None;
        }
        let (lo, hi) = (self.row_ptr[i], self.row_ptr[i + 1]);
        match self.col_idx[lo..hi].binary_search(&j) {
            Ok(pos) => Some(self.values[lo + pos]),
            Err(_) => Some(0.0),
        }
    }
}

/// Exact CSR row residuals `b - Ax` as (mantissa, exponent)
/// pairs, plus each row's largest |entry| for equilibration.
fn csr_row_residual_pairs(
    a: &CsrMatrix,
    x: &[f64],
    b: &[f64],
) -> Option<(Vec<(f64, i32)>, Vec<f64>)> {
    let mut pairs = Vec::with_capacity(a.rows);
    let mut row_max = Vec::with_capacity(a.rows);
    for i in 0..a.rows {
        let mut terms: Vec<(f64, f64, f64)> = (a.row_ptr[i]..a.row_ptr[i + 1])
            .map(|k| (-a.values[k], x[a.col_idx[k]], 1.0))
            .collect();
        terms.push((b[i], 1.0, 1.0));
        pairs.push(exact_product_sum_pair(&terms)?);
        row_max.push(
            (a.row_ptr[i]..a.row_ptr[i + 1])
                .map(|k| a.values[k].abs())
                .fold(0.0f64, f64::max),
        );
    }
    Some((pairs, row_max))
}

/// Row-equilibrated CSR residual norm (see the dense
/// `equilibrated_residual_norm`).
fn csr_equilibrated_residual_norm(a: &CsrMatrix, x: &[f64], b: &[f64]) -> Option<f64> {
    let (pairs, row_max) = csr_row_residual_pairs(a, x, b)?;
    let scaled: Vec<(f64, i32)> = pairs
        .iter()
        .zip(&row_max)
        .map(|((m, e), rm)| {
            if *rm == 0.0 || *m == 0.0 {
                (*m, *e)
            } else {
                let shift = crate::numeric::ScaledFloat::from_f64(*rm).exponent();
                let mant = crate::numeric::ScaledFloat::from_f64(*rm)
                    .shifted(-shift)
                    .to_f64()
                    .unwrap_or(1.0);
                (m / mant, e - shift as i32)
            }
        })
        .collect();
    if scaled.iter().all(|(m, _)| *m == 0.0) {
        return Some(0.0);
    }
    norm_of_pairs(&scaled)
}

/// Conjugate gradient on a CSR matrix (SPD assumed; the
/// pᵀAp > 0 check refuses indefinite breakdown).
/// Scaled-arithmetic iteration like the dense CG (proof21);
/// acceptance is verified against the exact row-equilibrated
/// residual, with an equilibrated-coordinate second phase on
/// stall (proof24 — the recursive residual alone
/// false-converged on disparate-scale systems, and the old
/// ||b|| <= tol shortcut returned x = 0 unsolved). Reported
/// residual is the exact original one.
pub fn csr_conjugate_gradient(
    a: &CsrMatrix,
    b: &[f64],
    tol: f64,
    max_iter: usize,
) -> Option<IterSolution> {
    use crate::numeric::ScaledFloat;
    if !a.is_valid() || a.rows != a.cols || b.len() != a.rows || b.iter().any(|v| !v.is_finite()) {
        return None;
    }
    if !tol.is_finite() || tol <= 0.0 || max_iter == 0 || max_iter > MAX_ITER_SOLVER_ITERATIONS {
        return None;
    }
    if (a.nnz() as u128) * (max_iter as u128) > MAX_SOLVER_WORK {
        return None;
    }
    let n = a.rows;
    let diag = a.diagonal()?;
    if diag.iter().any(|d| *d <= 0.0) {
        return None;
    }
    if b.iter().all(|v| *v == 0.0) {
        return Some(IterSolution {
            x: vec![0.0; n],
            iterations: 0,
            residual: 0.0,
        });
    }
    let tol_sq = ScaledFloat::from_f64(tol).mul_f64(tol);
    let eq0 = csr_equilibrated_residual_norm(a, &vec![0.0; n], b).unwrap_or(f64::INFINITY);
    let accept = |x: &[f64]| tol_met(csr_equilibrated_residual_norm(a, x, b), tol, eq0);
    let finish = |x: Vec<f64>, iterations: usize| -> Option<IterSolution> {
        let (pairs, _) = csr_row_residual_pairs(a, &x, b)?;
        let residual = if pairs.iter().all(|(m, _)| *m == 0.0) {
            0.0
        } else {
            norm_of_pairs(&pairs).unwrap_or(f64::INFINITY)
        };
        Some(IterSolution {
            x,
            iterations,
            residual,
        })
    };
    let csr_matvec = |values: &[f64], p: &[ScaledFloat]| -> Vec<ScaledFloat> {
        (0..n)
            .map(|i| {
                let mut terms: Vec<ScaledFloat> = (a.row_ptr[i]..a.row_ptr[i + 1])
                    .map(|k| ScaledFloat::from_f64(values[k]).mul(p[a.col_idx[k]]))
                    .collect();
                terms.sort_by(|u, v| v.exponent().cmp(&u.exponent()));
                terms
                    .into_iter()
                    .fold(ScaledFloat::zero(), |acc, t| acc.add(t))
            })
            .collect()
    };
    let matvec_orig = |p: &[ScaledFloat]| csr_matvec(&a.values, p);
    let to_orig_id = |x: &[ScaledFloat]| x.iter().map(|v| v.to_f64()).collect::<Option<Vec<f64>>>();
    let residual_orig = |x: &[f64]| -> Option<Vec<ScaledFloat>> {
        let (pairs, _) = csr_row_residual_pairs(a, x, b)?;
        Some(
            pairs
                .iter()
                .map(|(mm, e)| ScaledFloat::from_f64(*mm).shifted(*e as i64))
                .collect(),
        )
    };
    let x0 = vec![ScaledFloat::zero(); n];
    let r0: Vec<ScaledFloat> = b.iter().map(|v| ScaledFloat::from_f64(*v)).collect();
    let (x_cur, used) = match cg_phase(
        &matvec_orig,
        x0,
        r0,
        tol_sq,
        max_iter,
        &to_orig_id,
        &residual_orig,
        &accept,
    )? {
        CgOutcome::Accepted(x, iter) => return finish(x, iter),
        CgOutcome::Exhausted => return None,
        CgOutcome::Stalled(x_orig, iter) => (x_orig, iter),
    };
    if used >= max_iter {
        return None;
    }
    // Phase B: symmetrically equilibrated coordinates from
    // the diagonal (see dense CG).
    let shifts: Vec<i64> = diag
        .iter()
        .map(|d| -ScaledFloat::from_f64(*d).exponent() / 2)
        .collect();
    let mut values_eq = Vec::with_capacity(a.values.len());
    for i in 0..n {
        for k in a.row_ptr[i]..a.row_ptr[i + 1] {
            values_eq.push(
                ScaledFloat::from_f64(a.values[k])
                    .shifted(shifts[i] + shifts[a.col_idx[k]])
                    .to_f64()
                    .unwrap_or(0.0),
            );
        }
    }
    let matvec_eq = |p: &[ScaledFloat]| csr_matvec(&values_eq, p);
    let shifts_ref = &shifts;
    let to_orig_eq = move |y: &[ScaledFloat]| -> Option<Vec<f64>> {
        y.iter()
            .zip(shifts_ref)
            .map(|(v, s)| v.shifted(*s).to_f64())
            .collect::<Option<Vec<f64>>>()
    };
    let residual_eq = |x: &[f64]| -> Option<Vec<ScaledFloat>> {
        let (pairs, _) = csr_row_residual_pairs(a, x, b)?;
        Some(
            pairs
                .iter()
                .zip(&shifts)
                .map(|((mm, e), s)| ScaledFloat::from_f64(*mm).shifted(*e as i64 + *s))
                .collect(),
        )
    };
    let y0: Vec<ScaledFloat> = x_cur
        .iter()
        .zip(&shifts)
        .map(|(v, s)| ScaledFloat::from_f64(*v).shifted(-*s))
        .collect();
    let r_eq0 = residual_eq(&x_cur)?;
    match cg_phase(
        &matvec_eq,
        y0,
        r_eq0,
        tol_sq,
        max_iter - used,
        &to_orig_eq,
        &residual_eq,
        &accept,
    )? {
        CgOutcome::Accepted(x, iter) => finish(x, used + iter),
        _ => None,
    }
}

// ---------------------------------------------------------------------
// Control systems
//
// Polynomials in this section are coefficient lists highest
// degree first: [a, b, c] means a·s² + b·s + c.
// ---------------------------------------------------------------------

fn check_poly(p: &[f64]) -> Option<()> {
    if p.is_empty()
        || p.len() > MAX_CONTROL_ORDER + 1
        || p.iter().any(|v| !v.is_finite())
        || p[0] == 0.0
    {
        return None;
    }
    Some(())
}

fn poly_mul(a: &[f64], b: &[f64]) -> Option<Vec<f64>> {
    check_poly(a)?;
    check_poly(b)?;
    if a.len() + b.len() - 2 > MAX_CONTROL_ORDER {
        return None;
    }
    let mut out = vec![0.0; a.len() + b.len() - 1];
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            out[i + j] = fin(out[i + j] + x * y)?;
        }
    }
    Some(out)
}

fn poly_add(a: &[f64], b: &[f64]) -> Option<Vec<f64>> {
    if a.is_empty()
        || b.is_empty()
        || a.len() > MAX_CONTROL_ORDER + 1
        || b.len() > MAX_CONTROL_ORDER + 1
    {
        return None;
    }
    if a.iter().chain(b).any(|v| !v.is_finite()) {
        return None;
    }
    let n = a.len().max(b.len());
    let mut out = vec![0.0; n];
    for (i, &v) in a.iter().enumerate() {
        out[n - a.len() + i] += v;
    }
    for (i, &v) in b.iter().enumerate() {
        out[n - b.len() + i] += v;
    }
    // Trim leading exact zeros but keep at least one coeff.
    let first = out.iter().position(|v| *v != 0.0).unwrap_or(n - 1);
    let out: Vec<f64> = out[first..].to_vec();
    if out.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(out)
}

/// Routh array of a characteristic polynomial (highest degree
/// first, leading coefficient normalised positive). Handles
/// the two special cases: a zero first element in a non-zero
/// row (ε substitution) and an all-zero row (auxiliary
/// polynomial derivative). `None` on malformed input or
/// non-finite arithmetic.
pub fn routh_array(coeffs: &[f64]) -> Option<Vec<Vec<f64>>> {
    routh_array_flagged(coeffs).map(|(rows, _)| rows)
}

/// Routh array plus whether an all-zero row occurred, which
/// signals roots symmetric about the origin (in particular
/// imaginary-axis roots when there are no RHP roots) and so
/// rules out asymptotic stability even with no sign changes.
fn routh_array_flagged(coeffs: &[f64]) -> Option<(Vec<Vec<f64>>, bool)> {
    check_poly(coeffs)?;
    let n = coeffs.len() - 1;
    if n == 0 {
        return Some((vec![vec![coeffs[0].abs()]], false));
    }
    let sign = if coeffs[0] < 0.0 { -1.0 } else { 1.0 };
    // Normalise by the largest coefficient: the array is
    // homogeneous, and an absolute epsilon substitution
    // dwarfed a 1e-200 leading coefficient, flipping the
    // RHP count for a rescaled polynomial.
    let max_abs = coeffs.iter().fold(0.0f64, |m, v| m.max(v.abs()));
    if max_abs == 0.0 {
        return None;
    }
    // Only at extreme scale (where row products over/
    // underflow) — ordinary arrays keep their historical
    // values. Power-of-two scale so the division is exact
    // and exact zero rows stay exact (dividing by 3 turned
    // the zero-row special case into rounding dust).
    let scale = if (1e-100..=1e100).contains(&max_abs) {
        1.0
    } else {
        let exp_bits = (max_abs.to_bits() >> 52) & 0x7ff;
        if exp_bits == 0 {
            f64::MIN_POSITIVE
        } else {
            f64::from_bits(exp_bits << 52)
        }
    };
    let a: Vec<f64> = coeffs.iter().map(|v| v * sign / scale).collect();
    let cols = n / 2 + 1;
    let mut rows: Vec<Vec<f64>> = Vec::with_capacity(n + 1);
    let mut row0 = vec![0.0; cols];
    let mut row1 = vec![0.0; cols];
    for (i, &v) in a.iter().enumerate() {
        if i % 2 == 0 {
            row0[i / 2] = v;
        } else {
            row1[i / 2] = v;
        }
    }
    rows.push(row0);
    if n >= 1 {
        rows.push(row1);
    }
    // Epsilon must be small against the smallest nonzero
    // coefficient, not absolute: the eps -> 0+ limit sign
    // is decided by terms of that magnitude.
    let min_nonzero = a
        .iter()
        .filter(|v| **v != 0.0)
        .fold(1.0f64, |m, v| m.min(v.abs()));
    let eps = min_nonzero * 1e-10;
    let mut had_zero_row = false;
    for r in 2..=n {
        // Zero-row special case on the previous row: replace
        // it by the derivative of the auxiliary polynomial
        // formed from the row above it.
        if rows[r - 1].iter().all(|v| *v == 0.0) {
            had_zero_row = true;
            let power = n - (r - 2); // degree of aux polynomial
            let mut replacement = vec![0.0; cols];
            for j in 0..cols {
                let exp = power as i64 - 2 * j as i64;
                if exp > 0 {
                    replacement[j] = rows[r - 2][j] * exp as f64;
                }
            }
            if replacement.iter().all(|v| *v == 0.0) {
                return None;
            }
            rows[r - 1] = replacement;
        }
        if rows[r - 1][0] == 0.0 {
            rows[r - 1][0] = eps;
        }
        let pivot = rows[r - 1][0];
        let mut row = vec![0.0; cols];
        for j in 0..cols - 1 {
            row[j] =
                fin((pivot * rows[r - 2][j + 1] - rows[r - 2][0] * rows[r - 1][j + 1]) / pivot)?;
        }
        rows.push(row);
    }
    if rows
        .last()
        .map_or(false, |row| row.iter().all(|v| *v == 0.0))
    {
        had_zero_row = true;
    }
    Some((rows, had_zero_row))
}

/// Number of right-half-plane roots by Routh–Hurwitz (sign
/// changes in the first column of the Routh array). Roots on
/// the imaginary axis are not counted here; see
/// [`routh_hurwitz_stable`] for asymptotic stability.
pub fn routh_rhp_poles(coeffs: &[f64]) -> Option<usize> {
    let rows = routh_array(coeffs)?;
    let mut changes = 0usize;
    let mut prev_sign = 0i32;
    for row in &rows {
        let s = if row[0] > 0.0 {
            1
        } else if row[0] < 0.0 {
            -1
        } else {
            0
        };
        if s != 0 {
            if prev_sign != 0 && s != prev_sign {
                changes += 1;
            }
            prev_sign = s;
        }
    }
    Some(changes)
}

/// Asymptotic (Hurwitz) stability: all roots strictly in the
/// open left half plane. A necessary condition checked first
/// is that all coefficients share one sign and none is zero
/// (a zero coefficient means a root at 0 or symmetric roots,
/// never asymptotic stability for order ≥ 1).
pub fn routh_hurwitz_stable(coeffs: &[f64]) -> Option<bool> {
    check_poly(coeffs)?;
    if coeffs.len() == 1 {
        return Some(true); // constant: no poles
    }
    let sign = coeffs[0].signum();
    if coeffs.iter().any(|v| *v == 0.0 || v.signum() != sign) {
        return Some(false);
    }
    let (_, had_zero_row) = routh_array_flagged(coeffs)?;
    Some(!had_zero_row && routh_rhp_poles(coeffs)? == 0)
}

/// Continuous-time transfer function num(s)/den(s),
/// coefficients highest degree first.
#[derive(Clone, Debug, PartialEq)]
pub struct TransferFunction {
    pub num: Vec<f64>,
    pub den: Vec<f64>,
}

impl TransferFunction {
    pub fn new(num: Vec<f64>, den: Vec<f64>) -> Option<Self> {
        check_poly(&num)?;
        check_poly(&den)?;
        Some(Self { num, den })
    }

    /// Properness: deg num ≤ deg den.
    pub fn is_proper(&self) -> bool {
        self.num.len() <= self.den.len()
    }

    /// System type: number of poles at the origin (trailing
    /// zero denominator coefficients).
    pub fn system_type(&self) -> usize {
        self.den.iter().rev().take_while(|v| **v == 0.0).count()
    }

    /// DC gain num(0)/den(0); `None` for type ≥ 1 (unbounded)
    /// — use [`TransferFunction::velocity_constant`] there.
    pub fn dc_gain(&self) -> Option<f64> {
        let d = *self.den.last()?;
        if d == 0.0 {
            return None;
        }
        fin(self.num.last()? / d)
    }

    /// Velocity error constant Kv = lim_{s→0} s·G(s) for a
    /// type-1 system; `None` for other types.
    pub fn velocity_constant(&self) -> Option<f64> {
        if self.system_type() != 1 {
            return None;
        }
        // den = [0] (struct literal) is type 1 with no s
        // coefficient; len - 2 underflowed.
        let d = *self.den.get(self.den.len().checked_sub(2)?)?;
        if d == 0.0 {
            return None;
        }
        fin(self.num.last()? / d)
    }

    /// Series (cascade) composition G1·G2.
    pub fn series(&self, other: &TransferFunction) -> Option<TransferFunction> {
        TransferFunction::new(
            poly_mul(&self.num, &other.num)?,
            poly_mul(&self.den, &other.den)?,
        )
    }

    /// Parallel composition G1 + G2.
    pub fn parallel(&self, other: &TransferFunction) -> Option<TransferFunction> {
        let num = poly_add(
            &poly_mul(&self.num, &other.den)?,
            &poly_mul(&other.num, &self.den)?,
        )?;
        TransferFunction::new(num, poly_mul(&self.den, &other.den)?)
    }

    /// Unity negative-feedback closed loop G/(1+G).
    pub fn unity_feedback(&self) -> Option<TransferFunction> {
        let den = poly_add(&self.den, &self.num)?;
        TransferFunction::new(self.num.clone(), den)
    }

    /// Poles when the denominator degree is ≤ 2, as
    /// `(re, im)` pairs; `None` for higher degree (use
    /// Routh–Hurwitz for stability there).
    pub fn poles(&self) -> Option<Vec<(f64, f64)>> {
        quadratic_roots_complex(&self.den)
    }

    /// Zeros when the numerator degree is ≤ 2.
    pub fn zeros(&self) -> Option<Vec<(f64, f64)>> {
        quadratic_roots_complex(&self.num)
    }
}

fn quadratic_roots_complex(p: &[f64]) -> Option<Vec<(f64, f64)>> {
    check_poly(p)?;
    match p.len() {
        1 => Some(Vec::new()),
        2 => Some(vec![(fin(-p[1] / p[0])?, 0.0)]),
        3 => {
            let (a, b, c) = (p[0], p[1], p[2]);
            let disc = fin(b * b - 4.0 * a * c)?;
            if disc >= 0.0 {
                let sq = disc.sqrt();
                // Numerically stable form.
                let q = -0.5 * (b + b.signum() * sq);
                let r1 = fin(q / a)?;
                let r2 = if q != 0.0 { fin(c / q)? } else { r1 };
                Some(vec![(r1, 0.0), (r2, 0.0)])
            } else {
                let re = fin(-b / (2.0 * a))?;
                let im = fin((-disc).sqrt() / (2.0 * a).abs())?;
                Some(vec![(re, im), (re, -im)])
            }
        }
        _ => None,
    }
}

/// Evaluate a polynomial (highest first) at s = jω, returning
/// `(re, im)`.
fn poly_eval_jw(p: &[f64], omega: f64) -> Option<(f64, f64)> {
    let (mut re, mut im) = (0.0, 0.0);
    for &c in p {
        // (re + j·im)·(jω) + c = (-im·ω + c) + j·(re·ω)
        let next_re = fin(-im * omega + c)?;
        let next_im = fin(re * omega)?;
        re = next_re;
        im = next_im;
    }
    Some((re, im))
}

/// Bode point: `(magnitude dB, phase degrees principal)` of
/// G(jω) at ω > 0.
pub fn bode_point(tf: &TransferFunction, omega: f64) -> Option<(f64, f64)> {
    if positive(omega).is_none() {
        return None;
    }
    let (nr, ni) = poly_eval_jw(&tf.num, omega)?;
    let (dr, di) = poly_eval_jw(&tf.den, omega)?;
    // Log-magnitude ratio and scaled phase: sqrt(re^2+im^2)
    // overflowed at |G| = 1e200 although the dB answer is
    // 4000, and the cross/dot products overflowed likewise.
    let log_mag = |re: f64, im: f64| -> Option<f64> {
        let m = re.abs().max(im.abs());
        if m == 0.0 || !m.is_finite() {
            return None;
        }
        Some(m.log10() + (re / m).hypot(im / m).log10())
    };
    let db = 20.0 * (log_mag(nr, ni)? - log_mag(dr, di)?);
    let n_scale = nr.abs().max(ni.abs());
    let d_scale = dr.abs().max(di.abs());
    let (nr, ni) = (nr / n_scale, ni / n_scale);
    let (dr, di) = (dr / d_scale, di / d_scale);
    let re = nr * dr + ni * di;
    let im = ni * dr - nr * di;
    Some((fin(db)?, fin(im.atan2(re).to_degrees())?))
}

/// Log-spaced Bode sweep `(omega, mag_db, phase_deg)` with
/// `points` samples from `omega_lo` to `omega_hi` inclusive.
/// The count is range-checked as an integer argument before
/// any allocation; frequencies are generated in log space so
/// no float-to-int cast is involved.
pub fn bode_sweep(
    tf: &TransferFunction,
    omega_lo: f64,
    omega_hi: f64,
    points: usize,
) -> Option<Vec<(f64, f64, f64)>> {
    if positive(omega_lo).is_none()
        || positive(omega_hi).is_none()
        || omega_hi <= omega_lo
        || points < 2
        || points > MAX_CONTROL_POINTS
    {
        return None;
    }
    let (lo, hi) = (omega_lo.ln(), omega_hi.ln());
    let mut out = Vec::with_capacity(points);
    for i in 0..points {
        let frac = i as f64 / (points - 1) as f64;
        let omega = fin((lo + frac * (hi - lo)).exp())?;
        let (mag, phase) = bode_point(tf, omega)?;
        out.push((omega, mag, phase));
    }
    Some(out)
}

/// Gain/phase margins found by scanning + bisection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StabilityMargins {
    /// Phase margin in degrees at the gain crossover, if a
    /// |G| = 1 crossing exists in range.
    pub phase_margin_deg: Option<f64>,
    pub gain_crossover_omega: Option<f64>,
    /// Gain margin in dB at the phase crossover (phase =
    /// −180° unwrapped), if one exists in range.
    pub gain_margin_db: Option<f64>,
    pub phase_crossover_omega: Option<f64>,
}

/// Gain and phase margins over ω ∈ [omega_lo, omega_hi] by a
/// 2000-point log scan with phase unwrapping, refined by
/// bisection. The first crossover of each kind is reported.
pub fn stability_margins(
    tf: &TransferFunction,
    omega_lo: f64,
    omega_hi: f64,
) -> Option<StabilityMargins> {
    let sweep = bode_sweep(tf, omega_lo, omega_hi, 2000)?;
    // Unwrap phase along the sweep.
    let mut unwrapped = Vec::with_capacity(sweep.len());
    let mut offset = 0.0;
    let mut prev = sweep[0].2;
    for &(_, _, phase) in &sweep {
        let mut p = phase + offset;
        while p - prev > 180.0 {
            offset -= 360.0;
            p -= 360.0;
        }
        while p - prev < -180.0 {
            offset += 360.0;
            p += 360.0;
        }
        unwrapped.push(p);
        prev = p;
    }
    let phase_at = |omega: f64, reference: f64| -> Option<f64> {
        let (_, phase) = bode_point(tf, omega)?;
        // Choose the 360° branch nearest the reference.
        let mut p = phase;
        while p - reference > 180.0 {
            p -= 360.0;
        }
        while p - reference < -180.0 {
            p += 360.0;
        }
        fin(p)
    };
    let mut result = StabilityMargins {
        phase_margin_deg: None,
        gain_crossover_omega: None,
        gain_margin_db: None,
        phase_crossover_omega: None,
    };
    for i in 1..sweep.len() {
        let (w0, m0, _) = sweep[i - 1];
        let (w1, m1, _) = sweep[i];
        if result.gain_crossover_omega.is_none()
            && ((m0 > 0.0 && m1 <= 0.0) || (m0 < 0.0 && m1 >= 0.0))
        {
            let (mut lo, mut hi) = (w0, w1);
            let lo_sign = m0 > 0.0;
            for _ in 0..80 {
                let mid = (lo * hi).sqrt();
                let (mag, _) = bode_point(tf, mid)?;
                if (mag > 0.0) == lo_sign {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let wc = (lo * hi).sqrt();
            let phase = phase_at(wc, unwrapped[i])?;
            result.gain_crossover_omega = Some(wc);
            result.phase_margin_deg = Some(fin(180.0 + phase)?);
        }
        let (p0, p1) = (unwrapped[i - 1], unwrapped[i]);
        if result.phase_crossover_omega.is_none()
            && ((p0 > -180.0 && p1 <= -180.0) || (p0 < -180.0 && p1 >= -180.0))
        {
            let (mut lo, mut hi) = (w0, w1);
            let lo_above = p0 > -180.0;
            for _ in 0..80 {
                let mid = (lo * hi).sqrt();
                let phase = phase_at(mid, p0)?;
                if (phase > -180.0) == lo_above {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let wc = (lo * hi).sqrt();
            let (mag, _) = bode_point(tf, wc)?;
            result.phase_crossover_omega = Some(wc);
            result.gain_margin_db = Some(fin(-mag)?);
        }
    }
    Some(result)
}

/// First-order step response K(1 − e^(−t/τ)) at time t ≥ 0.
pub fn first_order_step(t: f64, tau: f64, gain: f64) -> Option<f64> {
    if !t.is_finite() || t < 0.0 || positive(tau).is_none() || !gain.is_finite() {
        return None;
    }
    // -expm1: 1 - exp(-tiny) cancelled to 0.
    fin(gain * -(-t / tau).exp_m1())
}

/// Second-order step-response metrics for
/// ωn²/(s² + 2ζωn s + ωn²) (unit DC gain).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SecondOrderMetrics {
    /// Percent overshoot (0 for ζ ≥ 1).
    pub overshoot_percent: f64,
    /// Peak time (None for ζ ≥ 1: no peak).
    pub peak_time: Option<f64>,
    /// Damped natural frequency ωd (0 for ζ ≥ 1).
    pub damped_freq: f64,
    /// 2% settling-time estimate 4/(ζωn) (envelope based).
    pub settling_time_2pct: f64,
    /// 0–100% rise time for ζ < 1; 10–90% approximation
    /// 2.2/(ζωn)-style estimate is not used — for ζ ≥ 1 this
    /// is the dominant-pole estimate ln(9)·τ_dom.
    pub rise_time: f64,
}

pub fn second_order_metrics(omega_n: f64, zeta: f64) -> Option<SecondOrderMetrics> {
    if positive(omega_n).is_none() || !zeta.is_finite() || zeta <= 0.0 {
        return None;
    }
    if zeta < 1.0 {
        // (1-zeta)(1+zeta): 1 - zeta^2 cancelled at
        // zeta = 1 - 1e-13, corrupting wd and peak time.
        let root = ((1.0 - zeta) * (1.0 + zeta)).sqrt();
        let wd = omega_n * root;
        let overshoot = 100.0 * (-std::f64::consts::PI * zeta / root).exp();
        // Rise time (0-100%): (π - acos ζ)/ωd.
        let rise = (std::f64::consts::PI - zeta.acos()) / wd;
        Some(SecondOrderMetrics {
            overshoot_percent: fin(overshoot)?,
            peak_time: Some(fin(std::f64::consts::PI / wd)?),
            damped_freq: fin(wd)?,
            settling_time_2pct: fin(4.0 / (zeta * omega_n))?,
            rise_time: fin(rise)?,
        })
    } else {
        // Dominant pole magnitude: ωn(ζ - sqrt(ζ²-1))
        // = (ωn/ζ) / (1 + sqrt(1 - ζ^-2)). Forming
        // ζ + sqrt(ζ²-1) overflowed at ζ = ωn = 1e308
        // although the pole is 0.5.
        let root_ratio = if zeta > 1e150 {
            (1.0 - (1.0 / zeta) * (1.0 / zeta)).sqrt()
        } else {
            ((zeta - 1.0) * (zeta + 1.0)).sqrt() / zeta
        };
        let dom = (omega_n / zeta) / (1.0 + root_ratio);
        Some(SecondOrderMetrics {
            overshoot_percent: 0.0,
            peak_time: None,
            damped_freq: 0.0,
            settling_time_2pct: fin(4.0 / dom)?,
            rise_time: fin(9.0f64.ln() / dom)?,
        })
    }
}

/// Unit step response of ωn²/(s² + 2ζωn s + ωn²) at t ≥ 0,
/// exact closed form in all three damping regimes.
pub fn second_order_step(t: f64, omega_n: f64, zeta: f64) -> Option<f64> {
    if !t.is_finite() || t < 0.0 || positive(omega_n).is_none() || !zeta.is_finite() || zeta <= 0.0
    {
        return None;
    }
    let wn = omega_n;
    let x = wn * t;
    if x <= 0.01 && zeta <= 2.0 {
        // Series y = x^2/2 - zeta x^3/3 + ...: every closed
        // form below computes 1 - (near 1) and cancels to
        // rounding noise for tiny t, although y ~ x^2/2 is
        // perfectly representable.
        let z = zeta;
        let y = x
            * x
            * (0.5
                + x * (-z / 3.0
                    + x * ((4.0 * z * z - 1.0) / 24.0
                        + x * (-z * (2.0 * z * z - 1.0) / 30.0
                            + x * (16.0 * z.powi(4) - 12.0 * z * z + 1.0) / 720.0))));
        return fin(y);
    }
    if (zeta - 1.0).abs() < 1e-12 {
        return fin(1.0 - (-wn * t).exp() * (1.0 + wn * t));
    }
    if zeta < 1.0 {
        let root = ((1.0 - zeta) * (1.0 + zeta)).sqrt();
        let wd = wn * root;
        let env = (-zeta * wn * t).exp() / root;
        // y = 1 - env * sin(wd t + acos ζ)
        return fin(1.0 - env * (wd * t + zeta.acos()).sin());
    }
    // q = zeta - sqrt(zeta^2 - 1) = 1/(zeta + sqrt(...)),
    // formed without zeta^2 (which overflowed at huge
    // zeta, refusing a representable response). With
    // s1 = -wn q and s2 = -wn/q, s1/s2 = q^2 and
    // y = 1 + (e^{s1 t} - q^2 e^{s2 t})/(q^2 - 1).
    let sq = if zeta > 1e150 {
        zeta * (1.0 - 0.5 / (zeta * zeta))
    } else {
        (zeta * zeta - 1.0).sqrt()
    };
    let q = 1.0 / (zeta + sq);
    // expm1 form of 1 + (e^{s1 t} - q^2 e^{s2 t})/(q^2 - 1):
    // the direct form cancels for small t at large zeta
    // (where the series above does not apply).
    fin(((-wn * q * t).exp_m1() - q * q * (-(wn * t) / q).exp_m1()) / (q * q - 1.0))
}

/// Damping ratio and natural frequency from a pole pair
/// (re ± j·im) with re < 0: ωn = |pole|, ζ = −re/|pole|.
pub fn damping_from_pole(re: f64, im: f64) -> Option<(f64, f64)> {
    if !re.is_finite() || !im.is_finite() || re >= 0.0 {
        return None;
    }
    // hypot: re^2 + im^2 overflowed for im = 1e200.
    let wn = fin(re.hypot(im))?;
    if wn == 0.0 {
        return None;
    }
    Some((fin(-re / wn)?, wn))
}

/// Discrete PID controller state with output clamping and
/// conditional-integration anti-windup.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PidController {
    pub kp: f64,
    pub ki: f64,
    pub kd: f64,
    pub dt: f64,
    pub out_min: f64,
    pub out_max: f64,
    integral: f64,
    prev_error: Option<f64>,
}

impl PidController {
    pub fn new(kp: f64, ki: f64, kd: f64, dt: f64, out_min: f64, out_max: f64) -> Option<Self> {
        if [kp, ki, kd].iter().any(|v| !v.is_finite())
            || positive(dt).is_none()
            || !out_min.is_finite()
            || !out_max.is_finite()
            || out_min > out_max
        {
            return None;
        }
        Some(Self {
            kp,
            ki,
            kd,
            dt,
            out_min,
            out_max,
            integral: 0.0,
            prev_error: None,
        })
    }

    /// One control step toward `setpoint` given the measured
    /// `process_value`; returns the clamped output.
    pub fn step(&mut self, setpoint: f64, process_value: f64) -> Option<f64> {
        // Fields are pub and may have been mutated past the
        // constructor's invariants (inverted limits panicked
        // in clamp, dt = 0 divided by zero).
        if !setpoint.is_finite()
            || !process_value.is_finite()
            || [self.kp, self.ki, self.kd].iter().any(|v| !v.is_finite())
            || positive(self.dt).is_none()
            || !self.out_min.is_finite()
            || !self.out_max.is_finite()
            || self.out_min > self.out_max
        {
            return None;
        }
        let error = fin(setpoint - process_value)?;
        let derivative = match self.prev_error {
            Some(prev) => fin((error - prev) / self.dt)?,
            None => 0.0,
        };
        let candidate_integral = fin(self.integral + error * self.dt)?;
        let raw = fin(self.kp * error + self.ki * candidate_integral + self.kd * derivative)?;
        let clamped = raw.clamp(self.out_min, self.out_max);
        // Anti-windup: accept the integral update only when
        // not driving further into saturation.
        if clamped == raw
            || (raw > self.out_max && error < 0.0)
            || (raw < self.out_min && error > 0.0)
        {
            self.integral = candidate_integral;
        }
        self.prev_error = Some(error);
        fin(clamped)
    }

    pub fn integral(&self) -> f64 {
        self.integral
    }
}

/// Simulate a PID loop around a first-order plant
/// K/(τs+1), exactly discretised (zero-order hold):
/// y[k+1] = a·y[k] + K(1−a)·u[k], a = e^(−dt/τ).
/// Returns the process value after each of `steps` steps.
pub fn simulate_pid_first_order(
    setpoint: f64,
    plant_gain: f64,
    tau: f64,
    pid: &mut PidController,
    steps: usize,
) -> Option<Vec<f64>> {
    if !setpoint.is_finite()
        || !plant_gain.is_finite()
        || positive(tau).is_none()
        || steps == 0
        || steps > MAX_CONTROL_POINTS
    {
        return None;
    }
    let a = (-pid.dt / tau).exp();
    // -expm1 for the input gain, as in zoh_first_order:
    // 1 - a cancelled to 0 for dt << tau and the plant
    // never moved.
    let one_minus_a = -(-pid.dt / tau).exp_m1();
    let mut y = 0.0;
    let mut out = Vec::with_capacity(steps);
    for _ in 0..steps {
        let u = pid.step(setpoint, y)?;
        y = fin(a * y + plant_gain * one_minus_a * u)?;
        out.push(y);
    }
    Some(out)
}

/// Zero-order-hold discretisation of K/(τs+1) with sample
/// period dt: `(a, b)` for y[k+1] = a·y[k] + b·u[k].
pub fn zoh_first_order(gain: f64, tau: f64, dt: f64) -> Option<(f64, f64)> {
    if !gain.is_finite() || positive(tau).is_none() || positive(dt).is_none() {
        return None;
    }
    let a = (-dt / tau).exp();
    // -expm1 for the input gain: 1 - a cancelled to 0
    // for dt << tau.
    Some((fin(a)?, fin(gain * -(-dt / tau).exp_m1())?))
}

/// Final value of a step response via the final-value
/// theorem: lim_{s→0} G(s) for a stable type-0 system.
/// Refuses when the denominator is not Hurwitz stable (the
/// theorem would not apply) or the system has integrators.
pub fn final_value_step(tf: &TransferFunction) -> Option<f64> {
    if !routh_hurwitz_stable(&tf.den)? {
        return None;
    }
    tf.dc_gain()
}

/// Steady-state error to a unit ramp for a unity-feedback
/// loop with open-loop `tf`: 1/Kv for type 1, 0 for type ≥ 2,
/// unbounded (refused) for type 0.
pub fn ramp_steady_state_error(tf: &TransferFunction) -> Option<f64> {
    match tf.system_type() {
        0 => None,
        1 => fin(1.0 / tf.velocity_constant()?),
        _ => Some(0.0),
    }
}

// ---------------------------------------------------------------------
// Error-correcting codes
// ---------------------------------------------------------------------

use crate::leap8::{gf256_add, gf256_div, gf256_mul, gf256_pow};

/// Even parity bit for a byte (bit that makes the total
/// number of set bits even).
pub fn even_parity_bit(byte: u8) -> u8 {
    (byte.count_ones() % 2) as u8
}

/// Whether a byte plus parity bit has even parity.
pub fn parity_check(byte: u8, parity: u8) -> bool {
    parity <= 1 && even_parity_bit(byte) == parity
}

/// Hamming(7,4) encode: data nibble (bit 3 = d1 … bit 0 = d4)
/// to a 7-bit codeword in the low bits of a byte. Parity
/// bits at positions 1, 2, 4 (bit position−1), data at
/// positions 3, 5, 6, 7, even parity. Example: 0b1011 →
/// 0b1100110.
pub fn hamming74_encode(nibble: u8) -> Option<u8> {
    if nibble > 0x0F {
        return None;
    }
    let d = [
        (nibble >> 3) & 1,
        (nibble >> 2) & 1,
        (nibble >> 1) & 1,
        nibble & 1,
    ];
    // positions: 1=p1 2=p2 3=d1 4=p4 5=d2 6=d3 7=d4
    let p1 = d[0] ^ d[1] ^ d[3];
    let p2 = d[0] ^ d[2] ^ d[3];
    let p4 = d[1] ^ d[2] ^ d[3];
    Some(p1 | (p2 << 1) | (d[0] << 2) | (p4 << 3) | (d[1] << 4) | (d[2] << 5) | (d[3] << 6))
}

/// Hamming(7,4) syndrome: 0 for a valid codeword, else the
/// 1-based position of the single-bit error.
pub fn hamming74_syndrome(codeword: u8) -> Option<u8> {
    if codeword > 0x7F {
        return None;
    }
    let bit = |pos: u8| (codeword >> (pos - 1)) & 1;
    let s1 = bit(1) ^ bit(3) ^ bit(5) ^ bit(7);
    let s2 = bit(2) ^ bit(3) ^ bit(6) ^ bit(7);
    let s4 = bit(4) ^ bit(5) ^ bit(6) ^ bit(7);
    Some(s1 | (s2 << 1) | (s4 << 2))
}

/// Hamming(7,4) decode with single-bit correction. Returns
/// `(nibble, corrected_position)` where the position is 0
/// when no error was present.
pub fn hamming74_decode(codeword: u8) -> Option<(u8, u8)> {
    let syndrome = hamming74_syndrome(codeword)?;
    let fixed = if syndrome == 0 {
        codeword
    } else {
        codeword ^ (1 << (syndrome - 1))
    };
    let nibble = (((fixed >> 2) & 1) << 3)
        | (((fixed >> 4) & 1) << 2)
        | (((fixed >> 5) & 1) << 1)
        | ((fixed >> 6) & 1);
    Some((nibble, syndrome))
}

/// Outcome of a SECDED(8,4) decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecdedOutcome {
    Clean(u8),
    /// Single-bit error corrected; payload is
    /// `(nibble, 1-based error position)`.
    Corrected(u8, u8),
    /// Double-bit error detected, not correctable.
    DoubleError,
}

/// SECDED(8,4) encode: Hamming(7,4) plus an overall even
/// parity bit at position 8.
pub fn secded84_encode(nibble: u8) -> Option<u8> {
    let cw = hamming74_encode(nibble)?;
    Some(cw | (even_parity_bit(cw) << 7))
}

/// SECDED(8,4) decode: corrects any single-bit error,
/// detects (but does not miscorrect) any double-bit error.
pub fn secded84_decode(codeword: u8) -> SecdedOutcome {
    let syndrome = hamming74_syndrome(codeword & 0x7F).unwrap_or(0);
    let overall_ok = even_parity_bit(codeword) == 0;
    match (syndrome, overall_ok) {
        (0, true) => {
            SecdedOutcome::Clean(hamming74_decode(codeword & 0x7F).map(|d| d.0).unwrap_or(0))
        }
        (0, false) => {
            // The overall parity bit itself flipped.
            SecdedOutcome::Corrected(
                hamming74_decode(codeword & 0x7F).map(|d| d.0).unwrap_or(0),
                8,
            )
        }
        (_, true) => SecdedOutcome::DoubleError,
        (s, false) => SecdedOutcome::Corrected(
            hamming74_decode(codeword & 0x7F).map(|d| d.0).unwrap_or(0),
            s,
        ),
    }
}

/// Repetition code encode: each bit of `data` repeated
/// `reps` times (odd, 1..=15), packed MSB-first into bytes.
/// Returns the packed bytes; the bit length is
/// `data.len() * 8 * reps`.
pub fn repetition_encode(data: &[u8], reps: usize) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() > 4096 || reps == 0 || reps > 15 || reps % 2 == 0 {
        return None;
    }
    let total_bits = data.len() * 8 * reps;
    let mut out = vec![0u8; total_bits.div_ceil(8)];
    let mut pos = 0usize;
    for &byte in data {
        for b in (0..8).rev() {
            let bit = (byte >> b) & 1;
            for _ in 0..reps {
                if bit == 1 {
                    out[pos / 8] |= 1 << (7 - pos % 8);
                }
                pos += 1;
            }
        }
    }
    Some(out)
}

/// Repetition decode by majority vote per group of `reps`
/// bits; `bit_len` is the exact encoded bit length.
pub fn repetition_decode(encoded: &[u8], bit_len: usize, reps: usize) -> Option<Vec<u8>> {
    if reps == 0 || reps > 15 || reps % 2 == 0 || bit_len == 0 {
        return None;
    }
    if bit_len > encoded.len() * 8 || bit_len % (8 * reps) != 0 {
        return None;
    }
    let n_bytes = bit_len / (8 * reps);
    if n_bytes > 4096 {
        return None;
    }
    let bit_at = |pos: usize| (encoded[pos / 8] >> (7 - pos % 8)) & 1;
    let mut out = vec![0u8; n_bytes];
    for i in 0..n_bytes * 8 {
        let ones: usize = (0..reps).map(|r| bit_at(i * reps + r) as usize).sum();
        if ones * 2 > reps {
            out[i / 8] |= 1 << (7 - i % 8);
        }
    }
    Some(out)
}

/// Bitwise Hamming distance between equal-length byte
/// strings (the string version is Leap-7's).
pub fn hamming_distance_bytes(a: &[u8], b: &[u8]) -> Option<u32> {
    if a.len() != b.len() || a.len() > MAX_INTERLEAVE_BYTES {
        return None;
    }
    Some(a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones()).sum())
}

fn binomial_u128(n: u64, k: u64) -> Option<u128> {
    if k > n {
        return Some(0);
    }
    let k = k.min(n - k);
    let mut result: u128 = 1;
    for i in 0..k {
        result = result.checked_mul((n - i) as u128)? / (i as u128 + 1);
    }
    Some(result)
}

/// Sphere-packing (Hamming) bound volume: Σ_{i=0}^{t} C(n,i),
/// the size of a radius-t ball in {0,1}^n. A t-error-
/// correcting binary code of length n has at most
/// 2^n / volume codewords. Exact in u128; refuses overflow.
pub fn hamming_ball_volume(n: u64, t: u64) -> Option<u128> {
    if n > 10_000 || t > n {
        return None;
    }
    let mut sum: u128 = 0;
    for i in 0..=t {
        sum = sum.checked_add(binomial_u128(n, i)?)?;
    }
    Some(sum)
}

/// Singleton bound: an [n, k, d] code over any alphabet has
/// d ≤ n − k + 1. Returns that maximum d.
pub fn singleton_bound_d(n: usize, k: usize) -> Option<usize> {
    if k == 0 || k > n || n > MAX_RS_LEN {
        return None;
    }
    Some(n - k + 1)
}

/// Gilbert–Varshamov existence check for a binary [n, k]
/// code with distance at least d: true when
/// Σ_{i=0}^{d−2} C(n−1, i) < 2^(n−k) (a code with those
/// parameters is guaranteed to exist).
pub fn gilbert_varshamov_exists(n: u64, k: u64, d: u64) -> Option<bool> {
    if k == 0 || k > n || d < 2 || n > 127 {
        return None;
    }
    let volume = hamming_ball_volume(n - 1, d - 2)?;
    // 2^(n-k) with n-k ≤ 126 fits u128.
    Some(volume < (1u128 << (n - k)))
}

/// Binary entropy H(p) in bits.
pub fn binary_entropy(p: f64) -> Option<f64> {
    let p = prob(p)?;
    if p == 0.0 || p == 1.0 {
        return Some(0.0);
    }
    fin(-p * p.log2() - (1.0 - p) * (1.0 - p).log2())
}

/// Capacity (bits per channel use) of a binary symmetric
/// channel with crossover probability p: 1 − H(p).
pub fn bsc_capacity(p: f64) -> Option<f64> {
    fin(1.0 - binary_entropy(p)?)
}

/// Capacity of a binary erasure channel with erasure
/// probability ε: 1 − ε.
pub fn bec_capacity(epsilon: f64) -> Option<f64> {
    fin(1.0 - prob(epsilon)?)
}

/// Encode with a general binary linear code: `generator[i]`
/// is the codeword mask for message bit i (k rows, codewords
/// up to 64 bits). Message bit i set XORs in row i.
pub fn linear_code_encode(generator: &[u64], message: u64) -> Option<u64> {
    if generator.is_empty() || generator.len() > 64 {
        return None;
    }
    if generator.len() < 64 && message >> generator.len() != 0 {
        return None;
    }
    let mut cw = 0u64;
    for (i, &row) in generator.iter().enumerate() {
        if message & (1u64 << i) != 0 {
            cw ^= row;
        }
    }
    Some(cw)
}

/// Minimum distance of a binary linear code (= minimum
/// non-zero codeword weight), by enumeration; k ≤ 20.
pub fn linear_code_min_distance(generator: &[u64]) -> Option<u32> {
    let k = generator.len();
    if k == 0 || k > 20 {
        return None;
    }
    let mut best = u32::MAX;
    for message in 1..(1u64 << k) {
        let cw = linear_code_encode(generator, message)?;
        // Dependent rows map nonzero messages to the zero
        // codeword; that is not a distance-0 code.
        if cw != 0 {
            best = best.min(cw.count_ones());
        }
    }
    // All-zero generator: the code is {0} alone, minimum
    // distance undefined — refuse rather than report 0.
    (best != u32::MAX).then_some(best)
}

/// Nearest-codeword decode of a binary linear code by
/// enumeration (k ≤ 20): returns `(message, distance)`.
/// Ties break toward the smaller message.
pub fn linear_code_decode_nearest(generator: &[u64], received: u64) -> Option<(u64, u32)> {
    let k = generator.len();
    if k == 0 || k > 20 || (1usize << k) > MAX_LINEAR_CODE_ENUM {
        return None;
    }
    let mut best: Option<(u64, u32)> = None;
    for message in 0..(1u64 << k) {
        let cw = linear_code_encode(generator, message)?;
        let dist = (cw ^ received).count_ones();
        if best.map_or(true, |(_, d)| dist < d) {
            best = Some((message, dist));
        }
    }
    best
}

/// Block interleaver: write `data` row-wise into a
/// rows×cols block, read column-wise. Spreads burst errors
/// across codewords. `data.len()` must equal rows·cols.
pub fn block_interleave(data: &[u8], rows: usize, cols: usize) -> Option<Vec<u8>> {
    if rows == 0 || cols == 0 || data.len() > MAX_INTERLEAVE_BYTES {
        return None;
    }
    if rows.checked_mul(cols)? != data.len() {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    for c in 0..cols {
        for r in 0..rows {
            out.push(data[r * cols + c]);
        }
    }
    Some(out)
}

/// Inverse of [`block_interleave`] for the same dimensions.
pub fn block_deinterleave(data: &[u8], rows: usize, cols: usize) -> Option<Vec<u8>> {
    if rows == 0 || cols == 0 || data.len() > MAX_INTERLEAVE_BYTES {
        return None;
    }
    if rows.checked_mul(cols)? != data.len() {
        return None;
    }
    let mut out = vec![0u8; data.len()];
    let mut pos = 0;
    for c in 0..cols {
        for r in 0..rows {
            out[r * cols + c] = data[pos];
            pos += 1;
        }
    }
    Some(out)
}

// --- Reed–Solomon over GF(2^8) (evaluation form) ---
//
// Message = coefficients (lowest degree first) of a degree
// < k polynomial P; codeword symbol i is P(α^i) with
// α = 3, a generator of GF(2^8)* under the AES polynomial
// (Leap-8's gf256 arithmetic). n ≤ 255 distinct points.
// This is a Reed–Solomon (GRS) code: distance n−k+1,
// correcting n−k erasures or ⌊(n−k)/2⌋ errors.

fn rs_point(i: usize) -> u8 {
    // α^i for i in 0..255; gf256_pow handles the exponent.
    gf256_pow(3, i as u32)
}

fn gf_poly_eval_low(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf256_add(gf256_mul(acc, x), c);
    }
    acc
}

/// Solve a (possibly underdetermined) linear system over
/// GF(2^8) by Gauss–Jordan; free variables are set to 0.
/// `rows` are augmented rows of length unknowns+1. Returns
/// None when inconsistent.
fn gf_solve(rows_in: &[Vec<u8>], unknowns: usize) -> Option<Vec<u8>> {
    if unknowns == 0 || unknowns > MAX_RS_LEN || rows_in.len() > MAX_RS_LEN {
        return None;
    }
    if rows_in.iter().any(|r| r.len() != unknowns + 1) {
        return None;
    }
    let mut rows: Vec<Vec<u8>> = rows_in.to_vec();
    let mut pivot_col_of_row: Vec<Option<usize>> = Vec::new();
    let mut r = 0usize;
    for col in 0..unknowns {
        if r >= rows.len() {
            break;
        }
        let pivot = (r..rows.len()).find(|&i| rows[i][col] != 0);
        let Some(pivot) = pivot else { continue };
        rows.swap(r, pivot);
        let inv = gf256_div(1, rows[r][col])?;
        for c in col..=unknowns {
            rows[r][c] = gf256_mul(rows[r][c], inv);
        }
        for i in 0..rows.len() {
            if i != r && rows[i][col] != 0 {
                let factor = rows[i][col];
                for c in col..=unknowns {
                    rows[i][c] = gf256_add(rows[i][c], gf256_mul(factor, rows[r][c]));
                }
            }
        }
        pivot_col_of_row.push(Some(col));
        r += 1;
    }
    // Consistency: an all-zero coefficient row with non-zero
    // RHS means no solution.
    for row in &rows {
        if row[..unknowns].iter().all(|v| *v == 0) && row[unknowns] != 0 {
            return None;
        }
    }
    let mut solution = vec![0u8; unknowns];
    for (i, pivot_col) in pivot_col_of_row.iter().enumerate() {
        if let Some(col) = pivot_col {
            solution[*col] = rows[i][unknowns];
        }
    }
    Some(solution)
}

/// Reed–Solomon encode: `message` is k coefficient bytes
/// (lowest degree first); returns the n-symbol codeword.
/// Requires 1 ≤ k ≤ n ≤ 255.
pub fn reed_solomon_encode(message: &[u8], n: usize) -> Option<Vec<u8>> {
    let k = message.len();
    if k == 0 || n < k || n > MAX_RS_LEN {
        return None;
    }
    Some(
        (0..n)
            .map(|i| gf_poly_eval_low(message, rs_point(i)))
            .collect(),
    )
}

/// Reed–Solomon erasure decode: `received` has n symbols,
/// `None` for erasures; at least k must survive. Returns
/// the k message coefficients.
pub fn reed_solomon_erasure_decode(received: &[Option<u8>], k: usize) -> Option<Vec<u8>> {
    let n = received.len();
    if k == 0 || k > n || n > MAX_RS_LEN {
        return None;
    }
    let surviving: Vec<(usize, u8)> = received
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.map(|v| (i, v)))
        .collect();
    if surviving.len() < k {
        return None;
    }
    // Vandermonde system from the first k survivors.
    let mut rows = Vec::with_capacity(k);
    for &(i, y) in &surviving[..k] {
        let x = rs_point(i);
        let mut row: Vec<u8> = (0..k).map(|j| gf256_pow(x, j as u32)).collect();
        row.push(y);
        rows.push(row);
    }
    let message = gf_solve(&rows, k)?;
    // Verify against every surviving symbol.
    for &(i, y) in &surviving {
        if gf_poly_eval_low(&message, rs_point(i)) != y {
            return None;
        }
    }
    Some(message)
}

/// Reed–Solomon error decode by Welch–Berlekamp: corrects
/// up to ⌊(n−k)/2⌋ symbol errors. The candidate message is
/// verified by re-encoding and counting disagreements, so
/// beyond-capacity corruption refuses instead of silently
/// returning a wrong message whenever the check can tell.
pub fn reed_solomon_decode(received: &[u8], k: usize) -> Option<Vec<u8>> {
    let n = received.len();
    if k == 0 || k > n || n > MAX_RS_LEN {
        return None;
    }
    let e = (n - k) / 2;
    if e == 0 {
        // No redundancy: accept only as-is.
        let message =
            reed_solomon_erasure_decode(&received.iter().map(|v| Some(*v)).collect::<Vec<_>>(), k)?;
        return Some(message);
    }
    // Unknowns: E coefficients e_0..e_{e-1} (E monic degree
    // e), then N coefficients n_0..n_{k+e-1} (deg N < k+e).
    // Equation at each point x_i: N(x_i) − y_i·(E(x_i) − x_i^e)
    // = y_i·x_i^e.
    let unknowns = e + (k + e);
    let mut rows = Vec::with_capacity(n);
    for (i, &y) in received.iter().enumerate() {
        let x = rs_point(i);
        let mut row = vec![0u8; unknowns + 1];
        for j in 0..e {
            row[j] = gf256_mul(y, gf256_pow(x, j as u32));
        }
        for j in 0..k + e {
            row[e + j] = gf256_pow(x, j as u32);
        }
        row[unknowns] = gf256_mul(y, gf256_pow(x, e as u32));
        rows.push(row);
    }
    let solution = gf_solve(&rows, unknowns)?;
    let mut e_poly: Vec<u8> = solution[..e].to_vec();
    e_poly.push(1); // monic term x^e
    let n_poly: Vec<u8> = solution[e..].to_vec();
    // Polynomial long division N / E over GF(2^8), low-first.
    let message = gf_poly_div_exact(&n_poly, &e_poly)?;
    if message.len() > k {
        return None;
    }
    let mut message = message;
    message.resize(k, 0);
    // Verify: re-encoded codeword within e of received.
    let codeword = reed_solomon_encode(&message, n)?;
    let distance = codeword
        .iter()
        .zip(received)
        .filter(|(a, b)| a != b)
        .count();
    if distance > e {
        return None;
    }
    Some(message)
}

/// Exact polynomial division over GF(2^8), coefficients
/// lowest degree first. `None` when the remainder is
/// non-zero or the divisor is zero. Trailing zero
/// coefficients of the quotient are trimmed.
fn gf_poly_div_exact(numer: &[u8], denom: &[u8]) -> Option<Vec<u8>> {
    let d_deg = denom.iter().rposition(|v| *v != 0)?;
    let n_deg = match numer.iter().rposition(|v| *v != 0) {
        Some(d) => d,
        None => return Some(vec![0]),
    };
    if n_deg < d_deg {
        return None;
    }
    let mut rem: Vec<u8> = numer.to_vec();
    rem.resize(n_deg + 1, 0);
    let mut quot = vec![0u8; n_deg - d_deg + 1];
    let lead_inv = gf256_div(1, denom[d_deg])?;
    for shift in (0..=n_deg - d_deg).rev() {
        let coeff = gf256_mul(rem[d_deg + shift], lead_inv);
        quot[shift] = coeff;
        for j in 0..=d_deg {
            rem[shift + j] = gf256_add(rem[shift + j], gf256_mul(coeff, denom[j]));
        }
    }
    if rem.iter().any(|v| *v != 0) {
        return None;
    }
    while quot.len() > 1 && *quot.last().unwrap() == 0 {
        quot.pop();
    }
    Some(quot)
}

/// Minimum distance of the Reed–Solomon code with parameters
/// (n, k): n − k + 1 (MDS, meeting the Singleton bound).
pub fn reed_solomon_min_distance(n: usize, k: usize) -> Option<usize> {
    singleton_bound_d(n, k)
}

// ---------------------------------------------------------------------
// Approximation theory: Chebyshev series, Padé, Bernstein
//
// Chebyshev coefficient lists are c_0..c_n for
// f(x) ≈ Σ c_k T_k(x) on [−1, 1] (full c_0, not halved).
// ---------------------------------------------------------------------

/// Chebyshev polynomial T_n(x) by recurrence (stable for
/// |x| ≤ 1 and moderate n; grows like cosh outside).
pub fn chebyshev_t(n: usize, x: f64) -> Option<f64> {
    if n > MAX_CHEB_DEGREE || !x.is_finite() {
        return None;
    }
    if n == 0 {
        return Some(1.0);
    }
    let (mut t0, mut t1) = (1.0, x);
    for _ in 1..n {
        let t2 = fin(2.0 * x * t1 - t0)?;
        t0 = t1;
        t1 = t2;
    }
    fin(t1)
}

/// Chebyshev polynomial of the second kind U_n(x).
pub fn chebyshev_u(n: usize, x: f64) -> Option<f64> {
    if n > MAX_CHEB_DEGREE || !x.is_finite() {
        return None;
    }
    if n == 0 {
        return Some(1.0);
    }
    let (mut u0, mut u1) = (1.0, 2.0 * x);
    for _ in 1..n {
        let u2 = fin(2.0 * x * u1 - u0)?;
        u0 = u1;
        u1 = u2;
    }
    fin(u1)
}

/// The n Chebyshev–Gauss nodes cos((2j+1)π/(2n)), j = 0..n,
/// in decreasing order — the interpolation points whose
/// Lebesgue constant grows only logarithmically.
pub fn chebyshev_nodes(n: usize) -> Option<Vec<f64>> {
    if n == 0 || n > MAX_CHEB_DEGREE {
        return None;
    }
    Some(
        (0..n)
            .map(|j| ((2 * j + 1) as f64 * std::f64::consts::PI / (2.0 * n as f64)).cos())
            .collect(),
    )
}

/// Roots of T_n (the Gauss nodes) — same values as
/// [`chebyshev_nodes`], named for root-finding callers.
pub fn chebyshev_roots(n: usize) -> Option<Vec<f64>> {
    chebyshev_nodes(n)
}

/// Extrema of T_n on [−1, 1]: cos(jπ/n), j = 0..=n.
pub fn chebyshev_extrema(n: usize) -> Option<Vec<f64>> {
    if n == 0 || n > MAX_CHEB_DEGREE {
        return None;
    }
    Some(
        (0..=n)
            .map(|j| (j as f64 * std::f64::consts::PI / n as f64).cos())
            .collect(),
    )
}

/// Clenshaw evaluation of Σ c_k T_k(x). Backward recurrence,
/// O(n), no explicit T_k values.
pub fn chebyshev_eval(coeffs: &[f64], x: f64) -> Option<f64> {
    if coeffs.is_empty()
        || coeffs.len() > MAX_CHEB_DEGREE + 1
        || coeffs.iter().any(|v| !v.is_finite())
        || !x.is_finite()
    {
        return None;
    }
    let (mut b1, mut b2) = (0.0, 0.0);
    for &c in coeffs[1..].iter().rev() {
        let b = fin(2.0 * x * b1 - b2 + c)?;
        b2 = b1;
        b1 = b;
    }
    fin(x * b1 - b2 + coeffs[0])
}

/// Chebyshev coefficients from values at the n Gauss nodes
/// (discrete cosine transform): c_k = (2/n) Σ_j f_j
/// cos(k θ_j), θ_j = (2j+1)π/(2n), with c_0 halved. The
/// resulting series interpolates the values at the nodes.
pub fn chebyshev_fit_values(values: &[f64]) -> Option<Vec<f64>> {
    let n = values.len();
    if n == 0 || n > MAX_CHEB_DEGREE || values.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut coeffs = vec![0.0; n];
    for (k, coeff) in coeffs.iter_mut().enumerate() {
        let mut s = 0.0;
        for (j, &f) in values.iter().enumerate() {
            let theta = (2 * j + 1) as f64 * std::f64::consts::PI / (2.0 * n as f64);
            s += f * (k as f64 * theta).cos();
        }
        *coeff = fin(2.0 * s / n as f64)?;
    }
    coeffs[0] *= 0.5;
    Some(coeffs)
}

/// Fit a closure on [−1, 1] with a degree-`degree`
/// Chebyshev series sampled at the Gauss nodes. Refuses if
/// the closure returns non-finite values at any node.
pub fn chebyshev_fit_fn<F: Fn(f64) -> f64>(f: F, degree: usize) -> Option<Vec<f64>> {
    if degree > MAX_CHEB_DEGREE {
        return None;
    }
    let nodes = chebyshev_nodes(degree + 1)?;
    let values: Vec<f64> = nodes.iter().map(|&x| f(x)).collect();
    chebyshev_fit_values(&values)
}

/// Fit a closure on [a, b] (affine map to [−1, 1]); evaluate
/// with [`chebyshev_eval_interval`].
pub fn chebyshev_fit_interval<F: Fn(f64) -> f64>(
    f: F,
    a: f64,
    b: f64,
    degree: usize,
) -> Option<Vec<f64>> {
    if !a.is_finite() || !b.is_finite() || b <= a {
        return None;
    }
    // Halved endpoints: b - a overflowed to inf on
    // [-1e308, 1e308] although mid/half are finite.
    let (mid, half) = (a / 2.0 + b / 2.0, b / 2.0 - a / 2.0);
    chebyshev_fit_fn(|x| f(mid + half * x), degree)
}

/// Evaluate an interval Chebyshev fit at x in [a, b]
/// (extrapolation outside is refused).
pub fn chebyshev_eval_interval(coeffs: &[f64], a: f64, b: f64, x: f64) -> Option<f64> {
    if !a.is_finite() || !b.is_finite() || b <= a || !x.is_finite() || x < a || x > b {
        return None;
    }
    // (x - mid)/half with halved endpoints: 2x - a - b
    // and b - a both overflow on a huge interval.
    let t = (x - (a / 2.0 + b / 2.0)) / (b / 2.0 - a / 2.0);
    chebyshev_eval(coeffs, t.clamp(-1.0, 1.0))
}

/// Derivative coefficients: given c for f, returns d for f′
/// (degree drops by one; a constant differentiates to [0]).
/// Backward recurrence d_{k−1} = d_{k+1} + 2k·c_k, with the
/// k = 1 term halved into d_0.
pub fn chebyshev_derivative_coeffs(coeffs: &[f64]) -> Option<Vec<f64>> {
    if coeffs.is_empty()
        || coeffs.len() > MAX_CHEB_DEGREE + 1
        || coeffs.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    let n = coeffs.len() - 1;
    if n == 0 {
        return Some(vec![0.0]);
    }
    // d has indices 0..=n-1; work with a padded array.
    let mut d = vec![0.0; n + 2];
    for k in (1..=n).rev() {
        let mut val = d[k + 1] + 2.0 * k as f64 * coeffs[k];
        if k == 1 {
            val *= 0.5;
        }
        d[k - 1] = fin(val)?;
    }
    Some(d[..n].to_vec())
}

/// Integral coefficients: given c for f, returns coefficients
/// of an antiderivative F with F(−1) chosen so the constant
/// term makes F(−1) = 0 when `zero_at_minus_one`, else the
/// raw recurrence constant 0. Degree rises by one.
pub fn chebyshev_integral_coeffs(coeffs: &[f64], zero_at_minus_one: bool) -> Option<Vec<f64>> {
    if coeffs.is_empty() || coeffs.len() > MAX_CHEB_DEGREE || coeffs.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    let n = coeffs.len() - 1;
    let mut d = vec![0.0; n + 2];
    // ∫T_k = (T_{k+1}/(k+1) − T_{k−1}/(k−1))/2 for k ≥ 2;
    // ∫T_0 = T_1; ∫T_1 = T_2/4.
    d[1] += coeffs[0];
    if n >= 1 {
        d[2] += coeffs[1] / 4.0;
    }
    for k in 2..=n {
        d[k + 1] += coeffs[k] / (2.0 * (k as f64 + 1.0));
        d[k - 1] -= coeffs[k] / (2.0 * (k as f64 - 1.0));
    }
    if d.iter().any(|v| !v.is_finite()) {
        return None;
    }
    if zero_at_minus_one {
        // F(-1) = Σ d_k (-1)^k; shift the constant term.
        let at_minus_one: f64 = d
            .iter()
            .enumerate()
            .map(|(k, v)| if k % 2 == 0 { *v } else { -*v })
            .sum();
        d[0] = fin(d[0] - at_minus_one)?;
    }
    Some(d)
}

/// Truncate a Chebyshev series: drop trailing coefficients
/// while the tail bound Σ|dropped| stays ≤ `tol`. Returns
/// `(kept_coeffs, tail_bound)`. The tail bound is a uniform
/// error bound on [−1, 1] since |T_k| ≤ 1 there.
pub fn chebyshev_truncate(coeffs: &[f64], tol: f64) -> Option<(Vec<f64>, f64)> {
    if coeffs.is_empty()
        || coeffs.len() > MAX_CHEB_DEGREE + 1
        || coeffs.iter().any(|v| !v.is_finite())
        || !tol.is_finite()
        || tol < 0.0
    {
        return None;
    }
    let mut tail = 0.0;
    let mut keep = coeffs.len();
    while keep > 1 && tail + coeffs[keep - 1].abs() <= tol {
        tail += coeffs[keep - 1].abs();
        keep -= 1;
    }
    Some((coeffs[..keep].to_vec(), fin(tail)?))
}

/// Tail bound of a series beyond degree `keep − 1`:
/// Σ_{k≥keep} |c_k|, a uniform error bound on [−1, 1].
pub fn chebyshev_tail_bound(coeffs: &[f64], keep: usize) -> Option<f64> {
    if coeffs.len() > MAX_CHEB_DEGREE + 1 || coeffs.iter().any(|v| !v.is_finite()) {
        return None;
    }
    if keep > coeffs.len() {
        return Some(0.0);
    }
    fin(coeffs[keep..].iter().map(|v| v.abs()).sum())
}

/// Convert Chebyshev coefficients to power-basis
/// coefficients (lowest degree first).
pub fn chebyshev_to_power(coeffs: &[f64]) -> Option<Vec<f64>> {
    if coeffs.is_empty()
        || coeffs.len() > MAX_CHEB_DEGREE + 1
        || coeffs.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    let n = coeffs.len() - 1;
    // Build T_k power coefficients iteratively.
    let mut result = vec![0.0; n + 1];
    let mut t_prev = vec![1.0]; // T_0
    result[0] += coeffs[0];
    if n >= 1 {
        let mut t_cur = vec![0.0, 1.0]; // T_1
        for (i, v) in t_cur.iter().enumerate() {
            result[i] += coeffs[1] * v;
        }
        for k in 2..=n {
            // T_k = 2x T_{k-1} − T_{k-2}
            let mut t_next = vec![0.0; k + 1];
            for i in 0..t_cur.len() {
                t_next[i + 1] += 2.0 * t_cur[i];
            }
            for i in 0..t_prev.len() {
                t_next[i] -= t_prev[i];
            }
            for (i, v) in t_next.iter().enumerate() {
                result[i] = fin(result[i] + coeffs[k] * v)?;
            }
            t_prev = t_cur;
            t_cur = t_next;
        }
    }
    if result.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(result)
}

/// Convert power-basis coefficients (lowest first) to
/// Chebyshev coefficients, via x^k expansions
/// x^k = 2^{1−k} Σ' C(k, (k−j)/2) T_j.
pub fn power_to_chebyshev(power: &[f64]) -> Option<Vec<f64>> {
    if power.is_empty() || power.len() > MAX_CHEB_DEGREE + 1 || power.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    let n = power.len() - 1;
    let mut result = vec![0.0; n + 1];
    // Binomial coefficients in f64 (exact to 2^53; degrees
    // here are capped and overflow refuses via fin checks).
    let binom = |n: usize, k: usize| -> f64 {
        if k > n {
            return 0.0;
        }
        let k = k.min(n - k);
        let mut r = 1.0;
        for i in 0..k {
            r = r * (n - i) as f64 / (i + 1) as f64;
        }
        r
    };
    for (k, &a) in power.iter().enumerate() {
        if a == 0.0 {
            continue;
        }
        if k == 0 {
            result[0] += a;
            continue;
        }
        let scale = a * 2.0f64.powi(1 - k as i32);
        let mut j = k % 2;
        while j <= k {
            let term = binom(k, (k - j) / 2);
            if j == 0 {
                result[0] += scale * term * 0.5;
            } else {
                result[j] += scale * term;
            }
            j += 2;
        }
    }
    if result.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(result)
}

/// Product of two Chebyshev series truncated to degree
/// `max_degree`, using T_m·T_n = (T_{m+n} + T_{|m−n|})/2.
/// Returns coefficients and the dropped tail bound.
pub fn chebyshev_multiply(a: &[f64], b: &[f64], max_degree: usize) -> Option<(Vec<f64>, f64)> {
    if a.is_empty()
        || b.is_empty()
        || a.len() > MAX_CHEB_DEGREE + 1
        || b.len() > MAX_CHEB_DEGREE + 1
        || max_degree > MAX_CHEB_DEGREE
        || a.iter().chain(b).any(|v| !v.is_finite())
    {
        return None;
    }
    let full_deg = (a.len() - 1) + (b.len() - 1);
    let mut full = vec![0.0; full_deg + 1];
    for (m, &am) in a.iter().enumerate() {
        for (n, &bn) in b.iter().enumerate() {
            let half = 0.5 * am * bn;
            full[m + n] += half;
            full[m.abs_diff(n)] += half;
        }
    }
    if full.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let keep = (max_degree + 1).min(full.len());
    let tail: f64 = full[keep..].iter().map(|v| v.abs()).sum();
    Some((full[..keep].to_vec(), fin(tail)?))
}

/// Padé approximant [m/n] from Taylor coefficients
/// `taylor[0..=m+n]` (lowest first): returns `(num, den)`
/// coefficient lists lowest-first with den[0] = 1, matching
/// the series to order m+n. `None` when the defining linear
/// system is singular (a defective Padé table entry).
pub fn pade_approximant(taylor: &[f64], m: usize, n: usize) -> Option<(Vec<f64>, Vec<f64>)> {
    if m > MAX_CHEB_DEGREE || n > MAX_CHEB_DEGREE || taylor.len() < m + n + 1 {
        return None;
    }
    if taylor[..=m + n].iter().any(|v| !v.is_finite()) {
        return None;
    }
    if n == 0 {
        return Some((taylor[..=m].to_vec(), vec![1.0]));
    }
    // Solve for den[1..=n]: for i in 1..=n,
    // Σ_{j=1..n} den[j]·taylor[m+i−j] = −taylor[m+i],
    // with taylor[<0] = 0.
    let coeff = |idx: i64| -> f64 {
        if idx < 0 {
            0.0
        } else {
            taylor[idx as usize]
        }
    };
    let mut a_mat = vec![vec![0.0; n]; n];
    let mut rhs = vec![0.0; n];
    for i in 1..=n {
        for j in 1..=n {
            a_mat[i - 1][j - 1] = coeff(m as i64 + i as i64 - j as i64);
        }
        rhs[i - 1] = -coeff(m as i64 + i as i64);
    }
    let den_tail = solve_dense(&a_mat, &rhs)?;
    let mut den = vec![1.0];
    den.extend(den_tail);
    // num[i] = Σ_{j=0..min(i,n)} den[j]·taylor[i−j].
    let mut num = vec![0.0; m + 1];
    for i in 0..=m {
        let mut s = 0.0;
        for j in 0..=i.min(n) {
            s += den[j] * taylor[i - j];
        }
        num[i] = fin(s)?;
    }
    Some((num, den))
}

/// Evaluate a Padé approximant `(num, den)` (lowest-first)
/// at x; refuses at a pole (denominator ~ 0).
pub fn pade_eval(num: &[f64], den: &[f64], x: f64) -> Option<f64> {
    if num.is_empty()
        || den.is_empty()
        || num.len() > MAX_CHEB_DEGREE + 1
        || den.len() > MAX_CHEB_DEGREE + 1
        || num.iter().chain(den).any(|v| !v.is_finite())
        || !x.is_finite()
    {
        return None;
    }
    let eval = |p: &[f64]| -> Option<f64> {
        let mut acc = 0.0;
        for &c in p.iter().rev() {
            acc = fin(acc * x + c)?;
        }
        Some(acc)
    };
    let d = eval(den)?;
    // Pole test relative to the denominator's own scale:
    // an absolute 1e-300 threshold refused a merely
    // tiny-scaled denominator (1e-320 / 1e-320 = 1).
    let scale = {
        let mut acc = 0.0;
        for &c in den.iter().rev() {
            acc = acc * x.abs() + c.abs();
            if !acc.is_finite() {
                break;
            }
        }
        acc
    };
    if d == 0.0 || (scale.is_finite() && d.abs() <= 1e-300 * scale) {
        return None;
    }
    fin(eval(num)? / d)
}

/// Bernstein basis polynomial B_{k,n}(x) = C(n,k) x^k
/// (1−x)^{n−k} for x in [0, 1].
pub fn bernstein_basis(n: usize, k: usize, x: f64) -> Option<f64> {
    if n > MAX_CHEB_DEGREE || k > n || prob(x).is_none() {
        return None;
    }
    // Log-space binomial to avoid overflow at large n.
    let mut ln_c = 0.0;
    for i in 0..k.min(n - k) {
        ln_c += ((n - i) as f64).ln() - ((i + 1) as f64).ln();
    }
    let ln_val = ln_c
        + if k == 0 { 0.0 } else { k as f64 * x.ln() }
        + if k == n {
            0.0
        } else {
            (n - k) as f64 * (1.0 - x).ln()
        };
    if ln_val == f64::NEG_INFINITY {
        return Some(0.0);
    }
    fin(ln_val.exp())
}

/// Bernstein polynomial Σ values[k]·B_{k,n}(x), n =
/// values.len()−1: the Bézier curve with those control
/// values (1-D), evaluated by de Casteljau's algorithm for
/// stability.
pub fn bernstein_eval(values: &[f64], x: f64) -> Option<f64> {
    if values.is_empty()
        || values.len() > MAX_CHEB_DEGREE + 1
        || values.iter().any(|v| !v.is_finite())
        || prob(x).is_none()
    {
        return None;
    }
    de_casteljau(values, x)
}

/// De Casteljau evaluation of a Bézier curve with scalar
/// control values at parameter t in [0, 1].
pub fn de_casteljau(control: &[f64], t: f64) -> Option<f64> {
    if control.is_empty()
        || control.len() > MAX_CHEB_DEGREE + 1
        || control.iter().any(|v| !v.is_finite())
        || prob(t).is_none()
    {
        return None;
    }
    let mut work: Vec<f64> = control.to_vec();
    for level in 1..control.len() {
        for i in 0..control.len() - level {
            work[i] = fin((1.0 - t) * work[i] + t * work[i + 1])?;
        }
    }
    fin(work[0])
}

/// 2-D Bézier point by de Casteljau, control points
/// `(x, y)`, t in [0, 1]. (Leap-8 has the cubic special
/// case with derivatives; this is arbitrary degree.)
pub fn bezier_point(control: &[(f64, f64)], t: f64) -> Option<(f64, f64)> {
    if control.is_empty() || control.len() > MAX_CHEB_DEGREE + 1 || prob(t).is_none() {
        return None;
    }
    if control
        .iter()
        .any(|(x, y)| !x.is_finite() || !y.is_finite())
    {
        return None;
    }
    let xs: Vec<f64> = control.iter().map(|p| p.0).collect();
    let ys: Vec<f64> = control.iter().map(|p| p.1).collect();
    Some((de_casteljau(&xs, t)?, de_casteljau(&ys, t)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-9 * (1.0 + b.abs()), "{a} vs {b}");
    }

    #[test]
    fn kaplan_meier_known_curve() {
        // Classic textbook data: events at 1,2,3, censor at 2.5
        // times: 1(e) 2(e) 2.5(c) 3(e) 4(c)
        // S: t1: 4/5=0.8; t2: 0.8*3/4=0.6; t3: at risk 2
        // (3e,4c) -> 0.6*1/2=0.3.
        let times = [1.0, 2.0, 2.5, 3.0, 4.0];
        let events = [true, true, false, true, false];
        let curve = kaplan_meier(&times, &events).unwrap();
        assert_eq!(curve.len(), 3);
        close(curve[0].survival, 0.8);
        close(curve[1].survival, 0.6);
        close(curve[2].survival, 0.3);
        assert_eq!(curve[2].at_risk, 2);
        // Nelson-Aalen H: 1/5 + 1/4 + 1/2 = 0.95
        close(curve[2].cum_hazard, 0.95);
        close(nelson_aalen(&times, &events).unwrap()[2].1, 0.95);
        close(survival_at(&curve, 0.5).unwrap(), 1.0);
        close(survival_at(&curve, 2.7).unwrap(), 0.6);
        close(median_survival(&curve).unwrap(), 3.0);
        close(survival_quantile(&curve, 0.25).unwrap(), 2.0);
        assert!(survival_quantile(&curve, 0.9).is_none());
        close(conditional_survival(&curve, 1.0, 3.0).unwrap(), 0.3 / 0.8);
        // RMST to tau=4: 1*1 + .8*1 + .6*1 + .3*1 = 2.7
        close(restricted_mean_survival(&curve, 4.0).unwrap(), 2.7);
        // Greenwood var at t=2: S^2*(1/(5*4)+1/(4*3)) =
        // 0.36*(0.05+0.08333)=0.048
        close(curve[1].variance, 0.048);
        close(greenwood_se(&curve[1]).unwrap(), 0.048f64.sqrt());
        let (lo, hi) = survival_ci_loglog(&curve[1], 1.96).unwrap();
        assert!(lo < 0.6 && hi > 0.6 && lo > 0.0 && hi < 1.0);
        // No events: empty curve, survival 1.
        let empty = kaplan_meier(&[1.0, 2.0], &[false, false]).unwrap();
        assert!(empty.is_empty());
        close(survival_at(&empty, 100.0).unwrap(), 1.0);
        // Hostile.
        assert!(kaplan_meier(&[], &[]).is_none());
        assert!(kaplan_meier(&[1.0], &[true, false]).is_none());
        assert!(kaplan_meier(&[-1.0], &[true]).is_none());
        assert!(kaplan_meier(&[f64::NAN], &[true]).is_none());
        assert!(kaplan_meier(
            &vec![1.0; MAX_SURVIVAL_N + 1],
            &vec![true; MAX_SURVIVAL_N + 1]
        )
        .is_none());
    }

    #[test]
    fn log_rank_and_mle_fits() {
        // Identical groups: O=E, z=0, p=1.
        let t = [1.0, 2.0, 3.0, 4.0];
        let e = [true, true, false, true];
        let lr = log_rank_test(&t, &e, &t, &e).unwrap();
        close(lr.z, 0.0);
        close(lr.p_value, 1.0);
        // Group A dies immediately, B lives long: z > 0 large.
        let lr2 = log_rank_test(
            &[1.0, 1.0, 1.0, 1.0],
            &[true; 4],
            &[10.0, 10.0, 10.0, 10.0],
            &[true; 4],
        )
        .unwrap();
        assert!(lr2.z > 2.0 && lr2.p_value < 0.05);
        assert!(log_rank_test(&[1.0], &[false], &[2.0], &[false]).is_none());
        // Exponential MLE: 2 events, total time 10 -> 0.2.
        close(
            exponential_mle_rate(&[2.0, 3.0, 5.0], &[true, true, false]).unwrap(),
            0.2,
        );
        assert!(exponential_mle_rate(&[2.0], &[false]).is_none());
        // Weibull MLE recovers roughly exponential data:
        // quantiles of Exp(1) at (i-0.5)/20, no censoring.
        let times: Vec<f64> = (1..=20)
            .map(|i| -((1.0f64 - (i as f64 - 0.5) / 20.0).ln()))
            .collect();
        let events = vec![true; 20];
        let (k, lambda) = weibull_mle(&times, &events).unwrap();
        assert!((k - 1.0).abs() < 0.15, "k={k}");
        assert!((lambda - 1.0).abs() < 0.15, "lambda={lambda}");
        assert!(weibull_mle(&[1.0, 2.0], &[true, false]).is_none());
        assert!(weibull_mle(&[0.0, 1.0, 2.0], &[true, true, true]).is_none());
    }

    #[test]
    fn reliability_formulas() {
        close(exponential_reliability(0.1, 10.0).unwrap(), (-1.0f64).exp());
        close(
            weibull_reliability(2.0, 10.0, 10.0).unwrap(),
            (-1.0f64).exp(),
        );
        close(weibull_hazard(1.0, 4.0, 99.0).unwrap(), 0.25);
        close(weibull_hazard(2.0, 10.0, 10.0).unwrap(), 0.2);
        assert_eq!(weibull_hazard(2.0, 10.0, 0.0), Some(0.0));
        assert!(weibull_hazard(0.5, 10.0, 0.0).is_none());
        // Weibull mean k=1 is lambda; k=2: lambda*sqrt(pi)/2.
        close(weibull_mean(1.0, 3.0).unwrap(), 3.0);
        close(
            weibull_mean(2.0, 2.0).unwrap(),
            2.0 * std::f64::consts::PI.sqrt() / 2.0,
        );
        close(weibull_quantile(1.0, 2.0, 0.5).unwrap(), 2.0 * 2.0f64.ln());
        close(series_reliability(&[0.9, 0.9]).unwrap(), 0.81);
        close(parallel_reliability(&[0.9, 0.9]).unwrap(), 0.99);
        // 2-out-of-3, p=0.5: C3,2/8 + 1/8 = 0.5.
        close(k_out_of_n_reliability(2, 3, 0.5).unwrap(), 0.5);
        // 1-out-of-n = parallel; n-out-of-n = series.
        close(
            k_out_of_n_reliability(1, 4, 0.3).unwrap(),
            1.0 - 0.7f64.powi(4),
        );
        close(k_out_of_n_reliability(4, 4, 0.3).unwrap(), 0.3f64.powi(4));
        assert!(k_out_of_n_reliability(5, 4, 0.5).is_none());
        assert!(k_out_of_n_reliability(0, 4, 0.5).is_none());
        close(availability(99.0, 1.0).unwrap(), 0.99);
        close(failure_rate_from_mtbf(1000.0).unwrap(), 0.001);
        close(interval_hazard(5, 10, 100, false).unwrap(), 0.05);
        close(interval_hazard(5, 10, 100, true).unwrap(), 5.0 / 95.0);
        assert!(series_reliability(&[1.5]).is_none());
        assert!(parallel_reliability(&[]).is_none());
    }

    #[test]
    fn game_equilibria() {
        // Prisoners' dilemma: defect/defect unique pure NE.
        let row = vec![vec![3.0, 0.0], vec![5.0, 1.0]];
        let col = vec![vec![3.0, 5.0], vec![0.0, 1.0]];
        assert_eq!(pure_nash_equilibria(&row, &col).unwrap(), vec![(1, 1)]);
        assert!(mixed_nash_2x2(&row, &col).is_none());
        let (rows, cols) = eliminate_strictly_dominated(&row, &col).unwrap();
        assert_eq!((rows, cols), (vec![1], vec![1]));
        // Matching pennies: no pure NE, mixed (0.5, 0.5).
        let mp_row = vec![vec![1.0, -1.0], vec![-1.0, 1.0]];
        let mp_col = vec![vec![-1.0, 1.0], vec![1.0, -1.0]];
        assert!(pure_nash_equilibria(&mp_row, &mp_col).unwrap().is_empty());
        let (p, q) = mixed_nash_2x2(&mp_row, &mp_col).unwrap();
        close(p, 0.5);
        close(q, 0.5);
        let zs = zero_sum_2x2(&mp_row).unwrap();
        close(zs.value, 0.0);
        close(zs.row_mix, 0.5);
        // Battle of the sexes mixed: row [[2,0],[0,1]],
        // col [[1,0],[0,2]] -> p(row0)=2/3? Column indifferent:
        // p*1 = (1-p)*2 => p=2/3. Row indifferent:
        // q*2 = (1-q)*1 => q=1/3.
        let bos_r = vec![vec![2.0, 0.0], vec![0.0, 1.0]];
        let bos_c = vec![vec![1.0, 0.0], vec![0.0, 2.0]];
        let (p, q) = mixed_nash_2x2(&bos_r, &bos_c).unwrap();
        close(p, 2.0 / 3.0);
        close(q, 1.0 / 3.0);
        assert_eq!(pure_nash_equilibria(&bos_r, &bos_c).unwrap().len(), 2);
        // Zero-sum with saddle: [[2,1],[3,4]]? maximin row:
        // min(2,1)=1, min(3,4)=3 -> 3; minimax col: max(2,3)=3,
        // max(1,4)=4 -> 3. Saddle (1,0) value 3.
        let saddle = vec![vec![2.0, 1.0], vec![3.0, 4.0]];
        let (maximin, minimax, has) = zero_sum_pure_bounds(&saddle).unwrap();
        close(maximin, 3.0);
        close(minimax, 3.0);
        assert!(has);
        assert_eq!(zero_sum_saddle_points(&saddle).unwrap(), vec![(1, 0)]);
        let zs = zero_sum_2x2(&saddle).unwrap();
        close(zs.value, 3.0);
        close(zs.row_mix, 0.0);
        close(zs.col_mix, 1.0);
        // Rock-paper-scissors bounds: maximin -1, minimax 1.
        let rps = vec![
            vec![0.0, -1.0, 1.0],
            vec![1.0, 0.0, -1.0],
            vec![-1.0, 1.0, 0.0],
        ];
        let (a, b, has) = zero_sum_pure_bounds(&rps).unwrap();
        close(a, -1.0);
        close(b, 1.0);
        assert!(!has);
        // Best responses / expected payoffs.
        assert_eq!(best_responses_row(&row, &[1.0, 0.0]).unwrap(), vec![1]);
        let (rp, cp) = expected_payoffs(&row, &col, &[0.5, 0.5], &[0.5, 0.5]).unwrap();
        close(rp, 2.25);
        close(cp, 2.25);
        assert!(best_responses_row(&row, &[0.5, 0.6]).is_none());
        assert!(pure_nash_equilibria(&row, &vec![vec![1.0]]).is_none());
    }

    #[test]
    fn shapley_banzhaf_core() {
        // Glove game: players 0,1 have left gloves, 2 right.
        // v(S)=1 iff 2 in S and (0 or 1) in S.
        // Shapley: phi = (1/6, 1/6, 2/3).
        let mut v = vec![0.0; 8];
        for mask in 0..8usize {
            if mask & 0b100 != 0 && mask & 0b011 != 0 {
                v[mask] = 1.0;
            }
        }
        let phi = shapley_value(&v, 3).unwrap();
        close(phi[0], 1.0 / 6.0);
        close(phi[1], 1.0 / 6.0);
        close(phi[2], 2.0 / 3.0);
        close(phi.iter().sum(), 1.0);
        // Additive game: Shapley = weights.
        let w = [1.0, 2.0, 4.0];
        let v2: Vec<f64> = (0..8usize)
            .map(|mask| (0..3).filter(|i| mask & (1 << i) != 0).map(|i| w[i]).sum())
            .collect();
        let phi2 = shapley_value(&v2, 3).unwrap();
        for i in 0..3 {
            close(phi2[i], w[i]);
        }
        assert_eq!(is_convex_game(&v2, 3), Some(true));
        assert_eq!(is_superadditive_game(&v2, 3), Some(true));
        assert_eq!(in_core(&v2, 3, &w), Some(true));
        assert_eq!(in_core(&v2, 3, &[7.0, 0.0, 0.0]), Some(false));
        // Weighted voting [3; 2,1,1]: swings: player0 in
        // {0,1},{0,2},{0,1,2} = 3; others 1 each. Banzhaf
        // (3/5, 1/5, 1/5).
        let bz = banzhaf_indices(&[2.0, 1.0, 1.0], 3.0).unwrap();
        close(bz[0], 0.6);
        close(bz[1], 0.2);
        close(bz[2], 0.2);
        // Dictator [1; 1, 0]: all power to player 0.
        let bz = banzhaf_indices(&[1.0, 0.0], 1.0).unwrap();
        close(bz[0], 1.0);
        close(bz[1], 0.0);
        assert!(banzhaf_indices(&[1.0], 5.0).is_none());
        assert!(shapley_value(&[0.0; 4], 3).is_none());
        assert!(shapley_value(&vec![0.0; 1 << 13], 13).is_none());
    }

    #[test]
    fn bargaining_auctions_decisions() {
        // x + y = 10, disagreement (0,0): split (5,5).
        let (x, y) = nash_bargaining_linear(1.0, 1.0, 10.0, (0.0, 0.0)).unwrap();
        close(x, 5.0);
        close(y, 5.0);
        // 2x + y = 10, disagreement (1,1): surplus 7,
        // x = 1 + 7/4, y = 1 + 7/2.
        let (x, y) = nash_bargaining_linear(2.0, 1.0, 10.0, (1.0, 1.0)).unwrap();
        close(x, 2.75);
        close(y, 4.5);
        assert!(nash_bargaining_linear(1.0, 1.0, 1.0, (5.0, 5.0)).is_none());
        // Revenue equivalence: n=2 -> v/3, n=9 -> 0.8v.
        close(auction_expected_revenue_uniform(2, 3.0).unwrap(), 1.0);
        close(auction_expected_revenue_uniform(9, 10.0).unwrap(), 8.0);
        close(first_price_bid_uniform(2, 10.0).unwrap(), 5.0);
        close(first_price_bid_uniform(4, 8.0).unwrap(), 6.0);
        // Decision matrix: acts x states.
        let pay = vec![vec![10.0, 0.0], vec![6.0, 6.0], vec![0.0, 12.0]];
        // Regrets: act0 max(0,12)=12; act1 max(4,6)=6; act2
        // max(10,0)=10 -> act1, regret 6.
        let (act, regret) = minimax_regret_choice(&pay).unwrap();
        assert_eq!(act, 1);
        close(regret, 6.0);
        // Hurwicz alpha=1 (maximax): act2 (12).
        assert_eq!(hurwicz_choice(&pay, 1.0).unwrap().0, 2);
        // alpha=0 (maximin): act1 (6).
        assert_eq!(hurwicz_choice(&pay, 0.0).unwrap().0, 1);
        assert_eq!(maximin_choice(&pay).unwrap().0, 1);
        // Laplace means: 5, 6, 6 -> act1 (first max).
        let (act, mean) = laplace_choice(&pay).unwrap();
        assert_eq!(act, 1);
        close(mean, 6.0);
        // EVPI with p=(0.5,0.5): E[max]=0.5*10+0.5*12=11;
        // best EV = 6; EVPI = 5.
        close(
            expected_value_perfect_information(&pay, &[0.5, 0.5]).unwrap(),
            5.0,
        );
        assert!(hurwicz_choice(&pay, 1.5).is_none());
    }

    #[test]
    fn iterative_solvers_known_systems() {
        // Diagonally dominant: x = (1, 2, 3) solves
        // 4x+y=6? Build A x_true.
        let a = vec![
            vec![4.0, 1.0, 0.0],
            vec![1.0, 5.0, 1.0],
            vec![0.0, 1.0, 3.0],
        ];
        let b = vec![6.0, 14.0, 11.0]; // A*(1,2,3)
        for sol in [
            jacobi_solve(&a, &b, 1e-12, 10_000).unwrap(),
            gauss_seidel_solve(&a, &b, 1e-12, 10_000).unwrap(),
            sor_solve(&a, &b, 1.2, 1e-12, 10_000).unwrap(),
            conjugate_gradient_solve(&a, &b, 1e-12, 100).unwrap(),
            bicgstab_solve(&a, &b, 1e-12, 100).unwrap(),
        ] {
            close(sol.x[0], 1.0);
            close(sol.x[1], 2.0);
            close(sol.x[2], 3.0);
            assert!(sol.residual <= 1e-9);
        }
        // CG converges in at most n iterations here.
        assert!(
            conjugate_gradient_solve(&a, &b, 1e-12, 100)
                .unwrap()
                .iterations
                <= 3
        );
        // Non-symmetric for BiCGSTAB: [[2,1],[0,3]] x=(1,1) b=(3,3)
        let ns = vec![vec![2.0, 1.0], vec![0.0, 3.0]];
        let sol = bicgstab_solve(&ns, &[3.0, 3.0], 1e-12, 100).unwrap();
        close(sol.x[0], 1.0);
        close(sol.x[1], 1.0);
        // CG refuses non-SPD; Jacobi refuses zero diagonal;
        // divergent Jacobi refuses instead of returning junk:
        // A=[[1,2],[2,1]] Jacobi iteration diverges.
        assert!(conjugate_gradient_solve(&ns, &[3.0, 3.0], 1e-12, 100).is_none());
        assert!(jacobi_solve(
            &vec![vec![0.0, 1.0], vec![1.0, 1.0]],
            &[1.0, 2.0],
            1e-10,
            100
        )
        .is_none());
        assert!(jacobi_solve(
            &vec![vec![1.0, 2.0], vec![2.0, 1.0]],
            &[1.0, 1.0],
            1e-12,
            50
        )
        .is_none());
        // Work budget refusal.
        assert!(jacobi_solve(&a, &b, 1e-12, MAX_ITER_SOLVER_ITERATIONS).is_some());
        let big = vec![vec![1.0; MAX_ITER_DIM]; MAX_ITER_DIM];
        assert!(jacobi_solve(&big, &vec![1.0; MAX_ITER_DIM], 1e-9, 10_000).is_none());
        assert!(sor_solve(&a, &b, 2.0, 1e-12, 100).is_none());
        assert!(sor_solve(&a, &b, 0.0, 1e-12, 100).is_none());
    }

    #[test]
    fn norms_gershgorin_rayleigh_condition() {
        let a = vec![vec![1.0, -2.0], vec![3.0, 4.0]];
        close(matrix_norm_one(&a).unwrap(), 6.0); // max(1+3, 2+4)
        close(matrix_norm_inf(&a).unwrap(), 7.0); // max(3, 7)
        close(matrix_norm_frobenius(&a).unwrap(), 30.0f64.sqrt());
        close(vector_p_norm(&[3.0, 4.0], 2.0).unwrap(), 5.0);
        close(vector_p_norm(&[3.0, -4.0], 1.0).unwrap(), 7.0);
        close(vector_p_norm(&[3.0, -4.0], f64::INFINITY).unwrap(), 4.0);
        assert!(vector_p_norm(&[1.0], 0.5).is_none());
        // Huge entries don't overflow the norm.
        close(vector_p_norm(&[3e200, 4e200], 2.0).unwrap(), 5e200);
        let discs = gershgorin_discs(&a).unwrap();
        assert_eq!(discs, vec![(1.0, 2.0), (4.0, 3.0)]);
        close(spectral_radius_bound(&a).unwrap(), 7.0);
        // Rayleigh quotient of diag(2,5) at e2 is 5.
        let d = vec![vec![2.0, 0.0], vec![0.0, 5.0]];
        close(rayleigh_quotient(&d, &[0.0, 3.0]).unwrap(), 5.0);
        assert!(rayleigh_quotient(&d, &[0.0, 0.0]).is_none());
        assert_eq!(is_strictly_diagonally_dominant(&a), Some(false));
        assert_eq!(
            is_strictly_diagonally_dominant(&vec![vec![4.0, 1.0], vec![1.0, 3.0]]),
            Some(true)
        );
        assert_eq!(is_spd(&vec![vec![2.0, 1.0], vec![1.0, 2.0]]), Some(true));
        assert_eq!(is_spd(&vec![vec![1.0, 2.0], vec![2.0, 1.0]]), Some(false));
        assert_eq!(is_spd(&a), Some(false)); // not symmetric
                                             // Condition of identity is 1; diag(1, 0.01) is 100.
        close(
            condition_number_one(&vec![vec![1.0, 0.0], vec![0.0, 1.0]]).unwrap(),
            1.0,
        );
        close(
            condition_number_one(&vec![vec![1.0, 0.0], vec![0.0, 0.01]]).unwrap(),
            100.0,
        );
        assert!(condition_number_one(&vec![vec![1.0, 2.0], vec![2.0, 4.0]]).is_none());
        close(residual_norm(&d, &[1.0, 1.0], &[2.0, 5.0]).unwrap(), 0.0);
    }

    #[test]
    fn inverse_iteration_and_csr() {
        // Eigenvalues 1 and 3 for [[2,1],[1,2]]; shift 0 -> 1,
        // shift 2.9 -> 3.
        let a = vec![vec![2.0, 1.0], vec![1.0, 2.0]];
        let (lambda, v) = inverse_iteration(&a, 0.0, 1e-12, 1000).unwrap();
        close(lambda, 1.0);
        close(v[0].abs(), v[1].abs());
        let (lambda, _) = inverse_iteration(&a, 2.9, 1e-12, 1000).unwrap();
        close(lambda, 3.0);
        // CSR round trip and operations.
        let dense = vec![
            vec![4.0, 0.0, 1.0],
            vec![0.0, 5.0, 0.0],
            vec![1.0, 0.0, 3.0],
        ];
        let csr = CsrMatrix::from_dense(&dense).unwrap();
        assert_eq!(csr.nnz(), 5);
        close(csr.density(), 5.0 / 9.0);
        assert_eq!(csr.to_dense(), dense);
        assert_eq!(csr.matvec(&[1.0, 2.0, 3.0]).unwrap(), vec![7.0, 10.0, 10.0]);
        assert_eq!(csr.diagonal().unwrap(), vec![4.0, 5.0, 3.0]);
        assert_eq!(csr.get(0, 1), Some(0.0));
        assert_eq!(csr.get(2, 0), Some(1.0));
        assert!(csr.get(3, 0).is_none());
        let t = csr.transpose().unwrap();
        assert_eq!(t.to_dense(), dense); // symmetric here
        let rect = CsrMatrix::from_dense(&vec![vec![1.0, 0.0, 2.0], vec![0.0, 3.0, 0.0]]).unwrap();
        assert_eq!(
            rect.transpose().unwrap().to_dense(),
            vec![vec![1.0, 0.0], vec![0.0, 3.0], vec![2.0, 0.0]]
        );
        // CSR CG: b = A*(1,2,3) = (7,10,10).
        let sol = csr_conjugate_gradient(&csr, &[7.0, 10.0, 10.0], 1e-12, 100).unwrap();
        close(sol.x[0], 1.0);
        close(sol.x[1], 2.0);
        close(sol.x[2], 3.0);
        // Invalid CSR constructions refuse.
        assert!(CsrMatrix::new(2, 2, vec![0, 1], vec![0], vec![1.0]).is_none());
        assert!(CsrMatrix::new(1, 2, vec![0, 1], vec![5], vec![1.0]).is_none());
        assert!(CsrMatrix::new(1, 2, vec![1, 1], vec![], vec![]).is_none());
        assert!(CsrMatrix::new(1, 3, vec![0, 2], vec![2, 1], vec![1.0, 1.0]).is_none());
    }

    #[test]
    fn routh_hurwitz_cases() {
        // s^3 + 6s^2 + 11s + 6 = (s+1)(s+2)(s+3): stable.
        assert_eq!(routh_hurwitz_stable(&[1.0, 6.0, 11.0, 6.0]), Some(true));
        assert_eq!(routh_rhp_poles(&[1.0, 6.0, 11.0, 6.0]), Some(0));
        // s^3 + 2s^2 + 3s + 10: Routh s^1 row: (2*3-10)/2=-2
        // -> 2 sign changes, unstable. (Classic example:
        // stable iff K < 6 for s^3+2s^2+3s+K.)
        assert_eq!(routh_hurwitz_stable(&[1.0, 2.0, 3.0, 10.0]), Some(false));
        assert_eq!(routh_rhp_poles(&[1.0, 2.0, 3.0, 10.0]), Some(2));
        assert_eq!(routh_hurwitz_stable(&[1.0, 2.0, 3.0, 5.0]), Some(true));
        // s^2 + 1: imaginary poles, not asymptotically stable.
        assert_eq!(routh_hurwitz_stable(&[1.0, 0.0, 1.0]), Some(false));
        // s^4 + ... zero-row case: (s^2+1)(s+1)(s+2) =
        // s^4+3s^3+3s^2+3s+2 has imaginary poles.
        assert_eq!(
            routh_hurwitz_stable(&[1.0, 3.0, 3.0, 3.0, 2.0]),
            Some(false)
        );
        // Negative leading coefficient normalises.
        assert_eq!(routh_hurwitz_stable(&[-1.0, -6.0, -11.0, -6.0]), Some(true));
        // One RHP pole: (s-1)(s+2) = s^2+s-2.
        assert_eq!(routh_rhp_poles(&[1.0, 1.0, -2.0]), Some(1));
        assert!(routh_hurwitz_stable(&[0.0, 1.0]).is_none());
        assert!(routh_hurwitz_stable(&[f64::NAN]).is_none());
        let array = routh_array(&[1.0, 6.0, 11.0, 6.0]).unwrap();
        assert_eq!(array.len(), 4);
        close(array[0][0], 1.0);
        close(array[1][0], 6.0);
    }

    #[test]
    fn transfer_function_algebra_and_bode() {
        // G = 1/(s+1): DC gain 1, pole -1, |G(j)| = 1/sqrt2
        // (-3.01 dB), phase -45 deg at w=1.
        let g = TransferFunction::new(vec![1.0], vec![1.0, 1.0]).unwrap();
        close(g.dc_gain().unwrap(), 1.0);
        assert_eq!(g.poles().unwrap(), vec![(-1.0, 0.0)]);
        assert!(g.is_proper());
        assert_eq!(g.system_type(), 0);
        let (mag, phase) = bode_point(&g, 1.0).unwrap();
        close(mag, -10.0 * 2.0f64.log10());
        close(phase, -45.0);
        // Integrator 1/s: -20 dB/dec, phase -90.
        let integ = TransferFunction::new(vec![1.0], vec![1.0, 0.0]).unwrap();
        assert_eq!(integ.system_type(), 1);
        assert!(integ.dc_gain().is_none());
        close(integ.velocity_constant().unwrap(), 1.0);
        let (mag, phase) = bode_point(&integ, 10.0).unwrap();
        close(mag, -20.0);
        close(phase, -90.0);
        close(ramp_steady_state_error(&integ).unwrap(), 1.0);
        assert!(ramp_steady_state_error(&g).is_none());
        // Series/parallel/feedback.
        let g2 = g.series(&g).unwrap();
        assert_eq!(g2.den, vec![1.0, 2.0, 1.0]);
        let par = g.parallel(&g).unwrap();
        close(par.dc_gain().unwrap(), 2.0);
        // Unity feedback of 1/(s+1) is 1/(s+2), DC 1/2.
        let closed = g.unity_feedback().unwrap();
        assert_eq!(closed.den, vec![1.0, 2.0]);
        close(final_value_step(&closed).unwrap(), 0.5);
        // Unstable denominator: final value theorem refuses.
        let unstable = TransferFunction::new(vec![1.0], vec![1.0, -1.0]).unwrap();
        assert!(final_value_step(&unstable).is_none());
        // Sweep shape and bounds.
        let sweep = bode_sweep(&g, 0.01, 100.0, 5).unwrap();
        assert_eq!(sweep.len(), 5);
        close(sweep[2].0, 1.0);
        assert!(bode_sweep(&g, 1.0, 1.0, 5).is_none());
        assert!(bode_sweep(&g, 0.1, 10.0, MAX_CONTROL_POINTS + 1).is_none());
        // Zeros: (s+2)/(s+1) zero at -2.
        let gz = TransferFunction::new(vec![1.0, 2.0], vec![1.0, 1.0]).unwrap();
        assert_eq!(gz.zeros().unwrap(), vec![(-2.0, 0.0)]);
        // Complex poles: s^2+2s+5 -> -1 +- 2j.
        let gc = TransferFunction::new(vec![5.0], vec![1.0, 2.0, 5.0]).unwrap();
        let poles = gc.poles().unwrap();
        close(poles[0].0, -1.0);
        close(poles[0].1, 2.0);
        let (zeta, wn) = damping_from_pole(-1.0, 2.0).unwrap();
        close(wn, 5.0f64.sqrt());
        close(zeta, 1.0 / 5.0f64.sqrt());
    }

    #[test]
    fn margins_and_step_metrics() {
        // G = 10/(s(s+1)): gain crossover where
        // 10/(w sqrt(w^2+1)) = 1 -> w^2(w^2+1)=100,
        // w^2 = (-1+sqrt(401))/2 ~ 9.512, w ~ 3.084.
        // Phase there: -90 - atan(w) ~ -162.0, PM ~ 18 deg.
        // Phase never reaches -180 in finite range: no GM.
        let g = TransferFunction::new(vec![10.0], vec![1.0, 1.0, 0.0]).unwrap();
        let m = stability_margins(&g, 1e-3, 1e3).unwrap();
        let wc = m.gain_crossover_omega.unwrap();
        assert!((wc - 3.084).abs() < 0.01, "wc={wc}");
        let pm = m.phase_margin_deg.unwrap();
        assert!((pm - 18.0).abs() < 0.5, "pm={pm}");
        assert!(m.gain_margin_db.is_none());
        // G = 1/(s+1)^3: phase -180 at w=sqrt(3), |G|=1/8,
        // GM = 20log10(8) = 18.06 dB. |G|=1 only at w=0, so
        // no gain crossover in [0.01, 100] except boundary:
        // |G(0.01)| ~ 1 - small... magnitude < 0 dB throughout
        // (max at w->0 is 0 dB), so no PM.
        let g3 = TransferFunction::new(vec![1.0], vec![1.0, 3.0, 3.0, 1.0]).unwrap();
        let m = stability_margins(&g3, 0.01, 100.0).unwrap();
        close(m.phase_crossover_omega.unwrap(), 3.0f64.sqrt());
        assert!((m.gain_margin_db.unwrap() - 20.0 * 8.0f64.log10()).abs() < 0.01);
        assert!(m.phase_margin_deg.is_none());
        // First-order step at t=tau: 1 - 1/e.
        close(
            first_order_step(2.0, 2.0, 1.0).unwrap(),
            1.0 - (-1.0f64).exp(),
        );
        // Second order zeta=0.5: overshoot exp(-pi*0.5/sqrt(.75))
        // = exp(-1.8138) = 16.3%.
        let metrics = second_order_metrics(2.0, 0.5).unwrap();
        assert!((metrics.overshoot_percent - 16.30).abs() < 0.05);
        close(metrics.damped_freq, 2.0 * 0.75f64.sqrt());
        close(metrics.settling_time_2pct, 4.0);
        // Step response at peak time = 1 + overshoot/100.
        let tp = metrics.peak_time.unwrap();
        close(
            second_order_step(tp, 2.0, 0.5).unwrap(),
            1.0 + metrics.overshoot_percent / 100.0,
        );
        // Critically damped at t=1/wn: 1 - 2/e.
        close(
            second_order_step(0.5, 2.0, 1.0).unwrap(),
            1.0 - 2.0 / std::f64::consts::E,
        );
        // Overdamped settles to 1, monotone-ish endpoints.
        close(second_order_step(0.0, 2.0, 2.0).unwrap(), 0.0);
        assert!((second_order_step(50.0, 2.0, 2.0).unwrap() - 1.0).abs() < 1e-9);
        assert_eq!(
            second_order_metrics(2.0, 1.5).unwrap().overshoot_percent,
            0.0
        );
        assert!(second_order_step(-1.0, 2.0, 0.5).is_none());
    }

    #[test]
    fn pid_loop_settles() {
        // P-only on plant 1/(s+1), kp=9: closed-loop DC
        // 9/10 = 0.9 steady state (type 0 offset).
        let mut pid = PidController::new(9.0, 0.0, 0.0, 0.01, -100.0, 100.0).unwrap();
        let ys = simulate_pid_first_order(1.0, 1.0, 1.0, &mut pid, 2000).unwrap();
        assert!((ys[1999] - 0.9).abs() < 1e-6, "{}", ys[1999]);
        // PI eliminates offset.
        let mut pid = PidController::new(2.0, 5.0, 0.0, 0.01, -100.0, 100.0).unwrap();
        let ys = simulate_pid_first_order(1.0, 1.0, 1.0, &mut pid, 5000).unwrap();
        assert!((ys[4999] - 1.0).abs() < 1e-6, "{}", ys[4999]);
        // Saturation + anti-windup: output clamps, integral
        // does not run away while saturated with same-sign
        // error.
        let mut pid = PidController::new(0.0, 1.0, 0.0, 1.0, -1.0, 1.0).unwrap();
        assert_eq!(pid.step(10.0, 0.0), Some(1.0));
        assert_eq!(pid.step(10.0, 0.0), Some(1.0));
        assert!(pid.integral().abs() <= 10.0);
        // ZOH: a = e^{-dt/tau}.
        let (a, b) = zoh_first_order(2.0, 1.0, 0.5).unwrap();
        close(a, (-0.5f64).exp());
        close(b, 2.0 * (1.0 - a));
        assert!(PidController::new(1.0, 0.0, 0.0, 0.0, -1.0, 1.0).is_none());
        assert!(PidController::new(1.0, 0.0, 0.0, 0.1, 2.0, 1.0).is_none());
    }

    #[test]
    fn hamming_and_secded() {
        // Documented example: 0b1011 -> 0b1100110.
        assert_eq!(hamming74_encode(0b1011), Some(0b1100110));
        assert!(hamming74_encode(16).is_none());
        for nibble in 0..16u8 {
            let cw = hamming74_encode(nibble).unwrap();
            assert_eq!(hamming74_syndrome(cw), Some(0));
            assert_eq!(hamming74_decode(cw), Some((nibble, 0)));
            // Every single-bit flip is corrected and located.
            for pos in 1..=7u8 {
                let corrupted = cw ^ (1 << (pos - 1));
                assert_eq!(hamming74_decode(corrupted), Some((nibble, pos)));
            }
            // SECDED: clean, single flips corrected (incl.
            // parity bit), double flips detected.
            let scw = secded84_encode(nibble).unwrap();
            assert_eq!(secded84_decode(scw), SecdedOutcome::Clean(nibble));
            for pos in 1..=8u8 {
                let corrupted = scw ^ (1 << (pos - 1));
                assert_eq!(
                    secded84_decode(corrupted),
                    SecdedOutcome::Corrected(nibble, pos)
                );
            }
            for p1 in 1..=8u8 {
                for p2 in p1 + 1..=8u8 {
                    let corrupted = scw ^ (1 << (p1 - 1)) ^ (1 << (p2 - 1));
                    assert_eq!(secded84_decode(corrupted), SecdedOutcome::DoubleError);
                }
            }
        }
        assert_eq!(even_parity_bit(0b1011), 1);
        assert!(parity_check(0b1011, 1));
        assert!(!parity_check(0b1011, 0));
    }

    #[test]
    fn repetition_linear_codes_bounds() {
        let data = [0xA5u8, 0x3C];
        let encoded = repetition_encode(&data, 3).unwrap();
        assert_eq!(encoded.len(), 6);
        assert_eq!(repetition_decode(&encoded, 48, 3).unwrap(), data);
        // Flip one bit in each triple: majority still wins.
        let mut corrupted = encoded.clone();
        for i in 0..16 {
            let pos = i * 3;
            corrupted[pos / 8] ^= 1 << (7 - pos % 8);
        }
        assert_eq!(repetition_decode(&corrupted, 48, 3).unwrap(), data);
        assert!(repetition_encode(&data, 2).is_none());
        assert!(repetition_decode(&encoded, 47, 3).is_none());
        // Hamming distance bytes.
        assert_eq!(
            hamming_distance_bytes(&[0xFF, 0x00], &[0x0F, 0xF0]),
            Some(8)
        );
        assert!(hamming_distance_bytes(&[1], &[1, 2]).is_none());
        // Ball volume: n=7,t=1: 1+7=8 (perfect Hamming code:
        // 2^7/8 = 16 codewords).
        assert_eq!(hamming_ball_volume(7, 1), Some(8));
        assert_eq!(hamming_ball_volume(23, 3), Some(2048)); // Golay
        assert_eq!(singleton_bound_d(255, 223), Some(33));
        assert_eq!(reed_solomon_min_distance(255, 223), Some(33));
        // GV: binary [7,4,3] exists; [7,6,3] does not pass GV.
        assert_eq!(gilbert_varshamov_exists(7, 4, 3), Some(true));
        assert_eq!(gilbert_varshamov_exists(7, 6, 3), Some(false));
        // Capacities.
        close(binary_entropy(0.5).unwrap(), 1.0);
        close(binary_entropy(0.0).unwrap(), 0.0);
        close(bsc_capacity(0.5).unwrap(), 0.0);
        close(bsc_capacity(0.0).unwrap(), 1.0);
        close(
            bsc_capacity(0.11).unwrap(),
            1.0 - binary_entropy(0.11).unwrap(),
        );
        close(bec_capacity(0.25).unwrap(), 0.75);
        assert!(bsc_capacity(1.5).is_none());
        // Linear code: Hamming(7,4) generator rows (message
        // bit i -> codeword of basis nibble).
        let gen: Vec<u64> = [0b0001u8, 0b0010, 0b0100, 0b1000]
            .iter()
            .map(|&n| hamming74_encode(n).unwrap() as u64)
            .collect();
        assert_eq!(linear_code_min_distance(&gen), Some(3));
        let cw = linear_code_encode(&gen, 0b1011).unwrap();
        assert_eq!(cw, hamming74_encode(0b1011).unwrap() as u64);
        let (msg, dist) = linear_code_decode_nearest(&gen, cw ^ 0b0000100).unwrap();
        assert_eq!((msg, dist), (0b1011, 1));
        assert!(linear_code_encode(&gen, 0b10000).is_none());
        // Interleaving round trip + known layout.
        let data: Vec<u8> = (0..12).collect();
        let interleaved = block_interleave(&data, 3, 4).unwrap();
        assert_eq!(interleaved, vec![0, 4, 8, 1, 5, 9, 2, 6, 10, 3, 7, 11]);
        assert_eq!(block_deinterleave(&interleaved, 3, 4).unwrap(), data);
        assert!(block_interleave(&data, 5, 5).is_none());
    }

    #[test]
    fn reed_solomon_round_trips() {
        let message = vec![0x53u8, 0x75, 0x72, 0x65, 0x21]; // "Sure!"
                                                            // (n,k) = (10,5): corrects 2 errors / 5 erasures.
        let cw = reed_solomon_encode(&message, 10).unwrap();
        assert_eq!(cw.len(), 10);
        // First symbol is P(1) = XOR of coefficients.
        assert_eq!(cw[0], message.iter().fold(0u8, |a, b| a ^ b));
        assert_eq!(reed_solomon_decode(&cw, 5).unwrap(), message);
        // Two errors.
        let mut corrupted = cw.clone();
        corrupted[2] ^= 0xFF;
        corrupted[7] ^= 0x42;
        assert_eq!(reed_solomon_decode(&corrupted, 5).unwrap(), message);
        // One error (fewer than capacity: WB underdetermined
        // path must still verify).
        let mut one = cw.clone();
        one[0] ^= 1;
        assert_eq!(reed_solomon_decode(&one, 5).unwrap(), message);
        // Erasures: drop 5.
        let erased: Vec<Option<u8>> = cw
            .iter()
            .enumerate()
            .map(|(i, v)| if i % 2 == 0 { None } else { Some(*v) })
            .collect();
        assert_eq!(reed_solomon_erasure_decode(&erased, 5).unwrap(), message);
        // Too many erasures.
        let mut too_many = erased.clone();
        too_many[1] = None;
        assert!(reed_solomon_erasure_decode(&too_many, 5).is_none());
        // Larger code (255, 223)-style shape at smaller scale:
        // (40, 24) corrects 8 errors.
        let msg: Vec<u8> = (0..24u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let cw = reed_solomon_encode(&msg, 40).unwrap();
        let mut corrupted = cw.clone();
        for i in (0..40).step_by(5) {
            corrupted[i] ^= 0xA5;
        }
        assert_eq!(reed_solomon_decode(&corrupted, 24).unwrap(), msg);
        // Full-length n=255.
        let msg: Vec<u8> = (0..100u8).collect();
        let cw = reed_solomon_encode(&msg, 255).unwrap();
        let mut corrupted = cw.clone();
        corrupted[254] ^= 0xFF;
        corrupted[128] ^= 0x01;
        assert_eq!(reed_solomon_decode(&corrupted, 100).unwrap(), msg);
        // Hostile shapes.
        assert!(reed_solomon_encode(&[], 10).is_none());
        assert!(reed_solomon_encode(&message, 4).is_none());
        assert!(reed_solomon_encode(&message, 256).is_none());
        assert!(reed_solomon_decode(&cw, 0).is_none());
        // k = n: no redundancy; decoding the length-5
        // codeword recovers the message coefficients.
        let cw5 = reed_solomon_encode(&message, 5).unwrap();
        assert_eq!(reed_solomon_decode(&cw5, 5).unwrap(), message);
    }

    #[test]
    fn chebyshev_basics() {
        // T_3(x) = 4x^3 - 3x; T_3(0.5) = -1.
        close(chebyshev_t(3, 0.5).unwrap(), -1.0);
        close(chebyshev_t(0, 99.0).unwrap(), 1.0);
        close(chebyshev_t(4, 1.0).unwrap(), 1.0);
        close(chebyshev_t(4, -1.0).unwrap(), 1.0);
        // U_2(x) = 4x^2 - 1.
        close(chebyshev_u(2, 0.5).unwrap(), 0.0);
        // Nodes are roots of T_n.
        for &x in &chebyshev_nodes(8).unwrap() {
            assert!(chebyshev_t(8, x).unwrap().abs() < 1e-12);
        }
        let extrema = chebyshev_extrema(4).unwrap();
        assert_eq!(extrema.len(), 5);
        close(extrema[0], 1.0);
        close(extrema[4], -1.0);
        // Clenshaw: series for x^2 = (T0 + T2)/2.
        close(chebyshev_eval(&[0.5, 0.0, 0.5], 0.3).unwrap(), 0.09);
        close(chebyshev_eval(&[0.5, 0.0, 0.5], -0.7).unwrap(), 0.49);
        assert!(chebyshev_t(MAX_CHEB_DEGREE + 1, 0.0).is_none());
        assert!(chebyshev_eval(&[], 0.0).is_none());
    }

    #[test]
    fn chebyshev_fit_derivative_integral() {
        // Fit exp on [-1,1] degree 12: machine precision.
        let coeffs = chebyshev_fit_fn(|x| x.exp(), 12).unwrap();
        for &x in &[-1.0, -0.37, 0.0, 0.42, 1.0] {
            assert!((chebyshev_eval(&coeffs, x).unwrap() - x.exp()).abs() < 1e-11);
        }
        // Coefficients decay; tail bound is honest.
        let tail = chebyshev_tail_bound(&coeffs, 10).unwrap();
        assert!(tail < 1e-9);
        let (kept, dropped) = chebyshev_truncate(&coeffs, 1e-10).unwrap();
        assert!(kept.len() < coeffs.len());
        assert!(dropped <= 1e-10);
        // Derivative of the fit approximates exp too.
        let dcoeffs = chebyshev_derivative_coeffs(&coeffs).unwrap();
        assert!((chebyshev_eval(&dcoeffs, 0.3).unwrap() - 0.3f64.exp()).abs() < 1e-9);
        // Integral from -1: F(1) = e - 1/e.
        let icoeffs = chebyshev_integral_coeffs(&coeffs, true).unwrap();
        close(chebyshev_eval(&icoeffs, -1.0).unwrap(), 0.0);
        assert!(
            (chebyshev_eval(&icoeffs, 1.0).unwrap()
                - (std::f64::consts::E - 1.0 / std::f64::consts::E))
                .abs()
                < 1e-10
        );
        // Exact polynomial: f = x^3 = (3 T1 + T3)/4.
        // f' = 3x^2 = 1.5 T0 + 1.5 T2.
        let d = chebyshev_derivative_coeffs(&[0.0, 0.75, 0.0, 0.25]).unwrap();
        close(d[0], 1.5);
        close(d[1], 0.0);
        close(d[2], 1.5);
        // Interval fit of sin on [0, pi].
        let coeffs = chebyshev_fit_interval(|x| x.sin(), 0.0, std::f64::consts::PI, 16).unwrap();
        assert!(
            (chebyshev_eval_interval(&coeffs, 0.0, std::f64::consts::PI, 1.0).unwrap()
                - 1.0f64.sin())
            .abs()
                < 1e-12
        );
        assert!(chebyshev_eval_interval(&coeffs, 0.0, 1.0, 2.0).is_none());
        // Non-finite closure refuses.
        assert!(chebyshev_fit_fn(|_| f64::NAN, 4).is_none());
    }

    #[test]
    fn chebyshev_conversions_and_product() {
        // x^2 = 0.5 T0 + 0.5 T2; x^3 = 0.75 T1 + 0.25 T3.
        let c = power_to_chebyshev(&[0.0, 0.0, 1.0]).unwrap();
        close(c[0], 0.5);
        close(c[1], 0.0);
        close(c[2], 0.5);
        let c = power_to_chebyshev(&[0.0, 0.0, 0.0, 1.0]).unwrap();
        close(c[1], 0.75);
        close(c[3], 0.25);
        // Round trip on a mixed polynomial.
        let power = vec![1.0, -2.0, 3.0, -0.5, 0.25];
        let cheb = power_to_chebyshev(&power).unwrap();
        let back = chebyshev_to_power(&cheb).unwrap();
        for (a, b) in power.iter().zip(&back) {
            close(*a, *b);
        }
        // T2 * T3 = (T5 + T1)/2.
        let (prod, tail) = chebyshev_multiply(&[0.0, 0.0, 1.0], &[0.0, 0.0, 0.0, 1.0], 10).unwrap();
        close(prod[1], 0.5);
        close(prod[5], 0.5);
        close(tail, 0.0);
        // Truncated product reports the dropped tail.
        let (prod, tail) = chebyshev_multiply(&[0.0, 0.0, 1.0], &[0.0, 0.0, 0.0, 1.0], 3).unwrap();
        assert_eq!(prod.len(), 4);
        close(tail, 0.5);
    }

    #[test]
    fn pade_and_bernstein() {
        // exp Taylor: [2/2] Pade = (1 + x/2 + x^2/12) /
        // (1 - x/2 + x^2/12).
        let taylor: Vec<f64> = (0..=4).map(|i| 1.0 / factorial_f64(i)).collect();
        let (num, den) = pade_approximant(&taylor, 2, 2).unwrap();
        close(num[0], 1.0);
        close(num[1], 0.5);
        close(num[2], 1.0 / 12.0);
        close(den[1], -0.5);
        close(den[2], 1.0 / 12.0);
        // At x=1: (1.5833)/(0.5833) = 2.714... vs e=2.718.
        let v = pade_eval(&num, &den, 1.0).unwrap();
        assert!((v - std::f64::consts::E).abs() < 0.005);
        // [1/1] for exp: (1+x/2)/(1-x/2); pole at x=2.
        let (num, den) = pade_approximant(&taylor, 1, 1).unwrap();
        close(pade_eval(&num, &den, 0.0).unwrap(), 1.0);
        assert!(
            pade_eval(&num, &den, 2.0).is_none()
                || pade_eval(&num, &den, 2.0).unwrap().abs() > 1e10
        );
        // log(1+x) [2/2] known: (x + x^2/2)/(1 + x + x^2/6)??
        // Verify series match instead: Pade * den series
        // equals Taylor to order 4 (checked numerically at
        // small x against log1p).
        let log_taylor = vec![0.0, 1.0, -0.5, 1.0 / 3.0, -0.25];
        let (num, den) = pade_approximant(&log_taylor, 2, 2).unwrap();
        let v = pade_eval(&num, &den, 0.1).unwrap();
        assert!((v - 0.1f64.ln_1p()).abs() < 1e-7);
        // Bernstein basis partitions unity.
        let s: f64 = (0..=5).map(|k| bernstein_basis(5, k, 0.3).unwrap()).sum();
        close(s, 1.0);
        close(bernstein_basis(2, 1, 0.5).unwrap(), 0.5);
        // Bezier with control [0, 1, 0] at t=0.5 is 0.5.
        close(bernstein_eval(&[0.0, 1.0, 0.0], 0.5).unwrap(), 0.5);
        close(de_casteljau(&[2.0, 4.0], 0.25).unwrap(), 2.5);
        let (x, y) = bezier_point(&[(0.0, 0.0), (1.0, 2.0), (2.0, 0.0)], 0.5).unwrap();
        close(x, 1.0);
        close(y, 1.0);
        assert!(bernstein_eval(&[1.0], 1.5).is_none());
    }

    #[test]
    fn hostile_inputs_refuse() {
        // Oversized / non-finite across sections.
        assert!(pure_nash_equilibria(&vec![vec![f64::INFINITY]], &vec![vec![1.0]]).is_none());
        assert!(jacobi_solve(&vec![vec![f64::NAN]], &[1.0], 1e-9, 10).is_none());
        assert!(kaplan_meier(&[f64::INFINITY], &[true]).is_none());
        assert!(chebyshev_fit_values(&vec![1.0; MAX_CHEB_DEGREE + 1]).is_none());
        assert!(bode_point(
            &TransferFunction::new(vec![1.0], vec![1.0, 1.0]).unwrap(),
            -1.0
        )
        .is_none());
        assert!(TransferFunction::new(vec![0.0], vec![1.0]).is_none());
        assert!(reed_solomon_decode(&vec![0u8; 256], 10).is_none());
        assert!(hamming_ball_volume(10_000, 5_000).is_none());
        assert!(vector_p_norm(&[f64::NAN], 2.0).is_none());
        assert!(auction_expected_revenue_uniform(0, 1.0).is_none());
        assert!(weibull_reliability(-1.0, 1.0, 1.0).is_none());
        assert!(k_out_of_n_reliability(10_000, 10_000, 0.5).is_none()); // work cap
    }
}
