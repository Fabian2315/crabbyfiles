//! Leap-20 depth: orthogonal polynomials with Golub–Welsch
//! Gauss quadrature (Legendre, associated Legendre/spherical
//! harmonics, Hermite, Laguerre, Jacobi, Chebyshev rules),
//! Krylov/nonsymmetric linear algebra (Arnoldi, Lanczos,
//! restarted GMRES, Hessenberg reduction, shifted-QR
//! eigenvalues), stable matching and social choice
//! (Gale–Shapley, hospital–residents, Borda/IRV/Condorcet/
//! Schulze/Kemeny voting, divisor apportionment), finite
//! automata and a Thompson-construction regex engine (DFA
//! minimisation/equivalence, epsilon-NFA subset construction),
//! quantum statevectors (gates, QFT, Grover, Deutsch–Jozsa,
//! Bernstein–Vazirani, partial trace, concurrence), and
//! orbital mechanics (Kepler/Barker solvers, elements <->
//! state vectors, Hohmann/bi-elliptic transfers, Lambert).
//! None duplicate Leap-2..19 (checked by grepping headers and
//! function names: no orthogonal-polynomial/Gauss rules, no
//! Arnoldi/GMRES/Hessenberg/QR-iteration, no stable matching
//! or voting/apportionment, no automata/regex, no quantum
//! statevectors, no orbital mechanics existed).
//!
//! Pure and deterministic: no clock, OS RNG (seeded sampling
//! uses Leap-8 SplitMix64), I/O, or new dependencies. Hostile
//! inputs — non-finite floats, sizes past the `MAX_*` caps,
//! forged ragged structs, non-permutation preferences,
//! non-unitary gates, unnormalised states, non-converging
//! iterations — are refused (`None`), never panics or loops;
//! integer arithmetic is checked and iteration caps exhaust
//! to `None`. Honest limits: Gauss rules are `f64` Jacobi
//! rotations (extreme weights lose relative accuracy at high
//! order); QR eigenvalues are backward-stable estimates;
//! Kemeny is exact, capped at 8 candidates; the regex dialect
//! is the regular core (no backreferences/anchors); states
//! are dense, capped at 12 qubits; Lambert is the
//! single-revolution branch, refusing near-180° transfers.

use crate::leap8::SplitMix64;
use crate::numeric::Complex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

// Caps: every public entry point refuses work past these bounds.
pub const MAX_ORTH_POLY_DEGREE: usize = 500;
pub const MAX_GAUSS_ORDER: usize = 128;
pub const MAX_KRYLOV_DIM: usize = 128;
pub const MAX_KRYLOV_STEPS: usize = 128;
pub const MAX_GMRES_ITERATIONS: usize = 4_096;
pub const MAX_MATCHING_SIZE: usize = 512;
/// Combined voting/matching work budget (ballots x
/// candidates^2 comparisons, Floyd-Warshall cells, proposal
/// scans), in the same units as the automaton budget.
const MAX_VOTING_WORK: u128 = 64_000_000;
pub const MAX_KEMENY_CANDIDATES: usize = 8;
pub const MAX_AUTOMATON_STATES: usize = 2_048;
pub const MAX_REGEX_PATTERN: usize = 1_024;
pub const MAX_AUTOMATON_TEXT: usize = 100_000;
/// Total NFA edges (symbol + epsilon). States/alphabet
/// caps alone admit a forged NFA with millions of
/// duplicate edges in one cell, rescanned per character.
pub const MAX_AUTOMATON_EDGES: usize = 65_536;
/// Combined automaton work budget (edge visits /
/// length x states x alphabet DP cells).
pub const MAX_AUTOMATON_WORK: u128 = 64_000_000;
pub const MAX_QUBITS: usize = 12;
pub const MAX_MEASUREMENT_SHOTS: usize = 1_000_000;

fn fin(x: f64) -> bool {
    x.is_finite()
}

fn fin_slice(xs: &[f64]) -> bool {
    xs.iter().all(|x| x.is_finite())
}

/// Validate a square finite matrix, returning its dimension.
fn square_matrix(a: &[Vec<f64>]) -> Option<usize> {
    let n = a.len();
    if n == 0 || n > MAX_KRYLOV_DIM {
        return None;
    }
    if a.iter().any(|row| row.len() != n || !fin_slice(row)) {
        return None;
    }
    Some(n)
}

fn mat_vec(a: &[Vec<f64>], x: &[f64]) -> Vec<f64> {
    a.iter()
        .map(|row| row.iter().zip(x).map(|(aij, xj)| aij * xj).sum())
        .collect()
}

fn dot(x: &[f64], y: &[f64]) -> f64 {
    x.iter().zip(y).map(|(a, b)| a * b).sum()
}

fn norm(x: &[f64]) -> f64 {
    // Max-scaled: dot(x, x) underflowed to 0 at 1e-310
    // (GMRES reported x = 0 converged) and overflowed at
    // 1e200.
    let m = x.iter().fold(0.0f64, |acc, v| acc.max(v.abs()));
    if m == 0.0 || !m.is_finite() {
        return m;
    }
    m * x.iter().map(|v| (v / m) * (v / m)).sum::<f64>().sqrt()
}

/// Lanczos log-gamma for positive arguments (reflection below
/// 0.5); used only for Gauss–Jacobi/Laguerre total weights.
fn ln_gamma_pos(x: f64) -> Option<f64> {
    if !fin(x) || x <= 0.0 {
        return None;
    }
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        let inner = ln_gamma_pos(1.0 - x)?;
        let v = (std::f64::consts::PI / (std::f64::consts::PI * x).sin()).ln() - inner;
        return fin(v).then_some(v);
    }
    let z = x - 1.0;
    let mut acc = C[0];
    for (i, c) in C.iter().enumerate().skip(1) {
        acc += c / (z + i as f64);
    }
    let t = z + 7.5;
    let v = 0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + acc.ln();
    fin(v).then_some(v)
}

/// Eigen-decomposition of a real symmetric matrix by cyclic
/// Jacobi rotations. Returns `(eigenvalues, eigenvectors)` with
/// eigenvector `j` stored as column `j` of the second result
fn symmetric_jacobi_eigen(a_in: &[Vec<f64>]) -> Option<(Vec<f64>, Vec<Vec<f64>>)> {
    let n = square_matrix(a_in)?;
    let scale = a_in.iter().flatten().fold(0.0_f64, |m, x| m.max(x.abs()));
    // Symmetry is required (to rounding); refuse forged input.
    for i in 0..n {
        for j in (i + 1)..n {
            if (a_in[i][j] - a_in[j][i]).abs() > 1e-9 * (1.0 + scale) {
                return None;
            }
        }
    }
    let mut a = a_in.to_vec();
    let mut v = vec![vec![0.0; n]; n];
    for i in 0..n {
        v[i][i] = 1.0;
    }
    for _sweep in 0..100 {
        let off: f64 = (0..n)
            .flat_map(|i| ((i + 1)..n).map(move |j| (i, j)))
            .map(|(i, j)| a[i][j] * a[i][j])
            .sum::<f64>()
            .sqrt();
        if off <= 1e-14 * (1.0 + scale) {
            let vals: Vec<f64> = (0..n).map(|i| a[i][i]).collect();
            if !fin_slice(&vals) {
                return None;
            }
            return Some((vals, v));
        }
        for p in 0..n {
            for q in (p + 1)..n {
                let apq = a[p][q];
                if apq.abs() <= 1e-300 {
                    continue;
                }
                let tau = (a[q][q] - a[p][p]) / (2.0 * apq);
                let t = tau.signum() / (tau.abs() + (1.0 + tau * tau).sqrt());
                let c = 1.0 / (1.0 + t * t).sqrt();
                let s = t * c;
                for k in 0..n {
                    let akp = a[k][p];
                    let akq = a[k][q];
                    a[k][p] = c * akp - s * akq;
                    a[k][q] = s * akp + c * akq;
                }
                for k in 0..n {
                    let apk = a[p][k];
                    let aqk = a[q][k];
                    a[p][k] = c * apk - s * aqk;
                    a[q][k] = s * apk + c * aqk;
                }
                for k in 0..n {
                    let vkp = v[k][p];
                    let vkq = v[k][q];
                    v[k][p] = c * vkp - s * vkq;
                    v[k][q] = s * vkp + c * vkq;
                }
            }
        }
    }
    None
}

// ----------------------------------------------------------------
// Orthogonal polynomials and Gauss quadrature
// ----------------------------------------------------------------

/// Legendre polynomial `P_n(x)` by the three-term recurrence.
/// Exact for the classical values (e.g. `P_2(1/2) = -1/8`);
/// `|x|` may exceed 1, where values grow and overflow is
pub fn legendre_p(n: usize, x: f64) -> Option<f64> {
    if n > MAX_ORTH_POLY_DEGREE || !fin(x) {
        return None;
    }
    if n == 0 {
        return Some(1.0);
    }
    let (mut p0, mut p1) = (1.0, x);
    for k in 2..=n {
        let k = k as f64;
        let p = ((2.0 * k - 1.0) * x * p1 - (k - 1.0) * p0) / k;
        if !fin(p) {
            return None;
        }
        p0 = p1;
        p1 = p;
    }
    fin(p1).then_some(p1)
}

/// `(P_n(x), P_n'(x))` together, using
/// `(1 - x^2) P_n' = n (P_{n-1} - x P_n)` away from `x = ±1`
/// and the endpoint limits `P_n'(1) = n(n+1)/2`,
pub fn legendre_p_and_deriv(n: usize, x: f64) -> Option<(f64, f64)> {
    if n > MAX_ORTH_POLY_DEGREE || !fin(x) {
        return None;
    }
    if n == 0 {
        return Some((1.0, 0.0));
    }
    let nf = n as f64;
    if x == 1.0 {
        return Some((1.0, nf * (nf + 1.0) / 2.0));
    }
    if x == -1.0 {
        let pn = if n % 2 == 0 { 1.0 } else { -1.0 };
        let s = if n % 2 == 0 { -1.0 } else { 1.0 };
        return Some((pn, s * nf * (nf + 1.0) / 2.0));
    }
    // Coupled recurrence for (P_k, P_k'): differentiating
    // k P_k = (2k-1) x P_{k-1} - (k-1) P_{k-2} gives
    // k P_k' = (2k-1)(P_{k-1} + x P_{k-1}') - (k-1) P_{k-2}'.
    // The closed form n(P_{n-1} - x P_n)/(1 - x^2) cancelled
    // in both factors near x = +-1 (P10' at 1-1e-12 read
    // 54.9972 for 55.0, proof20).
    let (mut p0, mut d0) = (1.0, 0.0);
    let (mut p1, mut d1) = (x, 1.0);
    if n == 1 {
        return Some((p1, d1));
    }
    for k in 2..=n {
        let k = k as f64;
        let p = ((2.0 * k - 1.0) * x * p1 - (k - 1.0) * p0) / k;
        let d = ((2.0 * k - 1.0) * (p1 + x * d1) - (k - 1.0) * d0) / k;
        if !fin(p) || !fin(d) {
            return None;
        }
        p0 = p1;
        d0 = d1;
        p1 = p;
        d1 = d;
    }
    (fin(p1) && fin(d1)).then_some((p1, d1))
}

/// Associated Legendre function `P_l^m(x)` including the
/// Condon–Shortley phase `(-1)^m`, for `0 <= m <= l` and
/// `|x| <= 1`. Computed by upward recurrence in `l` from
pub fn associated_legendre(l: usize, m: usize, x: f64) -> Option<f64> {
    if l > MAX_ORTH_POLY_DEGREE || m > l || !fin(x) || x.abs() > 1.0 {
        return None;
    }
    let somx2 = ((1.0 - x) * (1.0 + x)).max(0.0).sqrt();
    let mut pmm = 1.0;
    for i in 1..=m {
        pmm *= -((2 * i - 1) as f64) * somx2;
        if !fin(pmm) {
            return None;
        }
    }
    if l == m {
        return Some(pmm);
    }
    let mut pmmp1 = x * (2 * m + 1) as f64 * pmm;
    if l == m + 1 {
        return fin(pmmp1).then_some(pmmp1);
    }
    for ll in (m + 2)..=l {
        let llf = ll as f64;
        let pll = ((2.0 * llf - 1.0) * x * pmmp1 - (llf + m as f64 - 1.0) * pmm) / (llf - m as f64);
        if !fin(pll) {
            return None;
        }
        pmm = pmmp1;
        pmmp1 = pll;
    }
    fin(pmmp1).then_some(pmmp1)
}

/// Complex spherical harmonic `Y_l^m(theta, phi)` (physics
/// convention, Condon–Shortley phase inside `P_l^m`), with
/// `theta` the polar angle in `[0, pi]` and `phi` the azimuth.
pub fn spherical_harmonic(l: usize, m: i32, theta: f64, phi: f64) -> Option<Complex> {
    if l > 100 || !fin(theta) || !fin(phi) || !(0.0..=std::f64::consts::PI).contains(&theta) {
        return None;
    }
    let am = m.unsigned_abs() as usize;
    if am > l {
        return None;
    }
    // Normalised recurrence: amp = N(l, am) * P_l^am(cos
    // theta) with N the spherical-harmonic normalisation.
    // Forming N and P separately under/overflows at high
    // degree (Y_90^90 came out 0); the normalised values
    // stay O(1) throughout.
    let x = theta.cos();
    // sin(theta) directly: recovering it from cos(theta)
    // lost theta^2 to rounding (Y_1^1 at theta = 1e-8
    // read -0.0). theta in [0, pi] is validated above.
    let somx2 = theta.sin();
    let mut amp = 1.0 / (4.0 * std::f64::consts::PI).sqrt();
    for mm in 1..=am {
        amp *= -somx2 * ((2 * mm + 1) as f64 / (2 * mm) as f64).sqrt();
    }
    if l > am {
        let mf = am as f64;
        let mut prev2 = amp;
        // l = am + 1 step.
        let ll = (am + 1) as f64;
        let mut prev1 = ((4.0 * ll * ll - 1.0) / (ll * ll - mf * mf)).sqrt() * x * prev2;
        if l == am + 1 {
            amp = prev1;
        } else {
            for ll in (am + 2)..=l {
                let llf = ll as f64;
                let a_coef = ((4.0 * llf * llf - 1.0) / (llf * llf - mf * mf)).sqrt();
                let b_coef = (((2.0 * llf + 1.0) / (2.0 * llf - 3.0))
                    * ((llf + mf - 1.0) * (llf - mf - 1.0) / ((llf - mf) * (llf + mf))))
                    .sqrt();
                let cur = a_coef * x * prev1 - b_coef * prev2;
                prev2 = prev1;
                prev1 = cur;
            }
            amp = prev1;
        }
    }
    if !fin(amp) {
        return None;
    }
    let phase = am as f64 * phi;
    if m >= 0 {
        let v = Complex {
            re: amp * phase.cos(),
            im: amp * phase.sin(),
        };
        (fin(v.re) && fin(v.im)).then_some(v)
    } else {
        // Y_l^{-m} = (-1)^m conj(Y_l^m).
        let s = if am % 2 == 0 { 1.0 } else { -1.0 };
        let v = Complex {
            re: s * amp * phase.cos(),
            im: -s * amp * phase.sin(),
        };
        (fin(v.re) && fin(v.im)).then_some(v)
    }
}

/// Physicists' Hermite polynomial `H_n(x)` (weight `e^(-x^2)`,
/// `H_2 = 4x^2 - 2`) by recurrence.
pub fn hermite_physicists(n: usize, x: f64) -> Option<f64> {
    if n > MAX_ORTH_POLY_DEGREE || !fin(x) {
        return None;
    }
    if n == 0 {
        return Some(1.0);
    }
    let (mut h0, mut h1) = (1.0, 2.0 * x);
    for k in 2..=n {
        let h = 2.0 * x * h1 - 2.0 * (k - 1) as f64 * h0;
        if !fin(h) {
            return None;
        }
        h0 = h1;
        h1 = h;
    }
    fin(h1).then_some(h1)
}

/// Probabilists' Hermite polynomial `He_n(x)` (weight
/// `e^(-x^2/2)`, `He_2 = x^2 - 1`, `He_3 = x^3 - 3x`).
pub fn hermite_probabilists(n: usize, x: f64) -> Option<f64> {
    if n > MAX_ORTH_POLY_DEGREE || !fin(x) {
        return None;
    }
    if n == 0 {
        return Some(1.0);
    }
    let (mut h0, mut h1) = (1.0, x);
    for k in 2..=n {
        let h = x * h1 - (k - 1) as f64 * h0;
        if !fin(h) {
            return None;
        }
        h0 = h1;
        h1 = h;
    }
    fin(h1).then_some(h1)
}

/// Generalised Laguerre polynomial `L_n^(alpha)(x)` for
/// `alpha > -1` (weight `x^alpha e^(-x)` on `[0, ∞)`), by
/// recurrence. `alpha = 0` is the ordinary Laguerre family.
pub fn laguerre_generalized(n: usize, alpha: f64, x: f64) -> Option<f64> {
    if n > MAX_ORTH_POLY_DEGREE || !fin(alpha) || !fin(x) || alpha <= -1.0 || alpha > 1e6 {
        return None;
    }
    if n == 0 {
        return Some(1.0);
    }
    let (mut l0, mut l1) = (1.0, 1.0 + alpha - x);
    for k in 2..=n {
        let k = k as f64;
        let l = ((2.0 * k - 1.0 + alpha - x) * l1 - (k - 1.0 + alpha) * l0) / k;
        if !fin(l) {
            return None;
        }
        l0 = l1;
        l1 = l;
    }
    fin(l1).then_some(l1)
}

/// Jacobi polynomial `P_n^(alpha,beta)(x)` for
/// `alpha, beta > -1`, by the standard three-term recurrence.
/// `P_n^(0,0)` is Legendre; `P_1^(a,b)(x) = ((a-b) +
pub fn jacobi_p(n: usize, alpha: f64, beta: f64, x: f64) -> Option<f64> {
    if n > MAX_ORTH_POLY_DEGREE
        || !fin(alpha)
        || !fin(beta)
        || !fin(x)
        || alpha <= -1.0
        || beta <= -1.0
        || alpha > 1e6
        || beta > 1e6
    {
        return None;
    }
    if n == 0 {
        return Some(1.0);
    }
    // Shifted variables u = alpha+1, v = beta+1 (exact by
    // Sterbenz when alpha, beta are near -1, where they are
    // tiny): forming alpha+beta, k+alpha-1 etc. directly
    // rounded the small quantities alpha+1, beta+1 and
    // alpha+beta+2 away (proof20). With s2 = u+v =
    // alpha+beta+2 every recurrence coefficient is a sum of
    // a non-negative integer and u, v or s2.
    let (u, v) = (alpha + 1.0, beta + 1.0);
    let s2 = u + v;
    let mut p0 = 1.0;
    let mut p1 = 0.5 * ((u - v) + s2 * x);
    if n == 1 {
        return fin(p1).then_some(p1);
    }
    for k in 2..=n {
        let k = k as f64;
        let a1 = 2.0 * k * (k - 2.0 + s2) * (2.0 * k - 4.0 + s2);
        let a2 = (2.0 * k - 3.0 + s2) * (u - v) * (s2 - 2.0);
        let a3 = (2.0 * k - 4.0 + s2) * (2.0 * k - 3.0 + s2) * (2.0 * k - 2.0 + s2);
        let a4 = 2.0 * (k - 2.0 + u) * (k - 2.0 + v) * (2.0 * k - 2.0 + s2);
        if a1 == 0.0 {
            return None;
        }
        let p = ((a2 + a3 * x) * p1 - a4 * p0) / a1;
        if !fin(p) {
            return None;
        }
        p0 = p1;
        p1 = p;
    }
    fin(p1).then_some(p1)
}

/// Golub–Welsch: given orthonormal-recurrence diagonal `a`
/// (length `n`), off-diagonal `b` (length `n-1`, `b[k]` couples
/// degrees `k` and `k+1`) and total weight `mu0 = ∫w`, return
fn golub_welsch(a: &[f64], b: &[f64], mu0: f64) -> Option<(Vec<f64>, Vec<f64>)> {
    let n = a.len();
    if n == 0 || n > MAX_GAUSS_ORDER || b.len() != n - 1 || !fin(mu0) || mu0 <= 0.0 {
        return None;
    }
    if !fin_slice(a) || !fin_slice(b) {
        return None;
    }
    let mut j = vec![vec![0.0; n]; n];
    for i in 0..n {
        j[i][i] = a[i];
        if i + 1 < n {
            j[i][i + 1] = b[i];
            j[i + 1][i] = b[i];
        }
    }
    let (vals, vecs) = symmetric_jacobi_eigen(&j)?;
    let mut pairs: Vec<(f64, f64)> = (0..n)
        .map(|k| (vals[k], mu0 * vecs[0][k] * vecs[0][k]))
        .collect();
    if pairs.iter().any(|(x, w)| !fin(*x) || !fin(*w) || *w < 0.0) {
        return None;
    }
    pairs.sort_by(|p, q| p.0.partial_cmp(&q.0).unwrap_or(std::cmp::Ordering::Equal));
    Some((
        pairs.iter().map(|p| p.0).collect(),
        pairs.iter().map(|p| p.1).collect(),
    ))
}

/// Gauss–Legendre rule of order `n` on `[-1, 1]`: exact for
/// polynomials up to degree `2n - 1`, weights sum to 2.
pub fn gauss_legendre(n: usize) -> Option<(Vec<f64>, Vec<f64>)> {
    if n == 0 || n > MAX_GAUSS_ORDER {
        return None;
    }
    let a = vec![0.0; n];
    let b: Vec<f64> = (1..n)
        .map(|k| {
            let k = k as f64;
            k / (4.0 * k * k - 1.0).sqrt()
        })
        .collect();
    golub_welsch(&a, &b, 2.0)
}

/// Gauss–Hermite rule (physicists') of order `n` for
/// `∫ e^(-x^2) f(x) dx`; weights sum to `sqrt(pi)`.
pub fn gauss_hermite(n: usize) -> Option<(Vec<f64>, Vec<f64>)> {
    if n == 0 || n > MAX_GAUSS_ORDER {
        return None;
    }
    let a = vec![0.0; n];
    let b: Vec<f64> = (1..n).map(|k| (k as f64 / 2.0).sqrt()).collect();
    golub_welsch(&a, &b, std::f64::consts::PI.sqrt())
}

/// Gauss–Laguerre rule of order `n` for
/// `∫_0^∞ e^(-x) f(x) dx`; weights sum to 1.
pub fn gauss_laguerre(n: usize) -> Option<(Vec<f64>, Vec<f64>)> {
    gauss_laguerre_generalized(n, 0.0)
}

/// Generalised Gauss–Laguerre rule for
/// `∫_0^∞ x^alpha e^(-x) f(x) dx`, `alpha > -1`; weights sum
/// to `Gamma(alpha + 1)`.
pub fn gauss_laguerre_generalized(n: usize, alpha: f64) -> Option<(Vec<f64>, Vec<f64>)> {
    if n == 0 || n > MAX_GAUSS_ORDER || !fin(alpha) || alpha <= -1.0 || alpha > 1e4 {
        return None;
    }
    let a: Vec<f64> = (0..n).map(|k| 2.0 * k as f64 + alpha + 1.0).collect();
    let b: Vec<f64> = (1..n)
        .map(|k| {
            let k = k as f64;
            (k * (k + alpha)).sqrt()
        })
        .collect();
    let mu0 = ln_gamma_pos(alpha + 1.0)?.exp();
    golub_welsch(&a, &b, mu0)
}

/// Gauss–Jacobi rule of order `n` for
/// `∫_{-1}^1 (1-x)^alpha (1+x)^beta f(x) dx`,
/// `alpha, beta > -1`.
pub fn gauss_jacobi(n: usize, alpha: f64, beta: f64) -> Option<(Vec<f64>, Vec<f64>)> {
    if n == 0
        || n > MAX_GAUSS_ORDER
        || !fin(alpha)
        || !fin(beta)
        || alpha <= -1.0
        || beta <= -1.0
        || alpha > 1e4
        || beta > 1e4
    {
        return None;
    }
    let s = alpha + beta;
    let a: Vec<f64> = (0..n)
        .map(|k| {
            if k == 0 {
                (beta - alpha) / (s + 2.0)
            } else {
                let k = k as f64;
                (beta * beta - alpha * alpha) / ((2.0 * k + s) * (2.0 * k + s + 2.0))
            }
        })
        .collect();
    let b: Vec<f64> = (1..n)
        .map(|k| {
            let k = k as f64;
            let num = 4.0 * k * (k + alpha) * (k + beta) * (k + s);
            let den = (2.0 * k + s).powi(2) * (2.0 * k + s + 1.0) * (2.0 * k + s - 1.0);
            (num / den).sqrt()
        })
        .collect();
    let ln_mu0 =
        (s + 1.0) * std::f64::consts::LN_2 + ln_gamma_pos(alpha + 1.0)? + ln_gamma_pos(beta + 1.0)?
            - ln_gamma_pos(s + 2.0)?;
    golub_welsch(&a, &b, ln_mu0.exp())
}

/// Gauss–Chebyshev rule of the first kind for
/// `∫_{-1}^1 f(x)/sqrt(1-x^2) dx`: nodes `cos((2k-1)π/(2n))`,
/// all weights `π/n` (returned in increasing node order).
pub fn gauss_chebyshev_first(n: usize) -> Option<(Vec<f64>, Vec<f64>)> {
    if n == 0 || n > MAX_GAUSS_ORDER {
        return None;
    }
    let mut nodes: Vec<f64> = (1..=n)
        .map(|k| ((2 * k - 1) as f64 * std::f64::consts::PI / (2.0 * n as f64)).cos())
        .collect();
    nodes.sort_by(|p, q| p.partial_cmp(q).unwrap_or(std::cmp::Ordering::Equal));
    Some((nodes, vec![std::f64::consts::PI / n as f64; n]))
}

/// Gauss–Chebyshev rule of the second kind for
/// `∫_{-1}^1 sqrt(1-x^2) f(x) dx`: nodes `cos(kπ/(n+1))`,
/// weights `(π/(n+1)) sin^2(kπ/(n+1))`, increasing node order.
pub fn gauss_chebyshev_second(n: usize) -> Option<(Vec<f64>, Vec<f64>)> {
    if n == 0 || n > MAX_GAUSS_ORDER {
        return None;
    }
    let mut pairs: Vec<(f64, f64)> = (1..=n)
        .map(|k| {
            let t = k as f64 * std::f64::consts::PI / (n + 1) as f64;
            (
                t.cos(),
                std::f64::consts::PI / (n + 1) as f64 * t.sin().powi(2),
            )
        })
        .collect();
    pairs.sort_by(|p, q| p.0.partial_cmp(&q.0).unwrap_or(std::cmp::Ordering::Equal));
    Some((
        pairs.iter().map(|p| p.0).collect(),
        pairs.iter().map(|p| p.1).collect(),
    ))
}

/// Legendre spectral coefficients `c_k = (2k+1)/2 ∫_{-1}^1
/// f(x) P_k(x) dx` for `k = 0..=degree`, computed with a
/// Gauss–Legendre rule of order `degree + 8` (exact when `f`
pub fn legendre_expansion<F: Fn(f64) -> f64>(f: F, degree: usize) -> Option<Vec<f64>> {
    if degree > MAX_GAUSS_ORDER - 8 {
        return None;
    }
    let (nodes, weights) = gauss_legendre(degree + 8)?;
    let vals: Vec<f64> = nodes.iter().map(|x| f(*x)).collect();
    if !fin_slice(&vals) {
        return None;
    }
    let mut coeffs = Vec::with_capacity(degree + 1);
    for k in 0..=degree {
        let mut sum = 0.0;
        for ((x, w), fx) in nodes.iter().zip(&weights).zip(&vals) {
            sum += w * fx * legendre_p(k, *x)?;
        }
        let c = (2 * k + 1) as f64 / 2.0 * sum;
        if !fin(c) {
            return None;
        }
        coeffs.push(c);
    }
    Some(coeffs)
}

/// Evaluate a Legendre series `Σ c_k P_k(x)` by Clenshaw's
/// recurrence (stable on `[-1, 1]`).
pub fn legendre_series_eval(coeffs: &[f64], x: f64) -> Option<f64> {
    if coeffs.is_empty() || coeffs.len() > MAX_ORTH_POLY_DEGREE + 1 || !fin(x) || !fin_slice(coeffs)
    {
        return None;
    }
    // Prescale coefficients by a power of two: Clenshaw
    // intermediates overflowed under cancellation
    // ([1.7e308, -1.7e308, 1.7e308] at x = 1 sums to
    // 1.7e308, but 1.5*1.7e308 = inf refused it).
    let scale = coeffs.iter().fold(0.0f64, |m, c| m.max(c.abs()));
    if scale == 0.0 {
        return Some(0.0);
    }
    let e = scale.log2().floor() as i32;
    let scaled: Vec<f64> = coeffs
        .iter()
        .map(|c| {
            crate::numeric::ScaledFloat::from_f64(*c)
                .shifted(-(e as i64))
                .to_f64()
        })
        .collect::<Option<Vec<f64>>>()?;
    let n = scaled.len() - 1;
    let (mut b1, mut b2) = (0.0, 0.0);
    for k in (1..=n).rev() {
        let kf = k as f64;
        let b = (2.0 * kf + 1.0) / (kf + 1.0) * x * b1 - (kf + 1.0) / (kf + 2.0) * b2 + scaled[k];
        if !fin(b) {
            return None;
        }
        b2 = b1;
        b1 = b;
    }
    let v = scaled[0] + x * b1 - 0.5 * b2;
    if !fin(v) {
        return None;
    }
    crate::numeric::ScaledFloat::from_f64(v)
        .shifted(e as i64)
        .to_f64()
}

// ----------------------------------------------------------------
// Krylov methods and nonsymmetric eigenvalues
// ----------------------------------------------------------------

/// Result of an Arnoldi run: orthonormal basis `v` (each entry
/// a length-`n` vector), the `(m+1) x m` upper-Hessenberg
/// `h` with `A V_m = V_{m+1} H` (or `A V_m = V_m H_m` on happy
#[derive(Clone, Debug, PartialEq)]
pub struct ArnoldiResult {
    pub v: Vec<Vec<f64>>,
    pub h: Vec<Vec<f64>>,
    pub breakdown: bool,
}

/// Arnoldi iteration with twice-is-enough modified
/// Gram–Schmidt reorthogonalisation. `steps` is capped by the
/// matrix dimension; a zero starting vector is refused.
pub fn arnoldi(a: &[Vec<f64>], b: &[f64], steps: usize) -> Option<ArnoldiResult> {
    let n = square_matrix(a)?;
    if b.len() != n || !fin_slice(b) || steps == 0 || steps > MAX_KRYLOV_STEPS.min(n) {
        return None;
    }
    let bn = norm(b);
    if bn == 0.0 || !fin(bn) {
        return None;
    }
    let mut v: Vec<Vec<f64>> = vec![b.iter().map(|x| x / bn).collect()];
    let mut h = vec![vec![0.0; steps]; steps + 1];
    let mut done = 0usize;
    let mut breakdown = false;
    for j in 0..steps {
        let mut w = mat_vec(a, &v[j]);
        for _pass in 0..2 {
            for i in 0..=j {
                let hij = dot(&v[i], &w);
                if _pass == 0 {
                    h[i][j] = hij;
                } else {
                    h[i][j] += hij;
                }
                for k in 0..n {
                    w[k] -= hij * v[i][k];
                }
            }
        }
        let wn = norm(&w);
        if !fin(wn) || h.iter().any(|row| !fin_slice(row)) {
            return None;
        }
        done = j + 1;
        if wn <= 1e-13 * norm(&mat_vec(a, &v[j])) {
            // Invariant subspace. Breakdown even on the
            // final requested step when the subspace is
            // proper (done < n): no new basis vector
            // exists, so reporting completion left h with
            // more rows than the basis has vectors. When
            // done == n the whole space is spanned and
            // this is ordinary completion.
            breakdown = done < n;
            break;
        }
        h[j + 1][j] = wn;
        if wn > 0.0 {
            v.push(w.iter().map(|x| x / wn).collect());
        }
    }
    let rows = if breakdown { done } else { done + 1 };
    h.truncate(rows);
    for row in h.iter_mut() {
        row.truncate(done);
    }
    Some(ArnoldiResult { v, h, breakdown })
}

/// Result of a Lanczos run on a symmetric matrix: orthonormal
/// `v`, tridiagonal diagonal `alpha` and off-diagonal `beta`
/// (`beta[j]` couples steps `j` and `j+1`; length is the
#[derive(Clone, Debug, PartialEq)]
pub struct LanczosResult {
    pub v: Vec<Vec<f64>>,
    pub alpha: Vec<f64>,
    pub beta: Vec<f64>,
    pub breakdown: bool,
}

/// Lanczos iteration (full reorthogonalisation, so the basis
/// stays orthonormal to rounding even for clustered spectra).
/// The matrix must be symmetric to rounding.
pub fn lanczos(a: &[Vec<f64>], b: &[f64], steps: usize) -> Option<LanczosResult> {
    let n = square_matrix(a)?;
    if b.len() != n || !fin_slice(b) || steps == 0 || steps > MAX_KRYLOV_STEPS.min(n) {
        return None;
    }
    let scale = a.iter().flatten().fold(0.0_f64, |m, x| m.max(x.abs()));
    for i in 0..n {
        for j in (i + 1)..n {
            if (a[i][j] - a[j][i]).abs() > 1e-9 * scale {
                return None;
            }
        }
    }
    let bn = norm(b);
    if bn == 0.0 || !fin(bn) {
        return None;
    }
    let mut v: Vec<Vec<f64>> = vec![b.iter().map(|x| x / bn).collect()];
    let mut alpha = Vec::new();
    let mut beta = Vec::new();
    let mut breakdown = false;
    for j in 0..steps {
        let mut w = mat_vec(a, &v[j]);
        let aj = dot(&v[j], &w);
        alpha.push(aj);
        for k in 0..n {
            w[k] -= aj * v[j][k];
            if j > 0 {
                w[k] -= beta[j - 1] * v[j - 1][k];
            }
        }
        // Full reorthogonalisation against every basis vector.
        for i in 0..=j {
            let c = dot(&v[i], &w);
            for k in 0..n {
                w[k] -= c * v[i][k];
            }
        }
        let wn = norm(&w);
        if !fin(wn) || !fin(aj) {
            return None;
        }
        if wn <= 1e-13 * scale || j + 1 == steps {
            breakdown = wn <= 1e-13 * scale;
            if !breakdown {
                beta.push(wn);
            }
            break;
        }
        beta.push(wn);
        v.push(w.iter().map(|x| x / wn).collect());
    }
    Some(LanczosResult {
        v,
        alpha,
        beta,
        breakdown,
    })
}

/// Ritz values of a Lanczos run: eigenvalues of its tridiagonal
/// matrix, sorted ascending. With `steps = n` these are the
/// eigenvalues of `A` itself.
pub fn lanczos_ritz_values(result: &LanczosResult) -> Option<Vec<f64>> {
    let m = result.alpha.len();
    if m == 0 || m > MAX_KRYLOV_DIM || !fin_slice(&result.alpha) || !fin_slice(&result.beta) {
        return None;
    }
    if result.beta.len() != m && result.beta.len() + 1 != m {
        return None;
    }
    let mut t = vec![vec![0.0; m]; m];
    for i in 0..m {
        t[i][i] = result.alpha[i];
        if i + 1 < m {
            let b = *result.beta.get(i)?;
            t[i][i + 1] = b;
            t[i + 1][i] = b;
        }
    }
    let (mut vals, _) = symmetric_jacobi_eigen(&t)?;
    vals.sort_by(|p, q| p.partial_cmp(q).unwrap_or(std::cmp::Ordering::Equal));
    Some(vals)
}

/// Householder reduction to upper Hessenberg form: returns
/// `(h, q)` with `q` orthogonal and `A = q h q^T`.
pub fn hessenberg_reduction(a: &[Vec<f64>]) -> Option<(Vec<Vec<f64>>, Vec<Vec<f64>>)> {
    let n = square_matrix(a)?;
    let mut h = a.to_vec();
    let mut q = vec![vec![0.0; n]; n];
    for i in 0..n {
        q[i][i] = 1.0;
    }
    for k in 0..n.saturating_sub(2) {
        // Reflector for column k below the diagonal.
        let mut x: Vec<f64> = (k + 1..n).map(|i| h[i][k]).collect();
        let xn = norm(&x);
        if xn == 0.0 {
            continue;
        }
        let alpha = if x[0] >= 0.0 { -xn } else { xn };
        x[0] -= alpha;
        let vn = norm(&x);
        if vn == 0.0 || !fin(vn) {
            return None;
        }
        let u: Vec<f64> = x.iter().map(|t| t / vn).collect();
        let m = n - k - 1;
        // h <- P h (rows k+1..), all columns from k on.
        for j in k..n {
            let d: f64 = (0..m).map(|i| u[i] * h[k + 1 + i][j]).sum();
            for i in 0..m {
                h[k + 1 + i][j] -= 2.0 * u[i] * d;
            }
        }
        // h <- h P (columns k+1..), all rows.
        for i in 0..n {
            let d: f64 = (0..m).map(|j| h[i][k + 1 + j] * u[j]).sum();
            for j in 0..m {
                h[i][k + 1 + j] -= 2.0 * d * u[j];
            }
        }
        // q <- q P.
        for i in 0..n {
            let d: f64 = (0..m).map(|j| q[i][k + 1 + j] * u[j]).sum();
            for j in 0..m {
                q[i][k + 1 + j] -= 2.0 * d * u[j];
            }
        }
        // Clean exact zeros below the subdiagonal.
        for i in (k + 2)..n {
            h[i][k] = 0.0;
        }
        h[k + 1][k] = alpha;
    }
    if h.iter().any(|row| !fin_slice(row)) || q.iter().any(|row| !fin_slice(row)) {
        return None;
    }
    Some((h, q))
}

/// Outcome of a GMRES solve.
#[derive(Clone, Debug, PartialEq)]
pub struct GmresResult {
    pub x: Vec<f64>,
    pub residual_norm: f64,
    pub iterations: usize,
    pub converged: bool,
}

/// Restarted GMRES(`restart`) for `A x = b` from `x0`, with
/// Givens-rotation least squares at every inner step.
/// Convergence is `||b - A x|| <= tol * ||b||` (absolute when
pub fn gmres(
    a: &[Vec<f64>],
    b: &[f64],
    x0: &[f64],
    restart: usize,
    tol: f64,
    max_iterations: usize,
) -> Option<GmresResult> {
    let n = square_matrix(a)?;
    if b.len() != n
        || x0.len() != n
        || !fin_slice(b)
        || !fin_slice(x0)
        || restart == 0
        || restart > MAX_KRYLOV_STEPS.min(n)
        || !fin(tol)
        || tol <= 0.0
        || max_iterations == 0
        || max_iterations > MAX_GMRES_ITERATIONS
    {
        return None;
    }
    let bn = norm(b);
    let target = if bn > 0.0 { tol * bn } else { tol };
    let mut x = x0.to_vec();
    let mut total = 0usize;
    loop {
        let ax = mat_vec(a, &x);
        let r: Vec<f64> = b.iter().zip(&ax).map(|(bi, axi)| bi - axi).collect();
        let rn = norm(&r);
        if !fin(rn) {
            return None;
        }
        if rn <= target {
            return Some(GmresResult {
                x,
                residual_norm: rn,
                iterations: total,
                converged: true,
            });
        }
        if total >= max_iterations {
            return Some(GmresResult {
                x,
                residual_norm: rn,
                iterations: total,
                converged: false,
            });
        }
        let m = restart.min(max_iterations - total);
        let arn = arnoldi(a, &r, m)?;
        let steps = arn.h[0].len();
        // Least squares min || beta e1 - H y || by Givens QR of H.
        let mut h = arn.h.clone();
        let mut g = vec![0.0; h.len()];
        g[0] = rn;
        for j in 0..steps {
            if j + 1 < h.len() && h[j + 1][j] != 0.0 {
                let rho = (h[j][j] * h[j][j] + h[j + 1][j] * h[j + 1][j]).sqrt();
                if rho == 0.0 || !fin(rho) {
                    return None;
                }
                let (c, s) = (h[j][j] / rho, h[j + 1][j] / rho);
                for k in j..steps {
                    let (top, bot) = (h[j][k], h[j + 1][k]);
                    h[j][k] = c * top + s * bot;
                    h[j + 1][k] = -s * top + c * bot;
                }
                let (top, bot) = (g[j], g[j + 1]);
                g[j] = c * top + s * bot;
                g[j + 1] = -s * top + c * bot;
            }
        }
        // Back substitution; a zero pivot means the Krylov space
        // is invariant and the residual cannot be reduced here.
        let mut y = vec![0.0; steps];
        for j in (0..steps).rev() {
            // Exact zero pivot only: an absolute 1e-300
            // threshold refused tiny-scale systems whose
            // pivot is legitimately 1e-310.
            if h[j][j] == 0.0 {
                return Some(GmresResult {
                    x,
                    residual_norm: rn,
                    iterations: total,
                    converged: false,
                });
            }
            let s: f64 = (j + 1..steps).map(|k| h[j][k] * y[k]).sum();
            y[j] = (g[j] - s) / h[j][j];
        }
        if !fin_slice(&y) {
            return None;
        }
        for j in 0..steps {
            for i in 0..n {
                x[i] += y[j] * arn.v[j][i];
            }
        }
        total += steps;
        if arn.breakdown {
            // Invariant subspace reached; one more residual check
            // at the top of the loop decides convergence, then
            // further restarts cannot help.
            let ax = mat_vec(a, &x);
            let r: Vec<f64> = b.iter().zip(&ax).map(|(bi, axi)| bi - axi).collect();
            let rn = norm(&r);
            return Some(GmresResult {
                x,
                residual_norm: rn,
                iterations: total,
                converged: rn <= target,
            });
        }
    }
}

type Cx = (f64, f64);

fn cx_add(p: Cx, q: Cx) -> Cx {
    (p.0 + q.0, p.1 + q.1)
}
fn cx_sub(p: Cx, q: Cx) -> Cx {
    (p.0 - q.0, p.1 - q.1)
}
fn cx_mul(p: Cx, q: Cx) -> Cx {
    (p.0 * q.0 - p.1 * q.1, p.0 * q.1 + p.1 * q.0)
}
fn cx_conj(p: Cx) -> Cx {
    (p.0, -p.1)
}
fn cx_abs(p: Cx) -> f64 {
    p.0.hypot(p.1)
}
fn cx_sqrt(p: Cx) -> Cx {
    let r = cx_abs(p);
    if r == 0.0 {
        return (0.0, 0.0);
    }
    let u = ((r + p.0) / 2.0).sqrt();
    let v = ((r - p.0) / 2.0).sqrt() * if p.1 < 0.0 { -1.0 } else { 1.0 };
    (u, v)
}

/// Eigenvalues of a general real matrix by Hessenberg reduction
/// followed by complex single-shift QR iteration (Wilkinson
/// shift from the trailing 2x2 block, Givens rotations,
pub fn nonsymmetric_eigenvalues(a: &[Vec<f64>]) -> Option<Vec<Complex>> {
    let n = square_matrix(a)?;
    // Prescale by a power of two at extreme entry scale:
    // det/disc products underflowed at 1e-300 (shift read
    // 0, QR never deflated) and overflow at 1e300.
    // Eigenvalues scale linearly with the matrix.
    let entry_scale = a.iter().flatten().fold(0.0_f64, |s, x| s.max(x.abs()));
    if entry_scale > 0.0 && !(1e-100..=1e100).contains(&entry_scale) {
        let e = entry_scale.log2().floor() as i64;
        let scaled: Vec<Vec<f64>> = a
            .iter()
            .map(|row| {
                row.iter()
                    .map(|x| {
                        crate::numeric::ScaledFloat::from_f64(*x)
                            .shifted(-e)
                            .to_f64()
                    })
                    .collect::<Option<Vec<f64>>>()
            })
            .collect::<Option<Vec<Vec<f64>>>>()?;
        let vals = nonsymmetric_eigenvalues(&scaled)?;
        return vals
            .iter()
            .map(|z| {
                Some(Complex {
                    re: crate::numeric::ScaledFloat::from_f64(z.re)
                        .shifted(e)
                        .to_f64()?,
                    im: crate::numeric::ScaledFloat::from_f64(z.im)
                        .shifted(e)
                        .to_f64()?,
                })
            })
            .collect();
    }
    let (h, _) = hessenberg_reduction(a)?;
    let mut m: Vec<Vec<Cx>> = h
        .iter()
        .map(|row| row.iter().map(|x| (*x, 0.0)).collect())
        .collect();
    let scale = a.iter().flatten().fold(0.0_f64, |s, x| s.max(x.abs()));
    // No absolute floor: 1e-13 * (1 + scale) deflated a
    // +/-1e-300 spectrum to [0, 0].
    let eps = 1e-13 * scale;
    let mut active = n;
    let mut budget = 200 * n + 200;
    while active > 1 {
        // Deflate any negligible subdiagonal in the active block.
        let mut split = None;
        for i in 1..active {
            if cx_abs(m[i][i - 1]) <= eps {
                m[i][i - 1] = (0.0, 0.0);
                if i == active - 1 {
                    split = Some(i);
                }
            }
        }
        if let Some(i) = split {
            active = i;
            continue;
        }
        if budget == 0 {
            return None;
        }
        budget -= 1;
        // Start of the unreduced trailing block.
        let mut lo = active - 1;
        while lo > 0 && cx_abs(m[lo][lo - 1]) > eps {
            lo -= 1;
        }
        if active - lo == 1 {
            active -= 1;
            continue;
        }
        // Wilkinson shift: eigenvalue of trailing 2x2 nearest m[n-1][n-1].
        let (p, q, r, s) = (
            m[active - 2][active - 2],
            m[active - 2][active - 1],
            m[active - 1][active - 2],
            m[active - 1][active - 1],
        );
        let tr = cx_add(p, s);
        let det = cx_sub(cx_mul(p, s), cx_mul(q, r));
        let disc = cx_sqrt(cx_sub(cx_mul(tr, tr), (4.0 * det.0, 4.0 * det.1)));
        let e1 = ((tr.0 + disc.0) / 2.0, (tr.1 + disc.1) / 2.0);
        let e2 = ((tr.0 - disc.0) / 2.0, (tr.1 - disc.1) / 2.0);
        let shift = if cx_abs(cx_sub(e1, s)) <= cx_abs(cx_sub(e2, s)) {
            e1
        } else {
            e2
        };
        // One shifted QR step on rows/cols lo..active:
        // factor (M - shift I) = QR by Givens, then M = RQ + shift I.
        for i in lo..active {
            m[i][i] = cx_sub(m[i][i], shift);
        }
        let mut rotations: Vec<(Cx, Cx)> = Vec::new();
        for j in lo..active - 1 {
            let (x, y) = (m[j][j], m[j + 1][j]);
            // hypot: squared magnitudes underflowed at
            // 1e-300 scale, stalling QR to budget refusal.
            let rho = cx_abs(x).hypot(cx_abs(y));
            if rho == 0.0 {
                rotations.push(((1.0, 0.0), (0.0, 0.0)));
                continue;
            }
            // Unitary G with G [x; y] = [rho'; 0]: rows are
            // conj([x, y])/rho and [-y, x]/rho up to phase; use
            // c = conj(x)/rho, s = conj(y)/rho and apply
            // [c, s; -conj(s), conj(c)].
            let c = (x.0 / rho, -x.1 / rho);
            let s2 = (y.0 / rho, -y.1 / rho);
            rotations.push((c, s2));
            for k in j..n {
                let (top, bot) = (m[j][k], m[j + 1][k]);
                m[j][k] = cx_add(cx_mul(c, top), cx_mul(s2, bot));
                m[j + 1][k] = cx_add(cx_mul((-s2.0, s2.1), top), cx_mul(cx_conj(c), bot));
            }
        }
        // Multiply by Q^H on the right (columns), full height so
        // the similarity transform stays exact.
        for (idx, (c, s2)) in rotations.iter().enumerate() {
            let j = lo + idx;
            for i in 0..n {
                let (left, right) = (m[i][j], m[i][j + 1]);
                m[i][j] = cx_add(cx_mul(cx_conj(*c), left), cx_mul(cx_conj(*s2), right));
                m[i][j + 1] = cx_add(cx_mul((-s2.0, -s2.1), left), cx_mul(*c, right));
            }
        }
        for i in lo..active {
            m[i][i] = cx_add(m[i][i], shift);
        }
        if m.iter().flatten().any(|z| !fin(z.0) || !fin(z.1)) {
            return None;
        }
    }
    let mut vals: Vec<Complex> = (0..n)
        .map(|i| Complex {
            re: m[i][i].0,
            im: m[i][i].1,
        })
        .collect();
    if vals.iter().any(|z| !fin(z.re) || !fin(z.im)) {
        return None;
    }
    vals.sort_by(|p, q| {
        p.re.partial_cmp(&q.re)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(p.im.partial_cmp(&q.im).unwrap_or(std::cmp::Ordering::Equal))
    });
    Some(vals)
}

// ----------------------------------------------------------------
// Stable matching, voting, apportionment
// ----------------------------------------------------------------

/// Validate that every row is a permutation of `0..width`.
fn validate_preferences(prefs: &[Vec<usize>], width: usize) -> Option<()> {
    if prefs.len() > MAX_MATCHING_SIZE || width > MAX_MATCHING_SIZE {
        return None;
    }
    for row in prefs {
        if row.len() != width {
            return None;
        }
        let mut seen = vec![false; width];
        for &x in row {
            if x >= width || seen[x] {
                return None;
            }
            seen[x] = true;
        }
    }
    Some(())
}

/// Rank tables: `rank[i][j]` = position of `j` in `i`'s list.
fn rank_table(prefs: &[Vec<usize>], width: usize) -> Vec<Vec<usize>> {
    prefs
        .iter()
        .map(|row| {
            let mut r = vec![0usize; width];
            for (pos, &x) in row.iter().enumerate() {
                r[x] = pos;
            }
            r
        })
        .collect()
}

/// Gale–Shapley deferred acceptance: proposers propose down
/// their lists, receivers hold the best offer so far. Returns
/// `matching[p] = receiver` — the proposer-optimal stable
pub fn gale_shapley(
    proposer_prefs: &[Vec<usize>],
    receiver_prefs: &[Vec<usize>],
) -> Option<Vec<usize>> {
    let n = proposer_prefs.len();
    if n == 0 || receiver_prefs.len() != n {
        return None;
    }
    validate_preferences(proposer_prefs, n)?;
    validate_preferences(receiver_prefs, n)?;
    let receiver_rank = rank_table(receiver_prefs, n);
    let mut next_proposal = vec![0usize; n];
    let mut held_by: Vec<Option<usize>> = vec![None; n]; // receiver -> proposer
    let mut free: VecDeque<usize> = (0..n).collect();
    let mut proposals = 0usize;
    while let Some(p) = free.pop_front() {
        if next_proposal[p] >= n {
            return None; // unreachable for complete lists
        }
        proposals += 1;
        if proposals > n * n {
            return None;
        }
        let r = proposer_prefs[p][next_proposal[p]];
        next_proposal[p] += 1;
        match held_by[r] {
            None => held_by[r] = Some(p),
            Some(q) => {
                if receiver_rank[r][p] < receiver_rank[r][q] {
                    held_by[r] = Some(p);
                    free.push_back(q);
                } else {
                    free.push_back(p);
                }
            }
        }
    }
    let mut matching = vec![usize::MAX; n];
    for (r, p) in held_by.iter().enumerate() {
        matching[(*p)?] = r;
    }
    if matching.iter().any(|&r| r == usize::MAX) {
        return None;
    }
    Some(matching)
}

/// All blocking pairs `(proposer, receiver)` for a proposed
/// matching: pairs who both prefer each other to their
/// assigned partners. Empty iff the matching is stable.
pub fn blocking_pairs(
    proposer_prefs: &[Vec<usize>],
    receiver_prefs: &[Vec<usize>],
    matching: &[usize],
) -> Option<Vec<(usize, usize)>> {
    let n = proposer_prefs.len();
    if n == 0 || receiver_prefs.len() != n || matching.len() != n {
        return None;
    }
    validate_preferences(proposer_prefs, n)?;
    validate_preferences(receiver_prefs, n)?;
    validate_preferences(&[matching.to_vec()], n)?;
    let p_rank = rank_table(proposer_prefs, n);
    let r_rank = rank_table(receiver_prefs, n);
    let mut partner_of_receiver = vec![0usize; n];
    for (p, &r) in matching.iter().enumerate() {
        partner_of_receiver[r] = p;
    }
    let mut out = Vec::new();
    for p in 0..n {
        for r in 0..n {
            if matching[p] != r
                && p_rank[p][r] < p_rank[p][matching[p]]
                && r_rank[r][p] < r_rank[r][partner_of_receiver[r]]
            {
                out.push((p, r));
            }
        }
    }
    Some(out)
}

/// Hospital–residents (many-to-one deferred acceptance):
/// residents propose, each hospital holds up to `capacities[h]`
/// best offers and rejects the rest. Residents rank all
pub fn hospital_residents(
    resident_prefs: &[Vec<usize>],
    hospital_prefs: &[Vec<usize>],
    capacities: &[usize],
) -> Option<Vec<Option<usize>>> {
    let (nr, nh) = (resident_prefs.len(), hospital_prefs.len());
    if nr == 0 || nh == 0 || capacities.len() != nh {
        return None;
    }
    if capacities.iter().any(|&c| c > MAX_MATCHING_SIZE) {
        return None;
    }
    validate_preferences(resident_prefs, nh)?;
    validate_preferences(hospital_prefs, nr)?;
    // Each proposal scans the hospital's held list to find
    // the worst resident: proposals x held worst case.
    let max_held = capacities.iter().copied().max().unwrap_or(0).min(nr);
    if nr as u128 * nh as u128 * max_held.max(1) as u128 > MAX_VOTING_WORK {
        return None;
    }
    let h_rank = rank_table(hospital_prefs, nr);
    let mut next_proposal = vec![0usize; nr];
    let mut held: Vec<Vec<usize>> = vec![Vec::new(); nh];
    let mut free: VecDeque<usize> = (0..nr).collect();
    let mut proposals = 0usize;
    while let Some(r) = free.pop_front() {
        if next_proposal[r] >= nh {
            continue; // exhausted list: stays unmatched
        }
        proposals += 1;
        if proposals > nr * nh {
            return None;
        }
        let h = resident_prefs[r][next_proposal[r]];
        next_proposal[r] += 1;
        if capacities[h] == 0 {
            free.push_back(r);
            continue;
        }
        held[h].push(r);
        if held[h].len() > capacities[h] {
            // Reject the worst-ranked held resident.
            let worst_pos = (0..held[h].len())
                .max_by_key(|&i| h_rank[h][held[h][i]])
                .unwrap_or(0);
            let rejected = held[h].swap_remove(worst_pos);
            free.push_back(rejected);
        }
    }
    let mut assignment = vec![None; nr];
    for (h, residents) in held.iter().enumerate() {
        for &r in residents {
            assignment[r] = Some(h);
        }
    }
    Some(assignment)
}

/// Validate ballots: each a permutation of `0..candidates`.
fn validate_ballots(ballots: &[Vec<usize>], candidates: usize) -> Option<()> {
    if ballots.is_empty() || candidates == 0 || candidates > MAX_MATCHING_SIZE {
        return None;
    }
    validate_preferences(ballots, candidates)
}

/// Borda scores: a ballot awards `candidates-1-pos` points to
/// the candidate at position `pos`.
pub fn borda_scores(ballots: &[Vec<usize>], candidates: usize) -> Option<Vec<u64>> {
    validate_ballots(ballots, candidates)?;
    let mut scores = vec![0u64; candidates];
    for ballot in ballots {
        for (pos, &c) in ballot.iter().enumerate() {
            scores[c] += (candidates - 1 - pos) as u64;
        }
    }
    Some(scores)
}

/// Pairwise matrix `wins[i][j]` = number of ballots ranking
/// `i` above `j`.
pub fn pairwise_wins(ballots: &[Vec<usize>], candidates: usize) -> Option<Vec<Vec<u64>>> {
    validate_ballots(ballots, candidates)?;
    // ballots x candidates^2 inner comparisons: 512x512 at
    // the caps is 1.3e8, past the combined work budget.
    if ballots.len() as u128 * (candidates as u128).pow(2) > MAX_VOTING_WORK {
        return None;
    }
    let ranks = rank_table(ballots, candidates);
    let mut wins = vec![vec![0u64; candidates]; candidates];
    for rank in &ranks {
        for i in 0..candidates {
            for j in 0..candidates {
                if rank[i] < rank[j] {
                    wins[i][j] += 1;
                }
            }
        }
    }
    Some(wins)
}

/// Condorcet winner: the candidate beating every other head
/// to head, if one exists.
pub fn condorcet_winner(ballots: &[Vec<usize>], candidates: usize) -> Option<Option<usize>> {
    let wins = pairwise_wins(ballots, candidates)?;
    for i in 0..candidates {
        if (0..candidates).all(|j| i == j || wins[i][j] > wins[j][i]) {
            return Some(Some(i));
        }
    }
    Some(None)
}

/// Schulze (beatpath) ranking, best first: strongest-path
/// strengths by widest-path Floyd–Warshall over pairwise
/// margins; ties broken by candidate index for determinism.
pub fn schulze_ranking(ballots: &[Vec<usize>], candidates: usize) -> Option<Vec<usize>> {
    // Floyd-Warshall is candidates^3 even for one ballot.
    if (candidates as u128).pow(3) > MAX_VOTING_WORK {
        return None;
    }
    let wins = pairwise_wins(ballots, candidates)?;
    let mut p = vec![vec![0i64; candidates]; candidates];
    for i in 0..candidates {
        for j in 0..candidates {
            if i != j && wins[i][j] > wins[j][i] {
                p[i][j] = (wins[i][j] - wins[j][i]) as i64;
            }
        }
    }
    for k in 0..candidates {
        for i in 0..candidates {
            for j in 0..candidates {
                let via = p[i][k].min(p[k][j]);
                if via > p[i][j] {
                    p[i][j] = via;
                }
            }
        }
    }
    let mut ranking: Vec<usize> = (0..candidates).collect();
    ranking.sort_by(|&i, &j| {
        let i_beats = (0..candidates).filter(|&k| p[i][k] > p[k][i]).count();
        let j_beats = (0..candidates).filter(|&k| p[j][k] > p[k][j]).count();
        j_beats.cmp(&i_beats).then(i.cmp(&j))
    });
    Some(ranking)
}

/// Instant-runoff (alternative vote): repeatedly eliminate
/// the candidate with fewest first preferences among those
/// still standing (ties: highest index eliminated first,
pub fn instant_runoff(ballots: &[Vec<usize>], candidates: usize) -> Option<(usize, Vec<usize>)> {
    validate_ballots(ballots, candidates)?;
    // Each round rescans every ballot for its first standing
    // candidate: rounds x ballots x candidates worst case.
    if candidates as u128 * ballots.len() as u128 * candidates as u128 > MAX_VOTING_WORK {
        return None;
    }
    let mut alive = vec![true; candidates];
    let mut eliminated = Vec::new();
    loop {
        let standing: Vec<usize> = (0..candidates).filter(|&c| alive[c]).collect();
        if standing.len() == 1 {
            return Some((standing[0], eliminated));
        }
        let mut counts = vec![0u64; candidates];
        for ballot in ballots {
            if let Some(&c) = ballot.iter().find(|&&c| alive[c]) {
                counts[c] += 1;
            }
        }
        // Majority winner stops the count.
        if let Some(&winner) = standing
            .iter()
            .find(|&&c| counts[c] * 2 > ballots.len() as u64)
        {
            return Some((winner, eliminated));
        }
        // Fewest votes; tie -> highest index.
        let loser = *standing
            .iter()
            .min_by(|&&i, &&j| counts[i].cmp(&counts[j]).then(j.cmp(&i)))?;
        alive[loser] = false;
        eliminated.push(loser);
    }
}

/// Exact Kemeny ranking (minimises total pairwise disagreement
/// with the ballots) by permutation search, capped at
/// [`MAX_KEMENY_CANDIDATES`] candidates. Ties broken by the
pub fn kemeny_ranking(ballots: &[Vec<usize>], candidates: usize) -> Option<(Vec<usize>, u64)> {
    if candidates > MAX_KEMENY_CANDIDATES {
        return None;
    }
    let wins = pairwise_wins(ballots, candidates)?;
    let mut perm: Vec<usize> = (0..candidates).collect();
    let mut best: Option<(Vec<usize>, u64)> = None;
    loop {
        // Disagreement: ballots preferring the later candidate.
        let mut cost = 0u64;
        for i in 0..candidates {
            for j in (i + 1)..candidates {
                cost += wins[perm[j]][perm[i]];
            }
        }
        if best.as_ref().map(|(_, c)| cost < *c).unwrap_or(true) {
            best = Some((perm.clone(), cost));
        }
        if !next_permutation(&mut perm) {
            break;
        }
    }
    best
}

fn next_permutation(p: &mut [usize]) -> bool {
    if p.len() < 2 {
        return false;
    }
    let mut i = p.len() - 2;
    loop {
        if p[i] < p[i + 1] {
            let mut j = p.len() - 1;
            while p[j] <= p[i] {
                j -= 1;
            }
            p.swap(i, j);
            p[i + 1..].reverse();
            return true;
        }
        if i == 0 {
            return false;
        }
        i -= 1;
    }
}

/// Divisor apportionment rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApportionmentMethod {
    /// Jefferson / D'Hondt: round quotients down.
    Jefferson,
    /// Webster / Sainte-Laguë: round quotients to nearest.
    Webster,
    /// Huntington–Hill: geometric-mean rounding; every party
    /// with votes gets at least one seat when seats allow.
    HuntingtonHill,
    /// Adams: round quotients up (small parties favoured).
    Adams,
    /// Hamilton / largest remainder (quota method).
    Hamilton,
}

/// Apportion `seats` among parties with the given vote counts
/// (non-negative, at least one positive). Divisor methods are
/// computed by exact priority queues: the next seat goes to
pub fn apportion(votes: &[u64], seats: usize, method: ApportionmentMethod) -> Option<Vec<usize>> {
    let parties = votes.len();
    if parties == 0 || parties > MAX_MATCHING_SIZE || seats > 100_000 {
        return None;
    }
    let total: u128 = votes.iter().map(|&v| v as u128).sum();
    if total == 0 {
        return None;
    }
    if seats == 0 {
        return Some(vec![0; parties]);
    }
    if method == ApportionmentMethod::Hamilton {
        // quota = total/seats; floor shares and remainders exact.
        let mut alloc = vec![0usize; parties];
        let mut remainders: Vec<(u128, usize)> = Vec::new();
        let mut used = 0usize;
        for (i, &v) in votes.iter().enumerate() {
            let num = v as u128 * seats as u128;
            alloc[i] = (num / total) as usize;
            used += alloc[i];
            remainders.push((num % total, i));
        }
        remainders.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        for &(_, i) in remainders.iter().take(seats - used) {
            alloc[i] += 1;
        }
        return Some(alloc);
    }
    // Exact priority comparison for the next seat. f64
    // priorities merge distinct vote counts past 2^53 and
    // make every Adams/Huntington-Hill first seat an
    // infinite tie broken by index instead of votes.
    // Returns Greater when party i should take the seat
    // before party j.
    fn cmp_priority(
        method: ApportionmentMethod,
        vi: u64,
        si: usize,
        vj: u64,
        sj: usize,
    ) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match (vi == 0, vj == 0) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {}
        }
        let infinite = |s: usize| {
            s == 0
                && matches!(
                    method,
                    ApportionmentMethod::Adams | ApportionmentMethod::HuntingtonHill
                )
        };
        match (infinite(si), infinite(sj)) {
            (true, true) => return vi.cmp(&vj),
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (false, false) => {}
        }
        match method {
            ApportionmentMethod::Jefferson => {
                (vi as u128 * (sj + 1) as u128).cmp(&(vj as u128 * (si + 1) as u128))
            }
            ApportionmentMethod::Webster => {
                (vi as u128 * (2 * sj + 1) as u128).cmp(&(vj as u128 * (2 * si + 1) as u128))
            }
            ApportionmentMethod::Adams => (vi as u128 * sj as u128).cmp(&(vj as u128 * si as u128)),
            ApportionmentMethod::HuntingtonHill => {
                // vi/sqrt(si(si+1)) vs vj/sqrt(sj(sj+1)),
                // squared and cross-multiplied in 256 bits:
                // vi^2 * sj(sj+1) vs vj^2 * si(si+1).
                fn square_times(v: u64, k: u64) -> [u64; 4] {
                    let sq = v as u128 * v as u128;
                    let lo = (sq as u64) as u128 * k as u128;
                    let hi = (sq >> 64) * k as u128 + (lo >> 64);
                    [lo as u64, hi as u64, (hi >> 64) as u64, 0]
                }
                let lhs = square_times(vi, (sj * (sj + 1)) as u64);
                let rhs = square_times(vj, (si * (si + 1)) as u64);
                lhs.iter().rev().cmp(rhs.iter().rev())
            }
            ApportionmentMethod::Hamilton => unreachable!(),
        }
    }
    let mut alloc = vec![0usize; parties];
    for _ in 0..seats {
        let mut best: Option<usize> = None;
        for i in 0..parties {
            let better = match best {
                None => true,
                Some(b) => {
                    cmp_priority(method, votes[i], alloc[i], votes[b], alloc[b])
                        == std::cmp::Ordering::Greater
                }
            };
            if better {
                best = Some(i);
            }
        }
        alloc[best?] += 1;
    }
    Some(alloc)
}

// ----------------------------------------------------------------
// Finite automata and regular expressions
// ----------------------------------------------------------------

/// Deterministic finite automaton over a `char` alphabet.
/// `transitions[state][symbol_index]` may be `None` (partial
/// DFA: missing transitions reject). Public fields, so every
#[derive(Clone, Debug, PartialEq)]
pub struct Dfa {
    pub alphabet: Vec<char>,
    pub transitions: Vec<Vec<Option<usize>>>,
    pub start: usize,
    pub accept: Vec<bool>,
}

impl Dfa {
    fn validate(&self) -> Option<usize> {
        let n = self.transitions.len();
        if n == 0 || n > MAX_AUTOMATON_STATES || self.alphabet.is_empty() {
            return None;
        }
        if self.alphabet.len() > 256 || self.start >= n || self.accept.len() != n {
            return None;
        }
        let mut seen = BTreeSet::new();
        if self.alphabet.iter().any(|c| !seen.insert(*c)) {
            return None;
        }
        for row in &self.transitions {
            if row.len() != self.alphabet.len() {
                return None;
            }
            if row.iter().flatten().any(|&t| t >= n) {
                return None;
            }
        }
        Some(n)
    }

    fn symbol_index(&self, c: char) -> Option<usize> {
        self.alphabet.iter().position(|&a| a == c)
    }
}

/// Does the DFA accept `text` (full-string match)? Symbols
/// outside the alphabet reject. `None` only for a malformed
/// DFA or over-long text.
pub fn dfa_accepts(dfa: &Dfa, text: &str) -> Option<bool> {
    dfa.validate()?;
    if text.chars().take(MAX_AUTOMATON_TEXT + 1).count() > MAX_AUTOMATON_TEXT {
        return None;
    }
    let mut state = dfa.start;
    for c in text.chars() {
        let idx = match dfa.symbol_index(c) {
            Some(i) => i,
            None => return Some(false),
        };
        match dfa.transitions[state][idx] {
            Some(next) => state = next,
            None => return Some(false),
        }
    }
    Some(dfa.accept[state])
}

/// Complete a partial DFA with a single rejecting sink state
/// (returned unchanged, cloned, if already complete).
pub fn dfa_complete(dfa: &Dfa) -> Option<Dfa> {
    let n = dfa.validate()?;
    if dfa.transitions.iter().flatten().all(|t| t.is_some()) {
        return Some(dfa.clone());
    }
    if n + 1 > MAX_AUTOMATON_STATES {
        // Prune unreachable states first: a machine at the
        // state cap whose reachable part is tiny (the rest
        // unreachable) was refused a sink it easily fits
        // after pruning. Language is unchanged.
        let mut reachable = vec![false; n];
        let mut stack = vec![dfa.start];
        reachable[dfa.start] = true;
        while let Some(state) = stack.pop() {
            for t in dfa.transitions[state].iter().flatten() {
                if !reachable[*t] {
                    reachable[*t] = true;
                    stack.push(*t);
                }
            }
        }
        let kept: Vec<usize> = (0..n).filter(|&state| reachable[state]).collect();
        if kept.len() + 1 > MAX_AUTOMATON_STATES {
            return None;
        }
        let mut remap = vec![usize::MAX; n];
        for (new, &old) in kept.iter().enumerate() {
            remap[old] = new;
        }
        let pruned = Dfa {
            alphabet: dfa.alphabet.clone(),
            transitions: kept
                .iter()
                .map(|&state| {
                    dfa.transitions[state]
                        .iter()
                        .map(|t| t.map(|t| remap[t]))
                        .collect()
                })
                .collect(),
            start: remap[dfa.start],
            accept: kept.iter().map(|&state| dfa.accept[state]).collect(),
        };
        return dfa_complete(&pruned);
    }
    let sink = n;
    let mut transitions: Vec<Vec<Option<usize>>> = dfa
        .transitions
        .iter()
        .map(|row| row.iter().map(|t| Some(t.unwrap_or(sink))).collect())
        .collect();
    transitions.push(vec![Some(sink); dfa.alphabet.len()]);
    let mut accept = dfa.accept.clone();
    accept.push(false);
    Some(Dfa {
        alphabet: dfa.alphabet.clone(),
        transitions,
        start: dfa.start,
        accept,
    })
}

/// Complement language (complete first, then flip acceptance).
pub fn dfa_complement(dfa: &Dfa) -> Option<Dfa> {
    let mut out = dfa_complete(dfa)?;
    for a in out.accept.iter_mut() {
        *a = !*a;
    }
    Some(out)
}

/// Product construction over a shared alphabet; `combine`
/// decides acceptance from the pair. Only reachable pairs are
/// materialised.
fn dfa_product(a: &Dfa, b: &Dfa, combine: fn(bool, bool) -> bool) -> Option<Dfa> {
    a.validate()?;
    b.validate()?;
    if a.alphabet != b.alphabet {
        return None;
    }
    let a = dfa_complete(a)?;
    let b = dfa_complete(b)?;
    let width = a.alphabet.len();
    let mut ids: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    ids.insert((a.start, b.start), 0);
    pairs.push((a.start, b.start));
    queue.push_back((a.start, b.start));
    let mut transitions: Vec<Vec<Option<usize>>> = Vec::new();
    while let Some((sa, sb)) = queue.pop_front() {
        if pairs.len() > MAX_AUTOMATON_STATES {
            return None;
        }
        let mut row = vec![None; width];
        for sym in 0..width {
            let ta = a.transitions[sa][sym]?;
            let tb = b.transitions[sb][sym]?;
            let id = match ids.get(&(ta, tb)) {
                Some(&id) => id,
                None => {
                    let id = pairs.len();
                    ids.insert((ta, tb), id);
                    pairs.push((ta, tb));
                    queue.push_back((ta, tb));
                    id
                }
            };
            row[sym] = Some(id);
        }
        // Rows are emitted in BFS discovery order, matching ids.
        transitions.push(row);
    }
    if transitions.len() != pairs.len() {
        return None;
    }
    Some(Dfa {
        alphabet: a.alphabet.clone(),
        transitions,
        start: 0,
        accept: pairs
            .iter()
            .map(|&(sa, sb)| combine(a.accept[sa], b.accept[sb]))
            .collect(),
    })
}

/// Intersection of two DFA languages (shared alphabet).
pub fn dfa_intersection(a: &Dfa, b: &Dfa) -> Option<Dfa> {
    dfa_product(a, b, |x, y| x && y)
}

/// Difference `L(a) \ L(b)` (shared alphabet).
pub fn dfa_difference(a: &Dfa, b: &Dfa) -> Option<Dfa> {
    dfa_product(a, b, |x, y| x && !y)
}

/// Minimise a DFA: drop unreachable states, then partition
/// refinement (Moore's algorithm) on the completed machine.
/// The result is complete and has the fewest states of any
pub fn dfa_minimize(dfa: &Dfa) -> Option<Dfa> {
    let full = dfa_complete(dfa)?;
    let n = full.transitions.len();
    let width = full.alphabet.len();
    // Reachable states.
    let mut reachable = vec![false; n];
    let mut stack = vec![full.start];
    reachable[full.start] = true;
    while let Some(s) = stack.pop() {
        for t in full.transitions[s].iter().flatten() {
            if !reachable[*t] {
                reachable[*t] = true;
                stack.push(*t);
            }
        }
    }
    // Partition refinement over reachable states. Moore's
    // algorithm can split one state per round (a chain DFA),
    // so charge each round's signature work against the
    // automaton budget and refuse rather than grind through
    // ~n rounds of n x width signatures.
    let mut block: Vec<usize> = (0..n).map(|s| if full.accept[s] { 1 } else { 0 }).collect();
    let mut work: u128 = 0;
    loop {
        work += n as u128 * width as u128;
        if work > MAX_AUTOMATON_WORK {
            return None;
        }
        let mut signatures: BTreeMap<(bool, Vec<usize>), usize> = BTreeMap::new();
        let mut next_block = vec![0usize; n];
        for s in 0..n {
            if !reachable[s] {
                continue;
            }
            let sig = (
                full.accept[s],
                full.transitions[s]
                    .iter()
                    .map(|t| block[t.unwrap_or(s)])
                    .collect::<Vec<_>>(),
            );
            let id = signatures.len();
            next_block[s] = *signatures.entry(sig).or_insert(id);
        }
        let old_count = block
            .iter()
            .zip(&reachable)
            .filter(|(_, r)| **r)
            .map(|(b, _)| *b)
            .collect::<BTreeSet<_>>()
            .len();
        let new_count = signatures.len();
        block = next_block;
        if new_count == old_count {
            break;
        }
        if new_count > n {
            return None;
        }
    }
    // Materialise one state per block, BFS order from start.
    let mut block_id: BTreeMap<usize, usize> = BTreeMap::new();
    let mut reps: Vec<usize> = Vec::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    block_id.insert(block[full.start], 0);
    reps.push(full.start);
    queue.push_back(full.start);
    let mut transitions: Vec<Vec<Option<usize>>> = Vec::new();
    while let Some(s) = queue.pop_front() {
        let mut row = vec![None; width];
        for sym in 0..width {
            let t = full.transitions[s][sym]?;
            let id = match block_id.get(&block[t]) {
                Some(&id) => id,
                None => {
                    let id = reps.len();
                    block_id.insert(block[t], id);
                    reps.push(t);
                    queue.push_back(t);
                    id
                }
            };
            row[sym] = Some(id);
        }
        transitions.push(row);
    }
    Some(Dfa {
        alphabet: full.alphabet.clone(),
        transitions,
        start: 0,
        accept: reps.iter().map(|&s| full.accept[s]).collect(),
    })
}

/// Language equivalence of two DFAs (shared alphabet), by
/// searching the product for a distinguishing pair.
pub fn dfa_equivalent(a: &Dfa, b: &Dfa) -> Option<bool> {
    a.validate()?;
    b.validate()?;
    if a.alphabet != b.alphabet {
        return None;
    }
    // BFS over state pairs searching for an accept mismatch,
    // instead of materialising both difference machines:
    // the product-output state cap refused pairs whose
    // languages differ on the empty string (2048- vs
    // 2047-state cycles, product period ~4.2M). Missing
    // transitions are a shared rejecting sink (`None`).
    // Only exhausting the work budget without a mismatch is
    // an honest refusal.
    let width = a.alphabet.len();
    let step = |dfa: &Dfa, state: Option<usize>, sym: usize| -> Option<usize> {
        state.and_then(|state| dfa.transitions[state][sym])
    };
    let accepts =
        |dfa: &Dfa, state: Option<usize>| -> bool { state.is_some_and(|state| dfa.accept[state]) };
    let mut seen: BTreeSet<(Option<usize>, Option<usize>)> = BTreeSet::new();
    let mut queue: VecDeque<(Option<usize>, Option<usize>)> = VecDeque::new();
    seen.insert((Some(a.start), Some(b.start)));
    queue.push_back((Some(a.start), Some(b.start)));
    let mut work: u128 = 0;
    while let Some((sa, sb)) = queue.pop_front() {
        if accepts(a, sa) != accepts(b, sb) {
            return Some(false);
        }
        work += width as u128;
        if work > MAX_AUTOMATON_WORK {
            return None;
        }
        for sym in 0..width {
            let pair = (step(a, sa, sym), step(b, sb, sym));
            if seen.insert(pair) {
                queue.push_back(pair);
            }
        }
    }
    Some(true)
}

/// Is the language empty (no accepting state reachable)?
pub fn dfa_is_empty(dfa: &Dfa) -> Option<bool> {
    dfa.validate()?;
    let mut seen = vec![false; dfa.transitions.len()];
    let mut stack = vec![dfa.start];
    seen[dfa.start] = true;
    while let Some(s) = stack.pop() {
        if dfa.accept[s] {
            return Some(false);
        }
        for t in dfa.transitions[s].iter().flatten() {
            if !seen[*t] {
                seen[*t] = true;
                stack.push(*t);
            }
        }
    }
    Some(true)
}

/// Shortest accepted string (BFS; ties by alphabet order), or
/// `None` inside `Some` when the language is empty.
pub fn dfa_shortest_accepted(dfa: &Dfa) -> Option<Option<String>> {
    dfa.validate()?;
    let n = dfa.transitions.len();
    let mut parent: Vec<Option<(usize, char)>> = vec![None; n];
    let mut seen = vec![false; n];
    let mut queue: VecDeque<usize> = VecDeque::new();
    seen[dfa.start] = true;
    queue.push_back(dfa.start);
    while let Some(s) = queue.pop_front() {
        if dfa.accept[s] {
            let mut chars = Vec::new();
            let mut cur = s;
            while let Some((prev, c)) = parent[cur] {
                chars.push(c);
                cur = prev;
            }
            chars.reverse();
            return Some(Some(chars.into_iter().collect()));
        }
        for (sym, t) in dfa.transitions[s].iter().enumerate() {
            if let Some(t) = t {
                if !seen[*t] {
                    seen[*t] = true;
                    parent[*t] = Some((s, dfa.alphabet[sym]));
                    queue.push_back(*t);
                }
            }
        }
    }
    Some(None)
}

/// Is the language finite? True iff no cycle is reachable
/// from the start on a path that can still reach acceptance.
pub fn dfa_language_finite(dfa: &Dfa) -> Option<bool> {
    let n = dfa.validate()?;
    // Reverse adjacency, built once: the previous fixpoint
    // rescanned every state x symbol per pass and propagated
    // one state per pass on a chain (~n^2 x width checks),
    // and Kahn pruning rescanned all predecessors per state.
    let mut predecessors: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (s, row) in dfa.transitions.iter().enumerate() {
        for t in row.iter().flatten() {
            // One entry per (predecessor, state) pair however
            // many symbols realise the edge; Kahn pruning
            // subtracts the symbol count itself.
            if predecessors[*t].last() != Some(&s) {
                predecessors[*t].push(s);
            }
        }
    }
    // States that can reach acceptance (reverse BFS).
    let mut can_accept = dfa.accept.clone();
    let mut stack: Vec<usize> = (0..n).filter(|&s| can_accept[s]).collect();
    while let Some(s) = stack.pop() {
        for &pred in &predecessors[s] {
            if !can_accept[pred] {
                can_accept[pred] = true;
                stack.push(pred);
            }
        }
    }
    // Reachable-from-start states on accepting paths; a cycle
    // among them (detected by Kahn pruning) means infinite.
    let mut relevant = vec![false; n];
    let mut stack = vec![dfa.start];
    if can_accept[dfa.start] {
        relevant[dfa.start] = true;
    }
    while let Some(s) = stack.pop() {
        for t in dfa.transitions[s].iter().flatten() {
            if can_accept[*t] && !relevant[*t] {
                relevant[*t] = true;
                stack.push(*t);
            }
        }
    }
    let mut out_degree = vec![0usize; n];
    for s in 0..n {
        if relevant[s] {
            out_degree[s] = dfa.transitions[s]
                .iter()
                .flatten()
                .filter(|&&t| relevant[t])
                .count();
        }
    }
    let mut queue: VecDeque<usize> = (0..n)
        .filter(|&s| relevant[s] && out_degree[s] == 0)
        .collect();
    let mut pruned = vec![false; n];
    while let Some(s) = queue.pop_front() {
        pruned[s] = true;
        for &pred in &predecessors[s] {
            if relevant[pred] && !pruned[pred] {
                // Each predecessor edge into s was counted in
                // out_degree[pred] once per symbol.
                out_degree[pred] -= dfa.transitions[pred]
                    .iter()
                    .flatten()
                    .filter(|&&t| t == s)
                    .count();
                if out_degree[pred] == 0 {
                    queue.push_back(pred);
                }
            }
        }
    }
    Some(!(0..n).any(|s| relevant[s] && !pruned[s]))
}

/// Number of accepted strings of exactly `length`, by DP over
/// states with checked `u128` counts (overflow is `None`).
pub fn dfa_count_accepted(dfa: &Dfa, length: usize) -> Option<u128> {
    let n = dfa.validate()?;
    if length > 100_000 {
        return None;
    }
    if length as u128 * n as u128 * dfa.alphabet.len() as u128 > MAX_AUTOMATON_WORK {
        return None;
    }
    // Only states that can still reach acceptance contribute;
    // counting a dead branch too overflowed u128 and refused
    // representable answers (one accepted string, dead count
    // 2^k - 1). Counts saturate with an overflow taint that
    // propagates along transitions: a tainted accepting
    // total refuses, an untainted one is exact.
    let mut predecessors: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (state, row) in dfa.transitions.iter().enumerate() {
        for t in row.iter().flatten() {
            if predecessors[*t].last() != Some(&state) {
                predecessors[*t].push(state);
            }
        }
    }
    let mut can_accept = dfa.accept.clone();
    let mut stack: Vec<usize> = (0..n).filter(|&state| can_accept[state]).collect();
    while let Some(state) = stack.pop() {
        for &pred in &predecessors[state] {
            if !can_accept[pred] {
                can_accept[pred] = true;
                stack.push(pred);
            }
        }
    }
    if !can_accept[dfa.start] {
        return Some(0);
    }
    // (count, tainted) per state.
    let mut counts: Vec<(u128, bool)> = vec![(0, false); n];
    counts[dfa.start] = (1, false);
    for _ in 0..length {
        let mut next: Vec<(u128, bool)> = vec![(0, false); n];
        for state in 0..n {
            let (count, tainted) = counts[state];
            if count == 0 || !can_accept[state] {
                continue;
            }
            for t in dfa.transitions[state].iter().flatten() {
                if !can_accept[*t] {
                    continue;
                }
                let entry = &mut next[*t];
                let (sum, overflow) = entry.0.overflowing_add(count);
                entry.0 = if overflow { u128::MAX } else { sum };
                entry.1 = entry.1 || tainted || overflow;
            }
        }
        counts = next;
    }
    let mut total: u128 = 0;
    for state in 0..n {
        if dfa.accept[state] {
            let (count, tainted) = counts[state];
            if tainted {
                return None;
            }
            total = total.checked_add(count)?;
        }
    }
    Some(total)
}

/// Epsilon-NFA over a `char` alphabet.
/// `transitions[state][symbol_index]` and `epsilon[state]`
/// hold target state lists.
#[derive(Clone, Debug, PartialEq)]
pub struct Nfa {
    pub alphabet: Vec<char>,
    pub transitions: Vec<Vec<Vec<usize>>>,
    pub epsilon: Vec<Vec<usize>>,
    pub start: usize,
    pub accept: Vec<bool>,
}

impl Nfa {
    fn validate(&self) -> Option<usize> {
        let n = self.transitions.len();
        if n == 0 || n > MAX_AUTOMATON_STATES || self.alphabet.is_empty() {
            return None;
        }
        if self.alphabet.len() > 256
            || self.start >= n
            || self.accept.len() != n
            || self.epsilon.len() != n
        {
            return None;
        }
        let mut seen = BTreeSet::new();
        if self.alphabet.iter().any(|c| !seen.insert(*c)) {
            return None;
        }
        let mut edges = 0usize;
        for (s, row) in self.transitions.iter().enumerate() {
            if row.len() != self.alphabet.len() {
                return None;
            }
            for cell in row {
                edges += cell.len();
                if edges > MAX_AUTOMATON_EDGES {
                    return None;
                }
                if cell.iter().any(|&t| t >= n) {
                    return None;
                }
            }
            edges += self.epsilon[s].len();
            if edges > MAX_AUTOMATON_EDGES {
                return None;
            }
            if self.epsilon[s].iter().any(|&t| t >= n) {
                return None;
            }
        }
        Some(n)
    }

    fn epsilon_closure(&self, seeds: &BTreeSet<usize>, work: &mut u128) -> Option<BTreeSet<usize>> {
        let mut closure = seeds.clone();
        let mut stack: Vec<usize> = seeds.iter().copied().collect();
        while let Some(s) = stack.pop() {
            *work += self.epsilon[s].len() as u128;
            if *work > MAX_AUTOMATON_WORK {
                return None;
            }
            for &t in &self.epsilon[s] {
                if closure.insert(t) {
                    stack.push(t);
                }
            }
        }
        Some(closure)
    }
}

/// Does the epsilon-NFA accept `text` (subset simulation)?
pub fn nfa_accepts(nfa: &Nfa, text: &str) -> Option<bool> {
    nfa.validate()?;
    if text.chars().take(MAX_AUTOMATON_TEXT + 1).count() > MAX_AUTOMATON_TEXT {
        return None;
    }
    // Edge-visit work budget: the edge cap alone still
    // admits 65k edges rescanned over 100k characters.
    let mut work: u128 = 0;
    let mut current = nfa.epsilon_closure(&BTreeSet::from([nfa.start]), &mut work)?;
    for c in text.chars() {
        let idx = match nfa.alphabet.iter().position(|&a| a == c) {
            Some(i) => i,
            None => return Some(false),
        };
        let mut moved = BTreeSet::new();
        for &s in &current {
            work += nfa.transitions[s][idx].len() as u128;
            if work > MAX_AUTOMATON_WORK {
                return None;
            }
            moved.extend(nfa.transitions[s][idx].iter().copied());
        }
        if moved.is_empty() {
            return Some(false);
        }
        current = nfa.epsilon_closure(&moved, &mut work)?;
    }
    Some(current.iter().any(|&s| nfa.accept[s]))
}

/// Subset construction: an equivalent DFA over the same
/// alphabet (only reachable subsets; dead subset omitted, so
/// the result may be partial).
pub fn nfa_to_dfa(nfa: &Nfa) -> Option<Dfa> {
    nfa.validate()?;
    let width = nfa.alphabet.len();
    let mut work: u128 = 0;
    let start_set = nfa.epsilon_closure(&BTreeSet::from([nfa.start]), &mut work)?;
    let mut ids: BTreeMap<BTreeSet<usize>, usize> = BTreeMap::new();
    let mut sets: Vec<BTreeSet<usize>> = Vec::new();
    let mut queue: VecDeque<BTreeSet<usize>> = VecDeque::new();
    ids.insert(start_set.clone(), 0);
    sets.push(start_set.clone());
    queue.push_back(start_set);
    let mut transitions: Vec<Vec<Option<usize>>> = Vec::new();
    while let Some(set) = queue.pop_front() {
        if sets.len() > MAX_AUTOMATON_STATES {
            return None;
        }
        // Charge the width x |set| cell scans themselves, not
        // just non-empty cells: empty cells still iterate the
        // whole subset per symbol, and that scan was uncharged
        // (269M iterations under a ~1M charge at the caps).
        work += width as u128 * set.len() as u128;
        if work > MAX_AUTOMATON_WORK {
            return None;
        }
        let mut row = vec![None; width];
        for sym in 0..width {
            let mut moved = BTreeSet::new();
            for &s in &set {
                work += nfa.transitions[s][sym].len() as u128;
                if work > MAX_AUTOMATON_WORK {
                    return None;
                }
                moved.extend(nfa.transitions[s][sym].iter().copied());
            }
            if moved.is_empty() {
                continue;
            }
            let closure = nfa.epsilon_closure(&moved, &mut work)?;
            let id = match ids.get(&closure) {
                Some(&id) => id,
                None => {
                    let id = sets.len();
                    ids.insert(closure.clone(), id);
                    sets.push(closure.clone());
                    queue.push_back(closure);
                    id
                }
            };
            row[sym] = Some(id);
        }
        transitions.push(row);
    }
    Some(Dfa {
        alphabet: nfa.alphabet.clone(),
        transitions,
        start: 0,
        accept: sets
            .iter()
            .map(|set| set.iter().any(|&s| nfa.accept[s]))
            .collect(),
    })
}

// --- Regular expressions (Thompson construction) ---

struct RegexBuilder {
    alphabet: Vec<char>,
    transitions: Vec<Vec<Vec<usize>>>,
    epsilon: Vec<Vec<usize>>,
}

impl RegexBuilder {
    fn new_state(&mut self) -> Option<usize> {
        if self.transitions.len() >= MAX_AUTOMATON_STATES {
            return None;
        }
        self.transitions.push(vec![Vec::new(); self.alphabet.len()]);
        self.epsilon.push(Vec::new());
        Some(self.transitions.len() - 1)
    }
    fn symbol(&mut self, c: char) -> Option<usize> {
        match self.alphabet.iter().position(|&a| a == c) {
            Some(i) => Some(i),
            None => {
                // Refuse before growing every transition
                // row: 1024 distinct literals built a
                // ~2048x1024 table before validate refused
                // the oversized alphabet.
                if self.alphabet.len() >= 256 {
                    return None;
                }
                self.alphabet.push(c);
                for row in self.transitions.iter_mut() {
                    row.push(Vec::new());
                }
                Some(self.alphabet.len() - 1)
            }
        }
    }
}

/// Recursive-descent regex parser producing Thompson fragments
/// `(start, accept)`. Grammar: alternation `|`, concatenation,
/// postfix `* + ?`, atoms: literal, `.` (any of the pattern's
struct RegexParser {
    chars: Vec<char>,
    pos: usize,
    builder: RegexBuilder,
    depth: usize,
}

impl RegexParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn eps_fragment(&mut self) -> Option<(usize, usize)> {
        let s = self.builder.new_state()?;
        let t = self.builder.new_state()?;
        self.builder.epsilon[s].push(t);
        Some((s, t))
    }
    fn char_fragment(&mut self, set: &[char]) -> Option<(usize, usize)> {
        let s = self.builder.new_state()?;
        let t = self.builder.new_state()?;
        for &c in set {
            let idx = self.builder.symbol(c)?;
            self.builder.transitions[s][idx].push(t);
        }
        Some((s, t))
    }
    fn parse_alt(&mut self) -> Option<(usize, usize)> {
        let mut frag = self.parse_concat()?;
        while self.peek() == Some('|') {
            self.bump();
            let rhs = self.parse_concat()?;
            let s = self.builder.new_state()?;
            let t = self.builder.new_state()?;
            self.builder.epsilon[s].push(frag.0);
            self.builder.epsilon[s].push(rhs.0);
            self.builder.epsilon[frag.1].push(t);
            self.builder.epsilon[rhs.1].push(t);
            frag = (s, t);
        }
        Some(frag)
    }
    fn parse_concat(&mut self) -> Option<(usize, usize)> {
        let mut frag: Option<(usize, usize)> = None;
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let piece = self.parse_repeat()?;
            frag = Some(match frag {
                None => piece,
                Some(prev) => {
                    self.builder.epsilon[prev.1].push(piece.0);
                    (prev.0, piece.1)
                }
            });
        }
        match frag {
            Some(f) => Some(f),
            None => self.eps_fragment(),
        }
    }
    fn parse_repeat(&mut self) -> Option<(usize, usize)> {
        let mut frag = self.parse_atom()?;
        loop {
            match self.peek() {
                Some('*') => {
                    self.bump();
                    let s = self.builder.new_state()?;
                    let t = self.builder.new_state()?;
                    self.builder.epsilon[s].push(frag.0);
                    self.builder.epsilon[s].push(t);
                    self.builder.epsilon[frag.1].push(frag.0);
                    self.builder.epsilon[frag.1].push(t);
                    frag = (s, t);
                }
                Some('+') => {
                    self.bump();
                    let t = self.builder.new_state()?;
                    self.builder.epsilon[frag.1].push(frag.0);
                    self.builder.epsilon[frag.1].push(t);
                    frag = (frag.0, t);
                }
                Some('?') => {
                    self.bump();
                    let s = self.builder.new_state()?;
                    let t = self.builder.new_state()?;
                    self.builder.epsilon[s].push(frag.0);
                    self.builder.epsilon[s].push(t);
                    self.builder.epsilon[frag.1].push(t);
                    frag = (s, t);
                }
                _ => break,
            }
        }
        Some(frag)
    }
    fn parse_class(&mut self) -> Option<Vec<char>> {
        // '[' already consumed.
        let negated = if self.peek() == Some('^') {
            self.bump();
            true
        } else {
            false
        };
        let mut set: BTreeSet<char> = BTreeSet::new();
        let mut first = true;
        loop {
            let c = self.bump()?;
            if c == ']' && !first {
                break;
            }
            first = false;
            let lo = if c == '\\' {
                match self.bump()? {
                    'd' => {
                        set.extend('0'..='9');
                        continue;
                    }
                    'w' => {
                        set.extend('a'..='z');
                        set.extend('A'..='Z');
                        set.extend('0'..='9');
                        set.insert('_');
                        continue;
                    }
                    's' => {
                        set.extend([' ', '\t', '\n', '\r']);
                        continue;
                    }
                    // Control escapes mean the same inside a
                    // class as outside: [\n] is newline, not
                    // the letter 'n'.
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    other => other,
                }
            } else {
                c
            };
            if self.peek() == Some('-')
                && self.chars.get(self.pos + 1).copied() != Some(']')
                && self.chars.get(self.pos + 1).is_some()
            {
                self.bump(); // '-'
                             // Decode the upper endpoint like the lower:
                             // taken raw, [\n-\r] widened to
                             // U+000A..=U+005C plus 'r'.
                let hi = match self.bump()? {
                    '\\' => match self.bump()? {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        'd' | 'w' | 's' => return None,
                        other => other,
                    },
                    c => c,
                };
                if hi < lo || (hi as u32 - lo as u32) > 256 {
                    return None;
                }
                let mut code = lo as u32;
                while code <= hi as u32 {
                    if let Some(ch) = char::from_u32(code) {
                        set.insert(ch);
                    }
                    code += 1;
                }
            } else {
                set.insert(lo);
            }
            if set.len() > 512 {
                return None;
            }
        }
        if negated {
            // Negation is relative to printable ASCII, the
            // documented universe for classes in this dialect.
            let universe: BTreeSet<char> = (0x20u32..0x7f).filter_map(char::from_u32).collect();
            Some(universe.difference(&set).copied().collect())
        } else {
            Some(set.into_iter().collect())
        }
    }
    fn parse_atom(&mut self) -> Option<(usize, usize)> {
        self.depth += 1;
        if self.depth > 128 {
            return None;
        }
        let result = self.parse_atom_inner();
        self.depth -= 1;
        result
    }
    fn parse_atom_inner(&mut self) -> Option<(usize, usize)> {
        match self.bump()? {
            '(' => {
                let frag = self.parse_alt()?;
                if self.bump() != Some(')') {
                    return None;
                }
                Some(frag)
            }
            '[' => {
                let set = self.parse_class()?;
                if set.is_empty() {
                    return None;
                }
                self.char_fragment(&set)
            }
            '.' => {
                // Any printable ASCII character.
                let set: Vec<char> = (0x20u32..0x7f).filter_map(char::from_u32).collect();
                self.char_fragment(&set)
            }
            '\\' => match self.bump()? {
                'd' => self.char_fragment(&('0'..='9').collect::<Vec<_>>()),
                'w' => {
                    let mut set: Vec<char> = ('a'..='z').collect();
                    set.extend('A'..='Z');
                    set.extend('0'..='9');
                    set.push('_');
                    self.char_fragment(&set)
                }
                's' => self.char_fragment(&[' ', '\t', '\n', '\r']),
                'n' => self.char_fragment(&['\n']),
                't' => self.char_fragment(&['\t']),
                'r' => self.char_fragment(&['\r']),
                other => self.char_fragment(&[other]),
            },
            '*' | '+' | '?' | '|' | ')' => None,
            c => self.char_fragment(&[c]),
        }
    }
}

/// Compile a regular expression to an epsilon-NFA by the
/// Thompson construction. Dialect: literals, `.` (printable
/// ASCII), classes `[a-z]` / `[^...]` (negation over
pub fn regex_to_nfa(pattern: &str) -> Option<Nfa> {
    let chars: Vec<char> = pattern.chars().take(MAX_REGEX_PATTERN + 1).collect();
    if chars.len() > MAX_REGEX_PATTERN {
        return None;
    }
    let mut parser = RegexParser {
        chars,
        pos: 0,
        builder: RegexBuilder {
            alphabet: Vec::new(),
            transitions: Vec::new(),
            epsilon: Vec::new(),
        },
        depth: 0,
    };
    let (start, accept_state) = parser.parse_alt()?;
    if parser.pos != parser.chars.len() {
        return None;
    }
    if parser.builder.alphabet.is_empty() {
        // Pattern matching only the empty string; give the NFA
        // a dummy alphabet symbol so it stays well-formed.
        let _ = parser.builder.symbol('\0');
    }
    let n = parser.builder.transitions.len();
    let mut accept = vec![false; n];
    accept[accept_state] = true;
    let nfa = Nfa {
        alphabet: parser.builder.alphabet,
        transitions: parser.builder.transitions,
        epsilon: parser.builder.epsilon,
        start,
        accept,
    };
    nfa.validate()?;
    Some(nfa)
}

/// Full-string regex match (compile, determinise, simulate).
pub fn regex_full_match(pattern: &str, text: &str) -> Option<bool> {
    let nfa = regex_to_nfa(pattern)?;
    nfa_accepts(&nfa, text)
}

/// Leftmost-longest substring search: returns the byte range
/// `(start, end)` of the earliest-starting, then longest,
/// match, or `None` inside `Some` when nothing matches.
pub fn regex_search(pattern: &str, text: &str) -> Option<Option<(usize, usize)>> {
    let chars: Vec<(usize, char)> = text.char_indices().take(10_001).collect();
    if chars.len() > 10_000 {
        return None;
    }
    let nfa = regex_to_nfa(pattern)?;
    // Single-pass subset simulation with earliest-start tags
    // instead of restarting a DFA at every position (which
    // rescanned the tail per start: quadratic in text length,
    // times a linear alphabet search per character). Each NFA
    // state carries the earliest start position that can reach
    // it; a later start reaching the same state is dominated
    // (same future, worse leftmost claim). Injecting the start
    // state at every position explores all starts at once.
    let symbol_index: BTreeMap<char, usize> = nfa
        .alphabet
        .iter()
        .enumerate()
        .map(|(i, &c)| (c, i))
        .collect();
    let n_states = nfa.transitions.len();
    let mut work: u128 = 0;
    // Epsilon closure over tagged states, propagating the
    // earliest start along epsilon edges.
    fn close(nfa: &Nfa, tags: &mut [Option<usize>], work: &mut u128) -> Option<()> {
        let mut stack: Vec<usize> = (0..tags.len()).filter(|&s| tags[s].is_some()).collect();
        while let Some(s) = stack.pop() {
            let start = tags[s]?;
            *work += nfa.epsilon[s].len() as u128;
            if *work > MAX_AUTOMATON_WORK {
                return None;
            }
            for &t in &nfa.epsilon[s] {
                if tags[t].is_none_or(|existing| start < existing) {
                    tags[t] = Some(start);
                    stack.push(t);
                }
            }
        }
        Some(())
    }
    let mut tags: Vec<Option<usize>> = vec![None; n_states];
    let mut best: Option<(usize, usize)> = None; // (start, end) in char positions
    for pos in 0..=chars.len() {
        // Inject a fresh start at this position.
        if tags[nfa.start].is_none_or(|existing| pos < existing) {
            tags[nfa.start] = Some(pos);
        }
        close(&nfa, &mut tags, &mut work)?;
        for s in 0..n_states {
            if nfa.accept[s] {
                if let Some(start) = tags[s] {
                    let better = match best {
                        None => true,
                        Some((bs, be)) => start < bs || (start == bs && pos > be),
                    };
                    if better {
                        best = Some((start, pos));
                    }
                }
            }
        }
        // Done when no live tag can beat the recorded match:
        // every future start is later than `best`'s start, and
        // no live path carries that start any further.
        if let Some((bs, _)) = best {
            if tags.iter().flatten().all(|&start| start > bs) {
                break;
            }
        }
        if pos == chars.len() {
            break;
        }
        let mut next: Vec<Option<usize>> = vec![None; n_states];
        if let Some(&idx) = symbol_index.get(&chars[pos].1) {
            for s in 0..n_states {
                if let Some(start) = tags[s] {
                    work += nfa.transitions[s][idx].len() as u128;
                    if work > MAX_AUTOMATON_WORK {
                        return None;
                    }
                    for &t in &nfa.transitions[s][idx] {
                        if next[t].is_none_or(|existing| start < existing) {
                            next[t] = Some(start);
                        }
                    }
                }
            }
        }
        tags = next;
    }
    let byte_at = |pos: usize| -> usize {
        if pos < chars.len() {
            chars[pos].0
        } else {
            text.len()
        }
    };
    Some(best.map(|(start, end)| (byte_at(start), byte_at(end))))
}

// ----------------------------------------------------------------
// Quantum information (dense statevectors)
// ----------------------------------------------------------------

fn qubit_count(state: &[Complex]) -> Option<usize> {
    let n = state.len();
    if n < 2 || n > (1usize << MAX_QUBITS) || !n.is_power_of_two() {
        return None;
    }
    if state.iter().any(|z| !fin(z.re) || !fin(z.im)) {
        return None;
    }
    let norm2: f64 = state.iter().map(|z| z.re * z.re + z.im * z.im).sum();
    if !fin(norm2) || (norm2 - 1.0).abs() > 1e-6 {
        return None;
    }
    Some(n.trailing_zeros() as usize)
}

fn cx_of(z: Complex) -> Cx {
    (z.re, z.im)
}
fn complex_of(z: Cx) -> Complex {
    Complex { re: z.0, im: z.1 }
}
fn cx(re: f64, im: f64) -> Complex {
    Complex { re, im }
}

/// The all-zero computational basis state `|0...0>` on
/// `qubits` qubits (1..=[`MAX_QUBITS`]).
pub fn quantum_zero_state(qubits: usize) -> Option<Vec<Complex>> {
    quantum_basis_state(qubits, 0)
}

/// Computational basis state `|index>`; qubit 0 is the most
/// significant bit of `index` throughout this section.
pub fn quantum_basis_state(qubits: usize, index: usize) -> Option<Vec<Complex>> {
    if qubits == 0 || qubits > MAX_QUBITS || index >= (1usize << qubits) {
        return None;
    }
    let mut state = vec![cx(0.0, 0.0); 1usize << qubits];
    state[index] = cx(1.0, 0.0);
    Some(state)
}

/// Uniform superposition over all basis states (Hadamard on
/// every qubit of `|0...0>`).
pub fn quantum_uniform_state(qubits: usize) -> Option<Vec<Complex>> {
    if qubits == 0 || qubits > MAX_QUBITS {
        return None;
    }
    let amp = 1.0 / ((1usize << qubits) as f64).sqrt();
    Some(vec![cx(amp, 0.0); 1usize << qubits])
}

/// Born-rule probabilities `|amplitude|^2` of every basis
/// state. The state must be normalised to `1e-6`.
pub fn quantum_probabilities(state: &[Complex]) -> Option<Vec<f64>> {
    qubit_count(state)?;
    Some(state.iter().map(|z| z.re * z.re + z.im * z.im).collect())
}

fn validate_unitary_2x2(u: &[[Complex; 2]; 2]) -> Option<()> {
    // Columns orthonormal to 1e-9.
    for col in 0..2 {
        let n2 = u[0][col].re.powi(2)
            + u[0][col].im.powi(2)
            + u[1][col].re.powi(2)
            + u[1][col].im.powi(2);
        if !fin(n2) || (n2 - 1.0).abs() > 1e-9 {
            return None;
        }
    }
    let inner = cx_add(
        cx_mul(cx_conj(cx_of(u[0][0])), cx_of(u[0][1])),
        cx_mul(cx_conj(cx_of(u[1][0])), cx_of(u[1][1])),
    );
    if cx_abs(inner) > 1e-9 {
        return None;
    }
    Some(())
}

/// Apply a single-qubit unitary gate (validated unitary) to
/// `qubit` (0 = most significant). Returns the new state.
pub fn apply_single_qubit_gate(
    state: &[Complex],
    qubit: usize,
    gate: [[Complex; 2]; 2],
) -> Option<Vec<Complex>> {
    let qubits = qubit_count(state)?;
    if qubit >= qubits {
        return None;
    }
    validate_unitary_2x2(&gate)?;
    let bit = 1usize << (qubits - 1 - qubit);
    let mut out = state.to_vec();
    for i in 0..state.len() {
        if i & bit == 0 {
            let j = i | bit;
            let (a, b) = (cx_of(state[i]), cx_of(state[j]));
            out[i] = complex_of(cx_add(
                cx_mul(cx_of(gate[0][0]), a),
                cx_mul(cx_of(gate[0][1]), b),
            ));
            out[j] = complex_of(cx_add(
                cx_mul(cx_of(gate[1][0]), a),
                cx_mul(cx_of(gate[1][1]), b),
            ));
        }
    }
    qubit_count(&out)?;
    Some(out)
}

/// Hadamard gate matrix.
pub fn gate_hadamard() -> [[Complex; 2]; 2] {
    let s = std::f64::consts::FRAC_1_SQRT_2;
    [[cx(s, 0.0), cx(s, 0.0)], [cx(s, 0.0), cx(-s, 0.0)]]
}

/// Pauli-X (bit flip) gate matrix.
pub fn gate_pauli_x() -> [[Complex; 2]; 2] {
    [[cx(0.0, 0.0), cx(1.0, 0.0)], [cx(1.0, 0.0), cx(0.0, 0.0)]]
}

/// Pauli-Y gate matrix.
pub fn gate_pauli_y() -> [[Complex; 2]; 2] {
    [[cx(0.0, 0.0), cx(0.0, -1.0)], [cx(0.0, 1.0), cx(0.0, 0.0)]]
}

/// Pauli-Z (phase flip) gate matrix.
pub fn gate_pauli_z() -> [[Complex; 2]; 2] {
    [[cx(1.0, 0.0), cx(0.0, 0.0)], [cx(0.0, 0.0), cx(-1.0, 0.0)]]
}

/// Phase gate `diag(1, e^{i theta})` (S is theta=π/2, T is
/// theta=π/4).
pub fn gate_phase(theta: f64) -> Option<[[Complex; 2]; 2]> {
    fin(theta).then(|| {
        [
            [cx(1.0, 0.0), cx(0.0, 0.0)],
            [cx(0.0, 0.0), cx(theta.cos(), theta.sin())],
        ]
    })
}

/// Rotation about the x axis, `exp(-i theta X / 2)`.
pub fn gate_rotation_x(theta: f64) -> Option<[[Complex; 2]; 2]> {
    if !fin(theta) {
        return None;
    }
    let (c, s) = ((theta / 2.0).cos(), (theta / 2.0).sin());
    Some([[cx(c, 0.0), cx(0.0, -s)], [cx(0.0, -s), cx(c, 0.0)]])
}

/// Rotation about the y axis, `exp(-i theta Y / 2)`.
pub fn gate_rotation_y(theta: f64) -> Option<[[Complex; 2]; 2]> {
    if !fin(theta) {
        return None;
    }
    let (c, s) = ((theta / 2.0).cos(), (theta / 2.0).sin());
    Some([[cx(c, 0.0), cx(-s, 0.0)], [cx(s, 0.0), cx(c, 0.0)]])
}

/// Rotation about the z axis, `exp(-i theta Z / 2)`.
pub fn gate_rotation_z(theta: f64) -> Option<[[Complex; 2]; 2]> {
    if !fin(theta) {
        return None;
    }
    let (c, s) = ((theta / 2.0).cos(), (theta / 2.0).sin());
    Some([[cx(c, -s), cx(0.0, 0.0)], [cx(0.0, 0.0), cx(c, s)]])
}

/// Controlled-NOT: flip `target` when `control` is 1.
pub fn apply_cnot(state: &[Complex], control: usize, target: usize) -> Option<Vec<Complex>> {
    let qubits = qubit_count(state)?;
    if control >= qubits || target >= qubits || control == target {
        return None;
    }
    let cbit = 1usize << (qubits - 1 - control);
    let tbit = 1usize << (qubits - 1 - target);
    let mut out = state.to_vec();
    for i in 0..state.len() {
        if i & cbit != 0 && i & tbit == 0 {
            out.swap(i, i | tbit);
        }
    }
    Some(out)
}

/// Controlled-Z: phase -1 exactly on `|11>` of the pair.
pub fn apply_cz(state: &[Complex], control: usize, target: usize) -> Option<Vec<Complex>> {
    let qubits = qubit_count(state)?;
    if control >= qubits || target >= qubits || control == target {
        return None;
    }
    let mask = (1usize << (qubits - 1 - control)) | (1usize << (qubits - 1 - target));
    let mut out = state.to_vec();
    for (i, amp) in out.iter_mut().enumerate() {
        if i & mask == mask {
            amp.re = -amp.re;
            amp.im = -amp.im;
        }
    }
    Some(out)
}

/// SWAP two qubits.
pub fn apply_swap(state: &[Complex], a: usize, b: usize) -> Option<Vec<Complex>> {
    let qubits = qubit_count(state)?;
    if a >= qubits || b >= qubits || a == b {
        return None;
    }
    let abit = 1usize << (qubits - 1 - a);
    let bbit = 1usize << (qubits - 1 - b);
    let mut out = state.to_vec();
    for i in 0..state.len() {
        if i & abit == 0 && i & bbit != 0 {
            out.swap(i, (i | abit) & !bbit);
        }
    }
    Some(out)
}

/// Toffoli (CCNOT): flip `target` when both controls are 1.
pub fn apply_toffoli(
    state: &[Complex],
    control1: usize,
    control2: usize,
    target: usize,
) -> Option<Vec<Complex>> {
    let qubits = qubit_count(state)?;
    if [control1, control2, target].iter().any(|&q| q >= qubits)
        || control1 == control2
        || control1 == target
        || control2 == target
    {
        return None;
    }
    let mask = (1usize << (qubits - 1 - control1)) | (1usize << (qubits - 1 - control2));
    let tbit = 1usize << (qubits - 1 - target);
    let mut out = state.to_vec();
    for i in 0..state.len() {
        if i & mask == mask && i & tbit == 0 {
            out.swap(i, i | tbit);
        }
    }
    Some(out)
}

/// Controlled phase: multiply by `e^{i theta}` exactly when
/// both qubits are 1.
pub fn apply_controlled_phase(
    state: &[Complex],
    control: usize,
    target: usize,
    theta: f64,
) -> Option<Vec<Complex>> {
    let qubits = qubit_count(state)?;
    if control >= qubits || target >= qubits || control == target || !fin(theta) {
        return None;
    }
    let mask = (1usize << (qubits - 1 - control)) | (1usize << (qubits - 1 - target));
    let phase = (theta.cos(), theta.sin());
    let mut out = state.to_vec();
    for (i, amp) in out.iter_mut().enumerate() {
        if i & mask == mask {
            *amp = complex_of(cx_mul(cx_of(*amp), phase));
        }
    }
    qubit_count(&out)?;
    Some(out)
}

/// Tensor (Kronecker) product of two states; the first state's
/// qubits are the more significant ones.
pub fn quantum_tensor(a: &[Complex], b: &[Complex]) -> Option<Vec<Complex>> {
    let (qa, qb) = (qubit_count(a)?, qubit_count(b)?);
    if qa + qb > MAX_QUBITS {
        return None;
    }
    let mut out = Vec::with_capacity(a.len() * b.len());
    for x in a {
        for y in b {
            out.push(complex_of(cx_mul(cx_of(*x), cx_of(*y))));
        }
    }
    Some(out)
}

/// Inner product `<a|b>`.
pub fn quantum_inner(a: &[Complex], b: &[Complex]) -> Option<Complex> {
    qubit_count(a)?;
    qubit_count(b)?;
    if a.len() != b.len() {
        return None;
    }
    let mut acc = (0.0, 0.0);
    for (x, y) in a.iter().zip(b) {
        acc = cx_add(acc, cx_mul(cx_conj(cx_of(*x)), cx_of(*y)));
    }
    (fin(acc.0) && fin(acc.1)).then_some(complex_of(acc))
}

/// Pure-state fidelity `|<a|b>|^2` in `[0, 1]`.
pub fn quantum_fidelity(a: &[Complex], b: &[Complex]) -> Option<f64> {
    let inner = quantum_inner(a, b)?;
    let f = inner.re * inner.re + inner.im * inner.im;
    fin(f).then_some(f.clamp(0.0, 1.0))
}

/// Pauli operators for expectation values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pauli {
    I,
    X,
    Y,
    Z,
}

/// Expectation `<psi| P_0 ⊗ P_1 ⊗ ... |psi>` of a Pauli string
/// (one entry per qubit, qubit 0 first). Real by construction.
pub fn pauli_expectation(state: &[Complex], paulis: &[Pauli]) -> Option<f64> {
    let qubits = qubit_count(state)?;
    if paulis.len() != qubits {
        return None;
    }
    let mut transformed = state.to_vec();
    for (q, p) in paulis.iter().enumerate() {
        let gate = match p {
            Pauli::I => continue,
            Pauli::X => gate_pauli_x(),
            Pauli::Y => gate_pauli_y(),
            Pauli::Z => gate_pauli_z(),
        };
        transformed = apply_single_qubit_gate(&transformed, q, gate)?;
    }
    let inner = quantum_inner(state, &transformed)?;
    fin(inner.re).then_some(inner.re)
}

/// Reduced density matrix keeping `keep` qubits (in the given
/// order, first kept = most significant in the result) and
/// tracing out the rest.
pub fn reduced_density_matrix(state: &[Complex], keep: &[usize]) -> Option<Vec<Vec<Complex>>> {
    let qubits = qubit_count(state)?;
    if keep.is_empty() || keep.len() > qubits {
        return None;
    }
    let mut seen = BTreeSet::new();
    if keep.iter().any(|&q| q >= qubits || !seen.insert(q)) {
        return None;
    }
    let traced: Vec<usize> = (0..qubits).filter(|q| !seen.contains(q)).collect();
    let dim = 1usize << keep.len();
    let mut rho = vec![vec![cx(0.0, 0.0); dim]; dim];
    // Expand a kept-index plus traced bits into a full index.
    let expand = |kept_idx: usize, traced_bits: usize| -> usize {
        let mut full = 0usize;
        for (pos, &q) in keep.iter().enumerate() {
            let bit = (kept_idx >> (keep.len() - 1 - pos)) & 1;
            full |= bit << (qubits - 1 - q);
        }
        for (pos, &q) in traced.iter().enumerate() {
            let bit = (traced_bits >> (traced.len() - 1 - pos)) & 1;
            full |= bit << (qubits - 1 - q);
        }
        full
    };
    for i in 0..dim {
        for j in 0..dim {
            let mut acc = (0.0, 0.0);
            for t in 0..(1usize << traced.len()) {
                let a = state[expand(i, t)];
                let b = state[expand(j, t)];
                acc = cx_add(acc, cx_mul(cx_of(a), cx_conj(cx_of(b))));
            }
            rho[i][j] = complex_of(acc);
        }
    }
    Some(rho)
}

/// Bloch vector `(x, y, z)` of one qubit's reduced state;
/// length 1 for a pure product qubit, 0 for a maximally
/// entangled qubit of a Bell pair.
pub fn bloch_vector(state: &[Complex], qubit: usize) -> Option<(f64, f64, f64)> {
    let qubits = qubit_count(state)?;
    if qubit >= qubits {
        return None;
    }
    let rho = reduced_density_matrix(state, &[qubit])?;
    // rho = (I + r.sigma)/2.
    let x = 2.0 * rho[0][1].re;
    let y = -2.0 * rho[0][1].im;
    let z = rho[0][0].re - rho[1][1].re;
    (fin(x) && fin(y) && fin(z)).then_some((x, y, z))
}

/// Von Neumann entropy (bits) of one qubit's reduced state:
/// 0 for product states, 1 for a Bell-pair qubit.
pub fn single_qubit_entropy(state: &[Complex], qubit: usize) -> Option<f64> {
    let (x, y, z) = bloch_vector(state, qubit)?;
    let r = (x * x + y * y + z * z).sqrt().min(1.0);
    let p = (1.0 + r) / 2.0;
    let q = 1.0 - p;
    let h = |t: f64| if t <= 0.0 { 0.0 } else { -t * t.log2() };
    let v = h(p) + h(q);
    fin(v).then_some(v)
}

/// Concurrence of a two-qubit pure state `a|00>+b|01>+c|10>+
/// d|11>`: `2|ad - bc|`, 0 for product states, 1 for Bell
/// states.
pub fn concurrence(state: &[Complex]) -> Option<f64> {
    if qubit_count(state)? != 2 {
        return None;
    }
    let ad = cx_mul(cx_of(state[0]), cx_of(state[3]));
    let bc = cx_mul(cx_of(state[1]), cx_of(state[2]));
    let v = 2.0 * cx_abs(cx_sub(ad, bc));
    fin(v).then_some(v.min(1.0))
}

/// Quantum Fourier transform of the state (exact dense form):
/// `|j> -> (1/sqrt(N)) Σ_k e^{2πi jk/N} |k>`.
pub fn quantum_fourier_transform(state: &[Complex]) -> Option<Vec<Complex>> {
    qubit_count(state)?;
    let n = state.len();
    let scale = 1.0 / (n as f64).sqrt();
    let mut out = vec![cx(0.0, 0.0); n];
    for (k, slot) in out.iter_mut().enumerate() {
        let mut acc = (0.0, 0.0);
        for (j, amp) in state.iter().enumerate() {
            let angle = 2.0 * std::f64::consts::PI * ((j * k) % n) as f64 / n as f64;
            acc = cx_add(acc, cx_mul(cx_of(*amp), (angle.cos(), angle.sin())));
        }
        *slot = complex_of((acc.0 * scale, acc.1 * scale));
    }
    qubit_count(&out)?;
    Some(out)
}

/// Inverse quantum Fourier transform.
pub fn inverse_quantum_fourier_transform(state: &[Complex]) -> Option<Vec<Complex>> {
    qubit_count(state)?;
    let n = state.len();
    let scale = 1.0 / (n as f64).sqrt();
    let mut out = vec![cx(0.0, 0.0); n];
    for (k, slot) in out.iter_mut().enumerate() {
        let mut acc = (0.0, 0.0);
        for (j, amp) in state.iter().enumerate() {
            let angle = -2.0 * std::f64::consts::PI * ((j * k) % n) as f64 / n as f64;
            acc = cx_add(acc, cx_mul(cx_of(*amp), (angle.cos(), angle.sin())));
        }
        *slot = complex_of((acc.0 * scale, acc.1 * scale));
    }
    qubit_count(&out)?;
    Some(out)
}

/// Optimal Grover iteration count for `marked` solutions among
/// `2^qubits` states: `round(π/4 * sqrt(N/marked) - 1/2)`,
/// at least 0.
pub fn grover_optimal_iterations(qubits: usize, marked: usize) -> Option<usize> {
    if qubits == 0 || qubits > MAX_QUBITS || marked == 0 || marked > (1usize << qubits) {
        return None;
    }
    let n = (1usize << qubits) as f64;
    let k = (std::f64::consts::PI / 4.0 * (n / marked as f64).sqrt() - 0.5).round();
    if !fin(k) || k < 0.0 {
        return Some(0);
    }
    Some(k as usize)
}

/// Run Grover search from the uniform superposition: phase
/// oracle marking `marked`, then diffusion, `iterations`
/// times (the optimal count when `None`). Returns the final
pub fn grover_search(
    qubits: usize,
    marked: &[usize],
    iterations: Option<usize>,
) -> Option<Vec<Complex>> {
    if qubits == 0 || qubits > MAX_QUBITS || marked.is_empty() {
        return None;
    }
    let n = 1usize << qubits;
    let mut seen = BTreeSet::new();
    if marked.iter().any(|&m| m >= n || !seen.insert(m)) {
        return None;
    }
    let iters = match iterations {
        Some(k) => {
            if k > 100_000 {
                return None;
            }
            k
        }
        None => grover_optimal_iterations(qubits, marked.len())?,
    };
    let mut state = quantum_uniform_state(qubits)?;
    for _ in 0..iters {
        for &m in marked {
            state[m].re = -state[m].re;
            state[m].im = -state[m].im;
        }
        let mean_re: f64 = state.iter().map(|z| z.re).sum::<f64>() / n as f64;
        let mean_im: f64 = state.iter().map(|z| z.im).sum::<f64>() / n as f64;
        for amp in state.iter_mut() {
            amp.re = 2.0 * mean_re - amp.re;
            amp.im = 2.0 * mean_im - amp.im;
        }
    }
    qubit_count(&state)?;
    Some(state)
}

/// Deutsch–Jozsa: given the truth table of a promised
/// constant-or-balanced `f: {0,1}^qubits -> {0,1}` (length
/// `2^qubits`), run the circuit (phase kickback form) and
pub fn deutsch_jozsa(truth_table: &[bool]) -> Option<bool> {
    let n = truth_table.len();
    if n < 2 || n > (1usize << MAX_QUBITS) || !n.is_power_of_two() {
        return None;
    }
    let ones = truth_table.iter().filter(|&&f| f).count();
    if ones != 0 && ones != n && ones * 2 != n {
        return None;
    }
    let qubits = n.trailing_zeros() as usize;
    let mut state = quantum_uniform_state(qubits)?;
    for (i, &f) in truth_table.iter().enumerate() {
        if f {
            state[i].re = -state[i].re;
        }
    }
    for q in 0..qubits {
        state = apply_single_qubit_gate(&state, q, gate_hadamard())?;
    }
    let p_zero = state[0].re * state[0].re + state[0].im * state[0].im;
    Some(p_zero > 0.5)
}

/// Bernstein–Vazirani: recover the secret string `s` from the
/// phase oracle `f(x) = s·x (mod 2)` by running the circuit
/// for the given secret and reading the certain outcome.
pub fn bernstein_vazirani(qubits: usize, secret: usize) -> Option<usize> {
    if qubits == 0 || qubits > MAX_QUBITS || secret >= (1usize << qubits) {
        return None;
    }
    let mut state = quantum_uniform_state(qubits)?;
    for (x, amp) in state.iter_mut().enumerate() {
        if (x & secret).count_ones() % 2 == 1 {
            amp.re = -amp.re;
        }
    }
    for q in 0..qubits {
        state = apply_single_qubit_gate(&state, q, gate_hadamard())?;
    }
    let probs = quantum_probabilities(&state)?;
    let (best, &p) = probs
        .iter()
        .enumerate()
        .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))?;
    if p < 1.0 - 1e-9 {
        return None;
    }
    Some(best)
}

/// Seeded measurement: sample one basis outcome by the Born
/// rule with the Leap-8 SplitMix64 stream.
pub fn quantum_measure_seeded(state: &[Complex], seed: u64) -> Option<usize> {
    let probs = quantum_probabilities(state)?;
    let mut rng = SplitMix64::new(seed);
    let u = (rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64;
    let mut acc = 0.0;
    for (i, p) in probs.iter().enumerate() {
        acc += p;
        if u < acc {
            return Some(i);
        }
    }
    Some(probs.len() - 1)
}

/// Seeded measurement counts over `shots` independent samples
/// from the same state (state itself is not collapsed).
pub fn quantum_measurement_counts(state: &[Complex], shots: usize, seed: u64) -> Option<Vec<u64>> {
    let probs = quantum_probabilities(state)?;
    if shots == 0 || shots > MAX_MEASUREMENT_SHOTS {
        return None;
    }
    let mut cumulative = Vec::with_capacity(probs.len());
    let mut acc = 0.0;
    for p in &probs {
        acc += p;
        cumulative.push(acc);
    }
    let mut rng = SplitMix64::new(seed);
    let mut counts = vec![0u64; probs.len()];
    for _ in 0..shots {
        let u = (rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64;
        let idx = cumulative
            .iter()
            .position(|&c| u < c)
            .unwrap_or(probs.len() - 1);
        counts[idx] += 1;
    }
    Some(counts)
}

// ----------------------------------------------------------------
// Orbital mechanics
// ----------------------------------------------------------------

fn vec3_finite(v: [f64; 3]) -> bool {
    v.iter().all(|x| fin(*x))
}
fn vec3_norm(v: [f64; 3]) -> f64 {
    // Scaled: the raw squared norm over/underflowed for
    // components near 1e200 / 1e-200 although the norm
    // itself is representable.
    let scale = v.iter().fold(0.0f64, |acc, x| acc.max(x.abs()));
    if scale == 0.0 {
        return 0.0;
    }
    scale
        * v.iter()
            .map(|x| (x / scale) * (x / scale))
            .sum::<f64>()
            .sqrt()
}
fn vec3_dot(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}
fn vec3_cross(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

/// Solve Kepler's equation `M = E - e sin E` for eccentric
/// anomaly `E` (elliptic, `0 <= e < 1`) by safeguarded Newton
/// iteration; `E` is returned on the same revolution branch
pub fn kepler_solve_elliptic(mean_anomaly: f64, eccentricity: f64) -> Option<f64> {
    if !fin(mean_anomaly) || !fin(eccentricity) || !(0.0..1.0).contains(&eccentricity) {
        return None;
    }
    let turns = (mean_anomaly / (2.0 * std::f64::consts::PI)).round();
    let m = mean_anomaly - turns * 2.0 * std::f64::consts::PI;
    // Bracket [m-1, m+1] (E = m + e sin E, e < 1) with
    // safeguarded Newton: plain Newton from +pi diverged
    // for m < 0, e -> 1 (first step lands where f' ~ 0,
    // next jumps hundreds of radians) and refused.
    let (mut lo, mut hi) = (m - 1.0, m + 1.0);
    let mut e_anom = if eccentricity < 0.8 {
        m
    } else {
        std::f64::consts::PI.copysign(m)
    }
    .clamp(lo, hi);
    for _ in 0..200 {
        let f = e_anom - eccentricity * e_anom.sin() - m;
        if f > 0.0 {
            hi = e_anom;
        } else if f < 0.0 {
            lo = e_anom;
        } else {
            break;
        }
        if hi - lo <= 1e-15 {
            e_anom = 0.5 * (lo + hi);
            break;
        }
        let fp = 1.0 - eccentricity * e_anom.cos();
        let newton = e_anom - f / fp;
        e_anom = if newton > lo && newton < hi {
            newton
        } else {
            0.5 * (lo + hi)
        };
    }
    let v = e_anom + turns * 2.0 * std::f64::consts::PI;
    fin(v).then_some(v)
}

/// Solve hyperbolic Kepler's equation `M = e sinh H - H` for
/// `H` (`e > 1`) by bracketed Newton on the scaled equation
/// `sinh H - H/e = M/e`, so neither `2M/e` nor `e sinh H`
/// materialises (both overflowed, refusing representable H
/// at M = 1e308 and at e = 1e308).
pub fn kepler_solve_hyperbolic(mean_anomaly: f64, eccentricity: f64) -> Option<f64> {
    if !fin(mean_anomaly) || !fin(eccentricity) || eccentricity <= 1.0 {
        return None;
    }
    if mean_anomaly == 0.0 {
        return Some(0.0);
    }
    let sign = mean_anomaly.signum();
    let m = mean_anomaly.abs();
    let e = eccentricity;
    let r = m / e;
    if r == 0.0 {
        // H ~ M/(e-1) is below the subnormal floor.
        return Some(0.0);
    }
    let g = |h: f64| h.sinh() - h / e - r;
    let mut lo = 0.0f64;
    let mut hi = if r > 1.0 {
        (2.0f64.ln() + m.ln() - e.ln() + 1.0).max(1.0)
    } else {
        1.0
    };
    while g(hi) < 0.0 {
        hi *= 2.0;
        if hi > 2000.0 {
            break;
        }
    }
    let mut h = if r > 1.0 {
        (2.0f64.ln() + m.ln() - e.ln()).clamp(lo, hi)
    } else {
        r.min(hi)
    };
    for _ in 0..300 {
        let gv = g(h);
        if gv > 0.0 {
            hi = h;
        } else if gv < 0.0 {
            lo = h;
        } else {
            break;
        }
        if hi - lo <= 1e-15 * (1.0 + h) {
            h = 0.5 * (lo + hi);
            break;
        }
        let gp = h.cosh() - 1.0 / e;
        let newton = if gp.is_finite() && gp > 0.0 {
            h - gv / gp
        } else {
            f64::NAN
        };
        h = if newton > lo && newton < hi {
            newton
        } else {
            0.5 * (lo + hi)
        };
    }
    fin(sign * h).then_some(sign * h)
}

/// Barker's equation for parabolic orbits: solve
/// `s + s^3/3 = m` for `s = tan(nu/2)` in closed form
/// (Cardano), so `nu = 2 atan(s)`.
pub fn barker_solve(m: f64) -> Option<f64> {
    if !fin(m) {
        return None;
    }
    // s^3 + 3s - 3m = 0; Cardano with real cube roots.
    // For large |m| the discriminant squares overflow and
    // 1.5m + disc overflows too: factor m out and use
    // s = u - 1/u with u = cbrt(1.5m + disc) (odd in m).
    let s = if m.abs() > 1.0 {
        let am = m.abs();
        let u = am.cbrt() * (1.5 + (2.25 + 1.0 / (am * am)).sqrt()).cbrt();
        (u - 1.0 / u).copysign(m)
    } else {
        // Newton from s = m: the Cardano cube roots are ~+-1
        // and cancel to s ~ m, losing ~log10(1/|m|) digits
        // (m = 1e-12 read 0.25% low, proof20). f(s) =
        // (s - m) + s^3/3 keeps the small residual exact.
        let mut s = m;
        for _ in 0..50 {
            let step = ((s - m) + s * s * s / 3.0) / (1.0 + s * s);
            s -= step;
            if step.abs() <= f64::EPSILON * s.abs() {
                break;
            }
        }
        s
    };
    fin(s).then_some(s)
}

/// True anomaly from eccentric anomaly (elliptic).
pub fn true_from_eccentric_anomaly(eccentric_anomaly: f64, eccentricity: f64) -> Option<f64> {
    if !fin(eccentric_anomaly) || !fin(eccentricity) || !(0.0..1.0).contains(&eccentricity) {
        return None;
    }
    let nu = 2.0
        * (((1.0 + eccentricity) / (1.0 - eccentricity)).sqrt() * (eccentric_anomaly / 2.0).tan())
            .atan();
    // atan loses the revolution; restore quadrant of E.
    let turns = (eccentric_anomaly / (2.0 * std::f64::consts::PI)).floor();
    let mut v = nu + turns * 2.0 * std::f64::consts::PI;
    let e_mod = eccentric_anomaly - turns * 2.0 * std::f64::consts::PI;
    if e_mod > std::f64::consts::PI && v < turns * 2.0 * std::f64::consts::PI {
        v += 2.0 * std::f64::consts::PI;
    }
    fin(v).then_some(v)
}

/// Eccentric anomaly from true anomaly (elliptic).
pub fn eccentric_from_true_anomaly(true_anomaly: f64, eccentricity: f64) -> Option<f64> {
    if !fin(true_anomaly) || !fin(eccentricity) || !(0.0..1.0).contains(&eccentricity) {
        return None;
    }
    let turns = (true_anomaly / (2.0 * std::f64::consts::PI)).floor();
    let nu = true_anomaly - turns * 2.0 * std::f64::consts::PI;
    let e_anom =
        2.0 * (((1.0 - eccentricity) / (1.0 + eccentricity)).sqrt() * (nu / 2.0).tan()).atan();
    let mut v = e_anom + turns * 2.0 * std::f64::consts::PI;
    if nu > std::f64::consts::PI && e_anom < 0.0 {
        v += 2.0 * std::f64::consts::PI;
    }
    fin(v).then_some(v)
}

/// Mean anomaly from true anomaly (elliptic), via eccentric
/// anomaly.
pub fn mean_from_true_anomaly(true_anomaly: f64, eccentricity: f64) -> Option<f64> {
    let e_anom = eccentric_from_true_anomaly(true_anomaly, eccentricity)?;
    let v = e_anom - eccentricity * e_anom.sin();
    fin(v).then_some(v)
}

/// Orbital period `2π sqrt(a^3/mu)` (elliptic, `a > 0`).
pub fn orbital_period(mu: f64, semi_major_axis: f64) -> Option<f64> {
    if !fin(mu) || !fin(semi_major_axis) || mu <= 0.0 || semi_major_axis <= 0.0 {
        return None;
    }
    let v = orbital_half_period(mu, semi_major_axis)? * 2.0;
    fin(v).then_some(v)
}

/// Half an orbital period, `pi sqrt(a^3/mu)`, scaled so
/// `a^3` cannot overflow before the square root.
fn orbital_half_period(mu: f64, semi_major_axis: f64) -> Option<f64> {
    let a = crate::numeric::ScaledFloat::from_f64(semi_major_axis);
    a.mul(a)
        .mul(a)
        .div(crate::numeric::ScaledFloat::from_f64(mu))
        .sqrt()
        .mul_f64(std::f64::consts::PI)
        .to_f64()
}

/// Vis-viva speed at radius `r` on an orbit of semi-major
/// axis `a` (`a < 0` hyperbolic, `a = ∞` parabolic — pass a
/// huge value or use [`escape_velocity`]).
pub fn vis_viva(mu: f64, r: f64, semi_major_axis: f64) -> Option<f64> {
    if !fin(mu)
        || !fin(r)
        || !fin(semi_major_axis)
        || mu <= 0.0
        || r <= 0.0
        || semi_major_axis == 0.0
    {
        return None;
    }
    // v^2 = mu (2/r - 1/a), scaled so neither 2/r nor the
    // product over/underflows before the square root.
    if semi_major_axis > 0.0 && 2.0 * semi_major_axis < r {
        return None;
    }
    if semi_major_axis > 0.0 && 2.0 * semi_major_axis == r {
        return Some(0.0);
    }
    use crate::numeric::ScaledFloat;
    // 2/r - 1/a = (2a - r)/(r a): the difference form
    // cancelled as r -> 2a (apoapsis), where 2a - r is exact
    // by Sterbenz in scaled arithmetic (proof20). The
    // factored form is also exact-signed for a < 0.
    let term = ScaledFloat::from_f64(semi_major_axis)
        .mul_f64(2.0)
        .sub(ScaledFloat::from_f64(r))
        .div(ScaledFloat::from_f64(r).mul(ScaledFloat::from_f64(semi_major_axis)));
    ScaledFloat::from_f64(mu).mul(term).sqrt().to_f64()
}

/// Circular-orbit speed `sqrt(mu/r)`.
pub fn circular_velocity(mu: f64, r: f64) -> Option<f64> {
    if !fin(mu) || !fin(r) || mu <= 0.0 || r <= 0.0 {
        return None;
    }
    let v = mu.sqrt() / r.sqrt();
    fin(v).then_some(v)
}

/// Escape speed `sqrt(2 mu/r)`.
pub fn escape_velocity(mu: f64, r: f64) -> Option<f64> {
    // The sqrt(2) factor can overflow a finite circular
    // velocity: Some(inf) is not a speed.
    let v = circular_velocity(mu, r)? * std::f64::consts::SQRT_2;
    fin(v).then_some(v)
}

/// Classical orbital elements. Angles in radians:
/// inclination in `[0, π]`, the rest in `[0, 2π)`.
/// `semi_major_axis < 0` for hyperbolic orbits.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OrbitalElements {
    pub semi_major_axis: f64,
    pub eccentricity: f64,
    pub inclination: f64,
    pub raan: f64,
    pub arg_periapsis: f64,
    pub true_anomaly: f64,
}

fn wrap_angle(x: f64) -> f64 {
    let v = x % (2.0 * std::f64::consts::PI);
    if v < 0.0 {
        v + 2.0 * std::f64::consts::PI
    } else {
        v
    }
}

/// State vectors `(r, v)` from classical elements (perifocal
/// frame rotated by `Rz(raan) Rx(i) Rz(arg_periapsis)`).
/// Refuses parabolic/degenerate geometry (`e = 1`, or true
pub fn orbital_elements_to_state(
    mu: f64,
    elements: &OrbitalElements,
) -> Option<([f64; 3], [f64; 3])> {
    let el = elements;
    if !fin(mu)
        || mu <= 0.0
        || !fin(el.semi_major_axis)
        || !fin(el.eccentricity)
        || !fin(el.inclination)
        || !fin(el.raan)
        || !fin(el.arg_periapsis)
        || !fin(el.true_anomaly)
        || el.semi_major_axis == 0.0
        || el.eccentricity < 0.0
        || (el.eccentricity - 1.0).abs() <= 1e-12
    {
        return None;
    }
    // Elliptic needs a>0, hyperbolic a<0.
    if (el.eccentricity < 1.0) != (el.semi_major_axis > 0.0) {
        return None;
    }
    let p = el.semi_major_axis * (1.0 - el.eccentricity * el.eccentricity);
    if p <= 0.0 || !fin(p) {
        return None;
    }
    let (sin_nu, cos_nu) = el.true_anomaly.sin_cos();
    let denom = 1.0 + el.eccentricity * cos_nu;
    if denom <= 1e-12 {
        return None;
    }
    let r_mag = p / denom;
    let r_pf = [r_mag * cos_nu, r_mag * sin_nu, 0.0];
    let v_scale = (mu / p).sqrt();
    let v_pf = [-v_scale * sin_nu, v_scale * (el.eccentricity + cos_nu), 0.0];
    let (so, co) = el.raan.sin_cos();
    let (si, ci) = el.inclination.sin_cos();
    let (sw, cw) = el.arg_periapsis.sin_cos();
    // R = Rz(raan) Rx(i) Rz(argp), applied column-wise.
    let rot = [
        [co * cw - so * sw * ci, -co * sw - so * cw * ci, so * si],
        [so * cw + co * sw * ci, -so * sw + co * cw * ci, -co * si],
        [sw * si, cw * si, ci],
    ];
    let apply = |u: [f64; 3]| -> [f64; 3] {
        [
            rot[0][0] * u[0] + rot[0][1] * u[1] + rot[0][2] * u[2],
            rot[1][0] * u[0] + rot[1][1] * u[1] + rot[1][2] * u[2],
            rot[2][0] * u[0] + rot[2][1] * u[1] + rot[2][2] * u[2],
        ]
    };
    let (r, v) = (apply(r_pf), apply(v_pf));
    (vec3_finite(r) && vec3_finite(v)).then_some((r, v))
}

/// Classical elements from state vectors. Circular orbits
/// report `arg_periapsis = 0` with true anomaly measured from
/// the node (or +x axis if also equatorial); equatorial orbits
pub fn state_to_orbital_elements(mu: f64, r: [f64; 3], v: [f64; 3]) -> Option<OrbitalElements> {
    if !fin(mu) || mu <= 0.0 || !vec3_finite(r) || !vec3_finite(v) {
        return None;
    }
    // Work with r and v in units of their largest
    // components: the unscaled norm over/underflowed on
    // exact circular orbits at 1e200 / 1e-200 scale, and
    // every quantity below is either scale-invariant
    // (angles, eccentricity) or recovered from one
    // dimensionless ratio alpha = mu / (R * V^2).
    let r_scale = r.iter().fold(0.0f64, |acc, x| acc.max(x.abs()));
    let v_scale = v.iter().fold(0.0f64, |acc, x| acc.max(x.abs()));
    if r_scale == 0.0 || v_scale == 0.0 {
        return None;
    }
    let r_hat = [r[0] / r_scale, r[1] / r_scale, r[2] / r_scale];
    let v_hat = [v[0] / v_scale, v[1] / v_scale, v[2] / v_scale];
    let r_hat_mag = vec3_norm(r_hat);
    let v_hat_mag = vec3_norm(v_hat);
    let h = vec3_cross(r_hat, v_hat);
    let h_mag = vec3_norm(h);
    if h_mag <= 1e-12 * r_hat_mag * v_hat_mag {
        return None; // rectilinear trajectory
    }
    // alpha via mantissa/exponent parts, so forming it
    // cannot over/underflow before the ratio is taken.
    // alpha = inf / ~0 are the gravity-dominated /
    // kinetic-dominated limits and the formulas below
    // degrade to those limits.
    let decompose = |x: f64| {
        let e = x.log2().floor();
        (x / e.exp2(), e)
    };
    let (mu_m, mu_e) = decompose(mu);
    let (r_m, r_e) = decompose(r_scale);
    let (v_m, v_e) = decompose(v_scale);
    let alpha_m = mu_m / (r_m * v_m * v_m);
    let alpha_e = mu_e - r_e - 2.0 * v_e;
    let alpha = if alpha_e > 1023.0 {
        f64::INFINITY
    } else if alpha_e < -1074.0 {
        f64::MIN_POSITIVE
    } else {
        let alpha = alpha_m * alpha_e.exp2();
        if alpha == 0.0 {
            f64::MIN_POSITIVE
        } else {
            alpha
        }
    };
    // 1/a = (1/R) * D with D dimensionless; the parabolic
    // refusal |energy| <= 1e-12 * mu/r_mag is
    // |D| <= 2e-12 / r_hat_mag in these units.
    let d_hat = 2.0 / r_hat_mag - (v_hat_mag * v_hat_mag) / alpha;
    if d_hat.abs() <= 2e-12 / r_hat_mag {
        return None; // parabolic: a infinite
    }
    let a = r_scale / d_hat;
    // Eccentricity vector points at periapsis:
    // (v x h_vec)/mu - r/r_mag in scaled units.
    let vh = vec3_cross(v_hat, h);
    let e_vec = [
        vh[0] / alpha - r_hat[0] / r_hat_mag,
        vh[1] / alpha - r_hat[1] / r_hat_mag,
        vh[2] / alpha - r_hat[2] / r_hat_mag,
    ];
    // Norm and direction separately, so a huge or tiny
    // eccentricity still gives a usable periapsis angle.
    let e_scale = e_vec.iter().fold(0.0f64, |acc, x| acc.max(x.abs()));
    let (e, e_hat, e_hat_mag) = if e_scale == 0.0 {
        (0.0, [0.0; 3], 0.0)
    } else if !fin(e_scale) {
        return None;
    } else {
        let e_hat = [e_vec[0] / e_scale, e_vec[1] / e_scale, e_vec[2] / e_scale];
        let e_hat_mag = vec3_norm(e_hat);
        (e_scale * e_hat_mag, e_hat, e_hat_mag)
    };
    let inclination = (h[2] / h_mag).clamp(-1.0, 1.0).acos();
    let node = [-h[1], h[0], 0.0];
    let node_mag = vec3_norm(node);
    let equatorial = node_mag <= 1e-10 * h_mag;
    let raan = if equatorial {
        0.0
    } else {
        wrap_angle(
            (node[0] / node_mag).clamp(-1.0, 1.0).acos() * if node[1] < 0.0 { -1.0 } else { 1.0 },
        )
    };
    let circular = e <= 1e-10;
    let angle_from = |reference: [f64; 3], ref_mag: f64, target: [f64; 3], target_mag: f64| {
        let cosang = (vec3_dot(reference, target) / (ref_mag * target_mag)).clamp(-1.0, 1.0);
        let mut ang = cosang.acos();
        if vec3_dot(vec3_cross(reference, target), h) < 0.0 {
            ang = -ang;
        }
        wrap_angle(ang)
    };
    let (arg_periapsis, true_anomaly) = if circular {
        let nu = if equatorial {
            angle_from([1.0, 0.0, 0.0], 1.0, r_hat, r_hat_mag)
        } else {
            angle_from(node, node_mag, r_hat, r_hat_mag)
        };
        (0.0, nu)
    } else {
        let argp = if equatorial {
            angle_from([1.0, 0.0, 0.0], 1.0, e_hat, e_hat_mag)
        } else {
            angle_from(node, node_mag, e_hat, e_hat_mag)
        };
        let nu = angle_from(e_hat, e_hat_mag, r_hat, r_hat_mag);
        (argp, nu)
    };
    let el = OrbitalElements {
        semi_major_axis: a,
        eccentricity: e,
        inclination,
        raan,
        arg_periapsis,
        true_anomaly,
    };
    (fin(el.semi_major_axis)
        && el.semi_major_axis != 0.0
        && fin(el.eccentricity)
        && fin(el.inclination)
        && fin(el.raan)
        && fin(el.arg_periapsis)
        && fin(el.true_anomaly))
    .then_some(el)
}

/// Hohmann transfer between coplanar circular orbits.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HohmannTransfer {
    pub dv1: f64,
    pub dv2: f64,
    pub total_dv: f64,
    pub transfer_time: f64,
    pub transfer_semi_major_axis: f64,
}

/// Hohmann transfer from circular radius `r1` to `r2`
/// (either direction; burns reported as magnitudes).
pub fn hohmann_transfer(mu: f64, r1: f64, r2: f64) -> Option<HohmannTransfer> {
    if !fin(mu) || !fin(r1) || !fin(r2) || mu <= 0.0 || r1 <= 0.0 || r2 <= 0.0 {
        return None;
    }
    let a_t = r1 / 2.0 + r2 / 2.0;
    let dv1 = (vis_viva(mu, r1, a_t)? - circular_velocity(mu, r1)?).abs();
    let dv2 = (circular_velocity(mu, r2)? - vis_viva(mu, r2, a_t)?).abs();
    let transfer_time = orbital_half_period(mu, a_t)?;
    let out = HohmannTransfer {
        dv1,
        dv2,
        total_dv: dv1 + dv2,
        transfer_time,
        transfer_semi_major_axis: a_t,
    };
    (fin(out.total_dv) && fin(out.transfer_time)).then_some(out)
}

/// Bi-elliptic transfer `r1 -> rb -> r2` total delta-v and
/// time (three burns, magnitudes). Beats Hohmann for large
/// radius ratios when `rb` is large.
pub fn bielliptic_transfer(mu: f64, r1: f64, rb: f64, r2: f64) -> Option<(f64, f64)> {
    if !fin(mu) || !fin(r1) || !fin(rb) || !fin(r2) || mu <= 0.0 || r1 <= 0.0 || r2 <= 0.0 {
        return None;
    }
    if rb < r1.max(r2) {
        return None;
    }
    let a1 = r1 / 2.0 + rb / 2.0;
    let a2 = r2 / 2.0 + rb / 2.0;
    let dv1 = (vis_viva(mu, r1, a1)? - circular_velocity(mu, r1)?).abs();
    let dv2 = (vis_viva(mu, rb, a2)? - vis_viva(mu, rb, a1)?).abs();
    let dv3 = (circular_velocity(mu, r2)? - vis_viva(mu, r2, a2)?).abs();
    let time = orbital_half_period(mu, a1)? + orbital_half_period(mu, a2)?;
    let total = dv1 + dv2 + dv3;
    (fin(total) && fin(time)).then_some((total, time))
}

fn stumpff(z: f64) -> Option<(f64, f64)> {
    if !fin(z) {
        return None;
    }
    if z > 1e-6 {
        let s = z.sqrt();
        Some(((1.0 - s.cos()) / z, (s - s.sin()) / (s * z)))
    } else if z < -1e-6 {
        let s = (-z).sqrt();
        Some(((s.cosh() - 1.0) / (-z), (s.sinh() - s) / (s * (-z))))
    } else {
        // Series: C = 1/2 - z/24 + z^2/720 - ...,
        //         S = 1/6 - z/120 + z^2/5040 - ...
        Some((
            0.5 - z / 24.0 + z * z / 720.0,
            1.0 / 6.0 - z / 120.0 + z * z / 5040.0,
        ))
    }
}

/// Lambert's problem by universal variables (single
/// revolution): given position vectors `r1`, `r2`, time of
/// flight and direction (`long_way` selects the transfer
/// angle past 180 degrees). Lengths are scaled by a power
/// of two to O(1) first (mu and time rescaled with them):
/// r1_mag * r2_mag and the raw dot product overflowed at
/// 1e200-scale positions although the transfer velocities
/// are ordinary.
pub fn lambert_solve(
    mu: f64,
    r1: [f64; 3],
    r2: [f64; 3],
    time_of_flight: f64,
    long_way: bool,
) -> Option<([f64; 3], [f64; 3])> {
    if !fin(mu) || mu <= 0.0 || !vec3_finite(r1) || !vec3_finite(r2) {
        return None;
    }
    if !fin(time_of_flight) || time_of_flight <= 0.0 {
        return None;
    }
    // Dimensionless form: r' = r / 2^e, mu' = 1,
    // tof' = tof * sqrt(mu) / 2^(3e/2), v = v' * sqrt(mu)
    // / 2^(e/2). Scale factors in scaled arithmetic so the
    // rescaling itself cannot overflow.
    use crate::numeric::ScaledFloat;
    let max_mag = vec3_norm(r1).max(vec3_norm(r2));
    if max_mag == 0.0 || !fin(max_mag) {
        return None;
    }
    let e = ScaledFloat::from_f64(max_mag).exponent();
    let scale_r =
        |r: [f64; 3]| r.map(|v| ScaledFloat::from_f64(v).shifted(-e).to_f64().unwrap_or(0.0));
    let sqrt_mu = mu.sqrt();
    let tof_scaled = ScaledFloat::from_f64(time_of_flight)
        .mul_f64(sqrt_mu)
        .shifted(-(3 * e).div_euclid(2))
        .mul_f64(if (3 * e).rem_euclid(2) == 1 {
            std::f64::consts::FRAC_1_SQRT_2
        } else {
            1.0
        })
        .to_f64()?;
    let (v1, v2) = lambert_solve_unit(scale_r(r1), scale_r(r2), tof_scaled, long_way)?;
    let unscale_v = |v: [f64; 3]| -> Option<[f64; 3]> {
        let mut out = [0.0; 3];
        for (o, x) in out.iter_mut().zip(v) {
            *o = ScaledFloat::from_f64(x)
                .mul_f64(sqrt_mu)
                .shifted(-e.div_euclid(2))
                .mul_f64(if e.rem_euclid(2) == 1 {
                    std::f64::consts::FRAC_1_SQRT_2
                } else {
                    1.0
                })
                .to_f64()?;
        }
        Some(out)
    };
    Some((unscale_v(v1)?, unscale_v(v2)?))
}

/// Lambert core at mu = 1 with O(1) position magnitudes.
fn lambert_solve_unit(
    r1: [f64; 3],
    r2: [f64; 3],
    time_of_flight: f64,
    long_way: bool,
) -> Option<([f64; 3], [f64; 3])> {
    let mu: f64 = 1.0;
    let (r1_mag, r2_mag) = (vec3_norm(r1), vec3_norm(r2));
    if r1_mag == 0.0 || r2_mag == 0.0 {
        return None;
    }
    let cos_dnu = (vec3_dot(r1, r2) / (r1_mag * r2_mag)).clamp(-1.0, 1.0);
    if (1.0 - cos_dnu).abs() <= 1e-12 || (1.0 + cos_dnu).abs() <= 1e-9 {
        return None;
    }
    let dnu_short = cos_dnu.acos();
    let (dnu, sin_dnu) = if long_way {
        (2.0 * std::f64::consts::PI - dnu_short, -dnu_short.sin())
    } else {
        (dnu_short, dnu_short.sin())
    };
    let _ = dnu;
    let a_param = sin_dnu * (r1_mag * r2_mag / (1.0 - cos_dnu)).sqrt();
    if a_param.abs() <= 1e-12 || !fin(a_param) {
        return None;
    }
    // Time of flight as a function of z = a * (delta E)^2-ish
    // universal variable; monotonically increasing in z.
    let tof_of_z = |z: f64| -> Option<(f64, f64)> {
        let (c, s) = stumpff(z)?;
        if c <= 0.0 {
            return None;
        }
        let y = r1_mag + r2_mag + a_param * (z * s - 1.0) / c.sqrt();
        if y < 0.0 || !fin(y) {
            return None;
        }
        let x = (y / c).sqrt();
        let tof = (x.powi(3) * s + a_param * y.sqrt()) / mu.sqrt();
        (fin(tof) && tof > 0.0).then_some((tof, y))
    };
    // Bracket by doubling from z = 0: tof increases with z on
    // the single-revolution branch (z < (2pi)^2); very negative
    // z makes y negative, which acts as tof -> 0.
    let z_max = 4.0 * std::f64::consts::PI.powi(2) * (1.0 - 1e-12);
    let (tof0, _) = tof_of_z(0.0)?;
    let (mut z_lo, mut z_hi) = if tof0 <= time_of_flight {
        let mut lo = 0.0_f64;
        let mut step = 1.0;
        loop {
            let hi = (lo + step).min(z_max);
            match tof_of_z(hi) {
                Some((tof, _)) if tof < time_of_flight && hi < z_max => {
                    lo = hi;
                    step *= 2.0;
                }
                _ => break (lo, hi),
            }
            if step > 1e6 {
                return None;
            }
        }
    } else {
        let mut hi = 0.0_f64;
        let mut step = 1.0;
        loop {
            let lo = hi - step;
            match tof_of_z(lo) {
                Some((tof, _)) if tof > time_of_flight => {
                    hi = lo;
                    step *= 2.0;
                }
                _ => break (lo, hi),
            }
            if step > 1e7 {
                return None;
            }
        }
    };
    let mut y_solution = None;
    for _ in 0..200 {
        let z_mid = 0.5 * (z_lo + z_hi);
        match tof_of_z(z_mid) {
            Some((tof, y)) => {
                y_solution = Some(y);
                if (tof - time_of_flight).abs() <= 1e-10 * time_of_flight.max(1.0) {
                    break;
                }
                if tof < time_of_flight {
                    z_lo = z_mid;
                } else {
                    z_hi = z_mid;
                }
            }
            // y < 0 region lies below the root.
            None => z_lo = z_mid,
        }
    }
    let y = y_solution?;
    let f = 1.0 - y / r1_mag;
    let g = a_param * (y / mu).sqrt();
    let gdot = 1.0 - y / r2_mag;
    if g.abs() <= 1e-12 || !fin(g) {
        return None;
    }
    let v1 = [
        (r2[0] - f * r1[0]) / g,
        (r2[1] - f * r1[1]) / g,
        (r2[2] - f * r1[2]) / g,
    ];
    let v2 = [
        (gdot * r2[0] - r1[0]) / g,
        (gdot * r2[1] - r1[1]) / g,
        (gdot * r2[2] - r1[2]) / g,
    ];
    (vec3_finite(v1) && vec3_finite(v2)).then_some((v1, v2))
}

/// Tsiolkovsky rocket equation: delta-v from specific impulse
/// (seconds), initial and final mass.
pub fn rocket_delta_v(isp_seconds: f64, initial_mass: f64, final_mass: f64) -> Option<f64> {
    if !fin(isp_seconds) || !fin(initial_mass) || !fin(final_mass) {
        return None;
    }
    if isp_seconds <= 0.0 || initial_mass <= 0.0 || final_mass <= 0.0 || final_mass > initial_mass {
        return None;
    }
    // ln ratio without forming the ratio (it overflows
    // for a subnormal final mass), log1p near ratio 1.
    let ln_ratio = if initial_mass <= 2.0 * final_mass {
        ((initial_mass - final_mass) / final_mass).ln_1p()
    } else {
        initial_mass.ln() - final_mass.ln()
    };
    crate::numeric::ScaledFloat::from_f64(isp_seconds)
        .mul_f64(9.80665)
        .mul_f64(ln_ratio)
        .to_f64()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64, tol: f64) {
        assert!((a - b).abs() <= tol, "{a} != {b} (tol {tol})");
    }
    fn vec_approx(a: &[f64], b: &[f64], tol: f64) {
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(b) {
            approx(*x, *y, tol);
        }
    }

    #[test]
    fn orthogonal_polynomial_values() {
        approx(legendre_p(2, 0.5).unwrap(), -0.125, 1e-15);
        approx(legendre_p(3, 0.5).unwrap(), -0.4375, 1e-15);
        approx(legendre_p(5, 1.0).unwrap(), 1.0, 1e-15);
        let (p, dp) = legendre_p_and_deriv(3, 1.0).unwrap();
        approx(p, 1.0, 1e-15);
        approx(dp, 6.0, 1e-12);
        let (_, dp) = legendre_p_and_deriv(2, 0.5).unwrap();
        approx(dp, 1.5, 1e-12); // P2' = 3x
        approx(
            associated_legendre(2, 1, 0.5).unwrap(),
            -1.299_038_105_676_658,
            1e-12,
        );
        approx(associated_legendre(2, 2, 0.0).unwrap(), 3.0, 1e-12);
        approx(hermite_physicists(3, 2.0).unwrap(), 40.0, 1e-12);
        approx(hermite_probabilists(3, 2.0).unwrap(), 2.0, 1e-12);
        approx(hermite_probabilists(4, 1.0).unwrap(), -2.0, 1e-12);
        approx(laguerre_generalized(2, 0.0, 1.0).unwrap(), -0.5, 1e-15);
        approx(laguerre_generalized(1, 1.0, 0.5).unwrap(), 1.5, 1e-15);
        approx(jacobi_p(1, 1.0, 0.0, 1.0).unwrap(), 2.0, 1e-15);
        approx(
            jacobi_p(4, 0.0, 0.0, 0.3).unwrap(),
            legendre_p(4, 0.3).unwrap(),
            1e-12,
        );
        assert!(legendre_p(MAX_ORTH_POLY_DEGREE + 1, 0.0).is_none());
        assert!(legendre_p(2, f64::NAN).is_none());
        assert!(jacobi_p(2, -1.0, 0.0, 0.0).is_none());
        assert!(associated_legendre(2, 3, 0.0).is_none());
        assert!(associated_legendre(2, 1, 1.5).is_none());
    }

    #[test]
    fn spherical_harmonics_known_values() {
        let y00 = spherical_harmonic(0, 0, 0.7, 1.3).unwrap();
        approx(y00.re, 1.0 / (4.0 * std::f64::consts::PI).sqrt(), 1e-14);
        approx(y00.im, 0.0, 1e-15);
        let y10 = spherical_harmonic(1, 0, 0.0, 0.0).unwrap();
        approx(y10.re, (3.0 / (4.0 * std::f64::consts::PI)).sqrt(), 1e-14);
        let y11 = spherical_harmonic(1, 1, std::f64::consts::FRAC_PI_2, 0.0).unwrap();
        approx(y11.re, -(3.0 / (8.0 * std::f64::consts::PI)).sqrt(), 1e-14);
        let ym11 = spherical_harmonic(1, -1, std::f64::consts::FRAC_PI_2, 0.0).unwrap();
        approx(ym11.re, (3.0 / (8.0 * std::f64::consts::PI)).sqrt(), 1e-14);
        assert!(spherical_harmonic(1, 2, 0.0, 0.0).is_none());
        assert!(spherical_harmonic(1, 0, 4.0, 0.0).is_none());
    }

    #[test]
    fn gauss_rules_exact_moments() {
        let (x, w) = gauss_legendre(2).unwrap();
        vec_approx(
            &x,
            &[-0.577_350_269_189_625_8, 0.577_350_269_189_625_8],
            1e-14,
        );
        vec_approx(&w, &[1.0, 1.0], 1e-14);
        let (x, w) = gauss_legendre(5).unwrap();
        approx(w.iter().sum(), 2.0, 1e-13);
        let moment8: f64 = x.iter().zip(&w).map(|(xi, wi)| wi * xi.powi(8)).sum();
        approx(moment8, 2.0 / 9.0, 1e-13); // exact: degree 8 <= 2*5-1
        let (x, w) = gauss_hermite(3).unwrap();
        approx(w.iter().sum(), std::f64::consts::PI.sqrt(), 1e-13);
        let m2: f64 = x.iter().zip(&w).map(|(xi, wi)| wi * xi * xi).sum();
        approx(m2, std::f64::consts::PI.sqrt() / 2.0, 1e-13);
        let (x, w) = gauss_laguerre(2).unwrap();
        vec_approx(&x, &[2.0 - 2.0_f64.sqrt(), 2.0 + 2.0_f64.sqrt()], 1e-13);
        let m3: f64 = x.iter().zip(&w).map(|(xi, wi)| wi * xi.powi(3)).sum();
        approx(m3, 6.0, 1e-12); // ∫ e^-x x^3 = 3!
        let (_, w) = gauss_laguerre_generalized(4, 1.0).unwrap();
        approx(w.iter().sum(), 1.0, 1e-12); // Gamma(2) = 1
        let (xj, wj) = gauss_jacobi(6, 0.0, 0.0).unwrap();
        let (xl, wl) = gauss_legendre(6).unwrap();
        vec_approx(&xj, &xl, 1e-12);
        vec_approx(&wj, &wl, 1e-12);
        let (_, w) = gauss_jacobi(4, 1.0, 0.0).unwrap();
        approx(w.iter().sum(), 2.0, 1e-12);
        let (_, w) = gauss_chebyshev_first(7).unwrap();
        approx(w.iter().sum(), std::f64::consts::PI, 1e-13);
        let (x, w) = gauss_chebyshev_second(3).unwrap();
        approx(w.iter().sum(), std::f64::consts::PI / 2.0, 1e-13);
        vec_approx(
            &x,
            &[-0.707_106_781_186_547_6, 0.0, 0.707_106_781_186_547_6],
            1e-14,
        );
        assert!(gauss_legendre(0).is_none());
        assert!(gauss_hermite(MAX_GAUSS_ORDER + 1).is_none());
        assert!(gauss_jacobi(3, -1.0, 0.0).is_none());
    }

    #[test]
    fn legendre_expansion_roundtrip() {
        let coeffs = legendre_expansion(|x| x * x, 2).unwrap();
        vec_approx(&coeffs, &[1.0 / 3.0, 0.0, 2.0 / 3.0], 1e-13);
        approx(legendre_series_eval(&coeffs, 0.5).unwrap(), 0.25, 1e-13);
        let coeffs = legendre_expansion(|x| x.exp(), 12).unwrap();
        approx(
            legendre_series_eval(&coeffs, 0.3).unwrap(),
            0.3_f64.exp(),
            1e-10,
        );
        assert!(legendre_expansion(|_| f64::NAN, 2).is_none());
        assert!(legendre_series_eval(&[], 0.0).is_none());
    }

    #[test]
    fn arnoldi_and_lanczos_relations() {
        let a = vec![
            vec![4.0, 1.0, 0.0],
            vec![1.0, 3.0, 1.0],
            vec![0.0, 1.0, 2.0],
        ];
        let arn = arnoldi(&a, &[1.0, 2.0, 3.0], 3).unwrap();
        // A V = V H (breakdown or full: compare on completed cols).
        let cols = arn.h[0].len();
        for j in 0..cols {
            let av = mat_vec(&a, &arn.v[j]);
            for i in 0..3 {
                let vh: f64 = (0..arn.v.len()).map(|k| arn.v[k][i] * arn.h[k][j]).sum();
                approx(av[i], vh, 1e-10);
            }
        }
        for i in 0..arn.v.len() {
            approx(norm(&arn.v[i]), 1.0, 1e-12);
        }
        let lz = lanczos(
            &[
                vec![1.0, 0.0, 0.0],
                vec![0.0, 2.0, 0.0],
                vec![0.0, 0.0, 3.0],
            ],
            &[1.0, 1.0, 1.0],
            3,
        )
        .unwrap();
        vec_approx(&lanczos_ritz_values(&lz).unwrap(), &[1.0, 2.0, 3.0], 1e-10);
        assert!(lanczos(&[vec![1.0, 2.0], vec![0.0, 1.0]], &[1.0, 0.0], 2).is_none());
        assert!(arnoldi(&a, &[0.0, 0.0, 0.0], 2).is_none());
        assert!(arnoldi(&a, &[1.0, 0.0], 2).is_none());
    }

    #[test]
    fn hessenberg_and_gmres() {
        let a = vec![
            vec![2.0, 1.0, 3.0, 0.0],
            vec![1.0, 5.0, 1.0, 2.0],
            vec![0.0, 2.0, 4.0, 1.0],
            vec![3.0, 0.0, 1.0, 6.0],
        ];
        let (h, q) = hessenberg_reduction(&a).unwrap();
        approx(h[2][0], 0.0, 1e-12);
        approx(h[3][0], 0.0, 1e-12);
        approx(h[3][1], 0.0, 1e-12);
        for i in 0..4 {
            for j in 0..4 {
                let recon: f64 = (0..4)
                    .map(|k| (0..4).map(|l| q[i][k] * h[k][l] * q[j][l]).sum::<f64>())
                    .sum();
                approx(recon, a[i][j], 1e-10);
            }
        }
        // Solve with known solution x = [1, -1, 2, 0.5].
        let x_true = [1.0, -1.0, 2.0, 0.5];
        let b = mat_vec(&a, &x_true);
        let sol = gmres(&a, &b, &[0.0; 4], 2, 1e-12, 100).unwrap();
        assert!(sol.converged);
        vec_approx(&sol.x, &x_true, 1e-9);
        let sol = gmres(&a, &b, &[0.0; 4], 4, 1e-13, 100).unwrap();
        assert!(sol.converged && sol.iterations <= 4);
        // Zero matrix, nonzero b: cannot converge, says so.
        let zero = vec![vec![0.0, 0.0], vec![0.0, 0.0]];
        let sol = gmres(&zero, &[1.0, 0.0], &[0.0, 0.0], 2, 1e-10, 10).unwrap();
        assert!(!sol.converged);
        assert!(gmres(&a, &b, &[0.0; 4], 0, 1e-10, 10).is_none());
    }

    #[test]
    fn nonsymmetric_eigenvalues_known() {
        // Companion matrix with roots 1, 2, 3.
        let comp = vec![
            vec![0.0, 0.0, 6.0],
            vec![1.0, 0.0, -11.0],
            vec![0.0, 1.0, 6.0],
        ];
        let vals = nonsymmetric_eigenvalues(&comp).unwrap();
        for (z, expect) in vals.iter().zip([1.0, 2.0, 3.0]) {
            approx(z.re, expect, 1e-8);
            approx(z.im, 0.0, 1e-8);
        }
        let rot = vec![vec![0.0, -1.0], vec![1.0, 0.0]];
        let vals = nonsymmetric_eigenvalues(&rot).unwrap();
        approx(vals[0].im.abs(), 1.0, 1e-10);
        approx(vals[1].im.abs(), 1.0, 1e-10);
        let sym = vec![vec![2.0, 1.0], vec![1.0, 2.0]];
        let vals = nonsymmetric_eigenvalues(&sym).unwrap();
        approx(vals[0].re, 1.0, 1e-10);
        approx(vals[1].re, 3.0, 1e-10);
        let tri = vec![
            vec![5.0, 9.0, 1.0],
            vec![0.0, -2.0, 7.0],
            vec![0.0, 0.0, 0.5],
        ];
        let vals = nonsymmetric_eigenvalues(&tri).unwrap();
        vec_approx(
            &vals.iter().map(|z| z.re).collect::<Vec<_>>(),
            &[-2.0, 0.5, 5.0],
            1e-10,
        );
        assert!(nonsymmetric_eigenvalues(&[vec![f64::NAN]]).is_none());
        assert!(nonsymmetric_eigenvalues(&[vec![1.0, 2.0]]).is_none());
    }

    #[test]
    fn stable_matching_and_hospitals() {
        let p = vec![vec![0, 1, 2], vec![1, 0, 2], vec![0, 1, 2]];
        let r = vec![vec![1, 0, 2], vec![0, 1, 2], vec![0, 1, 2]];
        let m = gale_shapley(&p, &r).unwrap();
        assert_eq!(m, vec![0, 1, 2]);
        assert!(blocking_pairs(&p, &r, &m).unwrap().is_empty());
        // A deliberately unstable matching has a blocking pair.
        let bad = blocking_pairs(&p, &r, &[2, 1, 0]).unwrap();
        assert!(bad.contains(&(0, 0)));
        // Proposer-optimality: swapping roles can change outcome.
        let p2 = vec![vec![0, 1], vec![1, 0]];
        let r2 = vec![vec![1, 0], vec![0, 1]];
        assert_eq!(gale_shapley(&p2, &r2).unwrap(), vec![0, 1]);
        assert_eq!(gale_shapley(&r2, &p2).unwrap(), vec![1, 0]);
        let assignment = hospital_residents(
            &[vec![0, 1], vec![0, 1], vec![1, 0]],
            &[vec![2, 0, 1], vec![0, 1, 2]],
            &[1, 1],
        )
        .unwrap();
        assert_eq!(assignment, vec![Some(1), None, Some(0)]);
        assert!(gale_shapley(&[vec![0, 0]], &[vec![0, 1]]).is_none());
        assert!(hospital_residents(&[vec![0]], &[vec![0]], &[]).is_none());
    }

    #[test]
    fn voting_methods_known_election() {
        // 4x ABC, 3x BCA, 2x CBA.
        let mut ballots = Vec::new();
        for _ in 0..4 {
            ballots.push(vec![0, 1, 2]);
        }
        for _ in 0..3 {
            ballots.push(vec![1, 2, 0]);
        }
        for _ in 0..2 {
            ballots.push(vec![2, 1, 0]);
        }
        assert_eq!(borda_scores(&ballots, 3).unwrap(), vec![8, 12, 7]);
        assert_eq!(condorcet_winner(&ballots, 3).unwrap(), Some(1));
        assert_eq!(schulze_ranking(&ballots, 3).unwrap()[0], 1);
        let (winner, eliminated) = instant_runoff(&ballots, 3).unwrap();
        assert_eq!(winner, 1);
        assert_eq!(eliminated, vec![2]);
        let (ranking, _cost) = kemeny_ranking(&ballots, 3).unwrap();
        assert_eq!(ranking[0], 1);
        // Condorcet cycle: no winner.
        let cycle = vec![vec![0, 1, 2], vec![1, 2, 0], vec![2, 0, 1]];
        assert_eq!(condorcet_winner(&cycle, 3).unwrap(), None);
        let (_, cost) = kemeny_ranking(&cycle, 3).unwrap();
        assert_eq!(cost, 4);
        assert!(kemeny_ranking(&ballots, MAX_KEMENY_CANDIDATES + 1).is_none());
        assert!(borda_scores(&[vec![0, 0]], 2).is_none());
    }

    #[test]
    fn apportionment_known_examples() {
        let votes = [100, 80, 30];
        assert_eq!(
            apportion(&votes, 5, ApportionmentMethod::Jefferson).unwrap(),
            vec![3, 2, 0]
        );
        assert_eq!(
            apportion(&votes, 5, ApportionmentMethod::Webster).unwrap(),
            vec![2, 2, 1]
        );
        assert_eq!(
            apportion(&votes, 5, ApportionmentMethod::Hamilton).unwrap(),
            vec![2, 2, 1]
        );
        assert_eq!(
            apportion(&votes, 5, ApportionmentMethod::HuntingtonHill).unwrap(),
            vec![2, 2, 1]
        );
        // Exact proportional case.
        assert_eq!(
            apportion(&[50, 30, 20], 10, ApportionmentMethod::Hamilton).unwrap(),
            vec![5, 3, 2]
        );
        for method in [
            ApportionmentMethod::Jefferson,
            ApportionmentMethod::Webster,
            ApportionmentMethod::Adams,
            ApportionmentMethod::Hamilton,
        ] {
            let alloc = apportion(&[1234, 567, 89, 45], 37, method).unwrap();
            assert_eq!(alloc.iter().sum::<usize>(), 37);
        }
        assert!(apportion(&[0, 0], 5, ApportionmentMethod::Jefferson).is_none());
        assert_eq!(
            apportion(&votes, 0, ApportionmentMethod::Jefferson).unwrap(),
            vec![0, 0, 0]
        );
    }

    #[test]
    fn automata_constructions() {
        let nfa = regex_to_nfa("(a|b)*abb").unwrap();
        let dfa = nfa_to_dfa(&nfa).unwrap();
        assert_eq!(dfa_accepts(&dfa, "abb").unwrap(), true);
        assert_eq!(dfa_accepts(&dfa, "aabb").unwrap(), true);
        assert_eq!(dfa_accepts(&dfa, "ab").unwrap(), false);
        assert_eq!(dfa_accepts(&dfa, "").unwrap(), false);
        let min = dfa_minimize(&dfa).unwrap();
        assert_eq!(min.transitions.len(), 4);
        assert_eq!(
            dfa_shortest_accepted(&min).unwrap(),
            Some("abb".to_string())
        );
        assert_eq!(dfa_count_accepted(&min, 3).unwrap(), 1);
        assert_eq!(dfa_count_accepted(&min, 4).unwrap(), 2);
        assert_eq!(dfa_language_finite(&min).unwrap(), false);
        assert_eq!(dfa_is_empty(&min).unwrap(), false);
        let comp = dfa_complement(&min).unwrap();
        assert_eq!(dfa_accepts(&comp, "ab").unwrap(), true);
        assert_eq!(dfa_accepts(&comp, "abb").unwrap(), false);
        let ends_b = nfa_to_dfa(&regex_to_nfa("(a|b)*b").unwrap()).unwrap();
        let inter = dfa_intersection(&dfa, &ends_b).unwrap();
        assert_eq!(dfa_accepts(&inter, "abb").unwrap(), true);
        assert_eq!(dfa_equivalent(&inter, &dfa).unwrap(), true);
        // Finite language.
        let finite = nfa_to_dfa(&regex_to_nfa("ab|a").unwrap()).unwrap();
        assert_eq!(dfa_language_finite(&finite).unwrap(), true);
        assert_eq!(dfa_count_accepted(&finite, 1).unwrap(), 1);
        assert_eq!(dfa_count_accepted(&finite, 2).unwrap(), 1);
        assert_eq!(dfa_count_accepted(&finite, 3).unwrap(), 0);
    }

    #[test]
    fn regex_engine() {
        assert_eq!(
            regex_full_match("[0-9]+(\\.[0-9]+)?", "3.14").unwrap(),
            true
        );
        assert_eq!(regex_full_match("[0-9]+(\\.[0-9]+)?", "3.").unwrap(), false);
        assert_eq!(regex_full_match("\\d\\d:\\d\\d", "23:59").unwrap(), true);
        assert_eq!(regex_full_match("[^0-9]+", "abc").unwrap(), true);
        assert_eq!(regex_full_match("[^0-9]+", "a1").unwrap(), false);
        assert_eq!(regex_full_match("a.c", "axc").unwrap(), true);
        assert_eq!(regex_full_match("", "").unwrap(), true);
        assert_eq!(regex_full_match("(ab)+", "ababab").unwrap(), true);
        assert_eq!(regex_full_match("(ab)+", "aba").unwrap(), false);
        assert_eq!(regex_search("b+", "aabbbc").unwrap(), Some((2, 5)));
        assert_eq!(regex_search("z+", "aabbbc").unwrap(), None);
        assert!(regex_to_nfa("(ab").is_none());
        assert!(regex_to_nfa("*ab").is_none());
        assert!(regex_to_nfa("[z-a]").is_none());
        let nfa = regex_to_nfa("a*b").unwrap();
        assert_eq!(nfa_accepts(&nfa, "aaab").unwrap(), true);
        assert_eq!(nfa_accepts(&nfa, "ba").unwrap(), false);
    }

    #[test]
    fn quantum_gates_and_bell_state() {
        let zero = quantum_zero_state(2).unwrap();
        let bell = apply_cnot(
            &apply_single_qubit_gate(&zero, 0, gate_hadamard()).unwrap(),
            0,
            1,
        )
        .unwrap();
        vec_approx(
            &quantum_probabilities(&bell).unwrap(),
            &[0.5, 0.0, 0.0, 0.5],
            1e-12,
        );
        approx(concurrence(&bell).unwrap(), 1.0, 1e-12);
        approx(single_qubit_entropy(&bell, 0).unwrap(), 1.0, 1e-12);
        let (bx, by, bz) = bloch_vector(&bell, 0).unwrap();
        approx(bx, 0.0, 1e-12);
        approx(by, 0.0, 1e-12);
        approx(bz, 0.0, 1e-12);
        approx(
            pauli_expectation(&bell, &[Pauli::Z, Pauli::Z]).unwrap(),
            1.0,
            1e-12,
        );
        approx(
            pauli_expectation(&bell, &[Pauli::X, Pauli::X]).unwrap(),
            1.0,
            1e-12,
        );
        approx(
            pauli_expectation(&bell, &[Pauli::Z, Pauli::I]).unwrap(),
            0.0,
            1e-12,
        );
        let rho = reduced_density_matrix(&bell, &[0]).unwrap();
        approx(rho[0][0].re, 0.5, 1e-12);
        approx(rho[0][1].re, 0.0, 1e-12);
        approx(rho[1][1].re, 0.5, 1e-12);
        // Product state: no entanglement.
        let prod = quantum_tensor(
            &quantum_basis_state(1, 0).unwrap(),
            &quantum_basis_state(1, 1).unwrap(),
        )
        .unwrap();
        approx(concurrence(&prod).unwrap(), 0.0, 1e-12);
        approx(single_qubit_entropy(&prod, 1).unwrap(), 0.0, 1e-12);
        // Rx(pi)|0> = -i|1>.
        let flipped = apply_single_qubit_gate(
            &quantum_basis_state(1, 0).unwrap(),
            0,
            gate_rotation_x(std::f64::consts::PI).unwrap(),
        )
        .unwrap();
        vec_approx(
            &quantum_probabilities(&flipped).unwrap(),
            &[0.0, 1.0],
            1e-12,
        );
        // Toffoli / SWAP / CZ.
        let s = apply_toffoli(&quantum_basis_state(3, 0b110).unwrap(), 0, 1, 2).unwrap();
        vec_approx(
            &quantum_probabilities(&s).unwrap()[6..8],
            &[0.0, 1.0],
            1e-12,
        );
        let s = apply_swap(&quantum_basis_state(2, 0b10).unwrap(), 0, 1).unwrap();
        approx(quantum_probabilities(&s).unwrap()[0b01], 1.0, 1e-12);
        assert!(apply_single_qubit_gate(
            &zero,
            0,
            [[cx(2.0, 0.0), cx(0.0, 0.0)], [cx(0.0, 0.0), cx(1.0, 0.0)]]
        )
        .is_none());
        assert!(quantum_probabilities(&[cx(2.0, 0.0), cx(0.0, 0.0)]).is_none());
        approx(quantum_fidelity(&bell, &bell).unwrap(), 1.0, 1e-12);
        approx(quantum_fidelity(&bell, &prod).unwrap(), 0.0, 1e-12);
    }

    #[test]
    fn quantum_algorithms() {
        // QFT of |0> is uniform; QFT then inverse is identity.
        let qft0 = quantum_fourier_transform(&quantum_basis_state(3, 0).unwrap()).unwrap();
        vec_approx(&quantum_probabilities(&qft0).unwrap(), &[0.125; 8], 1e-12);
        let state = grover_search(4, &[7], Some(1)).unwrap();
        let back =
            inverse_quantum_fourier_transform(&quantum_fourier_transform(&state).unwrap()).unwrap();
        approx(quantum_fidelity(&state, &back).unwrap(), 1.0, 1e-12);
        // QFT|01> (2 qubits): (1, i, -1, -i)/2.
        let qft1 = quantum_fourier_transform(&quantum_basis_state(2, 1).unwrap()).unwrap();
        approx(qft1[1].im, 0.5, 1e-12);
        approx(qft1[2].re, -0.5, 1e-12);
        approx(qft1[3].im, -0.5, 1e-12);
        // Grover: N=4, one marked, one iteration is exact.
        let found = grover_search(2, &[3], None).unwrap();
        approx(quantum_probabilities(&found).unwrap()[3], 1.0, 1e-12);
        // N=16, one marked, optimal 3 iterations: p ~ 0.9613.
        assert_eq!(grover_optimal_iterations(4, 1).unwrap(), 3);
        let found = grover_search(4, &[9], None).unwrap();
        approx(quantum_probabilities(&found).unwrap()[9], 0.9613, 1e-3);
        // Deutsch-Jozsa and Bernstein-Vazirani.
        assert_eq!(deutsch_jozsa(&[true, true, true, true]).unwrap(), true);
        assert_eq!(deutsch_jozsa(&[false, true, true, false]).unwrap(), false);
        assert!(deutsch_jozsa(&[true, false, false, false]).is_none());
        assert_eq!(bernstein_vazirani(3, 0b101).unwrap(), 0b101);
        assert_eq!(bernstein_vazirani(4, 0).unwrap(), 0);
        // Seeded measurement is deterministic and normalised.
        let bell = apply_cnot(
            &apply_single_qubit_gate(&quantum_zero_state(2).unwrap(), 0, gate_hadamard()).unwrap(),
            0,
            1,
        )
        .unwrap();
        let counts = quantum_measurement_counts(&bell, 10_000, 42).unwrap();
        assert_eq!(counts.iter().sum::<u64>(), 10_000);
        assert_eq!(counts[1], 0);
        assert_eq!(counts[2], 0);
        assert!(counts[0] > 4_500 && counts[0] < 5_500);
        assert_eq!(
            quantum_measure_seeded(&quantum_basis_state(2, 2).unwrap(), 7).unwrap(),
            2
        );
    }

    #[test]
    fn orbital_anomalies_and_elements() {
        let e = kepler_solve_elliptic(1.0, 0.5).unwrap();
        approx(e - 0.5 * e.sin(), 1.0, 1e-12);
        approx(e, 1.4987, 1e-3);
        approx(kepler_solve_elliptic(0.0, 0.9).unwrap(), 0.0, 1e-15);
        let h = kepler_solve_hyperbolic(1.0, 2.0).unwrap();
        approx(2.0 * h.sinh() - h, 1.0, 1e-12);
        approx(barker_solve(4.0 / 3.0).unwrap(), 1.0, 1e-12);
        // Anomaly roundtrip.
        let nu = 2.0;
        let m = mean_from_true_anomaly(nu, 0.3).unwrap();
        let e_anom = kepler_solve_elliptic(m, 0.3).unwrap();
        approx(true_from_eccentric_anomaly(e_anom, 0.3).unwrap(), nu, 1e-10);
        assert!(kepler_solve_elliptic(1.0, 1.0).is_none());
        assert!(kepler_solve_hyperbolic(1.0, 0.5).is_none());
        // Elements <-> state roundtrip, inclined eccentric orbit.
        let mu = 398_600.4418;
        let el = OrbitalElements {
            semi_major_axis: 10_000.0,
            eccentricity: 0.2,
            inclination: 0.5,
            raan: 1.0,
            arg_periapsis: 2.0,
            true_anomaly: 0.7,
        };
        let (r, v) = orbital_elements_to_state(mu, &el).unwrap();
        let back = state_to_orbital_elements(mu, r, v).unwrap();
        approx(back.semi_major_axis, el.semi_major_axis, 1e-6);
        approx(back.eccentricity, el.eccentricity, 1e-10);
        approx(back.inclination, el.inclination, 1e-10);
        approx(back.raan, el.raan, 1e-10);
        approx(back.arg_periapsis, el.arg_periapsis, 1e-10);
        approx(back.true_anomaly, el.true_anomaly, 1e-10);
        // Circular equatorial state.
        let vc = circular_velocity(mu, 7000.0).unwrap();
        let el = state_to_orbital_elements(mu, [7000.0, 0.0, 0.0], [0.0, vc, 0.0]).unwrap();
        approx(el.semi_major_axis, 7000.0, 1e-6);
        approx(el.eccentricity, 0.0, 1e-10);
        approx(el.inclination, 0.0, 1e-12);
        approx(el.true_anomaly, 0.0, 1e-10);
    }

    #[test]
    fn orbital_transfers_and_lambert() {
        let mu = 398_600.4418; // Earth, km^3/s^2
        approx(circular_velocity(mu, 6778.0).unwrap(), 7.669, 1e-3);
        approx(orbital_period(mu, 6778.0).unwrap(), 5553.0, 5.0);
        approx(escape_velocity(mu, 6378.0).unwrap(), 11.180, 1e-3);
        let hohmann = hohmann_transfer(mu, 6778.0, 42_164.0).unwrap();
        approx(hohmann.dv1, 2.398, 1e-3);
        approx(hohmann.dv2, 1.457, 1e-3);
        approx(hohmann.total_dv, 3.855, 2e-3);
        approx(hohmann.transfer_time, 19_045.0, 30.0);
        // Bi-elliptic with huge intermediate radius beats Hohmann
        // for a large ratio (r2/r1 ~ 15.6 > ~11.94 threshold).
        let (bi_dv, _) = bielliptic_transfer(mu, 6778.0, 500_000.0, 105_000.0).unwrap();
        let hohmann_far = hohmann_transfer(mu, 6778.0, 105_000.0).unwrap();
        assert!(bi_dv < hohmann_far.total_dv);
        // Lambert: quarter of a circular orbit, r = 7000 km.
        let period = orbital_period(mu, 7000.0).unwrap();
        let (v1, v2) = lambert_solve(
            mu,
            [7000.0, 0.0, 0.0],
            [0.0, 7000.0, 0.0],
            period / 4.0,
            false,
        )
        .unwrap();
        let vc = circular_velocity(mu, 7000.0).unwrap();
        vec_approx(&v1, &[0.0, vc, 0.0], 1e-6);
        vec_approx(&v2, &[-vc, 0.0, 0.0], 1e-6);
        // Long way around takes three quarters of the period.
        let (v1, _) = lambert_solve(
            mu,
            [7000.0, 0.0, 0.0],
            [0.0, 7000.0, 0.0],
            3.0 * period / 4.0,
            true,
        )
        .unwrap();
        vec_approx(&v1, &[0.0, -vc, 0.0], 1e-6);
        assert!(
            lambert_solve(mu, [7000.0, 0.0, 0.0], [-7000.0, 0.0, 0.0], 1000.0, false).is_none()
        );
        // Rocket equation known value.
        approx(
            rocket_delta_v(300.0, std::f64::consts::E, 1.0).unwrap(),
            2942.0,
            1.0,
        );
        assert!(vis_viva(mu, 7000.0, 3000.0).is_none()); // r beyond apoapsis
    }

    #[test]
    fn hostile_inputs_refused() {
        assert!(gauss_legendre(usize::MAX).is_none());
        assert!(arnoldi(&[vec![f64::INFINITY]], &[1.0], 1).is_none());
        assert!(gale_shapley(&[], &[]).is_none());
        assert!(apportion(&[], 3, ApportionmentMethod::Webster).is_none());
        assert!(regex_full_match(&"a".repeat(MAX_REGEX_PATTERN + 1), "a").is_none());
        assert!(quantum_zero_state(MAX_QUBITS + 1).is_none());
        assert!(grover_search(2, &[4], None).is_none());
        assert!(hohmann_transfer(-1.0, 7000.0, 8000.0).is_none());
        assert!(kepler_solve_elliptic(f64::NAN, 0.5).is_none());
        let forged = Dfa {
            alphabet: vec!['a'],
            transitions: vec![vec![Some(9)]],
            start: 0,
            accept: vec![true],
        };
        assert!(dfa_accepts(&forged, "a").is_none());
        assert!(dfa_minimize(&forged).is_none());
    }
}
