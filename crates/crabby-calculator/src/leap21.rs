//! Leap-21 depth: Groebner bases for multivariate polynomial
//! ideals over a prime field `GF(p)` (lex/grlex/grevlex orders,
//! multivariate division, S-polynomials, Buchberger's algorithm
//! with the product criterion, reduced bases, ideal membership),
//! binary extension fields `GF(2^m)` with primitive BCH cyclic
//! codes (generator from minimal polynomials, systematic
//! encoding, Berlekamp-Massey decoding of errors and erasures
//! with a Chien search), bounded mixed-integer linear
//! programming by branch-and-bound over the Leap-16 two-phase
//! simplex (plus an exact `i64` binary-knapsack branch-and-bound),
//! string algorithms (suffix array + Kasai LCP, distinct/repeated
//! substrings, Aho-Corasick multi-pattern search, suffix
//! automaton, Manacher palindromes, Z/prefix functions, Booth's
//! minimal rotation), permutation-group algebra (cycle structure,
//! sign/order/rank, generated groups by capped closure, orbits,
//! stabilisers, centre, derived subgroup, conjugacy classes,
//! cosets), and hash-based primitives built from scratch
//! (SHA-256 streaming, HMAC, HKDF, PBKDF2, Shamir secret sharing
//! over `GF(256)`, RFC 6962-style Merkle trees with inclusion
//! proofs). None duplicate Leap-2..20 (checked by grepping
//! headers and function names: Reed-Solomon in Leap-11 is not
//! BCH, elliptic curves in Leap-15 are not Groebner bases, the
//! Leap-16 simplex had no integer branching, Leap-20 regex has
//! no suffix structures, and no SHA-256/Shamir/Merkle existed).
//!
//! Pure and deterministic: no clock, OS RNG, I/O, or new
//! dependencies. Hostile inputs -- non-prime moduli, forged
//! ragged structs, non-permutations, sizes past the `MAX_*`
//! caps, non-finite or unbounded MILP data, duplicate Shamir
//! shares, tampered Merkle proofs -- are refused (`None` /
//! `false`), never panics or unbounded loops; integer
//! arithmetic is checked (`u128`/`i128` intermediates) and every
//! search carries an explicit cap that exhausts to `None` or a
//! node-limit status. Honest limits: Groebner bases are exact
//! but capped small (Buchberger is doubly exponential in the
//! worst case); BCH codes are primitive narrow-sense binary
//! codes with `n <= 255`; MILP requires finite bounds on every
//! variable and inherits `f64` LP tolerances; permutation
//! groups are enumerated, so orders are capped; Shamir
//! coefficients are caller-supplied (this crate has no RNG, so
//! secrecy of the coefficients is the caller's job); the hash
//! code is a reference implementation, not constant-time.

use crate::leap16::{solve_general_lp, GeneralLp, GeneralLpStatus, LpConstraint, LpSense};
use crate::leap8::{gf256_div, gf256_mul};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

// Caps: every public entry point refuses work past these bounds.
pub const MAX_GROEBNER_VARS: usize = 6;
pub const MAX_GROEBNER_TERMS: usize = 1_024;
pub const MAX_GROEBNER_DEGREE: u32 = 64;
pub const MAX_GROEBNER_BASIS: usize = 64;
pub const MAX_GROEBNER_STEPS: usize = 20_000;
pub const MAX_BINARY_FIELD_DEGREE: u32 = 16;
pub const MAX_BCH_DEGREE: u32 = 8;
pub const MAX_MILP_VARIABLES: usize = 32;
pub const MAX_MILP_CONSTRAINTS: usize = 64;
pub const MAX_MILP_NODES: usize = 200_000;
pub const MAX_KNAPSACK_BB_ITEMS: usize = 128;
pub const MAX_STRING_LEN: usize = 100_000;
pub const MAX_AC_PATTERNS: usize = 4_096;
pub const MAX_AC_PATTERN_TOTAL: usize = 65_536;
pub const MAX_PERM_DEGREE: usize = 64;
pub const MAX_PERM_GROUP_ORDER: usize = 5_040;
pub const MAX_PERM_GENERATORS: usize = 32;
pub const MAX_HASH_INPUT: usize = 16 * 1024 * 1024;
pub const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
pub const MAX_SHAMIR_SECRET: usize = 65_536;
pub const MAX_MERKLE_LEAVES: usize = 65_536;

fn fin(x: f64) -> bool {
    x.is_finite()
}

/// Deterministic primality for the small moduli used here
/// (trial division; `p <= 2^31 - 1` keeps it under 23k steps).
fn is_prime_u64(p: u64) -> bool {
    if p < 2 {
        return false;
    }
    if p % 2 == 0 {
        return p == 2;
    }
    let mut d = 3u64;
    while d.saturating_mul(d) <= p {
        if p % d == 0 {
            return false;
        }
        d += 2;
    }
    true
}

fn mod_norm(a: i128, p: u64) -> u64 {
    let p128 = p as i128;
    let r = a % p128;
    if r < 0 {
        (r + p128) as u64
    } else {
        r as u64
    }
}

fn mod_mul(a: u64, b: u64, p: u64) -> u64 {
    ((a as u128 * b as u128) % p as u128) as u64
}

fn mod_pow(mut base: u64, mut exp: u64, p: u64) -> u64 {
    let mut acc = 1 % p;
    base %= p;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = mod_mul(acc, base, p);
        }
        base = mod_mul(base, base, p);
        exp >>= 1;
    }
    acc
}

fn mod_inv(a: u64, p: u64) -> Option<u64> {
    if a % p == 0 {
        return None;
    }
    // Fermat: p is prime at every call site.
    Some(mod_pow(a, p - 2, p))
}

// ---------------------------------------------------------------------
// Multivariate polynomials over GF(p) and Groebner bases
// ---------------------------------------------------------------------

/// Monomial order used for leading terms and Groebner bases.
/// Variables are `x0 > x1 > ... > x(n-1)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonomialOrder {
    /// Lexicographic: compare exponent vectors left to right.
    Lex,
    /// Graded lex: total degree first, then lex.
    Grlex,
    /// Graded reverse lex: total degree first, then the last
    /// differing exponent is smaller in the greater monomial.
    Grevlex,
}

/// A multivariate polynomial over `GF(prime)` in `nvars`
/// variables. `terms` holds `(exponents, coefficient)` pairs in
/// canonical form: coefficients in `1..prime`, exponent vectors
/// of length `nvars`, no duplicates, sorted lexicographically
/// descending by exponents. The zero polynomial has no terms.
/// Forged non-canonical values are re-normalised (or refused)
/// by every operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MPoly {
    pub prime: u64,
    pub nvars: usize,
    pub terms: Vec<(Vec<u32>, u64)>,
}

fn valid_prime(p: u64) -> bool {
    (2..=2_147_483_647).contains(&p) && is_prime_u64(p)
}

/// Normalise raw terms into canonical form, enforcing caps.
fn mpoly_normalize(prime: u64, nvars: usize, raw: Vec<(Vec<u32>, i128)>) -> Option<MPoly> {
    if !valid_prime(prime) || nvars == 0 || nvars > MAX_GROEBNER_VARS {
        return None;
    }
    if raw.len() > MAX_GROEBNER_TERMS * 4 {
        return None;
    }
    let mut map: BTreeMap<Vec<u32>, u64> = BTreeMap::new();
    for (exps, coeff) in raw {
        if exps.len() != nvars {
            return None;
        }
        let degree: u64 = exps.iter().map(|&e| e as u64).sum();
        if degree > MAX_GROEBNER_DEGREE as u64 || exps.iter().any(|&e| e > MAX_GROEBNER_DEGREE) {
            return None;
        }
        let c = mod_norm(coeff, prime);
        if c == 0 {
            continue;
        }
        let entry = map.entry(exps).or_insert(0);
        *entry = (*entry + c) % prime;
    }
    let mut terms: Vec<(Vec<u32>, u64)> = map.into_iter().filter(|(_, c)| *c != 0).collect();
    if terms.len() > MAX_GROEBNER_TERMS {
        return None;
    }
    // BTreeMap iterates ascending; canonical form is descending.
    terms.reverse();
    Some(MPoly {
        prime,
        nvars,
        terms,
    })
}

/// Re-validate a (possibly forged) polynomial.
fn mpoly_checked(p: &MPoly) -> Option<MPoly> {
    if p.terms.len() > MAX_GROEBNER_TERMS {
        return None;
    }
    mpoly_normalize(
        p.prime,
        p.nvars,
        p.terms
            .iter()
            .map(|(e, c)| (e.clone(), *c as i128))
            .collect(),
    )
}

/// Build a polynomial from `(exponents, coefficient)` terms;
/// coefficients are reduced mod `prime` (negatives allowed).
pub fn mpoly_new(prime: u64, nvars: usize, terms: &[(Vec<u32>, i64)]) -> Option<MPoly> {
    mpoly_normalize(
        prime,
        nvars,
        terms.iter().map(|(e, c)| (e.clone(), *c as i128)).collect(),
    )
}

/// The zero polynomial.
pub fn mpoly_zero(prime: u64, nvars: usize) -> Option<MPoly> {
    mpoly_normalize(prime, nvars, Vec::new())
}

/// A constant polynomial.
pub fn mpoly_constant(prime: u64, nvars: usize, value: i64) -> Option<MPoly> {
    mpoly_normalize(prime, nvars, vec![(vec![0; nvars], value as i128)])
}

/// The variable `x_index`.
pub fn mpoly_var(prime: u64, nvars: usize, index: usize) -> Option<MPoly> {
    if index >= nvars {
        return None;
    }
    let mut exps = vec![0; nvars];
    exps[index] = 1;
    mpoly_normalize(prime, nvars, vec![(exps, 1)])
}

pub fn mpoly_is_zero(p: &MPoly) -> Option<bool> {
    Some(mpoly_checked(p)?.terms.is_empty())
}

/// Total degree (`None` for the zero polynomial or invalid input
/// is distinguished by `mpoly_is_zero`; here zero gives `Some(0)`
/// only when the polynomial is a nonzero constant -- see code).
pub fn mpoly_total_degree(p: &MPoly) -> Option<u32> {
    let p = mpoly_checked(p)?;
    if p.terms.is_empty() {
        return None;
    }
    p.terms.iter().map(|(e, _)| e.iter().sum::<u32>()).max()
}

fn same_ring(a: &MPoly, b: &MPoly) -> Option<(MPoly, MPoly)> {
    let (a, b) = (mpoly_checked(a)?, mpoly_checked(b)?);
    if a.prime != b.prime || a.nvars != b.nvars {
        return None;
    }
    Some((a, b))
}

pub fn mpoly_add(a: &MPoly, b: &MPoly) -> Option<MPoly> {
    let (a, b) = same_ring(a, b)?;
    let mut raw: Vec<(Vec<u32>, i128)> = a
        .terms
        .iter()
        .map(|(e, c)| (e.clone(), *c as i128))
        .collect();
    raw.extend(b.terms.iter().map(|(e, c)| (e.clone(), *c as i128)));
    mpoly_normalize(a.prime, a.nvars, raw)
}

pub fn mpoly_neg(a: &MPoly) -> Option<MPoly> {
    let a = mpoly_checked(a)?;
    mpoly_normalize(
        a.prime,
        a.nvars,
        a.terms
            .iter()
            .map(|(e, c)| (e.clone(), -(*c as i128)))
            .collect(),
    )
}

pub fn mpoly_sub(a: &MPoly, b: &MPoly) -> Option<MPoly> {
    mpoly_add(a, &mpoly_neg(b)?)
}

pub fn mpoly_scale(a: &MPoly, factor: i64) -> Option<MPoly> {
    let a = mpoly_checked(a)?;
    let f = mod_norm(factor as i128, a.prime);
    mpoly_normalize(
        a.prime,
        a.nvars,
        a.terms
            .iter()
            .map(|(e, c)| (e.clone(), mod_mul(*c, f, a.prime) as i128))
            .collect(),
    )
}

pub fn mpoly_mul(a: &MPoly, b: &MPoly) -> Option<MPoly> {
    let (a, b) = same_ring(a, b)?;
    if a.terms.len().saturating_mul(b.terms.len()) > MAX_GROEBNER_TERMS * 16 {
        return None;
    }
    let mut raw = Vec::with_capacity(a.terms.len() * b.terms.len());
    for (ea, ca) in &a.terms {
        for (eb, cb) in &b.terms {
            let exps: Vec<u32> = ea
                .iter()
                .zip(eb)
                .map(|(x, y)| x.checked_add(*y))
                .collect::<Option<Vec<_>>>()?;
            raw.push((exps, mod_mul(*ca, *cb, a.prime) as i128));
        }
    }
    mpoly_normalize(a.prime, a.nvars, raw)
}

/// Evaluate at a point of `GF(p)^nvars` (coordinates reduced mod p).
pub fn mpoly_eval(p: &MPoly, point: &[i64]) -> Option<u64> {
    let p = mpoly_checked(p)?;
    if point.len() != p.nvars {
        return None;
    }
    let coords: Vec<u64> = point
        .iter()
        .map(|&v| mod_norm(v as i128, p.prime))
        .collect();
    let mut acc = 0u64;
    for (exps, coeff) in &p.terms {
        let mut term = *coeff;
        for (i, &e) in exps.iter().enumerate() {
            term = mod_mul(term, mod_pow(coords[i], e as u64, p.prime), p.prime);
        }
        acc = (acc + term) % p.prime;
    }
    Some(acc)
}

/// Compare two monomials under `order` (greater = leading).
fn monomial_cmp(a: &[u32], b: &[u32], order: MonomialOrder) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    let deg = |e: &[u32]| e.iter().map(|&x| x as u64).sum::<u64>();
    match order {
        MonomialOrder::Lex => a.cmp(b),
        MonomialOrder::Grlex => deg(a).cmp(&deg(b)).then_with(|| a.cmp(b)),
        MonomialOrder::Grevlex => {
            let by_deg = deg(a).cmp(&deg(b));
            if by_deg != Equal {
                return by_deg;
            }
            // Last differing exponent: smaller exponent wins.
            for i in (0..a.len()).rev() {
                if a[i] != b[i] {
                    return b[i].cmp(&a[i]);
                }
            }
            Equal
        }
    }
}

/// Leading term `(exponents, coefficient)` under `order`;
/// `None` for the zero polynomial.
pub fn mpoly_leading_term(p: &MPoly, order: MonomialOrder) -> Option<(Vec<u32>, u64)> {
    let p = mpoly_checked(p)?;
    p.terms
        .into_iter()
        .max_by(|(ea, _), (eb, _)| monomial_cmp(ea, eb, order))
}

/// The monic scalar multiple (leading coefficient 1).
pub fn mpoly_monic(p: &MPoly, order: MonomialOrder) -> Option<MPoly> {
    let p = mpoly_checked(p)?;
    let (_, lc) = mpoly_leading_term(&p, order)?;
    let inv = mod_inv(lc, p.prime)?;
    mpoly_normalize(
        p.prime,
        p.nvars,
        p.terms
            .iter()
            .map(|(e, c)| (e.clone(), mod_mul(*c, inv, p.prime) as i128))
            .collect(),
    )
}

/// Does monomial `a` divide monomial `b`?
pub fn monomial_divides(a: &[u32], b: &[u32]) -> Option<bool> {
    if a.len() != b.len() || a.is_empty() || a.len() > MAX_GROEBNER_VARS {
        return None;
    }
    Some(a.iter().zip(b).all(|(x, y)| x <= y))
}

/// Least common multiple of two monomials.
pub fn monomial_lcm(a: &[u32], b: &[u32]) -> Option<Vec<u32>> {
    if a.len() != b.len() || a.is_empty() || a.len() > MAX_GROEBNER_VARS {
        return None;
    }
    Some(a.iter().zip(b).map(|(x, y)| (*x).max(*y)).collect())
}

/// Greatest common divisor of two monomials.
pub fn monomial_gcd(a: &[u32], b: &[u32]) -> Option<Vec<u32>> {
    if a.len() != b.len() || a.is_empty() || a.len() > MAX_GROEBNER_VARS {
        return None;
    }
    Some(a.iter().zip(b).map(|(x, y)| (*x).min(*y)).collect())
}

/// Multivariate division: returns `(quotients, remainder)` with
/// `p = sum quotients[i] * divisors[i] + remainder` and no term
/// of the remainder divisible by any divisor's leading monomial.
/// The remainder depends on divisor order unless they form a
/// Groebner basis.
pub fn mpoly_divmod(
    p: &MPoly,
    divisors: &[MPoly],
    order: MonomialOrder,
) -> Option<(Vec<MPoly>, MPoly)> {
    let p = mpoly_checked(p)?;
    if divisors.len() > MAX_GROEBNER_BASIS {
        return None;
    }
    let mut divs = Vec::with_capacity(divisors.len());
    for d in divisors {
        let d = mpoly_checked(d)?;
        if d.prime != p.prime || d.nvars != p.nvars || d.terms.is_empty() {
            return None;
        }
        divs.push(d);
    }
    let leads: Vec<(Vec<u32>, u64)> = divs
        .iter()
        .map(|d| mpoly_leading_term(d, order))
        .collect::<Option<Vec<_>>>()?;
    let zero = mpoly_zero(p.prime, p.nvars)?;
    let mut quotients = vec![zero.clone(); divs.len()];
    let mut remainder = zero;
    let mut work = p;
    let mut steps = 0usize;
    while !work.terms.is_empty() {
        steps += 1;
        if steps > MAX_GROEBNER_STEPS {
            return None;
        }
        let (lt_exp, lt_coeff) = mpoly_leading_term(&work, order)?;
        let mut reduced = false;
        for i in 0..divs.len() {
            let (de, dc) = &leads[i];
            if monomial_divides(de, &lt_exp)? {
                let q_exp: Vec<u32> = lt_exp.iter().zip(de).map(|(x, y)| x - y).collect();
                let q_coeff = mod_mul(lt_coeff, mod_inv(*dc, work.prime)?, work.prime);
                let q_term =
                    mpoly_normalize(work.prime, work.nvars, vec![(q_exp, q_coeff as i128)])?;
                quotients[i] = mpoly_add(&quotients[i], &q_term)?;
                let subtrahend = mpoly_mul(&q_term, &divs[i])?;
                work = mpoly_sub(&work, &subtrahend)?;
                reduced = true;
                break;
            }
        }
        if !reduced {
            let lt = mpoly_normalize(work.prime, work.nvars, vec![(lt_exp, lt_coeff as i128)])?;
            remainder = mpoly_add(&remainder, &lt)?;
            work = mpoly_sub(&work, &lt)?;
        }
    }
    Some((quotients, remainder))
}

/// Normal form of `p` modulo `divisors` (the division remainder).
pub fn mpoly_normal_form(p: &MPoly, divisors: &[MPoly], order: MonomialOrder) -> Option<MPoly> {
    Some(mpoly_divmod(p, divisors, order)?.1)
}

/// The S-polynomial of `f` and `g` under `order`.
pub fn mpoly_s_polynomial(f: &MPoly, g: &MPoly, order: MonomialOrder) -> Option<MPoly> {
    let (f, g) = same_ring(f, g)?;
    let (fe, fc) = mpoly_leading_term(&f, order)?;
    let (ge, gc) = mpoly_leading_term(&g, order)?;
    let lcm = monomial_lcm(&fe, &ge)?;
    let f_mult_exp: Vec<u32> = lcm.iter().zip(&fe).map(|(x, y)| x - y).collect();
    let g_mult_exp: Vec<u32> = lcm.iter().zip(&ge).map(|(x, y)| x - y).collect();
    let f_mult = mpoly_normalize(
        f.prime,
        f.nvars,
        vec![(f_mult_exp, mod_inv(fc, f.prime)? as i128)],
    )?;
    let g_mult = mpoly_normalize(
        g.prime,
        g.nvars,
        vec![(g_mult_exp, mod_inv(gc, g.prime)? as i128)],
    )?;
    mpoly_sub(&mpoly_mul(&f_mult, &f)?, &mpoly_mul(&g_mult, &g)?)
}

/// Buchberger's algorithm: a Groebner basis for the ideal
/// generated by `generators` under `order`, using the product
/// criterion (pairs with coprime leading monomials are skipped).
/// Zero generators are ignored; a nonzero constant generator
/// yields the unit basis `[1]`.
pub fn groebner_basis(generators: &[MPoly], order: MonomialOrder) -> Option<Vec<MPoly>> {
    if generators.is_empty() || generators.len() > MAX_GROEBNER_BASIS {
        return None;
    }
    let mut basis: Vec<MPoly> = Vec::new();
    for g in generators {
        let g = mpoly_checked(g)?;
        if let Some(first) = basis.first() {
            if first.prime != g.prime || first.nvars != g.nvars {
                return None;
            }
        }
        if g.terms.is_empty() {
            continue;
        }
        if g.terms.len() == 1 && g.terms[0].0.iter().all(|&e| e == 0) {
            return Some(vec![mpoly_constant(g.prime, g.nvars, 1)?]);
        }
        basis.push(g);
    }
    if basis.is_empty() {
        // Ideal is {0}: the empty basis, represented as [0] is
        // ambiguous, so refuse rather than guess.
        return None;
    }
    let mut pairs: VecDeque<(usize, usize)> = VecDeque::new();
    for i in 0..basis.len() {
        for j in (i + 1)..basis.len() {
            pairs.push_back((i, j));
        }
    }
    let mut steps = 0usize;
    while let Some((i, j)) = pairs.pop_front() {
        steps += 1;
        if steps > MAX_GROEBNER_STEPS || basis.len() > MAX_GROEBNER_BASIS {
            return None;
        }
        let (fe, _) = mpoly_leading_term(&basis[i], order)?;
        let (ge, _) = mpoly_leading_term(&basis[j], order)?;
        // Product criterion: coprime leading monomials reduce to 0.
        if monomial_gcd(&fe, &ge)?.iter().all(|&e| e == 0) {
            continue;
        }
        let s = mpoly_s_polynomial(&basis[i], &basis[j], order)?;
        let remainder = mpoly_normal_form(&s, &basis, order)?;
        if !remainder.terms.is_empty() {
            if remainder.terms.len() == 1 && remainder.terms[0].0.iter().all(|&e| e == 0) {
                return Some(vec![mpoly_constant(remainder.prime, remainder.nvars, 1)?]);
            }
            let new_index = basis.len();
            for k in 0..new_index {
                pairs.push_back((k, new_index));
            }
            basis.push(remainder);
        }
    }
    Some(basis)
}

/// The unique reduced Groebner basis: monic, and no term of any
/// element divisible by another element's leading monomial.
/// Sorted by leading monomial descending under `order`.
pub fn reduced_groebner_basis(generators: &[MPoly], order: MonomialOrder) -> Option<Vec<MPoly>> {
    let basis = groebner_basis(generators, order)?;
    // Minimal basis: drop elements whose leading monomial is
    // divisible by another's.
    let leads: Vec<Vec<u32>> = basis
        .iter()
        .map(|g| mpoly_leading_term(g, order).map(|(e, _)| e))
        .collect::<Option<Vec<_>>>()?;
    let mut minimal: Vec<MPoly> = Vec::new();
    for i in 0..basis.len() {
        let redundant = (0..basis.len()).any(|j| {
            j != i
                && monomial_divides(&leads[j], &leads[i]).unwrap_or(false)
                && (leads[j] != leads[i] || j < i)
        });
        if !redundant {
            minimal.push(mpoly_monic(&basis[i], order)?);
        }
    }
    // Inter-reduce: replace each element by its normal form
    // modulo the others (leading terms are untouched because
    // the basis is minimal).
    let mut reduced = Vec::with_capacity(minimal.len());
    for i in 0..minimal.len() {
        let others: Vec<MPoly> = minimal
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, g)| g.clone())
            .collect();
        let nf = if others.is_empty() {
            minimal[i].clone()
        } else {
            mpoly_normal_form(&minimal[i], &others, order)?
        };
        reduced.push(mpoly_monic(&nf, order)?);
    }
    let mut keyed: Vec<(Vec<u32>, MPoly)> = reduced
        .into_iter()
        .map(|g| mpoly_leading_term(&g, order).map(|(e, _)| (e, g)))
        .collect::<Option<Vec<_>>>()?;
    keyed.sort_by(|a, b| monomial_cmp(&b.0, &a.0, order));
    Some(keyed.into_iter().map(|(_, g)| g).collect())
}

/// Is `p` in the ideal generated by `generators`? Decided by
/// reducing modulo a Groebner basis of the generators.
pub fn ideal_membership(p: &MPoly, generators: &[MPoly], order: MonomialOrder) -> Option<bool> {
    let p = mpoly_checked(p)?;
    if p.terms.is_empty() {
        return Some(true);
    }
    let basis = groebner_basis(generators, order)?;
    if basis[0].prime != p.prime || basis[0].nvars != p.nvars {
        return None;
    }
    Some(mpoly_normal_form(&p, &basis, order)?.terms.is_empty())
}

/// Buchberger's criterion check: is `basis` already a Groebner
/// basis for the ideal it generates (every S-polynomial reduces
/// to zero)?
pub fn is_groebner_basis(basis: &[MPoly], order: MonomialOrder) -> Option<bool> {
    if basis.is_empty() || basis.len() > MAX_GROEBNER_BASIS {
        return None;
    }
    let mut checked = Vec::with_capacity(basis.len());
    for g in basis {
        let g = mpoly_checked(g)?;
        if g.terms.is_empty() {
            return None;
        }
        if let Some(first) = checked.first() {
            let first: &MPoly = first;
            if first.prime != g.prime || first.nvars != g.nvars {
                return None;
            }
        }
        checked.push(g);
    }
    for i in 0..checked.len() {
        for j in (i + 1)..checked.len() {
            let s = mpoly_s_polynomial(&checked[i], &checked[j], order)?;
            if !mpoly_normal_form(&s, &checked, order)?.terms.is_empty() {
                return Some(false);
            }
        }
    }
    Some(true)
}

/// Number of standard monomials (monomials not in the leading
/// ideal) when the quotient ring is finite-dimensional, i.e.
/// the variety is zero-dimensional; `None` if some variable has
/// no pure power among the leading monomials (positive
/// dimension) or the count exceeds the cap. Computed from a
/// grevlex reduced basis by enumerating the monomial box.
pub fn quotient_dimension(generators: &[MPoly]) -> Option<usize> {
    let basis = reduced_groebner_basis(generators, MonomialOrder::Grevlex)?;
    let nvars = basis[0].nvars;
    let leads: Vec<Vec<u32>> = basis
        .iter()
        .map(|g| mpoly_leading_term(g, MonomialOrder::Grevlex).map(|(e, _)| e))
        .collect::<Option<Vec<_>>>()?;
    // Bound per variable from pure powers in the leading ideal.
    let mut bounds = vec![0u32; nvars];
    for i in 0..nvars {
        let pure = leads
            .iter()
            .filter(|e| e.iter().enumerate().all(|(j, &x)| j == i || x == 0) && e[i] > 0)
            .map(|e| e[i])
            .min()?;
        bounds[i] = pure;
    }
    let box_size: u64 = bounds.iter().map(|&b| b as u64).product();
    if box_size > 200_000 {
        return None;
    }
    let mut count = 0usize;
    let mut exps = vec![0u32; nvars];
    loop {
        if !leads
            .iter()
            .any(|lead| monomial_divides(lead, &exps).unwrap_or(false))
        {
            count += 1;
        }
        // Odometer increment.
        let mut pos = 0;
        loop {
            if pos == nvars {
                return Some(count);
            }
            exps[pos] += 1;
            if exps[pos] < bounds[pos] {
                break;
            }
            exps[pos] = 0;
            pos += 1;
        }
    }
}

// ---------------------------------------------------------------------
// GF(2) polynomials, binary extension fields, BCH codes
// ---------------------------------------------------------------------

/// Trim trailing zero coefficients of a GF(2) polynomial given
/// low-degree first; the zero polynomial is the empty vector.
fn gf2_trim(mut p: Vec<u8>) -> Vec<u8> {
    while p.last() == Some(&0) {
        p.pop();
    }
    p
}

fn gf2_checked(p: &[u8]) -> Option<Vec<u8>> {
    if p.len() > 512 || p.iter().any(|&c| c > 1) {
        return None;
    }
    Some(gf2_trim(p.to_vec()))
}

/// Degree of a GF(2) polynomial (`None` for zero/invalid).
pub fn gf2_poly_degree(p: &[u8]) -> Option<usize> {
    let p = gf2_checked(p)?;
    if p.is_empty() {
        None
    } else {
        Some(p.len() - 1)
    }
}

pub fn gf2_poly_add(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    let (a, b) = (gf2_checked(a)?, gf2_checked(b)?);
    let n = a.len().max(b.len());
    Some(gf2_trim(
        (0..n)
            .map(|i| a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0))
            .collect(),
    ))
}

pub fn gf2_poly_mul(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    let (a, b) = (gf2_checked(a)?, gf2_checked(b)?);
    if a.is_empty() || b.is_empty() {
        return Some(Vec::new());
    }
    if a.len() + b.len() > 1024 {
        return None;
    }
    let mut out = vec![0u8; a.len() + b.len() - 1];
    for (i, &ca) in a.iter().enumerate() {
        if ca == 1 {
            for (j, &cb) in b.iter().enumerate() {
                out[i + j] ^= cb;
            }
        }
    }
    Some(gf2_trim(out))
}

/// Polynomial division over GF(2): `(quotient, remainder)`.
pub fn gf2_poly_divmod(a: &[u8], b: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (a, b) = (gf2_checked(a)?, gf2_checked(b)?);
    if b.is_empty() {
        return None;
    }
    let mut rem = a;
    let mut quot = vec![0u8; rem.len().saturating_sub(b.len()) + 1];
    while rem.len() >= b.len() && !rem.is_empty() {
        let shift = rem.len() - b.len();
        quot[shift] ^= 1;
        for (j, &cb) in b.iter().enumerate() {
            rem[shift + j] ^= cb;
        }
        rem = gf2_trim(rem);
    }
    Some((gf2_trim(quot), rem))
}

pub fn gf2_poly_gcd(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    let (mut a, mut b) = (gf2_checked(a)?, gf2_checked(b)?);
    if a.is_empty() && b.is_empty() {
        return None;
    }
    while !b.is_empty() {
        let r = gf2_poly_divmod(&a, &b)?.1;
        a = b;
        b = r;
    }
    Some(a)
}

fn gf2_poly_mod_mul(a: &[u8], b: &[u8], modulus: &[u8]) -> Option<Vec<u8>> {
    // Raw multiply/reduce without the public 512-coefficient
    // input cap: reduced operands have degree < deg(modulus)
    // <= 511, so the product legitimately reaches 1021
    // coefficients and the capped public helpers refused it.
    if modulus.is_empty() || a.len() > 1024 || b.len() > 1024 {
        return None;
    }
    if a.is_empty() || b.is_empty() {
        return Some(Vec::new());
    }
    let mut rem = vec![0u8; a.len() + b.len() - 1];
    for (i, &ca) in a.iter().enumerate() {
        if ca == 1 {
            for (j, &cb) in b.iter().enumerate() {
                rem[i + j] ^= cb;
            }
        }
    }
    let mut rem = gf2_trim(rem);
    while rem.len() >= modulus.len() && !rem.is_empty() {
        let shift = rem.len() - modulus.len();
        for (j, &cb) in modulus.iter().enumerate() {
            rem[shift + j] ^= cb;
        }
        rem = gf2_trim(rem);
    }
    Some(rem)
}

/// Rabin's irreducibility test over GF(2).
pub fn gf2_poly_is_irreducible(p: &[u8]) -> Option<bool> {
    let p = gf2_checked(p)?;
    let m = gf2_poly_degree(&p)?;
    if m == 0 || p.first() != Some(&1) {
        return Some(false);
    }
    if m == 1 {
        return Some(true);
    }
    let x = vec![0u8, 1];
    // x^(2^k) (mod p) by k repeated squarings: forming the
    // exponent 1u64 << m overflowed for degree m >= 64,
    // well inside the accepted input cap.
    let x_pow_2 = |k: usize| -> Option<Vec<u8>> {
        let mut cur = x.clone();
        for _ in 0..k {
            cur = gf2_poly_mod_mul(&cur, &cur, &p)?;
        }
        Some(cur)
    };
    // x^(2^m) == x (mod p)
    if x_pow_2(m)? != x {
        return Some(false);
    }
    // For each prime divisor q of m: gcd(p, x^(2^(m/q)) - x) == 1.
    let mut rest = m;
    let mut q = 2usize;
    while q * q <= rest {
        if rest % q == 0 {
            let h = x_pow_2(m / q)?;
            let diff = gf2_poly_add(&h, &x)?;
            if gf2_poly_gcd(&p, &diff)? != vec![1] {
                return Some(false);
            }
            while rest % q == 0 {
                rest /= q;
            }
        }
        q += 1;
    }
    if rest > 1 {
        let h = x_pow_2(m / rest)?;
        let diff = gf2_poly_add(&h, &x)?;
        if gf2_poly_gcd(&p, &diff)? != vec![1] {
            return Some(false);
        }
    }
    Some(true)
}

/// The field `GF(2^degree)` as polynomials modulo an irreducible
/// `modulus` (bit `i` = coefficient of `x^i`, including the
/// leading bit `degree`). Elements are integers `< 2^degree`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinaryField {
    pub degree: u32,
    pub modulus: u32,
}

impl BinaryField {
    pub fn new(degree: u32, modulus: u32) -> Option<BinaryField> {
        if !(2..=MAX_BINARY_FIELD_DEGREE).contains(&degree) {
            return None;
        }
        if modulus >> degree != 1 || modulus & 1 == 0 {
            return None;
        }
        let coeffs: Vec<u8> = (0..=degree).map(|i| ((modulus >> i) & 1) as u8).collect();
        if gf2_poly_is_irreducible(&coeffs)? {
            Some(BinaryField { degree, modulus })
        } else {
            None
        }
    }

    fn checked(self) -> Option<BinaryField> {
        BinaryField::new(self.degree, self.modulus)
    }

    fn element(self, a: u32) -> Option<u32> {
        if a < (1u32 << self.degree) {
            Some(a)
        } else {
            None
        }
    }

    /// Number of elements, `2^degree`.
    pub fn order(self) -> Option<u32> {
        Some(1u32 << self.checked()?.degree)
    }
}

pub fn binary_field_add(field: BinaryField, a: u32, b: u32) -> Option<u32> {
    let field = field.checked()?;
    Some(field.element(a)? ^ field.element(b)?)
}

pub fn binary_field_mul(field: BinaryField, a: u32, b: u32) -> Option<u32> {
    let field = field.checked()?;
    let (mut a, mut b) = (field.element(a)?, field.element(b)?);
    let mut acc = 0u32;
    while b != 0 {
        if b & 1 == 1 {
            acc ^= a;
        }
        b >>= 1;
        a <<= 1;
        if a & (1u32 << field.degree) != 0 {
            a ^= field.modulus;
        }
    }
    Some(acc)
}

pub fn binary_field_pow(field: BinaryField, a: u32, mut exp: u64) -> Option<u32> {
    let field = field.checked()?;
    let mut base = field.element(a)?;
    let mut acc = 1u32;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = binary_field_mul(field, acc, base)?;
        }
        base = binary_field_mul(field, base, base)?;
        exp >>= 1;
    }
    Some(acc)
}

pub fn binary_field_inv(field: BinaryField, a: u32) -> Option<u32> {
    let field = field.checked()?;
    if field.element(a)? == 0 {
        return None;
    }
    binary_field_pow(field, a, (1u64 << field.degree) - 2)
}

pub fn binary_field_div(field: BinaryField, a: u32, b: u32) -> Option<u32> {
    binary_field_mul(field, a, binary_field_inv(field, b)?)
}

/// Multiplicative order of a nonzero element.
pub fn binary_field_element_order(field: BinaryField, a: u32) -> Option<u32> {
    let field = field.checked()?;
    if field.element(a)? == 0 {
        return None;
    }
    let mut order = (1u32 << field.degree) - 1;
    let mut rest = order;
    let mut q = 2u32;
    while q.saturating_mul(q) <= rest {
        if rest % q == 0 {
            while order % q == 0 && binary_field_pow(field, a, (order / q) as u64)? == 1 {
                order /= q;
            }
            while rest % q == 0 {
                rest /= q;
            }
        }
        q += 1;
    }
    if rest > 1 {
        while order % rest == 0 && binary_field_pow(field, a, (order / rest) as u64)? == 1 {
            order /= rest;
        }
    }
    Some(order)
}

pub fn binary_field_is_primitive(field: BinaryField, a: u32) -> Option<bool> {
    let field = field.checked()?;
    Some(binary_field_element_order(field, a)? == (1u32 << field.degree) - 1)
}

/// Smallest primitive element (generator of the multiplicative
/// group), searched upward from 2.
pub fn binary_field_primitive_element(field: BinaryField) -> Option<u32> {
    let field = field.checked()?;
    (2..(1u32 << field.degree)).find(|&a| binary_field_is_primitive(field, a) == Some(true))
}

/// Frobenius conjugate `a^(2^i)`.
pub fn binary_field_frobenius(field: BinaryField, a: u32, i: u32) -> Option<u32> {
    let field = field.checked()?;
    let mut acc = field.element(a)?;
    for _ in 0..(i % field.degree.max(1)) {
        acc = binary_field_mul(field, acc, acc)?;
    }
    Some(acc)
}

/// All distinct Galois conjugates of `a`.
pub fn binary_field_conjugates(field: BinaryField, a: u32) -> Option<Vec<u32>> {
    let field = field.checked()?;
    let a = field.element(a)?;
    let mut out = Vec::new();
    let mut cur = a;
    loop {
        if out.contains(&cur) {
            break;
        }
        out.push(cur);
        cur = binary_field_mul(field, cur, cur)?;
        if out.len() > field.degree as usize {
            return None;
        }
    }
    Some(out)
}

/// Absolute trace `a + a^2 + ... + a^(2^(m-1))`, always 0 or 1.
pub fn binary_field_trace(field: BinaryField, a: u32) -> Option<u32> {
    let field = field.checked()?;
    let mut acc = 0u32;
    let mut cur = field.element(a)?;
    for _ in 0..field.degree {
        acc ^= cur;
        cur = binary_field_mul(field, cur, cur)?;
    }
    if acc <= 1 {
        Some(acc)
    } else {
        None
    }
}

/// Discrete logarithm base a primitive `base` by exhaustive
/// search (degree is capped, so at most 65535 steps).
pub fn binary_field_discrete_log(field: BinaryField, base: u32, value: u32) -> Option<u32> {
    let field = field.checked()?;
    if field.element(value)? == 0 || !binary_field_is_primitive(field, base)? {
        return None;
    }
    let mut cur = 1u32;
    for exp in 0..((1u32 << field.degree) - 1) {
        if cur == value {
            return Some(exp);
        }
        cur = binary_field_mul(field, cur, base)?;
    }
    None
}

/// Minimal polynomial of `a` over GF(2), coefficients low first:
/// the product of `(x + conjugate)` over the conjugacy class.
pub fn binary_field_minimal_polynomial(field: BinaryField, a: u32) -> Option<Vec<u8>> {
    let field = field.checked()?;
    let conjugates = binary_field_conjugates(field, a)?;
    // Polynomial over the field, coefficients low first.
    let mut poly = vec![1u32];
    for c in conjugates {
        let mut next = vec![0u32; poly.len() + 1];
        for (i, &coeff) in poly.iter().enumerate() {
            next[i] ^= binary_field_mul(field, coeff, c)?;
            next[i + 1] ^= coeff;
        }
        poly = next;
    }
    if poly.iter().any(|&c| c > 1) {
        return None;
    }
    Some(gf2_trim(poly.iter().map(|&c| c as u8).collect()))
}

/// A primitive narrow-sense binary BCH code: length
/// `n = 2^m - 1`, designed distance `designed_distance`, roots
/// `alpha^1 .. alpha^(delta-1)` for `alpha = x` in
/// `GF(2^m)` modulo `modulus` (which must make `x` primitive).
/// Bit `i` of a word is the coefficient of `x^i`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BchCode {
    pub degree_m: u32,
    pub n: usize,
    pub k: usize,
    pub designed_distance: usize,
    pub generator: Vec<u8>,
    pub modulus: u32,
}

/// Standard primitive moduli for m = 2..=8.
fn bch_default_modulus(m: u32) -> Option<u32> {
    Some(match m {
        2 => 0b111,
        3 => 0b1011,
        4 => 0b1_0011,
        5 => 0b10_0101,
        6 => 0b100_0011,
        7 => 0b1000_0011,
        8 => 0b1_0001_1101,
        _ => return None,
    })
}

pub fn bch_code(degree_m: u32, designed_distance: usize) -> Option<BchCode> {
    bch_code_with_modulus(degree_m, designed_distance, bch_default_modulus(degree_m)?)
}

pub fn bch_code_with_modulus(
    degree_m: u32,
    designed_distance: usize,
    modulus: u32,
) -> Option<BchCode> {
    if !(2..=MAX_BCH_DEGREE).contains(&degree_m) {
        return None;
    }
    let field = BinaryField::new(degree_m, modulus)?;
    if !binary_field_is_primitive(field, 2)? {
        return None;
    }
    let n = (1usize << degree_m) - 1;
    if designed_distance < 3 || designed_distance > n {
        return None;
    }
    // Generator = lcm of minimal polynomials of alpha^1..alpha^(d-1).
    let mut generator = vec![1u8];
    for j in 1..designed_distance {
        let root = binary_field_pow(field, 2, j as u64)?;
        let minpoly = binary_field_minimal_polynomial(field, root)?;
        let common = gf2_poly_gcd(&generator, &minpoly)?;
        let quotient = gf2_poly_divmod(&generator, &common)?.0;
        generator = gf2_poly_mul(&quotient, &minpoly)?;
    }
    let gen_degree = gf2_poly_degree(&generator)?;
    if gen_degree >= n {
        return None;
    }
    Some(BchCode {
        degree_m,
        n,
        k: n - gen_degree,
        designed_distance,
        generator,
        modulus,
    })
}

impl BchCode {
    fn checked(&self) -> Option<BchCode> {
        let rebuilt = bch_code_with_modulus(self.degree_m, self.designed_distance, self.modulus)?;
        if rebuilt == *self {
            Some(rebuilt)
        } else {
            None
        }
    }

    fn field(&self) -> Option<BinaryField> {
        BinaryField::new(self.degree_m, self.modulus)
    }

    /// Guaranteed error-correction radius `floor((delta-1)/2)`.
    pub fn correction_radius(&self) -> Option<usize> {
        Some((self.checked()?.designed_distance - 1) / 2)
    }
}

fn checked_bits(bits: &[u8], len: usize) -> Option<Vec<u8>> {
    if bits.len() != len || bits.iter().any(|&b| b > 1) {
        return None;
    }
    Some(bits.to_vec())
}

/// Systematic encoding: the message occupies the top `k`
/// positions, parity the low `n - k`.
pub fn bch_encode(code: &BchCode, message: &[u8]) -> Option<Vec<u8>> {
    let code = code.checked()?;
    let message = checked_bits(message, code.k)?;
    let mut word = vec![0u8; code.n];
    word[code.n - code.k..].copy_from_slice(&message);
    let parity = gf2_poly_divmod(&word, &code.generator)?.1;
    for (i, &bit) in parity.iter().enumerate() {
        word[i] ^= bit;
    }
    Some(word)
}

/// Syndromes `r(alpha^j)` for `j = 1..delta-1`.
pub fn bch_syndromes(code: &BchCode, received: &[u8]) -> Option<Vec<u32>> {
    let code = code.checked()?;
    let received = checked_bits(received, code.n)?;
    let field = code.field()?;
    let mut out = Vec::with_capacity(code.designed_distance - 1);
    for j in 1..code.designed_distance {
        let root = binary_field_pow(field, 2, j as u64)?;
        let mut acc = 0u32;
        for &bit in received.iter().rev() {
            acc = binary_field_mul(field, acc, root)? ^ bit as u32;
        }
        out.push(acc);
    }
    Some(out)
}

pub fn bch_is_codeword(code: &BchCode, word: &[u8]) -> Option<bool> {
    Some(bch_syndromes(code, word)?.iter().all(|&s| s == 0))
}

/// Extract the systematic message from a codeword.
pub fn bch_extract_message(code: &BchCode, word: &[u8]) -> Option<Vec<u8>> {
    let code = code.checked()?;
    let word = checked_bits(word, code.n)?;
    Some(word[code.n - code.k..].to_vec())
}

/// Berlekamp-Massey over `GF(2^m)`: connection polynomial
/// `C(x) = 1 + c1 x + ...` for the syndrome sequence.
fn berlekamp_massey(field: BinaryField, seq: &[u32]) -> Option<Vec<u32>> {
    let mut c = vec![1u32];
    let mut b = vec![1u32];
    let mut l = 0usize;
    let mut m = 1usize;
    let mut last_discrepancy = 1u32;
    for n in 0..seq.len() {
        let mut discrepancy = seq[n];
        for i in 1..=l {
            discrepancy ^= binary_field_mul(field, *c.get(i).unwrap_or(&0), seq[n - i])?;
        }
        if discrepancy == 0 {
            m += 1;
        } else {
            let previous = c.clone();
            let factor = binary_field_div(field, discrepancy, last_discrepancy)?;
            if c.len() < b.len() + m {
                c.resize(b.len() + m, 0);
            }
            for (i, &bi) in b.iter().enumerate() {
                c[i + m] ^= binary_field_mul(field, factor, bi)?;
            }
            if 2 * l <= n {
                l = n + 1 - l;
                b = previous;
                last_discrepancy = discrepancy;
                m = 1;
            } else {
                m += 1;
            }
        }
    }
    while c.last() == Some(&0) {
        c.pop();
    }
    if c.is_empty() {
        c.push(1);
    }
    Some(c)
}

/// Solve a small linear system over `GF(2^m)` by Gaussian
/// elimination; `None` if singular or inconsistent.
fn field_solve(field: BinaryField, matrix: &[Vec<u32>], rhs: &[u32]) -> Option<Vec<u32>> {
    let n = rhs.len();
    if matrix.len() != n || matrix.iter().any(|row| row.len() != n) {
        return None;
    }
    let mut aug: Vec<Vec<u32>> = matrix
        .iter()
        .zip(rhs)
        .map(|(row, &r)| {
            let mut row = row.clone();
            row.push(r);
            row
        })
        .collect();
    for col in 0..n {
        let pivot = (col..n).find(|&r| aug[r][col] != 0)?;
        aug.swap(col, pivot);
        let inv = binary_field_inv(field, aug[col][col])?;
        for j in col..=n {
            aug[col][j] = binary_field_mul(field, aug[col][j], inv)?;
        }
        for r in 0..n {
            if r != col && aug[r][col] != 0 {
                let factor = aug[r][col];
                for j in col..=n {
                    let delta = binary_field_mul(field, factor, aug[col][j])?;
                    aug[r][j] ^= delta;
                }
            }
        }
    }
    Some((0..n).map(|i| aug[i][n]).collect())
}

/// Decode errors and erasures. Succeeds (returning the corrected
/// codeword) when `2 * errors + erasures <= delta - 1`; beyond
/// that radius it returns `None` rather than miscorrecting,
/// verified by re-checking the syndrome and the flip count.
pub fn bch_decode(code: &BchCode, received: &[u8], erasures: &[usize]) -> Option<Vec<u8>> {
    let code = code.checked()?;
    let received = checked_bits(received, code.n)?;
    if erasures.len() >= code.designed_distance {
        return None;
    }
    let mut erasure_set = BTreeSet::new();
    for &pos in erasures {
        if pos >= code.n || !erasure_set.insert(pos) {
            return None;
        }
    }
    let syndromes = bch_syndromes(&code, &received)?;
    if syndromes.iter().all(|&s| s == 0) {
        return Some(received);
    }
    let field = code.field()?;
    let t = (code.designed_distance - 1) / 2;
    // Erasure locator Gamma(x) = prod (1 + X_j x), X_j = alpha^pos.
    let mut gamma = vec![1u32];
    for &pos in erasures {
        let xj = binary_field_pow(field, 2, pos as u64)?;
        let mut next = vec![0u32; gamma.len() + 1];
        for (i, &coeff) in gamma.iter().enumerate() {
            next[i] ^= coeff;
            next[i + 1] ^= binary_field_mul(field, coeff, xj)?;
        }
        gamma = next;
    }
    // Forney syndromes: drop the first e coefficients of S(x)*Gamma(x).
    let e = erasures.len();
    let usable = (2 * t).saturating_sub(e);
    let mut forney = Vec::with_capacity(usable);
    for i in 0..usable {
        let mut acc = 0u32;
        for (l, &g) in gamma.iter().enumerate() {
            let idx = i + e - l;
            if idx < syndromes.len() {
                acc ^= binary_field_mul(field, g, syndromes[idx])?;
            }
        }
        forney.push(acc);
    }
    let error_locator = berlekamp_massey(field, &forney)?;
    // Combined locator Lambda = Gamma * Lambda_err.
    let mut lambda = vec![0u32; gamma.len() + error_locator.len() - 1];
    for (i, &g) in gamma.iter().enumerate() {
        for (j, &l) in error_locator.iter().enumerate() {
            lambda[i + j] ^= binary_field_mul(field, g, l)?;
        }
    }
    while lambda.last() == Some(&0) {
        lambda.pop();
    }
    let degree = lambda.len().checked_sub(1)?;
    if degree == 0 {
        return None;
    }
    // Chien search: position pos is located iff Lambda(alpha^-pos) = 0.
    let mut located: Vec<usize> = Vec::new();
    for pos in 0..code.n {
        let x_inv = binary_field_pow(field, 2, (code.n - pos) as u64 % code.n as u64)?;
        let mut acc = 0u32;
        for &coeff in lambda.iter().rev() {
            acc = binary_field_mul(field, acc, x_inv)? ^ coeff;
        }
        if acc == 0 {
            located.push(pos);
        }
    }
    if located.len() != degree {
        return None;
    }
    // Error magnitudes from the first `degree` syndrome equations
    // sum_j Y_j X_j^s = S_s (s = 1..degree). Binary code: Y in {0,1}.
    if degree > syndromes.len() {
        return None;
    }
    let matrix: Vec<Vec<u32>> = (1..=degree)
        .map(|s| {
            located
                .iter()
                .map(|&pos| binary_field_pow(field, 2, (pos * s) as u64))
                .collect::<Option<Vec<_>>>()
        })
        .collect::<Option<Vec<_>>>()?;
    let magnitudes = field_solve(field, &matrix, &syndromes[..degree])?;
    let mut corrected = received;
    let mut unknown_errors = 0usize;
    for (idx, &pos) in located.iter().enumerate() {
        match magnitudes[idx] {
            0 => {}
            1 => {
                corrected[pos] ^= 1;
                if !erasure_set.contains(&pos) {
                    unknown_errors += 1;
                }
            }
            _ => return None,
        }
    }
    if 2 * unknown_errors + e > code.designed_distance - 1 {
        return None;
    }
    if !bch_is_codeword(&code, &corrected)? {
        return None;
    }
    Some(corrected)
}

/// Decode and extract the message in one step.
pub fn bch_decode_message(code: &BchCode, received: &[u8], erasures: &[usize]) -> Option<Vec<u8>> {
    let corrected = bch_decode(code, received, erasures)?;
    bch_extract_message(code, &corrected)
}

// ---------------------------------------------------------------------
// Mixed-integer linear programming by branch-and-bound
// ---------------------------------------------------------------------

/// A bounded MILP: optimise `objective . x` subject to
/// `constraints` and `lower[j] <= x[j] <= upper[j]`, with
/// `integer[j]` marking integrality. Every bound must be finite
/// (that is what makes the LP relaxations bounded and the
/// search finite); integer variables need integral bounds.
#[derive(Clone, Debug, PartialEq)]
pub struct MilpProblem {
    pub objective: Vec<f64>,
    pub maximize: bool,
    pub constraints: Vec<LpConstraint>,
    pub lower: Vec<f64>,
    pub upper: Vec<f64>,
    pub integer: Vec<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MilpStatus {
    Optimal,
    Infeasible,
    /// Node cap exhausted; `x`/`objective` hold the best
    /// incumbent found so far (empty/`NaN`-free zero if none).
    NodeLimit,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MilpSolution {
    pub status: MilpStatus,
    pub x: Vec<f64>,
    pub objective: f64,
    pub nodes_explored: usize,
    /// Root LP-relaxation objective (the first bound).
    pub lp_relaxation_bound: f64,
    pub has_incumbent: bool,
}

fn milp_validate(p: &MilpProblem) -> Option<usize> {
    let n = p.objective.len();
    if n == 0 || n > MAX_MILP_VARIABLES || p.constraints.len() > MAX_MILP_CONSTRAINTS {
        return None;
    }
    if p.lower.len() != n || p.upper.len() != n || p.integer.len() != n {
        return None;
    }
    if !p.objective.iter().all(|&v| fin(v)) {
        return None;
    }
    for j in 0..n {
        if !fin(p.lower[j]) || !fin(p.upper[j]) || p.lower[j] > p.upper[j] {
            return None;
        }
        if p.integer[j]
            && (p.lower[j].fract() != 0.0
                || p.upper[j].fract() != 0.0
                || p.upper[j] - p.lower[j] > 1e9)
        {
            return None;
        }
    }
    for c in &p.constraints {
        if c.coeffs.len() != n || !c.coeffs.iter().all(|&v| fin(v)) || !fin(c.rhs) {
            return None;
        }
    }
    Some(n)
}

/// Is `x` feasible for the MILP within `tol` (bounds,
/// constraints, integrality)?
pub fn milp_is_feasible(p: &MilpProblem, x: &[f64], tol: f64) -> Option<bool> {
    let n = milp_validate(p)?;
    if x.len() != n || !x.iter().all(|&v| fin(v)) || !fin(tol) || tol < 0.0 {
        return None;
    }
    for j in 0..n {
        if x[j] < p.lower[j] - tol || x[j] > p.upper[j] + tol {
            return Some(false);
        }
        if p.integer[j] && (x[j] - x[j].round()).abs() > tol {
            return Some(false);
        }
    }
    for c in &p.constraints {
        // Scaled dot: products overflowed before cancelling
        // (1e400 - 1e400 read NaN, refusing feasibility).
        let diff = c.coeffs.iter().zip(x).fold(
            crate::numeric::ScaledFloat::from_f64(-c.rhs),
            |acc, (a, v)| {
                acc.add(
                    crate::numeric::ScaledFloat::from_f64(*a)
                        .mul(crate::numeric::ScaledFloat::from_f64(*v)),
                )
            },
        );
        let tol_scaled = crate::numeric::ScaledFloat::from_f64(tol);
        let within = diff.cmp_abs(tol_scaled) != std::cmp::Ordering::Greater;
        let ok = match c.sense {
            LpSense::Le => diff.is_negative() || diff.is_zero() || within,
            LpSense::Ge => !diff.is_negative() || within,
            LpSense::Eq => within,
        };
        if !ok {
            return Some(false);
        }
    }
    Some(true)
}

pub fn milp_objective_value(p: &MilpProblem, x: &[f64]) -> Option<f64> {
    milp_validate(p)?;
    if x.len() != p.objective.len() || !x.iter().all(|&v| fin(v)) {
        return None;
    }
    // Scaled dot, as in milp_is_feasible.
    p.objective
        .iter()
        .zip(x)
        .fold(crate::numeric::ScaledFloat::zero(), |acc, (a, v)| {
            acc.add(
                crate::numeric::ScaledFloat::from_f64(*a)
                    .mul(crate::numeric::ScaledFloat::from_f64(*v)),
            )
        })
        .to_f64()
}

/// Solve the LP relaxation with node bounds `lower`/`upper`
/// substituted for the problem bounds.
fn milp_relaxation(
    p: &MilpProblem,
    lower: &[f64],
    upper: &[f64],
) -> Option<Option<(Vec<f64>, f64)>> {
    let n = p.objective.len();
    let mut constraints = p.constraints.clone();
    for j in 0..n {
        let mut up = vec![0.0; n];
        up[j] = 1.0;
        constraints.push(LpConstraint {
            coeffs: up,
            sense: LpSense::Le,
            rhs: upper[j],
        });
        let mut down = vec![0.0; n];
        down[j] = -1.0;
        constraints.push(LpConstraint {
            coeffs: down,
            sense: LpSense::Le,
            rhs: -lower[j],
        });
    }
    // Leap-16 caps constraints at 64; MILP caps keep us inside
    // only when constraints + 2n <= 64 -- enforce that here.
    if constraints.len() > 64 {
        return None;
    }
    let lp = GeneralLp {
        objective: p.objective.clone(),
        maximize: p.maximize,
        constraints,
        free_vars: vec![true; n],
    };
    let sol = solve_general_lp(&lp)?;
    match sol.status {
        GeneralLpStatus::Optimal => {
            if sol.x.len() != n || !sol.x.iter().all(|&v| fin(v)) || !fin(sol.objective) {
                return None;
            }
            Some(Some((sol.x, sol.objective)))
        }
        GeneralLpStatus::Infeasible => Some(None),
        // Finite bounds on every variable make this unreachable
        // unless the LP layer misreports; refuse either way.
        GeneralLpStatus::Unbounded => None,
    }
}

/// Branch-and-bound with best-bound node selection, branching on
/// the most fractional integer variable. `max_nodes` is capped
/// at [`MAX_MILP_NODES`]; exhausting it yields
/// [`MilpStatus::NodeLimit`] with the incumbent, never a wrong
/// "optimal" claim. Note the Leap-16 constraint cap means
/// `constraints.len() + 2 * variables <= 64` is required.
pub fn solve_milp(p: &MilpProblem, max_nodes: usize) -> Option<MilpSolution> {
    let n = milp_validate(p)?;
    if max_nodes == 0 || max_nodes > MAX_MILP_NODES {
        return None;
    }
    if p.constraints.len() + 2 * n > 64 {
        return None;
    }
    const TOL: f64 = 1e-9;
    // Objective pruning tolerance relative to the total
    // objective variation the bounds allow: an absolute
    // 1e-9 was ~1000x the whole objective scale of a
    // 1e-12-coefficient problem and pruned its optimum.
    // (TOL itself still governs bound feasibility, which
    // is in variable units.)
    let obj_tol = {
        let terms: Vec<f64> = (0..n)
            .map(|j| p.objective[j].abs() * (p.upper[j] - p.lower[j]))
            .collect();
        let term_max = terms.iter().fold(0.0f64, |a, &t| a.max(t));
        if term_max == 0.0 || !term_max.is_finite() {
            0.0
        } else {
            // Sum in units of the largest term so the
            // scale itself cannot overflow first.
            1e-9 * term_max * terms.iter().map(|t| t / term_max).sum::<f64>()
        }
    };
    // Node: (bound key for ordering, lower, upper). Best-bound:
    // for maximisation pop the largest relaxation objective.
    #[derive(PartialEq)]
    struct Node {
        key: f64,
        lower: Vec<f64>,
        upper: Vec<f64>,
    }
    impl Eq for Node {}
    impl PartialOrd for Node {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for Node {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            self.key
                .partial_cmp(&other.key)
                .unwrap_or(std::cmp::Ordering::Equal)
        }
    }
    let better = |candidate: f64, incumbent: f64| -> bool {
        if p.maximize {
            candidate > incumbent + obj_tol
        } else {
            candidate < incumbent - obj_tol
        }
    };
    let root = milp_relaxation(p, &p.lower, &p.upper)?;
    let Some((_, root_bound)) = root else {
        return Some(MilpSolution {
            status: MilpStatus::Infeasible,
            x: Vec::new(),
            objective: 0.0,
            nodes_explored: 1,
            lp_relaxation_bound: 0.0,
            has_incumbent: false,
        });
    };
    let mut heap = std::collections::BinaryHeap::new();
    let key = if p.maximize { root_bound } else { -root_bound };
    heap.push(Node {
        key,
        lower: p.lower.clone(),
        upper: p.upper.clone(),
    });
    let mut incumbent: Option<(Vec<f64>, f64)> = None;
    let mut nodes = 0usize;
    while let Some(node) = heap.pop() {
        if nodes >= max_nodes {
            return Some(MilpSolution {
                status: MilpStatus::NodeLimit,
                x: incumbent
                    .as_ref()
                    .map(|(x, _)| x.clone())
                    .unwrap_or_default(),
                objective: incumbent.as_ref().map(|(_, o)| *o).unwrap_or(0.0),
                nodes_explored: nodes,
                lp_relaxation_bound: root_bound,
                has_incumbent: incumbent.is_some(),
            });
        }
        nodes += 1;
        let Some((x, bound)) = milp_relaxation(p, &node.lower, &node.upper)? else {
            continue;
        };
        if let Some((_, best)) = &incumbent {
            if !better(bound, *best) && (bound - best).abs() > obj_tol {
                continue;
            }
            // Bound cannot beat the incumbent (within tolerance).
            if (p.maximize && bound <= *best + obj_tol) || (!p.maximize && bound >= *best - obj_tol)
            {
                continue;
            }
        }
        // Most fractional integer variable.
        let mut branch: Option<(usize, f64)> = None;
        for j in 0..n {
            if !p.integer[j] {
                continue;
            }
            let frac = (x[j] - x[j].round()).abs();
            if frac > 0.0 && branch.map(|(_, f)| frac > f).unwrap_or(true) {
                branch = Some((j, frac));
            }
        }
        // Near-integral: snap and record only if the snapped
        // point is actually feasible. Snapping an LP optimum
        // of 0.99999995 to 1 under a 1e-6 feasibility
        // tolerance claimed Optimal at an infeasible point
        // above the LP bound; branch instead.
        let j = match branch {
            Some((j, frac)) if frac > 1e-7 => j,
            other => {
                let mut snapped = x.clone();
                for v in 0..n {
                    if p.integer[v] {
                        snapped[v] = snapped[v].round();
                    }
                }
                if milp_is_feasible(p, &snapped, 1e-9)? {
                    let objective = milp_objective_value(p, &snapped)?;
                    if incumbent
                        .as_ref()
                        .map(|(_, best)| better(objective, *best))
                        .unwrap_or(true)
                    {
                        incumbent = Some((snapped, objective));
                    }
                    continue;
                }
                match other {
                    Some((j, frac)) if frac > 1e-12 => j,
                    _ => continue,
                }
            }
        };
        let floor = x[j].floor();
        let ceil = x[j].ceil();
        for (lo, hi) in [(node.lower[j], floor), (ceil, node.upper[j])] {
            if lo > hi + TOL {
                continue;
            }
            // A child that does not tighten the node bounds
            // (LP tolerance returned a point outside a fixed
            // integer bound) would loop forever.
            if lo <= node.lower[j] && hi >= node.upper[j] {
                continue;
            }
            let mut lower = node.lower.clone();
            let mut upper = node.upper.clone();
            lower[j] = lo.max(node.lower[j]);
            upper[j] = hi.min(node.upper[j]);
            if lower[j] > upper[j] + TOL {
                continue;
            }
            heap.push(Node {
                key: if p.maximize { bound } else { -bound },
                lower,
                upper,
            });
        }
    }
    match incumbent {
        Some((x, objective)) => Some(MilpSolution {
            status: MilpStatus::Optimal,
            x,
            objective,
            nodes_explored: nodes,
            lp_relaxation_bound: root_bound,
            has_incumbent: true,
        }),
        None => Some(MilpSolution {
            status: MilpStatus::Infeasible,
            x: Vec::new(),
            objective: 0.0,
            nodes_explored: nodes,
            lp_relaxation_bound: root_bound,
            has_incumbent: false,
        }),
    }
}

/// Exact binary knapsack by branch-and-bound with the fractional
/// (LP) upper bound, all in checked `i128`. Distinct from the
/// Leap-7 DP: this handles large capacities with few items.
/// Returns `(best_value, chosen_indices, nodes_explored)`.
pub fn binary_knapsack_bb(
    weights: &[i64],
    values: &[i64],
    capacity: i64,
    max_nodes: usize,
) -> Option<(i128, Vec<usize>, usize)> {
    let n = weights.len();
    if n == 0 || n > MAX_KNAPSACK_BB_ITEMS || values.len() != n || capacity < 0 {
        return None;
    }
    if max_nodes == 0 || max_nodes > MAX_MILP_NODES {
        return None;
    }
    if weights.iter().any(|&w| w < 0) || values.iter().any(|&v| v < 0) {
        return None;
    }
    // Sort by value density descending (zero-weight positive-value
    // items first: always take them).
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| {
        // Zero-weight positive-value items have infinite
        // density and must sort first; treating their weight
        // as 1 let a non-fitting item precede them, and the
        // fractional bound then broke before counting them.
        let free_a = weights[a] == 0 && values[a] > 0;
        let free_b = weights[b] == 0 && values[b] > 0;
        if free_a != free_b {
            return free_b.cmp(&free_a);
        }
        let lhs = values[a] as i128 * weights[b].max(1) as i128;
        let rhs = values[b] as i128 * weights[a].max(1) as i128;
        rhs.cmp(&lhs).then(a.cmp(&b))
    });
    let w: Vec<i128> = order.iter().map(|&i| weights[i] as i128).collect();
    let v: Vec<i128> = order.iter().map(|&i| values[i] as i128).collect();
    // Fractional bound from position `idx` with remaining capacity.
    // Suffix sums of zero-weight values: always takeable, so
    // the bound must include them even past the fractional
    // break item.
    let mut suffix_free = vec![0i128; n + 1];
    for i in (0..n).rev() {
        suffix_free[i] = suffix_free[i + 1] + if w[i] == 0 { v[i] } else { 0 };
    }
    let fractional_bound = |idx: usize, remaining: i128, current: i128| -> i128 {
        let mut bound = current + suffix_free[idx];
        let mut room = remaining;
        for i in idx..n {
            if w[i] == 0 {
                continue;
            } else if w[i] <= room {
                room -= w[i];
                bound += v[i];
            } else {
                // Ceiling of the fractional part keeps it a bound.
                bound += (v[i] * room + w[i] - 1) / w[i];
                break;
            }
        }
        bound
    };
    struct Frame {
        idx: usize,
        remaining: i128,
        value: i128,
        chosen: Vec<usize>,
    }
    let mut stack = vec![Frame {
        idx: 0,
        remaining: capacity as i128,
        value: 0,
        chosen: Vec::new(),
    }];
    let mut best: i128 = 0;
    let mut best_chosen: Vec<usize> = Vec::new();
    let mut nodes = 0usize;
    while let Some(frame) = stack.pop() {
        nodes += 1;
        if nodes > max_nodes {
            return None;
        }
        if fractional_bound(frame.idx, frame.remaining, frame.value) <= best {
            continue;
        }
        if frame.idx == n {
            if frame.value > best {
                best = frame.value;
                best_chosen = frame.chosen.clone();
            }
            continue;
        }
        let i = frame.idx;
        // Exclude branch pushed first so include is explored first.
        stack.push(Frame {
            idx: i + 1,
            remaining: frame.remaining,
            value: frame.value,
            chosen: frame.chosen.clone(),
        });
        if w[i] <= frame.remaining {
            let mut chosen = frame.chosen;
            chosen.push(order[i]);
            stack.push(Frame {
                idx: i + 1,
                remaining: frame.remaining - w[i],
                value: frame.value + v[i],
                chosen,
            });
        }
    }
    best_chosen.sort_unstable();
    Some((best, best_chosen, nodes))
}

// ---------------------------------------------------------------------
// String algorithms over byte strings
// ---------------------------------------------------------------------

fn checked_text(text: &[u8]) -> Option<()> {
    if text.len() > MAX_STRING_LEN {
        None
    } else {
        Some(())
    }
}

/// Suffix array by prefix-doubling with radix (counting) sort,
/// `O(n log n)`. Empty input gives an empty array.
pub fn suffix_array(text: &[u8]) -> Option<Vec<usize>> {
    checked_text(text)?;
    let n = text.len();
    if n == 0 {
        return Some(Vec::new());
    }
    let mut sa: Vec<usize> = (0..n).collect();
    let mut rank: Vec<i64> = text.iter().map(|&b| b as i64).collect();
    let mut tmp = vec![0i64; n];
    let mut k = 1usize;
    loop {
        // Sort by (rank[i], rank[i+k]) with counting sort, twice.
        let max_rank = (*rank.iter().max().unwrap_or(&0) + 2) as usize;
        let key2 = |i: usize, rank: &[i64]| -> usize {
            if i + k < n {
                (rank[i + k] + 1) as usize
            } else {
                0
            }
        };
        let counting_sort = |sa: &mut Vec<usize>, keys: &dyn Fn(usize) -> usize| {
            let mut count = vec![0usize; max_rank + 1];
            for &i in sa.iter() {
                count[keys(i)] += 1;
            }
            let mut sum = 0usize;
            for c in count.iter_mut() {
                let t = *c;
                *c = sum;
                sum += t;
            }
            let mut out = vec![0usize; n];
            for &i in sa.iter() {
                let key = keys(i);
                out[count[key]] = i;
                count[key] += 1;
            }
            *sa = out;
        };
        counting_sort(&mut sa, &|i| key2(i, &rank));
        counting_sort(&mut sa, &|i| (rank[i] + 1) as usize);
        tmp[sa[0]] = 0;
        let mut r = 0i64;
        for w in 1..n {
            let (a, b) = (sa[w - 1], sa[w]);
            if rank[a] != rank[b] || key2(a, &rank) != key2(b, &rank) {
                r += 1;
            }
            tmp[b] = r;
        }
        rank.copy_from_slice(&tmp);
        if r as usize == n - 1 {
            break;
        }
        k = k.checked_mul(2)?;
        if k > n {
            break;
        }
    }
    Some(sa)
}

/// Kasai LCP array: `lcp[i]` = longest common prefix of the
/// suffixes at `sa[i]` and `sa[i-1]` (`lcp[0] = 0`).
pub fn lcp_array(text: &[u8], sa: &[usize]) -> Option<Vec<usize>> {
    checked_text(text)?;
    let n = text.len();
    if sa.len() != n {
        return None;
    }
    // Kasai's algorithm assumes a true suffix array; a mere
    // permutation produced wrong LCPs. Validate exactly.
    if suffix_array(text)? != sa {
        return None;
    }
    let mut rank = vec![0usize; n];
    let mut seen = vec![false; n];
    for (i, &pos) in sa.iter().enumerate() {
        if pos >= n || seen[pos] {
            return None;
        }
        seen[pos] = true;
        rank[pos] = i;
    }
    let mut lcp = vec![0usize; n];
    let mut h = 0usize;
    for i in 0..n {
        let r = rank[i];
        if r == 0 {
            continue;
        }
        let j = sa[r - 1];
        while i + h < n && j + h < n && text[i + h] == text[j + h] {
            h += 1;
        }
        lcp[r] = h;
        h = h.saturating_sub(1);
    }
    Some(lcp)
}

/// Number of distinct substrings.
pub fn count_distinct_substrings(text: &[u8]) -> Option<u64> {
    let sa = suffix_array(text)?;
    let lcp = lcp_array(text, &sa)?;
    let n = text.len() as u64;
    let total = n.checked_mul(n + 1)? / 2;
    let shared: u64 = lcp.iter().map(|&v| v as u64).sum();
    total.checked_sub(shared)
}

/// A longest repeated substring as `(start, length)`, if any
/// substring repeats.
pub fn longest_repeated_substring(text: &[u8]) -> Option<Option<(usize, usize)>> {
    let sa = suffix_array(text)?;
    let lcp = lcp_array(text, &sa)?;
    let (idx, &len) = lcp.iter().enumerate().max_by_key(|(_, &v)| v)?;
    if len == 0 {
        return Some(None);
    }
    Some(Some((sa[idx], len)))
}

/// Longest common substring of `a` and `b` as
/// `(start_in_a, start_in_b, length)`, via a suffix automaton
/// of `a` scanned over `b`.
pub fn longest_common_substring(a: &[u8], b: &[u8]) -> Option<Option<(usize, usize, usize)>> {
    checked_text(a)?;
    checked_text(b)?;
    if a.is_empty() || b.is_empty() {
        return Some(None);
    }
    let sam = SuffixAutomaton::build(a)?;
    let mut state = 0usize;
    let mut len = 0usize;
    let mut best = (0usize, 0usize, 0usize);
    for (i, &byte) in b.iter().enumerate() {
        if let Some(&next) = sam.states[state].next.get(&byte) {
            state = next;
            len += 1;
        } else {
            while state != usize::MAX && !sam.states[state].next.contains_key(&byte) {
                state = sam.states[state].link;
            }
            if state == usize::MAX {
                state = 0;
                len = 0;
                continue;
            }
            len = sam.states[state].len + 1;
            state = sam.states[state].next[&byte];
        }
        if len > best.2 {
            // End position in a for this state, start derived.
            let end_a = sam.states[state].first_pos;
            best = (end_a + 1 - len, i + 1 - len, len);
        }
    }
    if best.2 == 0 {
        Some(None)
    } else {
        Some(Some(best))
    }
}

/// Z-function: `z[i]` = LCP of `text` and `text[i..]` (`z[0]=n`).
pub fn z_function(text: &[u8]) -> Option<Vec<usize>> {
    checked_text(text)?;
    let n = text.len();
    let mut z = vec![0usize; n];
    if n == 0 {
        return Some(z);
    }
    z[0] = n;
    let (mut l, mut r) = (0usize, 0usize);
    for i in 1..n {
        if i < r {
            z[i] = z[i - l].min(r - i);
        }
        while i + z[i] < n && text[z[i]] == text[i + z[i]] {
            z[i] += 1;
        }
        if i + z[i] > r {
            l = i;
            r = i + z[i];
        }
    }
    Some(z)
}

/// KMP prefix function: `pi[i]` = longest proper border of
/// `text[..=i]`.
pub fn prefix_function(text: &[u8]) -> Option<Vec<usize>> {
    checked_text(text)?;
    let n = text.len();
    let mut pi = vec![0usize; n];
    for i in 1..n {
        let mut j = pi[i - 1];
        while j > 0 && text[i] != text[j] {
            j = pi[j - 1];
        }
        if text[i] == text[j] {
            j += 1;
        }
        pi[i] = j;
    }
    Some(pi)
}

/// All borders of `text`, longest first (excluding the whole
/// string, including the empty border only if `text` is empty).
pub fn string_borders(text: &[u8]) -> Option<Vec<usize>> {
    let pi = prefix_function(text)?;
    let mut out = Vec::new();
    if text.is_empty() {
        return Some(out);
    }
    let mut border = pi[text.len() - 1];
    while border > 0 {
        out.push(border);
        border = pi[border - 1];
    }
    Some(out)
}

/// Smallest period `p` with `text[i] = text[i-p]` for all
/// `i >= p` (the string need not be whole repetitions).
pub fn minimal_period(text: &[u8]) -> Option<usize> {
    if text.is_empty() {
        return None;
    }
    let pi = prefix_function(text)?;
    Some(text.len() - pi[text.len() - 1])
}

/// Booth's algorithm: start index of the lexicographically
/// minimal rotation.
pub fn minimal_rotation(text: &[u8]) -> Option<usize> {
    checked_text(text)?;
    let n = text.len();
    if n == 0 {
        return None;
    }
    let doubled: Vec<u8> = text.iter().chain(text.iter()).copied().collect();
    let (mut i, mut j, mut k) = (0usize, 1usize, 0usize);
    while i < n && j < n && k < n {
        let (a, b) = (doubled[i + k], doubled[j + k]);
        if a == b {
            k += 1;
        } else if a > b {
            i = i + k + 1;
            if i <= j {
                i = j + 1;
            }
            k = 0;
        } else {
            j = j + k + 1;
            if j <= i {
                j = i + 1;
            }
            k = 0;
        }
    }
    Some(i.min(j))
}

/// Aho-Corasick automaton for multi-pattern search.
#[derive(Clone, Debug)]
pub struct AhoCorasick {
    next: Vec<HashMap<u8, usize>>,
    fail: Vec<usize>,
    output: Vec<Vec<usize>>,
    pattern_lens: Vec<usize>,
}

impl AhoCorasick {
    pub fn new(patterns: &[&[u8]]) -> Option<AhoCorasick> {
        if patterns.is_empty() || patterns.len() > MAX_AC_PATTERNS {
            return None;
        }
        let total: usize = patterns.iter().map(|p| p.len()).sum();
        if total == 0 || total > MAX_AC_PATTERN_TOTAL || patterns.iter().any(|p| p.is_empty()) {
            return None;
        }
        let mut next: Vec<HashMap<u8, usize>> = vec![HashMap::new()];
        let mut output: Vec<Vec<usize>> = vec![Vec::new()];
        for (idx, pattern) in patterns.iter().enumerate() {
            let mut state = 0usize;
            for &byte in pattern.iter() {
                let entry = next[state].get(&byte).copied();
                state = match entry {
                    Some(s) => s,
                    None => {
                        next.push(HashMap::new());
                        output.push(Vec::new());
                        let s = next.len() - 1;
                        next[state].insert(byte, s);
                        s
                    }
                };
            }
            output[state].push(idx);
        }
        // Failure links by BFS; outputs inherit through fail links.
        let mut fail = vec![0usize; next.len()];
        let mut queue: VecDeque<usize> = VecDeque::new();
        let root_children: Vec<usize> = next[0].values().copied().collect();
        for child in root_children {
            fail[child] = 0;
            queue.push_back(child);
        }
        while let Some(state) = queue.pop_front() {
            let inherited = output[fail[state]].clone();
            output[state].extend(inherited);
            let edges: Vec<(u8, usize)> = next[state].iter().map(|(&b, &s)| (b, s)).collect();
            for (byte, child) in edges {
                let mut f = fail[state];
                while f != 0 && !next[f].contains_key(&byte) {
                    f = fail[f];
                }
                fail[child] = next[f].get(&byte).copied().unwrap_or(0);
                queue.push_back(child);
            }
        }
        Some(AhoCorasick {
            next,
            fail,
            output,
            pattern_lens: patterns.iter().map(|p| p.len()).collect(),
        })
    }

    pub fn pattern_count(&self) -> usize {
        self.pattern_lens.len()
    }

    /// All matches as `(pattern_index, start)`, ordered by end
    /// position then pattern index. Overlapping matches included.
    pub fn find_all(&self, text: &[u8]) -> Option<Vec<(usize, usize)>> {
        checked_text(text)?;
        let mut state = 0usize;
        let mut out = Vec::new();
        for (i, &byte) in text.iter().enumerate() {
            while state != 0 && !self.next[state].contains_key(&byte) {
                state = self.fail[state];
            }
            state = self.next[state].get(&byte).copied().unwrap_or(0);
            let mut hits: Vec<usize> = self.output[state].clone();
            hits.sort_unstable();
            for pattern in hits {
                out.push((pattern, i + 1 - self.pattern_lens[pattern]));
                if out.len() > MAX_STRING_LEN * 4 {
                    return None;
                }
            }
        }
        Some(out)
    }

    /// Match count per pattern.
    pub fn count_matches(&self, text: &[u8]) -> Option<Vec<u64>> {
        let mut counts = vec![0u64; self.pattern_lens.len()];
        for (pattern, _) in self.find_all(text)? {
            counts[pattern] += 1;
        }
        Some(counts)
    }
}

#[derive(Clone, Debug)]
struct SamState {
    next: HashMap<u8, usize>,
    link: usize, // usize::MAX for the root's link
    len: usize,
    first_pos: usize,
    occ: u64,
}

/// Suffix automaton of a byte string: recognises exactly its
/// substrings, with occurrence counts.
#[derive(Clone, Debug)]
pub struct SuffixAutomaton {
    states: Vec<SamState>,
    text_len: usize,
}

impl SuffixAutomaton {
    pub fn build(text: &[u8]) -> Option<SuffixAutomaton> {
        checked_text(text)?;
        let mut states = vec![SamState {
            next: HashMap::new(),
            link: usize::MAX,
            len: 0,
            first_pos: 0,
            occ: 0,
        }];
        let mut last = 0usize;
        for (pos, &byte) in text.iter().enumerate() {
            let cur = states.len();
            states.push(SamState {
                next: HashMap::new(),
                link: 0,
                len: states[last].len + 1,
                first_pos: pos,
                occ: 1,
            });
            let mut p = last;
            while p != usize::MAX && !states[p].next.contains_key(&byte) {
                states[p].next.insert(byte, cur);
                p = states[p].link;
            }
            if p == usize::MAX {
                states[cur].link = 0;
            } else {
                let q = states[p].next[&byte];
                if states[p].len + 1 == states[q].len {
                    states[cur].link = q;
                } else {
                    let clone = states.len();
                    let mut clone_state = states[q].clone();
                    clone_state.len = states[p].len + 1;
                    clone_state.occ = 0; // clones own no end position
                    states.push(clone_state);
                    while p != usize::MAX && states[p].next.get(&byte) == Some(&q) {
                        states[p].next.insert(byte, clone);
                        p = states[p].link;
                    }
                    states[q].link = clone;
                    states[cur].link = clone;
                }
            }
            last = cur;
            if states.len() > 2 * MAX_STRING_LEN + 2 {
                return None;
            }
        }
        // Occurrence counts: propagate from long states to links.
        let max_len = states.iter().map(|s| s.len).max().unwrap_or(0);
        let mut bucket = vec![0usize; max_len + 1];
        for s in &states {
            bucket[s.len] += 1;
        }
        for i in 1..bucket.len() {
            bucket[i] += bucket[i - 1];
        }
        let mut order = vec![0usize; states.len()];
        for (i, s) in states.iter().enumerate().rev() {
            bucket[s.len] -= 1;
            order[bucket[s.len]] = i;
        }
        for &state in order.iter().rev() {
            let link = states[state].link;
            if link != usize::MAX {
                let occ = states[state].occ;
                states[link].occ += occ;
            }
        }
        Some(SuffixAutomaton {
            states,
            text_len: text.len(),
        })
    }

    pub fn state_count(&self) -> usize {
        self.states.len()
    }

    fn walk(&self, pattern: &[u8]) -> Option<usize> {
        if pattern.is_empty() || pattern.len() > MAX_STRING_LEN {
            return None;
        }
        let mut state = 0usize;
        for &byte in pattern {
            state = *self.states[state].next.get(&byte)?;
        }
        Some(state)
    }

    pub fn contains(&self, pattern: &[u8]) -> bool {
        self.walk(pattern).is_some()
    }

    /// Number of (possibly overlapping) occurrences of `pattern`
    /// in the text; 0 if absent, `None` for an empty pattern.
    pub fn count_occurrences(&self, pattern: &[u8]) -> Option<u64> {
        if pattern.is_empty() || pattern.len() > MAX_STRING_LEN {
            return None;
        }
        match self.walk(pattern) {
            Some(state) => Some(self.states[state].occ),
            None => Some(0),
        }
    }

    /// Number of distinct substrings, from the automaton.
    pub fn distinct_substrings(&self) -> u64 {
        self.states
            .iter()
            .skip(1)
            .map(|s| {
                let link_len = if s.link == usize::MAX {
                    0
                } else {
                    self.states[s.link].len
                };
                (s.len - link_len) as u64
            })
            .sum()
    }

    /// Length of the longest substring of the built text that
    /// also occurs in `other`.
    pub fn longest_match_len(&self, other: &[u8]) -> Option<usize> {
        checked_text(other)?;
        let mut state = 0usize;
        let mut len = 0usize;
        let mut best = 0usize;
        for &byte in other {
            if let Some(&next) = self.states[state].next.get(&byte) {
                state = next;
                len += 1;
            } else {
                while state != usize::MAX && !self.states[state].next.contains_key(&byte) {
                    state = self.states[state].link;
                }
                if state == usize::MAX {
                    state = 0;
                    len = 0;
                    continue;
                }
                len = self.states[state].len + 1;
                state = self.states[state].next[&byte];
            }
            best = best.max(len);
        }
        let _ = self.text_len;
        Some(best)
    }
}

/// Manacher radii: `(odd, even)` where `odd[i]` is the radius
/// count of palindromes centred at `i` (max length `2*odd[i]-1`)
/// and `even[i]` the radius centred between `i-1` and `i`
/// (max length `2*even[i]`).
pub fn manacher_radii(text: &[u8]) -> Option<(Vec<usize>, Vec<usize>)> {
    checked_text(text)?;
    let n = text.len();
    let mut odd = vec![0usize; n];
    let (mut l, mut r) = (0isize, -1isize);
    for i in 0..n {
        let mut k = if (i as isize) > r {
            1
        } else {
            odd[(l + r - i as isize) as usize].min((r - i as isize + 1) as usize)
        };
        while i >= k && i + k < n && text[i - k] == text[i + k] {
            k += 1;
        }
        odd[i] = k;
        if i + k - 1 > r as usize || r < 0 {
            l = (i + 1).saturating_sub(k) as isize;
            r = (i + k - 1) as isize;
        }
    }
    let mut even = vec![0usize; n];
    let (mut l, mut r) = (0isize, -1isize);
    for i in 0..n {
        let mut k = if (i as isize) > r {
            0
        } else {
            even[(l + r - i as isize + 1) as usize].min((r - i as isize + 1) as usize)
        };
        while i > k && i + k < n && text[i - k - 1] == text[i + k] {
            k += 1;
        }
        even[i] = k;
        if i + k > 0 && (i + k - 1) as isize > r {
            l = (i - k) as isize;
            r = (i + k - 1) as isize;
        }
    }
    Some((odd, even))
}

/// Total number of palindromic substrings (by occurrence).
pub fn count_palindromic_substrings(text: &[u8]) -> Option<u64> {
    let (odd, even) = manacher_radii(text)?;
    Some(odd.iter().chain(&even).map(|&v| v as u64).sum())
}

/// A longest palindromic substring as `(start, length)`.
pub fn longest_palindromic_substring(text: &[u8]) -> Option<Option<(usize, usize)>> {
    let (odd, even) = manacher_radii(text)?;
    let mut best: Option<(usize, usize)> = None;
    for (i, &radius) in odd.iter().enumerate() {
        let len = 2 * radius - 1;
        if best.map(|(_, l)| len > l).unwrap_or(true) {
            best = Some((i + 1 - radius, len));
        }
    }
    for (i, &radius) in even.iter().enumerate() {
        if radius == 0 {
            continue;
        }
        let len = 2 * radius;
        if best.map(|(_, l)| len > l).unwrap_or(true) {
            best = Some((i - radius, len));
        }
    }
    Some(best)
}

// ---------------------------------------------------------------------
// Permutations and permutation groups (enumerated, capped)
// ---------------------------------------------------------------------

/// A permutation is its image list: `p[i]` is where `i` goes.
/// Composition `perm_compose(a, b)` applies `b` first, then `a`.
fn checked_perm(p: &[usize]) -> Option<usize> {
    let n = p.len();
    if n == 0 || n > MAX_PERM_DEGREE {
        return None;
    }
    let mut seen = vec![false; n];
    for &v in p {
        if v >= n || seen[v] {
            return None;
        }
        seen[v] = true;
    }
    Some(n)
}

pub fn perm_identity(n: usize) -> Option<Vec<usize>> {
    if n == 0 || n > MAX_PERM_DEGREE {
        return None;
    }
    Some((0..n).collect())
}

pub fn perm_compose(a: &[usize], b: &[usize]) -> Option<Vec<usize>> {
    let n = checked_perm(a)?;
    if checked_perm(b)? != n {
        return None;
    }
    Some(b.iter().map(|&i| a[i]).collect())
}

pub fn perm_inverse(p: &[usize]) -> Option<Vec<usize>> {
    let n = checked_perm(p)?;
    let mut inv = vec![0usize; n];
    for (i, &v) in p.iter().enumerate() {
        inv[v] = i;
    }
    Some(inv)
}

pub fn perm_power(p: &[usize], mut exp: i64) -> Option<Vec<usize>> {
    let n = checked_perm(p)?;
    let mut base = if exp < 0 {
        exp = exp.checked_neg()?;
        perm_inverse(p)?
    } else {
        p.to_vec()
    };
    let mut acc = perm_identity(n)?;
    let mut e = exp as u64;
    while e > 0 {
        if e & 1 == 1 {
            acc = perm_compose(&base, &acc)?;
        }
        base = perm_compose(&base, &base)?;
        e >>= 1;
    }
    Some(acc)
}

/// Disjoint cycles of length >= 2, each rotated to start at its
/// smallest element, sorted by first element.
pub fn perm_cycles(p: &[usize]) -> Option<Vec<Vec<usize>>> {
    let n = checked_perm(p)?;
    let mut seen = vec![false; n];
    let mut cycles = Vec::new();
    for start in 0..n {
        if seen[start] {
            continue;
        }
        let mut cycle = Vec::new();
        let mut cur = start;
        while !seen[cur] {
            seen[cur] = true;
            cycle.push(cur);
            cur = p[cur];
        }
        if cycle.len() >= 2 {
            cycles.push(cycle);
        }
    }
    Some(cycles)
}

/// Cycle type: cycle lengths including fixed points, descending.
pub fn perm_cycle_type(p: &[usize]) -> Option<Vec<usize>> {
    let n = checked_perm(p)?;
    let mut seen = vec![false; n];
    let mut lengths = Vec::new();
    for start in 0..n {
        if seen[start] {
            continue;
        }
        let mut len = 0usize;
        let mut cur = start;
        while !seen[cur] {
            seen[cur] = true;
            len += 1;
            cur = p[cur];
        }
        lengths.push(len);
    }
    lengths.sort_unstable_by(|a, b| b.cmp(a));
    Some(lengths)
}

/// Sign: +1 even, -1 odd.
pub fn perm_sign(p: &[usize]) -> Option<i32> {
    let n = checked_perm(p)?;
    let cycles = perm_cycle_type(p)?.len();
    Some(if (n - cycles) % 2 == 0 { 1 } else { -1 })
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Element order: lcm of cycle lengths (checked `u128`).
pub fn perm_order(p: &[usize]) -> Option<u128> {
    let mut order: u128 = 1;
    for len in perm_cycle_type(p)? {
        let len = len as u128;
        order = order.checked_div(gcd_u128(order, len))?.checked_mul(len)?;
    }
    Some(order)
}

pub fn perm_fixed_points(p: &[usize]) -> Option<Vec<usize>> {
    checked_perm(p)?;
    Some(
        p.iter()
            .enumerate()
            .filter(|(i, &v)| *i == v)
            .map(|(i, _)| i)
            .collect(),
    )
}

/// Build a permutation from disjoint cycles (each cycle maps
/// each element to the next, last back to first).
pub fn perm_from_cycles(n: usize, cycles: &[&[usize]]) -> Option<Vec<usize>> {
    let mut p = perm_identity(n)?;
    let mut used = vec![false; n];
    for cycle in cycles {
        if cycle.is_empty() {
            return None;
        }
        for (i, &v) in cycle.iter().enumerate() {
            if v >= n || used[v] {
                return None;
            }
            used[v] = true;
            p[v] = cycle[(i + 1) % cycle.len()];
        }
    }
    Some(p)
}

/// Conjugate `g p g^-1` (same cycle type as `p`).
pub fn perm_conjugate(g: &[usize], p: &[usize]) -> Option<Vec<usize>> {
    perm_compose(g, &perm_compose(p, &perm_inverse(g)?)?)
}

/// Commutator `a b a^-1 b^-1`.
pub fn perm_commutator(a: &[usize], b: &[usize]) -> Option<Vec<usize>> {
    let left = perm_compose(a, b)?;
    let right = perm_compose(&perm_inverse(a)?, &perm_inverse(b)?)?;
    perm_compose(&left, &right)
}

/// Lehmer-code rank of a permutation of `0..n` (`n <= 20` so the
/// rank fits `u64`), and its inverse.
pub fn perm_rank(p: &[usize]) -> Option<u64> {
    let n = checked_perm(p)?;
    if n > 20 {
        return None;
    }
    let mut available: Vec<usize> = (0..n).collect();
    let mut rank: u64 = 0;
    for (i, &v) in p.iter().enumerate() {
        let pos = available.iter().position(|&x| x == v)?;
        rank = rank.checked_mul((n - i) as u64)?.checked_add(pos as u64)?;
        available.remove(pos);
    }
    Some(rank)
}

pub fn perm_unrank(n: usize, mut rank: u64) -> Option<Vec<usize>> {
    if n == 0 || n > 20 {
        return None;
    }
    let factorial: u64 = (1..=n as u64).product();
    if rank >= factorial {
        return None;
    }
    let mut available: Vec<usize> = (0..n).collect();
    let mut out = Vec::with_capacity(n);
    for i in (1..=n).rev() {
        let f: u64 = (1..i as u64).product();
        let idx = (rank / f) as usize;
        rank %= f;
        out.push(available.remove(idx));
    }
    Some(out)
}

/// Next permutation in lexicographic order, if any.
pub fn perm_next(p: &[usize]) -> Option<Option<Vec<usize>>> {
    let n = checked_perm(p)?;
    let mut next = p.to_vec();
    if n < 2 {
        return Some(None);
    }
    let mut i = n - 2;
    loop {
        if next[i] < next[i + 1] {
            break;
        }
        if i == 0 {
            return Some(None);
        }
        i -= 1;
    }
    let mut j = n - 1;
    while next[j] < next[i] {
        j -= 1;
    }
    next.swap(i, j);
    next[i + 1..].reverse();
    Some(Some(next))
}

/// A finite permutation group, stored as its full element list
/// (order capped at [`MAX_PERM_GROUP_ORDER`]). Constructed by
/// closure from generators; the enumeration is the honest price
/// for exact centre/derived/conjugacy answers at this scale.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermGroup {
    pub degree: usize,
    pub generators: Vec<Vec<usize>>,
    pub elements: Vec<Vec<usize>>,
}

impl PermGroup {
    pub fn generated(degree: usize, generators: &[Vec<usize>]) -> Option<PermGroup> {
        if degree == 0 || degree > MAX_PERM_DEGREE || generators.len() > MAX_PERM_GENERATORS {
            return None;
        }
        for g in generators {
            if checked_perm(g)? != degree {
                return None;
            }
        }
        let identity = perm_identity(degree)?;
        let mut elements = vec![identity.clone()];
        let mut seen: HashSet<Vec<usize>> = HashSet::from([identity]);
        let mut queue: VecDeque<Vec<usize>> = VecDeque::from([elements[0].clone()]);
        // Close under right multiplication by generators/inverses.
        let mut steps: Vec<Vec<usize>> = generators.to_vec();
        for g in generators {
            steps.push(perm_inverse(g)?);
        }
        while let Some(current) = queue.pop_front() {
            for step in &steps {
                let next = perm_compose(step, &current)?;
                if seen.insert(next.clone()) {
                    if elements.len() >= MAX_PERM_GROUP_ORDER {
                        return None;
                    }
                    elements.push(next.clone());
                    queue.push_back(next);
                }
            }
        }
        elements.sort();
        Some(PermGroup {
            degree,
            generators: generators.to_vec(),
            elements,
        })
    }

    fn checked(&self) -> Option<()> {
        if self.degree == 0
            || self.degree > MAX_PERM_DEGREE
            || self.elements.is_empty()
            || self.elements.len() > MAX_PERM_GROUP_ORDER
        {
            return None;
        }
        for e in &self.elements {
            if checked_perm(e)? != self.degree {
                return None;
            }
        }
        // The identity must be present and elements distinct.
        let identity = perm_identity(self.degree)?;
        let set: HashSet<&Vec<usize>> = self.elements.iter().collect();
        if set.len() != self.elements.len() || !set.contains(&identity) {
            return None;
        }
        Some(())
    }

    /// A small generating set that provably generates
    /// exactly `elements`, or `None` for a forged non-group.
    /// `checked()` verifies only shape (distinct elements,
    /// identity present); a forged element list that is not
    /// closed was accepted and conjugacy/derived answers
    /// described a non-group. The stored generators are
    /// used when they reproduce the element list; otherwise
    /// (e.g. stabiliser subgroups carry none) a generating
    /// set is built greedily — each added generator at
    /// least doubles the subgroup order, so at most ~13 are
    /// needed at the order cap — and the closure must match
    /// the element list exactly.
    fn validated_generators(&self) -> Option<Vec<Vec<usize>>> {
        self.checked()?;
        let element_set: HashSet<&Vec<usize>> = self.elements.iter().collect();
        let matches = |group: &PermGroup| {
            group.elements.len() == self.elements.len()
                && group.elements.iter().all(|e| element_set.contains(e))
        };
        if !self.generators.is_empty() {
            if let Some(group) = PermGroup::generated(self.degree, &self.generators) {
                if matches(&group) {
                    return Some(self.generators.clone());
                }
            }
        }
        let mut gens: Vec<Vec<usize>> = Vec::new();
        let mut current = PermGroup::generated(self.degree, &gens)?;
        for element in &self.elements {
            if !current.elements.contains(element) {
                gens.push(element.clone());
                if gens.len() > MAX_PERM_GENERATORS {
                    return None;
                }
                current = PermGroup::generated(self.degree, &gens)?;
                if current.elements.len() > self.elements.len() {
                    return None;
                }
            }
        }
        matches(&current).then_some(gens)
    }

    pub fn order(&self) -> Option<usize> {
        // Full closure validation: checked() alone let a
        // forged non-closed element list report an order.
        self.validated_generators()?;
        Some(self.elements.len())
    }

    pub fn contains(&self, p: &[usize]) -> Option<bool> {
        self.validated_generators()?;
        if checked_perm(p)? != self.degree {
            return None;
        }
        Some(self.elements.iter().any(|e| e == p))
    }

    pub fn is_abelian(&self) -> Option<bool> {
        // Generators pairwise commuting is enough, and
        // validates the group: the element-pair loop was
        // order^2 compositions (25M at the cap).
        let gens = self.validated_generators()?;
        for a in &gens {
            for b in &gens {
                if perm_compose(a, b)? != perm_compose(b, a)? {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    /// Orbit of a point under the group, sorted.
    pub fn orbit(&self, point: usize) -> Option<Vec<usize>> {
        self.validated_generators()?;
        if point >= self.degree {
            return None;
        }
        let set: BTreeSet<usize> = self.elements.iter().map(|e| e[point]).collect();
        Some(set.into_iter().collect())
    }

    pub fn is_transitive(&self) -> Option<bool> {
        Some(self.orbit(0)?.len() == self.degree)
    }

    /// Stabiliser subgroup of a point (generated by its elements).
    pub fn stabilizer(&self, point: usize) -> Option<PermGroup> {
        self.validated_generators()?;
        if point >= self.degree {
            return None;
        }
        let gens: Vec<Vec<usize>> = self
            .elements
            .iter()
            .filter(|e| e[point] == point)
            .cloned()
            .collect();
        if gens.len() > MAX_PERM_GENERATORS {
            // Generate from a bounded subset is not guaranteed;
            // build directly from the element list instead.
            let mut elements = gens;
            elements.sort();
            return Some(PermGroup {
                degree: self.degree,
                generators: Vec::new(),
                elements,
            });
        }
        PermGroup::generated(self.degree, &gens)
    }

    /// Centre: elements commuting with every group element.
    pub fn center(&self) -> Option<Vec<Vec<usize>>> {
        // Commuting with every generator is enough.
        let gens = self.validated_generators()?;
        let mut out = Vec::new();
        'outer: for a in &self.elements {
            for b in &gens {
                if perm_compose(a, b)? != perm_compose(b, a)? {
                    continue 'outer;
                }
            }
            out.push(a.clone());
        }
        Some(out)
    }

    /// Derived (commutator) subgroup. Computed as the
    /// normal closure of the generator commutators: with
    /// G = <S>, G' is generated by the conjugates of
    /// {[s, t] : s, t in S} (the quotient by that normal
    /// closure is abelian, and it lies inside G'). The
    /// element-pair double loop was order^2 commutators,
    /// and its verification path re-hashed the whole group
    /// per pair through `contains` — effectively
    /// non-terminating for S7.
    pub fn derived_subgroup(&self) -> Option<PermGroup> {
        let gens = self.validated_generators()?;
        let mut conjugates: Vec<Vec<usize>> = Vec::new();
        let mut seen: HashSet<Vec<usize>> = HashSet::new();
        for a in &gens {
            for b in &gens {
                let commutator = perm_commutator(a, b)?;
                for g in &self.elements {
                    let conjugate = perm_conjugate(g, &commutator)?;
                    if seen.insert(conjugate.clone()) {
                        conjugates.push(conjugate);
                    }
                }
            }
        }
        // Incremental generating set: each selected conjugate
        // lies outside the subgroup so far, at least doubling
        // its order, so few are selected.
        let mut selected: Vec<Vec<usize>> = Vec::new();
        let mut subgroup = PermGroup::generated(self.degree, &selected)?;
        for conjugate in &conjugates {
            if !subgroup.elements.contains(conjugate) {
                selected.push(conjugate.clone());
                subgroup = PermGroup::generated(self.degree, &selected)?;
            }
        }
        Some(subgroup)
    }

    /// Conjugacy classes within the group (each sorted, classes
    /// ordered by size then first element). Each class is the
    /// orbit under conjugation by the generators (and their
    /// inverses), not an element-pair double loop.
    pub fn conjugacy_classes(&self) -> Option<Vec<Vec<Vec<usize>>>> {
        let gens = self.validated_generators()?;
        let mut steps: Vec<Vec<usize>> = gens.clone();
        for g in &gens {
            steps.push(perm_inverse(g)?);
        }
        let mut assigned: HashSet<Vec<usize>> = HashSet::new();
        let mut classes = Vec::new();
        for a in &self.elements {
            if assigned.contains(a) {
                continue;
            }
            let mut class: BTreeSet<Vec<usize>> = BTreeSet::new();
            let mut queue: VecDeque<Vec<usize>> = VecDeque::from([a.clone()]);
            class.insert(a.clone());
            while let Some(current) = queue.pop_front() {
                for step in &steps {
                    let conjugate = perm_conjugate(step, &current)?;
                    if class.insert(conjugate.clone()) {
                        queue.push_back(conjugate);
                    }
                }
            }
            for member in &class {
                assigned.insert(member.clone());
            }
            classes.push(class.into_iter().collect::<Vec<_>>());
        }
        classes.sort_by(|a, b| a.len().cmp(&b.len()).then(a.cmp(b)));
        Some(classes)
    }

    /// Centraliser size of an element (orbit-stabiliser dual:
    /// `|class| * |centraliser| = |G|`).
    pub fn centralizer_size(&self, p: &[usize]) -> Option<usize> {
        self.validated_generators()?;
        if !self.contains(p)? {
            return None;
        }
        let mut count = 0usize;
        for g in &self.elements {
            if perm_compose(g, p)? == perm_compose(p, g)? {
                count += 1;
            }
        }
        Some(count)
    }

    /// Exponent: lcm of all element orders.
    pub fn exponent(&self) -> Option<u128> {
        self.validated_generators()?;
        let mut exp: u128 = 1;
        for e in &self.elements {
            let ord = perm_order(e)?;
            exp = exp.checked_div(gcd_u128(exp, ord))?.checked_mul(ord)?;
        }
        Some(exp)
    }

    /// Is `self` a subgroup of `other` (same degree, subset)?
    pub fn is_subgroup_of(&self, other: &PermGroup) -> Option<bool> {
        self.validated_generators()?;
        other.validated_generators()?;
        if self.degree != other.degree {
            return None;
        }
        let set: HashSet<&Vec<usize>> = other.elements.iter().collect();
        Some(self.elements.iter().all(|e| set.contains(e)))
    }

    /// Left coset representatives of `subgroup` in `self`.
    pub fn left_coset_representatives(&self, subgroup: &PermGroup) -> Option<Vec<Vec<usize>>> {
        if !subgroup.is_subgroup_of(self)? {
            return None;
        }
        let mut covered: HashSet<Vec<usize>> = HashSet::new();
        let mut reps = Vec::new();
        for g in &self.elements {
            if covered.contains(g) {
                continue;
            }
            reps.push(g.clone());
            for h in &subgroup.elements {
                covered.insert(perm_compose(g, h)?);
            }
        }
        Some(reps)
    }

    /// Is `subgroup` normal in `self`?
    pub fn is_normal_subgroup(&self, subgroup: &PermGroup) -> Option<bool> {
        if !subgroup.is_subgroup_of(self)? {
            return None;
        }
        // Conjugating subgroup generators by group generators
        // is enough (both sides validated as genuine groups).
        let gens = self.validated_generators()?;
        let sub_gens = subgroup.validated_generators()?;
        let set: HashSet<&Vec<usize>> = subgroup.elements.iter().collect();
        for g in &gens {
            for h in &sub_gens {
                if !set.contains(&perm_conjugate(g, h)?) {
                    return Some(false);
                }
            }
        }
        Some(true)
    }
}

/// The full symmetric group `S_n` for small `n` (order capped).
pub fn symmetric_group(n: usize) -> Option<PermGroup> {
    if n == 0 || n > MAX_PERM_DEGREE {
        return None;
    }
    if n == 1 {
        return PermGroup::generated(1, &[]);
    }
    let transposition = perm_from_cycles(n, &[&[0, 1]])?;
    let cycle: Vec<usize> = (0..n).collect();
    let long_cycle = perm_from_cycles(n, &[&cycle])?;
    PermGroup::generated(n, &[transposition, long_cycle])
}

/// The alternating group `A_n`: even permutations, generated by
/// 3-cycles `(0 1 i)`.
pub fn alternating_group(n: usize) -> Option<PermGroup> {
    if n == 0 || n > MAX_PERM_DEGREE {
        return None;
    }
    if n < 3 {
        return PermGroup::generated(n, &[]);
    }
    let gens: Vec<Vec<usize>> = (2..n)
        .map(|i| perm_from_cycles(n, &[&[0, 1, i]]))
        .collect::<Option<Vec<_>>>()?;
    PermGroup::generated(n, &gens)
}

/// Dihedral group of the regular `n`-gon (rotations/reflections
/// on `n` vertices).
pub fn dihedral_group(n: usize) -> Option<PermGroup> {
    if n < 3 || n > MAX_PERM_DEGREE {
        return None;
    }
    let rotation: Vec<usize> = (0..n).map(|i| (i + 1) % n).collect();
    let reflection: Vec<usize> = (0..n).map(|i| (n - i) % n).collect();
    PermGroup::generated(n, &[rotation, reflection])
}

// ---------------------------------------------------------------------
// SHA-256, HMAC/HKDF/PBKDF2, Shamir sharing, Merkle trees
// (reference implementations; not constant-time)
// ---------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8]) {
    debug_assert_eq!(block.len(), 64);
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[4 * i],
            block[4 * i + 1],
            block[4 * i + 2],
            block[4 * i + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    );
    for i in 0..64 {
        let big_s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let temp1 = h
            .wrapping_add(big_s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let big_s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = big_s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *slot = slot.wrapping_add(value);
    }
}

/// Streaming SHA-256 hasher.
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: Vec<u8>,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Sha256 {
        Sha256 {
            state: SHA256_H0,
            buffer: Vec::new(),
            total_len: 0,
        }
    }

    /// Feed more data; `None` past [`MAX_HASH_INPUT`] total.
    pub fn update(&mut self, data: &[u8]) -> Option<()> {
        let new_total = self.total_len.checked_add(data.len() as u64)?;
        if new_total > MAX_HASH_INPUT as u64 {
            return None;
        }
        self.total_len = new_total;
        // Process blocks by offset: draining 64 bytes at a
        // time from the front of a large buffer is quadratic
        // (a single 16 MiB update at the allowed cap moved
        // terabytes). Only the <64-byte tail is buffered.
        let mut input = data;
        if !self.buffer.is_empty() {
            let take = (64 - self.buffer.len()).min(input.len());
            self.buffer.extend_from_slice(&input[..take]);
            input = &input[take..];
            if self.buffer.len() == 64 {
                let block = std::mem::take(&mut self.buffer);
                sha256_compress(&mut self.state, &block);
            }
        }
        let mut chunks = input.chunks_exact(64);
        for block in &mut chunks {
            sha256_compress(&mut self.state, block);
        }
        self.buffer.extend_from_slice(chunks.remainder());
        Some(())
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer.push(0x80);
        while self.buffer.len() % 64 != 56 {
            self.buffer.push(0);
        }
        self.buffer.extend_from_slice(&bit_len.to_be_bytes());
        for block in self.buffer.chunks_exact(64) {
            sha256_compress(&mut self.state, block);
        }
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub fn sha256(data: &[u8]) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(data)?;
    Some(hasher.finalize())
}

pub fn sha256_hex(data: &[u8]) -> Option<String> {
    Some(
        sha256(data)?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    )
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Option<[u8; 32]> {
    if key.len() > MAX_HASH_INPUT || message.len() > MAX_HASH_INPUT {
        return None;
    }
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256(key)?);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let inner_pad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    let outer_pad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&inner_pad)?;
    inner.update(message)?;
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&outer_pad)?;
    outer.update(&inner_hash)?;
    Some(outer.finalize())
}

/// HKDF-SHA256 (RFC 5869): extract with `salt` (zeros if empty),
/// expand with `info` to `length` bytes (at most 255*32).
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> Option<Vec<u8>> {
    if length == 0 || length > 255 * 32 {
        return None;
    }
    let zero_salt = [0u8; 32];
    let prk = hmac_sha256(if salt.is_empty() { &zero_salt } else { salt }, ikm)?;
    let mut okm = Vec::with_capacity(length);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < length {
        let mut message = previous.clone();
        message.extend_from_slice(info);
        message.push(counter);
        previous = hmac_sha256(&prk, &message)?.to_vec();
        okm.extend_from_slice(&previous);
        // Counter 255 is a legal final block: incrementing
        // past it overflowed and refused lengths
        // 8129..=8160, the documented maximum included.
        if okm.len() < length {
            counter = counter.checked_add(1)?;
        }
    }
    okm.truncate(length);
    Some(okm)
}

/// PBKDF2-HMAC-SHA256 (RFC 8018).
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    length: usize,
) -> Option<Vec<u8>> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return None;
    }
    if length == 0 || length > 1024 {
        return None;
    }
    let mut out = Vec::with_capacity(length);
    let mut block_index = 1u32;
    while out.len() < length {
        let mut message = salt.to_vec();
        message.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha256(password, &message)?;
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u)?;
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        out.extend_from_slice(&t);
        block_index = block_index.checked_add(1)?;
    }
    out.truncate(length);
    Some(out)
}

/// One Shamir share: evaluation point `x` (nonzero) and the
/// per-byte polynomial values `y`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShamirShare {
    pub x: u8,
    pub y: Vec<u8>,
}

/// Split `secret` into shares at the given nonzero distinct `xs`
/// with the given threshold. `coefficients` supplies the
/// `threshold - 1` random coefficient rows (each secret-length);
/// this crate has no RNG, so the caller must supply uniformly
/// random coefficients for the scheme to hide the secret.
pub fn shamir_split(
    secret: &[u8],
    threshold: usize,
    xs: &[u8],
    coefficients: &[Vec<u8>],
) -> Option<Vec<ShamirShare>> {
    if secret.is_empty()
        || secret.len() > MAX_SHAMIR_SECRET
        || threshold == 0
        || threshold > xs.len()
        || xs.len() > 255
        || coefficients.len() != threshold - 1
        || coefficients.iter().any(|row| row.len() != secret.len())
    {
        return None;
    }
    let mut seen = HashSet::new();
    for &x in xs {
        if x == 0 || !seen.insert(x) {
            return None;
        }
    }
    let mut shares = Vec::with_capacity(xs.len());
    for &x in xs {
        let mut y = Vec::with_capacity(secret.len());
        for (byte_idx, &secret_byte) in secret.iter().enumerate() {
            // Horner over GF(256): secret + c1 x + c2 x^2 + ...
            let mut acc = 0u8;
            for row in coefficients.iter().rev() {
                acc = gf256_mul(acc, x) ^ row[byte_idx];
            }
            acc = gf256_mul(acc, x) ^ secret_byte;
            y.push(acc);
        }
        shares.push(ShamirShare { x, y });
    }
    Some(shares)
}

/// Reconstruct the secret from at least `threshold` shares by
/// Lagrange interpolation at `x = 0` over GF(256). Extra shares
/// beyond the threshold are checked for consistency.
pub fn shamir_reconstruct(shares: &[ShamirShare], threshold: usize) -> Option<Vec<u8>> {
    if threshold == 0 || shares.len() < threshold || shares.len() > 255 {
        return None;
    }
    let secret_len = shares[0].y.len();
    if secret_len == 0 || secret_len > MAX_SHAMIR_SECRET {
        return None;
    }
    let mut seen = HashSet::new();
    for share in shares {
        if share.x == 0 || share.y.len() != secret_len || !seen.insert(share.x) {
            return None;
        }
    }
    let used = &shares[..threshold];
    // Lagrange weights at 0: prod_{j != i} x_j / (x_i ^ x_j).
    let mut weights = Vec::with_capacity(threshold);
    for i in 0..threshold {
        let mut weight = 1u8;
        for j in 0..threshold {
            if i != j {
                weight = gf256_mul(weight, gf256_div(used[j].x, used[i].x ^ used[j].x)?);
            }
        }
        weights.push(weight);
    }
    let mut secret = vec![0u8; secret_len];
    for (byte_idx, slot) in secret.iter_mut().enumerate() {
        let mut acc = 0u8;
        for i in 0..threshold {
            acc ^= gf256_mul(weights[i], used[i].y[byte_idx]);
        }
        *slot = acc;
    }
    // Consistency: re-derive the polynomial values at extra xs by
    // interpolating at those points and comparing.
    for extra in &shares[threshold..] {
        // Weights depend only on the x-coordinates: hoist
        // them out of the per-byte loop (recomputing them
        // per byte was ~1e11 GF operations at the caps:
        // 127 extras x 65536 bytes x 128^2).
        let mut extra_weights = Vec::with_capacity(threshold);
        for i in 0..threshold {
            let mut weight = 1u8;
            for j in 0..threshold {
                if i != j {
                    weight = gf256_mul(
                        weight,
                        gf256_div(extra.x ^ used[j].x, used[i].x ^ used[j].x)?,
                    );
                }
            }
            extra_weights.push(weight);
        }
        for byte_idx in 0..secret_len {
            let mut acc = 0u8;
            for i in 0..threshold {
                acc ^= gf256_mul(extra_weights[i], used[i].y[byte_idx]);
            }
            if acc != extra.y[byte_idx] {
                return None;
            }
        }
    }
    Some(secret)
}

fn merkle_leaf_hash(leaf: &[u8]) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(&[0x00])?;
    hasher.update(leaf)?;
    Some(hasher.finalize())
}

fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(&[0x01])?;
    hasher.update(left)?;
    hasher.update(right)?;
    Some(hasher.finalize())
}

/// RFC 6962 Merkle tree hash: split at the largest power of two
/// below the leaf count; a single leaf hashes as a leaf, the
/// empty tree hashes the empty string.
pub fn merkle_root(leaves: &[Vec<u8>]) -> Option<[u8; 32]> {
    if leaves.len() > MAX_MERKLE_LEAVES || leaves.iter().any(|leaf| leaf.len() > MAX_HASH_INPUT) {
        return None;
    }
    merkle_root_range(leaves)
}

fn merkle_root_range(leaves: &[Vec<u8>]) -> Option<[u8; 32]> {
    match leaves.len() {
        0 => sha256(&[]),
        1 => merkle_leaf_hash(&leaves[0]),
        n => {
            let split = largest_power_of_two_below(n);
            let left = merkle_root_range(&leaves[..split])?;
            let right = merkle_root_range(&leaves[split..])?;
            merkle_node_hash(&left, &right)
        }
    }
}

fn largest_power_of_two_below(n: usize) -> usize {
    let mut power = 1usize;
    while power * 2 < n {
        power *= 2;
    }
    power
}

/// Inclusion (audit) proof for one leaf: sibling hashes from
/// leaf level upward, each tagged with whether the sibling is
/// on the left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub leaf_count: usize,
    pub siblings: Vec<([u8; 32], bool)>,
}

pub fn merkle_inclusion_proof(leaves: &[Vec<u8>], index: usize) -> Option<MerkleProof> {
    if leaves.is_empty() || leaves.len() > MAX_MERKLE_LEAVES || index >= leaves.len() {
        return None;
    }
    let mut siblings = Vec::new();
    merkle_proof_range(leaves, index, &mut siblings)?;
    Some(MerkleProof {
        leaf_index: index,
        leaf_count: leaves.len(),
        siblings,
    })
}

fn merkle_proof_range(
    leaves: &[Vec<u8>],
    index: usize,
    siblings: &mut Vec<([u8; 32], bool)>,
) -> Option<()> {
    if leaves.len() == 1 {
        return Some(());
    }
    let split = largest_power_of_two_below(leaves.len());
    if index < split {
        merkle_proof_range(&leaves[..split], index, siblings)?;
        siblings.push((merkle_root_range(&leaves[split..])?, false));
    } else {
        merkle_proof_range(&leaves[split..], index - split, siblings)?;
        siblings.push((merkle_root_range(&leaves[..split])?, true));
    }
    Some(())
}

/// Verify an inclusion proof against a root. Any tampering --
/// leaf, index, count, sibling, or root -- fails.
pub fn merkle_verify_inclusion(leaf: &[u8], proof: &MerkleProof, root: &[u8; 32]) -> bool {
    if proof.leaf_count == 0
        || proof.leaf_count > MAX_MERKLE_LEAVES
        || proof.leaf_index >= proof.leaf_count
        || leaf.len() > MAX_HASH_INPUT
    {
        return false;
    }
    // Expected proof shape for this tree: the sibling side
    // at each level is determined by the leaf index, so a
    // proof relabelled to another index must fail. Siblings
    // are stored innermost-first; the walk below collects
    // outermost-first, hence the reverse comparison.
    let mut expected_sides: Vec<bool> = Vec::new();
    let (mut count, mut index) = (proof.leaf_count, proof.leaf_index);
    while count > 1 {
        let split = largest_power_of_two_below(count);
        if index < split {
            expected_sides.push(false);
            count = split;
        } else {
            expected_sides.push(true);
            index -= split;
            count -= split;
        }
    }
    if proof.siblings.len() != expected_sides.len()
        || proof
            .siblings
            .iter()
            .map(|(_, is_left)| *is_left)
            .ne(expected_sides.iter().rev().copied())
    {
        return false;
    }
    let Some(mut hash) = merkle_leaf_hash(leaf) else {
        return false;
    };
    for (sibling, sibling_is_left) in &proof.siblings {
        let next = if *sibling_is_left {
            merkle_node_hash(sibling, &hash)
        } else {
            merkle_node_hash(&hash, sibling)
        };
        let Some(next) = next else {
            return false;
        };
        hash = next;
    }
    &hash == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // --- Groebner bases -------------------------------------------

    fn poly(prime: u64, terms: &[(Vec<u32>, i64)]) -> MPoly {
        mpoly_new(prime, 2, terms).unwrap()
    }

    #[test]
    fn mpoly_arithmetic_and_eval() {
        // f = x^2 + 2y - 1 over GF(101); g = x - y.
        let f = poly(101, &[(vec![2, 0], 1), (vec![0, 1], 2), (vec![0, 0], -1)]);
        let g = poly(101, &[(vec![1, 0], 1), (vec![0, 1], -1)]);
        assert_eq!(mpoly_eval(&f, &[3, 4]).unwrap(), 9 + 8 - 1);
        assert_eq!(mpoly_eval(&f, &[-1, 0]).unwrap(), 0);
        let product = mpoly_mul(&g, &g).unwrap();
        assert_eq!(mpoly_eval(&product, &[5, 2]).unwrap(), 9);
        let sum = mpoly_add(&f, &mpoly_neg(&f).unwrap()).unwrap();
        assert!(mpoly_is_zero(&sum).unwrap());
        assert_eq!(mpoly_total_degree(&f).unwrap(), 2);
        let scaled = mpoly_scale(&g, 3).unwrap();
        assert_eq!(mpoly_eval(&scaled, &[5, 2]).unwrap(), 9);
        // Leading terms differ by order.
        let h = poly(101, &[(vec![2, 0], 1), (vec![0, 3], 1)]);
        assert_eq!(
            mpoly_leading_term(&h, MonomialOrder::Lex).unwrap().0,
            vec![2, 0]
        );
        assert_eq!(
            mpoly_leading_term(&h, MonomialOrder::Grlex).unwrap().0,
            vec![0, 3]
        );
        let h2 = poly(101, &[(vec![2, 1], 1), (vec![1, 2], 1)]);
        assert_eq!(
            mpoly_leading_term(&h2, MonomialOrder::Grevlex).unwrap().0,
            vec![2, 1]
        );
        assert!(monomial_divides(&[1, 0], &[2, 3]).unwrap());
        assert_eq!(monomial_lcm(&[1, 3], &[2, 1]).unwrap(), vec![2, 3]);
        assert_eq!(monomial_gcd(&[1, 3], &[2, 1]).unwrap(), vec![1, 1]);
    }

    #[test]
    fn mpoly_division_classic() {
        // Cox-Little-O'Shea: (x^2 y + x y^2 + y^2) divided by
        // [x y - 1, y^2 - 1] gives quotients [x + y, 1],
        // remainder x + y + 1 (lex, x > y).
        let p = poly(101, &[(vec![2, 1], 1), (vec![1, 2], 1), (vec![0, 2], 1)]);
        let d1 = poly(101, &[(vec![1, 1], 1), (vec![0, 0], -1)]);
        let d2 = poly(101, &[(vec![0, 2], 1), (vec![0, 0], -1)]);
        let (quotients, remainder) =
            mpoly_divmod(&p, &[d1.clone(), d2.clone()], MonomialOrder::Lex).unwrap();
        assert_eq!(quotients[0], poly(101, &[(vec![1, 0], 1), (vec![0, 1], 1)]));
        assert_eq!(quotients[1], poly(101, &[(vec![0, 0], 1)]));
        assert_eq!(
            remainder,
            poly(101, &[(vec![1, 0], 1), (vec![0, 1], 1), (vec![0, 0], 1)])
        );
        // Reconstruction identity.
        let rebuilt = mpoly_add(
            &mpoly_add(
                &mpoly_mul(&quotients[0], &d1).unwrap(),
                &mpoly_mul(&quotients[1], &d2).unwrap(),
            )
            .unwrap(),
            &remainder,
        )
        .unwrap();
        assert_eq!(rebuilt, p);
    }

    #[test]
    fn groebner_reduced_bases() {
        // <x + y, x - y> over GF(5) reduces to <x, y>.
        let f = poly(5, &[(vec![1, 0], 1), (vec![0, 1], 1)]);
        let g = poly(5, &[(vec![1, 0], 1), (vec![0, 1], -1)]);
        let reduced = reduced_groebner_basis(&[f, g], MonomialOrder::Lex).unwrap();
        assert_eq!(
            reduced,
            vec![poly(5, &[(vec![1, 0], 1)]), poly(5, &[(vec![0, 1], 1)])]
        );
        // <x^2 - 1, y^2 - 1> is already reduced; quotient dim 4.
        let a = poly(101, &[(vec![2, 0], 1), (vec![0, 0], -1)]);
        let b = poly(101, &[(vec![0, 2], 1), (vec![0, 0], -1)]);
        let reduced =
            reduced_groebner_basis(&[a.clone(), b.clone()], MonomialOrder::Grevlex).unwrap();
        assert_eq!(reduced.len(), 2);
        assert!(is_groebner_basis(&reduced, MonomialOrder::Grevlex).unwrap());
        assert_eq!(quotient_dimension(&[a, b]).unwrap(), 4);
    }

    #[test]
    fn groebner_membership_and_criterion() {
        // I = <x^2 - 1, x y - 1>: variety x = +-1, y = x.
        let f = poly(101, &[(vec![2, 0], 1), (vec![0, 0], -1)]);
        let g = poly(101, &[(vec![1, 1], 1), (vec![0, 0], -1)]);
        // Generators are not a Groebner basis (S-poly gives x - y).
        assert!(!is_groebner_basis(&[f.clone(), g.clone()], MonomialOrder::Lex).unwrap());
        let x_minus_y = poly(101, &[(vec![1, 0], 1), (vec![0, 1], -1)]);
        assert!(ideal_membership(&x_minus_y, &[f.clone(), g.clone()], MonomialOrder::Lex).unwrap());
        let x = poly(101, &[(vec![1, 0], 1)]);
        assert!(!ideal_membership(&x, &[f.clone(), g.clone()], MonomialOrder::Lex).unwrap());
        let basis = groebner_basis(&[f.clone(), g.clone()], MonomialOrder::Lex).unwrap();
        assert!(is_groebner_basis(&basis, MonomialOrder::Lex).unwrap());
        for gen in [&f, &g] {
            assert!(mpoly_normal_form(gen, &basis, MonomialOrder::Lex)
                .unwrap()
                .terms
                .is_empty());
        }
        assert_eq!(quotient_dimension(&[f, g]).unwrap(), 2);
        // Unit ideal and S-polynomial sanity.
        let unit = poly(7, &[(vec![0, 0], 3)]);
        let basis = groebner_basis(&[unit], MonomialOrder::Lex).unwrap();
        assert_eq!(basis, vec![poly(7, &[(vec![0, 0], 1)])]);
        let s = mpoly_s_polynomial(
            &poly(101, &[(vec![2, 0], 1), (vec![0, 0], -1)]),
            &poly(101, &[(vec![1, 1], 1), (vec![0, 0], -1)]),
            MonomialOrder::Lex,
        )
        .unwrap();
        assert_eq!(s, x_minus_y);
    }

    #[test]
    fn groebner_hostile() {
        assert!(mpoly_new(15, 2, &[(vec![1, 0], 1)]).is_none()); // not prime
        assert!(mpoly_new(1, 2, &[(vec![1, 0], 1)]).is_none());
        assert!(mpoly_new(101, 0, &[]).is_none());
        assert!(mpoly_new(101, 2, &[(vec![1], 1)]).is_none()); // ragged
        assert!(mpoly_new(101, 2, &[(vec![100, 0], 1)]).is_none()); // degree cap
        let forged = MPoly {
            prime: 101,
            nvars: 2,
            terms: vec![(vec![1, 0, 0], 1)],
        };
        assert!(mpoly_is_zero(&forged).is_none());
        let a = poly(101, &[(vec![1, 0], 1)]);
        let b = poly(103, &[(vec![1, 0], 1)]);
        assert!(mpoly_add(&a, &b).is_none()); // different fields
        assert!(groebner_basis(&[], MonomialOrder::Lex).is_none());
        let zero = mpoly_zero(101, 2).unwrap();
        assert!(groebner_basis(&[zero], MonomialOrder::Lex).is_none());
        assert!(mpoly_divmod(&a, &[mpoly_zero(101, 2).unwrap()], MonomialOrder::Lex).is_none());
    }

    // --- Binary fields and BCH ------------------------------------

    #[test]
    fn gf2_polynomials() {
        // (x^2 + x + 1)(x + 1) = x^3 + 1 over GF(2).
        assert_eq!(gf2_poly_mul(&[1, 1, 1], &[1, 1]).unwrap(), vec![1, 0, 0, 1]);
        let (q, r) = gf2_poly_divmod(&[1, 0, 0, 1], &[1, 1]).unwrap();
        assert_eq!(q, vec![1, 1, 1]);
        assert!(r.is_empty());
        assert_eq!(
            gf2_poly_gcd(&[1, 0, 0, 1], &[1, 1, 1]).unwrap(),
            vec![1, 1, 1]
        );
        assert!(gf2_poly_is_irreducible(&[1, 1, 0, 0, 1]).unwrap()); // x^4+x+1
        assert!(!gf2_poly_is_irreducible(&[1, 0, 1, 0, 1]).unwrap()); // (x^2+x+1)^2
        assert!(!gf2_poly_is_irreducible(&[0, 1, 1]).unwrap()); // x(x+1)
        assert!(gf2_poly_divmod(&[1], &[0]).is_none());
        assert!(gf2_poly_mul(&[2], &[1]).is_none());
    }

    #[test]
    fn binary_field_gf16() {
        let field = BinaryField::new(4, 0b1_0011).unwrap();
        assert_eq!(field.order().unwrap(), 16);
        assert!(binary_field_is_primitive(field, 2).unwrap());
        assert_eq!(binary_field_element_order(field, 2).unwrap(), 15);
        assert_eq!(binary_field_primitive_element(field).unwrap(), 2);
        for a in 1..16u32 {
            let inv = binary_field_inv(field, a).unwrap();
            assert_eq!(binary_field_mul(field, a, inv).unwrap(), 1);
            assert!(binary_field_trace(field, a).unwrap() <= 1);
        }
        assert_eq!(
            binary_field_minimal_polynomial(field, 2).unwrap(),
            vec![1, 1, 0, 0, 1]
        );
        assert_eq!(binary_field_conjugates(field, 2).unwrap(), vec![2, 4, 3, 5]);
        assert_eq!(binary_field_discrete_log(field, 2, 8).unwrap(), 3);
        assert_eq!(binary_field_frobenius(field, 2, 2).unwrap(), 3);
        assert!(BinaryField::new(4, 0b1_0101).is_none()); // reducible
        assert!(BinaryField::new(1, 0b11).is_none());
        assert!(binary_field_mul(field, 16, 2).is_none()); // not an element
        assert!(binary_field_inv(field, 0).is_none());
    }

    #[test]
    fn bch_parameters_known() {
        let code = bch_code(4, 5).unwrap(); // BCH(15,7)
        assert_eq!((code.n, code.k), (15, 7));
        // Generator x^8 + x^7 + x^6 + x^4 + 1.
        assert_eq!(code.generator, vec![1, 0, 0, 0, 1, 0, 1, 1, 1]);
        assert_eq!(code.correction_radius().unwrap(), 2);
        let hamming = bch_code(4, 3).unwrap(); // BCH(15,11)
        assert_eq!((hamming.n, hamming.k), (15, 11));
        assert_eq!(hamming.generator, vec![1, 1, 0, 0, 1]);
        assert_eq!(bch_code(5, 5).unwrap().k, 21); // BCH(31,21)
        assert_eq!(bch_code(5, 7).unwrap().k, 16); // BCH(31,16)
        assert_eq!(bch_code(6, 5).unwrap().k, 51); // BCH(63,51)
        assert_eq!(bch_code(8, 5).unwrap().k, 239); // BCH(255,239)
        assert!(bch_code(4, 2).is_none());
        assert!(bch_code(4, 16).is_none());
        assert!(bch_code(9, 5).is_none());
    }

    #[test]
    fn bch_encode_decode_errors_and_erasures() {
        let code = bch_code(5, 7).unwrap(); // (31,16), t = 3
        let message: Vec<u8> = (0..16).map(|i| ((i * 7 + 3) % 2) as u8).collect();
        let word = bch_encode(&code, &message).unwrap();
        assert!(bch_is_codeword(&code, &word).unwrap());
        assert_eq!(bch_extract_message(&code, &word).unwrap(), message);
        assert!(bch_syndromes(&code, &word).unwrap().iter().all(|&s| s == 0));
        // Three unknown errors.
        let mut received = word.clone();
        for pos in [0usize, 7, 30] {
            received[pos] ^= 1;
        }
        assert_eq!(bch_decode(&code, &received, &[]).unwrap(), word);
        assert_eq!(bch_decode_message(&code, &received, &[]).unwrap(), message);
        // One error + four erasures: 2*1 + 4 = 6 = delta - 1.
        let mut received = word.clone();
        received[3] ^= 1;
        for pos in [5usize, 11, 19, 28] {
            received[pos] ^= 1;
        }
        assert_eq!(
            bch_decode(&code, &received, &[5, 11, 19, 28]).unwrap(),
            word
        );
        // Six erasures alone (one erased bit actually correct).
        let mut received = word.clone();
        for pos in [1usize, 4, 9, 14, 22] {
            received[pos] ^= 1;
        }
        assert_eq!(
            bch_decode(&code, &received, &[1, 4, 9, 14, 22, 27]).unwrap(),
            word
        );
        // Beyond the radius: four errors must not silently
        // "succeed" back to the original word.
        let mut received = word.clone();
        for pos in [0usize, 1, 2, 3] {
            received[pos] ^= 1;
        }
        assert_ne!(bch_decode(&code, &received, &[]), Some(word.clone()));
    }

    #[test]
    fn bch_hostile() {
        let code = bch_code(4, 5).unwrap();
        assert!(bch_encode(&code, &[1, 0]).is_none()); // wrong length
        assert!(bch_encode(&code, &[2; 7]).is_none()); // not bits
        let word = bch_encode(&code, &[1, 0, 1, 1, 0, 0, 1]).unwrap();
        assert!(bch_decode(&code, &word, &[1, 1]).is_none()); // dup erasure
        assert!(bch_decode(&code, &word, &[15]).is_none()); // out of range
        assert!(bch_decode(&code, &word, &[0, 1, 2, 3, 4]).is_none()); // too many
        let mut forged = code.clone();
        forged.k = 3;
        assert!(bch_encode(&forged, &[1, 0, 1]).is_none());
        // Non-primitive modulus refused (x^4+x^3+x^2+x+1 is
        // irreducible but x has order 5).
        assert!(bch_code_with_modulus(4, 3, 0b1_1111).is_none());
    }

    // --- MILP ------------------------------------------------------

    fn milp_example() -> MilpProblem {
        // max 5x + 4y, x + 2y <= 6, 3x + 2y <= 12, integer.
        // LP optimum 21 at (3, 1.5); MILP optimum 20 at (4, 0).
        MilpProblem {
            objective: vec![5.0, 4.0],
            maximize: true,
            constraints: vec![
                LpConstraint {
                    coeffs: vec![1.0, 2.0],
                    sense: LpSense::Le,
                    rhs: 6.0,
                },
                LpConstraint {
                    coeffs: vec![3.0, 2.0],
                    sense: LpSense::Le,
                    rhs: 12.0,
                },
            ],
            lower: vec![0.0, 0.0],
            upper: vec![10.0, 10.0],
            integer: vec![true, true],
        }
    }

    #[test]
    fn milp_branch_and_bound() {
        let problem = milp_example();
        let sol = solve_milp(&problem, 10_000).unwrap();
        assert_eq!(sol.status, MilpStatus::Optimal);
        assert!((sol.objective - 20.0).abs() < 1e-9);
        assert!((sol.lp_relaxation_bound - 21.0).abs() < 1e-7);
        assert!(milp_is_feasible(&problem, &sol.x, 1e-9).unwrap());
        assert!(sol.nodes_explored > 1);
        // Node limit reports honestly.
        let limited = solve_milp(&problem, 1).unwrap();
        assert_eq!(limited.status, MilpStatus::NodeLimit);
    }

    #[test]
    fn milp_min_mixed_and_infeasible() {
        // min x + y s.t. x + y >= 3.5, x integer, y continuous.
        let problem = MilpProblem {
            objective: vec![1.0, 1.0],
            maximize: false,
            constraints: vec![LpConstraint {
                coeffs: vec![1.0, 1.0],
                sense: LpSense::Ge,
                rhs: 3.5,
            }],
            lower: vec![0.0, 0.0],
            upper: vec![10.0, 10.0],
            integer: vec![true, false],
        };
        let sol = solve_milp(&problem, 10_000).unwrap();
        assert_eq!(sol.status, MilpStatus::Optimal);
        assert!((sol.objective - 3.5).abs() < 1e-9);
        // 2x = 1 with x integer: LP-feasible, MILP-infeasible.
        let problem = MilpProblem {
            objective: vec![1.0],
            maximize: true,
            constraints: vec![LpConstraint {
                coeffs: vec![2.0],
                sense: LpSense::Eq,
                rhs: 1.0,
            }],
            lower: vec![0.0],
            upper: vec![10.0],
            integer: vec![true],
        };
        assert_eq!(
            solve_milp(&problem, 10_000).unwrap().status,
            MilpStatus::Infeasible
        );
        // Negative bounds: min x over [-5, 5] integer is -5.
        let problem = MilpProblem {
            objective: vec![1.0],
            maximize: false,
            constraints: Vec::new(),
            lower: vec![-5.0],
            upper: vec![5.0],
            integer: vec![true],
        };
        let sol = solve_milp(&problem, 100).unwrap();
        assert!((sol.objective + 5.0).abs() < 1e-9);
    }

    #[test]
    fn milp_and_knapsack_hostile() {
        let mut problem = milp_example();
        problem.upper[0] = f64::INFINITY;
        assert!(solve_milp(&problem, 100).is_none());
        let mut problem = milp_example();
        problem.objective[0] = f64::NAN;
        assert!(solve_milp(&problem, 100).is_none());
        let mut problem = milp_example();
        problem.upper[0] = 10.5; // non-integral integer bound
        assert!(solve_milp(&problem, 100).is_none());
        assert!(solve_milp(&milp_example(), 0).is_none());
        // Classic knapsack: weights 2,3,4,5 values 3,4,5,6 cap 5.
        let (value, chosen, _) =
            binary_knapsack_bb(&[2, 3, 4, 5], &[3, 4, 5, 6], 5, 10_000).unwrap();
        assert_eq!(value, 7);
        assert_eq!(chosen, vec![0, 1]);
        // Zero-weight items are always taken.
        let (value, chosen, _) = binary_knapsack_bb(&[0, 10], &[5, 6], 10, 10_000).unwrap();
        assert_eq!(value, 11);
        assert_eq!(chosen, vec![0, 1]);
        assert!(binary_knapsack_bb(&[-1], &[5], 10, 100).is_none());
        assert!(binary_knapsack_bb(&[1], &[5], -1, 100).is_none());
        assert!(binary_knapsack_bb(&[], &[], 10, 100).is_none());
    }

    // --- Strings ---------------------------------------------------

    #[test]
    fn suffix_array_banana() {
        let text = b"banana";
        let sa = suffix_array(text).unwrap();
        assert_eq!(sa, vec![5, 3, 1, 0, 4, 2]);
        assert_eq!(lcp_array(text, &sa).unwrap(), vec![0, 1, 3, 0, 0, 2]);
        assert_eq!(count_distinct_substrings(text).unwrap(), 15);
        let (start, len) = longest_repeated_substring(text).unwrap().unwrap();
        assert_eq!(&text[start..start + len], b"ana");
        assert_eq!(longest_repeated_substring(b"abcd").unwrap(), None);
        assert!(lcp_array(text, &[0, 0, 1, 2, 3, 4]).is_none());
        assert_eq!(suffix_array(b"").unwrap(), Vec::<usize>::new());
        assert_eq!(count_distinct_substrings(b"aaaa").unwrap(), 4);
    }

    #[test]
    fn string_functions_known() {
        assert_eq!(z_function(b"aaaa").unwrap(), vec![4, 3, 2, 1]);
        assert_eq!(z_function(b"abcab").unwrap(), vec![5, 0, 0, 2, 0]);
        assert_eq!(prefix_function(b"ababab").unwrap(), vec![0, 0, 1, 2, 3, 4]);
        assert_eq!(string_borders(b"ababab").unwrap(), vec![4, 2]);
        assert_eq!(minimal_period(b"ababab").unwrap(), 2);
        assert_eq!(minimal_period(b"abcab").unwrap(), 3);
        assert_eq!(minimal_rotation(b"bca").unwrap(), 2);
        assert_eq!(minimal_rotation(b"dcba").unwrap(), 3);
        let (a_start, b_start, len) = longest_common_substring(b"banana", b"ananas")
            .unwrap()
            .unwrap();
        assert_eq!((a_start, b_start, len), (1, 0, 5));
        assert_eq!(longest_common_substring(b"abc", b"xyz").unwrap(), None);
        assert!(z_function(&vec![b'a'; MAX_STRING_LEN + 1]).is_none());
    }

    #[test]
    fn aho_corasick_ushers() {
        let ac = AhoCorasick::new(&[b"he", b"she", b"his", b"hers"]).unwrap();
        assert_eq!(ac.pattern_count(), 4);
        assert_eq!(
            ac.find_all(b"ushers").unwrap(),
            vec![(0, 2), (1, 1), (3, 2)]
        );
        assert_eq!(ac.count_matches(b"ushers").unwrap(), vec![1, 1, 0, 1]);
        let ac = AhoCorasick::new(&[b"a", b"aa", b"aaa"]).unwrap();
        assert_eq!(ac.count_matches(b"aaaa").unwrap(), vec![4, 3, 2]);
        assert!(AhoCorasick::new(&[b""]).is_none());
        assert!(AhoCorasick::new(&[]).is_none());
    }

    #[test]
    fn suffix_automaton_banana() {
        let sam = SuffixAutomaton::build(b"banana").unwrap();
        assert_eq!(sam.count_occurrences(b"ana").unwrap(), 2);
        assert_eq!(sam.count_occurrences(b"na").unwrap(), 2);
        assert_eq!(sam.count_occurrences(b"banana").unwrap(), 1);
        assert_eq!(sam.count_occurrences(b"xyz").unwrap(), 0);
        assert!(sam.contains(b"nan"));
        assert!(!sam.contains(b"nab"));
        assert_eq!(sam.distinct_substrings(), 15);
        assert_eq!(sam.longest_match_len(b"ananas").unwrap(), 5);
        assert!(sam.count_occurrences(b"").is_none());
        let sam = SuffixAutomaton::build(b"aaaa").unwrap();
        assert_eq!(sam.count_occurrences(b"aa").unwrap(), 3);
        assert_eq!(sam.distinct_substrings(), 4);
    }

    #[test]
    fn manacher_palindromes() {
        assert_eq!(count_palindromic_substrings(b"abacaba").unwrap(), 12);
        assert_eq!(
            longest_palindromic_substring(b"abacaba").unwrap(),
            Some((0, 7))
        );
        assert_eq!(count_palindromic_substrings(b"abba").unwrap(), 6);
        assert_eq!(
            longest_palindromic_substring(b"cbbd").unwrap(),
            Some((1, 2))
        );
        assert_eq!(longest_palindromic_substring(b"").unwrap(), None);
        let (odd, even) = manacher_radii(b"aaa").unwrap();
        assert_eq!(odd, vec![1, 2, 1]);
        assert_eq!(even, vec![0, 1, 1]);
    }

    // --- Permutation groups ----------------------------------------

    #[test]
    fn permutation_algebra() {
        let p = perm_from_cycles(5, &[&[0, 1, 2], &[3, 4]]).unwrap();
        assert_eq!(perm_cycles(&p).unwrap(), vec![vec![0, 1, 2], vec![3, 4]]);
        assert_eq!(perm_cycle_type(&p).unwrap(), vec![3, 2]);
        assert_eq!(perm_sign(&p).unwrap(), -1);
        assert_eq!(perm_order(&p).unwrap(), 6);
        assert_eq!(perm_power(&p, 6).unwrap(), perm_identity(5).unwrap());
        assert_eq!(perm_power(&p, -1).unwrap(), perm_inverse(&p).unwrap());
        let q = perm_from_cycles(5, &[&[0, 4]]).unwrap();
        let conjugate = perm_conjugate(&q, &p).unwrap();
        assert_eq!(perm_cycle_type(&conjugate).unwrap(), vec![3, 2]);
        assert_eq!(perm_fixed_points(&q).unwrap(), vec![1, 2, 3]);
        // Rank/unrank round-trip over all of S4.
        for rank in 0..24u64 {
            let perm = perm_unrank(4, rank).unwrap();
            assert_eq!(perm_rank(&perm).unwrap(), rank);
        }
        assert_eq!(perm_rank(&[3, 2, 1, 0]).unwrap(), 23);
        assert_eq!(perm_next(&[0, 2, 1]).unwrap(), Some(vec![1, 0, 2]));
        assert_eq!(perm_next(&[2, 1, 0]).unwrap(), None);
        assert!(perm_compose(&[0, 0], &[0, 1]).is_none());
        assert!(perm_from_cycles(3, &[&[0, 1], &[1, 2]]).is_none());
    }

    #[test]
    fn permutation_groups_s3_a4_d4() {
        let s3 = symmetric_group(3).unwrap();
        assert_eq!(s3.order().unwrap(), 6);
        assert!(!s3.is_abelian().unwrap());
        assert_eq!(s3.center().unwrap().len(), 1);
        assert_eq!(s3.derived_subgroup().unwrap().order().unwrap(), 3);
        let class_sizes: Vec<usize> = s3
            .conjugacy_classes()
            .unwrap()
            .iter()
            .map(|c| c.len())
            .collect();
        assert_eq!(class_sizes, vec![1, 2, 3]);
        let transposition = perm_from_cycles(3, &[&[0, 1]]).unwrap();
        assert_eq!(s3.centralizer_size(&transposition).unwrap(), 2);
        assert_eq!(s3.exponent().unwrap(), 6);
        assert!(s3.is_transitive().unwrap());
        assert_eq!(s3.stabilizer(0).unwrap().order().unwrap(), 2);
        assert_eq!(s3.orbit(0).unwrap(), vec![0, 1, 2]);
        let a3 = alternating_group(3).unwrap();
        assert!(a3.is_subgroup_of(&s3).unwrap());
        assert!(s3.is_normal_subgroup(&a3).unwrap());
        assert_eq!(s3.left_coset_representatives(&a3).unwrap().len(), 2);
        let h = PermGroup::generated(3, &[transposition]).unwrap();
        assert!(!s3.is_normal_subgroup(&h).unwrap());

        let a4 = alternating_group(4).unwrap();
        assert_eq!(a4.order().unwrap(), 12);
        assert_eq!(a4.derived_subgroup().unwrap().order().unwrap(), 4);
        let d4 = dihedral_group(4).unwrap();
        assert_eq!(d4.order().unwrap(), 8);
        assert_eq!(d4.center().unwrap().len(), 2);
        assert_eq!(dihedral_group(5).unwrap().center().unwrap().len(), 1);
        assert_eq!(symmetric_group(4).unwrap().order().unwrap(), 24);
        // S8 has order 40320, past the enumeration cap.
        assert!(symmetric_group(8).is_none());
        assert!(PermGroup::generated(3, &[vec![0, 0, 1]]).is_none());
    }

    // --- Hash primitives -------------------------------------------

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b"").unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").unwrap(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // Streaming in odd chunks matches one-shot.
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let mut hasher = Sha256::new();
        for chunk in data.chunks(999) {
            hasher.update(chunk).unwrap();
        }
        assert_eq!(hasher.finalize(), sha256(&data).unwrap());
    }

    #[test]
    fn hmac_hkdf_pbkdf2_vectors() {
        // RFC 4231 test case 1.
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There").unwrap()),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // RFC 4231 test case 2.
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?").unwrap()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 5869 test case 1.
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        assert_eq!(
            hex(&hkdf_sha256(&salt, &[0x0b; 22], &info, 42).unwrap()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        assert!(hkdf_sha256(&salt, &[0x0b; 22], &info, 0).is_none());
        // PBKDF2-HMAC-SHA256 standard vectors.
        assert_eq!(
            hex(&pbkdf2_hmac_sha256(b"password", b"salt", 1, 32).unwrap()),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            hex(&pbkdf2_hmac_sha256(b"password", b"salt", 2, 32).unwrap()),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        assert_eq!(
            hex(&pbkdf2_hmac_sha256(b"password", b"salt", 4096, 32).unwrap()),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        assert!(pbkdf2_hmac_sha256(b"password", b"salt", 0, 32).is_none());
    }

    #[test]
    fn shamir_split_reconstruct() {
        let secret = b"attack at dawn";
        let coefficients = vec![
            (0..secret.len())
                .map(|i| (i * 37 + 11) as u8)
                .collect::<Vec<_>>(),
            (0..secret.len())
                .map(|i| (i * 91 + 7) as u8)
                .collect::<Vec<_>>(),
        ];
        let shares = shamir_split(secret, 3, &[1, 2, 3, 4, 5], &coefficients).unwrap();
        assert_eq!(shares.len(), 5);
        // Any 3 shares reconstruct.
        for subset in [vec![0, 1, 2], vec![2, 3, 4], vec![0, 2, 4], vec![4, 1, 3]] {
            let picked: Vec<ShamirShare> = subset.iter().map(|&i| shares[i].clone()).collect();
            assert_eq!(shamir_reconstruct(&picked, 3).unwrap(), secret);
        }
        // All 5 shares: extras checked for consistency.
        assert_eq!(shamir_reconstruct(&shares, 3).unwrap(), secret);
        let mut tampered = shares.clone();
        tampered[4].y[0] ^= 1;
        assert!(shamir_reconstruct(&tampered, 3).is_none());
        // Hostile inputs.
        assert!(shamir_split(secret, 3, &[0, 1, 2], &coefficients).is_none());
        assert!(shamir_split(secret, 3, &[1, 1, 2], &coefficients).is_none());
        assert!(shamir_split(secret, 6, &[1, 2, 3], &coefficients).is_none());
        assert!(shamir_reconstruct(&shares[..2], 3).is_none());
        let mut dup = shares[..3].to_vec();
        dup[2].x = dup[0].x;
        assert!(shamir_reconstruct(&dup, 3).is_none());
    }

    #[test]
    fn merkle_proofs_and_tampering() {
        let leaves: Vec<Vec<u8>> = (0..5).map(|i| vec![b'a' + i; 3]).collect();
        let root = merkle_root(&leaves).unwrap();
        for index in 0..5 {
            let proof = merkle_inclusion_proof(&leaves, index).unwrap();
            assert!(merkle_verify_inclusion(&leaves[index], &proof, &root));
            // Tampered leaf, root, and sibling all fail.
            assert!(!merkle_verify_inclusion(b"zzz", &proof, &root));
            let mut bad_root = root;
            bad_root[0] ^= 1;
            assert!(!merkle_verify_inclusion(&leaves[index], &proof, &bad_root));
            if !proof.siblings.is_empty() {
                let mut bad_proof = proof.clone();
                bad_proof.siblings[0].0[0] ^= 1;
                assert!(!merkle_verify_inclusion(&leaves[index], &bad_proof, &root));
            }
        }
        // Single leaf and empty tree.
        let single = vec![b"only".to_vec()];
        let proof = merkle_inclusion_proof(&single, 0).unwrap();
        assert!(proof.siblings.is_empty());
        assert!(merkle_verify_inclusion(
            b"only",
            &proof,
            &merkle_root(&single).unwrap()
        ));
        assert_eq!(merkle_root(&[]).unwrap(), sha256(b"").unwrap());
        assert!(merkle_inclusion_proof(&leaves, 5).is_none());
        // Different leaf sets give different roots.
        let mut other = leaves.clone();
        other[0] = b"zzz".to_vec();
        assert_ne!(merkle_root(&other).unwrap(), root);
    }
}
