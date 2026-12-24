//! Proof/depth round 25: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Expectations are exact/mpmath at represented f64 inputs.

#![cfg(test)]

use crate::applied::*;
use crate::engine::{evaluate, AngleMode};
use crate::leap19::*;

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got:e}, want {want:e} (rel tol {rel:e})"
    );
}
fn eval(s: &str) -> f64 {
    evaluate(s, AngleMode::Rad).unwrap()
}

// Fresnel S small-x series kept only pi x^3/6 for |x| < 1e-3;
// the omitted -pi^3 x^7/336 term is 1.75e-13 relative at
// x = 9.99e-4 (mpmath), far above f64 rounding.
#[test]
fn proof25_fresnel_s_small_series_second_term() {
    rel_close(
        fresnel_s(0.000999).unwrap(),
        5.220_295_495_441_405e-10,
        1e-14,
        "S(9.99e-4)",
    );
    rel_close(
        fresnel_s(-0.000999).unwrap(),
        -5.220_295_495_441_405e-10,
        1e-14,
        "S(-9.99e-4)",
    );
}

// sech/csch via 1/cosh, 1/sinh: cosh overflows at |x| >~ 710
// although sech(711) = 3.29e-309 and sech(745) rounds to the
// smallest subnormal, not 0.
#[test]
fn proof25_sech_csch_past_cosh_overflow() {
    rel_close(eval("sech(711)"), 3.293_467_35e-309, 1e-8, "sech(711)");
    rel_close(eval("sech(720)"), 4.064_461_605e-313, 1e-8, "sech(720)");
    assert_eq!(eval("sech(745)"), 5e-324, "sech(745) subnormal");
    rel_close(eval("csch(711)"), 3.293_467_35e-309, 1e-8, "csch(711)");
    rel_close(eval("csch(-720)"), -4.064_461_605e-313, 1e-8, "csch(-720)");
}

// sinc at a nonzero integer is exactly 0; sin(pi*x)/(pi*x)
// inherited the pi*x rounding (~1e-16 absolute, wrong sign
// possible). Near an integer at large |x| the phase rounding
// is ~pi*|x|*eps.
#[test]
fn proof25_sinc_integer_and_near_integer() {
    assert_eq!(eval("sinc(10)"), 0.0);
    assert_eq!(eval("sinc(1000000)"), 0.0);
    assert_eq!(eval("sinc(-123456789)"), 0.0);
    // x = 1e6 + 1e-6: sinc = sin(pi*1e-6)/(pi*x) to f64
    // accuracy (mpmath at represented x).
    let x = 1_000_000.000_001_f64;
    let want = (std::f64::consts::PI * (x - 1e6)).sin() / (std::f64::consts::PI * x);
    rel_close(eval("sinc(1000000.000001)"), want, 1e-12, "sinc near int");
}

// asec via acos(1/x): at x = 1 + 2^-27 the reciprocal
// sits half an ulp (below 1) from a representable value,
// and acos amplifies that rounding to 3.7e-9 relative.
#[test]
fn proof25_asec_near_one() {
    rel_close(
        eval("asec(1.0000000074505806)"),
        0.000_122_070_312_121_044,
        1e-12,
        "asec(1+2^-27)",
    );
    rel_close(
        eval("asec(-1.0000000074505806)"),
        3.141_470_583_277_672,
        1e-14,
        "asec(-1-2^-27)",
    );
}

// Cauchy quantile near p = 1/2 used the reciprocal-tan pole
// form: pi*(1-p) rounding against the pi/2 distance cost
// ~8e-6 relative at p = 1/2 + 1e-12.
#[test]
fn proof25_cauchy_quantile_near_median() {
    rel_close(
        cauchy_quantile(0.5 + 1e-12, 0.0, 1.0).unwrap(),
        3.141_523_156_156_375e-12,
        1e-12,
        "cauchy q .5+1e-12",
    );
    rel_close(
        cauchy_quantile(0.5 - 1e-12, 0.0, 1.0).unwrap(),
        -3.141_523_156_156_375e-12,
        1e-12,
        "cauchy q .5-1e-12",
    );
}

// Logistic quantile ln(p/(1-p)): ratio rounding cost
// ~2e-12 relative at p = 1/2 + 1e-12.
#[test]
fn proof25_logistic_quantile_near_median() {
    rel_close(
        logistic_quantile(0.5 + 1e-12, 0.0, 1.0).unwrap(),
        3.999_911_513_119_514e-12,
        1e-12,
        "logistic q .5+1e-12",
    );
    rel_close(
        logistic_quantile(0.5 - 1e-12, 0.0, 1.0).unwrap(),
        -3.999_911_513_119_514e-12,
        1e-12,
        "logistic q .5-1e-12",
    );
}

// Gumbel quantile -ln(-ln p) near p = e^-1 (quantile 0):
// -ln p rounds against 1, costing ~5e-6 relative for
// p = e^-1 + 1e-12 (represented).
#[test]
fn proof25_gumbel_quantile_near_zero() {
    let p = (-1f64).exp() + 1e-12;
    // mpmath at represented p.
    rel_close(
        gumbel_quantile(p, 0.0, 1.0).unwrap(),
        2.718_255_480_244_484e-12,
        1e-9,
        "gumbel q near e^-1",
    );
}

// Coordinate descent judged improvement against
// tol*(1+|value|): a 1e12 objective offset made every sweep
// "converged" (radius halved) while x was still ~98 from
// the optimum, reporting converged=true near x = 2.
#[test]
fn proof25_coordinate_descent_objective_offset() {
    let r =
        crate::leap9::coordinate_descent(|x| 1e12 + (x[0] - 100.0).powi(2), &[0.0], 1.0, 200, 1e-6)
            .unwrap();
    assert!(r.converged, "should converge: {r:?}");
    assert!((r.x[0] - 100.0).abs() < 1e-3, "x = {}", r.x[0]);
}

// Simplex entering threshold was absolute in scaled
// objective units: c = [1, 1e-12] with y <= 1e12 read
// Optimal at y = 0, objective 1, although y = 1e12 adds 1.
#[test]
fn proof25_simplex_small_coefficient_huge_bound() {
    let s = crate::leap7::simplex_max(
        &[1.0, 1e-12],
        &[vec![1.0, 0.0], vec![0.0, 1.0]],
        &[1.0, 1e12],
    )
    .unwrap();
    assert_eq!(s.status, crate::leap7::LpStatus::Optimal);
    rel_close(s.x[1], 1e12, 1e-12, "simplex y");
    rel_close(s.objective, 2.0, 1e-12, "simplex objective");
    rel_close(s.shadow_prices[1], 1e-12, 1e-9, "simplex shadow y");
}

// Exact stationary solver rejected a slow-mixing chain:
// the balance row is ~1e-15 beside the unit sum row and
// the pivot floor was relative to the global scale.
#[test]
fn proof25_markov_stationary_slow_mixing() {
    let pi = crate::leap10::markov_stationary_exact(&[
        vec![1.0 - 1e-15, 1e-15],
        vec![2e-15, 1.0 - 2e-15],
    ])
    .unwrap();
    rel_close(pi[0], 2.0 / 3.0, 1e-9, "pi0");
    rel_close(pi[1], 1.0 / 3.0, 1e-9, "pi1");
}

// Max-flow residual eps scaled with the largest capacity:
// a capacity-4 path beside a 2^53 arc was invisible, so
// the value and the certified min cut both dropped it.
#[test]
fn proof25_max_flow_small_path_beside_huge_arc() {
    let edges = [
        crate::leap10::FlowEdge {
            from: 0,
            to: 2,
            capacity: 9_007_199_254_740_992.0,
        },
        crate::leap10::FlowEdge {
            from: 0,
            to: 1,
            capacity: 4.0,
        },
        crate::leap10::FlowEdge {
            from: 1,
            to: 2,
            capacity: 4.0,
        },
    ];
    let f = crate::leap10::max_flow(3, &edges, 0, 2).unwrap();
    assert_eq!(f.value, 9_007_199_254_740_996.0);
    assert_eq!(f.flows, vec![9_007_199_254_740_992.0, 4.0, 4.0]);
    assert_eq!(
        crate::leap10::min_cut_edges(&edges, &f).unwrap(),
        vec![0, 1]
    );
}

// Rational-root scan refused when a *middle* coefficient
// exceeded the scan cap, and factorisation then reported
// the unfactored polynomial as root-free:
// 1000001x^2 - 1000002x + 1 = (x-1)(1000001x-1).
#[test]
fn proof25_ratpoly_factor_large_middle_coefficient() {
    let p = crate::leap9::RatPoly::from_ints(&[1, -1_000_002, 1_000_001]).unwrap();
    let (roots, rest) = p.factor_rational_roots().unwrap();
    assert_eq!(roots.len(), 2, "roots {roots:?}");
    assert_eq!(rest.degree(), Some(0));
    let mut vals: Vec<f64> = roots.iter().map(|r| r.to_f64()).collect();
    vals.sort_by(|a, b| a.total_cmp(b));
    rel_close(vals[0], 1.0 / 1_000_001.0, 1e-15, "small root");
    rel_close(vals[1], 1.0, 1e-15, "root 1");
}

// Generalised Pell search aborted (None) once d*y^2 + n
// exceeded u64, although the i128 value is exact and the
// search bound allows y to 1e7.
#[test]
fn proof25_pell_generalized_past_u64() {
    let sols = crate::leap10::pell_generalized_search(1_000_000_000, 0, 10_000_000).unwrap();
    assert_eq!(sols, vec![(0, 0)]);
}

// Quaternion angular distance 2*acos(|dot|): dot rounds
// to exactly 1 for a 1e-8 rotation, reporting 0.
#[test]
fn proof25_quaternion_angular_distance_tiny() {
    let q = crate::leap7::Quaternion::from_axis_angle([1.0, 0.0, 0.0], 1e-8).unwrap();
    let d = q
        .angular_distance(crate::leap7::Quaternion::identity())
        .unwrap();
    rel_close(d, 1e-8, 1e-9, "angular distance 1e-8");
}

// Fuzzy possibility halved endpoints first: subnormal
// supports flushed to zero and the ratio read 0 for 2/3.
// Forged NaN triangle multiplied by crisp 0 read Some(0)
// (min/max folds ignore NaN).
#[test]
fn proof25_fuzzy_possibility_subnormal_and_forged() {
    let s = 5e-324;
    let a = crate::leap7::TriangularFuzzy::new(0.0, 0.0, s).unwrap();
    let b = crate::leap7::TriangularFuzzy::new(-s, s, s).unwrap();
    rel_close(a.possibility_ge(b), 2.0 / 3.0, 1e-15, "possibility");
    let forged = crate::leap7::TriangularFuzzy {
        a: f64::NAN,
        b: 0.0,
        c: 1.0,
    };
    assert!(forged
        .mul(crate::leap7::TriangularFuzzy::crisp(0.0).unwrap())
        .is_none());
    assert!(crate::leap7::TriangularFuzzy::crisp(0.0)
        .unwrap()
        .div(forged)
        .is_none());
}

// M/M/1 near saturation formed 1-rho from the rounded
// ratio: lambda = 1e16, mu = 1e16+2 read mean 4.50e15
// for lambda/(mu-lambda) = 5e15 (10% error).
#[test]
fn proof25_mm1_near_saturation() {
    let m = crate::leap10::mm1_queue(1e16, 1e16 + 2.0).unwrap();
    rel_close(m.prob_empty, 2e-16, 1e-12, "mm1 prob_empty");
    rel_close(m.mean_in_system, 5e15, 1e-12, "mm1 mean");
}
