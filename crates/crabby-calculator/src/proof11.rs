//! Proof/depth round 11: hostile and false-ready inputs the
//! earlier rounds left behind. Every fix is reproduced by a
//! failing test here first.

#![cfg(test)]

fn close(got: f64, want: f64, tol: f64, what: &str) {
    assert!(
        (got - want).abs() <= tol,
        "{what}: got {got}, want {want} (tol {tol})"
    );
}

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got}, want {want} (rel tol {rel})"
    );
}

// ---------------------------------------------------------------------
// core: engine / calc / agent / persist / strings
// ---------------------------------------------------------------------

#[test]
fn proof11_variance_identical_huge_values() {
    use crate::engine::{evaluate, AngleMode};
    // The rounded scaled mean differed by 1 ulp from every
    // identical input; squaring that ulp at huge exponent
    // fabricated dispersion (Overflow / stdev ~2e292).
    let big = "17976931348623157e292";
    let expr = format!("variance({big},{big},{big},{big},{big})");
    close(
        evaluate(&expr, AngleMode::Rad).unwrap(),
        0.0,
        0.0,
        "var identical",
    );
    let expr = format!("stdev({big},{big},{big},{big},{big})");
    close(
        evaluate(&expr, AngleMode::Rad).unwrap(),
        0.0,
        0.0,
        "sd identical",
    );
    // Adjacent values at 2^53: deviations are exactly +-1.
    close(
        evaluate(
            "variance(9007199254740992,9007199254740994)",
            AngleMode::Rad,
        )
        .unwrap(),
        1.0,
        0.0,
        "var adjacent",
    );
}

#[test]
fn proof11_multifunc_wrap_grouped_current_value() {
    use crate::calc::{Calculator, Key};
    // Wrapping `1,234` as min's first argument reinterpreted
    // the grouping comma as an argument separator: min(1,234,5).
    let mut c = Calculator::new();
    c.set_expression("1,234");
    c.press(Key::MultiFunc("min"));
    for ch in "5)".chars() {
        c.type_char(ch);
    }
    c.press(Key::Equals);
    close(c.current_value().unwrap(), 5.0, 1e-12, "min grouped wrap");
}

#[test]
fn proof11_agent_depth_grouping_commas() {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::calc::Calculator;
    use crate::engine::AngleMode;
    // Grouping commas reset the agent's recursion-run estimate,
    // so a 100-deep power chain passed the agent's 64 cap.
    let mut api = AgentApi::new(Calculator::new(), AgentPermissions::default());
    let expr = format!("1{}", "^0,001".repeat(100));
    assert!(
        api.evaluate(&expr, AngleMode::Rad, 1).is_err(),
        "grouping-comma power chain bypassed agent depth cap"
    );
    // Ordinary grouping still evaluates.
    close(
        api.evaluate("1,234+1", AngleMode::Rad, 2).unwrap(),
        1235.0,
        1e-12,
        "grouping",
    );
}

#[test]
fn proof11_persist_empty_stats_round_trip() {
    use crate::calc::Calculator;
    use crate::graph::GraphState;
    use crate::persist::{deserialize_full_into, serialize_full, UiState};
    // A cleared (empty) dataset was skipped on save, so the
    // GUI default dataset resurrected after restart.
    let calc = Calculator::new();
    let graph = GraphState::new();
    let ui = UiState {
        stats: Some(String::new()),
        ..UiState::default()
    };
    let text = serialize_full(&calc, Some(&graph), Some(&ui));
    let mut calc2 = Calculator::new();
    let mut graph2 = GraphState::new();
    let mut ui2 = UiState::default();
    deserialize_full_into(&mut calc2, &mut graph2, &mut ui2, &text).unwrap();
    assert_eq!(ui2.stats.as_deref(), Some(""), "store: {text:?}");
}

#[test]
fn proof11_persist_canonical_integer_spellings() {
    use crate::calc::Calculator;
    use crate::persist::deserialize_into;
    // Integer records accepted plus-sign / leading-zero /
    // loose-width spellings the serializer never writes.
    for store in [
        "crabby-calculator 1\nui-tab +5\n",
        "crabby-calculator 1\nui-tab 05\n",
        "crabby-calculator 1\ngraph 1 x\ngraph-selected 0000\n",
        "crabby-calculator 1\nui-prog hex 008 +5\n",
        "crabby-calculator 1\nui-date 2026-1-5 2026-01-05 0\n",
        "crabby-calculator 1\nui-date +2026-01-05 2026-01-05 +0\n",
        "crabby-calculator 1\nui-loan 100 5 010\n",
    ] {
        let mut calc = Calculator::new();
        assert!(
            deserialize_into(&mut calc, store).is_err(),
            "non-canonical store accepted: {store:?}"
        );
    }
    // Canonical spellings still load.
    let mut calc = Calculator::new();
    deserialize_into(
        &mut calc,
        "crabby-calculator 1\nui-tab 5\nui-date 2026-01-05 2026-01-05 -3\nui-loan 100 5 10\n",
    )
    .unwrap();
}

#[test]
fn proof11_calc_uppercase_identifiers() {
    use crate::calc::{Calculator, Key};
    // The engine lowercases identifiers, but keypad helpers
    // were case-sensitive: `PI` + Constant(pi) built `PIpi`.
    let mut c = Calculator::new();
    c.set_expression("PI");
    c.press(Key::Constant("pi"));
    close(
        c.current_value().unwrap(),
        std::f64::consts::PI * std::f64::consts::PI,
        1e-12,
        "PI pi",
    );
    let mut c = Calculator::new();
    c.set_expression("MIN(9");
    assert!(c.comma_available(), "MIN( comma unavailable");
    let mut c = Calculator::new();
    c.set_expression("SIN");
    c.press(Key::Digit(5));
    // sin(5 degrees), not the unknown name SIN*5.
    close(
        c.current_value().unwrap(),
        5f64.to_radians().sin(),
        1e-12,
        "SIN 5",
    );
}

#[test]
fn proof11_plain_number_negative_zero() {
    use crate::engine::{evaluate, plain_number, AngleMode};
    // Chaining/recall dropped the sign of -0, flipping
    // atan2(-0,-1) from -180 to +180.
    assert_eq!(plain_number(-0.0), "-0");
    let v = evaluate(&plain_number(-0.0), AngleMode::Deg).unwrap();
    assert!(v == 0.0 && v.is_sign_negative(), "sign lost: {v}");
    assert_eq!(plain_number(0.0), "0");
}

#[test]
fn proof11_locale_strict_suffix_garbage() {
    use crate::strings::Lang;
    // Only the language subtag was validated; garbage
    // region/modifier suffixes passed strict resolution.
    for tag in ["en-!!!", "es-klingon!", "de@", "fr....", "en-", "de_DE."] {
        assert_eq!(Lang::try_from_tag(tag), None, "tag {tag:?}");
    }
    assert_eq!(Lang::try_from_tag("es-MX"), Some(Lang::Es));
    assert_eq!(Lang::try_from_tag("de_DE.UTF-8"), Some(Lang::De));
    assert_eq!(Lang::try_from_tag("fr_FR@euro"), Some(Lang::Fr));
}

// ---------------------------------------------------------------------
// analysis / applied / numeric
// ---------------------------------------------------------------------

#[test]
fn proof11_markov_steady_slow_chain() {
    use crate::applied::markov_steady_state;
    use crate::numeric::Matrix;
    // Absolute per-step change < 1e-14 was read as converged
    // on a chain whose mixing rate is ~1e-15: returned the
    // uniform start instead of [2/3, 1/3].
    let m = Matrix::from_rows(&[&[1.0 - 1e-15, 1e-15], &[2e-15, 1.0 - 2e-15]]).unwrap();
    let pi = markov_steady_state(&m).unwrap();
    close(pi[0], 2.0 / 3.0, 1e-9, "pi0");
    close(pi[1], 1.0 / 3.0, 1e-9, "pi1");
}

#[test]
fn proof11_location_scale_cdf_opposite_extremes() {
    use crate::applied::{cauchy_cdf, gumbel_cdf, laplace_cdf, logistic_cdf};
    // (x - mu) overflowed before dividing by the huge scale:
    // every CDF reported 1.0 at z = 2.
    close(
        cauchy_cdf(1e308, -1e308, 1e308).unwrap(),
        0.8524163823,
        1e-9,
        "cauchy",
    );
    close(
        laplace_cdf(1e308, -1e308, 1e308).unwrap(),
        0.9323323584,
        1e-9,
        "laplace",
    );
    close(
        logistic_cdf(1e308, -1e308, 1e308).unwrap(),
        0.8807970780,
        1e-9,
        "logistic",
    );
    close(
        gumbel_cdf(1e308, -1e308, 1e308).unwrap(),
        0.8734230180,
        1e-9,
        "gumbel",
    );
}

#[test]
fn proof11_quadratic_disparate_scales() {
    use crate::analysis::{quadratic_roots, QuadraticRoots};
    // 4ac underflowed to -0, fabricating a double root at 0.
    match quadratic_roots(5e-324, 0.0, -1e-100).unwrap() {
        QuadraticRoots::TwoReal(lo, hi) => {
            rel_close(hi, 4.4989e111, 1e-3, "quad hi");
            rel_close(lo, -4.4989e111, 1e-3, "quad lo");
        }
        other => panic!("expected TwoReal, got {other:?}"),
    }
}

#[test]
fn proof11_npv_cancelling_overflow() {
    use crate::analysis::npv;
    // Horner partial sums overflowed on flows that cancel.
    close(
        npv(0.0, &[1e308, 1e308, -1e308, -1e308]).unwrap(),
        0.0,
        0.0,
        "npv cancel",
    );
}

#[test]
fn proof11_weibull_gamma_cdf_log_space() {
    use crate::analysis::weibull_cdf;
    use crate::applied::gamma_cdf;
    // x/scale overflowed/underflowed before the tiny shape
    // could rescue the result.
    close(
        weibull_cdf(1e308, 1e-300, 5e-324).unwrap(),
        0.6321205588,
        1e-9,
        "weibull cdf",
    );
    close(
        gamma_cdf(5e-324, 1e-300, 1e308).unwrap(),
        1.0,
        1e-9,
        "gamma cdf",
    );
}

#[test]
fn proof11_fft_inverse_and_convolution_overflow() {
    use crate::numeric::{convolution, dft, fft, Complex};
    // Unscaled butterflies overflowed before the 1/n division.
    let v = [
        Complex { re: 1e308, im: 0.0 },
        Complex { re: 1e308, im: 0.0 },
    ];
    let out = fft(&v, true).unwrap();
    rel_close(out[0].re, 1e308, 1e-12, "ifft0");
    close(out[1].re, 0.0, 0.0, "ifft1");
    let out = dft(&v, true).unwrap();
    rel_close(out[0].re, 1e308, 1e-12, "idft0");
    let conv = convolution(&[1e308, 1e308], &[1.0, -1.0]).unwrap();
    rel_close(conv[0], 1e308, 1e-12, "conv0");
    close(conv[1], 0.0, 0.0, "conv1");
    rel_close(conv[2], -1e308, 1e-12, "conv2");
}

#[test]
fn proof11_deming_large_lambda() {
    use crate::applied::deming_regression;
    // Catastrophic cancellation at large lambda returned
    // slope 2 instead of the lambda->inf limit 0.5.
    let (slope, intercept) = deming_regression(&[-1.0, 0.0, 1.0], &[-0.5, 0.0, 0.5], 1e16).unwrap();
    close(slope, 0.5, 1e-12, "deming slope");
    close(intercept, 0.0, 1e-12, "deming intercept");
}

#[test]
fn proof11_beta_pdf_huge_shapes() {
    use crate::applied::beta_pdf;
    // Raw lgamma route overflowed for huge shapes although
    // the density peak is finite.
    rel_close(
        beta_pdf(0.5, 1e308, 1e308).unwrap(),
        1.12838e154,
        1e-4,
        "beta pdf",
    );
}

#[test]
fn proof11_bond_yield_long_zero_coupon() {
    use crate::applied::bond_yield;
    // The bracket endpoint price overflowed and the `?`
    // refused a plain yield.
    let y = bond_yield(50.0, 0.0, 10_000, 1).unwrap();
    rel_close(y, 6.9317e-5, 1e-4, "bond yield");
}

#[test]
fn proof11_mean_ci_product_overflow() {
    use crate::analysis::mean_confidence_interval;
    // tcrit * sd overflowed before dividing by sqrt(n).
    let mut values = vec![1e308; 5000];
    values.extend(vec![-1e308; 5000]);
    let (lo, hi) = mean_confidence_interval(&values, 0.95).unwrap();
    rel_close(hi, 1.9603e306, 1e-3, "ci hi");
    rel_close(lo, -1.9603e306, 1e-3, "ci lo");
}

// ---------------------------------------------------------------------
// leap7-12
// ---------------------------------------------------------------------

#[test]
fn proof11_mmck_high_load_quadratic_rescale() {
    use crate::leap10::mmck_queue;
    // w stayed inf after rescaling, so every step rescanned
    // all accumulated weights: O(K^2) then refusal.
    let start = std::time::Instant::now();
    let m = mmck_queue(1e300, 1.0, 1, 100_000).expect("mmck high load");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "mmck took {:?}",
        start.elapsed()
    );
    close(m.prob_blocked, 1.0, 1e-12, "prob blocked");
    rel_close(m.mean_in_system, 100_000.0, 1e-9, "mean in system");
}

#[test]
fn proof11_log_rank_quadratic_scan() {
    use crate::leap11::log_rank_test;
    // Four full filters per distinct event time: O(n^2).
    let n = 10_000usize;
    let a: Vec<f64> = (1..=n).map(|i| i as f64).collect();
    let b: Vec<f64> = (n + 1..=2 * n).map(|i| i as f64).collect();
    let events = vec![true; n];
    let start = std::time::Instant::now();
    let r = log_rank_test(&a, &events, &b, &events).expect("log rank");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(3),
        "log_rank took {:?}",
        start.elapsed()
    );
    assert!(r.z > 0.0, "group A events earlier: z={}", r.z);
}

#[test]
fn proof11_cg_tiny_residual_false_convergence() {
    use crate::leap11::conjugate_gradient_solve;
    // dot(r,r) underflowed to 0: x=0 reported converged with
    // residual 0 although ||b|| = 1e-200 >> tol.
    let sol = conjugate_gradient_solve(&[vec![1.0]], &[1e-200], 1e-300, 10).unwrap();
    rel_close(sol.x[0], 1e-200, 1e-12, "cg x");
    assert!(sol.residual <= 1e-300, "residual {}", sol.residual);
}

#[test]
fn proof11_r_squared_tiny_scale() {
    use crate::leap9::r_squared;
    // Both sums of squares underflowed to 0: perfect score
    // for an anti-correlated fit (true R^2 = -3).
    close(
        r_squared(&[0.0, 1e-200], &[1e-200, 0.0]).unwrap(),
        -3.0,
        1e-12,
        "r2 tiny",
    );
}

#[test]
fn proof11_convex_hull_and_pip_tiny_scale() {
    use crate::leap8::{convex_hull, point_in_polygon, Point, PointLocation};
    // Cross product underflowed to 0: the vertex was popped
    // as collinear.
    let hull = convex_hull(&[
        Point { x: 0.0, y: 0.0 },
        Point { x: 1e-200, y: 0.0 },
        Point { x: 0.0, y: 1e-200 },
    ])
    .unwrap();
    assert_eq!(hull.len(), 3, "hull {hull:?}");
    // Absolute 1e-12 boundary tolerance swallowed a whole
    // 1e-13 square: its centre read OnBoundary.
    let sq = [
        Point { x: 0.0, y: 0.0 },
        Point { x: 1e-13, y: 0.0 },
        Point { x: 1e-13, y: 1e-13 },
        Point { x: 0.0, y: 1e-13 },
    ];
    assert_eq!(
        point_in_polygon(Point { x: 5e-14, y: 5e-14 }, &sq),
        Some(PointLocation::Inside)
    );
}

#[test]
fn proof11_tiny_negative_cycle() {
    use crate::leap8::{bellman_ford, floyd_warshall, Edge};
    // Absolute 1e-12 tolerance accepted a -1e-13 cycle.
    let edges = [
        Edge {
            from: 0,
            to: 1,
            weight: 0.0,
        },
        Edge {
            from: 1,
            to: 0,
            weight: -1e-13,
        },
    ];
    assert!(bellman_ford(2, &edges, 0).is_none(), "bellman-ford cycle");
    assert!(floyd_warshall(2, &edges).is_none(), "floyd-warshall cycle");
}

#[test]
fn proof11_weibull_mle_scale_invariance() {
    use crate::leap11::weibull_mle;
    // t^k overflowed/underflowed: huge/tiny time scales
    // refused although shape is scale-invariant.
    let (k1, l1) = weibull_mle(&[1.0, 2.0, 3.0], &[true, true, true]).unwrap();
    let (k2, l2) = weibull_mle(&[1e200, 2e200, 3e200], &[true, true, true]).unwrap();
    let (k3, l3) = weibull_mle(&[1e-200, 2e-200, 3e-200], &[true, true, true]).unwrap();
    rel_close(k2, k1, 1e-9, "shape huge");
    rel_close(k3, k1, 1e-9, "shape tiny");
    rel_close(l2 / 1e200, l1, 1e-9, "scale huge");
    rel_close(l3 / 1e-200, l1, 1e-9, "scale tiny");
}

#[test]
fn proof11_nelder_mead_degenerate_simplex() {
    use crate::leap9::nelder_mead;
    // x0 + step rounded back to x0 (ulp at 1e16 is 2): a
    // zero-diameter simplex reported converged at value 1e32.
    let r = nelder_mead(|x| x[0] * x[0], &[1e16], 1.0, 100, 1e-9);
    assert!(
        r.as_ref().map_or(true, |o| !o.converged || o.value < 1e30),
        "degenerate simplex claimed convergence: {r:?}"
    );
}

#[test]
fn proof11_dual_atan2_scale() {
    use crate::leap7::Dual;
    // Denominator y^2+x^2 under/overflowed.
    let tiny = Dual { v: 1e-200, d: 1.0 }
        .atan2(Dual { v: 1e-200, d: 0.0 })
        .unwrap();
    rel_close(tiny.d, 5e199, 1e-12, "atan2 deriv tiny");
    let huge = Dual { v: 1e200, d: 1.0 }
        .atan2(Dual { v: 1e200, d: 0.0 })
        .unwrap();
    rel_close(huge.d, 5e-201, 1e-12, "atan2 deriv huge");
}

#[test]
fn proof11_knn_distance_scale() {
    use crate::leap9::knn_classify;
    // Squared distances underflowed to a tie broken by
    // training order; overflow refused a representable label.
    let label = knn_classify(&[&[2e-200], &[1e-200]], &[7, 9], &[0.0], 1).unwrap();
    assert_eq!(label, 9);
    let label = knn_classify(&[&[1e200]], &[42], &[0.0], 1).unwrap();
    assert_eq!(label, 42);
}

#[test]
fn proof11_bezier_split_forged_nan() {
    use crate::leap8::{CubicBezier, Point};
    // Forged non-finite control points split into NaN halves
    // reported as success (eval already refuses).
    let forged = CubicBezier {
        p0: Point {
            x: f64::NAN,
            y: 0.0,
        },
        p1: Point { x: 0.0, y: 0.0 },
        p2: Point { x: 1.0, y: 0.0 },
        p3: Point { x: 2.0, y: 0.0 },
    };
    assert!(forged.split(0.5).is_none());
}

// ---------------------------------------------------------------------
// leap13-18
// ---------------------------------------------------------------------

#[test]
fn proof11_general_lp_disparate_rhs_infeasible() {
    use crate::leap16::{solve_general_lp, GeneralLp, GeneralLpStatus, LpConstraint, LpSense};
    // An unrelated huge RHS inflated the phase-I tolerance
    // so a unit-scale conflict certified Optimal.
    let con = |coeffs: Vec<f64>, sense: LpSense, rhs: f64| LpConstraint { coeffs, sense, rhs };
    let lp = GeneralLp {
        objective: vec![1.0, 0.0],
        maximize: true,
        constraints: vec![
            con(vec![1.0, 0.0], LpSense::Ge, 2.0),
            con(vec![1.0, 0.0], LpSense::Le, 1.0),
            con(vec![0.0, 1.0], LpSense::Le, 1e9),
        ],
        free_vars: vec![],
    };
    assert_eq!(
        solve_general_lp(&lp).unwrap().status,
        GeneralLpStatus::Infeasible
    );
}

#[test]
fn proof11_bigdecimal_sqrt_negative_scale() {
    use crate::leap13::{BigDecimal, RoundingMode};
    // Factoring out 10^2 then rooting at the requested scale
    // discarded integer precision: sqrt(1000) read 30.
    let r = BigDecimal::parse("1000")
        .unwrap()
        .sqrt(0, RoundingMode::HalfEven)
        .unwrap();
    assert_eq!(r.to_plain_string(), "32");
    let r = BigDecimal::parse("1000")
        .unwrap()
        .sqrt(2, RoundingMode::HalfEven)
        .unwrap();
    assert_eq!(r.to_plain_string(), "31.62");
}

#[test]
fn proof11_expr_display_fractional_base_round_trip() {
    use crate::leap13::Expr;
    // `(2/3)^x` printed as `2/3^x`, reparsing to a different
    // function.
    let e = Expr::parse("(2/3)^x").unwrap();
    let printed = e.to_string();
    let reparsed = Expr::parse(&printed).unwrap();
    close(
        reparsed.eval(2.0).unwrap(),
        4.0 / 9.0,
        1e-12,
        "expr round trip",
    );
}

#[test]
fn proof11_bspline_basis_huge_span() {
    use crate::leap16::BSpline;
    // left+right overflowed to inf, zeroing the basis:
    // partition of unity violated.
    let curve = BSpline::new(
        1,
        vec![-1e308, -1e308, 1e308, 1e308],
        vec![(0.0, 0.0), (2.0, 0.0)],
    )
    .unwrap();
    let basis = curve.basis_values(0.0).unwrap();
    close(basis[0], 0.5, 1e-12, "basis0");
    close(basis[1], 0.5, 1e-12, "basis1");
}

#[test]
fn proof11_mdp_policy_tiny_rewards() {
    use crate::leap17::{mdp_policy_iteration, Mdp};
    // Absolute 1e-12 switching threshold kept the worse
    // action and claimed convergence.
    let mdp = Mdp {
        num_states: 1,
        num_actions: 2,
        transitions: vec![vec![vec![1.0], vec![1.0]]],
        rewards: vec![vec![0.0, 1e-13]],
        discount: 0.0,
    };
    let sol = mdp_policy_iteration(&mdp, 100).unwrap();
    assert_eq!(sol.policy, vec![1]);
    rel_close(sol.values[0], 1e-13, 1e-12, "mdp value");
}

#[test]
fn proof11_cornish_fisher_es_below_var() {
    use crate::leap14::cornish_fisher_var_es;
    // Expansion breakdown reported ES below VaR, both hugely
    // negative, as a valid loss pair.
    assert!(cornish_fisher_var_es(0.0, 1.0, 10.0, 0.0, 0.99).is_none());
}

#[test]
fn proof11_split_rhat_extreme_scale() {
    use crate::leap15::split_rhat;
    // Squared SDs over/underflowed although R-hat is
    // scale-invariant.
    let huge = [0.0, 1e200, 0.0, 1e200];
    close(
        split_rhat(&[&huge, &huge]).unwrap(),
        0.7071067811865476,
        1e-9,
        "rhat huge",
    );
    let tiny = [0.0, 1e-200, 0.0, 1e-200];
    close(
        split_rhat(&[&tiny, &tiny]).unwrap(),
        0.7071067811865476,
        1e-9,
        "rhat tiny",
    );
}

#[test]
fn proof11_tape_pow_gradient_ordering() {
    use crate::leap14::Tape;
    // y * x^(y-1) overflowed through x^-1 although the true
    // gradient (y/x) * x^y is ~1.
    let mut tape = Tape::new();
    let x = tape.var(1e-320).unwrap();
    let y = tape.var(1e-320).unwrap();
    let out = tape.pow(x, y).expect("tape pow");
    let grad = tape.gradient(out, &[x, y]).unwrap();
    close(grad[0], 1.0, 1e-9, "d/dx");
    close(grad[1], -736.827, 1e-3, "d/dy");
}

// ---------------------------------------------------------------------
// leap19-23
// ---------------------------------------------------------------------

#[test]
fn proof11_milp_tiny_objective_pruning() {
    use crate::leap16::{LpConstraint, LpSense};
    use crate::leap21::{solve_milp, MilpProblem, MilpStatus};
    // Absolute 1e-9 pruning tolerance was ~1000x the whole
    // objective scale: the optimal node was pruned.
    let con = |coeffs: Vec<f64>, rhs: f64| LpConstraint {
        coeffs,
        sense: LpSense::Le,
        rhs,
    };
    let problem = MilpProblem {
        objective: vec![1e-12, 2e-12],
        maximize: true,
        constraints: vec![con(vec![-1.0, 1.0], 0.0), con(vec![1.0, 1.0], 1.5)],
        lower: vec![0.0, 0.0],
        upper: vec![1.0, 1.0],
        integer: vec![true, true],
    };
    let sol = solve_milp(&problem, 100).unwrap();
    assert_eq!(sol.status, MilpStatus::Optimal);
    assert_eq!(sol.x, vec![1.0, 0.0]);
    rel_close(sol.objective, 1e-12, 1e-9, "milp objective");
}

#[test]
fn proof11_bin_packing_exact_overflow_total() {
    use crate::leap19::bin_packing_exact;
    // total overflowed to inf, lower bound became usize::MAX,
    // and the FFD upper bound was returned as "exact".
    let items = [6e307, 5e307, 3e307, 2e307, 2e307, 2e307];
    assert_eq!(bin_packing_exact(&items, 1e308), Some(2));
}

#[test]
fn proof11_bin_packing_tiny_slack_overfill() {
    use crate::leap19::{bin_packing_exact, bin_packing_ffd};
    // Absolute 1e-12 slack overfilled a 1e-13 bin.
    let bins = bin_packing_ffd(&[6e-14, 6e-14], 1e-13).unwrap();
    assert_eq!(bins.len(), 2, "bins {bins:?}");
    assert_eq!(bin_packing_exact(&[6e-14, 6e-14], 1e-13), Some(2));
}

#[test]
fn proof11_moore_hodgson_tiny_slack() {
    use crate::leap19::moore_hodgson;
    // Absolute slack declared a late job on-time.
    assert_eq!(moore_hodgson(&[(6e-13, 5e-13)]), Some((vec![], 1)));
}

#[test]
fn proof11_critical_path_tiny_eps() {
    use crate::leap19::critical_path;
    // eps had an absolute floor: a task with slack equal to
    // half the project duration read as critical.
    let (project, _, _, _, path) = critical_path(&[5e-13, 1e-12], &[]).unwrap();
    rel_close(project, 1e-12, 1e-12, "project");
    assert_eq!(path, vec![1]);
}

#[test]
fn proof11_boruvka_total_ordering() {
    use crate::leap19::boruvka_mst;
    // Merge order added 1e308 + 1e308 before the negative
    // edge: representable total 3e307 refused.
    let (total, edges) = boruvka_mst(4, &[(0, 2, 1e308), (1, 3, 1e308), (2, 3, -1.7e308)]).unwrap();
    rel_close(total, 3e307, 1e-12, "mst total");
    assert_eq!(edges.len(), 3);
}

#[test]
fn proof11_regression_tree_tiny_sse() {
    use crate::leap22::{DecisionTreeRegressor, TreeParams};
    // Absolute SSE-reduction threshold refused a perfect
    // split at tiny y scale.
    let tree = DecisionTreeRegressor::fit(
        &[vec![0.0], vec![1.0]],
        &[0.0, 1e-7],
        TreeParams::default(),
        0,
    )
    .unwrap();
    close(tree.predict_one(&[0.0]).unwrap(), 0.0, 1e-15, "tree left");
    rel_close(tree.predict_one(&[1.0]).unwrap(), 1e-7, 1e-9, "tree right");
}

#[test]
fn proof11_orbital_elements_scale() {
    use crate::leap20::state_to_orbital_elements;
    // Unscaled norm under/overflowed on exact circular
    // orbits at extreme scales.
    let el = state_to_orbital_elements(1.0, [1e-200, 0.0, 0.0], [0.0, 1e100, 0.0]).unwrap();
    rel_close(el.semi_major_axis, 1e-200, 1e-9, "a tiny");
    close(el.eccentricity, 0.0, 1e-9, "e tiny");
    let el = state_to_orbital_elements(1.0, [1e200, 0.0, 0.0], [0.0, 1e-100, 0.0]).unwrap();
    rel_close(el.semi_major_axis, 1e200, 1e-9, "a huge");
    close(el.eccentricity, 0.0, 1e-9, "e huge");
}
