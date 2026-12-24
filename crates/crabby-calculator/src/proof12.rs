//! Proof/depth round 12: hostile and false-ready inputs the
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
// core: convert / calc / engine / graph / numeric
// ---------------------------------------------------------------------

#[test]
fn proof12_db_underflow_is_not_zero_success() {
    use crate::convert::{db_to_amplitude_ratio, db_to_power_ratio, dbm_to_watts};
    // A ratio of 10^-1000 is positive but unrepresentable;
    // reporting Some(0.0) presents "no signal" as the answer.
    assert_eq!(db_to_power_ratio(-10_000.0), None);
    assert_eq!(db_to_amplitude_ratio(-20_000.0), None);
    assert_eq!(dbm_to_watts(-10_000.0), None);
    // Representable tiny values still convert.
    rel_close(db_to_power_ratio(-3000.0).unwrap(), 1e-300, 1e-12, "db");
    rel_close(dbm_to_watts(-2970.0).unwrap(), 1e-300, 1e-12, "dbm");
}

#[test]
fn proof12_forged_fuel_economy_identity_refused() {
    use crate::convert::{best_unit, convert, Category, Unit};
    // Identity conversion skipped the fuel-symbol check:
    // a forged category converted its bogus unit to itself.
    static BAD_FUEL: &[Unit] = &[Unit {
        name: "Bogus",
        symbol: "bogus",
        to_base: 1.0,
    }];
    let cat = Category {
        name: "Fuel economy",
        units: BAD_FUEL,
    };
    assert_eq!(convert(&cat, 10.0, 0, 0), None);
    assert!(best_unit(&cat, 10.0, 0).is_none());
}

#[test]
fn proof12_sanitize_edge_glyphs_not_dropped() {
    use crate::calc::{sanitize, Calculator};
    // Unknown glyphs at the edges trimmed away, so pasted
    // `$5`, `5€` and `90°` silently evaluated as 5, 5, 90.
    for text in ["$5", "5€", "90°", "sin(90°)"] {
        let mut c = Calculator::new();
        c.set_expression(text);
        assert!(
            c.current_value().is_none(),
            "{text:?} sanitized to {:?} and evaluated",
            sanitize(text)
        );
    }
    // Whitespace padding still trims.
    assert_eq!(sanitize("  1+1  "), "1+1");
}

#[test]
fn proof12_format_number_negative_zero() {
    use crate::engine::format_number;
    // plain_number preserved -0 (proof11) but the display
    // formatter still dropped the sign.
    assert_eq!(format_number(-0.0), "-0");
    assert_eq!(format_number(0.0), "0");
}

#[test]
fn proof12_graph_tiny_roots_not_merged() {
    use crate::graph::find_roots;
    // Dedup tolerance had an absolute 1e-9 floor, merging
    // distinct roots a whole tiny range apart.
    let roots = find_roots("(x-1e-12)*(x-2e-12)", 0.0, 3e-12);
    assert_eq!(roots.len(), 2, "roots: {roots:?}");
    rel_close(roots[0], 1e-12, 1e-6, "root 1");
    rel_close(roots[1], 2e-12, 1e-6, "root 2");
}

#[test]
fn proof12_poly_tiny_roots_not_merged() {
    use crate::numeric::poly_real_roots;
    // (x-1e-12)(x-2e-12)(x-3) expanded; the absolute dedup
    // floor merged the two tiny roots into one.
    let coeffs = [-6e-24, 9e-12 + 2e-24, -(3.0 + 3e-12), 1.0];
    let roots = poly_real_roots(&coeffs).unwrap();
    assert_eq!(roots.len(), 3, "roots: {roots:?}");
    rel_close(roots[0], 1e-12, 1e-6, "root 1");
    rel_close(roots[1], 2e-12, 1e-6, "root 2");
    rel_close(roots[2], 3.0, 1e-9, "root 3");
}

// ---------------------------------------------------------------------
// leap10-15
// ---------------------------------------------------------------------

#[test]
fn proof12_balance_after_payments_tiny_rate() {
    use crate::leap10::balance_after_payments;
    // Monthly rate 1e-17: (1+r) rounds to 1, so the closed
    // form returned the full principal halfway through.
    let bal = balance_after_payments(1200.0, 1.2e-14, 1200, 600).unwrap();
    close(bal, 600.0, 1e-6, "tiny-rate balance");
}

#[test]
fn proof12_sqrt_best_approximation_exact_compare() {
    use crate::leap10::sqrt_best_approximation;
    // f64 error comparison stopped improving once the
    // quotient rounded exactly to sqrt(2) in f64.
    let (p, q) = sqrt_best_approximation(2, 1_000_000_000_000).unwrap();
    assert_eq!((p, q), (1_254_027_132_096, 886_731_088_897));
}

#[test]
fn proof12_weibull_quantile_subnormal_q() {
    use crate::leap11::weibull_quantile;
    // 1 - 5e-324 == 1, so the quantile read 0 instead of
    // q^(1/k) near the scale for huge shape.
    let v = weibull_quantile(1e6, 1.0, 5e-324).unwrap();
    close(v, 0.999_255_837_0, 1e-9, "weibull quantile");
}

#[test]
fn proof12_best_responses_tiny_scale() {
    use crate::leap11::{best_responses_col, best_responses_row};
    // Absolute tie floor made a zero payoff a best response
    // to a 1e-300 payoff.
    assert_eq!(
        best_responses_row(&[vec![1e-300], vec![0.0]], &[1.0]),
        Some(vec![0])
    );
    assert_eq!(
        best_responses_col(&[vec![0.0, 0.0]], &[vec![1e-300, 0.0]], &[1.0]),
        Some(vec![0])
    );
    // Genuine ties at any scale still all report.
    assert_eq!(
        best_responses_row(&[vec![1e-300], vec![1e-300]], &[1.0]),
        Some(vec![0, 1])
    );
}

#[test]
fn proof12_linear_code_dependent_rows() {
    use crate::leap11::linear_code_min_distance;
    // Dependent generator rows: kernel messages map to the
    // zero codeword, which is not the minimum distance.
    assert_eq!(linear_code_min_distance(&[0b101, 0b101]), Some(2));
    assert_eq!(linear_code_min_distance(&[0, 0]), None);
}

#[test]
fn proof12_csr_cg_tiny_rhs() {
    use crate::leap11::{csr_conjugate_gradient, CsrMatrix};
    // dot(b,b) underflowed to 0, falsely converging at x=0
    // with residual 0 for ||b|| = 1e-200 >> tol.
    let a = CsrMatrix::from_dense(&[vec![1.0]]).unwrap();
    let sol = csr_conjugate_gradient(&a, &[1e-200], 1e-300, 10).unwrap();
    rel_close(sol.x[0], 1e-200, 1e-12, "csr cg x");
}

#[test]
fn proof12_second_order_step_huge_zeta() {
    use crate::leap11::second_order_step;
    // zeta^2 overflowed although the slow pole gives an
    // ordinary step response.
    let v = second_order_step(1e200, 1.0, 1e200).unwrap();
    close(v, 1.0 - (-0.5f64).exp(), 1e-12, "second order step");
}

#[test]
fn proof12_courant_zero_speed_extreme_grid() {
    use crate::leap12::{advection_upwind, courant_number, Boundary};
    // Zero numerator through the scaled ratio overflowed to
    // inf at subnormal dx / huge dt.
    assert_eq!(courant_number(0.0, 5e-324, 1e308), Some(0.0));
    let out =
        advection_upwind(&[0.0, 1.0, 0.0], 0.0, 5e-324, 1e308, 1, Boundary::Periodic).unwrap();
    assert_eq!(out.values, vec![0.0, 1.0, 0.0]);
}

#[test]
fn proof12_discrete_l2_many_huge_tiny_dx() {
    use crate::leap12::discrete_l2_norm;
    // max_abs * sqrt(n) overflowed before sqrt(dx) could
    // bring the product back into range.
    let v = discrete_l2_norm(&vec![1e308; 4096], 1e-300).unwrap();
    rel_close(v, 6.4e159, 1e-12, "discrete l2");
}

#[test]
fn proof12_svd_forged_orthonormality() {
    use crate::leap13::svd;
    // Mutating u past orthonormality was still certified:
    // pseudoinverse returned the forged factor as truth.
    let mut forged = svd(&[vec![1.0, 0.0], vec![0.0, 1.0]]).unwrap();
    forged.u[0][0] = 100.0;
    assert_eq!(forged.pseudoinverse(0.0), None);
    let mut forged = svd(&[vec![1.0, 0.0], vec![0.0, 1.0]]).unwrap();
    forged.v[1][1] = 0.0;
    assert_eq!(forged.pseudoinverse(0.0), None);
}

#[test]
fn proof12_chain_means_cancellation() {
    use crate::leap15::chain_means;
    // Accumulating s/n in input order erased the 1/3 mean
    // between cancelling huge terms.
    let means = chain_means(&[vec![1.0], vec![1e308], vec![-1e308]]).unwrap();
    close(means[0], 1.0 / 3.0, 1e-15, "chain mean");
}

// ---------------------------------------------------------------------
// leap7-9 / applied / numeric
// ---------------------------------------------------------------------

#[test]
fn proof12_floyd_unrelated_huge_edge_masks_cycle() {
    use crate::leap8::{floyd_warshall, Edge};
    // Row scale included an unrelated 1e308 edge, so the
    // negative-cycle tolerance swamped a -1e-13 cycle.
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
        Edge {
            from: 0,
            to: 2,
            weight: 1e308,
        },
    ];
    assert_eq!(floyd_warshall(3, &edges), None);
}

#[test]
fn proof12_black_scholes_zero_vol_theta() {
    use crate::leap8::{black_scholes, OptionKind};
    // Deterministic branch hard-coded theta 0; the vol->0
    // limit for an in-the-money call is -r K e^{-rT}.
    let q = black_scholes(OptionKind::Call, 110.0, 100.0, 0.05, 0.0, 1.0).unwrap();
    close(q.theta, -4.756_147_122_503_57, 1e-12, "zero-vol theta");
    let q = black_scholes(OptionKind::Put, 90.0, 100.0, 0.05, 0.0, 1.0).unwrap();
    close(q.theta, 4.756_147_122_503_57, 1e-12, "zero-vol put theta");
}

#[test]
fn proof12_prim_mst_cancelling_total() {
    use crate::leap8::{prim_mst_weight, Edge};
    // Visitation-order accumulation overflowed before the
    // negative edge could cancel; Kruskal succeeds.
    let edges = [
        Edge {
            from: 0,
            to: 1,
            weight: 1e308,
        },
        Edge {
            from: 1,
            to: 2,
            weight: 1e308,
        },
        Edge {
            from: 2,
            to: 3,
            weight: -1e308,
        },
    ];
    rel_close(prim_mst_weight(4, &edges).unwrap(), 1e308, 1e-15, "prim");
}

#[test]
fn proof12_point_in_polygon_huge_triangle() {
    use crate::leap8::{point_in_polygon, Point, PointLocation};
    // Ray-crossing products overflowed to NaN at 1e308
    // coordinates, classifying the centre as outside.
    let tri = [
        Point {
            x: -1e308,
            y: -1e308,
        },
        Point {
            x: 1e308,
            y: -1e308,
        },
        Point { x: 0.0, y: 1e308 },
    ];
    assert_eq!(
        point_in_polygon(Point { x: 0.0, y: 0.0 }, &tri),
        Some(PointLocation::Inside)
    );
}

#[test]
fn proof12_dual_atan_huge() {
    use crate::leap7::Dual;
    // 1 + v^2 overflowed, zeroing a representable derivative.
    let y = Dual { v: 1e200, d: 1e308 }.atan().unwrap();
    rel_close(y.d, 1e-92, 1e-12, "dual atan derivative");
}

#[test]
fn proof12_fuzzy_subnormal_support() {
    use crate::leap7::{TrapezoidalFuzzy, TriangularFuzzy};
    // Halving subnormal endpoints flushed them to zero:
    // membership was 0/0 = NaN instead of 1/2.
    let tri = TriangularFuzzy::new(-5e-324, 5e-324, 5e-324).unwrap();
    close(tri.membership(0.0), 0.5, 0.0, "triangular membership");
    let trap = TrapezoidalFuzzy::new(-5e-324, 5e-324, 5e-324, 1e-323).unwrap();
    close(trap.membership(0.0), 0.5, 0.0, "trapezoidal membership");
}

#[test]
fn proof12_mutual_information_tiny_cell() {
    use crate::leap9::mutual_information_bits;
    // px*py underflowed to 0 for a 1e-200 cell, making the
    // log-ratio infinite and refusing a ~0-bit result.
    let joint: [&[f64]; 2] = [&[1e-200, 0.0], &[0.0, 1.0]];
    let mi = mutual_information_bits(&joint).unwrap();
    close(mi, 0.0, 1e-190, "mutual information");
}

#[test]
fn proof12_autocorrelation_extreme_scale() {
    use crate::applied::autocorrelation;
    // Squared deviations overflowed/underflowed although
    // autocorrelation is scale-invariant.
    close(
        autocorrelation(&[1e200, -1e200, 1e200, -1e200], 1).unwrap(),
        -0.75,
        1e-15,
        "autocorr huge",
    );
    close(
        autocorrelation(&[1e-200, -1e-200, 1e-200, -1e-200], 1).unwrap(),
        -0.75,
        1e-15,
        "autocorr tiny",
    );
}

#[test]
fn proof12_poly_near_tangential_simple_roots() {
    use crate::numeric::poly_real_roots;
    // (x^2 - 1e-12)(x - 10): the tangential heuristic used
    // a term scale floored at |x|=1, mistook the critical
    // point 0 for a root and deleted both simple roots.
    let roots = poly_real_roots(&[1e-11, -1e-12, -10.0, 1.0]).unwrap();
    assert_eq!(roots.len(), 3, "roots: {roots:?}");
    rel_close(roots[0], -1e-6, 1e-9, "root -1e-6");
    rel_close(roots[1], 1e-6, 1e-9, "root 1e-6");
    rel_close(roots[2], 10.0, 1e-12, "root 10");
}

// ---------------------------------------------------------------------
// leap16-23
// ---------------------------------------------------------------------

#[test]
fn proof12_escape_velocity_not_infinite() {
    use crate::leap20::escape_velocity;
    // Circular velocity finite, times sqrt(2) overflowed:
    // Some(inf) handed back as a speed.
    assert_eq!(escape_velocity(1.7e308, 1e-308), None);
}

#[test]
fn proof12_moore_hodgson_infinite_total() {
    use crate::leap19::moore_hodgson;
    // Running total stuck at inf after a drop, so the
    // zero-time job was also judged late.
    let jobs = [(1e308, 1e308), (1e308, 1e308), (0.0, 1e308)];
    let (on_time, late) = moore_hodgson(&jobs).unwrap();
    assert_eq!(on_time.len(), 2, "on_time: {on_time:?}");
    assert_eq!(late, 1);
}

#[test]
fn proof12_gmres_tiny_scale() {
    use crate::leap20::gmres;
    // Norm squared underflowed: x = 0 reported converged
    // with residual 0 for A = b = 1e-310 (solution x = 1).
    let res = gmres(&[vec![1e-310]], &[1e-310], &[0.0], 1, 1e-12, 10).unwrap();
    assert!(res.converged, "gmres: {res:?}");
    close(res.x[0], 1.0, 1e-12, "gmres x");
}

#[test]
fn proof12_gbm_ou_moments_extremes() {
    use crate::leap18::{gbm_mean_variance, ou_transition_moments};
    // x0^2 overflowed before exp(-700) could shrink it.
    let (mean, var) = gbm_mean_variance(-350.0, 1.0, 1e200, 1.0).unwrap();
    rel_close(mean, 9.929_590_396_265_16e47, 1e-12, "gbm mean");
    rel_close(var, 1.694_170_303_962_714_6e96, 1e-12, "gbm var");
    // exp(sigma^2 t) - 1 cancelled to zero for tiny sigma.
    let (_, var) = gbm_mean_variance(0.0, 1e-9, 1e9, 1.0).unwrap();
    rel_close(var, 1.0, 1e-12, "gbm tiny-sigma var");
    // OU: sigma^2 overflowed / 1 - decay^2 cancelled.
    let (_, var) = ou_transition_moments(1e200, 0.0, 1e200, 0.0, 1.0).unwrap();
    rel_close(var, 5e199, 1e-12, "ou huge var");
    let (_, var) = ou_transition_moments(1e-18, 0.0, 1e9, 0.0, 1.0).unwrap();
    rel_close(var, 1e18, 1e-12, "ou tiny-theta var");
}

#[test]
fn proof12_ear_clip_far_from_origin() {
    use crate::leap18::ear_clip_triangulation;
    use crate::leap8::Point;
    // Untranslated shoelace terms ~1e18 cancelled to zero
    // for a unit square at the coordinate cap.
    let sq = [
        Point {
            x: 999_999_999.0,
            y: 999_999_999.0,
        },
        Point {
            x: 1e9,
            y: 999_999_999.0,
        },
        Point { x: 1e9, y: 1e9 },
        Point {
            x: 999_999_999.0,
            y: 1e9,
        },
    ];
    let tris = ear_clip_triangulation(&sq).unwrap();
    assert_eq!(tris.len(), 2);
}

#[test]
fn proof12_bspline_curvature_huge() {
    use crate::leap16::BSpline;
    // Numerator and speed^3 both overflowed to NaN.
    let curve = BSpline::new(
        2,
        vec![0.0, 0.0, 0.0, 1.0, 1.0, 1.0],
        vec![(0.0, 0.0), (1e200, 0.0), (1e200, 1e200)],
    )
    .unwrap();
    rel_close(curve.curvature(0.0).unwrap(), 5e-201, 1e-12, "curvature");
}

#[test]
fn proof12_gp_kernel_periodic_identical() {
    use crate::leap16::{gp_kernel_value, GpKernel};
    // sin^2(0) / (1e-200)^2 was 0/0 = NaN at identical
    // points, where the kernel is the signal variance.
    let v = gp_kernel_value(
        GpKernel::Periodic { period: 1.0 },
        &[1e-200],
        1.0,
        &[0.0],
        &[0.0],
    )
    .unwrap();
    close(v, 1.0, 1e-15, "periodic kernel at identical points");
    // Squared-exponential: sf2 overflowed before exp(-500)
    // could shrink it.
    let v = gp_kernel_value(
        GpKernel::SquaredExponential,
        &[1.0],
        1e200,
        &[0.0],
        &[(1000.0f64).sqrt()],
    )
    .unwrap();
    rel_close(v, 7.124_576_406_741_285e182, 1e-12, "se kernel huge sd");
}

#[test]
fn proof12_tline_impedance_tiny() {
    use crate::leap23::tline_input_impedance_ohm;
    // Absolute denominator threshold refused Zin = ZL at
    // zero electrical length for tiny impedances.
    let zin = tline_input_impedance_ohm(1e-200, (1e-200, 0.0), 0.0).unwrap();
    rel_close(zin.0, 1e-200, 1e-12, "zin re");
    close(zin.1, 0.0, 1e-212, "zin im");
}
