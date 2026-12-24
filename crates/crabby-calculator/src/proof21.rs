//! Proof/depth round 21: hostile and false-ready inputs the
//! earlier rounds left behind (including the proof20 commit's
//! candidate list: BFGS alpha cap, barycentric/Newton
//! cancellation and node flushing, libm phase loss past the
//! special-function caps, solver equilibration). Every fix is
//! reproduced by a failing test here first. Expectations are
//! mpmath (50+ digit) values at the represented f64 inputs
//! unless noted.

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
// leap18 optimisers: absolute step caps/floors and raw-scale
// arithmetic. The Wolfe line search capped alpha at 1e8 (and
// Powell's bracket likewise), zoom/golden stopped at an
// absolute 1e-14/1e-12 width, the finite-difference step had
// an absolute 6e-6 floor, `dot` flushed disparate terms, and
// Levenberg-Marquardt formed J^T J / cost in raw f64 (overflow
// refusal at |J| ~ 1e200, false `converged` at |J| ~ 1e-200
// where J^T r underflowed to 0 at the start point).
// ---------------------------------------------------------------------

#[test]
fn proof21_bfgs_alpha_past_cap() {
    use crate::leap18::bfgs_minimize;
    // Gradient at 0 is -2e-8, so the minimising alpha along
    // -grad is 5e19: one iteration must reach x = 1e12.
    let r = bfgs_minimize(
        |x| Some(1e-20 * (x[0] - 1e12).powi(2)),
        |x| Some(vec![2e-20 * (x[0] - 1e12)]),
        &[0.0],
        10,
        1e-18,
    )
    .unwrap();
    rel_close(r.x[0], 1e12, 1e-9, "bfgs alpha cap x");
    assert!(r.converged, "{r:?}");
}

#[test]
fn proof21_lbfgs_alpha_past_cap() {
    use crate::leap18::lbfgs_minimize;
    let r = lbfgs_minimize(
        |x| Some(1e-20 * (x[0] - 1e12).powi(2)),
        |x| Some(vec![2e-20 * (x[0] - 1e12)]),
        &[0.0],
        5,
        10,
        1e-18,
    )
    .unwrap();
    rel_close(r.x[0], 1e12, 1e-9, "lbfgs alpha cap x");
    assert!(r.converged, "{r:?}");
}

#[test]
fn proof21_bfgs_alpha_huge() {
    use crate::leap18::bfgs_minimize;
    // Minimising alpha is 5e199; f itself is O(1) at x = 0.
    let r = bfgs_minimize(
        |x| Some(1e-200 * (x[0] - 1e100).powi(2)),
        |x| Some(vec![2e-200 * (x[0] - 1e100)]),
        &[0.0],
        10,
        1e-210,
    )
    .unwrap();
    rel_close(r.x[0], 1e100, 1e-9, "bfgs huge alpha x");
    assert!(r.converged, "{r:?}");
}

#[test]
fn proof21_bfgs_tiny_alpha_zoom() {
    use crate::leap18::bfgs_minimize;
    // Minimising alpha is 5e-33; zoom's absolute 1e-14 width
    // floor stopped ~19 orders of magnitude early and the
    // line search refused a perfectly ordinary quadratic.
    let r = bfgs_minimize(
        |x| Some(1e32 * (x[0] - 1e-16).powi(2)),
        |x| Some(vec![2e32 * (x[0] - 1e-16)]),
        &[0.0],
        50,
        1e10,
    )
    .unwrap();
    close(r.x[0], 1e-16, 1e-21, "bfgs tiny alpha x");
    assert!(r.converged, "{r:?}");
}

#[test]
fn proof21_lbfgs_tiny_alpha_zoom() {
    use crate::leap18::lbfgs_minimize;
    let r = lbfgs_minimize(
        |x| Some(1e32 * (x[0] - 1e-16).powi(2)),
        |x| Some(vec![2e32 * (x[0] - 1e-16)]),
        &[0.0],
        5,
        5,
        1e10,
    )
    .unwrap();
    close(r.x[0], 1e-16, 1e-21, "lbfgs tiny alpha x");
    assert!(r.converged, "{r:?}");
}

#[test]
fn proof21_bfgs_disparate_gradient_dot() {
    use crate::leap18::bfgs_minimize;
    // grad = [1e200, 1e-200] at x0: dot(grad, -grad) overflowed
    // to -inf and the line search refused, although the
    // minimiser is the origin and every value is representable.
    let r = bfgs_minimize(
        |x| Some(0.5 * (1e200 * x[0].powi(2) + 1e-200 * x[1].powi(2))),
        |x| Some(vec![1e200 * x[0], 1e-200 * x[1]]),
        &[1.0, 1.0],
        50,
        1e-210,
    )
    .unwrap();
    assert!(r.converged, "{r:?}");
    close(r.x[0], 0.0, 1e-12, "bfgs disparate x0");
    close(r.x[1], 0.0, 1e-9, "bfgs disparate x1");
}

#[test]
fn proof21_finite_difference_gradient_tiny_scale() {
    use crate::leap18::finite_difference_gradient;
    // f = 1e18 (x - 2e-9)^4 at x = 1e-9: true gradient -4e-9.
    // The absolute h = 6e-6 floor probed 6000x past the
    // feature scale and read ~-0.14 instead.
    let g = finite_difference_gradient(&|x| Some(1e18 * (x[0] - 2e-9).powi(4)), &[1e-9]).unwrap();
    rel_close(g[0], -4e-9, 1e-6, "fd gradient tiny scale");
}

#[test]
fn proof21_finite_difference_gradient_tiny_x_ordinary_f() {
    use crate::leap18::finite_difference_gradient;
    // Guard: exp at x = 1e-12 still needs a step whose f
    // difference clears f64 rounding of O(1) values.
    let g = finite_difference_gradient(&|x| Some(x[0].exp()), &[1e-12]).unwrap();
    rel_close(g[0], 1.0, 1e-9, "fd gradient exp tiny x");
}

#[test]
fn proof21_powell_bracket_past_cap() {
    use crate::leap18::powell_minimize;
    let r = powell_minimize(|x| Some((x[0] - 1e12).powi(2)), &[0.0], 50, 1e6).unwrap();
    rel_close(r.x[0], 1e12, 1e-9, "powell huge x");
}

#[test]
fn proof21_powell_tiny_scale() {
    use crate::leap18::powell_minimize;
    // Golden section stopped at absolute width 1e-12, three
    // orders above the minimiser's own magnitude.
    let r = powell_minimize(|x| Some((x[0] - 1e-9).powi(2)), &[0.0], 50, 1e-20).unwrap();
    close(r.x[0], 1e-9, 1e-15, "powell tiny x");
    assert!(r.converged, "{r:?}");
}

#[test]
fn proof21_powell_domain_limited() {
    use crate::leap18::powell_minimize;
    // Objective defined only on [-1e-6, 1e-6]; the fixed first
    // probe at alpha = 1 was outside and refused everything.
    let r = powell_minimize(
        |x| {
            if x[0].abs() <= 1e-6 {
                Some((x[0] - 5e-7).powi(2))
            } else {
                None
            }
        },
        &[0.0],
        50,
        1e-18,
    )
    .unwrap();
    close(r.x[0], 5e-7, 1e-12, "powell domain x");
}

#[test]
fn proof21_lm_tiny_jacobian_not_false_converged() {
    use crate::leap18::levenberg_marquardt;
    // J^T J = 1e-320 (subnormal) and the absolute 1e-12
    // damping floor swamped it: steps of ~1e-305, no
    // acceptance, x stuck at 0 although tol (the smallest
    // subnormal) is below the true gradient 3e-320.
    let r = levenberg_marquardt(
        |x| Some(vec![1e-160 * (x[0] - 3.0)]),
        |_| Some(vec![vec![1e-160]]),
        &[0.0],
        50,
        f64::from_bits(1),
    )
    .unwrap();
    close(r.x[0], 3.0, 1e-3, "lm tiny jac x");
    assert!(r.converged, "{r:?}");
}

#[test]
fn proof21_lm_huge_jacobian() {
    use crate::leap18::levenberg_marquardt;
    // Cost 0.5 * (3e200)^2 overflowed and refused outright.
    let r = levenberg_marquardt(
        |x| Some(vec![1e200 * (x[0] - 3.0)]),
        |_| Some(vec![vec![1e200]]),
        &[0.0],
        50,
        1e190,
    )
    .unwrap();
    close(r.x[0], 3.0, 1e-12, "lm huge jac x");
    assert!(r.converged, "{r:?}");
}

#[test]
fn proof21_lm_disparate_columns() {
    use crate::leap18::levenberg_marquardt;
    // Parameters at wildly different Jacobian scales; the
    // absolute 1e-12 damping floor swamped the 1e-300 column.
    let r = levenberg_marquardt(
        |x| Some(vec![1e150 * (x[0] - 1.0), 1e-150 * (x[1] - 2.0)]),
        |_| Some(vec![vec![1e150, 0.0], vec![0.0, 1e-150]]),
        &[0.0, 0.0],
        50,
        1e-160,
    )
    .unwrap();
    close(r.x[0], 1.0, 1e-12, "lm disparate x0");
    close(r.x[1], 2.0, 1e-12, "lm disparate x1");
    assert!(r.converged, "{r:?}");
}

// ---------------------------------------------------------------------
// numeric interpolation: node flushing and cancellation.
// Newton scaled nodes by the largest magnitude, flushing a
// 5e-324 (or 1e-300 beside 1e300) node to a duplicate 0 and
// refusing; barycentric's f64 path (term spread <= 1024
// binades) cancelled ~500 bits in the denominator and read
// 1.0 / 0.0 for 0.25 / 0.75; barycentric_weights silently
// flushed a weight to exactly 0; CubicSpline's power-of-two
// node scaling flushed the middle node of
// [0, 1e-300, 1e300] onto 0.
// ---------------------------------------------------------------------

#[test]
fn proof21_newton_tiny_node() {
    use crate::numeric::interpolate_newton;
    let eps = f64::from_bits(1);
    let v = interpolate_newton(&[0.0, eps, 1.0], &[0.0, eps * eps, 1.0], 0.5).unwrap();
    close(v, 0.25, 1e-15, "newton tiny node");
}

#[test]
fn proof21_newton_disparate_nodes_linear() {
    use crate::numeric::interpolate_newton;
    let v = interpolate_newton(&[0.0, 1e-300, 1e300], &[0.0, 1e-300, 1e300], 1e150).unwrap();
    rel_close(v, 1e150, 1e-12, "newton disparate linear");
}

#[test]
fn proof21_newton_coefficients_tiny_node() {
    use crate::numeric::newton_coefficients;
    let eps = f64::from_bits(1);
    let c = newton_coefficients(&[0.0, eps, 1.0], &[0.0, eps * eps, 1.0]).unwrap();
    close(c[0], 0.0, 0.0, "newton coef0");
    // ys[1] = eps^2 underflows to 0 in f64, so the represented
    // coefficient is exactly 0.
    close(c[1], 0.0, 0.0, "newton coef1");
    close(c[2], 1.0, 1e-15, "newton coef2");
}

#[test]
fn proof21_newton_coefficients_disparate() {
    use crate::numeric::newton_coefficients;
    let c = newton_coefficients(&[0.0, 1e-300, 1e300], &[0.0, 1e-300, 1e300]).unwrap();
    close(c[0], 0.0, 0.0, "newton disparate coef0");
    close(c[1], 1.0, 1e-15, "newton disparate coef1");
    close(c[2], 0.0, 1e-290, "newton disparate coef2");
}

#[test]
fn proof21_barycentric_cancellation_below_spread_gate() {
    use crate::numeric::interpolate_barycentric;
    // Term spread ~501 binades, inside the old f64 gate, but
    // the denominator cancels those 501 bits: read 1.0.
    let eps = 2f64.powi(-500);
    let v = interpolate_barycentric(&[0.0, eps, 1.0], &[0.0, 0.0, 1.0], 0.5).unwrap();
    close(v, 0.25, 1e-15, "barycentric cancellation 0.25");
    // Numerator cancels instead: read 0.0 for 0.75.
    let v = interpolate_barycentric(&[0.0, eps, 1.0], &[1.0, 1.0, 0.0], 0.5).unwrap();
    close(v, 0.75, 1e-15, "barycentric cancellation 0.75");
}

#[test]
fn proof21_barycentric_weights_no_silent_flush() {
    use crate::numeric::barycentric_weights;
    // The third weight is ~2^-1075 of the largest: it flushed
    // to exactly 0.0, silently dropping the node for any
    // caller using the weights. Refuse instead.
    let eps = f64::from_bits(1);
    assert!(barycentric_weights(&[0.0, eps, 1.0]).is_none());
}

#[test]
fn proof21_spline_disparate_nodes() {
    use crate::numeric::CubicSpline;
    // Natural spline through (0,0), (1e-300,0), (1e300,1):
    // M1 = 3e-600, S(5e299) = 0.3125, S' = 1.125e-300,
    // integral = 3.75e299 (mpmath). Node scaling flushed
    // the middle node onto 0 and refused / NaN'd.
    let s = CubicSpline::new(&[0.0, 1e-300, 1e300], &[0.0, 0.0, 1.0]).unwrap();
    close(
        s.eval(5e299).unwrap(),
        0.3125,
        1e-15,
        "spline disparate eval",
    );
    rel_close(
        s.derivative(5e299).unwrap(),
        1.125e-300,
        1e-12,
        "spline disparate deriv",
    );
    rel_close(
        s.integral(0.0, 1e300).unwrap(),
        3.75e299,
        1e-12,
        "spline disparate integral",
    );
}

// ---------------------------------------------------------------------
// leap11 linear algebra: scaled_dot divided each side by its
// max, flushing disparate terms ([1e308, 1e-308] . [1e-308,
// 1e308] read 0, not 2), which poisoned matvec/residual/CG;
// CG had no equilibration, so diag(1e308, 1e-308) refused
// although x = [1, 1]; Rayleigh quotient formed x^T x raw.
// ---------------------------------------------------------------------

#[test]
fn proof21_residual_norm_disparate_terms() {
    use crate::leap11::residual_norm;
    let r = residual_norm(&[vec![1e308, 1e-308]], &[1e-308, 1e308], &[0.0]).unwrap();
    close(r, 2.0, 1e-15, "residual disparate");
}

#[test]
fn proof21_rayleigh_disparate() {
    use crate::leap11::rayleigh_quotient;
    let q = rayleigh_quotient(&[vec![1e-200, 0.0], vec![0.0, 1e200]], &[1e200, 1e-200]).unwrap();
    rel_close(q, 1e-200, 1e-12, "rayleigh disparate");
}

#[test]
fn proof21_cg_diagonal_disparate() {
    use crate::leap11::conjugate_gradient_solve;
    let s = conjugate_gradient_solve(
        &[vec![1e308, 0.0], vec![0.0, 1e-308]],
        &[1e308, 1e-308],
        1e-320,
        50,
    )
    .unwrap();
    close(s.x[0], 1.0, 1e-12, "cg diag x0");
    close(s.x[1], 1.0, 1e-12, "cg diag x1");
}

#[test]
fn proof21_cg_offdiagonal_disparate() {
    use crate::leap11::conjugate_gradient_solve;
    // A = [[2e200, 1], [1, 2e-200]], b = [2e200, 1]: the
    // represented system has exact solution x = [1, 0]
    // (A*[1,1] would need b = [2e200, 1 + 2e-200]).
    let s = conjugate_gradient_solve(
        &[vec![2e200, 1.0], vec![1.0, 2e-200]],
        &[2e200, 1.0],
        1e-180,
        50,
    )
    .unwrap();
    close(s.x[0], 1.0, 1e-12, "cg offdiag x0");
    close(s.x[1], 0.0, 1e-12, "cg offdiag x1");
}

// ---------------------------------------------------------------------
// leap19 special functions past their caps: spherical Bessel
// refused |x| > 1e4 although upward recurrence is stable
// there (n <= 128 << x) and j0(1e308) is a representable
// subnormal; Fresnel refused |x| > 20 although the tail is
// a short asymptotic series whose phase pi x^2 / 2 needs
// BigFloat reduction at large x (f64 phase spacing at
// x = 1e6 is ~2e-4 rad, swamping the 3e-7 tail).
// ---------------------------------------------------------------------

#[test]
fn proof21_spherical_bessel_j_past_cap() {
    use crate::leap19::spherical_bessel_j;
    rel_close(
        spherical_bessel_j(2, 100_000.0).unwrap(),
        -3.571_881_713_706_872_4e-7,
        1e-12,
        "j2(1e5)",
    );
    rel_close(
        spherical_bessel_j(5, 1e6).unwrap(),
        -9.367_573_773_373_732e-7,
        1e-12,
        "j5(1e6)",
    );
    rel_close(
        spherical_bessel_j(3, 12_345.678).unwrap(),
        5.754_738_398_090_288e-5,
        1e-12,
        "j3(12345.678)",
    );
    rel_close(
        spherical_bessel_j(128, 100_000.0).unwrap(),
        -4.678_652_802_368_802e-7,
        1e-9,
        "j128(1e5)",
    );
}

#[test]
fn proof21_spherical_bessel_j_huge_x() {
    use crate::leap19::spherical_bessel_j;
    // Subnormal results, not refusals (mpmath).
    rel_close(
        spherical_bessel_j(0, 1e308).unwrap(),
        -7.770_365_078_051_308e-309,
        1e-6,
        "j0(1e308)",
    );
    rel_close(
        spherical_bessel_j(1, 1e308).unwrap(),
        -6.294_555_310_250_335e-309,
        1e-6,
        "j1(1e308)",
    );
}

#[test]
fn proof21_spherical_bessel_y_past_cap() {
    use crate::leap19::spherical_bessel_y;
    rel_close(
        spherical_bessel_y(5, 1e6).unwrap(),
        3.499_794_508_526_310_6e-7,
        1e-12,
        "y5(1e6)",
    );
    rel_close(
        spherical_bessel_y(2, 99_999.0).unwrap(),
        -5.099_062_790_342_263e-6,
        1e-12,
        "y2(99999)",
    );
    rel_close(
        spherical_bessel_y(128, 100_000.0).unwrap(),
        9.989_053_240_405_274e-6,
        1e-9,
        "y128(1e5)",
    );
    rel_close(
        spherical_bessel_y(0, 1e308).unwrap(),
        -6.294_555_310_250_335e-309,
        1e-6,
        "y0(1e308)",
    );
}

#[test]
fn proof21_fresnel_past_cap() {
    use crate::leap19::{fresnel_c, fresnel_s};
    close(
        fresnel_c(21.0).unwrap(),
        0.515_157_589_937_680_5,
        1e-13,
        "C(21)",
    );
    close(
        fresnel_s(21.0).unwrap(),
        0.499_989_059_454_500_6,
        1e-13,
        "S(21)",
    );
    close(
        fresnel_c(30.0).unwrap(),
        0.499_996_247_370_609_9,
        1e-13,
        "C(30)",
    );
    close(
        fresnel_s(30.0).unwrap(),
        0.489_389_674_442_193_8,
        1e-13,
        "S(30)",
    );
    close(
        fresnel_c(100.0).unwrap(),
        0.499_999_898_678_817_9,
        1e-13,
        "C(100)",
    );
    close(
        fresnel_s(100.0).unwrap(),
        0.496_816_901_147_837_6,
        1e-13,
        "S(100)",
    );
    close(
        fresnel_c(-100.0).unwrap(),
        -0.499_999_898_678_817_9,
        1e-13,
        "C(-100)",
    );
}

#[test]
fn proof21_fresnel_huge_x_phase() {
    use crate::leap19::{fresnel_c, fresnel_s};
    // Tail ~3e-7 at x = 1e6, ~3e-9 at 1e8: the f64 phase
    // pi x^2 / 2 cannot carry it; BigFloat reduction must.
    close(
        fresnel_s(1e6).unwrap(),
        0.499_999_681_690_113_8,
        1e-13,
        "S(1e6)",
    );
    close(fresnel_c(1e6).unwrap(), 0.5, 1e-13, "C(1e6)");
    close(
        fresnel_s(1e8).unwrap(),
        0.499_999_996_816_901_1,
        1e-13,
        "S(1e8)",
    );
    close(fresnel_s(1e100).unwrap(), 0.5, 1e-13, "S(1e100)");
    close(fresnel_c(1e308).unwrap(), 0.5, 1e-13, "C(1e308)");
}

// Supplement guards for the same flushing pattern in the
// sibling implementations fixed alongside (PCHIP, CSR CG):
// added with the fixes, not part of the seeded count.
#[test]
fn proof21_pchip_disparate_nodes_guard() {
    use crate::leap23::Pchip;
    let p = Pchip::new(&[0.0, 1e-300, 1e300], &[0.0, 0.0, 1.0]).unwrap();
    close(p.eval(5e299).unwrap(), 0.25, 1e-15, "pchip disparate eval");
}

#[test]
fn proof21_csr_cg_disparate_guard() {
    use crate::leap11::{csr_conjugate_gradient, CsrMatrix};
    let a = CsrMatrix::new(2, 2, vec![0, 1, 2], vec![0, 1], vec![1e308, 1e-308]).unwrap();
    let s = csr_conjugate_gradient(&a, &[1e308, 1e-308], 1e-320, 50).unwrap();
    close(s.x[0], 1.0, 1e-12, "csr cg x0");
    close(s.x[1], 1.0, 1e-12, "csr cg x1");
}
