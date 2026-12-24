//! Proof/depth round 22: hostile and false-ready inputs the
//! earlier rounds left behind (including the proof21 commit's
//! candidate list: Airy asymptotics past |x| = 12, solve_dense
//! column equilibration, BiCGSTAB tol semantics under row
//! scaling, BFGS moderate-scale cancellation; GMM/GP/MDP
//! carried candidates partially: GMM false convergence, MDP
//! entry cap and stopping certificates). Every fix is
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
// leap19 Airy: the double-double series loses Ai/Ai' well
// inside the |x| <= 12 cap (terms peak ~1e10 against
// Ai(12) ~ 1.4e-13, a 1e23 cancellation DD cannot cover),
// and everything past the cap refused although Ai/Bi are
// ordinary (positive side) or O(1)-oscillatory (negative
// side, where the phase zeta = (2/3)|x|^(3/2) needs
// BigFloat reduction, as Fresnel did in proof21).
// ---------------------------------------------------------------------

#[test]
fn proof22_airy_ai_at_cap_edge() {
    use crate::leap19::{airy_ai, airy_ai_prime};
    rel_close(
        airy_ai(12.0).unwrap(),
        1.393_184_688_875_360_8e-13,
        1e-12,
        "Ai(12)",
    );
    rel_close(
        airy_ai_prime(12.0).unwrap(),
        -4.854_736_554_985_308e-13,
        1e-12,
        "Ai'(12)",
    );
}

#[test]
fn proof22_airy_positive_past_cap() {
    use crate::leap19::{airy_ai, airy_ai_prime, airy_bi, airy_bi_prime};
    rel_close(
        airy_ai(13.0).unwrap(),
        3.981_776_078_833_335e-15,
        1e-12,
        "Ai(13)",
    );
    rel_close(
        airy_ai_prime(13.0).unwrap(),
        -1.443_208_057_397_262_6e-14,
        1e-12,
        "Ai'(13)",
    );
    rel_close(
        airy_bi(13.0).unwrap(),
        1.108_670_671_905_940_5e13,
        1e-12,
        "Bi(13)",
    );
    rel_close(
        airy_bi_prime(13.0).unwrap(),
        3.975_754_496_990_834_5e13,
        1e-12,
        "Bi'(13)",
    );
    rel_close(
        airy_ai(100.0).unwrap(),
        2.634_482_152_088_184_5e-291,
        1e-12,
        "Ai(100)",
    );
    rel_close(
        airy_bi(100.0).unwrap(),
        6.041_223_996_670_201e288,
        1e-12,
        "Bi(100)",
    );
    // Subnormal Ai, still-representable Bi near the overflow edge.
    rel_close(
        airy_ai(104.0).unwrap(),
        7.448_752_158_292_226e-309,
        1e-9,
        "Ai(104)",
    );
    rel_close(
        airy_bi(104.0).unwrap(),
        2.095_173_527_033_602e306,
        1e-12,
        "Bi(104)",
    );
    // Far past: Ai underflows to signed zero, Bi overflows -> refuse.
    assert_eq!(airy_ai(200.0), Some(0.0));
    assert_eq!(airy_ai_prime(200.0), Some(-0.0));
    assert!(airy_bi(200.0).is_none());
    assert!(airy_bi_prime(200.0).is_none());
    assert_eq!(airy_ai(1e308), Some(0.0));
    assert!(airy_bi(1e308).is_none());
}

#[test]
fn proof22_airy_negative_past_cap() {
    use crate::leap19::{airy_ai, airy_ai_prime, airy_bi, airy_bi_prime};
    rel_close(
        airy_ai(-13.0).unwrap(),
        0.171_510_439_370_537_04,
        1e-13,
        "Ai(-13)",
    );
    rel_close(
        airy_ai_prime(-13.0).unwrap(),
        -0.871_519_677_879_953_4,
        1e-13,
        "Ai'(-13)",
    );
    rel_close(
        airy_bi(-13.0).unwrap(),
        0.242_613_229_092_627_2,
        1e-13,
        "Bi(-13)",
    );
    rel_close(
        airy_bi_prime(-13.0).unwrap(),
        0.623_097_248_819_287_7,
        1e-13,
        "Bi'(-13)",
    );
    rel_close(
        airy_ai(-100.0).unwrap(),
        0.176_753_393_239_552_88,
        1e-13,
        "Ai(-100)",
    );
    rel_close(
        airy_bi_prime(-100.0).unwrap(),
        1.767_594_893_234_060_9,
        1e-13,
        "Bi'(-100)",
    );
}

#[test]
fn proof22_airy_negative_huge_phase() {
    use crate::leap19::{airy_ai, airy_ai_prime, airy_bi, airy_bi_prime};
    // f64 phase spacing at |x| = 1e6 is ~1.2e-7 rad against
    // O(1..17) amplitudes: only BigFloat zeta reduction works.
    rel_close(
        airy_ai(-1e6).unwrap(),
        -0.002_191_261_141_343_057_4,
        1e-12,
        "Ai(-1e6)",
    );
    rel_close(
        airy_ai_prime(-1e6).unwrap(),
        17.706_164_485_139_947,
        1e-12,
        "Ai'(-1e6)",
    );
    rel_close(
        airy_bi(-1e6).unwrap(),
        -0.017_706_164_485_687_763,
        1e-12,
        "Bi(-1e6)",
    );
    rel_close(
        airy_bi_prime(-1e6).unwrap(),
        -2.191_261_145_769_598_5,
        1e-12,
        "Bi'(-1e6)",
    );
    // Derivative amplitude grows only as |x|^(1/4): even
    // x = -1e308 is representable (phase needs ~1700 bits).
    rel_close(
        airy_ai(-1e308).unwrap(),
        5.538_960_160_131_486e-78,
        1e-12,
        "Ai(-1e308)",
    );
    rel_close(
        airy_ai_prime(-1e308).unwrap(),
        1.072_804_251_881_606_3e76,
        1e-12,
        "Ai'(-1e308)",
    );
    rel_close(
        airy_bi(-1e308).unwrap(),
        -1.072_804_251_881_606_3e-78,
        1e-12,
        "Bi(-1e308)",
    );
    rel_close(
        airy_bi_prime(-1e308).unwrap(),
        5.538_960_160_131_486e76,
        1e-12,
        "Bi'(-1e308)",
    );
}

// ---------------------------------------------------------------------
// leap19 caps that refuse ordinary values: Si/Ci/Dawson
// |x| <= 1e4, E1 x <= 700, Hurwitz s <= 200 / a <= 1e6, eta
// s <= 200. The uncapped formulas are already accurate there
// (libm reduces the Si/Ci phase, which is x itself); Dawson's
// 1/(2a) flushes at a = 1e308 (2a = inf) where 0.5/a is the
// subnormal answer, and Hurwitz Bernoulli terms overflow to
// inf * 0 = NaN at huge s unless underflowed terms are
// skipped before multiplying.
// ---------------------------------------------------------------------

#[test]
fn proof22_si_ci_dawson_past_cap() {
    use crate::leap19::{cosine_integral, dawson_integral, sine_integral};
    close(
        sine_integral(10001.0).unwrap(),
        1.570_822_062_493_220_8,
        1e-15,
        "Si(10001)",
    );
    rel_close(
        cosine_integral(10001.0).unwrap(),
        -9.662_129_077_923_504e-5,
        1e-12,
        "Ci(10001)",
    );
    rel_close(
        dawson_integral(10001.0).unwrap(),
        4.999_500_074_987_502e-5,
        1e-12,
        "Dawson(10001)",
    );
    assert_eq!(
        sine_integral(1e308),
        Some(std::f64::consts::FRAC_PI_2),
        "Si(1e308)"
    );
    rel_close(
        dawson_integral(1e308).unwrap(),
        5e-309,
        1e-9,
        "Dawson(1e308) subnormal",
    );
    assert!(cosine_integral(1e308).is_some());
}

#[test]
fn proof22_expint_e1_past_cap() {
    use crate::leap19::expint_e1;
    rel_close(
        expint_e1(701.0).unwrap(),
        5.166_922_559_098_612e-308,
        1e-12,
        "E1(701)",
    );
    rel_close(
        expint_e1(720.0).unwrap(),
        2.818_633_427_155_116_8e-316,
        1e-9,
        "E1(720)",
    );
    assert_eq!(expint_e1(1000.0), Some(0.0));
    assert_eq!(expint_e1(1e308), Some(0.0));
}

#[test]
fn proof22_hurwitz_eta_past_caps() {
    use crate::leap19::{dirichlet_eta, hurwitz_zeta};
    close(hurwitz_zeta(201.0, 1.0).unwrap(), 1.0, 1e-15, "zeta(201,1)");
    rel_close(
        hurwitz_zeta(1000.0, 0.5).unwrap(),
        1.071_508_607_186_267_3e301,
        1e-12,
        "zeta(1000,0.5)",
    );
    rel_close(
        hurwitz_zeta(2.0, 1e7).unwrap(),
        1.000_000_050_000_001_7e-7,
        1e-12,
        "zeta(2,1e7)",
    );
    rel_close(
        hurwitz_zeta(1.5, 1e308).unwrap(),
        2e-154,
        1e-12,
        "zeta(1.5,1e308)",
    );
    // Bernoulli rising product overflows at s = 1e308; the
    // terms themselves underflow to 0 and must not NaN.
    assert_eq!(hurwitz_zeta(1e308, 1.0), Some(1.0));
    assert_eq!(hurwitz_zeta(1e308, 2.0), Some(0.0));
    close(dirichlet_eta(201.0).unwrap(), 1.0, 1e-15, "eta(201)");
    assert_eq!(dirichlet_eta(1e308), Some(1.0));
}

// ---------------------------------------------------------------------
// leap19 switch-point accuracy: Dawson's series at its
// a = 3 switch is 1.6e-13 off (quadrature just above 3 is
// exact, so the function jumps); Si/Ci asymptotic at a = 30
// is ~5e-13 off. Fresnel C flushes subnormal x to 0 (panel
// width h = a/16 underflows) although C(x) = x there.
// ---------------------------------------------------------------------

#[test]
fn proof22_dawson_switch_accuracy() {
    use crate::leap19::dawson_integral;
    rel_close(
        dawson_integral(3.0).unwrap(),
        0.178_271_030_610_558_3,
        1e-14,
        "Dawson(3)",
    );
}

#[test]
fn proof22_si_ci_switch_accuracy() {
    use crate::leap19::{cosine_integral, sine_integral};
    close(
        sine_integral(30.0).unwrap(),
        1.566_756_540_030_351_1,
        1e-15,
        "Si(30)",
    );
    close(
        cosine_integral(30.0).unwrap(),
        -0.033_032_417_282_071_144,
        1e-15,
        "Ci(30)",
    );
}

#[test]
fn proof22_fresnel_subnormal() {
    use crate::leap19::{fresnel_c, fresnel_s};
    assert_eq!(fresnel_c(5e-324), Some(5e-324));
    assert_eq!(fresnel_c(-5e-324), Some(-5e-324));
    rel_close(fresnel_c(1e-320).unwrap(), 1e-320, 1e-12, "C(1e-320)");
    rel_close(fresnel_c(1e-310).unwrap(), 1e-310, 1e-12, "C(1e-310)");
    assert_eq!(fresnel_s(5e-324), Some(0.0));
}

// ---------------------------------------------------------------------
// leap19 elliptic F at m = 1: represented pi/2 is below true
// pi/2, so F(pi/2, 1) = atanh(sin(pi/2)) is a finite 38.025,
// not a divergence; the |phi| >= pi/2 guard refused it (and
// atanh(sin phi) itself cancels as phi -> pi/2).
// ---------------------------------------------------------------------

#[test]
fn proof22_elliptic_f_m1_at_pi_over_2() {
    use crate::leap19::elliptic_f;
    let half_pi = std::f64::consts::FRAC_PI_2;
    close(
        elliptic_f(half_pi, 1.0).unwrap(),
        38.025_003_373_828_868,
        1e-12,
        "F(pi/2,1)",
    );
    close(
        elliptic_f(-half_pi, 1.0).unwrap(),
        -38.025_003_373_828_868,
        1e-12,
        "F(-pi/2,1)",
    );
    // One ulp above represented pi/2 genuinely diverges.
    let above = f64::from_bits(half_pi.to_bits() + 1);
    assert!(elliptic_f(above, 1.0).is_none());
}

// ---------------------------------------------------------------------
// leap17 GMM: the EM convergence test used the signed
// log-likelihood gain, so a material *decrease* (regularised
// near-singular covariances are non-monotonic) declared
// convergence at a worse model than the previous iterate.
// ---------------------------------------------------------------------

#[test]
fn proof22_gmm_no_converge_on_ll_decrease() {
    use crate::leap17::{gaussian_mixture_em, GmmCovariance};
    let data = vec![
        vec![5.0, 6.5, 8.0],
        vec![-5.0, -6.5, -8.0],
        vec![0.0, 0.0, 0.0],
    ];
    let r = gaussian_mixture_em(&data, 2, GmmCovariance::Full, 500, 1e-14, 1e-14, 1).unwrap();
    assert!(r.converged, "{r:?}");
    assert!(
        r.log_likelihood > 97.0,
        "stopped at LL {} (history {:?})",
        r.log_likelihood,
        r.log_likelihood_history
    );
    let best = r
        .log_likelihood_history
        .iter()
        .fold(f64::NEG_INFINITY, |a, &x| a.max(x));
    assert!(
        r.log_likelihood >= best - 1e-6,
        "returned LL {} below best seen {best}",
        r.log_likelihood
    );
}

// ---------------------------------------------------------------------
// leap17 MDP: the 1e100 entry cap on rewards/values refused
// representable value functions; policy iteration's switch
// threshold 1e-12 * q_scale kept a worse action whose Q-gap
// (5e-7, thousands of ulps) is amplified by 1/(1-gamma);
// value iteration reported residual 0.0 / converged at an
// f64 fixed point whose exact Bellman residual is ~1e83.
// ---------------------------------------------------------------------

fn mdp_one_state(rewards: Vec<f64>, discount: f64) -> crate::leap17::Mdp {
    let actions = rewards.len();
    crate::leap17::Mdp {
        num_states: 1,
        num_actions: actions,
        transitions: vec![vec![vec![1.0]; actions]],
        rewards: vec![rewards],
        discount,
    }
}

#[test]
fn proof22_mdp_large_rewards() {
    use crate::leap17::{mdp_policy_evaluation, mdp_value_iteration};
    let mdp = mdp_one_state(vec![1e200], 0.5);
    rel_close(
        mdp_policy_evaluation(&mdp, &[0]).unwrap()[0],
        2e200,
        1e-12,
        "PE V=2e200",
    );
    let vi = mdp_value_iteration(&mdp, 1e185, 100).unwrap();
    rel_close(vi.values[0], 2e200, 1e-12, "VI V=2e200");
    assert!(vi.converged, "{vi:?}");
}

#[test]
fn proof22_mdp_cap_boundary_vi_and_horizon() {
    use crate::leap17::{mdp_finite_horizon, mdp_value_iteration};
    let mdp = mdp_one_state(vec![1e100], 0.5);
    let vi = mdp_value_iteration(&mdp, 1.0, 200).unwrap();
    rel_close(vi.values[0], 2e100, 1e-12, "VI V=2e100");
    let fh = mdp_finite_horizon(&mdp, 2, &[0.0]).unwrap();
    rel_close(fh.stage_values[0][0], 1.5e100, 1e-12, "FH stage0");
    rel_close(fh.stage_values[1][0], 1e100, 1e-12, "FH stage1");
}

#[test]
fn proof22_mdp_policy_iteration_threshold() {
    use crate::leap17::mdp_policy_iteration;
    let mdp = mdp_one_state(vec![1.0, 1.000_000_5], 1.0 - 1e-6);
    let r = mdp_policy_iteration(&mdp, 100).unwrap();
    assert_eq!(r.policy, vec![1], "{r:?}");
    rel_close(r.values[0], 1_000_000.499_971_24, 1e-9, "PI optimal V");
    assert!(r.converged, "{r:?}");
}

#[test]
fn proof22_mdp_vi_residual_honest() {
    use crate::leap17::{mdp_bellman_residual, mdp_value_iteration};
    let mdp = mdp_one_state(vec![9e99], 0.1);
    // Exact residual at the f64 fixed point V = 1e100.
    rel_close(
        mdp_bellman_residual(&mdp, &[1e100]).unwrap(),
        1.387_557_379_913_150_8e83,
        1e-9,
        "exact Bellman residual",
    );
    let vi = mdp_value_iteration(&mdp, 1.0, 100).unwrap();
    assert!(!vi.converged, "false converged: {vi:?}");
    rel_close(vi.residual, 1.387_557_379_913_150_8e83, 1e-9, "VI residual");
}

// ---------------------------------------------------------------------
// leap11 dense/iterative: solve_dense equilibrated rows only,
// so a column-scaled system hit the absolute pivot floor;
// condition_number_one overflowed its intermediate norms
// although kappa is small; residual_norm overflowed Ax
// before subtracting b; is_spd certified a singular matrix
// at large scale (pivot s = 1e300 - (1e150)^2 rounds
// positive); BiCGSTAB/stationary judged tol on the original
// residual, false-converging at x = 0 for tiny rows and
// refusing ulp-exact solutions for huge rows.
// ---------------------------------------------------------------------

#[test]
fn proof22_condition_column_scaled() {
    use crate::leap11::condition_number_one;
    rel_close(
        condition_number_one(&[vec![1e-305, 1.0], vec![1e-305, -1.0]]).unwrap(),
        1e305,
        1e-12,
        "kappa column-scaled",
    );
    rel_close(
        condition_number_one(&[vec![1.0, 1e305], vec![1.0, -1e305]]).unwrap(),
        1e305,
        1e-12,
        "kappa column-scaled 2",
    );
}

#[test]
fn proof22_pade_tiny_coefficients() {
    use crate::leap11::pade_approximant;
    let (num, den) = pade_approximant(&[1e-305, 0.0, 1.0, 0.0], 0, 3).unwrap();
    assert_eq!(num, vec![1e-305]);
    rel_close(den[2], -1e305, 1e-12, "pade den[2]");
    assert_eq!(den[0], 1.0);
    assert_eq!(den[1], 0.0);
    assert_eq!(den[3], 0.0);
}

#[test]
fn proof22_condition_norm_overflow() {
    use crate::leap11::condition_number_one;
    rel_close(
        condition_number_one(&[vec![1e308, 1e308], vec![0.0, 1e308]]).unwrap(),
        4.0,
        1e-12,
        "kappa with unrepresentable norms",
    );
}

#[test]
fn proof22_residual_norm_overflow() {
    use crate::leap11::residual_norm;
    rel_close(
        residual_norm(&[vec![1e308, 1e308]], &[1.0, 1.0], &[1.7e308]).unwrap(),
        3e307,
        1e-12,
        "residual past Ax overflow",
    );
    // Genuinely unrepresentable residual still refuses.
    assert!(residual_norm(&[vec![1e308, 1e308]], &[1.0, 1.0], &[-1.7e308]).is_none());
}

#[test]
fn proof22_is_spd_singular_large_scale() {
    use crate::leap11::is_spd;
    assert_eq!(
        is_spd(&[vec![1e300, 1e300], vec![1e300, 1e300]]),
        Some(false)
    );
    assert_eq!(is_spd(&[vec![1.0, 1.0], vec![1.0, 1.0]]), Some(false));
    // Genuinely PD at disparate scales stays true.
    assert_eq!(is_spd(&[vec![1e300, 9e149], vec![9e149, 1.0]]), Some(true));
}

#[test]
fn proof22_bicgstab_no_false_converge_at_zero() {
    use crate::leap11::bicgstab_solve;
    // ||b|| = 1e-300 <= tol, but the first equation is 100%
    // unsolved at x = 0 (x1 should be 1).
    let sol = bicgstab_solve(
        &[vec![1e-300, 0.0], vec![0.0, 1.0]],
        &[1e-300, 0.0],
        1e-200,
        100,
    )
    .unwrap();
    close(sol.x[0], 1.0, 1e-12, "bicgstab x0");
    close(sol.x[1], 0.0, 1e-12, "bicgstab x1");
}

#[test]
fn proof22_bicgstab_tol_row_scaled() {
    use crate::leap11::bicgstab_solve;
    // Exact solution [1, 1]; one ulp in x2 is a 3.4e184
    // original residual against tol 1e-10, so judging the
    // original residual refuses the ulp-exact iterate.
    let sol = bicgstab_solve(
        &[vec![1e200, 2e200], vec![3e-200, -1e-200]],
        &[3e200, 2e-200],
        1e-10,
        100,
    )
    .unwrap();
    close(sol.x[0], 1.0, 1e-12, "bicgstab scaled x0");
    close(sol.x[1], 1.0, 1e-12, "bicgstab scaled x1");
}

#[test]
fn proof22_jacobi_tol_row_scaled() {
    use crate::leap11::jacobi_solve;
    // Iterate 2-cycles at ulp level around [1, 1] with
    // original residual ~6.8e184 against tol 1e-10.
    let sol = jacobi_solve(
        &[vec![3.1e200, 1.7e200], vec![1.3e-200, 2.7e-200]],
        &[4.8e200, 4.0e-200],
        1e-10,
        200,
    )
    .unwrap();
    // Equilibrated-residual acceptance (tol 1e-10) allows
    // ~1e-10 x error; exactness was the old refusal path.
    close(sol.x[0], 1.0, 1e-9, "jacobi scaled x0");
    close(sol.x[1], 1.0, 1e-9, "jacobi scaled x1");
}

// ---------------------------------------------------------------------
// leap18 BFGS/L-BFGS moderate-scale cancellation: the BFGS
// H update used BigFloat only past absolute exponent 200, so
// a rotated quadratic with eigenvalue ratio 1e28 (s = O(1),
// y = O(1e14)) corrupted H in f64 and the line search
// refused; L-BFGS two-loop q/r updates in raw f64 stalled
// the same shape at ratio 1e16.
// ---------------------------------------------------------------------

fn rotated_quadratic(
    a: f64,
    b: f64,
) -> (
    impl Fn(&[f64]) -> Option<f64>,
    impl Fn(&[f64]) -> Option<Vec<f64>>,
) {
    let (c, s) = (0.707_106_781_186_547_6f64, 0.707_106_781_186_547_5f64);
    let f = move |x: &[f64]| {
        let u = c * x[0] + s * x[1];
        let v = -s * x[0] + c * x[1];
        Some(0.5 * (a * u * u + b * v * v))
    };
    let g = move |x: &[f64]| {
        let u = c * x[0] + s * x[1];
        let v = -s * x[0] + c * x[1];
        Some(vec![a * u * c - b * v * s, a * u * s + b * v * c])
    };
    (f, g)
}

#[test]
fn proof22_bfgs_rotated_moderate_scale() {
    use crate::leap18::bfgs_minimize;
    let (f, g) = rotated_quadratic(1e14, 1e-14);
    let r = bfgs_minimize(f, g, &[1.0, 1.0], 15, 1e-10).unwrap();
    assert!(r.converged, "{r:?}");
    // Flat-direction x error ~1e-5 at grad tol 1e-10
    // (eigenvalue 1e-14); convergence is the assertion.
    assert!(r.grad_norm <= 1e-10, "{r:?}");
    close(r.x[0], 0.0, 1e-4, "bfgs rotated x0");
    close(r.x[1], 0.0, 1e-4, "bfgs rotated x1");
}

#[test]
fn proof22_lbfgs_rotated_moderate_scale() {
    use crate::leap18::lbfgs_minimize;
    let (f, g) = rotated_quadratic(1e8, 1e-8);
    let r = lbfgs_minimize(f, g, &[1.0, 0.0], 10, 15, 1e-10).unwrap();
    assert!(r.converged, "{r:?}");
    close(r.x[0], 0.0, 1e-6, "lbfgs rotated x0");
    close(r.x[1], 0.0, 1e-6, "lbfgs rotated x1");
}

#[test]
fn proof22_fresnel_tail_phase_odd() {
    // Supplement (found while fixing Airy phase reduction):
    // the Fresnel tail truncated zeta/(2pi) = a^2/4 to
    // 2*ceil(log2 a) mantissa bits, which keeps fractional
    // bits when a is just above a power of two -- the phase
    // was off by a multiple of pi/2 at odd a (a = 51: q =
    // 650.25 truncated to a 1/4 grid, frac read as 0).
    use crate::leap19::{fresnel_c, fresnel_s};
    close(
        fresnel_c(51.0).unwrap(),
        0.506_241_370_036_901_8,
        1e-12,
        "C(51)",
    );
    close(
        fresnel_s(51.0).unwrap(),
        0.499_999_236_182_457_1,
        1e-12,
        "S(51)",
    );
    close(
        fresnel_c(101.0).unwrap(),
        0.503_151_583_022_316_8,
        1e-12,
        "C(101)",
    );
}
