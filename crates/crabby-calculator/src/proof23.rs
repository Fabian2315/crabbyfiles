//! Proof/depth round 23: hostile and false-ready inputs
//! from the proof22 candidate list (elliptic negative `m`,
//! `E(m -> 1)` cancellation, `F` period reduction as
//! `m -> 1`, spherical Bessel order cap; GP kernel
//! overflow/phase and extreme signal/noise normalisation;
//! MDP `gamma -> 1` policy evaluation; GMM per-dimension
//! scaling) plus k-means at a huge common offset, found in
//! the same hunt. Every fix is reproduced by a failing
//! test here first. Expectations are mpmath (50+ digit)
//! values at the represented f64 inputs unless noted.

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

// leap19 elliptic: domain stopped at m = 0 although
// K/E/F/Einc are ordinary for every m < 1.
#[test]
fn proof23_elliptic_k_e_negative_m() {
    use crate::leap19::{elliptic_e, elliptic_k};
    rel_close(
        elliptic_k(-1.0).unwrap(),
        1.311_028_777_146_059_9,
        1e-13,
        "K(-1)",
    );
    rel_close(
        elliptic_e(-1.0).unwrap(),
        1.910_098_894_513_856,
        1e-13,
        "E(-1)",
    );
    rel_close(
        elliptic_k(-3.0).unwrap(),
        1.078_257_823_749_821_6,
        1e-13,
        "K(-3)",
    );
    rel_close(
        elliptic_e(-3.0).unwrap(),
        2.422_112_055_136_919,
        1e-13,
        "E(-3)",
    );
    rel_close(
        elliptic_k(-100.0).unwrap(),
        0.368_219_248_609_141_03,
        1e-13,
        "K(-100)",
    );
    rel_close(
        elliptic_e(-100.0).unwrap(),
        10.209_260_919_814_572,
        1e-13,
        "E(-100)",
    );
    rel_close(
        elliptic_k(-0.5).unwrap(),
        1.415_737_208_425_956_2,
        1e-13,
        "K(-0.5)",
    );
    rel_close(
        elliptic_e(-0.5).unwrap(),
        1.751_771_275_694_817_9,
        1e-13,
        "E(-0.5)",
    );
}

#[test]
fn proof23_elliptic_k_e_negative_huge_m() {
    use crate::leap19::{elliptic_e, elliptic_k};
    rel_close(
        elliptic_k(-1e6).unwrap(),
        0.008_294_047_816_590_62,
        1e-12,
        "K(-1e6)",
    );
    rel_close(
        elliptic_e(-1e6).unwrap(),
        1000.004_397_024_348_5,
        1e-12,
        "E(-1e6)",
    );
    rel_close(
        elliptic_k(-1e100).unwrap(),
        1.165_155_490_108_221_7e-48,
        1e-12,
        "K(-1e100)",
    );
    rel_close(elliptic_e(-1e100).unwrap(), 1e50, 1e-12, "E(-1e100)");
    rel_close(
        elliptic_k(-1e308).unwrap(),
        3.559_843_986_822_029_2e-152,
        1e-12,
        "K(-1e308)",
    );
    rel_close(elliptic_e(-1e308).unwrap(), 1e154, 1e-12, "E(-1e308)");
}

#[test]
fn proof23_elliptic_f_einc_negative_m() {
    use crate::leap19::{elliptic_e_incomplete, elliptic_f};
    rel_close(
        elliptic_f(0.7, -1.0).unwrap(),
        0.656_199_483_573_694_1,
        1e-13,
        "F(.7,-1)",
    );
    rel_close(
        elliptic_e_incomplete(0.7, -1.0).unwrap(),
        0.748_911_811_705_682,
        1e-13,
        "Einc(.7,-1)",
    );
    rel_close(
        elliptic_f(0.7, -100.0).unwrap(),
        0.268_145_876_507_092_15,
        1e-13,
        "F(.7,-100)",
    );
    rel_close(
        elliptic_e_incomplete(0.7, -100.0).unwrap(),
        2.510_626_874_618_599_5,
        1e-13,
        "Einc(.7,-100)",
    );
    rel_close(
        elliptic_f(1.2, -1e12).unwrap(),
        1.482_220_754_991_691_1e-5,
        1e-12,
        "F(1.2,-1e12)",
    );
    rel_close(
        elliptic_e_incomplete(1.2, -1e12).unwrap(),
        637_642.245_530_987_5,
        1e-12,
        "Einc(1.2,-1e12)",
    );
    rel_close(
        elliptic_f(-2.5, -3.0).unwrap(),
        -1.599_090_459_628_012_7,
        1e-13,
        "F(-2.5,-3)",
    );
    rel_close(
        elliptic_e_incomplete(-2.5, -3.0).unwrap(),
        -4.095_897_935_543_082,
        1e-13,
        "Einc(-2.5,-3)",
    );
}

#[test]
fn proof23_elliptic_negative_m_large_phi() {
    use crate::leap19::{elliptic_e_incomplete, elliptic_f};
    rel_close(
        elliptic_f(100.0, -1.0).unwrap(),
        83.396_052_226_998_16,
        1e-12,
        "F(100,-1)",
    );
    rel_close(
        elliptic_e_incomplete(100.0, -1.0).unwrap(),
        121.692_631_670_698_82,
        1e-12,
        "Einc(100,-1)",
    );
    rel_close(
        elliptic_f(1e6, -100.0).unwrap(),
        234_415.538_644_781_13,
        1e-12,
        "F(1e6,-100)",
    );
    rel_close(
        elliptic_e_incomplete(1e6, -100.0).unwrap(),
        6_499_418.930_002_052,
        1e-12,
        "Einc(1e6,-100)",
    );
}

// E(m) as m -> 1: RF - (m/3) RD cancels ~19.75 against
// ~18.75 to leave 1 + 1.07e-15; in f64 it read
// 0.9999999999999964, the wrong side of 1 by 21 ulps.
#[test]
fn proof23_elliptic_e_near_one() {
    use crate::leap19::{elliptic_e, elliptic_e_incomplete};
    let m1 = 1.0 - f64::EPSILON / 2.0;
    close(
        elliptic_e(m1).unwrap(),
        1.000_000_000_000_001_1,
        4e-16,
        "E(1-ulp/2)",
    );
    close(
        elliptic_e_incomplete(std::f64::consts::FRAC_PI_2, m1).unwrap(),
        1.000_000_000_000_001_1,
        4e-16,
        "Einc(pi/2,1-ulp/2)",
    );
    rel_close(
        elliptic_e_incomplete(1.4, m1).unwrap(),
        0.985_449_729_988_460_2,
        1e-13,
        "Einc(1.4,m1)",
    );
    rel_close(
        elliptic_e(0.999_999).unwrap(),
        1.000_003_897_026_172_2,
        1e-13,
        "E(.999999)",
    );
}

// f64 period reduction: at phi ~ 3.14e8 on a half-period,
// reduced-angle error ~3e-8 is amplified by the F
// integrand 1/sqrt(1-m) ~ 9e7 at m = 1-ulp/2 into units.
// F(phi, 0) = phi exactly also read 1 ulp high at 1e16.
#[test]
fn proof23_elliptic_large_phi_period_reduction() {
    use crate::leap19::{elliptic_e_incomplete, elliptic_f};
    let m1 = 1.0 - f64::EPSILON / 2.0;
    let phi = 314_159_266.929_775_66;
    rel_close(
        elliptic_f(phi, m1).unwrap(),
        3_950_938_949.372_628_2,
        1e-12,
        "F(half-period,m1)",
    );
    close(
        elliptic_e_incomplete(phi, m1).unwrap(),
        200_000_001.000_000_2,
        2e-7,
        "Einc(half-period,m1)",
    );
    assert_eq!(elliptic_f(1e16, 0.0), Some(1e16));
    assert_eq!(elliptic_e_incomplete(1e16, 0.0), Some(1e16));
    rel_close(
        elliptic_f(1e12, 0.5).unwrap(),
        1_180_340_599_016.191,
        1e-13,
        "F(1e12,.5)",
    );
}

// Spherical Bessel order cap 128: j_200(200),
// j_1000(1000), j_4096(4096) are ordinary O(1/x).
#[test]
fn proof23_spherical_bessel_j_high_order() {
    use crate::leap19::spherical_bessel_j;
    rel_close(
        spherical_bessel_j(129, 1000.0).unwrap(),
        0.001_002_747_661_980_074_8,
        1e-11,
        "j129(1000)",
    );
    rel_close(
        spherical_bessel_j(200, 200.0).unwrap(),
        0.006_245_531_580_284_043,
        1e-11,
        "j200(200)",
    );
    rel_close(
        spherical_bessel_j(500, 1000.0).unwrap(),
        -0.000_270_838_248_845_780_3,
        1e-11,
        "j500(1000)",
    );
    rel_close(
        spherical_bessel_j(1000, 1000.0).unwrap(),
        0.001_691_367_066_787_977,
        1e-10,
        "j1000(1000)",
    );
    rel_close(
        spherical_bessel_j(4096, 4096.0).unwrap(),
        0.000_531_759_679_164_597_2,
        1e-9,
        "j4096(4096)",
    );
}

#[test]
fn proof23_spherical_bessel_y_high_order() {
    use crate::leap19::spherical_bessel_y;
    rel_close(
        spherical_bessel_y(129, 1000.0).unwrap(),
        -5.467_239_954_449_154e-5,
        1e-11,
        "y129(1000)",
    );
    rel_close(
        spherical_bessel_y(200, 200.0).unwrap(),
        -0.012_661_299_609_220_856,
        1e-11,
        "y200(200)",
    );
    rel_close(
        spherical_bessel_y(500, 1000.0).unwrap(),
        0.001_040_063_353_924_653,
        1e-11,
        "y500(1000)",
    );
    rel_close(
        spherical_bessel_y(1000, 1000.0).unwrap(),
        -0.003_211_559_809_045_759,
        1e-10,
        "y1000(1000)",
    );
    rel_close(
        spherical_bessel_y(4096, 4096.0).unwrap(),
        -0.000_975_470_069_766_273,
        1e-9,
        "y4096(4096)",
    );
}

#[test]
fn proof23_spherical_bessel_high_order_n_gt_x() {
    use crate::leap19::{spherical_bessel_j, spherical_bessel_y};
    rel_close(
        spherical_bessel_j(1000, 500.0).unwrap(),
        5.714_373_268_932_021e-200,
        1e-10,
        "j1000(500)",
    );
    rel_close(
        spherical_bessel_y(1000, 500.0).unwrap(),
        -2.019_349_494_270_936_4e193,
        1e-10,
        "y1000(500)",
    );
    rel_close(
        spherical_bessel_j(200, 10.0).unwrap(),
        4.359_433_049_621_082e-237,
        1e-10,
        "j200(10)",
    );
    rel_close(
        spherical_bessel_y(200, 10.0).unwrap(),
        -5.727_518_035_941_08e232,
        1e-10,
        "y200(10)",
    );
    rel_close(
        spherical_bessel_j(129, 1.0).unwrap(),
        2.293_715_883_686_034e-258,
        1e-10,
        "j129(1)",
    );
    rel_close(
        spherical_bessel_y(129, 1.0).unwrap(),
        -1.683_346_666_934_04e255,
        1e-10,
        "y129(1)",
    );
    assert_eq!(spherical_bessel_j(1000, 10.0), Some(0.0));
    assert!(spherical_bessel_y(1000, 10.0).is_none());
}

// leap16 GP kernel: the r2/dot finiteness gate refused
// every kernel when either overflowed, although most
// kernels need only one and the value is often exactly
// 0 or a representable compensation.
#[test]
fn proof23_gp_kernel_r_overflow() {
    use crate::leap16::{gp_kernel_value, GpKernel};
    assert_eq!(
        gp_kernel_value(
            GpKernel::SquaredExponential,
            &[1.0],
            1.0,
            &[1e200],
            &[-1e200]
        ),
        Some(0.0)
    );
    assert_eq!(
        gp_kernel_value(GpKernel::Matern32, &[1.0], 1e308, &[1e200], &[0.0]),
        Some(0.0)
    );
    assert_eq!(
        gp_kernel_value(GpKernel::Matern52, &[1e-200], 1.0, &[1e200], &[0.0]),
        Some(0.0)
    );
    assert_eq!(
        gp_kernel_value(GpKernel::Exponential, &[1.0], 1.0, &[1e308], &[-1e308]),
        Some(0.0)
    );
}

#[test]
fn proof23_gp_kernel_rq_extremes() {
    use crate::leap16::{gp_kernel_value, GpKernel};
    // alpha -> inf is the SE limit exp(-r2/2); r2/(2 alpha)
    // underflowed subnormal and the value read exactly 1.
    rel_close(
        gp_kernel_value(
            GpKernel::RationalQuadratic { alpha: 1e308 },
            &[1.0],
            1.0,
            &[1.0],
            &[0.0],
        )
        .unwrap(),
        0.606_530_659_712_633_4,
        1e-12,
        "RQ alpha=1e308",
    );
    // Polynomial tail compensates a huge signal.
    rel_close(
        gp_kernel_value(
            GpKernel::RationalQuadratic { alpha: 1.0 },
            &[1.0],
            1e200,
            &[1e200],
            &[0.0],
        )
        .unwrap(),
        2.0,
        1e-12,
        "RQ tail compensation",
    );
    rel_close(
        gp_kernel_value(
            GpKernel::RationalQuadratic { alpha: 2.0 },
            &[1.0],
            1e308,
            &[1e154],
            &[0.0],
        )
        .unwrap(),
        16.0,
        1e-12,
        "RQ tail compensation 2",
    );
}

#[test]
fn proof23_gp_kernel_linear_extremes() {
    use crate::leap16::{gp_kernel_value, GpKernel};
    rel_close(
        gp_kernel_value(GpKernel::Linear, &[1.0], 1e-200, &[1e200], &[1e200]).unwrap(),
        1.0,
        1e-12,
        "linear compensation",
    );
    // Terms +-2^1200 cancel leaving dot = 3; f64 formed inf - inf.
    let big = 2f64.powi(600);
    rel_close(
        gp_kernel_value(
            GpKernel::Linear,
            &[1.0, 1.0, 1.0],
            1.0,
            &[big, big, 1.0],
            &[big, -big, 3.0],
        )
        .unwrap(),
        3.0,
        1e-12,
        "linear cancellation",
    );
    rel_close(
        gp_kernel_value(
            GpKernel::Linear,
            &[1.0, 1.0, 1.0],
            1.0,
            &[big, big, 1.0],
            &[big, -big, -3.0],
        )
        .unwrap(),
        -3.0,
        1e-12,
        "linear cancellation sign",
    );
}

#[test]
fn proof23_gp_kernel_periodic_phase() {
    use crate::leap16::{gp_kernel_value, GpKernel};
    // dx an exact multiple of the period: factor 1; the
    // f64 phase pi*1e16 read 0.7546.
    rel_close(
        gp_kernel_value(
            GpKernel::Periodic { period: 1.0 },
            &[1.0],
            1.0,
            &[1e16],
            &[0.0],
        )
        .unwrap(),
        1.0,
        1e-12,
        "periodic exact period",
    );
    rel_close(
        gp_kernel_value(
            GpKernel::Periodic { period: 7.0 },
            &[1.0],
            1.0,
            &[10_000_000_000_000_002.0],
            &[0.0],
        )
        .unwrap(),
        0.686_252_119_155_027_6,
        1e-12,
        "periodic huge dx",
    );
    // dx itself overflows f64 (2e308); dx/period does not.
    rel_close(
        gp_kernel_value(
            GpKernel::Periodic { period: 2.0 },
            &[1.0],
            1.0,
            &[1e308],
            &[-1e308],
        )
        .unwrap(),
        0.311_271_427_939_737_6,
        1e-12,
        "periodic overflow dx",
    );
}

// GP fit at extreme signal/noise: signal_var/noise_var
// over/underflowed and the fit refused although the
// normalised problem is ordinary.
#[test]
fn proof23_gp_fit_signal_huge() {
    use crate::leap16::{GaussianProcess, GpHyper, GpKernel};
    let hyper = GpHyper {
        kernel: GpKernel::SquaredExponential,
        length_scales: vec![1.0],
        signal_sd: 1e200,
        noise_sd: 1.0,
        mean: 0.0,
    };
    let gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[1e200, -1e200], &hyper).unwrap();
    let (mean, var) = gp.predict(&[0.0]).unwrap();
    rel_close(mean, 1e200, 1e-12, "gp huge predict mean");
    rel_close(var, 1.0, 1e-9, "gp huge predict var");
    // Latent variance at 0.5 is ~3e398: tuple refuses.
    assert!(gp.predict(&[0.5]).is_none());
    close(
        gp.log_marginal_likelihood().unwrap(),
        -925.184_070_773_870_9,
        1e-9,
        "gp huge lml",
    );
    assert!(gp.leave_one_out().is_none());
}

#[test]
fn proof23_gp_fit_signal_tiny() {
    use crate::leap16::{GaussianProcess, GpHyper, GpKernel};
    let hyper = GpHyper {
        kernel: GpKernel::SquaredExponential,
        length_scales: vec![1.0],
        signal_sd: 1e-200,
        noise_sd: 1e-210,
        mean: 0.0,
    };
    let gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[1e-200, -1e-200], &hyper).unwrap();
    let (mean, var) = gp.predict(&[0.0]).unwrap();
    rel_close(mean, 1e-200, 1e-12, "gp tiny predict mean");
    assert_eq!(var, 0.0);
    assert_eq!(gp.predict(&[0.5]).unwrap(), (0.0, 0.0));
    close(
        gp.log_marginal_likelihood().unwrap(),
        916.884_003_621_365_7,
        1e-9,
        "gp tiny lml",
    );
    let loo = gp.leave_one_out().unwrap();
    rel_close(
        loo[0].0,
        -6.065_306_597_126_334e-201,
        1e-12,
        "gp tiny loo mean",
    );
    assert_eq!(loo[0].1, 0.0);
}

#[test]
fn proof23_gp_fit_noise_huge() {
    use crate::leap16::{GaussianProcess, GpHyper, GpKernel};
    let hyper = GpHyper {
        kernel: GpKernel::SquaredExponential,
        length_scales: vec![1.0],
        signal_sd: 1.0,
        noise_sd: 1e200,
        mean: 0.0,
    };
    let gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[1.0, -1.0], &hyper).unwrap();
    let (mean, var) = gp.predict(&[0.0]).unwrap();
    assert_eq!(mean, 0.0);
    rel_close(var, 1.0, 1e-12, "gp noise-huge var");
    close(
        gp.log_marginal_likelihood().unwrap(),
        -922.871_914_264_027_6,
        1e-9,
        "gp noise-huge lml",
    );
    assert!(gp.leave_one_out().is_none());
}

#[test]
fn proof23_gp_fit_signal_max_noise_zero() {
    use crate::leap16::{GaussianProcess, GpHyper, GpKernel};
    let hyper = GpHyper {
        kernel: GpKernel::SquaredExponential,
        length_scales: vec![1.0],
        signal_sd: 1e308,
        noise_sd: 0.0,
        mean: 0.0,
    };
    let gp = GaussianProcess::fit_1d(&[0.0, 1.0], &[1.0, -1.0], &hyper).unwrap();
    assert_eq!(gp.predict(&[0.0]).unwrap(), (1.0, 0.0));
    close(
        gp.log_marginal_likelihood().unwrap(),
        -1420.000_956_778_048,
        1e-9,
        "gp max lml",
    );
}

// leap17 MDP gamma -> 1: f64 rounding of A = I - gamma P
// is amplified by 1/(1-gamma) (5.5e-8 relative value
// error at gamma = 1-1e-12), and the solver's 1e-14
// pivot floor refused gamma >= 1-1e-15 outright.
fn proof23_mdp(gamma: f64) -> crate::leap17::Mdp {
    crate::leap17::Mdp {
        num_states: 2,
        num_actions: 1,
        transitions: vec![vec![vec![0.5, 0.5]], vec![vec![0.5, 0.5]]],
        rewards: vec![vec![1.0], vec![2.0]],
        discount: gamma,
    }
}

#[test]
fn proof23_mdp_policy_evaluation_gamma_near_one() {
    use crate::leap17::mdp_policy_evaluation;
    let v = mdp_policy_evaluation(&proof23_mdp(1.0 - 1e-12), &[0, 0]).unwrap();
    rel_close(
        v[0],
        1_500_033_183_313.754_2,
        1e-12,
        "mdp eval gamma 1-1e-12",
    );
    rel_close(
        v[1],
        1_500_033_183_314.754_2,
        1e-12,
        "mdp eval gamma 1-1e-12 s1",
    );
    let v = mdp_policy_evaluation(&proof23_mdp(1.0 - 1e-15), &[0, 0]).unwrap();
    rel_close(
        v[0],
        1_501_199_875_790_164.8,
        1e-12,
        "mdp eval gamma 1-1e-15",
    );
    let v = mdp_policy_evaluation(&proof23_mdp(1.0 - f64::EPSILON / 2.0), &[0, 0]).unwrap();
    rel_close(
        v[0],
        13_510_798_882_111_487.5,
        1e-12,
        "mdp eval gamma 1-ulp/2",
    );
    rel_close(
        v[1],
        13_510_798_882_111_488.5,
        1e-12,
        "mdp eval gamma 1-ulp/2 s1",
    );
}

#[test]
fn proof23_mdp_occupancy_gamma_near_one() {
    use crate::leap17::mdp_discounted_occupancy;
    let d = mdp_discounted_occupancy(&proof23_mdp(1.0 - 1e-12), &[0, 0], &[1.0, 0.0]).unwrap();
    rel_close(d[0], 500_011_061_105.251_4, 1e-12, "mdp occ gamma 1-1e-12");
    rel_close(
        d[1],
        500_011_061_104.251_4,
        1e-12,
        "mdp occ gamma 1-1e-12 s1",
    );
    let d = mdp_discounted_occupancy(&proof23_mdp(1.0 - f64::EPSILON / 2.0), &[0, 0], &[1.0, 0.0])
        .unwrap();
    rel_close(
        d[0],
        4_503_599_627_370_496.5,
        1e-12,
        "mdp occ gamma 1-ulp/2",
    );
    rel_close(
        d[1],
        4_503_599_627_370_495.5,
        1e-12,
        "mdp occ gamma 1-ulp/2 s1",
    );
}

// PI switch threshold 64 ulps of Q scale kept a worse
// action whose Q-gap (0.0071 at V ~ 1e12) amplifies by
// 1/(1-gamma) into a 0.7% value error, converged = true.
#[test]
fn proof23_mdp_policy_iteration_gamma_near_one() {
    use crate::leap17::{mdp_policy_iteration, Mdp};
    let mdp = Mdp {
        num_states: 1,
        num_actions: 2,
        transitions: vec![vec![vec![1.0], vec![1.0]]],
        rewards: vec![vec![1.0, 1.0071]],
        discount: 1.0 - 1e-12,
    };
    let sol = mdp_policy_iteration(&mdp, 100).unwrap();
    assert_eq!(sol.policy, vec![1]);
    assert!(sol.converged);
    rel_close(
        sol.values[0],
        1_007_122_279_277.190_4,
        1e-12,
        "mdp PI value",
    );
}

// leap17 k-means: scaling by max_abs without centring
// flushed a spread of 10 beside a 1e200 offset; every
// point tied into one cluster, the other stayed empty.
#[test]
fn proof23_kmeans_huge_offset_small_spread() {
    use crate::leap17::kmeans;
    let data = vec![
        vec![1e200, 0.0],
        vec![1e200, 0.1],
        vec![1e200, 10.0],
        vec![1e200, 10.1],
    ];
    let r = kmeans(&data, 2, 100, 42).unwrap();
    assert!(r.converged);
    assert_eq!(r.labels[0], r.labels[1]);
    assert_eq!(r.labels[2], r.labels[3]);
    assert_ne!(r.labels[0], r.labels[2]);
    let mut centroids = r.centroids.clone();
    centroids.sort_by(|a, b| a[1].total_cmp(&b[1]));
    rel_close(centroids[0][0], 1e200, 1e-12, "kmeans offset centroid x");
    close(centroids[0][1], 0.05, 1e-12, "kmeans offset centroid lo y");
    close(centroids[1][1], 10.05, 1e-12, "kmeans offset centroid hi y");
    close(r.inertia, 0.01, 1e-12, "kmeans offset inertia");
}

#[test]
fn proof23_kmeans_tiny_spread_beside_huge_offset() {
    use crate::leap17::kmeans;
    let data = vec![
        vec![1e100, 0.0],
        vec![1e100, 1e-200],
        vec![1e100, 1e-199],
        vec![1e100, 1.1e-199],
    ];
    let r = kmeans(&data, 2, 100, 42).unwrap();
    assert_eq!(r.labels[0], r.labels[1]);
    assert_eq!(r.labels[2], r.labels[3]);
    assert_ne!(r.labels[0], r.labels[2]);
    let mut centroids = r.centroids.clone();
    centroids.sort_by(|a, b| a[1].total_cmp(&b[1]));
    rel_close(centroids[0][1], 5e-201, 1e-12, "kmeans tiny centroid lo y");
    rel_close(
        centroids[1][1],
        1.05e-199,
        1e-12,
        "kmeans tiny centroid hi y",
    );
}

// leap17 GMM per-dimension scaling: one scalar scale
// cannot cover x-spread 1e150 beside y-spread 1e-150
// with reg 1e-320, although cov diag(1e300, 1e-300)
// is representable.
#[test]
fn proof23_gmm_per_dimension_diagonal_one_component() {
    use crate::leap17::{gaussian_mixture_em, GmmCovariance};
    let data = vec![
        vec![1e150, 0.0],
        vec![1e150, 2e-150],
        vec![-1e150, 0.0],
        vec![-1e150, 2e-150],
    ];
    let r = gaussian_mixture_em(&data, 1, GmmCovariance::Diagonal, 100, 1e-12, 1e-320, 42).unwrap();
    close(r.model.means[0][0], 0.0, 1e138, "gmm per-dim mean x");
    rel_close(r.model.means[0][1], 1e-150, 1e-9, "gmm per-dim mean y");
    rel_close(
        r.model.covariances[0][0][0],
        1e300,
        1e-9,
        "gmm per-dim cov x",
    );
    rel_close(
        r.model.covariances[0][1][1],
        1e-300,
        1e-9,
        "gmm per-dim cov y",
    );
    close(
        r.log_likelihood,
        -11.351_508_265_637_382,
        1e-9,
        "gmm per-dim ll",
    );
}

fn proof23_gmm_two_cluster_data() -> Vec<Vec<f64>> {
    vec![
        vec![-1.5e150, -5e-151],
        vec![-5e149, 5e-151],
        vec![5e149, 9.5e-150],
        vec![1.5e150, 1.05e-149],
    ]
}

#[test]
fn proof23_gmm_per_dimension_full_two_components() {
    use crate::leap17::{gaussian_mixture_em, GmmCovariance};
    let data = proof23_gmm_two_cluster_data();
    let r = gaussian_mixture_em(&data, 2, GmmCovariance::Full, 200, 1e-12, 1e-320, 7).unwrap();
    assert_eq!(r.labels[0], r.labels[1]);
    assert_eq!(r.labels[2], r.labels[3]);
    assert_ne!(r.labels[0], r.labels[2]);
    let mut order: Vec<usize> = (0..2).collect();
    order.sort_by(|&a, &b| r.model.means[a][0].total_cmp(&r.model.means[b][0]));
    rel_close(
        r.model.means[order[0]][0],
        -1e150,
        1e-9,
        "gmm full mean lo x",
    );
    rel_close(
        r.model.means[order[1]][0],
        1e150,
        1e-9,
        "gmm full mean hi x",
    );
    close(
        r.model.means[order[0]][1],
        0.0,
        1e-160,
        "gmm full mean lo y",
    );
    rel_close(
        r.model.means[order[1]][1],
        1e-149,
        1e-9,
        "gmm full mean hi y",
    );
    for c in 0..2 {
        rel_close(
            r.model.covariances[c][0][0],
            2.5e299,
            1e-6,
            "gmm full cov x",
        );
        rel_close(
            r.model.covariances[c][1][1],
            2.5e-301,
            1e-6,
            "gmm full cov y",
        );
    }
    assert!(r.log_likelihood.is_finite());
}

#[test]
fn proof23_gmm_spherical_extreme_spread() {
    use crate::leap17::{gaussian_mixture_em, GmmCovariance};
    let data = proof23_gmm_two_cluster_data();
    let r = gaussian_mixture_em(&data, 2, GmmCovariance::Spherical, 200, 1e-12, 1e-320, 7).unwrap();
    assert_eq!(r.labels[0], r.labels[1]);
    assert_eq!(r.labels[2], r.labels[3]);
    assert_ne!(r.labels[0], r.labels[2]);
    for c in 0..2 {
        rel_close(
            r.model.covariances[c][0][0],
            1.25e299,
            1e-6,
            "gmm spherical var",
        );
        assert_eq!(r.model.covariances[c][0][0], r.model.covariances[c][1][1]);
    }
    assert!(r.log_likelihood.is_finite());
}

// Guard: domains that must still refuse.
#[test]
fn proof23_guard_refusals() {
    use crate::leap16::{gp_kernel_value, GpKernel};
    use crate::leap19::{elliptic_e, elliptic_f, elliptic_k, spherical_bessel_j};
    assert!(elliptic_k(1.0).is_none());
    assert!(elliptic_k(2.0).is_none());
    assert!(elliptic_e(2.0).is_none());
    assert!(elliptic_f(0.5, 2.0).is_none());
    assert!(spherical_bessel_j(4097, 1.0).is_none());
    assert!(gp_kernel_value(GpKernel::SquaredExponential, &[0.0], 1.0, &[0.0], &[0.0]).is_none());
}
