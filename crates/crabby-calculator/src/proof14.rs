//! Proof/depth round 14: hostile and false-ready inputs the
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
// leap18 GPD / GEV / GBM / OU
// ---------------------------------------------------------------------

#[test]
fn proof14_gpd_cdf_quantile_tiny() {
    use crate::leap18::GpdParams;
    // 1 - exp(-1e-17) cancelled to 0; (1-p).ln() = 0 for
    // p = 1e-17 zeroed the quantile. Same for xi != 0 via
    // base.powf(-1/xi) with base rounding to 1.
    let g = GpdParams {
        sigma: 1.0,
        xi: 0.0,
    };
    rel_close(g.cdf(1e-17).unwrap(), 1e-17, 1e-9, "gpd cdf xi0");
    rel_close(g.quantile(1e-17).unwrap(), 1e-17, 1e-9, "gpd quantile xi0");
    let g = GpdParams {
        sigma: 1.0,
        xi: 1.0,
    };
    rel_close(g.cdf(1e-17).unwrap(), 1e-17, 1e-9, "gpd cdf xi1");
    rel_close(g.quantile(1e-17).unwrap(), 1e-17, 1e-9, "gpd quantile xi1");
}

#[test]
fn proof14_gpd_mean_variance_extreme_xi() {
    use crate::leap18::GpdParams;
    // 1 - xi overflowed to inf at xi = -1e308, reporting
    // mean 0 instead of sigma/1e308 = 1.
    let g = GpdParams {
        sigma: 1e308,
        xi: -1e308,
    };
    rel_close(g.mean().unwrap(), 1.0, 1e-12, "gpd mean");
    // sigma^2 overflowed before the huge denominator could
    // shrink it: var = 1e400 / ((1e100)^2 * 2e100) = 5e99.
    let g = GpdParams {
        sigma: 1e200,
        xi: -1e100,
    };
    rel_close(g.variance().unwrap(), 5e99, 1e-12, "gpd variance");
}

#[test]
fn proof14_gev_return_level_huge_period() {
    use crate::leap18::GevParams;
    // 1 - 1/period rounded to exactly 1 for period > 2^53,
    // so the quantile refused a finite return level
    // (Gumbel: ln(period) at mu=0, sigma=1).
    let g = GevParams {
        mu: 0.0,
        sigma: 1.0,
        xi: 0.0,
    };
    rel_close(
        g.return_level(1e17).unwrap(),
        1e17f64.ln(),
        1e-12,
        "gev return level",
    );
    let g = GevParams {
        mu: 0.0,
        sigma: 1.0,
        xi: 0.5,
    };
    // ((period)^xi - 1)/xi form via y = -ln(1-1/period) ~ 1/period.
    let want = ((1e17f64).powf(0.5) - 1.0) / 0.5;
    rel_close(g.return_level(1e17).unwrap(), want, 1e-9, "gev return xi");
}

#[test]
fn proof14_gbm_variance_z_underflow() {
    use crate::leap18::gbm_mean_variance;
    // z = (sigma sqrt t)^2 underflowed to 0 at sigma=1e-170,
    // zeroing a variance of mean^2 * z = 1e300 * 1e-340.
    let (mean, var) = gbm_mean_variance(0.0, 1e-170, 1e150, 1.0).unwrap();
    rel_close(mean, 1e150, 1e-12, "gbm mean");
    rel_close(var, 1e-40, 1e-9, "gbm var");
}

// ---------------------------------------------------------------------
// leap23 heat / thermo / RF / electrical / psychro
// ---------------------------------------------------------------------

#[test]
fn proof14_hx_effectiveness_tiny_ntu() {
    use crate::leap23::hx_effectiveness_from_ntu;
    // 1 - exp(-1e-17) cancelled to 0 in both flow forms.
    rel_close(
        hx_effectiveness_from_ntu(1e-17, 0.0, true).unwrap(),
        1e-17,
        1e-9,
        "hx counterflow",
    );
    rel_close(
        hx_effectiveness_from_ntu(1e-17, 1.0, false).unwrap(),
        1e-17,
        1e-9,
        "hx parallel",
    );
    rel_close(
        hx_effectiveness_from_ntu(1e-17, 0.5, true).unwrap(),
        1e-17,
        1e-9,
        "hx counterflow cr",
    );
}

#[test]
fn proof14_carnot_otto_diesel_cancellation() {
    use crate::leap23::{cycle_carnot_efficiency, cycle_diesel_efficiency, cycle_otto_efficiency};
    // 1 - Tc/Th lost the tiny efficiency to rounding.
    let th = 300.0;
    let tc = th * (1.0 - 1e-13);
    rel_close(
        cycle_carnot_efficiency(th, tc).unwrap(),
        (th - tc) / th,
        1e-12,
        "carnot",
    );
    // 1 - r^(1-gamma) at r = 1 + 1e-12.
    let r = 1.0 + 1e-12;
    rel_close(
        cycle_otto_efficiency(r, 1.4).unwrap(),
        -((1.0 - 1.4) * (r - 1.0).ln_1p()).exp_m1(),
        1e-9,
        "otto",
    );
    // (rc^gamma - 1) at rc = 1 + 2e-12 (above the Otto
    // shortcut threshold) carried ~1e-5 relative error.
    let rc: f64 = 1.0 + 2e-12;
    let want =
        1.0 - 18.0f64.powf(1.0 - 1.4) * (1.4f64 * (rc - 1.0).ln_1p()).exp_m1() / (1.4 * (rc - 1.0));
    rel_close(
        cycle_diesel_efficiency(18.0, rc, 1.4).unwrap(),
        want,
        1e-12,
        "diesel",
    );
}

#[test]
fn proof14_radiation_near_equal_temperatures() {
    use crate::leap23::heat_radiation_exchange_gray_plates;
    // T1^4 - T2^4 cancelled for T2 = T1 (1 - 1e-13).
    let t1 = 300.0;
    let t2 = t1 * (1.0 - 1e-13);
    let want =
        crate::leap23::HEAT_STEFAN_BOLTZMANN_W_M2_K4 * (t1 - t2) * (t1 + t2) * (t1 * t1 + t2 * t2);
    rel_close(
        heat_radiation_exchange_gray_plates(1.0, 1.0, 1.0, t1, t2).unwrap(),
        want,
        1e-9,
        "radiation",
    );
}

#[test]
fn proof14_heat_wall_fin_underflow() {
    use crate::leap23::{heat_composite_wall_heat_rate, heat_fin_efficiency, WallLayer};
    // conductivity * area underflowed to 0, so the layer
    // resistance read inf and q read 0 instead of the
    // subnormal 1e7 / 1e320 = 1e-313.
    let layers = [WallLayer {
        conductivity: 1e-160,
        thickness: 1.0,
    }];
    rel_close(
        heat_composite_wall_heat_rate(&layers, 1e-160, 1e7).unwrap(),
        1e-313,
        1e-9,
        "wall",
    );
    // h*P underflowed to 0 against k*A = 1e24: m read 0
    // and the fin was refused, although m = 1e-212 and the
    // efficiency is 1 to f64 precision.
    rel_close(
        heat_fin_efficiency(1e-200, 1e12, 1e-200, 1e12, 1.0).unwrap(),
        1.0,
        1e-12,
        "fin tiny m",
    );
    // k*A underflowed to 0 against h*P = 1e24: m read inf
    // and efficiency 0 instead of ~1/m = 1e-212.
    rel_close(
        heat_fin_efficiency(1e12, 1e-200, 1e12, 1e-200, 1.0).unwrap(),
        1e-212,
        1e-9,
        "fin huge m",
    );
}

#[test]
fn proof14_noise_cascade_gain_overflow_and_tiny_nf() {
    use crate::leap23::rf_noise_figure_cascade_db;
    // Cumulative gain overflowed to inf after four 1000 dB
    // stages, refusing a noiseless cascade (F = 1, 0 dB).
    let stages = [(0.0, 1000.0); 4];
    close(
        rf_noise_figure_cascade_db(&stages).unwrap(),
        0.0,
        1e-12,
        "noise cascade overflow",
    );
    // Cumulative gain underflowed to 0 the same way.
    let stages = [(0.0, -1000.0); 4];
    close(
        rf_noise_figure_cascade_db(&stages).unwrap(),
        0.0,
        1e-12,
        "noise cascade underflow",
    );
    // (F2 - 1) for NF = 1e-12 dB cancelled: amplified by
    // 1/G1 = 1e20 the error was ~3e-5 dB.
    let stages = [(0.0, -200.0), (1e-12, 0.0)];
    let want = 10.0 * (1.0 + (std::f64::consts::LN_10 * 1e-13).exp_m1() / 1e-20).log10();
    rel_close(
        rf_noise_figure_cascade_db(&stages).unwrap(),
        want,
        1e-12,
        "noise cascade tiny nf",
    );
}

#[test]
fn proof14_fspl_and_friis_extremes() {
    use crate::leap23::{rf_free_space_path_loss_db, rf_friis_received_power_w};
    // distance * freq overflowed to inf: loss is ~452 dB.
    let want = 20.0
        * ((4.0 * std::f64::consts::PI / crate::leap23::RF_SPEED_OF_LIGHT_M_PER_S).log10() + 30.0);
    rel_close(
        rf_free_space_path_loss_db(1e15, 1e15).unwrap(),
        want,
        1e-12,
        "fspl",
    );
    // Zero transmit power is honestly zero received power,
    // even when lambda/(4 pi d) overflows.
    assert_eq!(
        rf_friis_received_power_w(0.0, 1.0, 1.0, 5e-324, 1e-320),
        Some(0.0)
    );
}

#[test]
fn proof14_mix_streams_subnormal_flows() {
    use crate::leap23::psychro_mix_streams;
    // Equal subnormal flows: m_i * h_i quantised to
    // subnormal steps, shifting the mixed enthalpy.
    let s = psychro_mix_streams(5e-324, -60.0, 0.0, 5e-324, 80.0, 0.0).unwrap();
    close(s.t_c, 10.0, 1e-9, "mix t");
    close(s.humidity_ratio, 0.0, 0.0, "mix w");
}

#[test]
fn proof14_dc_power_flow_tiny_reactance() {
    use crate::leap23::elec_dc_power_flow;
    // Susceptance 1/x overflowed at x = 1e-320, refusing a
    // two-bus flow whose angle is exactly x * P.
    let r = elec_dc_power_flow(2, 0, &[(0, 1, 1e-320)], &[0.0, 1.0]).unwrap();
    rel_close(r.angles_rad[1], 1e-320, 1e-9, "dc angle");
    rel_close(r.branch_flows_pu[0], -1.0, 1e-12, "dc flow");
}

// ---------------------------------------------------------------------
// leap17 forged persistence bar
// ---------------------------------------------------------------------

#[test]
fn proof14_persistence_forged_bar() {
    use crate::leap17::PersistenceBar;
    // Public fields: death before birth reported a negative
    // persistence, infinite/NaN deaths leaked through,
    // although every other entry point validates bars.
    let bar = PersistenceBar {
        dimension: 0,
        birth: 2.0,
        death: Some(1.0),
    };
    assert_eq!(bar.persistence(), None);
    let bar = PersistenceBar {
        dimension: 0,
        birth: 0.0,
        death: Some(f64::INFINITY),
    };
    assert_eq!(bar.persistence(), None);
    let bar = PersistenceBar {
        dimension: 0,
        birth: f64::NAN,
        death: Some(1.0),
    };
    assert_eq!(bar.persistence(), None);
    let bar = PersistenceBar {
        dimension: 0,
        birth: 1.0,
        death: Some(3.0),
    };
    assert_eq!(bar.persistence(), Some(2.0));
    let bar = PersistenceBar {
        dimension: 0,
        birth: 1.0,
        death: None,
    };
    assert_eq!(bar.persistence(), None);
}

#[test]
fn proof14_newsvendor_fractile_overflow() {
    use crate::leap22::newsvendor_normal;
    // underage + overage overflowed to inf, zeroing the
    // critical fractile and refusing the whole result.
    let r = newsvendor_normal(100.0, 10.0, 1.7e308, 1e308, 0.0).unwrap();
    rel_close(r.critical_fractile, 0.7 / 1.7, 1e-12, "fractile");
    assert!(r.order_quantity > 0.0 && r.order_quantity < 100.0);
}

// ---------------------------------------------------------------------
// leap17 / leap9 / leap23 (hunter-traced candidates)
// ---------------------------------------------------------------------

#[test]
fn proof14_mdp_row_sum_tolerance_sign_flip() {
    use crate::leap17::{mdp_policy_iteration, Mdp};
    // Rows summing to 1 + 8e-10 passed the 1e-9 tolerance;
    // with discount 1 - 1e-12 the effective factor exceeded
    // 1 and positive rewards solved to hugely negative
    // "optimal" values, reported converged.
    let row = vec![0.500_000_000_4, 0.500_000_000_4];
    let mdp = Mdp {
        num_states: 2,
        num_actions: 1,
        transitions: vec![vec![row.clone()], vec![row]],
        rewards: vec![vec![1.0], vec![1.0]],
        discount: 1.0 - 1e-12,
    };
    match mdp_policy_iteration(&mdp, 100) {
        None => {}
        Some(sol) => {
            assert!(
                sol.values.iter().all(|v| *v > 0.0),
                "values {:?}",
                sol.values
            );
        }
    }
}

#[test]
fn proof14_predict_proba_huge_log_scores() {
    use crate::leap23::GaussianNaiveBayes;
    // Both joint log-likelihoods ~ -5e307: m + ln 2 rounded
    // back to m, so probabilities read [1, 1].
    let x = vec![vec![-1.0], vec![1.0], vec![-1.0], vec![1.0]];
    let model = GaussianNaiveBayes::fit(&x, &[0, 0, 1, 1], 0.0).unwrap();
    let p = model.predict_proba(&[1e154]).unwrap();
    close(p[0], 0.5, 1e-12, "gnb p0");
    close(p[1], 0.5, 1e-12, "gnb p1");
    let lp = model.predict_log_proba(&[1e154]).unwrap();
    close(lp[0], -std::f64::consts::LN_2, 1e-12, "gnb log p0");
}

#[test]
fn proof14_gradient_descent_false_convergence() {
    use crate::leap9::gradient_descent;
    // Improvement 199 < tol * (1 + |value|) ~ 1000 for
    // f = 1e12 + x^2, so it "converged" at x = 99.
    let r = gradient_descent(|x| 1e12 + x[0] * x[0], &[100.0], 100, 1e-9).unwrap();
    assert!(
        !r.converged || r.x[0].abs() < 1.0,
        "gradient descent: {r:?}"
    );
}

#[test]
fn proof14_kalman_asymmetric_indefinite_process_cov() {
    use crate::leap17::{kalman_forecast, KalmanModel};
    // Asymmetry 9e-10 passed the absolute-floored symmetry
    // tolerance and the PSD zero-pivot check; the
    // symmetrised matrix has a negative eigenvalue.
    let model = KalmanModel {
        transition: vec![vec![0.0, 0.0], vec![0.0, 0.0]],
        observation: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
        process_cov: vec![vec![1e-20, 0.0], vec![9e-10, 1.0]],
        obs_cov: vec![vec![1.0, 0.0], vec![0.0, 1.0]],
        initial_mean: vec![0.0, 0.0],
        initial_cov: vec![vec![0.0, 0.0], vec![0.0, 0.0]],
    };
    let zero = vec![vec![0.0, 0.0], vec![0.0, 0.0]];
    assert!(kalman_forecast(&model, &[0.0, 0.0], &zero, 1).is_none());
}

#[test]
fn proof14_kmeans_tiny_scale_collapse() {
    use crate::leap17::kmeans;
    // Squared distances underflowed to 0 at 1e-200 scale:
    // every point tied into cluster 0, leaving an empty
    // cluster in a reported 2-clustering.
    let data = vec![vec![0.0], vec![1e-200], vec![2e-200]];
    let r = kmeans(&data, 2, 10, 0).unwrap();
    assert!(
        r.cluster_sizes.iter().all(|s| *s > 0),
        "sizes {:?}",
        r.cluster_sizes
    );
    assert_eq!(r.cluster_sizes.iter().sum::<usize>(), 3);
}

#[test]
fn proof14_singular_values_scale() {
    use crate::leap9::{condition_number, singular_values};
    // A^T A under/overflowed at 1e-200 / 1e200 scale.
    let sv = singular_values(&[&[1e-200]]).unwrap();
    rel_close(sv[0], 1e-200, 1e-12, "sv tiny");
    rel_close(
        condition_number(&[&[1e-200]]).unwrap(),
        1.0,
        1e-12,
        "cond tiny",
    );
    let sv = singular_values(&[&[1e200]]).unwrap();
    rel_close(sv[0], 1e200, 1e-12, "sv huge");
    rel_close(
        condition_number(&[&[1e200]]).unwrap(),
        1.0,
        1e-12,
        "cond huge",
    );
}

#[test]
fn proof14_euler_buckling_underflow() {
    use crate::leap23::euler_buckling_load;
    // pi^2 E I and (K L)^2 both underflowed to 0: 0/0
    // refused a load of pi^2.
    rel_close(
        euler_buckling_load(1e-200, 1e-200, 1e-100, 1e-100).unwrap(),
        std::f64::consts::PI.powi(2),
        1e-12,
        "euler load",
    );
}

#[test]
fn proof14_variogram_tiny_h() {
    use crate::leap23::{variogram_value, VariogramModel23};
    // rho rounded to exactly 1 at tiny h/range, zeroing a
    // semivariance of sill * 3h/range ~ 3e291.
    rel_close(
        variogram_value(VariogramModel23::Exponential, 1e-17, 0.0, 1e308, 1.0).unwrap(),
        3e291,
        1e-9,
        "variogram exp",
    );
    rel_close(
        variogram_value(VariogramModel23::Gaussian, 1e-9, 0.0, 1e308, 1.0).unwrap(),
        3e290,
        1e-9,
        "variogram gauss",
    );
    rel_close(
        variogram_value(VariogramModel23::Spherical, 1e-17, 0.0, 1e308, 1.0).unwrap(),
        1.5e291,
        1e-9,
        "variogram spherical",
    );
}

#[test]
fn proof14_biquad_lowpass_dc_gain() {
    use crate::leap9::Biquad;
    // 1 - cos(omega) rounded to 0 at omega = 2 pi 1e-9,
    // zeroing every numerator coefficient: DC gain 0
    // instead of 1.
    let b = Biquad::lowpass(1e9, 1.0, std::f64::consts::FRAC_1_SQRT_2).unwrap();
    rel_close(
        b.magnitude_response(1e9, 0.0).unwrap(),
        1.0,
        1e-9,
        "biquad dc gain",
    );
    // Highpass near Nyquist is the mirror image.
    let b = Biquad::highpass(1e9, 5e8 - 1.0, std::f64::consts::FRAC_1_SQRT_2).unwrap();
    rel_close(
        b.magnitude_response(1e9, 5e8).unwrap(),
        1.0,
        1e-6,
        "biquad nyquist gain",
    );
}
