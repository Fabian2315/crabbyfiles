//! Proof/depth round 25: hostile and false-ready corpus
//! beyond rounds 1-24, starting from proof24's recorded
//! candidates (leap22/23 struct-return fields at extreme
//! inputs, cosmology dimensionless*hubble-time products at
//! tiny H0, main.rs draw-path forged fields, GTFS
//! frequencies duplicate trip rows, pert_analyse18 path
//! variance when multiple critical paths tie) plus the
//! adjacent scaled-product cluster those candidates exposed
//! (intermediates under/overflowing although the true
//! result is representable, and Some(inf) products).
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix (guards
//! that already passed are marked as such).

#[cfg(test)]
mod tests {
    fn close_rel(actual: f64, expected: f64, rel: f64) {
        assert!(
            actual.is_finite() && (actual - expected).abs() <= rel * expected.abs(),
            "expected {expected}, got {actual}"
        );
    }

    // ---- leap22 struct return: steady-state peak/trough
    // ---- formed F*dose/vd first; that scale underflowed
    // ---- to 0 although dividing by tiny ke/tau brings
    // ---- the average back to a tame value.

    #[test]
    fn proof25_peak_trough_scale_underflow() {
        use crate::leap22::steady_state_peak_trough22;
        // F*dose underflows to 0; vd/ke/tau bring the
        // average back to 1e-100.
        let r = steady_state_peak_trough22(1.0e-200, 1.0e-300, 1.0, 1.0, 1.0e-200).unwrap();
        close_rel(r.average, 1.0e-100, 1.0e-12);
        close_rel(r.peak, 1.0e-100 / (1.0 - (-1.0f64).exp()), 1.0e-12);
        close_rel(r.trough, r.peak / std::f64::consts::E, 1.0e-12);
        // Guard: ordinary values unchanged.
        let r = steady_state_peak_trough22(100.0, 10.0, 0.1, 12.0, 1.0).unwrap();
        assert!(r.peak > r.average && r.average > r.trough && r.trough > 0.0);
    }

    // ---- leap22 scaled products: denominator products
    // ---- underflowed (inf/None) and numerator products
    // ---- underflowed (false 0) although the quotients
    // ---- are representable.

    #[test]
    fn proof25_average_css_and_auc_tau_scaled() {
        use crate::leap22::{auc_tau_steady22, average_css22};
        close_rel(
            average_css22(1.0e-300, 1.0, 1.0e-200, 1.0e-200).unwrap(),
            1.0e100,
            1.0e-12,
        );
        assert_eq!(
            auc_tau_steady22(1.0e-300, f64::MIN_POSITIVE, 1.0e-300),
            Some(f64::MIN_POSITIVE)
        );
    }

    #[test]
    fn proof25_loading_maintenance_dose_scaled() {
        use crate::leap22::{dose_for_target_peak22, loading_dose22, maintenance_dose_rate22};
        assert_eq!(
            loading_dose22(f64::MIN_POSITIVE, f64::MIN_POSITIVE, f64::MIN_POSITIVE),
            Some(f64::MIN_POSITIVE)
        );
        assert_eq!(
            maintenance_dose_rate22(f64::MIN_POSITIVE, f64::MIN_POSITIVE, f64::MIN_POSITIVE),
            Some(f64::MIN_POSITIVE)
        );
        // target*vd/F = MIN_POSITIVE, times (1 - e^-1).
        let dose = dose_for_target_peak22(
            f64::MIN_POSITIVE,
            f64::MIN_POSITIVE,
            1.0,
            1.0,
            f64::MIN_POSITIVE,
        )
        .unwrap();
        assert!(dose > 0.0 && dose < f64::MIN_POSITIVE, "dose={dose}");
        close_rel(dose, f64::MIN_POSITIVE * (1.0 - (-1.0f64).exp()), 1.0e-9);
    }

    #[test]
    fn proof25_iv_auc_to_time_and_oral_scaled() {
        use crate::leap22::{iv_bolus_auc_to_time22, oral_conc22};
        // dose/(vd*ke) with vd*ke underflowing to 0.
        // Partial AUC ~ dose*t/vd here (ke*t is tiny).
        close_rel(
            iv_bolus_auc_to_time22(1.0e-300, 1.0e-200, 1.0e-200, 1.0e7).unwrap(),
            1.0e-93,
            1.0e-9,
        );
        // F*dose underflows; /vd brings the scale back.
        close_rel(
            oral_conc22(1.0e-200, 1.0e-200, 1.0e-300, 1.0, 1.0, 1.0).unwrap(),
            1.0e-100 / std::f64::consts::E,
            1.0e-9,
        );
    }

    #[test]
    fn proof25_infusion_scaled() {
        use crate::leap22::{infusion_conc22, infusion_stop_conc22};
        // Css = rate/CL overflows, but the approach factor
        // ke*t is tiny: true concentration is rate itself.
        close_rel(
            infusion_conc22(1.0e12, f64::MIN_POSITIVE, f64::MIN_POSITIVE, 1.0).unwrap(),
            1.0e12,
            1.0e-9,
        );
        // Css overflows at the stop, then decay by e^-20
        // brings the measured concentration back finite:
        // (1e12 / 1e-300) * 1 * e^-20.
        close_rel(
            infusion_stop_conc22(1.0e12, 1.0e-300, 1.0, 100.0, 20.0).unwrap(),
            2.061_153_622_438_558e303,
            1.0e-9,
        );
    }

    #[test]
    fn proof25_two_compartment_mrt_tiny_alpha() {
        use crate::leap22::two_compartment_mrt22;
        // alpha^2 underflowed, so AUMC was inf although
        // MRT = 1/alpha is representable.
        close_rel(
            two_compartment_mrt22(1.0, 1.0e-200, 0.0, 1.0).unwrap(),
            1.0e200,
            1.0e-12,
        );
        // A dominates although A/alpha itself overflows.
        close_rel(
            two_compartment_mrt22(1.0e12, 1.0e-300, 1.0, 1.0).unwrap(),
            1.0e300,
            1.0e-9,
        );
    }

    // ---- leap22b struct returns: an under-damped metrics
    // ---- struct carried None peak/rise (the not-under-
    // ---- damped sentinel) when wd was so small the peak
    // ---- time overflowed; ZN reaction kp overflowed in
    // ---- an intermediate division.

    #[test]
    fn proof25_second_order_metrics_underdamped_none_fields() {
        use crate::leap22b::second_order_metrics22;
        // zeta < 1 (under-damped) but wd ~ 1.5e-308, so
        // peak/rise times overflow: refuse whole rather
        // than report the not-under-damped shape.
        assert_eq!(second_order_metrics22(1.0 - f64::EPSILON, 1.0e-301), None);
        // Guards: under-damped fields present, over-damped
        // fields None.
        let under = second_order_metrics22(0.5, 2.0).unwrap();
        assert!(under.peak_time_secs.is_some() && under.rise_time_secs.is_some());
        let over = second_order_metrics22(2.0, 2.0).unwrap();
        assert!(over.peak_time_secs.is_none() && over.rise_time_secs.is_none());
    }

    #[test]
    fn proof25_ziegler_nichols_reaction_scaled() {
        use crate::leap22b::ziegler_nichols_reaction22;
        let gains = ziegler_nichols_reaction22(1.0e-300, 1.0e9, 1.0e12).unwrap();
        close_rel(gains.kp, 1.2e303, 1.0e-12);
        assert_eq!(gains.ti_secs, Some(2.0e9));
    }

    // ---- leap23 struct/tuple returns and adjacent scaled
    // ---- products.

    #[test]
    fn proof25_consecutive_b_peak_conc_tiny_rates() {
        use crate::leap23::consecutive_b_peak_conc23;
        // Peak time 1/k overflows, but the peak
        // concentration A0/e does not.
        close_rel(
            consecutive_b_peak_conc23(10.0, f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            10.0 / std::f64::consts::E,
            1.0e-12,
        );
        // Guard: k1=1, k2=2 peaks at A0/4.
        close_rel(
            consecutive_b_peak_conc23(10.0, 1.0, 2.0).unwrap(),
            2.5,
            1.0e-12,
        );
        close_rel(
            consecutive_b_peak_conc23(10.0, 2.0, 1.0).unwrap(),
            5.0,
            1.0e-12,
        );
    }

    #[test]
    fn proof25_inhibition_and_mm_scaled() {
        use crate::leap23::{
            cheng_prusoff_ki23, michaelis_menten_rate23, noncompetitive_apparent_vmax23,
            uncompetitive_apparent23,
        };
        // vmax*ki / km*ki underflowed although the
        // apparent values are half the inputs.
        let (vmax_app, km_app) =
            uncompetitive_apparent23(1.0e-300, 2.0e-300, 1.0e-200, 1.0e-200).unwrap();
        close_rel(vmax_app, 5.0e-301, 1.0e-12);
        close_rel(km_app, 1.0e-300, 1.0e-12);
        close_rel(
            noncompetitive_apparent_vmax23(1.0e-300, 1.0e-200, 1.0e-200).unwrap(),
            5.0e-301,
            1.0e-12,
        );
        close_rel(
            cheng_prusoff_ki23(1.0e-300, 1.0e-200, 1.0e-200).unwrap(),
            5.0e-301,
            1.0e-12,
        );
        // vmax*substrate underflowed.
        close_rel(
            michaelis_menten_rate23(1.0e-200, 1.0e-200, 1.0e-200).unwrap(),
            5.0e-201,
            1.0e-12,
        );
    }

    #[test]
    fn proof25_hill_coefficient_log_odds() {
        use crate::leap23::hill_coefficient23;
        // Odds ratio overflows although its log is ~744;
        // s2/s1 = e makes n that log.
        let n = hill_coefficient23(
            f64::MIN_POSITIVE,
            1.0,
            1.0 - f64::EPSILON,
            std::f64::consts::E,
        )
        .unwrap();
        assert!(n > 700.0 && n < 760.0, "n={n}");
        // s2/s1 underflows to 0 although ln(s2/s1) is tame.
        let n = hill_coefficient23(0.25, 1.0e15, 0.75, f64::MIN_POSITIVE).unwrap();
        assert!(n.is_finite() && n < 0.0, "n={n}");
    }

    #[test]
    fn proof25_eyring_delta_g_log_prefactor() {
        use crate::leap23::{eyring_delta_g23, eyring_rate23};
        // Prefactor k_B T/h underflows at T = MIN_POSITIVE
        // although ln(rate/prefactor) is tame and dG is
        // representable (negative: rate above prefactor).
        let dg = eyring_delta_g23(f64::MIN_POSITIVE, 1.0).unwrap();
        assert!(dg < 0.0 && dg > -1.0e-300, "dg={dg}");
        // Rate: prefactor underflows to 0 although the
        // Boltzmann factor brings the product back.
        let rate = eyring_rate23(f64::MIN_POSITIVE, -1.0e-305).unwrap();
        assert!(rate > 0.0 && rate < 1.0e-260, "rate={rate}");
    }

    // ---- cosmology: dimensionless * hubble-time/distance
    // ---- products. Tiny H0 made the hubble factor inf
    // ---- (refusing finite products) and large finite
    // ---- hubble factors made Some(inf) products.

    #[test]
    fn proof25_cosmology_age_tiny_h0_high_z() {
        use crate::leap21::{age_at_redshift_gyr21, Cosmology21};
        let eds = Cosmology21::einstein_de_sitter21(f64::MIN_POSITIVE).unwrap();
        close_rel(age_at_redshift_gyr21(eds, 1.0e6).unwrap(), 2.93e301, 1.0e-3);
    }

    #[test]
    fn proof25_cosmology_lookback_comoving_tiny() {
        use crate::leap21::{comoving_distance_mpc21, lookback_time_gyr21, Cosmology21};
        let cosmo = Cosmology21 {
            h0_km_s_mpc: f64::MIN_POSITIVE,
            ..Cosmology21::planck21()
        };
        close_rel(
            lookback_time_gyr21(cosmo, 1.0e-300).unwrap(),
            4.395e10,
            1.0e-3,
        );
        close_rel(
            comoving_distance_mpc21(cosmo, 1.0e-300).unwrap(),
            1.347e13,
            1.0e-3,
        );
    }

    #[test]
    fn proof25_cosmology_some_inf_products_refuse() {
        use crate::leap21::{
            age_fraction_at_redshift21, age_of_universe_gyr21, event_horizon_mpc21,
            luminosity_distance_mpc21, particle_horizon_mpc21, Cosmology21,
        };
        // Hubble time finite (~1.96e308 Gyr) but the age
        // product overflows.
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 5.0e-306,
            ..Cosmology21::planck21()
        };
        assert_eq!(age_of_universe_gyr21(cosmo), None);
        // Fraction must not read a false exact 0 from
        // finite/inf.
        assert_eq!(age_fraction_at_redshift21(cosmo, 1.0), None);
        // Hubble distance finite (~1e308 Mpc) but the
        // horizon/luminosity products overflow.
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 3.0e-303,
            ..Cosmology21::planck21()
        };
        assert_eq!(particle_horizon_mpc21(cosmo), None);
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 1.76e-303,
            ..Cosmology21::planck21()
        };
        assert_eq!(event_horizon_mpc21(cosmo), None);
        assert_eq!(luminosity_distance_mpc21(cosmo, 1.0), None);
    }

    #[test]
    fn proof25_cosmology_transverse_tiny_curvature() {
        use crate::leap21::{
            comoving_distance_mpc21, transverse_comoving_distance_mpc21, Cosmology21,
        };
        // omega_k = 2e-9: dh/root overflowed although
        // sinh(arg)/root is tame and D_M ~= D_C.
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 3.0e-303,
            omega_m: 0.315,
            omega_lambda: 0.685 - 2.0e-9,
            omega_r: 0.0,
        };
        let los = comoving_distance_mpc21(cosmo, 1.0).unwrap();
        let transverse = transverse_comoving_distance_mpc21(cosmo, 1.0).unwrap();
        close_rel(transverse, los, 1.0e-6);
    }

    #[test]
    fn proof25_cosmology_modulus_and_angular_scale() {
        use crate::leap21::{
            angular_scale_kpc_per_arcsec21, cosmology_distance_modulus21, Cosmology21,
        };
        // Luminosity distance ~1e308 Mpc: mpc*1e6 overflowed
        // inside the log.
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 4.6e-303,
            ..Cosmology21::planck21()
        };
        let modulus = cosmology_distance_modulus21(cosmo, 1.0).unwrap();
        assert!(modulus > 1_500.0 && modulus < 1_600.0, "modulus={modulus}");
        // Angular-diameter distance ~6.5e307 Mpc: da*1000
        // overflowed although the scale is representable.
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 1.76e-303,
            ..Cosmology21::planck21()
        };
        let scale = angular_scale_kpc_per_arcsec21(cosmo, 1.0).unwrap();
        assert!(scale > 1.0e305 && scale < 1.0e306, "scale={scale}");
    }

    #[test]
    fn proof25_cosmology_redshift_drift_tiny_h0() {
        use crate::leap21::{redshift_drift_cm_s_per_decade21, Cosmology21};
        let cosmo = Cosmology21 {
            h0_km_s_mpc: f64::MIN_POSITIVE,
            ..Cosmology21::planck21()
        };
        let drift = redshift_drift_cm_s_per_decade21(cosmo, 2.0).unwrap();
        assert!(drift.abs() < 1.0e-300, "drift={drift}");
        // Guard: Planck drift at z=2 is a few cm/s/decade.
        let drift = redshift_drift_cm_s_per_decade21(Cosmology21::planck21(), 2.0).unwrap();
        assert!(drift.abs() < 20.0, "drift={drift}");
    }

    // ---- GTFS frequencies: duplicate (trip, start) rows
    // ---- and overlapping same-trip windows parsed clean,
    // ---- double-counting departures on expansion. Other
    // ---- GTFS parsers refuse duplicate primary keys.

    #[test]
    fn proof25_gtfs_frequencies_duplicate_and_overlap() {
        use crate::leap19::parse_gtfs_frequencies19;
        let header = "trip_id,start_time,end_time,headway_secs,exact_times\n";
        // Exact duplicate row.
        assert!(parse_gtfs_frequencies19(&format!(
            "{header}T1,08:00:00,09:00:00,600,0\nT1,08:00:00,09:00:00,600,0\n"
        ))
        .is_err());
        // Same trip and start, different headway.
        assert!(parse_gtfs_frequencies19(&format!(
            "{header}T1,08:00:00,09:00:00,600,0\nT1,08:00:00,10:00:00,900,0\n"
        ))
        .is_err());
        // Overlapping windows for one trip.
        assert!(parse_gtfs_frequencies19(&format!(
            "{header}T1,08:00:00,09:00:00,600,0\nT1,08:30:00,09:30:00,600,0\n"
        ))
        .is_err());
        // Guards: adjacent windows for one trip and
        // overlapping windows for different trips are fine.
        assert_eq!(
            parse_gtfs_frequencies19(&format!(
                "{header}T1,08:00:00,09:00:00,600,0\nT1,09:00:00,10:00:00,900,0\nT2,08:30:00,09:30:00,600,0\n"
            ))
            .unwrap()
            .len(),
            3
        );
    }

    #[test]
    fn proof25_gtfs_service_days_corrupt_nonmatching_rows() {
        use crate::leap19::{gtfs_service_days_between19, GtfsCalendar19, GtfsCalendarDate19};
        use crate::planner::CivilDate;
        let date = |y, m, d| CivilDate::new(y, m, d).unwrap();
        let cal = |id: &str, start, end| GtfsCalendar19 {
            service_id: id.to_string(),
            weekdays: [true; 7],
            start,
            end,
        };
        let own = cal("S", date(2026, 1, 1), date(2026, 12, 31));
        let from = date(2026, 1, 1);
        let to = date(2026, 1, 7);
        // Guard: clean feed counts the week.
        assert_eq!(
            gtfs_service_days_between19(&[own.clone()], &[], "S", from, to),
            Some(7)
        );
        // Duplicate primary key on a non-matching service.
        let dup = cal("X", date(2026, 1, 1), date(2026, 12, 31));
        assert_eq!(
            gtfs_service_days_between19(&[own.clone(), dup.clone(), dup], &[], "S", from, to),
            None
        );
        // Inverted calendar on a non-matching service.
        let inverted = cal("X", date(2026, 12, 31), date(2026, 1, 1));
        assert_eq!(
            gtfs_service_days_between19(&[own.clone(), inverted], &[], "S", from, to),
            None
        );
        // Invalid exception type on a non-matching service.
        let bad_exception = GtfsCalendarDate19 {
            service_id: "X".to_string(),
            date: date(2026, 1, 2),
            exception_type: 3,
        };
        assert_eq!(
            gtfs_service_days_between19(&[own], &[bad_exception], "S", from, to),
            None
        );
    }

    // ---- PERT: two tied critical paths, one deterministic
    // ---- (smaller id) and one variable. Variance came
    // ---- from the walked min-id path only, so completion
    // ---- by the expected duration read probability 1.

    #[test]
    fn proof25_pert_tied_critical_paths_variance() {
        use crate::leap18::{pert_analyse18, pert_completion_prob18, PertTask18};
        let task = |id, optimistic, most_likely, pessimistic| PertTask18 {
            id,
            predecessors: vec![],
            optimistic,
            most_likely,
            pessimistic,
        };
        let result =
            pert_analyse18(&[task(1, 10.0, 10.0, 10.0), task(2, 0.0, 10.0, 20.0)]).unwrap();
        close_rel(result.expected_duration, 10.0, 1.0e-12);
        close_rel(result.variance, 100.0 / 9.0, 1.0e-12);
        assert_eq!(result.critical_path, vec![2]);
        let prob = pert_completion_prob18(&result, 10.0).unwrap();
        assert!((prob - 0.5).abs() < 1.0e-6, "prob={prob}");
        // Guard: a single critical path keeps its variance.
        let single = pert_analyse18(&[task(1, 0.0, 10.0, 20.0)]).unwrap();
        close_rel(single.variance, 100.0 / 9.0, 1.0e-12);
        assert_eq!(single.critical_path, vec![1]);
    }

    #[test]
    fn proof25_pert_tied_paths_shared_predecessor() {
        use crate::leap18::{pert_analyse18, PertTask18};
        // A (variable) -> B (deterministic) and A -> C
        // (variable): both completions tie; the reported
        // path must be the max-variance one (A+C), not the
        // min-id successor walk (A+B).
        let tasks = vec![
            PertTask18 {
                id: 1,
                predecessors: vec![],
                optimistic: 0.0,
                most_likely: 10.0,
                pessimistic: 20.0,
            },
            PertTask18 {
                id: 2,
                predecessors: vec![1],
                optimistic: 10.0,
                most_likely: 10.0,
                pessimistic: 10.0,
            },
            PertTask18 {
                id: 3,
                predecessors: vec![1],
                optimistic: 0.0,
                most_likely: 10.0,
                pessimistic: 20.0,
            },
        ];
        let result = pert_analyse18(&tasks).unwrap();
        close_rel(result.expected_duration, 20.0, 1.0e-12);
        close_rel(result.variance, 200.0 / 9.0, 1.0e-12);
        assert_eq!(result.critical_path, vec![1, 3]);
    }

    #[test]
    fn proof25_exp_decay_compensation() {
        use crate::leap22::{
            infusion_stop_conc22, iv_bolus_conc22, oral_conc22, two_compartment_conc22,
        };
        // exp(-800) underflows to 0, but the prefactors are
        // ~1e317, so the concentrations are representable.
        let c = iv_bolus_conc22(1.0e9, f64::MIN_POSITIVE, 800.0, 1.0).unwrap();
        assert!(c > 0.0 && c < 1.0e-28, "c={c}");
        let c = oral_conc22(1.0e9, 1.0, f64::MIN_POSITIVE, 800.0, 800.0, 1.0).unwrap();
        assert!(c > 0.0 && c < 1.0e-25, "c={c}");
        let c = infusion_stop_conc22(1.0e12, f64::MIN_POSITIVE, 1.0, 100.0, 800.0).unwrap();
        assert!(c > 0.0 && c < 1.0e-25, "c={c}");
        // A * exp(-750) with A = 1e12 is subnormal-range,
        // not zero.
        let c = two_compartment_conc22(1.0e12, 750.0, 0.0, 1.0, 1.0).unwrap();
        assert!(c > 0.0 && c < 1.0e-312, "c={c}");
    }
}
