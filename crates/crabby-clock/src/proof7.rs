//! Proof/depth round 7: hostile and false-ready corpus
//! beyond rounds 1-6.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    fn close(actual: f64, expected: f64, tol: f64, what: &str) {
        assert!(
            (actual - expected).abs() <= tol,
            "{what}: {actual} vs {expected}"
        );
    }

    // ---- calendar / scheduling logic ----

    #[test]
    fn aztec_next_reading_never_before_from() {
        use crate::leap18::{aztec_default_correlation18, next_aztec_reading18};
        use crate::planner::CivilDate;
        let corr = aztec_default_correlation18();
        // Anchor 2024-03-12 carries tonal 12, sign 17, xiuh 0.
        let from = CivilDate::new(2024, 3, 11).unwrap();
        assert_eq!(
            next_aztec_reading18(from, 12, 17, 0, &corr),
            CivilDate::new(2024, 3, 12)
        );
        // Exactly one Calendar Round (18980 days) before the
        // anchor the same reading occurs on `from` itself.
        let from = CivilDate::new(1972, 3, 25).unwrap();
        assert_eq!(
            next_aztec_reading18(from, 12, 17, 0, &corr),
            Some(from),
            "occurrence exactly at from"
        );
        // Day after the anchor: next is a full round later.
        let from = CivilDate::new(2024, 3, 13).unwrap();
        let next = next_aztec_reading18(from, 12, 17, 0, &corr).unwrap();
        assert!(next.to_days() - from.to_days() == 18_979);
    }

    #[test]
    fn cds_virtual_times_above_single_machine_cap() {
        use crate::leap18::{cds_order18, FlowJob18};
        let jobs = vec![
            FlowJob18 {
                id: 1,
                times: vec![600_000_000, 600_000_000, 600_000_000],
            },
            FlowJob18 {
                id: 2,
                times: vec![1, 1, 1],
            },
        ];
        let (order, makespan) = cds_order18(&jobs).expect("valid jobs");
        assert_eq!(order.len(), 2);
        assert!(makespan >= 1_800_000_000);
    }

    #[test]
    fn pinned_first_nonadjacent_duplicates_and_quadratic() {
        use crate::model::{pinned_first, WORLD_CITIES};
        let cities: Vec<_> = WORLD_CITIES.iter().collect();
        let pinned = vec![
            "London".to_string(),
            "Paris".to_string(),
            "London".to_string(),
        ];
        let out = pinned_first(cities.clone(), &pinned);
        assert_eq!(out.len(), cities.len(), "no duplicated city");
        assert_eq!(out[0].name, "London");
        assert_eq!(out[1].name, "Paris");
        // Hostile pin list: quadratic scan must not blow up.
        let hostile: Vec<String> = (0..50_000).map(|i| format!("Nowhere {i}")).collect();
        let start = std::time::Instant::now();
        let out = pinned_first(cities, &hostile);
        assert_eq!(out.len(), WORLD_CITIES.len());
        assert!(start.elapsed().as_secs() < 2, "pinned_first quadratic");
    }

    #[test]
    fn upcoming_alarms_unbounded_alarm_slice() {
        use crate::model::{upcoming_alarms, Alarm};
        // 200k daily alarms, count 64: collecting 64 triggers
        // per alarm before truncating is unbounded work.
        let alarms: Vec<Alarm> = (0..200_000u64)
            .map(|id| {
                let mut a = Alarm::new(id, "x", 7, 30);
                a.days = [true; 7];
                a
            })
            .collect();
        let start = std::time::Instant::now();
        let out = upcoming_alarms(&alarms, 1_797_372_330, -300, 64);
        assert_eq!(out.len(), 64);
        assert!(
            start.elapsed().as_secs() < 2,
            "upcoming_alarms materialised every alarm's triggers"
        );
    }

    #[test]
    fn focus_plan_forged_minutes_and_cycles() {
        use crate::model::{FocusPhase, FocusSession};
        let mut s = FocusSession::new(25, 5, 15, 4);
        s.focus_minutes = 1_000_000_000;
        // plan must use the same clamped phase length as
        // phase_duration_ms, not saturate to i64::MAX.
        let plan = s.plan(0, 2);
        assert_eq!(plan[0].ends_at_ms, s.phase_duration_ms());
        // Forged huge cycles: set_finish must not claim the
        // set finishes now.
        let mut s = FocusSession::new(25, 5, 15, 4);
        s.cycles_before_long = u32::MAX;
        assert!(s.set_finish_ms(0) > 0);
        let _ = FocusPhase::Focus;
    }

    #[test]
    fn bahai_forged_year_and_vahid_fields_refused() {
        use crate::leap15::{bahai_from_gregorian15, gregorian_from_bahai15, BahaiDate15};
        use crate::planner::CivilDate;
        let base = BahaiDate15 {
            year: 181,
            month: 1,
            day: 1,
            year_of_vahid: 10,
            vahid: 10,
            kull_i_shay: 1,
        };
        // Extreme years panicked on `date.year - 1` /
        // `start_year + 1` before any range check.
        for year in [i64::MIN, i64::MAX, i64::MAX - 1843, -100_000, 100_000] {
            assert_eq!(
                gregorian_from_bahai15(BahaiDate15 { year, ..base }),
                None,
                "year {year}"
            );
        }
        // Inconsistent Vahid/Kull-i-Shay fields are forged:
        // they must not silently round-trip to a date whose
        // reading disagrees with the input.
        let forged = BahaiDate15 {
            year_of_vahid: 1,
            vahid: 1,
            kull_i_shay: 9,
            ..base
        };
        assert_eq!(gregorian_from_bahai15(forged), None);
        // Genuine reading round-trips.
        let greg = gregorian_from_bahai15(base).unwrap();
        assert_eq!(bahai_from_gregorian15(greg), Some(base));
        assert_eq!(greg, CivilDate::new(2024, 3, 21).unwrap());
    }

    // ---- wrong formula / clamped solver ----

    #[test]
    fn branching_extinction_is_poisson_not_geometric() {
        use crate::leap23::branching_extinction_probability23;
        // Poisson offspring: q = exp(R(q-1)), q(2) = 0.20318787.
        close(
            branching_extinction_probability23(2.0).unwrap(),
            0.203_187_87,
            1e-6,
            "poisson extinction R=2",
        );
        close(
            branching_extinction_probability23(1.5).unwrap(),
            0.417_188_36,
            1e-6,
            "poisson extinction R=1.5",
        );
        assert_eq!(branching_extinction_probability23(1.0), Some(1.0));
        assert_eq!(branching_extinction_probability23(0.5), Some(1.0));
        // Large R: q ~ exp(-R), not 1/R.
        let q = branching_extinction_probability23(50.0).unwrap();
        assert!(q < 1e-20, "q(50)={q}");
    }

    #[test]
    fn consecutive_chain_tiny_rates_no_fabricated_c() {
        use crate::leap23::{consecutive_b_peak_time23, consecutive_chain23};
        // k2 = 0: C can never form, however small k1 is.
        let r = consecutive_chain23(1.0, 9e-16, 0.0, 1e15).unwrap();
        close(r.a, (-0.9f64).exp(), 1e-9, "a");
        close(r.b, 1.0 - (-0.9f64).exp(), 1e-9, "b");
        assert_eq!(r.c, 0.0);
        // Peak time with tiny but very different rates:
        // ln(k2/k1)/(k2-k1) with k1=1e-16, k2=2e-16.
        let t = consecutive_b_peak_time23(1e-16, 2e-16).unwrap();
        close(t / 1e16, std::f64::consts::LN_2, 1e-9, "peak time scaled");
        // Near-equal ordinary rates keep mass conservation.
        let r = consecutive_chain23(2.0, 1.0, 1.0 + 1e-13, 3.0).unwrap();
        close(r.a + r.b + r.c, 2.0, 1e-9, "mass");
        close(r.b, 2.0 * 3.0 * (-3.0f64).exp(), 1e-6, "equal-rate b");
    }

    #[test]
    fn michaelis_menten_substrate_not_clamped_at_bracket_floor() {
        use crate::leap23::michaelis_menten_substrate_after23;
        // After 1e15 s at Vmax=2 the substrate is ~0, not the
        // bracket floor s0*1e-15 = 1.
        let s = michaelis_menten_substrate_after23(2.0, 1.0, 1e15, 1e15).unwrap();
        assert!(s < 1e-6, "substrate {s}");
        // Ordinary case still solves the integrated equation.
        let s = michaelis_menten_substrate_after23(2.0, 1.0, 10.0, 5.0).unwrap();
        let t = ((10.0 - s) + (10.0 / s).ln()) / 2.0;
        close(t, 5.0, 1e-6, "mm round trip");
    }

    // ---- cancellation: 1 - exp(-x), 1 - small ----

    #[test]
    fn repeated_dose_tiny_elimination_accumulates() {
        use crate::leap22::{conc_after_doses22, steady_state_peak_trough22};
        // ke*tau = 1e-17: exp(-x) rounds to 1; 10000 doses of
        // 1 mg/L must accumulate to ~10000, not NaN/None.
        let c = conc_after_doses22(1.0, 1.0, 1e-17, 1.0, 10_000, 0.0).unwrap();
        close(c, 10_000.0, 1.0, "accumulated conc");
        let pt = steady_state_peak_trough22(1.0, 1.0, 1e-17, 1.0, 1.0).unwrap();
        close(pt.peak / 1e17, 1.0, 1e-6, "steady peak scaled");
        close(pt.trough / 1e17, 1.0, 1e-6, "steady trough scaled");
    }

    #[test]
    fn heterozygosity_large_population_drift() {
        use crate::leap23::{heterozygosity_after_drift23, heterozygosity_half_life_generations23};
        let h = heterozygosity_after_drift23(1.0, 1e16, 1e15).unwrap();
        close(h, 0.951_229_424_5, 1e-9, "heterozygosity");
        let hl = heterozygosity_half_life_generations23(1e16).unwrap();
        close(hl / 1e16, 1.386_294_361_1, 1e-9, "half life scaled");
    }

    #[test]
    fn false_alarm_tiny_power_many_trials() {
        use crate::leap18::false_alarm_prob18;
        // Tiny power means single-frequency exceedance
        // p = exp(-power) ~ 1, so FAP ~ 1.
        close(
            false_alarm_prob18(1e-17, 1e12).unwrap(),
            1.0,
            1e-12,
            "fap tiny",
        );
        // power=30, M=1e12: 1-(1-e^-30)^1e12 ~ 0.0893.
        let fap = false_alarm_prob18(30.0, 1e12).unwrap();
        close(fap, 1.0 - (-1e12 * (-30.0f64).exp()).exp(), 1e-9, "fap");
    }

    #[test]
    fn mean_kinetic_temp_equal_readings_huge_ea() {
        use crate::leap22::mean_kinetic_temp_c22;
        // exp(-Ea/RT) underflows at Ea=1e7; equal readings must
        // still return that temperature.
        close(
            mean_kinetic_temp_c22(&[25.0], 1e7).unwrap(),
            25.0,
            1e-9,
            "mkt single",
        );
        close(
            mean_kinetic_temp_c22(&[20.0, 20.0, 20.0], 1e7).unwrap(),
            20.0,
            1e-9,
            "mkt equal",
        );
        // Hot spike pulls MKT above the mean, below the spike.
        let mkt = mean_kinetic_temp_c22(&[20.0, 40.0], 1e5).unwrap();
        assert!(mkt > 30.0 && mkt < 40.0, "mkt {mkt}");
    }

    // ---- intermediate overflow / cancellation ----

    #[test]
    fn orbital_period_mean_motion_no_a_cubed_overflow() {
        use crate::leap20::{mean_motion20, orbital_period_secs20};
        // mu subnormal-tiny, a=1e18: a^3/mu overflows to inf
        // and mu/a^3 underflows to 0, though both answers are
        // representable: period = 2pi*a*sqrt(a/mu).
        let mu = f64::MIN_POSITIVE;
        let p = orbital_period_secs20(mu, 1e18).unwrap();
        let expected = 2.0 * std::f64::consts::PI * (1e18 / mu.sqrt()) * 1e9;
        close(p / expected, 1.0, 1e-12, "period scaled");
        let n = mean_motion20(mu, 1e18).unwrap();
        close(
            n * expected,
            2.0 * std::f64::consts::PI,
            1e-9,
            "mean motion",
        );
    }

    #[test]
    fn second_order_bandwidth_large_zeta() {
        use crate::leap22b::second_order_bandwidth_rad_s22;
        // zeta=1e6, wn=1: bandwidth ~ wn/(2 zeta) = 5e-7, not 0.
        let bw = second_order_bandwidth_rad_s22(1e6, 1.0).unwrap();
        close(bw / 5e-7, 1.0, 1e-6, "bandwidth scaled");
        // zeta=0: wn*sqrt(1+sqrt(2)).
        let bw = second_order_bandwidth_rad_s22(0.0, 2.0).unwrap();
        close(bw, 2.0 * (1.0 + 2.0f64.sqrt()).sqrt(), 1e-12, "bw zeta0");
    }

    #[test]
    fn isochron_large_close_x_centered() {
        use crate::leap20::{isochron_fit20, DecaySystem20, IsochronPoint20};
        let points = [
            IsochronPoint20 {
                x: 100_000_000.0,
                y: 200_000_003.0,
                sigma_y: 1.0,
            },
            IsochronPoint20 {
                x: 100_000_001.0,
                y: 200_000_005.0,
                sigma_y: 1.0,
            },
            IsochronPoint20 {
                x: 100_000_002.0,
                y: 200_000_007.0,
                sigma_y: 1.0,
            },
        ];
        let fit = isochron_fit20(DecaySystem20::RbSr, &points).expect("exact line");
        close(fit.slope, 2.0, 1e-9, "slope");
        close(fit.intercept, 3.0, 1e-6, "intercept");
        // Tiny sigma: weights overflow unscaled.
        let points: Vec<_> = points
            .iter()
            .map(|p| IsochronPoint20 {
                sigma_y: 1e-200,
                ..*p
            })
            .collect();
        let fit = isochron_fit20(DecaySystem20::RbSr, &points).expect("tiny sigma");
        close(fit.slope, 2.0, 1e-9, "slope tiny sigma");
    }

    // ---- forged structs / quadrature scale ----

    #[test]
    fn forged_weibull_refused_everywhere() {
        use crate::leap21::Weibull21;
        for w in [
            Weibull21 {
                beta: f64::NAN,
                eta: 1.0,
            },
            Weibull21 {
                beta: -1.0,
                eta: 1.0,
            },
            Weibull21 {
                beta: 2.0,
                eta: 0.0,
            },
            Weibull21 {
                beta: 2.0,
                eta: f64::INFINITY,
            },
        ] {
            assert_eq!(w.cdf21(1.0), None, "{w:?} cdf");
            assert_eq!(w.survival21(1.0), None, "{w:?} survival");
            assert_eq!(w.quantile21(0.5), None, "{w:?} quantile");
            assert_eq!(w.mean21(), None, "{w:?} mean");
            assert_eq!(w.variance21(), None, "{w:?} variance");
            assert_eq!(w.hazard21(1.0), None, "{w:?} hazard");
            assert_eq!(w.pdf21(1.0), None, "{w:?} pdf");
            assert_eq!(w.cumulative_hazard21(1.0), None, "{w:?} cumhaz");
            assert_eq!(w.conditional_survival21(1.0, 1.0), None, "{w:?} cond");
            assert_eq!(w.expected_failures21(0.0, 1.0), None, "{w:?} expfail");
        }
    }

    #[test]
    fn age_replacement_huge_replace_age_scale_aware() {
        use crate::leap21::{age_replacement_cost_rate21, Weibull21};
        // Weibull(2,1), replace at 1e15, failure cost 1:
        // expected length ~ mean 0.8862269, rate ~1.128379.
        let life = Weibull21::new21(2.0, 1.0).unwrap();
        let rate = age_replacement_cost_rate21(life, 1e15, 0.0, 1.0).unwrap();
        close(rate, 1.128_379_167_1, 1e-6, "age replacement rate");
    }

    #[test]
    fn cosmology_negative_inside_region_refused() {
        use crate::leap21::{
            age_at_redshift_gyr21, comoving_distance_mpc21, event_horizon_mpc21,
            lookback_time_gyr21, particle_horizon_mpc21, Cosmology21,
        };
        // Omega_k = -1.0: E^2 dips below zero near x=0.5, so
        // every integral through that region is undefined,
        // not a finite sum with the region zeroed out.
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 67.4,
            omega_m: 0.1,
            omega_lambda: 1.9,
            omega_r: 0.0,
        };
        assert_eq!(comoving_distance_mpc21(cosmo, 1.0), None);
        assert_eq!(age_at_redshift_gyr21(cosmo, 0.0), None);
        assert_eq!(lookback_time_gyr21(cosmo, 1.0), None);
        assert_eq!(particle_horizon_mpc21(cosmo), None);
        // The future integral (u in [0,1]) never crosses
        // the negative region, so it still computes.
        assert!(event_horizon_mpc21(cosmo).unwrap() > 0.0);
        // A legitimately closed universe still computes.
        let closed = Cosmology21 {
            h0_km_s_mpc: 67.4,
            omega_m: 2.0,
            omega_lambda: 0.0,
            omega_r: 0.0,
        };
        assert!(comoving_distance_mpc21(closed, 1.0).unwrap() > 0.0);
        assert!(particle_horizon_mpc21(closed).unwrap() > 0.0);
    }

    #[test]
    fn comoving_distance_tiny_radiation_high_z() {
        use crate::leap21::{comoving_distance_mpc21, Cosmology21};
        // Same tiny-Or universe at z=1e6: the endpoint
        // integrand 1/sqrt(Or) must not fabricate distance.
        // True dimensionless integral is ~ln(1+z) ~ 13.8
        // (g(s) ~ 1), so ~61k Mpc, not the old 224k.
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 67.4,
            omega_m: 0.0,
            omega_lambda: 0.0,
            omega_r: f64::MIN_POSITIVE,
        };
        let d = comoving_distance_mpc21(cosmo, 1.0e6).unwrap();
        assert!((50_000.0..70_000.0).contains(&d), "comoving {d}");
    }

    #[test]
    fn particle_horizon_tiny_radiation_density() {
        use crate::leap21::{particle_horizon_mpc21, Cosmology21};
        // omega_r = min positive, omega_k ~ 1: dimensionless
        // integral ~ asinh(1/sqrt(eps)) ~ 354.89, horizon
        // ~354.89 * c/H0 ~ 1.58e6 Mpc, not ~1e153.
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 67.4,
            omega_m: 0.0,
            omega_lambda: 0.0,
            omega_r: f64::MIN_POSITIVE,
        };
        let horizon = particle_horizon_mpc21(cosmo).unwrap();
        assert!(
            (1.0e6..2.5e6).contains(&horizon),
            "particle horizon {horizon}"
        );
    }
}
