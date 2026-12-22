//! Proof/depth round 9: hostile and false-ready corpus
//! beyond rounds 1-8.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    fn close_rel(actual: f64, expected: f64, rel: f64, what: &str) {
        assert!(
            actual.is_finite() && (actual - expected).abs() <= rel * expected.abs(),
            "{what}: {actual} vs {expected}"
        );
    }

    fn city(name: &str) -> &'static crate::model::WorldCity {
        crate::model::WORLD_CITIES
            .iter()
            .find(|c| c.name == name)
            .unwrap()
    }

    // ---- dst / planner / analytics / strings / time / solar ----

    #[test]
    fn resolve_local_checked_fold_at_coverage_boundary_refused() {
        use crate::dst::{resolve_local_checked, LocalResolution};
        // Moscow fell back +04 -> +03 at 2014-10-26 02:00 local;
        // 01:30 occurred twice. The catalogue model is fixed
        // +03 from the coverage instant, so the checked helper
        // used to report the second occurrence as Unique.
        assert_eq!(
            resolve_local_checked(city("Moscow"), 2014, 10, 26, 1, 30, 0),
            None
        );
        // Tehran +04:30 -> +03:30 at 2022-09-22 24:00 local;
        // 23:30 occurred twice.
        assert_eq!(
            resolve_local_checked(city("Tehran"), 2022, 9, 22, 23, 30, 0),
            None
        );
        // Apia +14 -> +13 at 2021-04-04 04:00 local; 03:30 twice.
        assert_eq!(
            resolve_local_checked(city("Apia"), 2021, 4, 4, 3, 30, 0),
            None
        );
        // Almaty +06 -> +05 at 2024-03-01 00:00 local;
        // 2024-02-29 23:30 occurred twice.
        assert_eq!(
            resolve_local_checked(city("Almaty"), 2024, 2, 29, 23, 30, 0),
            None
        );
        // Wall times after the fold still resolve uniquely.
        assert!(matches!(
            resolve_local_checked(city("Moscow"), 2014, 10, 26, 2, 30, 0),
            Some(LocalResolution::Unique(_))
        ));
        assert!(matches!(
            resolve_local_checked(city("Moscow"), 2026, 6, 15, 12, 0, 0),
            Some(LocalResolution::Unique(_))
        ));
    }

    #[test]
    fn planner_forged_dst_city_offset_over_14_refused() {
        use crate::model::WorldCity;
        use crate::planner::{daylight_year, offset_timeline};
        // A DST-rule city (London) with standard offset +14:00
        // would reach UTC+15:00 in summer; planner analytics
        // accepted it and reported polar night / +15 segments.
        let forged = WorldCity {
            name: "London",
            country: "Forged",
            offset_min: 840,
            lat_deg: 51.5,
            lon_deg: -0.12,
            aliases: "",
        };
        assert_eq!(daylight_year(&forged, 2026), None);
        assert!(offset_timeline(&forged, 1_767_225_600, 1_798_761_600).is_empty());
        // The real catalogue city still works.
        assert!(daylight_year(city("London"), 2026).is_some());
    }

    #[test]
    fn next_weekday_after_todays_time_not_two_weeks_out() {
        use crate::planner::parse_time_expression;
        // Friday 2026-12-18 19:00 UTC; "next friday 18:00"
        // is 2026-12-25, not 2027-01-01.
        let now = 1_797_620_400; // 2026-12-18T19:00:00Z
        let parsed = parse_time_expression("next friday 18:00", now, 0).unwrap();
        assert_eq!(parsed.unix, 1_798_221_600); // 2026-12-25T18:00:00Z
                                                // Before today's time it is the same day next week too.
        let parsed = parse_time_expression("next friday 18:00", now - 7_200, 0).unwrap();
        assert_eq!(parsed.unix, 1_798_221_600);
        // Bare weekday after today's time rolls one week.
        let parsed = parse_time_expression("friday 18:00", now, 0).unwrap();
        assert_eq!(parsed.unix, 1_798_221_600);
    }

    #[test]
    fn meeting_pain_midnight_start_not_free() {
        use crate::analytics::meeting_pain;
        // 1440 is midnight: 60 minutes in the 4-point band.
        assert_eq!(meeting_pain(1440, 60), 240);
        assert_eq!(meeting_pain(0, 60), 240);
        // Out-of-range starts must not claim a free meeting.
        assert!(meeting_pain(u32::MAX, 60) > 0);
        assert_eq!(meeting_pain(600, 60), 0);
    }

    #[test]
    fn plan_meetings_and_business_minutes_stay_in_supported_range() {
        use crate::analytics::{
            add_business_minutes, plan_meetings, Participant, WorkSchedule, MAX_ANALYTICS_UNIX,
        };
        let london = city("London");
        let participant = Participant {
            city: london,
            work_start_min: 0,
            work_end_min: 1440,
            work_days: [true; 7],
        };
        let slots = plan_meetings(&[participant], MAX_ANALYTICS_UNIX, 1, 5, 5, 200).unwrap();
        assert!(
            slots
                .iter()
                .all(|s| s.start_unix + 300 <= MAX_ANALYTICS_UNIX + 1),
            "slot past supported range: {slots:?}"
        );
        let mut schedule = WorkSchedule::standard(-720);
        schedule.start_min = 0;
        schedule.end_min = 1440;
        schedule.work_days = [true; 7];
        assert_eq!(
            add_business_minutes(&schedule, MAX_ANALYTICS_UNIX, 700),
            None
        );
        // Symmetric below-minimum case.
        let mut schedule = WorkSchedule::standard(840);
        schedule.start_min = 0;
        schedule.end_min = 1440;
        schedule.work_days = [true; 7];
        assert_eq!(add_business_minutes(&schedule, -62_167_219_200, -700), None);
    }

    #[test]
    fn conversion_table_caps_cities_and_refuses_forged_offsets() {
        use crate::dst::conversion_table;
        use crate::model::WorldCity;
        let forged = WorldCity {
            name: "Forged",
            country: "Forged",
            offset_min: i32::MAX,
            lat_deg: 0.0,
            lon_deg: 0.0,
            aliases: "",
        };
        assert!(conversion_table(&[&forged], 0).is_empty());
        let london = city("London");
        let many: Vec<&WorldCity> = vec![london; 100_000];
        assert!(conversion_table(&many, 0).is_empty());
        // A normal table still builds, day shifts in -1..=1.
        let rows = conversion_table(&[london, city("Tokyo")], 1_767_225_600);
        assert_eq!(rows.len(), 24);
        assert!(rows.iter().all(|r| r
            .local
            .iter()
            .all(|(_, _, _, shift)| (-1..=1).contains(shift))));
    }

    #[test]
    fn locale_malformed_c_suffix_and_strict_length_cap() {
        use crate::strings::Locale;
        assert_eq!(
            Locale::from_env_values(&[Some("C-!!!".into()), Some("fr".into())]),
            Locale::Fr
        );
        assert_eq!(
            Locale::from_env_values(&[Some("posix--".into()), Some("de".into())]),
            Locale::De
        );
        assert_eq!(
            Locale::from_env_values(&[Some("C.UTF-8".into())]),
            Locale::En
        );
        let hostile = format!("fr-{}", "a".repeat(1_000_000));
        assert_eq!(Locale::parse_strict(&hostile), None);
        assert_eq!(Locale::parse_strict("fr-FR"), Some(Locale::Fr));
    }

    #[test]
    fn iso_datetime_whitespace_before_offset_refused() {
        use crate::time::parse_iso_datetime;
        assert_eq!(parse_iso_datetime("2026-12-15T17:05 Z"), None);
        assert_eq!(parse_iso_datetime("2026-12-15T17:05:30 +05:30"), None);
        assert!(parse_iso_datetime("2026-12-15T17:05:30+05:30").is_some());
        assert!(parse_iso_datetime("2026-12-15 17:05Z").is_some());
    }

    #[test]
    fn polar_day_is_daylight_nonfinite_minute_false() {
        use crate::solar::SunTimes;
        assert!(!SunTimes::PolarDay.is_daylight(f64::NAN));
        assert!(!SunTimes::PolarDay.is_daylight(f64::INFINITY));
        assert!(SunTimes::PolarDay.is_daylight(720.0));
    }

    // ---- leap23 fluids / diffusion ----

    #[test]
    fn swamee_jain_laminar_range_refused() {
        use crate::leap23::{friction_factor_colebrook23, friction_factor_swamee_jain23};
        // The correlation is turbulent-only; at Re=10 it
        // fabricated f = 12.6 (laminar truth 6.4).
        assert_eq!(friction_factor_swamee_jain23(10.0, 0.0), None);
        assert_eq!(friction_factor_swamee_jain23(100.0, 0.0), None);
        assert!(friction_factor_swamee_jain23(100_000.0, 0.001).is_some());
        assert!(friction_factor_colebrook23(100.0, 0.0).is_some());
    }

    #[test]
    fn tank_drain_time_close_heads_no_cancellation() {
        use crate::leap23::tank_drain_time23;
        // sqrt(h0)-sqrt(h1) loses ~8% here; the factored
        // (h0-h1)/(sqrt(h0)+sqrt(h1)) form is exact.
        let t = tank_drain_time23(1.0, 0.01, 1.0, 1.0e6, 1.0e6 - 1.0e-9).unwrap();
        close_rel(
            t,
            45.160_075_575_178_75 * 5.238_689_482_212_068e-13,
            1e-9,
            "tank",
        );
    }

    #[test]
    fn pelleting_and_omori_log_forms() {
        use crate::leap23::{omori_cumulative23, pelleting_time23};
        // ln(r2/r1) with r2/r1 = 1+1e-12, via the log-ratio
        // form. Note 1.0 + 1e-12 itself rounds to a gap of
        // 1.0000889e-12, so the exact answer for the
        // represented inputs is 10.000889..., not 10.
        let t = pelleting_time23(1.0, 1.0, 1.0, 1.0 + 1.0e-12).unwrap();
        close_rel(t, 10.000_889_005_818_41, 1e-9, "pelleting");
        // p within 1e-11 of 1: powf difference cancelled.
        let c = omori_cumulative23(1.0, 1.0, 1.0 + 1.0e-11, 1.0).unwrap();
        close_rel(c, std::f64::consts::LN_2, 1e-9, "omori near p=1");
        // k = 0 with an overflowing power term was NaN/None.
        assert_eq!(omori_cumulative23(0.0, 1.0e-300, -10.0, 0.0), Some(0.0));
        assert_eq!(omori_cumulative23(0.0, 1.0, 2.0, 5.0), Some(0.0));
    }

    #[test]
    fn diffusion_and_rotational_tiny_scales() {
        use crate::leap23::{
            diffusion_time23, rotational_diffusivity23, stokes_settling_velocity23,
        };
        // L^2 underflowed to 0 for L=1e-200.
        close_rel(
            diffusion_time23(1.0e-200, 1.0e-300).unwrap(),
            5.0e-101,
            1e-12,
            "diffusion time",
        );
        // r^3 underflowed: denominator 0, result inf/None.
        close_rel(
            rotational_diffusivity23(1.0e6, 1.0e6, 1.0e-110).unwrap(),
            5.493_427_825_622_055_5e305,
            1e-9,
            "rotational diffusivity",
        );
        // r^2 underflowed to a false zero settling velocity.
        let v =
            stokes_settling_velocity23(1.0e-200, 1.0e7, 1.0, 2.225_073_858_507_201_4e-308).unwrap();
        assert!(v > 0.0 && v.is_finite(), "settling {v}");
    }

    #[test]
    fn sqrt_of_ratio_overflow_family() {
        use crate::leap23::{
            centrifuge_rpm23, free_fall_time23, graham_effusion_ratio23, rms_molecular_speed23,
            van_deemter_min_h23, van_deemter_optimum_velocity23,
        };
        let min = f64::MIN_POSITIVE;
        // Each formed a ratio that overflowed (or a product
        // that underflowed) although the root is tame.
        close_rel(
            graham_effusion_ratio23(min, 10.0).unwrap(),
            10.0_f64.sqrt() / min.sqrt(),
            1e-12,
            "graham",
        );
        close_rel(
            rms_molecular_speed23(1.0e7, min).unwrap(),
            (3.0 * 8.314_462_618_153_24 * 1.0e7_f64).sqrt() / min.sqrt(),
            1e-12,
            "rms speed",
        );
        close_rel(
            free_fall_time23(min).unwrap(),
            (3.0 * std::f64::consts::PI / (32.0 * 6.674_30e-11)).sqrt() / min.sqrt(),
            1e-12,
            "free fall",
        );
        close_rel(
            van_deemter_optimum_velocity23(1.0, min).unwrap(),
            1.0 / min.sqrt(),
            1e-12,
            "van deemter optimum",
        );
        close_rel(
            van_deemter_min_h23(0.0, 1.0e-200, 1.0e-200).unwrap(),
            2.0e-200,
            1e-12,
            "van deemter min h",
        );
        close_rel(
            centrifuge_rpm23(1.0e9, min).unwrap(),
            (1.0e9_f64).sqrt() / (1.118e-5_f64).sqrt() / min.sqrt(),
            1e-9,
            "centrifuge rpm",
        );
    }

    #[test]
    fn pipe_flow_tiny_diameter_no_area_underflow() {
        use crate::leap23::{flow_from_velocity23, mean_velocity_from_flow23};
        // Area pi d^2/4 is subnormal at d=1e-160 and lost
        // ~0.03% before sequential division.
        close_rel(
            mean_velocity_from_flow23(1.0e-300, 1.0e-160).unwrap(),
            4.0e-300 / std::f64::consts::PI / 1.0e-160 / 1.0e-160,
            1e-12,
            "mean velocity",
        );
        close_rel(
            flow_from_velocity23(1.0e6, 1.0e-160).unwrap(),
            std::f64::consts::PI / 4.0 * 1.0e6 * 1.0e-160 * 1.0e-160,
            1e-12,
            "flow from velocity",
        );
    }

    #[test]
    fn water_hammer_extreme_flexibility() {
        use crate::leap23::water_hammer_wave_speed23;
        // E*t underflowed, flex = inf, speed collapsed to 0;
        // the true speed is about 1e-306 m/s.
        let a = water_hammer_wave_speed23(1.0e13, 1.0e6, 1.0e6, 1.0e-300, 1.0e-300).unwrap();
        close_rel(a, 1.0e-306, 1e-6, "water hammer");
        // Ordinary values unchanged.
        let a = water_hammer_wave_speed23(2.2e9, 1000.0, 0.5, 2.0e11, 0.01).unwrap();
        assert!((a - 1_200.0).abs() < 200.0, "ordinary {a}");
    }

    // ---- leap23 astro / geo ----

    #[test]
    fn chirp_and_symmetric_mass_extremes() {
        use crate::leap23::{chirp_mass23, symmetric_mass_ratio23};
        // m1*m2 overflowed at the mass cap; underflowed at
        // tiny masses. Equal masses: chirp = 2^-1/5 m.
        close_rel(
            chirp_mass23(1.0e45, 1.0e45).unwrap(),
            0.870_550_563_296_124_1e45,
            1e-12,
            "chirp large",
        );
        close_rel(
            chirp_mass23(1.0e-300, 1.0e-300).unwrap(),
            0.870_550_563_296_124_1e-300,
            1e-12,
            "chirp tiny",
        );
        assert_eq!(symmetric_mass_ratio23(1.0e45, 1.0e45), Some(0.25));
        assert_eq!(symmetric_mass_ratio23(1.0e-300, 1.0e-300), Some(0.25));
    }

    #[test]
    fn hawking_and_gw_extreme_masses() {
        use crate::leap23::{
            gw_freq_before_merger23, gw_inspiral_time_from_separation23, hawking_evaporation_time23,
        };
        // M^3 overflowed although the lifetime is ~8.4e118 s.
        close_rel(
            hawking_evaporation_time23(1.0e45).unwrap(),
            8.411_477_904_855_981e118,
            1e-9,
            "hawking evaporation",
        );
        // Denominator product overflowed to inf, time was 0.
        close_rel(
            gw_inspiral_time_from_separation23(1.0e45, 1.0e45, 1.0e30).unwrap(),
            7.954_014_658_720_03e55,
            1e-9,
            "gw inspiral",
        );
        // tau underflowed for a minimum-normal chirp mass;
        // the frequency 1e30 s before merger is finite.
        let f = gw_freq_before_merger23(f64::MIN_POSITIVE, 1.0e30).unwrap();
        assert!(f > 0.0 && f.is_finite(), "gw freq {f}");
    }

    #[test]
    fn kelvin_helmholtz_and_bondi_extremes() {
        use crate::leap23::{
            bondi_accretion_rate23, eddington_luminosity23, kelvin_helmholtz_time23,
        };
        // M^2 and R*L both overflowed: inf/inf = NaN.
        close_rel(
            kelvin_helmholtz_time23(1.0e45, 1.0e30, 1.0e45).unwrap(),
            6.674_30e4,
            1e-12,
            "kelvin-helmholtz",
        );
        // Zero density with a tiny sound speed was 0/0 = NaN.
        assert_eq!(
            bondi_accretion_rate23(1.0e30, 0.0, 1.0e-200, 0.0, 1.0),
            Some(0.0)
        );
        // Sequential constant product underflowed to 0.
        close_rel(
            eddington_luminosity23(1.0e-300).unwrap(),
            6.321_962_078_198_122e-300,
            1e-9,
            "eddington tiny",
        );
    }

    #[test]
    fn plasma_alfven_dynamical_tiny_scales() {
        use crate::leap23::{alfven_speed23, dynamical_time23, plasma_frequency23};
        let min = f64::MIN_POSITIVE;
        close_rel(
            plasma_frequency23(min).unwrap(),
            1.339_318_532_515_087_4e-153,
            1e-9,
            "plasma frequency",
        );
        // mu0*rho is subnormal; its sqrt lost ~0.02%.
        close_rel(
            alfven_speed23(1.0, min).unwrap(),
            1.0 / (1.256_637_062_12e-6_f64).sqrt() / min.sqrt(),
            1e-12,
            "alfven",
        );
        // G*M subnormal and R^3/(G*M) overflowed.
        let t = dynamical_time23(1.0e30, min).unwrap();
        assert!(t > 1.0e200 && t.is_finite(), "dynamical {t}");
    }

    #[test]
    fn geo_cancellation_and_impossible_poisson() {
        use crate::leap23::{
            distance_from_sp_interval23, poisson_from_vp_vs_ratio23, rayleigh_wave_speed23,
            sp_interval23,
        };
        // 1/vs - 1/vp cancelled ~6 digits at close speeds.
        close_rel(
            sp_interval23(1.0e9, 1.0e6, 999_999.999).unwrap(),
            1.000_000_048_497_451_4e-6,
            1e-12,
            "sp interval",
        );
        close_rel(
            distance_from_sp_interval23(1.000_000_048_497_451_4e-6, 1.0e6, 999_999.999).unwrap(),
            1.0e9,
            1e-12,
            "sp distance",
        );
        // r = 1.1 implies nu = -1.88, physically impossible.
        assert_eq!(poisson_from_vp_vs_ratio23(1.1), None);
        assert!(poisson_from_vp_vs_ratio23(1.732_050_807_568_877_2).is_some());
        // The Rayleigh approximation went negative for
        // strongly auxetic nu.
        assert_eq!(rayleigh_wave_speed23(3_000.0, -0.9), None);
        assert!(rayleigh_wave_speed23(3_000.0, 0.25).is_some());
    }

    #[test]
    fn cbrt_and_pow_ratio_overflow_family() {
        use crate::leap23::{
            brune_corner_freq23, roche_limit_rigid23, shoaling_amplitude_ratio23, stress_drop23,
        };
        let min = f64::MIN_POSITIVE;
        // r^3 underflowed: stress drop was inf/None.
        close_rel(
            stress_drop23(1.0e-300, 1.0e-110).unwrap(),
            4.375e29,
            1e-12,
            "stress drop",
        );
        // Ratio overflowed before the cube root.
        let f = brune_corner_freq23(1_000.0, 1.0e15, min).unwrap();
        assert!(f > 1.0e100 && f.is_finite(), "brune {f}");
        let r = roche_limit_rigid23(min, 1.0e9, min).unwrap();
        assert!(r > 0.0 && r.is_finite(), "roche {r}");
        let s = shoaling_amplitude_ratio23(1.0e6, min).unwrap();
        // (1e6 / MIN_POSITIVE)^(1/4) = 2.59e78.
        assert!(s > 1.0e78 && s.is_finite(), "shoaling {s}");
    }

    // ---- leap21 queueing ----

    #[test]
    fn mm1k_near_rho_one_mean_not_capacity() {
        use crate::leap21::mm1k_metrics21;
        // The closed form cancelled two ~5e11 terms and
        // reported mean = capacity (10) instead of ~5.
        for arrival in [1.000_000_000_002, 0.999_999_999_998] {
            let m = mm1k_metrics21(arrival, 1.0, 10).unwrap();
            assert!(
                (m.mean_in_system - 5.0).abs() < 1e-6,
                "arrival {arrival}: mean {}",
                m.mean_in_system
            );
            assert!((m.blocking_prob - 1.0 / 11.0).abs() < 1e-6);
        }
        // rho = 1 exactly and far from 1 unchanged.
        let m = mm1k_metrics21(1.0, 1.0, 10).unwrap();
        assert!((m.mean_in_system - 5.0).abs() < 1e-12);
        let m = mm1k_metrics21(2.0, 1.0, 10).unwrap();
        assert!(m.mean_in_system > 9.0 && m.mean_in_system < 10.0);
    }

    #[test]
    fn mm1_wait_cancellation_at_tiny_rho_and_quantile_edge() {
        use crate::leap21::{mm1_metrics21, mm1_wait_quantile21};
        // wq = w - 1/mu lost ~5e-5 relative at rho = 1e-12.
        let m = mm1_metrics21(1.0, 1.0e12).unwrap();
        close_rel(m.mean_wait_time, 1.000_000_000_001e-24, 1e-9, "mm1 wq");
        // Quantile just above the idle probability: the log
        // argument is 1 - 1.1e-13 and ln cancelled.
        let q = mm1_wait_quantile21(9.0, 10.0, 0.100_000_000_000_1).unwrap();
        close_rel(q, 1.111_302_408_121_381_6e-13, 1e-9, "mm1 quantile");
    }

    #[test]
    fn priority_second_moment_must_cover_mean_square() {
        use crate::leap21::{priority_mean_waits21, PriorityClass21};
        // E[S^2] < E[S]^2 is a negative variance: forged.
        let forged = [PriorityClass21 {
            arrival: 0.05,
            service_mean: 10.0,
            service_second_moment: 1.0,
        }];
        assert_eq!(priority_mean_waits21(&forged), None);
        let honest = [PriorityClass21 {
            arrival: 0.1,
            service_mean: 1.0,
            service_second_moment: 2.0,
        }];
        assert!(priority_mean_waits21(&honest).is_some());
    }

    #[test]
    fn sqrt_staffing_never_at_or_below_load() {
        use crate::leap21::sqrt_staffing21;
        // beta = -10 at load 100 staffed 0 servers.
        assert_eq!(sqrt_staffing21(100.0, -10.0), None);
        assert_eq!(sqrt_staffing21(100.0, -1.0), None);
        assert_eq!(sqrt_staffing21(100.0, 1.0), Some(110));
    }

    // ---- core: agent / persist / model ----

    fn control_api() -> crate::agent::AgentApi {
        crate::agent::AgentApi::new(
            Vec::new(),
            Vec::new(),
            0,
            crate::agent::AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        )
    }

    #[test]
    fn agent_pause_stopwatch_before_last_lap_refused() {
        let mut api = control_api();
        let now = 1_700_000_000;
        api.start_stopwatch(true, now).unwrap();
        api.lap_stopwatch(true, now + 60).unwrap();
        // Pausing at +59 banks 59 s under a 60 s lap total:
        // a stopped state persistence refuses to save.
        assert!(api.pause_stopwatch(true, now + 59).is_err());
        assert!(api.stopwatch.is_running());
        api.pause_stopwatch(true, now + 61).unwrap();
    }

    #[test]
    fn agent_zero_duration_idle_timer_start_refused() {
        use crate::model::{CountdownTimer, TimerState};
        let mut api = crate::agent::AgentApi::new(
            Vec::new(),
            vec![CountdownTimer::new(1, "z", 0)],
            0,
            crate::agent::AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        // The zero segment allowance is for paused-at-expiry
        // resume; starting an idle zero-duration timer made
        // a running timer persistence refuses to save.
        assert!(api.start_timer(1, true, 1_700_000_000).is_err());
        assert_eq!(api.timers[0].state, TimerState::Idle);
    }

    #[test]
    fn agent_reconfigure_paused_focus_does_not_fabricate_credit() {
        let mut api = control_api();
        let now = 1_700_000_000;
        api.start_focus(true, now).unwrap();
        api.pause_focus(true, now + 24 * 60).unwrap();
        // 1 minute remains of a 25-minute phase. Reconfiguring
        // to 240 minutes must not credit 240 focused minutes
        // for 25 elapsed.
        let _ = api.configure_focus(240, 5, 15, 4, true, now + 24 * 60);
        api.start_focus(true, now + 24 * 60).unwrap();
        let done = api.focus.poll((now + 25 * 60) * 1_000);
        assert!(done.is_some());
        assert!(
            api.focus.focused_ms_total <= 25 * 60_000,
            "credited {} ms",
            api.focus.focused_ms_total
        );
    }

    #[test]
    fn agent_skip_focus_extreme_now_stays_persistable() {
        let mut api = control_api();
        api.skip_focus(true, i64::MAX).unwrap();
        assert!(
            (-100_000..=3_000_000).contains(&api.focus.today_stamp),
            "stamp {}",
            api.focus.today_stamp
        );
        let mut api = control_api();
        api.skip_focus(true, i64::MIN).unwrap();
        assert!((-100_000..=3_000_000).contains(&api.focus.today_stamp));
    }

    #[test]
    fn agent_labels_reject_tag_and_format_characters() {
        let mut api = control_api();
        // Unicode tag characters / soft hyphen / interlinear
        // annotation are Cf format characters outside the
        // bidi/zero-width set: invisible hidden-text channel.
        for label in ["Wake\u{e0061}\u{e0062}", "Wake\u{00ad}up", "Wake\u{fff9}up"] {
            assert!(
                api.add_alarm(label, 7, 30, [false; 7], true, 1_700_000_000)
                    .is_err(),
                "label {label:?} accepted"
            );
        }
        assert!(api
            .add_alarm("Wake up", 7, 30, [false; 7], true, 1_700_000_000)
            .is_ok());
    }

    #[test]
    fn persist_daily_focused_total_invariant() {
        use crate::persist::deserialize_store;
        // completed_today = 0 but 40 focused hours today:
        // the daily analogue of the lifetime per-session cap
        // was missing, so this loaded and re-saved.
        let text = "crabby-clock-store 5\nseen 1768478400\n\
                    focus 25 5 15 4 focus 0 10 144000000 idle 1500000 -1 0 144000000 20000\n";
        assert!(deserialize_store(text, 1_768_478_400_000).is_err());
    }

    #[test]
    fn focus_goal_eta_beyond_plan_cap_is_honest() {
        use crate::model::FocusSession;
        let session = FocusSession::default();
        let progress = session.goal_progress(20_000, 48, 0);
        assert_eq!(progress.remaining_sessions, 48);
        // 48 back-to-back sessions (25/5/15 x4) finish at
        // 1545 minutes; the capped plan's 32nd focus end
        // (1025 min) is not the goal ETA.
        assert_eq!(progress.eta_ms, Some(1_545 * 60_000));
    }

    // ---- leap22 / leap22b ----

    #[test]
    fn leap22_inf_inside_some_refused() {
        use crate::leap22b::{axial_modes22, ziegler_nichols_reaction22};
        assert_eq!(axial_modes22(f64::MIN_POSITIVE, 343.0, 3), None);
        // Denominator underflows; true kp is finite here.
        let gains = ziegler_nichols_reaction22(1.0e-200, 1.0e-200, 1.0e-300).unwrap();
        close_rel(gains.kp, 1.2e100, 1e-9, "zn kp");
        assert!(gains.ti_secs.unwrap().is_finite());
        assert!(gains.td_secs.unwrap().is_finite());
    }

    #[test]
    fn leap22_dose_series_x_underflow() {
        use crate::leap22::{conc_after_doses22, steady_state_peak_trough22};
        // ke*tau underflows to 0: series was 0/0 = NaN.
        close_rel(
            conc_after_doses22(1.0, 1.0, 1.0e-200, 1.0e-200, 10, 0.0).unwrap(),
            10.0,
            1e-12,
            "conc after doses",
        );
        let pt = steady_state_peak_trough22(1.0e-300, 1.0e7, 1.0e-200, 1.0e-200, 1.0).unwrap();
        close_rel(pt.peak, 1.0e93, 1e-9, "steady peak");
        close_rel(pt.trough, 1.0e93, 1e-9, "steady trough");
    }

    #[test]
    fn leap22_ln1p_reciprocal_family() {
        use crate::leap22::{cycles_to_capacity_fraction22, self_discharge_half_life_months22};
        use crate::leap22b::{eyring_rt60_22, millington_sette_rt60_22};
        // (1 - 1e-17).ln() == 0: every one of these refused
        // or diverged instead of the large finite answer.
        close_rel(
            cycles_to_capacity_fraction22(1.0e-17, 0.5).unwrap(),
            6.931_471_805_599_453e16,
            1e-9,
            "cycles to fraction",
        );
        close_rel(
            self_discharge_half_life_months22(1.0e-17).unwrap(),
            6.931_471_805_599_453e16,
            1e-9,
            "self discharge half life",
        );
        let rt = eyring_rt60_22(180.0, 216.0, 1.0e-17).unwrap();
        assert!(rt > 1.0e16 && rt.is_finite(), "eyring {rt}");
        let rt = millington_sette_rt60_22(180.0, &[(216.0, 1.0e-17)]).unwrap();
        assert!(rt > 1.0e16 && rt.is_finite(), "millington {rt}");
    }

    #[test]
    fn leap22_oral_cmax_beyond_time_cap() {
        use crate::leap22::oral_cmax22;
        // tmax = 1e8 h is past oral_conc22's caller-input
        // cap; Cmax itself is (500/50)/e.
        close_rel(
            oral_cmax22(500.0, 1.0, 50.0, 1.0e-8, 1.0e-8).unwrap(),
            10.0 / std::f64::consts::E,
            1e-9,
            "oral cmax",
        );
    }

    #[test]
    fn leap22_arrhenius_and_bioavailability_log_forms() {
        use crate::leap22::{arrhenius_k22, bioavailability_from_auc22};
        // exp(-1000) underflowed against a 1e300 pre-factor.
        close_rel(
            arrhenius_k22(1.0e300, 2_494_338.79, 300.0).unwrap(),
            5.08e-135,
            0.01,
            "arrhenius",
        );
        // inf/inf for an exactly-1 bioavailability.
        close_rel(
            bioavailability_from_auc22(1.0e15, 1.0e-300, 1.0e15, 1.0e-300).unwrap(),
            1.0,
            1e-12,
            "bioavailability",
        );
    }

    #[test]
    fn leap22b_alias_settling_bode_mkt() {
        use crate::leap22::mean_kinetic_temp_c22;
        use crate::leap22b::{
            alias_freq_hz22, bode_phase_second_order_deg22, second_order_settling_time22,
        };
        // Folded alias must lie in [0, fs/2].
        let alias = alias_freq_hz22(1.0, 1.0e-300).unwrap();
        assert!(alias <= 5.0e-301, "alias {alias}");
        // Overdamped settling is governed by the slow pole:
        // ~782 s, not the underdamped envelope's 0.04 s.
        let settling = second_order_settling_time22(100.0, 1.0, 0.02).unwrap();
        assert!(settling > 700.0 && settling < 900.0, "settling {settling}");
        // atan2(inf, -inf) fabricated -135 degrees.
        let phase = bode_phase_second_order_deg22(1.0e6, 1.0e-290, 1.0e15).unwrap();
        assert!(phase < -179.0 && phase >= -180.0, "phase {phase}");
        // Tiny Ea: harmonic-mean limit, not the hottest reading.
        let mkt = mean_kinetic_temp_c22(&[0.0, 100.0], 1.0e-12).unwrap();
        assert!((mkt - 42.26).abs() < 0.1, "mkt {mkt}");
    }

    // ---- leap20 / leap16 ----

    #[test]
    fn leap20_rocket_and_flown_clock_tiny_rates() {
        use crate::leap20::{flown_clock_ns20, rocket_after_proper20, rocket_flip_and_burn20};
        let flight = rocket_after_proper20(f64::MIN_POSITIVE, 1.0).unwrap();
        assert!(flight.coordinate_years.is_finite());
        assert!((flight.coordinate_years - 1.0).abs() < 1e-9);
        assert!(flight.distance_ly.is_finite() && flight.distance_ly >= 0.0);
        let (proper, coordinate, beta) = rocket_flip_and_burn20(f64::MIN_POSITIVE, 1.0).unwrap();
        assert!(proper.is_finite() && coordinate.is_finite() && beta.is_finite());
        let ns = flown_clock_ns20(0.0, f64::MIN_POSITIVE, true).unwrap();
        assert!(ns.is_finite() && ns < 0.0, "flown clock {ns}");
    }

    #[test]
    fn leap20_isochron_sigma_finite() {
        use crate::leap20::{isochron_fit20, DecaySystem20, IsochronPoint20};
        let points = [
            IsochronPoint20 {
                x: 0.0,
                y: 0.0,
                sigma_y: 1.0e9,
            },
            IsochronPoint20 {
                x: 1.0e-150,
                y: 1.0e-138,
                sigma_y: 1.0e9,
            },
            IsochronPoint20 {
                x: 2.0e-150,
                y: 2.0e-138,
                sigma_y: 1.0e9,
            },
        ];
        let fit = isochron_fit20(DecaySystem20::RbSr, &points).unwrap();
        assert!(fit.age_years.is_finite(), "age {}", fit.age_years);
        assert!(
            fit.age_sigma_years.is_finite() && fit.age_sigma_years > 1.0e150,
            "sigma {}",
            fit.age_sigma_years
        );
    }

    #[test]
    fn leap20_orbital_intermediate_overflow() {
        use crate::leap20::{
            barker_time_secs20, escape_speed20, hohmann_transfer20, vis_viva_speed20,
        };
        let min = f64::MIN_POSITIVE;
        let v = vis_viva_speed20(1.0e30, min, 1.0e18).unwrap();
        assert!(v.is_finite() && v > 1.0e160, "vis viva {v}");
        let v = escape_speed20(1.0e30, min).unwrap();
        assert!(v.is_finite() && v > 1.0e160, "escape {v}");
        assert_eq!(barker_time_secs20(min, 1.0e18, 0.0), Some(0.0));
        let transfer = hohmann_transfer20(min, 9.0e17, 1.0e18).unwrap();
        assert!(
            transfer.time_of_flight_secs.is_finite() && transfer.time_of_flight_secs > 1.0e170,
            "tof {}",
            transfer.time_of_flight_secs
        );
        assert!(
            transfer.required_phase_rad.is_finite()
                && (0.0..2.0 * std::f64::consts::PI).contains(&transfer.required_phase_rad),
            "phase {}",
            transfer.required_phase_rad
        );
    }

    #[test]
    fn leap20_kepler_and_synodic_edges() {
        use crate::leap20::{kepler_eccentric_anomaly20, synodic_period_secs20, SUN_MU20};
        assert_eq!(kepler_eccentric_anomaly20(0.0, 0.999_999), Some(0.0));
        let e = kepler_eccentric_anomaly20(1.0e-12, 0.999_999).unwrap();
        assert!((e - 1.0e-6).abs() < 1.0e-8, "kepler E {e}");
        // Radii 1 ulp apart at 1e18: mean-motion difference
        // cancelled ~28% of the synodic period.
        let period = synodic_period_secs20(SUN_MU20, 1.0e18, 1.0e18 + 128.0).unwrap();
        close_rel(period, 2.84e33, 0.02, "synodic");
    }

    #[test]
    fn leap16_ntp_mac_backtrack() {
        use crate::leap16::ntp_decode16;
        let mut bytes = vec![0u8; 48];
        bytes[0] = 0x23; // LI 0, VN 4, mode 3
        bytes[1] = 2; // stratum
                      // 20-byte MAC whose first 4 bytes look like a short
                      // extension field: decode must fall back to MAC.
        let mut mac = vec![0x01, 0x04, 0x00, 0x04];
        mac.extend_from_slice(&[0xAA; 16]);
        bytes.extend_from_slice(&mac);
        let packet = ntp_decode16(&bytes).unwrap();
        assert_eq!(packet.mac.as_deref(), Some(mac.as_slice()));
        assert!(packet.extensions.is_empty());
    }

    #[test]
    fn leap16_token_bucket_slow_refill_not_starved() {
        use crate::leap16::TokenBucket16;
        let mut bucket = TokenBucket16::new16(1, 0.001).unwrap();
        assert!(bucket.try_acquire16(0, 1).unwrap().allowed);
        // Polling every 999 ms discarded fractional refill
        // progress forever.
        let mut available = 0.0;
        for step in 1..=10 {
            available = bucket.available16(step * 999).unwrap();
        }
        assert!(available >= 0.009, "available {available}");
    }

    #[test]
    fn leap16_windows_out_of_order_timestamps() {
        use crate::leap16::{FixedWindow16, SlidingWindow16};
        let mut fixed = FixedWindow16::new16(1, 1_000).unwrap();
        assert!(fixed.try_acquire16(0).unwrap().allowed);
        assert!(fixed.try_acquire16(1_000).unwrap().allowed);
        // Clock oscillation must not reset the window.
        assert!(!fixed.try_acquire16(0).unwrap().allowed);
        assert!(!fixed.try_acquire16(1_000).unwrap().allowed);

        let mut sliding = SlidingWindow16::new16(1, 10_000).unwrap();
        assert!(sliding.try_acquire16(10_000).unwrap().allowed);
        // A backwards count query must not prune the event.
        let _ = sliding.count16(0);
        assert!(!sliding.try_acquire16(0).unwrap().allowed);
        assert!(!sliding.try_acquire16(10_000).unwrap().allowed);
    }

    #[test]
    fn leap16_circuit_breaker_stray_outcomes_ignored() {
        use crate::leap16::{BreakerState16, CircuitBreaker16};
        let mut breaker = CircuitBreaker16::new16(1, 1_000, 1).unwrap();
        breaker.record_failure16(0).unwrap();
        assert_eq!(breaker.state16(500), Some(BreakerState16::Open));
        // No probe was admitted; a stray success must not
        // close the breaker, nor a stray failure re-open it.
        breaker.record_success16(1_000).unwrap();
        assert_eq!(breaker.state16(1_000), Some(BreakerState16::HalfOpen));
        breaker.record_failure16(1_000).unwrap();
        assert_eq!(breaker.state16(1_000), Some(BreakerState16::HalfOpen));
        // An admitted probe still drives the transition.
        assert!(breaker.allow16(1_000).unwrap().allowed);
        breaker.record_success16(1_000).unwrap();
        assert_eq!(breaker.state16(1_000), Some(BreakerState16::Closed));
    }

    #[test]
    fn leap16_gsv_duplicate_prn_refused() {
        use crate::leap16::{nmea_build_sentence16, nmea_parse_gsv16, nmea_parse_sentence16};
        let sentence = nmea_build_sentence16("GPGSV,1,1,2,5,45,90,40,5,50,100,41").unwrap();
        let parsed = nmea_parse_sentence16(&sentence).unwrap();
        assert_eq!(nmea_parse_gsv16(&parsed), None);
        // Distinct PRNs still parse.
        let sentence = nmea_build_sentence16("GPGSV,1,1,2,5,45,90,40,6,50,100,41").unwrap();
        let parsed = nmea_parse_sentence16(&sentence).unwrap();
        assert!(nmea_parse_gsv16(&parsed).is_some());
    }
}
