//! Proof/depth round 14: hostile and false-ready corpus
//! beyond rounds 1-13.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    // ---- leap21: non-finite / out-of-range results ----

    #[test]
    fn proof14_density_ratio_not_infinite() {
        use crate::leap21::density_ratio_from_pulsation21;
        // (1e3 / 1e-200)^2 = 1e406 is unrepresentable; the
        // answer must be None, not Some(inf).
        assert_eq!(density_ratio_from_pulsation21(1.0e3, 1.0e-200), None);
    }

    #[test]
    fn proof14_pulse_residual_within_half_period() {
        use crate::leap21::pulse_toa_residual_secs21;
        // Documented range is (-P/2, P/2]; with P far below
        // the f64 spacing at 1e12 the naive wrap lands
        // ~200,000 periods outside it.
        match pulse_toa_residual_secs21(1.0e12, 0.0, 1.0e-9) {
            None => {}
            Some(r) => assert!(r.abs() <= 5.0e-10, "residual {r}"),
        }
    }

    #[test]
    fn proof14_coordination_offset_not_nan() {
        use crate::leap21::coordination_offset_secs21;
        // Travel time overflows to inf; inf.rem_euclid is NaN.
        assert_eq!(
            coordination_offset_secs21(1.0e6, f64::MIN_POSITIVE, 60.0),
            None
        );
    }

    // ---- leap22/22b: ratios that overflow before the log ----

    #[test]
    fn proof14_time_to_conc_decay_extreme_ratio() {
        use crate::leap22::time_to_conc_decay22;
        // ln(1e12) - ln(MIN_POSITIVE) ~= 736.03 h, finite even
        // though c0 / c_target overflows.
        let t = time_to_conc_decay22(1.0e12, f64::MIN_POSITIVE, 1.0).unwrap();
        assert!((t - 736.027_44).abs() < 1e-4, "{t}");
    }

    #[test]
    fn proof14_oral_tmax_extreme_ratio() {
        use crate::leap22::oral_tmax22;
        let t = oral_tmax22(1.0e7, f64::MIN_POSITIVE).unwrap();
        assert!((t - 7.245_145_14e-5).abs() < 1e-12, "{t}");
    }

    #[test]
    fn proof14_peukert_extreme_ratios() {
        use crate::leap22::peukert_exponent_from_tests22;
        // Both log ratios are ln(1e9) - ln(MIN_POSITIVE), so
        // k = 1 exactly; forming the ratios gives inf/inf.
        let k = peukert_exponent_from_tests22(1.0e9, f64::MIN_POSITIVE, f64::MIN_POSITIVE, 1.0e9)
            .unwrap();
        assert!((k - 1.0).abs() < 1e-12, "{k}");
    }

    #[test]
    fn proof14_leq_single_sample_subnormal_duration() {
        use crate::leap22b::leq_db22;
        // A single sample's Leq is its own level, even when
        // duration * power underflows to zero.
        let leq = leq_db22(&[(f64::MIN_POSITIVE, -100.0)]).unwrap();
        assert!((leq + 100.0).abs() < 1e-9, "{leq}");
    }

    #[test]
    fn proof14_bode_mag_not_false_zero() {
        use crate::leap22b::bode_mag_second_order22;
        // r = 1e115, true magnitude ~1e-230 (representable);
        // squaring (1 - r^2) overflowed to inf and reported 0.
        let mag = bode_mag_second_order22(0.0, 1.0e-100, 1.0e15).unwrap();
        assert!(mag > 0.0, "{mag}");
        assert!((mag / 1.0e-230 - 1.0).abs() < 1e-6, "{mag}");
    }

    // ---- leap23: log-odds / distributed forms ----

    #[test]
    fn proof14_michaelis_menten_time_extreme_ratio() {
        use crate::leap23::michaelis_menten_time23;
        // s0/s overflows, but Km is tiny: t ~= 1.
        let t = michaelis_menten_time23(1.0e15, 1.0e-300, 1.0e15, f64::MIN_POSITIVE).unwrap();
        assert!((t - 1.0).abs() < 1e-9, "{t}");
    }

    #[test]
    fn proof14_competitive_km_extreme_ratio() {
        use crate::leap23::competitive_apparent_km23;
        // I/Ki overflows; Km + Km*I/Ki ~= 4.49423284e22.
        let km = competitive_apparent_km23(1.0e-300, 1.0e15, f64::MIN_POSITIVE).unwrap();
        assert!((km / 4.494_232_84e22 - 1.0).abs() < 1e-6, "{km}");
    }

    #[test]
    fn proof14_logistic_time_extreme_odds() {
        use crate::leap23::logistic_time_to_fraction23;
        // ln(1e18) - ln(MIN_POSITIVE) ~= 749.843.
        let t = logistic_time_to_fraction23(1.0e18, f64::MIN_POSITIVE, 1.0, 0.5).unwrap();
        assert!((t - 749.842_95).abs() < 1e-4, "{t}");
    }

    #[test]
    fn proof14_selection_sweep_negative_time_refused() {
        use crate::leap23::selection_sweep_time23;
        // Positive selection cannot move 0.9 down to 0.1.
        assert_eq!(selection_sweep_time23(0.9, 0.1, 0.1), None);
        // The reachable direction and the trivial case stay.
        assert!(selection_sweep_time23(0.1, 0.9, 0.1).unwrap() > 0.0);
        assert_eq!(selection_sweep_time23(0.5, 0.5, 0.1), Some(0.0));
    }

    // ---- leap13: calendar / simulation honesty ----

    #[test]
    fn proof14_transit_rise_not_in_the_past() {
        use crate::leap13::{transit_times, Equatorial};
        let eq = Equatorial::new(297.696, 8.868).unwrap();
        let first = transit_times(eq, 51.5, 0.0, 1_767_225_600, -0.583).unwrap();
        // Ask again one hour before that transit: the object
        // rose hours ago, so there is no following rise to
        // report for this transit.
        let from = first.transit_unix - 3_600;
        let second = transit_times(eq, 51.5, 0.0, from, -0.583).unwrap();
        assert_eq!(second.transit_unix, first.transit_unix);
        assert!(
            second.rise_unix.is_none_or(|r| r >= from),
            "rise {:?} before from {from}",
            second.rise_unix
        );
    }

    #[test]
    fn proof14_long_weekend_spanning_new_year() {
        use crate::leap13::{long_weekends, US_FEDERAL_HOLIDAYS};
        use crate::CivilDate;
        // Sat 2023-12-30, Sun 12-31, Mon 2024-01-01 (holiday)
        // is a 3-day long weekend; it must be reported (once)
        // by the yearly queries, not clipped away by both.
        let start = CivilDate::new(2023, 12, 30).unwrap();
        let in_2023 = long_weekends(2023, US_FEDERAL_HOLIDAYS).unwrap();
        let in_2024 = long_weekends(2024, US_FEDERAL_HOLIDAYS).unwrap();
        let hits = in_2023
            .iter()
            .chain(in_2024.iter())
            .filter(|w| w.start == start && w.length_days == 3)
            .count();
        assert_eq!(hits, 1, "2023 {in_2023:?} 2024 {in_2024:?}");
    }

    #[test]
    fn proof14_discordian_st_tibs_contradictory_fields() {
        use crate::leap13::{gregorian_from_discordian, DiscordianDate};
        // St. Tib's Day is season 0, day 0; contradictory
        // fields must not silently round-trip to a different
        // date.
        let forged = DiscordianDate {
            yold: 3190,
            season: 5,
            day: 73,
            is_st_tibs_day: true,
        };
        assert_eq!(gregorian_from_discordian(forged), None);
        let genuine = DiscordianDate {
            yold: 3190,
            season: 0,
            day: 0,
            is_st_tibs_day: true,
        };
        assert!(gregorian_from_discordian(genuine).is_some());
    }

    #[test]
    fn proof14_coalesced_alarm_lateness() {
        use crate::leap13::{simulate_alarms, DozeWindow, SimAlarm, SimEventKind, SimPolicy};
        let alarm = |id: u32, fire_unix: i64| SimAlarm {
            id,
            fire_unix,
            ring_secs: 100,
            snooze_secs: 0,
            max_snoozes: 0,
            planned_snoozes: 0,
            priority: 0,
            repeat_every_secs: 0,
            max_fires: 1,
        };
        // B (due 5) is doze-deferred to 20, where A starts
        // ringing; B coalesces 15 s late, not 0.
        let report = simulate_alarms(
            &[alarm(1, 20), alarm(2, 5)],
            &[DozeWindow {
                start_unix: 0,
                end_unix: 20,
            }],
            SimPolicy {
                max_concurrent_rings: 1,
                coalesce_window_secs: 10,
                miss_grace_secs: 900,
            },
            1_000,
        )
        .unwrap();
        let coalesced = report
            .events
            .iter()
            .find(|e| e.kind == SimEventKind::Coalesced)
            .unwrap();
        assert_eq!(coalesced.alarm_id, 2);
        assert_eq!(coalesced.lateness_secs, 15);
        assert_eq!(report.max_lateness_secs, 15);
    }

    // ---- leap14: series / eclipse bounds ----

    #[test]
    fn proof14_rolling_stddev_subnormal() {
        use crate::leap14::{rolling_stat, RollingStat};
        // Population stddev of [0, 1e-320] is 5e-321, a
        // representable subnormal; squaring unscaled
        // subnormals underflowed to a false 0.
        let out = rolling_stat(&[0.0, 1.0e-320], 2, RollingStat::StdDev).unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0] > 0.0, "{out:?}");
        assert!((out[0] / 5.0e-321 - 1.0).abs() < 0.01, "{out:?}");
    }

    #[test]
    fn proof14_lttb_spike_not_lost_to_overflow() {
        use crate::leap14::{lttb_downsample, TsPoint};
        let values = [0.0, 0.0, 1.0e307, 1.0e308, 1.0e308, 1.0e308, 0.0];
        let points: Vec<TsPoint> = values
            .iter()
            .enumerate()
            .map(|(i, &value)| TsPoint {
                unix: i as i64,
                value,
            })
            .collect();
        // Next-bucket average overflowed to inf, both areas
        // became inf, and the spike at t=2 lost to t=1.
        let out = lttb_downsample(&points, 4).unwrap();
        assert_eq!(out[1].unix, 2, "{out:?}");
    }

    #[test]
    fn proof14_eclipse_season_centres_within_bound() {
        use crate::leap14::eclipse_season_centres;
        // Seed at the module bound: the second centre exceeds
        // it and must be refused, like eclipse_series_members.
        assert_eq!(eclipse_season_centres(1_000_000_000_000, 2), None);
        assert!(eclipse_season_centres(1_000_000_000_000, 1).is_some());
    }

    // ---- leap15: duration round-trip, phase noise, satellite ----

    #[test]
    fn proof14_verbose_duration_round_trip() {
        use crate::leap15::{format_duration15, parse_verbose_duration15, DurationStyle15};
        // The formatter emits "1 hour 30 minutes"; the parser
        // must accept its own output.
        let ns = 5_400_000_000_000i64;
        let text = format_duration15(ns, DurationStyle15::Verbose).unwrap();
        assert_eq!(parse_verbose_duration15(&text), Some(ns), "{text}");
        let neg = format_duration15(-ns, DurationStyle15::Verbose).unwrap();
        assert_eq!(parse_verbose_duration15(&neg), Some(-ns), "{neg}");
    }

    #[test]
    fn proof14_phase_noise_narrow_spike_not_missed() {
        use crate::leap15::{phase_noise_jitter15, PhaseNoisePoint15};
        // A narrow +100 dBc/Hz spike near 1 MHz inside a
        // 1 Hz..1 THz band: a fixed log grid steps over it
        // and reports only the -100 baseline.
        let points = [
            PhaseNoisePoint15 {
                offset_hz: 1.0,
                dbc_per_hz: -100.0,
            },
            PhaseNoisePoint15 {
                offset_hz: 1_005_000.0,
                dbc_per_hz: -100.0,
            },
            PhaseNoisePoint15 {
                offset_hz: 1_006_931.0,
                dbc_per_hz: 100.0,
            },
            PhaseNoisePoint15 {
                offset_hz: 1_009_000.0,
                dbc_per_hz: -100.0,
            },
            PhaseNoisePoint15 {
                offset_hz: 1.0e12,
                dbc_per_hz: -100.0,
            },
        ];
        let jitter = phase_noise_jitter15(&points, 1.0, 1.0e12, 10_000_000.0).unwrap();
        assert!(
            jitter.rms_phase_rad > 1.0e5,
            "rms {} rad",
            jitter.rms_phase_rad
        );
    }

    fn proof14_tle() -> crate::leap15::Tle15 {
        crate::leap15::Tle15 {
            catalog: 25544,
            classification: 'U',
            epoch_unix_secs: 0.0,
            mean_motion_rev_day: 15.0,
            mean_motion_dot: 0.0,
            bstar: 0.0,
            inclination_deg: 51.6,
            raan_deg: 0.0,
            eccentricity: 0.001,
            arg_perigee_deg: 0.0,
            mean_anomaly_deg: 0.0,
            rev_number: 1,
        }
    }

    #[test]
    fn proof14_satellite_range_rate_at_propagation_boundary() {
        use crate::leap15::{satellite_look_angles15, Observer15};
        // Exactly at the +-10-year propagation limit the
        // centred difference loses its +1 s side; reporting
        // an exact 0.0 range rate for a moving satellite is
        // false-ready.
        let observer = Observer15 {
            lat_deg: 0.0,
            lon_deg: 0.0,
            altitude_m: 0.0,
        };
        let look = satellite_look_angles15(&proof14_tle(), observer, 316_000_000).unwrap();
        assert!(look.range_rate_km_s.is_finite());
        assert_ne!(look.range_rate_km_s, 0.0);
    }

    #[test]
    fn proof14_satellite_pass_in_progress_at_window_end() {
        use crate::leap15::{satellite_passes15, Observer15};
        let observer = Observer15 {
            lat_deg: 0.0,
            lon_deg: 0.0,
            altitude_m: 0.0,
        };
        let tle = proof14_tle();
        // Find a real pass, then rerun a 60 s window starting
        // at its AOS: the pass is still in progress at the
        // window end and must not vanish.
        let passes = satellite_passes15(&tle, observer, 0, 86_400, 30, 10.0).unwrap();
        let pass = passes
            .iter()
            .find(|p| p.los_unix - p.aos_unix > 120)
            .expect("a pass longer than two minutes");
        let clipped = satellite_passes15(&tle, observer, pass.aos_unix, 60, 5, 10.0).unwrap();
        assert_eq!(clipped.len(), 1, "{clipped:?}");
        assert_eq!(clipped[0].aos_unix, pass.aos_unix);
        assert_eq!(clipped[0].los_unix, pass.aos_unix + 60);
    }

    // ---- leap18: fit honesty ----

    #[test]
    fn proof14_ephemeris_fit_chi2_not_infinite() {
        use crate::leap18::{fit_ephemeris18, fit_quadratic_ephemeris18, TimedTransit18};
        // Non-collinear points with absurdly small sigmas:
        // chi2 overflowed to inf inside Some.
        let timed = [
            TimedTransit18 {
                epoch: 0,
                unix: 0.0,
                sigma_secs: 1.0e-200,
            },
            TimedTransit18 {
                epoch: 1,
                unix: 100.0,
                sigma_secs: 1.0e-200,
            },
            TimedTransit18 {
                epoch: 2,
                unix: 201.0,
                sigma_secs: 1.0e-200,
            },
            TimedTransit18 {
                epoch: 3,
                unix: 300.0,
                sigma_secs: 1.0e-200,
            },
        ];
        match fit_ephemeris18(&timed) {
            None => {}
            Some(fit) => assert!(fit.chi2.is_finite(), "chi2 {}", fit.chi2),
        }
        match fit_quadratic_ephemeris18(&timed) {
            None => {}
            Some(fit) => assert!(fit.chi2.is_finite(), "chi2 {}", fit.chi2),
        }
    }

    #[test]
    fn proof14_predicted_sigma_forged_fit_refused() {
        use crate::leap18::{predicted_transit_sigma18, EphemerisFit18, TransitEphemeris18};
        // Negative sigmas, and a covariance larger than the
        // sigma product, are impossible fits; squaring hid
        // the sign and reported a plausible sigma.
        let forged = EphemerisFit18 {
            ephemeris: TransitEphemeris18 {
                t0_unix: 0.0,
                period_secs: 100.0,
            },
            t0_sigma_secs: -5.0,
            period_sigma_secs: 1.0,
            covariance: 0.0,
            chi2: 0.0,
            degrees_of_freedom: 1,
        };
        assert_eq!(predicted_transit_sigma18(&forged, 0), None);
        let impossible_cov = EphemerisFit18 {
            t0_sigma_secs: 1.0,
            period_sigma_secs: 1.0,
            covariance: 100.0,
            ..forged
        };
        assert_eq!(predicted_transit_sigma18(&impossible_cov, 0), None);
    }
}
