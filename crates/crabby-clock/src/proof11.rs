//! Proof/depth round 11: hostile and false-ready corpus
//! beyond rounds 1-10.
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

    // ---- core: dst / analytics / model / persist / agent ----

    #[test]
    fn proof11_pre_coverage_aggregates_refused() {
        use crate::analytics::{plan_meetings, Participant};
        use crate::dst::{business_overlap, conversion_table, next_business_overlap};
        // London in June 1950 was on BST, but the EU rule
        // family is only modelled from 1996: aggregates must
        // refuse rather than present standard time as fact.
        let day = -618_105_600; // 1950-06-01T00:00:00Z
        assert_eq!(business_overlap(&[city("London")], day, 9, 17), None);
        assert_eq!(
            next_business_overlap(&[city("London")], day, 7, 9, 17),
            None
        );
        assert!(conversion_table(&[city("London")], day).is_empty());
        let p = Participant::standard(city("New York"));
        assert!(plan_meetings(&[p], day, 1, 60, 30, 10).is_err());
        // Modern dates still answer.
        let modern = 1_782_907_200; // 2026-07-01T12:00:00Z
        assert!(business_overlap(&[city("London")], modern, 9, 17).is_some());
        assert_eq!(conversion_table(&[city("London")], modern).len(), 24);
        assert!(plan_meetings(&[p], modern, 1, 60, 30, 10).is_ok());
    }

    #[test]
    fn proof11_alarm_ics_byday_matches_utc_dtstart() {
        use crate::model::{alarm_ics, Alarm};
        // Monday 07:00 at UTC+14 is Sunday 17:00 UTC; the
        // weekly rule must name the UTC weekday of DTSTART
        // or importers ring Tuesdays local.
        let mut alarm = Alarm::new(1, "Gym", 7, 0);
        alarm.days = [false, true, false, false, false, false, false];
        let now = 1_797_724_800; // 2026-12-20T00:00:00Z (Sunday)
        let ics = alarm_ics(&alarm, now, 840).unwrap();
        assert!(ics.contains("DTSTART:20261220T170000Z"), "{ics}");
        assert!(ics.contains("BYDAY=SU"), "{ics}");
        // At UTC the local and UTC weekdays agree.
        let ics = alarm_ics(&alarm, now, 0).unwrap();
        assert!(ics.contains("BYDAY=MO"), "{ics}");
    }

    #[test]
    fn proof11_focus_configure_no_fabricated_credit() {
        use crate::model::FocusSession;
        // Reconfiguring while running must not credit the
        // new length for the old phase's elapsed time.
        let mut focus = FocusSession::new(25, 5, 15, 4);
        focus.start(0);
        focus.configure(240, 5, 15, 4);
        assert_eq!(focus.focus_minutes, 25);
        assert!(focus.poll(25 * 60_000).is_some());
        assert_eq!(focus.focused_ms_total, 25 * 60_000);
        // Same while paused mid-focus-phase.
        let mut focus = FocusSession::new(25, 5, 15, 4);
        focus.start(0);
        focus.pause(10 * 60_000);
        focus.configure(240, 5, 15, 4);
        assert_eq!(focus.focus_minutes, 25);
        focus.start(20 * 60_000);
        assert!(focus.poll(35 * 60_000).is_some());
        assert_eq!(focus.focused_ms_total, 25 * 60_000);
    }

    #[test]
    fn proof11_focus_restore_far_future_end_clamped() {
        use crate::model::{FocusSession, TimerState};
        let mut focus = FocusSession::new(25, 5, 15, 4);
        let now = 1_768_478_400_000i64;
        let far = now + 10 * 366 * 86_400_000;
        assert_eq!(
            focus.restore_state(TimerState::Running, 0, Some(far), now),
            None
        );
        assert!(focus.remaining_ms(now) <= 25 * 60_000);
    }

    #[test]
    fn proof11_persist_locale_injection_and_snooze_loss() {
        use crate::model::Alarm;
        use crate::persist::{deserialize_store_at, save_alarms, serialize_store_full, Store};
        // A hostile locale must not inject a pin record or
        // make the serialised store unloadable.
        let mut store = Store::default();
        store.prefs.locale = "en\npin London".to_string();
        let text = serialize_store_full(&store, 1_768_478_400_000);
        assert!(!text.contains("pin London"), "{text}");
        let back = deserialize_store_at(&text, 1_768_478_400_000, 0).unwrap();
        assert_eq!(back.prefs.locale, "");
        assert!(back.pinned_cities.is_empty());
        store.prefs.locale = "xx".to_string();
        let text = serialize_store_full(&store, 1_768_478_400_000);
        assert!(deserialize_store_at(&text, 1_768_478_400_000, 0).is_ok());
        // The legacy v1 alarm file cannot carry a snooze:
        // saving must refuse rather than silently drop it.
        let mut alarm = Alarm::new(1, "Wake", 7, 30);
        alarm.snooze_until_unix = Some(1_768_478_400);
        let path = std::env::temp_dir().join(format!(
            "crabby-clock-proof11-{}-alarms.txt",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        assert!(save_alarms(&[alarm], &path).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn proof11_twilight_bands_offset_on_requested_date() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::planner::CivilDate;
        let api = AgentApi::new(Vec::new(), Vec::new(), 0, AgentPermissions::default());
        let july = CivilDate::new(2026, 7, 1).unwrap();
        let asked_in_jan = api
            .twilight_bands("London", july, 1_768_478_400)
            .unwrap()
            .unwrap();
        let asked_in_july = api
            .twilight_bands("London", july, 1_782_907_200)
            .unwrap()
            .unwrap();
        // BST applies on the July date either way.
        assert_eq!(asked_in_jan.solar_noon_min, asked_in_july.solar_noon_min);
        assert_eq!(asked_in_jan.sunrise_min, asked_in_july.sunrise_min);
    }

    #[test]
    fn proof11_resolve_local_checked_beyond_max_refused() {
        use crate::dst::resolve_local_checked;
        // Pago Pago (UTC-11) wall 9999-12-31 23:00 is
        // 10000-01-01 in UTC, past the supported range.
        assert_eq!(
            resolve_local_checked(city("Pago Pago"), 9999, 12, 31, 23, 0, 0),
            None
        );
        assert!(resolve_local_checked(city("Pago Pago"), 2026, 6, 15, 12, 0, 0).is_some());
    }

    #[test]
    fn proof11_running_stopwatch_impossible_lap_refused() {
        use crate::persist::deserialize_store_at;
        // Running with ~0 elapsed but a ten-year lap total.
        let text = "crabby-clock-store 5\n\
                    seen 1768478400\n\
                    prefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\n\
                    stopwatch 0 1768478400000\n\
                    lap 316224000000 316224000000\n";
        assert!(deserialize_store_at(text, 1_768_478_400_000, 0).is_err());
        // A lap inside the current run still loads.
        let text = "crabby-clock-store 5\n\
                    seen 1768478400\n\
                    prefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\n\
                    stopwatch 0 1768478340000\n\
                    lap 30000 30000\n";
        assert!(deserialize_store_at(text, 1_768_478_400_000, 0).is_ok());
    }

    #[test]
    fn proof11_relative_day_label_extremes() {
        use crate::model::relative_day_label;
        // Saturation must not collapse a 26-hour offset
        // difference into "Today".
        assert_eq!(relative_day_label(i64::MAX, -720, 840), "Tomorrow");
        assert_eq!(relative_day_label(i64::MIN, 840, -720), "Yesterday");
    }

    // ---- leap6-14 ----

    #[test]
    fn proof11_cron_gap_starting_before_transition() {
        use crate::leap14::{cron_next_in_zone, CronDstPolicy};
        use crate::leap7::parse_cron;
        use crate::leap9::parse_posix_tz;
        let expr = parse_cron("30 2 * * *").unwrap();
        let tz = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // 2026-03-08 01:59:30 EST, 30 s before the jump:
        // the skipped 02:30 shifts to 07:00 UTC (03:00 EDT).
        assert_eq!(
            cron_next_in_zone(&expr, &tz, 1_772_953_170, CronDstPolicy::ShiftForwardFirst),
            Some(1_772_953_200)
        );
    }

    #[test]
    fn proof11_evaluate_quiet_forged_window_none() {
        use crate::leap8::{evaluate_quiet, QuietPolicy, QuietWindow};
        let forged = QuietWindow {
            start_min: 2000,
            end_min: 100,
            days_mask: 0x7f,
        };
        assert_eq!(
            evaluate_quiet(1_768_478_400, 0, forged, QuietPolicy::Defer, false),
            None
        );
        let real = QuietWindow::new(22 * 60, 7 * 60, 0x7f).unwrap();
        assert!(evaluate_quiet(1_768_478_400, 0, real, QuietPolicy::Defer, false).is_some());
    }

    #[test]
    fn proof11_event_readiness_recomputes_from_now() {
        use crate::leap10::{event_readiness, ScheduledTask};
        // Stored slack/overdue are stale snapshots from
        // scheduling time; readiness at a later `now` must
        // recompute from the deadlines.
        let task = ScheduledTask {
            name: "prep".to_string(),
            deadline_unix: 200,
            latest_start_unix: 100,
            slack_secs: 100,
            overdue: false,
            done: false,
        };
        let r = event_readiness(&[task], 1000);
        assert_eq!(r.overdue, 1);
        assert_eq!(r.must_start_now, 0);
        assert_eq!(r.min_slack_secs, Some(-900));
    }

    #[test]
    fn proof11_allan_slope_log_ratio_near_equal_tau() {
        use crate::leap13::{classify_allan_slope, AllanPoint, ClockNoise};
        // ln(tau) rounds to the same f64 for both points;
        // the log ratio must come from the difference.
        let points = [
            AllanPoint {
                tau_secs: 1e308,
                deviation: 1.0,
            },
            AllanPoint {
                tau_secs: 1.000_000_000_000_000_2e308,
                deviation: 1.0,
            },
        ];
        assert_eq!(classify_allan_slope(&points), ClockNoise::FlickerFrequency);
    }

    #[test]
    fn proof11_drift_offset_at_subtracts_before_float() {
        use crate::leap6::DriftEstimate;
        let epoch = 1i64 << 62;
        let estimate = DriftEstimate {
            epoch_unix_ms: epoch,
            offset_ms: 0.0,
            drift_ppm: 1_000_000.0,
            rms_residual_ms: 0.0,
            max_residual_ms: 0.0,
            samples_used: 2,
            samples_rejected: 0,
        };
        // f64 spacing at 2^62 is 1024 ms; the elapsed
        // 1000 ms must not round to 1024.
        assert_eq!(estimate.offset_at(epoch + 1000), 1000.0);
    }

    #[test]
    fn proof11_autocorrelation_subnormal_scale() {
        use crate::leap12::autocorrelation;
        let tiny = f64::from_bits(1);
        let series = [tiny, -tiny, tiny, -tiny, tiny, -tiny, tiny, -tiny];
        let acf = autocorrelation(&series, 1).unwrap();
        close_rel(acf[0], -7.0 / 8.0, 1e-12, "subnormal autocorrelation");
    }

    #[test]
    fn proof11_mean_compensated_cancellation() {
        use crate::leap14::{resample_series, rolling_stat, BucketAgg, RollingStat, TsPoint};
        // (1e17 + 1) - 1e17 must keep the unit term.
        let rolling = rolling_stat(&[1e17, 1.0, -1e17], 3, RollingStat::Mean).unwrap();
        close_rel(rolling[0], 1.0 / 3.0, 1e-12, "rolling mean cancellation");
        let points = [
            TsPoint {
                unix: 0,
                value: 1e17,
            },
            TsPoint {
                unix: 1,
                value: 1.0,
            },
            TsPoint {
                unix: 2,
                value: -1e17,
            },
        ];
        let buckets = resample_series(&points, 0, 3600, BucketAgg::Mean).unwrap();
        close_rel(
            buckets[0].value.unwrap(),
            1.0 / 3.0,
            1e-12,
            "resample mean cancellation",
        );
    }

    #[test]
    fn proof11_iso_duration_week_zero_mixing_refused() {
        use crate::leap7::parse_iso_duration;
        // Weeks must stand alone even when the mixed
        // component is zero.
        assert_eq!(parse_iso_duration("P1W0D"), None);
        assert_eq!(parse_iso_duration("P0W0D"), None);
        assert_eq!(
            parse_iso_duration("P1W").unwrap().total_seconds(),
            Some(604_800)
        );
        assert!(parse_iso_duration("P1D").is_some());
    }

    #[test]
    fn proof11_business_calendar_intersect_at_cap() {
        use crate::leap14::BusinessCalendar14;
        use crate::planner::CivilDate;
        let start = CivilDate::new(2026, 1, 1).unwrap();
        let holidays: Vec<CivilDate> = (0..4096).map(|i| start.add_days(i).unwrap()).collect();
        let a = BusinessCalendar14::sat_sun(holidays.clone()).unwrap();
        let b = BusinessCalendar14::sat_sun(holidays).unwrap();
        // Identical calendars at the holiday cap intersect
        // to themselves, not to a cap refusal.
        assert_eq!(a.intersect(&b), Some(a));
    }

    // ---- leap15-23 ----

    #[test]
    fn proof11_ring_index_not_quadratic() {
        use crate::leap19::ring_index19;
        let series = vec![1.0; 30_000];
        let started = std::time::Instant::now();
        let index = ring_index19(&series, 29_999).unwrap();
        assert!(index.iter().all(|v| *v == 1.0));
        assert!(
            started.elapsed().as_secs() < 2,
            "ring_index quadratic: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof11_mm1k_large_capacity_rho_above_one() {
        use crate::leap21::mm1k_metrics21;
        // rho = 2, K = 10000: rho^(K+1) overflows, but the
        // steady state is tame (blocking ~1 - 1/rho).
        let m = mm1k_metrics21(2.0, 1.0, 10_000).unwrap();
        close_rel(m.blocking_prob, 0.5, 1e-9, "mm1k blocking");
        close_rel(m.mean_in_system, 9999.0, 1e-9, "mm1k mean");
        close_rel(m.effective_arrival, 1.0, 1e-9, "mm1k effective");
        close_rel(m.mean_system_time, 9999.0, 1e-9, "mm1k time");
    }

    #[test]
    fn proof11_green_splits_extreme_ratio_finite() {
        use crate::leap21::{green_splits_secs21, SignalPhase21};
        // Flow ratio overflows f64; the single phase still
        // gets the whole available green, not NaN.
        let phases = [SignalPhase21 {
            flow_veh_h: 1e6,
            saturation_flow_veh_h: f64::MIN_POSITIVE,
            min_green_secs: 0.0,
        }];
        assert_eq!(green_splits_secs21(&phases, 60.0, 0.0), Some(vec![60.0]));
    }

    #[test]
    fn proof11_pulse_wrap_nonfinite_quotient_refused() {
        use crate::leap21::{pulsar_phase21, pulse_toa_residual_secs21};
        assert_eq!(
            pulse_toa_residual_secs21(1e12, -1e12, f64::MIN_POSITIVE),
            None
        );
        assert_eq!(
            pulsar_phase21(
                1_000_000_000_000,
                -1_000_000_000_000,
                f64::MIN_POSITIVE,
                0.0
            ),
            None
        );
        // Ordinary wraps still answer inside (-P/2, P/2].
        let wrapped = pulse_toa_residual_secs21(10.4, 0.0, 1.0).unwrap();
        close_rel(wrapped, 0.4, 1e-12, "toa wrap");
    }

    #[test]
    fn proof11_mm1_subnormal_rates_finite() {
        use crate::leap21::mm1_metrics21;
        let m = mm1_metrics21(f64::MIN_POSITIVE, 2.0 * f64::MIN_POSITIVE).unwrap();
        close_rel(m.utilisation, 0.5, 1e-12, "mm1 rho");
        close_rel(m.mean_in_system, 1.0, 1e-12, "mm1 L");
        close_rel(m.mean_in_queue, 0.5, 1e-12, "mm1 Lq");
        close_rel(m.mean_wait_time, 0.5 / f64::MIN_POSITIVE, 1e-12, "mm1 Wq");
        assert!(m.mean_system_time.is_finite());
    }

    #[test]
    fn proof11_oncalendar_forged_refused() {
        use crate::leap15::{oncalendar_parse15, OnCalendar15};
        // A "time of day" past 86,399 is not a match.
        let forged = OnCalendar15 {
            weekdays: None,
            years: None,
            months: [true; 13],
            days: [true; 32],
            last_days: [false; 32],
            times_of_day_secs: vec![100_000],
        };
        assert_eq!(forged.next_after(0, 0), None);
        assert!(!forged.matches(100_000, 0));
        // Unsorted times break the binary search.
        let forged = OnCalendar15 {
            times_of_day_secs: vec![3600, 0],
            ..forged.clone()
        };
        assert_eq!(forged.next_after(0, 0), None);
        // Oversized forged year list.
        let forged = OnCalendar15 {
            years: Some(vec![2026; 100_000]),
            times_of_day_secs: vec![0],
            ..forged
        };
        assert_eq!(forged.next_after(0, 0), None);
        // Parsed expressions still work.
        let parsed = oncalendar_parse15("daily").unwrap();
        assert_eq!(parsed.next_after(0, 0), Some(86_400));
    }

    #[test]
    fn proof11_quartz_next_n_not_quadratic() {
        use crate::leap16::quartz_parse16;
        let expr = quartz_parse16("* * * ? * *").unwrap();
        let started = std::time::Instant::now();
        let fires = expr.next_n16(86_000, 0, 512);
        assert_eq!(fires.len(), 512);
        assert_eq!(fires[0], 86_001);
        assert_eq!(fires[511], 86_512);
        assert!(
            started.elapsed().as_secs() < 2,
            "quartz next_n quadratic: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof11_weibull_conditional_and_cdf_tiny() {
        use crate::leap21::Weibull21;
        // Survival at age 1000 underflows, but the
        // conditional survival is exp(-1).
        let w = Weibull21::new21(1.0, 1.0).unwrap();
        close_rel(
            w.conditional_survival21(1000.0, 1.0).unwrap(),
            (-1.0f64).exp(),
            1e-12,
            "conditional survival",
        );
        // Tiny CDF must not cancel to zero.
        let w = Weibull21::new21(1.0, 1e15).unwrap();
        close_rel(w.cdf21(0.01).unwrap(), 1e-17, 1e-9, "weibull cdf tiny");
    }

    #[test]
    fn proof11_radiocarbon_narrow_interval_analytic() {
        use crate::leap19::{calibrate_radiocarbon19, CalibrationPoint19};
        // The interpolated curve crosses the measured age
        // exactly at cal BP 5100, between fixed samples.
        let curve = [
            CalibrationPoint19 {
                cal_bp: 0.0,
                c14_bp: -10_000.0,
                sigma: 0.0,
            },
            CalibrationPoint19 {
                cal_bp: 10_000.0,
                c14_bp: 9_607.843_137_254_902,
                sigma: 0.0,
            },
        ];
        let ranges = calibrate_radiocarbon19(0.0, 0.0, 1.0, &curve).unwrap();
        assert_eq!(ranges.len(), 1, "{ranges:?}");
        assert!((ranges[0].0 - 5100.0).abs() < 1e-6, "{ranges:?}");
        assert!((ranges[0].1 - 5100.0).abs() < 1e-6, "{ranges:?}");
    }

    #[test]
    fn proof11_quadratic_ephemeris_tiny_sigma() {
        use crate::leap18::{fit_quadratic_ephemeris18, TimedTransit18};
        // Weights 1/sigma^2 overflow at sigma = 1e-200;
        // the exact fit must still come back.
        let timed: Vec<TimedTransit18> = [(0, 0.0), (1, 10.0), (2, 21.0)]
            .into_iter()
            .map(|(epoch, unix)| TimedTransit18 {
                epoch,
                unix,
                sigma_secs: 1e-200,
            })
            .collect();
        let fit = fit_quadratic_ephemeris18(&timed).unwrap();
        close_rel(fit.period_secs, 9.5, 1e-12, "quad period");
        close_rel(fit.quad_secs, 0.5, 1e-12, "quad coeff");
        assert!(fit.t0_unix.abs() < 1e-9, "{}", fit.t0_unix);
    }

    #[test]
    fn proof11_phase_fold_nonfinite_quotient_refused() {
        use crate::leap18::{phase_fold18, TimeSample18};
        let samples: Vec<TimeSample18> = (0..4)
            .map(|i| TimeSample18 {
                t: i as f64,
                y: (i % 2) as f64,
            })
            .collect();
        assert_eq!(phase_fold18(&samples, f64::from_bits(1), -1e12), None);
        assert!(phase_fold18(&samples, 2.0, 0.0).is_some());
    }

    #[test]
    fn proof11_cosmology_tiny_redshift_ln1p() {
        use crate::leap21::{comoving_distance_mpc21, lookback_time_gyr21, Cosmology21};
        let cosmo = Cosmology21::planck21();
        // ln(1+z) rounds to 0 at z = 1e-17; ln_1p keeps it.
        let lookback = lookback_time_gyr21(cosmo, 1e-17).unwrap();
        close_rel(lookback, 1.4507e-16, 0.01, "lookback tiny z");
        let distance = comoving_distance_mpc21(cosmo, 1e-17).unwrap();
        close_rel(distance, 4.448e-14, 0.01, "comoving tiny z");
    }

    #[test]
    fn proof11_log_ratio_family_tiny() {
        use crate::leap20::{ingrowth_time20, k_ar_age_years20};
        use crate::leap22::ke_from_two_concs22;
        use crate::leap23::logistic_inflection_time23;
        // (K - N0)/N0 overflows before the log.
        close_rel(
            logistic_inflection_time23(1e18, f64::MIN_POSITIVE, 1.0).unwrap(),
            749.843,
            1e-6,
            "logistic inflection",
        );
        // One-ulp concentration drop: ln(c1/c2) rounds the
        // ratio before the log.
        close_rel(
            ke_from_two_concs22(1e12, 0.0, 1e12 - 0.000_122_070_312_5, 1.0).unwrap(),
            1.220_703_125e-16,
            1e-9,
            "ke two concs",
        );
        // ln(1 - f) / ln(1 + x) at 1e-17 cancel to zero.
        close_rel(
            ingrowth_time20(1e18, 1e-17).unwrap(),
            // Exact: 1e-17 / (ln2 / 1e18) = 14.426950408889634...
            // (seeded 14.427 was outside its own 1e-6 tolerance).
            14.426_950_408_889_635,
            1e-6,
            "ingrowth tiny",
        );
        close_rel(
            k_ar_age_years20(1e-17).unwrap(),
            1.721_17e-7,
            1e-6,
            "k-ar tiny",
        );
    }

    #[test]
    fn proof11_pulsar_field_and_redshift_small() {
        use crate::leap20::gravitational_redshift20;
        use crate::leap21::{pulsar_death_parameter21, pulsar_surface_field_gauss21};
        // period * pdot underflows before the sqrt.
        close_rel(
            pulsar_surface_field_gauss21(1e-100, f64::MIN_POSITIVE).unwrap(),
            4.773_34e-185,
            1e-6,
            "pulsar field",
        );
        close_rel(
            pulsar_death_parameter21(1e-100, f64::MIN_POSITIVE).unwrap(),
            4773.34,
            1e-6,
            "pulsar death parameter",
        );
        // 1/rate - 1 cancels at weak field.
        close_rel(
            gravitational_redshift20(1.0, 1e18).unwrap(),
            1.112_65e-35,
            1e-6,
            "gravitational redshift",
        );
    }

    #[test]
    fn proof11_step_response_tiny_t() {
        use crate::leap22b::{fopdt_step22, second_order_step22};
        // Over-, critically and under-damped branches all
        // cancel to exactly 0 at tiny t; the response is
        // ~(wn t)^2 / 2.
        for zeta in [2.0, 1.0, 0.5] {
            close_rel(
                second_order_step22(zeta, 1.0, 1e-9).unwrap(),
                5e-19,
                0.01,
                "second-order step tiny",
            );
        }
        close_rel(
            fopdt_step22(1.0, 0.0, 1.0, 1e-17).unwrap(),
            1e-17,
            1e-9,
            "fopdt step tiny",
        );
    }
}
