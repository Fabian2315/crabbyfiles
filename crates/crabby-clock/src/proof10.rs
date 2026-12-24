//! Proof/depth round 10: hostile and false-ready corpus
//! beyond rounds 1-9.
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

    // ---- core: analytics / planner / dst / persist / agent / model ----

    #[test]
    fn meeting_slot_ending_at_dst_transition_judged_on_traversed_wall() {
        use crate::analytics::{plan_meetings, Participant};
        // New York fall-back 2026-11-01: 02:00 EDT -> 01:00
        // EST at 06:00 UTC. A 00:30 EDT slot of 90 minutes
        // traverses wall 00:30..02:00, so a window ending
        // 01:30 must refuse it even though the end instant
        // reads 01:00 after the jump.
        let mut p = Participant::standard(city("New York"));
        p.work_start_min = 0;
        p.work_end_min = 90;
        p.work_days = [true; 7];
        let from = 1_793_507_400; // 2026-11-01T04:30:00Z = 00:30 EDT
        let slots = plan_meetings(&[p], from, 1, 90, 30, 50).unwrap();
        assert!(
            slots.iter().all(|s| s.start_unix != from),
            "fall-back slot ending at the transition overran its window: {slots:?}"
        );
        // Spring-forward 2026-03-08: 02:00 EST -> 03:00 EDT
        // at 07:00 UTC. A 01:00 EST slot of 60 minutes
        // traverses wall 01:00..02:00 and fits a window
        // ending 02:30, even though the end instant reads
        // 03:00 after the jump.
        let mut p = Participant::standard(city("New York"));
        p.work_start_min = 0;
        p.work_end_min = 150;
        p.work_days = [true; 7];
        let from = 1_772_949_600; // 2026-03-08T06:00:00Z = 01:00 EST
        let slots = plan_meetings(&[p], from, 1, 60, 30, 50).unwrap();
        let slot = slots
            .iter()
            .find(|s| s.start_unix == from)
            .expect("spring-forward slot ending at the transition fits its window");
        assert_eq!(slot.locals[0].end_min, 120);
    }

    #[test]
    fn alarm_dst_impacts_forged_city_refused() {
        use crate::model::WorldCity;
        use crate::planner::alarm_dst_impacts;
        // A city forged off the globe: alarm_dst_days
        // refuses it via city_is_valid, impacts did not
        // check and reported London's gap/fold anyway.
        let forged = WorldCity {
            name: "London",
            country: "Forged",
            offset_min: 0,
            lat_deg: 91.0,
            lon_deg: -0.12,
            aliases: "",
        };
        assert!(alarm_dst_impacts(&forged, 1, 30, 2026).is_empty());
        // The real catalogue city still reports its gap/fold.
        assert!(!alarm_dst_impacts(city("London"), 1, 30, 2026).is_empty());
    }

    #[test]
    fn relative_colon_duration_shares_the_year_cap() {
        use crate::planner::parse_time_expression;
        let now = 1_797_620_400; // 2026-12-18T19:00:00Z
                                 // Unit form caps at 366 days; the colon form was
                                 // silently capped at the timer parser's 7 days.
        let parsed = parse_time_expression("in 200:00:00", now, 0).unwrap();
        assert_eq!(parsed.unix, now + 200 * 3600);
        let parsed = parse_time_expression("in 8784:00:00", now, 0).unwrap();
        assert_eq!(parsed.unix, now + 366 * 86_400);
        assert!(parse_time_expression("in 8784:00:01", now, 0).is_err());
        assert!(parse_time_expression("in 9000:00:00", now, 0).is_err());
        // Canonical shape rules still apply.
        assert!(parse_time_expression("in 1:2", now, 0).is_err());
        assert!(parse_time_expression("in 0:00", now, 0).is_err());
    }

    #[test]
    fn deserialize_store_hostile_offset_refused() {
        use crate::persist::deserialize_store_at;
        // A focus phase that finished while closed is
        // credited to a local day derived from the caller's
        // offset; a forged offset poisoned today_stamp into
        // a state the next save refuses.
        let text = "crabby-clock-store 5\n\
                    seen 2000\n\
                    prefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\n\
                    focus 25 5 15 4 focus 0 0 0 running 1500000 1000 0 0 20000\n";
        assert!(deserialize_store_at(text, 2_000_000, i32::MAX).is_err());
        assert!(deserialize_store_at(text, 2_000_000, 841).is_err());
        assert!(deserialize_store_at(text, 2_000_000, -721).is_err());
        assert!(deserialize_store_at(text, 2_000_000, 840).is_ok());
        assert!(deserialize_store_at(text, 2_000_000, -720).is_ok());
    }

    #[test]
    fn agent_city_lists_capped_and_errors_bounded() {
        use crate::agent::{AgentApi, AgentPermissions};
        let api = AgentApi::new(Vec::new(), Vec::new(), 0, AgentPermissions::default());
        let now = 1_797_372_330;
        let many = vec!["London"; 65];
        // Over the 64-city model bound these used to read as
        // "no overlap" / an empty table instead of an error.
        assert!(api.meeting_overlap(&many, now, 1, 9, 17).is_err());
        assert!(api.conversion_table(&many, now).is_err());
        assert!(api.meeting_plan(&many, now, 1, 60).is_err());
        // An unknown city name is not echoed unbounded.
        let long_name = "x".repeat(10_000);
        let err = api
            .meeting_overlap(&[&long_name], now, 1, 9, 17)
            .unwrap_err();
        assert!(
            err.len() < 200,
            "error echoes hostile name: {} bytes",
            err.len()
        );
        let err = api.conversion_table(&[&long_name], now).unwrap_err();
        assert!(
            err.len() < 200,
            "error echoes hostile name: {} bytes",
            err.len()
        );
        // Ordinary lists still work.
        assert!(api.meeting_overlap(&["London"], now, 1, 9, 17).is_ok());
        assert_eq!(api.conversion_table(&["London"], now).unwrap().len(), 24);
    }

    #[test]
    fn invalid_holidays_refused_not_ignored() {
        use crate::planner::{
            add_business_days, business_days_between, is_business_day, next_business_day, CivilDate,
        };
        let monday = CivilDate::new(2026, 1, 5).unwrap();
        let invalid = CivilDate {
            year: 2026,
            month: 2,
            day: 30,
        };
        // A hand-built invalid holiday used to be silently
        // dropped, so the day it meant to block stayed a
        // business day.
        assert!(!is_business_day(monday, &[invalid]));
        assert_eq!(next_business_day(monday, &[invalid], true), None);
        assert_eq!(add_business_days(monday, 1, &[invalid]), None);
        assert_eq!(
            business_days_between(monday, CivilDate::new(2026, 1, 6).unwrap(), &[invalid]),
            None
        );
        // A real holiday list still works.
        assert!(is_business_day(monday, &[]));
        assert!(!is_business_day(monday, &[monday]));
    }

    #[test]
    fn stopwatch_projections_refuse_inconsistent_laps() {
        use crate::model::{Lap, Stopwatch};
        // Forged lap totals: the banked time a projection
        // builds on must be the exact lap progression, as
        // the pace plan already requires.
        let negative_bank = Stopwatch::restore(
            0,
            None,
            vec![Lap {
                index: 1,
                lap_ms: 10_000,
                total_ms: -5_000,
            }],
        );
        assert_eq!(negative_bank.projected_finish_range_ms(2), None);
        assert_eq!(negative_bank.projected_total_ms(2), None);
        let inflated_bank = Stopwatch::restore(
            0,
            None,
            vec![Lap {
                index: 1,
                lap_ms: 10_000,
                total_ms: 999_999,
            }],
        );
        assert_eq!(inflated_bank.projected_finish_range_ms(2), None);
        assert_eq!(inflated_bank.projected_total_ms(2), None);
        let wrong_index = Stopwatch::restore(
            0,
            None,
            vec![Lap {
                index: 7,
                lap_ms: 10_000,
                total_ms: 10_000,
            }],
        );
        assert_eq!(wrong_index.projected_finish_range_ms(2), None);
        // A consistent stopwatch still projects.
        let honest = Stopwatch::restore(
            10_000,
            None,
            vec![Lap {
                index: 1,
                lap_ms: 10_000,
                total_ms: 10_000,
            }],
        );
        assert_eq!(honest.projected_finish_range_ms(2), Some((20_000, 20_000)));
        assert_eq!(honest.projected_total_ms(2), Some(20_000));
    }

    #[test]
    fn forged_offsets_do_not_read_as_real_labels() {
        use crate::dst::offset_difference_label;
        use crate::model::{relative_day_label, WorldCity};
        let now = 1_797_372_330;
        assert_eq!(relative_day_label(now, i32::MAX, 0), "Invalid offset");
        assert_eq!(relative_day_label(now, 0, i32::MIN), "Invalid offset");
        assert_eq!(relative_day_label(now, -300, 540), "Tomorrow");
        let forged = WorldCity {
            name: "Forged",
            country: "Forged",
            offset_min: i32::MAX,
            lat_deg: 0.0,
            lon_deg: 0.0,
            aliases: "",
        };
        let label = offset_difference_label(city("London"), &forged, now);
        assert!(
            label.contains("unknown"),
            "forged offset labelled as a real span: {label}"
        );
        assert!(offset_difference_label(city("New York"), city("Tokyo"), now).contains("ahead of"));
    }

    #[test]
    fn focus_daily_totals_never_negative() {
        use crate::model::FocusSession;
        let mut focus = FocusSession::default();
        focus.today_stamp = 20_000;
        focus.completed_today = 5;
        focus.focused_ms_today = -1_000;
        // A forged negative daily total must not flow into
        // the UI/goal read as negative focused time.
        assert_eq!(focus.today_totals(20_000), (5, 0));
        let goal = focus.goal_progress(20_000, 4, 0);
        assert_eq!(goal.focused_ms_today, 0);
        assert!(goal.already_met);
    }

    #[test]
    fn start_while_running_does_not_reset_timer_or_focus() {
        use crate::model::{CountdownTimer, FocusSession, TimerState};
        let mut timer = CountdownTimer::new(1, "Tea", 60_000);
        timer.set_cycles_total(3);
        timer.start(0);
        // A second start (double-tap, replayed verb) used to
        // restart the cycle and clear cycles_done.
        timer.start(30_000);
        assert_eq!(timer.state, TimerState::Running);
        assert_eq!(timer.remaining_ms(30_000), 30_000);
        let mut focus = FocusSession::default();
        focus.start(0);
        focus.start(10 * 60_000);
        assert_eq!(focus.state, TimerState::Running);
        assert_eq!(focus.remaining_ms(10 * 60_000), 15 * 60_000);
    }

    // ---- numeric: leap14-18 extremes ----

    #[test]
    fn rolling_mean_sum_forget_history() {
        use crate::leap14::{rolling_stat, RollingStat};
        // The sliding sum kept the 1e16 that left the
        // window: [1e16, 1, 1] window 2 reported the second
        // mean as 0 instead of 1.
        let values = [1e16, 1.0, 1.0];
        let means = rolling_stat(&values, 2, RollingStat::Mean).unwrap();
        close_rel(means[0], 5e15, 1e-12, "rolling mean first");
        assert_eq!(means[1], 1.0);
        let sums = rolling_stat(&values, 2, RollingStat::Sum).unwrap();
        assert_eq!(sums[1], 2.0);
        // Regime shift the other way: a tight cluster after
        // an outlier, then the outlier's mirror.
        let values = [1.0, 1.0, -1e16, 1.0, 1.0];
        let means = rolling_stat(&values, 2, RollingStat::Mean).unwrap();
        assert_eq!(means[0], 1.0);
        assert_eq!(means[3], 1.0);
    }

    #[test]
    fn resample_mean_median_subnormal_not_zero() {
        use crate::leap14::{fill_gaps, resample_series, BucketAgg, GapFill, TsBucket, TsPoint};
        // Divide-before-sum underflowed subnormals: a full
        // bucket of the smallest subnormal averaged to 0.
        let tiny = f64::from_bits(1);
        let points: Vec<TsPoint> = (0..65_536)
            .map(|i| TsPoint {
                unix: i,
                value: tiny,
            })
            .collect();
        let buckets = resample_series(&points, 0, 65_536, BucketAgg::Mean).unwrap();
        assert_eq!(buckets[0].value, Some(tiny));
        let points = [
            TsPoint {
                unix: 0,
                value: tiny,
            },
            TsPoint {
                unix: 1,
                value: tiny,
            },
        ];
        let buckets = resample_series(&points, 0, 2, BucketAgg::Median).unwrap();
        assert_eq!(buckets[0].value, Some(tiny));
        // Gap-fill mean has the same shape.
        let buckets = [
            TsBucket {
                start_unix: 0,
                value: Some(tiny),
                samples: 1,
            },
            TsBucket {
                start_unix: 1,
                value: None,
                samples: 0,
            },
            TsBucket {
                start_unix: 2,
                value: Some(tiny),
                samples: 1,
            },
        ];
        // Two observed subnormals: dividing each by 2
        // underflows both to 0.
        let filled = fill_gaps(&buckets, GapFill::Mean).unwrap();
        assert_eq!(filled[1], Some(tiny));
    }

    #[test]
    fn phase_noise_narrow_band_at_large_offset() {
        use crate::leap15::{phase_noise_jitter15, PhaseNoisePoint15};
        // ln(to) - ln(from) cancelled to 0 for a one-ulp
        // band at 5e11 Hz: power 0, integrated -inf inside
        // Some. True power is 1e-10 * ulp(5e11).
        let points = [
            PhaseNoisePoint15 {
                offset_hz: 1e3,
                dbc_per_hz: -100.0,
            },
            PhaseNoisePoint15 {
                offset_hz: 1e12,
                dbc_per_hz: -100.0,
            },
        ];
        let to = f64::from_bits(5e11f64.to_bits() + 1);
        let jitter = phase_noise_jitter15(&points, 5e11, to, 1e6).unwrap();
        close_rel(
            jitter.integrated_dbc,
            -142.144_199_392_957_38,
            1e-9,
            "integrated dbc",
        );
        close_rel(
            jitter.rms_phase_rad,
            1.104_854_345_603_980_6e-7,
            1e-9,
            "rms phase",
        );
    }

    #[test]
    fn holdover_tiny_aging_not_underflowed() {
        use crate::leap15::HoldoverModel;
        // aging/86400 underflowed before secs^2 could
        // re-amplify it.
        let model = HoldoverModel {
            initial_offset_ns: 0.0,
            freq_offset_ppb: 0.0,
            aging_ppb_per_day: f64::from_bits(1),
            temp_coeff_ppb_per_c: 0.0,
            temp_delta_c: 0.0,
        };
        let error = model.error_at_ns(3.16e8).unwrap();
        close_rel(error, 2.854_740_945_61e-312, 1e-6, "holdover error");
        // The quadratic coefficient underflowed the same
        // way, so the exceedance was never found.
        let root = model.time_to_exceed_secs(1e-312, 3.16e8).unwrap();
        close_rel(root, 1.87e8, 0.01, "holdover exceed root");
    }

    #[test]
    fn gcra_high_rate_not_refused_or_halved() {
        use crate::leap16::Gcra16;
        // Domain accepts 1e6/s, but the ms-quantised
        // interval rounded to 0 above 2000/s (refused) and
        // rate 2000 silently ran at 1000/s.
        assert!(Gcra16::new16(1_000_000.0, 0).is_some());
        assert!(Gcra16::new16(100_000.0, 10).is_some());
        // At 2000/s with no burst the interval is 0.5 ms:
        // admissions at 0, 1, 2 ms fit, a repeat inside
        // the same millisecond does not.
        let mut gcra = Gcra16::new16(2_000.0, 0).unwrap();
        assert!(gcra.try_acquire16(0).unwrap().allowed);
        assert!(gcra.try_acquire16(1).unwrap().allowed);
        assert!(!gcra.try_acquire16(1).unwrap().allowed);
        assert!(gcra.try_acquire16(2).unwrap().allowed);
    }

    #[test]
    fn quantise_strength_zero_and_large_step() {
        use crate::leap17::quantise_time17;
        // Strength 0 is documented unchanged, but the
        // step-count refusal fired first at large times.
        assert_eq!(quantise_time17(1e12, 1e-6, 0.0, 0.0), Some(1e12));
        // A representable snap at a huge step count: the
        // grid point is the time itself.
        assert_eq!(quantise_time17(1e12, 1e-6, 1.0, 0.0), Some(1e12));
        // Ordinary quantisation still snaps and swings.
        assert_eq!(quantise_time17(1.24, 0.5, 1.0, 0.0), Some(1.0));
        assert_eq!(quantise_time17(1.26, 0.5, 1.0, 0.0), Some(1.5));
    }

    #[test]
    fn pendulum_rate_small_arguments() {
        use crate::leap18::{length_frac_to_correct18, rate_from_length_frac18};
        // 1 + frac cancelled: a 1e-17 length change read
        // as exactly no rate change.
        let rate = rate_from_length_frac18(1e-17).unwrap();
        close_rel(rate, -4.32e-13, 1e-9, "rate from tiny lengthening");
        let rate = rate_from_length_frac18(-1e-17).unwrap();
        close_rel(rate, 4.32e-13, 1e-9, "rate from tiny shortening");
        // The inverse cancelled the same way.
        let frac = length_frac_to_correct18(1e-12).unwrap();
        close_rel(
            frac,
            2.314_814_814_814_814_7e-17,
            1e-9,
            "length frac for tiny rate",
        );
        let frac = length_frac_to_correct18(1e-9).unwrap();
        close_rel(
            frac,
            2.314_814_814_814_814_7e-14,
            1e-6,
            "length frac small rate",
        );
    }

    #[test]
    fn amplitude_decay_q_ratio_overflow() {
        use crate::leap18::amplitude_decay_q18;
        // a_start/a_end overflowed to inf before the log:
        // Q read 0 for a finite decay.
        let q = amplitude_decay_q18(1e9, f64::from_bits(1), 100.0).unwrap();
        close_rel(q, 0.411, 0.01, "decay Q extreme ratio");
    }

    #[test]
    fn gear_train_cross_cancels_before_overflow() {
        use crate::leap18::{gear_train_ratio18, GearPair18};
        // Reduction only after each multiply made the
        // ordering alone overflow i128 for an exact 1:1
        // train.
        let mut pairs: Vec<GearPair18> = (0..7)
            .map(|_| GearPair18 {
                driver: 1_000_000,
                driven: 1,
            })
            .collect();
        pairs.extend((0..7).map(|_| GearPair18 {
            driver: 1,
            driven: 1_000_000,
        }));
        assert_eq!(gear_train_ratio18(&pairs), Some((1, 1)));
    }

    #[test]
    fn fit_ephemeris_centred_and_tiny_sigma() {
        use crate::leap18::{fit_ephemeris18, TimedTransit18};
        // Uncentred normal equations: denom cancelled to 0
        // at epoch ~1e9.
        let timed = [
            TimedTransit18 {
                epoch: 999_999_999,
                unix: 999_999_999_000.0,
                sigma_secs: 1.0,
            },
            TimedTransit18 {
                epoch: 1_000_000_000,
                unix: 1_000_000_000_000.0,
                sigma_secs: 1.0,
            },
        ];
        let fit = fit_ephemeris18(&timed).unwrap();
        close_rel(fit.ephemeris.period_secs, 1000.0, 1e-12, "ephemeris period");
        assert!(
            fit.ephemeris.t0_unix.abs() < 1e-6,
            "t0 {}",
            fit.ephemeris.t0_unix
        );
        // sigma^2 underflowed to 0, weights to inf.
        let timed = [
            TimedTransit18 {
                epoch: 0,
                unix: 1000.0,
                sigma_secs: 1e-200,
            },
            TimedTransit18 {
                epoch: 10,
                unix: 2000.0,
                sigma_secs: 1e-200,
            },
        ];
        let fit = fit_ephemeris18(&timed).unwrap();
        close_rel(fit.ephemeris.period_secs, 100.0, 1e-12, "tiny-sigma period");
        close_rel(fit.ephemeris.t0_unix, 1000.0, 1e-12, "tiny-sigma t0");
    }

    #[test]
    fn binned_fold_sem_large_offset() {
        use crate::leap18::{binned_fold18, TimeSample18};
        // E[y^2] - mean^2 cancelled: bin sem read 0 for
        // samples 2^-15 apart at magnitude 1e11.
        let samples = [
            TimeSample18 { t: 0.0, y: 1e11 },
            TimeSample18 {
                t: 0.1,
                y: 1e11 + 0.000_030_517_578_125,
            },
            TimeSample18 { t: 2.0, y: 0.0 },
            TimeSample18 { t: 3.0, y: 1.0 },
        ];
        let bins = binned_fold18(&samples, 4.0, 0.0, 2).unwrap();
        assert_eq!(bins[0].count, 2);
        close_rel(bins[0].sem, 1.078_959_3e-5, 0.01, "binned sem");
    }

    #[test]
    fn drift_offsets_subtract_before_float() {
        use crate::leap6::{estimate_drift, median_offset_ms, DriftSample};
        // i64 -> f64 before subtracting erased a 1000 ms
        // offset at magnitude 2^62 (ulp 1024).
        let base = 1i64 << 62;
        let samples = [
            DriftSample {
                reference_unix_ms: base,
                local_unix_ms: base + 1000,
            },
            DriftSample {
                reference_unix_ms: base + 60_000,
                local_unix_ms: base + 61_000,
            },
        ];
        assert_eq!(median_offset_ms(&samples), Some(1000.0));
        let estimate = estimate_drift(&samples).unwrap();
        close_rel(estimate.offset_ms, 1000.0, 1e-12, "drift offset");
        close_rel(estimate.drift_ppm, 0.0, 1.0, "drift ppm zero");
        assert_eq!(estimate.drift_ppm, 0.0);
    }

    #[test]
    fn folded_offset_shift_keeps_plus_twelve_hours() {
        use crate::leap7::folded_offset_shift_min;
        // Documented range is (-720, 720], but exactly
        // +12h folded to -720 (westward).
        assert_eq!(folded_offset_shift_min(0, 720), Some(720));
        assert_eq!(folded_offset_shift_min(720, 0), Some(720));
        assert_eq!(folded_offset_shift_min(0, -60), Some(-60));
    }

    #[test]
    fn iso_interval_duration_saturates() {
        use crate::leap8::IsoInterval;
        // Public fields: unchecked subtraction overflowed
        // (panic in debug, wrapped in release).
        let wide = IsoInterval {
            start_unix: i64::MIN,
            end_unix: i64::MAX,
        };
        assert_eq!(wide.duration_secs(), i64::MAX);
        let inverted = IsoInterval {
            start_unix: i64::MAX,
            end_unix: i64::MIN,
        };
        assert_eq!(inverted.duration_secs(), 0);
    }

    #[test]
    fn habit_days_tiny_target_reachable() {
        use crate::leap9::habit_days_to_target;
        // ratio (1-1e-17)/1 rounded to 1.0, outside [0,1),
        // so a target one day easily reaches was refused.
        assert_eq!(habit_days_to_target(0.0, 1e-17, 365.0, 1.0), Some(1));
    }

    #[test]
    fn shadow_length_subnormal_altitude_finite() {
        use crate::leap11::shadow_length;
        // to_radians underflowed to 0: Some(NaN) for zero
        // height, Some(inf) for a subnormal height.
        assert_eq!(shadow_length(0.0, f64::from_bits(1)), Some(0.0));
        let shadow = shadow_length(1e-320, f64::from_bits(1)).unwrap();
        assert!(shadow.is_finite(), "shadow {shadow}");
        close_rel(shadow, 115_959.0, 0.01, "subnormal shadow");
    }

    #[test]
    fn hydraulic_diameter_tiny_duct() {
        use crate::leap23::hydraulic_diameter_rect23;
        // 2ab underflowed to 0 for a square 1e-200 duct,
        // whose hydraulic diameter is its side.
        let diameter = hydraulic_diameter_rect23(1e-200, 1e-200).unwrap();
        close_rel(diameter, 1e-200, 1e-9, "hydraulic diameter");
    }

    #[test]
    fn roche_lobe_tiny_mass_ratio() {
        use crate::leap21::roche_lobe_fraction21;
        // ln(1+q^(1/3)) rounded to 0 at q=1e-51, leaving
        // a lobe fraction of 0.817 instead of ~4.9e-18.
        let fraction = roche_lobe_fraction21(1e-51).unwrap();
        close_rel(fraction, 4.9e-18, 0.01, "roche fraction");
    }

    #[test]
    fn parallel_reliability_tiny_probabilities() {
        use crate::leap21::{parallel_reliability21, parallel_units_needed21};
        // ln(1-x) was 0/0 = NaN, which slipped past the
        // range checks as Some(0) units.
        assert_eq!(parallel_units_needed21(1e-17, 2e-17), Some(2));
        let reliability = parallel_reliability21(&[1e-17; 3]).unwrap();
        close_rel(reliability, 3e-17, 0.01, "parallel reliability");
    }
}
