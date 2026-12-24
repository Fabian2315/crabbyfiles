//! Proof/depth round 5: hostile and false-ready corpus
//! beyond rounds 1-4. Round 5 audits the modules those
//! rounds did not reach in depth: Leap-6/11 computus,
//! fiscal/interval/announcement and fairness/conflict
//! planning, planner timelines/DST summaries, Leap-18
//! Aztec/Pawukon/spectral/PERT, Leap-20/21 relativity,
//! Kepler, doomsday and queueing, Leap-22/22b/23
//! pharmacokinetics/acoustics/fluids/epidemics, and the
//! agent/model state machines.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::leap11::{
        fairness_metrics, handoff_windows, planetary_ruler_at, FairnessParticipant, FocusProtocol,
        TemporalHours,
    };
    use crate::leap18::{
        aztec_from_gregorian18, lomb_scargle18, pawukon_from_gregorian18, pdm_theta18,
        pert_analyse18, string_length18, transits_between18, PertTask18, TimeSample18,
        TransitEphemeris18,
    };
    use crate::leap20::{
        bateman_chain20, doomsday_weekday_of_date20, kepler_eccentric_anomaly20, twin_paradox20,
    };
    use crate::leap21::{
        age_of_universe_gyr21, erlang_c21, k_out_of_n_reliability21, ln_gamma21,
        pulsar_characteristic_age_years21, Cosmology21,
    };
    use crate::leap22::{dose_for_target_peak22, iv_bolus_auc_to_time22, oral_conc22};
    use crate::leap23::{friction_factor_colebrook23, simulate_sir23};
    use crate::leap6::{
        covered_secs, merge_intervals, parse_rrule, Announcement, AnnouncementPriority,
        AnnouncementQueue, FiscalCalendar, FiscalYearLabel, TimeInterval,
    };
    use crate::model::{Alarm, CountdownTimer, Lap, Stopwatch, TimerState, WorldCity};
    use crate::planner::{
        daylight_year, dst_year_summary, parse_time_expression, timer_finish_timeline, CivilDate,
    };

    fn date(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }

    // ---- Leap-6: panics and forged structs ----

    #[test]
    fn rrule_byday_multibyte_does_not_panic() {
        // split_at(len-2) landed inside 'é'.
        assert!(parse_rrule("FREQ=MONTHLY;BYDAY=éa").is_err());
        assert!(parse_rrule("FREQ=MONTHLY;BYDAY=2éé").is_err());
    }

    #[test]
    fn interval_progress_extreme_span() {
        let iv = TimeInterval::new(i64::MIN, i64::MAX).unwrap();
        let p = iv.progress(0);
        assert!((p - 0.5).abs() < 1e-9, "{p}");
    }

    #[test]
    fn announcement_dropped_saturates_and_window_validated() {
        let mut q = AnnouncementQueue::new();
        assert!(q.push(
            Announcement {
                text: "hi".into(),
                priority: AnnouncementPriority::Polite,
                not_before_unix: 0,
                expires_unix: 10,
                key: None,
            },
            0,
        ));
        q.dropped = u64::MAX;
        assert!(q.take_due(11).is_empty());
        assert_eq!(q.dropped, u64::MAX);
        // not_before after expiry can never be spoken: refuse.
        assert!(!q.push(
            Announcement {
                text: "late".into(),
                priority: AnnouncementPriority::Polite,
                not_before_unix: 100,
                expires_unix: 50,
                key: None,
            },
            0,
        ));
        assert!(q.is_empty());
    }

    #[test]
    fn fiscal_invalid_date_and_forged_calendar_refused() {
        let cal = FiscalCalendar::us_federal();
        assert!(cal
            .position(CivilDate {
                year: 2026,
                month: 13,
                day: 40
            })
            .is_none());
        let forged = FiscalCalendar {
            start_month: 1,
            start_day: u32::MAX,
            label: FiscalYearLabel::StartingYear,
        };
        assert!(forged.year_start(2026).is_none());
        assert!(forged.position(date(2026, 6, 1)).is_none());
        // date_from_period must stay inside the fiscal year.
        let mid = FiscalCalendar::new(10, 15, FiscalYearLabel::EndingYear).unwrap();
        assert_eq!(mid.date_from_period(2027, 1, 1), None);
        assert_eq!(mid.date_from_period(2027, 1, 15), Some(date(2026, 10, 15)));
    }

    #[test]
    fn forged_inverted_interval_is_not_a_span() {
        let bad = TimeInterval {
            start: 200,
            end: 100,
        };
        assert!(merge_intervals(&[bad]).is_empty());
        assert_eq!(covered_secs(&[bad]), 0);
        assert!(bad.subtract(TimeInterval::new(0, 50).unwrap()).is_empty());
        let good = TimeInterval::new(0, 50).unwrap();
        assert_eq!(good.subtract(bad), vec![good]);
    }

    // ---- Leap-11 ----

    #[test]
    fn fairness_metrics_equal_huge_burdens() {
        let m = fairness_metrics(&[u64::MAX, u64::MAX]).unwrap();
        assert!((m.jain - 1.0).abs() < 1e-12, "{m:?}");
        assert!(m.gini.abs() < 1e-12, "{m:?}");
    }

    #[test]
    fn planetary_and_temporal_forged_inputs_refused() {
        assert_eq!(planetary_ruler_at(u32::MAX, 360.0, 1080.0, 0.0), None);
        assert_eq!(planetary_ruler_at(100, 360.0, 1080.0, 0.0), None);
        let forged = TemporalHours {
            sunrise_min: 0.0,
            sunset_min: 720.0,
            day_hour_min: 60.0,
            night_hour_min: 1e-300,
        };
        assert_eq!(forged.hour_at(1000.0), None);
        let nan = TemporalHours {
            sunrise_min: f64::NAN,
            sunset_min: 720.0,
            day_hour_min: 60.0,
            night_hour_min: 60.0,
        };
        assert_eq!(nan.hour_at(100.0), None);
        assert_eq!(nan.hour_start(true, 1), None);
    }

    #[test]
    fn focus_protocol_forged_does_not_overflow() {
        let forged = FocusProtocol {
            name: "x",
            focus_min: u32::MAX,
            short_break_min: 2,
            long_break_min: 0,
            cycles_before_long: u32::MAX,
            note: "",
        };
        // Proof 23: a forged protocol refuses (0) instead
        // of saturating to a plausible u32::MAX total.
        assert_eq!(forged.set_focus_min(), 0);
        assert_eq!(forged.set_wall_min(), 0);
    }

    #[test]
    fn handoff_weekend_uses_local_weekday() {
        // UTC+14, work 09:00-17:00 local. Monday UTC window
        // is Tuesday local; Tuesday is their weekend.
        let p = FairnessParticipant {
            name: "a".into(),
            offset_min: 840,
            work_start_min: 540,
            work_end_min: 1020,
            weekend: [false, false, true, false, false, false, false],
            weight: 1,
            history_pain: 0,
        };
        assert_eq!(handoff_windows(&[p], 1).unwrap(), vec![None]);
    }

    // ---- planner ----

    fn timer(id: u64, duration_ms: i64, cycles_total: u32, cycles_done: u32) -> CountdownTimer {
        let mut t = CountdownTimer::new(id, "t", duration_ms);
        t.cycles_total = cycles_total;
        t.cycles_done = cycles_done;
        t.state = TimerState::Idle;
        t
    }

    #[test]
    fn timer_timeline_soonest_first_and_exhaustion() {
        let a = timer(1, 100, 2000, 0);
        let b = timer(2, 1, 2000, 0);
        let out = timer_finish_timeline(&[a, b], 0, 30 * 86_400_000);
        assert_eq!(out.len(), 256);
        // Soonest 256: B every 1ms plus A@100 and A@200.
        assert_eq!(out.iter().filter(|f| f.timer_id == 2).count(), 254);
        assert_eq!(out[255].finish_ms, 254);
        // Exhausted (done == total, not Finished) emits nothing.
        let done = timer(3, 1000, 1, 1);
        assert!(timer_finish_timeline(&[done], 0, 86_400_000).is_empty());
        // Finish past i64::MAX is omitted, not wrapped negative.
        let late = timer(4, 2000, 1, 0);
        let out = timer_finish_timeline(&[late], i64::MAX - 1000, 30 * 86_400_000);
        assert!(out.iter().all(|f| f.finish_ms > 0), "{out:?}");
    }

    #[test]
    fn dst_summary_year_2200_and_forged_city() {
        let london = crate::model::WORLD_CITIES
            .iter()
            .find(|c| c.name == "London")
            .unwrap();
        assert!(dst_year_summary(london, 2200).is_some());
        let forged = WorldCity {
            name: "Nowhere",
            country: "",
            offset_min: i32::MAX,
            lat_deg: f64::NAN,
            lon_deg: 0.0,
            aliases: "",
        };
        assert!(daylight_year(&forged, 2026).is_none());
        assert!(dst_year_summary(&forged, 2026).is_none());
    }

    #[test]
    fn parse_when_next_today_refused_and_feb29_century() {
        let now = date(2026, 12, 20).to_days() * 86_400 + 3600;
        assert!(parse_time_expression("next today", now, 0).is_err());
        assert!(parse_time_expression("next tomorrow", now, 0).is_err());
        // 2096-03-01: next Feb 29 is 2104 (2100 not leap).
        let now2 = date(2096, 3, 1).to_days() * 86_400;
        let parsed = parse_time_expression("29 feb", now2, 0).unwrap();
        assert_eq!(parsed.unix, date(2104, 2, 29).to_days() * 86_400 + 9 * 3600);
    }

    // ---- Leap-18 ----

    #[test]
    fn aztec_and_pawukon_forged_consistency() {
        let corr = crate::leap18::aztec_default_correlation18();
        let mut az = aztec_from_gregorian18(date(2026, 12, 20), &corr).unwrap();
        // Corrupt the bearer: validate() must reject everywhere.
        az.bearer_number = az.bearer_number % 13 + 1;
        assert_eq!(az.label(), None);
        let mut paw = pawukon_from_gregorian18(date(2026, 12, 20)).unwrap();
        paw.pancawara = (paw.pancawara + 1) % 5;
        assert_eq!(paw.label(), None);
    }

    #[test]
    fn spectral_constant_series_has_no_period() {
        let samples: Vec<TimeSample18> = (0..16)
            .map(|i| TimeSample18 {
                t: i as f64,
                y: 3.0,
            })
            .collect();
        assert_eq!(lomb_scargle18(&samples, &[0.1, 0.2]), None);
        assert_eq!(pdm_theta18(&samples, 4.0, 4), None);
        assert_eq!(string_length18(&samples, 4.0), None);
        // All samples at one instant: no period is defined;
        // powers must not come back NaN inside Some.
        let same_t: Vec<TimeSample18> = (0..16)
            .map(|i| TimeSample18 {
                t: 1.0,
                y: i as f64,
            })
            .collect();
        if let Some(powers) = lomb_scargle18(&same_t, &[0.1, 0.2]) {
            assert!(powers.iter().all(|p| p.is_finite()), "{powers:?}");
        }
        if let Some(theta) = pdm_theta18(&same_t, 4.0, 4) {
            assert!(theta.is_finite(), "{theta}");
        }
    }

    #[test]
    fn pert_duplicate_predecessor_refused() {
        let tasks = vec![
            PertTask18 {
                id: 1,
                predecessors: vec![],
                optimistic: 1.0,
                most_likely: 2.0,
                pessimistic: 3.0,
            },
            PertTask18 {
                id: 2,
                predecessors: vec![1, 1],
                optimistic: 1.0,
                most_likely: 2.0,
                pessimistic: 3.0,
            },
        ];
        assert!(pert_analyse18(&tasks).is_none());
    }

    // ---- Leap-20/21 ----

    #[test]
    fn doomsday_invalid_dates_refused() {
        assert_eq!(doomsday_weekday_of_date20(2023, 2, 29), None);
        assert_eq!(doomsday_weekday_of_date20(2026, 4, 31), None);
        assert!(doomsday_weekday_of_date20(2024, 2, 29).is_some());
    }

    #[test]
    fn twin_paradox_and_kepler_honesty() {
        assert_eq!(twin_paradox20(-0.5, 4.0), None);
        assert_eq!(twin_paradox20(0.0, 4.0), None);
        assert_eq!(twin_paradox20(5e-324, 1.0), None);
        // High eccentricity, tiny mean anomaly: result must
        // actually solve Kepler's equation or refuse.
        if let Some(e) = kepler_eccentric_anomaly20(1e-9, 0.999999) {
            let residual = (e - 0.999999 * e.sin() - 1e-9).abs();
            assert!(residual < 1e-9, "E={e} residual={residual}");
        }
    }

    #[test]
    fn leap21_nonfinite_results_refused() {
        assert_eq!(ln_gamma21(5e-324), None);
        assert_eq!(
            pulsar_characteristic_age_years21(1e6, f64::MIN_POSITIVE),
            None
        );
        // Erlang C is a probability: never above 1.
        if let Some(p) = erlang_c21(1, 0.999999) {
            assert!((0.0..=1.0).contains(&p), "{p}");
        }
        assert_eq!(erlang_c21(1, 1.0), None);
    }

    // ---- Leap-22/22b/23 ----

    #[test]
    fn oral_conc_near_equal_rates_accurate() {
        // ka and ke differ by 1e-9 relative: the Bateman
        // difference must not catastrophically cancel.
        let ka = 1.0 + 1e-11;
        let got = oral_conc22(100.0, 1.0, 10.0, ka, 1.0, 1.0).unwrap();
        let limit = 10.0 * (-1.0f64).exp(); // scale*ka*t*e^-t at ka=ke=1
        assert!((got - limit).abs() / limit < 1e-7, "{got} vs {limit}");
    }

    #[test]
    fn colebrook_laminar_domain() {
        // Laminar Reynolds: Colebrook (turbulent) must refuse
        // or return the laminar 64/Re, not a turbulent value.
        match friction_factor_colebrook23(100.0, 0.001) {
            None => {}
            Some(f) => assert!((f - 0.64).abs() < 1e-9, "{f}"),
        }
    }

    // ---- agent / model ----

    #[test]
    fn agent_duplicate_ids_and_offset_clamp() {
        let perms = AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: false,
        };
        let alarms = vec![Alarm::new(7, "a", 7, 0), Alarm::new(7, "b", 8, 0)];
        let mut api = AgentApi::new(alarms, vec![], -10_000, perms);
        // Impossible offset must not silently become UTC-14:
        // next_alarm at a known instant reflects clamped-to-
        // legal-range or refusal, never -840.
        if let Ok(Some((_, trigger))) = api.next_alarm(0) {
            assert!(trigger < 2 * 86_400, "{trigger}");
        }
        // Deleting id 7 must not report success while an
        // alarm with id 7 remains.
        let _ = api.delete_alarm(7, true, 0);
        let remaining = api
            .list_alarms()
            .map(|a| a.iter().filter(|x| x.id == 7).count())
            .unwrap_or(0);
        assert_eq!(remaining, 0);
    }

    #[test]
    fn stopwatch_forged_laps_not_ready() {
        let mut sw = Stopwatch::new();
        sw.laps = vec![Lap {
            index: 1,
            lap_ms: -5000,
            total_ms: -5000,
        }];
        // Pace plan over negative laps must refuse.
        assert!(crate::planner::pace_plan(&sw, 60_000, 10).is_none());
    }

    // ---- late-audit additions ----

    #[test]
    fn transits_between_step_back_is_bounded() {
        let eph = TransitEphemeris18 {
            t0_unix: 1e12,
            period_secs: 1e-12,
        };
        let started = std::time::Instant::now();
        let _ = transits_between18(&eph, 1e12, 1e12);
        assert!(
            started.elapsed().as_millis() < 500,
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn k_out_of_n_large_n_not_zero() {
        let p = k_out_of_n_reliability21(5000, 10000, 0.5).unwrap();
        assert!((p - 0.508).abs() < 0.01, "{p}");
    }

    #[test]
    fn cosmology_de_sitter_age_diverges() {
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 67.4,
            omega_m: 0.0,
            omega_lambda: 1.0,
            omega_r: 0.0,
        };
        assert_eq!(age_of_universe_gyr21(cosmo), None);
    }

    #[test]
    fn bateman_near_equal_lambdas_conserve_mass() {
        if let Some(amounts) = bateman_chain20(&[1.0, 1.0 + 2e-15, 0.0], 1.0, 0.1) {
            let sum: f64 = amounts.iter().sum();
            assert!((sum - 1.0).abs() < 1e-9, "{amounts:?} sum {sum}");
            assert!(amounts.iter().all(|a| *a >= 0.0), "{amounts:?}");
        }
    }

    #[test]
    fn sir_coarse_steps_not_clamped_into_plausible() {
        // R0=10 over 100 time units in 1 step: refuse or
        // substep; never report "nothing happened".
        if let Some(sim) = simulate_sir23(10.0, 1.0, 0.001, 100.0, 1) {
            assert!(sim.final_attack_rate > 0.9, "{sim:?}");
        }
    }

    #[test]
    fn snoozed_alarm_does_not_trigger_on_schedule() {
        let mut alarm = Alarm::new(1, "a", 7, 30);
        alarm.days = [true; 7];
        let trigger = alarm.next_trigger(0, 0).unwrap();
        alarm.snooze_until_unix = Some(trigger + 3600);
        assert!(!alarm.triggered_between(trigger - 60, trigger, 0));
        assert!(alarm.triggered_between(trigger + 3540, trigger + 3600, 0));
    }

    #[test]
    fn audit_trail_is_read_gated() {
        let perms = AgentPermissions {
            can_read: false,
            can_control: true,
            require_confirmation: false,
        };
        let mut api = AgentApi::new(vec![Alarm::new(7, "secret", 7, 0)], vec![], 0, perms);
        let _ = api.delete_alarm(7, true, 0);
        assert!(api.audit().is_err());
        assert!(api.audit_dropped().is_err());
    }

    #[test]
    fn expm1_small_progress_not_zero() {
        let dose = dose_for_target_peak22(1.0, 1.0, 1e-17, 1.0, 1.0).unwrap();
        assert!(dose > 0.0, "{dose}");
        let auc = iv_bolus_auc_to_time22(1.0, 1.0, 1e-17, 1.0).unwrap();
        assert!((auc - 1.0).abs() < 1e-9, "{auc}");
    }
}
