//! Proof/depth round 12: hostile and false-ready corpus
//! beyond rounds 1-11.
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

    // ---- core: persist / model / agent / analytics ----

    #[test]
    fn proof12_persist_extreme_now_never_panics() {
        use crate::persist::deserialize_store_at;
        // Idle focus needs no day attribution, yet the loader
        // added the offset to now_ms with plain `+`: panic in
        // debug, wrap in release, at either extreme.
        let text = "crabby-clock-store 5\nseen 1\n\
                    prefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\n\
                    focus 25 5 15 4 focus 0 0 0 idle 1500000 -1 0 0 0\n";
        assert!(deserialize_store_at(text, i64::MIN, -720).is_err());
        assert!(deserialize_store_at(text, i64::MAX, 840).is_err());
        assert!(deserialize_store_at(text, 1_768_478_400_000, 0).is_ok());
    }

    #[test]
    fn proof12_persist_truncated_v5_refused() {
        use crate::persist::deserialize_store_at;
        // The v5 writer always emits seen+prefs first; a
        // header-only (or seen-only) file is a truncated
        // write, not an empty store. Loading it as ready
        // also suppressed the backup fallback.
        let now = 1_768_478_400_000;
        assert!(deserialize_store_at("crabby-clock-store 5\n", now, 0).is_err());
        assert!(deserialize_store_at("crabby-clock-store 5\nseen 1768478400\n", now, 0).is_err());
        assert!(deserialize_store_at(
            "crabby-clock-store 5\n\
             prefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\n",
            now,
            0
        )
        .is_err());
        assert!(deserialize_store_at(
            "crabby-clock-store 5\nseen 1768478400\n\
             prefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\n",
            now,
            0
        )
        .is_ok());
    }

    #[test]
    fn proof12_focus_skip_no_completed_credit() {
        use crate::model::FocusSession;
        // Skipping every phase must not mint completed
        // sessions: only counted completions advance
        // completed_total (the set still advances).
        let mut focus = FocusSession::default();
        for _ in 0..8 {
            focus.skip();
        }
        assert_eq!(focus.completed_total, 0);
        assert_eq!(focus.focused_ms_total, 0);
        assert_eq!(focus.completed_today, 0);
    }

    #[test]
    fn proof12_focus_restore_running_no_end_no_credit() {
        use crate::model::{FocusSession, TimerState};
        // Running with no end instant is inconsistent state,
        // not a phase that finished while closed.
        let mut focus = FocusSession::default();
        let now = 1_768_478_400_000i64;
        assert_eq!(focus.restore_state(TimerState::Running, 0, None, now), None);
        assert_eq!(focus.completed_total, 0);
        assert_eq!(focus.focused_ms_total, 0);
        assert_eq!(focus.state, TimerState::Idle);
    }

    #[test]
    fn proof12_alarm_collisions_snoozed_prefix() {
        use crate::model::{alarm_collisions, Alarm};
        // 512 snoozed alarms must not exhaust the inspection
        // cap before the colliding pair behind them: their
        // occurrences all fall past the window.
        let now = 1_797_724_800; // 2026-12-20T00:00:00Z
        let mut alarms: Vec<Alarm> = (1..=512u64)
            .map(|id| {
                let mut a = Alarm::new(id, "Snoozed", 7, 0);
                a.days = [true; 7];
                a.snooze_until_unix = Some(now + 30 * 86_400);
                a
            })
            .collect();
        for id in [513u64, 514] {
            let mut a = Alarm::new(id, "Pair", 7, 0);
            a.days = [true; 7];
            alarms.push(a);
        }
        let hits = alarm_collisions(&alarms, now, 0, 7 * 86_400, 600);
        assert!(
            hits.iter().any(|c| c.first_id == 513 && c.second_id == 514),
            "{hits:?}"
        );
    }

    #[test]
    fn proof12_agent_forged_state_verbs_refused() {
        use crate::model::{Alarm, CountdownTimer, Lap, Stopwatch, TimerState};
        let now = 1_797_724_800i64;
        // Lap on a stopwatch whose existing laps are
        // impossible must refuse, not extend the corruption
        // into an unsavable store while reporting success.
        let mut api = control_api();
        api.stopwatch = Stopwatch::restore(
            0,
            Some(now * 1000 - 10_000),
            vec![Lap {
                index: 1,
                lap_ms: -1000,
                total_ms: -1000,
            }],
        );
        assert!(api.lap_stopwatch(true, now).is_err());
        // Extending a timer with a forged non-positive
        // duration, or Running with no end, must refuse.
        let mut api = control_api();
        let mut timer = CountdownTimer::new(1, "Tea", 60_000);
        timer.duration_ms = -100;
        api.timers.push(timer);
        assert!(api.extend_timer(1, 1, true, now).is_err());
        let mut api = control_api();
        let mut timer = CountdownTimer::new(1, "Tea", 60_000);
        timer.state = TimerState::Running;
        api.timers.push(timer);
        assert!(api.extend_timer(1, 1_000, true, now).is_err());
        // Snoozing/enabling an alarm that can never ring
        // (hour 24) must refuse instead of auditing success.
        let mut api = control_api();
        let mut alarm = Alarm::new(1, "Wake", 7, 30);
        alarm.hour = 24;
        api.alarms.push(alarm);
        assert!(api.snooze_alarm(1, 10, true, now).is_err());
        assert!(api.set_alarm_enabled(1, true, true, now).is_err());
    }

    #[test]
    fn proof12_agent_dst_pre_coverage_refused() {
        // London was on BST and New York on EDT in June
        // 1950, before the modelled eras: standard time
        // must not be presented as the offset in force.
        let api = control_api();
        let day = -618_105_600; // 1950-06-01T00:00:00Z
        assert!(api.world_clock(day).is_err());
        assert!(api.city_detail("London", day).is_err());
        assert!(api.search_world_cities("london", day).is_err());
        assert!(api.offset_difference("London", "New York", day).is_err());
        assert!(api.world_clock(i64::MAX).is_err());
        let modern = 1_782_907_200; // 2026-07-01T12:00:00Z
        assert!(api.world_clock(modern).is_ok());
        assert_eq!(
            api.city_detail("London", modern)
                .unwrap()
                .unwrap()
                .offset_min,
            60
        );
    }

    #[test]
    fn proof12_persist_save_refuses_non_roundtrippable() {
        use crate::model::{Alarm, CountdownTimer, Lap, Stopwatch};
        use crate::persist::{save_store_full, Store};
        // An accepted save must reload as the same state:
        // blank/format-only labels, empty or duplicate pins,
        // an empty selected city, and a forged lap index
        // were silently rewritten/dropped on reload.
        let now = 1_768_478_400_000i64;
        let path =
            std::env::temp_dir().join(format!("crabby-clock-proof12-{}.store", std::process::id()));
        let mut store = Store::default();
        store.alarms.push(Alarm::new(1, "", 7, 30));
        assert!(save_store_full(&store, now, &path).is_err());
        let mut store = Store::default();
        store
            .timers
            .push(CountdownTimer::new(1, " \u{200b}", 60_000));
        assert!(save_store_full(&store, now, &path).is_err());
        let mut store = Store::default();
        store.prefs.selected_city = Some(String::new());
        assert!(save_store_full(&store, now, &path).is_err());
        let mut store = Store::default();
        store.pinned_cities = vec!["".into(), "London".into(), "London".into()];
        assert!(save_store_full(&store, now, &path).is_err());
        let mut store = Store::default();
        store.stopwatch = Some(Stopwatch::restore(
            1000,
            None,
            vec![Lap {
                index: 99,
                lap_ms: 1000,
                total_ms: 1000,
            }],
        ));
        assert!(save_store_full(&store, now, &path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn proof12_stopwatch_insights_inconsistent_laps_refused() {
        use crate::model::{Lap, Stopwatch};
        let forged = Stopwatch::restore(
            0,
            None,
            vec![
                Lap {
                    index: 99,
                    lap_ms: 100,
                    total_ms: 999_999,
                },
                Lap {
                    index: 1,
                    lap_ms: 100,
                    total_ms: 5,
                },
            ],
        );
        assert!(forged.lap_insights().is_none());
        assert!(forged.lap_rankings().is_empty());
        // Zero laps can never be recorded by lap().
        let zero = Stopwatch::restore(
            0,
            None,
            vec![
                Lap {
                    index: 1,
                    lap_ms: 0,
                    total_ms: 0,
                },
                Lap {
                    index: 2,
                    lap_ms: 0,
                    total_ms: 0,
                },
            ],
        );
        assert!(zero.lap_insights().is_none());
        assert!(zero.lap_rankings().is_empty());
    }

    #[test]
    fn proof12_adherence_future_logs_refused() {
        use crate::analytics::{summarize_adherence, DayLog};
        use crate::planner::CivilDate;
        // A future log cannot already be met: it credited
        // days_met/streak/100% adherence.
        let today = CivilDate::new(2026, 12, 15).unwrap();
        let logs = [DayLog {
            date: CivilDate::new(2027, 1, 1).unwrap(),
            planned_min: 60,
            done_min: 60,
        }];
        assert!(summarize_adherence(&logs, today).is_err());
    }

    #[test]
    fn proof12_interval_program_rest_only_and_saturation() {
        use crate::model::IntervalProgram;
        // Rests exist only between kept work segments.
        let program = IntervalProgram::rounds(3, 0, 60_000);
        assert!(program.segments().is_empty(), "{:?}", program.segments());
        assert_eq!(program.total_ms(), 0);
        // Totals must not saturate into a plausible timeline
        // whose later segments are unreachable.
        let program = IntervalProgram::rounds(3, i64::MAX, 60_000);
        assert!(
            program
                .segments()
                .iter()
                .all(|s| s.duration_ms <= 366 * 24 * 3600 * 1000),
            "{:?}",
            program.segments()
        );
        assert!(program.total_ms() < i64::MAX);
    }

    // ---- numeric: cancellation / reciprocal families ----

    #[test]
    fn proof12_gap_acceptance_tiny_flow() {
        use crate::leap21::gap_acceptance_capacity_veh_h21;
        // 1 - exp(-q*tf/3600) cancelled at q = 1e-9 veh/h:
        // capacity is the follow-up limit 1800 veh/h.
        close_rel(
            gap_acceptance_capacity_veh_h21(1e-9, 4.0, 2.0).unwrap(),
            1800.0,
            1e-12,
            "gap acceptance tiny flow",
        );
    }

    #[test]
    fn proof12_pulsar_age_birth_close_to_period() {
        use crate::leap21::pulsar_age_for_braking21;
        // ln(P/P0) rounds the ratio first at P0 = P(1-1e-12).
        close_rel(
            pulsar_age_for_braking21(1.0, 1e-15, 1.0, 1.0 - 1e-12).unwrap(),
            3.168_738_681_903_5e-5,
            1e-9,
            "pulsar age n=1 birth close",
        );
    }

    #[test]
    fn proof12_cosmology_reciprocal_minus_one_family() {
        use crate::leap21::{
            acceleration_transition_redshift21, matter_radiation_equality_redshift21,
            redshift_of_scale_factor21, Cosmology21,
        };
        // 1/x - 1 and powf(..) - 1 cancel when the result
        // itself is ~1e-12.
        close_rel(
            redshift_of_scale_factor21(1.0 - 1e-12).unwrap(),
            9.999_778_782_808_785e-13,
            1e-9,
            "redshift of scale factor",
        );
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 67.4,
            omega_m: 0.3,
            omega_lambda: 0.15 * (1.0 + 3e-12),
            omega_r: 0.0,
        };
        // Exact value for the f64 inputs as written (the
        // represented omega_lambda is not exactly
        // 0.15*(1+3e-12), and the difference is amplified
        // ~1e12-fold in z); corrected from 1e-12.
        close_rel(
            acceleration_transition_redshift21(cosmo).unwrap(),
            1.000_002_549_901_648e-12,
            1e-6,
            "acceleration transition",
        );
        let cosmo = Cosmology21 {
            h0_km_s_mpc: 67.4,
            omega_m: 0.09,
            omega_lambda: 0.7,
            omega_r: 0.09 * (1.0 - 1e-12),
        };
        close_rel(
            matter_radiation_equality_redshift21(cosmo).unwrap(),
            9.999_717_103_751_861e-13,
            1e-9,
            "matter-radiation equality",
        );
    }

    #[test]
    fn proof12_nth_order_near_first_order() {
        use crate::leap23::{nth_order_conc23, nth_order_half_life23};
        // 2^(n-1) - 1 cancels at n = 1 + 1e-9; the half-life
        // tends to ln2/k.
        close_rel(
            nth_order_half_life23(1.0, 1.0, 1.0 + 1e-9).unwrap(),
            std::f64::consts::LN_2,
            1e-9,
            "nth-order half-life near n=1",
        );
        // [A] = (1 + (n-1)kt)^(1/(1-n)) -> e^-1 at kt = 1;
        // the huge exponent amplified inner rounding.
        close_rel(
            nth_order_conc23(1.0, 1.0, 1.0 + 1e-9, 1.0).unwrap(),
            std::f64::consts::E.recip(),
            1e-9,
            "nth-order conc near n=1",
        );
    }

    #[test]
    fn proof12_kinetics_close_fraction_and_two_points() {
        use crate::leap23::{
            first_order_k_from_two_points23, second_order_k_from_two_points23,
            second_order_time_to_fraction23,
        };
        // 1/fraction - 1 cancels at fraction = 1 - 1e-12.
        close_rel(
            second_order_time_to_fraction23(1.0, 1.0, 1.0 - 1e-12).unwrap(),
            9.999_778_782_808_785e-13,
            1e-9,
            "second-order time to fraction",
        );
        // ln(c1/c2) and 1/c2 - 1/c1 at a 1e-12 relative drop.
        close_rel(
            first_order_k_from_two_points23(1.0, 1.0 - 1e-12, 1.0).unwrap(),
            9.999_778_782_803_785e-13,
            1e-9,
            "first-order k two points",
        );
        close_rel(
            second_order_k_from_two_points23(1.0, 1.0 - 1e-12, 1.0).unwrap(),
            9.999_778_782_808_785e-13,
            1e-9,
            "second-order k two points",
        );
    }

    #[test]
    fn proof12_epoch_converters_respect_inverse_caps() {
        use crate::leap8::{
            unix_to_excel_1900_serial, unix_to_excel_1904_serial, unix_to_mac_classic,
            unix_to_ole_date,
        };
        // Converters must not mint values their inverses
        // refuse (serial caps / Mac era cap).
        assert_eq!(unix_to_excel_1900_serial(i64::MAX / 2), None);
        assert_eq!(unix_to_excel_1904_serial(i64::MAX / 2), None);
        assert_eq!(unix_to_ole_date(i64::MAX / 2), None);
        assert_eq!(unix_to_mac_classic(i64::MAX / 2), None);
        // In-range conversions still answer.
        assert!(unix_to_excel_1900_serial(1_797_724_800).is_some());
        assert!(unix_to_ole_date(1_797_724_800).is_some());
        assert!(unix_to_mac_classic(1_797_724_800).is_some());
    }

    // ---- leap9/11/17: scheduling, ICS, TZif, EDTF, radio ----

    #[test]
    fn proof12_ics_occurrences_beyond_first_512() {
        use crate::leap9::{ics_event_occurrences, parse_ics};
        // A daily COUNT=10000 event queried 600 days out:
        // expansion capped at the first 512 occurrences and
        // then window-filtered returned nothing.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n\
                    UID:daily-1\r\nSUMMARY:Daily\r\n\
                    DTSTART:20260101T000000Z\r\nDURATION:PT1H\r\n\
                    RRULE:FREQ=DAILY;COUNT=10000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let cal = parse_ics(text, 0).unwrap();
        let start = 1_767_225_600; // 2026-01-01T00:00:00Z
        let occ = ics_event_occurrences(
            &cal.events[0],
            start + 600 * 86_400,
            start + 610 * 86_400,
            512,
            0,
        );
        assert_eq!(occ.len(), 10, "{occ:?}");
        assert_eq!(occ[0], start + 600 * 86_400);
    }

    #[test]
    fn proof12_ics_free_slots_invalid_offset_refused() {
        use crate::leap9::{ics_free_slots, parse_ics};
        // An invalid offset made occurrences empty, so a
        // busy calendar read as completely free.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n\
                    UID:busy-1\r\nSUMMARY:Busy\r\n\
                    DTSTART:20260101T090000Z\r\nDURATION:PT1H\r\n\
                    END:VEVENT\r\nEND:VCALENDAR\r\n";
        let cal = parse_ics(text, 0).unwrap();
        let start = 1_767_225_600;
        assert!(ics_free_slots(&cal, start, start + 86_400, 0, 9999).is_empty());
        assert!(!ics_free_slots(&cal, start, start + 86_400, 0, 0).is_empty());
    }

    #[test]
    fn proof12_tzif_forged_zone_readers_refuse() {
        use crate::leap9::{TzType, TzifZone};
        // distinct_offsets never checked validity; is_valid
        // ignored version, abbreviation bounds, and the
        // leap-second sequence the parser enforces.
        let zone = TzifZone {
            version: 2,
            transitions: Vec::new(),
            types: vec![
                TzType {
                    offset_secs: 86_401,
                    is_dst: false,
                    abbrev: "UTC".into(),
                };
                100_000
            ],
            leap_seconds: Vec::new(),
            footer: None,
        };
        assert!(!zone.is_valid());
        assert!(zone.distinct_offsets().is_empty());
        let zone = TzifZone {
            version: 255,
            transitions: Vec::new(),
            types: vec![TzType {
                offset_secs: 0,
                is_dst: false,
                abbrev: "X".repeat(10_000),
            }],
            leap_seconds: vec![(i64::MAX, -9999), (i64::MIN, 9999)],
            footer: None,
        };
        assert!(!zone.is_valid());
        assert!(zone.distinct_offsets().is_empty());
    }

    #[test]
    fn proof12_smith_rule_release_times_refused() {
        use crate::leap9::{smith_rule_order, SchedJob};
        // Smith's rule assumes all jobs available at 0; a
        // release time must not be silently ignored.
        let jobs = [
            SchedJob {
                id: 1,
                duration_min: 1,
                deadline_min: u32::MAX,
                weight: 100,
                release_min: 100,
            },
            SchedJob {
                id: 2,
                duration_min: 100,
                deadline_min: u32::MAX,
                weight: 1,
                release_min: 0,
            },
        ];
        assert!(smith_rule_order(&jobs).is_empty());
    }

    #[test]
    fn proof12_resolve_conflicts_priority_breaks_tie() {
        use crate::leap11::{resolve_conflicts, ConflictEvent, ResolutionAction};
        // Equal drop costs: priority must decide, dropping
        // the low-priority event.
        let mk = |id: u64, priority: u32| ConflictEvent {
            id,
            start: 0,
            end: 3600,
            priority,
            earliest_start: 0,
            latest_end: 3600,
            min_duration_secs: 3600,
            can_drop: true,
            move_cost_per_min: 0,
            shorten_cost_per_min: 0,
            drop_cost: 10,
        };
        let plan = resolve_conflicts(&[mk(1, 1), mk(2, 100)]).unwrap();
        assert_eq!(plan.total_cost, 10);
        assert_eq!(plan.resolutions[0].action, ResolutionAction::Drop);
        assert_eq!(plan.resolutions[1].action, ResolutionAction::Keep);
    }

    #[test]
    fn proof12_plan_focus_day_block_cap() {
        use crate::leap11::{plan_focus_day, FocusProtocol};
        let protocol = FocusProtocol {
            name: "test",
            focus_min: 5,
            short_break_min: 1,
            long_break_min: 1,
            cycles_before_long: 1,
            note: "",
        };
        let plan = plan_focus_day(&[(0, 2880)], &protocol, 1440).unwrap();
        assert!(plan.blocks.len() <= 256, "{}", plan.blocks.len());
    }

    #[test]
    fn proof12_planetary_ruler_daylight_crossing_midnight() {
        use crate::leap11::planetary_ruler_at;
        // Tuesday 00:30, still in Monday's daylight (sunset
        // 01:00): the 12th daytime hour of Monday's sequence
        // is ruled by Sun, not Moon.
        assert_eq!(planetary_ruler_at(2, 360.0, 1500.0, 30.0), Some("Sun"));
    }

    #[test]
    fn proof12_edtf_unspecified_year_zero_roundtrips() {
        use crate::leap17::{edtf_contains17, edtf_format17, edtf_parse17};
        use crate::planner::CivilDate;
        // "0XXX" parsed but every consumer refused it: the
        // span validator required matching year signums.
        let date = edtf_parse17("0XXX").unwrap();
        assert_eq!(edtf_format17(&date).as_deref(), Some("0XXX"));
        assert_eq!(
            edtf_contains17(&date, CivilDate::new(500, 6, 1).unwrap()),
            Some((true, false))
        );
    }

    #[test]
    fn proof12_radio_nominal_pulse_width_classifies() {
        use crate::leap17::{radio_symbol_from_pulse17, RadioSignal17};
        // 500 ms is the exact nominal symbol-1 width for
        // WWVB/JJY; overlapping tolerance bands rejected it.
        assert_eq!(
            radio_symbol_from_pulse17(RadioSignal17::Wwvb, 500.0),
            Some(1)
        );
        assert_eq!(
            radio_symbol_from_pulse17(RadioSignal17::Jjy, 500.0),
            Some(1)
        );
    }

    #[test]
    fn proof12_julian_inverse_supported_range() {
        use crate::leap11::new_style_to_old_style;
        use crate::planner::CivilDate;
        assert_eq!(
            new_style_to_old_style(CivilDate::new(-9999, 1, 1).unwrap()),
            CivilDate::new(-9999, 3, 19)
        );
    }

    // ---- leap18/20/22/22b/23 numeric depth ----

    #[test]
    fn proof12_tuple_results_finite_checked() {
        use crate::leap23::{lotka_volterra_equilibrium23, uncompetitive_apparent23};
        // Bare Some((gamma/delta, ..)) minted inf; the
        // uncompetitive factor overflowed to inf and both
        // apparent values collapsed to 0.
        assert_eq!(
            lotka_volterra_equilibrium23(1.0, 1.0, 1e9, f64::MIN_POSITIVE),
            None
        );
        let (vmax, km) = uncompetitive_apparent23(1e15, 1e15, 1e15, f64::MIN_POSITIVE).unwrap();
        close_rel(vmax, f64::MIN_POSITIVE, 1e-6, "uncompetitive vmax");
        close_rel(km, f64::MIN_POSITIVE, 1e-6, "uncompetitive km");
    }

    #[test]
    fn proof12_leap18_subnormal_inputs_no_inf() {
        use crate::leap18::{beat_interval18, pendulum_bph18, rate_secs_per_day18};
        let tiny = f64::from_bits(1);
        assert_eq!(pendulum_bph18(tiny), None);
        assert_eq!(rate_secs_per_day18(tiny), None);
        assert_eq!(beat_interval18(tiny), None);
    }

    #[test]
    fn proof12_selection_allele_not_saturated() {
        use crate::leap23::selection_allele_frequency23;
        // exp(s*g) overflowed and the odds form reported
        // exactly 1.0; log-odds gives p ~ 0.9999908668.
        close_rel(
            selection_allele_frequency23(f64::MIN_POSITIVE, 100.0, 7.2).unwrap(),
            0.999_990_866_8,
            1e-9,
            "selection allele frequency",
        );
    }

    #[test]
    fn proof12_sir_final_size_near_threshold() {
        use crate::leap23::sir_final_size23;
        // 1 - exp(-R0*z) rounding made the bisection sign
        // noise at R0 = 1 + 1e-9 (root ~2e-9).
        close_rel(
            sir_final_size23(1.0 + 1e-9).unwrap(),
            1.999_999_999_997_3e-9,
            1e-6,
            "SIR final size near R0=1",
        );
    }

    #[test]
    fn proof12_soc_and_fraction_tiny_arguments() {
        use crate::leap22::{soc_exponential_charge22, time_to_fraction_steady_state22};
        // 1 - exp(-1e-17) and -ln(1 - 1e-17) both read 0.
        close_rel(
            soc_exponential_charge22(0.0, 1.0, 1e-17).unwrap(),
            1e-17,
            1e-9,
            "soc exponential tiny t",
        );
        close_rel(
            time_to_fraction_steady_state22(1.0, 1e-17).unwrap(),
            1e-17,
            1e-9,
            "time to fraction tiny",
        );
    }

    #[test]
    fn proof12_tiny_decay_rate_compounds() {
        use crate::leap22::{capacity_after_cycles22, self_discharge_soc22};
        // (1 - 1e-17)^n read exactly 1 for large n.
        close_rel(
            self_discharge_soc22(1.0, 1e-17, 1e6).unwrap(),
            0.999_999_999_99,
            1e-12,
            "self discharge tiny rate",
        );
        close_rel(
            capacity_after_cycles22(1.0, 1e-17, 10_000_000).unwrap(),
            0.999_999_999_9,
            1e-12,
            "capacity fade tiny rate",
        );
    }

    #[test]
    fn proof12_a_weighting_and_radar_log_domain() {
        use crate::leap22b::{a_weighting_db22, radar_max_range_m22};
        // f^4 underflowed at 1e-100 Hz; the dB value is
        // finite in log domain.
        close_rel(
            a_weighting_db22(1e-100).unwrap(),
            -8148.559,
            1e-6,
            "A-weighting tiny freq",
        );
        // The radar inside term overflowed before the
        // fourth root; the range itself is finite.
        close_rel(
            radar_max_range_m22(1e15, 1e15, 1e9, 1e12, f64::MIN_POSITIVE, 1.0).unwrap(),
            6.90e94,
            1e-2,
            "radar max range",
        );
    }

    #[test]
    fn proof12_exponent_split_underflow_family() {
        use crate::leap22::{shelf_life_at_temp_q10_22, survivors22};
        // q10 denominator underflowed to 0; 10^-324
        // underflowed before the compensating multiply.
        close_rel(
            shelf_life_at_temp_q10_22(f64::MIN_POSITIVE, 2000.0, 0.0, 1000.0).unwrap(),
            2.225e292,
            1e-3,
            "shelf life q10",
        );
        close_rel(
            survivors22(1e18, 324.0).unwrap(),
            1e-306,
            1e-9,
            "survivors log reduction",
        );
    }

    #[test]
    fn proof12_pert_far_tail_deadline() {
        use crate::leap18::{pert_completion_prob18, PertResult18};
        // A deadline 100 sigma out is the easiest case, not
        // a refusal: Phi(100) = 1, Phi(-100) = 0.
        let result = PertResult18 {
            expected_duration: 0.0,
            variance: 1.0,
            std_dev: 1.0,
            critical_path: Vec::new(),
            schedule: Vec::new(),
        };
        assert_eq!(pert_completion_prob18(&result, 100.0), Some(1.0));
        assert_eq!(pert_completion_prob18(&result, -100.0), Some(0.0));
    }

    #[test]
    fn proof12_power_underflow_compensated() {
        use crate::leap20::mean_motion20;
        use crate::leap22b::aperture_gain22;
        use crate::leap23::nth_order_conc23;
        // a*sqrt(a) underflowed at a = MIN_POSITIVE; the
        // mean motion is 1/a.
        close_rel(
            mean_motion20(f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            4.494e307,
            1e-3,
            "mean motion tiny",
        );
        // 0/0 at all-MIN inputs; gain is exactly 4*pi.
        close_rel(
            aperture_gain22(f64::MIN_POSITIVE, f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            4.0 * std::f64::consts::PI,
            1e-9,
            "aperture gain tiny",
        );
        // Zero rate leaves the concentration unchanged, even
        // when initial^(1-order) overflows.
        assert_eq!(
            nth_order_conc23(f64::MIN_POSITIVE, 0.0, 10.0, 1.0),
            Some(f64::MIN_POSITIVE)
        );
    }
}
