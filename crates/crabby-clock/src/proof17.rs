//! Proof/depth round 17: hostile and false-ready corpus
//! beyond rounds 1-16, including proof16's recorded
//! candidates.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::model::{
        Alarm, CountdownTimer, FocusSession, Lap, Stopwatch, TimerState, WORLD_CITIES,
    };
    use crate::planner::CivilDate;

    fn city(name: &str) -> &'static crate::model::WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }

    fn api() -> AgentApi {
        AgentApi::new(vec![], vec![], 0, AgentPermissions::default())
    }

    fn control_api() -> AgentApi {
        AgentApi::new(
            vec![],
            vec![],
            0,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
        )
    }

    // ---- agent facade false-ready ----

    #[test]
    fn proof17_agent_count_args_refused_not_clamped() {
        let a = api();
        let now = 1_700_000_000;
        assert!(a.upcoming_alarms(now, 0).is_err());
        assert!(a.upcoming_alarms(now, 65).is_err());
        assert!(a.focus_plan(now, 0).is_err());
        assert!(a.focus_plan(now, 65).is_err());
        assert!(a.city_transitions("London", now, 0).is_err());
        assert!(a.city_transitions("London", now, 25).is_err());
        assert!(a.pace_plan(60_000, 0).is_err());
        assert!(a.pace_plan(60_000, 1001).is_err());
        assert!(a.pace_plan(0, 4).is_err());
    }

    #[test]
    fn proof17_pause_forged_running_no_end_refused() {
        let mut a = control_api();
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.state = TimerState::Running;
        a.timers.push(t);
        assert!(a.pause_timer(1, true, 1_700_000_000).is_err());
        assert_eq!(a.timers[0].state, TimerState::Running);
        a.focus.state = TimerState::Running;
        assert!(a.pause_focus(true, 1_700_000_000).is_err());
        assert_eq!(a.focus.state, TimerState::Running);
    }

    #[test]
    fn proof17_start_focus_forged_minutes_refused() {
        let mut a = control_api();
        a.focus.focus_minutes = 10_000;
        assert!(a.start_focus(true, 1_700_000_000).is_err());
        assert_eq!(a.focus.state, TimerState::Idle);
    }

    #[test]
    fn proof17_forged_offset_reads_refused() {
        let mut a = control_api();
        a.add_alarm("wake", 7, 30, [true; 7], true, 1_700_000_000)
            .unwrap();
        a.offset_min = 100_000;
        assert!(a.next_alarm(1_700_000_000).is_err());
        assert!(a.upcoming_alarms(1_700_000_000, 4).is_err());
        assert!(a.alarms_ics(1_700_000_000).is_err());
    }

    #[test]
    fn proof17_configure_focus_cycles_rewrite_refused() {
        let mut a = control_api();
        a.focus.completed_in_set = 3;
        a.focus.cycles_before_long = 4;
        assert!(a
            .configure_focus(25, 5, 15, 2, true, 1_700_000_000)
            .is_err());
        assert_eq!(a.focus.completed_in_set, 3);
        assert_eq!(a.focus.cycles_before_long, 4);
    }

    #[test]
    fn proof17_delete_audit_keeps_invalid_time() {
        let mut a = control_api();
        let mut alarm = Alarm::new(9, "bad", 25, 99);
        alarm.days = [true; 7];
        a.alarms.push(alarm);
        a.delete_alarm(9, true, 1_700_000_000).unwrap();
        let detail = &a.audit().unwrap().last().unwrap().detail;
        assert!(detail.contains("25:99"), "audit detail: {detail}");
    }

    // ---- model ----

    #[test]
    fn proof17_timer_restore_negative_duration_never_finishes() {
        // Paused branch used to panic: clamp(0, -5000).
        let mut t = CountdownTimer::restore(1, "T", -5_000, TimerState::Paused, 0, None, 0);
        t.start(0);
        assert!(!t.poll(i64::MAX / 2));
        assert_eq!(t.cycles_done, 0);
        let mut t =
            CountdownTimer::restore(1, "T", -5_000, TimerState::Running, 0, Some(60_000), 0);
        assert!(!t.poll(60_000));
        assert_eq!(t.cycles_done, 0);
    }

    #[test]
    fn proof17_timer_progress_invalid_duration_not_done() {
        let t = CountdownTimer::new(1, "T", -5_000);
        assert_eq!(t.progress(0), 0.0);
        assert_eq!(t.remaining_fraction(0), 1.0);
    }

    #[test]
    fn proof17_stopwatch_lap_forged_laps_refused() {
        let mut sw = Stopwatch::restore(
            0,
            Some(0),
            vec![Lap {
                index: 99,
                lap_ms: 1_000,
                total_ms: 1_000,
            }],
        );
        assert_eq!(sw.lap(10_000), None);
        assert_eq!(sw.laps.len(), 1);
    }

    #[test]
    fn proof17_timer_projection_forged_running_none() {
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.cycles_total = 999;
        t.state = TimerState::Running;
        assert_eq!(t.total_remaining_ms(0), 0);
        assert_eq!(t.projected_finish_ms(0), None);
    }

    #[test]
    fn proof17_model_snooze_refuses_invalid() {
        let now = 1_700_000_000;
        let mut a = Alarm::new(1, "wake", 7, 30);
        a.snooze(now, 0);
        assert_eq!(a.snooze_until_unix, None);
        a.snooze(now, -100);
        assert_eq!(a.snooze_until_unix, None);
        let mut disabled = Alarm::new(2, "off", 7, 30);
        disabled.enabled = false;
        assert_eq!(
            crate::model::SnoozePolicy::default().apply(&mut disabled, now, 0),
            None
        );
        assert_eq!(disabled.snooze_until_unix, None);
        let mut late = Alarm::new(3, "late", 7, 30);
        assert_eq!(
            crate::model::SnoozePolicy::default().apply(
                &mut late,
                crate::persist::MAX_UNIX_SECS,
                0
            ),
            None
        );
        assert_eq!(late.snooze_until_unix, None);
    }

    #[test]
    fn proof17_alarm_collisions_snoozed_prefix_hides_nothing() {
        let now = 1_700_000_000;
        let mut alarms: Vec<Alarm> = (1..=4096u64)
            .map(|id| {
                let mut a = Alarm::new(id, "snoozed", 7, 30);
                a.days = [true; 7];
                a.snooze_until_unix = Some(now + 30 * 86_400);
                a
            })
            .collect();
        for id in [5001, 5002] {
            let mut a = Alarm::new(id, "pair", 8, 0);
            a.days = [true; 7];
            alarms.push(a);
        }
        let out = crate::model::alarm_collisions(&alarms, now, 0, 7 * 86_400, 0);
        assert!(
            out.iter()
                .any(|c| c.first_id == 5001 && c.second_id == 5002),
            "collision hidden: {out:?}"
        );
    }

    #[test]
    fn proof17_pre_coverage_city_alarm_no_trigger() {
        let mut a = Alarm::new(1, "wake", 7, 30);
        a.days = [true; 7];
        // London in 1970 is before the modelled EU era.
        assert_eq!(a.next_trigger_in_city(0, city("London")), None);
        let ics = crate::model::alarms_ics_tz(&[a], 0, city("London"));
        assert!(!ics.contains("VEVENT"), "{ics}");
    }

    #[test]
    fn proof17_alarms_ics_over_input_cap_empty() {
        let alarms: Vec<Alarm> = (1..=4097u64)
            .map(|id| {
                let mut a = Alarm::new(id, "wake", 7, 30);
                a.days = [true; 7];
                a
            })
            .collect();
        let now = 1_700_000_000;
        assert!(!crate::model::alarms_ics(&alarms, now, 0).contains("VEVENT"));
        assert!(!crate::model::alarms_ics_tz(&alarms, now, city("London")).contains("VEVENT"));
    }

    // ---- persist ----

    #[test]
    fn proof17_duplicate_pin_records_capped() {
        let now_ms = 1_768_478_400_000i64;
        let mut text = crate::persist::serialize_store_full(&Default::default(), now_ms);
        for _ in 0..2000 {
            text.push_str("pin Tokyo\n");
        }
        assert!(crate::persist::deserialize_store(&text, now_ms).is_err());
    }

    #[test]
    fn proof17_paused_focus_shrink_credit_roundtrips() {
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.start(0);
        f.pause(24 * 60_000);
        f.configure(1, 5, 15, 4);
        let store = crate::persist::Store {
            focus: Some(f),
            ..Default::default()
        };
        let text = crate::persist::serialize_store_full(&store, 24 * 60_000);
        let back = crate::persist::deserialize_store(&text, 24 * 60_000).unwrap();
        let mut focus = back.focus.unwrap();
        focus.start(24 * 60_000);
        assert!(focus.poll(25 * 60_000).is_some());
        assert_eq!(focus.focused_ms_total, 25 * 60_000);
    }

    #[test]
    fn proof17_running_focus_shrink_credit_roundtrips() {
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.start(0);
        // Timeless configure refuses a running shrink since
        // proof 18; the timed form shrinks honestly.
        f.configure_at(0, 1, 5, 15, 4);
        let store = crate::persist::Store {
            focus: Some(f.clone()),
            ..Default::default()
        };
        // Running shrink redefines the phase end (proof
        // 16), so its credit is the new phase length; the
        // round-trip must credit exactly what the
        // in-memory session would.
        let mut direct = f.clone();
        assert!(direct.poll(60_000).is_some());
        let text = crate::persist::serialize_store_full(&store, 0);
        let back = crate::persist::deserialize_store(&text, 0).unwrap();
        let mut focus = back.focus.unwrap();
        assert!(focus.poll(60_000).is_some());
        assert_eq!(focus.focused_ms_total, direct.focused_ms_total);
    }

    #[test]
    fn proof17_focus_daily_cap_never_exceeds_lifetime() {
        let now_ms = 1_768_478_400_000i64;
        let text = crate::persist::serialize_store_full(&Default::default(), now_ms);
        let text = format!(
            "{text}focus 25 5 15 4 focus 0 219600 3162240000000 running 1500000 {now_ms} 219600 3162240000000 20468\n"
        );
        let store = crate::persist::deserialize_store(&text, now_ms).unwrap();
        let focus = store.focus.as_ref().unwrap();
        assert!(
            focus.focused_ms_today <= focus.focused_ms_total,
            "today {} > total {}",
            focus.focused_ms_today,
            focus.focused_ms_total
        );
        let text2 = crate::persist::serialize_store_full(&store, now_ms);
        assert!(
            crate::persist::deserialize_store(&text2, now_ms).is_ok(),
            "{text2}"
        );
    }

    #[test]
    fn proof17_future_header_beyond_peek_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("crabby-clock-proof17-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.txt");
        let primary = format!("crabby-clock-store{}6\njunk\n", " ".repeat(600));
        std::fs::write(&path, &primary).unwrap();
        let now_ms = 1_768_478_400_000i64;
        let backup = crate::persist::serialize_store_full(&Default::default(), now_ms);
        std::fs::write(crate::persist::backup_path(&path), backup).unwrap();
        assert!(crate::persist::load_store(&path, now_ms).is_err());
        assert!(crate::persist::save_store_full(&Default::default(), now_ms, &path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), primary);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn proof17_future_header_error_bounded() {
        let text = format!("crabby-clock-store 6 {}\n", "x".repeat(100_000));
        let err = crate::persist::deserialize_store(&text, 0).unwrap_err();
        assert!(err.len() < 300, "error {} bytes", err.len());
    }

    // ---- dst / planner / analytics ----

    #[test]
    fn proof17_transitions_between_checked_honesty() {
        let london = city("London");
        let jan_2026 = 1_767_225_600;
        // A century holds ~200 transitions: truncation is not
        // a complete answer.
        assert_eq!(
            crate::dst::transitions_between_checked(
                london,
                jan_2026,
                jan_2026 + 100 * 366 * 86_400
            ),
            None
        );
        // Reversed and pre-coverage windows refuse; a covered
        // year and a no-DST city answer honestly.
        assert_eq!(
            crate::dst::transitions_between_checked(london, jan_2026, jan_2026),
            None
        );
        assert_eq!(
            crate::dst::transitions_between_checked(london, 0, jan_2026),
            None
        );
        let year =
            crate::dst::transitions_between_checked(london, jan_2026, jan_2026 + 365 * 86_400)
                .unwrap();
        assert_eq!(year.len(), 2);
        assert_eq!(
            crate::dst::transitions_between_checked(city("Tokyo"), jan_2026, jan_2026 + 86_400),
            Some(vec![])
        );
    }

    #[test]
    fn proof17_pain_totals_mismatch_refused() {
        use crate::analytics::{pain_totals, MeetingSlot, ParticipantLocal};
        let slot = |pains: &[u32]| MeetingSlot {
            start_unix: 0,
            end_unix: 3600,
            score: 100u32.saturating_sub(pains.iter().sum()),
            total_pain: pains.iter().sum(),
            max_pain: pains.iter().copied().max().unwrap_or(0),
            locals: pains
                .iter()
                .map(|pain| ParticipantLocal {
                    city_name: "London",
                    weekday: 1,
                    start_min: 540,
                    end_min: 600,
                    is_dst: false,
                    pain: *pain,
                })
                .collect(),
        };
        assert_eq!(
            pain_totals(&[slot(&[10, 20]), slot(&[1])]),
            Vec::<u32>::new()
        );
        let mut forged = slot(&[10, 20]);
        forged.total_pain = 999;
        assert_eq!(pain_totals(&[slot(&[10, 20]), forged]), Vec::<u32>::new());
        assert_eq!(pain_totals(&[slot(&[10, 20]), slot(&[1, 2])]), vec![11, 22]);
    }

    #[test]
    fn proof17_civil_date_checked_helpers_refuse_forged() {
        let bad = CivilDate {
            year: 2023,
            month: 2,
            day: 30,
        };
        let good = CivilDate::new(2023, 3, 1).unwrap();
        assert_eq!(bad.to_days_checked(), None);
        assert_eq!(bad.weekday_checked(), None);
        assert_eq!(bad.days_until_checked(good), None);
        assert_eq!(good.days_until_checked(bad), None);
        assert_eq!(crate::analytics::julian_day_number_checked(bad), None);
        assert_eq!(good.to_days_checked(), Some(good.to_days()));
        assert_eq!(
            crate::analytics::julian_day_number_checked(good),
            Some(crate::analytics::julian_day_number(good))
        );
    }

    #[test]
    fn proof17_offset_difference_min_checked() {
        // Apia pre-coverage: the unchecked difference is
        // standard time presented as fact.
        assert_eq!(
            crate::dst::offset_difference_min_checked(
                city("Auckland"),
                city("Apia"),
                1_579_089_600
            ),
            None
        );
        assert_eq!(
            crate::dst::offset_difference_min_checked(city("London"), city("Tokyo"), 1_767_225_600),
            Some(540)
        );
    }

    #[test]
    fn proof17_alarm_dst_days_over_cap_refused() {
        let from = CivilDate::new(2026, 1, 1).unwrap();
        assert!(crate::planner::alarm_dst_days(city("London"), 2, 30, from, 63).is_empty());
        assert_eq!(
            crate::planner::alarm_dst_days(city("London"), 2, 30, from, 62).len(),
            62
        );
    }

    #[test]
    fn proof17_recurrence_occurrences_over_cap_err() {
        let rule = crate::planner::Recurrence::Daily { interval: 1 };
        let start = CivilDate::new(2026, 1, 1).unwrap();
        assert!(rule
            .occurrences(start, start, crate::planner::MAX_RECURRENCE_OCCURRENCES + 1)
            .is_err());
        assert_eq!(
            rule.occurrences(start, start, crate::planner::MAX_RECURRENCE_OCCURRENCES)
                .unwrap()
                .len(),
            crate::planner::MAX_RECURRENCE_OCCURRENCES
        );
    }

    #[test]
    fn proof17_timer_timeline_horizon_out_of_range_empty() {
        let t = CountdownTimer::new(1, "Tea", 60_000);
        assert!(crate::planner::timer_finish_timeline(&[t.clone()], 0, -1).is_empty());
        assert!(crate::planner::timer_finish_timeline(&[t], 0, 31 * 86_400_000).is_empty());
    }

    // ---- strings ----

    #[test]
    fn proof17_locale_system_env_messages_and_language() {
        use crate::strings::Locale;
        // LC_MESSAGES beats LANG.
        assert_eq!(
            Locale::from_system_env(None, Some("fr_FR.UTF-8"), None, Some("de_DE.UTF-8")),
            Locale::Fr
        );
        // LANGUAGE is a colon list, first supported wins,
        // and beats LC_MESSAGES/LANG.
        assert_eq!(
            Locale::from_system_env(
                None,
                Some("de_DE"),
                Some("xx_XX:es_ES:fr_FR"),
                Some("de_DE")
            ),
            Locale::Es
        );
    }

    #[test]
    fn proof17_locale_language_ignored_under_c() {
        use crate::strings::Locale;
        assert_eq!(
            Locale::from_system_env(Some("C.UTF-8"), None, Some("fr_FR"), Some("fr_FR")),
            Locale::En
        );
        assert_eq!(
            Locale::from_system_env(None, None, Some("fr_FR"), Some("C")),
            Locale::En
        );
        assert_eq!(
            Locale::from_system_env(None, Some("fr_FR"), Some("de_DE"), None),
            Locale::De
        );
    }

    // ---- leap20 forged structs ----

    #[test]
    fn proof17_leap20_geo_unit_forged_refused() {
        use crate::leap20::{GeoRank20, GeoUnit20};
        let negative = GeoUnit20 {
            name: "Forged",
            rank: GeoRank20::Period,
            start_ma: -5.0,
            end_ma: -10.0,
        };
        assert!(!negative.contains_ma20(-7.0));
        assert_eq!(negative.duration_ma20(), None);
        let inverted = GeoUnit20 {
            name: "Forged",
            rank: GeoRank20::Period,
            start_ma: 10.0,
            end_ma: 100.0,
        };
        assert!(!inverted.contains_ma20(50.0));
        assert_eq!(inverted.duration_ma20(), None);
        let nan = GeoUnit20 {
            name: "Forged",
            rank: GeoRank20::Period,
            start_ma: f64::NAN,
            end_ma: 0.0,
        };
        assert!(!nan.contains_ma20(0.0));
        assert_eq!(nan.duration_ma20(), None);
    }

    #[test]
    fn proof17_leap20_day_temps_mean_forged_refused() {
        use crate::leap20::DayTemps20;
        assert_eq!(
            DayTemps20 {
                tmax_c: 0.0,
                tmin_c: 30.0
            }
            .mean_c20(),
            None
        );
        assert_eq!(
            DayTemps20 {
                tmax_c: f64::NAN,
                tmin_c: 0.0
            }
            .mean_c20(),
            None
        );
        assert_eq!(
            DayTemps20 {
                tmax_c: 30.0,
                tmin_c: 20.0
            }
            .mean_c20(),
            Some(25.0)
        );
    }
}
