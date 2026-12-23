//! Proof/depth round 16: hostile and false-ready corpus
//! beyond rounds 1-15.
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
    fn proof16_actions_catalogue_includes_audit() {
        let names: Vec<&str> = api().actions().iter().map(|a| a.name).collect();
        assert!(names.contains(&"audit"), "{names:?}");
        assert!(names.contains(&"audit_dropped"), "{names:?}");
    }

    #[test]
    fn proof16_delete_audit_keeps_full_label() {
        // The delete audit entry claims to be enough to
        // recreate the alarm; a 200-char label (the agent
        // cap) must not be truncated in it.
        let mut api = control_api();
        let label = "x".repeat(200);
        let id = api
            .add_alarm(&label, 7, 30, [true; 7], true, 1_700_000_000)
            .unwrap();
        api.delete_alarm(id, true, 1_700_000_100).unwrap();
        let detail = &api.audit().unwrap().last().unwrap().detail;
        assert!(detail.contains(&label), "audit detail truncated: {detail}");
    }

    #[test]
    fn proof16_lap_analytics_forged_laps_refused() {
        let mut api = api();
        api.stopwatch.laps = vec![
            Lap {
                index: 99,
                lap_ms: 1000,
                total_ms: 999_999,
            },
            Lap {
                index: 1,
                lap_ms: 2000,
                total_ms: 5,
            },
        ];
        // Proof 21: refusal is an Err, not Ok(None)
        // (which reads as "no laps yet").
        assert!(api.lap_insights().is_err());
        assert!(api.lap_analytics().is_err());
    }

    #[test]
    fn proof16_iso_week_date_forged_date_refused() {
        let bad = CivilDate {
            year: 2023,
            month: 2,
            day: 30,
        };
        assert!(api().iso_week_date(bad).is_err());
    }

    #[test]
    fn proof16_weighted_schedule_over_cap_and_degenerate_refused() {
        let iv = |id: u64, start: i64, end: i64| crate::leap9::WeightedInterval {
            id,
            start_min: start,
            end_min: end,
            weight: 1,
        };
        let many: Vec<_> = (0..513)
            .map(|i| iv(i, i as i64 * 2, i as i64 * 2 + 1))
            .collect();
        assert!(api().weighted_schedule(&many).is_err());
        assert!(api().weighted_schedule(&[iv(1, 10, 10)]).is_err());
        assert!(api()
            .weighted_schedule(&[iv(1, 0, 10), iv(1, 20, 30)])
            .is_err());
    }

    #[test]
    fn proof16_agent_silent_clamps_refused() {
        let mut api = control_api();
        let now = 1_700_000_000;
        api.add_alarm("a", 7, 30, [true; 7], true, now).unwrap();
        api.add_alarm("b", 7, 30, [true; 7], true, now).unwrap();
        // Negative within/window must not clamp to a real query.
        assert!(api.alarm_collisions(now, 86_400, -3600).is_err());
        assert!(api.alarm_collisions(now, -1, 0).is_err());
        // A goal of 0 (or 10000) is not a goal of 1 (or 48).
        assert!(api.focus_goal(now, 0).is_err());
        assert!(api.focus_goal(now, 10_000).is_err());
        // Zero/huge meeting horizons are not 1/31 days.
        assert!(api.meeting_overlap(&["London"], now, 0, 9, 17).is_err());
        assert!(api
            .meeting_overlap(&["London"], now, 10_000, 9, 17)
            .is_err());
        // Negative timeline horizon is not horizon 0.
        assert!(api.timer_timeline(now, -1).is_err());
    }

    #[test]
    fn proof16_search_overlong_query_refused() {
        assert!(api()
            .search_world_cities(&"x".repeat(257), 1_700_000_000)
            .is_err());
    }

    #[test]
    fn proof16_start_stopwatch_forged_laps_refused() {
        let mut api = control_api();
        api.stopwatch.laps = vec![Lap {
            index: 7,
            lap_ms: 1000,
            total_ms: 42,
        }];
        assert!(api.start_stopwatch(true, 1_700_000_000).is_err());
    }

    #[test]
    fn proof16_configure_focus_forged_counters_refused() {
        let mut api = control_api();
        api.focus.completed_in_set = 99;
        assert!(api
            .configure_focus(25, 5, 15, 4, true, 1_700_000_000)
            .is_err());
    }

    // ---- model / persist ----

    #[test]
    fn proof16_configure_running_shrink_roundtrips() {
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.start(0);
        f.configure(1, 5, 15, 4);
        assert!(
            f.remaining_ms(0) <= f.phase_duration_ms(),
            "remaining {} > phase {}",
            f.remaining_ms(0),
            f.phase_duration_ms()
        );
        let store = crate::persist::Store {
            focus: Some(f),
            ..Default::default()
        };
        let text = crate::persist::serialize_store_full(&store, 0);
        assert!(
            crate::persist::deserialize_store(&text, 0).is_ok(),
            "{text}"
        );
    }

    #[test]
    fn proof16_timer_restore_far_future_end_clamped() {
        let now = 1_700_000_000_000i64;
        let t = CountdownTimer::restore(
            1,
            "T",
            60_000,
            TimerState::Running,
            60_000,
            Some(now + 10 * 366 * 86_400_000),
            now,
        );
        assert!(t.remaining_ms(now) <= 60_000, "{}", t.remaining_ms(now));
    }

    #[test]
    fn proof16_alarm_new_invalid_time_stays_invalid() {
        let a = Alarm::new(1, "x", 24, 60);
        assert!(
            !a.is_valid_time(),
            "clamped to {:02}:{:02}",
            a.hour,
            a.minute
        );
        assert_eq!(a.next_trigger(1_700_000_000, 0), None);
    }

    #[test]
    fn proof16_timer_new_negative_duration_never_finishes() {
        let mut t = CountdownTimer::new(1, "x", -5_000);
        t.start(1_000);
        assert!(!t.poll(1_000));
        assert_ne!(t.state, TimerState::Finished);
        assert_eq!(t.cycles_done, 0);
    }

    #[test]
    fn proof16_forged_running_no_end_poll_no_credit() {
        let mut f = FocusSession::default();
        f.state = TimerState::Running;
        assert_eq!(f.poll(0), None);
        assert_eq!(f.completed_total, 0);
        assert_eq!(f.focused_ms_total, 0);
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.state = TimerState::Running;
        assert!(!t.poll(0));
        assert_eq!(t.cycles_done, 0);
    }

    #[test]
    fn proof16_stopwatch_readers_gated_on_lap_consistency() {
        let sw = Stopwatch::restore(
            0,
            None,
            vec![
                Lap {
                    index: 99,
                    lap_ms: -5_000,
                    total_ms: -5_000,
                },
                Lap {
                    index: 1,
                    lap_ms: 100,
                    total_ms: 999_999,
                },
            ],
        );
        assert_eq!(sw.fastest_lap(), None);
        assert_eq!(sw.slowest_lap(), None);
        assert_eq!(sw.average_lap_ms(), None);
        assert!(sw.lap_deltas_ms().is_empty());
        assert_eq!(sw.laps_csv(), "lap,lap_ms,total_ms\n");
        assert_eq!(sw.laps_text(), "");
    }

    #[test]
    fn proof16_snooze_beyond_cap_load_refused() {
        // Model snooze caps at 7 days; a stored snooze to
        // year 9999 suppresses the schedule for millennia.
        let now_ms = 1_768_478_400_000i64;
        let text = crate::persist::serialize_store_full(&Default::default(), now_ms);
        let text = format!("{text}alarm 1 07:30 1111111 1 Wake\nsnooze 1 253402300799\n");
        assert!(crate::persist::deserialize_store(&text, now_ms).is_err());
    }

    #[test]
    fn proof16_focus_lifetime_cap_advance_resavable() {
        // Focus at the lifetime focused-ms cap whose phase
        // ended while closed: the loaded store must still
        // save/reload, not poison primary+backup.
        let now_ms = 1_768_478_400_000i64;
        let text = crate::persist::serialize_store_full(&Default::default(), now_ms);
        let text = format!(
            "{text}focus 25 5 15 4 focus 0 219600 3162240000000 running 1500000 {now_ms} 0 0 20468\n"
        );
        let store = crate::persist::deserialize_store(&text, now_ms).unwrap();
        let focus = store.focus.as_ref().unwrap();
        assert!(focus.focused_ms_total <= crate::persist::MAX_FOCUSED_MS);
        let text2 = crate::persist::serialize_store_full(&store, now_ms);
        assert!(
            crate::persist::deserialize_store(&text2, now_ms).is_ok(),
            "{text2}"
        );
    }

    #[test]
    fn proof16_serialize_alarms_snooze_roundtrips() {
        let mut a = Alarm::new(1, "Wake", 7, 30);
        a.snooze_until_unix = Some(1_768_478_400);
        let back =
            crate::persist::deserialize_alarms(&crate::persist::serialize_alarms(&[a.clone()]))
                .unwrap();
        assert_eq!(back, vec![a]);
    }

    #[test]
    fn proof16_timer_extend_over_cap_unchanged() {
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.extend(0, 400 * 86_400_000);
        assert!(
            t.duration_ms <= crate::persist::MAX_TIMER_DURATION_MS,
            "{}",
            t.duration_ms
        );
        assert_eq!(t.duration_ms, 60_000);
    }

    // ---- DST / planner / analytics / solar ----

    #[test]
    fn proof16_perth_pre_trial_era_analytics_refused() {
        // Perth observed DST in 2007 (trial); fixed +08
        // answers for that year are false-ready.
        assert_eq!(
            crate::planner::alarm_dst_impacts_checked(city("Perth"), 2, 30, 2007),
            None
        );
        assert!(crate::planner::daylight_year(city("Perth"), 2007).is_none());
    }

    #[test]
    fn proof16_alarm_dst_days_coverage_boundary_fold_not_unique() {
        // Apia fell back +14 -> +13 on 2021-04-04 local;
        // 03:30 occurred twice. Reporting Unique lies.
        let days = crate::planner::alarm_dst_days(
            city("Apia"),
            3,
            30,
            CivilDate::new(2021, 4, 4).unwrap(),
            1,
        );
        assert!(
            days.is_empty() || days[0].kind == crate::planner::AlarmDstKind::Fold,
            "{days:?}"
        );
    }

    #[test]
    fn proof16_offset_difference_label_pre_era_unknown() {
        // 2020-01-15: Apia was on DST +14, Auckland +13;
        // the catalogue model only covers Apia from 2021.
        let label =
            crate::dst::offset_difference_label(city("Auckland"), city("Apia"), 1_579_089_600);
        assert!(label.contains("unknown"), "{label}");
    }

    #[test]
    fn proof16_cities_by_offset_bounded_and_coverage_honest() {
        let many = vec![city("Tokyo"); 65];
        assert!(crate::dst::cities_by_offset(&many, 1_783_296_000).is_empty());
        // Pre-coverage Apia must not sort as fact.
        assert!(
            crate::dst::cities_by_offset(&[city("Apia"), city("Auckland")], 1_579_089_600)
                .is_empty()
        );
    }

    #[test]
    fn proof16_timer_timeline_forged_running_excluded() {
        let mut t = CountdownTimer::new(1, "Tea", 60_000);
        t.state = TimerState::Running;
        let out = crate::planner::timer_finish_timeline(&[t], 0, 3_600_000);
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn proof16_timer_timeline_soonest_beyond_cap_included() {
        let mut timers: Vec<CountdownTimer> = (1..=200)
            .map(|id| CountdownTimer::new(id, "slow", 3_600_000))
            .collect();
        timers.push(CountdownTimer::new(201, "fast", 1));
        let out = crate::planner::timer_finish_timeline(&timers, 0, 3_600_000);
        assert!(
            out.iter().any(|e| e.timer_id == 201 && e.finish_ms == 1),
            "soonest timer dropped: {out:?}"
        );
    }

    #[test]
    fn proof16_plan_meetings_forged_city_and_zero_limit_refused() {
        use crate::analytics::{plan_meetings, Participant};
        let forged = crate::model::WorldCity {
            name: "London",
            country: "Forged",
            offset_min: 7,
            lat_deg: 91.0,
            lon_deg: 999.0,
            aliases: "",
        };
        let p = Participant::standard(&forged);
        assert!(plan_meetings(&[p], 1_783_296_000, 1, 60, 5, 10).is_err());
        let london = Participant::standard(city("London"));
        assert!(plan_meetings(&[london], 1_783_296_000, 1, 60, 60, 0).is_err());
    }

    #[test]
    fn proof16_next_business_overlap_zero_days_none() {
        assert_eq!(
            crate::dst::next_business_overlap(
                &[city("New York"), city("London")],
                1_767_571_200,
                0,
                9,
                17
            ),
            None
        );
    }

    #[test]
    fn proof16_parse_and_sleep_beyond_supported_range_refused() {
        // 9999-12-31T23:59:59Z + 1 hour leaves the range.
        assert!(crate::planner::parse_time_expression("in 1 hour", 253_402_300_799, 0).is_err());
        assert!(crate::planner::bedtimes_for_wake(i64::MAX, 90, 0, 1).is_err());
        assert!(crate::planner::wake_times_for_bedtime(i64::MIN, 90, 0, 1).is_err());
    }

    #[test]
    fn proof16_moon_phase_next_events_in_range() {
        match crate::analytics::moon_phase(253_402_300_799) {
            None => {}
            Some(p) => {
                assert!(
                    p.next_new_unix <= crate::analytics::MAX_ANALYTICS_UNIX,
                    "{p:?}"
                );
                assert!(
                    p.next_full_unix <= crate::analytics::MAX_ANALYTICS_UNIX,
                    "{p:?}"
                );
            }
        }
    }

    #[test]
    fn proof16_fairest_slot_forged_totals_refused() {
        use crate::analytics::{fairest_slot, MeetingSlot, ParticipantLocal};
        let slot = |pain: u32, total: u32| MeetingSlot {
            start_unix: 0,
            end_unix: 3600,
            score: 0,
            total_pain: total,
            max_pain: total,
            locals: vec![ParticipantLocal {
                city_name: "London",
                weekday: 1,
                start_min: 540,
                end_min: 600,
                is_dst: false,
                pain,
            }],
        };
        let slots = vec![slot(0, u32::MAX), slot(100, 100)];
        assert!(fairest_slot(&slots, &[0]).is_none());
    }

    // ---- strings / leaps ----

    #[test]
    fn proof16_locale_parse_strict_whitespace_refused() {
        use crate::strings::Locale;
        assert_eq!(Locale::parse_strict(" fr "), None);
        assert_eq!(Locale::parse_strict("fr"), Some(Locale::Fr));
    }

    #[test]
    fn proof16_leap20_era_and_geo_honesty() {
        use crate::leap20::{earth_history_calendar20, geo_units_at_ma20, EraSystem20};
        assert_eq!(EraSystem20::Assyrian.era_year20(2026, 2, 31), None);
        assert_eq!(EraSystem20::Assyrian.era_year20(2023, 2, 29), None);
        assert_eq!(geo_units_at_ma20(4600.0), None);
        let (_, _, hour) = earth_history_calendar20(0.0).unwrap();
        assert!(hour < 24.0, "hour {hour}");
    }

    #[test]
    fn proof16_potential_temperature_not_absolute_zero() {
        assert_eq!(
            crate::leap23::potential_temperature23(
                300.0,
                1.0e12,
                f64::MIN_POSITIVE,
                1.0e6,
                f64::MIN_POSITIVE
            ),
            None
        );
    }
}
