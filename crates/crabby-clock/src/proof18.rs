//! Proof/depth round 18: hostile and false-ready corpus
//! beyond rounds 1-17, including proof17's recorded
//! candidates.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::model::{
        Alarm, CountdownTimer, FocusPhase, FocusSession, SnoozePolicy, TimerState, WorldCity,
        WORLD_CITIES,
    };
    use crate::planner::CivilDate;

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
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

    fn daily(id: u64, hour: u32, minute: u32) -> Alarm {
        let mut a = Alarm::new(id, "wake", hour, minute);
        a.days = [true; 7];
        a
    }

    // ---- agent facade ----

    #[test]
    fn proof18_try_new_refuses_duplicates_and_offset() {
        let perms = AgentPermissions::default();
        assert!(AgentApi::try_new(vec![daily(7, 7, 0), daily(7, 8, 0)], vec![], 0, perms).is_err());
        assert!(AgentApi::try_new(
            vec![daily(7, 7, 0)],
            vec![CountdownTimer::new(7, "T", 60_000)],
            0,
            perms
        )
        .is_err());
        assert!(AgentApi::try_new(vec![], vec![], 100_000, perms).is_err());
        assert!(AgentApi::try_new(vec![], vec![], -721, perms).is_err());
        assert!(AgentApi::try_new(vec![daily(7, 7, 0)], vec![], -300, perms).is_ok());
    }

    #[test]
    fn proof18_try_new_refuses_invalid_and_over_cap() {
        let perms = AgentPermissions::default();
        let many: Vec<Alarm> = (1..=201u64).map(|id| daily(id, 7, 0)).collect();
        assert!(AgentApi::try_new(many, vec![], 0, perms).is_err());
        assert!(AgentApi::try_new(vec![daily(0, 7, 0)], vec![], 0, perms).is_err());
        assert!(AgentApi::try_new(vec![daily(u64::MAX, 7, 0)], vec![], 0, perms).is_err());
        assert!(AgentApi::try_new(vec![daily(1, 25, 99)], vec![], 0, perms).is_err());
        assert!(
            AgentApi::try_new(vec![], vec![CountdownTimer::new(1, "T", -5_000)], 0, perms).is_err()
        );
        let mut snoozed = daily(1, 7, 0);
        snoozed.snooze_until_unix = Some(i64::MAX);
        assert!(AgentApi::try_new(vec![snoozed], vec![], 0, perms).is_err());
    }

    #[test]
    fn proof18_forged_offset_more_reads_refused() {
        let mut a = control_api();
        a.alarms.push(daily(1, 7, 30));
        a.offset_min = 100_000;
        let now = 1_700_000_000;
        assert!(a.alarm_collisions(now, 86_400, 0).is_err());
        assert!(a.focus_goal(now, 4).is_err());
        assert!(a
            .quiet_check(now, 22 * 60, 7 * 60, 0x7f, true, false)
            .is_err());
        assert!(a.skip_focus(true, now).is_err());
    }

    #[test]
    fn proof18_duplicate_id_verbs_refuse() {
        let mut a = control_api();
        a.alarms.push(daily(7, 7, 0));
        a.alarms.push(daily(7, 8, 0));
        assert!(a.delete_alarm(7, true, 1_700_000_000).is_err());
        assert_eq!(a.alarms.len(), 2);
        let mut b = control_api();
        b.timers.push(CountdownTimer::new(7, "a", 60_000));
        b.timers.push(CountdownTimer::new(7, "b", 60_000));
        assert!(b.delete_timer(7, true, 1_700_000_000).is_err());
        assert_eq!(b.timers.len(), 2);
        // Cross-type duplicate: alarm verb must not act while
        // a timer shares the id.
        let mut c = control_api();
        c.alarms.push(daily(7, 7, 0));
        c.timers.push(CountdownTimer::new(7, "t", 60_000));
        assert!(c.delete_alarm(7, true, 1_700_000_000).is_err());
        assert_eq!(c.alarms.len(), 1);
    }

    #[test]
    fn proof18_alloc_id_dense_host_pushed_not_quadratic() {
        let mut a = control_api();
        for id in 1..=50_000u64 {
            a.timers.push(CountdownTimer::new(id, "T", 60_000));
        }
        let start = std::time::Instant::now();
        let id = a
            .add_alarm("wake", 7, 30, [true; 7], true, 1_700_000_000)
            .unwrap();
        assert_eq!(id, 50_001);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "alloc took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn proof18_next_timer_skips_overdue_and_invalid() {
        let mut a = control_api();
        let now = 1_700_000_000i64;
        let mut overdue = CountdownTimer::new(1, "old", 60_000);
        overdue.start(1_000);
        a.timers.push(overdue);
        // Proof 21: a forged timer refuses the read
        // outright instead of being skipped under an Ok
        // that reads as "nothing running".
        let mut invalid = CountdownTimer::new(2, "bad", -5_000);
        invalid.state = TimerState::Running;
        a.timers.push(invalid);
        assert!(a.next_timer(now).is_err());
        a.timers.pop();
        assert_eq!(a.next_timer(now).unwrap(), None);
        let mut live = CountdownTimer::new(3, "live", 60_000);
        live.start(now * 1000);
        a.timers.push(live);
        assert_eq!(a.next_timer(now).unwrap(), Some((3, now + 60)));
    }

    #[test]
    fn proof18_agent_ics_over_cap_refused_not_partial() {
        let mut a = control_api();
        for id in 1..=513u64 {
            a.alarms.push(daily(id, 7, 30));
        }
        assert!(a.alarms_ics(1_700_000_000).is_err());
        assert!(a.alarms_ics_tz("London", 1_700_000_000).is_err());
    }

    #[test]
    fn proof18_ics_label_bidi_stripped() {
        let mut alarm = daily(1, 7, 30);
        alarm.label = "wake\u{202e}evil".into();
        let ics = crate::model::alarms_ics(&[alarm], 1_700_000_000, 0);
        assert!(!ics.contains('\u{202e}'), "{ics}");
        assert!(ics.contains("wakeevil"), "{ics}");
    }

    #[test]
    fn proof18_forged_state_verbs_refuse() {
        let now = 1_700_000_000;
        // update_alarm must not preserve an unpersistable snooze.
        let mut a = control_api();
        let mut alarm = daily(1, 7, 30);
        alarm.snooze_until_unix = Some(i64::MAX);
        a.alarms.push(alarm);
        assert!(a
            .update_alarm(1, "wake", 8, 0, [true; 7], true, now)
            .is_err());
        // set_timer_cycles on an invalid-duration timer.
        let mut b = control_api();
        b.timers.push(CountdownTimer::new(1, "bad", -5_000));
        assert!(b.set_timer_cycles(1, 4, true, now).is_err());
        // start_stopwatch over the persistable accumulated cap.
        let mut c = control_api();
        c.stopwatch =
            crate::model::Stopwatch::restore(crate::persist::MAX_STOPWATCH_MS + 1, None, vec![]);
        assert!(c.start_stopwatch(true, now).is_err());
        assert!(!c.stopwatch.is_running());
    }

    // ---- model ----

    #[test]
    fn proof18_pause_forged_running_no_end_no_credit() {
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.state = TimerState::Running;
        t.pause(0);
        assert_eq!(t.state, TimerState::Running);
        t.start(0);
        assert!(!t.poll(0));
        assert_eq!(t.cycles_done, 0);
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.state = TimerState::Running;
        f.pause(0);
        assert_eq!(f.state, TimerState::Running);
        assert_eq!(f.poll(0), None);
        assert_eq!(f.focused_ms_total, 0);
    }

    #[test]
    fn proof18_snooze_over_cap_refused_not_clamped() {
        let now = 1_700_000_000;
        let mut a = daily(1, 7, 30);
        a.snooze(now, 100_000);
        assert_eq!(a.snooze_until_unix, None);
        a.snooze(crate::persist::MAX_UNIX_SECS - 60, 5);
        assert_eq!(a.snooze_until_unix, None);
        a.snooze(now, 10_080);
        assert_eq!(a.snooze_until_unix, Some(now + 10_080 * 60));
    }

    #[test]
    fn proof18_snooze_policy_forged_refused() {
        let forged = SnoozePolicy {
            base_minutes: 10_000,
            max_snoozes: 3,
            full_length_snoozes: 1,
        };
        assert_eq!(forged.next_minutes(0), None);
        let zero = SnoozePolicy {
            base_minutes: 5,
            max_snoozes: 0,
            full_length_snoozes: 1,
        };
        assert_eq!(zero.next_minutes(0), None);
        assert_eq!(zero.remaining_snoozes(0), 0);
        let mut alarm = daily(1, 7, 30);
        assert_eq!(forged.apply(&mut alarm, 1_700_000_000, 0), None);
        assert_eq!(alarm.snooze_until_unix, None);
    }

    #[test]
    fn proof18_configure_at_running_shrink_keeps_elapsed_credit() {
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.start(0);
        // 24 of 25 minutes elapsed; shrink to 1 minute: the
        // phase ends now and credits the 24 elapsed minutes.
        f.configure_at(24 * 60_000, 1, 5, 15, 4);
        assert_eq!(f.poll(24 * 60_000), Some(FocusPhase::Focus));
        assert_eq!(f.focused_ms_total, 24 * 60_000);
        // Early shrink: 0 elapsed, 1-minute phase, 1 credit.
        let mut g = FocusSession::new(25, 5, 15, 4);
        g.start(0);
        g.configure_at(0, 1, 5, 15, 4);
        assert_eq!(g.poll(60_000), Some(FocusPhase::Focus));
        assert_eq!(g.focused_ms_total, 60_000);
    }

    #[test]
    fn proof18_configure_timeless_running_shrink_and_cycle_rewrite_refused() {
        // Timeless configure cannot split elapsed/remaining,
        // so shrinking the running phase is refused (the
        // phase keeps its length) instead of erasing credit.
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.start(0);
        f.configure(1, 5, 15, 4);
        assert_eq!(f.focus_minutes, 25);
        assert_eq!(f.poll(25 * 60_000), Some(FocusPhase::Focus));
        assert_eq!(f.focused_ms_total, 25 * 60_000);
        // Shrinking the set below completed_in_set must not
        // rewrite history.
        let mut g = FocusSession::new(25, 5, 15, 4);
        g.completed_in_set = 3;
        g.configure(25, 5, 15, 2);
        assert_eq!(g.completed_in_set, 3);
        assert_eq!(g.cycles_before_long, 4);
    }

    #[test]
    fn proof18_alarm_collisions_snoozed_beyond_horizon_not_scanned() {
        // 400k alarms snoozed past the window must not each
        // generate a full trigger stream before filtering.
        let now = 1_700_000_000i64;
        let mut alarms: Vec<Alarm> = (1..=400_000u64)
            .map(|id| {
                let mut a = daily(id, 7, 30);
                a.snooze_until_unix = Some(now + 30 * 86_400);
                a
            })
            .collect();
        alarms.push(daily(300_001, 8, 0));
        alarms.push(daily(300_002, 8, 0));
        let start = std::time::Instant::now();
        let out = crate::model::alarm_collisions(&alarms, now, 0, 7 * 86_400, 0);
        assert!(
            out.iter()
                .any(|c| c.first_id == 300_001 && c.second_id == 300_002),
            "collision hidden"
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "collisions took {:?}",
            start.elapsed()
        );
    }

    // ---- persist ----

    #[test]
    fn proof18_validate_store_focus_credit_not_poisoning() {
        let mut f = FocusSession::new(240, 5, 15, 4);
        f.restore_state(TimerState::Paused, 300_000, None, 0);
        f.phase = FocusPhase::ShortBreak;
        let store = crate::persist::Store {
            focus: Some(f),
            ..Default::default()
        };
        let now_ms = 1_768_478_400_000i64;
        // Either the save refuses up front, or what it writes
        // reloads: never an unloadable primary+backup.
        assert!(crate::persist::checked_serialize_store_full(&store, now_ms).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-clock-proof18-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.txt");
        assert!(crate::persist::save_store_full(&store, now_ms, &path).is_err());
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn proof18_deserialize_alarms_at_snooze_cap() {
        let now = 1_700_000_000i64;
        let text = "crabby-clock-alarms 1\nalarm 1 07:30 1111111 1 Wake\nsnooze 1 253402300799\n";
        assert!(crate::persist::deserialize_alarms_at(text, now).is_err());
        let ok = format!(
            "crabby-clock-alarms 1\nalarm 1 07:30 1111111 1 Wake\nsnooze 1 {}\n",
            now + 600
        );
        assert!(crate::persist::deserialize_alarms_at(&ok, now).is_ok());
        // Disabled alarm with a pending snooze is impossible state.
        let disabled = format!(
            "crabby-clock-alarms 1\nalarm 1 07:30 1111111 0 Wake\nsnooze 1 {}\n",
            now + 600
        );
        assert!(crate::persist::deserialize_alarms_at(&disabled, now).is_err());
    }

    #[test]
    fn proof18_checked_serialize_alarms_refuses_invalid() {
        assert!(crate::persist::checked_serialize_alarms(&[daily(0, 7, 30)]).is_err());
        assert!(crate::persist::checked_serialize_alarms(&[daily(1, 25, 99)]).is_err());
        assert!(
            crate::persist::checked_serialize_alarms(&[daily(1, 7, 30), daily(1, 8, 0)]).is_err()
        );
        let ok = crate::persist::checked_serialize_alarms(&[daily(1, 7, 30)]).unwrap();
        assert_eq!(crate::persist::deserialize_alarms(&ok).unwrap().len(), 1);
    }

    #[test]
    fn proof18_save_alarms_oversized_refused_before_write() {
        let alarms: Vec<Alarm> = (1..=4096u64)
            .map(|id| {
                let mut a = Alarm::new(id, "😀".repeat(1024), 7, 30);
                a.days = [true; 7];
                a
            })
            .collect();
        let dir =
            std::env::temp_dir().join(format!("crabby-clock-proof18-big-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("alarms.txt");
        assert!(crate::persist::save_alarms(&alarms, &path).is_err());
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn proof18_store_running_stopwatch_over_cap_refused() {
        let now_ms = 1_768_478_400_000i64;
        let text = crate::persist::serialize_store_full(&Default::default(), now_ms);
        let text = format!("{text}stopwatch 0 0\n");
        assert!(crate::persist::deserialize_store(&text, now_ms).is_err());
    }

    #[test]
    fn proof18_store_future_seen_refused() {
        let now_ms = 1_768_478_400_000i64;
        let text = crate::persist::serialize_store_full(&Default::default(), now_ms);
        // Replace the writer's seen stamp with year 9999.
        let mut lines: Vec<String> = text
            .lines()
            .map(|l| {
                if l.starts_with("seen ") {
                    "seen 253402300799".to_string()
                } else {
                    l.to_string()
                }
            })
            .collect();
        lines.push(String::new());
        let text = lines.join("\n");
        assert!(crate::persist::deserialize_store(&text, now_ms).is_err());
    }

    #[test]
    fn proof18_family_header_missing_version_not_overwritten() {
        let dir =
            std::env::temp_dir().join(format!("crabby-clock-proof18-hdr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.txt");
        std::fs::write(&path, "crabby-clock-store next\njunk\n").unwrap();
        let now_ms = 1_768_478_400_000i64;
        let backup = crate::persist::serialize_store_full(&Default::default(), now_ms);
        std::fs::write(crate::persist::backup_path(&path), backup).unwrap();
        assert!(crate::persist::load_store(&path, now_ms).is_err());
        assert!(crate::persist::save_store_full(&Default::default(), now_ms, &path).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "crabby-clock-store next\njunk\n"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn proof18_store_finished_focus_and_low_credit_refused() {
        let now_ms = 1_768_478_400_000i64;
        let base = crate::persist::serialize_store_full(&Default::default(), now_ms);
        let finished = format!("{base}focus 25 5 15 4 focus 0 0 0 finished 0 -1 0 0 0\n");
        assert!(crate::persist::deserialize_store(&finished, now_ms).is_err());
        // Running 25-min phase, 60s remaining, credit 2 min:
        // below the phase length no model path produces.
        let low = format!(
            "{base}focus 25 5 15 4 focus 0 0 0 running 60000 {} 0 0 0 120000\n",
            now_ms + 60_000
        );
        assert!(crate::persist::deserialize_store(&low, now_ms).is_err());
    }

    // ---- strings / solar ----

    #[test]
    fn proof18_locale_system_env_english_and_unknown_lc_all() {
        use crate::strings::Locale;
        // English in LANGUAGE is a supported entry and wins
        // in order.
        assert_eq!(
            Locale::from_system_env(None, Some("de_DE"), Some("en_US:fr_FR"), None),
            Locale::En
        );
        // Unknown LC_ALL decides alone: unsupported -> En,
        // no fall-through to LANGUAGE/LANG.
        assert_eq!(
            Locale::from_system_env(Some("it_IT"), None, Some("fr_FR"), Some("de_DE")),
            Locale::En
        );
        // Effective category is LC_MESSAGES=it_IT (not C), so
        // LANGUAGE applies despite LANG=C.
        assert_eq!(
            Locale::from_system_env(None, Some("it_IT"), Some("fr_FR"), Some("C")),
            Locale::Fr
        );
    }

    #[test]
    fn proof18_solar_equal_rise_set_and_out_of_day() {
        use crate::solar::SunTimes;
        let equal = SunTimes::RiseSet {
            sunrise_min: 360.0,
            sunset_min: 360.0,
        };
        assert_eq!(equal.day_length_min(), None);
        let day = SunTimes::RiseSet {
            sunrise_min: 360.0,
            sunset_min: 1080.0,
        };
        assert!(!day.is_daylight(720.0 + 1440.0));
        assert!(!day.is_daylight(-720.0));
        assert!(day.is_daylight(720.0));
    }

    // ---- planner / analytics / dst ----

    #[test]
    fn proof18_timeline_negative_duration_no_finish() {
        let t = CountdownTimer::new(1, "neg", -5_000);
        assert!(crate::planner::timer_finish_timeline(&[t], 1000, 0).is_empty());
    }

    #[test]
    fn proof18_timeline_overdue_repeating_and_idle_done() {
        let mut t = CountdownTimer::new(1, "rep", 10_000);
        t.set_cycles_total(3);
        t.start(0);
        let out = crate::planner::timer_finish_timeline(&[t], 25_000, 60_000);
        let finishes: Vec<(u32, i64)> = out.iter().map(|f| (f.cycle, f.finish_ms)).collect();
        assert_eq!(finishes, vec![(3, 30_000)]);
        let mut idle = CountdownTimer::new(2, "idle", 10_000);
        idle.set_cycles_total(3);
        idle.cycles_done = 2;
        assert!(crate::planner::timer_finish_timeline(&[idle], 0, 60_000).is_empty());
    }

    #[test]
    fn proof18_forged_catalogue_city_identity_refused() {
        let forged = WorldCity {
            name: "London",
            country: "Forged",
            offset_min: 780,
            lat_deg: 51.5,
            lon_deg: 0.0,
            aliases: "",
        };
        let jul_2026 = 1_783_000_000;
        assert_eq!(
            crate::dst::effective_offset_checked(&forged, jul_2026),
            None
        );
        assert_eq!(crate::planner::daylight_year(&forged, 2026), None);
        let participant = crate::analytics::Participant::standard(&forged);
        assert!(crate::analytics::plan_meetings(&[participant], jul_2026, 1, 60, 60, 10).is_err());
        // The real catalogue city still answers.
        assert!(crate::dst::effective_offset_checked(city("London"), jul_2026).is_some());
    }

    #[test]
    fn proof18_fixed_city_pre_2010_analytics_refused() {
        // Buenos Aires observed DST (-02) in Jan 2008; the
        // fixed -03 catalogue claim does not hold then.
        assert_eq!(
            crate::planner::daylight_year(city("Buenos Aires"), 2008),
            None
        );
        assert!(crate::planner::daylight_year(city("Buenos Aires"), 2026).is_some());
    }

    #[test]
    fn proof18_sleep_planners_generated_instant_range() {
        assert!(crate::planner::bedtimes_for_wake(-62_167_219_200, 90, 0, 1).is_err());
        assert!(crate::planner::wake_times_for_bedtime(253_402_300_799, 90, 0, 1).is_err());
        assert!(crate::planner::bedtimes_for_wake(1_700_000_000, 90, 15, 6).is_ok());
    }

    #[test]
    fn proof18_fairest_and_pain_forged_slot_refused() {
        use crate::analytics::{fairest_slot, pain_totals, MeetingSlot, ParticipantLocal};
        let forged = MeetingSlot {
            start_unix: 200,
            end_unix: 100,
            score: 0,
            total_pain: 0,
            max_pain: 0,
            locals: vec![ParticipantLocal {
                city_name: "London",
                weekday: 99,
                start_min: 9999,
                end_min: 0,
                is_dst: false,
                pain: 0,
            }],
        };
        assert!(fairest_slot(&[forged.clone()], &[0]).is_none());
        assert_eq!(pain_totals(&[forged]), Vec::<u32>::new());
    }

    #[test]
    fn proof18_breakdown_between_checked() {
        let bad = CivilDate {
            year: 2026,
            month: 13,
            day: 40,
        };
        assert_eq!(crate::analytics::breakdown_between_checked(bad, bad), None);
        let a = CivilDate::new(2026, 1, 1).unwrap();
        let b = CivilDate::new(2027, 2, 3).unwrap();
        let checked = crate::analytics::breakdown_between_checked(a, b).unwrap();
        assert_eq!(checked, crate::analytics::breakdown_between(a, b));
    }

    #[test]
    fn proof18_plan_meetings_horizon_beyond_range_refused() {
        let mut p = crate::analytics::Participant::standard(city("Tokyo"));
        p.work_start_min = 0;
        p.work_end_min = 1440;
        p.work_days = [true; 7];
        let from = 253_402_300_799 - 3600;
        assert!(crate::analytics::plan_meetings(&[p], from, 31, 60, 60, 10).is_err());
    }

    // ---- leap modules ----

    #[test]
    fn proof18_leap21_hubble_tiny_h0_not_infinite() {
        assert_eq!(crate::leap21::hubble_time_gyr21(f64::MIN_POSITIVE), None);
        assert_eq!(
            crate::leap21::hubble_distance_mpc21(f64::MIN_POSITIVE),
            None
        );
        assert_eq!(
            crate::leap21::critical_density_kg_m3_21(f64::MIN_POSITIVE),
            None
        );
        assert!(crate::leap21::hubble_time_gyr21(67.4).is_some());
    }

    #[test]
    fn proof18_leap22_coulomb_sequential_saturation() {
        // Charge 2 Ah into a 1 Ah battery (saturates full),
        // then discharge 1 Ah: empty, not full.
        let soc =
            crate::leap22::coulomb_count_soc22(0.0, 1.0, &[(3600.0, 2.0), (3600.0, -1.0)]).unwrap();
        assert!(soc.abs() < 1e-9, "soc {soc}");
    }

    #[test]
    fn proof18_leap23_survival_curve_must_be_monotone() {
        assert_eq!(
            crate::leap23::life_expectancy_from_survival23(&[0.0, 1.0], 10.0),
            None
        );
        assert_eq!(
            crate::leap23::life_expectancy_from_survival23(&[1.0, 0.0, 1.0], 10.0),
            None
        );
        assert!(crate::leap23::life_expectancy_from_survival23(&[1.0, 0.5, 0.0], 10.0).is_some());
    }
}
