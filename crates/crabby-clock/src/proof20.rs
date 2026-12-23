//! Proof/depth round 20: hostile and false-ready corpus
//! beyond rounds 1-19, including proof19's recorded
//! candidates (serialize_store_full remaining lossy
//! fields, configure_focus forged totals gate,
//! deserialize whitespace/order canonicalisation, agent
//! lap_analytics cap) plus the remaining under-gated
//! agent verbs (extend_timer / set_timer_cycles /
//! snooze_alarm forged-state gates).
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::model::{Alarm, CountdownTimer, FocusSession, Lap, Stopwatch, TimerState};
    use crate::persist::{
        deserialize_alarms, deserialize_store, serialize_alarms, serialize_store_full, Store,
        MAX_ALARMS, MAX_FOCUSED_MS, MAX_LABEL_CHARS, MAX_STOPWATCH_MS, MAX_TIMERS,
        MAX_TIMER_DURATION_MS, MAX_UNIX_MS,
    };

    const NOW: i64 = 1_700_000_000;
    const NOW_MS: i64 = NOW * 1000;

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

    fn store_text(extra: &str) -> String {
        format!(
            "crabby-clock-store 5\nseen {NOW}\n\
             prefs hour12=1 sort=0 custom=5 locale=- seconds=1 selected=\n{extra}"
        )
    }

    // ---- serialize_* infallible sanitisers must emit
    // ---- loader-acceptable text (proof19 candidate) ----

    #[test]
    fn proof20_serialize_alarms_sanitises_forged_alarms() {
        // Bad/duplicate ids, an impossible time, blank and
        // over-cap labels and impossible snoozes all
        // serialised unloadably: the "lossy sanitiser"
        // documented on the checked form was not lossy
        // enough to load.
        let mut bad_time = daily(2, 100, 100);
        bad_time.label = String::new();
        let mut long_label = daily(3, 7, 0);
        long_label.label = "x".repeat(MAX_LABEL_CHARS + 500);
        let mut disabled_snoozed = daily(4, 7, 0);
        disabled_snoozed.enabled = false;
        disabled_snoozed.snooze_until_unix = Some(NOW + 600);
        let mut snooze_zero = daily(5, 7, 0);
        snooze_zero.snooze_until_unix = Some(0);
        let alarms = vec![
            daily(0, 7, 0),
            daily(1, 7, 30),
            daily(1, 8, 30),
            bad_time,
            long_label,
            disabled_snoozed,
            snooze_zero,
            daily(u64::MAX, 7, 0),
        ];
        let text = serialize_alarms(&alarms);
        let back = deserialize_alarms(&text).expect("sanitised alarms must load");
        // Invalid/duplicate ids are dropped, the rest kept.
        assert_eq!(back.len(), 5, "{text}");
        assert!(back.iter().all(|a| a.hour <= 23 && a.minute <= 59));
        assert!(back.iter().all(|a| !a.label.is_empty()));
        assert!(back
            .iter()
            .all(|a| a.label.chars().count() <= MAX_LABEL_CHARS));
        assert!(back.iter().all(|a| a.snooze_until_unix.is_none()));
    }

    #[test]
    fn proof20_serialize_alarms_caps_count() {
        let alarms: Vec<Alarm> = (1..=MAX_ALARMS as u64 + 10)
            .map(|id| daily(id, 7, 0))
            .collect();
        let back = deserialize_alarms(&serialize_alarms(&alarms))
            .expect("over-cap alarm list must sanitise to a loadable text");
        assert_eq!(back.len(), MAX_ALARMS);
    }

    #[test]
    fn proof20_serialize_store_sanitises_forged_timers() {
        // Duration out of range, live timer with no cycles
        // left (the proof19 cycles clamp minted exactly
        // that), blank/over-cap labels, running with no
        // end, paused remaining beyond duration, idle and
        // finished timers carrying an end, duplicate and
        // alarm-colliding ids.
        let mut zero_duration = CountdownTimer::new(10, "zero", 0);
        zero_duration.label = String::new();
        let mut huge_duration = CountdownTimer::new(11, "huge", MAX_TIMER_DURATION_MS + 1);
        huge_duration.label = "y".repeat(MAX_LABEL_CHARS + 10);
        let mut no_cycles_left = CountdownTimer::new(12, "done", 60_000);
        no_cycles_left.cycles_total = 2;
        no_cycles_left.cycles_done = 2;
        let mut running_no_end = CountdownTimer::new(13, "run", 60_000);
        running_no_end.state = TimerState::Running;
        let mut paused_over = CountdownTimer::restore(
            14,
            "paused",
            60_000,
            TimerState::Paused,
            60_000,
            None,
            NOW_MS,
        );
        paused_over.duration_ms = 1_000;
        let mut idle_with_end = CountdownTimer::new(15, "idle", 60_000);
        idle_with_end.start(NOW_MS);
        idle_with_end.state = TimerState::Idle;
        let mut finished_with_end = CountdownTimer::new(16, "fin", 60_000);
        finished_with_end.start(NOW_MS);
        finished_with_end.state = TimerState::Finished;
        finished_with_end.cycles_done = 5;
        let store = Store {
            alarms: vec![daily(1, 7, 0)],
            timers: vec![
                CountdownTimer::new(1, "collide", 60_000),
                CountdownTimer::new(0, "zero id", 60_000),
                zero_duration,
                huge_duration,
                no_cycles_left,
                running_no_end,
                paused_over,
                idle_with_end,
                finished_with_end,
                CountdownTimer::new(12, "dup", 60_000),
                CountdownTimer::new(u64::MAX, "max id", 60_000),
            ],
            ..Store::default()
        };
        let text = serialize_store_full(&store, NOW_MS);
        let back = deserialize_store(&text, NOW_MS).expect("sanitised store must load");
        assert_eq!(back.timers.len(), 7, "{text}");
        for t in &back.timers {
            assert!((1..=MAX_TIMER_DURATION_MS).contains(&t.duration_ms));
            assert!(!t.label.is_empty());
            assert!(t.label.chars().count() <= MAX_LABEL_CHARS);
            assert!(t.cycles_done <= t.cycles_total);
            if t.state != TimerState::Finished {
                assert!(t.cycles_done < t.cycles_total);
            }
        }
    }

    #[test]
    fn proof20_serialize_store_caps_timer_count() {
        let store = Store {
            timers: (1..=MAX_TIMERS as u64 + 10)
                .map(|id| CountdownTimer::new(id, "t", 60_000))
                .collect(),
            ..Store::default()
        };
        let back = deserialize_store(&serialize_store_full(&store, NOW_MS), NOW_MS)
            .expect("over-cap timer list must sanitise to a loadable text");
        assert_eq!(back.timers.len(), MAX_TIMERS);
    }

    #[test]
    fn proof20_serialize_store_sanitises_forged_focus() {
        // Config minutes/cycles out of range, completed_in_set
        // past the set size, lifetime/daily totals negative,
        // over the lifetime cap and past the per-session
        // cap, today past lifetime, an absurd day stamp and
        // a Finished phase (which the loader refuses).
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.focus_minutes = 10_000;
        f.short_break_minutes = 0;
        f.long_break_minutes = -5;
        f.cycles_before_long = 99;
        f.completed_in_set = 99;
        f.completed_total = 2;
        f.completed_today = 5;
        f.focused_ms_total = MAX_FOCUSED_MS + 1;
        f.focused_ms_today = -1;
        f.today_stamp = i64::MAX;
        f.state = TimerState::Finished;
        let store = Store {
            focus: Some(f),
            ..Store::default()
        };
        let text = serialize_store_full(&store, NOW_MS);
        let back = deserialize_store(&text, NOW_MS).expect("sanitised focus must load");
        let f = back.focus.expect("focus kept");
        assert!((1..=240).contains(&f.focus_minutes));
        assert!((1..=120).contains(&f.short_break_minutes));
        assert!((1..=180).contains(&f.long_break_minutes));
        assert!((1..=12).contains(&f.cycles_before_long));
        assert!(f.completed_in_set < f.cycles_before_long);
        assert!(f.completed_today <= f.completed_total);
        assert!(f.focused_ms_today <= f.focused_ms_total);
        assert!(f.focused_ms_total <= MAX_FOCUSED_MS);
        assert_ne!(f.state, TimerState::Finished);
    }

    #[test]
    fn proof20_serialize_store_sanitises_focus_run_state() {
        // Running with no end instant.
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.state = TimerState::Running;
        let store = Store {
            focus: Some(f),
            ..Store::default()
        };
        let text = serialize_store_full(&store, NOW_MS);
        deserialize_store(&text, NOW_MS).expect("running-no-end focus must sanitise");

        // Paused remaining beyond the (shrunk) phase, with
        // a phase credit past the phase-type cap.
        let mut f = FocusSession::new(240, 5, 15, 4);
        f.start(NOW_MS);
        f.pause(NOW_MS);
        f.focus_minutes = 1;
        let store = Store {
            focus: Some(f),
            ..Store::default()
        };
        let text = serialize_store_full(&store, NOW_MS);
        deserialize_store(&text, NOW_MS).expect("paused-over focus must sanitise");
    }

    #[test]
    fn proof20_serialize_store_sanitises_stopwatch_pins_selected_seen() {
        // Stopwatch banked past the cap carrying an
        // inconsistent lap; pins duplicate/empty/over-cap
        // and past the pin cap; a selected city past the
        // city cap containing the field separator; a
        // last-seen watermark past the representable range.
        let mut store = Store {
            stopwatch: Some(Stopwatch::restore(
                MAX_STOPWATCH_MS + 1,
                None,
                vec![Lap {
                    index: 1,
                    lap_ms: 1_000,
                    total_ms: 2_000,
                }],
            )),
            last_seen_unix: i64::MAX,
            ..Store::default()
        };
        store.pinned_cities = (0..300).map(|i| format!("City{i}")).collect();
        store.pinned_cities.push("City0".into());
        store.pinned_cities.push(String::new());
        store.pinned_cities.push("z".repeat(1_000));
        store.prefs.selected_city = Some(format!("{} selected=Elsewhere", "q".repeat(500)));
        let text = serialize_store_full(&store, NOW_MS);
        let back = deserialize_store(&text, NOW_MS).expect("sanitised store must load");
        assert!(back.pinned_cities.len() <= 256);
        assert!(back
            .prefs
            .selected_city
            .is_none_or(|c| c.chars().count() <= 256));
        let sw = back.stopwatch.expect("stopwatch kept");
        assert!(sw.accumulated_ms() <= MAX_STOPWATCH_MS);
        assert!(sw.laps.is_empty(), "inconsistent lap dropped");
    }

    #[test]
    fn proof20_serialize_store_sanitises_stopwatch_start_and_lap_over_elapsed() {
        // A start far in the future and a lap total beyond
        // the elapsed time both serialised unloadably.
        let store = Store {
            stopwatch: Some(Stopwatch::restore(
                0,
                Some(NOW_MS + 10 * 86_400_000),
                vec![Lap {
                    index: 1,
                    lap_ms: 60_000,
                    total_ms: 60_000,
                }],
            )),
            ..Store::default()
        };
        let text = serialize_store_full(&store, NOW_MS);
        deserialize_store(&text, NOW_MS).expect("future-start stopwatch must sanitise");

        let store = Store {
            stopwatch: Some(Stopwatch::restore(
                0,
                None,
                vec![Lap {
                    index: 1,
                    lap_ms: 60_000,
                    total_ms: 60_000,
                }],
            )),
            ..Store::default()
        };
        let text = serialize_store_full(&store, NOW_MS);
        let back = deserialize_store(&text, NOW_MS).expect("lap-over-elapsed must sanitise");
        assert!(back.stopwatch.expect("kept").laps.is_empty());
    }

    #[test]
    fn proof20_serialize_store_sanitises_extreme_now() {
        // A save instant past the representable range (or
        // before the epoch) minted a seen stamp the loader
        // refuses at any load instant.
        let store = Store::default();
        let text = serialize_store_full(&store, i64::MAX);
        deserialize_store(&text, MAX_UNIX_MS).expect("seen stamp clamped to range");
        let text = serialize_store_full(&store, i64::MIN);
        deserialize_store(&text, NOW_MS).expect("seen stamp clamped to range");
    }

    // ---- deserialize canonical form (proof19 candidate) ----

    #[test]
    fn proof20_deserialize_refuses_blank_lines_and_crlf() {
        let valid = store_text("alarm 1 07:30 1111111 1 wake\n");
        assert!(deserialize_store(&valid, NOW_MS).is_ok());
        // Blank lines anywhere (the writer emits none).
        assert!(deserialize_store(&format!("\n{valid}"), NOW_MS).is_err());
        assert!(deserialize_store(&valid.replace("seen", "\nseen"), NOW_MS).is_err());
        assert!(deserialize_store(&format!("{valid}\n"), NOW_MS).is_err());
        assert!(deserialize_store(&format!("{valid}  \n"), NOW_MS).is_err());
        // CRLF / CR line endings are not the writer's form.
        assert!(deserialize_store(&valid.replace('\n', "\r\n"), NOW_MS).is_err());
        // Same for the v1 alarms file.
        assert!(deserialize_alarms("crabby-clock-alarms 1\r\nalarm 1 07:30 1111111 1 wake\r\n")
            .is_err());
        assert!(deserialize_alarms("\ncrabby-clock-alarms 1\nalarm 1 07:30 1111111 1 wake\n")
            .is_err());
        assert!(deserialize_alarms("crabby-clock-alarms 1\n\nalarm 1 07:30 1111111 1 wake\n")
            .is_err());
    }

    #[test]
    fn proof20_deserialize_refuses_noncanonical_whitespace() {
        let valid = store_text("alarm 1 07:30 1111111 1 wake\n");
        // Leading/trailing space on a record.
        assert!(deserialize_store(&valid.replace("alarm", " alarm"), NOW_MS).is_err());
        assert!(deserialize_store(&valid.replace("wake\n", "wake \n"), NOW_MS).is_err());
        // Tab separators.
        assert!(deserialize_store(&valid.replace("seen ", "seen\t"), NOW_MS).is_err());
        assert!(deserialize_store(
            &store_text("focus\t25 5 15 4 focus 0 0 0 idle 1500000 -1 0 0 0\n"),
            NOW_MS
        )
        .is_err());
        // Doubled field separators (labels may still carry
        // internal double spaces; the separator may not).
        assert!(deserialize_store(&valid.replace("seen ", "seen  "), NOW_MS).is_err());
        assert!(deserialize_store(
            &store_text("alarm 1 07:30 1111111 1  wake\n"),
            NOW_MS
        )
        .is_err());
        assert!(deserialize_store(
            &store_text("timer 1 60000 idle 60000 -1 1 0  tea\n"),
            NOW_MS
        )
        .is_err());
        assert!(deserialize_store(&store_text("pin  Tokyo\n"), NOW_MS).is_err());
        assert!(deserialize_store(
            &store_text("snooze  1 1700000600\n"),
            NOW_MS
        )
        .is_err());
        assert!(deserialize_store(
            &valid.replace("hour12=1 sort", "hour12=1  sort"),
            NOW_MS
        )
        .is_err());
        // Internal double spaces inside a label stay legal.
        assert!(deserialize_store(
            &store_text("alarm 1 07:30 1111111 1 wake  up\n"),
            NOW_MS
        )
        .is_ok());
    }

    #[test]
    fn proof20_deserialize_v5_refuses_record_order_disagreement() {
        // The v5 writer emits seen, prefs, pins, alarms,
        // snoozes, timers, focus, stopwatch, laps. A
        // snooze before its alarm loaded because alarms
        // were pre-parsed out of order while the main loop
        // disagreed about record order.
        let snooze_first = store_text(&format!(
            "snooze 1 {}\nalarm 1 07:30 1111111 1 wake\n",
            NOW + 600
        ));
        assert!(deserialize_store(&snooze_first, NOW_MS).is_err());
        let timer_first = store_text(
            "timer 2 60000 idle 60000 -1 1 0 tea\nalarm 1 07:30 1111111 1 wake\n",
        );
        assert!(deserialize_store(&timer_first, NOW_MS).is_err());
        let pin_late = store_text("alarm 1 07:30 1111111 1 wake\npin Tokyo\n");
        assert!(deserialize_store(&pin_late, NOW_MS).is_err());
        let focus_late = store_text(
            "stopwatch 0 -1\nfocus 25 5 15 4 focus 0 0 0 idle 1500000 -1 0 0 0\n",
        );
        assert!(deserialize_store(&focus_late, NOW_MS).is_err());
        // Writer order still loads, snooze included.
        let ordered = store_text(&format!(
            "pin Tokyo\nalarm 1 07:30 1111111 1 wake\nsnooze 1 {}\n\
             timer 2 60000 idle 60000 -1 1 0 tea\n\
             focus 25 5 15 4 focus 0 0 0 idle 1500000 -1 0 0 0\n\
             stopwatch 60000 -1\nlap 60000 60000\n",
            NOW + 600
        ));
        let back = deserialize_store(&ordered, NOW_MS).expect("writer order loads");
        assert_eq!(back.alarms[0].snooze_until_unix, Some(NOW + 600));
        // Duplicate pins collapse in legacy stores; the v5
        // writer never emits them and validate refuses.
        assert!(deserialize_store(&store_text("pin Tokyo\npin Tokyo\n"), NOW_MS).is_err());
    }

    // ---- configure_focus forged totals/state gate ----

    #[test]
    fn proof20_configure_focus_refuses_forged_totals() {
        // Lifetime total past the persistable cap.
        let mut api = control_api();
        api.focus.completed_total = u32::MAX;
        api.focus.focused_ms_total = MAX_FOCUSED_MS + 1;
        assert!(api.configure_focus(25, 5, 15, 4, true, NOW).is_err());
        assert_eq!(api.focus.focus_minutes, 25);

        // Focused time past 240 minutes per completed
        // session (the loader's lifetime invariant).
        let mut api = control_api();
        api.focus.completed_total = 1;
        api.focus.focused_ms_total = 241 * 60_000;
        assert!(api.configure_focus(30, 5, 15, 4, true, NOW).is_err());
        assert_eq!(api.focus.focus_minutes, 25);

        // Daily analogue.
        let mut api = control_api();
        api.focus.completed_total = 10;
        api.focus.focused_ms_total = 10 * 25 * 60_000;
        api.focus.completed_today = 1;
        api.focus.focused_ms_today = 241 * 60_000;
        assert!(api.configure_focus(30, 5, 15, 4, true, NOW).is_err());

        // Absurd day stamp survives configure into a state
        // every save refuses.
        let mut api = control_api();
        api.focus.today_stamp = i64::MAX;
        assert!(api.configure_focus(30, 5, 15, 4, true, NOW).is_err());
        assert_eq!(api.focus.focus_minutes, 25);
    }

    #[test]
    fn proof20_configure_focus_refuses_forged_run_state() {
        // Paused remaining beyond the phase: the model
        // configure silently clamped it away under an ok
        // audit (same phase length, so the paused-length
        // refusal did not fire).
        let mut api = control_api();
        api.focus.start(NOW_MS);
        api.focus.pause(NOW_MS);
        api.focus.focus_minutes = 1;
        assert!(api.configure_focus(1, 5, 15, 4, true, NOW).is_err());
        assert_eq!(api.focus.remaining_ms(NOW_MS), 25 * 60_000);

        // Paused phase carrying an end instant.
        let mut api = control_api();
        api.focus.start(NOW_MS);
        api.focus.state = TimerState::Paused;
        assert!(api.configure_focus(25, 5, 15, 4, true, NOW).is_err());
        assert_eq!(api.focus.state, TimerState::Paused);
    }

    #[test]
    fn proof20_configure_focus_clears_forged_idle_end() {
        // Idle/Finished with an end instant: configure is
        // the remedy (it re-arms Idle), but the model left
        // the end in place, so the ok audit still left a
        // state every save refuses.
        let mut api = control_api();
        api.focus.start(NOW_MS);
        api.focus.state = TimerState::Idle;
        assert!(api.configure_focus(30, 5, 15, 4, true, NOW).is_ok());
        assert_eq!(api.focus.state, TimerState::Idle);
        assert_eq!(api.focus.ends_at_ms(), None);
        assert_eq!(api.focus.focus_minutes, 30);
    }

    // ---- remaining under-gated agent verbs ----

    #[test]
    fn proof20_extend_timer_refuses_forged_cycles_and_label() {
        // Forged cycles: extending audited success over a
        // timer every save refuses.
        for (total, done) in [(0, 0), (2, 5), (2, 2)] {
            let mut api = control_api();
            let mut t = CountdownTimer::new(1, "tea", 60_000);
            t.cycles_total = total;
            t.cycles_done = done;
            api.timers.push(t);
            assert!(
                api.extend_timer(1, 60_000, true, NOW).is_err(),
                "cycles {done}/{total}"
            );
            assert_eq!(api.timers[0].duration_ms, 60_000);
        }
        // Unpersistable label.
        let mut api = control_api();
        let mut t = CountdownTimer::new(1, "tea", 60_000);
        t.label = "  ".into();
        api.timers.push(t);
        assert!(api.extend_timer(1, 60_000, true, NOW).is_err());
        assert_eq!(api.timers[0].duration_ms, 60_000);
    }

    #[test]
    fn proof20_set_timer_cycles_refuses_forged_state() {
        // Duration past the persistable cap (only <= 0 was
        // checked), unpersistable label, running with no
        // end, paused remaining beyond duration, and a
        // non-running timer carrying an end.
        let mut api = control_api();
        api.timers
            .push(CountdownTimer::new(1, "tea", MAX_TIMER_DURATION_MS + 1));
        assert!(api.set_timer_cycles(1, 3, true, NOW).is_err());
        assert_eq!(api.timers[0].cycles_total, 1);

        let mut api = control_api();
        let mut t = CountdownTimer::new(1, "tea", 60_000);
        t.label = "tea\u{202e}evil".into();
        api.timers.push(t);
        assert!(api.set_timer_cycles(1, 3, true, NOW).is_err());

        let mut api = control_api();
        let mut t = CountdownTimer::new(1, "tea", 60_000);
        t.state = TimerState::Running;
        api.timers.push(t);
        assert!(api.set_timer_cycles(1, 3, true, NOW).is_err());

        let mut api = control_api();
        let mut t = CountdownTimer::restore(1, "tea", 60_000, TimerState::Paused, 60_000, None, 0);
        t.duration_ms = 1_000;
        api.timers.push(t);
        assert!(api.set_timer_cycles(1, 3, true, NOW).is_err());

        let mut api = control_api();
        let mut t = CountdownTimer::new(1, "tea", 60_000);
        t.start(NOW_MS);
        t.state = TimerState::Idle;
        api.timers.push(t);
        assert!(api.set_timer_cycles(1, 3, true, NOW).is_err());

        // Remedying a forged cycles_total itself stays
        // allowed: the new total is what gets validated.
        let mut api = control_api();
        let mut t = CountdownTimer::new(1, "tea", 60_000);
        t.cycles_total = 0;
        api.timers.push(t);
        assert!(api.set_timer_cycles(1, 3, true, NOW).is_ok());
        assert_eq!(api.timers[0].cycles_total, 3);
    }

    #[test]
    fn proof20_snooze_alarm_refuses_unpersistable_label() {
        // Snoozing audited success over an alarm whose
        // label no save accepts; clearing a snooze stays
        // the remedy and remains allowed.
        let mut api = control_api();
        let mut a = daily(1, 7, 30);
        a.label = "   ".into();
        a.snooze_until_unix = Some(NOW + 60);
        api.alarms.push(a);
        assert!(api.snooze_alarm(1, 10, true, NOW).is_err());
        assert_eq!(api.alarms[0].snooze_until_unix, Some(NOW + 60));
        assert!(api.snooze_alarm(1, 0, true, NOW).is_ok());
        assert_eq!(api.alarms[0].snooze_until_unix, None);
    }

    // ---- lap analytics zero-lap false-ready ----

    #[test]
    fn proof20_lap_analytics_refuses_zero_laps() {
        // A zero-ms lap is not a lap the stopwatch can
        // record (lap() refuses same-instant), yet the
        // analytics family read it as a fastest lap of 0.
        assert!(crate::leap10::lap_analytics(&[0, 60_000]).is_none());
        assert!(crate::leap10::lap_percentile(&[0, 60_000], 50.0).is_none());
        assert!(crate::leap10::lap_splits_ms(&[0, 60_000]).is_empty());
        assert!(crate::leap10::fastest_segment(&[0, 60_000], 1).is_none());
        assert!(crate::leap10::lap_analytics(&[60_000]).is_some());
    }
}
