//! Proof/depth round 21: hostile and false-ready corpus
//! beyond rounds 1-20, including proof20's recorded
//! candidates (serialize aggregate byte-budget dropping,
//! deserialize legacy-version record order, agent read
//! verbs over forged alarms/timers, leap forged-struct
//! sweep beyond the leap10 zero-lap fix).
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::leap10::{
        business_days_until, checkpoint_schedule, evaluate_roster, event_clashes, event_readiness,
        event_timeline, fraction_checkpoints, longest_event_gap, next_prayer, prayer_times_at,
        roster_fairness, roster_spans, rotation_direction, schedule_event_tasks, FatigueRules,
        OffsetEra, PlannedEvent, PrayerMethod, PrayerOptions, PrayerTimes, ScheduledTask,
        ShiftSpan, ZoneHistory,
    };
    use crate::leap7::RosterDay;
    use crate::model::{Alarm, CountdownTimer, FocusSession, Lap, Stopwatch, TimerState};
    use crate::persist::{
        checked_serialize_alarms, checked_serialize_store_full, deserialize_alarms,
        deserialize_store, serialize_alarms, serialize_store_full, Store, MAX_ALARMS,
        MAX_LABEL_CHARS, MAX_STORE_BYTES, MAX_TIMERS, MAX_TIMER_DURATION_MS,
    };
    use crate::planner::CivilDate;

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

    fn wide_label() -> String {
        // 1024 four-byte chars: legal per-record, but a full
        // cap of them overflows the aggregate byte budget.
        "\u{1F600}".repeat(MAX_LABEL_CHARS)
    }

    // ---- serialize_* aggregate byte budget (proof20
    // ---- candidate): the infallible sanitisers emitted
    // ---- text past the loader's byte cap, i.e. unloadable.

    #[test]
    fn proof21_serialize_alarms_drops_past_byte_budget() {
        let alarms: Vec<Alarm> = (1..=MAX_ALARMS as u64)
            .map(|id| {
                let mut a = daily(id, 7, 0);
                a.label = wide_label();
                a
            })
            .collect();
        let text = serialize_alarms(&alarms);
        assert!(
            text.len() as u64 <= MAX_STORE_BYTES,
            "serialised {} bytes over the loader cap",
            text.len()
        );
        let back = deserialize_alarms(&text).expect("budgeted alarms must load");
        assert!(!back.is_empty() && back.len() < MAX_ALARMS);
        assert_eq!(back[0].id, 1, "earliest alarms are kept");
        // The checked form still refuses the whole state
        // rather than silently dropping the tail.
        assert!(checked_serialize_alarms(&alarms).is_err());
    }

    #[test]
    fn proof21_serialize_alarms_budget_keeps_snooze_with_alarm() {
        let alarms: Vec<Alarm> = (1..=MAX_ALARMS as u64)
            .map(|id| {
                let mut a = daily(id, 7, 0);
                a.label = wide_label();
                a.snooze_until_unix = Some(NOW + 600);
                a
            })
            .collect();
        let text = serialize_alarms(&alarms);
        assert!(text.len() as u64 <= MAX_STORE_BYTES);
        let back = deserialize_alarms(&text).expect("budgeted alarms must load");
        assert!(!back.is_empty());
        assert!(
            back.iter().all(|a| a.snooze_until_unix == Some(NOW + 600)),
            "a kept alarm must not lose its snooze to the budget"
        );
    }

    #[test]
    fn proof21_serialize_store_drops_past_byte_budget_keeps_tail() {
        let mut store = Store {
            focus: Some(FocusSession::default()),
            stopwatch: Some(Stopwatch::restore(
                60_000,
                None,
                vec![Lap {
                    index: 1,
                    lap_ms: 60_000,
                    total_ms: 60_000,
                }],
            )),
            ..Store::default()
        };
        store.alarms = (1..=3000u64)
            .map(|id| {
                let mut a = daily(id, 7, 0);
                a.label = wide_label();
                a
            })
            .collect();
        store.timers = (3001..=6000u64)
            .map(|id| CountdownTimer::new(id, wide_label(), 60_000))
            .collect();
        let text = serialize_store_full(&store, NOW_MS);
        assert!(
            text.len() as u64 <= MAX_STORE_BYTES,
            "serialised {} bytes over the loader cap",
            text.len()
        );
        let back = deserialize_store(&text, NOW_MS).expect("budgeted store must load");
        assert!(!back.alarms.is_empty());
        assert!(
            back.focus.is_some() && back.stopwatch.is_some(),
            "the focus/stopwatch tail must survive the budget"
        );
        assert_eq!(back.stopwatch.unwrap().laps.len(), 1);
        // Checked form refuses instead of dropping.
        assert!(checked_serialize_store_full(&store, NOW_MS).is_err());
    }

    // ---- deserialize canonical depth: legacy record
    // ---- order, alarms-file snooze placement, final
    // ---- newline, prefs field order, explicit credit
    // ---- alias, v5 clean-altered free text.

    #[test]
    fn proof21_legacy_store_record_order_refused() {
        // Writer order per version is the v5 order minus
        // the records that version lacks; anything else is
        // a hand-edited alias (proof20 did v5 only).
        let cases = [
            // v2: timer before alarm, focus before timer.
            "crabby-clock-store 2\nseen 100\ntimer 2 60000 idle 60000 -1 T\n\
             alarm 1 07:30 1111111 1 Wake\n",
            "crabby-clock-store 2\nseen 100\nfocus 25 5 15 4 focus 0 0 0 idle\n\
             timer 2 60000 idle 60000 -1 T\n",
            "crabby-clock-store 2\nalarm 1 07:30 1111111 1 Wake\nseen 100\n",
            // v3: pin before prefs, snooze before its alarm,
            // stopwatch before focus.
            "crabby-clock-store 3\nseen 100\npin Tokyo\n\
             prefs hour12=1 sort=0 custom=5 selected=\n",
            "crabby-clock-store 3\nseen 100\nsnooze 1 1700000600\n\
             alarm 1 07:30 1111111 1 Wake\n",
            "crabby-clock-store 3\nseen 100\nstopwatch 0 -1\n\
             focus 25 5 15 4 focus 0 0 0 idle\n",
            // v4: alarm after timer, prefs after alarm.
            "crabby-clock-store 4\nseen 100\ntimer 2 60000 idle 60000 -1 T\n\
             alarm 1 07:30 1111111 1 Wake\n",
            "crabby-clock-store 4\nseen 100\nalarm 1 07:30 1111111 1 Wake\n\
             prefs hour12=1 sort=0 custom=5 selected=\n",
        ];
        for text in cases {
            assert!(
                deserialize_store(text, NOW_MS).is_err(),
                "out-of-order legacy store loaded: {text:?}"
            );
        }
        // Canonical legacy order still loads.
        let v3 = "crabby-clock-store 3\nseen 100\n\
                  prefs hour12=1 sort=0 custom=5 selected=\npin Tokyo\n\
                  alarm 1 07:30 1111111 1 Wake\nsnooze 1 1700000600\n\
                  timer 2 60000 idle 60000 -1 T\nfocus 25 5 15 4 focus 0 0 0 idle\n\
                  stopwatch 60000 -1\nlap 60000 60000\n";
        assert!(deserialize_store(v3, NOW_MS).is_ok());
    }

    #[test]
    fn proof21_alarms_file_snooze_placement_and_disabled() {
        // The writer emits a snooze immediately after its
        // alarm; interleaved placement is a non-canonical
        // alias, and a disabled alarm's snooze is state the
        // writer never emits (the sanitiser drops it).
        let interleaved = "crabby-clock-alarms 1\n\
                           alarm 1 07:30 1111111 1 A\nalarm 2 08:30 1111111 1 B\n\
                           snooze 1 1700000600\n";
        assert!(deserialize_alarms(interleaved).is_err());
        let disabled = "crabby-clock-alarms 1\n\
                        alarm 1 07:30 1111111 0 A\nsnooze 1 1700000600\n";
        assert!(deserialize_alarms(disabled).is_err());
        let canonical = "crabby-clock-alarms 1\n\
                         alarm 1 07:30 1111111 1 A\nsnooze 1 1700000600\n\
                         alarm 2 08:30 1111111 1 B\n";
        let back = deserialize_alarms(canonical).expect("canonical snooze loads");
        assert_eq!(back[0].snooze_until_unix, Some(1_700_000_600));
    }

    #[test]
    fn proof21_missing_final_newline_refused() {
        // Every writer record ends with LF; a truncated
        // final line is not a complete store.
        assert!(deserialize_alarms("crabby-clock-alarms 1").is_err());
        assert!(deserialize_alarms("crabby-clock-alarms 1\nalarm 1 07:30 1111111 1 A").is_err());
        assert!(deserialize_store(&store_text("alarm 1 07:30 1111111 1 A"), NOW_MS).is_err());
        assert!(deserialize_store("crabby-clock-store 3\nseen 100", NOW_MS).is_err());
        assert!(deserialize_alarms("crabby-clock-alarms 1\n").is_ok());
        assert!(deserialize_store(&store_text("alarm 1 07:30 1111111 1 A\n"), NOW_MS).is_ok());
    }

    #[test]
    fn proof21_prefs_field_order_refused() {
        // The writer emits prefs fields in one order;
        // reordered fields are a hand-edited alias.
        let v5 = format!(
            "crabby-clock-store 5\nseen {NOW}\n\
             prefs sort=0 hour12=1 custom=5 locale=- seconds=1 selected=\n"
        );
        assert!(deserialize_store(&v5, NOW_MS).is_err());
        let v5b = format!(
            "crabby-clock-store 5\nseen {NOW}\n\
             prefs hour12=1 sort=0 custom=5 seconds=1 locale=- selected=\n"
        );
        assert!(deserialize_store(&v5b, NOW_MS).is_err());
        let v3 = "crabby-clock-store 3\nseen 100\n\
                  prefs custom=5 sort=0 hour12=1 selected=\n";
        assert!(deserialize_store(v3, NOW_MS).is_err());
        assert!(deserialize_store(&store_text(""), NOW_MS).is_ok());
    }

    #[test]
    fn proof21_focus_explicit_equal_credit_refused() {
        // The writer omits the 15th credit field when it
        // equals the phase length; spelling it out is a
        // non-canonical alias of the same state.
        let explicit = store_text(&format!(
            "focus 25 5 15 4 focus 0 0 0 paused 600000 -1 0 0 19675 1500000\n"
        ));
        assert!(deserialize_store(&explicit, NOW_MS).is_err());
        let omitted = store_text("focus 25 5 15 4 focus 0 0 0 paused 600000 -1 0 0 19675\n");
        assert!(deserialize_store(&omitted, NOW_MS).is_ok());
        // A genuinely different credit still loads.
        let shrunk = store_text("focus 25 5 15 4 focus 0 0 0 paused 600000 -1 0 0 19675 1800000\n");
        assert!(deserialize_store(&shrunk, NOW_MS).is_ok());
    }

    #[test]
    fn proof21_v5_clean_altered_free_text_refused() {
        // v5 writer output never carries format/control
        // characters the loader would silently strip from
        // free text; legacy stores keep the sanitise-on-load
        // leniency they were written under.
        let zw = '\u{200b}';
        for extra in [
            format!("alarm 1 07:30 1111111 1 Wa{zw}ke\n"),
            format!("timer 1 60000 idle 60000 -1 1 0 Te{zw}a\n"),
            format!("pin Tok{zw}yo\n"),
        ] {
            // Pin rank precedes alarm/timer; place it in a
            // bare store so order is canonical either way.
            let text = if extra.starts_with("pin") {
                format!(
                    "crabby-clock-store 5\nseen {NOW}\n\
                     prefs hour12=1 sort=0 custom=5 locale=- seconds=1 selected=\n{extra}"
                )
            } else {
                store_text(&extra)
            };
            assert!(
                deserialize_store(&text, NOW_MS).is_err(),
                "v5 clean-altered text loaded: {text:?}"
            );
        }
        let selected = format!(
            "crabby-clock-store 5\nseen {NOW}\n\
             prefs hour12=1 sort=0 custom=5 locale=- seconds=1 selected=Tok{zw}yo\n"
        );
        assert!(deserialize_store(&selected, NOW_MS).is_err());
        let bell = store_text("alarm 1 07:30 1111111 1 Wa\u{7}ke\n");
        assert!(deserialize_store(&bell, NOW_MS).is_err());
        // Legacy v4 label with a format char still loads
        // sanitised, as it did when written.
        let legacy = format!("crabby-clock-store 4\nseen 100\nalarm 1 07:30 1111111 1 Wa{zw}ke\n");
        let back = deserialize_store(&legacy, NOW_MS).expect("legacy sanitise kept");
        assert_eq!(back.alarms[0].label, "Wake");
    }

    // ---- agent read verbs over forged alarms/timers/
    // ---- focus (proof20 candidate): pub fields can be
    // ---- pushed past construction, and reads answered
    // ---- Ok over state no save would accept.

    #[test]
    fn proof21_agent_next_and_upcoming_refuse_forged_alarms() {
        let mut api = control_api();
        api.alarms.push(daily(1, 7, 0));
        assert!(api.next_alarm(NOW).unwrap().is_some());
        // Duplicate id pushed after construction.
        api.alarms.push(daily(1, 8, 0));
        assert!(api.next_alarm(NOW).is_err());
        assert!(api.upcoming_alarms(NOW, 4).is_err());

        for forged in [
            daily(0, 7, 0),
            daily(u64::MAX, 7, 0),
            daily(2, 25, 0),
            daily(2, 7, 60),
        ] {
            let mut api = control_api();
            api.alarms.push(forged);
            assert!(api.next_alarm(NOW).is_err(), "forged alarm read as ready");
            assert!(api.upcoming_alarms(NOW, 4).is_err());
        }
        // Disabled + snoozed, and a snooze past the cap.
        let mut disabled = daily(2, 7, 0);
        disabled.enabled = false;
        disabled.snooze_until_unix = Some(NOW + 600);
        let mut api = control_api();
        api.alarms.push(disabled);
        assert!(api.next_alarm(NOW).is_err());
        let mut far = daily(2, 7, 0);
        far.snooze_until_unix = Some(NOW + 30 * 86_400);
        let mut api = control_api();
        api.alarms.push(far);
        assert!(api.next_alarm(NOW).is_err());
        // Blank / format-char label.
        let mut blank = daily(2, 7, 0);
        blank.label = String::new();
        let mut api = control_api();
        api.alarms.push(blank);
        assert!(api.next_alarm(NOW).is_err());
        // Over-cap count.
        let mut api = control_api();
        api.alarms = (1..=MAX_ALARMS as u64 + 1)
            .map(|id| daily(id, 7, 0))
            .collect();
        assert!(api.next_alarm(NOW).is_err());
        // A timer colliding with an alarm id makes the
        // shared id space ambiguous for alarm reads too.
        let mut api = control_api();
        api.alarms.push(daily(1, 7, 0));
        api.timers.push(CountdownTimer::new(1, "tea", 60_000));
        assert!(api.next_alarm(NOW).is_err());
        // A merely disabled alarm is honest state.
        let mut api = control_api();
        let mut off = daily(1, 7, 0);
        off.enabled = false;
        api.alarms.push(off);
        assert_eq!(api.next_alarm(NOW).unwrap(), None);
    }

    #[test]
    fn proof21_agent_collisions_and_ics_refuse_forged_alarms() {
        let mut api = control_api();
        api.alarms.push(daily(1, 7, 0));
        api.alarms.push(daily(1, 7, 0));
        assert!(api.alarm_collisions(NOW, 86_400, 60).is_err());
        assert!(api.alarms_ics(NOW).is_err());
        assert!(api.alarms_ics_tz("London", NOW).is_err());

        let mut api = control_api();
        api.alarms.push(daily(2, 99, 0));
        assert!(api.alarm_collisions(NOW, 86_400, 60).is_err());
        assert!(api.alarms_ics(NOW).is_err());

        let mut api = control_api();
        let mut spoof = daily(2, 7, 0);
        spoof.label = "Wa\u{202e}ke".into();
        api.alarms.push(spoof);
        assert!(api.alarms_ics(NOW).is_err());

        let mut api = control_api();
        api.alarms.push(daily(1, 7, 0));
        api.alarms.push(daily(2, 7, 0));
        assert_eq!(api.alarm_collisions(NOW, 86_400, 60).unwrap().len(), 1);
        assert!(api.alarms_ics(NOW).unwrap().contains("BEGIN:VEVENT"));
    }

    #[test]
    fn proof21_agent_timer_reads_refuse_forged_timers() {
        let running = |id: u64| {
            let mut t = CountdownTimer::new(id, "tea", 60_000);
            t.start(NOW_MS);
            t
        };
        let mut api = control_api();
        api.timers.push(running(1));
        assert!(api.next_timer(NOW).unwrap().is_some());
        assert!(!api.timer_timeline(NOW, 3600).unwrap().is_empty());

        let mut dup = control_api();
        dup.timers.push(running(1));
        dup.timers.push(running(1));
        assert!(dup.next_timer(NOW).is_err());
        assert!(dup.timer_timeline(NOW, 3600).is_err());

        for forged in [
            CountdownTimer::new(0, "tea", 60_000),
            CountdownTimer::new(2, "tea", MAX_TIMER_DURATION_MS + 1),
            CountdownTimer::new(2, "", 60_000),
            {
                let mut t = CountdownTimer::new(2, "tea", 60_000);
                t.cycles_total = 1000;
                t
            },
            {
                let mut t = CountdownTimer::new(2, "tea", 60_000);
                t.cycles_done = 1;
                t
            },
        ] {
            let mut api = control_api();
            api.timers.push(forged);
            assert!(api.next_timer(NOW).is_err(), "forged timer read as ready");
            assert!(api.timer_timeline(NOW, 3600).is_err());
        }
        // Running end far beyond duration + skew: the
        // loader refuses this state, reads must not answer
        // an empty timeline as if nothing were running.
        let mut api = control_api();
        // Started 40 days "from now" (clock rollback /
        // forged host state): restore() would clamp this,
        // start() at a future instant does not.
        let mut far = CountdownTimer::new(2, "tea", 60_000);
        far.start(NOW_MS + 40 * 86_400_000);
        api.timers.push(far);
        assert!(api.next_timer(NOW).is_err());
        assert!(api.timer_timeline(NOW, 3600).is_err());
        // Over-cap count.
        let mut api = control_api();
        api.timers = (1..=MAX_TIMERS as u64 + 1)
            .map(|id| CountdownTimer::new(id, "tea", 60_000))
            .collect();
        assert!(api.timer_timeline(NOW, 3600).is_err());
    }

    #[test]
    fn proof21_agent_focus_reads_refuse_forged_focus() {
        let api = control_api();
        assert!(!api.focus_plan(NOW, 4).unwrap().is_empty());
        assert!(api.focus_goal(NOW, 4).is_ok());

        for forge in [
            (|f: &mut FocusSession| f.focus_minutes = 0) as fn(&mut FocusSession),
            |f: &mut FocusSession| f.focus_minutes = 241,
            |f: &mut FocusSession| f.cycles_before_long = 0,
            |f: &mut FocusSession| f.completed_in_set = 99,
            |f: &mut FocusSession| f.completed_today = 5,
            |f: &mut FocusSession| f.focused_ms_total = -1,
            |f: &mut FocusSession| f.state = TimerState::Finished,
            |f: &mut FocusSession| f.state = TimerState::Running,
        ] {
            let mut api = control_api();
            forge(&mut api.focus);
            assert!(api.focus_plan(NOW, 4).is_err(), "forged focus planned");
            assert!(api.focus_goal(NOW, 4).is_err(), "forged focus goal read");
        }
    }

    #[test]
    fn proof21_agent_health_refuses_forged_counts() {
        let mut api = control_api();
        api.alarms.push(daily(1, 7, 0));
        api.timers.push(CountdownTimer::new(2, "tea", 60_000));
        let health = api.health().unwrap();
        assert_eq!((health.alarms, health.timers), (1, 1));

        let mut api = control_api();
        api.alarms.push(daily(1, 7, 0));
        api.alarms.push(daily(1, 8, 0));
        assert!(api.health().is_err());
        let mut api = control_api();
        api.alarms = (1..=MAX_ALARMS as u64 + 1)
            .map(|id| daily(id, 7, 0))
            .collect();
        assert!(api.health().is_err());
        let mut api = control_api();
        api.timers.push(CountdownTimer::new(2, "tea", 0));
        assert!(api.health().is_err());
    }

    // ---- leap10 forged-struct sweep beyond zero laps.

    fn forged_event() -> PlannedEvent {
        PlannedEvent {
            name: String::new(),
            target_unix: NOW + 3600,
            start_unix: Some(NOW + 7200),
        }
    }

    #[test]
    fn proof21_planned_event_forged_readers_refuse() {
        let event = forged_event();
        assert_eq!(event.elapsed_fraction(NOW), None);
        assert!(checkpoint_schedule(&event, &[600], NOW, false).is_empty());
        assert!(fraction_checkpoints(&event, &[0.5]).is_empty());
        assert!(schedule_event_tasks(&event, &[], NOW).is_err());
        assert!(event_timeline(&[event.clone()], NOW).is_empty());
        assert!(crate::leap10::next_event(&[event.clone()], NOW).is_none());
        let good = PlannedEvent::new("launch", NOW + 3600, Some(NOW)).unwrap();
        assert!(event_clashes(&[good.clone(), event.clone()], 7200).is_empty());
        assert_eq!(longest_event_gap(&[good.clone(), event]), None);
        // Control: the honest event still reads.
        assert!(good.elapsed_fraction(NOW).is_some());
        assert_eq!(event_timeline(&[good], NOW).len(), 1);
        // Control/format/overlong names are forged too.
        for name in ["bad\u{7}name", "spoof\u{202e}name"] {
            let e = PlannedEvent {
                name: name.into(),
                target_unix: NOW + 3600,
                start_unix: None,
            };
            assert!(event_timeline(&[e], NOW).is_empty());
        }
        let long = PlannedEvent {
            name: "x".repeat(201),
            target_unix: NOW + 3600,
            start_unix: None,
        };
        assert!(event_timeline(&[long], NOW).is_empty());
    }

    #[test]
    fn proof21_roster_spans_refuse_forged_days() {
        let day = |y: i64, m: u32, d: u32, shift: Option<(u32, u32)>| RosterDay {
            date: CivilDate {
                year: y,
                month: m,
                day: d,
            },
            symbol: 'D',
            shift_min: shift,
        };
        let good = vec![
            day(2026, 12, 21, Some((540, 1020))),
            day(2026, 12, 22, Some((540, 1020))),
        ];
        assert_eq!(roster_spans(&good).len(), 2);
        for forged in [
            vec![day(2026, 2, 30, Some((540, 1020)))],
            vec![day(2026, 12, 21, Some((1440, 1500)))],
            vec![day(2026, 12, 21, Some((1020, 540)))],
            vec![day(2026, 12, 21, Some((540, 540 + 24 * 60 + 1)))],
            // Duplicate / out-of-order dates: expand_roster
            // only ever emits strictly increasing days.
            vec![
                day(2026, 12, 21, Some((540, 1020))),
                day(2026, 12, 21, Some((540, 1020))),
            ],
            vec![
                day(2026, 12, 22, Some((540, 1020))),
                day(2026, 12, 21, Some((540, 1020))),
            ],
        ] {
            assert!(roster_spans(&forged).is_empty(), "forged roster spanned");
        }
    }

    #[test]
    fn proof21_fatigue_rules_bounds_refused() {
        let shifts = [ShiftSpan {
            start_min: 0,
            end_min: 480,
            night: false,
        }];
        assert!(evaluate_roster(&shifts, &FatigueRules::default()).is_some());
        for forge in [
            (|r: &mut FatigueRules| r.max_shift_min = 0) as fn(&mut FatigueRules),
            |r: &mut FatigueRules| r.max_shift_min = 48 * 60 + 1,
            |r: &mut FatigueRules| r.min_rest_min = -1,
            |r: &mut FatigueRules| r.min_rest_min = 8 * 24 * 60,
            |r: &mut FatigueRules| r.max_weekly_min = 0,
            |r: &mut FatigueRules| r.max_weekly_min = 7 * 24 * 60 + 1,
            |r: &mut FatigueRules| r.quick_return_min = 8 * 24 * 60,
            |r: &mut FatigueRules| r.max_consecutive_days = 0,
            |r: &mut FatigueRules| r.max_consecutive_days = usize::MAX,
            |r: &mut FatigueRules| r.max_consecutive_nights = 0,
            |r: &mut FatigueRules| r.max_consecutive_nights = usize::MAX,
        ] {
            let mut rules = FatigueRules::default();
            forge(&mut rules);
            // quick_return must stay >= min_rest for the
            // min_rest case to isolate the bound itself.
            if rules.quick_return_min < rules.min_rest_min {
                rules.quick_return_min = rules.min_rest_min;
            }
            assert!(
                evaluate_roster(&shifts, &rules).is_none(),
                "forged rules: {rules:?}"
            );
        }
    }

    #[test]
    fn proof21_zone_history_forged_names_refused() {
        let era = |abbrev: &str| OffsetEra {
            from_unix: 0,
            offset_secs: 3600,
            abbrev: abbrev.into(),
            is_dst: false,
        };
        assert!(ZoneHistory::new("Europe/London", vec![era("GMT")]).is_ok());
        for zone in [
            "",
            "  ",
            "Europe/London ",
            "Bad\u{7}Zone",
            "Spoof\u{202e}Zone",
        ] {
            assert!(
                ZoneHistory::new(zone, vec![era("GMT")]).is_err(),
                "forged zone name accepted: {zone:?}"
            );
        }
        for abbrev in ["GMT ", " GM", "G\u{200b}MT", "G\u{202e}MT"] {
            assert!(
                ZoneHistory::new("Europe/London", vec![era(abbrev)]).is_err(),
                "forged abbrev accepted: {abbrev:?}"
            );
        }
        // Hand-built forged history: readers refuse.
        let forged = ZoneHistory {
            zone: String::new(),
            eras: vec![era("GMT")],
        };
        assert!(!forged.is_valid());
        assert_eq!(forged.offset_secs_at(0), None);
    }

    #[test]
    fn proof21_prayer_isha_override_invalid_refused() {
        let date = CivilDate::new(2026, 12, 21).unwrap();
        let base = PrayerOptions {
            method: PrayerMethod::UmmAlQura,
            ..PrayerOptions::default()
        };
        assert!(prayer_times_at(21.42, 39.82, date, 180, &base).is_some());
        for bad in [f64::NAN, f64::INFINITY, -1.0, 361.0] {
            let options = PrayerOptions {
                isha_interval_override_min: Some(bad),
                ..base
            };
            assert!(
                prayer_times_at(21.42, 39.82, date, 180, &options).is_none(),
                "invalid isha override {bad} silently ignored"
            );
        }
        // Even for an angle-based method, a supplied
        // override that is nonsense is refused, not ignored.
        let options = PrayerOptions {
            method: PrayerMethod::MuslimWorldLeague,
            isha_interval_override_min: Some(f64::NAN),
            ..PrayerOptions::default()
        };
        assert!(prayer_times_at(51.5, -0.12, date, 0, &options).is_none());
        let ok = PrayerOptions {
            isha_interval_override_min: Some(120.0),
            ..base
        };
        assert!(prayer_times_at(21.42, 39.82, date, 180, &ok).is_some());
    }

    #[test]
    fn proof21_next_prayer_tomorrow_must_be_tomorrow() {
        let today = PrayerTimes {
            date: CivilDate::new(2026, 12, 21).unwrap(),
            fajr_min: Some(300.0),
            sunrise_min: Some(420.0),
            dhuhr_min: 720.0,
            asr_min: Some(900.0),
            maghrib_min: Some(1020.0),
            isha_min: Some(1140.0),
            estimated: false,
        };
        let mut tomorrow = today;
        tomorrow.date = CivilDate::new(2026, 12, 22).unwrap();
        assert!(next_prayer(&today, Some(&tomorrow), 1200.0).is_some());
        // Same-day / past / far-future "tomorrow" is forged:
        // its Fajr is not tomorrow's Fajr.
        for date in [
            CivilDate::new(2026, 12, 21).unwrap(),
            CivilDate::new(2026, 12, 20).unwrap(),
            CivilDate::new(2027, 6, 1).unwrap(),
        ] {
            let mut forged = today;
            forged.date = date;
            assert_eq!(next_prayer(&today, Some(&forged), 1200.0), None);
        }
    }

    #[test]
    fn proof21_agent_stopwatch_reads_refuse_forged_laps() {
        // Ok(None) over forged laps reads exactly like
        // "no laps yet"; the read verbs refuse instead.
        let mut api = control_api();
        assert_eq!(api.lap_insights().unwrap(), None);
        api.stopwatch.laps.push(Lap {
            index: 1,
            lap_ms: 0,
            total_ms: 0,
        });
        assert!(api.lap_insights().is_err());
        assert!(api.lap_analytics().is_err());
        assert!(api.pace_plan(600_000, 10).is_err());
        let mut api = control_api();
        api.stopwatch.laps.push(Lap {
            index: 7,
            lap_ms: 60_000,
            total_ms: 60_000,
        });
        assert!(api.lap_insights().is_err());
    }

    #[test]
    fn proof21_store_snooze_block_order_refused() {
        // Snoozes shuffled against alarm order are a
        // hand-edited alias of the writer's block.
        let shuffled = store_text(
            "alarm 1 07:30 1111111 1 A\nalarm 2 08:30 1111111 1 B\n\
             snooze 2 1700000600\nsnooze 1 1700000600\n",
        );
        assert!(deserialize_store(&shuffled, NOW_MS).is_err());
        let ordered = store_text(
            "alarm 1 07:30 1111111 1 A\nalarm 2 08:30 1111111 1 B\n\
             snooze 1 1700000600\nsnooze 2 1700000600\n",
        );
        assert!(deserialize_store(&ordered, NOW_MS).is_ok());
    }

    #[test]
    fn proof21_event_readiness_forged_tasks_not_ready() {
        let good = ScheduledTask {
            name: "pack".into(),
            deadline_unix: NOW + 3600,
            latest_start_unix: NOW + 1800,
            slack_secs: 1800,
            overdue: false,
            done: true,
        };
        assert_eq!(event_readiness(&[good.clone()], NOW).done_fraction, 1.0);
        for forged in [
            ScheduledTask {
                latest_start_unix: NOW + 7200,
                ..good.clone()
            },
            ScheduledTask {
                name: String::new(),
                ..good.clone()
            },
            ScheduledTask {
                name: "spoof\u{202e}name".into(),
                ..good.clone()
            },
        ] {
            let readiness = event_readiness(&[forged], NOW);
            assert_eq!(readiness.done_fraction, 0.0);
            assert_eq!(readiness.done, 0);
            assert_eq!(readiness.min_slack_secs, None);
        }
    }

    #[test]
    fn proof21_roster_fairness_overlap_and_rotation_empty() {
        // Overlapping shifts double-counted one worker's
        // minutes in the fairness spread.
        let overlapping = vec![vec![
            ShiftSpan {
                start_min: 0,
                end_min: 480,
                night: false,
            },
            ShiftSpan {
                start_min: 240,
                end_min: 720,
                night: false,
            },
        ]];
        assert!(roster_fairness(&overlapping, 0).is_none());
        let clean = vec![vec![ShiftSpan {
            start_min: 0,
            end_min: 480,
            night: false,
        }]];
        assert!(roster_fairness(&clean, 0).is_some());
        // No starts at all is not a fixed rotation.
        assert_eq!(rotation_direction(&[]), None);
        assert!(rotation_direction(&[540]).is_some());
    }

    #[test]
    fn proof21_business_days_invalid_holiday_refused() {
        // An invalid holiday date silently never matched,
        // answering as if it were not a holiday at all.
        let invalid = CivilDate {
            year: 2026,
            month: 2,
            day: 30,
        };
        assert_eq!(
            business_days_until(NOW + 7 * 86_400, NOW, 0, &[invalid]),
            None
        );
        let valid = CivilDate::new(2026, 12, 25).unwrap();
        assert!(business_days_until(NOW + 7 * 86_400, NOW, 0, &[valid]).is_some());
    }
}
