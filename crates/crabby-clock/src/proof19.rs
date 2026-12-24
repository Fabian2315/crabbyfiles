//! Proof/depth round 19: hostile and false-ready corpus
//! beyond rounds 1-18, including proof18's recorded
//! candidates (pause forged gates, lap read caps,
//! serialize_store_full clamps, deserialize_alarms
//! canonical form, main.rs arg strictness).
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix (the
//! main.rs arg tests are compile-failing seeds for the
//! new parse_args_from/env helpers).

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::model::{
        Alarm, CountdownTimer, FocusPhase, FocusSession, Lap, SnoozePolicy, Stopwatch, TimerState,
        WORLD_CITIES,
    };
    use crate::persist::{
        backup_path, checked_serialize_store_full, deserialize_alarms, deserialize_store,
        load_store, save_store_full, serialize_store_full, Store, MAX_LAPS, MAX_STOPWATCH_MS,
        MAX_UNIX_SECS,
    };

    const NOW: i64 = 1_700_000_000;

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

    fn temp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("crabby-clock-proof19-{}-{tag}", std::process::id()))
    }

    fn store_text(extra: &str) -> String {
        format!(
            "crabby-clock-store 5\nseen {NOW}\n\
             prefs hour12=1 sort=0 custom=5 locale=- seconds=1 selected=\n{extra}"
        )
    }

    // ---- agent pause/start/reset forged gates ----

    #[test]
    fn proof19_pause_timer_refuses_forged_duration_and_cycles() {
        // 400 days exceeds the persistable 366-day cap:
        // pausing banked it with an ok audit and every save
        // then refused.
        let mut api = control_api();
        let mut t = CountdownTimer::new(1, "T", 400 * 86_400_000);
        t.start(NOW * 1000);
        api.timers.push(t);
        assert!(api.pause_timer(1, true, NOW + 60).is_err());
        assert_eq!(api.timers[0].state, TimerState::Running);

        let mut api = control_api();
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.cycles_total = 0;
        t.cycles_done = 5;
        t.start(NOW * 1000);
        api.timers.push(t);
        assert!(api.pause_timer(1, true, NOW + 10).is_err());
        assert_eq!(api.timers[0].state, TimerState::Running);
    }

    #[test]
    fn proof19_pause_focus_refuses_forged_config_and_counters() {
        // start_focus refuses this config; pause_focus
        // banked ~7 days (the phase_duration clamp) as fact.
        // Forge after start (model start now refuses
        // forged config itself, proof19 focus test).
        let mut api = control_api();
        api.focus.start(NOW * 1000);
        api.focus.focus_minutes = 10_000;
        assert!(api.pause_focus(true, NOW + 60).is_err());
        assert_eq!(api.focus.state, TimerState::Running);

        let mut api = control_api();
        api.focus.start(NOW * 1000);
        api.focus.completed_in_set = 99;
        assert!(api.pause_focus(true, NOW + 60).is_err());

        let mut api = control_api();
        api.focus.start(NOW * 1000);
        api.focus.focused_ms_total = -1;
        assert!(api.pause_focus(true, NOW + 60).is_err());
    }

    #[test]
    fn proof19_start_verbs_refuse_forged_cycles_and_totals() {
        let mut api = control_api();
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.cycles_total = 10_000;
        api.timers.push(t);
        assert!(api.start_timer(1, true, NOW).is_err());
        assert_eq!(api.timers[0].state, TimerState::Idle);

        let mut api = control_api();
        api.focus.completed_today = 3;
        api.focus.completed_total = 1;
        assert!(api.start_focus(true, NOW).is_err());
        assert_eq!(api.focus.state, TimerState::Idle);
    }

    #[test]
    fn proof19_reset_and_skip_refuse_forged_state() {
        let mut api = control_api();
        let mut t = CountdownTimer::new(1, "T", -5_000);
        t.cycles_total = 0;
        api.timers.push(t);
        assert!(api.reset_timer(1, true, NOW).is_err());

        let mut api = control_api();
        api.focus.focus_minutes = 0;
        assert!(api.reset_focus(true, NOW).is_err());

        // Skipping rewrote completed_in_set=99 to a long
        // break with an ok audit; configure refuses the
        // same counters.
        let mut api = control_api();
        api.focus.completed_in_set = 99;
        assert!(api.skip_focus(true, NOW).is_err());
        assert_eq!(api.focus.completed_in_set, 99);
        assert_eq!(api.focus.phase, FocusPhase::Focus);
    }

    #[test]
    fn proof19_try_new_refuses_remaining_unpersistable_state() {
        let perms = AgentPermissions::default();
        // Whitespace-only and bidi labels: save refuses
        // labels that do not round-trip.
        assert!(AgentApi::try_new(vec![daily(1, 7, 0)], vec![], 0, perms).is_ok());
        let mut a = daily(1, 7, 0);
        a.label = "   ".into();
        assert!(AgentApi::try_new(vec![a], vec![], 0, perms).is_err());
        let mut a = daily(1, 7, 0);
        a.label = "wake\u{202e}evil".into();
        assert!(AgentApi::try_new(vec![a], vec![], 0, perms).is_err());
        // Running with no end instant.
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.state = TimerState::Running;
        assert!(AgentApi::try_new(vec![], vec![t], 0, perms).is_err());
        // Live timer with no cycles left.
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.cycles_total = 2;
        t.cycles_done = 2;
        assert!(AgentApi::try_new(vec![], vec![t], 0, perms).is_err());
        // Paused remaining beyond the (shrunk) duration.
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.start(0);
        t.pause(0);
        t.duration_ms = 1_000;
        assert!(AgentApi::try_new(vec![], vec![t], 0, perms).is_err());
    }

    #[test]
    fn proof19_alarm_enable_update_refuse_impossible_snooze() {
        // Disabling a snoozed alarm minted the
        // disabled+snoozed state the loader refuses.
        let mut api = control_api();
        let mut a = daily(1, 7, 30);
        a.snooze_until_unix = Some(NOW + 600);
        api.alarms.push(a);
        assert!(api.set_alarm_enabled(1, false, true, NOW).is_err());
        assert!(api.alarms[0].enabled);

        // Enabling with a snooze at the end of time.
        let mut api = control_api();
        let mut a = daily(1, 7, 30);
        a.enabled = false;
        a.snooze_until_unix = Some(MAX_UNIX_SECS);
        api.alarms.push(a);
        assert!(api.set_alarm_enabled(1, true, true, NOW).is_err());
        assert!(!api.alarms[0].enabled);
        // Updating preserves the impossible snooze too.
        assert!(api
            .update_alarm(1, "wake", 8, 0, [true; 7], true, NOW)
            .is_err());
    }

    // ---- model forged state ----

    #[test]
    fn proof19_lap_readers_cap_before_scan() {
        // Over-cap consistent laps read as fact through
        // every reader (and laps_csv materialised them).
        let laps: Vec<Lap> = (1..=MAX_LAPS + 1)
            .map(|i| Lap {
                index: i,
                lap_ms: 1_000,
                total_ms: i as i64 * 1_000,
            })
            .collect();
        let sw = Stopwatch::restore((MAX_LAPS as i64 + 1) * 1_000, None, laps);
        assert_eq!(sw.fastest_lap(), None);
        assert_eq!(sw.slowest_lap(), None);
        assert_eq!(sw.average_lap_ms(), None);
        assert_eq!(sw.lap_stats(), None);
        assert!(sw.lap_deltas_ms().is_empty());
        assert!(sw.lap_rankings().is_empty());
        assert_eq!(sw.lap_insights(), None);
        assert_eq!(sw.laps_csv(), "lap,lap_ms,total_ms\n");
        assert_eq!(sw.laps_text(), "");

        // One lap past the stopwatch cap is not a fact.
        let sw = Stopwatch::restore(
            MAX_STOPWATCH_MS,
            None,
            vec![Lap {
                index: 1,
                lap_ms: i64::MAX,
                total_ms: i64::MAX,
            }],
        );
        assert_eq!(sw.fastest_lap(), None);
        assert_eq!(sw.average_lap_ms(), None);

        // Recording a lap past the cap refuses instead of
        // minting unpersistable state.
        let mut sw = Stopwatch::new();
        sw.start(0);
        assert_eq!(sw.lap(i64::MAX), None);
        assert!(sw.laps.is_empty());
    }

    #[test]
    fn proof19_start_stopwatch_refuses_laps_ahead_of_elapsed() {
        // Starting over laps ahead of the banked elapsed
        // trapped the stopwatch: pause/lap then refused
        // "before its last lap" after an ok start audit.
        let mut api = control_api();
        api.stopwatch = Stopwatch::restore(
            0,
            None,
            vec![Lap {
                index: 1,
                lap_ms: 60_000,
                total_ms: 60_000,
            }],
        );
        assert!(api.start_stopwatch(true, NOW).is_err());
        assert!(!api.stopwatch.is_running());
    }

    #[test]
    fn proof19_timer_poll_refuses_forged_after_start() {
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.start(0);
        t.duration_ms = -5_000;
        assert!(!t.poll(60_000));
        assert_eq!(t.cycles_done, 0);
        assert_eq!(t.state, TimerState::Running);

        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.start(0);
        t.cycles_done = 5; // total is 1
        assert!(!t.poll(60_000));
        assert_eq!(t.cycles_done, 5);

        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.start(0);
        t.cycles_total = 0;
        assert!(!t.poll(60_000));
        assert_eq!(t.cycles_done, 0);
    }

    #[test]
    fn proof19_model_pause_backwards_banks_nothing() {
        // The agent verbs guard a backwards now; the model
        // banked remaining beyond the duration/phase.
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.start(1_000_000);
        t.pause(0);
        assert_eq!(t.state, TimerState::Running);

        let mut f = FocusSession::new(25, 5, 15, 4);
        f.start(1_000_000);
        f.pause(0);
        assert_eq!(f.state, TimerState::Running);
    }

    #[test]
    fn proof19_alarm_forged_snooze_readers_refuse() {
        // A forged snooze past the 7-day cap suppressed
        // the schedule effectively forever and read as
        // the next trigger.
        let mut a = daily(1, 7, 30);
        a.snooze_until_unix = Some(i64::MAX);
        assert_eq!(a.next_trigger(NOW, 0), None);
        assert!(a.upcoming_triggers(NOW, 0, 3).is_empty());
        let london = WORLD_CITIES.iter().find(|c| c.name == "London").unwrap();
        assert_eq!(a.next_trigger_in_city(NOW, london), None);

        let mut a = daily(1, 7, 30);
        a.snooze_until_unix = Some(NOW + 30 * 86_400);
        assert_eq!(a.next_trigger(NOW, 0), None);
        // The schedule must not silently ring either:
        // the state is refused, not reinterpreted.
        assert!(!a.triggered_between(NOW, NOW + 86_400, 0));
    }

    #[test]
    fn proof19_timer_projection_overdue_repeating() {
        // Unpolled overdue repeating timer projected its
        // finish from `now`, inventing time poll would
        // never run.
        let mut t = CountdownTimer::new(1, "T", 10_000);
        t.set_cycles_total(3);
        t.start(0);
        assert_eq!(t.projected_finish_ms(15_000), Some(30_000));
        assert_eq!(t.projected_finish_ms(100_000), Some(30_000));
        assert_eq!(t.total_remaining_ms(100_000), 0);
        assert_eq!(t.total_remaining_ms(15_000), 15_000);
    }

    #[test]
    fn proof19_focus_start_skip_forged_config_refuse() {
        // Forged minutes clamp-credited 7 days on poll.
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.focus_minutes = 100_000;
        f.start(0);
        assert_eq!(f.state, TimerState::Idle);
        assert_eq!(f.poll(7 * 86_400_000), None);
        assert_eq!(f.focused_ms_total, 0);

        // Forged cycles: the long break effectively never
        // came and counters kept growing past persist caps.
        let mut g = FocusSession::new(25, 5, 15, 4);
        g.cycles_before_long = u32::MAX;
        g.completed_in_set = 100;
        g.skip();
        assert_eq!(g.phase, FocusPhase::Focus);
        assert_eq!(g.completed_in_set, 100);
    }

    #[test]
    fn proof19_snooze_policy_identical_instant_grants() {
        // A grant landing exactly on the existing snooze
        // read as a refusal (valid input refused).
        let p = SnoozePolicy::new(10, 3, 1);
        let mut a = daily(1, 7, 30);
        a.snooze_until_unix = Some(NOW + 600);
        assert_eq!(p.apply(&mut a, NOW, 0), Some(10));
        assert_eq!(a.snooze_until_unix, Some(NOW + 600));
    }

    #[test]
    fn proof19_timer_extend_forged_unchanged() {
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.state = TimerState::Running; // no end instant
        t.extend(0, 60_000);
        assert_eq!(t.duration_ms, 60_000);

        // Extending resurrected an invalid timer as valid.
        let mut u = CountdownTimer::new(1, "T", -5_000);
        u.extend(0, 60_000);
        assert_eq!(u.duration_ms, -5_000);
    }

    // ---- persist ----

    #[test]
    fn proof19_validate_refuses_disabled_snooze_poison() {
        // Save wrote disabled+snoozed to primary+backup;
        // the loader then refused both.
        let mut a = daily(1, 7, 30);
        a.enabled = false;
        a.snooze_until_unix = Some(NOW + 600);
        let store = Store {
            alarms: vec![a],
            ..Store::default()
        };
        assert!(checked_serialize_store_full(&store, NOW * 1000).is_err());
        let path = temp_path("disabled-snooze.store");
        let _ = std::fs::remove_file(&path);
        assert!(save_store_full(&store, NOW * 1000, &path).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn proof19_peek_header_padding_and_bom() {
        // Blank padding pushed a future header past the
        // 512-byte peek: a direct save overwrote it.
        let path = temp_path("padded.store");
        let text = format!("{}crabby-clock-store 6\n", "\n".repeat(600));
        std::fs::write(&path, &text).unwrap();
        assert!(save_store_full(&Store::default(), NOW * 1000, &path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

        // A BOM-only first line hid the future header
        // behind backup recovery.
        let path = temp_path("bom.store");
        std::fs::write(&path, "\u{feff}\ncrabby-clock-store 6\n").unwrap();
        let good = store_text("");
        std::fs::write(backup_path(&path), &good).unwrap();
        assert!(load_store(&path, NOW * 1000).is_err());
        assert!(save_store_full(&Store::default(), NOW * 1000, &path).is_err());
    }

    #[test]
    fn proof19_validate_idle_focus_credit_poison() {
        // Idle focus whose credit no longer equals the
        // phase length serialised a 15th field the loader
        // refuses for Idle.
        let mut f = FocusSession::default();
        f.focus_minutes = 1;
        let store = Store {
            focus: Some(f),
            ..Store::default()
        };
        assert!(checked_serialize_store_full(&store, NOW * 1000).is_err());
    }

    #[test]
    fn proof19_epoch_day_zero_focus_resavable() {
        // A phase finishing on day 0 credited daily totals
        // with today_stamp=0, which validate/loader then
        // refused as the "never" sentinel: loaded state
        // could not be saved.
        let text = "crabby-clock-store 5\nseen 0\n\
                    prefs hour12=1 sort=0 custom=5 locale=- seconds=1 selected=\n\
                    focus 25 5 15 4 focus 0 0 0 running 1500000 1500000 0 0 -1\n";
        let back = deserialize_store(text, 1_500_000).unwrap();
        let focus = back.focus.as_ref().unwrap();
        assert_eq!(focus.completed_today, 1);
        assert_eq!(focus.today_stamp, 0);
        assert!(checked_serialize_store_full(&back, 1_500_000).is_ok());
    }

    #[test]
    fn proof19_prefs_selected_boundary_and_duplicate() {
        let glued = format!(
            "crabby-clock-store 5\nseen {NOW}\n\
             prefs hour12=1 sort=0 custom=5 locale=- seconds=1selected=Tokyo\n"
        );
        assert!(deserialize_store(&glued, NOW * 1000).is_err());
        let dup = format!(
            "crabby-clock-store 5\nseen {NOW}\n\
             prefs hour12=1 sort=0 custom=5 locale=- seconds=1 \
             selected=Tokyo selected=London\n"
        );
        assert!(deserialize_store(&dup, NOW * 1000).is_err());
    }

    #[test]
    fn proof19_missing_empty_labels_not_fabricated() {
        // Missing/format-only labels loaded as invented
        // "Alarm"/"Timer"; the raw label cap never fired.
        assert!(deserialize_alarms("crabby-clock-alarms 1\nalarm 1 07:30 1111111 1\n").is_err());
        assert!(deserialize_alarms(
            "crabby-clock-alarms 1\nalarm 1 07:30 1111111 1 \u{202e}\u{200b}\n"
        )
        .is_err());
        let huge_format = format!(
            "crabby-clock-alarms 1\nalarm 1 07:30 1111111 1 {}\n",
            "\u{200b}".repeat(100_000)
        );
        assert!(deserialize_alarms(&huge_format).is_err());
        let timer = store_text(&format!("timer 1 60000 idle 60000 -1 1 0\n"));
        assert!(deserialize_store(&timer, NOW * 1000).is_err());
    }

    #[test]
    fn proof19_invisible_label_chars_refused() {
        // Hangul filler renders blank; U+2028 breaks the
        // display/log line. Both passed clean_label.
        for label in ["\u{3164}", "Wake\u{2028}pin London", "\u{034f}"] {
            let store = Store {
                alarms: vec![Alarm::new(1, label, 7, 30)],
                ..Store::default()
            };
            assert!(
                checked_serialize_store_full(&store, NOW * 1000).is_err(),
                "label {label:?} must refuse"
            );
            let mut api = control_api();
            assert!(api.add_alarm(label, 7, 30, [true; 7], true, NOW).is_err());
        }
    }

    #[test]
    fn proof19_canonical_numbers_alarms() {
        // Headers refuse non-canonical spellings; records
        // accepted +/leading-zero aliases of the same state.
        for text in [
            "crabby-clock-alarms 1\nalarm +001 07:30 1111111 1 Wake\n",
            "crabby-clock-alarms 1\nalarm 001 07:30 1111111 1 Wake\n",
            "crabby-clock-alarms 1\nalarm 1 7:30 1111111 1 Wake\n",
            "crabby-clock-alarms 1\nalarm 1 07:30 1111111 1 Wake\nsnooze 1 +1700000600\n",
            "crabby-clock-alarms 1\nalarm 1 07:30 1111111 1 Wake\nsnooze 01 1700000600\n",
        ] {
            assert!(deserialize_alarms(text).is_err(), "{text:?} must refuse");
        }
        assert!(
            deserialize_alarms("crabby-clock-alarms 1\nalarm 1 07:30 1111111 1 Wake\n").is_ok()
        );
    }

    #[test]
    fn proof19_canonical_numbers_store() {
        for extra in [
            "timer +001 60000 idle 60000 -1 1 0 Tea\n",
            "timer 1 +60000 idle 60000 -1 1 0 Tea\n",
            "timer 1 60000 idle 060000 -1 1 0 Tea\n",
            "timer 1 60000 idle 60000 -01 1 0 Tea\n",
            "timer 1 60000 idle 60000 -1 +1 0 Tea\n",
            "stopwatch +0 -1\n",
            "stopwatch 0 -1\nlap +1000 1000\n",
            "focus 25 5 15 4 focus 0 0 0 idle 1500000 -1 0 0 +0\n",
        ] {
            let text = store_text(extra);
            assert!(
                deserialize_store(&text, NOW * 1000).is_err(),
                "{extra:?} must refuse"
            );
        }
        // -0 and signed seen/prefs values.
        let neg_zero = store_text("timer 1 60000 finished -0 -1 1 1 Tea\n");
        assert!(deserialize_store(&neg_zero, NOW * 1000).is_err());
        let signed_seen = format!(
            "crabby-clock-store 5\nseen +{NOW}\n\
             prefs hour12=1 sort=0 custom=5 locale=- seconds=1 selected=\n"
        );
        assert!(deserialize_store(&signed_seen, NOW * 1000).is_err());
        let signed_custom = format!(
            "crabby-clock-store 5\nseen {NOW}\n\
             prefs hour12=1 sort=0 custom=+5 locale=- seconds=1 selected=\n"
        );
        assert!(deserialize_store(&signed_custom, NOW * 1000).is_err());
    }

    #[test]
    fn proof19_serialize_cycles_clamp_loadable() {
        // cycles_total clamped to 999 but cycles_done
        // emitted raw: the infallible serialiser produced
        // text its own loader refuses.
        let mut t = CountdownTimer::new(1, "T", 60_000);
        t.cycles_total = 1000;
        t.cycles_done = 1000;
        t.state = TimerState::Finished;
        let store = Store {
            timers: vec![t],
            ..Store::default()
        };
        let text = serialize_store_full(&store, NOW * 1000);
        let back = deserialize_store(&text, NOW * 1000).unwrap();
        assert_eq!(back.timers[0].cycles_total, 999);
        assert_eq!(back.timers[0].cycles_done, 999);
    }

    #[test]
    fn proof19_last_seen_not_silently_dropped() {
        // The serialiser ignored last_seen_unix entirely:
        // a rollback save moved the missed-alarm watermark
        // backwards, and absurd values passed checked.
        let store = Store {
            last_seen_unix: NOW + 3600,
            ..Store::default()
        };
        let text = serialize_store_full(&store, NOW * 1000);
        assert!(text.contains(&format!("seen {}\n", NOW + 3600)), "{text}");
        for bad in [-1, i64::MAX] {
            let store = Store {
                last_seen_unix: bad,
                ..Store::default()
            };
            assert!(checked_serialize_store_full(&store, NOW * 1000).is_err());
        }
    }

    // ---- time / strings ----

    #[test]
    fn proof19_iso_negative_zero_offset_refused() {
        // RFC 3339 -00:00 means "offset unknown"; the leap
        // parser already refuses it, this one read UTC.
        assert_eq!(crate::time::parse_offset_hhmm("-00:00"), None);
        assert_eq!(crate::time::parse_offset_hhmm("-0000"), None);
        assert_eq!(
            crate::time::parse_iso_datetime("2026-12-15T17:05:30-00:00"),
            None
        );
        assert_eq!(crate::time::parse_offset_hhmm("+00:00"), Some(0));
    }

    #[test]
    fn proof19_locale_malformed_c_and_suffix_shape() {
        // Malformed LC_MESSAGES=C- let LANGUAGE win even
        // though LANG=C: the gettext C rule never fired.
        assert_eq!(
            crate::strings::Locale::from_system_env(None, Some("C-"), Some("fr_FR"), Some("C")),
            crate::strings::Locale::En
        );
        // Strict suffix components have shapes (region /
        // script / variant / charset / modifier), not any
        // alphanumeric run.
        // 5-8 alnum is a real BCP47 variant shape, so
        // fr-12345678 is well-formed; 9 digits is not.
        assert_eq!(crate::strings::Locale::parse_strict("fr-123456789"), None);
        assert_eq!(crate::strings::Locale::parse_strict("en-XXXX-1"), None);
        assert!(crate::strings::Locale::parse_strict("fr-FR").is_some());
        assert!(crate::strings::Locale::parse_strict("es-419").is_some());
        assert!(crate::strings::Locale::parse_strict("de_DE@euro").is_some());
        assert!(crate::strings::Locale::parse_strict("fr_FR.UTF-8").is_some());
    }
}
