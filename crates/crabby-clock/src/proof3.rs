//! Proof/depth round 3: hostile and false-ready corpus
//! beyond rounds 1-2 (which covered `dst`/`model`/`planner`,
//! then ICS/RRULE/POSIX/TZif/RFC/cron and weekday honesty).
//!
//! This module is tests only. Round 3 audits the next layer:
//! analytics entry points that forgot a sibling's caps,
//! solar/locale/DST helpers that fabricate plausible answers
//! for impossible inputs, meeting planning across a DST
//! transition, and checked conversions whose "checked"
//! contract had a hole. Bugs found are noted at each test;
//! the fixes live with the code, this file only proves them.

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::analytics::{
        fairest_slot, plan_meetings, rolling_met_rate, summarize_adherence, DayLog, MeetingSlot,
        Participant, ParticipantLocal,
    };
    use crate::dst::{effective_offset_checked, is_dst_checked, resolve_local, DstRule};
    use crate::leap10::{evaluate_roster, FatigueRules, ShiftSpan};
    use crate::leap15::{oncalendar_next15, parse_go_duration15, tle_checksum15, tle_parse15};
    use crate::leap8::{
        frames_to_timecode, mayan_from_gregorian, world_calendar, CalendarKind, FrameRate,
    };
    use crate::model::{CountdownTimer, FocusSession, TimerState, WorldCity, WORLD_CITIES};
    use crate::persist::{deserialize_store, save_store_full, Store, MAX_UNIX_MS};
    use crate::planner::CivilDate;
    use crate::solar::{format_sun_minute, sun_times_at, SunTimes};
    use crate::strings::Locale;
    use crate::time::{
        checked_civil_from_unix, checked_unix_from_civil, format_date_long, Civil, MAX_OFFSET_MIN,
        MIN_OFFSET_MIN,
    };

    fn date(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }

    // ---- analytics: caps a sibling remembered, this one forgot ----

    #[test]
    fn rolling_met_rate_refuses_huge_duplicate_logs_instead_of_overflowing() {
        // summarize_adherence caps minutes at 100_000; the
        // rolling rate only refused negatives, so two merged
        // i64::MAX logs overflowed (panic in debug, wrap to a
        // fabricated rate in release).
        let logs = vec![
            DayLog {
                date: date(2026, 12, 15),
                planned_min: i64::MAX,
                done_min: i64::MAX,
            },
            DayLog {
                date: date(2026, 12, 15),
                planned_min: i64::MAX,
                done_min: i64::MAX,
            },
        ];
        assert!(rolling_met_rate(&logs, date(2026, 12, 15), 7).is_err());
        // A single implausible log is refused too, matching
        // the sibling cap, even outside the window.
        let one = vec![DayLog {
            date: date(2020, 1, 1),
            planned_min: 100_001,
            done_min: 0,
        }];
        assert!(rolling_met_rate(&one, date(2026, 12, 15), 7).is_err());
        // Honest logs still rate.
        let ok = vec![DayLog {
            date: date(2026, 12, 15),
            planned_min: 60,
            done_min: 60,
        }];
        assert_eq!(
            rolling_met_rate(&ok, date(2026, 12, 15), 7).unwrap(),
            Some(1.0)
        );
    }

    #[test]
    fn adherence_refuses_hostile_dates_instead_of_merging_into_epoch() {
        // CivilDate fields are pub; a hand-built 2026-02-30
        // has to_days() == 0 (the epoch fallback), so both
        // adherence entry points silently merged it into
        // 1970-01-01 and reported stats for a day that does
        // not exist. A hostile `today` did the same.
        let bad = CivilDate {
            year: 2026,
            month: 2,
            day: 30,
        };
        let logs = vec![DayLog {
            date: bad,
            planned_min: 60,
            done_min: 60,
        }];
        assert!(summarize_adherence(&logs, date(2026, 12, 15)).is_err());
        assert!(rolling_met_rate(&logs, date(2026, 12, 15), 7).is_err());
        let ok = vec![DayLog {
            date: date(2026, 12, 15),
            planned_min: 60,
            done_min: 60,
        }];
        assert!(summarize_adherence(&ok, bad).is_err());
        assert!(rolling_met_rate(&ok, bad, 7).is_err());
    }

    #[test]
    fn fairest_slot_refuses_mismatched_participant_counts() {
        // Only the first slot's locals were checked against
        // the history length; zip then silently dropped a
        // missing/extra participant's pain on later slots and
        // the "fairest" pick was fabricated from partial data.
        let local = |pain: u32| ParticipantLocal {
            city_name: "X",
            weekday: 1,
            start_min: 540,
            end_min: 600,
            is_dst: false,
            pain,
        };
        let slot = |start: i64, pains: &[u32]| MeetingSlot {
            start_unix: start,
            end_unix: start + 3600,
            score: 0,
            total_pain: pains.iter().sum(),
            max_pain: pains.iter().copied().max().unwrap_or(0),
            locals: pains.iter().map(|p| local(*p)).collect(),
        };
        let slots = vec![slot(100, &[100, 100]), slot(200, &[0])];
        assert!(fairest_slot(&slots, &[0, 0]).is_none());
        let slots = vec![slot(100, &[0, 0]), slot(200, &[0, 0, 1000])];
        assert!(fairest_slot(&slots, &[0, 0]).is_none());
        // Uniform slots still pick.
        let slots = vec![slot(100, &[100, 0]), slot(200, &[0, 100])];
        assert_eq!(fairest_slot(&slots, &[500, 0]).unwrap().start_unix, 200);
    }

    #[test]
    fn plan_meetings_judges_the_wall_clock_end_across_dst() {
        // Spring forward 2026-03-08 in New York: a 60-minute
        // meeting at 01:30 EST ends 03:30 EDT. Judged by the
        // start offset it claimed end_min 02:30 -- a wall time
        // that never occurs -- and passed a 00:00-02:30 night
        // window it actually overruns.
        let ny = city("New York");
        let night = Participant {
            city: ny,
            work_start_min: 0,
            work_end_min: 150,
            work_days: [true; 7],
        };
        // 2026-03-08 00:00 EST.
        let from = 1_772_946_000;
        let slots = plan_meetings(&[night], from, 1, 60, 30, 50).unwrap();
        let starts: Vec<i64> = slots.iter().map(|s| s.start_unix).collect();
        assert!(
            !starts.contains(&1_772_951_400),
            "01:30 EST slot must not pass a 02:30 window end: {starts:?}"
        );
        for s in &slots {
            assert!(s.locals[0].end_min <= 150, "end lies: {s:?}");
        }
        // 00:30 EST + 60m ends 01:30 EST, honestly inside.
        let early = slots
            .iter()
            .find(|s| s.start_unix == from + 1800)
            .expect("00:30 EST slot is feasible");
        assert_eq!(early.locals[0].end_min, 90);

        // Fall back 2026-11-01: 01:30 EDT + 60m covers wall
        // 01:30-02:00 then 01:00-01:30. A window ending 01:50
        // must refuse it even though the wall end reads 01:30.
        let until_150 = Participant {
            city: ny,
            work_start_min: 0,
            work_end_min: 110,
            work_days: [true; 7],
        };
        // 2026-11-01 00:00 EDT.
        let from = 1_793_505_600;
        let slots = plan_meetings(&[until_150], from, 1, 60, 30, 50).unwrap();
        assert!(
            !slots.iter().any(|s| s.start_unix == 1_793_511_000),
            "01:30 EDT slot reaches wall 02:00, past the 01:50 window"
        );
    }

    // ---- solar: NaN dressed as a sunrise ----

    #[test]
    fn sun_times_at_refuses_impossible_coordinates() {
        // Longitude was only checked finite: 1e308 drove the
        // noon computation to -inf and rem_euclid to NaN, so
        // the answer was RiseSet { NaN, NaN } with a Some(NaN)
        // day length. Lesser impossibilities (lon 10_000,
        // offset i32::MAX, month u32::MAX) wrapped into
        // plausible in-day minutes.
        for (lat, lon, y, m, d, off) in [
            (0.0, 1e308, 2026, 6, 21, 0),
            (0.0, 10_000.0, 2026, 6, 21, 0),
            (0.0, -181.0, 2026, 6, 21, 0),
            (51.5, -0.12, 2026, 6, 21, i32::MAX),
            (51.5, -0.12, 2026, u32::MAX, 21, 0),
            (51.5, -0.12, 2026, 2, 30, 0),
            (51.5, -0.12, i64::MAX, 6, 21, 0),
        ] {
            assert_eq!(
                sun_times_at(lat, lon, y, m, d, off),
                SunTimes::PolarNight,
                "lat={lat} lon={lon} {y}-{m}-{d} off={off}"
            );
        }
        // A real place still gets a real answer.
        match sun_times_at(51.5, -0.12, 2026, 6, 21, 60) {
            SunTimes::RiseSet {
                sunrise_min,
                sunset_min,
            } => {
                assert!(sunrise_min.is_finite() && sunset_min.is_finite());
                assert!(sunrise_min < sunset_min);
            }
            other => panic!("London midsummer must rise/set, got {other:?}"),
        }
    }

    #[test]
    fn format_sun_minute_refuses_non_finite() {
        // NaN rounded to 0 and printed "00:00"; +inf saturated
        // to i64::MAX and printed a plausible "18:07".
        assert_eq!(format_sun_minute(f64::NAN), "--:--");
        assert_eq!(format_sun_minute(f64::INFINITY), "--:--");
        assert_eq!(format_sun_minute(f64::NEG_INFINITY), "--:--");
        assert_eq!(format_sun_minute(0.0), "00:00");
        assert_eq!(format_sun_minute(13.0 * 60.0 + 5.0), "13:05");
    }

    // ---- checked conversions: the offset hole ----

    #[test]
    fn checked_conversions_refuse_impossible_offsets() {
        // Every other checked entry point enforces
        // MIN_OFFSET_MIN..=MAX_OFFSET_MIN; these two accepted
        // any i32, so a "checked" conversion happily adopted
        // UTC+35791394 or shifted an instant by 69 days.
        assert_eq!(checked_civil_from_unix(0, i32::MAX), None);
        assert_eq!(checked_civil_from_unix(0, MAX_OFFSET_MIN + 1), None);
        assert_eq!(checked_civil_from_unix(0, MIN_OFFSET_MIN - 1), None);
        assert!(checked_civil_from_unix(0, MAX_OFFSET_MIN).is_some());
        assert!(checked_civil_from_unix(0, MIN_OFFSET_MIN).is_some());
        let civil = Civil {
            year: 2026,
            month: 12,
            day: 15,
            hour: 17,
            minute: 5,
            second: 30,
            weekday: 2,
        };
        assert_eq!(checked_unix_from_civil(&civil, 100_000), None);
        assert_eq!(checked_unix_from_civil(&civil, i32::MIN), None);
        assert!(checked_unix_from_civil(&civil, MAX_OFFSET_MIN).is_some());
    }

    // ---- locale: C.UTF-8 is explicit English ----

    #[test]
    fn c_utf8_locale_means_english_explicitly() {
        // C.UTF-8 is the most common POSIX locale value on
        // modern Linux; it fell through as "unknown", so an
        // LC_ALL=C.UTF-8 lost to LANG=de_DE and an app-env
        // C.UTF-8 lost to a persisted preference.
        assert_eq!(
            Locale::from_env_values(&[
                Some("C.UTF-8".to_string()),
                Some("de_DE.UTF-8".to_string())
            ]),
            Locale::En
        );
        assert_eq!(
            Locale::from_env_values(&[Some("POSIX.UTF-8".to_string())]),
            Locale::En
        );
        assert_eq!(
            Locale::resolve(None, &[Some("C.UTF-8".to_string())], Some(Locale::Es), &[]),
            Locale::En
        );
        // A merely C-prefixed unknown still falls through.
        assert_eq!(
            Locale::from_env_values(&[
                Some("cs_CZ.UTF-8".to_string()),
                Some("fr_FR.UTF-8".to_string())
            ]),
            Locale::Fr
        );
    }

    // ---- weekday honesty at saturated day counts ----

    #[test]
    fn date_formatters_check_weekday_without_saturation() {
        // days_from_civil saturates at i64 extremes, so the
        // round-2 weekday check compared against the saturated
        // count: year i64::MIN Jan 1 is truly a Sunday, but
        // the saturated count says Wednesday and the lie
        // printed. The check must use the wide count.
        let lying = Civil {
            year: i64::MIN,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            weekday: 3,
        };
        assert_eq!(format_date_long(&lying), "Invalid date");
        assert_eq!(Locale::En.format_date_long(&lying), "Invalid date");
        let honest = Civil {
            weekday: 0,
            ..lying
        };
        assert!(
            format_date_long(&honest).starts_with("Sunday, 1 January"),
            "{}",
            format_date_long(&honest)
        );
        // Locale formatting also printed BC years raw (-43,
        // year 0) where time::format_date_long labels them.
        let caesar = Civil {
            year: -43,
            month: 3,
            day: 15,
            hour: 0,
            minute: 0,
            second: 0,
            weekday: 5, // proleptic Gregorian Friday
        };
        let text = Locale::En.format_date_long(&caesar);
        assert!(text.ends_with("44 BC"), "{text}");
    }

    // ---- DST: UTC+15:00 does not exist ----

    #[test]
    fn dst_rule_cities_cannot_exceed_the_last_offset() {
        // valid_std_offset allowed +14:00 for every rule, so a
        // hand-built New Zealand city at std +840 reported a
        // checked summer offset of +900 (UTC+15:00).
        let fake = WorldCity {
            name: "Auckland",
            country: "Nowhere",
            offset_min: 840,
            lat_deg: -36.8,
            lon_deg: 174.8,
            aliases: "",
        };
        // 2026-01-15 12:00 UTC, NZ summer.
        let summer = 1_768_478_400;
        assert_eq!(effective_offset_checked(&fake, summer), None);
        assert_eq!(is_dst_checked(DstRule::NewZealand, 840, summer), None);
        assert_eq!(resolve_local(&fake, 2026, 1, 15, 12, 0, 0), None);
        // A catalogue name at a non-catalogue offset is
        // forged identity and refuses (proof 18); the real
        // Auckland (+12:00 std) answers +13:00 in summer.
        let chatham_like = WorldCity {
            offset_min: 780,
            ..fake
        };
        assert_eq!(effective_offset_checked(&chatham_like, summer), None);
        assert_eq!(
            effective_offset_checked(city("Auckland"), summer),
            Some((780, true))
        );
        // A fixed +14:00 city (Kiritimati) is untouched.
        assert_eq!(
            effective_offset_checked(city("Kiritimati"), summer),
            Some((840, false))
        );
    }

    // ---- persistence: a far-future end poisons the store ----

    #[test]
    fn running_end_beyond_duration_cannot_poison_the_store() {
        // The loader bounded a running timer's end only by
        // year 9999, so a 60s timer ending then loaded fine;
        // the next save wrote remaining_ms(now) >> duration,
        // which the loader refuses -- in BOTH primary and
        // backup, destroying the store. Same for focus.
        let now_ms = 1_768_478_400_000;
        let text = format!(
            "crabby-clock-store 5\nseen {}\nprefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\ntimer 1 60000 running 60000 {MAX_UNIX_MS} 1 0 Tea\n",
            now_ms / 1000
        );
        assert!(deserialize_store(&text, now_ms).is_err());
        let text = format!(
            "crabby-clock-store 5\nseen {}\nprefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\nfocus 25 5 15 4 focus 0 0 0 running 1500000 {MAX_UNIX_MS} 0 0 20454\n",
            now_ms / 1000
        );
        assert!(deserialize_store(&text, now_ms).is_err());
        // An honest running timer (end within its duration,
        // plus clock-skew slack) still loads.
        let text = format!(
            "crabby-clock-store 5\nseen {}\nprefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\ntimer 1 60000 running 60000 {} 1 0 Tea\n",
            now_ms / 1000,
            now_ms + 60_000
        );
        assert!(deserialize_store(&text, now_ms).is_ok());
        // And save refuses such state before touching files,
        // however it was constructed in memory.
        let timer = CountdownTimer::restore(
            1,
            "Tea",
            60_000,
            TimerState::Running,
            60_000,
            Some(MAX_UNIX_MS),
            now_ms,
        );
        let store = Store {
            timers: vec![timer],
            ..Store::default()
        };
        // Proof 16: restore clamps the far-future end to
        // now + duration, so the state is honest and saves
        // and reloads instead of poisoning the store.
        assert!(store.timers[0].remaining_ms(now_ms) <= 60_000);
        let path = std::env::temp_dir().join("crabby-clock-proof3-poison.store");
        let _ = std::fs::remove_file(&path);
        assert!(save_store_full(&store, now_ms, &path).is_ok());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(crate::persist::backup_path(&path));
    }

    // ---- batch 2: leap parsers, calendars, agent consistency ----

    #[test]
    fn oncalendar_next_does_not_skip_a_listed_current_year() {
        // The jump-to-future-year optimisation fired whenever
        // any listed year was ahead, skipping a listed
        // current year that still had matches.
        let jan1_2026 = 1_767_225_600;
        let next = oncalendar_next15("2026,2028-12-25 00:00:00", jan1_2026, 0).unwrap();
        assert_eq!(next, jan1_2026 + 358 * 86_400); // 2026-12-25
    }

    #[test]
    fn tle_parser_refuses_corrupt_fields_instead_of_fabricating() {
        // Checksum-valid hostile pair: garbage mean-motion
        // derivative / B* / eccentricity / rev number used to
        // become fabricated 0.0/0 (a circular orbit).
        let l1 = "1 25544U 98067A   08264.51782528 GARBAGE!!   00000-0 ABCDEFGH 0  2923";
        let l2 = "2 25544  51.6416 247.4627          69.9862  25.2906 15.72125391ABCDE7";
        assert!(tle_parse15(l1, l2).is_none());
        let good1 = "1 25544U 98067A   08264.51782528 -.00002182  00000-0 -11606-4 0  2927";
        let good2 = "2 25544  51.6416 247.4627 0006703  69.9862  25.2906 15.72125391563535";
        assert!(tle_parse15(good1, good2).is_some());
        // Trailing garbage after column 69.
        assert!(tle_parse15(&format!("{good1}GARBAGE"), good2).is_none());
        // Epoch day 367 does not exist even in a leap year;
        // day 366.x does not exist in a common year.
        let fix = |line: &str| -> String {
            let mut line = line.to_string();
            let sum = tle_checksum15(&line).unwrap();
            line.replace_range(68..69, &sum.to_string());
            line
        };
        let day367 = fix(&good1.replace("08264.51782528", "08367.00000000"));
        assert!(tle_parse15(&day367, good2).is_none());
        let day366_common = fix(&good1.replace("08264.51782528", "09366.50000000"));
        assert!(tle_parse15(&day366_common, good2).is_none());
        let day366_leap = fix(&good1.replace("08264.51782528", "08366.50000000"));
        assert!(tle_parse15(&day366_leap, good2).is_some());
    }

    #[test]
    fn go_duration_huge_fraction_does_not_overflow() {
        // Unchecked i128 contribution += panicked in debug.
        assert_eq!(
            parse_go_duration15("170141183460469231731687303715884.999999ms"),
            None
        );
    }

    #[test]
    fn drop_frame_timecode_refuses_huge_frame_counts() {
        // The drop adjustment overflowed before the day bound
        // was checked: panic in debug, fabricated label in
        // release.
        assert_eq!(frames_to_timecode(i64::MAX, FrameRate::Fps2997Drop), None);
        assert_eq!(frames_to_timecode(i64::MAX, FrameRate::Fps5994Drop), None);
        assert!(frames_to_timecode(0, FrameRate::Fps2997Drop).is_some());
    }

    #[test]
    fn world_calendar_refuses_forged_dates_and_huge_years() {
        // A hand-built 2026-02-30 produced readings for
        // 1970-01-01 (the to_days fallback) instead of None.
        let forged = CivilDate {
            year: 2026,
            month: 2,
            day: 30,
        };
        let world = world_calendar(forged);
        assert!(world.julian.is_none() && world.hebrew.is_none() && world.mayan.is_none());
        assert!(mayan_from_gregorian(forged).is_none());
        assert!(CalendarKind::Hebrew.from_gregorian(forged).is_none());
        // Leap helpers overflowed on huge years.
        assert_eq!(CalendarKind::Hebrew.days_in_month(i64::MAX, 1), None);
        assert_eq!(
            CalendarKind::IslamicTabular.days_in_month(i64::MAX, 12),
            None
        );
        let _ = CalendarKind::Hebrew.is_leap_year(i64::MAX);
        let _ = CalendarKind::IslamicTabular.is_leap_year(i64::MIN);
    }

    #[test]
    fn roster_rest_between_extreme_shifts_does_not_overflow() {
        let shifts = vec![
            ShiftSpan {
                start_min: i64::MIN,
                end_min: i64::MIN + 60,
                night: true,
            },
            ShiftSpan {
                start_min: i64::MAX - 60,
                end_min: i64::MAX,
                night: true,
            },
        ];
        // Proof 21 bounds rules to a year of consecutive
        // nights; 366 still exercises the saturating path
        // this fixture was built for.
        let rules = FatigueRules {
            max_consecutive_nights: 366,
            ..FatigueRules::default()
        };
        let report = evaluate_roster(&shifts, &rules).unwrap();
        assert!(
            report.violations.iter().all(|v| v.measured_min >= 0),
            "fabricated overlap: {:?}",
            report.violations
        );
    }

    fn control_api() -> AgentApi {
        AgentApi::new(
            vec![],
            vec![],
            60,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        )
    }

    #[test]
    fn agent_actions_cannot_create_unpersistable_state() {
        let now = 1_797_372_330;
        // configure_focus below the completed-in-set count
        // reported Ok but persistence then refused every save.
        let mut focus = FocusSession::default();
        for _ in 0..3 {
            focus.skip(); // focus -> break, completed_in_set grows
            focus.skip(); // break -> focus
        }
        assert_eq!(focus.completed_in_set, 3);
        focus.configure(25, 5, 15, 2);
        assert!(focus.completed_in_set < focus.cycles_before_long);
        let store = Store {
            focus: Some(focus),
            ..Store::default()
        };
        let path = std::env::temp_dir().join("crabby-clock-proof3-focus.store");
        assert!(save_store_full(&store, now * 1000, &path).is_ok());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(crate::persist::backup_path(&path));

        // set_timer_cycles on a finished timer below its done
        // count left cycles_done > cycles_total (unpersistable).
        let mut api = control_api();
        let id = api.add_timer("Tea", 60_000, true, now).unwrap();
        api.set_timer_cycles(id, 5, true, now).unwrap();
        api.start_timer(id, true, now).unwrap();
        // Drive it to finished via the model poll path.
        let timer = api.timers.iter_mut().find(|t| t.id == id).unwrap();
        assert!(timer.poll(now * 1000 + 5 * 60_000));
        assert_eq!(timer.state, TimerState::Finished);
        assert!(api.set_timer_cycles(id, 1, true, now).is_err());
        assert!(api.set_timer_cycles(id, 5, true, now).is_ok());

        // skip_focus overflowed on extreme now (debug panic).
        let mut api = control_api();
        assert!(api.skip_focus(true, i64::MAX).is_ok());
    }

    #[test]
    fn store_refuses_impossible_persisted_states() {
        let now_ms = 1_768_478_400_000;
        // Zero-duration timer: every creator rejects zero.
        let text = "crabby-clock-store 5\nseen 1768478400\ntimer 1 0 idle 0 -1 999 0 Zero\n";
        assert!(deserialize_store(text, now_ms).is_err());
        // Stopwatch accumulated below its last lap total.
        let text = "crabby-clock-store 5\nseen 1768478400\nstopwatch 0 -1\nlap 60000 60000\n";
        assert!(deserialize_store(text, now_ms).is_err());
        // Focus completed_in_set beyond completed_total.
        let text = "crabby-clock-store 5\nseen 1768478400\nfocus 25 5 15 4 focus 3 0 0 idle 1500000 -1 0 0 20000\n";
        assert!(deserialize_store(text, now_ms).is_err());
    }
}
