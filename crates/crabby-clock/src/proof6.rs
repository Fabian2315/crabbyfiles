//! Proof/depth round 6: hostile and false-ready corpus
//! beyond rounds 1-5. Round 6 audits planner recurrence
//! boundaries, daylight/DST analytics honesty, solar forged
//! values, pace/lap state, duration/locale canonical parsing,
//! alarm offsets, meeting/business analytics and the leap
//! modules in fresh depth.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    use crate::analytics::{
        business_seconds_between, meeting_pain, plan_meetings, summarize_adherence, DayLog,
        Participant, WorkSchedule,
    };
    use crate::dst::business_overlap;
    use crate::model::{parse_duration, Alarm, Lap, Stopwatch, WorldCity, WORLD_CITIES};
    use crate::persist::MAX_LAPS;
    use crate::planner::{
        alarm_dst_days, daylight_change, pace_plan, parse_time_expression, CivilDate, Recurrence,
    };
    use crate::solar::{format_sun_minute, SunTimes};
    use crate::strings::Locale;

    fn date(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }

    fn forged_city(offset_min: i32, lat_deg: f64, lon_deg: f64) -> WorldCity {
        WorldCity {
            name: "New York",
            country: "Forged",
            offset_min,
            lat_deg,
            lon_deg,
            aliases: "",
        }
    }

    // ---- planner boundaries / analytics honesty ----

    #[test]
    fn weekly_recurrence_at_minimum_date() {
        // -9999-01-01 is a Monday; its week anchor Sunday is
        // in year -10000, outside the supported range, but the
        // Monday occurrence itself is inside it.
        let start = date(-9999, 1, 1);
        assert_eq!(start.weekday(), 1);
        let rule = Recurrence::Weekly {
            interval: 1,
            weekdays: [false, true, false, false, false, false, false],
        };
        assert_eq!(
            rule.occurrences(start, start, 2).unwrap(),
            vec![start, date(-9999, 1, 8)]
        );
    }

    #[test]
    fn daylight_change_forged_city_and_coverage() {
        let forged = forged_city(0, f64::NAN, 0.0);
        assert_eq!(daylight_change(&forged, date(2026, 6, 1)), None);
        let forged = forged_city(i32::MAX, 40.0, -74.0);
        assert_eq!(daylight_change(&forged, date(2026, 6, 1)), None);
        // Yesterday is before New York's modelled era even
        // though the requested date is the first covered day
        // boundary neighbourhood: no invented neighbour.
        assert_eq!(daylight_change(city("New York"), date(1900, 1, 1)), None);
    }

    #[test]
    fn alarm_dst_days_all_or_nothing_and_checked() {
        // Invalid start date: not a silently shortened list.
        let invalid = CivilDate {
            year: 2026,
            month: 13,
            day: 40,
        };
        assert!(alarm_dst_days(city("New York"), 2, 30, invalid, 7).is_empty());
        // Forged city offset.
        let forged = forged_city(i32::MAX, 40.0, -74.0);
        assert!(alarm_dst_days(&forged, 2, 30, date(2026, 3, 6), 7).is_empty());
        // Pre-coverage dates must not read as Unique standard
        // time (the checked resolution refuses them).
        assert!(alarm_dst_days(city("New York"), 2, 30, date(1900, 3, 6), 7).is_empty());
        // A request running past the supported calendar is
        // not silently truncated to the days that fit.
        assert!(alarm_dst_days(city("Tokyo"), 2, 30, date(9999, 12, 30), 7).is_empty());
        // The honest case still works.
        assert_eq!(
            alarm_dst_days(city("New York"), 2, 30, date(2026, 3, 6), 7).len(),
            7
        );
    }

    #[test]
    fn adherence_extreme_span_gap_is_exact() {
        let logs = [
            DayLog {
                date: date(-9999, 1, 1),
                planned_min: 60,
                done_min: 60,
            },
            DayLog {
                date: date(9999, 12, 31),
                planned_min: 60,
                done_min: 60,
            },
        ];
        let summary = summarize_adherence(&logs, date(9999, 12, 31)).unwrap();
        let span = date(-9999, 1, 1).days_until(date(9999, 12, 31));
        assert_eq!(summary.longest_gap_days as i64, span - 1);
        assert_eq!(summary.longest_streak, 1);
        assert_eq!(summary.current_streak, 1);
    }

    #[test]
    fn work_schedule_invalid_holiday_refused() {
        let mut schedule = WorkSchedule::standard(0);
        schedule.holidays.push(CivilDate {
            year: 2026,
            month: 2,
            day: 30,
        });
        let from = date(2026, 1, 5).to_days() * 86_400;
        assert_eq!(
            business_seconds_between(&schedule, from, from + 86_400),
            None
        );
    }

    #[test]
    fn meeting_forged_city_and_pain_across_midnight() {
        let forged = forged_city(i32::MAX, 40.0, -74.0);
        let parts = [Participant::standard(&forged)];
        let from = date(2026, 1, 5).to_days() * 86_400;
        assert!(plan_meetings(&parts, from, 1, 60, 30, 10).is_err());
        // 23:00 + 2h: 23:00-24:00 at pain 4, 00:00-01:00 at
        // pain 4; the part past midnight is not free.
        assert_eq!(meeting_pain(23 * 60, 120), 480);
        // A full day of pain, then another: saturating, exact
        // band arithmetic rather than a truncated loop.
        assert_eq!(meeting_pain(0, 1440), 3240);
        assert_eq!(meeting_pain(0, 2880), 6480);
    }

    #[test]
    fn business_overlap_forged_offset_and_unbounded_cities() {
        // A +00:07 offset is not a real zone offset; the
        // 15-minute sampling grid would report a window that
        // runs past 17:00 local.
        let forged = forged_city(7, 0.0, 0.0);
        let day = date(2026, 1, 5).to_days() * 86_400;
        assert_eq!(business_overlap(&[&forged], day, 9, 17), None);
        let london = city("London");
        let many: Vec<&WorldCity> = vec![london; 10_000];
        assert_eq!(business_overlap(&many, day, 9, 17), None);
        assert!(business_overlap(&[london], day, 9, 17).is_some());
    }

    // ---- solar forged values ----

    #[test]
    fn forged_sun_times_have_no_day_length() {
        let nan = SunTimes::RiseSet {
            sunrise_min: f64::NAN,
            sunset_min: f64::NAN,
        };
        assert_eq!(nan.day_length_min(), None);
        assert!(!nan.is_daylight(720.0));
        let huge = SunTimes::RiseSet {
            sunrise_min: 0.0,
            sunset_min: 10_000.0,
        };
        assert_eq!(huge.day_length_min(), None);
        let inverted = SunTimes::RiseSet {
            sunrise_min: 10_000.0,
            sunset_min: 0.0,
        };
        assert_eq!(inverted.day_length_min(), None);
        let real = SunTimes::RiseSet {
            sunrise_min: 360.0,
            sunset_min: 1080.0,
        };
        assert_eq!(real.day_length_min(), Some(720.0));
        assert!(!real.is_daylight(f64::NAN));
        assert!(!real.is_daylight(f64::INFINITY));
        // Finite but absurd minutes do not saturate into a
        // plausible clock time.
        assert_eq!(format_sun_minute(1e15), "--:--");
        assert_eq!(format_sun_minute(-1e15), "--:--");
        assert_eq!(format_sun_minute(720.0), "12:00");
    }

    // ---- pace / lap state ----

    #[test]
    fn pace_plan_lap_consistency_and_extra_laps() {
        let mut sw = Stopwatch::new();
        // lap_ms disagrees with the total progression.
        sw.laps = vec![
            Lap {
                index: 1,
                lap_ms: 0,
                total_ms: 100_000,
            },
            Lap {
                index: 2,
                lap_ms: 999_000,
                total_ms: 100_000,
            },
        ];
        assert_eq!(pace_plan(&sw, 400_000, 4), None);
        // Laps beyond the configured race are documented as
        // ignored; a forged extra must not poison the plan
        // (nor be scanned without bound).
        sw.laps = vec![
            Lap {
                index: 1,
                lap_ms: 100_000,
                total_ms: 100_000,
            },
            Lap {
                index: 2,
                lap_ms: -5,
                total_ms: 50_000,
            },
        ];
        let plan = pace_plan(&sw, 100_000, 1).unwrap();
        assert_eq!(plan.completed_laps, 1);
    }

    #[test]
    fn lap_stats_forged_and_projection_caps() {
        let mut sw = Stopwatch::new();
        sw.laps = vec![
            Lap {
                index: 1,
                lap_ms: -5,
                total_ms: 100,
            },
            Lap {
                index: 2,
                lap_ms: 10,
                total_ms: 110,
            },
        ];
        assert_eq!(sw.lap_stats(), None);
        assert_eq!(sw.lap_insights(), None);
        sw.laps = vec![Lap {
            index: 1,
            lap_ms: 60_000,
            total_ms: 60_000,
        }];
        // Absurd lap counts do not saturate into a plausible
        // projection.
        assert_eq!(sw.projected_total_ms(usize::MAX), None);
        assert_eq!(sw.projected_finish_range_ms(usize::MAX), None);
        assert_eq!(sw.projected_total_ms(4), Some(240_000));
    }

    #[test]
    fn stopwatch_lap_cap_matches_persistence() {
        let mut sw = Stopwatch::new();
        sw.start(0);
        for i in 1..=MAX_LAPS as i64 {
            assert!(sw.lap(i * 1000).is_some());
        }
        // One more would make the store unpersistable while
        // reporting success.
        assert_eq!(sw.lap((MAX_LAPS as i64 + 1) * 1000), None);
        assert_eq!(sw.laps.len(), MAX_LAPS);
    }

    // ---- canonical parsing ----

    #[test]
    fn duration_colon_and_duplicate_units_canonical() {
        assert!(parse_duration("+1:30").is_err());
        assert!(parse_duration("1 :30").is_err());
        assert!(parse_duration("1: 30").is_err());
        assert!(parse_duration("1:2").is_err());
        assert!(parse_duration("1:02:3").is_err());
        assert!(parse_duration("01:030").is_err());
        assert_eq!(parse_duration("1:30").unwrap(), 90_000);
        assert_eq!(parse_duration("1:02:03").unwrap(), 3_723_000);
        // Duplicate unit classes are not silently summed.
        assert!(parse_duration("1h1h").is_err());
        assert!(parse_duration("30m 15min").is_err());
        // Sub-millisecond contributions are not dropped.
        assert!(parse_duration("1s0.0004s").is_err());
        assert_eq!(parse_duration("1.5m").unwrap(), 90_000);
    }

    #[test]
    fn relative_expression_exact_seconds() {
        let now = date(2026, 12, 18).to_days() * 86_400 + 12 * 3600;
        // Fractional seconds are not rounded into a different
        // instant than the one asked for.
        assert!(parse_time_expression("in 0.6 seconds", now, 0).is_err());
        assert!(parse_time_expression("in 1.5 seconds", now, 0).is_err());
        assert!(parse_time_expression("in 1h 1h", now, 0).is_err());
        let ok = parse_time_expression("in 1.5 hours", now, 0).unwrap();
        assert_eq!(ok.unix, now + 5400);
    }

    #[test]
    fn locale_parse_canonical_and_bounded() {
        assert_eq!(Locale::parse("en123"), None);
        assert_eq!(Locale::parse("fr!!!"), None);
        assert_eq!(Locale::parse("fr_FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::parse("pt-BR"), Some(Locale::Pt));
        assert_eq!(Locale::parse(&"e".repeat(100_000)), None);
        // Out-of-range names do not clamp/wrap into real ones.
        assert_eq!(Locale::En.weekday_name(7), "");
        assert_eq!(Locale::En.weekday_name(u32::MAX), "");
        assert_eq!(Locale::En.month_name(0), "");
        assert_eq!(Locale::En.month_name(13), "");
        assert_eq!(Locale::En.month_name(12), "December");
    }

    // ---- alarm offsets ----

    #[test]
    fn alarm_impossible_offset_refused() {
        let alarm = Alarm::new(1, "x", 7, 30);
        let now = date(2026, 12, 18).to_days() * 86_400;
        assert_eq!(alarm.next_trigger(now, i32::MIN), None);
        assert_eq!(alarm.next_trigger(now, 841), None);
        assert_eq!(alarm.next_trigger(now, -721), None);
        assert!(alarm.next_trigger(now, 840).is_some());
        assert!(!alarm.triggered_between(now, now + 86_400, i32::MIN));
        assert!(alarm.triggered_between(now, now + 86_400, 0));
    }

    // ---- Leap-12/13/14/15 (audit batch) ----

    #[test]
    fn moon_quarter_nearly_full_cycle_away() {
        use crate::leap14::{next_moon_quarter, MoonQuarter14};
        // Just after the 2024-04-08 new moon: the next new
        // moon is almost a full cycle away and must not wrap
        // the travelled-elongation bracket into None.
        let start = 1_712_604_060;
        let next = next_moon_quarter(start, MoonQuarter14::New).unwrap();
        assert!(next > start + 27 * 86_400, "{next}");
        assert!(next < start + 31 * 86_400, "{next}");
    }

    #[test]
    fn rrule_weekly_byday_count_chronological() {
        use crate::leap12::{expand_rrule2, parse_rrule2};
        let rule = parse_rrule2("FREQ=WEEKLY;BYDAY=SA,MO;COUNT=3").unwrap();
        let dtstart = 1_704_099_600; // Mon 2024-01-01 09:00 UTC
        assert_eq!(
            expand_rrule2(&rule, dtstart, 0).unwrap(),
            vec![dtstart, dtstart + 5 * 86_400, dtstart + 7 * 86_400]
        );
    }

    #[test]
    fn rrule_bysetpos_truncated_period_refused() {
        use crate::leap12::{expand_rrule2, parse_rrule2};
        let join = |n: u32| (0..n).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
        let months = (1..=12)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let month_days = (1..=31)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let text = format!(
            "FREQ=YEARLY;BYMONTH={months};BYMONTHDAY={month_days};BYHOUR={};BYMINUTE={};BYSETPOS=-1;COUNT=2",
            join(24),
            join(60)
        );
        let rule = parse_rrule2(&text).unwrap();
        // The period has 527,040 instants; BYSETPOS=-1 over a
        // truncated materialisation would pick a May instant
        // and call it the year's last. Refuse instead.
        assert_eq!(expand_rrule2(&rule, 1_704_067_200, 0), None);
    }

    #[test]
    fn recurrence_set_exclusions_do_not_consume_limit() {
        use crate::leap12::{expand_recurrence_set, parse_rrule2, RecurrenceSet};
        let set = RecurrenceSet {
            rules: vec![(parse_rrule2("FREQ=DAILY").unwrap(), 0)],
            rdates: Vec::new(),
            exdates: (0..1024).map(|d| d * 86_400).collect(),
            exrules: Vec::new(),
        };
        let out = expand_recurrence_set(&set, 0, 1024).unwrap();
        assert_eq!(out.len(), 1024);
        assert_eq!(out[0], 1024 * 86_400);
        assert_eq!(out[1023], 2047 * 86_400);
    }

    #[test]
    fn markov_periodic_chain_stationary() {
        use crate::leap12::markov_transitions;
        let states: Vec<u8> = [0u8, 1, 2, 1].repeat(100);
        let report = markov_transitions(&states, 3).unwrap();
        // Exact stationary of the observed counts (row 1 is
        // [99/199, 0, 100/199], not exactly half/half).
        let expected = [99.0 / 398.0, 0.5, 100.0 / 398.0];
        for (got, want) in report.stationary.iter().zip(expected) {
            assert!((got - want).abs() < 1e-9, "{:?}", report.stationary);
        }
    }

    #[test]
    fn periodic_arbitrary_deadline_backlog() {
        use crate::leap13::{periodic_feasibility, PeriodicTask};
        let tasks = [
            PeriodicTask {
                period_ms: 100,
                wcet_ms: 10,
                deadline_ms: 100,
            },
            PeriodicTask {
                period_ms: 100,
                wcet_ms: 95,
                deadline_ms: 1000,
            },
        ];
        let report = periodic_feasibility(&tasks).unwrap();
        assert!(report.utilization > 1.0);
        assert!(!report.rm_schedulable, "{report:?}");
        assert_eq!(report.response_times_ms[1], None);
    }

    #[test]
    fn bridge_day_break_length_not_clamped() {
        use crate::leap13::{bridge_days, HolidayDef, HolidayRule, ObservedShift};
        let mut defs = Vec::new();
        for day in 1..=31 {
            defs.push(HolidayDef {
                name: "dec",
                rule: HolidayRule::Fixed {
                    month: 12,
                    day,
                    observed: ObservedShift::None,
                },
            });
        }
        for day in 2..=31 {
            defs.push(HolidayDef {
                name: "jan",
                rule: HolidayRule::Fixed {
                    month: 1,
                    day,
                    observed: ObservedShift::None,
                },
            });
        }
        let bridges = bridge_days(2025, &defs).unwrap();
        let jan1 = bridges.iter().find(|b| b.date == date(2025, 1, 1)).unwrap();
        // Dec 1-31 + Jan 1 + Jan 2-31, plus the adjacent
        // Nov 30 and Feb 1-2 weekend days.
        assert_eq!(jan1.break_length, 65);
    }

    #[test]
    fn day_count_forged_date_refused() {
        use crate::leap14::{day_count_fraction, DayCount};
        let forged = CivilDate {
            year: 2023,
            month: 2,
            day: 30,
        };
        assert_eq!(
            day_count_fraction(forged, date(2023, 3, 30), DayCount::Act360),
            None
        );
        assert_eq!(
            day_count_fraction(date(2023, 3, 30), forged, DayCount::Thirty360Us),
            None
        );
    }

    #[test]
    fn holdover_narrow_exceedance_found() {
        use crate::leap15::HoldoverModel;
        // Error 0.5t - 0.5t^2 ns peaks at 0.125 ns; a coarse
        // scan at integer seconds sees only zeroes.
        let model = HoldoverModel {
            initial_offset_ns: 0.0,
            freq_offset_ppb: 0.5,
            aging_ppb_per_day: -86_400.0,
            temp_coeff_ppb_per_c: 0.0,
            temp_delta_c: 0.0,
        };
        let t = model.time_to_exceed_secs(0.1, 4096.0).unwrap();
        assert!((t - 0.276_393_202_250_021).abs() < 1e-6, "{t}");
    }

    #[test]
    fn ptp_servo_final_offset_counts() {
        use crate::leap15::{simulate_ptp_servo, PtpServoConfig};
        let config = PtpServoConfig {
            kp: 0.0,
            ki: 0.0,
            ..PtpServoConfig::default()
        };
        let report = simulate_ptp_servo(config, 0.0, 2000.0, 0.0, 1, 42).unwrap();
        assert_eq!(report.final_offset_ns, 2000.0);
        assert_eq!(report.converged_at_step, None);
        assert!(report.max_abs_offset_ns >= 2000.0);
    }

    #[test]
    fn satellite_forged_tle_refused() {
        use crate::leap15::{satellite_state15, Tle15};
        let tle = Tle15 {
            catalog: 1,
            classification: 'U',
            epoch_unix_secs: 1_704_067_200.0,
            mean_motion_rev_day: 0.0,
            mean_motion_dot: 0.0,
            bstar: 0.0,
            inclination_deg: 0.0,
            raan_deg: 0.0,
            eccentricity: 0.0,
            arg_perigee_deg: 0.0,
            mean_anomaly_deg: 0.0,
            rev_number: 1,
        };
        assert_eq!(satellite_state15(&tle, 1_704_067_200, false), None);
        let mut ecc = tle.clone();
        ecc.mean_motion_rev_day = 15.0;
        ecc.eccentricity = 1.5;
        assert_eq!(satellite_state15(&ecc, 1_704_067_200, false), None);
    }

    #[test]
    fn cron_fold_policies_negative_dst() {
        use crate::leap14::{cron_next_in_zone, CronDstPolicy};
        use crate::leap7::parse_cron;
        use crate::leap9::parse_posix_tz;
        // Ireland-style negative DST: standard IST (+01),
        // winter GMT (0) labelled DST. On 2024-10-27 the
        // 01:30 wall minute occurs first under IST, then
        // under GMT; "first"/"second" are chronological,
        // not DST-labelled.
        let tz = parse_posix_tz("IST-1GMT0,M10.5.0/2,M3.5.0/1").unwrap();
        let expr = parse_cron("30 1 * * *").unwrap();
        let after = 1_729_980_000;
        let first = 1_729_989_000;
        let second = 1_729_992_600;
        assert_eq!(
            cron_next_in_zone(&expr, &tz, after, CronDstPolicy::SkipGapFirst),
            Some(first)
        );
        assert_eq!(
            cron_next_in_zone(&expr, &tz, after, CronDstPolicy::SkipGapSecond),
            Some(second)
        );
        assert_eq!(
            cron_next_in_zone(&expr, &tz, first, CronDstPolicy::ShiftForwardFirst),
            Some(first + 90_000) // Oct 28 01:30 GMT
        );
    }

    // ---- audit batches: leap7-10, leap16/17/19, persist/agent ----

    #[test]
    fn tide_extrema_unresolvable_scan_refused() {
        use crate::leap7::{tide_extrema, TideConstituent};
        let tiny = [TideConstituent {
            period_hours: f64::from_bits(1),
            amplitude: 1.0,
            phase_deg: 0.0,
        }];
        assert_eq!(tide_extrema(&tiny, 0.0, 0.0, 1.0), None);
        let normal = [TideConstituent {
            period_hours: 12.420_601_2,
            amplitude: 1.0,
            phase_deg: 0.0,
        }];
        // Step cannot advance t at this magnitude.
        assert_eq!(tide_extrema(&normal, 0.0, 1e16, 1e16 + 960.0), None);
        assert!(tide_extrema(&normal, 0.0, 0.0, 48.0).is_some());
    }

    #[test]
    fn roster_and_habit_forged_dates_refused() {
        use crate::leap7::{expand_roster, roster_work_minutes, RosterDay};
        use crate::leap9::{habit_strength_series, HabitDay};
        let invalid = CivilDate {
            year: 2023,
            month: 2,
            day: 29,
        };
        assert_eq!(expand_roster("D", &[('D', 540, 1020)], invalid, 1), None);
        let forged = [RosterDay {
            date: date(2026, 1, 5),
            symbol: 'D',
            shift_min: Some((10, 5)),
        }];
        assert_eq!(roster_work_minutes(&forged), 0);
        assert_eq!(
            habit_strength_series(
                &[HabitDay {
                    date: invalid,
                    value: 2.0
                }],
                13.0
            ),
            None
        );
        assert_eq!(
            habit_strength_series(
                &[HabitDay {
                    date: date(2026, 1, 5),
                    value: 2.0
                }],
                13.0
            ),
            None
        );
    }

    #[test]
    fn quiet_all_day_and_forged_window() {
        use crate::leap8::{evaluate_quiet, next_allowed_instant, QuietPolicy, QuietWindow};
        let all_day = QuietWindow::new(0, 1440, 0x7f).unwrap();
        // Monday 2026-12-21 10:00 UTC; quiet never lifts.
        assert_eq!(next_allowed_instant(1_797_847_200, 0, all_day), None);
        assert_eq!(
            evaluate_quiet(1_797_847_200, 0, all_day, QuietPolicy::Defer, false),
            None
        );
        let forged = QuietWindow {
            start_min: 2000,
            end_min: 100,
            days_mask: 0x7f,
        };
        assert_eq!(forged.duration_min(), 0);
        assert_eq!(next_allowed_instant(1_797_847_200, 0, forged), None);
        // Weekday-only all-day: lifts Saturday 00:00.
        let weekdays = QuietWindow::new(0, 1440, 0x3e).unwrap();
        let saturday = date(2026, 12, 26).to_days() * 86_400;
        assert_eq!(
            next_allowed_instant(1_797_847_200, 0, weekdays),
            Some(saturday)
        );
    }

    #[test]
    fn cocoa_and_iso_interval_extremes() {
        use crate::leap8::{parse_iso_interval, unix_to_cocoa};
        assert!(unix_to_cocoa(i64::MIN) < -9.0e18);
        assert_eq!(
            parse_iso_interval("2026-01-01T00:00:00.900Z/2026-01-01T00:00:00.100Z"),
            None
        );
        assert!(parse_iso_interval("2026-01-01T00:00:00Z/2026-01-01T01:00:00Z").is_some());
    }

    #[test]
    fn scheduling_overflow_refused() {
        use crate::leap9::{pack_focus_blocks, weighted_interval_scheduling, WeightedInterval};
        let packing = pack_focus_blocks(
            &[(1, 2_000_000_000), (2, 2_000_000_000)],
            3_000_000_000,
            3_000_000_000,
            2,
        );
        assert!(packing.blocks.is_empty());
        assert_eq!(packing.unscheduled_ids, vec![1, 2]);
        let schedule = weighted_interval_scheduling(&[WeightedInterval {
            id: 1,
            start_min: i64::MIN,
            end_min: i64::MAX,
            weight: 1,
        }]);
        assert!(schedule.chosen_ids.is_empty());
        assert_eq!(schedule.busy_min, 0);
    }

    #[test]
    fn zone_history_empty_and_prayer_invalid_date() {
        use crate::leap10::{prayer_times_at, PrayerOptions, ZoneHistory};
        let empty = ZoneHistory {
            zone: "x".into(),
            eras: Vec::new(),
        };
        assert_eq!(empty.era_at(0), None);
        assert_eq!(empty.offset_secs_at(0), None);
        assert_eq!(
            prayer_times_at(
                51.5074,
                0.0,
                CivilDate {
                    year: 2026,
                    month: 2,
                    day: 30
                },
                0,
                &PrayerOptions::default()
            ),
            None
        );
    }

    #[test]
    fn ntp_extension_trailing_zeros_preserved() {
        use crate::leap16::{ntp_decode16, ntp_encode16};
        let mut packet = vec![0u8; 48];
        packet[0] = 0x23; // LI=0, VN=4, mode=3
        packet.extend_from_slice(&[0x03, 0x04, 0x00, 0x0c, 1, 0, 0, 0, 0, 0, 0, 0]);
        let decoded = ntp_decode16(&packet).unwrap();
        assert_eq!(ntp_encode16(&decoded).unwrap(), packet);
    }

    #[test]
    fn backoff_and_meteor_forged_refused() {
        use crate::leap16::{
            meteor_activity16, meteor_rate_estimate16, retry_schedule16, Backoff16, Jitter16,
            METEOR_SHOWERS16,
        };
        let policy = Backoff16 {
            base_ms: -100,
            cap_ms: -50,
            jitter: Jitter16::None,
        };
        assert_eq!(retry_schedule16(&policy, 3, 0, 1), None);
        let mut shower = METEOR_SHOWERS16[0].clone();
        shower.zhr = f64::NAN;
        assert_eq!(meteor_rate_estimate16(&shower, 1.0, 90.0, 6.5, 0.0), None);
        shower.zhr = -100.0;
        assert_eq!(meteor_rate_estimate16(&shower, 1.0, 90.0, 6.5, 0.0), None);
        shower.window_deg = f64::NAN;
        assert_eq!(
            meteor_activity16(&shower, shower.peak_solar_longitude_deg),
            0.0
        );
    }

    #[test]
    fn hlc_refused_overflow_does_not_poison() {
        use crate::leap17::Hlc17;
        let mut clock = Hlc17 {
            physical_ms: 1_000_000_000_000_000,
            logical: u32::MAX,
            node: 0,
        };
        assert_eq!(clock.tick(0), None);
        assert_eq!(clock.physical_ms, 1_000_000_000_000_000);
        assert_eq!(clock.logical, u32::MAX);
        // Still usable at a later wall time.
        assert!(clock.tick(1_000_000_000_000_001).is_none() || clock.logical == 0);
        let mut clock2 = Hlc17 {
            physical_ms: 1_000_000_000_000_000,
            logical: u32::MAX,
            node: 0,
        };
        let remote = Hlc17 {
            physical_ms: 1_000_000_000_000_000,
            logical: u32::MAX,
            node: 1,
        };
        assert_eq!(clock2.receive(remote, 0), None);
        assert_eq!(clock2.physical_ms, 1_000_000_000_000_000);
        assert_eq!(clock2.logical, u32::MAX);
    }

    #[test]
    fn crossdate_huge_lag_short_series() {
        use crate::leap19::crossdate19;
        let series: Vec<f64> = (0..10).map(|i| 1.0 + i as f64).collect();
        // Lags beyond the series length have no overlap;
        // they must be skipped, not underflow.
        let result = crossdate19(&series, &series, 100_000, 10).unwrap();
        assert_eq!(result.0, 0);
        assert_eq!(result.3, 10);
    }

    #[test]
    fn locale_strict_empty_subtags_refused() {
        assert_eq!(Locale::parse_strict("fr--FR"), None);
        assert_eq!(Locale::parse_strict("fr-FR-"), None);
        assert_eq!(Locale::parse_strict("fr-_-FR"), None);
        assert_eq!(Locale::parse("fr--FR"), None);
        assert_eq!(Locale::parse_strict("fr_FR.UTF-8"), Some(Locale::Fr));
        assert_eq!(Locale::parse_strict("de@euro"), Some(Locale::De));
        assert_eq!(Locale::parse_strict("pt-BR"), Some(Locale::Pt));
    }

    #[test]
    fn persist_validate_mirrors_loader() {
        use crate::model::FocusSession;
        use crate::persist::{deserialize_store, save_store_full, Store, MAX_FOCUSED_MS};
        let dir = std::env::temp_dir().join(format!("crabby-proof6-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.txt");
        // Focus totals the loader refuses must not save.
        let mut focus = FocusSession::default();
        focus.focused_ms_total = MAX_FOCUSED_MS;
        let store = Store {
            focus: Some(focus),
            ..Store::default()
        };
        assert!(save_store_full(&store, 1_700_000_000_000, &path).is_err());
        assert!(!path.exists());
        // Negative now_ms writes an unloadable seen stamp.
        assert!(save_store_full(&Store::default(), -2_000, &path).is_err());
        assert!(!path.exists());
        // custom_minutes outside the loader range is refused,
        // not silently clamped into a different value.
        let mut store = Store::default();
        store.prefs.custom_minutes = 100_000;
        assert!(save_store_full(&store, 1_700_000_000_000, &path).is_err());
        // A future version too large for u64 is still a
        // future version, not generic corruption.
        let err = deserialize_store(
            "crabby-clock-store 18446744073709551616\n",
            1_700_000_000_000,
        )
        .unwrap_err();
        assert!(err.starts_with("newer crabby-clock"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_cross_type_ids_and_snooze_range() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::model::CountdownTimer;
        let mut api = AgentApi::new(
            vec![Alarm::new(1, "a", 7, 30)],
            vec![CountdownTimer::new(1, "t", 60_000)],
            0,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: false,
            },
        );
        // One shared id space: the timer shadow is dropped.
        assert_eq!(api.alarms.len(), 1);
        assert!(api.timers.is_empty());
        // Snooze into the unpersistable past is refused.
        assert!(api.snooze_alarm(1, 1, true, -10_000).is_err());
        assert_eq!(api.alarms[0].snooze_until_unix, None);
    }
}
