//! Proof/depth round 13: hostile and false-ready corpus
//! beyond rounds 1-12.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    // ---- core: analytics / model / agent ----

    #[test]
    fn proof13_business_minutes_backward_zero_at_window_start() {
        use crate::analytics::{add_business_minutes, WorkSchedule};
        // Monday 2026-01-05 09:00 UTC is exactly the window
        // start: adding 0 working minutes (either direction)
        // must return that snapped instant, not jump back to
        // Friday's close.
        let schedule = WorkSchedule::standard(0);
        let monday_open = 1_767_603_600;
        assert_eq!(
            add_business_minutes(&schedule, monday_open, 0),
            Some(monday_open)
        );
        // Backwards from inside the window still walks back.
        assert_eq!(
            add_business_minutes(&schedule, monday_open + 3600, -60),
            Some(monday_open)
        );
        // Backwards past the open lands on Friday's close
        // minus the overshoot.
        assert_eq!(
            add_business_minutes(&schedule, monday_open, -60),
            Some(monday_open - 2 * 86_400 - 17 * 3600) // Fri 16:00
        );
    }

    #[test]
    fn proof13_focus_configure_shrink_no_credit_loss() {
        use crate::model::FocusSession;
        // Shrinking a paused focus phase must not erase the
        // elapsed time from the completion credit: 24 of 25
        // minutes ran, so completion credits 25, not the
        // reconfigured 1.
        let mut focus = FocusSession::new(25, 5, 15, 4);
        focus.start(0);
        focus.pause(24 * 60_000);
        focus.configure(1, 5, 15, 4);
        focus.start(24 * 60_000);
        let end = focus.ends_at_ms().unwrap();
        assert!(focus.poll(end).is_some());
        assert_eq!(focus.focused_ms_total, 25 * 60_000);
        assert_eq!(focus.completed_total, 1);
    }

    #[test]
    fn proof13_agent_configure_paused_break_audit_honest() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::model::FocusPhase;
        // Paused in a short break: the model defers growing
        // the current phase, so the audit must not claim the
        // requested length took effect (and the undo note
        // must not be built on a change that never happened).
        let now = 1_767_225_600i64; // 2026-01-01T00:00Z
        let mut api = AgentApi::new(
            Vec::new(),
            Vec::new(),
            0,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        api.focus.phase = FocusPhase::ShortBreak;
        api.start_focus(true, now).unwrap();
        api.pause_focus(true, now + 60).unwrap();
        let result = api.configure_focus(25, 120, 15, 4, true, now + 120);
        // Either refused, or applied truthfully: the stored
        // short-break length and the audit agree.
        match result {
            Err(_) => assert_eq!(api.focus.short_break_minutes, 5),
            Ok(()) => {
                assert_eq!(api.focus.short_break_minutes, 120);
                let audit = api.audit().unwrap();
                assert!(audit.last().unwrap().detail.contains("120"));
            }
        }
    }

    #[test]
    fn proof13_alarms_ics_tz_forged_city_refused() {
        use crate::model::{alarms_ics_tz, Alarm, WorldCity};
        // A forged city offset must not mint a VTIMEZONE with
        // an impossible TZOFFSET (false-ready calendar).
        let forged = WorldCity {
            name: "Forged",
            country: "Nowhere",
            offset_min: 100_000,
            lat_deg: 0.0,
            lon_deg: 0.0,
            aliases: "",
        };
        let alarm = Alarm::new(1, "Wake", 7, 30);
        let ics = alarms_ics_tz(&[alarm], 1_767_225_600, &forged);
        assert!(!ics.contains("VTIMEZONE"), "{ics}");
        assert!(!ics.contains("VEVENT"), "{ics}");
    }

    // ---- leap6: RRULE / fiscal ----

    #[test]
    fn proof13_rrule_count_one_expands_once() {
        use crate::leap6::{expand_rrule, next_rrule_occurrence, parse_rrule};
        let dtstart = 1_767_258_000; // 2026-01-01 09:00Z
        let rule = parse_rrule("FREQ=DAILY;COUNT=1").unwrap();
        assert_eq!(expand_rrule(&rule, dtstart, 0, &[]), Some(vec![dtstart]));
        // EXDATE removing the sole occurrence leaves nothing,
        // not a second day.
        assert_eq!(
            expand_rrule(&rule, dtstart, 0, &[dtstart]),
            Some(Vec::new())
        );
        assert_eq!(next_rrule_occurrence(&rule, dtstart, 0, dtstart, &[]), None);
        // COUNT=2 still expands twice.
        let rule2 = parse_rrule("FREQ=DAILY;COUNT=2").unwrap();
        assert_eq!(
            expand_rrule(&rule2, dtstart, 0, &[]),
            Some(vec![dtstart, dtstart + 86_400])
        );
    }

    #[test]
    fn proof13_rrule_monthly_friday_thirteenth() {
        use crate::leap12::{expand_rrule2, parse_rrule2};
        use crate::leap6::{expand_rrule, parse_rrule};
        // RFC 5545: BYDAY limits when BYMONTHDAY is present
        // (the "Friday the 13th" example), it does not union
        // every Friday with every 13th. DTSTART is forced
        // first by this crate's convention.
        let dtstart = 1_767_258_000; // 2026-01-01 09:00Z
        let expected = vec![dtstart, 1_770_973_200, 1_773_392_400]; // Feb 13, Mar 13
        let rule = parse_rrule("FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13;COUNT=3").unwrap();
        assert_eq!(expand_rrule(&rule, dtstart, 0, &[]), Some(expected.clone()));
        let rule2 = parse_rrule2("FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13;COUNT=3").unwrap();
        assert_eq!(expand_rrule2(&rule2, dtstart, 0), Some(expected));
    }

    #[test]
    fn proof13_rrule2_byweekno_week_one_in_december() {
        use crate::leap12::{expand_rrule2, parse_rrule2};
        // ISO 2026-W01 Monday is 2025-12-29: a YEARLY
        // BYWEEKNO=1 rule must claim it even though its
        // calendar year differs from its ISO year.
        let dtstart = 1_748_768_400; // 2025-06-01 09:00Z
        let rule = parse_rrule2("FREQ=YEARLY;BYWEEKNO=1;BYDAY=MO;COUNT=3").unwrap();
        assert_eq!(
            expand_rrule2(&rule, dtstart, 0),
            Some(vec![dtstart, 1_766_998_800, 1_799_053_200])
        );
    }

    #[test]
    fn proof13_fiscal_date_from_period_matches_position() {
        use crate::leap6::{FiscalCalendar, FiscalYearLabel};
        use crate::planner::CivilDate;
        // Mid-month start (Oct 15): period 2 runs Nov 15..
        // Dec 14, so a "period 2, day 1" date whose position
        // reports period 1 is a false inverse.
        let cal = FiscalCalendar::new(10, 15, FiscalYearLabel::StartingYear).unwrap();
        if let Some(date) = cal.date_from_period(2026, 2, 1) {
            assert_eq!(cal.position(date).unwrap().period, 2, "{date:?}");
        }
        // Days that do lie in the named period still resolve.
        let date = cal.date_from_period(2026, 2, 20).unwrap();
        assert_eq!(date, CivilDate::new(2026, 11, 20).unwrap());
        assert_eq!(cal.position(date).unwrap().period, 2);
        // Period 1 day 15 is the fiscal new year itself.
        assert_eq!(
            cal.date_from_period(2026, 1, 15),
            CivilDate::new(2026, 10, 15)
        );
    }

    // ---- leap7: fuzzy / chronotype ----

    #[test]
    fn proof13_fuzzy_time_rounds_hour_forward() {
        use crate::leap7::fuzzy_time;
        // 58 minutes rounds to the next hour, not back to
        // the current one.
        assert_eq!(fuzzy_time(11, 58).as_deref(), Some("twelve o'clock"));
        assert_eq!(fuzzy_time(23, 58).as_deref(), Some("twelve o'clock"));
        assert_eq!(fuzzy_time(12, 58).as_deref(), Some("one o'clock"));
        assert_eq!(fuzzy_time(11, 57).as_deref(), Some("five to twelve"));
        assert_eq!(fuzzy_time(11, 0).as_deref(), Some("eleven o'clock"));
    }

    #[test]
    fn proof13_chronotype_and_social_jetlag_wrap() {
        use crate::leap7::{chronotype_from_mid_sleep, social_jetlag_min, Chronotype};
        // Daytime mid-sleep is Late, with no cliff at 12:01
        // flipping to Early.
        assert_eq!(chronotype_from_mid_sleep(720), Some(Chronotype::Late));
        assert_eq!(chronotype_from_mid_sleep(721), Some(Chronotype::Late));
        assert_eq!(chronotype_from_mid_sleep(1079), Some(Chronotype::Late));
        // After-midnight representations still classify by
        // clock time: 1500 = 01:00 (Early), 1620 = 03:00.
        assert_eq!(chronotype_from_mid_sleep(1500), Some(Chronotype::Early));
        assert_eq!(
            chronotype_from_mid_sleep(1620),
            Some(Chronotype::Intermediate)
        );
        assert_eq!(chronotype_from_mid_sleep(1440), Some(Chronotype::Early));
        // Same clock time in different day representations
        // is zero jetlag, not a full day.
        assert_eq!(social_jetlag_min(180, 1620), Some(0));
        assert_eq!(social_jetlag_min(1500, 1620), Some(120));
        assert_eq!(social_jetlag_min(60, 1380), Some(120));
    }

    // ---- leap8: spreadsheet serials ----

    #[test]
    fn proof13_excel_serial_max_not_year_10000() {
        use crate::leap8::{
            excel_1900_serial_to_unix, excel_1904_serial_to_unix, ole_date_to_unix,
            unix_to_excel_1900_serial, unix_to_excel_1904_serial, unix_to_ole_date,
        };
        // The inclusive integer caps landed on 10000-01-01,
        // a day past every spreadsheet's maximum.
        assert_eq!(excel_1900_serial_to_unix(2_958_466.0), None);
        assert_eq!(excel_1904_serial_to_unix(2_957_004.0), None);
        assert_eq!(ole_date_to_unix(2_958_466.0), None);
        // The last real instant still converts both ways.
        let max_unix = 253_402_300_799; // 9999-12-31T23:59:59Z
        for serial in [
            unix_to_excel_1900_serial(max_unix),
            unix_to_excel_1904_serial(max_unix),
            unix_to_ole_date(max_unix),
        ] {
            assert!(serial.is_some());
        }
        assert_eq!(
            excel_1900_serial_to_unix(unix_to_excel_1900_serial(max_unix).unwrap()),
            Some(max_unix)
        );
        // And the inverses refuse the first unrepresentable
        // instant instead of minting the out-of-range serial.
        assert_eq!(unix_to_excel_1900_serial(max_unix + 1), None);
        assert_eq!(unix_to_excel_1904_serial(max_unix + 1), None);
        assert_eq!(unix_to_ole_date(max_unix + 1), None);
    }

    // ---- leap9: TZif footer / ICS busy ----

    #[test]
    fn proof13_tzif_footer_only_zone_applies_dst() {
        use crate::leap9::{resolve_local_tzif, LocalTimeResolution, TzType, TzifZone};
        use crate::planner::CivilDate;
        // A footer-only zone (zero recorded transitions) is
        // still governed by its POSIX footer in July.
        let zone = TzifZone {
            version: 2,
            transitions: Vec::new(),
            types: vec![TzType {
                offset_secs: -18_000,
                is_dst: false,
                abbrev: "EST".into(),
            }],
            leap_seconds: Vec::new(),
            footer: Some("EST5EDT,M3.2.0,M11.1.0".into()),
        };
        let july = zone.type_at(1_782_907_200).unwrap(); // 2026-07-01T12:00Z
        assert_eq!(july.offset_secs, -14_400);
        assert!(july.is_dst);
        // Winter stays standard.
        let jan = zone.type_at(1_767_225_600).unwrap();
        assert_eq!(jan.offset_secs, -18_000);
        // Local noon in July resolves at the DST offset.
        assert_eq!(
            resolve_local_tzif(&zone, CivilDate::new(2026, 7, 1).unwrap(), 43_200),
            Some(LocalTimeResolution::Unique(1_782_921_600)) // 16:00Z
        );
        // Distinct offsets include the footer DST offset.
        assert!(zone.distinct_offsets().contains(&-14_400));
    }

    #[test]
    fn proof13_ics_busy_not_truncated_at_occurrence_cap() {
        use crate::leap9::{ics_busy_intervals, ics_busy_secs, ics_free_slots, parse_ics};
        // A daily event over two years has 730 occurrences;
        // stopping at the 512-occurrence expansion cap
        // invented ~7 months of free time.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n\
                    BEGIN:VEVENT\r\nUID:daily\r\nDTSTART:20260101T090000Z\r\n\
                    DTEND:20260101T100000Z\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\n\
                    END:VCALENDAR\r\n";
        let cal = parse_ics(text, 0).unwrap();
        let from = 1_767_225_600; // 2026-01-01T00:00Z
        let to = from + 730 * 86_400; // 2028-01-01T00:00Z
        let busy = ics_busy_intervals(&cal, from, to, 0);
        assert_eq!(busy.len(), 730);
        assert_eq!(ics_busy_secs(&cal, from, to, 0), 730 * 3600);
        // No free slot may swallow a busy hour: every free
        // gap ends by the next 09:00.
        for gap in ics_free_slots(&cal, from, to, 3600, 0) {
            assert!(gap.len_secs() <= 23 * 3600, "{gap:?}");
        }
    }

    // ---- leap10: roster / lap pace ----

    #[test]
    fn proof13_roster_nested_overlap_no_rest() {
        use crate::leap10::{evaluate_roster, FatigueRules, ShiftSpan, ViolationKind};
        // Shift 2 sits inside shift 0 even though it starts
        // after shift 1 ends: rest is measured from the
        // latest end so far, not the previous shift's end.
        let shifts = [
            ShiftSpan {
                start_min: 0,
                end_min: 1440,
                night: false,
            },
            ShiftSpan {
                start_min: 60,
                end_min: 120,
                night: false,
            },
            ShiftSpan {
                start_min: 180,
                end_min: 240,
                night: false,
            },
        ];
        let report = evaluate_roster(&shifts, &FatigueRules::default()).unwrap();
        let overlaps: Vec<usize> = report
            .violations
            .iter()
            .filter(|v| v.kind == ViolationKind::OverlappingShifts)
            .map(|v| v.shift_index)
            .collect();
        assert_eq!(overlaps, vec![1, 2]);
        assert_eq!(report.min_rest_min, None);
    }

    // ---- leap11: era years ----

    #[test]
    fn proof13_era_years_auc_bc() {
        use crate::leap11::era_years;
        use crate::planner::CivilDate;
        // 753 BC = 1 AUC; 1 BC (astronomical 0) = 753 AUC and
        // must not collide with AD 1 = 754 AUC.
        let auc = |y: i64| era_years(CivilDate::new(y, 6, 1).unwrap()).unwrap().auc;
        assert_eq!(auc(-752), 1);
        assert_eq!(auc(-1), 752);
        assert_eq!(auc(0), 753);
        assert_eq!(auc(1), 754);
    }
    // ---- batch 2: forged dates / EDTF / numeric honesty ----

    #[test]
    fn proof13_forged_civil_dates_refused_leap6() {
        use crate::leap6::{
            days_until_month_day, next_leap_day, next_western_easter, retail_445_position,
            sun_depression_times_at, twilight_bands_at,
        };
        use crate::planner::{CivilDate, MonthEndPolicy};
        // CivilDate's fields are public, so every entry point
        // must refuse hand-built non-dates instead of treating
        // month 13 / Feb 30 as a real day (planner documents
        // exactly that contract).
        let forged = CivilDate {
            year: 2026,
            month: 13,
            day: 40,
        };
        let feb30 = CivilDate {
            year: 2026,
            month: 2,
            day: 30,
        };
        assert_eq!(next_western_easter(forged), None);
        assert_eq!(next_leap_day(forged), None);
        assert_eq!(
            days_until_month_day(feb30, 3, 1, MonthEndPolicy::Clamp),
            None
        );
        assert_eq!(retail_445_position(forged), None);
        assert_eq!(
            sun_depression_times_at(40.0, -74.0, forged, -300, 6.0),
            None
        );
        assert!(twilight_bands_at(40.0, -74.0, feb30, -300).is_none());
        // Real dates still work.
        let real = CivilDate::new(2026, 1, 1).unwrap();
        assert!(next_western_easter(real).is_some());
        assert!(sun_depression_times_at(40.0, -74.0, real, -300, 6.0).is_some());
    }

    #[test]
    fn proof13_edtf_component_qualifiers_parse() {
        use crate::leap17::{edtf_parse17, EdtfPrecision17};
        use crate::planner::CivilDate;
        // EDTF level 2 qualifies individual components:
        // `1985-?04-12` (uncertain month) and
        // `1985-04-~12` (approximate day) are documented
        // forms, not malformed input.
        let month = edtf_parse17("1985-?04-12").unwrap();
        assert_eq!(month.precision, EdtfPrecision17::Day);
        assert!(month.uncertain);
        assert!(!month.approximate);
        assert_eq!(month.earliest, CivilDate::new(1985, 4, 12).unwrap());
        assert_eq!(month.latest, month.earliest);
        let day = edtf_parse17("1985-04-~12").unwrap();
        assert!(day.approximate);
        assert!(!day.uncertain);
        assert_eq!(day.earliest, CivilDate::new(1985, 4, 12).unwrap());
        let both = edtf_parse17("1985-%04-%12").unwrap();
        assert!(both.uncertain && both.approximate);
        // Qualified month-only and season forms parse too.
        assert!(edtf_parse17("1985-?04").unwrap().uncertain);
        assert!(edtf_parse17("1985-~21").unwrap().approximate);
        // Stacked / misplaced qualifiers stay refused.
        assert_eq!(edtf_parse17("1985-??04-12"), None);
        assert_eq!(edtf_parse17("1985-04-12??"), None);
        assert_eq!(edtf_parse17("1985-?13-12"), None);
    }

    #[test]
    fn proof13_lap_pace_outputs_finite() {
        use crate::leap10::lap_pace;
        // A finite-but-absurd lap distance must not mint an
        // infinite speed (or infinite pace at the other end)
        // inside Some.
        assert_eq!(lap_pace(&[60_000; 10], 1e308), None);
        assert_eq!(lap_pace(&[60_000; 10], 1e-308), None);
        let (pace, speed) = lap_pace(&[60_000; 10], 400.0).unwrap();
        assert!(pace.is_finite() && speed.is_finite());
        assert!((pace - 150.0).abs() < 1e-9);
        assert!((speed - 24.0).abs() < 1e-9);
    }

    #[test]
    fn proof13_ics_fake_leap_second_date_refused() {
        use crate::leap9::parse_ics;
        // 23:59:60 is a leap second only at a month end that
        // can carry one (Jun 30 / Dec 31). On Jun 15 it is a
        // corrupt timestamp and must not silently clamp to
        // 23:59:59 and keep the event.
        let fake = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n\
                    BEGIN:VEVENT\r\nUID:fake\r\nDTSTART:20260615T235960Z\r\n\
                    END:VEVENT\r\nEND:VCALENDAR\r\n";
        let cal = parse_ics(fake, 0).unwrap();
        assert!(cal.events.is_empty(), "{cal:?}");
        assert_eq!(cal.skipped_components, 1);
        // A possible leap-second date still parses (clamped).
        let real = fake.replace("20260615", "20260630");
        let cal = parse_ics(&real, 0).unwrap();
        assert_eq!(cal.events.len(), 1);
    }

    #[test]
    fn proof13_conflict_subminute_move_not_free() {
        use crate::leap11::{resolve_conflicts, ConflictEvent};
        // Costs are per minute; a 59-second move is one
        // started minute, not zero. Flooring made resolving
        // a sub-minute overlap report total_cost 0, exact.
        let event = |id: u64, start: i64, earliest: i64, latest: i64| ConflictEvent {
            id,
            start,
            end: start + 3600,
            priority: 1,
            earliest_start: earliest,
            latest_end: latest,
            min_duration_secs: 3600,
            can_drop: false,
            move_cost_per_min: 10,
            shorten_cost_per_min: 10,
            drop_cost: 1_000,
        };
        let events = [event(1, 0, -3600, 3600), event(2, 3541, 3541, 7200)];
        let plan = resolve_conflicts(&events).unwrap();
        assert_eq!(plan.remaining_overlap_secs, 0);
        assert!(plan.exact);
        assert_eq!(plan.total_cost, 10, "{plan:?}");
    }

    #[test]
    fn proof13_roster_weekly_violation_attribution() {
        use crate::leap10::{evaluate_roster, FatigueRules, ShiftSpan, ViolationKind};
        // The first over-cap rolling window starts at shift
        // 0 (800 min), but the worst window starts at shift
        // 1 (1600 min). The violation must not pair shift
        // 0's index with shift 1's measured total.
        let shift = |day: i64| ShiftSpan {
            start_min: day * 1440,
            end_min: day * 1440 + 400,
            night: false,
        };
        let shifts = [shift(0), shift(6), shift(7), shift(8), shift(9)];
        let rules = FatigueRules {
            max_shift_min: 1440,
            min_rest_min: 0,
            max_consecutive_days: 99,
            max_consecutive_nights: 99,
            max_weekly_min: 600,
            quick_return_min: 0,
        };
        let report = evaluate_roster(&shifts, &rules).unwrap();
        assert_eq!(report.max_rolling_week_min, 1600);
        let weekly: Vec<_> = report
            .violations
            .iter()
            .filter(|v| v.kind == ViolationKind::WeeklyHoursExceeded)
            .collect();
        assert_eq!(weekly.len(), 1);
        assert_eq!(
            (weekly[0].shift_index, weekly[0].measured_min),
            (1, 1600),
            "{weekly:?}"
        );
    }

    #[test]
    fn proof13_agent_next_timer_not_before_finish() {
        use crate::agent::{AgentApi, AgentPermissions};
        // A timer ending at now+60.5s must not be reported
        // as finishing at now+60: that second is still
        // running. Whole-second reporting rounds the finish
        // instant up, never down into the past.
        let now = 1_767_225_600i64;
        let mut api = AgentApi::new(
            Vec::new(),
            Vec::new(),
            0,
            AgentPermissions {
                can_read: true,
                can_control: true,
                require_confirmation: true,
            },
        );
        let id = api.add_timer("Tea", 60, true, now).unwrap();
        // Nudge the stored end to a sub-second finish the
        // way a restored timer can carry one.
        api.timers[0] = crate::model::CountdownTimer::restore(
            id,
            "Tea",
            60_500,
            crate::model::TimerState::Running,
            60_500,
            Some(now * 1000 + 60_500),
            now * 1000,
        );
        assert_eq!(api.next_timer(now).unwrap(), Some((id, now + 61)));
    }
}
