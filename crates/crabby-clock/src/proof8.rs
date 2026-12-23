//! Proof/depth round 8: hostile and false-ready corpus
//! beyond rounds 1-7.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix (the
//! aggregate-work timing tests by timeout / elapsed-time
//! assertion against the pre-fix code).

#[cfg(test)]
mod tests {
    fn close(actual: f64, expected: f64, tol: f64, what: &str) {
        assert!(
            (actual - expected).abs() <= tol,
            "{what}: {actual} vs {expected}"
        );
    }

    // ---- leap9: scheduling / ICS / POSIX ----

    #[test]
    fn weighted_interval_busy_min_aggregate_overflow() {
        use crate::leap9::{weighted_interval_scheduling, WeightedInterval};
        let iv = |id, start_min, end_min| WeightedInterval {
            id,
            start_min,
            end_min,
            weight: 1,
        };
        // Each span is representable; their sum is not.
        let out = weighted_interval_scheduling(&[
            iv(1, -6_000_000_000_000_000_000, 0),
            iv(2, 0, 6_000_000_000_000_000_000),
        ]);
        assert_eq!(out.chosen_ids, vec![1, 2]);
        assert_eq!(out.busy_min, i64::MAX, "saturate, never wrap negative");
    }

    #[test]
    fn ics_busy_intervals_not_truncated_at_merge_cap() {
        use crate::leap9::{ics_busy_secs, IcsCalendar, IcsEvent};
        let base = 1_767_225_600; // 2026-01-01 UTC
        let events: Vec<IcsEvent> = (0..9)
            .map(|i| IcsEvent {
                uid: None,
                summary: format!("E{i}"),
                description: None,
                location: None,
                dtstart_unix: base + i * 3_600,
                dtstart_is_date: false,
                dtstart_tzid: None,
                dtend_unix: Some(base + i * 3_600 + 3_600),
                duration_secs: None,
                rrule: Some("FREQ=DAILY;COUNT=512".into()),
                exdates: Vec::new(),
                status: None,
                sequence: None,
            })
            .collect();
        let cal = IcsCalendar {
            prodid: None,
            version: None,
            events,
            timezone_ids: Vec::new(),
            skipped_components: 0,
        };
        // 9 events x 512 daily hours; merge_intervals only
        // took the first 4096 raw intervals (8 events).
        assert_eq!(
            ics_busy_secs(&cal, base, base + 512 * 86_400, 0),
            9 * 512 * 3_600
        );
    }

    #[test]
    fn posix_tz_name_over_validator_cap_rejected_by_parser() {
        use crate::leap9::{parse_posix_tz, posix_offset_at};
        // Parser accepted a 65-char name its own is_valid
        // refuses, so evaluators (and TZif footers) silently
        // fell back instead of applying the offset.
        assert!(parse_posix_tz(&format!("{}5", "A".repeat(65))).is_err());
        assert!(parse_posix_tz(&format!("<{}>5", "A".repeat(65))).is_err());
        let ok = parse_posix_tz(&format!("{}5", "A".repeat(64))).unwrap();
        assert!(ok.is_valid());
        assert_eq!(
            posix_offset_at(&ok, 0).map(|(off, _, _)| off),
            Some(-5 * 3_600)
        );
    }

    #[test]
    fn weighted_completion_sum_hostile_jobs_and_duplicate_order() {
        use crate::leap9::{weighted_completion_sum, SchedJob};
        let job = |id| SchedJob {
            id,
            duration_min: 10,
            deadline_min: u32::MAX,
            weight: 1,
            release_min: 0,
        };
        // Duplicate order ids counted the same job twice.
        assert_eq!(weighted_completion_sum(&[job(1)], &[1, 1]), 10);
        // Uncapped job slice scanned linearly per order id:
        // 512 unknown ids x 1M jobs.
        let jobs: Vec<SchedJob> = (0..1_000_000).map(job).collect();
        let order: Vec<u64> = (2_000_000..2_000_512).collect();
        let start = std::time::Instant::now();
        assert_eq!(weighted_completion_sum(&jobs, &order), 0);
        assert!(start.elapsed().as_secs() < 2, "quadratic job lookup");
    }

    #[test]
    fn critical_path_duplicate_dependencies_not_cubic() {
        use crate::leap9::{critical_path, DagTask};
        let mut tasks: Vec<DagTask> = (1..512)
            .map(|id| DagTask {
                id,
                duration_min: 1,
                depends_on: vec![512; 512],
            })
            .collect();
        tasks.push(DagTask {
            id: 512,
            duration_min: 1,
            depends_on: Vec::new(),
        });
        let start = std::time::Instant::now();
        let (project, entries) = critical_path(&tasks).unwrap();
        assert_eq!(project, 2);
        assert_eq!(entries.len(), 512);
        assert!(
            start.elapsed().as_secs() < 2,
            "duplicate deps rescanned linearly"
        );
    }

    // ---- leap10: forged ZoneHistory / PrayerTimes, clashes ----

    #[test]
    fn zone_history_forged_eras_refused_by_every_reader() {
        use crate::leap10::{OffsetEra, ZoneHistory};
        let era = |from_unix, offset_secs, abbrev: &str| OffsetEra {
            from_unix,
            offset_secs,
            abbrev: abbrev.into(),
            is_dst: false,
        };
        // i32::MIN - i32::MAX overflowed largest_jump_secs.
        let forged = ZoneHistory {
            zone: "X".into(),
            eras: vec![era(0, i32::MAX, "A"), era(1, i32::MIN, "B")],
        };
        assert_eq!(forged.largest_jump_secs(), None);
        assert!(forged.era_at(0).is_none());
        assert_eq!(forged.offset_secs_at(0), None);
        assert!(forged.next_change(0).is_none());
        assert!(forged.changes_between(0, 10).is_empty());
        assert!(forged.abbreviations_used().is_empty());
        assert_eq!(forged.dst_seconds_between(0, 10), 0);
        assert_eq!(forged.offset_change_count(), 0);
        // Unsorted eras: binary search answered from a lie.
        let unsorted = ZoneHistory {
            zone: "X".into(),
            eras: vec![era(100, 3_600, "A"), era(0, 0, "B")],
        };
        assert!(unsorted.era_at(50).is_none());
        // A valid history still reads normally.
        let good = ZoneHistory::new("X", vec![era(0, 0, "A"), era(100, 3_600, "B")]).unwrap();
        assert_eq!(good.largest_jump_secs(), Some(3_600));
        assert_eq!(good.offset_secs_at(50), Some(0));
    }

    #[test]
    fn event_clashes_all_pairs_not_just_adjacent() {
        use crate::leap10::{event_clashes, PlannedEvent};
        let ev = |name: &str, t| PlannedEvent::new(name, t, None).unwrap();
        let events = vec![ev("A", 0), ev("B", 10), ev("C", 20)];
        let clashes = event_clashes(&events, 25);
        assert_eq!(clashes.len(), 3, "non-adjacent pair (0,2) missing");
        assert!(clashes.contains(&(0, 2, 20)));
    }

    #[test]
    fn prayer_times_forged_minutes_refused() {
        use crate::leap10::{current_prayer, next_prayer, Prayer, PrayerTimes};
        use crate::planner::CivilDate;
        let base = PrayerTimes {
            date: CivilDate::new(2026, 1, 1).unwrap(),
            fajr_min: Some(300.0),
            sunrise_min: Some(420.0),
            dhuhr_min: 720.0,
            asr_min: Some(900.0),
            maghrib_min: Some(1_080.0),
            isha_min: Some(1_200.0),
            estimated: false,
        };
        assert_eq!(base.fasting_minutes(), Some(780.0));
        let nan_fajr = PrayerTimes {
            fajr_min: Some(f64::NAN),
            ..base
        };
        assert_eq!(nan_fajr.fasting_minutes(), None);
        assert_eq!(nan_fajr.night_thirds(), None);
        assert_eq!(next_prayer(&nan_fajr, None, 0.0), None);
        let nan_dhuhr = PrayerTimes {
            dhuhr_min: f64::NAN,
            ..base
        };
        assert_eq!(current_prayer(&nan_dhuhr, 400.0), None);
        // Tomorrow's Fajr outside [0,1440) fabricated a
        // minutes-until far beyond the documented range.
        let exhausted = PrayerTimes {
            fajr_min: None,
            sunrise_min: None,
            dhuhr_min: 720.0,
            asr_min: None,
            maghrib_min: None,
            isha_min: None,
            ..base
        };
        let bad_tomorrow = PrayerTimes {
            fajr_min: Some(10_000.0),
            ..base
        };
        assert_eq!(next_prayer(&exhausted, Some(&bad_tomorrow), 800.0), None);
        // Proof 21: the stand-in must actually be
        // tomorrow, not today relabelled.
        let real_tomorrow = PrayerTimes {
            date: CivilDate::new(2026, 1, 2).unwrap(),
            ..base
        };
        let (prayer, until, tomorrow) =
            next_prayer(&exhausted, Some(&real_tomorrow), 800.0).unwrap();
        assert_eq!(prayer, Prayer::Fajr);
        assert!(tomorrow && (0.0..1440.0).contains(&until));
    }

    // ---- leap11: forged conflict plan, focus-day break ----

    #[test]
    fn free_gaps_after_forged_plan_refused() {
        use crate::leap11::{
            free_gaps_after, ConflictEvent, ConflictPlan, EventResolution, ResolutionAction,
        };
        let event = ConflictEvent {
            id: 1,
            start: 100,
            end: 200,
            priority: 1,
            earliest_start: 100,
            latest_end: 200,
            min_duration_secs: 60,
            can_drop: false,
            move_cost_per_min: 1,
            shorten_cost_per_min: 1,
            drop_cost: 5,
        };
        let plan = |action, cost, total_cost, remaining| ConflictPlan {
            resolutions: vec![EventResolution {
                id: 1,
                action,
                cost,
            }],
            total_cost,
            remaining_overlap_secs: remaining,
            exact: true,
        };
        // Non-droppable event dropped by a hand-built plan.
        assert_eq!(
            free_gaps_after(
                &[event.clone()],
                &plan(ResolutionAction::Drop, 5, 5, 0),
                0,
                300,
                0
            ),
            None
        );
        // Move outside the event's window.
        assert_eq!(
            free_gaps_after(
                &[event.clone()],
                &plan(
                    ResolutionAction::Move {
                        new_start: 0,
                        new_end: 100
                    },
                    2,
                    2,
                    0
                ),
                0,
                300,
                0
            ),
            None
        );
        // Totals that do not match the resolutions.
        assert_eq!(
            free_gaps_after(
                &[event.clone()],
                &plan(ResolutionAction::Keep, 0, 999, 0),
                0,
                300,
                0
            ),
            None
        );
        // Honest keep plan still works.
        assert_eq!(
            free_gaps_after(&[event], &plan(ResolutionAction::Keep, 0, 0, 0), 0, 300, 0),
            Some(vec![(0, 100), (200, 300)])
        );
    }

    #[test]
    fn plan_focus_day_gap_shorter_than_break_delays_focus() {
        use crate::leap11::{focus_protocol, plan_focus_day, FocusBlockKind};
        let classic = focus_protocol("classic-pomodoro").unwrap();
        // 1-minute gap cannot absorb the owed 5-minute break.
        let plan = plan_focus_day(&[(0, 25), (26, 100)], classic, 50).unwrap();
        let focuses: Vec<_> = plan
            .blocks
            .iter()
            .filter(|b| b.kind == FocusBlockKind::Focus)
            .collect();
        assert_eq!(focuses.len(), 2);
        assert_eq!(focuses[1].start_min, 30, "remaining break taken in window");
        assert_eq!(plan.focus_min, 50);
        assert_eq!(plan.shortfall_min, 0);
        // If honouring the break strands the block, report
        // shortfall instead of silently skipping the break.
        let plan = plan_focus_day(&[(0, 25), (26, 51)], classic, 50).unwrap();
        assert_eq!(plan.focus_min, 25);
        assert_eq!(plan.shortfall_min, 25);
    }

    // ---- leap12: RRULE2 aggregate work, change points, zones ----

    #[test]
    fn rrule2_is_valid_length_before_duplicate_scan() {
        use crate::leap12::parse_rrule2;
        let mut rule = parse_rrule2("FREQ=DAILY").unwrap();
        rule.by_month = (0..50_000).collect();
        let start = std::time::Instant::now();
        assert!(!rule.is_valid());
        assert!(
            start.elapsed().as_secs() < 2,
            "quadratic dup scan before length cap"
        );
    }

    #[test]
    fn rrule2_subdaily_aggregate_work_budget() {
        use crate::leap12::{expand_rrule2, parse_rrule2};
        let minutes: Vec<String> = (0..60).map(|m| m.to_string()).collect();
        let text = format!(
            "FREQ=HOURLY;BYMONTH=2;BYMONTHDAY=31;BYMINUTE={};BYSECOND={}",
            minutes.join(","),
            minutes.join(",")
        );
        let mut rule = parse_rrule2(&text).unwrap();
        let dtstart = 1_767_225_600; // 2026-01-01 UTC
        rule.until_unix = Some(dtstart + 20_000 * 3_600);
        // Feb 31 never matches: 20k periods x 3600 candidates
        // of pure waste must hit a work budget, not run.
        let start = std::time::Instant::now();
        assert_eq!(expand_rrule2(&rule, dtstart, 0), None);
        assert!(start.elapsed().as_secs() < 5, "sub-daily work unbounded");
    }

    #[test]
    fn change_points_translation_invariant_at_large_offset() {
        use crate::leap12::change_points;
        // Constant series: uncentered prefix squares invented
        // a regime shift at index 17.
        let constant = vec![1_000_000_000_001.0; 64];
        assert_eq!(change_points(&constant, 1.0, 64), Some(Vec::new()));
        // Genuine +10 shift on a 1e12 offset was invisible.
        let mut shifted = vec![1.0e12; 32];
        shifted.extend(vec![1.0e12 + 10.0; 32]);
        let points = change_points(&shifted, 1.0, 64).unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].index, 32);
        close(
            points[0].mean_after - points[0].mean_before,
            10.0,
            1e-6,
            "shift",
        );
    }

    #[test]
    fn multi_zone_planning_refuses_forged_city_and_pre_coverage() {
        use crate::leap12::{date_spread, meeting_drift, offset_clusters};
        use crate::model::WORLD_CITIES;
        use crate::planner::CivilDate;
        let city = |name: &str| WORLD_CITIES.iter().find(|c| c.name == name).unwrap();
        let mut forged_ny = *city("New York");
        forged_ny.offset_min = 840;
        let monday = CivilDate::new(2026, 1, 5).unwrap();
        assert!(meeting_drift(&forged_ny, city("London"), monday, 540, 2).is_none());
        assert!(date_spread(&[&forged_ny], 1_767_225_600).is_none());
        assert!(offset_clusters(&[&forged_ny], 1_767_225_600).is_none());
        // 1900: modern US DST rules extrapolated backwards.
        let old = CivilDate::new(1900, 1, 1).unwrap();
        assert!(meeting_drift(city("New York"), city("Tokyo"), old, 540, 2).is_none());
        // Honest modern planning still works.
        assert!(meeting_drift(city("New York"), city("London"), monday, 540, 2).is_some());
    }

    #[test]
    fn itinerary_nonexistent_local_time_refused() {
        use crate::leap12::{analyse_itinerary, ItineraryLeg};
        use crate::model::WORLD_CITIES;
        use crate::time::Civil;
        let civil = |month, day, hour, minute| Civil {
            year: 2026,
            month,
            day,
            hour,
            minute,
            second: 0,
            weekday: 0,
        };
        // 2026-03-08 02:30 does not exist in New York
        // (spring forward); it was silently moved to 03:30.
        let gap_leg = ItineraryLeg {
            from_city: "New York",
            to_city: "London",
            depart_local: civil(3, 8, 2, 30),
            arrive_local: civil(3, 8, 12, 0),
        };
        assert!(analyse_itinerary(&[gap_leg], WORLD_CITIES, 0).is_none());
        // 2026-11-01 01:30 is ambiguous (fall back).
        let fold_leg = ItineraryLeg {
            from_city: "New York",
            to_city: "London",
            depart_local: civil(11, 1, 1, 30),
            arrive_local: civil(11, 1, 12, 0),
        };
        assert!(analyse_itinerary(&[fold_leg], WORLD_CITIES, 0).is_none());
        // Ordinary leg still resolves; catalogue is capped.
        let ok_leg = ItineraryLeg {
            from_city: "New York",
            to_city: "London",
            depart_local: civil(1, 15, 9, 0),
            arrive_local: civil(1, 15, 21, 0),
        };
        assert!(analyse_itinerary(&[ok_leg.clone()], WORLD_CITIES, 0).is_some());
        let huge_catalogue = vec![WORLD_CITIES[0]; 100_000];
        assert!(analyse_itinerary(&[ok_leg], &huge_catalogue, 0).is_none());
    }

    #[test]
    fn upcoming_eclipse_possibilities_out_of_range_not_empty_success() {
        use crate::leap12::upcoming_eclipse_possibilities;
        assert_eq!(upcoming_eclipse_possibilities(5_000_000_000_000, 10), None);
        let soon = upcoming_eclipse_possibilities(1_767_225_600, 4).unwrap();
        assert_eq!(soon.len(), 4);
    }

    // ---- leap13: Allan scaling, Kalman, sim saturation, holidays ----

    #[test]
    fn allan_deviation_scaled_before_squaring() {
        use crate::leap13::allan_deviation;
        // Second differences +-2e-200: d*d underflowed to 0.
        let tiny: Vec<f64> = (0..16)
            .map(|i| if i % 2 == 0 { 0.0 } else { 1e-200 })
            .collect();
        let points = allan_deviation(&tiny, 1.0).unwrap();
        close(
            points[0].deviation / 1e-200,
            std::f64::consts::SQRT_2,
            1e-9,
            "tiny allan",
        );
        // d*d and tau*tau both overflowed: inf/inf = NaN.
        let huge: Vec<f64> = (0..16)
            .map(|i| if i % 2 == 0 { 0.0 } else { 1e200 })
            .collect();
        let points = allan_deviation(&huge, 1e200).unwrap();
        close(
            points[0].deviation,
            std::f64::consts::SQRT_2,
            1e-9,
            "huge allan",
        );
    }

    #[test]
    fn kalman_posterior_variance_not_collapsed_to_zero() {
        use crate::leap13::KalmanClock;
        let mut clock = KalmanClock::new(0.0, 0.0, 0.0, 0.0).unwrap();
        clock.update(0.0, 0.0, 1e-20).unwrap();
        // True posterior variance ~1e-20 (sigma ~1e-10);
        // (1-k0)*np00 with k0 rounding to 1 gave exactly 0,
        // and the filter then ignored every later update.
        close(clock.offset_sigma(), 1e-10, 1e-12, "kalman sigma");
        // A much more precise second measurement must move
        // the estimate (pre-fix variance 0 ignored it).
        let innovation = clock.update(0.0, 100.0, 1e-24).unwrap();
        close(innovation, 100.0, 1e-9, "innovation");
        assert!(
            clock.offset_secs > 99.0,
            "measurement ignored: {}",
            clock.offset_secs
        );
    }

    #[test]
    fn simulate_alarms_repeat_overflow_does_not_refire_at_max() {
        use crate::leap13::{simulate_alarms, SimAlarm, SimPolicy};
        let alarm = SimAlarm {
            id: 1,
            fire_unix: i64::MAX - 10,
            ring_secs: 86_400,
            snooze_secs: 0,
            max_snoozes: 0,
            planned_snoozes: 0,
            priority: 0,
            repeat_every_secs: i64::MAX,
            max_fires: 3,
        };
        let report = simulate_alarms(&[alarm], &[], SimPolicy::default(), i64::MAX).unwrap();
        assert_eq!(report.rings, 1, "saturated repeat fabricated firings");
        assert_eq!(report.dismissals, 1);
    }

    #[test]
    fn next_holiday_previous_year_spill() {
        use crate::leap13::{next_holiday, EasterKind, HolidayDef, HolidayRule};
        use crate::planner::CivilDate;
        let defs = [HolidayDef {
            name: "Easter+366",
            rule: HolidayRule::EasterOffset {
                kind: EasterKind::Western,
                offset_days: 366,
            },
        }];
        // Easter 2026-04-05 + 366 = 2027-04-06, before the
        // 2027-Easter occurrence the old search returned.
        let (holiday, days) = next_holiday(CivilDate::new(2027, 1, 1).unwrap(), &defs).unwrap();
        assert_eq!(holiday.date, CivilDate::new(2027, 4, 6).unwrap());
        assert_eq!(days, 95);
    }

    #[test]
    fn periodic_feasibility_aggregate_work_bounded() {
        use crate::leap13::{periodic_feasibility, PeriodicTask};
        let mut tasks: Vec<PeriodicTask> = (0..255)
            .map(|_| PeriodicTask {
                period_ms: 1_000_000,
                wcet_ms: 3_529,
                deadline_ms: 1_000_000_000,
            })
            .collect();
        tasks.push(PeriodicTask {
            period_ms: 1_000_000,
            wcet_ms: 101_000,
            deadline_ms: 1_000_000_000,
        });
        // Utilization > 1: backlog grows; the q-loop burned
        // ~2.17e9 i128 divisions before its cap.
        let start = std::time::Instant::now();
        let verdict = periodic_feasibility(&tasks);
        assert!(start.elapsed().as_secs() < 5, "periodic work unbounded");
        match verdict {
            // Budget refusal or an honest unschedulable verdict.
            None => {}
            Some(f) => assert!(!f.rm_schedulable),
        }
    }

    // ---- leap14: forged dates, leap table, day count ----

    #[test]
    fn business_calendar_forged_date_refused() {
        use crate::leap14::{adjust_date, settlement_date, BusinessCalendar14, DateAdjustment};
        use crate::planner::CivilDate;
        let cal = BusinessCalendar14::sat_sun(vec![]).unwrap();
        let bad = CivilDate {
            year: 2023,
            month: 2,
            day: 29,
        };
        assert!(!cal.is_business_day(bad));
        assert_eq!(cal.add_business_days(bad, 0), None);
        assert_eq!(cal.business_days_between(bad, bad), None);
        assert_eq!(adjust_date(&cal, bad, DateAdjustment::Following), None);
        assert_eq!(
            settlement_date(&cal, bad, 0, DateAdjustment::Following),
            None
        );
        let good = CivilDate::new(2026, 1, 5).unwrap(); // Monday
        assert!(cal.is_business_day(good));
        assert_eq!(cal.add_business_days(good, 0), Some(good));
    }

    #[test]
    fn tai_minus_utc_from_validates_table() {
        use crate::leap14::{tai_minus_utc_from, LeapSecondEntry, LEAP_SECOND_TABLE};
        let entry = |unix, tai_minus_utc| LeapSecondEntry {
            unix,
            tai_minus_utc,
        };
        // Out-of-order table: reverse search hit (50, 999).
        assert_eq!(
            tai_minus_utc_from(&[entry(0, 10), entry(100, 11), entry(50, 999)], 75),
            None
        );
        assert_eq!(tai_minus_utc_from(&[entry(0, i64::MAX)], 0), None);
        // Step other than +1/-1 is not a leap table.
        assert_eq!(
            tai_minus_utc_from(&[entry(0, 10), entry(100, 12)], 100),
            None
        );
        assert_eq!(
            tai_minus_utc_from(LEAP_SECOND_TABLE, 1_767_225_600),
            Some(37)
        );
    }

    #[test]
    fn day_count_act_act_isda_year_9999() {
        use crate::leap14::{day_count_fraction, DayCount};
        use crate::planner::CivilDate;
        let jan1 = CivilDate::new(9999, 1, 1).unwrap();
        let dec31 = CivilDate::new(9999, 12, 31).unwrap();
        let f = day_count_fraction(jan1, dec31, DayCount::ActActIsda).unwrap();
        close(f, 364.0 / 365.0, 1e-12, "act/act 9999");
    }

    // ---- leap17: snowflake, version vectors, radio BCD ----

    #[test]
    fn snowflake_refused_mint_does_not_mutate_state() {
        use crate::leap17::{RollbackPolicy17, SnowflakeGenerator17, SnowflakeLayout17};
        let layout = SnowflakeLayout17 {
            epoch_ms: 0,
            worker_bits: 20,
            sequence_bits: 20,
        };
        let mut gen = SnowflakeGenerator17::new(layout, 0, RollbackPolicy17::Refuse).unwrap();
        let ids: Vec<u64> = (0..3).map(|_| gen.next_id(1_000).unwrap()).collect();
        // Beyond the 23-bit timestamp range: refused, but it
        // reset sequence to 0, so the next mint at 1000
        // reissued ids[1].
        assert_eq!(gen.next_id(10_000_000), None);
        let next = gen.next_id(1_000).unwrap();
        assert!(!ids.contains(&next), "duplicate id after refused mint");
        assert_eq!(layout.decompose(next), Some((1_000, 0, 3)));
    }

    #[test]
    fn version_vector_maximal_indices_aggregate_work() {
        use crate::leap17::VersionVector17;
        let versions: Vec<VersionVector17> = (0..256)
            .map(|_| VersionVector17 {
                entries: (0..=255u32).map(|n| (n, 1)).collect(),
            })
            .collect();
        let start = std::time::Instant::now();
        let maximal = VersionVector17::maximal_indices17(&versions).unwrap();
        assert_eq!(maximal.len(), 256, "all equal, none dominated");
        assert!(
            start.elapsed().as_secs() < 2,
            "compare revalidated/cloned per pair"
        );
    }

    #[test]
    fn radio_decoders_reject_noncanonical_bcd_and_year_over_2099() {
        use crate::leap17::{
            dcf77_decode17, dcf77_encode17, jjy_encode17, jjy_leap_second_kind17, radio_time17,
            wwvb_decode17, wwvb_encode17,
        };
        use crate::planner::CivilDate;
        let t = radio_time17(
            CivilDate::new(2026, 6, 15).unwrap(),
            12,
            34,
            false,
            false,
            false,
        )
        .unwrap();
        // DCF77 minute 55 as 40 + (8+4+2+1): units digit 15.
        let mut bits = dcf77_encode17(&t).unwrap();
        for i in 21..=24 {
            bits[i] = 1;
        }
        bits[25] = 0;
        bits[26] = 0;
        bits[27] = 1;
        bits[28] = 1; // even parity over 21..=27 (5 ones)
        assert_eq!(dcf77_decode17(&bits), None);
        // WWVB year tens 80+20 = 100 -> year 2100, which the
        // encoder refuses (two-digit year domain).
        let mut bits = wwvb_encode17(&t).unwrap();
        bits[45] = 1; // 80
        bits[46] = 0; // 40
        bits[47] = 1; // 20
        bits[48] = 0; // 10
        for i in 50..=53 {
            bits[i] = 0;
        }
        assert_eq!(wwvb_decode17(&bits), None);
        // JJY leap kind from a garbage frame.
        let mut garbage = vec![255u8; 60];
        garbage[53] = 1;
        garbage[54] = 0;
        assert_eq!(jjy_leap_second_kind17(&garbage), None);
        // Honest insert frame still reads Some(true).
        let leap_t = radio_time17(
            CivilDate::new(2026, 6, 15).unwrap(),
            12,
            34,
            false,
            false,
            true,
        )
        .unwrap();
        let frame = jjy_encode17(&leap_t).unwrap();
        assert_eq!(jjy_leap_second_kind17(&frame), Some(true));
    }

    // ---- core: agent / persist / model ----

    #[test]
    fn agent_control_verbs_refuse_extreme_or_backwards_now() {
        use crate::agent::{AgentApi, AgentPermissions};
        use crate::model::TimerState;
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
        let now = 1_700_000_000;
        let id = api.add_timer("Tea", 60_000, true, now).unwrap();
        // End would pass the persistable instant range.
        assert!(api.start_timer(id, true, 253_402_300_799).is_err());
        assert_eq!(api.timers[0].state, TimerState::Idle);
        api.start_timer(id, true, now).unwrap();
        // Backwards pause fabricated 3,660,000 ms remaining
        // on a 60,000 ms timer.
        assert!(api.pause_timer(id, true, now - 3_600).is_err());
        assert_eq!(api.timers[0].state, TimerState::Running);
        api.pause_timer(id, true, now + 10).unwrap();
        // Focus / stopwatch extremes likewise.
        assert!(api.start_focus(true, i64::MAX / 2).is_err());
        assert!(api.start_stopwatch(true, -1).is_err());
        api.start_stopwatch(true, now).unwrap();
        assert!(api.pause_stopwatch(true, now - 60).is_err());
        assert!(api.stopwatch.is_running());
    }

    #[test]
    fn agent_labels_reject_bidi_and_zero_width() {
        use crate::agent::{AgentApi, AgentPermissions};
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
        // Persistence strips these, so the label would change
        // across save/load (and spoof in audit/ICS meanwhile).
        assert!(api
            .add_alarm(
                "Wake\u{202e}pu\u{200b}",
                7,
                30,
                [false; 7],
                true,
                1_700_000_000
            )
            .is_err());
        assert!(api
            .add_timer("Tea\u{feff}", 60_000, true, 1_700_000_000)
            .is_err());
        assert!(api
            .add_alarm("Wake up", 7, 30, [false; 7], true, 1_700_000_000)
            .is_ok());
    }

    #[test]
    fn persist_skew_allowance_stays_savable_and_save_mirrors_loader() {
        use crate::model::Stopwatch;
        use crate::persist::{deserialize_store, save_store_full, serialize_store_full, Store};
        let now_ms = 1_768_478_400_000;
        // Running timer ending duration+12h out (inside the
        // loader's skew allowance): loaded remaining exceeded
        // duration, so the next save was refused.
        let text = format!(
            "crabby-clock-store 5\nseen {}\nprefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\ntimer 1 60000 running 60000 {} 1 0 Tea\n",
            now_ms / 1000,
            now_ms + 60_000 + 12 * 3_600_000
        );
        let store = deserialize_store(&text, now_ms).unwrap();
        assert!(store.timers[0].remaining_ms(now_ms) <= 60_000);
        let text2 = serialize_store_full(&store, now_ms);
        assert!(deserialize_store(&text2, now_ms).is_ok());
        // Focus phase likewise.
        let text = format!(
            "crabby-clock-store 5\nseen {}\nprefs hour12=0 sort=0 custom=5 locale=- seconds=0 selected=\nfocus 25 5 15 4 focus 0 0 0 running 1500000 {} 0 0 20454\n",
            now_ms / 1000,
            now_ms + 1_500_000 + 12 * 3_600_000
        );
        let store = deserialize_store(&text, now_ms).unwrap();
        let focus = store.focus.unwrap();
        assert!(focus.remaining_ms(now_ms) <= focus.phase_duration_ms());
        // Stopwatch started 2 days in the future saved fine
        // to primary+backup, then the loader refused both.
        let store = Store {
            stopwatch: Some(Stopwatch::restore(
                0,
                Some(now_ms + 2 * 86_400_000),
                Vec::new(),
            )),
            ..Store::default()
        };
        let path = std::env::temp_dir().join("crabby-clock-proof8-skew.store");
        let _ = std::fs::remove_file(&path);
        assert!(save_store_full(&store, now_ms, &path).is_err());
        assert!(!path.exists(), "refused save must not create the store");
    }

    #[test]
    fn persist_pin_validation_early_cap() {
        use crate::persist::{save_store_full, Store};
        // 100k distinct pins: quadratic contains() scan ran
        // to completion before the 256 cap was checked.
        let store = Store {
            pinned_cities: (0..100_000)
                .map(|i| format!("Nowhere-with-a-long-shared-prefix-{i}"))
                .collect(),
            ..Store::default()
        };
        let path = std::env::temp_dir().join("crabby-clock-proof8-pins.store");
        let _ = std::fs::remove_file(&path);
        let start = std::time::Instant::now();
        assert!(save_store_full(&store, 1_768_478_400_000, &path).is_err());
        assert!(start.elapsed().as_secs() < 2, "pin validation quadratic");
        assert!(!path.exists());
    }

    #[test]
    fn alarm_collisions_filter_before_cap() {
        use crate::model::{alarm_collisions, Alarm};
        let now = 1_767_225_600; // 2026-01-01 00:00 UTC, Thursday
        let mut alarms: Vec<Alarm> = (0..512)
            .map(|i| {
                let mut a = Alarm::new(i + 1, "Off", 7, 0);
                a.enabled = false;
                a
            })
            .collect();
        alarms.push(Alarm::new(1_000, "A", 7, 0));
        alarms.push(Alarm::new(1_001, "B", 7, 0));
        // take(512) before filtering hid both enabled alarms.
        let collisions = alarm_collisions(&alarms, now, 0, 86_400, 600);
        assert_eq!(collisions.len(), 1);
        assert_eq!(
            (collisions[0].first_id, collisions[0].second_id),
            (1_000, 1_001)
        );
    }

    // ---- numeric depth: leap18 / leap23 ----

    #[test]
    fn hill_and_logistic_overflow_forms() {
        use crate::leap23::{autocatalytic_conc23, hill_response23, logistic_population23};
        // ratio = 1e300 finite, vmax*ratio overflowed to
        // inf/inf = NaN -> None; true response is ~vmax.
        close(
            hill_response23(1.0e15, 1.0, 100.0, 1.0e3).unwrap(),
            1.0e15,
            1.0,
            "hill saturated",
        );
        // odds = inf, exp(-rt) = 0, inf*0 = NaN -> None;
        // true value is the carrying capacity.
        close(
            autocatalytic_conc23(1.0e15, f64::MIN_POSITIVE, 1.0, 1_000.0).unwrap(),
            1.0e15,
            1.0,
            "autocatalytic saturated",
        );
        // Logistic documented to 1e18 but delegated to the
        // 1e15-capped autocatalytic form.
        close(
            logistic_population23(1.0e16, 5.0e15, 0.0, 0.0).unwrap(),
            5.0e15,
            1.0,
            "logistic large K",
        );
    }

    #[test]
    fn log_ratio_and_expm1_cancellation_forms() {
        use crate::leap23::{
            cagr23, gompertz_survival23, growth_rate_from_counts23, herd_immunity_threshold23,
            sir_peak_prevalence23,
        };
        // (n2/n1)^(1/years)-1: powf result 1+1e-15 rounded
        // on the 2.2e-16 grid at 1.
        let cagr = cagr23(1.0e15, 1.0e15 + 1.0e3, 1_000.0).unwrap();
        assert!(
            (cagr / 1.0e-15 - 1.0).abs() < 0.01,
            "cagr tiny growth: {cagr}"
        );
        // n2/n1 overflowed to inf though ln ratio is ~750.
        let rate = growth_rate_from_counts23(f64::MIN_POSITIVE, 1.0e18, 1.0).unwrap();
        close(
            rate,
            1.0e18f64.ln() - f64::MIN_POSITIVE.ln(),
            1e-9,
            "growth log ratio",
        );
        // 1-(1+ln R0)/R0 at R0=1+1e-8 is ~5e-17, not 0.
        let peak = sir_peak_prevalence23(1.0 + 1.0e-8).unwrap();
        assert!((4.0e-17..6.0e-17).contains(&peak), "sir peak {peak}");
        // 1-1/R0 at the smallest R0 above 1.
        let herd = herd_immunity_threshold23(1.0 + f64::EPSILON).unwrap();
        close(herd, f64::EPSILON, f64::EPSILON * 0.01, "herd threshold");
        // exp(b*age)-1 with b*age=1e-18 vanished: survival
        // read 1 instead of exp(-1).
        close(
            gompertz_survival23(1.0, 1.0e-18, 1.0).unwrap(),
            (-1.0f64).exp(),
            1e-12,
            "gompertz survival tiny b",
        );
    }

    #[test]
    fn regression_centering_and_forged_fit() {
        use crate::leap18::{fit_rate18, project_error18, RateFit18, RateObs18};
        use crate::leap23::lineweaver_burk23;
        // Forged fit projected to Some(inf).
        let forged = RateFit18 {
            rate_s_per_day: 1.0e308,
            error_at_first_secs: 0.0,
            rms_residual_secs: 0.0,
            mean_variation_s_per_day: None,
            observations: 2,
        };
        assert_eq!(project_error18(&forged, 1.0e7), None);
        // Uncentered sums: slope 0.01 s/day on a 9e8 s offset.
        let obs: Vec<RateObs18> = [0i64, 7, 14, 21]
            .iter()
            .map(|&days| RateObs18 {
                unix: days * 86_400,
                error_secs: 9.0e8 + days as f64 * 0.01,
            })
            .collect();
        let fit = fit_rate18(&obs).unwrap();
        close(fit.rate_s_per_day, 0.01, 1e-9, "fit_rate slope");
        close(fit.error_at_first_secs, 9.0e8, 1e-3, "fit_rate intercept");
        // Lineweaver-Burk reciprocals large and close:
        // s ~1e-12, km=1e-12, vmax=100.
        let points: Vec<(f64, f64)> = [1.0e-12, 1.000_001e-12, 1.000_002e-12]
            .iter()
            .map(|&s| (s, 100.0 * s / (1.0e-12 + s)))
            .collect();
        let (vmax, km) = lineweaver_burk23(&points).unwrap();
        assert!((vmax / 100.0 - 1.0).abs() < 1e-9, "LB vmax {vmax}");
        assert!((km / 1.0e-12 - 1.0).abs() < 1e-9, "LB km {km}");
    }
}
