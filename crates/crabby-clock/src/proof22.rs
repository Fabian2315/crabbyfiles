//! Proof/depth round 22: hostile and false-ready corpus
//! beyond rounds 1-21, including proof21's recorded
//! candidates (agent read verbs over forged stopwatch
//! accumulated/start, main.rs forged store-state wiring,
//! leap11+ forged-struct sweep, deserialize seen/prefs
//! absence in legacy versions).
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix. The
//! main.rs wiring seeds live in main.rs's bin tests
//! (App is bin-private); the rest live here.

#[cfg(test)]
mod tests {
    use crate::agent::{AgentApi, AgentPermissions};
    use crate::leap11::{
        adaptive_focus_minutes, core_overlap_minutes, cutover_side, detect_conflicts,
        english_dual_year_label, handoff_windows, historical_to_gregorian, plan_focus_day,
        plan_rotation, resolve_conflicts, score_slots, slot_pain, CalendarCutover, ConflictEvent,
        CutoverSide, FairnessParticipant, FocusOutcome, FocusProtocol, SlotCandidate,
    };
    use crate::leap13::{
        classify_allan_slope, AllanPoint, BengaliDate, ClockNoise, DiscordianDate,
        FrenchRepublicanDate, SakaDate,
    };
    use crate::model::{FocusSession, Lap, Stopwatch, TimerState};
    use crate::persist::{deserialize_store, MAX_STOPWATCH_MS, MAX_UNIX_MS};
    use crate::planner::CivilDate;

    const NOW_MS: i64 = 1_700_000_000_000;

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

    fn lap() -> Lap {
        Lap {
            index: 1,
            lap_ms: 60_000,
            total_ms: 60_000,
        }
    }

    // ---- agent stopwatch accumulated/start (proof21
    // ---- candidate): stopwatch_readable gated laps only,
    // ---- so forged accumulated/start read as fact through
    // ---- lap_insights/pace_plan/lap_analytics, and health
    // ---- gated neither focus nor stopwatch.

    #[test]
    fn proof22_agent_lap_reads_refuse_forged_stopwatch_bank() {
        // Stopped stopwatch whose lap is ahead of the banked
        // elapsed: the loader and start_stopwatch refuse it.
        let mut api = control_api();
        api.stopwatch = Stopwatch::restore(0, None, vec![lap()]);
        assert!(api.lap_insights().is_err());
        assert!(api.pace_plan(120_000, 2).is_err());
        assert!(api.lap_analytics().is_err());
        // Banked elapsed past the persistable cap.
        let mut api = control_api();
        api.stopwatch = Stopwatch::restore(MAX_STOPWATCH_MS + 1, None, vec![lap()]);
        assert!(api.lap_insights().is_err());
        assert!(api.pace_plan(120_000, 2).is_err());
        assert!(api.lap_analytics().is_err());
        // A consistent stopped stopwatch still reads.
        let mut api = control_api();
        api.stopwatch = Stopwatch::restore(60_000, None, vec![lap()]);
        assert!(api.lap_insights().unwrap().is_some());
        assert!(api.pace_plan(120_000, 2).unwrap().is_some());
        assert!(api.lap_analytics().unwrap().is_some());
    }

    #[test]
    fn proof22_agent_lap_reads_refuse_forged_stopwatch_start() {
        // Start instant past the persistable range.
        let mut api = control_api();
        api.stopwatch = Stopwatch::restore(0, Some(MAX_UNIX_MS + 1), vec![lap()]);
        assert!(api.lap_insights().is_err());
        assert!(api.pace_plan(120_000, 2).is_err());
        assert!(api.lap_analytics().is_err());
        // Running with banked elapsed already past the cap:
        // no now is needed to know it can never save.
        let mut api = control_api();
        api.stopwatch = Stopwatch::restore(MAX_STOPWATCH_MS + 1, Some(NOW_MS), vec![lap()]);
        assert!(api.lap_insights().is_err());
        // A running stopwatch inside the ranges still reads
        // (its laps may legitimately exceed the banked part).
        let mut api = control_api();
        api.stopwatch = Stopwatch::restore(0, Some(NOW_MS), vec![lap()]);
        assert!(api.lap_insights().unwrap().is_some());
    }

    #[test]
    fn proof22_agent_health_refuses_forged_focus_and_stopwatch() {
        let api = control_api();
        assert!(api.health().is_ok());
        // Forged focus config.
        let mut api = control_api();
        api.focus = FocusSession::default();
        api.focus.focus_minutes = 999;
        assert!(api.health().is_err());
        // Finished focus has no persistable form.
        let mut api = control_api();
        api.focus.state = TimerState::Finished;
        assert!(api.health().is_err());
        // Running focus with no end instant.
        let mut api = control_api();
        api.focus.state = TimerState::Running;
        assert!(api.health().is_err());
        // Forged stopwatch bank/start.
        let mut api = control_api();
        api.stopwatch = Stopwatch::restore(0, None, vec![lap()]);
        assert!(api.health().is_err());
        let mut api = control_api();
        api.stopwatch = Stopwatch::restore(MAX_STOPWATCH_MS + 1, None, vec![]);
        assert!(api.health().is_err());
    }

    // ---- deserialize seen/prefs absence (proof21
    // ---- candidate): legacy minimal stores keep loading
    // ---- (deliberate leniency, pinned by older fixtures),
    // ---- but a header-only store is a truncated write in
    // ---- every version: no writer emits it, and loading
    // ---- it as an empty ready store suppresses the
    // ---- last-good backup fallback.

    #[test]
    fn proof22_header_only_legacy_store_refused() {
        for header in [
            "crabby-clock-store 2\n",
            "crabby-clock-store 3\n",
            "crabby-clock-store 4\n",
            "crabby-clock-store 5\n",
        ] {
            assert!(
                deserialize_store(header, NOW_MS).is_err(),
                "header-only store loaded: {header:?}"
            );
        }
        // Legacy stores carrying records but no seen/prefs
        // keep the leniency they were written under.
        assert!(deserialize_store("crabby-clock-store 3\npin Tokyo\n", NOW_MS).is_ok());
        assert!(deserialize_store("crabby-clock-store 2\nseen 100\n", NOW_MS).is_ok());
    }

    // ---- leap11 forged-struct sweep.

    fn participant(name: &str) -> FairnessParticipant {
        FairnessParticipant {
            name: name.to_string(),
            offset_min: 0,
            work_start_min: 9 * 60,
            work_end_min: 17 * 60,
            weekend: [true, false, false, false, false, false, true],
            weight: 1,
            history_pain: 0,
        }
    }

    fn slot() -> SlotCandidate {
        SlotCandidate {
            utc_weekday: 1,
            utc_start_min: 10 * 60,
            duration_min: 60,
        }
    }

    #[test]
    fn proof22_fairness_participant_names_must_be_clean() {
        // Empty, padded, control- or format-carrying names
        // read as fact through every fairness verb.
        for name in ["", "  ", " Ada", "Ada ", "A\u{7}da", "A\u{200b}da"] {
            let p = participant(name);
            assert!(slot_pain(&p, &slot()).is_none(), "name {name:?} scored");
            assert!(score_slots(&[p.clone()], &[slot()]).is_none());
            assert!(core_overlap_minutes(&[p.clone()], 1).is_none());
            assert!(handoff_windows(&[p], 1).is_none());
        }
        assert!(slot_pain(&participant("Ada"), &slot()).is_some());
    }

    #[test]
    fn proof22_fairness_duplicate_participants_refused() {
        // Two participants under one name alias each other
        // in every report keyed by name.
        let pair = vec![participant("Ada"), participant("Ada")];
        assert!(score_slots(&pair, &[slot()]).is_none());
        assert!(plan_rotation(&pair, &[slot()], 2).is_none());
        assert!(core_overlap_minutes(&pair, 1).is_none());
        assert!(handoff_windows(&pair, 1).is_none());
        let distinct = vec![participant("Ada"), participant("Bo")];
        assert!(score_slots(&distinct, &[slot()]).is_some());
    }

    #[test]
    fn proof22_cutover_forged_refused() {
        let date = CivilDate {
            year: 1752,
            month: 9,
            day: 10,
        };
        let forged = [
            // Reversed: first Gregorian before last Julian.
            CalendarCutover {
                jurisdiction: "Nowhere",
                last_julian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 14,
                },
                first_gregorian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 2,
                },
            },
            // Same day: nothing skipped, not a cutover.
            CalendarCutover {
                jurisdiction: "Nowhere",
                last_julian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 2,
                },
                first_gregorian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 2,
                },
            },
            // Invalid civil dates in the cutover itself.
            CalendarCutover {
                jurisdiction: "Nowhere",
                last_julian: CivilDate {
                    year: 1752,
                    month: 2,
                    day: 30,
                },
                first_gregorian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 14,
                },
            },
            CalendarCutover {
                jurisdiction: "Nowhere",
                last_julian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 2,
                },
                first_gregorian: CivilDate {
                    year: 1752,
                    month: 13,
                    day: 14,
                },
            },
            // Empty / padded / control jurisdiction names.
            CalendarCutover {
                jurisdiction: "",
                last_julian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 2,
                },
                first_gregorian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 14,
                },
            },
            CalendarCutover {
                jurisdiction: " Britain",
                last_julian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 2,
                },
                first_gregorian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 14,
                },
            },
            // A gap no real cutover has (a year of skipped
            // dates is not a calendar reform).
            CalendarCutover {
                jurisdiction: "Nowhere",
                last_julian: CivilDate {
                    year: 1752,
                    month: 9,
                    day: 2,
                },
                first_gregorian: CivilDate {
                    year: 1753,
                    month: 9,
                    day: 14,
                },
            },
        ];
        for cutover in forged {
            assert_eq!(cutover_side(&cutover, date), None, "{cutover:?}");
            assert_eq!(historical_to_gregorian(&cutover, date), None);
        }
        // The real British cutover still classifies.
        let britain = CalendarCutover {
            jurisdiction: "Britain and its colonies",
            last_julian: CivilDate {
                year: 1752,
                month: 9,
                day: 2,
            },
            first_gregorian: CivilDate {
                year: 1752,
                month: 9,
                day: 14,
            },
        };
        assert_eq!(cutover_side(&britain, date), Some(CutoverSide::Skipped));
        assert_eq!(britain.skipped_days(), 11);
    }

    #[test]
    fn proof22_english_dual_year_invalid_dates_refused() {
        // Nonexistent nominal dates dual-dated as fact.
        for date in [
            CivilDate {
                year: 1700,
                month: 1,
                day: 99,
            },
            CivilDate {
                year: 1700,
                month: 2,
                day: 30,
            },
            CivilDate {
                year: 1700,
                month: 0,
                day: 10,
            },
            CivilDate {
                year: 1701,
                month: 3,
                day: 0,
            },
        ] {
            assert_eq!(english_dual_year_label(date), None, "{date:?}");
        }
        // Julian 1700-02-29 existed in England then.
        let leap = CivilDate {
            year: 1700,
            month: 2,
            day: 29,
        };
        assert_eq!(english_dual_year_label(leap).as_deref(), Some("1699/00"));
    }

    fn conflict_event(id: u64) -> ConflictEvent {
        ConflictEvent {
            id,
            start: 0,
            end: 3600,
            priority: 1,
            earliest_start: -3600,
            latest_end: 7200,
            min_duration_secs: 1800,
            can_drop: true,
            move_cost_per_min: 1,
            shorten_cost_per_min: 1,
            drop_cost: 10,
        }
    }

    #[test]
    fn proof22_conflict_event_forged_id_and_costs_refused() {
        for id in [0, u64::MAX] {
            let events = vec![conflict_event(id)];
            assert!(detect_conflicts(&events).is_none(), "id {id} detected");
            assert!(resolve_conflicts(&events).is_none());
        }
        // Unbounded costs saturate the plan total into a
        // plausible-looking number.
        let mut event = conflict_event(1);
        event.drop_cost = u64::MAX;
        assert!(detect_conflicts(&[event.clone()]).is_none());
        assert!(resolve_conflicts(&[event]).is_none());
        let mut event = conflict_event(1);
        event.move_cost_per_min = u64::MAX;
        assert!(resolve_conflicts(&[event]).is_none());
        assert!(detect_conflicts(&[conflict_event(1)]).is_some());
    }

    #[test]
    fn proof22_focus_protocol_forged_name_refused() {
        // Seeded expectation corrected: an empty note is
        // legitimate (proof12 fixture); a padded or
        // format-carrying note is not.
        let base = FocusProtocol {
            name: "classic-pomodoro",
            focus_min: 25,
            short_break_min: 5,
            long_break_min: 20,
            cycles_before_long: 4,
            note: "the original",
        };
        assert!(plan_focus_day(&[(9 * 60, 17 * 60)], &base, 50).is_some());
        for forged in [
            FocusProtocol { name: "", ..base },
            FocusProtocol {
                name: " classic",
                ..base
            },
            FocusProtocol {
                name: "clas\u{7}sic",
                ..base
            },
            FocusProtocol {
                note: " padded",
                ..base
            },
            FocusProtocol {
                note: "note\u{200b}",
                ..base
            },
        ] {
            assert!(
                plan_focus_day(&[(9 * 60, 17 * 60)], &forged, 50).is_none(),
                "{forged:?} planned"
            );
            assert!(adaptive_focus_minutes(
                &forged,
                &[FocusOutcome {
                    planned_min: 25,
                    completed_min: 25,
                    interruptions: 0,
                }]
            )
            .is_none());
        }
    }

    #[test]
    fn proof22_adaptive_focus_forged_outcomes_refused() {
        let protocol = FocusProtocol {
            name: "classic-pomodoro",
            focus_min: 25,
            short_break_min: 5,
            long_break_min: 20,
            cycles_before_long: 4,
            note: "the original",
        };
        // Completed past planned and interruptions past the
        // clamp were silently rewritten, not refused.
        for outcome in [
            FocusOutcome {
                planned_min: 25,
                completed_min: 26,
                interruptions: 0,
            },
            FocusOutcome {
                planned_min: 25,
                completed_min: 25,
                interruptions: 101,
            },
            FocusOutcome {
                planned_min: 25,
                completed_min: 25,
                interruptions: u32::MAX,
            },
        ] {
            assert!(
                adaptive_focus_minutes(&protocol, &[outcome]).is_none(),
                "{outcome:?} adapted"
            );
        }
        assert!(adaptive_focus_minutes(
            &protocol,
            &[FocusOutcome {
                planned_min: 25,
                completed_min: 25,
                interruptions: 0,
            }]
        )
        .is_some());
    }

    // ---- leap13 forged-struct sweep.

    #[test]
    fn proof22_allan_slope_forged_middle_points_refused() {
        let good = [
            AllanPoint {
                tau_secs: 1.0,
                deviation: 1e-9,
            },
            AllanPoint {
                tau_secs: 2.0,
                deviation: 5e-10,
            },
            AllanPoint {
                tau_secs: 4.0,
                deviation: 2.5e-10,
            },
        ];
        assert_eq!(classify_allan_slope(&good), ClockNoise::WhitePhase);
        // Only the endpoints were checked: a forged middle
        // (NaN, non-monotonic tau, non-positive deviation)
        // still classified from the endpoints alone.
        for middle in [
            AllanPoint {
                tau_secs: f64::NAN,
                deviation: 5e-10,
            },
            AllanPoint {
                tau_secs: 0.5,
                deviation: 5e-10,
            },
            AllanPoint {
                tau_secs: 2.0,
                deviation: f64::INFINITY,
            },
            AllanPoint {
                tau_secs: 2.0,
                deviation: 0.0,
            },
            AllanPoint {
                tau_secs: 2.0,
                deviation: -5e-10,
            },
        ] {
            let curve = [good[0], middle, good[2]];
            assert_eq!(
                classify_allan_slope(&curve),
                ClockNoise::Indeterminate,
                "{middle:?} classified"
            );
        }
    }

    #[test]
    fn proof22_calendar_date_names_refuse_forged_fields() {
        // French Republican: name/decade read from month
        // alone, ignoring a forged year/day.
        for forged in [
            FrenchRepublicanDate {
                year: 0,
                month: 1,
                day: 1,
            },
            FrenchRepublicanDate {
                year: 2,
                month: 1,
                day: 31,
            },
            FrenchRepublicanDate {
                year: 2,
                month: 13,
                day: 6,
            },
            FrenchRepublicanDate {
                year: 2,
                month: 1,
                day: 0,
            },
        ] {
            assert_eq!(forged.month_name(), None, "{forged:?}");
            assert_eq!(forged.decade_day(), 0, "{forged:?}");
        }
        let real = FrenchRepublicanDate {
            year: 2,
            month: 1,
            day: 1,
        };
        assert!(real.month_name().is_some());
        assert_eq!(real.decade_day(), 1);
        // Discordian: St. Tib's flag with season/day set,
        // and season with an impossible day.
        for forged in [
            DiscordianDate {
                yold: 3190,
                season: 3,
                day: 10,
                is_st_tibs_day: true,
            },
            DiscordianDate {
                yold: 3190,
                season: 3,
                day: 74,
                is_st_tibs_day: false,
            },
            DiscordianDate {
                yold: 3190,
                season: 3,
                day: 0,
                is_st_tibs_day: false,
            },
        ] {
            assert_eq!(forged.season_name(), None, "{forged:?}");
        }
        // Saka / Bengali month names over forged days.
        assert_eq!(
            SakaDate {
                year: 1945,
                month: 1,
                day: 32
            }
            .month_name(),
            None
        );
        assert_eq!(
            SakaDate {
                year: 1945,
                month: 2,
                day: 0
            }
            .month_name(),
            None
        );
        assert!(SakaDate {
            year: 1945,
            month: 1,
            day: 1
        }
        .month_name()
        .is_some());
        assert_eq!(
            BengaliDate {
                year: 1430,
                month: 1,
                day: 32
            }
            .month_name(),
            None
        );
        assert_eq!(
            BengaliDate {
                year: 1431,
                month: 11,
                day: 30
            }
            .month_name(),
            None,
            "Falgun 30 needs a leap Gregorian year"
        );
        assert!(BengaliDate {
            year: 1430,
            month: 1,
            day: 1
        }
        .month_name()
        .is_some());
    }
    // ---- second seeded batch (late leap11-13 hunt
    // ---- handoff): each reproduced failing before fix.

    #[test]
    fn proof22_temporal_hours_forged_lengths_refused() {
        use crate::leap11::{temporal_hours, TemporalHours};
        // Hour lengths not tied to sunrise/sunset: a
        // 60-minute day with 60-minute day hours.
        let forged = TemporalHours {
            sunrise_min: 0.0,
            sunset_min: 60.0,
            day_hour_min: 60.0,
            night_hour_min: 60.0,
        };
        assert_eq!(forged.hour_at(700.0), None);
        assert_eq!(forged.hour_start(false, 1), None);
        let real = temporal_hours(360.0, 1080.0).unwrap();
        assert!(real.hour_at(700.0).is_some());
        assert_eq!(real.hour_start(false, 1), Some(1080.0));
    }

    #[test]
    fn proof22_pending_announcement_text_must_be_clean() {
        use crate::leap11::{coalesce_announcements, PendingAnnouncement};
        for text in ["", "  ", " hi", "hi\u{7}", "hi\u{200b}"] {
            let pending = vec![PendingAnnouncement {
                at_unix: 0,
                priority: 1,
                text: text.to_string(),
            }];
            assert!(
                coalesce_announcements(&pending, 60).is_none(),
                "text {text:?} coalesced"
            );
        }
        let pending = vec![PendingAnnouncement {
            at_unix: 0,
            priority: 1,
            text: "Timer done".to_string(),
        }];
        assert_eq!(coalesce_announcements(&pending, 60).unwrap().len(), 1);
    }

    #[test]
    fn proof22_roman_date_label_impossible_refused() {
        use crate::leap11::{RomanDate, RomanMarker};
        // No year has ante diem XIX before February Nones.
        let forged = RomanDate {
            count: Some(19),
            marker: RomanMarker::Nones,
            marker_month: 2,
        };
        assert_eq!(forged.label(), None);
        let real = RomanDate {
            count: Some(2),
            marker: RomanMarker::Kalends,
            marker_month: 3,
        };
        assert!(real.label().is_some());
    }

    #[test]
    fn proof22_leap12_planning_catalogue_offset_mismatch_refused() {
        use crate::leap12::{date_spread, offset_clusters};
        use crate::model::WorldCity;
        // Catalogue name with a forged standard offset:
        // London at UTC+13/+14 read as fact.
        let forged = WorldCity {
            name: "London",
            country: "United Kingdom",
            offset_min: 780,
            lat_deg: 51.51,
            lon_deg: -0.13,
            aliases: "",
        };
        assert!(offset_clusters(&[&forged], 1_782_907_200).is_none());
        assert!(date_spread(&[&forged], 1_782_907_200).is_none());
        // Padded/control name and empty country refuse too.
        let padded = WorldCity {
            name: " London",
            country: "",
            offset_min: 0,
            lat_deg: 51.51,
            lon_deg: -0.13,
            aliases: "",
        };
        assert!(offset_clusters(&[&padded], 1_782_907_200).is_none());
    }

    #[test]
    fn proof22_recurrence_set_forged_rdates_refused() {
        use crate::leap12::{expand_recurrence_set, next_in_recurrence_set, RecurrenceSet};
        let forged = RecurrenceSet {
            rules: vec![],
            rdates: vec![i64::MAX],
            exdates: vec![],
            exrules: vec![],
        };
        assert!(expand_recurrence_set(&forged, 0, 10).is_none());
        assert!(next_in_recurrence_set(&forged, 0, 0).is_none());
        let forged_ex = RecurrenceSet {
            rules: vec![],
            rdates: vec![1_700_000_000],
            exdates: vec![i64::MIN],
            exrules: vec![],
        };
        assert!(expand_recurrence_set(&forged_ex, 0, 10).is_none());
        let real = RecurrenceSet {
            rules: vec![],
            rdates: vec![1_700_000_000],
            exdates: vec![],
            exrules: vec![],
        };
        assert_eq!(
            expand_recurrence_set(&real, 0, 10),
            Some(vec![1_700_000_000])
        );
    }

    #[test]
    fn proof22_holiday_def_forged_refused() {
        use crate::leap13::{
            holidays_in_year, resolve_holiday, HolidayDef, HolidayRule, ObservedShift,
        };
        let fixed = |month: u32, day: u32| HolidayRule::Fixed {
            month,
            day,
            observed: ObservedShift::None,
        };
        // Empty name resolves as a nameless holiday.
        assert!(resolve_holiday(
            HolidayDef {
                name: "",
                rule: fixed(1, 1)
            },
            2026
        )
        .is_none());
        // Structurally impossible rules refuse at
        // resolve time. (Seeded expectation corrected:
        // holidays_in_year's established contract skips
        // unresolvable defs and allows duplicate names
        // across dates, per leap13/proof6 fixtures; the
        // refusal lives in resolve_holiday/valid_rule.)
        for def in [
            HolidayDef {
                name: "Never",
                rule: fixed(2, 30),
            },
            HolidayDef {
                name: "Never",
                rule: fixed(4, 31),
            },
            HolidayDef {
                name: "Never",
                rule: HolidayRule::NthWeekday {
                    month: 13,
                    weekday: 1,
                    n: 1,
                },
            },
        ] {
            assert!(resolve_holiday(def, 2026).is_none(), "{def:?}");
            assert_eq!(holidays_in_year(&[def], 2026), Some(vec![]));
        }
        // Feb 29 is sparse, not invalid: empty in 2026,
        // present in 2028.
        let leap = HolidayDef {
            name: "Leap Day",
            rule: fixed(2, 29),
        };
        assert_eq!(holidays_in_year(&[leap], 2026), Some(vec![]));
        assert_eq!(holidays_in_year(&[leap], 2028).unwrap().len(), 1);
    }

    #[test]
    fn proof22_sim_alarm_duplicate_ids_refused() {
        use crate::leap13::{simulate_alarms, SimAlarm, SimPolicy};
        let alarm = SimAlarm {
            id: 7,
            fire_unix: 1000,
            ring_secs: 60,
            snooze_secs: 0,
            max_snoozes: 0,
            planned_snoozes: 0,
            priority: 0,
            repeat_every_secs: 0,
            max_fires: 1,
        };
        let policy = SimPolicy {
            max_concurrent_rings: 2,
            coalesce_window_secs: 0,
            miss_grace_secs: 0,
        };
        assert!(simulate_alarms(&[alarm, alarm], &[], policy, 2000).is_none());
        assert!(simulate_alarms(&[alarm], &[], policy, 2000).is_some());
    }
}
