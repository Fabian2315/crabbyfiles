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
}
