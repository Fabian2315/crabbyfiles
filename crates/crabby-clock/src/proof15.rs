//! Proof/depth round 15: hostile and false-ready corpus
//! beyond rounds 1-14.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix.

#[cfg(test)]
mod tests {
    use crate::model::WORLD_CITIES;
    use crate::planner::CivilDate;

    fn city(name: &str) -> &'static crate::model::WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }

    fn d(year: i64, month: u32, day: u32) -> CivilDate {
        CivilDate::new(year, month, day).unwrap()
    }

    // ---- persist: future-version headers must never fall
    // back to the older backup (the next save would
    // overwrite the newer store) ----

    fn assert_future_store(header: &str) {
        let err = crate::persist::deserialize_store(header, 0).unwrap_err();
        assert!(
            err.starts_with("newer crabby-clock"),
            "header {header:?} gave generic corruption error: {err}"
        );
    }

    #[test]
    fn proof15_future_header_double_space_and_tab() {
        // A newer build writing (or a copy mangling) the
        // separator must not demote the header to generic
        // corruption, which load_store recovers from backup.
        assert_future_store("crabby-clock-store  6");
        assert_future_store("crabby-clock-store\t6");
    }

    #[test]
    fn proof15_future_header_bom() {
        assert_future_store("\u{feff}crabby-clock-store 6");
    }

    #[test]
    fn proof15_future_header_version_spellings() {
        assert_future_store("crabby-clock-store +6");
        assert_future_store("crabby-clock-store v6");
        assert_future_store("crabby-clock-store 6.0");
    }

    #[test]
    fn proof15_future_header_case_and_trailing_junk() {
        assert_future_store("Crabby-Clock-Store 6");
        assert_future_store("crabby-clock-store 6 extra");
    }

    #[test]
    fn proof15_future_alarms_header_double_space() {
        let err = crate::persist::deserialize_alarms("crabby-clock-alarms  2").unwrap_err();
        assert!(err.starts_with("newer crabby-clock"), "{err}");
    }

    fn temp_store(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-clock-proof15-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("clock.store")
    }

    fn write_valid_backup(path: &std::path::Path) {
        let backup = crate::persist::backup_path(path);
        std::fs::write(
            &backup,
            crate::persist::serialize_store(&[], &[], None, 1000),
        )
        .unwrap();
    }

    #[test]
    fn proof15_oversized_future_primary_not_recovered_from_backup() {
        // The size gate fires before the header is parsed;
        // a newer store that outgrew this build's cap is
        // still a future store, not corruption to recover
        // over.
        let path = temp_store("oversized-primary");
        let mut text = String::from("crabby-clock-store 6\n");
        text.push_str(&"x".repeat(crate::persist::MAX_STORE_BYTES as usize));
        std::fs::write(&path, text).unwrap();
        write_valid_backup(&path);
        let err = crate::persist::load_store(&path, 0).unwrap_err();
        assert!(err.starts_with("newer crabby-clock"), "{err}");
    }

    #[test]
    fn proof15_non_utf8_future_primary_not_recovered_from_backup() {
        let path = temp_store("utf8-primary");
        let mut bytes = b"crabby-clock-store 6\n".to_vec();
        bytes.extend_from_slice(&[0xff, 0xfe, 0x00]);
        std::fs::write(&path, bytes).unwrap();
        write_valid_backup(&path);
        let err = crate::persist::load_store(&path, 0).unwrap_err();
        assert!(err.starts_with("newer crabby-clock"), "{err}");
    }

    #[test]
    fn proof15_oversized_future_backup_named_behind_corrupt_primary() {
        // Saving must stay off: the backup is newer-format
        // even though it is too large for this build to read.
        let path = temp_store("oversized-backup");
        std::fs::write(&path, "garbage\n").unwrap();
        let backup = crate::persist::backup_path(&path);
        let mut text = String::from("crabby-clock-store 6\n");
        text.push_str(&"x".repeat(crate::persist::MAX_STORE_BYTES as usize));
        std::fs::write(&backup, text).unwrap();
        let err = crate::persist::load_store(&path, 0).unwrap_err();
        assert!(err.starts_with("newer crabby-clock"), "{err}");
    }

    // ---- DST year summary: permanent-offset adoption ----

    #[test]
    fn proof15_dst_year_permanent_adoption_springs_forward() {
        // Asuncion, 2024: clocks fell back 24 Mar, then
        // sprang forward 6 Oct into permanent -03. The
        // summary reported spring_forward: None (the
        // adoption's dst_after flag is false), so a caller
        // asking "when do clocks spring forward this year"
        // was told never, in the year of the gap.
        let summary = crate::planner::dst_year_summary(city("Asuncion"), 2024).unwrap();
        assert_eq!(summary.fall_back, Some(1_711_249_200));
        assert_eq!(summary.spring_forward, Some(1_728_187_200));
    }

    // ---- agent facade: refusal must not read as "empty" ----

    fn api() -> crate::agent::AgentApi {
        crate::agent::AgentApi::new(vec![], vec![], 0, crate::agent::AgentPermissions::default())
    }

    #[test]
    fn proof15_agent_impacts_partial_coverage_year_refused() {
        // Sydney 2007 is only covered from the October
        // season start; Some([]) claims the whole year was
        // checked and no alarm date is affected.
        assert_eq!(
            api().alarm_dst_impacts("Sydney", 2, 30, 2007).unwrap(),
            None
        );
        assert_eq!(api().alarm_dst_impacts("Nuuk", 1, 30, 2023).unwrap(), None);
        // A fully covered safe year still answers Some([]).
        assert_eq!(
            api().alarm_dst_impacts("Asuncion", 0, 30, 2025).unwrap(),
            Some(vec![])
        );
    }

    #[test]
    fn proof15_agent_impacts_invalid_time_or_year_refused() {
        assert_eq!(
            api().alarm_dst_impacts("London", 24, 0, 2026).unwrap(),
            None
        );
        assert_eq!(
            api().alarm_dst_impacts("London", 1, 30, 1800).unwrap(),
            None
        );
    }

    #[test]
    fn proof15_agent_offset_timeline_refusals_not_empty() {
        // Inverted window and pre-coverage window both
        // returned Some([]): "no segments" reads as a
        // checked timeline, not a refusal.
        assert_eq!(api().offset_timeline("London", 100, 50).unwrap(), None);
        assert_eq!(api().offset_timeline("Kyiv", 0, 86_400).unwrap(), None);
        let ok = api()
            .offset_timeline("London", 1_767_225_600, 1_767_225_600 + 86_400)
            .unwrap();
        assert!(ok.is_some_and(|segments| !segments.is_empty()));
    }

    // ---- planner recurrence: cap truncation ----

    #[test]
    fn proof15_occurrences_between_over_cap_refused() {
        // Two years of daily occurrences silently truncated
        // to the 366 cap, presenting a partial list as the
        // whole range.
        let daily = crate::planner::Recurrence::Daily { interval: 1 };
        assert!(daily
            .occurrences_between(d(2026, 1, 1), d(2026, 1, 1), d(2027, 12, 31))
            .is_err());
        // Exactly at the cap is still a complete answer.
        let year = daily
            .occurrences_between(d(2024, 1, 1), d(2024, 1, 1), d(2024, 12, 31))
            .unwrap();
        assert_eq!(year.len(), 366);
    }

    // ---- leap20: beta must stay below c ----

    #[test]
    fn proof15_beta_from_rapidity_below_one() {
        // tanh(20) rounds to exactly 1.0 in f64: a beta of
        // exactly c is the one value every consumer refuses.
        for rapidity in [20.0, 100.0, 700.0] {
            let beta = crate::leap20::beta_from_rapidity20(rapidity).unwrap();
            assert!(beta < 1.0 && beta > 0.99, "rapidity {rapidity}: {beta}");
        }
        let beta = crate::leap20::beta_from_rapidity20(-20.0).unwrap();
        assert!(beta > -1.0 && beta < -0.99, "{beta}");
    }

    #[test]
    fn proof15_add_velocities_below_one() {
        let beta =
            crate::leap20::add_velocities20(0.999_999_999_999_999_9, 0.999_999_999_999_999_9)
                .unwrap();
        assert!(beta < 1.0 && beta > 0.99, "{beta}");
        let beta =
            crate::leap20::add_velocities20(-0.999_999_999_999_999_9, -0.999_999_999_999_999_9)
                .unwrap();
        assert!(beta > -1.0 && beta < -0.99, "{beta}");
    }

    #[test]
    fn proof15_agent_city_transitions_pre_era_refused() {
        // Kyiv in 1970 is outside the modelled era: Some([])
        // claims no transitions ahead, the same answer a
        // no-DST city gives.
        assert_eq!(api().city_transitions("Kyiv", 0, 2).unwrap(), None);
        assert_eq!(
            api().city_transitions("Tokyo", 1_767_225_600, 2).unwrap(),
            Some(vec![])
        );
    }

    #[test]
    fn proof15_agent_conversion_table_pre_era_refused() {
        // An empty table for a known city at a pre-era
        // instant reads as "no hours", not a refusal.
        assert!(api().conversion_table(&["Kyiv"], 0).is_err());
        assert_eq!(
            api()
                .conversion_table(&["Kyiv"], 1_767_225_600)
                .unwrap()
                .len(),
            24
        );
    }

    #[test]
    fn proof15_agent_meeting_overlap_invalid_hours_refused() {
        // Inverted business hours returned the same None as
        // a genuine no-overlap pair.
        assert!(api()
            .meeting_overlap(&["New York", "London"], 1_767_225_600, 7, 17, 9)
            .is_err());
        assert_eq!(
            api()
                .meeting_overlap(&["New York", "Tokyo"], 1_767_225_600, 7, 9, 17)
                .unwrap(),
            None
        );
    }

    // ---- persist: a save must not overwrite a newer store ----

    #[test]
    fn proof15_save_refuses_overwrite_future_primary() {
        let path = temp_store("save-future-primary");
        std::fs::write(&path, "crabby-clock-store 6\nseen 1\n").unwrap();
        let store = crate::persist::Store::default();
        let err = crate::persist::save_store_full(&store, 1000, &path).unwrap_err();
        assert!(err.starts_with("newer crabby-clock"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "crabby-clock-store 6\nseen 1\n"
        );
    }

    #[test]
    fn proof15_save_refuses_overwrite_future_backup() {
        let path = temp_store("save-future-backup");
        let valid = crate::persist::serialize_store(&[], &[], None, 1000);
        std::fs::write(&path, &valid).unwrap();
        let backup = crate::persist::backup_path(&path);
        std::fs::write(&backup, "crabby-clock-store  6\n").unwrap();
        let store = crate::persist::Store::default();
        let err = crate::persist::save_store_full(&store, 2000, &path).unwrap_err();
        assert!(err.starts_with("newer crabby-clock"), "{err}");
        // Neither file was touched.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), valid);
        assert_eq!(
            std::fs::read_to_string(&backup).unwrap(),
            "crabby-clock-store  6\n"
        );
    }

    #[test]
    fn proof15_save_alarms_refuses_overwrite_future_file() {
        let path = temp_store("save-future-alarms");
        std::fs::write(&path, "crabby-clock-alarms 2\n").unwrap();
        let err = crate::persist::save_alarms(&[], &path).unwrap_err();
        assert!(err.starts_with("newer crabby-clock"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "crabby-clock-alarms 2\n"
        );
    }

    #[test]
    fn proof15_load_alarms_oversized_future_named() {
        let path = temp_store("load-alarms-oversized");
        let mut text = String::from("crabby-clock-alarms 2\n");
        text.push_str(&"x".repeat(crate::persist::MAX_STORE_BYTES as usize));
        std::fs::write(&path, text).unwrap();
        let err = crate::persist::load_alarms(&path).unwrap_err();
        assert!(err.starts_with("newer crabby-clock"), "{err}");
    }
}
