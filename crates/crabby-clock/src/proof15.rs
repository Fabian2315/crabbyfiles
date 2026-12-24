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

    // ---- persist: recognised kind, unreadable version ----
    // (cross-review #941: these fell open to generic
    // corruption, so load recovered from the older backup
    // and the next save overwrote the file)

    fn assert_unrecognised_store(header: &str) {
        let err = crate::persist::deserialize_store(header, 0).unwrap_err();
        assert!(
            err.starts_with("unrecognised crabby-clock"),
            "header {header:?} gave generic corruption error: {err}"
        );
    }

    #[test]
    fn proof15_kind_with_unreadable_version_refused() {
        for header in [
            "crabby-clock-store",
            "crabby-clock-store six",
            "crabby-clock-store -6",
            "crabby-clock-store .6",
            "crabby-clock-store v",
            "crabby-clock-alarms",
            "crabby-clock-alarms two",
        ] {
            assert_unrecognised_store(header);
        }
        // Same in the alarms slot.
        for header in ["crabby-clock-alarms", "crabby-clock-alarms -2"] {
            let err = crate::persist::deserialize_alarms(header).unwrap_err();
            assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
        }
    }

    #[test]
    fn proof15_unreadable_version_primary_not_recovered_or_overwritten() {
        let path = temp_store("unreadable-version");
        std::fs::write(&path, "crabby-clock-store six\n").unwrap();
        write_valid_backup(&path);
        let err = crate::persist::load_store(&path, 0).unwrap_err();
        assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
        let store = crate::persist::Store::default();
        let err = crate::persist::save_store_full(&store, 1000, &path).unwrap_err();
        assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "crabby-clock-store six\n"
        );
    }

    #[test]
    fn proof15_noncanonical_known_header_refused() {
        // Known version, non-canonical spelling: refused by
        // name, never recovered over.
        for header in [
            "crabby-clock-store  5",
            "crabby-clock-store\t5",
            "crabby-clock-store v5",
            "crabby-clock-store 05",
            "Crabby-Clock-Store 5",
            "\u{feff}crabby-clock-store 5",
            "crabby-clock-store 5 extra",
        ] {
            assert_unrecognised_store(header);
        }
        let path = temp_store("noncanonical-known");
        std::fs::write(&path, "crabby-clock-store  5\n").unwrap();
        write_valid_backup(&path);
        let err = crate::persist::load_store(&path, 0).unwrap_err();
        assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
    }

    #[test]
    fn proof15_wrong_kind_header_refused_in_each_slot() {
        // A store file in the alarms slot, and vice versa
        // (the store slot accepts only the exact legacy v1
        // alarms header, not other alarms versions/spellings).
        let err = crate::persist::deserialize_alarms("crabby-clock-store 5\n").unwrap_err();
        assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
        assert_unrecognised_store("crabby-clock-alarms  1");
        // On disk: save_alarms must not overwrite a store file.
        let path = temp_store("wrong-kind-alarms-slot");
        std::fs::write(&path, "crabby-clock-store 5\n").unwrap();
        let err = crate::persist::save_alarms(&[], &path).unwrap_err();
        assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "crabby-clock-store 5\n"
        );
    }

    #[test]
    fn proof15_peek_long_separator_future_not_recovered() {
        // Cross-review #941: the 512-byte peek saw only the
        // kind plus separator padding, reported no refusal,
        // and the oversized/non-UTF-8 future store was
        // recovered over from the backup.
        for (tag, body) in [
            (
                "long-sep-oversized",
                vec![b'x'; crate::persist::MAX_STORE_BYTES as usize],
            ),
            ("long-sep-utf8", vec![0xff, 0xfe, 0x00]),
        ] {
            let path = temp_store(tag);
            let mut bytes = format!("crabby-clock-store{}6\n", " ".repeat(600)).into_bytes();
            bytes.extend_from_slice(&body);
            std::fs::write(&path, &bytes).unwrap();
            write_valid_backup(&path);
            let err = crate::persist::load_store(&path, 0).unwrap_err();
            assert!(err.starts_with("newer crabby-clock"), "{tag}: {err}");
            // And a save must not overwrite it either.
            let store = crate::persist::Store::default();
            let err = crate::persist::save_store_full(&store, 1000, &path).unwrap_err();
            assert!(err.starts_with("newer crabby-clock"), "{tag}: {err}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn proof15_peek_long_leading_and_trailing_mangling_refused() {
        // Long leading padding before a future header, and
        // long trailing padding hiding junk after a known
        // version, both beyond the old 512-byte peek.
        let path = temp_store("long-leading");
        let mut bytes = format!("{}crabby-clock-store 6\n", " ".repeat(600)).into_bytes();
        bytes.extend_from_slice(&[0xff, 0xfe]);
        std::fs::write(&path, bytes).unwrap();
        write_valid_backup(&path);
        let err = crate::persist::load_store(&path, 0).unwrap_err();
        assert!(err.starts_with("newer crabby-clock"), "{err}");

        let path = temp_store("long-trailing");
        let mut bytes = format!("crabby-clock-store 5{}extra\n", " ".repeat(600)).into_bytes();
        bytes.extend_from_slice(&[0xff, 0xfe]);
        std::fs::write(&path, bytes).unwrap();
        write_valid_backup(&path);
        let err = crate::persist::load_store(&path, 0).unwrap_err();
        assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
    }

    #[test]
    fn proof15_peek_unverifiable_file_fails_closed() {
        // Cross-review #941: peek swallowed every I/O error,
        // so an unreadable future primary/backup looked like
        // "no refusal" and a save overwrote it. A path under
        // a regular file fails open with ENOTDIR (not
        // NotFound) on every platform/user, unlike chmod 000
        // under root.
        let path = temp_store("unverifiable");
        std::fs::write(&path, "not a directory").unwrap();
        let nested = path.join("clock.store");
        let store = crate::persist::Store::default();
        let err = crate::persist::save_store_full(&store, 1000, &nested).unwrap_err();
        assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
        let err = crate::persist::save_alarms(&[], &nested).unwrap_err();
        assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
        let err = crate::persist::load_alarms(&nested).unwrap_err();
        assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
        // Missing is still normal: first save in a fresh
        // directory works, and a missing primary still
        // recovers from its backup.
        let fresh = temp_store("unverifiable-fresh");
        crate::persist::save_store_full(&store, 1000, &fresh).unwrap();
        std::fs::remove_file(&fresh).unwrap();
        assert!(
            crate::persist::load_store(&fresh, 1000)
                .unwrap()
                .recovered_from_backup
        );
    }

    #[cfg(unix)]
    #[test]
    fn proof15_peek_unreadable_future_backup_blocks_save() {
        use std::os::unix::fs::PermissionsExt;
        // Root ignores mode bits; only seed where the file
        // really is unreadable.
        if std::fs::read("/proc/self/status")
            .is_ok_and(|s| String::from_utf8_lossy(&s).contains("\nUid:\t0\t"))
        {
            return;
        }
        let path = temp_store("unreadable-backup");
        let valid = crate::persist::serialize_store(&[], &[], None, 1000);
        std::fs::write(&path, &valid).unwrap();
        let backup = crate::persist::backup_path(&path);
        std::fs::write(&backup, "crabby-clock-store 6\n").unwrap();
        std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o000)).unwrap();
        let store = crate::persist::Store::default();
        let result = crate::persist::save_store_full(&store, 2000, &path);
        std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = result.unwrap_err();
        assert!(err.starts_with("unrecognised crabby-clock"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), valid);
        assert_eq!(
            std::fs::read_to_string(&backup).unwrap(),
            "crabby-clock-store 6\n"
        );
    }

    // ---- cheap cross-review notes ----

    #[test]
    fn proof15_bode_magnitude_huge_ratio_not_false_zero() {
        // r = 1e160: r*r overflowed inside hypot's argument
        // and the magnitude reported a false exact 0; the
        // true value ~1/r^2 = 1e-320 is a representable
        // subnormal.
        let mag = crate::leap22b::bode_mag_second_order22(0.7, 1.0e-145, 1.0e15).unwrap();
        assert!(mag > 0.0, "{mag}");
        assert!((mag / 1.0e-320 - 1.0).abs() < 0.01, "{mag}");
        // First-order sibling: x = w*tau = 1e27, x*x overflowed.
        let mag = crate::leap22b::bode_mag_first_order22(1.0e12, 1.0e15).unwrap();
        assert!((mag / 1.0e-27 - 1.0).abs() < 0.01, "{mag}");
    }

    #[test]
    fn proof15_phase_noise_large_flat_table() {
        // A full-size table (1,024 points) of flat -100
        // dBc/Hz: integrated single-sideband power over
        // 1-10 kHz is 1e-10 * 9000, whatever the breakpoint
        // count.
        let points: Vec<crate::leap15::PhaseNoisePoint15> = (0..1024)
            .map(|i| crate::leap15::PhaseNoisePoint15 {
                offset_hz: 100.0 * (1.01f64).powi(i),
                dbc_per_hz: -100.0,
            })
            .collect();
        let jitter =
            crate::leap15::phase_noise_jitter15(&points, 1_000.0, 10_000.0, 10_000_000.0).unwrap();
        let expected = 10.0 * (1.0e-10 * 9_000.0f64).log10();
        assert!(
            (jitter.integrated_dbc - expected).abs() < 0.01,
            "{} vs {expected}",
            jitter.integrated_dbc
        );
    }
}
