//! Proof/depth round 23: hostile and false-ready corpus
//! beyond rounds 1-22, including proof22's recorded
//! candidates (rata_die/lilian_date forged-date sentinel,
//! Rrule2 until_unix bound, FocusProtocol set_*_min
//! saturated forged values, leap14+ forged-struct sweep,
//! main.rs draw-path forged fields).
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix. The
//! main.rs wiring seeds live in main.rs's bin tests
//! (App is bin-private); the rest live here.

#[cfg(test)]
mod tests {
    use crate::leap11::FocusProtocol;
    use crate::leap12::{expand_rrule2, next_rrule2_occurrence, parse_rrule2};
    use crate::leap13::{lilian_date_checked, rata_die_checked};
    use crate::leap14::{
        cutover_classify, cutover_classify_checked, cutover_preset, cutover_skipped_days,
        format_iso_week_date, historical_to_gregorian14, iso_week_date_checked,
        julian_from_gregorian14, leap_file_expired, parse_leap_seconds_file,
        revised_julian_from_gregorian, CutoverPreset, CutoverSide14, IsoWeekDate, LeapSecondEntry,
        LeapSecondsFile,
    };
    use crate::planner::CivilDate;

    fn date(year: i64, month: u32, day: u32) -> CivilDate {
        CivilDate::new(year, month, day).unwrap()
    }

    // ---- proof22 candidate: Rrule2 until_unix bound. The
    // ---- parser only produces UNTIL inside the four-digit
    // ---- year range, but is_valid accepted i64 extremes,
    // ---- so a forged rule expanded as if UNTIL were real
    // ---- (and format_rrule2 silently dropped it).

    #[test]
    fn proof23_rrule2_until_outside_parser_range_refuses() {
        let dtstart = 1_700_000_000;
        for until in [i64::MIN, i64::MAX, 253_402_300_800, -62_167_219_201] {
            let mut rule = parse_rrule2("FREQ=DAILY").unwrap();
            rule.until_unix = Some(until);
            assert!(!rule.is_valid(), "until {until} must refuse");
            assert_eq!(expand_rrule2(&rule, dtstart, 0), None);
            assert_eq!(next_rrule2_occurrence(&rule, dtstart, 0, dtstart), None);
        }
        // The parser's own extremes stay valid: year 0000
        // start and the last second of 9999.
        for text in ["FREQ=DAILY;UNTIL=00000101", "FREQ=DAILY;UNTIL=99991231"] {
            let rule = parse_rrule2(text).unwrap();
            assert!(rule.is_valid(), "{text}");
        }
        let mut rule = parse_rrule2("FREQ=DAILY").unwrap();
        rule.until_unix = Some(253_402_300_799); // 9999-12-31T23:59:59Z
        assert!(rule.is_valid());
        assert!(expand_rrule2(&rule, dtstart, 0).is_some());
    }

    // ---- proof22 candidate: FocusProtocol set_*_min
    // ---- saturated forged values into plausible totals.

    #[test]
    fn proof23_focus_protocol_set_minutes_refuse_forged() {
        let good = FocusProtocol {
            name: "classic",
            focus_min: 25,
            short_break_min: 5,
            long_break_min: 15,
            cycles_before_long: 4,
            note: "",
        };
        assert_eq!(good.set_focus_min(), 100);
        assert_eq!(good.set_wall_min(), 100 + 15 + 15);
        for forged in [
            FocusProtocol {
                focus_min: u32::MAX,
                ..good
            },
            FocusProtocol {
                cycles_before_long: 0,
                ..good
            },
            FocusProtocol {
                cycles_before_long: u32::MAX,
                ..good
            },
            FocusProtocol {
                focus_min: 4,
                ..good
            },
            FocusProtocol {
                long_break_min: 1,
                ..good
            },
            FocusProtocol {
                name: " classic",
                ..good
            },
            FocusProtocol {
                note: " padded ",
                ..good
            },
        ] {
            assert_eq!(forged.set_focus_min(), 0, "{forged:?}");
            assert_eq!(forged.set_wall_min(), 0, "{forged:?}");
        }
    }

    // ---- leap14 sweep: ISO week date forged fields.

    #[test]
    fn proof23_format_iso_week_date_refuses_forged() {
        assert_eq!(
            format_iso_week_date(IsoWeekDate {
                iso_year: 2026,
                week: 52,
                weekday: 3,
            }),
            "2026-W52-3"
        );
        for forged in [
            IsoWeekDate {
                iso_year: 2026,
                week: 0,
                weekday: 1,
            },
            IsoWeekDate {
                iso_year: 2026,
                week: 54,
                weekday: 1,
            },
            IsoWeekDate {
                iso_year: 2026,
                week: 52,
                weekday: 0,
            },
            IsoWeekDate {
                iso_year: 2026,
                week: 52,
                weekday: 8,
            },
            IsoWeekDate {
                iso_year: 10_000,
                week: 1,
                weekday: 1,
            },
        ] {
            assert_eq!(
                format_iso_week_date(forged),
                "Invalid ISO week date",
                "{forged:?}"
            );
        }
    }

    // ---- leap14 sweep: cutover presets and Julian /
    // ---- Revised Julian conversion of forged dates.

    #[test]
    fn proof23_cutover_forged_preset_and_nominal_refuse() {
        let britain = cutover_preset("britain-america-1752").unwrap();
        assert_eq!(cutover_skipped_days(britain), 11);
        assert_eq!(
            cutover_classify(britain, date(1752, 9, 2)),
            CutoverSide14::Julian
        );
        assert_eq!(
            cutover_classify(britain, date(1752, 9, 10)),
            CutoverSide14::Skipped
        );
        assert_eq!(
            cutover_classify_checked(britain, date(1752, 9, 14)),
            Some(CutoverSide14::Gregorian)
        );
        // Forged nominal date on the Gregorian side was
        // returned as itself.
        let forged_nominal = CivilDate {
            year: 2026,
            month: 13,
            day: 40,
        };
        assert_eq!(historical_to_gregorian14(britain, forged_nominal), None);
        assert_eq!(cutover_classify_checked(britain, forged_nominal), None);
        // The infallible classify must not call it Gregorian.
        assert_eq!(
            cutover_classify(britain, forged_nominal),
            CutoverSide14::Skipped
        );
        // Reversed / invalid presets refuse everywhere.
        let reversed = CutoverPreset {
            name: "reversed",
            last_julian: date(1752, 9, 14),
            first_gregorian: date(1752, 9, 2),
        };
        let invalid_dates = CutoverPreset {
            name: "invalid",
            last_julian: CivilDate {
                year: 1752,
                month: 13,
                day: 2,
            },
            first_gregorian: date(1752, 9, 14),
        };
        let padded_name = CutoverPreset {
            name: " britain ",
            ..britain
        };
        for preset in [reversed, invalid_dates, padded_name] {
            assert_eq!(cutover_skipped_days(preset), -1, "{preset:?}");
            assert_eq!(cutover_classify_checked(preset, date(1752, 9, 2)), None);
            assert_eq!(historical_to_gregorian14(preset, date(1752, 9, 2)), None);
        }
        // Forged Gregorian dates converted as the epoch.
        assert_eq!(julian_from_gregorian14(forged_nominal), None);
        assert_eq!(revised_julian_from_gregorian(forged_nominal), None);
        assert!(julian_from_gregorian14(date(2000, 1, 14)).is_some());
        assert!(revised_julian_from_gregorian(date(2000, 1, 1)).is_some());
    }

    // ---- leap14 sweep: leap-seconds file parser accepted
    // ---- duplicate #@/#$ lines (last wins) and unbounded
    // ---- expiry/update instants; leap_file_expired trusted
    // ---- a forged far-future expiry forever.

    #[test]
    fn proof23_leap_seconds_file_hostile_headers_refuse() {
        let entry = "2272060800\t10\n";
        let dup_expiry = format!("#@ 4000000000\n#@ 4100000000\n{entry}");
        assert!(parse_leap_seconds_file(&dup_expiry).is_err());
        let dup_updated = format!("#$ 3800000000\n#$ 3900000000\n{entry}");
        assert!(parse_leap_seconds_file(&dup_updated).is_err());
        // Expiry/update beyond the bounded instant range.
        for header in [
            "#@ 99999999999999",
            "#$ 99999999999999",
            "#@ -99999999999999",
        ] {
            let text = format!("{header}\n{entry}");
            assert!(parse_leap_seconds_file(&text).is_err(), "{header}");
        }
        let good = parse_leap_seconds_file(&format!("#@ 4000000000\n{entry}")).unwrap();
        assert!(!leap_file_expired(&good, 1_700_000_000));
        // Forged file structs: expiry past the bounded range
        // or no entries at all is stale, never fresh.
        let forged_expiry = LeapSecondsFile {
            entries: vec![LeapSecondEntry {
                unix: 63_072_000,
                tai_minus_utc: 10,
            }],
            expires_unix: Some(i64::MAX),
            updated_unix: None,
        };
        assert!(leap_file_expired(&forged_expiry, 1_700_000_000));
        let empty = LeapSecondsFile {
            entries: Vec::new(),
            expires_unix: Some(4_000_000_000),
            updated_unix: None,
        };
        assert!(leap_file_expired(&empty, 1_700_000_000));
    }

    // ---- proof22 candidate: rata_die/lilian_date merged a
    // ---- forged date into the epoch's day count. Checked
    // ---- forms refuse, mirroring CivilDate::to_days_checked
    // ---- (proof 17).

    #[test]
    fn proof23_rata_die_and_lilian_checked_refuse_forged() {
        assert_eq!(rata_die_checked(date(1, 1, 1)), Some(1));
        assert_eq!(lilian_date_checked(date(1582, 10, 15)), Some(1));
        for forged in [
            CivilDate {
                year: 2026,
                month: 13,
                day: 40,
            },
            CivilDate {
                year: 2023,
                month: 2,
                day: 29,
            },
            CivilDate {
                year: 10_000,
                month: 1,
                day: 1,
            },
            CivilDate {
                year: i64::MAX,
                month: 1,
                day: 1,
            },
        ] {
            assert_eq!(rata_die_checked(forged), None, "{forged:?}");
            assert_eq!(lilian_date_checked(forged), None, "{forged:?}");
        }
        let d = date(2026, 12, 23);
        assert_eq!(rata_die_checked(d), Some(crate::leap13::rata_die(d)));
        assert_eq!(lilian_date_checked(d), Some(crate::leap13::lilian_date(d)));
    }

    // ---- leap14 sweep: ISO week date forged fields.

    #[test]
    fn proof23_iso_week_date_checked_and_format_refuse_forged() {
        // 2026-12-23 is ISO 2026-W52-3.
        let w = iso_week_date_checked(date(2026, 12, 23)).unwrap();
        assert_eq!(
            w,
            IsoWeekDate {
                iso_year: 2026,
                week: 52,
                weekday: 3,
            }
        );
        assert_eq!(format_iso_week_date(w), "2026-W52-3");
        assert_eq!(
            iso_week_date_checked(CivilDate {
                year: 2026,
                month: 13,
                day: 40,
            }),
            None
        );
        assert_eq!(
            iso_week_date_checked(CivilDate {
                year: i64::MIN,
                month: 1,
                day: 1,
            }),
            None
        );
        for forged in [
            IsoWeekDate {
                iso_year: 2026,
                week: 0,
                weekday: 1,
            },
            IsoWeekDate {
                iso_year: 2026,
                week: 54,
                weekday: 1,
            },
            IsoWeekDate {
                iso_year: 2026,
                week: 52,
                weekday: 0,
            },
            IsoWeekDate {
                iso_year: 2026,
                week: 52,
                weekday: 8,
            },
            IsoWeekDate {
                iso_year: 10_000,
                week: 1,
                weekday: 1,
            },
        ] {
            assert_eq!(
                format_iso_week_date(forged),
                "Invalid ISO week date",
                "{forged:?}"
            );
        }
    }

    // ---- leap14/15/16 sweep (hunt batch 1).

    #[test]
    fn proof23_islamic_from_gregorian_refuses_forged_date() {
        use crate::leap14::{islamic_from_gregorian14, IslamicVariant};
        assert_eq!(
            islamic_from_gregorian14(
                IslamicVariant::CivilTypeI,
                CivilDate {
                    year: 2026,
                    month: 2,
                    day: 30,
                },
            ),
            None
        );
        assert!(islamic_from_gregorian14(IslamicVariant::CivilTypeI, date(2026, 12, 23)).is_some());
    }

    #[test]
    fn proof23_tle_methods_refuse_forged() {
        use crate::leap15::Tle15;
        let good = Tle15 {
            catalog: 25544,
            classification: 'U',
            epoch_unix_secs: 1_700_000_000.0,
            mean_motion_rev_day: 15.5,
            mean_motion_dot: 0.0,
            bstar: 0.0,
            inclination_deg: 51.6,
            raan_deg: 10.0,
            eccentricity: 0.001,
            arg_perigee_deg: 20.0,
            mean_anomaly_deg: 30.0,
            rev_number: 1,
        };
        assert!(good.period_min() > 90.0 && good.period_min() < 95.0);
        assert!(good.semi_major_axis_km() > 6_000.0);
        assert!(good.footprint_radius_km(10.0).is_some());
        for forged in [
            Tle15 {
                mean_motion_rev_day: 0.0,
                ..good
            },
            Tle15 {
                mean_motion_rev_day: -15.0,
                ..good
            },
            Tle15 {
                mean_motion_rev_day: f64::NAN,
                ..good
            },
            Tle15 {
                eccentricity: 2.0,
                ..good
            },
            Tle15 {
                inclination_deg: 999.0,
                ..good
            },
            Tle15 {
                epoch_unix_secs: f64::INFINITY,
                ..good
            },
        ] {
            assert_eq!(forged.period_min(), 0.0, "{forged:?}");
            assert_eq!(forged.semi_major_axis_km(), 0.0, "{forged:?}");
            assert_eq!(forged.perigee_apogee_km(), (0.0, 0.0), "{forged:?}");
            assert_eq!(forged.footprint_radius_km(10.0), None, "{forged:?}");
        }
    }

    #[test]
    fn proof23_oncalendar_describe_refuses_forged() {
        use crate::leap15::OnCalendar15;
        let forged = OnCalendar15 {
            weekdays: Some([false; 7]),
            years: Some(vec![i64::MIN, 99_999]),
            months: [false; 13],
            days: [false; 32],
            last_days: [false; 32],
            times_of_day_secs: vec![u32::MAX],
        };
        assert_eq!(forged.describe(), "invalid calendar expression");
    }

    #[test]
    fn proof23_ntp_reference_id_label_never_echoes_controls() {
        use crate::leap16::{ntp_reference_id_label16, NtpPacket16};
        let mut packet = NtpPacket16 {
            stratum: 1,
            reference_id: *b"GPS\0",
            ..NtpPacket16::default()
        };
        assert_eq!(ntp_reference_id_label16(&packet), "reference clock GPS");
        for id in [[0x1b, b'[', b'3', b'1'], *b"G\0PS", *b"GP S", [0; 4]] {
            packet.reference_id = id;
            let label = ntp_reference_id_label16(&packet);
            assert!(
                label.chars().all(|c| c.is_ascii_graphic() || c == ' '),
                "{label:?}"
            );
            assert_eq!(label, "primary reference (unnamed)", "{id:?}");
        }
    }

    #[test]
    fn proof23_ntp_validate_and_encode_refuse_forged_structure() {
        use crate::leap16::{
            ntp_encode16, ntp_validate16, NtpExtension16, NtpMode16, NtpPacket16, NtpTimestamp16,
        };
        let ts = |secs: u32| NtpTimestamp16 { secs, frac: 0 };
        let good = NtpPacket16 {
            mode: NtpMode16::Server,
            stratum: 2,
            reference_ts: ts(99),
            receive_ts: ts(100),
            transmit_ts: ts(101),
            ..NtpPacket16::default()
        };
        assert!(ntp_validate16(&good).is_empty());
        assert!(ntp_encode16(&good).is_some());
        // Precision/extensions/MAC were never inspected.
        for forged in [
            NtpPacket16 {
                precision: 127,
                ..good.clone()
            },
            NtpPacket16 {
                extensions: vec![
                    NtpExtension16 {
                        field_type: 0,
                        value: vec![1],
                    };
                    100
                ],
                ..good.clone()
            },
            NtpPacket16 {
                mac: Some(vec![1]),
                ..good.clone()
            },
        ] {
            assert!(!ntp_validate16(&forged).is_empty(), "{forged:?}");
        }
        // Encode emitted future-version / impossible packets
        // its own validator flags.
        for forged in [
            NtpPacket16 {
                version: 7,
                ..good.clone()
            },
            NtpPacket16 {
                version: 0,
                ..good.clone()
            },
            NtpPacket16 {
                stratum: 255,
                ..good.clone()
            },
            NtpPacket16 {
                precision: 127,
                ..good.clone()
            },
            NtpPacket16 {
                root_delay_raw: -1,
                ..good.clone()
            },
        ] {
            assert_eq!(ntp_encode16(&forged), None, "{forged:?}");
        }
    }

    #[test]
    fn proof23_backoff_decorrelated_refuses_forged_policy() {
        use crate::leap16::{Backoff16, BackoffRng16, Jitter16};
        for forged in [
            Backoff16 {
                base_ms: -5,
                cap_ms: -1,
                jitter: Jitter16::Decorrelated,
            },
            Backoff16 {
                base_ms: 100,
                cap_ms: 50,
                jitter: Jitter16::Decorrelated,
            },
            Backoff16 {
                base_ms: 0,
                cap_ms: 0,
                jitter: Jitter16::Decorrelated,
            },
        ] {
            let mut rng = BackoffRng16::new16(7);
            assert_eq!(forged.delay_ms16(0, 0, &mut rng), 0, "{forged:?}");
            assert_eq!(forged.delay_ms16(3, i64::MAX, &mut rng), 0);
        }
        let good = Backoff16::new16(100, 1_000, Jitter16::Decorrelated).unwrap();
        let mut rng = BackoffRng16::new16(7);
        let delay = good.delay_ms16(0, 100, &mut rng);
        assert!((100..=300).contains(&delay), "{delay}");
    }

    #[test]
    fn proof23_nmea_derived_values_refuse_forged() {
        use crate::leap16::{NmeaRmc16, NmeaZda16};
        let good_rmc = NmeaRmc16 {
            time_secs: 3_600,
            time_frac: 0.5,
            active: true,
            lat_deg: Some(51.5),
            lon_deg: Some(-0.12),
            speed_knots: Some(10.0),
            course_deg: Some(90.0),
            date: Some(date(2026, 12, 23)),
            mode: Some('A'),
        };
        assert!(good_rmc.unix16().is_some());
        assert_eq!(good_rmc.speed_kmh16(), Some(18.52));
        for forged in [
            NmeaRmc16 {
                time_secs: u32::MAX,
                ..good_rmc.clone()
            },
            NmeaRmc16 {
                date: Some(CivilDate {
                    year: 2026,
                    month: 2,
                    day: 30,
                }),
                ..good_rmc.clone()
            },
            NmeaRmc16 {
                speed_knots: Some(f64::INFINITY),
                ..good_rmc.clone()
            },
            NmeaRmc16 {
                speed_knots: Some(-1.0),
                ..good_rmc.clone()
            },
        ] {
            // A forged speed refuses the speed, not the
            // (valid) instant; forged date/time refuse the
            // instant.
            if forged
                .speed_knots
                .is_some_and(|s| !s.is_finite() || s < 0.0)
            {
                assert_eq!(forged.speed_kmh16(), None, "{forged:?}");
                assert!(forged.unix16().is_some(), "{forged:?}");
            } else {
                assert_eq!(forged.unix16(), None, "{forged:?}");
            }
        }
        let good_zda = NmeaZda16 {
            time_secs: 3_600,
            date: date(2026, 12, 23),
            zone_hours: 0,
            zone_minutes: 0,
        };
        assert!(good_zda.unix16().is_some());
        for forged in [
            NmeaZda16 {
                time_secs: 86_400,
                ..good_zda
            },
            NmeaZda16 {
                date: CivilDate {
                    year: 2026,
                    month: 2,
                    day: 30,
                },
                ..good_zda
            },
            NmeaZda16 {
                zone_hours: 99,
                ..good_zda
            },
            NmeaZda16 {
                zone_minutes: 99,
                ..good_zda
            },
        ] {
            assert_eq!(forged.unix16(), None, "{forged:?}");
        }
    }

    // ---- leap17-23 sweep (hunt batches 2-3).

    #[test]
    fn proof23_snowflake_layout_forged_widths_refuse() {
        use crate::leap17::SnowflakeLayout17;
        for forged in [
            SnowflakeLayout17 {
                epoch_ms: 0,
                worker_bits: u32::MAX,
                sequence_bits: 2,
            },
            SnowflakeLayout17 {
                epoch_ms: 0,
                worker_bits: 2,
                sequence_bits: u32::MAX,
            },
            SnowflakeLayout17 {
                epoch_ms: 0,
                worker_bits: u32::MAX,
                sequence_bits: u32::MAX,
            },
        ] {
            assert!(!forged.valid(), "{forged:?}");
            assert_eq!(forged.timestamp_bits(), None);
            assert_eq!(forged.compose(0, 0, 0), None);
            assert_eq!(forged.decompose(0), None);
        }
        assert!(SnowflakeLayout17::TWITTER.valid());
    }

    #[test]
    fn proof23_version_vector_saturation_and_forged_get_refuse() {
        use crate::leap17::VersionVector17;
        let mut v = VersionVector17 {
            entries: vec![(1, u64::MAX)],
        };
        assert_eq!(v.increment(1), None);
        assert_eq!(v.entries, vec![(1, u64::MAX)]);
        // Forged duplicate entries: get must not report the
        // first duplicate as the node's version.
        let forged = VersionVector17 {
            entries: vec![(1, 1), (1, 2)],
        };
        assert_eq!(forged.get(1), 0);
        let good = VersionVector17 {
            entries: vec![(1, 2), (3, 5)],
        };
        assert_eq!(good.get(1), 2);
        assert_eq!(good.get(2), 0);
    }

    #[test]
    fn proof23_transit_snr_and_quadratic_fit_refuse_forged() {
        use crate::leap18::{quadratic_period_at18, transit_snr18, QuadraticFit18};
        assert_eq!(transit_snr18(4e6, f64::from_bits(1), 1_000_000_000), None);
        assert!(transit_snr18(10_000.0, 1_000.0, 100).is_some());
        for forged in [
            QuadraticFit18 {
                t0_unix: f64::NAN,
                period_secs: -1e12,
                quad_secs: 1e12,
                chi2: -5.0,
            },
            QuadraticFit18 {
                t0_unix: 1_700_000_000.0,
                period_secs: -100.0,
                quad_secs: 0.0,
                chi2: 1.0,
            },
            QuadraticFit18 {
                t0_unix: 1_700_000_000.0,
                period_secs: 100.0,
                quad_secs: 0.0,
                chi2: f64::INFINITY,
            },
        ] {
            assert_eq!(quadratic_period_at18(&forged, 1), None, "{forged:?}");
        }
        let good = QuadraticFit18 {
            t0_unix: 1_700_000_000.0,
            period_secs: 100.0,
            quad_secs: 0.001,
            chi2: 1.0,
        };
        assert!(quadratic_period_at18(&good, 10).is_some());
    }

    #[test]
    fn proof23_cbor_epoch_float_never_rounds() {
        use crate::leap19::decode_cbor_epoch19;
        // Tag 1, float64 0.9999999996: rounded across the
        // second boundary into an integral epoch.
        let bytes = [0xc1, 0xfb, 0x3f, 0xef, 0xff, 0xff, 0xff, 0xc9, 0x06, 0x40];
        assert_eq!(decode_cbor_epoch19(&bytes), None);
        // 0.1234567895 quantised to a different instant.
        let mut bytes = vec![0xc1, 0xfb];
        bytes.extend_from_slice(&0.1234567895f64.to_be_bytes());
        assert_eq!(decode_cbor_epoch19(&bytes), None);
        // Exact halves still decode.
        let mut bytes = vec![0xc1, 0xfb];
        bytes.extend_from_slice(&1.5f64.to_be_bytes());
        assert_eq!(decode_cbor_epoch19(&bytes), Some((1, 500_000_000)));
    }

    #[test]
    fn proof23_opening_hours_empty_selector_refuses() {
        use crate::leap19::{OpeningHours19, OpeningRule19};
        for forged in [
            OpeningHours19 {
                rules: vec![OpeningRule19 {
                    months: [false; 12],
                    weekdays: [true; 7],
                    ranges: vec![(540, 1020)],
                    off: false,
                }],
            },
            OpeningHours19 {
                rules: vec![OpeningRule19 {
                    months: [true; 12],
                    weekdays: [false; 7],
                    ranges: vec![(540, 1020)],
                    off: false,
                }],
            },
        ] {
            assert_eq!(forged.describe19(), "", "{forged:?}");
            assert_eq!(forged.is_open19(date(2026, 12, 23), 600), None);
        }
    }

    #[test]
    fn proof23_tz_source_bad_format_and_letter_refuse() {
        use crate::leap19::{parse_tz_source19, tz_transitions19};
        // %q is not a tzdata abbreviation escape; the
        // transition carried an empty abbreviation.
        if let Ok(src) = parse_tz_source19("Zone\tTest/City\t1:00\t-\t%q\n") {
            assert_eq!(tz_transitions19(&src, "Test/City", 2024, 2024), None);
        }
        // A bidi format control in a rule letter was echoed
        // into abbreviations.
        let text = "Rule\tTest\t2024\tonly\t-\tMar\tlastSun\t2:00\t1:00\tS\u{202e}\n\
                    Zone\tTest/City\t0:00\tTest\tX%sT\n";
        if let Ok(src) = parse_tz_source19(text) {
            assert_eq!(tz_transitions19(&src, "Test/City", 2024, 2024), None);
        }
    }

    #[test]
    fn proof23_gtfs_frequency_forged_trip_id_refuses() {
        use crate::leap19::{gtfs_frequency_departures19, GtfsFrequency19};
        for trip_id in ["", " T1", "T1\u{202e}", "T\t1"] {
            let forged = GtfsFrequency19 {
                trip_id: trip_id.to_string(),
                start_secs: 0,
                end_secs: 3600,
                headway_secs: 600,
                exact_times: false,
            };
            assert_eq!(gtfs_frequency_departures19(&forged), None, "{trip_id:?}");
        }
        let good = GtfsFrequency19 {
            trip_id: "T1".to_string(),
            start_secs: 0,
            end_secs: 3600,
            headway_secs: 600,
            exact_times: false,
        };
        assert!(gtfs_frequency_departures19(&good).is_some());
    }

    #[test]
    fn proof23_rocket_beta_never_reaches_c() {
        use crate::leap20::{rocket_after_proper20, rocket_flip_and_burn20};
        let flight = rocket_after_proper20(1.0, 100.0).unwrap();
        assert!(flight.beta < 1.0, "{}", flight.beta);
        assert!(flight.beta > 0.999_999);
        let (_, _, peak_beta) = rocket_flip_and_burn20(1.0, 1e9).unwrap();
        assert!(peak_beta < 1.0, "{peak_beta}");
        assert!(peak_beta > 0.999_999);
    }

    #[test]
    fn proof23_lora_and_nr_hostile_numerology_refuse() {
        use crate::leap21::{nr_slot_duration_ms21, nr_subcarrier_spacing_khz21, LoraConfig21};
        let bad = LoraConfig21 {
            spreading_factor: 99,
            bandwidth_hz: f64::NAN,
            coding_rate_index: 99,
            preamble_symbols: 0,
            explicit_header: true,
            crc: true,
        };
        assert_eq!(bad.symbol_ms21(), None);
        assert!(!bad.low_data_rate_optimise21());
        assert_eq!(nr_slot_duration_ms21(99), None);
        assert_eq!(nr_subcarrier_spacing_khz21(99), None);
        assert_eq!(nr_slot_duration_ms21(u32::MAX), None);
        assert!(nr_slot_duration_ms21(0).is_some());
    }

    #[test]
    fn proof23_queue_metrics_never_infinite() {
        use crate::leap21::{allen_cunneen_mean_wait21, mm1_metrics21, mmc_metrics21};
        let tiny = f64::MIN_POSITIVE;
        assert!(mm1_metrics21(tiny, tiny + 5e-324).is_none());
        assert!(mmc_metrics21(tiny, tiny + 5e-324, 1).is_none());
        assert_eq!(
            allen_cunneen_mean_wait21(tiny, tiny + 5e-324, 1, 0.0, 0.0),
            None
        );
        assert!(mm1_metrics21(8.0, 10.0).is_some());
        assert!(mmc_metrics21(8.0, 10.0, 2).is_some());
    }

    #[test]
    fn proof23_renewal_expected_never_nan_clamped() {
        use crate::leap21::renewal_expected21;
        assert_eq!(renewal_expected21(1e15, f64::MIN_POSITIVE, 0.0), None);
        assert_eq!(renewal_expected21(1e15, f64::MIN_POSITIVE, 1e30), None);
        assert!(renewal_expected21(1000.0, 100.0, 10_000.0).is_some());
    }

    #[test]
    fn proof23_frame_timing_never_infinite() {
        use crate::leap21::{
            effective_fps21, frame_duration_ms21, frame_intervals_spanned21, ms_until_vsync21,
            shutter_exposure_ms21,
        };
        let tiny = f64::MIN_POSITIVE;
        assert_eq!(frame_duration_ms21(tiny), None);
        assert_eq!(shutter_exposure_ms21(0.0, tiny), None);
        assert_eq!(ms_until_vsync21(tiny, 10.0), None);
        assert_eq!(frame_intervals_spanned21(20.0, tiny), None);
        assert_eq!(effective_fps21(20.0, tiny), None);
        assert!(frame_duration_ms21(60.0).is_some());
        assert_eq!(frame_intervals_spanned21(20.0, 60.0), Some(2));
    }

    #[test]
    fn proof23_bathtub_and_replacement_rates_never_infinite() {
        use crate::leap21::{
            age_replacement_cost_rate21, optimal_replacement_age21, run_to_failure_cost_rate21,
            Bathtub21, Weibull21,
        };
        let w = Weibull21 {
            beta: 2.0,
            eta: f64::MIN_POSITIVE,
        };
        let bat = Bathtub21 {
            infant: w,
            constant_rate: 0.0,
            wear_out: w,
        };
        assert_eq!(bat.hazard21(f64::MIN_POSITIVE), None);
        let life = Weibull21 {
            beta: 1.0,
            eta: f64::MIN_POSITIVE,
        };
        assert_eq!(run_to_failure_cost_rate21(life, 1e15), None);
        assert_eq!(
            age_replacement_cost_rate21(life, f64::MIN_POSITIVE, 1e15, 1e15),
            None
        );
        assert_eq!(optimal_replacement_age21(life, 0.0, 1e15), None);
        let good = Weibull21 {
            beta: 2.0,
            eta: 1000.0,
        };
        assert!(run_to_failure_cost_rate21(good, 100.0).is_some());
        assert!(optimal_replacement_age21(good, 10.0, 100.0).is_some());
    }

    #[test]
    fn proof23_traffic_queue_quotients_never_infinite() {
        use crate::leap21::{
            degree_of_saturation21, incremental_delay_secs21, littles_law_time21,
            offered_load_erlangs21, SignalPhase21,
        };
        let tiny = f64::MIN_POSITIVE;
        let phase = SignalPhase21 {
            flow_veh_h: 1e6,
            saturation_flow_veh_h: tiny,
            min_green_secs: 0.0,
        };
        assert_eq!(phase.flow_ratio21(), None);
        assert_eq!(degree_of_saturation21(1e6, tiny), None);
        assert_eq!(incremental_delay_secs21(1.0, tiny, tiny, 0.5, 1.0), None);
        assert_eq!(offered_load_erlangs21(1e12, tiny), None);
        assert_eq!(littles_law_time21(1e12, tiny), None);
        assert!(degree_of_saturation21(500.0, 1000.0).is_some());
        assert!(offered_load_erlangs21(8.0, 10.0).is_some());
    }

    #[test]
    fn proof23_mutation_selection_balance_is_a_frequency() {
        use crate::leap23::{
            mutation_selection_balance_dominant23, mutation_selection_balance_recessive23,
        };
        assert_eq!(mutation_selection_balance_recessive23(1.0, 0.01), None);
        assert_eq!(mutation_selection_balance_dominant23(1.0, 0.01), None);
        assert_eq!(
            mutation_selection_balance_recessive23(1e-6, 0.01),
            Some(0.01)
        );
        assert!(mutation_selection_balance_dominant23(1e-6, 0.01).is_some());
    }
}
