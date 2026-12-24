//! Proof/depth round 4: hostile and false-ready corpus
//! beyond rounds 1-3 (which covered `dst`/`model`/`planner`,
//! ICS/RRULE/POSIX/TZif/RFC/cron, then analytics/solar/
//! meeting-planning/store poisoning).
//!
//! This module is tests only. Round 4 audits the parser
//! layer those rounds did not reach: tzdata *source* text
//! (Leap-19), GTFS feeds and `opening_hours`, ASN.1/CBOR
//! wire times, NMEA sentences and Quartz cron (Leap-16),
//! and EDTF/UUID/ULID identifiers (Leap-17). Bugs found
//! are noted at each test; the fixes live with the code,
//! this file only proves them.

#[cfg(test)]
mod tests {
    use crate::leap16::{
        nmea_parse_coordinate16, nmea_parse_gga16, nmea_parse_gll16, nmea_parse_gsa16,
        nmea_parse_gsv16, nmea_parse_rmc16, nmea_parse_sentence16, nmea_parse_time16,
        nmea_parse_vtg16, nmea_parse_zda16, quartz_next16, quartz_parse16, NmeaSentence16,
        QuartzCron16, QuartzDom16, QuartzDow16,
    };
    use crate::leap17::{
        edtf_contains17, edtf_format17, edtf_parse17, edtf_parse_interval17, edtf_parse_set17,
        edtf_union_bound17, ulid_decode17, uuid_v7_17, EdtfDate17, EdtfPrecision17,
    };
    use crate::leap19::{
        decode_cbor_epoch19, encode_cbor_epoch19, gtfs_active_services19, gtfs_departures19,
        gtfs_service_active19, gtfs_trip_summary19, parse_asn1_generalized_time19,
        parse_asn1_utc_time19, parse_gtfs_calendar19, parse_gtfs_calendar_dates19,
        parse_gtfs_stop_times19, parse_opening_hours19, parse_tz_source19, tz_format_abbrev19,
        tz_transitions19, GtfsCalendar19, GtfsCalendarDate19, GtfsStopTime19, OpeningHours19,
        OpeningRule19, TzOn19, TzRule19, TzRulesRef19, TzSource19, TzTimeSuffix19, TzZone19,
        TzZoneLine19,
    };
    use crate::planner::CivilDate;

    fn date(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }

    // ---- tzdata source: panics and false-accepts ----

    #[test]
    fn tz_source_multibyte_month_and_weekday_do_not_panic() {
        // parse_tz_month19/parse_tz_weekday19 sliced
        // &text[..3]; a multibyte token whose byte 3 is not
        // a char boundary panicked instead of refusing.
        assert!(parse_tz_source19("Zone A 1:00 - X 2024 éé 1\n").is_err());
        assert!(parse_tz_source19(
            "Rule R 2020 only - Jan lastéé 2:00 1:00 S\nZone A 1:00 R X%sT\n"
        )
        .is_err());
        // Trailing garbage after a 3-letter prefix was
        // accepted as that month/weekday.
        assert!(parse_tz_source19("Zone A 1:00 - X 2024 Janitor 1\n").is_err());
        assert!(parse_tz_source19(
            "Rule R 2020 only - Jan lastSunny 2:00 1:00 S\nZone A 1:00 R X%sT\n"
        )
        .is_err());
        assert!(parse_tz_source19(
            "Rule R 2020 only - Septemberish 1 2:00 1:00 S\nZone A 1:00 R X%sT\n"
        )
        .is_err());
        // Honest abbreviations and full names still parse.
        assert!(parse_tz_source19(
            "Rule R 2020 only - September lastSunday 2:00 1:00 S\nZone A 1:00 R X%sT\n"
        )
        .is_ok());
        // Signed years/days are not tzdata numbers.
        assert!(parse_tz_source19("Zone A 1:00 - X +2024 Jan 1\n").is_err());
        assert!(parse_tz_source19("Zone A 1:00 - X 2024 Jan +1\n").is_err());
        assert!(parse_tz_source19(
            "Rule R 2020 only - Jan Sun>=+8 2:00 1:00 S\nZone A 1:00 R X%sT\n"
        )
        .is_err());
    }

    #[test]
    fn tz_source_link_collisions_and_open_ended_zones_refused() {
        // Duplicate alias, alias shadowing a zone, and a
        // self-link all parsed; resolution then silently
        // picked one.
        assert!(parse_tz_source19("Zone A 1:00 - X\nLink A B\nLink A B\n").is_err());
        assert!(parse_tz_source19("Zone A 1:00 - X\nZone B 2:00 - Y\nLink A B\n").is_err());
        assert!(parse_tz_source19("Link A B\nZone B 2:00 - Y\n").is_err());
        assert!(parse_tz_source19("Zone A 1:00 - X\nLink A A\n").is_err());
        // A zone whose last line still has an UNTIL has no
        // state after it; compiling fabricated one forever.
        assert!(parse_tz_source19("Zone A 1:00 - X 2024 Jan 1\n").is_err());
        // UNTIL moments must move forward within a zone.
        assert!(parse_tz_source19(
            "Zone A 1:00 - X 2025 Jan 1\n\t2:00 - Y 2024 Jan 1\n\t3:00 - Z\n"
        )
        .is_err());
        // Honest links still parse and resolve.
        let ok = parse_tz_source19("Zone A 1:00 - X\nLink A B\n").unwrap();
        assert!(tz_transitions19(&ok, "B", 2024, 2024).is_some());
    }

    #[test]
    fn tz_forged_rule_weekday_does_not_panic_transitions() {
        // tz_source_valid19 never checked the ON weekday;
        // LastWeekday(9)/WeekdayOnOrBefore(9, ..) looped
        // the day counter through zero (panic in debug).
        for on in [
            TzOn19::LastWeekday(9),
            TzOn19::WeekdayOnOrBefore(9, 31),
            TzOn19::WeekdayOnOrAfter(9, 1),
            TzOn19::Day(0),
            TzOn19::Day(32),
        ] {
            let source = TzSource19 {
                zones: vec![TzZone19 {
                    name: "A".to_string(),
                    lines: vec![TzZoneLine19 {
                        std_offset_secs: 3600,
                        rules: TzRulesRef19::Named("R".to_string()),
                        format: "X%sT".to_string(),
                        until: None,
                    }],
                }],
                rules: vec![TzRule19 {
                    name: "R".to_string(),
                    from_year: 2020,
                    to_year: 2030,
                    month: 3,
                    on,
                    at_secs: 7200,
                    at_suffix: TzTimeSuffix19::Wall,
                    save_secs: 3600,
                    letter: "S".to_string(),
                }],
                links: Vec::new(),
            };
            assert_eq!(tz_transitions19(&source, "A", 2024, 2024), None, "{on:?}");
        }
    }

    #[test]
    fn tz_format_abbrev_refuses_hostile_format_letter_offset() {
        // Out-of-range offset fabricated "+00:00"; a letter
        // containing '/' was then re-split as STD/DST; an
        // unknown % escape passed through literally; and
        // unbounded format/letter lengths allocated freely.
        assert_eq!(tz_format_abbrev19("%z", 0, "", i64::MAX), "");
        assert_eq!(tz_format_abbrev19("X%sT", 3600, "A/B", 7200), "");
        assert_eq!(tz_format_abbrev19("X%qT", 0, "", 0), "");
        assert_eq!(tz_format_abbrev19(&"%s".repeat(10_000), 0, "S", 0), "");
        assert_eq!(tz_format_abbrev19("X%sT", 0, &"S".repeat(10_000), 0), "");
        assert_eq!(tz_format_abbrev19("EST/EDT/XYZ", 0, "", 0), "");
        // Honest formats still expand.
        assert_eq!(tz_format_abbrev19("CE%sT", 3600, "S", 7200), "CEST");
        assert_eq!(tz_format_abbrev19("EST/EDT", 3600, "", -14_400), "EDT");
        assert_eq!(tz_format_abbrev19("%z", 0, "", 19_800), "+0530");
    }

    // ---- opening_hours / GTFS ----

    #[test]
    fn opening_hours_signed_times_and_forged_rules_refused() {
        // "+9:00" parsed as 09:00 through u16::from_str.
        assert!(parse_opening_hours19("Mo +9:00-17:00").is_err());
        assert!(parse_opening_hours19("Mo 09:+5-17:00").is_err());
        // Forged rules: ranges past 24:00 read as open all
        // day, off+ranges contradicted describe, an empty
        // rule list read as a real always-closed place,
        // and >cap ranges were silently truncated.
        let forged = |ranges: Vec<(u16, u16)>, off: bool| OpeningHours19 {
            rules: vec![OpeningRule19 {
                months: [true; 12],
                weekdays: [true; 7],
                ranges,
                off,
            }],
        };
        assert_eq!(
            forged(vec![(0, 60_000)], false).is_open19(date(2024, 6, 3), 600),
            None
        );
        assert_eq!(
            forged(vec![(600, 600)], false).is_open19(date(2024, 6, 3), 600),
            None
        );
        assert_eq!(forged(vec![], false).is_open19(date(2024, 6, 3), 600), None);
        assert_eq!(
            forged(vec![(540, 1020)], true).is_open19(date(2024, 6, 3), 600),
            None
        );
        assert_eq!(
            forged(vec![(540, 1020); 25], false).is_open19(date(2024, 6, 3), 600),
            None
        );
        assert_eq!(
            OpeningHours19 { rules: vec![] }.is_open19(date(2024, 6, 3), 600),
            None
        );
        assert_eq!(forged(vec![(0, 60_000)], false).describe19(), "");
        // Honest overnight still works.
        let ok = parse_opening_hours19("Mo 22:00-02:00").unwrap();
        assert_eq!(ok.is_open19(date(2024, 6, 3), 23 * 60), Some(true));
    }

    #[test]
    fn gtfs_duplicate_keys_signed_numbers_and_duplicate_columns_refused() {
        // Duplicate primary keys merged/overrode silently:
        // calendar service_id, calendar_dates
        // (service, date), stop_times (trip, sequence).
        let cal_head = "service_id,monday,tuesday,wednesday,thursday,friday,saturday,sunday,start_date,end_date\n";
        assert!(parse_gtfs_calendar19(&format!(
            "{cal_head}WK,1,0,0,0,0,0,0,20240101,20241231\nWK,0,1,0,0,0,0,0,20240101,20241231\n"
        ))
        .is_err());
        assert!(parse_gtfs_calendar_dates19(
            "service_id,date,exception_type\nWK,20240603,1\nWK,20240603,2\n"
        )
        .is_err());
        assert!(parse_gtfs_stop_times19(
            "trip_id,arrival_time,departure_time,stop_id,stop_sequence\n\
             T,08:00:00,08:00:00,S,1\nT,09:00:00,09:00:00,S,1\n"
        )
        .is_err());
        // Duplicate header column: first silently won.
        assert!(parse_gtfs_calendar_dates19(
            "service_id,service_id,date,exception_type\nWK,ZZ,20240603,1\n"
        )
        .is_err());
        // Signed numbers are not GTFS integers.
        assert!(
            parse_gtfs_calendar_dates19("service_id,date,exception_type\nWK,20240603,+1\n")
                .is_err()
        );
        assert!(parse_gtfs_stop_times19(
            "trip_id,arrival_time,departure_time,stop_id,stop_sequence\n\
             T,08:00:00,08:00:00,S,+1\n"
        )
        .is_err());
    }

    #[test]
    fn gtfs_forged_rows_refused_not_filtered_or_merged() {
        let cal = |id: &str, start: CivilDate, end: CivilDate| GtfsCalendar19 {
            service_id: id.to_string(),
            weekdays: [true; 7],
            start,
            end,
        };
        // end before start read as known-but-inactive.
        assert_eq!(
            gtfs_service_active19(
                &[cal("WK", date(2024, 12, 31), date(2024, 1, 1))],
                &[],
                "WK",
                date(2024, 6, 3)
            ),
            None
        );
        // Duplicate forged calendar rows OR-merged.
        assert_eq!(
            gtfs_service_active19(
                &[
                    cal("WK", date(2024, 1, 1), date(2024, 12, 31)),
                    cal("WK", date(2024, 1, 1), date(2024, 12, 31))
                ],
                &[],
                "WK",
                date(2024, 6, 3)
            ),
            None
        );
        // Invalid exception_type was only checked when its
        // date happened to match the query.
        let bad_exception = [GtfsCalendarDate19 {
            service_id: "WK".to_string(),
            date: date(2024, 1, 1),
            exception_type: 9,
        }];
        assert_eq!(
            gtfs_service_active19(
                &[cal("WK", date(2024, 1, 1), date(2024, 12, 31))],
                &bad_exception,
                "WK",
                date(2024, 6, 3)
            ),
            None
        );
        // Trip summary never checked the last row's
        // departure >= arrival (or a single row at all),
        // and could report a negative duration.
        let stop = |arr: i64, dep: i64, seq: u32| GtfsStopTime19 {
            trip_id: "T".to_string(),
            arrival_secs: arr,
            departure_secs: dep,
            stop_id: "S".to_string(),
            sequence: seq,
        };
        assert_eq!(gtfs_trip_summary19(&[stop(3600, 1800, 1)], "T"), None);
        assert_eq!(
            gtfs_trip_summary19(&[stop(0, 0, 1), stop(3600, i64::MAX, 2)], "T"),
            None
        );
        // Departures silently dropped out-of-range /
        // inverted rows instead of refusing the feed.
        assert_eq!(gtfs_departures19(&[stop(7200, 3600, 1)], &["T"], "S"), None);
        assert_eq!(
            gtfs_departures19(&[stop(0, i64::MAX, 1)], &["T"], "S"),
            None
        );
        assert_eq!(
            gtfs_departures19(&[stop(0, 3600, 1)], &["T"], "S"),
            Some(vec![(3600, "T".to_string())])
        );
    }

    #[test]
    fn gtfs_active_services_and_departures_are_not_quadratic() {
        // gtfs_active_services19 re-scanned every calendar
        // for every distinct id, and gtfs_departures19 did
        // a linear `contains` per stop time: 12k x 12k
        // string comparisons each. Correctness here; the
        // seeded failure was wall-clock (seconds in debug
        // before, milliseconds after the hash-set fix).
        let n = 12_000usize;
        let calendars: Vec<GtfsCalendar19> = (0..n)
            .map(|i| GtfsCalendar19 {
                service_id: format!("S{i}"),
                weekdays: [true; 7],
                start: date(2024, 1, 1),
                end: date(2024, 12, 31),
            })
            .collect();
        let active = gtfs_active_services19(&calendars, &[], date(2024, 6, 3)).unwrap();
        assert_eq!(active.len(), n);
        let stop_times: Vec<GtfsStopTime19> = (0..n)
            .map(|i| GtfsStopTime19 {
                trip_id: format!("T{i}"),
                arrival_secs: 3600,
                departure_secs: 3600,
                stop_id: "S".to_string(),
                sequence: 1,
            })
            .collect();
        let trips: Vec<String> = (0..n).map(|i| format!("T{i}")).collect();
        let trip_refs: Vec<&str> = trips.iter().map(|s| s.as_str()).collect();
        let departures = gtfs_departures19(&stop_times, &trip_refs, "S").unwrap();
        assert_eq!(departures.len(), n);
    }

    // ---- ASN.1 / CBOR wire times ----

    #[test]
    fn asn1_generalized_fraction_scales_with_least_component() {
        // A fraction applies to the least significant
        // component present: 12.5 is 12:30, 1230.5 is
        // 12:30:30. Both were read as +0.5 s.
        let noon = parse_asn1_generalized_time19("20240101120000Z").unwrap().0;
        assert_eq!(
            parse_asn1_generalized_time19("2024010112.5Z"),
            Some((noon + 1800, 0))
        );
        assert_eq!(
            parse_asn1_generalized_time19("202401011230.5Z"),
            Some((noon + 30 * 60 + 30, 0))
        );
        assert_eq!(
            parse_asn1_generalized_time19("20240101120000.5Z"),
            Some((noon, 500_000_000))
        );
        // Leap second 60 was accepted at any date/time and
        // rolled into the next minute.
        assert_eq!(parse_asn1_utc_time19("240101120060Z"), None);
        assert_eq!(parse_asn1_generalized_time19("20240101120060Z"), None);
        assert_eq!(parse_asn1_generalized_time19("20240630235960Z"), None);
    }

    #[test]
    fn cbor_epoch_canonical_forms_and_encode_precision() {
        // Non-shortest integer encodings were accepted.
        assert_eq!(decode_cbor_epoch19(&[0xc1, 0x18, 0x00]), None);
        assert_eq!(decode_cbor_epoch19(&[0xc1, 0x19, 0x00, 0x17]), None);
        assert_eq!(decode_cbor_epoch19(&[0xc1, 0x38, 0x00]), None);
        assert_eq!(decode_cbor_epoch19(&[0xc1, 0x00]), Some((0, 0)));
        // A float64 that is exactly integral (or -0.0) is
        // not the canonical epoch encoding.
        let mut float_int = vec![0xc1, 0xfb];
        float_int.extend_from_slice(&1.0f64.to_be_bytes());
        assert_eq!(decode_cbor_epoch19(&float_int), None);
        let mut float_neg_zero = vec![0xc1, 0xfb];
        float_neg_zero.extend_from_slice(&(-0.0f64).to_be_bytes());
        assert_eq!(decode_cbor_epoch19(&float_neg_zero), None);
        // Encoding nanos at a magnitude where f64 cannot
        // represent them silently lost the nanos.
        assert_eq!(encode_cbor_epoch19(999_999_999_999, 999_999_999), None);
        // Even at a modern epoch f64 spacing is ~238 ns,
        // so odd nanoseconds cannot round-trip either.
        assert_eq!(encode_cbor_epoch19(1_700_000_000, 123_456_789), None);
        let honest = encode_cbor_epoch19(1_700_000_000, 500_000_000).unwrap();
        assert_eq!(
            decode_cbor_epoch19(&honest),
            Some((1_700_000_000, 500_000_000))
        );
    }

    // ---- NMEA / Quartz (Leap-16) ----

    fn sentence(kind: &str, fields: &[&str]) -> NmeaSentence16 {
        NmeaSentence16 {
            talker: "GP".to_string(),
            kind: kind.to_string(),
            fields: fields.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn nmea_false_ready_fields_refused() {
        // Coordinate without hemisphere (or vice versa)
        // silently became "no position".
        let gga = sentence(
            "GGA",
            &[
                "120000",
                "4807.038",
                "",
                "01131.000",
                "E",
                "1",
                "08",
                "0.9",
                "545.4",
                "M",
                "46.9",
                "M",
                "",
                "",
            ],
        );
        assert_eq!(nmea_parse_gga16(&gga), None);
        // Quality 99, negative HDOP, non-metre units.
        let gga = sentence(
            "GGA",
            &[
                "120000",
                "4807.038",
                "N",
                "01131.000",
                "E",
                "99",
                "08",
                "-0.9",
                "545.4",
                "X",
                "46.9",
                "M",
                "",
                "",
            ],
        );
        assert_eq!(nmea_parse_gga16(&gga), None);
        // RMC: invalid date silently dropped, negative
        // speed / 720-degree course / multi-char mode kept.
        let rmc = sentence(
            "RMC",
            &[
                "120000",
                "A",
                "4807.038",
                "N",
                "01131.000",
                "E",
                "-1.0",
                "720.0",
                "321399",
                "",
                "",
                "AUTO",
            ],
        );
        assert_eq!(nmea_parse_rmc16(&rmc), None);
        // ZDA: unparseable zone offset fabricated as 0;
        // zone 99:999 accepted.
        let zda = sentence("ZDA", &["120000", "03", "06", "2024", "x", "y"]);
        assert_eq!(nmea_parse_zda16(&zda), None);
        let zda = sentence("ZDA", &["120000", "03", "06", "2024", "99", "999"]);
        assert_eq!(nmea_parse_zda16(&zda), None);
        // GSA: fix type 99, duplicate/zero PRNs, invalid
        // PRN silently skipped, negative DOP.
        let gsa = sentence(
            "GSA",
            &[
                "A", "99", "04", "04", "0", "xx", "", "", "", "", "", "", "", "", "-2.5", "1.3",
                "2.1",
            ],
        );
        assert_eq!(nmea_parse_gsa16(&gsa), None);
        // GSV: message 2 of 1, out-of-range elevation
        // silently nulled, partial trailing group ignored.
        let gsv = sentence("GSV", &["1", "2", "4", "04", "999", "083", "46"]);
        assert_eq!(nmea_parse_gsv16(&gsv), None);
        let gsv = sentence("GSV", &["1", "1", "4", "04", "40", "083"]);
        assert_eq!(nmea_parse_gsv16(&gsv), None);
        // GLL: missing/invalid status fabricated inactive.
        let gll = sentence("GLL", &["4807.038", "N", "01131.000", "E", "120000", "X"]);
        assert_eq!(nmea_parse_gll16(&gll), None);
        // VTG: all-empty read as a real (empty) reading;
        // wrong units and negative speed kept.
        let vtg = sentence("VTG", &["", "", "", "", "", "", "", ""]);
        assert_eq!(nmea_parse_vtg16(&vtg), None);
        let vtg = sentence("VTG", &["54.7", "X", "", "", "-5.5", "N", "10.2", "K"]);
        assert_eq!(nmea_parse_vtg16(&vtg), None);
        // Coordinate with a trailing dot; leap second at
        // noon clamped to :59.
        assert_eq!(nmea_parse_coordinate16("4807.", "N", true), None);
        assert_eq!(nmea_parse_time16("120060"), None);
        // Sentence body containing framing characters in a
        // field, and a digit talker, were accepted.
        let body = "GPGGA,120000,$x";
        let framed = format!("${body}*{:02X}", crate::leap16::nmea_checksum16(body));
        assert_eq!(nmea_parse_sentence16(&framed), None);
    }

    #[test]
    fn quartz_signed_values_and_forged_struct_refused() {
        // Signed field/step/offset values parsed through
        // u32::from_str; "WL" is not Quartz (only "LW").
        assert_eq!(quartz_parse16("+0 0 12 ? * MON"), None);
        assert_eq!(quartz_parse16("0 0 12 ? * MON# +2"), None);
        assert_eq!(quartz_parse16("0 0 12 L-+5 * ?"), None);
        assert_eq!(quartz_parse16("0 0 12 WL * ?"), None);
        assert_eq!(quartz_parse16("0 0 12 ? * MON#+2"), None);
        // Forged struct: describe indexed the weekday
        // table with dow 0/99 (panic), times_of_day
        // overflowed on huge hours and allocated the
        // unbounded cross product.
        let forged = QuartzCron16 {
            seconds: vec![0],
            minutes: vec![0],
            hours: vec![12],
            dom: QuartzDom16::Unspecified,
            months: vec![1],
            dow: QuartzDow16::Days(vec![99]),
            years: None,
        };
        assert_eq!(forged.describe_day_rule16(), "invalid day rule");
        assert!(!forged.matches16(1_704_067_200, 0));
        assert_eq!(forged.next_after16(1_704_067_200, 0), None);
        let huge = QuartzCron16 {
            seconds: vec![0; 100_000],
            minutes: vec![0; 100_000],
            hours: vec![u32::MAX],
            dom: QuartzDom16::Days(vec![1]),
            months: vec![1],
            dow: QuartzDow16::Unspecified,
            years: None,
        };
        assert!(huge.times_of_day16().is_empty());
        assert_eq!(huge.next_after16(1_704_067_200, 0), None);
        // UTC-14 does not exist (offsets run -12..=+14).
        assert_eq!(
            quartz_next16("0 0 12 ? * MON", 1_704_067_200, -14 * 60),
            None
        );
        assert!(quartz_next16("0 0 12 ? * MON", 1_704_067_200, 14 * 60).is_some());
    }

    // ---- EDTF / identifiers (Leap-17) ----

    #[test]
    fn edtf_double_qualifiers_and_degenerate_forms_refused() {
        // Stacked qualifiers collapsed into both flags.
        assert_eq!(edtf_parse17("1985?~"), None);
        assert_eq!(edtf_parse17("1985??"), None);
        assert_eq!(edtf_parse17("1985%~"), None);
        // An interval open at both ends, and a set with a
        // duplicate alternative, denote nothing checkable.
        assert_eq!(edtf_parse_interval17("../.."), None);
        assert_eq!(edtf_parse_interval17("/"), None);
        assert_eq!(edtf_parse_set17("[1985, 1985]"), None);
        // Honest forms still parse.
        assert!(edtf_parse17("1985?").is_some());
        assert!(edtf_parse_interval17("1985/..").is_some());
        assert!(edtf_parse_set17("[1985, 1986]").is_some());
    }

    #[test]
    fn edtf_forged_bounds_refused_and_negative_year_roundtrips() {
        let forged = |precision, earliest, latest, season| EdtfDate17 {
            precision,
            uncertain: false,
            approximate: false,
            earliest,
            latest,
            season,
        };
        // Inverted bounds rendered/unioned as if real.
        let inverted = forged(
            EdtfPrecision17::Day,
            date(2024, 6, 3),
            date(2024, 6, 1),
            None,
        );
        assert_eq!(edtf_format17(&inverted), None);
        assert_eq!(edtf_union_bound17(&[inverted]), None);
        assert_eq!(edtf_contains17(&inverted, date(2024, 6, 2)), None);
        // Season code 99, and a season code on a day date.
        let bad_season = forged(
            EdtfPrecision17::Season,
            date(2024, 3, 1),
            date(2024, 5, 31),
            Some(99),
        );
        assert_eq!(edtf_format17(&bad_season), None);
        let stray_season = forged(
            EdtfPrecision17::Day,
            date(2024, 6, 3),
            date(2024, 6, 3),
            Some(21),
        );
        assert_eq!(edtf_format17(&stray_season), None);
        // Day precision spanning a month is the XX form;
        // it used to render as the month's first day.
        let wide_day = forged(
            EdtfPrecision17::Day,
            date(2024, 6, 1),
            date(2024, 6, 30),
            None,
        );
        assert_eq!(edtf_format17(&wide_day).as_deref(), Some("2024-06-XX"));
        assert_eq!(edtf_parse17("2024-06-XX"), Some(wide_day));
        // A decade of unspecified year digits renders as
        // 198X, not as its first year.
        let decade = edtf_parse17("198X").unwrap();
        assert_eq!(edtf_format17(&decade).as_deref(), Some("198X"));
        // Negative years rendered "-044", which the parser
        // then refused: format/parse must round-trip.
        let bc = edtf_parse17("-0044-03-15").unwrap();
        let rendered = edtf_format17(&bc).unwrap();
        assert_eq!(edtf_parse17(&rendered), Some(bc));
    }

    #[test]
    fn uuid_v7_rand_b_not_masked_and_ulid_aliases_refused() {
        // rand_b top bits were silently masked off, unlike
        // every sibling field which refuses overflow.
        assert_eq!(uuid_v7_17(1_700_000_000_000, 0, u64::MAX), None);
        assert!(uuid_v7_17(1_700_000_000_000, 0, (1u64 << 62) - 1).is_some());
        // I/L/O are not in the ULID alphabet; the Crockford
        // aliases silently decoded them as 1/1/0.
        assert_eq!(ulid_decode17("01ARZ3NDEKTSV4RRFFQ69G5FAI"), None);
        assert_eq!(ulid_decode17("01ARZ3NDEKTSV4RRFFQ69G5FAL"), None);
        assert_eq!(ulid_decode17("01ARZ3NDEKTSV4RRFFQ69G5FAO"), None);
        assert!(ulid_decode17("01ARZ3NDEKTSV4RRFFQ69G5FAV").is_some());
    }
}
