//! Proof/depth round 2: hostile and false-ready corpus
//! beyond proof round 1 (which covered `dst`, Leap-6 RRULE,
//! `model`, and `planner`).
//!
//! This module is tests only. It pins the behaviour of the
//! surfaces round 1 did not reach -- iCalendar import
//! (Leap-9), the full-depth RRULE (Leap-12), POSIX `TZ` and
//! TZif reading/writing (Leap-9/14), RFC 3339/2822 and ISO
//! duration interchange plus cron (Leap-7), weekday honesty
//! in date formatting (`time`/`strings`), and calendar
//! analytics round-trips -- against hostile inputs
//! (duplicated properties, signed/over-long numeric fields,
//! `i64::MIN`-class extremes, hand-built structs whose
//! public fields lie) and seeded invariants (format/parse
//! round-trips, expansion sortedness and COUNT/UNTIL
//! respect, transition/offset agreement for every catalogue
//! city, busy/free partitioning).
//!
//! Bugs this round found and fixed in the modules under
//! test are noted at each test; the fixes live with the
//! code, this file only proves them.

#[cfg(test)]
mod tests {
    use crate::analytics::{
        breakdown_between, date_from_iso_week, date_from_julian_day_number, date_from_ordinal,
        julian_day_number, ordinal_date,
    };
    use crate::dst::{
        business_overlap, conversion_table, effective_offset, effective_offset_checked,
        next_transitions, offset_difference_label, offset_difference_min, resolve_local,
        transitions_between, LocalResolution,
    };
    use crate::leap12::{
        describe_rrule2, expand_recurrence_set, expand_rrule2, format_rrule2,
        next_rrule2_occurrence, parse_rrule2, recurrence_set_overlap, rrule2_occurrences_between,
        RecurrenceSet, Rrule2, Rrule2Freq,
    };
    use crate::leap14::{
        cron_fires_in_zone, format_posix_tz, parse_iso_week_date, posix_next_transition,
        posix_offset_segments, posix_resolve_local, validate_tz_write_zone, write_tzif,
        CronDstPolicy, GapFoldPolicy, TzWriteType, TzWriteZone,
    };
    use crate::leap6::ByDay;
    use crate::leap7::{
        format_iso_duration, format_ordinal_date, format_rfc2822, format_rfc3339, format_week_date,
        parse_cron, parse_iso_duration, parse_rfc2822, parse_rfc3339,
    };
    use crate::leap9::{
        ics_busy_intervals, ics_busy_secs, ics_escape_text, ics_event_occurrences, ics_fold_line,
        ics_free_slots, ics_unescape_text, parse_ics, parse_posix_tz, parse_tzif,
        posix_dst_days_in_year, posix_offset_at, posix_transitions_for_year, resolve_local_tzif,
        IcsCalendar, IcsEvent, LocalTimeResolution, PosixDst, PosixRule, PosixRuleDay, PosixTz,
        TzTransition, TzType, TzifZone,
    };
    use crate::model::{alarms_ics, Alarm, WORLD_CITIES};
    use crate::planner::{CivilDate, MonthEndPolicy};
    use crate::strings::Locale;
    use crate::time::{
        civil_from_unix, days_from_civil, format_date_long, format_date_short, format_iso_date,
        format_iso_datetime, parse_iso_date, parse_iso_datetime, parse_offset_hhmm, Civil,
    };

    /// Deterministic seeded generator (splitmix64) so the
    /// invariant sweeps are reproducible.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn range(&mut self, lo: i64, hi: i64) -> i64 {
            lo + (self.next() % ((hi - lo + 1) as u64)) as i64
        }
    }

    fn utc(y: i64, m: u32, d: u32, secs: i64) -> i64 {
        days_from_civil(y, m, d) * 86_400 + secs
    }

    fn civil(y: i64, m: u32, d: u32, weekday: u32) -> Civil {
        Civil {
            year: y,
            month: m,
            day: d,
            hour: 12,
            minute: 0,
            second: 0,
            weekday,
        }
    }

    // ---------- weekday honesty (time / strings) ----------

    #[test]
    fn proof2_weekday_mismatch_is_not_printed_as_fact() {
        // 2026-12-15 is a Tuesday (2). Every other weekday
        // value, including in-range ones, must refuse.
        for wd in 0..=9u32 {
            let c = civil(2026, 12, 15, wd);
            if wd == 2 {
                assert_eq!(format_date_long(&c), "Tuesday, 15 December 2026");
                assert_eq!(format_date_short(&c), "Tue 15 Dec 2026");
                assert_eq!(
                    Locale::En.format_date_long(&c),
                    "Tuesday, December 15, 2026"
                );
            } else {
                assert_eq!(format_date_long(&c), "Invalid date", "wd {wd}");
                assert_eq!(format_date_short(&c), "Invalid date", "wd {wd}");
                assert_eq!(Locale::Es.format_date_long(&c), "Invalid date", "wd {wd}");
            }
        }
        // Invalid dates in every locale, no month clamping.
        for locale in Locale::all() {
            assert_eq!(
                locale.format_date_long(&civil(2026, 13, 1, 5)),
                "Invalid date"
            );
            assert_eq!(
                locale.format_date_long(&civil(2023, 2, 29, 3)),
                "Invalid date"
            );
            assert_eq!(
                locale.format_date_long(&civil(2026, 12, 32, 2)),
                "Invalid date"
            );
        }
        // -43-03-15 (Ides of March, 44 BC) was a Friday.
        assert_eq!(
            format_date_long(&civil(-43, 3, 15, 5)),
            "Friday, 15 March 44 BC"
        );
        assert_eq!(format_date_long(&civil(-43, 3, 15, 3)), "Invalid date");
    }

    #[test]
    fn proof2_locale_strict_suffix_junk_refused() {
        for good in ["fr", "fr-FR", "fr_FR.UTF-8", "de@euro", "pt-BR", "EN"] {
            assert!(Locale::parse_strict(good).is_some(), "{good}");
        }
        for bad in [
            "fr-",
            "fr-!!!",
            "fr- ",
            "fr-\t",
            "fr_",
            "french",
            "fr123",
            "ja",
            "e",
            "",
            "fr-../etc",
        ] {
            assert_eq!(Locale::parse_strict(bad), None, "{bad:?}");
        }
    }

    // ---------- civil / ISO round-trips, seeded ----------

    #[test]
    fn proof2_seeded_civil_iso_offset_roundtrips() {
        let mut rng = Rng(0xC10C_0001);
        for _ in 0..600 {
            let unix = rng.range(-62_167_219_200, 253_402_300_799);
            let offset = rng.range(-720, 840) as i32;
            let c = civil_from_unix(unix, offset);
            // Weekday always agrees with the date, so the
            // long form never refuses a computed civil.
            assert_ne!(format_date_long(&c), "Invalid date");
            if (0..=9999).contains(&c.year) {
                let text = format_iso_datetime(&c, offset).unwrap();
                let (back, back_offset) = parse_iso_datetime(&text).unwrap();
                assert_eq!(back, c, "{text}");
                assert_eq!(back_offset, offset, "{text}");
                let date_text = format_iso_date(&c).unwrap();
                assert_eq!(
                    parse_iso_date(&date_text),
                    Some((c.year, c.month, c.day)),
                    "{date_text}"
                );
            }
            // Offset text round-trips through the parser.
            if offset != 0 {
                let rendered = format!(
                    "{}{:02}:{:02}",
                    if offset < 0 { "-" } else { "+" },
                    offset.unsigned_abs() / 60,
                    offset.unsigned_abs() % 60
                );
                assert_eq!(parse_offset_hhmm(&rendered), Some(offset));
            }
        }
        // Hostile ISO datetimes.
        for bad in [
            "2026-12-15T17:05:30-00:00x",
            "2026-12-15T17:05:60Z",
            "2026-12-15T24:00:00Z",
            "2026-02-29T00:00:00Z",
            "+2026-12-15T17:05:30Z",
            "2026-12-15T17:05:30+15:00",
            "2026-12-15T17:05:30+05:60",
            "0000-01-01T00:00:00-12:01",
        ] {
            assert_eq!(parse_iso_datetime(bad), None, "{bad}");
        }
    }

    // ---------- RFC 3339 / 2822 ----------

    #[test]
    fn proof2_rfc3339_unknown_offset_and_roundtrip() {
        // -00:00 means "offset unknown" in RFC 3339; it must
        // not become UTC. +00:00 and Z are UTC.
        assert_eq!(parse_rfc3339("2026-12-15T17:05:30-00:00"), None);
        assert!(parse_rfc3339("2026-12-15T17:05:30+00:00").is_some());
        assert!(parse_rfc3339("2026-12-15T17:05:30Z").is_some());
        for bad in [
            "2026-12-15T23:59:60Z",
            "2026-12-15T17:05:30",
            "2026-12-15T17:05:30+14:01",
            "2026-12-15T17:05:30-12:01",
            "2026-12-15T17:05:30.1234567890123456789Z",
            "2026-12-15T17:05:30.Z",
            "2026-13-15T17:05:30Z",
            "2026-12-15X17:05:30Z",
            " 2026-12-15T17:05:30Z junk",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
        // Fractional seconds keep nanosecond precision and
        // truncate (not round) beyond it.
        let parsed = parse_rfc3339("2026-12-15T17:05:30.123456789Z").unwrap();
        assert_eq!(parsed.nanos, 123_456_789);
        let parsed = parse_rfc3339("2026-12-15T17:05:30.9999999999Z").unwrap();
        assert_eq!(parsed.nanos, 999_999_999);
        assert_eq!(parsed.unix_secs, utc(2026, 12, 15, 17 * 3600 + 330));

        let mut rng = Rng(0xC10C_0002);
        for _ in 0..400 {
            let unix = rng.range(-62_167_219_200, 253_402_300_799);
            let offset = rng.range(-720, 840) as i32;
            if let Some(text) = format_rfc3339(unix, offset, true) {
                let back = parse_rfc3339(&text).unwrap();
                assert_eq!(back.unix_secs, unix, "{text}");
                assert_eq!(back.offset_min, offset, "{text}");
                assert_eq!(back.nanos, 0);
            }
            if let Some(text) = format_rfc2822(unix, offset) {
                let back = parse_rfc2822(&text).unwrap();
                assert_eq!(back.unix_secs, unix, "{text}");
                assert_eq!(back.offset_min, offset, "{text}");
            }
        }
        // Extremes refuse rather than wrap.
        assert_eq!(format_rfc3339(i64::MAX, 840, true), None);
        assert_eq!(format_rfc3339(i64::MIN, -720, true), None);
        assert_eq!(format_rfc2822(i64::MAX, 0), None);
        assert_eq!(format_rfc3339(0, i32::MIN, true), None);
    }

    #[test]
    fn proof2_rfc2822_signed_and_overlong_fields_refused() {
        // These all parsed as plausible dates before round 2.
        for bad in [
            "15 Dec -001 17:05:30 +0000",
            "+15 Dec 2026 17:05:30 +0000",
            "00015 Dec 2026 17:05:30 +0000",
            "15 Dec 02026 17:05:30 +0000",
            "15 Dec 2026 +17:05:30 +0000",
            "15 Dec 2026 17:05:30 -0000",
            "15 Dec 2026 17:05:60 +0000",
            "32 Dec 2026 17:05:30 +0000",
            "15 Foo 2026 17:05:30 +0000",
            "15 Dec 2026 17:05:30 XYZ",
            "Xyz, 15 Dec 2026 17:05:30 +0000",
        ] {
            assert_eq!(parse_rfc2822(bad), None, "{bad}");
        }
        // Case-insensitive names are RFC-correct and parse.
        let lower = parse_rfc2822("tue, 15 dec 2026 17:05:30 gmt").unwrap();
        let upper = parse_rfc2822("Tue, 15 Dec 2026 17:05:30 GMT").unwrap();
        assert_eq!(lower, upper);
        assert_eq!(lower.unix_secs, utc(2026, 12, 15, 17 * 3600 + 330));
        // Two-digit year pivot, both sides.
        assert_eq!(
            parse_rfc2822("01 Jan 49 00:00:00 +0000").unwrap().unix_secs,
            utc(2049, 1, 1, 0)
        );
        assert_eq!(
            parse_rfc2822("01 Jan 50 00:00:00 +0000").unwrap().unix_secs,
            utc(1950, 1, 1, 0)
        );
        // Weekday prefix is not cross-checked (RFC receiver
        // guidance) -- pinned so it stays a decision, not an
        // accident. 2026-12-15 is a Tuesday, not a Monday.
        assert!(parse_rfc2822("Mon, 15 Dec 2026 17:05:30 +0000").is_some());
    }

    // ---------- ISO durations ----------

    #[test]
    fn proof2_iso_duration_min_roundtrip_and_week_mixing() {
        // i64::MIN formats and must parse back to itself.
        let text = format_iso_duration(i64::MIN);
        let parsed = parse_iso_duration(&text).unwrap();
        assert_eq!(parsed.total_seconds(), Some(i64::MIN), "{text}");
        assert_eq!(parsed.format().as_deref(), Some(text.as_str()));
        let text = format_iso_duration(i64::MAX);
        assert_eq!(
            parse_iso_duration(&text).unwrap().total_seconds(),
            Some(i64::MAX)
        );
        // Weeks must stand alone even when zero.
        for bad in [
            "P0W1D", "P0WT1H", "P1W1D", "P1WT1H", "PT", "P", "P1Y", "P1M", "PT1.5H", "P-1D",
            "PT1S1H", "P1D1D",
        ] {
            assert_eq!(parse_iso_duration(bad), None, "{bad}");
        }
        // No negative zero.
        let zero = parse_iso_duration("-PT0S").unwrap();
        assert!(!zero.negative);
        assert_eq!(zero.total_seconds(), Some(0));
        assert_eq!(zero.format().as_deref(), Some("PT0S"));
        // Seeded round-trip across magnitudes.
        let mut rng = Rng(0xC10C_0003);
        for _ in 0..400 {
            let secs = rng.range(-10_000_000_000, 10_000_000_000);
            let text = format_iso_duration(secs);
            let back = parse_iso_duration(&text).unwrap();
            assert_eq!(back.total_seconds(), Some(secs), "{text}");
            assert_eq!(back.format().as_deref(), Some(text.as_str()));
        }
        // Overflow components refuse, never wrap.
        assert_eq!(
            parse_iso_duration("P999999999999999999999D").and_then(|d| d.total_seconds()),
            None
        );
    }

    // ---------- cron ----------

    #[test]
    fn proof2_cron_hostile_civil_never_matches_or_panics() {
        let expr = parse_cron("* * * * *").unwrap();
        // Out-of-range fields used to shift masks by 64/32/8.
        for bad in [
            Civil {
                minute: 64,
                ..civil(2026, 12, 15, 2)
            },
            Civil {
                minute: u32::MAX,
                ..civil(2026, 12, 15, 2)
            },
            Civil {
                hour: 32,
                ..civil(2026, 12, 15, 2)
            },
            Civil {
                month: 16,
                ..civil(2026, 12, 15, 2)
            },
            Civil {
                day: 32,
                ..civil(2026, 12, 15, 2)
            },
            Civil {
                weekday: 8,
                ..civil(2026, 12, 15, 2)
            },
            civil(2026, 12, 15, 0), // weekday lies (Tuesday)
            civil(2023, 2, 29, 3),  // not a real date
        ] {
            assert!(!expr.matches(&bad), "{bad:?}");
        }
        assert!(expr.matches(&civil(2026, 12, 15, 2)));
    }

    #[test]
    fn proof2_cron_star_step_one_is_unrestricted() {
        // Vixie semantics: `*/1` is a star. `0 0 */1 * MON`
        // fires Mondays only, not every day via the OR rule.
        let expr = parse_cron("0 0 */1 * MON").unwrap();
        assert!(!expr.dom_restricted);
        assert!(expr.dow_restricted);
        // 2026-12-14 is a Monday; 2026-12-15 a Tuesday.
        let monday = civil_from_unix(utc(2026, 12, 14, 0), 0);
        let tuesday = civil_from_unix(utc(2026, 12, 15, 0), 0);
        assert!(expr.matches(&monday));
        assert!(!expr.matches(&tuesday));
        let next = expr.next_after(utc(2026, 12, 13, 0), 0).unwrap();
        assert_eq!(next, utc(2026, 12, 14, 0));
        // Mirror image on the DOW side.
        let expr = parse_cron("0 0 15 * */1").unwrap();
        assert!(expr.dom_restricted);
        assert!(!expr.dow_restricted);
        assert!(expr.matches(&civil_from_unix(utc(2026, 12, 15, 0), 0)));
        assert!(!expr.matches(&civil_from_unix(utc(2026, 12, 16, 0), 0)));
    }

    #[test]
    fn proof2_cron_signed_values_and_brute_force_next() {
        for bad in [
            "+5 * * * *",
            "*/+5 * * * *",
            "5-+10 * * * *",
            "0 0 * * +1",
            "0 0 32 1 *",
            "0 0 * 13 *",
            "0 0 * * 8",
            "0 0 * * FOO",
            "*/0 * * * *",
            "5-2 * * * *",
            "@reboot",
            "0 0 * *",
            "0 0 * * * *",
        ] {
            assert_eq!(parse_cron(bad), None, "{bad}");
        }
        // next_after agrees with a brute-force minute scan.
        let mut rng = Rng(0xC10C_0004);
        for text in [
            "*/17 * * * *",
            "5 4 * * SUN",
            "0 0 29 2 *",
            "30 23 31 12 *",
            "0 9-17/2 * * MON-FRI",
            "15 3 1,15 * *",
            "0 0 */3 * *",
        ] {
            let expr = parse_cron(text).unwrap();
            for _ in 0..12 {
                let after = utc(2026, 1, 1, 0) + rng.range(0, 300 * 86_400);
                let offset = [-300, 0, 330, 840][(rng.next() % 4) as usize];
                let next = expr.next_after(after, offset).unwrap();
                assert!(next > after && next % 60 == 0, "{text}");
                assert!(expr.matches(&civil_from_unix(next, offset)), "{text}");
                // No matching minute was skipped.
                let mut t = after.div_euclid(60) * 60 + 60;
                while t < next {
                    assert!(
                        !expr.matches(&civil_from_unix(t, offset)),
                        "{text} skipped {t} before {next}"
                    );
                    t += 60;
                }
            }
        }
        // Impossible dates terminate with None; extremes too.
        let expr = parse_cron("0 0 31 2 *").unwrap();
        assert_eq!(expr.next_after(utc(2026, 1, 1, 0), 0), None);
        let expr = parse_cron("* * * * *").unwrap();
        assert_eq!(expr.next_after(i64::MAX, 0), None);
        assert_eq!(expr.next_after(0, i32::MIN), None);
    }

    // ---------- RRULE2 (Leap-12) ----------

    #[test]
    fn proof2_rrule2_parser_refuses_duplicates_signs_and_bad_scope() {
        for bad in [
            "FREQ=DAILY;BYHOUR=9,9",
            "FREQ=DAILY;BYMONTH=1,1",
            "FREQ=MONTHLY;BYDAY=MO,MO",
            "FREQ=MONTHLY;BYDAY=1MO,1MO",
            "FREQ=DAILY;BYSETPOS=1,1;BYHOUR=9",
            "FREQ=DAILY;INTERVAL=+2",
            "FREQ=DAILY;COUNT=+3",
            "FREQ=DAILY;BYHOUR=+9",
            "FREQ=MONTHLY;BYDAY=+1MO",
            // Ordinal BYDAY outside MONTHLY/YEARLY was
            // silently ignored by expansion.
            "FREQ=WEEKLY;BYDAY=1MO",
            "FREQ=DAILY;BYDAY=-1FR",
            "FREQ=HOURLY;BYDAY=2TU",
            "FREQ=YEARLY;BYWEEKNO=1;BYDAY=1MO",
            // BYSETPOS with nothing to select from.
            "FREQ=DAILY;BYSETPOS=1",
            "FREQ=MONTHLY;BYSETPOS=-1",
            // COUNT+UNTIL and COUNT over the cap.
            "FREQ=DAILY;COUNT=3;UNTIL=20261231T000000Z",
            "FREQ=DAILY;COUNT=1000001",
            "FREQ=DAILY;COUNT=0",
            "FREQ=DAILY;INTERVAL=0",
            "FREQ=DAILY;BYHOUR=24",
            "FREQ=DAILY;BYSECOND=60",
            "freq=daily",
            "FREQ=DAILY;BYDAY=XX",
            "FREQ=DAILY;WKST=XX",
        ] {
            assert!(parse_rrule2(bad).is_err(), "accepted {bad}");
        }
        for good in [
            "FREQ=MONTHLY;BYDAY=1MO,-1FR",
            "FREQ=YEARLY;BYWEEKNO=1,-1;BYDAY=MO",
            "FREQ=DAILY;BYHOUR=9;BYSETPOS=1",
            "FREQ=SECONDLY;COUNT=5",
        ] {
            assert!(parse_rrule2(good).is_ok(), "refused {good}");
        }
    }

    fn blank_rule(freq: Rrule2Freq) -> Rrule2 {
        Rrule2 {
            freq,
            interval: 1,
            count: None,
            until_unix: None,
            by_month: Vec::new(),
            by_week_no: Vec::new(),
            by_year_day: Vec::new(),
            by_month_day: Vec::new(),
            by_day: Vec::new(),
            by_hour: Vec::new(),
            by_minute: Vec::new(),
            by_second: Vec::new(),
            by_set_pos: Vec::new(),
            week_start: 1,
        }
    }

    #[test]
    fn proof2_rrule2_hostile_struct_validity_and_format() {
        // Duplicate lists: invalid, and format dedups so the
        // output parses back (Leap-6 got this in round 1).
        let mut rule = blank_rule(Rrule2Freq::Daily);
        rule.by_hour = vec![9, 9, 17];
        assert!(!rule.is_valid());
        assert_eq!(expand_rrule2(&rule, utc(2026, 1, 1, 0), 0), None);
        let text = format_rrule2(&rule);
        assert_eq!(text, "FREQ=DAILY;BYHOUR=9,17");
        assert!(parse_rrule2(&text).is_ok());

        // COUNT+UNTIL: invalid; format emits COUNT only.
        let mut rule = blank_rule(Rrule2Freq::Daily);
        rule.count = Some(3);
        rule.until_unix = Some(utc(2027, 1, 1, 0));
        assert!(!rule.is_valid());
        let text = format_rrule2(&rule);
        assert!(
            text.contains("COUNT=3") && !text.contains("UNTIL"),
            "{text}"
        );
        assert!(parse_rrule2(&text).is_ok());

        // COUNT over cap, interval 0/huge, weekday 99 (used
        // to wrap modulo 7 to a different day), week_start
        // 99, out-of-range list entries, UNTIL outside the
        // four-digit years: format output always parses.
        let mut rule = blank_rule(Rrule2Freq::Weekly);
        rule.interval = 0;
        rule.count = Some(u32::MAX);
        rule.by_day = vec![
            ByDay {
                weekday: 99,
                ordinal: None,
            },
            ByDay {
                weekday: 1,
                ordinal: Some(2),
            },
            ByDay {
                weekday: 3,
                ordinal: None,
            },
        ];
        rule.by_month = vec![0, 13, 6, 6];
        rule.week_start = 99;
        assert!(!rule.is_valid());
        let text = format_rrule2(&rule);
        let back = parse_rrule2(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(back.by_day.len(), 1);
        assert_eq!(back.by_day[0].weekday, 3);
        assert_eq!(back.by_month, vec![6]);

        let mut rule = blank_rule(Rrule2Freq::Daily);
        rule.until_unix = Some(i64::MAX);
        let text = format_rrule2(&rule);
        assert!(!text.contains("UNTIL"), "{text}");
        assert!(parse_rrule2(&text).is_ok());
        rule.until_unix = Some(utc(-44, 3, 15, 0));
        let text = format_rrule2(&rule);
        assert!(parse_rrule2(&text).is_ok(), "{text}");

        // describe refuses hostile rules instead of
        // describing them as plausible schedules (and never
        // overflows on i8::MIN).
        let mut rule = blank_rule(Rrule2Freq::Monthly);
        rule.by_month_day = vec![i8::MIN];
        assert_eq!(describe_rrule2(&rule), "invalid recurrence rule");
        let mut rule = blank_rule(Rrule2Freq::Daily);
        rule.interval = 0;
        assert_eq!(describe_rrule2(&rule), "invalid recurrence rule");
        let rule = parse_rrule2("FREQ=DAILY;COUNT=3").unwrap();
        assert!(describe_rrule2(&rule).contains("3 times"));
    }

    #[test]
    fn proof2_rrule2_seeded_format_parse_roundtrip() {
        let mut rng = Rng(0xC10C_0005);
        let freqs = [
            Rrule2Freq::Secondly,
            Rrule2Freq::Minutely,
            Rrule2Freq::Hourly,
            Rrule2Freq::Daily,
            Rrule2Freq::Weekly,
            Rrule2Freq::Monthly,
            Rrule2Freq::Yearly,
        ];
        for _ in 0..300 {
            let freq = freqs[(rng.next() % 7) as usize];
            let mut rule = blank_rule(freq);
            rule.interval = rng.range(1, 12) as u32;
            match rng.next() % 3 {
                0 => rule.count = Some(rng.range(1, 500) as u32),
                1 => rule.until_unix = Some(utc(rng.range(2027, 2035), 6, 15, 3600)),
                _ => {}
            }
            if rng.next() % 2 == 0 {
                rule.by_month = vec![rng.range(1, 12) as u32];
            }
            if rng.next() % 2 == 0 {
                rule.by_hour = vec![rng.range(0, 23) as u32];
            }
            if rng.next() % 2 == 0 {
                rule.by_minute = vec![rng.range(0, 59) as u32];
            }
            if rng.next() % 2 == 0 {
                let ordinal = if matches!(freq, Rrule2Freq::Monthly | Rrule2Freq::Yearly)
                    && rng.next() % 2 == 0
                {
                    Some(rng.range(-2, 2).max(1) as i8)
                } else {
                    None
                };
                rule.by_day = vec![ByDay {
                    weekday: rng.range(0, 6) as u32,
                    ordinal,
                }];
            }
            if freq == Rrule2Freq::Yearly && rng.next() % 3 == 0 {
                rule.by_week_no = vec![rng.range(1, 52) as i8];
                rule.by_day.retain(|bd| bd.ordinal.is_none());
            }
            rule.week_start = rng.range(0, 6) as u32;
            assert!(rule.is_valid(), "{rule:?}");
            let text = format_rrule2(&rule);
            let back = parse_rrule2(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(back, rule, "{text}");
        }
    }

    #[test]
    fn proof2_rrule2_expansion_invariants_seeded() {
        let mut rng = Rng(0xC10C_0006);
        for text in [
            "FREQ=DAILY;COUNT=40",
            "FREQ=WEEKLY;BYDAY=MO,WE,FR;COUNT=30",
            "FREQ=MONTHLY;BYDAY=-1FR;COUNT=14",
            "FREQ=MONTHLY;BYMONTHDAY=31;COUNT=8",
            "FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=29;COUNT=4",
            "FREQ=YEARLY;BYYEARDAY=1,-1;COUNT=6",
            "FREQ=YEARLY;BYWEEKNO=1;BYDAY=MO;COUNT=4",
            "FREQ=DAILY;BYHOUR=9,17;BYSETPOS=-1;COUNT=10",
            "FREQ=HOURLY;BYMINUTE=15,45;COUNT=12",
            "FREQ=MINUTELY;INTERVAL=90;COUNT=12",
            "FREQ=DAILY;UNTIL=20261231T000000Z",
            "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1;COUNT=6",
        ] {
            let rule = parse_rrule2(text).unwrap();
            for _ in 0..8 {
                let dtstart = utc(2026, 1, 5, 9 * 3600) + rng.range(0, 200 * 86_400);
                let offset = [-300, 0, 345][(rng.next() % 3) as usize];
                let occ = expand_rrule2(&rule, dtstart, offset).unwrap();
                assert!(!occ.is_empty(), "{text}");
                assert_eq!(occ[0], dtstart, "{text} DTSTART first");
                assert!(
                    occ.windows(2).all(|w| w[0] < w[1]),
                    "{text} sorted deduped: {occ:?}"
                );
                if let Some(count) = rule.count {
                    assert!(occ.len() <= count as usize, "{text}");
                }
                if let Some(until) = rule.until_unix {
                    assert!(occ.iter().all(|t| *t <= until), "{text}");
                }
                // next / between agree with the expansion.
                let after = occ[occ.len() / 2];
                let expected_next = occ.iter().copied().find(|t| *t > after);
                assert_eq!(
                    next_rrule2_occurrence(&rule, dtstart, offset, after),
                    expected_next,
                    "{text}"
                );
                let between =
                    rrule2_occurrences_between(&rule, dtstart, offset, dtstart, after + 1).unwrap();
                assert_eq!(
                    between,
                    occ.iter()
                        .copied()
                        .filter(|t| *t <= after)
                        .collect::<Vec<_>>(),
                    "{text}"
                );
            }
        }
        // Hostile expansion inputs refuse.
        let rule = parse_rrule2("FREQ=DAILY;COUNT=3").unwrap();
        assert_eq!(expand_rrule2(&rule, i64::MAX, 0), None);
        assert_eq!(expand_rrule2(&rule, i64::MIN, 0), None);
        assert_eq!(expand_rrule2(&rule, utc(2026, 1, 1, 0), i32::MIN), None);
        // UNTIL before DTSTART: empty, not DTSTART anyway.
        let rule = parse_rrule2("FREQ=DAILY;UNTIL=20200101T000000Z").unwrap();
        assert_eq!(
            expand_rrule2(&rule, utc(2026, 1, 1, 0), 0),
            Some(Vec::new())
        );
    }

    #[test]
    fn proof2_recurrence_set_algebra_invariants() {
        let daily = parse_rrule2("FREQ=DAILY;COUNT=10").unwrap();
        let start = utc(2026, 12, 1, 9 * 3600);
        let mut set = RecurrenceSet {
            rules: vec![(daily.clone(), start)],
            rdates: vec![utc(2026, 12, 25, 9 * 3600), start], // dup of DTSTART
            exdates: vec![utc(2026, 12, 3, 9 * 3600)],
            exrules: vec![],
        };
        let occ = expand_recurrence_set(&set, 0, 100).unwrap();
        assert_eq!(occ.len(), 10); // 10 daily - 1 exdate + 1 rdate
        assert!(occ.windows(2).all(|w| w[0] < w[1]));
        assert!(!occ.contains(&utc(2026, 12, 3, 9 * 3600)));
        assert!(occ.contains(&utc(2026, 12, 25, 9 * 3600)));
        // EXRULE removing every other day.
        set.exrules = vec![(
            parse_rrule2("FREQ=DAILY;INTERVAL=2;COUNT=5").unwrap(),
            start,
        )];
        set.exdates.clear();
        let occ = expand_recurrence_set(&set, 0, 100).unwrap();
        assert!(!occ.contains(&start));
        assert!(occ.contains(&utc(2026, 12, 2, 9 * 3600)));
        // Overlap of a set with itself is itself; with an
        // empty set, empty.
        let self_overlap = recurrence_set_overlap(&set, &set, 0).unwrap();
        assert_eq!(self_overlap, occ);
        let empty = RecurrenceSet::default();
        assert_eq!(recurrence_set_overlap(&set, &empty, 0), Some(Vec::new()));
        // Hostile set sizes refuse.
        let mut big = RecurrenceSet::default();
        big.rdates = vec![0; 2000];
        assert_eq!(expand_recurrence_set(&big, 0, 10), None);
        assert_eq!(expand_recurrence_set(&set, i32::MAX, 10), None);
    }

    // ---------- iCalendar import (Leap-9) ----------

    fn ics_wrap(body: &str) -> String {
        format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//T//EN\r\n{body}END:VCALENDAR\r\n")
    }
    fn ics_event(body: &str) -> String {
        ics_wrap(&format!("BEGIN:VEVENT\r\n{body}END:VEVENT\r\n"))
    }

    #[test]
    fn proof2_ics_duplicate_and_invalid_properties_skip_event() {
        // Each of these used to keep the event with a
        // silently overwritten / dropped value.
        for (label, body) in [
            (
                "dup DTSTART",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nDTSTART:20261216T090000Z\r\n",
            ),
            (
                "invalid 2nd DTSTART",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nDTSTART:garbage\r\n",
            ),
            ("dup UID", "UID:a\r\nUID:b\r\nDTSTART:20261215T090000Z\r\n"),
            (
                "dup SUMMARY",
                "UID:a\r\nSUMMARY:x\r\nSUMMARY:y\r\nDTSTART:20261215T090000Z\r\n",
            ),
            (
                "DTEND+DURATION",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nDTEND:20261215T100000Z\r\nDURATION:PT1H\r\n",
            ),
            (
                "bad DTEND",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nDTEND:20261215T250000Z\r\n",
            ),
            (
                "bad DURATION",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nDURATION:P1Y\r\n",
            ),
            (
                "negative DURATION",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nDURATION:-PT1H\r\n",
            ),
            (
                "bad SEQUENCE",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nSEQUENCE:+3\r\n",
            ),
            (
                "huge SEQUENCE",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nSEQUENCE:99999999999\r\n",
            ),
            (
                "DTEND type mismatch",
                "UID:a\r\nDTSTART;VALUE=DATE:20261215\r\nDTEND:20261216T000000Z\r\n",
            ),
            (
                "EXDATE type mismatch",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nEXDATE;VALUE=DATE:20261216\r\n",
            ),
            (
                "bad EXDATE part",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nEXDATE:20261216T090000Z,garbage\r\n",
            ),
            (
                "DTEND before DTSTART",
                "UID:a\r\nDTSTART:20261215T090000Z\r\nDTEND:20261215T080000Z\r\n",
            ),
        ] {
            let cal = parse_ics(&ics_event(body), 0).unwrap();
            assert_eq!(cal.events.len(), 0, "{label} kept: {:?}", cal.events);
            assert_eq!(cal.skipped_components, 1, "{label}");
        }
        // A well-formed event alongside a malformed one: the
        // good one survives, the bad one is counted.
        let text = ics_wrap(
            "BEGIN:VEVENT\r\nUID:good\r\nDTSTART:20261215T090000Z\r\nEND:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:bad\r\nDTSTART:20261215T090000Z\r\nDTSTART:20261215T100000Z\r\nEND:VEVENT\r\n",
        );
        let cal = parse_ics(&text, 0).unwrap();
        assert_eq!(cal.events.len(), 1);
        assert_eq!(cal.events[0].uid.as_deref(), Some("good"));
        assert_eq!(cal.skipped_components, 1);
    }

    #[test]
    fn proof2_ics_structural_hostility_is_error_not_silence() {
        for (label, text) in [
            ("garbage before", "GARBAGE:x\r\n".to_string() + &ics_wrap("")),
            ("garbage after", ics_wrap("") + "GARBAGE:x\r\n"),
            ("component after", ics_wrap("") + "BEGIN:VEVENT\r\nEND:VEVENT\r\n"),
            ("malformed line inside", ics_event("UID:a\r\n!!! not a property\r\nDTSTART:20261215T090000Z\r\n")),
            ("line without colon", ics_event("UID:a\r\nDTSTART20261215\r\n")),
            ("nested VEVENT", ics_wrap("BEGIN:VEVENT\r\nUID:outer\r\nDTSTART:20261215T090000Z\r\nBEGIN:VEVENT\r\nUID:inner\r\nEND:VEVENT\r\nEND:VEVENT\r\n")),
            ("VEVENT in VTODO", ics_wrap("BEGIN:VTODO\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261215T090000Z\r\nEND:VEVENT\r\nEND:VTODO\r\n")),
            ("dup VERSION", "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n".to_string()),
            ("dup PRODID", "BEGIN:VCALENDAR\r\nPRODID:a\r\nPRODID:b\r\nEND:VCALENDAR\r\n".to_string()),
            ("bad component name", ics_wrap("BEGIN:VE VENT\r\nEND:VE VENT\r\n")),
            ("param without =", ics_event("UID:a\r\nDTSTART;TZID:20261215T090000\r\n")),
            ("unterminated quote", ics_event("UID:a\r\nDTSTART;TZID=\"America/New_York:20261215T090000\r\n")),
            ("bad group prefix", ics_event(".UID:a\r\nDTSTART:20261215T090000Z\r\n")),
            ("double group prefix", ics_event("a.b.UID:x\r\nDTSTART:20261215T090000Z\r\n")),
        ] {
            assert!(parse_ics(&text, 0).is_err(), "{label} accepted");
        }
        // Quoted parameter containing ';' and ':' splits
        // correctly, and a group prefix is honoured.
        let cal = parse_ics(
            &ics_event("home.UID:a\r\nDTSTART;TZID=\"Custom;Zone:1\":20261215T090000\r\n"),
            -300,
        )
        .unwrap();
        assert_eq!(cal.events.len(), 1);
        assert_eq!(cal.events[0].uid.as_deref(), Some("a"));
        assert_eq!(cal.events[0].dtstart_tzid.as_deref(), Some("Custom;Zone:1"));
    }

    #[test]
    fn proof2_ics_datetime_value_and_tzid_honesty() {
        for (label, body) in [
            (
                "TZID with Z",
                "UID:a\r\nDTSTART;TZID=America/New_York:20261215T090000Z\r\n",
            ),
            (
                "DATE with TZID",
                "UID:a\r\nDTSTART;VALUE=DATE;TZID=America/New_York:20261215\r\n",
            ),
            (
                "VALUE=DATE but datetime",
                "UID:a\r\nDTSTART;VALUE=DATE:20261215T090000Z\r\n",
            ),
            (
                "VALUE=DATE-TIME but date",
                "UID:a\r\nDTSTART;VALUE=DATE-TIME:20261215\r\n",
            ),
            (
                "VALUE=PERIOD",
                "UID:a\r\nDTSTART;VALUE=PERIOD:20261215T090000Z\r\n",
            ),
            (
                "dup TZID param",
                "UID:a\r\nDTSTART;TZID=A;TZID=B:20261215T090000\r\n",
            ),
            (
                "leap second at noon",
                "UID:a\r\nDTSTART:20261215T120060Z\r\n",
            ),
            ("second 61", "UID:a\r\nDTSTART:20261215T235961Z\r\n"),
            ("Feb 29 non-leap", "UID:a\r\nDTSTART:20230229T090000Z\r\n"),
        ] {
            let cal = parse_ics(&ics_event(body), 0).unwrap();
            assert_eq!(cal.events.len(), 0, "{label} kept");
        }
        // A real leap-second label 23:59:60 is accepted and
        // lands on 23:59:59 (the crate does not model the
        // extra second, but does not invent a minute either).
        let cal = parse_ics(&ics_event("UID:a\r\nDTSTART:20161231T235960Z\r\n"), 0).unwrap();
        assert_eq!(cal.events.len(), 1);
        assert_eq!(cal.events[0].dtstart_unix, utc(2016, 12, 31, 86_399));
        // TEXT values are verbatim: spaces are content.
        let cal = parse_ics(
            &ics_event("UID:a\r\nSUMMARY:  padded summary  \r\nDTSTART:20261215T090000Z\r\n"),
            0,
        )
        .unwrap();
        assert_eq!(cal.events[0].summary, "  padded summary  ");
    }

    #[test]
    fn proof2_ics_escape_fold_cannot_inject_properties() {
        // Control characters and raw CR/LF must not survive
        // into a content line.
        let escaped = ics_escape_text("a\r\nBEGIN:VEVENT\x00\x07b");
        assert!(!escaped.contains('\r') && !escaped.contains('\x00'));
        assert_eq!(ics_unescape_text(&escaped), "a\nBEGIN:VEVENTb");
        let folded = ics_fold_line("SUMMARY:x\r\nDTSTART:20261215T090000Z");
        assert_eq!(folded.matches("\r\n").count(), 0, "{folded:?}");
        // Seeded escape/unescape round-trip over hostile
        // alphabets (excluding controls, which are dropped
        // by design, and CR, which folds to nothing).
        let mut rng = Rng(0xC10C_0007);
        let alphabet: Vec<char> = "ab,;\\\n\té🎉:=/ ".chars().collect();
        for _ in 0..300 {
            let len = rng.range(0, 60) as usize;
            let raw: String = (0..len)
                .map(|_| alphabet[(rng.next() as usize) % alphabet.len()])
                .collect();
            assert_eq!(ics_unescape_text(&ics_escape_text(&raw)), raw, "{raw:?}");
            // Folding never exceeds 75 octets per line and
            // unfolds to the original single line.
            let line = format!("SUMMARY:{}", ics_escape_text(&raw));
            let folded = ics_fold_line(&line);
            for part in folded.split("\r\n") {
                assert!(part.len() <= 75, "{part:?}");
            }
            assert_eq!(folded.replace("\r\n ", ""), line);
        }
    }

    #[test]
    fn proof2_ics_alarm_export_reimports() {
        // Export (model) -> import (leap9) round-trip,
        // including a hostile label.
        let mut alarm = Alarm::new(7, "Wake, up; now\\please\nsecond line", 7, 30);
        alarm.days = [false, true, true, true, true, true, false];
        let now = utc(2026, 12, 14, 12 * 3600);
        let text = alarms_ics(&[alarm], now, -300);
        let cal = parse_ics(&text, -300).unwrap();
        assert_eq!(cal.events.len(), 1, "{text}");
        assert_eq!(cal.events[0].summary, "Wake, up; now\\please\nsecond line");
        assert!(cal.events[0].rrule.is_some());
        let occ = ics_event_occurrences(&cal.events[0], now, now + 14 * 86_400, 512, -300);
        assert!(!occ.is_empty());
        assert!(occ.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn proof2_ics_occurrences_busy_free_hostile_and_invariants() {
        // occurrence_len at the i64 extremes saturates.
        let mut ev = IcsEvent {
            uid: None,
            summary: String::new(),
            description: None,
            location: None,
            dtstart_unix: i64::MIN,
            dtstart_is_date: false,
            dtstart_tzid: None,
            dtend_unix: Some(i64::MAX),
            duration_secs: None,
            rrule: None,
            exdates: Vec::new(),
            status: None,
            sequence: None,
        };
        assert_eq!(ev.occurrence_len_secs(), i64::MAX);
        ev.dtend_unix = Some(i64::MIN);
        ev.dtstart_unix = i64::MAX;
        assert_eq!(ev.occurrence_len_secs(), 0);

        // Invalid offset: no fabricated DTSTART occurrence.
        let cal = parse_ics(
            &ics_event("UID:a\r\nDTSTART:20261215T090000Z\r\nRRULE:FREQ=DAILY;COUNT=5\r\n"),
            0,
        )
        .unwrap();
        let ev = &cal.events[0];
        assert!(ics_event_occurrences(ev, 0, i64::MAX / 2, 10, i32::MIN).is_empty());
        assert_eq!(
            ics_event_occurrences(ev, 0, utc(2027, 1, 1, 0), 10, 0).len(),
            5
        );

        // Busy + free partition the window (seeded events).
        let mut rng = Rng(0xC10C_0008);
        for _ in 0..60 {
            let mut events = Vec::new();
            for i in 0..rng.range(0, 8) {
                let start = utc(2026, 12, 15, 0) + rng.range(0, 20 * 3600);
                events.push(IcsEvent {
                    uid: Some(format!("e{i}")),
                    summary: String::new(),
                    description: None,
                    location: None,
                    dtstart_unix: start,
                    dtstart_is_date: false,
                    dtstart_tzid: None,
                    dtend_unix: Some(start + rng.range(0, 3 * 3600)),
                    duration_secs: None,
                    rrule: None,
                    exdates: Vec::new(),
                    status: None,
                    sequence: None,
                });
            }
            let cal = IcsCalendar {
                events,
                ..Default::default()
            };
            let (from, to) = (utc(2026, 12, 15, 0), utc(2026, 12, 16, 0));
            let busy = ics_busy_intervals(&cal, from, to, 0);
            assert!(busy.windows(2).all(|w| w[0].end <= w[1].start));
            assert!(busy.iter().all(|iv| iv.start >= from && iv.end <= to));
            let busy_secs = ics_busy_secs(&cal, from, to, 0);
            assert_eq!(busy_secs, busy.iter().map(|iv| iv.len_secs()).sum::<i64>());
            let free = ics_free_slots(&cal, from, to, 0, 0);
            let free_secs: i64 = free.iter().map(|iv| iv.len_secs()).sum();
            assert_eq!(busy_secs + free_secs, to - from);
            // Reversed window is empty, never negative.
            assert_eq!(ics_busy_secs(&cal, to, from, 0), 0);
            assert!(ics_free_slots(&cal, to, from, 0, 0).is_empty());
        }
    }

    // ---------- POSIX TZ (Leap-9/14) ----------

    #[test]
    fn proof2_posix_parser_bounds_offsets_and_rule_times() {
        for bad in [
            "EST24:00:01", // std offset beyond 24h
            "EST24:59:59",
            "EST5EDT4:59:59,M3.2.0,M11.1.0", // dst offset fine actually? no: -4:59:59 east, in range
            "EST5EDT5,M3.2.0,M11.1.0",       // DST offset == standard
            "EST5EDT,M3.2.0/167:00:01,M11.1.0",
            "EST5EDT,M3.2.0/-168,M11.1.0",
            "EST5EDT,M3.2.0/24:60,M11.1.0",
            "EST5EDT,J0,J365",
            "EST5EDT,366,0",
            "EST5EDT,M3.2.7,M11.1.0",
        ] {
            if bad.starts_with("EST5EDT4:59") {
                continue; // documented in-range, checked below
            }
            assert!(parse_posix_tz(bad).is_err(), "accepted {bad}");
        }
        assert!(parse_posix_tz("EST5EDT4:59:59,M3.2.0,M11.1.0").is_ok());
        assert!(parse_posix_tz("EST24").is_ok());
        assert!(parse_posix_tz("EST5EDT,M3.2.0/167,M11.1.0").is_ok());
        assert!(parse_posix_tz("EST5EDT,M3.2.0/-167,M11.1.0").is_ok());
    }

    #[test]
    fn proof2_posix_hostile_struct_evaluators_refuse() {
        let good = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        let mut hostile = good.clone();
        hostile.std_offset_secs = i32::MIN;
        assert!(!hostile.is_valid());
        assert_eq!(posix_offset_at(&hostile, utc(2026, 6, 1, 0)), None);
        assert!(posix_transitions_for_year(&hostile, 2026).is_empty());
        assert_eq!(posix_dst_days_in_year(&hostile, 2026), None);
        assert_eq!(posix_next_transition(&hostile, utc(2026, 1, 1, 0)), None);
        assert_eq!(
            posix_offset_segments(&hostile, utc(2026, 1, 1, 0), utc(2027, 1, 1, 0)),
            None
        );
        assert_eq!(
            posix_resolve_local(
                &hostile,
                CivilDate::new(2026, 6, 1).unwrap(),
                3600,
                GapFoldPolicy::Reject
            ),
            None
        );
        // Invalid rule day / time / name variants.
        for mutate in [
            (|t: &mut PosixTz| t.dst.as_mut().unwrap().start.day = PosixRuleDay::JulianNoLeap(0))
                as fn(&mut PosixTz),
            |t: &mut PosixTz| {
                t.dst.as_mut().unwrap().start.day = PosixRuleDay::MonthWeekDay {
                    month: 13,
                    week: 2,
                    weekday: 0,
                }
            },
            |t: &mut PosixTz| t.dst.as_mut().unwrap().start.secs_of_day = i32::MAX,
            |t: &mut PosixTz| t.std_name = "E T".to_string(),
            |t: &mut PosixTz| t.dst.as_mut().unwrap().offset_secs = t.std_offset_secs,
        ] {
            let mut tz = good.clone();
            mutate(&mut tz);
            assert!(!tz.is_valid());
            assert_eq!(posix_offset_at(&tz, utc(2026, 6, 1, 0)), None);
        }
        // format of a hostile struct still parses back.
        let mut tz = good.clone();
        tz.std_offset_secs = i32::MIN;
        tz.std_name = "Evil Name>EST5EDT,M1.1.0,M2.1.0".to_string();
        tz.dst.as_mut().unwrap().start.secs_of_day = i32::MAX;
        let text = format_posix_tz(&tz);
        assert!(parse_posix_tz(&text).is_ok(), "{text}");
    }

    #[test]
    fn proof2_posix_format_roundtrip_seeded_and_transition_agreement() {
        let mut rng = Rng(0xC10C_0009);
        for text in [
            "EST5EDT,M3.2.0,M11.1.0",
            "IST-1GMT0,M10.5.0,M3.5.0/1",
            "NZST-12NZDT,M9.5.0,M4.1.0/3",
            "<+0545>-5:45",
            "CST6CDT,J96,J302",
            "CST6CDT,95,300",
            "EST5EDT,M3.2.0/0,M11.1.0/24",
            "EST5EDT,M3.2.0/-2,M11.1.0/26",
        ] {
            let tz = parse_posix_tz(text).unwrap();
            let formatted = format_posix_tz(&tz);
            assert_eq!(
                parse_posix_tz(&formatted).unwrap(),
                tz,
                "{text} -> {formatted}"
            );
            // offset_at agrees with transitions: just before a
            // switch the old flag holds, at the switch the new.
            for year in 2024..=2030 {
                for (t, is_dst_after) in posix_transitions_for_year(&tz, year) {
                    let (_, flag_at, _) = posix_offset_at(&tz, t).unwrap();
                    assert_eq!(flag_at, is_dst_after, "{text} at {t}");
                    let (_, flag_before, _) = posix_offset_at(&tz, t - 1).unwrap();
                    assert_ne!(flag_before, is_dst_after, "{text} before {t}");
                }
            }
            // Seeded instants: offset is always one of the two.
            for _ in 0..50 {
                let unix = utc(2026, 1, 1, 0) + rng.range(0, 3 * 366 * 86_400);
                let (offset, is_dst, _) = posix_offset_at(&tz, unix).unwrap();
                match &tz.dst {
                    Some(dst) => assert_eq!(
                        offset,
                        if is_dst {
                            dst.offset_secs
                        } else {
                            tz.std_offset_secs
                        }
                    ),
                    None => {
                        assert!(!is_dst);
                        assert_eq!(offset, tz.std_offset_secs);
                    }
                }
            }
            // DST days in a year is a sane fraction.
            let days = posix_dst_days_in_year(&tz, 2026).unwrap();
            assert!((0.0..=366.0).contains(&days), "{text} {days}");
        }
        // Segments partition their window.
        let tz = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        let (from, to) = (utc(2026, 1, 1, 0), utc(2027, 1, 1, 0));
        let segments = posix_offset_segments(&tz, from, to).unwrap();
        assert_eq!(segments.first().unwrap().start_unix, from);
        assert_eq!(segments.last().unwrap().end_unix, to);
        assert!(segments
            .windows(2)
            .all(|w| w[0].end_unix == w[1].start_unix));
        let total: i64 = segments.iter().map(|s| s.end_unix - s.start_unix).sum();
        assert_eq!(total, to - from);
    }

    #[test]
    fn proof2_posix_resolve_negative_dst_and_invalid_date() {
        // Ireland: IST (+01) is standard, GMT (0) is the
        // winter "DST". The spring gap is 01:00-02:00 on the
        // last Sunday of March 2026 (Mar 29) at the DST end.
        let tz = parse_posix_tz("IST-1GMT0,M10.5.0,M3.5.0/1").unwrap();
        let gap_day = CivilDate::new(2026, 3, 29).unwrap();
        assert_eq!(
            posix_resolve_local(&tz, gap_day, 5400, GapFoldPolicy::Reject),
            None
        );
        let fwd =
            posix_resolve_local(&tz, gap_day, 5400, GapFoldPolicy::ShiftForwardEarlier).unwrap();
        // 02:30 IST = 01:30 UTC.
        assert_eq!(fwd.unix, utc(2026, 3, 29, 5400));
        assert_eq!(fwd.offset_secs, 3600);
        assert!(!fwd.is_dst);
        let back =
            posix_resolve_local(&tz, gap_day, 5400, GapFoldPolicy::ShiftBackwardLater).unwrap();
        // 00:30 GMT = 00:30 UTC.
        assert_eq!(back.unix, utc(2026, 3, 29, 1800));
        assert_eq!(back.offset_secs, 0);
        assert!(back.is_dst);
        // Autumn fold 01:30 on Oct 25 2026 happens twice.
        let fold_day = CivilDate::new(2026, 10, 25).unwrap();
        let earlier =
            posix_resolve_local(&tz, fold_day, 5400, GapFoldPolicy::ShiftForwardEarlier).unwrap();
        let later =
            posix_resolve_local(&tz, fold_day, 5400, GapFoldPolicy::ShiftBackwardLater).unwrap();
        assert_eq!(later.unix - earlier.unix, 3600);
        // Invalid hand-built date refuses (not the epoch).
        let bad = CivilDate {
            year: 2026,
            month: 2,
            day: 30,
        };
        assert_eq!(
            posix_resolve_local(&tz, bad, 3600, GapFoldPolicy::Reject),
            None
        );
        let bad = CivilDate {
            year: i64::MAX,
            month: 1,
            day: 1,
        };
        assert_eq!(
            posix_resolve_local(&tz, bad, 3600, GapFoldPolicy::Reject),
            None
        );
    }

    #[test]
    fn proof2_cron_in_zone_gap_fold_policies() {
        let tz = parse_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // 02:30 daily: on 2026-03-08 it falls in the gap.
        let expr = parse_cron("30 2 * * *").unwrap();
        let after = utc(2026, 3, 7, 12 * 3600);
        let wall = cron_fires_in_zone(&expr, &tz, after, 3, CronDstPolicy::WallClock).unwrap();
        // Mar 8 skipped under WallClock; Mar 9 02:30 EDT.
        assert!(wall.contains(&utc(2026, 3, 9, 6 * 3600 + 1800)), "{wall:?}");
        assert!(!wall.iter().any(|t| {
            let c = civil_from_unix(*t, -300);
            c.month == 3 && c.day == 8
        }));
        let shifted =
            cron_fires_in_zone(&expr, &tz, after, 3, CronDstPolicy::ShiftForwardFirst).unwrap();
        assert!(shifted.len() == 3 && shifted.windows(2).all(|w| w[0] < w[1]));
        // Hostile zone / count refuse.
        let mut hostile = tz.clone();
        hostile.std_offset_secs = i32::MAX;
        assert_eq!(
            cron_fires_in_zone(&expr, &hostile, after, 3, CronDstPolicy::WallClock),
            None
        );
        assert_eq!(
            cron_fires_in_zone(&expr, &tz, after, 0, CronDstPolicy::WallClock),
            None
        );
    }

    // ---------- TZif (Leap-9/14) ----------

    fn sample_write_zone() -> TzWriteZone {
        TzWriteZone {
            transitions: vec![
                (utc(2026, 3, 8, 7 * 3600), 1),
                (utc(2026, 11, 1, 6 * 3600), 0),
            ],
            types: vec![
                TzWriteType {
                    offset_secs: -5 * 3600,
                    is_dst: false,
                    abbrev: "EST".into(),
                },
                TzWriteType {
                    offset_secs: -4 * 3600,
                    is_dst: true,
                    abbrev: "EDT".into(),
                },
            ],
            leap_seconds: vec![(utc(2017, 1, 1, 0), 37)],
            footer: Some("EST5EDT,M3.2.0,M11.1.0".into()),
        }
    }

    #[test]
    fn proof2_tzif_write_parse_roundtrip_and_caps_align() {
        for version in [2u8, 3, 4] {
            let bytes = write_tzif(&sample_write_zone(), version).unwrap();
            let zone = parse_tzif(&bytes).unwrap();
            assert_eq!(zone.version, version);
            assert_eq!(zone.transitions.len(), 2);
            assert_eq!(zone.offset_secs_at(utc(2026, 1, 15, 0)), Some(-5 * 3600));
            assert_eq!(zone.offset_secs_at(utc(2026, 6, 15, 0)), Some(-4 * 3600));
            // Footer governs after the last transition.
            assert_eq!(zone.offset_secs_at(utc(2027, 6, 15, 0)), Some(-4 * 3600));
            assert_eq!(zone.offset_secs_at(utc(2027, 1, 15, 0)), Some(-5 * 3600));
        }
        // Writer caps must not exceed parser caps: 129 leap
        // records and a 17-char abbreviation are refused by
        // the writer now (they wrote unparseable files).
        let mut zone = sample_write_zone();
        zone.leap_seconds = (0..129)
            .map(|i| (utc(1972, 1, 1, 0) + i * 86_400 * 180, 10 + i as i32))
            .collect();
        assert!(validate_tz_write_zone(&zone).is_err());
        assert!(write_tzif(&zone, 2).is_err());
        let mut zone = sample_write_zone();
        zone.types[0].abbrev = "A".repeat(17);
        assert!(write_tzif(&zone, 2).is_err());
        // At the caps, writing still round-trips.
        let mut zone = sample_write_zone();
        zone.leap_seconds = (0..128)
            .map(|i| (utc(1972, 1, 1, 0) + i * 86_400 * 180, 10 + i as i32))
            .collect();
        zone.types[0].abbrev = "A".repeat(16);
        let bytes = write_tzif(&zone, 2).unwrap();
        assert!(parse_tzif(&bytes).is_ok());
    }

    #[test]
    fn proof2_tzif_parser_hostile_mutations() {
        let bytes = write_tzif(&sample_write_zone(), 2).unwrap();
        // Reserved header byte set.
        let mut mutated = bytes.clone();
        mutated[5] = 1;
        assert!(parse_tzif(&mutated).is_err());
        // Trailing garbage.
        let mut mutated = bytes.clone();
        mutated.push(0);
        assert!(parse_tzif(&mutated).is_err());
        // Truncations at every prefix length never panic.
        // The only proper prefix that parses is the file
        // without its optional POSIX footer.
        let footer_len = "\nEST5EDT,M3.2.0,M11.1.0\n".len();
        for len in 0..bytes.len() {
            if len == bytes.len() - footer_len {
                let zone = parse_tzif(&bytes[..len]).unwrap();
                assert_eq!(zone.footer, None);
            } else {
                assert!(parse_tzif(&bytes[..len]).is_err(), "prefix {len}");
            }
        }
        // Hand-built v1 file with a leap correction jumping
        // by 5 and an empty abbreviation: both refused.
        fn v1_file(leaps: &[(i32, i32)], abbrev: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"TZif");
            out.push(0);
            out.extend_from_slice(&[0u8; 15]);
            let counts: [u32; 6] = [0, 0, leaps.len() as u32, 0, 1, abbrev.len() as u32];
            for c in counts {
                out.extend_from_slice(&c.to_be_bytes());
            }
            out.extend_from_slice(&0i32.to_be_bytes()); // offset
            out.push(0); // is_dst
            out.push(0); // abbrev index
            out.extend_from_slice(abbrev);
            for (when, corr) in leaps {
                out.extend_from_slice(&when.to_be_bytes());
                out.extend_from_slice(&corr.to_be_bytes());
            }
            out
        }
        assert!(parse_tzif(&v1_file(&[(1000, 10), (2000, 15)], b"UTC\0")).is_err());
        assert!(parse_tzif(&v1_file(&[(2000, 11), (1000, 10)], b"UTC\0")).is_err());
        assert!(parse_tzif(&v1_file(&[(1000, 10), (2000, 11)], b"UTC\0")).is_ok());
        assert!(parse_tzif(&v1_file(&[], b"\0")).is_err());
        assert!(parse_tzif(&v1_file(&[], b"UTC\0")).is_ok());
    }

    #[test]
    fn proof2_tzif_hostile_zone_readers_and_footer_gap() {
        // Unsorted transitions / bad index: readers refuse.
        let zone = TzifZone {
            version: 2,
            transitions: vec![
                TzTransition {
                    unix: 2000,
                    type_index: 0,
                },
                TzTransition {
                    unix: 1000,
                    type_index: 0,
                },
            ],
            types: vec![TzType {
                offset_secs: 0,
                is_dst: false,
                abbrev: "UTC".into(),
            }],
            leap_seconds: Vec::new(),
            footer: None,
        };
        assert!(!zone.is_valid());
        assert_eq!(zone.type_at(1500), None);
        assert_eq!(zone.next_transition(0), None);
        assert!(zone.transitions_between(0, 3000).is_empty());
        assert_eq!(
            resolve_local_tzif(&zone, CivilDate::new(2026, 1, 1).unwrap(), 0),
            None
        );
        let mut zone2 = zone.clone();
        zone2.transitions = vec![TzTransition {
            unix: 1000,
            type_index: 9,
        }];
        assert_eq!(zone2.type_at(2000), None);

        // Footer-generated gap names its transition: last
        // recorded transition is in 2026, the 2027 spring
        // gap comes from the POSIX footer alone.
        let bytes = write_tzif(&sample_write_zone(), 2).unwrap();
        let zone = parse_tzif(&bytes).unwrap();
        let gap = resolve_local_tzif(&zone, CivilDate::new(2027, 3, 14).unwrap(), 2 * 3600 + 1800)
            .unwrap();
        match gap {
            LocalTimeResolution::Gap { transition } => {
                assert_eq!(transition, Some(utc(2027, 3, 14, 7 * 3600)));
            }
            other => panic!("expected gap, got {other:?}"),
        }
        // Fold in the footer era is ambiguous, one hour apart.
        let fold =
            resolve_local_tzif(&zone, CivilDate::new(2027, 11, 7).unwrap(), 3600 + 1800).unwrap();
        match fold {
            LocalTimeResolution::Ambiguous(a, b) => assert_eq!(b - a, 3600),
            other => panic!("expected fold, got {other:?}"),
        }
        // Invalid date refuses instead of resolving at epoch.
        let bad = CivilDate {
            year: 2027,
            month: 2,
            day: 30,
        };
        assert_eq!(resolve_local_tzif(&zone, bad, 0), None);
    }

    // ---------- DST catalogue invariants (all cities) ----------

    #[test]
    fn proof2_dst_all_cities_transition_offset_agreement() {
        let from = utc(2026, 1, 1, 0);
        let to = utc(2028, 1, 1, 0);
        for city in WORLD_CITIES {
            let between = transitions_between(city, from, to);
            let chained = next_transitions(city, from, 24);
            // transitions_between is a prefix of the chain.
            assert_eq!(
                between,
                chained
                    .iter()
                    .copied()
                    .filter(|(t, _)| *t <= to)
                    .collect::<Vec<_>>(),
                "{}",
                city.name
            );
            assert!(between.windows(2).all(|w| w[0].0 < w[1].0), "{}", city.name);
            for (t, dst_after) in &between {
                let (offset_after, flag_after) = effective_offset(city, *t);
                let (offset_before, _) = effective_offset(city, t - 1);
                assert_eq!(flag_after, *dst_after, "{} at {t}", city.name);
                // A transition always moves the offset by an
                // hour (Paraguay's permanent adoption included).
                assert_eq!(
                    (offset_after - offset_before).abs(),
                    60,
                    "{} at {t}",
                    city.name
                );
                // Checked and unchecked agree inside coverage.
                assert_eq!(
                    effective_offset_checked(city, *t),
                    Some((offset_after, flag_after)),
                    "{}",
                    city.name
                );
            }
            // Checked coverage is monotone: once it answers,
            // it keeps answering (sampled monthly 1990-2030).
            let mut answered = false;
            for year in 1990..=2030 {
                for month in [1u32, 7] {
                    let t = utc(year, month, 15, 12 * 3600);
                    if effective_offset_checked(city, t).is_some() {
                        answered = true;
                    } else {
                        assert!(!answered, "{} coverage hole {year}-{month}", city.name);
                    }
                }
            }
        }
    }

    #[test]
    fn proof2_dst_resolve_local_roundtrip_sampled() {
        // For sampled wall times in DST cities, a Unique /
        // Ambiguous resolution really reads back as that
        // wall time, and a Nonexistent one is bracketed by
        // the transition jump.
        let mut rng = Rng(0xC10C_0010);
        for city in WORLD_CITIES {
            for _ in 0..24 {
                let year = rng.range(2024, 2028);
                let month = rng.range(1, 12) as u32;
                let day = rng.range(1, 28) as u32;
                let hour = rng.range(0, 23) as u32;
                let minute = [0u32, 30][(rng.next() % 2) as usize];
                let Some(resolved) = resolve_local(city, year, month, day, hour, minute, 0) else {
                    panic!("{} {year}-{month}-{day}", city.name);
                };
                let wall = utc(year, month, day, hour as i64 * 3600 + minute as i64 * 60);
                match resolved {
                    LocalResolution::Unique(t) => {
                        let (offset, _) = effective_offset(city, t);
                        assert_eq!(t + offset as i64 * 60, wall, "{}", city.name);
                    }
                    LocalResolution::Ambiguous(a, b) => {
                        assert!(a < b, "{}", city.name);
                        for t in [a, b] {
                            let (offset, _) = effective_offset(city, t);
                            assert_eq!(t + offset as i64 * 60, wall, "{}", city.name);
                        }
                    }
                    LocalResolution::Nonexistent(t) => {
                        let (before, _) = effective_offset(city, t - 1);
                        let (after, _) = effective_offset(city, t);
                        assert!(after > before, "{}", city.name);
                        assert!(wall >= t + before as i64 * 60, "{}", city.name);
                        assert!(wall < t + after as i64 * 60, "{}", city.name);
                    }
                }
            }
        }
        // Hostile fields refuse.
        let ny = WORLD_CITIES.iter().find(|c| c.name == "New York").unwrap();
        assert_eq!(resolve_local(ny, 2026, 2, 30, 12, 0, 0), None);
        assert_eq!(resolve_local(ny, 2026, 1, 1, 24, 0, 0), None);
        assert_eq!(resolve_local(ny, i64::MAX, 1, 1, 0, 0, 0), None);
    }

    #[test]
    fn proof2_dst_conversion_table_and_labels_consistent() {
        let cities: Vec<_> = WORLD_CITIES.iter().take(12).collect();
        for day in [utc(2026, 3, 8, 0), utc(2026, 11, 1, 0), utc(2026, 6, 15, 0)] {
            let table = conversion_table(&cities, day);
            assert_eq!(table.len(), 24);
            for row in &table {
                let t = day + row.utc_hour as i64 * 3600;
                for (i, city) in cities.iter().enumerate() {
                    let (offset, _) = effective_offset(city, t);
                    let local = civil_from_unix(t, offset);
                    let (_, h, m, shift) = row.local[i];
                    assert_eq!((h, m), (local.hour, local.minute), "{}", city.name);
                    assert!((-1..=1).contains(&shift), "{}", city.name);
                }
            }
        }
        assert!(conversion_table(&cities, i64::MAX).is_empty());
        assert!(conversion_table(&[], utc(2026, 1, 1, 0)).is_empty());
        // Offset difference is antisymmetric; labels agree.
        let mut rng = Rng(0xC10C_0011);
        for _ in 0..100 {
            let a = &WORLD_CITIES[(rng.next() as usize) % WORLD_CITIES.len()];
            let b = &WORLD_CITIES[(rng.next() as usize) % WORLD_CITIES.len()];
            let t = utc(2026, 1, 1, 0) + rng.range(0, 366 * 86_400);
            assert_eq!(
                offset_difference_min(a, b, t),
                -offset_difference_min(b, a, t)
            );
            let label = offset_difference_label(a, b, t);
            assert!(label.contains(a.name) && label.contains(b.name), "{label}");
        }
        // Business overlap window really is inside hours.
        let ny = WORLD_CITIES.iter().find(|c| c.name == "New York").unwrap();
        let london = WORLD_CITIES.iter().find(|c| c.name == "London").unwrap();
        let (start, end) = business_overlap(&[ny, london], utc(2026, 1, 15, 0), 9, 17).unwrap();
        assert!(start < end);
        for t in [start, end - 900] {
            for city in [ny, london] {
                let (offset, _) = effective_offset(city, t);
                let hour = civil_from_unix(t, offset).hour;
                assert!((9..17).contains(&hour), "{} at {t}", city.name);
            }
        }
        assert_eq!(business_overlap(&[ny], utc(2026, 1, 15, 0), 17, 9), None);
        assert_eq!(business_overlap(&[], utc(2026, 1, 15, 0), 9, 17), None);
        assert_eq!(business_overlap(&[ny], i64::MIN, 9, 17), None);
    }

    // ---------- calendar analytics round-trips ----------

    #[test]
    fn proof2_calendar_analytics_seeded_roundtrips() {
        let mut rng = Rng(0xC10C_0012);
        for _ in 0..500 {
            let year = rng.range(-9999, 9999);
            let month = rng.range(1, 12) as u32;
            let day = rng.range(1, 28) as u32;
            let Some(date) = CivilDate::new(year, month, day) else {
                continue;
            };
            // Julian day number inverse.
            let jdn = julian_day_number(date);
            assert_eq!(date_from_julian_day_number(jdn), Some(date));
            // Ordinal inverse.
            let (oy, doy) = ordinal_date(date).unwrap();
            assert_eq!(oy, year);
            assert_eq!(date_from_ordinal(oy, doy), Some(date));
            // ISO week inverse (when the ISO year is in the
            // supported range).
            if let Some((iso_year, week, weekday)) = crate::time::iso_week_date(year, month, day) {
                if (-9999..=9999).contains(&iso_year) {
                    assert_eq!(
                        date_from_iso_week(iso_year, week, weekday),
                        Some(date),
                        "{date:?}"
                    );
                }
            }
            if (0..=9999).contains(&year) {
                // Ordinal / week date text forms agree with
                // the numeric forms.
                let text = format_ordinal_date(date).unwrap();
                assert_eq!(text, format!("{year:04}-{doy:03}"));
                if let Some(week_text) = format_week_date(date) {
                    let parsed = parse_iso_week_date(&week_text).unwrap();
                    assert_eq!(
                        date_from_iso_week(parsed.iso_year, parsed.week, parsed.weekday),
                        Some(date),
                        "{week_text}"
                    );
                }
            }
        }
        // Known anchors.
        assert_eq!(
            julian_day_number(CivilDate::new(2000, 1, 1).unwrap()),
            2_451_545
        );
        assert_eq!(
            julian_day_number(CivilDate::new(1970, 1, 1).unwrap()),
            2_440_588
        );
        assert_eq!(date_from_julian_day_number(i64::MAX), None);
        assert_eq!(date_from_julian_day_number(i64::MIN), None);
        assert_eq!(date_from_ordinal(2023, 366), None);
        assert_eq!(date_from_ordinal(2024, 366), CivilDate::new(2024, 12, 31));
        assert_eq!(date_from_iso_week(2021, 53, 1), None); // 52-week year
        assert_eq!(date_from_iso_week(2020, 53, 5), CivilDate::new(2021, 1, 1));
    }

    #[test]
    fn proof2_hostile_civil_date_entry_points_refuse() {
        let hostile = CivilDate {
            year: 2026,
            month: 13,
            day: 40,
        };
        assert_eq!(hostile.iso(), "Invalid date");
        assert_eq!(ordinal_date(hostile), None);
        assert_eq!(format_ordinal_date(hostile), None);
        assert_eq!(format_week_date(hostile), None);
        // Julian day number saturates from the raw fields
        // instead of reporting the epoch's JDN.
        let far = CivilDate {
            year: i64::MAX,
            month: 1,
            day: 1,
        };
        assert_eq!(julian_day_number(far), i64::MAX);
        let far = CivilDate {
            year: i64::MIN,
            month: 1,
            day: 1,
        };
        // Saturates near i64::MIN, never the epoch JDN.
        assert!(julian_day_number(far) < i64::MIN + 3_000_000);
        // Breakdown with hostile dates is empty, not
        // epoch-anchored (and cannot overflow year maths).
        let a = CivilDate {
            year: i64::MIN,
            month: 1,
            day: 1,
        };
        let b = CivilDate {
            year: i64::MAX,
            month: 1,
            day: 1,
        };
        let breakdown = breakdown_between(a, b);
        assert_eq!(breakdown.total_days, 0);
        assert_eq!(breakdown.years, 0);
        // Reconstruction invariant for real pairs:
        // lo + years + months + days == hi.
        let mut rng = Rng(0xC10C_0013);
        for _ in 0..300 {
            let y1 = rng.range(1900, 2100);
            let start =
                CivilDate::new(y1, rng.range(1, 12) as u32, rng.range(1, 28) as u32).unwrap();
            let end = start.add_days(rng.range(0, 40_000)).unwrap();
            let bd = breakdown_between(start, end);
            assert!(!bd.negative);
            assert_eq!(bd.total_days, start.days_until(end));
            assert!(bd.months <= 11 && bd.days <= 31, "{bd:?}");
            let rebuilt = start
                .add_years(bd.years as i64, MonthEndPolicy::Clamp)
                .unwrap()
                .add_months(bd.months as i64, MonthEndPolicy::Clamp)
                .unwrap()
                .add_days(bd.days as i64)
                .unwrap();
            assert_eq!(rebuilt, end, "{start:?} -> {end:?} via {bd:?}");
            // Reversed span mirrors.
            let rev = breakdown_between(end, start);
            assert!(rev.negative || start == end);
            assert_eq!(rev.total_days, -bd.total_days);
            assert_eq!(
                (rev.years, rev.months, rev.days),
                (bd.years, bd.months, bd.days)
            );
        }
    }
}
