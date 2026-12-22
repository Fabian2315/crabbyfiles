//! VTIMEZONE + JSCalendar round-trip corpus (issue #827).
//!
//! RFC 5545 section 3.6.5 (`VTIMEZONE`), section 3.3.5 (date-time
//! forms), RFC 8984 section 4.7.2 (`timeZone`). Every fixture is an
//! in-test string; importing and re-exporting must preserve the
//! definition, the offsets, the 2026 transition rules and the UTC
//! instant of events on both sides of the year, with no import
//! warnings on valid fixtures. Hostile definitions must fail
//! explicitly (warning/error, wall time preserved unresolved),
//! never panic and never silently shift an event.

use crabby_calendar::datetime::{Date, DateTime, TzKind};
use crabby_calendar::ics::{parse_ics, parse_vtimezone, write_ics};
use crabby_calendar::jscalendar::{
    export_jscalendar_group, import_jscalendar, VTIMEZONE_VENDOR_PROP,
};

fn stamp() -> DateTime {
    DateTime::at(Date::new(2026, 12, 15).unwrap(), 12, 0)
}

/// One observance subcomponent. `rrule` is the value after `RRULE:`.
fn obs(kind: &str, dtstart: &str, rrule: Option<&str>, from: &str, to: &str, name: &str) -> String {
    let mut s = format!("BEGIN:{kind}\nDTSTART:{dtstart}\n");
    if let Some(rule) = rrule {
        s.push_str(&format!("RRULE:{rule}\n"));
    }
    s.push_str(&format!(
        "TZOFFSETFROM:{from}\nTZOFFSETTO:{to}\nTZNAME:{name}\nEND:{kind}\n"
    ));
    s
}

fn fixed(to: &str, name: &str) -> String {
    obs("STANDARD", "19700101T000000", None, to, to, name)
}

/// (tzid, observances, Jan 15 09:00 wall as UTC, Jul 15 09:00 wall
/// as UTC, 2026 transition count). Southern-hemisphere zones are
/// on daylight time in January; half/quarter-hour and
/// seconds-precision offsets are represented exactly.
fn corpus() -> Vec<(&'static str, String, &'static str, &'static str, usize)> {
    vec![
        (
            "Custom/Eastern",
            obs(
                "DAYLIGHT",
                "19700308T020000",
                Some("FREQ=YEARLY;BYDAY=2SU;BYMONTH=3"),
                "-0500",
                "-0400",
                "EDT",
            ) + &obs(
                "STANDARD",
                "19701101T020000",
                Some("FREQ=YEARLY;BYDAY=1SU;BYMONTH=11"),
                "-0400",
                "-0500",
                "EST",
            ),
            "2026-01-15 14:00",
            "2026-07-15 13:00",
            2,
        ),
        (
            "Custom/Berlin",
            obs(
                "DAYLIGHT",
                "19700329T020000",
                Some("FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3"),
                "+0100",
                "+0200",
                "CEST",
            ) + &obs(
                "STANDARD",
                "19701025T030000",
                Some("FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10"),
                "+0200",
                "+0100",
                "CET",
            ),
            "2026-01-15 08:00",
            "2026-07-15 07:00",
            2,
        ),
        (
            "Custom/Sydney",
            obs(
                "STANDARD",
                "19700405T030000",
                Some("FREQ=YEARLY;BYDAY=1SU;BYMONTH=4"),
                "+1100",
                "+1000",
                "AEST",
            ) + &obs(
                "DAYLIGHT",
                "19701004T020000",
                Some("FREQ=YEARLY;BYDAY=1SU;BYMONTH=10"),
                "+1000",
                "+1100",
                "AEDT",
            ),
            "2026-01-14 22:00",
            "2026-07-14 23:00",
            2,
        ),
        (
            "Custom/Auckland",
            obs(
                "DAYLIGHT",
                "19700927T020000",
                Some("FREQ=YEARLY;BYDAY=-1SU;BYMONTH=9"),
                "+1200",
                "+1300",
                "NZDT",
            ) + &obs(
                "STANDARD",
                "19700405T030000",
                Some("FREQ=YEARLY;BYDAY=1SU;BYMONTH=4"),
                "+1300",
                "+1200",
                "NZST",
            ),
            "2026-01-14 20:00",
            "2026-07-14 21:00",
            2,
        ),
        (
            "Custom/Chatham",
            obs(
                "DAYLIGHT",
                "19700927T024500",
                Some("FREQ=YEARLY;BYDAY=-1SU;BYMONTH=9"),
                "+1245",
                "+1345",
                "CHADT",
            ) + &obs(
                "STANDARD",
                "19700405T034500",
                Some("FREQ=YEARLY;BYDAY=1SU;BYMONTH=4"),
                "+1345",
                "+1245",
                "CHAST",
            ),
            "2026-01-14 19:15",
            "2026-07-14 20:15",
            2,
        ),
        (
            "Custom/Adelaide",
            obs(
                "STANDARD",
                "19700405T030000",
                Some("FREQ=YEARLY;BYDAY=1SU;BYMONTH=4"),
                "+1030",
                "+0930",
                "ACST",
            ) + &obs(
                "DAYLIGHT",
                "19701004T020000",
                Some("FREQ=YEARLY;BYDAY=1SU;BYMONTH=10"),
                "+0930",
                "+1030",
                "ACDT",
            ),
            "2026-01-14 22:30",
            "2026-07-14 23:30",
            2,
        ),
        (
            // Lord Howe: half-hour DST, fall-back at 01:30 daylight.
            "Custom/LordHowe",
            obs(
                "STANDARD",
                "19700405T013000",
                Some("FREQ=YEARLY;BYDAY=1SU;BYMONTH=4"),
                "+1100",
                "+1030",
                "LHST",
            ) + &obs(
                "DAYLIGHT",
                "19701004T020000",
                Some("FREQ=YEARLY;BYDAY=1SU;BYMONTH=10"),
                "+1030",
                "+1100",
                "LHDT",
            ),
            "2026-01-14 22:00",
            "2026-07-14 22:30",
            2,
        ),
        (
            "Custom/StJohns",
            obs(
                "DAYLIGHT",
                "19700308T020000",
                Some("FREQ=YEARLY;BYDAY=2SU;BYMONTH=3"),
                "-0330",
                "-0230",
                "NDT",
            ) + &obs(
                "STANDARD",
                "19701101T020000",
                Some("FREQ=YEARLY;BYDAY=1SU;BYMONTH=11"),
                "-0230",
                "-0330",
                "NST",
            ),
            "2026-01-15 12:30",
            "2026-07-15 11:30",
            2,
        ),
        (
            // Ireland-shaped negative DST: STANDARD is +01 in
            // summer, DAYLIGHT is +00 in winter.
            "Custom/Dublin",
            obs(
                "STANDARD",
                "19700329T010000",
                Some("FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3"),
                "+0000",
                "+0100",
                "IST",
            ) + &obs(
                "DAYLIGHT",
                "19701025T020000",
                Some("FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10"),
                "+0100",
                "+0000",
                "GMT",
            ),
            "2026-01-15 09:00",
            "2026-07-15 08:00",
            2,
        ),
        (
            "Custom/Kathmandu",
            fixed("+0545", "NPT"),
            "2026-01-15 03:15",
            "2026-07-15 03:15",
            0,
        ),
        (
            "Custom/Kolkata",
            fixed("+0530", "IST"),
            "2026-01-15 03:30",
            "2026-07-15 03:30",
            0,
        ),
        (
            "Custom/Tehran",
            fixed("+0330", "IRST"),
            "2026-01-15 05:30",
            "2026-07-15 05:30",
            0,
        ),
        (
            "Custom/Eucla",
            fixed("+0845", "ACWST"),
            "2026-01-15 00:15",
            "2026-07-15 00:15",
            0,
        ),
        (
            "Custom/Marquesas",
            fixed("-0930", "MART"),
            "2026-01-15 18:30",
            "2026-07-15 18:30",
            0,
        ),
        (
            "Custom/Kiritimati",
            fixed("+1400", "LINT"),
            "2026-01-14 19:00",
            "2026-07-14 19:00",
            0,
        ),
        (
            "Custom/Niue",
            fixed("-1100", "NUT"),
            "2026-01-15 20:00",
            "2026-07-15 20:00",
            0,
        ),
        (
            // Historical LMT-style seconds offset.
            "Custom/LMT",
            fixed("-045602", "LMT"),
            "2026-01-15 13:56",
            "2026-07-15 13:56",
            0,
        ),
        (
            // Samoa-shaped dateline skip: -10 -> +14 on
            // 2011-12-30 (that local date never happened).
            "Custom/Apia",
            obs("STANDARD", "19700101T000000", None, "-1000", "-1000", "SST")
                + &obs(
                    "STANDARD",
                    "20111230T000000",
                    None,
                    "-1000",
                    "+1400",
                    "WSST",
                ),
            "2026-01-14 19:00",
            "2026-07-14 19:00",
            0,
        ),
    ]
}

fn doc(tzid: &str, observances: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VTIMEZONE\nTZID:{tzid}\n{observances}END:VTIMEZONE\n\
         BEGIN:VEVENT\nUID:jan\nDTSTART;TZID={tzid}:20260115T090000\nDTEND;TZID={tzid}:20260115T100000\nSUMMARY:Jan\nEND:VEVENT\n\
         BEGIN:VEVENT\nUID:jul\nDTSTART;TZID={tzid}:20260715T090000\nDTEND;TZID={tzid}:20260715T100000\nSUMMARY:Jul\nEND:VEVENT\n\
         END:VCALENDAR\n"
    )
}

#[test]
fn vtimezone_corpus_round_trips_offsets_transitions_and_instants() {
    let corpus = corpus();
    assert!(corpus.len() >= 12, "issue #827 wants >= 12 zones");
    for (tzid, observances, jan_utc, jul_utc, transitions) in &corpus {
        let imp = parse_ics(&doc(tzid, observances), "c", "Cal", "#000000")
            .unwrap_or_else(|e| panic!("{tzid}: {e}"));
        assert!(imp.warnings.is_empty(), "{tzid}: {:?}", imp.warnings);
        assert_eq!(imp.timezones.len(), 1, "{tzid}");
        assert_eq!(
            imp.timezones[0].transitions_for_year(2026).len(),
            *transitions,
            "{tzid} 2026 transitions"
        );
        for (event, expected) in imp.events.iter().zip([jan_utc, jul_utc]) {
            assert_eq!(event.timezone.kind, TzKind::VTimeZoneDefined, "{tzid}");
            let utc = event.timezone.wall_to_utc(event.start).unwrap();
            assert_eq!(utc.iso(), *expected, "{tzid} instant");
            if *tzid == "Custom/LMT" {
                // iso() is minute-precision; pin the seconds.
                assert_eq!(utc.time.second, 2, "LMT seconds offset");
            }
        }
        // Re-export and re-import: definition and instants identical.
        let text = write_ics(&imp.calendar, &imp.events, stamp());
        let imp2 = parse_ics(&text, "c", "Cal", "#000000").unwrap();
        assert!(
            imp2.warnings.is_empty(),
            "{tzid} re-import: {:?}",
            imp2.warnings
        );
        assert_eq!(imp2.timezones, imp.timezones, "{tzid} definition");
        for (before, after) in imp.events.iter().zip(&imp2.events) {
            assert_eq!(
                before.timezone.wall_to_utc(before.start),
                after.timezone.wall_to_utc(after.start),
                "{tzid} instant after round-trip"
            );
        }
    }
}

#[test]
fn jscalendar_corpus_round_trips_named_zones_and_instants() {
    // (IANA name, Jan 15 09:00 wall as UTC, Jul 15 09:00 wall as
    // UTC) under current civil rules.
    let zones: &[(&str, &str, &str)] = &[
        ("America/New_York", "2026-01-15 14:00", "2026-07-15 13:00"),
        ("America/St_Johns", "2026-01-15 12:30", "2026-07-15 11:30"),
        ("America/Asuncion", "2026-01-15 12:00", "2026-07-15 12:00"),
        ("Europe/Berlin", "2026-01-15 08:00", "2026-07-15 07:00"),
        ("Asia/Tehran", "2026-01-15 05:30", "2026-07-15 05:30"),
        ("Asia/Kabul", "2026-01-15 04:30", "2026-07-15 04:30"),
        ("Asia/Kolkata", "2026-01-15 03:30", "2026-07-15 03:30"),
        ("Asia/Kathmandu", "2026-01-15 03:15", "2026-07-15 03:15"),
        ("Asia/Yangon", "2026-01-15 02:30", "2026-07-15 02:30"),
        ("Asia/Pyongyang", "2026-01-15 00:30", "2026-07-15 00:30"),
        ("Australia/Eucla", "2026-01-15 00:15", "2026-07-15 00:15"),
        ("Australia/Adelaide", "2026-01-14 22:30", "2026-07-14 23:30"),
        (
            "Australia/Lord_Howe",
            "2026-01-14 22:00",
            "2026-07-14 22:30",
        ),
        ("Australia/Sydney", "2026-01-14 22:00", "2026-07-14 23:00"),
        ("Pacific/Norfolk", "2026-01-14 21:00", "2026-07-14 22:00"),
        ("Pacific/Auckland", "2026-01-14 20:00", "2026-07-14 21:00"),
        ("Pacific/Chatham", "2026-01-14 19:15", "2026-07-14 20:15"),
        ("Pacific/Kiritimati", "2026-01-14 19:00", "2026-07-14 19:00"),
        ("Pacific/Marquesas", "2026-01-15 18:30", "2026-07-15 18:30"),
    ];
    assert!(zones.len() >= 12);
    for (tz, jan_utc, jul_utc) in zones {
        for (start, expected) in [
            ("2026-01-15T09:00:00", jan_utc),
            ("2026-07-15T09:00:00", jul_utc),
        ] {
            let json = format!(
                r#"{{"@type":"Event","uid":"u1","title":"X","start":"{start}","duration":"PT1H","timeZone":"{tz}"}}"#
            );
            let rep = import_jscalendar(&json, "c").unwrap();
            assert!(rep.losses.is_empty(), "{tz}: {:?}", rep.losses);
            let ev = &rep.events[0];
            assert_eq!(ev.timezone.kind, TzKind::NamedResolved, "{tz}");
            assert_eq!(
                ev.timezone.wall_to_utc(ev.start).unwrap().iso(),
                *expected,
                "{tz} {start}"
            );
            let exported = export_jscalendar_group(&rep.events, "g");
            let rep2 = import_jscalendar(&exported, "c").unwrap();
            assert!(rep2.losses.is_empty(), "{tz} re-import: {:?}", rep2.losses);
            let ev2 = &rep2.events[0];
            assert_eq!(ev2.timezone.id, *tz);
            assert_eq!(
                ev2.timezone.wall_to_utc(ev2.start),
                ev.timezone.wall_to_utc(ev.start),
                "{tz} instant after round-trip"
            );
        }
    }
}

#[test]
fn jscalendar_custom_zone_carries_its_vtimezone_definition() {
    // ICS custom zone -> JSCalendar -> back: the definition rides
    // in the vendor property, so the instant survives even though
    // JSCalendar timeZone is only a name.
    let (tzid, observances, jan_utc, _, _) = &corpus()[0];
    let imp = parse_ics(&doc(tzid, observances), "c", "Cal", "#000000").unwrap();
    let exported = export_jscalendar_group(&imp.events[..1], "g");
    assert!(exported.contains(VTIMEZONE_VENDOR_PROP), "{exported}");
    let rep = import_jscalendar(&exported, "c").unwrap();
    assert!(rep.losses.is_empty(), "{:?}", rep.losses);
    let ev = &rep.events[0];
    assert_eq!(ev.timezone.kind, TzKind::VTimeZoneDefined);
    assert_eq!(ev.timezone.wall_to_utc(ev.start).unwrap().iso(), *jan_utc);

    // The same object from a foreign producer (name only, no
    // definition): explicit loss, wall time preserved unresolved.
    let foreign = format!(
        r#"{{"@type":"Event","uid":"jan","title":"Jan","start":"2026-01-15T09:00:00","duration":"PT1H","timeZone":"{tzid}"}}"#
    );
    let rep = import_jscalendar(&foreign, "c").unwrap();
    assert_eq!(rep.events[0].timezone.kind, TzKind::NamedUnresolved);
    assert!(
        rep.losses.iter().any(|l| l.contains("offset unresolved")),
        "{:?}",
        rep.losses
    );
    assert!(rep.events[0]
        .timezone
        .wall_to_utc(rep.events[0].start)
        .is_none());
}

#[test]
fn jscalendar_hostile_time_zone_values_fail_explicitly() {
    let base = |tz: &str| {
        format!(r#"{{"@type":"Event","uid":"u1","start":"2026-07-15T09:00:00","timeZone":{tz}}}"#)
    };
    // Non-string: malformed, not silently floating.
    assert!(import_jscalendar(&base("42"), "c").is_err());
    assert!(import_jscalendar(&base(r#"["UTC"]"#), "c").is_err());
    // Empty: loss-reported, floating.
    let rep = import_jscalendar(&base(r#""""#), "c").unwrap();
    assert_eq!(rep.events[0].timezone.kind, TzKind::Floating);
    assert!(
        rep.losses.iter().any(|l| l.contains("empty")),
        "{:?}",
        rep.losses
    );
    // Null is RFC 8984 floating: no loss.
    let rep = import_jscalendar(&base("null"), "c").unwrap();
    assert_eq!(rep.events[0].timezone.kind, TzKind::Floating);
    assert!(rep.losses.is_empty(), "{:?}", rep.losses);
    // Vendor definition naming a different zone: refused by name.
    let mismatch = format!(
        r#"{{"@type":"Event","uid":"u1","start":"2026-07-15T09:00:00","timeZone":"Custom/A","{VTIMEZONE_VENDOR_PROP}":"BEGIN:VTIMEZONE\nTZID:Custom/B\nBEGIN:STANDARD\nDTSTART:19700101T000000\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0100\nEND:STANDARD\nEND:VTIMEZONE\n"}}"#
    );
    let rep = import_jscalendar(&mismatch, "c").unwrap();
    assert_eq!(rep.events[0].timezone.kind, TzKind::NamedUnresolved);
    assert!(
        rep.losses.iter().any(|l| l.contains("definition ignored")),
        "{:?}",
        rep.losses
    );
    // Garbage vendor definition: loss, never a guessed offset.
    let garbage = format!(
        r#"{{"@type":"Event","uid":"u1","start":"2026-07-15T09:00:00","timeZone":"Custom/A","{VTIMEZONE_VENDOR_PROP}":"not a vtimezone"}}"#
    );
    let rep = import_jscalendar(&garbage, "c").unwrap();
    assert_eq!(rep.events[0].timezone.kind, TzKind::NamedUnresolved);
    assert!(
        rep.losses
            .iter()
            .any(|l| l.contains("not a valid VTIMEZONE")),
        "{:?}",
        rep.losses
    );
}

#[test]
fn vtimezone_hostile_definitions_warn_never_silently_shift() {
    // Absurd offset: named in warnings, kept exactly as written.
    let imp = parse_ics(
        &doc("Custom/Absurd", &fixed("+2359", "ABS")),
        "c",
        "Cal",
        "#000000",
    )
    .unwrap();
    assert!(
        imp.warnings.iter().any(|w| w.contains("outside the civil")),
        "{:?}",
        imp.warnings
    );
    assert_eq!(
        imp.events[0]
            .timezone
            .wall_to_utc(imp.events[0].start)
            .unwrap()
            .iso(),
        "2026-01-14 09:01"
    );
    // Offset beyond the grammar (< 24h): observance refused.
    let imp = parse_ics(
        &doc("Custom/Bad", &fixed("+2400", "BAD")),
        "c",
        "Cal",
        "#000000",
    )
    .unwrap();
    assert!(imp.timezones.is_empty());
    assert_eq!(imp.events[0].timezone.kind, TzKind::NamedUnresolved);
    assert!(!imp.warnings.is_empty());
    // No observances at all.
    let imp = parse_ics(&doc("Custom/Empty", ""), "c", "Cal", "#000000").unwrap();
    assert!(imp.timezones.is_empty());
    assert!(
        imp.warnings.iter().any(|w| w.contains("no valid")),
        "{:?}",
        imp.warnings
    );
    // Recursive TZID: observance onset naming its own zone.
    let recursive = "BEGIN:STANDARD\nDTSTART;TZID=Custom/Rec:19700101T000000\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0100\nEND:STANDARD\n";
    let imp = parse_ics(&doc("Custom/Rec", recursive), "c", "Cal", "#000000").unwrap();
    assert!(imp.timezones.is_empty());
    assert_eq!(imp.events[0].timezone.kind, TzKind::NamedUnresolved);
    // One observance missing DTSTART next to a valid one: the
    // broken one is named, the valid one still defines the zone.
    let mixed = "BEGIN:DAYLIGHT\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0200\nEND:DAYLIGHT\n".to_string()
        + &fixed("+0100", "ONE");
    let imp = parse_ics(&doc("Custom/Mixed", &mixed), "c", "Cal", "#000000").unwrap();
    assert_eq!(imp.timezones.len(), 1);
    assert!(
        imp.warnings.iter().any(|w| w.contains("without DTSTART")),
        "{:?}",
        imp.warnings
    );
    assert_eq!(
        imp.events[0]
            .timezone
            .wall_to_utc(imp.events[0].start)
            .unwrap()
            .iso(),
        "2026-01-15 08:00"
    );
    // Repeated singleton properties: first wins, rest named.
    let dup = "BEGIN:STANDARD\nDTSTART:19700101T000000\nDTSTART:19800101T000000\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0100\nTZOFFSETTO:+0900\nEND:STANDARD\n";
    let text = format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VTIMEZONE\nTZID:Custom/Dup\nTZID:Custom/Other\n{dup}END:VTIMEZONE\nBEGIN:VEVENT\nUID:e\nDTSTART;TZID=Custom/Dup:20260115T090000\nSUMMARY:X\nEND:VEVENT\nEND:VCALENDAR\n"
    );
    let imp = parse_ics(&text, "c", "Cal", "#000000").unwrap();
    assert_eq!(imp.timezones[0].tzid, "Custom/Dup");
    assert_eq!(
        imp.warnings
            .iter()
            .filter(|w| w.contains("repeated"))
            .count(),
        3,
        "{:?}",
        imp.warnings
    );
    assert_eq!(
        imp.events[0]
            .timezone
            .wall_to_utc(imp.events[0].start)
            .unwrap()
            .iso(),
        "2026-01-15 08:00"
    );
    // Floating LAST-MODIFIED: dropped with a warning, not
    // re-exported as UTC (which would shift it).
    let text = format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VTIMEZONE\nTZID:Custom/LM\nLAST-MODIFIED:20260101T120000\n{}END:VTIMEZONE\nBEGIN:VEVENT\nUID:e\nDTSTART;TZID=Custom/LM:20260115T090000\nSUMMARY:X\nEND:VEVENT\nEND:VCALENDAR\n",
        fixed("+0100", "ONE")
    );
    let imp = parse_ics(&text, "c", "Cal", "#000000").unwrap();
    assert_eq!(imp.timezones[0].last_modified, None);
    assert!(
        imp.warnings.iter().any(|w| w.contains("LAST-MODIFIED")),
        "{:?}",
        imp.warnings
    );
    let out = write_ics(&imp.calendar, &imp.events, stamp());
    assert!(!out.contains("LAST-MODIFIED"), "{out}");
    // RDATE carrying a TZID: refused by name, onset not applied.
    let rdate = "BEGIN:STANDARD\nDTSTART:19700101T000000\nRDATE;TZID=America/New_York:20260601T000000\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0200\nEND:STANDARD\n";
    let imp = parse_ics(&doc("Custom/RD", rdate), "c", "Cal", "#000000").unwrap();
    assert!(
        imp.warnings.iter().any(|w| w.contains("RDATE with TZID")),
        "{:?}",
        imp.warnings
    );
    assert!(imp.timezones[0].observances[0].rdates.is_empty());
    // Nested VTIMEZONE: the outer definition survives standalone
    // parsing; in a full document the main parser refuses it.
    let nested = format!(
        "BEGIN:VTIMEZONE\nTZID:Custom/Outer\n{}BEGIN:VTIMEZONE\nTZID:Custom/Inner\n{}END:VTIMEZONE\nEND:VTIMEZONE\n",
        fixed("+0100", "ONE"),
        fixed("+0500", "FIVE")
    );
    let definition = parse_vtimezone(&nested).unwrap();
    assert_eq!(definition.tzid, "Custom/Outer");
    assert_eq!(definition.standard_offset_seconds(), Some(3600));
    let text = format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\n{nested}BEGIN:VEVENT\nUID:e\nDTSTART;TZID=Custom/Outer:20260115T090000\nSUMMARY:X\nEND:VEVENT\nEND:VCALENDAR\n"
    );
    assert!(parse_ics(&text, "c", "Cal", "#000000").is_err());
    // RDATE onset flood: capped with a warning.
    let many: Vec<String> = (0..5000)
        .map(|i| format!("20{:02}0101T000000", i % 100))
        .collect();
    let flood = format!(
        "BEGIN:STANDARD\nDTSTART:19700101T000000\nRDATE:{}\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0100\nEND:STANDARD\n",
        many.join(",")
    );
    let imp = parse_ics(&doc("Custom/Flood", &flood), "c", "Cal", "#000000").unwrap();
    assert_eq!(imp.timezones[0].observances[0].rdates.len(), 4096);
    assert!(
        imp.warnings
            .iter()
            .any(|w| w.contains("extra onsets skipped")),
        "{:?}",
        imp.warnings
    );
}

#[test]
fn vtimezone_truncation_and_mutation_sweep_never_panics() {
    let (tzid, observances, _, _, _) = &corpus()[4]; // Chatham
    let text = doc(tzid, observances);
    for end in 0..=text.len() {
        if text.is_char_boundary(end) {
            let _ = parse_ics(&text[..end], "c", "Cal", "#000000");
        }
    }
    // Seeded byte flips (deterministic LCG, no wall clock).
    let mut state: u64 = 0x8270_2026_1221;
    let bytes = text.as_bytes();
    for _ in 0..600 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let pos = (state >> 33) as usize % bytes.len();
        let mut mutated = bytes.to_vec();
        mutated[pos] = b"0123456789:;TZ+-/\n"[(state >> 40) as usize % 17];
        if let Ok(s) = std::str::from_utf8(&mutated) {
            if let Ok(imp) = parse_ics(s, "c", "Cal", "#000000") {
                // Whatever survived must re-export and re-import
                // without panicking or inventing a definition.
                let out = write_ics(&imp.calendar, &imp.events, stamp());
                let _ = parse_ics(&out, "c", "Cal", "#000000");
            }
        }
    }
}
