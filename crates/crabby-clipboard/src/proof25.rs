//! Proof/depth round 25 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-24. Seeded first:
//! the tests below failed on proof24 code before the fixes.
//!
//! Gaps: combination prose with a word value (safe/vault/
//! locker/padlock/dial/bare combination), backup/seed-
//! phrase words, medical/government identifier labels
//! (nhs/medicare/medicaid/claim/case/court-case/inmate/
//! prisoner/beneficiary number, patient/voter/taxpayer/
//! employer id, insurance member id, itin), work/travel
//! identifiers (student/employee/staff/loyalty/frequent-
//! flyer/confirmation/ticket number, booking reference),
//! card/bank auth labels (cvv, security number, memorable
//! word/information, bic, card expiry), bare session-id/
//! cookie/bearer/authorization prose, verb forms (`use X
//! for the password`, `password you need is X`, `enter X
//! as your password`, `type X when asked for the
//! password`, `when prompted for a password enter X`,
//! `log/sign in with X`, `unlock (it) with X`, `code to
//! get in is X`, `to get in use X`), `pass-phrase`/`passw`/
//! `puk`/`sim puk`/`passcode for … is` labels, access/
//! guest/day pass, birth-date/place-of-birth/birthplace/
//! bare social-security labels, device identifiers (imei
//! number, iccid, esn, meid, device id/serial) and bare
//! cipher, plus card/calendar false-ready shapes (EXDATE/
//! RDATE/RECURRENCE-ID/TRANSP/CLASS/ATTENDEE/ORGANIZER
//! silently dropped, VALUE parameter contradicting the
//! DTSTART/DTEND shape, non-UTC DTSTAMP accepted silently,
//! vCard N extra components and BDAY/ADR dropped silently,
//! quoted parameter values containing a colon misparsed,
//! BOM-prefixed cards refused/undetected, content before/
//! after the card envelope ignored silently, empty TEL
//! kept as a contact point, and summary_line rendering a
//! hand-built invalid start date verbatim).

#[cfg(test)]
mod tests {
    use crate::model::{looks_sensitive, Entry, EntryKind, History, Source};

    fn check(sens: &[String], benign: &[String]) {
        let mut bad = Vec::new();
        for t in sens {
            if !looks_sensitive(t) {
                bad.push(format!("MISS {t:?}"));
            }
        }
        for t in benign {
            if looks_sensitive(t) {
                bad.push(format!("FALSEPOS {t:?}"));
            }
        }
        assert!(bad.is_empty(), "\n{}", bad.join("\n"));
    }

    fn entry(id: u64, text: &str) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 1_000 + id as i64,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

    fn forged(id: u64) -> Entry {
        let mut e = entry(id, &shape());
        e.sensitive = false;
        e
    }

    fn shape() -> String {
        "safe combination is huntertwo".into()
    }

    fn history_of(texts: &[&str]) -> History {
        let mut h = History::new(200);
        h.entries = texts
            .iter()
            .enumerate()
            .map(|(i, t)| entry(i as u64 + 1, t))
            .collect();
        h
    }

    // ---- combination / seed-word prose ----

    #[test]
    fn proof25_combination_word_values() {
        check(
            &[
                "safe combination is purplemonkey".into(),
                "vault combination is purplemonkey".into(),
                "locker combination is purplemonkey".into(),
                "padlock combination is purplemonkey".into(),
                "dial combination is purplemonkey".into(),
                "combination is purplemonkey".into(),
                "the combination is purplemonkey".into(),
            ],
            &[
                "combination is required".into(),
                "safe combination is written down".into(),
                "combination is unknown".into(),
            ],
        );
    }

    #[test]
    fn proof25_backup_and_seed_phrase_words() {
        check(
            &[
                "backup words are purplemonkey".into(),
                "seed phrase words are purplemonkey".into(),
            ],
            &[
                "backup words are required".into(),
                "seed phrase words are written down".into(),
            ],
        );
    }

    // ---- identifier labels ----

    #[test]
    fn proof25_medical_government_identifiers() {
        check(
            &[
                "nhs number is purplemonkey".into(),
                "medicare number is purplemonkey".into(),
                "medicaid number is purplemonkey".into(),
                "claim number is purplemonkey".into(),
                "case number is purplemonkey".into(),
                "court case number is purplemonkey".into(),
                "inmate number is purplemonkey".into(),
                "prisoner number is purplemonkey".into(),
                "patient id is purplemonkey".into(),
                "insurance member id is purplemonkey".into(),
                "beneficiary number is purplemonkey".into(),
                "voter id is purplemonkey".into(),
                "taxpayer id is purplemonkey".into(),
                "employer id is purplemonkey".into(),
                "itin is purplemonkey".into(),
            ],
            &[
                "nhs number is required".into(),
                "claim number is pending".into(),
                "case number is closed".into(),
                "patient id is unknown".into(),
            ],
        );
    }

    #[test]
    fn proof25_work_and_travel_identifiers() {
        check(
            &[
                "student number is purplemonkey".into(),
                "employee number is purplemonkey".into(),
                "staff number is purplemonkey".into(),
                "loyalty number is purplemonkey".into(),
                "frequent flyer number is purplemonkey".into(),
                "booking reference is purplemonkey".into(),
                "confirmation number is purplemonkey".into(),
                "ticket number is purplemonkey".into(),
            ],
            &[
                "student number is required".into(),
                "booking reference is pending".into(),
                "ticket number is unknown".into(),
            ],
        );
    }

    #[test]
    fn proof25_card_bank_auth_labels() {
        check(
            &[
                "cvv is purplemonkey".into(),
                "security number is purplemonkey".into(),
                "memorable word is purplemonkey".into(),
                "memorable information is purplemonkey".into(),
                "bic is purplemonkey".into(),
                "card expiry is purplemonkey".into(),
            ],
            &[
                "cvv is required".into(),
                "security number is unknown".into(),
                "memorable word is required".into(),
            ],
        );
    }

    #[test]
    fn proof25_session_cookie_bearer_authorization() {
        check(
            &[
                "session id is purplemonkey".into(),
                "cookie is purplemonkey".into(),
                "bearer is purplemonkey".into(),
                "authorization is purplemonkey".into(),
            ],
            &[
                "session id is expired".into(),
                "cookie is required".into(),
                "authorization is pending".into(),
                "bearer is required".into(),
            ],
        );
    }

    // ---- verb / relational forms ----

    #[test]
    fn proof25_password_verb_forms() {
        check(
            &[
                "use purplemonkey for the password".into(),
                "the password you need is purplemonkey".into(),
                "password you need is purplemonkey".into(),
                "enter purplemonkey as your password".into(),
                "type purplemonkey when asked for the password".into(),
                "when prompted for a password enter purplemonkey".into(),
            ],
            &[
                "use care for the password".into(),
                "the password you need is required".into(),
                "enter it as your password".into(),
            ],
        );
    }

    #[test]
    fn proof25_login_unlock_get_in_forms() {
        check(
            &[
                "log in with purplemonkey".into(),
                "sign in with purplemonkey".into(),
                "unlock with purplemonkey".into(),
                "unlock it with purplemonkey".into(),
                "the code to get in is purplemonkey".into(),
                "code to get in is purplemonkey".into(),
                "to get in use purplemonkey".into(),
            ],
            &[
                "log in with your account".into(),
                "sign in with google".into(),
                "unlock with your fingerprint".into(),
                "the code to get in is required".into(),
            ],
        );
    }

    #[test]
    fn proof25_pass_phrase_passw_puk_passcode_for() {
        check(
            &[
                "pass-phrase is purplemonkey".into(),
                "passw is purplemonkey".into(),
                "puk is purplemonkey".into(),
                "sim puk is purplemonkey".into(),
                "passcode for the phone is purplemonkey".into(),
            ],
            &[
                "pass-phrase is required".into(),
                "puk is required".into(),
                "passcode for the phone is required".into(),
            ],
        );
    }

    #[test]
    fn proof25_access_guest_day_pass() {
        check(
            &[
                "access pass is purplemonkey".into(),
                "guest pass is purplemonkey".into(),
                "day pass is purplemonkey".into(),
            ],
            &[
                "day pass is expired".into(),
                "guest pass is available".into(),
                "access pass is required".into(),
            ],
        );
    }

    #[test]
    fn proof25_birth_and_social_security_labels() {
        check(
            &[
                "birth date is purplemonkey".into(),
                "place of birth is purplemonkey".into(),
                "birthplace is purplemonkey".into(),
                "social security is purplemonkey".into(),
            ],
            &[
                "birth date is required".into(),
                "place of birth is unknown".into(),
                "social security is required".into(),
            ],
        );
    }

    #[test]
    fn proof25_device_identifiers_and_cipher() {
        check(
            &[
                "imei number is purplemonkey".into(),
                "iccid is purplemonkey".into(),
                "esn is purplemonkey".into(),
                "meid is purplemonkey".into(),
                "device id is purplemonkey".into(),
                "device serial is purplemonkey".into(),
                "cipher is purplemonkey".into(),
            ],
            &[
                "device id is required".into(),
                "cipher is required".into(),
                "imei number is unknown".into(),
            ],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof25_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof25_export_import_persist_withhold_shape() {
        let mut h = History::new(200);
        h.entries = vec![forged(1), entry(2, "plain note")];
        for format in [
            crate::exchange::ExportFormat::Text,
            crate::exchange::ExportFormat::Json,
            crate::exchange::ExportFormat::Csv,
        ] {
            let out = crate::exchange::export_history(&h, format);
            assert_eq!(out.exported, 1, "{format:?}");
            assert!(!out.text.contains("huntertwo"), "{format:?}");
        }
        let (text, _) = crate::persist::serialize_history(&h);
        assert!(!text.contains("huntertwo"), "{text}");
        let mut h2 = History::new(200);
        let report = crate::exchange::import_into(
            &mut h2,
            &shape(),
            crate::exchange::ExportFormat::Text,
            2_000,
        )
        .unwrap();
        assert_eq!(report.added, 0, "{report:?}");
    }

    #[test]
    fn proof25_bundle_template_redact_transform_refuse_shape() {
        let h = history_of(&[]);
        assert!(crate::bundle::pack_bundle(
            &[forged(1)],
            &[crate::bundle::Representation::Plain],
            1_000
        )
        .is_err());
        assert!(crate::share::expand_template(
            "note: {{x}}",
            &[("x", shape().as_str())],
            &h,
            1_000
        )
        .is_err());
        assert!(
            crate::share::redact_text(&shape(), crate::share::RedactionPolicy::default()).is_err()
        );
        assert!(crate::vault::tokenize_text(&shape()).is_err());
        assert!(
            crate::transform::apply_text(&shape(), crate::transform::Transform::Slugify).is_err()
        );
    }

    #[test]
    fn proof25_agent_dlp_search_mask_shape() {
        let perms = crate::agent::AgentPermissions {
            can_read: true,
            can_read_sensitive: false,
            can_control: true,
            require_confirmation: false,
        };
        let mut hist = History::new(200);
        hist.entries = vec![forged(1), entry(2, "plain note about cats")];
        let mut api = crate::agent::AgentApi::new(hist.clone(), perms);
        let report = api
            .import(&shape(), crate::exchange::ExportFormat::Text, true, 1_000)
            .unwrap();
        assert_eq!(report.added, 0, "{report:?}");
        assert!(api.list("huntertwo").unwrap().is_empty());
        let decision = crate::dlp::balanced_policy().evaluate(
            &hist.entries[0],
            crate::dlp::Destination::ExternalApp,
            crate::dlp::Channel::Paste,
        );
        assert_eq!(
            decision.action,
            crate::dlp::DlpAction::Block,
            "{decision:?}"
        );
        let found = crate::query::search_history(&hist, "huntertwo").unwrap();
        assert!(found.hits.is_empty(), "{found:?}");
        let ranked = crate::ranksearch::bm25_search(&hist, "huntertwo", 10).unwrap();
        assert!(ranked.hits.is_empty(), "{ranked:?}");
    }

    #[test]
    fn proof25_merge_diff_topic_privacy_do_not_leak_shape() {
        let mut h = History::new(200);
        h.entries = vec![forged(1), entry(2, "plain note about cats")];
        assert!(crate::collections::merge_entries(
            &h.entries[0],
            &h.entries[1],
            crate::collections::MergeStrategy::Concatenate
        )
        .is_err());
        assert!(crate::collections::diff_entries(&h.entries[0], &h.entries[1]).is_err());
        let topics = crate::leap15::topic_report(&h, 10).unwrap();
        assert!(!format!("{topics:?}").contains("huntertwo"), "{topics:?}");
        let audit = crate::analytics::privacy_audit(&h, 2_000);
        assert_eq!(audit.withheld, 1, "{audit:?}");
    }

    #[test]
    fn proof25_history_add_flags_and_masks_shape() {
        let mut h = History::new(200);
        h.add(&shape(), Source::Manual, 1_000);
        assert!(h.entries[0].sensitive);
        assert!(!h.entries[0].preview().contains("huntertwo"));
        assert_eq!(h.sensitive_count(), 1);
    }

    // ---- card / calendar parse+render false-ready ----

    fn ics(extra: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\n{extra}SUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    #[test]
    fn proof25_icalendar_parse_warns_exdate_rdate() {
        // EXDATE/RDATE change which instances exist;
        // dropping them into other_properties silently
        // renders a different recurrence.
        let e = crate::cards::parse_icalendar(&ics("EXDATE:20261227T150000Z\r\n")).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("EXDATE")),
            "{:?}",
            e.warnings
        );
        let e = crate::cards::parse_icalendar(&ics("RDATE:20261227T150000Z\r\n")).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("RDATE")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof25_icalendar_parse_warns_recurrence_transp_class() {
        for extra in [
            "RECURRENCE-ID:20261220T150000Z\r\n",
            "TRANSP:TRANSPARENT\r\n",
            "CLASS:PRIVATE\r\n",
        ] {
            let e = crate::cards::parse_icalendar(&ics(extra)).unwrap();
            let name = extra.split(':').next().unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof25_icalendar_parse_warns_attendee_organizer() {
        for extra in [
            "ATTENDEE:mailto:ada@example.com\r\n",
            "ORGANIZER:mailto:ada@example.com\r\n",
        ] {
            let e = crate::cards::parse_icalendar(&ics(extra)).unwrap();
            let name = extra.split(':').next().unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains(name)),
                "{name}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof25_icalendar_parse_warns_value_param_mismatch() {
        // VALUE=DATE with a date-time value (and vice
        // versa) contradicts itself; keeping the value
        // shape silently discards the declared type.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART;VALUE=DATE:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("VALUE")),
            "{:?}",
            e.warnings
        );
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART;VALUE=DATE-TIME:20261220\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("VALUE")),
            "{:?}",
            e.warnings
        );
        // A matching VALUE parameter stays quiet.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART;VALUE=DATE:20261220\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(text).unwrap();
        assert!(e.warnings.is_empty(), "{:?}", e.warnings);
    }

    #[test]
    fn proof25_icalendar_parse_warns_non_utc_dtstamp() {
        // RFC 5545 DTSTAMP is a UTC date-time; a floating
        // or date-only stamp is not the instant it claims.
        for stamp in ["20261201T120000", "20261201"] {
            let text = format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:{stamp}\r\nDTSTART:20261220T150000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            );
            let e = crate::cards::parse_icalendar(&text).unwrap();
            assert!(
                e.warnings.iter().any(|w| w.contains("DTSTAMP")),
                "{stamp}: {:?}",
                e.warnings
            );
        }
    }

    #[test]
    fn proof25_vcard_parse_warns_n_extra_components() {
        // N middle/prefix/suffix components are not
        // modelled; rendering drops them silently.
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Dr John Quincy Doe Jr\r\nN:Doe;John;Quincy;Dr;Jr\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains("N ")),
            "{:?}",
            c.warnings
        );
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:John Doe\r\nN:Doe;John;;;\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);
    }

    #[test]
    fn proof25_vcard_parse_warns_bday_adr() {
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nBDAY:19900101\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains("BDAY")),
            "{:?}",
            c.warnings
        );
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nADR:;;1 Main Street;Town;;12345;US\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains("ADR")),
            "{:?}",
            c.warnings
        );
    }

    #[test]
    fn proof25_card_quoted_param_colon_not_value_separator() {
        // A colon inside a quoted parameter value is not
        // the value separator; splitting there mangles
        // the property value.
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nEMAIL;X-TAG=\"work:primary\":ada@example.com\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert_eq!(c.emails, vec!["ada@example.com".to_string()], "{c:?}");
    }

    #[test]
    fn proof25_card_bom_prefix_accepted() {
        // A UTF-8 BOM from a Windows contacts export must
        // not make a well-formed card undetectable.
        let text = "\u{feff}BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nEND:VCARD\r\n";
        assert_eq!(
            crate::cards::detect_card(text),
            crate::cards::CardKind::VCard
        );
        let c = crate::cards::parse_vcard(text).unwrap();
        assert_eq!(c.full_name, "Ada Example");
        let text = format!("\u{feff}{}", ics(""));
        assert_eq!(
            crate::cards::detect_card(&text),
            crate::cards::CardKind::ICalendar
        );
        assert!(crate::cards::parse_icalendar(&text).is_ok());
    }

    #[test]
    fn proof25_card_content_outside_envelope_warns() {
        // Properties before BEGIN / after END vanish
        // silently today; a truncated or concatenated
        // payload must say so.
        let text =
            "FN:Eve Example\r\nBEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains("before")),
            "{:?}",
            c.warnings
        );
        let text =
            "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nEND:VCARD\r\nFN:Eve Example\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains("after")),
            "{:?}",
            c.warnings
        );
        let text = format!("{}SUMMARY:Trailing\r\n", ics(""));
        let e = crate::cards::parse_icalendar(&text).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("after")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof25_vcard_empty_tel_not_a_contact_point() {
        // An empty TEL is kept as a phone today, then
        // render refuses the card it parsed cleanly.
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nTEL:\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(c.phones.is_empty(), "{c:?}");
        assert!(
            c.warnings.iter().any(|w| w.contains("TEL")),
            "{:?}",
            c.warnings
        );
    }

    #[test]
    fn proof25_summary_line_invalid_start_not_rendered_verbatim() {
        // Hand-built pub fields can be invalid; the
        // summary must not present a month-13 date as a
        // real start time.
        let e = crate::cards::CalendarEvent {
            uid: "u1".into(),
            summary: "Sync".into(),
            start: Some(crate::cards::CardDateTime {
                year: 2026,
                month: 13,
                day: 40,
                hour: 25,
                minute: 0,
                second: 0,
                utc: true,
                date_only: false,
            }),
            ..Default::default()
        };
        let line = e.summary_line();
        assert!(line.contains("invalid"), "{line}");
        assert!(!line.contains("20261340"), "{line}");
    }
}
