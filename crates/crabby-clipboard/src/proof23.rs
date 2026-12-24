//! Proof/depth round 23 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-22. Seeded first:
//! the tests below failed on proof22 code before the fixes.
//!
//! Gaps: more key/secret/seed prose labels (preshared,
//! activation, shared/jwt/session secret, wallet seed,
//! mnemonic/recovery-words lists, creds, keystore),
//! identifier numbers (gift-card/bank-account/tax-id/
//! insurance/student/employee/badge/keycard/client-id,
//! plain-alpha passport), single-group lock combinations,
//! verb forms (`use X as the password`, `password equals
//! / will be / remains …`, `X is password`), slash-glued
//! and header labels (`password/…`, `X-Api-Key …`,
//! `wifi: …`, network `key:`), bare whole-text label+value
//! and parenthesised prose, dotted/slashed password
//! spellings, `verification:` digit codes, and card/
//! calendar rendering that emitted invalid values
//! (email local specials, over-long DNS labels, `+0`
//! phones, empty URL userinfo, bad percent escapes,
//! over-long IPv6 groups, whitespace fields, date-only
//! datetimes carrying a time/UTC flag, zero-length
//! all-day events, mixed-shape durations, ordinal BYDAY
//! on non-monthly/yearly rules).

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
        "shared secret is huntertwo".into()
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

    // ---- key / secret / seed prose labels ----

    #[test]
    fn proof23_more_key_labels_is() {
        check(
            &[
                "preshared key is huntertwo".into(),
                "pre-shared key is huntertwo".into(),
                "activation key is huntertwo".into(),
                "registration key is huntertwo".into(),
                "cd key is huntertwo".into(),
                "bitlocker key is huntertwo".into(),
                "filevault key is huntertwo".into(),
            ],
            &[
                "preshared key is required".into(),
                "activation key is on the box".into(),
                "bitlocker key is stored in the vault".into(),
            ],
        );
    }

    #[test]
    fn proof23_more_secret_and_cookie_labels_is() {
        check(
            &[
                "shared secret is huntertwo".into(),
                "application secret is huntertwo".into(),
                "jwt secret is huntertwo".into(),
                "session secret is huntertwo".into(),
                "cookie secret is huntertwo".into(),
                "session cookie is huntertwo".into(),
                "auth cookie is huntertwo".into(),
            ],
            &[
                "shared secret is required".into(),
                "jwt secret is stored in the vault".into(),
                "session cookie is expired".into(),
            ],
        );
    }

    #[test]
    fn proof23_seed_creds_keystore_labels() {
        check(
            &[
                "private seed is huntertwo".into(),
                "secret seed is huntertwo".into(),
                "wallet seed is purple monkey dishwasher".into(),
                "mnemonic: purple monkey dishwasher table".into(),
                "recovery words: purple monkey dishwasher".into(),
                "creds are huntertwo".into(),
                "keystore is huntertwo".into(),
            ],
            &[
                "private seed is stored offline".into(),
                "mnemonic: required to restore".into(),
                "creds are required".into(),
                "keystore is stored in the vault".into(),
            ],
        );
    }

    #[test]
    fn proof23_identifier_numbers_is() {
        check(
            &[
                "gift card number is 12345678".into(),
                "bank account is 12345678".into(),
                "tax id is 12345678".into(),
                "insurance number is 12345678".into(),
                "health insurance number is 12345678".into(),
                "medical record number is 12345678".into(),
                "student id is 12345678".into(),
                "employee id is 12345678".into(),
                "badge number is 12345678".into(),
                "keycard number is 12345678".into(),
                "client id is huntertwo".into(),
                "passport number is huntertwo".into(),
            ],
            &[
                "gift card number is on the receipt".into(),
                "bank account is overdrawn".into(),
                "student id is required".into(),
                "client id is public".into(),
                "passport number is required".into(),
            ],
        );
    }

    #[test]
    fn proof23_single_group_combination() {
        check(
            &[
                "lock combination is 1234".into(),
                "the combination is 1234".into(),
                "combination is 4829".into(),
                "combination is 123".into(),
            ],
            &[
                "combination is 2026".into(),
                "lock combination is required".into(),
            ],
        );
    }

    // ---- verb / value-first forms ----

    #[test]
    fn proof23_verb_forms() {
        check(
            &[
                "use huntertwo as the password".into(),
                "use huntertwo as password".into(),
                "enter huntertwo as the password".into(),
                "huntertwo is password".into(),
                "password equals huntertwo".into(),
                "password will be huntertwo".into(),
                "password remains huntertwo".into(),
                "password stays huntertwo".into(),
                "password became huntertwo".into(),
            ],
            &[
                "use huntertwo as the example".into(),
                "enter your password to log in".into(),
                "password equals required".into(),
                "password will be required".into(),
                "password remains unchanged".into(),
                "password stays the same".into(),
            ],
        );
    }

    #[test]
    fn proof23_slash_header_and_wifi_labels() {
        check(
            &[
                "password/huntertwo".into(),
                "X-Api-Key huntertwo".into(),
                "x-auth-token huntertwo".into(),
                "network: home key: huntertwo".into(),
                "guest wifi: huntertwo".into(),
                "wifi: huntertwo".into(),
            ],
            &[
                "password/passphrase".into(),
                "password/required".into(),
                "X-Api-Key required".into(),
                "network: home key: required".into(),
                "guest wifi: available".into(),
                "wifi: connected".into(),
                "wifi: disabled".into(),
            ],
        );
    }

    #[test]
    fn proof23_bare_and_parenthesised() {
        check(
            &[
                "api key huntertwo".into(),
                "private key huntertwo".into(),
                "huntertwo password".into(),
                "(password is huntertwo)".into(),
                "[password is huntertwo]".into(),
            ],
            &[
                "api key rotation".into(),
                "private key rotation".into(),
                "example password".into(),
                "(password is required)".into(),
            ],
        );
    }

    #[test]
    fn proof23_dotted_password_spellings() {
        check(
            &[
                "p.a.s.s.w.o.r.d is huntertwo".into(),
                "pass_word is huntertwo".into(),
                "pass.word is huntertwo".into(),
                "pass/word is huntertwo".into(),
                "password\u{2011}is huntertwo".into(),
            ],
            &[
                "p.a.s.s.w.o.r.d is required".into(),
                "pass_word is required".into(),
            ],
        );
    }

    #[test]
    fn proof23_verification_and_hint() {
        check(
            &[
                "verification: 482913".into(),
                "password hint is huntertwo".into(),
            ],
            &[
                "verification: passed".into(),
                "password hint is required".into(),
                "password hint is on file".into(),
            ],
        );
    }

    #[test]
    fn proof23_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    // ---- anti-laundering propagation ----

    #[test]
    fn proof23_export_import_persist_withhold_shape() {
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
    fn proof23_bundle_template_redact_transform_refuse_shape() {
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
    fn proof23_agent_dlp_search_mask_shape() {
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
    fn proof23_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof23_history_add_flags_and_masks_shape() {
        let mut h = History::new(200);
        h.add(&shape(), Source::Manual, 1_000);
        assert!(h.entries[0].sensitive);
        assert!(!h.entries[0].preview().contains("huntertwo"));
        assert_eq!(h.sensitive_count(), 1);
    }

    // ---- card / calendar render false-ready ----

    fn card() -> crate::cards::VCard {
        crate::cards::VCard {
            version: "4.0".into(),
            full_name: "Ada Example".into(),
            ..Default::default()
        }
    }

    #[test]
    fn proof23_vcard_render_email_local_chars_and_label_len() {
        for email in [
            "ada()@example.com",
            "ada<>@example.com",
            "ada[]@example.com",
            "ada:;@example.com",
            "ada\\x@example.com",
            "ada\"x@example.com",
            &format!("ada@{}.com", "a".repeat(64)),
        ] {
            let mut c = card();
            c.emails = vec![email.to_string()];
            assert!(crate::cards::render_vcard(&c).is_err(), "{email}");
        }
        let mut c = card();
        c.emails = vec!["ada.lovelace+tag@example.com".into()];
        assert!(crate::cards::render_vcard(&c).is_ok());
        let mut c = card();
        c.emails = vec![format!("ada@{}.com", "a".repeat(63))];
        assert!(crate::cards::render_vcard(&c).is_ok());
    }

    #[test]
    fn proof23_vcard_render_phone_shape_and_tel_prefix() {
        for phone in [
            "+0123456789",
            "+ 12345",
            "123  4567",
            "123 -4567",
            "tel: 12345",
        ] {
            let mut c = card();
            c.phones = vec![phone.into()];
            assert!(crate::cards::render_vcard(&c).is_err(), "{phone}");
        }
        // A `tel:` prefix is the same number, not part of
        // it: render must not emit `TEL:tel:+44…`.
        for phone in ["tel:+442079460000", "TEL:+442079460000"] {
            let mut c = card();
            c.phones = vec![phone.into()];
            let out = crate::cards::render_vcard(&c).unwrap();
            assert!(out.contains("TEL:+442079460000"), "{out}");
            assert!(!out.to_ascii_lowercase().contains("tel:tel:"), "{out}");
        }
    }

    #[test]
    fn proof23_vcard_render_url_authority_and_percent() {
        for url in [
            "https://@example.com/",
            "https://example.com/%zz",
            "https://example.com/%2",
            "https://[12345::]/",
            "https://example.123/",
            &format!("https://{}.com/", "a".repeat(64)),
        ] {
            let mut c = card();
            c.urls = vec![url.to_string()];
            assert!(crate::cards::render_vcard(&c).is_err(), "{url}");
        }
        for url in [
            "https://example.com/ada%20lovelace",
            "https://[::1]/ada",
            "https://example.com:8443/ada",
        ] {
            let mut c = card();
            c.urls = vec![url.into()];
            assert!(crate::cards::render_vcard(&c).is_ok(), "{url}");
        }
    }

    #[test]
    fn proof23_vcard_render_whitespace_fields_trimmed_or_omitted() {
        let mut c = card();
        c.org = "   ".into();
        c.title = "  ".into();
        c.note = " ".into();
        c.emails = vec![" ada@example.com ".into()];
        c.phones = vec![" +442079460000 ".into()];
        let out = crate::cards::render_vcard(&c).unwrap();
        assert!(!out.contains("ORG:"), "{out}");
        assert!(!out.contains("TITLE:"), "{out}");
        assert!(!out.contains("NOTE:"), "{out}");
        assert!(out.contains("EMAIL:ada@example.com"), "{out}");
        assert!(out.contains("TEL:+442079460000"), "{out}");
    }

    fn dt(day: u32, hour: u32, utc: bool, date_only: bool) -> crate::cards::CardDateTime {
        crate::cards::CardDateTime {
            year: 2026,
            month: 12,
            day,
            hour,
            minute: 0,
            second: 0,
            utc,
            date_only,
        }
    }

    fn event() -> crate::cards::CalendarEvent {
        crate::cards::CalendarEvent {
            uid: "event-1@example.com".into(),
            summary: "Sync".into(),
            start: Some(dt(20, 15, true, false)),
            end: Some(dt(20, 16, true, false)),
            ..Default::default()
        }
    }

    #[test]
    fn proof23_icalendar_date_only_must_not_carry_time_or_utc() {
        // A date-only value silently dropped its time/UTC
        // flag on render; validate must refuse the shape.
        let mut e = event();
        e.start = Some(dt(20, 15, false, true));
        e.end = None;
        assert!(crate::cards::render_icalendar(&e).is_err());
        let mut e = event();
        e.start = Some(dt(20, 0, true, true));
        e.end = None;
        assert!(crate::cards::render_icalendar(&e).is_err());
        assert!(dt(20, 15, false, true).validate().is_err());
        assert!(dt(20, 0, false, true).validate().is_ok());
    }

    #[test]
    fn proof23_icalendar_all_day_equal_end_and_mixed_duration() {
        // All-day DTEND is exclusive: equal to DTSTART is
        // a zero-length event, refused on render and parse.
        let mut e = event();
        e.start = Some(dt(20, 0, false, true));
        e.end = Some(dt(20, 0, false, true));
        assert!(crate::cards::render_icalendar(&e).is_err());
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART;VALUE=DATE:20261220\r\nDTEND;VALUE=DATE:20261220\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(crate::cards::parse_icalendar(ics).is_err());
        // A mixed date-only/date-time pair has no duration.
        let mut e = event();
        e.start = Some(dt(20, 0, false, true));
        e.end = Some(dt(21, 0, false, false));
        assert_eq!(e.duration_secs(), None);
        // Same-shape all-day still renders with a duration.
        let mut e = event();
        e.start = Some(dt(20, 0, false, true));
        e.end = Some(dt(21, 0, false, true));
        assert!(crate::cards::render_icalendar(&e).is_ok());
        assert_eq!(e.duration_secs(), Some(86_400));
    }

    #[test]
    fn proof23_rrule_ordinal_byday_freq() {
        // Ordinal BYDAY (`1MO`) is only meaningful for
        // MONTHLY/YEARLY rules (RFC 5545).
        for (freq, by_day) in [
            ("DAILY", "1MO"),
            ("WEEKLY", "-1FR"),
            ("HOURLY", "2TU"),
            ("MINUTELY", "1MO"),
        ] {
            assert!(
                crate::cards::parse_rrule(&format!("FREQ={freq};BYDAY={by_day}")).is_err(),
                "{freq} {by_day}"
            );
            let mut e = event();
            e.recurrence = Some(crate::cards::Recurrence {
                freq: freq.into(),
                interval: 1,
                count: None,
                until: None,
                by_day: vec![by_day.into()],
            });
            assert!(crate::cards::render_icalendar(&e).is_err(), "{freq}");
        }
        for (freq, by_day) in [("MONTHLY", "1MO"), ("YEARLY", "20SU"), ("DAILY", "MO")] {
            assert!(
                crate::cards::parse_rrule(&format!("FREQ={freq};BYDAY={by_day}")).is_ok(),
                "{freq} {by_day}"
            );
        }
    }

    #[test]
    fn proof23_icalendar_whitespace_fields_trimmed_or_omitted() {
        let mut e = event();
        e.uid = " event-1@example.com ".into();
        e.summary = "   ".into();
        e.location = "  ".into();
        e.status = " confirmed ".into();
        let out = crate::cards::render_icalendar(&e).unwrap();
        assert!(out.contains("UID:event-1@example.com"), "{out}");
        assert!(!out.contains("SUMMARY:"), "{out}");
        assert!(!out.contains("LOCATION:"), "{out}");
        assert!(out.contains("STATUS:CONFIRMED"), "{out}");
    }
}
