//! Proof/depth round 22 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-21. Seeded first:
//! the tests below failed on proof21 code before the fixes.
//!
//! Gaps: phrase/private-key/backup-code prose labels,
//! snake_case labels with a copula, contraction and
//! change/set-to verb forms, value-first prose
//! (`huntertwo is the password`), multiword passphrase
//! values, spelled-digit codes, leetspeak labels, more
//! non-English copula prose, unspaced card numbers and
//! account-like identifier numbers, share/download URL
//! bearer segments and `key=` auth parameters, em-dash /
//! pipe / semicolon / question separators, a bare PEM
//! private-key header, and card/calendar rendering that
//! emitted invalid events/cards (no UID/DTSTART, mixed
//! date shapes, UNTIL before DTSTART, double-dot email
//! locals, unbalanced phone parentheses, out-of-range
//! IPv4-looking hosts, unknown vCard version).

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

    /// The new prose shape, with a forged `sensitive=false`
    /// flag: no surface may trust the flag over the text.
    fn forged(id: u64) -> Entry {
        let mut e = entry(id, &shape());
        e.sensitive = false;
        e
    }

    fn shape() -> String {
        format!("seed phrase is {}", "huntertwo")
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

    // ---- phrase / key / code prose labels ----

    #[test]
    fn proof22_phrase_labels_is() {
        check(
            &[
                "seed phrase is huntertwo".into(),
                "mnemonic phrase is huntertwo".into(),
                "recovery phrase is huntertwo".into(),
                "secret phrase is huntertwo".into(),
                "pass phrase is huntertwo".into(),
                "seed words are huntertwo".into(),
            ],
            &[
                "seed phrase is written down offline".into(),
                "mnemonic phrase is required to restore".into(),
                "recovery phrase is on the card".into(),
            ],
        );
    }

    #[test]
    fn proof22_private_and_ssh_key_is() {
        check(
            &[
                "private key is huntertwo".into(),
                "ssh key is huntertwo".into(),
                "pgp key is huntertwo".into(),
                "gpg key is huntertwo".into(),
                "signing key is huntertwo".into(),
            ],
            &[
                "private key is stored in the vault".into(),
                "ssh key is on the laptop".into(),
                "public key is huntertwo".into(),
            ],
        );
    }

    #[test]
    fn proof22_backup_confirmation_two_factor_codes() {
        check(
            &[
                "backup code is huntertwo".into(),
                "confirmation code is 482913".into(),
                "two-factor code is 482913".into(),
                "two factor code is 482913".into(),
                "recovery code is huntertwo".into(),
                "emergency code is huntertwo".into(),
            ],
            &[
                "backup code is printed on the sheet".into(),
                "confirmation code is sent by email".into(),
                "recovery code is required to continue".into(),
            ],
        );
    }

    #[test]
    fn proof22_pwd_passwd_is() {
        check(
            &[
                "pwd is huntertwo".into(),
                "passwd is huntertwo".into(),
                "passcode is huntertwo".into(),
            ],
            &[
                "pwd is the current directory".into(),
                "passwd is a system file".into(),
            ],
        );
    }

    #[test]
    fn proof22_lock_safe_vault_codes() {
        check(
            &[
                "lock code is huntertwo".into(),
                "padlock code is huntertwo".into(),
                "safe code is 12-34-56".into(),
                "vault code is 12-34-56".into(),
                "bike lock combination is 1234".into(),
                "suitcase combination is 123".into(),
                "luggage code is 123".into(),
            ],
            &[
                "lock code is required at reception".into(),
                "safe code is on the card".into(),
                "luggage code is printed on the tag".into(),
            ],
        );
    }

    #[test]
    fn proof22_snake_case_label_is() {
        check(
            &[
                "api_key is huntertwo".into(),
                "client_secret is huntertwo".into(),
                "access_token is huntertwo".into(),
                "auth_token is huntertwo".into(),
                "session_id is huntertwo".into(),
            ],
            &[
                "api_key is required for access".into(),
                "session_id is expired".into(),
                "access_token is on the dashboard".into(),
            ],
        );
    }

    // ---- contraction / verb / value-first forms ----

    #[test]
    fn proof22_contraction_and_question_forms() {
        check(
            &[
                "password's huntertwo".into(),
                "my password's huntertwo".into(),
                "the password? huntertwo".into(),
                "password? huntertwo".into(),
                "wifi password? huntertwo".into(),
            ],
            &[
                "password's expiry is tomorrow".into(),
                "password's strength is weak".into(),
                "forgot password? reset it here".into(),
                "password? required".into(),
            ],
        );
    }

    #[test]
    fn proof22_change_set_password_to() {
        check(
            &[
                "change password to huntertwo".into(),
                "reset password to huntertwo".into(),
                "set password to huntertwo".into(),
                "password changed to huntertwo".into(),
                "password reset to huntertwo".into(),
                "new wifi password is huntertwo".into(),
            ],
            &[
                "change password to continue to settings".into(),
                "reset password to continue".into(),
                "password changed to a stronger one".into(),
            ],
        );
    }

    #[test]
    fn proof22_value_first_and_login_details() {
        check(
            &[
                "huntertwo is the password".into(),
                "huntertwo is my password".into(),
                "purplemonkey is the wifi password".into(),
                "login details are huntertwo".into(),
                "sign-in details are huntertwo".into(),
            ],
            &[
                "security is the password to success".into(),
                "login details are required".into(),
                "login details are on the card".into(),
            ],
        );
    }

    #[test]
    fn proof22_multiword_passphrase_value() {
        check(
            &[
                "password is hunter two".into(),
                "wifi password is hunter two three".into(),
                "passphrase is purple monkey dishwasher".into(),
                "api key is hunter two".into(),
                "seed phrase is purple monkey".into(),
            ],
            &[
                "password is on the router sticker".into(),
                "password is required for all accounts".into(),
                "password is very strong".into(),
                "api key is on the dashboard".into(),
            ],
        );
    }

    #[test]
    fn proof22_spelled_digit_codes() {
        check(
            &[
                "code is four eight two nine".into(),
                "pin is four eight two nine".into(),
                "otp is four eight two nine one three".into(),
                "verification code is four eight two nine".into(),
                "door code is four eight two nine".into(),
            ],
            &[
                "code is four letters long".into(),
                "pin is four digits".into(),
                "code is written in words".into(),
            ],
        );
    }

    #[test]
    fn proof22_leetspeak_labels() {
        check(
            &[
                "p4ssw0rd is huntertwo".into(),
                "p@ssword is huntertwo".into(),
                "passw0rd is huntertwo".into(),
                "s3cret is huntertwo".into(),
                "t0ken is huntertwo".into(),
            ],
            &["p4ssw0rd is a weak password".into()],
        );
    }

    #[test]
    fn proof22_more_non_english_copula() {
        check(
            &[
                "heslo je huntertwo".into(),
                "parola este huntertwo".into(),
                "salasana on huntertwo".into(),
                "haslo to huntertwo".into(),
                "lozinka je huntertwo".into(),
                "kata sandi adalah huntertwo".into(),
            ],
            &[
                "heslo je slabe".into(),
                "parola este slaba".into(),
                "salasana on lyhyt".into(),
                "lozinka je slaba".into(),
            ],
        );
    }

    #[test]
    fn proof22_card_and_identifier_numbers_is() {
        check(
            &[
                // Test card number built from parts so no
                // credential-shaped literal is committed.
                format!("credit card number is {}", "4242".repeat(4)),
                format!("card number is {}", "4242".repeat(4)),
                "driver license is ABC123456".into(),
                "license number is ABC123456".into(),
                "licence number is ABC123456".into(),
                "member number is 12345678".into(),
                "customer number is 12345678".into(),
                "policy number is 12345678".into(),
            ],
            &[
                "credit card number is on the card".into(),
                "member number is on the letter".into(),
                "license number is printed on the card".into(),
            ],
        );
    }

    #[test]
    fn proof22_url_share_download_and_key_param() {
        check(
            &[
                "https://example.com/share/huntertwohuntertwo".into(),
                "https://example.com/download/huntertwohuntertwo".into(),
                "https://example.com/reset?key=huntertwo".into(),
                "open https://example.com/reset?key=huntertwo please".into(),
            ],
            &[
                "https://example.com/share/friends".into(),
                "https://example.com/download/manual".into(),
                "https://example.com/search?key=homepage".into(),
            ],
        );
    }

    #[test]
    fn proof22_separator_variants() {
        check(
            &[
                "password \u{2014} huntertwo".into(),
                "password\u{2026} huntertwo".into(),
                "password|huntertwo".into(),
                "password;huntertwo".into(),
                "api key \u{2014} huntertwo".into(),
            ],
            &[
                "password \u{2014} required".into(),
                "password|required".into(),
            ],
        );
    }

    #[test]
    fn proof22_bare_private_key_header() {
        check(
            &[
                "BEGIN PRIVATE KEY huntertwo".into(),
                "BEGIN RSA PRIVATE KEY".into(),
                "BEGIN OPENSSH PRIVATE KEY".into(),
                "-----BEGIN EC PRIVATE KEY-----".into(),
            ],
            &[
                "begin private key rotation at noon".into(),
                "BEGIN PUBLIC KEY".into(),
            ],
        );
    }

    #[test]
    fn proof22_encoded_prose_shape() {
        let plain = shape();
        let encoded = crate::transform::base64_encode(plain.as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    // ---- anti-laundering propagation ----

    #[test]
    fn proof22_export_import_persist_withhold_shape() {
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
    fn proof22_bundle_template_redact_transform_refuse_shape() {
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
    fn proof22_agent_dlp_search_mask_shape() {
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
    fn proof22_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof22_history_add_flags_and_masks_shape() {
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
    fn proof22_vcard_render_email_local_and_version() {
        for email in [
            "ada..x@example.com",
            "ada...x@example.com",
            // Local part over the 64-octet limit.
            &format!("{}@example.com", "a".repeat(65)),
        ] {
            let mut c = card();
            c.emails = vec![email.to_string()];
            assert!(crate::cards::render_vcard(&c).is_err(), "{email}");
        }
        let mut c = card();
        c.emails = vec!["ada.lovelace+tag@example.com".into()];
        assert!(crate::cards::render_vcard(&c).is_ok());
        // An unknown version must not silently render as
        // 4.0; recognised 3.0/4.0 (and unset) still render.
        let mut c = card();
        c.version = "9.9".into();
        assert!(crate::cards::render_vcard(&c).is_err());
        for version in ["3.0", "4.0", ""] {
            let mut c = card();
            c.version = version.into();
            assert!(crate::cards::render_vcard(&c).is_ok(), "{version}");
        }
    }

    #[test]
    fn proof22_vcard_render_phone_parens_and_tel_case() {
        for phone in ["(12345", "12345)", ".....12345", "12345.....", "((12345))"] {
            let mut c = card();
            c.phones = vec![phone.into()];
            assert!(crate::cards::render_vcard(&c).is_err(), "{phone}");
        }
        for phone in [
            "+44 (20) 7946 0000",
            "tel:+442079460000",
            "TEL:+442079460000",
        ] {
            let mut c = card();
            c.phones = vec![phone.into()];
            assert!(crate::cards::render_vcard(&c).is_ok(), "{phone}");
        }
    }

    #[test]
    fn proof22_vcard_render_ipv4_looking_host() {
        for url in [
            "https://256.1.1.1/",
            "https://999.1.1.1/x",
            "https://1.2.3.256/",
            "https://01.2.3.4/",
        ] {
            let mut c = card();
            c.urls = vec![url.into()];
            assert!(crate::cards::render_vcard(&c).is_err(), "{url}");
        }
        for url in ["https://192.168.1.1/", "https://example.com/ada"] {
            let mut c = card();
            c.urls = vec![url.into()];
            assert!(crate::cards::render_vcard(&c).is_ok(), "{url}");
        }
    }

    fn dt(hour: u32) -> crate::cards::CardDateTime {
        crate::cards::CardDateTime {
            year: 2026,
            month: 12,
            day: 20,
            hour,
            minute: 0,
            second: 0,
            utc: true,
            date_only: false,
        }
    }

    fn event() -> crate::cards::CalendarEvent {
        crate::cards::CalendarEvent {
            uid: "event-1@example.com".into(),
            summary: "Sync".into(),
            start: Some(dt(15)),
            end: Some(dt(16)),
            ..Default::default()
        }
    }

    #[test]
    fn proof22_icalendar_render_requires_uid_and_start() {
        let mut e = event();
        e.uid = String::new();
        assert!(crate::cards::render_icalendar(&e).is_err());
        let mut e = event();
        e.uid = "   ".into();
        assert!(crate::cards::render_icalendar(&e).is_err());
        let mut e = event();
        e.start = None;
        assert!(crate::cards::render_icalendar(&e).is_err());
        assert!(crate::cards::render_icalendar(&event()).is_ok());
    }

    #[test]
    fn proof22_icalendar_mixed_shapes_refused() {
        // Date-only DTEND with a date-time DTSTART, and a
        // floating DTEND with a UTC DTSTART: render must
        // not emit, parse must not accept.
        let mut e = event();
        let mut end = dt(0);
        end.day = 21;
        end.date_only = true;
        end.utc = false;
        e.end = Some(end);
        assert!(crate::cards::render_icalendar(&e).is_err());
        let mut e = event();
        let mut end = dt(16);
        end.utc = false;
        e.end = Some(end);
        assert!(crate::cards::render_icalendar(&e).is_err());
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nDTEND;VALUE=DATE:20261221\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(crate::cards::parse_icalendar(ics).is_err());
        // Same-shape all-day event still renders.
        let mut e = event();
        let mut start = dt(0);
        start.date_only = true;
        start.utc = false;
        let mut end = start;
        end.day = 21;
        e.start = Some(start);
        e.end = Some(end);
        assert!(crate::cards::render_icalendar(&e).is_ok());
    }

    #[test]
    fn proof22_icalendar_until_before_start_refused() {
        let mut e = event();
        e.recurrence = Some(crate::cards::Recurrence {
            freq: "DAILY".into(),
            interval: 1,
            count: None,
            until: Some("20261201T000000Z".into()),
            by_day: vec![],
        });
        assert!(crate::cards::render_icalendar(&e).is_err());
        // UNTIL shape must match DTSTART (date-only UNTIL
        // with a UTC date-time start is invalid RFC 5545).
        let mut e = event();
        e.recurrence = Some(crate::cards::Recurrence {
            freq: "DAILY".into(),
            interval: 1,
            count: None,
            until: Some("20270101".into()),
            by_day: vec![],
        });
        assert!(crate::cards::render_icalendar(&e).is_err());
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nRRULE:FREQ=DAILY;UNTIL=20261201T000000Z\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(crate::cards::parse_icalendar(ics).is_err());
        // A valid UNTIL still renders, normalised.
        let mut e = event();
        e.recurrence = Some(crate::cards::Recurrence {
            freq: "daily".into(),
            interval: 1,
            count: None,
            until: Some("20270101T000000Z".into()),
            by_day: vec!["mo".into()],
        });
        let out = crate::cards::render_icalendar(&e).unwrap();
        assert!(out.contains("RRULE:FREQ=DAILY"), "{out}");
        assert!(out.contains("BYDAY=MO"), "{out}");
    }
}
