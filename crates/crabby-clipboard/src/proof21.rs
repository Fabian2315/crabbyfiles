//! Proof/depth round 21 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-20. Seeded first:
//! the tests below failed on proof20 code before the fixes.
//!
//! Gaps: secret-named prose with a copula (`api key is …`,
//! `client secret is …`, place/access codes spelled as
//! plain words, combination and financial/government IDs
//! after `is`), split-digit one-time codes, split /
//! hyphenated / non-English password labels, enclosed and
//! regional-indicator label spellings, plain-alpha URL
//! token carriers, and card/calendar rendering that
//! emitted invalid cards (no FN, bad email/phone/URL host,
//! DTEND before DTSTART) instead of refusing.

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
        format!("api key is {}", "huntertwo")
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

    // ---- secret-named prose with a copula ----

    #[test]
    fn proof21_key_token_secret_prose_is() {
        check(
            &[
                "api key is huntertwo".into(),
                "secret key is huntertwo".into(),
                "access key is huntertwo".into(),
                "wifi key is huntertwo".into(),
                "wi-fi key is huntertwo".into(),
                "network key is huntertwo".into(),
                "wpa key is huntertwo".into(),
                "auth token is huntertwo".into(),
                "session token is huntertwo".into(),
                "refresh token is huntertwo".into(),
                "client secret is huntertwo".into(),
                "consumer secret is huntertwo".into(),
                "signing secret is huntertwo".into(),
                "webhook secret is huntertwo".into(),
                "credentials are huntertwo".into(),
            ],
            &[
                "api key is required for access".into(),
                "api key is on the dashboard".into(),
                "session token is expired".into(),
                "wifi key is on the router sticker".into(),
                "client secret is required by the provider".into(),
                "the secret is out".into(),
            ],
        );
    }

    #[test]
    fn proof21_passcode_and_pin_code_prose() {
        check(
            &[
                "passcode is huntertwo".into(),
                "my passcode is purplemonkey".into(),
                "pin code is 4829".into(),
                "pin code is huntertwo".into(),
            ],
            &[
                "passcode is required to enter".into(),
                "pin code is printed on the letter".into(),
                "the pin is on the map".into(),
            ],
        );
    }

    #[test]
    fn proof21_place_codes_plain_alpha() {
        check(
            &[
                "access code is purplemonkey".into(),
                "entry code is purplemonkey".into(),
                "alarm code is purplemonkey".into(),
                "door code is purplemonkey".into(),
                "gate code is purplemonkey".into(),
                "garage code is purplemonkey".into(),
                "locker code is purplemonkey".into(),
                "keypad code is purplemonkey".into(),
                "pairing code is purplemonkey".into(),
            ],
            &[
                "access code is required at the door".into(),
                "pairing code is shown on screen".into(),
                "door code is on the lease".into(),
                "alarm code is disabled at night".into(),
            ],
        );
    }

    #[test]
    fn proof21_signin_unlock_puk_cvc_codes() {
        check(
            &[
                "sign-in code is 482913".into(),
                "sign in code is 482913".into(),
                "unlock code is 482913".into(),
                "puk code is 12345678".into(),
                "cvc code is 123".into(),
                "security code on the back is 123".into(),
            ],
            &[
                "sign-in code is sent by email".into(),
                "unlock code is emailed to you".into(),
                "security code is required at checkout".into(),
            ],
        );
    }

    #[test]
    fn proof21_combination_is() {
        check(
            &[
                "safe combination is 12-34-56".into(),
                "lock combination is 12 34 56".into(),
                "vault combination is 12-34-56".into(),
                "combination is 12-34-56".into(),
            ],
            &[
                "the combination is the key to success".into(),
                "combination is tricky to learn".into(),
            ],
        );
    }

    #[test]
    fn proof21_financial_id_is() {
        check(
            &[
                "sort code is 12-34-56".into(),
                "sort code is 123456".into(),
                "bank account number is 12345678".into(),
                "account number is 12345678".into(),
                "routing number is 021000021".into(),
            ],
            &[
                "sort code is printed on the card".into(),
                "account number is on the statement".into(),
                "routing number is public information".into(),
            ],
        );
    }

    #[test]
    fn proof21_government_id_is() {
        check(
            &[
                "passport number is X1234567".into(),
                "driving licence number is ABCDE123456FG7HI".into(),
                "national insurance number is QQ123456C".into(),
                "tax id is 12-3456789".into(),
                "ein is 12-3456789".into(),
            ],
            &[
                "passport number is on the photo page".into(),
                "tax id is required for invoicing".into(),
                "national insurance number is on the letter".into(),
            ],
        );
    }

    #[test]
    fn proof21_license_activation_gift_plain() {
        check(
            &[
                "license key is huntertwo".into(),
                "product key is huntertwo".into(),
                "serial key is huntertwo".into(),
                "activation code is huntertwo".into(),
                "gift card code is huntertwo".into(),
                "master key is huntertwo".into(),
                "encryption key is huntertwo".into(),
                "decryption key is huntertwo".into(),
                "recovery key is huntertwo".into(),
                "backup key is huntertwo".into(),
            ],
            &[
                "license key is required to activate".into(),
                "activation code is emailed after purchase".into(),
                "gift card code is on the back".into(),
                "master key is held by facilities".into(),
            ],
        );
    }

    #[test]
    fn proof21_split_digit_one_time_codes() {
        check(
            &[
                "otp is 482 913".into(),
                "otp is 482-913".into(),
                "otp code is 482 913".into(),
                "verification code is 482 913".into(),
                "one-time code is 482-913".into(),
                "authenticator code is 482 913".into(),
                "your code is 482-913".into(),
            ],
            &[
                "otp is sent by text message".into(),
                "verification code is required".into(),
                "your code is on its way".into(),
            ],
        );
    }

    #[test]
    fn proof21_split_and_hyphenated_labels() {
        check(
            &[
                "p a s s w o r d: huntertwo".into(),
                "p a s s w o r d is huntertwo".into(),
                "pass word is huntertwo".into(),
                "pass-word is huntertwo".into(),
                "s e c r e t: huntertwo".into(),
            ],
            &[
                "pass word is required here".into(),
                "the pass-word field is required".into(),
            ],
        );
    }

    #[test]
    fn proof21_non_english_prose_password() {
        check(
            &[
                "das Passwort ist huntertwo".into(),
                "le mot de passe est huntertwo".into(),
                "la contrasena es huntertwo".into(),
                "la contrase\u{00f1}a es huntertwo".into(),
                "a senha \u{00e9} huntertwo".into(),
                "het wachtwoord is huntertwo".into(),
            ],
            &[
                "das Passwort ist falsch".into(),
                "le mot de passe est requis".into(),
            ],
        );
    }

    #[test]
    fn proof21_password_for_and_dash_separator() {
        check(
            &[
                "password for the router is huntertwo".into(),
                "password for wifi is huntertwo".into(),
                "the password for the account is huntertwo".into(),
                "wifi password - huntertwo".into(),
            ],
            &[
                "password for the router is on the label".into(),
                "password for the account is required".into(),
            ],
        );
    }

    #[test]
    fn proof21_enclosed_and_regional_labels() {
        // Regional indicators, squared, negative squared,
        // negative circled and parenthesised spellings of
        // the password label, built from codepoints.
        let spell = |base: u32| -> String {
            "PASSWORD"
                .chars()
                .map(|c| char::from_u32(base + (c as u32 - 'A' as u32)).unwrap())
                .collect()
        };
        check(
            &[
                format!("{}: huntertwo", spell(0x1f1e6)),
                format!("{}: huntertwo", spell(0x1f130)),
                format!("{}: huntertwo", spell(0x1f170)),
                format!("{}: huntertwo", spell(0x1f150)),
                format!("{}: huntertwo", spell(0x1f110)),
            ],
            &[format!(
                "{}: world",
                spell(0x1f1e6).chars().take(5).collect::<String>()
            )],
        );
    }

    #[test]
    fn proof21_url_plain_alpha_token_carriers() {
        check(
            &[
                "https://example.com/reset/huntertwohuntertwo".into(),
                "go https://example.com/reset/huntertwohuntertwo now".into(),
                "https://example.com/magic?code=huntertwo".into(),
                "open https://example.com/magic?code=huntertwo please".into(),
                "https://example.com/invite/huntertwohuntertwo".into(),
            ],
            &[
                "https://example.com/reset/instructions".into(),
                "https://example.com/invite/friends".into(),
                "https://example.com/search?code=homepage".into(),
                "https://example.com/help/reset-password-guide".into(),
            ],
        );
    }

    #[test]
    fn proof21_encoded_prose_shape() {
        let plain = shape();
        let encoded = crate::transform::base64_encode(plain.as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    // ---- anti-laundering propagation ----

    #[test]
    fn proof21_export_import_persist_withhold_shape() {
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
    fn proof21_bundle_template_redact_transform_refuse_shape() {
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
    fn proof21_agent_dlp_search_mask_shape() {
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
    fn proof21_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof21_history_add_flags_and_masks_shape() {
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
    fn proof21_vcard_render_requires_fn() {
        let mut c = card();
        c.full_name = String::new();
        assert!(crate::cards::render_vcard(&c).is_err());
        c.full_name = "   ".into();
        assert!(crate::cards::render_vcard(&c).is_err());
        // A structured name alone still renders, with FN
        // derived from it rather than omitted.
        let mut c = card();
        c.full_name = String::new();
        c.given_name = "Ada".into();
        c.family_name = "Example".into();
        let out = crate::cards::render_vcard(&c).unwrap();
        assert!(out.contains("FN:Ada Example"), "{out}");
    }

    #[test]
    fn proof21_vcard_render_refuses_bad_email() {
        for email in [
            "not-an-email",
            "ada@",
            "@example.com",
            "ada example@example.com",
            "ada@example",
            "ada@@example.com",
            "ada@example..com",
        ] {
            let mut c = card();
            c.emails = vec![email.into()];
            assert!(crate::cards::render_vcard(&c).is_err(), "{email}");
        }
        let mut c = card();
        c.emails = vec!["ada@example.com".into()];
        assert!(crate::cards::render_vcard(&c).is_ok());
    }

    #[test]
    fn proof21_vcard_render_refuses_bad_phone_and_url_host() {
        for phone in ["call me maybe", "abc-def-ghij", "+", "12"] {
            let mut c = card();
            c.phones = vec![phone.into()];
            assert!(crate::cards::render_vcard(&c).is_err(), "{phone}");
        }
        for url in [
            "https://",
            "https://.example.com",
            "https://example.com:99999",
            "https://example.com:0",
            "https:///path",
        ] {
            let mut c = card();
            c.urls = vec![url.into()];
            assert!(crate::cards::render_vcard(&c).is_err(), "{url}");
        }
        let mut c = card();
        c.phones = vec!["+44 20 7946 0000".into()];
        c.urls = vec!["https://example.com/ada".into()];
        assert!(crate::cards::render_vcard(&c).is_ok());
    }

    #[test]
    fn proof21_vcard_parse_then_render_bad_email_refused() {
        let parsed = crate::cards::parse_vcard(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada\r\nEMAIL:not-an-email\r\nEND:VCARD",
        )
        .unwrap();
        assert!(!parsed.warnings.is_empty());
        assert!(crate::cards::render_vcard(&parsed).is_err());
    }

    #[test]
    fn proof21_icalendar_render_end_before_start_refused() {
        let dt = |hour: u32| crate::cards::CardDateTime {
            year: 2026,
            month: 12,
            day: 20,
            hour,
            minute: 0,
            second: 0,
            utc: true,
            date_only: false,
        };
        let mut event = crate::cards::CalendarEvent {
            uid: "event-1@example.com".into(),
            summary: "Sync".into(),
            start: Some(dt(15)),
            end: Some(dt(14)),
            ..Default::default()
        };
        assert!(crate::cards::render_icalendar(&event).is_err());
        event.end = Some(dt(15));
        assert!(crate::cards::render_icalendar(&event).is_ok());
        event.end = Some(dt(16));
        assert!(crate::cards::render_icalendar(&event).is_ok());
    }
}
