//! Proof/depth round 24 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-23. Seeded first:
//! the tests below failed on proof23 code before the fixes.
//!
//! Gaps: bare `secret`/`token`/`key` copula prose (incl.
//! Cyrillic-homoglyph spellings), more key/secret/token
//! labels (api secret, consumer/emergency/unlock/vpn/
//! client/server/deploy/age/identity/session/app/service/
//! account/admin/root/host/device/machine key, cluster/
//! database/oauth/radius/ldap secret, oauth/jwt token,
//! snmp community, shared/group key, network/wifi/hotspot
//! secret/key, seed/vault key+secret, recovery/backup/
//! emergency seed+phrase, master/root seed, private
//! phrase, psk, private/id token, access key id, service
//! account key, two-factor/2fa/mfa/totp/otp/authenticator
//! secret), plain-alpha identifier values (employee/
//! student id, account/bank-account/card/credit-card/
//! membership/customer/policy/visa/permit/registration/
//! serial number, tax id, national-insurance/social-
//! security number, ssn, iban, routing number, vin, imei,
//! bare passport/license/licence), `X value`/`auth
//! header`/`credential`/`hint`/`pw`/`pin number` labels,
//! bank/payment/card/account `details are`, verb forms
//! (`password was/has been changed|set to`, `changed/set/
//! update (the|your) password to`, `password set/updated
//! to`, pin/code/combination changed/set to), security-
//! answer labels (answer to security question, secret/
//! challenge answer, secret question, first pet name,
//! birth city, city/date of birth, dob, safe/code/duress/
//! panic word, codeword), `u:`/`p:` and `id:`/`pw:` pairs,
//! and card/calendar false-ready shapes (BYDAY items with
//! surrounding spaces rendered verbatim, control chars in
//! text fields silently stripped on render, tab stripped
//! by escape_text while unescape keeps it, TZID and
//! DURATION silently dropped on iCalendar parse, DTEND
//! plus DURATION accepted without a warning, and a vCard
//! 2.1 payload parsing with no warning although render
//! refuses that version).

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
        "api secret is huntertwo".into()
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

    // ---- bare secret / token / key prose ----

    #[test]
    fn proof24_bare_secret_token_key_is() {
        check(
            &[
                "secret is huntertwo".into(),
                "token is huntertwo".into(),
                "key is huntertwo".into(),
                "key: huntertwo".into(),
                "the secret is huntertwo".into(),
                "the token is huntertwo".into(),
                "my secret is huntertwo".into(),
            ],
            &[
                "secret is required".into(),
                "token is expired".into(),
                "key is on the table".into(),
                "secret is stored in the vault".into(),
                "key is missing".into(),
                // Bare `key = ...` is a generic config key
                // (terraform backend state key), not prose.
                "key = app.tfstate".into(),
            ],
        );
    }

    #[test]
    fn proof24_homoglyph_secret_token_key() {
        // Cyrillic small e/o impersonating Latin e/o; the
        // confusable fold already handled `password`, but
        // the folded `secret`/`token`/`key` labels had no
        // copula handler at all.
        check(
            &[
                "s\u{0435}cret is huntertwo".into(),
                "t\u{043e}ken is huntertwo".into(),
                "k\u{0435}y is huntertwo".into(),
                "s\u{0435}cret: huntertwo".into(),
            ],
            &["s\u{0435}cret is required".into()],
        );
    }

    // ---- more key / secret / token labels ----

    #[test]
    fn proof24_more_key_labels_is() {
        check(
            &[
                "consumer key is huntertwo".into(),
                "emergency key is huntertwo".into(),
                "unlock key is huntertwo".into(),
                "vpn key is huntertwo".into(),
                "wireguard key is huntertwo".into(),
                "client key is huntertwo".into(),
                "server key is huntertwo".into(),
                "deploy key is huntertwo".into(),
                "age key is huntertwo".into(),
                "identity key is huntertwo".into(),
                "session key is huntertwo".into(),
                "app key is huntertwo".into(),
                "application key is huntertwo".into(),
                "service key is huntertwo".into(),
                "account key is huntertwo".into(),
                "admin key is huntertwo".into(),
                "root key is huntertwo".into(),
                "host key is huntertwo".into(),
                "device key is huntertwo".into(),
                "machine key is huntertwo".into(),
                "tacacs key is huntertwo".into(),
                "shared key is huntertwo".into(),
                "group key is huntertwo".into(),
                "hotspot key is huntertwo".into(),
                "seed key is huntertwo".into(),
                "vault key is huntertwo".into(),
            ],
            &[
                "consumer key is on the dashboard".into(),
                "vpn key is stored in the vault".into(),
                "shared key is expired".into(),
                "admin key is required".into(),
            ],
        );
    }

    #[test]
    fn proof24_more_secret_labels_is() {
        check(
            &[
                "api secret is huntertwo".into(),
                "cluster secret is huntertwo".into(),
                "database secret is huntertwo".into(),
                "db secret is huntertwo".into(),
                "oauth secret is huntertwo".into(),
                "saml secret is huntertwo".into(),
                "radius secret is huntertwo".into(),
                "network secret is huntertwo".into(),
                "wifi secret is huntertwo".into(),
                "vault secret is huntertwo".into(),
                "ldap secret is huntertwo".into(),
                "pre-shared secret is huntertwo".into(),
                "preshared secret is huntertwo".into(),
                "two factor secret is huntertwo".into(),
                "2fa secret is huntertwo".into(),
                "mfa secret is huntertwo".into(),
                "totp secret is huntertwo".into(),
                "otp secret is huntertwo".into(),
                "authenticator secret is huntertwo".into(),
            ],
            &[
                "api secret is required".into(),
                "oauth secret is stored in the vault".into(),
                "wifi secret is expired".into(),
            ],
        );
    }

    #[test]
    fn proof24_more_token_and_community_labels_is() {
        check(
            &[
                "api token is huntertwo".into(),
                "oauth token is huntertwo".into(),
                "jwt token is huntertwo".into(),
                "private token is huntertwo".into(),
                "id token is huntertwo".into(),
                "snmp community is huntertwo".into(),
                "community string is huntertwo".into(),
                "psk is huntertwo".into(),
                "access key id is huntertwo".into(),
                "service account key is huntertwo".into(),
            ],
            &[
                "api token is expired".into(),
                "oauth token is required".into(),
                "community string is required".into(),
            ],
        );
    }

    #[test]
    fn proof24_seed_and_phrase_labels_is() {
        check(
            &[
                "master seed is huntertwo".into(),
                "root seed is huntertwo".into(),
                "hd seed is huntertwo".into(),
                "recovery seed is huntertwo".into(),
                "backup seed is huntertwo".into(),
                "emergency seed is huntertwo".into(),
                "private phrase is huntertwo".into(),
                "backup phrase is huntertwo".into(),
                "emergency phrase is huntertwo".into(),
            ],
            &[
                "master seed is required".into(),
                "recovery seed is stored in the vault".into(),
                "backup phrase is expired".into(),
            ],
        );
    }

    // ---- plain-alpha identifier values ----

    #[test]
    fn proof24_identifier_plain_alpha_values() {
        check(
            &[
                "employee id is huntertwo".into(),
                "student id is huntertwo".into(),
                "account number is huntertwo".into(),
                "bank account is huntertwo".into(),
                "membership number is huntertwo".into(),
                "customer number is huntertwo".into(),
                "policy number is huntertwo".into(),
                "visa number is huntertwo".into(),
                "permit number is huntertwo".into(),
                "registration number is huntertwo".into(),
                "serial number is huntertwo".into(),
            ],
            &[
                "employee id is required".into(),
                "account number is on the statement".into(),
                "serial number is on the box".into(),
                "policy number is expired".into(),
            ],
        );
    }

    #[test]
    fn proof24_financial_and_government_plain_alpha() {
        check(
            &[
                "tax id is huntertwo".into(),
                "national insurance number is huntertwo".into(),
                "social security number is huntertwo".into(),
                "ssn is huntertwo".into(),
                "iban is huntertwo".into(),
                "routing number is huntertwo".into(),
                "card number is huntertwo".into(),
                "credit card number is huntertwo".into(),
                "vin is huntertwo".into(),
                "imei is huntertwo".into(),
                "passport is huntertwo".into(),
                "license is huntertwo".into(),
                "licence is huntertwo".into(),
            ],
            &[
                "tax id is required".into(),
                "card number is invalid".into(),
                "passport is expired".into(),
                "license is required".into(),
                "credit card number is on the card".into(),
            ],
        );
    }

    // ---- value / header / credential / hint labels ----

    #[test]
    fn proof24_value_and_header_labels_is() {
        check(
            &[
                "password value is huntertwo".into(),
                "secret value is huntertwo".into(),
                "token value is huntertwo".into(),
                "key value is huntertwo".into(),
                "cookie value is huntertwo".into(),
                "bearer value is huntertwo".into(),
                "refresh token value is huntertwo".into(),
                "auth header is huntertwo".into(),
                "credential is huntertwo".into(),
            ],
            &[
                "key value is stored in a map".into(),
                "cookie value is set by the server".into(),
                "auth header is required".into(),
                "credential is required".into(),
                "password value is required".into(),
            ],
        );
    }

    #[test]
    fn proof24_hint_pw_pin_number_labels() {
        check(
            &[
                "hint: huntertwo".into(),
                "hint is huntertwo".into(),
                "pw is huntertwo".into(),
                "pw: huntertwo".into(),
                "pin number is 4829".into(),
            ],
            &[
                "hint: think of a pet".into(),
                "pw is required".into(),
                "pin number is required".into(),
            ],
        );
    }

    #[test]
    fn proof24_details_are_labels() {
        check(
            &[
                "bank details are huntertwo".into(),
                "payment details are huntertwo".into(),
                "card details are huntertwo".into(),
                "account details are huntertwo".into(),
            ],
            &[
                "bank details are on the statement".into(),
                "card details are required".into(),
            ],
        );
    }

    // ---- verb forms ----

    #[test]
    fn proof24_password_verb_forms() {
        check(
            &[
                "password was changed to huntertwo".into(),
                "password was set to huntertwo".into(),
                "password has been changed to huntertwo".into(),
                "password has been set to huntertwo".into(),
                "changed the password to huntertwo".into(),
                "set the password to huntertwo".into(),
                "change your password to huntertwo".into(),
                "set your password to huntertwo".into(),
                "update the password to huntertwo".into(),
                "password set to huntertwo".into(),
                "password updated to huntertwo".into(),
            ],
            &[
                "password was changed to continue".into(),
                "changed the password to a stronger one".into(),
                "password updated to continue".into(),
            ],
        );
    }

    #[test]
    fn proof24_pin_code_combination_verb_forms() {
        check(
            &[
                "pin changed to 4829".into(),
                "pin set to 4829".into(),
                "changed the pin to 4829".into(),
                "code changed to 4829".into(),
                "combination changed to 12-34-56".into(),
            ],
            &[
                "pin changed to four digits".into(),
                "code changed to continue".into(),
            ],
        );
    }

    // ---- security-answer labels ----

    #[test]
    fn proof24_security_answer_labels_is() {
        check(
            &[
                "answer to security question is huntertwo".into(),
                "security question answer is huntertwo".into(),
                "secret answer is huntertwo".into(),
                "challenge answer is huntertwo".into(),
                "secret question is huntertwo".into(),
                "first pet name is huntertwo".into(),
                "birth city is huntertwo".into(),
                "city of birth is huntertwo".into(),
                "date of birth is huntertwo".into(),
                "dob is huntertwo".into(),
            ],
            &[
                "secret question is displayed".into(),
                "date of birth is required".into(),
                "dob is optional".into(),
                "first pet name is required".into(),
            ],
        );
    }

    #[test]
    fn proof24_safe_and_code_word_labels_is() {
        check(
            &[
                "safe word is huntertwo".into(),
                "code word is huntertwo".into(),
                "codeword is huntertwo".into(),
                "duress word is huntertwo".into(),
                "panic word is huntertwo".into(),
            ],
            &[
                "safe word is required".into(),
                "code word is expired".into(),
            ],
        );
    }

    #[test]
    fn proof24_user_pass_short_pairs() {
        check(
            &[
                "u: huntertwo p: huntertwo".into(),
                "u:huntertwo p:huntertwo".into(),
                "id: huntertwo pw: huntertwo".into(),
            ],
            &["u: north p: south".into()],
        );
    }

    // ---- encoded carrier + anti-laundering propagation ----

    #[test]
    fn proof24_encoded_prose_shape() {
        let encoded = crate::transform::base64_encode(shape().as_bytes());
        check(&[encoded], &["aGVsbG8gYnJhdmUgbmV3IHdvcmxk".into()]);
    }

    #[test]
    fn proof24_export_import_persist_withhold_shape() {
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
    fn proof24_bundle_template_redact_transform_refuse_shape() {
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
    fn proof24_agent_dlp_search_mask_shape() {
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
    fn proof24_merge_diff_topic_privacy_do_not_leak_shape() {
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
    fn proof24_history_add_flags_and_masks_shape() {
        let mut h = History::new(200);
        h.add(&shape(), Source::Manual, 1_000);
        assert!(h.entries[0].sensitive);
        assert!(!h.entries[0].preview().contains("huntertwo"));
        assert_eq!(h.sensitive_count(), 1);
    }

    // ---- card / calendar render+parse false-ready ----

    fn card() -> crate::cards::VCard {
        crate::cards::VCard {
            version: "4.0".into(),
            full_name: "Ada Example".into(),
            ..Default::default()
        }
    }

    fn dt(day: u32, hour: u32) -> crate::cards::CardDateTime {
        crate::cards::CardDateTime {
            year: 2026,
            month: 12,
            day,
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
            start: Some(dt(20, 15)),
            end: Some(dt(20, 16)),
            ..Default::default()
        }
    }

    #[test]
    fn proof24_vcard_render_refuses_control_chars() {
        // escape_text silently stripped control characters,
        // so a hand-built card rendered a different name /
        // org than it carried instead of refusing.
        let mut c = card();
        c.full_name = "Ada\u{7}Example".into();
        assert!(crate::cards::render_vcard(&c).is_err());
        let mut c = card();
        c.org = "Acme\u{1b}[31m".into();
        assert!(crate::cards::render_vcard(&c).is_err());
        let mut c = card();
        c.note = "ring\u{7}the bell".into();
        assert!(crate::cards::render_vcard(&c).is_err());
        // A newline is escapable TEXT and still renders.
        let mut c = card();
        c.note = "first line\nsecond line".into();
        assert!(crate::cards::render_vcard(&c).is_ok());
    }

    #[test]
    fn proof24_icalendar_render_refuses_control_chars() {
        let mut e = event();
        e.uid = "event-1\u{7}@example.com".into();
        assert!(crate::cards::render_icalendar(&e).is_err());
        let mut e = event();
        e.summary = "Sync\u{1b}[31m".into();
        assert!(crate::cards::render_icalendar(&e).is_err());
        let mut e = event();
        e.location = "Room\u{7}3".into();
        assert!(crate::cards::render_icalendar(&e).is_err());
        let mut e = event();
        e.description = "first line\nsecond line".into();
        assert!(crate::cards::render_icalendar(&e).is_ok());
    }

    #[test]
    fn proof24_escape_text_keeps_tab() {
        // unescape_text keeps a tab but escape_text stripped
        // it, merging the words either side on round-trip.
        assert_eq!(crate::cards::escape_text("a\tb"), "a\tb");
        assert_eq!(
            crate::cards::unescape_text(&crate::cards::escape_text("a\tb")),
            "a\tb"
        );
        let mut c = card();
        c.note = "left\tright".into();
        let out = crate::cards::render_vcard(&c).unwrap();
        assert!(out.contains("NOTE:left\tright"), "{out:?}");
    }

    #[test]
    fn proof24_rrule_byday_items_trimmed_on_render() {
        // A hand-built by_day item with surrounding spaces
        // rendered verbatim (`BYDAY= MO `), an invalid rule
        // that parse_rrule would have trimmed.
        let mut e = event();
        e.recurrence = Some(crate::cards::Recurrence {
            freq: " weekly ".into(),
            interval: 1,
            count: None,
            until: None,
            by_day: vec![" MO ".into(), "we".into()],
        });
        let out = crate::cards::render_icalendar(&e).unwrap();
        assert!(
            out.contains("RRULE:FREQ=WEEKLY;INTERVAL=1;BYDAY=MO,WE"),
            "{out}"
        );
        assert!(!out.contains("BYDAY= "), "{out}");
    }

    #[test]
    fn proof24_icalendar_parse_warns_tzid_and_duration() {
        // TZID names a timezone the model does not carry:
        // parsing it as floating time and rendering it back
        // silently moves the event, so parse must warn.
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART;TZID=America/New_York:20261220T150000\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(ics).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("TZID")),
            "{:?}",
            e.warnings
        );
        // DURATION is not modelled either: it must not
        // vanish into other_properties without a warning,
        // and DTEND+DURATION together is malformed
        // (RFC 5545 allows only one).
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nDURATION:PT1H\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(ics).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("DURATION")),
            "{:?}",
            e.warnings
        );
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261201T120000Z\r\nDTSTART:20261220T150000Z\r\nDTEND:20261220T160000Z\r\nDURATION:PT1H\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let e = crate::cards::parse_icalendar(ics).unwrap();
        assert!(
            e.warnings.iter().any(|w| w.contains("DURATION")),
            "{:?}",
            e.warnings
        );
    }

    #[test]
    fn proof24_vcard_parse_warns_version_21() {
        // 2.1 parses with no warning although render refuses
        // it (its encoding rules differ); parse must say so.
        let text = "BEGIN:VCARD\r\nVERSION:2.1\r\nFN:Ada Example\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(
            c.warnings.iter().any(|w| w.contains("2.1")),
            "{:?}",
            c.warnings
        );
        let text = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada Example\r\nEND:VCARD\r\n";
        let c = crate::cards::parse_vcard(text).unwrap();
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);
    }
}
