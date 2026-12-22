//! Proof/depth round 3 for Clipboard: hostile-input and
//! false-ready auditing beyond the round-1/2 surfaces
//! (structured data, sensitivity laundering spellings).
//!
//! Bugs found and fixed in this round (each with a
//! regression test below):
//!
//! - `looks_sensitive` missed whole credential shapes that
//!   are not `key = value` assignments: CLI password flags
//!   (`sshpass -p …`, `mysql -p…`, `curl -u user:pass`,
//!   `docker login -p …`), wallet seed/mnemonic/recovery
//!   phrases, one-time/verification codes in prose, short
//!   numeric code keys (`otp`, `pin`, `cvv`), and glued
//!   key names whose secret word is a suffix
//!   (`PGPASSWORD`, `PHPSESSID`, `JSESSIONID`,
//!   `session_id`). Such entries were exported, bundled
//!   and persisted as ordinary text.
//! - `syncproto::plan_delta` planned a *pull* when a local
//!   edit postdated a remote deletion (applying the plan
//!   would resurrect the tombstone over the surviving
//!   edit), and its push/pull/wire byte totals overflowed
//!   `u64` on hostile manifest byte counts (panic in
//!   debug, wrap in release).
//! - `handoff` trusted forged plan fields: `plan_resume`
//!   collected `0..total_frames` with no cap (a forged
//!   `total_frames` forced a huge allocation),
//!   `verify_frames` reassembled up to
//!   `MAX_HANDOFF_FRAMES * MAX_FRAME_BYTES` (1 GiB) over a
//!   64 KiB QR budget without checking channel frame size,
//!   part/parts, manifest checksum or total budget, and
//!   `build_frames` materialised duplicate entries before
//!   noticing the frame cap.
//! - `codec::ascii85_decode` let `z` groups bypass the
//!   output cap (4 MiB out from a 1 MiB input), and
//!   base58's quadratic big-number conversion accepted
//!   1 MiB inputs that take minutes-to-hours; base58 now
//!   has an honest work cap.
//! - `interchange::build_cf_html` embedded `source_url`
//!   raw: CRLF injected duplicate offset headers, a
//!   token-bearing query was packaged verbatim, and the
//!   URL had no size cap. `parse_cf_html` likewise
//!   returned a sensitive-looking source URL (only
//!   userinfo was stripped).
//! - `imagemeta::jpeg_metadata` let a second, malformed
//!   EXIF APP1 segment erase an earlier GPS-bearing one,
//!   so the privacy report said "no GPS" for a photo
//!   whose first EXIF block carries a GPS IFD.
//! - `capture::simulate_capture` subtracted timestamps
//!   without saturation: an accepted observation at
//!   `i64::MAX` followed by an out-of-order one at
//!   `i64::MIN` overflowed (panic in debug).
//! - `vault::tokenize_text` replaced only the PEM header
//!   line and returned the base64 private-key body
//!   verbatim as "tokenised" output.
//! - `smartpaste::clean_url` kept secrets riding in the
//!   URL path/fragment, and the smart-paste pipeline
//!   never re-checked its output, so hyphen-joining
//!   could assemble a token the input guard passed.
//! - `convert::parse_datetime`/`datetime_report`
//!   overflowed on `i64::MIN` (`abs`/negation).
//! - Sensitivity marker scans were quadratic on
//!   store-sized entries (256 KiB single-token texts
//!   scanned on every save); large-text marker checks
//!   now share one lowercasing + memchr search, and
//!   store-sized identifiers are not key candidates.

#[cfg(test)]
mod tests {
    use crate::capture::{simulate_capture, CaptureConfig, Observation};
    use crate::codec::{ascii85_decode, base58_decode, base58_encode, MAX_CODEC_OUTPUT_BYTES};
    use crate::handoff::{
        build_frames, plan_resume, verify_frames, HandoffChannel, HandoffFrame, HandoffPlan,
        PlannedEntry,
    };
    use crate::imagemeta::jpeg_metadata;
    use crate::interchange::{build_cf_html, parse_cf_html};
    use crate::model::{looks_sensitive, History};
    use crate::syncproto::{
        plan_delta, DeltaAction, DeltaConfig, Manifest, ManifestEntry, VectorClock,
    };

    // ------------------------------------------------ sensitivity shapes

    #[test]
    fn cli_password_flags_are_sensitive() {
        for text in [
            "sshpass -p hunter2secret ssh alice@example.com",
            "sshpass -phunter2secret ssh alice@example.com",
            "mysql -u alice -phunter2secret appdb",
            "mariadb --user=alice -phunter2secret appdb",
            "curl -u alice:hunter2secret https://example.com",
            "curl --user alice:hunter2secret https://example.com",
            "docker login -u alice -p hunter2secret registry.example.com",
            "docker login --password hunter2secret registry.example.com",
            "wget --password=hunter2secret https://example.com/file",
        ] {
            assert!(looks_sensitive(text), "should be sensitive: {text}");
        }
        // Benign neighbours stay visible.
        for text in [
            "mysql -u alice -p appdb",
            "curl -u alice https://example.com",
            "docker login -u alice --password-stdin registry.example.com",
            "ssh alice@example.com",
            "the -p flag prints the result",
        ] {
            assert!(!looks_sensitive(text), "should stay visible: {text}");
        }
    }

    #[test]
    fn seed_phrases_and_one_time_codes_are_sensitive() {
        for text in [
            "mnemonic: legal winner thank year wave sausage worth useful legal winner thank yellow",
            "seed phrase: legal winner thank year wave sausage worth useful legal winner thank yellow",
            "recovery phrase: legal winner thank year wave sausage worth useful legal winner thank yellow",
            "Your one-time code is 482913",
            "verification code: 123456",
            "security code 4829 for your account",
            "{\"otp\": \"123456\"}",
            "totp: 482913",
            "pin: 4829",
            "cvv: 123",
            "card cvc = 987",
        ] {
            assert!(looks_sensitive(text), "should be sensitive: {text}");
        }
        for text in [
            "seed phrase policy: never share it with anyone",
            "mnemonic devices help students remember lists",
            "verification code: see the docs for details",
            "otp: enabled for all admins",
            "pin: the note to the top of the board",
            "pin_length: 4",
            "otp_type: totp",
        ] {
            assert!(!looks_sensitive(text), "should stay visible: {text}");
        }
    }

    #[test]
    fn glued_suffix_secret_keys_are_sensitive() {
        for text in [
            "export PGPASSWORD=hunter2secret",
            "MYSQL_PWD=hunter2secret",
            "PHPSESSID=abcdefghijklmnopqrstuvwxyz012345; path=/",
            "JSESSIONID=abcdefghijklmnopqrstuvwxyz012345",
            "ASP.NET_SessionId=abcdefghijklmnopqrstuvwxyz012345",
            "session_id=abcdefghijklmnopqrstuvwxyz012345",
            "dbpassword: hunter2secret",
            "mytoken=abcdefghijklmnopqrstuvwxyz012345",
        ] {
            assert!(looks_sensitive(text), "should be sensitive: {text}");
        }
        for text in [
            "password_policy: rotate every 90 days",
            "tokenizer: wordpiece",
            "secretary: Alice Example",
            "session_notes: discussed the roadmap",
        ] {
            assert!(!looks_sensitive(text), "should stay visible: {text}");
        }
    }

    // ------------------------------------------------ syncproto

    fn manifest_entry(key: &str, bytes: u64, version: u64, deleted: bool) -> ManifestEntry {
        ManifestEntry {
            key: key.to_string(),
            hash: 7,
            bytes,
            version: VectorClock::from_pairs(&[("a", version)]).unwrap(),
            updated_unix: 1_000,
            deleted,
            sensitive: false,
        }
    }

    #[test]
    fn local_edit_postdating_remote_deletion_pushes() {
        let local = Manifest::new("a", 1_000, vec![manifest_entry("k", 10, 2, false)]).unwrap();
        let remote = Manifest::new("b", 1_000, vec![manifest_entry("k", 0, 1, true)]).unwrap();
        let plan = plan_delta(&local, &remote, &DeltaConfig::default(), 1_000).unwrap();
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].action, DeltaAction::Push);
        assert_eq!(plan.push_bytes, 10);
        assert_eq!(plan.pull_bytes, 0);
    }

    #[test]
    fn delta_byte_totals_saturate_instead_of_overflowing() {
        let local = Manifest::new(
            "a",
            1_000,
            vec![
                manifest_entry("k1", u64::MAX, 1, false),
                manifest_entry("k2", u64::MAX, 1, false),
            ],
        )
        .unwrap();
        let remote = Manifest::new("b", 1_000, vec![]).unwrap();
        let plan = plan_delta(&local, &remote, &DeltaConfig::default(), 1_000).unwrap();
        assert_eq!(plan.push_bytes, u64::MAX);
        assert_eq!(plan.wire_bytes, u64::MAX);
    }

    // ------------------------------------------------ handoff

    fn forged_plan(total_frames: usize) -> HandoffPlan {
        HandoffPlan {
            channel: HandoffChannel::QrCodes,
            entries: vec![],
            skipped: vec![],
            total_payload_bytes: 0,
            total_frames,
            wire_bytes: 0,
            estimated_seconds: 0.0,
            expires_unix: i64::MAX,
            manifest_checksum: 0,
            truncated: false,
        }
    }

    #[test]
    fn plan_resume_refuses_forged_frame_count() {
        let plan = forged_plan(1usize << 40);
        assert!(plan_resume(&plan, &[]).is_err());
    }

    #[test]
    fn verify_frames_enforces_channel_budget_and_shape() {
        // One entry claiming 200 KiB over the 64 KiB QR
        // budget, in two 100 KiB frames (QR frame payload
        // is 1 KiB; each frame is under the global 256 KiB
        // cap), with nonsense part/parts and a forged
        // manifest checksum. Payload checksums are correct,
        // so only shape/budget validation can refuse it.
        let payload = vec![b'a'; 100_000];
        let plan = HandoffPlan {
            entries: vec![PlannedEntry {
                id: 1,
                bytes: payload.len() * 2,
                frames: 2,
                checksum: crate::bundle::fnv1a64(&[payload.clone(), payload.clone()].concat()),
                pinned: false,
            }],
            total_payload_bytes: (payload.len() * 2) as u64,
            total_frames: 2,
            ..forged_plan(2)
        };
        let frames: Vec<HandoffFrame> = (0..2)
            .map(|index| HandoffFrame {
                index,
                entry_id: 1,
                part: 999,
                parts: 0,
                crc: crate::bundle::crc32(&payload),
                payload: payload.clone(),
            })
            .collect();
        assert!(verify_frames(&plan, &frames).is_err());

        // A genuine plan whose frames have tampered part
        // numbering is likewise refused.
        let mut history = History::new(10);
        history.add(
            "a perfectly ordinary note",
            crate::model::Source::Manual,
            100,
        );
        let plan =
            crate::handoff::plan_handoff(&history, &[], HandoffChannel::QrCodes, 60, 100).unwrap();
        let mut frames = build_frames(&history, &plan, 100).unwrap();
        frames[0].part = 999;
        assert!(verify_frames(&plan, &frames).is_err());
    }

    #[test]
    fn build_frames_refuses_duplicate_planned_entries() {
        let mut history = History::new(10);
        history.add(
            "a perfectly ordinary note",
            crate::model::Source::Manual,
            100,
        );
        let entry = history.entries[0].clone();
        let planned = PlannedEntry {
            id: entry.id,
            bytes: entry.text.len(),
            frames: 1,
            checksum: crate::bundle::fnv1a64(entry.text.as_bytes()),
            pinned: false,
        };
        let plan = HandoffPlan {
            entries: vec![planned.clone(), planned],
            total_payload_bytes: (entry.text.len() * 2) as u64,
            total_frames: 2,
            ..forged_plan(2)
        };
        assert!(build_frames(&history, &plan, 100).is_err());
    }

    // ------------------------------------------------ codec

    #[test]
    fn ascii85_z_groups_respect_output_cap() {
        let text = "z".repeat(600_000);
        // 600k z groups would decode to 2.4 MB > output cap.
        assert!(text.len() * 4 > MAX_CODEC_OUTPUT_BYTES);
        assert!(ascii85_decode(&text).is_err());
        // A z-run within the cap still decodes.
        assert_eq!(ascii85_decode("zz").unwrap(), vec![0u8; 8]);
    }

    #[test]
    fn base58_refuses_quadratic_sized_inputs() {
        // The generic 1 MiB codec cap would make the naive
        // big-number conversion run for minutes-to-hours.
        let big = vec![0xFFu8; 65_536];
        assert!(base58_encode(&big).is_err());
        assert!(base58_decode(&"z".repeat(65_536)).is_err());
        // Ordinary sizes still round-trip.
        let encoded = base58_encode(b"hello crabby clipboard").unwrap();
        assert_eq!(base58_decode(&encoded).unwrap(), b"hello crabby clipboard");
    }

    // ------------------------------------------------ interchange

    #[test]
    fn cf_html_source_url_cannot_inject_headers_or_carry_tokens() {
        assert!(build_cf_html(
            "<p>x</p>",
            Some("https://example.com/\r\nStartFragment:0000000000")
        )
        .is_err());
        assert!(build_cf_html(
            "<p>x</p>",
            Some("https://example.com/?api_key=abcdefghijklmnopqrstuvwxyz012345")
        )
        .is_err());
        let huge = format!("https://example.com/{}", "a".repeat(100_000));
        assert!(build_cf_html("<p>x</p>", Some(&huge)).is_err());
        // A clean source URL still builds and round-trips.
        let built = build_cf_html("<p>x</p>", Some("https://example.com/page")).unwrap();
        let parsed = parse_cf_html(&built).unwrap();
        assert_eq!(
            parsed.source_url.as_deref(),
            Some("https://example.com/page")
        );
        assert_eq!(parsed.fragment.as_deref(), Some("<p>x</p>"));
    }

    #[test]
    fn cf_html_parse_withholds_sensitive_source_url() {
        let payload = "Version:0.9\r\nStartHTML:0000000000\r\nEndHTML:0000000000\r\n\
                       StartFragment:0000000000\r\nEndFragment:0000000000\r\n\
                       SourceURL:https://example.com/?api_key=abcdefghijklmnopqrstuvwxyz012345\r\n\
                       <html><body><!--StartFragment--><p>x</p><!--EndFragment--></body></html>";
        let parsed = parse_cf_html(payload).unwrap();
        assert!(parsed.source_url.is_none());
    }

    // ------------------------------------------------ imagemeta

    fn jpeg_segment(marker: u8, data: &[u8]) -> Vec<u8> {
        let mut seg = vec![0xFF, marker];
        seg.extend_from_slice(&((data.len() + 2) as u16).to_be_bytes());
        seg.extend_from_slice(data);
        seg
    }

    #[test]
    fn second_malformed_exif_does_not_erase_gps_presence() {
        // TIFF (little-endian), IFD0 with one entry: the GPS
        // IFD pointer tag 0x8825.
        let mut tiff = b"II*\0".to_vec();
        tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 at 8
        tiff.extend_from_slice(&1u16.to_le_bytes()); // 1 entry
        tiff.extend_from_slice(&0x8825u16.to_le_bytes());
        tiff.extend_from_slice(&4u16.to_le_bytes()); // LONG
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&26u32.to_le_bytes()); // value/offset
        tiff.extend_from_slice(&0u32.to_le_bytes()); // next IFD
        let mut app1 = b"Exif\0\0".to_vec();
        app1.extend_from_slice(&tiff);

        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend(jpeg_segment(0xE1, &app1));
        // Second EXIF segment, malformed TIFF.
        jpg.extend(jpeg_segment(0xE1, b"Exif\0\0garbage!"));
        let mut sof = vec![8u8];
        sof.extend_from_slice(&16u16.to_be_bytes());
        sof.extend_from_slice(&16u16.to_be_bytes());
        sof.push(1);
        sof.extend_from_slice(&[1, 0x11, 0]);
        jpg.extend(jpeg_segment(0xC0, &sof));
        jpg.extend_from_slice(&[0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0, 0x00, 0xFF, 0xD9]);

        let meta = jpeg_metadata(&jpg).unwrap();
        let exif = meta.exif.expect("first EXIF block must survive");
        assert!(exif.has_gps);
    }

    // ------------------------------------------------ capture

    #[test]
    fn capture_extreme_timestamps_do_not_overflow() {
        let stream = vec![
            Observation {
                at_ms: i64::MAX,
                app: "editor".into(),
                text: "alpha".into(),
                self_write: false,
            },
            Observation {
                at_ms: i64::MIN,
                app: "editor".into(),
                text: "bravo".into(),
                self_write: false,
            },
        ];
        let report = simulate_capture(&stream, &CaptureConfig::default()).unwrap();
        assert_eq!(report.stats.accepted, 1);
    }
    // ------------------------------------------------ vault / smartpaste / convert

    #[test]
    fn vault_tokenize_removes_whole_private_key_block() {
        let text = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
                    QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODk=\n\
                    -----END OPENSSH PRIVATE KEY-----";
        let tokenized = crate::vault::tokenize_text(text).unwrap();
        assert!(!tokenized.text.contains("QUJDREVG"), "{}", tokenized.text);
        assert!(
            !tokenized.text.contains("PRIVATE KEY"),
            "{}",
            tokenized.text
        );
        // Truncated block (no END line) is likewise removed.
        let truncated = "-----BEGIN RSA PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVph";
        let tokenized = crate::vault::tokenize_text(truncated).unwrap();
        assert!(!tokenized.text.contains("QUJDREVG"), "{}", tokenized.text);
    }

    #[test]
    fn clean_url_refuses_path_and_fragment_secrets() {
        assert!(crate::smartpaste::clean_url(
            "https://example.com/reset#access_token=ghp_1234567890abcdefghij"
        )
        .is_err());
        assert!(
            crate::smartpaste::clean_url("https://example.com/reset/ghp_1234567890abcdefghij")
                .is_err()
        );
        assert!(crate::smartpaste::clean_url("https://example.com/page#section-2").is_ok());
    }

    #[test]
    fn smart_pipeline_refuses_assembled_secret() {
        let input = "ghp_abcdefg-\nhij1234567890 and some ordinary words";
        assert!(!looks_sensitive(input));
        assert!(
            crate::smartpaste::run_pipeline(input, &[crate::smartpaste::SmartStep::Unwrap])
                .is_err()
        );
        assert!(crate::smartpaste::unwrap_paragraphs(input).is_err());
    }

    #[test]
    fn convert_extreme_timestamps_do_not_overflow() {
        assert_eq!(
            crate::convert::parse_datetime("-9223372036854775808").unwrap(),
            i64::MIN / 1000
        );
        let report = crate::convert::datetime_report(i64::MIN, i64::MAX);
        assert!(report.relative.ends_with("ago"), "{}", report.relative);
        assert!(!report.relative.contains("--"), "{}", report.relative);
    }
}
