//! Proof/depth round 7 for Clipboard: hostile-input and
//! false-ready auditing beyond rounds 1-6. Seeded first:
//! every test below failed (or panicked) before the fixes.
//!
//! - Sensitivity evasion: invisible format characters the
//!   normaliser did not strip (variation selectors, tag
//!   characters, Mongolian vowel separator, Khmer inherent
//!   vowels, Hangul fillers, braille blank, object
//!   replacement) split secret keys; comments between a key
//!   and its operator (`password /*x*/ = …`, `//`, `#`,
//!   HTML comments), compound operators (`+=`, `?=`,
//!   `||=`), properties-file escaped operators (`\=`,
//!   `\:`), glued digit suffixes (`pwd123`), prose shapes
//!   (`PIN is …`, `otp is …`, `pwd is …`, `password for
//!   the wifi is …`, `myPasswordIs …`, `… is my
//!   password`), HTML numeric entities without the
//!   semicolon, dotted/underscored card groups, lowercase
//!   IBANs, and spaced SSNs all read as benign.
//! - False-ready surfaces: `classify_deep` exempted ANY
//!   brace/bracket/angle-wrapped text from the sensitive
//!   refusal; `history_report` folded sensitive entries
//!   into kind/source/age/size/copy breakdowns and exact
//!   oldest/newest/size percentiles despite its
//!   counts-and-bytes-only contract; `explain_query`
//!   echoed sensitive queries verbatim with no term cap
//!   and a quadratic negated-term cross-check, and
//!   `explain_match` reported a sensitive entry's exact
//!   bytes/copies/lines.
//! - Hostile input: multibyte whitespace before an HTML
//!   attribute panicked `html_sanitize_report`;
//!   `usage_analytics` overflowed on `i64::MIN`
//!   timestamps and `reconstruct_timeline` on extreme
//!   delta sums; fingerprint exact-address clustering was
//!   quadratic with an unbounded pair set for identical
//!   entries; near-duplicate normalisation rescanned the
//!   output per character and rebuilt token/trigram sets
//!   per pair.
//! - Grid/announce/i18n: hand-built tables had no row or
//!   cell-byte bound before rendering (output cap checked
//!   only after full allocation), profile sums overflowed
//!   to inf/NaN, dedupe was quadratic; `sanitize_spoken`
//!   with `max_chars: 0` returned one char and rescanned
//!   per character, `max_polite: 0` disabled rate
//!   limiting, focus audit silently stopped at 512
//!   labels and could report ok; `trf` re-substituted
//!   placeholders inside substituted values.
//! - Batch 2 (audit handoffs): transcription text APIs
//!   laundered secrets into NATO/Morse/braille and back;
//!   vCard rendering never checked phones/URLs/sizes and
//!   summaries echoed sensitive names; hand-built
//!   `CardDateTime`s panicked and rendered invalid dates;
//!   RRULE parts were conflated/lossy and truncated
//!   iCalendar parsed as complete; CRDT tombstones for
//!   sensitive entries were exported (hash+length oracle);
//!   cron full-set day fields flipped OR semantics;
//!   journal snapshots bounded bytes but not entry count
//!   or model invariants; lineage summary was cubic,
//!   topological order dropped parallel-edge nodes, and
//!   sensitivity upgrades left non-redacted derivations;
//!   paste-sequence aggregate cap ran after quadratic
//!   dedupe and a full join; schedule entry points never
//!   validated the policy; storage plans discarded chunk
//!   truncation and invented dedupe savings; sensitive
//!   store lines bypassed the load entry cap.

#[cfg(test)]
mod tests {
    use crate::model::{classify, looks_sensitive, Entry, History, Source};

    fn check(sens: &[&str], benign: &[&str]) {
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

    fn entry(id: u64, text: &str, created_unix: i64) -> Entry {
        Entry {
            id,
            text: text.into(),
            kind: classify(text),
            pinned: false,
            created_unix,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 1,
        }
    }

    #[test]
    fn invisible_format_chars_do_not_split_secret_keys() {
        check(
            &[
                "pass\u{fe0f}word = hunter2x",
                "pass\u{e0060}word = hunter2x",
                "pass\u{e007f}word = hunter2x",
                "pass\u{180e}word = hunter2x",
                "pass\u{17b4}word = hunter2x",
                "pass\u{17b5}word = hunter2x",
                "pass\u{115f}word = hunter2x",
                "pass\u{1160}word = hunter2x",
                "pass\u{3164}word = hunter2x",
                "pass\u{2800}word = hunter2x",
                "pass\u{fffc}word = hunter2x",
                "pass\u{ffa0}word = hunter2x",
                "api\u{fe0e}_key = abcdef1234567890",
                "p\u{1d43}ssword = hunter2x",
            ],
            &["pass\u{fe0f}word policy requires 12 characters"],
        );
    }

    #[test]
    fn comments_and_compound_operators_do_not_hide_assignments() {
        check(
            &[
                "password /* note */ = hunter2x",
                "password/**/ = hunter2x",
                "password /* multi\nline */ : hunter2x",
                "password // note\n= hunter2x",
                "password # note\n= hunter2x",
                "password <!-- x --> = hunter2x",
                "password += hunter2x",
                "password ?= hunter2x",
                "password ||= hunter2x",
                "api_key += abcdef1234567890",
                r"password\=hunter2x",
                r"password\:\ hunter2x",
                r"api_key\=abcdef1234567890",
            ],
            &[
                "password /* note */ policy is documented",
                "count += hunter2x",
                "the password field /* required */ is empty",
            ],
        );
    }

    #[test]
    fn glued_and_prose_secret_shapes_are_detected() {
        check(
            &[
                "pwd123 = hunter2x",
                "pwd1: hunter2x",
                "PIN is 1234",
                "the pin is 4821",
                "otp is 123456",
                "pwd is hunter2x",
                "the password for the wifi is hunter2x",
                "password for staging is hunter2x",
                "myPasswordIs hunter2x",
                "hunter2x is my password",
                "p a s s w o r d = hunter2x",
            ],
            &[
                "the pin is on the map",
                "pin is required to unlock the settings screen design",
                "password for the wifi is in the vault",
                "otp is sent by text message",
                "pwd is the print working directory command",
            ],
        );
    }

    #[test]
    fn entity_and_payment_shape_evasions_are_detected() {
        check(
            &[
                "&#112assword = hunter2x",
                "pass&#x77ord = hunter2x",
                "pass&#119ord = hunter2x",
                "4111.1111.1111.1111",
                "4111_1111_1111_1111",
                "de89370400440532013000",
                "de89 3704 0044 0532 0130 00",
                "gb29 nwbk 6016 1331 9268 19",
                "123 45 6789",
                "ssn 123 45 6789 on file",
            ],
            &[
                "version 4111.1111.1111.1112 released",
                "order 123 45 678 shipped",
                "de89 is a model number",
                "meeting room 123 45 seats",
            ],
        );
    }

    #[test]
    fn classify_deep_wrapping_does_not_bypass_sensitivity() {
        use crate::analytics::classify_deep;
        for wrapped in [
            "{\"api_key\": \"abcdef1234567890\"}",
            "[password = hunter2x]",
            "<password>hunter2x</password>",
            "{ghp_1234567890abcdef}",
        ] {
            assert!(classify_deep(wrapped).is_err(), "{wrapped}");
        }
        // Benign wrapped shapes still classify.
        assert!(classify_deep("{\"name\": \"release\"}").is_ok());
        assert!(classify_deep("[1, 2, 3]").is_ok());
        assert!(classify_deep("550e8400-e29b-41d4-a716-446655440000").is_ok());
    }

    #[test]
    fn history_report_sensitive_entries_contribute_counts_only() {
        use crate::insights::history_report;
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut h = History::default();
        h.entries = vec![entry(1, "release checklist", 1_000), entry(2, &secret, 500)];
        h.entries[1].copy_count = 7;
        let report = history_report(&h, 2_000);
        assert_eq!(report.total, 2);
        assert_eq!(report.sensitive, 1);
        // Breakdowns describe the non-sensitive entry only.
        assert_eq!(report.by_kind.iter().map(|r| r.count).sum::<usize>(), 1);
        assert_eq!(report.by_source.iter().map(|r| r.count).sum::<usize>(), 1);
        assert_eq!(report.age_buckets.iter().map(|b| b.count).sum::<usize>(), 1);
        assert_eq!(
            report.size_buckets.iter().map(|b| b.count).sum::<usize>(),
            1
        );
        assert_eq!(
            report.copy_buckets.iter().map(|b| b.count).sum::<usize>(),
            1
        );
        assert_eq!(report.oldest_unix, Some(1_000));
        assert_eq!(report.newest_unix, Some(1_000));
        assert_eq!(report.median_entry_bytes, "release checklist".len());
        assert_eq!(report.p95_entry_bytes, "release checklist".len());
        assert_eq!(report.never_copied, 0);
    }

    #[test]
    fn explain_query_never_echoes_sensitive_terms() {
        use crate::insights::explain_query;
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let explained = explain_query(&format!("{secret} {secret} -{secret}"));
        let rendered = format!("{explained:?}");
        assert!(!rendered.contains("ghp_"), "{rendered}");
        // Ordinary queries still explain verbatim in the
        // fields; Debug is counts-only (proof12).
        let plain = explain_query("release release -draft");
        assert!(plain.terms.iter().any(|t| t.value == "release"));
        assert!(!format!("{plain:?}").contains("release"));
        // Term flood is capped with a warning, not quadratic.
        let flood = (0..5_000)
            .map(|i| format!("-term{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let explained = explain_query(&flood);
        assert!(explained.terms.len() <= 128, "{}", explained.terms.len());
        assert!(
            explained.warnings.iter().any(|w| w.contains("truncated")),
            "{:?}",
            explained.warnings
        );
    }

    #[test]
    fn explain_match_sensitive_metadata_is_not_exact() {
        use crate::insights::explain_match;
        let secret = ["ghp", "_1234567890abcdef"].concat();
        let mut e = entry(1, &secret, 1_000);
        e.copy_count = 7;
        let explained = explain_match(&e, "minbytes:0 mincopies:0 minlines:0", false);
        let rendered = format!("{:?} {:?}", explained.reasons, explained.failures);
        assert!(!rendered.contains(&secret.len().to_string()), "{rendered}");
        assert!(!rendered.contains("7 times"), "{rendered}");
        // Round 10: metadata filters never match a
        // sensitive entry at all (exact-threshold oracle),
        // and explain agrees with search.
        assert!(!explained.matches);
    }

    #[test]
    fn html_report_multibyte_whitespace_does_not_panic() {
        use crate::insights::html_sanitize_report;
        for input in [
            "<a\u{a0}href=\"x\">y</a>",
            "<a\u{2003}href=\"x\">y</a>",
            "<p\u{3000}class=\"c\">y</p>",
        ] {
            let _ = html_sanitize_report(input);
        }
    }

    #[test]
    fn extreme_timestamps_do_not_overflow_analytics_or_forensics() {
        use crate::analytics::usage_analytics;
        use crate::forensics::{reconstruct_timeline, ForensicConfig};
        let mut h = History::default();
        h.entries = vec![
            entry(1, "alpha note", i64::MIN),
            entry(2, "bravo note", 0),
            entry(3, "charlie note", i64::MAX),
        ];
        let usage = usage_analytics(&h, 0);
        assert_eq!(usage.analysed, 3);
        let timeline = reconstruct_timeline(&h, ForensicConfig::default(), 0);
        assert_eq!(timeline.analysed, 3);
        let mean = timeline.inter_arrival.map(|i| i.mean_secs).unwrap_or(0.0);
        assert!(mean >= 0.0, "{mean}");
    }

    #[test]
    fn fingerprint_identical_entries_cluster_without_quadratic_pairs() {
        use crate::fingerprint::DedupeIndex;
        let mut h = History::default();
        h.entries = (0..4_000)
            .map(|i| entry(i + 1, "identical release note text", 1_000))
            .collect();
        let index = DedupeIndex::build(&h, 3);
        let report = index.clusters(0.7);
        assert!(
            report.candidate_pairs < 20_000,
            "{}",
            report.candidate_pairs
        );
        let clusters = report.clusters;
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].entry_ids.len(), 4_000);
    }

    #[test]
    fn grid_hand_built_tables_are_bounded_before_rendering() {
        use crate::grid::{dedupe_grid, grid_to_html, profile_grid};
        use crate::structured::Table;
        // Row flood: refused, not rendered then rejected.
        let big = Table {
            header: vec!["a".into()],
            rows: (0..100_000).map(|i| vec![format!("v{i}")]).collect(),
        };
        assert!(grid_to_html(&big).is_err());
        // Huge cell: refused before escaping allocates ~5x.
        let huge_cell = Table {
            header: vec!["a".into()],
            rows: vec![vec!["<".repeat(4_000_000)]],
        };
        assert!(grid_to_html(&huge_cell).is_err());
        // Profile sum must not report inf/NaN for finite cells.
        let nums = Table {
            header: vec!["n".into()],
            rows: vec![vec!["1e308".into()], vec!["1e308".into()]],
        };
        let profile = profile_grid(&nums);
        let summary = profile[0].summary();
        assert!(
            !summary.contains("inf") && !summary.contains("NaN"),
            "{summary}"
        );
        // Dedupe over many rows stays correct (and linear-ish).
        let dupes = Table {
            header: vec!["a".into()],
            rows: (0..20_000).map(|i| vec![format!("v{}", i % 10)]).collect(),
        };
        let (deduped, removed) = dedupe_grid(&dupes);
        assert_eq!(deduped.rows.len(), 10);
        assert_eq!(removed, 19_990);
    }

    #[test]
    fn announce_caps_are_honoured_at_zero_and_beyond() {
        use crate::announce::{
            audit_focus_order, plan_announcements, sanitize_spoken, AnnounceConfig, AnnounceEvent,
            TimedEvent,
        };
        assert_eq!(sanitize_spoken("hello world", 0), "");
        assert_eq!(sanitize_spoken("hello", 1).chars().count(), 1);
        // max_polite: 0 means no polite announcements pass
        // verbatim; they collapse to the summary.
        let events: Vec<TimedEvent> = (0..3)
            .map(|i| TimedEvent {
                at_ms: i * 10_000,
                event: AnnounceEvent::Copied { entry: None },
            })
            .collect();
        let plan = plan_announcements(
            &events,
            AnnounceConfig {
                max_polite: 0,
                ..AnnounceConfig::default()
            },
        );
        assert!(
            plan.announcements.len() <= 1,
            "{:?}",
            plan.announcements
                .iter()
                .map(|a| &a.text)
                .collect::<Vec<_>>()
        );
        // Focus audit must not report ok when labels beyond
        // the examined window are empty/duplicated.
        let mut labels: Vec<&str> = (0..600).map(|_| "same").collect();
        labels[599] = "";
        let audit = audit_focus_order(&labels);
        assert!(!audit.ok);
        assert!(audit.stops >= 600 || !audit.empty_labels.is_empty());
    }

    #[test]
    fn trf_values_cannot_inject_placeholders() {
        use crate::i18n::{trf, Locale};
        let out = trf(
            Locale::En,
            "copied_a11y",
            &[
                ("preview", "{count}"),
                ("kind", "text"),
                ("count", "999"),
                ("times", "times"),
            ],
        );
        assert!(out.starts_with("{count},"), "{out}");
        assert!(!out.contains("999, text"), "{out}");
    }

    #[test]
    fn transcribe_text_apis_refuse_sensitive_input_and_output() {
        use crate::transcribe::{
            from_nato, morse_timing, to_braille, to_morse, to_nato, transcribe_text, TranscribeMode,
        };
        let secret = "api_key = abc123secretvalue";
        assert!(transcribe_text(secret, TranscribeMode::Nato).is_err());
        assert!(to_morse("password=hunter2secret").is_err());
        assert!(to_braille(secret, false).is_err());
        assert!(to_nato(secret).is_err());
        assert!(morse_timing(secret, 20, None).is_err());
        // Decoding must not reconstruct a secret either:
        // NATO words spelling an assignment refuse on output.
        let nato = to_nato("release note").unwrap().output;
        assert!(from_nato(&nato).is_ok());
        let spelled =
            "alfa papa india underscore kilo echo yankee equals alfa bravo charlie one two three";
        assert!(from_nato(spelled).is_err());
    }

    #[test]
    fn render_vcard_checks_phones_urls_and_sizes() {
        use crate::cards::{render_vcard, VCard};
        let mut card = VCard::default();
        card.phones = vec!["-----BEGIN PRIVATE KEY----- abc".into()];
        assert!(render_vcard(&card).is_err());
        let mut card = VCard::default();
        card.urls = vec!["https://x.example/?api_key=abc123secretvalue".into()];
        assert!(render_vcard(&card).is_err());
        let mut card = VCard::default();
        card.phones = vec!["1".repeat(100_000)];
        assert!(render_vcard(&card).is_err());
        let mut card = VCard::default();
        card.emails = vec!["a".repeat(100_000)];
        assert!(render_vcard(&card).is_err());
        // Summary must not echo a sensitive name verbatim.
        let mut card = VCard::default();
        card.full_name = "password=hunter2secret".into();
        assert!(!card.summary().contains("hunter2secret"));
    }

    #[test]
    fn card_datetime_pub_fields_do_not_panic_or_render_invalid() {
        use crate::cards::{render_icalendar, CalendarEvent, CardDateTime};
        let huge = CardDateTime {
            year: i64::MAX,
            month: u32::MAX,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            utc: true,
            date_only: false,
        };
        let _ = huge.seconds_until(&huge);
        let bad = CardDateTime {
            year: 2026,
            month: 13,
            day: 99,
            hour: 99,
            minute: 99,
            second: 99,
            utc: true,
            date_only: false,
        };
        let event = CalendarEvent {
            start: Some(bad),
            ..CalendarEvent::default()
        };
        assert!(render_icalendar(&event).is_err());
        assert!(event.duration_secs().is_none() || event.end.is_none());
    }

    #[test]
    fn rrule_and_icalendar_are_not_lossy_or_truncated() {
        use crate::cards::{parse_icalendar, parse_rrule};
        assert!(parse_rrule("FREQ=MONTHLY;BYMONTHDAY=15;BYMONTH=3").is_err());
        assert!(parse_rrule("FREQ=DAILY;BYDAY=ZZZZ,99").is_err());
        assert!(parse_rrule("FREQ=DAILY;FREQ=WEEKLY;COUNT=1;COUNT=99").is_err());
        assert!(parse_rrule("FREQ=DAILY;BYDAY=MO,WE").is_ok());
        assert!(parse_icalendar(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:u\r\nDTSTART:20260101T090000Z\r\nSUMMARY:Hi"
        )
        .is_err());
    }

    #[test]
    fn crdt_sensitive_tombstone_is_not_exported() {
        use crate::crdtmerge::{content_key, merge_replicas, ReplicaState, Tombstone};
        use crate::syncproto::VectorClock;
        let secret = "-----BEGIN PRIVATE KEY----- abc";
        let left = ReplicaState {
            device: "left".into(),
            clock: VectorClock::new(),
            entries: vec![entry(1, secret, 1_000)],
            tombstones: vec![Tombstone::new(secret, 1, VectorClock::new())],
        };
        let right = ReplicaState {
            device: "right".into(),
            clock: VectorClock::new(),
            entries: Vec::new(),
            tombstones: Vec::new(),
        };
        let outcome = merge_replicas(&left, &right).unwrap();
        assert!(outcome.entries.is_empty());
        assert!(
            !outcome
                .tombstones
                .iter()
                .any(|t| t.key == content_key(secret)),
            "sensitive tombstone key exported"
        );
        // from_history likewise drops tombstones matching
        // sensitive entries in the history.
        let mut h = History::default();
        h.entries = vec![entry(1, secret, 1_000)];
        let state = ReplicaState::from_history(
            "dev",
            &h,
            VectorClock::new(),
            vec![Tombstone::new(secret, 1, VectorClock::new())],
        );
        assert!(state.tombstones.is_empty());
    }

    #[test]
    fn cron_full_set_day_fields_are_unrestricted() {
        use crate::cronlite::CronExpr;
        // 2024-01-01 00:00 UTC is a Monday; next Monday-only
        // fire after it is 2024-01-08, and spelling the
        // day-of-month field as a full set must not flip
        // the OR rule to daily.
        let after = 1_704_067_200;
        let plain = CronExpr::parse("0 0 * * mon").unwrap().next_after(after);
        for expr in ["0 0 */1 * mon", "0 0 1-31 * mon"] {
            assert_eq!(
                CronExpr::parse(expr).unwrap().next_after(after),
                plain,
                "{expr}"
            );
        }
        let fifteenth = CronExpr::parse("0 0 15 * *").unwrap().next_after(after);
        assert_eq!(
            CronExpr::parse("0 0 15 * */1").unwrap().next_after(after),
            fifteenth
        );
        assert_eq!(
            CronExpr::parse("0 0 15 * 0-6").unwrap().next_after(after),
            fifteenth
        );
    }

    #[test]
    fn journal_snapshot_bounds_count_and_invariants() {
        use crate::journal::{Journal, JournalOp};
        // Entry-count flood with tiny texts.
        let removed: Vec<(usize, Entry)> = (0..50_000)
            .map(|i| (i, entry(i as u64 + 1, "x", 1_000)))
            .collect();
        let mut journal = Journal::new();
        assert!(journal
            .record(JournalOp::ClearedUnpinned { removed })
            .is_err());
        // Invariant violations refuse at record.
        let mut bad = entry(0, "", 1_000);
        bad.pinned = true;
        let mut journal = Journal::new();
        assert!(journal
            .record(JournalOp::ClearedUnpinned {
                removed: vec![(0, bad)]
            })
            .is_err());
        let huge = entry(1, &"y".repeat(300_000), 1_000);
        assert!(journal
            .record(JournalOp::Added {
                entry: huge,
                index: 0
            })
            .is_err());
    }

    #[test]
    fn lineage_topo_parallel_edges_and_sensitive_upgrade() {
        use crate::lineage::{DerivationKind, Lineage};
        let mut g = Lineage::new();
        g.add_node(1, None, false).unwrap();
        g.add_node(2, None, false).unwrap();
        g.add_edge(1, 2, DerivationKind::Transform, 0).unwrap();
        g.add_edge(1, 2, DerivationKind::Merge, 0).unwrap();
        let order = g.topological_order();
        assert_eq!(order.len(), 2, "{order:?}");
        // Upgrading a parent to sensitive must not leave a
        // non-redacted derivation in place.
        g.add_node(1, None, true).unwrap();
        assert!(
            g.edges()
                .iter()
                .all(|e| e.parent != 1 || e.kind == DerivationKind::RedactedCopy),
            "non-redacted edge from sensitive parent retained"
        );
        // Summary over a long chain stays correct.
        let mut chain = Lineage::new();
        for i in 1..=2_000u64 {
            chain.add_node(i, None, false).unwrap();
        }
        for i in 1..2_000u64 {
            chain
                .add_edge(i, i + 1, DerivationKind::Transform, 0)
                .unwrap();
        }
        assert_eq!(chain.summary().max_depth, 1_999);
        assert_eq!(chain.depth(2_000), 1_999);
    }

    #[test]
    fn paste_sequence_aggregate_cap_is_enforced_during_planning() {
        use crate::paste::{plan_paste_sequence, PasteSequenceOptions, PasteTarget};
        let entries: Vec<Entry> = (0..20)
            .map(|i| entry(i + 1, &format!("{}{i:06}", "word ".repeat(60_000)), 1_000))
            .collect();
        let refs: Vec<&Entry> = entries.iter().collect();
        assert!(plan_paste_sequence(
            &refs,
            PasteTarget::PlainText,
            PasteSequenceOptions::default()
        )
        .is_err());
    }

    #[test]
    fn schedule_entry_validates_policy() {
        use crate::schedule::{in_quiet_hours, schedule_entry, SchedulePolicy};
        let policy = SchedulePolicy {
            quiet: Some((0, 1439)),
            utc_offset_secs: i64::MAX,
            ..SchedulePolicy::default()
        };
        // Proof17: an out-of-range UTC offset is refused
        // by validated() instead of silently clamped, so
        // the hostile policy errors rather than scheduling
        // under a different offset than requested.
        assert!(schedule_entry(
            &policy,
            &entry(1, "hello note", 1_700_000_000),
            1_700_000_000,
        )
        .is_err());
        let degenerate = SchedulePolicy {
            quiet: Some((600, 600)),
            ..SchedulePolicy::default()
        };
        assert!(!in_quiet_hours(&degenerate, 0));
        assert!(!in_quiet_hours(&degenerate, 36_000));
    }

    #[test]
    fn storage_plan_reports_chunk_truncation() {
        use crate::storage::{plan_storage, ChunkConfig, TierPolicy};
        let text: String = (0..500_000).map(|i| format!("block{i:08} ")).collect();
        let mut h = History::default();
        h.entries = vec![entry(1, &text[..5 * 1024 * 1024], 1_700_000_000)];
        let plan = plan_storage(
            &h,
            &ChunkConfig::fixed(64),
            &TierPolicy::default(),
            1_700_000_000,
        )
        .unwrap();
        assert!(plan.truncated, "chunk truncation not reported");
        assert!(
            plan.dedupe_savings_bytes < 1_048_576,
            "invented savings {}",
            plan.dedupe_savings_bytes
        );
    }

    #[test]
    fn persist_sensitive_lines_count_toward_load_cap() {
        use crate::persist::deserialize_history_with_report;
        let secret = ["ghp", "_1234567890abcdefghij"].concat();
        let text = format!(
            "crabby-clipboard-history 2\n{}",
            format!("entry 1 0 0 0 captured {secret}\n").repeat(20_000)
        );
        let report = deserialize_history_with_report(&text).unwrap();
        // Beyond the 5,000-entry consideration cap, lines
        // are skipped as over-cap, not each fully scanned
        // and counted as sensitive drops.
        assert!(
            report.sensitive_dropped <= 5_000,
            "sensitive_dropped {}",
            report.sensitive_dropped
        );
        assert!(report.skipped_total >= 15_000);
    }
}
