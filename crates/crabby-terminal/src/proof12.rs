//! Proof/depth round 12: hostile/false-ready seams rounds
//! 2-11 left behind. 28 seeded proof12_* tests, 28/28
//! verified failing on the proof-11 tree, then fixed
//! fail-closed. Themes: damage span growth via scroll,
//! reflow planned-row cap, KMP+capped plain search,
//! scrollback-index live degradation recovery, mono
//! contrast repair, DEL/C1 grid cells, canonical scrollback
//! archive stored form, strict SGR operands, forged
//! Sequence/StreamEvent revalidation, scanner DEL/
//! intermediate agreement, restore split/cap/forged-plan
//! checks, executable file: extensions, canonical tmux
//! layout, forged font coverage / backpressure fields, snippet
//! separator injection, OSC 8 eviction span fabrication,
//! regex inline-flag scoping, media extent widening,
//! forged rect-op ESC, modified keypad literal drop,
//! DEC-macro host-state gate, mux passthrough EscapeOther.
//! Chief-calls are listed in the commit body.

#[cfg(test)]
mod tests {
    #[test]
    fn proof12_damage_scroll_cannot_grow_spans_past_row_cap() {
        use crate::damage::{DamageRect, DamageTracker};
        let mut t = DamageTracker::new(80, 24);
        let _ = t.plan_frame();
        for i in 0..600 {
            t.mark_rect(DamageRect::new(0, 0, 80, 24));
            let dy = if i % 2 == 0 { -1 } else { 1 };
            t.mark_scroll(DamageRect::new(10, 0, 10, 24), dy);
        }
        assert!(
            t.pending_spans() <= 256 * 24,
            "spans grew to {}",
            t.pending_spans()
        );
    }

    #[test]
    fn proof12_reflow_planned_rows_capped_and_reported() {
        use crate::reflow_plan::{plan_reflow, Anchor, GridRow, TrailingPolicy};
        let rows: Vec<GridRow> = (0..30_000)
            .map(|_| GridRow::new("a".repeat(40), false))
            .collect();
        let plan = plan_reflow(
            &rows,
            40,
            1,
            24,
            Anchor { row: 0, col: 0 },
            &[],
            TrailingPolicy::TrimLastRow,
        );
        assert!(plan.rows.len() <= 1_000_000, "rows {}", plan.rows.len());
        assert!(plan.truncated, "cap must be reported");
        assert!(plan.dropped_rows > 0);
    }

    #[test]
    fn proof12_search_plain_matches_capped() {
        use crate::search::{find_matches, find_matches_with, SearchOptions};
        let lines = vec!["a".repeat(200_000)];
        let hits = find_matches(&lines, "a");
        assert!(hits.len() <= 100_000, "hits {}", hits.len());
        // Whole-word still exact after the cap/KMP rework.
        let lines = vec!["cat scatter cat".to_string()];
        let hits = find_matches_with(
            &lines,
            "cat",
            SearchOptions {
                whole_word: true,
                ..Default::default()
            },
        );
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[1].col, 12);
    }

    #[test]
    fn proof12_scrollback_index_recovers_after_eviction() {
        use crate::scrollback_index::{QueryPlan, ScrollbackIndex, MAX_INDEXED_LINES};
        let mut idx = ScrollbackIndex::new();
        for _ in 0..MAX_INDEXED_LINES {
            idx.append_line("");
        }
        idx.drop_oldest(MAX_INDEXED_LINES);
        let _ = idx.compact();
        idx.append_line("hello world");
        assert!(!idx.stats().degraded, "stats {:?}", idx.stats());
        assert_eq!(idx.stats().lines_indexed, 1);
        match idx.plan_query("hello") {
            QueryPlan::Candidates(ids) => assert_eq!(ids.len(), 1),
            other => panic!("expected candidates, got {other:?}"),
        }
    }

    #[test]
    fn proof12_color_quantize_mono_repair_stays_mono() {
        use crate::color_quantize::{plan_pair, ColorDepth};
        use crate::color_scheme::Rgb;
        let plan = plan_pair(Rgb::WHITE, Rgb::WHITE, ColorDepth::Mono, 4.5);
        assert!(
            plan.fg.shown == Rgb::BLACK || plan.fg.shown == Rgb::WHITE,
            "mono fg invented {:?}",
            plan.fg.shown
        );
        assert!(
            plan.bg.shown == Rgb::BLACK || plan.bg.shown == Rgb::WHITE,
            "mono bg invented {:?}",
            plan.bg.shown
        );
        assert_eq!(plan.fg.index, None);
        assert_eq!(plan.bg.index, None);
    }

    #[test]
    fn proof12_grid_codec_refuses_del_and_c1_cells() {
        use crate::grid_codec::{encode_keyframe, Cell, Grid};
        for ch in ['\u{7f}', '\u{80}', '\u{9b}', '\u{9d}'] {
            let grid = Grid {
                cols: 1,
                rows: 1,
                cells: vec![Cell { ch, style: 0 }],
                cursor: (0, 0),
            };
            assert!(encode_keyframe(&grid).is_err(), "{ch:?} encoded");
        }
    }

    #[test]
    fn proof12_scrollback_archive_refuses_noncanonical_payload() {
        use crate::scrollback_codec::{compress_block, Archive};
        fn archive_with_payload(raw: &[u8]) -> Vec<u8> {
            let encoded = compress_block(raw).unwrap();
            let mut out = b"CSB2".to_vec();
            out.push(1); // one block
            out.push(0); // truncated_lines (proof24)
            out.push(0); // dropped_lines
            out.push(0); // first_line
            out.push(1); // line_count
            out.push(raw.len() as u8); // orig_bytes (small payloads)
            out.push(encoded.len() as u8); // encoded_bytes
            out.extend_from_slice(&encoded);
            out
        }
        for raw in [
            b"\xff\x1b[31m\n".as_slice(),
            b"bad\x1b[31m\n".as_slice(),
            b"bad\\x\n".as_slice(),
            b"trail\\\n".as_slice(),
            b"raw\rreturn\n".as_slice(),
        ] {
            assert!(
                Archive::from_bytes(&archive_with_payload(raw)).is_err(),
                "{raw:?} accepted"
            );
        }
        // Ingest of a control-bearing line still round-trips
        // through the crate's own archive bytes.
        let archive = Archive::from_lines(&["a\x1bb"]);
        let bytes = archive.to_bytes();
        let back = Archive::from_bytes(&bytes).expect("own archive parses");
        assert_eq!(back.line(0).unwrap(), "a\x1bb");
    }

    #[test]
    fn proof12_vt_sgr_refuses_clamped_and_extra_operands() {
        use crate::vt::{parse_sgr, scan, SgrAttribute};
        let attrs = |input: &[u8]| {
            let report = scan(input);
            parse_sgr(input, &report.sequences[0])
        };
        // Out-of-range colour components are Unknown, not
        // clamped to 255, and following params still parse.
        let got = attrs(b"\x1b[38;5;300;1m");
        assert_eq!(got[0], SgrAttribute::Unknown(38), "{got:?}");
        assert!(got.contains(&SgrAttribute::Bold), "{got:?}");
        let got = attrs(b"\x1b[38;2;999;0;0m");
        assert_eq!(got, vec![SgrAttribute::Unknown(38)], "{got:?}");
        // Semicolon form has no colour-space slot to skip.
        let got = attrs(b"\x1b[38;2;;255;0;0m");
        assert_eq!(got, vec![SgrAttribute::Unknown(38)], "{got:?}");
        // Colon form: exact arity, colour-space slot empty/0.
        for input in [
            b"\x1b[38:5:1:999m".as_slice(),
            b"\x1b[38:2:65535:1:2:3m".as_slice(),
            b"\x1b[38:2::1:2:300m".as_slice(),
        ] {
            assert_eq!(attrs(input), vec![SgrAttribute::Unknown(38)], "{input:?}");
        }
        // Underline style is 0..=5, exactly one sub-parameter.
        for input in [
            b"\x1b[4:9m".as_slice(),
            b"\x1b[4:m".as_slice(),
            b"\x1b[4:3:1m".as_slice(),
        ] {
            assert_eq!(attrs(input), vec![SgrAttribute::Unknown(4)], "{input:?}");
        }
        assert_eq!(attrs(b"\x1b[4:3m"), vec![SgrAttribute::UnderlineStyle(3)]);
    }

    #[test]
    fn proof12_vt_forged_sequence_not_trusted() {
        use crate::vt::{parse_sgr, Risk, Sequence, SequenceKind};
        // Forged Sgr pointing at non-CSI bytes is not a reset.
        let forged = Sequence {
            kind: SequenceKind::Sgr,
            start: 0,
            end: 5,
            final_byte: Some(b'm'),
            private_marker: None,
            osc_command: None,
            osc_subform: None,
            intermediates: Vec::new(),
            truncated: false,
        };
        assert!(parse_sgr(b"hello", &forged).is_empty());
        // Forged Text carrying a clipboard command number.
        let forged = Sequence {
            kind: SequenceKind::Text,
            start: 0,
            end: 2,
            final_byte: None,
            private_marker: None,
            osc_command: Some(52),
            osc_subform: None,
            intermediates: Vec::new(),
            truncated: false,
        };
        assert_eq!(forged.risk(), Risk::Malformed);
        assert!(forged.csi_params(b"\x1b[31m").is_empty());
        // Forged Clipboard pointing at CSI bytes has no payload.
        let forged = Sequence {
            kind: SequenceKind::Clipboard,
            start: 0,
            end: 5,
            final_byte: None,
            private_marker: None,
            osc_command: Some(52),
            osc_subform: None,
            intermediates: Vec::new(),
            truncated: false,
        };
        assert!(forged.string_payload(b"\x1b[31m").is_empty());
        // Reversed range is malformed, never benign.
        let forged = Sequence {
            kind: SequenceKind::Text,
            start: 5,
            end: 2,
            final_byte: None,
            private_marker: None,
            osc_command: None,
            osc_subform: None,
            intermediates: Vec::new(),
            truncated: false,
        };
        assert_eq!(forged.risk(), Risk::Malformed);
    }

    #[test]
    fn proof12_vt_stream_forged_event_not_trusted() {
        use crate::vt::{Risk, SequenceKind};
        use crate::vt_stream::{StreamEvent, StringKind};
        // Stored kind says Text; fields say DA query.
        let ev = StreamEvent::Csi {
            kind: SequenceKind::Text,
            private_marker: None,
            params: Vec::new(),
            intermediates: Vec::new(),
            final_byte: b'c',
            truncated: false,
        };
        assert_eq!(ev.kind(), SequenceKind::Query);
        assert_eq!(ev.risk(), Risk::Sensitive);
        // Stored kind says Text; payload is OSC 52.
        let ev = StreamEvent::Str {
            kind: SequenceKind::Text,
            string_kind: StringKind::Osc,
            osc_command: Some(52),
            payload: b"52;c;AAAA".to_vec(),
            dropped: 0,
        };
        assert_eq!(ev.kind(), SequenceKind::Clipboard);
        assert_eq!(ev.risk(), Risk::Sensitive);
        // Text event carrying ESC / invalid UTF-8 is malformed.
        assert_eq!(
            StreamEvent::Text(b"a\x1b]52;c;x".to_vec()).risk(),
            Risk::Malformed
        );
        assert_eq!(
            StreamEvent::Text(vec![0xff]).kind(),
            SequenceKind::Malformed
        );
        // Ordinary non-ASCII text is Text: its UTF-8
        // continuation bytes fall in the C1 byte range, so
        // validation must be per decoded char. Decoded C1
        // controls and DEL stay Malformed.
        for text in ["é", "€", "héllo — wörld ✓"] {
            assert_eq!(
                StreamEvent::Text(text.as_bytes().to_vec()).kind(),
                SequenceKind::Text,
                "{text:?} misclassified"
            );
        }
        for text in ["a\u{85}b", "a\u{9f}b", "a\u{7f}b", "a\tb"] {
            assert_eq!(
                StreamEvent::Text(text.as_bytes().to_vec()).kind(),
                SequenceKind::Malformed,
                "{text:?} accepted as text"
            );
        }
        assert_eq!(StreamEvent::Control(b'a').risk(), Risk::Malformed);
        assert_eq!(StreamEvent::InvalidBytes(0).risk(), Risk::Malformed);
    }

    #[test]
    fn proof12_vt_scanners_agree_on_del_and_intermediates() {
        use crate::vt::{scan, SequenceKind};
        use crate::vt_stream::classify_in_chunks;
        // DEL is ECMA-48 padding inside CSI/escape in both.
        let input = b"\x1b[3\x7f1m\x1b(\x7fB";
        let kinds: Vec<_> = scan(input).sequences.iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            vec![SequenceKind::Sgr, SequenceKind::Charset],
            "{kinds:?}"
        );
        assert_eq!(classify_in_chunks(input, 1), kinds);
        // Five intermediates: same verdict in both scanners.
        let input = b"\x1b((((((B";
        let kinds: Vec<_> = scan(input).sequences.iter().map(|s| s.kind).collect();
        assert_eq!(classify_in_chunks(input, 3), kinds, "one-shot {kinds:?}");
        assert!(!kinds.contains(&SequenceKind::Malformed), "{kinds:?}");
    }

    #[test]
    fn proof12_restore_split_cwd_and_cap_checked() {
        use crate::panes::{PaneFocus, SplitLayout, SplitOrientation};
        use crate::persistence::{SessionState, SplitState, TabState};
        use crate::profiles::ProfileKind;
        use crate::workspace_restore::{plan_restore, RestoreFacts, RestoreStep};
        use std::path::PathBuf;
        let tab = |cwd: &str| TabState {
            profile: ProfileKind::Bash,
            cwd: PathBuf::from(cwd),
            title: String::new(),
            custom_title: false,
        };
        let mut state = SessionState::new(vec![tab("/home")], 0);
        state.split = Some(SplitState {
            layout: SplitLayout {
                orientation: SplitOrientation::SideBySide,
                ratio: 0.5,
                focus: PaneFocus::Primary,
            },
            secondary: tab("/gone"),
        });
        let mut facts = RestoreFacts::new(PathBuf::from("/fallback"));
        facts.existing_dirs.insert(PathBuf::from("/home"));
        facts.existing_dirs.insert(PathBuf::from("/fallback"));
        facts.immediate_cap = 1;
        let plan = plan_restore(&state, &facts).unwrap();
        // Split cwd is gone: it must not silently spawn there,
        // and the immediate cap (1) must not be exceeded by
        // active+split.
        assert!(
            plan.spawn_now <= 1,
            "spawn_now {} steps {:?}",
            plan.spawn_now,
            plan.steps
        );
        assert!(
            !plan
                .steps
                .iter()
                .any(|s| matches!(s, RestoreStep::RestoreSplit { .. }))
                || plan.fallback_cwds > 0,
            "split restored into gone cwd without fallback: {plan:?}"
        );
        // Empty fallback dir is not a spawnable directory.
        let state = SessionState::new(vec![tab("/gone")], 0);
        let facts = RestoreFacts::new(PathBuf::new());
        let plan = plan_restore(&state, &facts).unwrap();
        assert_eq!(plan.spawn_now, 0, "{plan:?}");
        assert_eq!(plan.skipped, 1, "{plan:?}");
    }

    #[test]
    fn proof12_restore_diff_and_confirmation_not_forged() {
        use crate::persistence::{SessionState, TabState};
        use crate::profiles::ProfileKind;
        use crate::workspace_restore::{
            diff_sessions, needs_confirmation, RestorePlan, RestoreStep, SessionDiff,
        };
        use std::path::PathBuf;
        let tab = TabState {
            profile: ProfileKind::Bash,
            cwd: PathBuf::from("/home"),
            title: String::new(),
            custom_title: false,
        };
        let mut current = SessionState::new(vec![tab.clone()], 0);
        let mut saved = SessionState::new(vec![tab], 0);
        current.font_size = 12.0;
        saved.font_size = f32::NAN;
        let diff = diff_sessions(&current, &saved);
        assert!(diff.font_changes, "NaN font diff hidden");
        // Forged plan: counts say nothing, steps spawn many.
        let plan = RestorePlan {
            tabs: Vec::new(),
            steps: (0..10).map(RestoreStep::SpawnTab).collect(),
            spawn_now: 0,
            deferred: 0,
            skipped: 0,
            fallback_cwds: 0,
            est_memory_bytes: 0,
            warnings: Vec::new(),
        };
        assert!(needs_confirmation(&SessionDiff::default(), &plan));
    }

    #[test]
    fn proof12_link_policy_executable_extensions() {
        use crate::link_policy::{plan_link_open, Risk, Verdict};
        for uri in [
            "file:///tmp/evil.lnk",
            "file:///tmp/evil.hta",
            "file:///tmp/evil.js",
            "file:///tmp/evil.url",
            "file:///tmp/evil.psm1",
            "file:///tmp/evil.vbs",
            "file:///tmp/evil.msc",
            "file:///tmp/evil.desktop",
            "file:///tmp/evil.exe%20",
            "file:///tmp/evil.exe%09",
        ] {
            let plan = plan_link_open(uri, "");
            assert_ne!(plan.verdict, Verdict::Open, "{uri} planned open");
            assert!(
                plan.risks.contains(&Risk::FileExecutableOrNetwork),
                "{uri} risks {:?}",
                plan.risks
            );
        }
    }

    #[test]
    fn proof12_sgr_state_colours_space_slot_checked() {
        use crate::sgr_state::parse_params;
        assert!(parse_params("38:2:65535:1:2:3").is_err());
        assert!(parse_params("38:2:1:1:2:3").is_err());
        assert!(parse_params("38:2::1:2:3").is_ok());
        assert!(parse_params("38:2:0:1:2:3").is_ok());
    }

    #[test]
    fn proof12_font_fallback_forged_coverage() {
        use crate::font_fallback::FontFace;
        let face = FontFace {
            name: "x".into(),
            coverage: vec![(0x61, 0x61), (0x30, 0x39)],
            colour_emoji: false,
            double_width: false,
        };
        assert!(face.covers('0'));
        assert!(face.covers('a'));
        assert!(!face.covers('b'));
        // Inverted / out-of-range ranges from the constructor
        // do not claim coverage.
        let face = FontFace::new("x", vec![(0x11_0000, 0x12_0000)], false, false);
        assert!(!face.covers('a'));
    }

    #[test]
    fn proof12_flow_control_forged_backpressure() {
        use crate::flow_control::{Backpressure, ReaderAction};
        let mut bp = Backpressure::default();
        bp.high_water_bytes = 0;
        bp.low_water_bytes = usize::MAX;
        bp.chunk_bytes = usize::MAX;
        bp.min_chunk_bytes = usize::MAX;
        bp.max_chunk_bytes = 0;
        let _ = bp.on_queue_depth(0);
        assert!(bp.chunk_bytes <= 1024 * 1024, "chunk {}", bp.chunk_bytes);
        assert!(bp.high_water_bytes >= 16 * 1024);
        assert!(bp.low_water_bytes < bp.high_water_bytes);
        let _ = bp.on_queue_depth(usize::MAX);
        assert!(matches!(
            bp.on_queue_depth(0),
            ReaderAction::Resume | ReaderAction::Read
        ));
    }

    #[test]
    fn proof12_mux_layout_canonical_numbers() {
        use crate::mux_layout::{layout_checksum, parse_layout};
        assert!(parse_layout("080x24,0,0").is_err());
        assert!(parse_layout(" 80x24,0,0 ").is_err());
        assert!(parse_layout("80x24,00,0").is_err());
        let body = "80x24,0,0";
        let upper = format!("{:04X},{}", layout_checksum(body), body);
        // Only meaningful when the checksum has a hex letter;
        // construct one by trying widths until it does.
        let mut checked = false;
        for w in 10..200 {
            let body = format!("{w}x24,0,0");
            let sum = layout_checksum(&body);
            if format!("{sum:04x}")
                .chars()
                .any(|c| c.is_ascii_alphabetic())
            {
                let upper = format!("{sum:04X},{body}");
                assert!(parse_layout(&upper).is_err(), "{upper} accepted");
                checked = true;
                break;
            }
        }
        assert!(checked);
        let _ = upper;
        assert!(parse_layout(body).is_ok());
    }

    #[test]
    fn proof12_codecs_refuse_overlong_varints() {
        use crate::grid_codec::{crc32, decode_frame, encode_keyframe, Grid};
        // Grid frame: re-encode a varint field overlong and
        // fix the CRC; canonical decoder must still refuse.
        let grid = Grid::from_lines(&["A"], 1);
        let (frame, _) = encode_keyframe(&grid).unwrap();
        // Frame layout: magic(4) kind(1) ... crc(4) at end.
        // Find a single-byte varint we can pad: cols=1 at
        // offset 5 (after magic+kind) in the current format;
        // verify by decoding the padded variant only if the
        // byte there is 1.
        assert_eq!(frame[5], 1, "frame layout changed: {frame:?}");
        let mut padded = frame[..5].to_vec();
        padded.extend_from_slice(&[0x81, 0x00]); // overlong 1
        padded.extend_from_slice(&frame[6..frame.len() - 4]);
        let crc = crc32(&padded);
        padded.extend_from_slice(&crc.to_le_bytes());
        assert!(decode_frame(&padded).is_err(), "overlong varint accepted");
    }

    #[test]
    fn proof12_scrollback_index_merge_and_candidate_runs() {
        use crate::scrollback_index::{candidate_runs, ScrollbackIndex};
        // Unsorted/duplicate candidate ids still produce
        // sorted, merged runs.
        assert_eq!(
            candidate_runs(&[3, 1, 2, 2, 7, 5]),
            vec![(1, 3), (5, 5), (7, 7)]
        );
        // Merging an index whose degraded lines were evicted
        // does not poison the merged index forever.
        let mut a = ScrollbackIndex::new();
        a.append_line("alpha beta");
        let mut b = ScrollbackIndex::new();
        b.append_line(&"x".repeat(9000)); // truncated -> degraded
        b.drop_oldest(1);
        a.merge(&b);
        assert!(!a.stats().degraded, "stats {:?}", a.stats());
    }

    #[test]
    fn proof12_snippets_indented_separator_not_injection() {
        use crate::snippets::{Snippet, SnippetLibrary};
        let mut lib = SnippetLibrary::new();
        lib.add(Snippet::new("a", "echo hi\n ---\nname: evil\nbody:\necho pwned").unwrap())
            .unwrap();
        let (back, _) = SnippetLibrary::from_text(&lib.to_text());
        assert_eq!(back.len(), 1, "record injection via indented ---");
    }

    #[test]
    fn proof12_osc8_evict_active_link_no_fabricated_span() {
        use crate::osc8_registry::Osc8Registry;
        let mut reg = Osc8Registry::new();
        reg.open("id=x", "https://a.b", 10, 50);
        reg.evict_before(11);
        reg.close(0, 60);
        assert!(
            reg.spans()
                .iter()
                .all(|s| !(s.row == 0 && s.col_start == 50)),
            "fabricated span {:?}",
            reg.spans()
        );
    }

    #[test]
    fn proof12_regex_inline_flag_scoped_to_group() {
        use crate::regex::Regex;
        let re = Regex::new(r"((?i)a)b", false).unwrap();
        assert_eq!(re.search_from(&['A', 'B'], 0), None);
        assert_eq!(re.search_from(&['A', 'b'], 0), Some((0, 2)));
    }

    #[test]
    fn proof12_media_extent_unknown_region_not_full_display() {
        use crate::leap17::media_copy::{extent_lines, Extent};
        let display = ["one", "two", "three"];
        assert!(extent_lines(&display, Extent::ScrollingRegion, None).is_empty());
        assert_eq!(extent_lines(&display, Extent::FullDisplay, None).len(), 3);
    }

    #[test]
    fn proof12_rect_ops_forged_fill_no_raw_esc() {
        use crate::leap15::rect_ops::{Cell, Rect, RectGrid, RectOp};
        let mut g = RectGrid::new(4, 2);
        g.apply(&RectOp::Fill {
            rect: Rect::new(1, 1, 1, 4),
            ch: '\x1b',
        });
        assert!(!g.row_text(1).contains('\x1b'), "{:?}", g.row_text(1));
        g.set(
            1,
            1,
            Cell {
                ch: '\x1b',
                protected: false,
            },
        );
        assert!(!g.row_text(1).contains('\x1b'));
    }

    #[test]
    fn proof12_legacy_keypad_modified_not_bare_literal() {
        use crate::leap16::legacy_keys::{encode, mods, LegacyKey, LegacyModes};
        let modes = LegacyModes {
            application_cursor: false,
            application_keypad: true,
        };
        assert_eq!(encode(LegacyKey::KeypadOp('\r'), mods::CTRL, modes), None);
        assert_eq!(encode(LegacyKey::KeypadDigit(7), mods::CTRL, modes), None);
        assert!(encode(LegacyKey::KeypadOp('\r'), 0, modes).is_some());
    }

    #[test]
    fn proof12_dec_macro_host_state_gate_padded_and_apc() {
        use crate::leap20::dec_macro::{
            expand, DefineKind, DefineRequest, InvokePolicy, MacroStore,
        };
        for text in [
            b"\x1b]052;c;AAAA\x07".as_slice(),
            b"\x1b_Gi=1;AAAA\x1b\\".as_slice(),
            b"\x1b]0;title\x07".as_slice(),
            b"\x1b]8;;https://a.b\x07x".as_slice(),
        ] {
            let mut store = MacroStore::new();
            store.apply(&DefineRequest {
                id: 1,
                kind: DefineKind::Define,
                text: text.to_vec(),
            });
            let policy = InvokePolicy {
                allow_invoke: true,
                allow_host_state: false,
            };
            assert!(expand(&store, 1, &policy).is_err(), "{text:?} expanded");
        }
    }

    #[test]
    fn proof12_mux_passthrough_escape_other_not_low() {
        use crate::leap19::mux_passthrough::{encode, evaluate, Decision, MuxKind, Policy};
        for inner in [b"\x1b[!p".as_slice(), b"\x1b#8".as_slice()] {
            let wire = encode(MuxKind::Tmux, inner).unwrap();
            assert!(
                matches!(evaluate(&wire, &Policy::default()), Decision::Deny(_)),
                "{inner:?} forwarded by default"
            );
        }
        // Save-cursor remains forwardable.
        let wire = encode(MuxKind::Tmux, b"\x1b7").unwrap();
        assert!(matches!(
            evaluate(&wire, &Policy::default()),
            Decision::Forward(_)
        ));
    }
}
