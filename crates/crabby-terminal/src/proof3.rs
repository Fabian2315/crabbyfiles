//! Proof/depth round 3: the seams round 2 missed.
//!
//! Round 2 unified the OSC command grammar between the
//! streaming classifier (`vt_stream`), `host_osc` and `osc52`,
//! and shared one hidden-format set between notifications and
//! keybindings. This round audited the *other* copies of those
//! same decisions, and found them still divergent:
//!
//! - The one-shot scanner (`vt::scan`) capped its OSC digit
//!   run at six, so `OSC 0000052;c;…` classified as a colour
//!   sequence (value 5) instead of Clipboard — and
//!   `sanitize_for_replay`'s default policy *kept* it, smuggling
//!   a clipboard write into a "safe" transcript. It also
//!   accepted `52abc` as Clipboard where the shared grammar
//!   refuses the spelling outright.
//! - The streaming classifier's sub-command checks (`9;9` cwd,
//!   `1337;CurrentDir=`) matched exact byte prefixes, so
//!   leading-zero spellings classified differently there than
//!   in the one-shot scanner.
//! - The acting parsers for OSC 8 / 7 / 9;9 / 133 / 633 /
//!   1337 (and the OSC 99 assembler dispatch in `session`)
//!   still matched exact `"8;"` / `"133;"` prefixes, so a
//!   spelling every classifier called a hyperlink / cwd /
//!   shell mark was silently dropped by the parser that acts
//!   on it — the exact false-ready shape round 2 fixed for
//!   OSC 52, one surface over.
//! - `link_policy` returned `Open` for opaque `https:host`
//!   (no authority at all, empty display host), for a
//!   non-numeric port it folded into the host string
//!   (`example.com:abc`), and for IPv4-shaped hosts with
//!   out-of-range octets; its smuggled-character set was the
//!   narrow pre-round-2 copy. `links::is_openable_uri`
//!   disagreed with it on smuggled/empty URIs, and
//!   `find_links` accepted overflow ports (`:99999999999`)
//!   because the parse error read as "not over the limit".
//! - `paste_guard` and `drop_quote` carried their own narrow
//!   hidden/bidi sets, missing e.g. U+061C, U+206A–206F, tag
//!   characters and (in drop) zero-width space entirely.
//!
//! [`is_spoof_format`] is the shared set for surfaces where
//! legitimate text rides along (a pasted emoji, a dropped
//! filename): the round-2 hidden-format set minus variation
//! selectors and ZWJ/ZWNJ, which are ordinary parts of emoji
//! sequences and several scripts' orthography, not spoofing.
//! Surfaces that must be pure ASCII-shaped (a URI) keep using
//! the full [`crate::proof2::is_hidden_format`].

use crate::proof2::is_hidden_format;

/// Byte form of [`crate::proof2::split_osc_command`], for the
/// scanners that classify raw (possibly non-UTF-8) payloads:
/// ASCII digits (leading zeros included, saturating), then
/// end-of-payload or `;`. Returns the command and the rest
/// after the `;` (empty when there is none). `52abc` is not
/// OSC 52, and no digit-run cap may reclassify a padded
/// sensitive command as a benign one.
pub(crate) fn split_osc_bytes(payload: &[u8]) -> Option<(u32, &[u8])> {
    let mut digits = 0usize;
    let mut value: u32 = 0;
    while digits < payload.len() && payload[digits].is_ascii_digit() {
        value = value
            .saturating_mul(10)
            .saturating_add(u32::from(payload[digits] - b'0'));
        digits += 1;
    }
    if digits == 0 {
        return None;
    }
    match payload.get(digits) {
        None => Some((value, &[])),
        Some(b';') => Some((value, &payload[digits + 1..])),
        Some(_) => None,
    }
}

/// Whether an OSC rest (after the command's `;`) starts with
/// the numeric sub-command `want`, leading zeros included:
/// `9;…`, `09;…` and a bare trailing `9` all match `want = 9`;
/// `99;…` and `9x` do not.
pub(crate) fn rest_is_subcommand(rest: &[u8], want: u32) -> bool {
    match split_osc_bytes(rest) {
        Some((value, _)) => value == want,
        None => false,
    }
}

/// Format characters that exist to make one string look like
/// another, for text that may legitimately contain emoji /
/// joiners: [`is_hidden_format`] minus variation selectors
/// (U+FE00–FE0F, U+E0100–E01EF) and ZWNJ/ZWJ (U+200C/200D).
pub fn is_spoof_format(ch: char) -> bool {
    is_hidden_format(ch)
        && !matches!(ch, '\u{200c}' | '\u{200d}' | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drop_quote::{file_uri_to_path, plan_drop, ShellDialect};
    use crate::link_policy::{plan_link_open, Verdict};
    use crate::links::{find_links, is_openable_uri, parse_osc8};
    use crate::paste_guard::{analyze_paste, FindingKind};
    use crate::shell_integration::{
        host_is_local, parse_osc133, parse_osc633, parse_osc7_full, parse_osc9_cwd, MarkKind,
        ShellIntegration,
    };
    use crate::vt::{sanitize_for_replay, scan, ReplayPolicy, Risk, SequenceKind};
    use crate::vt_stream::classify_in_chunks;

    #[test]
    fn spoof_format_set_excludes_legitimate_joiners() {
        for ch in [
            '\u{202e}',
            '\u{2066}',
            '\u{200b}',
            '\u{200e}',
            '\u{061c}',
            '\u{206a}',
            '\u{e0041}',
            '\u{180b}',
            '\u{feff}',
            '\u{00ad}',
        ] {
            assert!(is_spoof_format(ch), "U+{:04X}", ch as u32);
        }
        // Emoji presentation / ZWJ sequences and Persian ZWNJ
        // are legitimate text, not spoofing.
        for ch in ['\u{fe0f}', '\u{200d}', '\u{200c}', 'a', '\u{1f600}'] {
            assert!(!is_spoof_format(ch), "U+{:04X}", ch as u32);
        }
    }

    #[test]
    fn one_shot_scanner_osc_grammar_matches_streaming() {
        // Padded spellings are the same command in both
        // scanners, however many zeros pad them.
        for (wire, kind) in [
            (&b"\x1b]52;c;?\x07"[..], SequenceKind::Clipboard),
            (b"\x1b]052;c;?\x07", SequenceKind::Clipboard),
            (b"\x1b]0000052;c;aGk=\x07", SequenceKind::Clipboard),
            (b"\x1b]00000052;c;aGk=\x07", SequenceKind::Clipboard),
            (
                b"\x1b]0000008;;https://example.com\x07",
                SequenceKind::Hyperlink,
            ),
            (b"\x1b]000133;A\x07", SequenceKind::ShellIntegration),
            (
                b"\x1b]0007;file://host/tmp\x07",
                SequenceKind::WorkingDirectory,
            ),
            (b"\x1b]09;09;/tmp\x07", SequenceKind::WorkingDirectory),
            (
                b"\x1b]01337;CurrentDir=/tmp\x07",
                SequenceKind::WorkingDirectory,
            ),
            (b"\x1b]9;99;hello\x07", SequenceKind::Notification),
            // No separator after the digits is not a command
            // spelling either scanner may act on.
            (b"\x1b]52abc\x07", SequenceKind::OscOther),
            (b"\x1b]8x;;https://example.com\x07", SequenceKind::OscOther),
        ] {
            let report = scan(wire);
            assert_eq!(report.sequences.len(), 1, "{wire:?}");
            assert_eq!(report.sequences[0].kind, kind, "one-shot {wire:?}");
            assert_eq!(
                classify_in_chunks(wire, 3),
                vec![kind],
                "streaming {wire:?}"
            );
        }
        // The padded clipboard write must not survive the
        // default replay sanitiser as a "colour" sequence.
        let wire = b"hi\x1b]0000052;c;ZXZpbA==\x07bye";
        let clean = sanitize_for_replay(wire, ReplayPolicy::default());
        assert_eq!(clean, b"hibye");
        assert_eq!(scan(wire).max_risk(), Risk::Sensitive);
    }

    #[test]
    fn leading_zero_osc_reaches_acting_parsers() {
        let link = parse_osc8("08;id=42;https://example.com").expect("osc8");
        assert_eq!(link.uri, "https://example.com");
        assert_eq!(link.id(), Some("42"));
        assert!(parse_osc8("0008;;").expect("close").is_close());
        assert_eq!(
            parse_osc133("0133;D;3").map(|m| (m.kind, m.exit_code)),
            Some((MarkKind::CommandEnd, Some(3)))
        );
        assert_eq!(
            parse_osc633("0633;A").map(|m| m.kind),
            Some(MarkKind::PromptStart)
        );
        assert_eq!(
            parse_osc7_full("07;file://myhost/tmp").map(|o| o.path),
            Some("/tmp".to_string())
        );
        // URI scheme case is not significant either.
        assert_eq!(
            parse_osc7_full("7;FILE://myhost/tmp").map(|o| o.path),
            Some("/tmp".to_string())
        );
        assert_eq!(parse_osc9_cwd("09;09;/tmp").as_deref(), Some("/tmp"));
        assert_eq!(parse_osc9_cwd("9;9;/tmp").as_deref(), Some("/tmp"));
        // …but a notification whose text starts "99;" is not cwd.
        assert_eq!(parse_osc9_cwd("9;99;hello"), None);
        // End to end through the state machine, 1337 included.
        let mut si = ShellIntegration::new();
        assert!(si.on_osc("01337;CurrentDir=/tmp", 0, 0));
        assert_eq!(si.cwd.as_deref(), Some("/tmp"));
        assert!(si.on_osc("0133;A", 1, 0));
        assert!(si.has_marks());
    }

    #[test]
    fn cwd_and_host_spoofing_refused() {
        // Bidi/tag characters in a reported cwd are refused,
        // not stored for the status bar / session restore.
        assert_eq!(parse_osc7_full("7;file:///tmp/\u{202e}evil"), None);
        assert_eq!(parse_osc9_cwd("9;9;/tmp/\u{e0041}"), None);
        // First-label matching must not let a lookalike FQDN
        // claim to be this machine.
        assert!(host_is_local(Some("myhost.local"), Some("myhost")));
        assert!(host_is_local(Some("myhost"), Some("myhost.corp.example")));
        assert!(!host_is_local(Some("myhost.evil.example"), Some("myhost")));
        assert!(!host_is_local(
            Some("myhost.evil.example"),
            Some("myhost.corp.example")
        ));
    }

    #[test]
    fn link_policy_never_opens_unparseable_authority() {
        for uri in [
            "https:example.com",             // opaque: no authority
            "https:/example.com",            // one slash
            "https://example.com:abc/",      // non-numeric port
            "https://example.com:/",         // empty port
            "https://example.com:0/",        // port zero
            "https://999.999.999.999/",      // IPv4-shaped, out of range
            "https://example..com/",         // empty label
            "https://.example.com/",         // leading empty label
            "https://example.com./",         // trailing empty label
            "https://-example.com/",         // label starts with hyphen
            "https://[notanip]/",            // bracketed non-IP
            "mailto:",                       // no address
            "mailto:not-an-address",         // no @
            "https://example.com/\u{061c}",  // Arabic letter mark
            "https://example.com/\u{e0041}", // tag character
            "https://example.com/\u{206a}",  // deprecated format control
        ] {
            assert_eq!(plan_link_open(uri, "").verdict, Verdict::Refuse, "{uri:?}");
        }
        // Legitimate shapes still open / confirm as before.
        assert_eq!(
            plan_link_open("https://example.com/docs", "").verdict,
            Verdict::Open
        );
        assert_eq!(
            plan_link_open("https://[2001:db8::1]/x", "").verdict,
            Verdict::ConfirmFirst
        );
        assert_eq!(
            plan_link_open("mailto:a@example.com", "").verdict,
            Verdict::Open
        );
        assert_eq!(
            plan_link_open("file:///home/user/notes.txt", "").verdict,
            Verdict::Open
        );
        // The display host never carries smuggled characters.
        let plan = plan_link_open("https://exa\u{202e}mple.com/", "");
        assert_eq!(plan.verdict, Verdict::Refuse);
        assert!(!plan.display_host.contains('\u{202e}'));
    }

    #[test]
    fn openable_uri_agrees_with_policy_on_smuggling() {
        assert!(is_openable_uri("https://example.com"));
        assert!(is_openable_uri("mailto:a@b.dev"));
        assert!(is_openable_uri("file:///tmp/notes.txt"));
        for uri in [
            "https://",
            "https:///path-only",
            "https://exa mple.com",
            "https://example.com/\u{202e}",
            "https://example.com/\n",
            "mailto:",
            "mailto:no-at-sign",
            "javascript:alert(1)",
        ] {
            assert!(!is_openable_uri(uri), "{uri:?}");
        }
    }

    #[test]
    fn find_links_refuses_overflow_port_and_bad_ipv4() {
        // A port that overflows u32 is not "within the limit".
        assert!(find_links("dev at example.com:99999999999/app").is_empty());
        assert!(find_links("dev at example.com:65536/app").is_empty());
        assert!(find_links("dev at example.com:0/app").is_empty());
        assert!(find_links("dev at 999.999.999.999:8080/app").is_empty());
        let links = find_links("dev at 127.0.0.1:8080/app and example.com:8443/x");
        assert_eq!(links.len(), 2);
        // Bare www. with no real host after it is not a link.
        assert!(find_links("see www.. today").is_empty());
    }

    #[test]
    fn find_links_hostile_line_is_bounded() {
        // A megabyte of closing brackets: bracket counting in
        // trim must be linear, and an over-long token is not
        // classified into an unbounded target allocation.
        let line = format!("https://example.com/a{}", ")".repeat(200_000));
        let links = find_links(&line);
        assert!(links.iter().all(|l| l.target.len() <= 8192));
        let line = format!("({}", "www.example.com/".repeat(50_000));
        let links = find_links(&line);
        assert!(links.iter().all(|l| l.target.len() <= 8192));
    }

    #[test]
    fn paste_guard_sees_full_spoof_set_and_c1_terminator() {
        for text in [
            "pay\u{061c}load",
            "pay\u{206a}load",
            "pay\u{e0041}load",
            "pay\u{180b}load",
            "pay\u{17b4}load",
        ] {
            let report = analyze_paste(text, false);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.kind == FindingKind::HiddenUnicode),
                "{text:?}"
            );
        }
        // C1 CSI spelling of the bracketed-paste terminator.
        let report = analyze_paste("x\u{9b}201~rm -rf /\n", true);
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::PasteTerminator));
        // Ordinary emoji paste stays clean.
        let report = analyze_paste(
            "family \u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467} heart \u{2764}\u{fe0f}",
            false,
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::HiddenUnicode),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn drop_quote_refuses_spoof_names_and_reads_file_scheme_case() {
        for item in [
            "report\u{200b}.pdf",
            "report\u{061c}.pdf",
            "report\u{206a}.pdf",
            "report\u{e0041}.pdf",
        ] {
            let plan = plan_drop(&[item], ShellDialect::Posix, false);
            assert!(plan.items.is_empty(), "{item:?}");
            assert_eq!(plan.refused.len(), 1, "{item:?}");
            // The refusal report itself carries no spoof chars.
            assert!(!plan.refused[0].0.chars().any(is_spoof_format), "{item:?}");
        }
        // A filename with a ZWJ emoji sequence still drops.
        let plan = plan_drop(
            &["family-\u{1f468}\u{200d}\u{1f469}.png"],
            ShellDialect::Posix,
            false,
        );
        assert_eq!(plan.items.len(), 1);
        // Scheme case: classify already accepted FILE://, the
        // decoder must agree instead of refusing its own kind.
        assert_eq!(
            file_uri_to_path("FILE:///home/user/a%20b.txt").as_deref(),
            Ok("/home/user/a b.txt")
        );
        let plan = plan_drop(&["FILE:///tmp/a.txt"], ShellDialect::Posix, false);
        assert_eq!(plan.items.len(), 1);
    }
}
