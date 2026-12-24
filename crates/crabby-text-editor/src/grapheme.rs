//! Grapheme-cluster boundaries for caret movement and
//! deletion: Left/Right/Backspace/Delete step over a whole
//! user-perceived character, not one scalar.
//!
//! This is a bounded subset of UAX #29 (no Unicode tables
//! dependency): combining marks in the common Mn/Me blocks,
//! variation selectors, emoji skin-tone modifiers, ZWJ
//! sequences, regional-indicator flag pairs, keycap sequences
//! and CRLF. Exotic clusters (Indic conjuncts, Hangul Jamo
//! sequences) may still step per scalar — movement never
//! lands inside a scalar, so text is never corrupted, only
//! stepped through in smaller pieces.

fn is_extend(c: char) -> bool {
    // ZWNJ is GCB Extend and Egyptian format controls join
    // the preceding hieroglyph (proof9).
    if matches!(c, '\u{200c}' | '\u{13430}'..='\u{1343f}') {
        return true;
    }
    matches!(c,
        // Combining diacriticals and common Mn/Me blocks.
        '\u{0300}'..='\u{036f}'
        | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}' | '\u{05bf}' | '\u{05c1}'..='\u{05c2}'
        | '\u{05c4}'..='\u{05c7}'
        | '\u{0610}'..='\u{061a}' | '\u{064b}'..='\u{065f}'
        | '\u{0670}' | '\u{06d6}'..='\u{06dc}' | '\u{06df}'..='\u{06e4}'
        | '\u{06e7}'..='\u{06e8}' | '\u{06ea}'..='\u{06ed}'
        | '\u{0711}' | '\u{0730}'..='\u{074a}'
        | '\u{07a6}'..='\u{07b0}'
        | '\u{07eb}'..='\u{07f3}'
        | '\u{0816}'..='\u{0819}' | '\u{081b}'..='\u{0823}'
        | '\u{0825}'..='\u{0827}' | '\u{0829}'..='\u{082d}'
        | '\u{0859}'..='\u{085b}'
        | '\u{08e3}'..='\u{0902}' | '\u{093a}' | '\u{093c}'
        | '\u{0941}'..='\u{0948}' | '\u{094d}' | '\u{0951}'..='\u{0957}'
        | '\u{0962}'..='\u{0963}'
        | '\u{0981}' | '\u{09bc}' | '\u{09c1}'..='\u{09c4}'
        | '\u{09cd}' | '\u{09e2}'..='\u{09e3}'
        | '\u{0a01}'..='\u{0a02}' | '\u{0a3c}' | '\u{0a41}'..='\u{0a42}'
        | '\u{0a47}'..='\u{0a48}' | '\u{0a4b}'..='\u{0a4d}'
        | '\u{0a51}' | '\u{0a70}'..='\u{0a71}' | '\u{0a75}'
        | '\u{0a81}'..='\u{0a82}' | '\u{0abc}' | '\u{0ac1}'..='\u{0ac5}'
        | '\u{0ac7}'..='\u{0ac8}' | '\u{0acd}' | '\u{0ae2}'..='\u{0ae3}'
        | '\u{0b01}' | '\u{0b3c}' | '\u{0b3f}' | '\u{0b41}'..='\u{0b44}'
        | '\u{0b4d}' | '\u{0b56}' | '\u{0b62}'..='\u{0b63}'
        | '\u{0b82}' | '\u{0bc0}' | '\u{0bcd}'
        | '\u{0c3e}'..='\u{0c40}' | '\u{0c46}'..='\u{0c48}'
        | '\u{0c4a}'..='\u{0c4d}' | '\u{0c55}'..='\u{0c56}'
        | '\u{0c62}'..='\u{0c63}'
        | '\u{0c81}' | '\u{0cbc}' | '\u{0cbf}' | '\u{0cc6}'
        | '\u{0ccc}'..='\u{0ccd}' | '\u{0ce2}'..='\u{0ce3}'
        | '\u{0d01}' | '\u{0d41}'..='\u{0d44}' | '\u{0d4d}'
        | '\u{0d62}'..='\u{0d63}'
        | '\u{0dca}' | '\u{0dd2}'..='\u{0dd4}' | '\u{0dd6}'
        | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
        | '\u{0eb1}' | '\u{0eb4}'..='\u{0eb9}' | '\u{0ebb}'..='\u{0ebc}'
        | '\u{0ec8}'..='\u{0ecd}'
        | '\u{0f18}'..='\u{0f19}' | '\u{0f35}' | '\u{0f37}' | '\u{0f39}'
        | '\u{0f71}'..='\u{0f7e}' | '\u{0f80}'..='\u{0f84}'
        | '\u{0f86}'..='\u{0f87}' | '\u{0f8d}'..='\u{0f97}'
        | '\u{0f99}'..='\u{0fbc}' | '\u{0fc6}'
        | '\u{102d}'..='\u{1030}' | '\u{1032}'..='\u{1037}'
        | '\u{1039}'..='\u{103a}' | '\u{103d}'..='\u{103e}'
        | '\u{1058}'..='\u{1059}' | '\u{105e}'..='\u{1060}'
        | '\u{1071}'..='\u{1074}' | '\u{1082}' | '\u{1085}'..='\u{1086}'
        | '\u{108d}' | '\u{109d}'
        | '\u{135d}'..='\u{135f}'
        | '\u{1712}'..='\u{1714}' | '\u{1732}'..='\u{1734}'
        | '\u{1752}'..='\u{1753}' | '\u{1772}'..='\u{1773}'
        | '\u{17b4}'..='\u{17b5}' | '\u{17b7}'..='\u{17bd}'
        | '\u{17c6}' | '\u{17c9}'..='\u{17d3}' | '\u{17dd}'
        | '\u{180b}'..='\u{180e}'
        | '\u{18a9}'
        | '\u{1920}'..='\u{1922}' | '\u{1927}'..='\u{1928}' | '\u{1932}'
        | '\u{1939}'..='\u{193b}'
        | '\u{1a17}'..='\u{1a18}' | '\u{1a1b}' | '\u{1a56}'
        | '\u{1a58}'..='\u{1a5e}' | '\u{1a60}' | '\u{1a62}'
        | '\u{1a65}'..='\u{1a6c}' | '\u{1a73}'..='\u{1a7c}' | '\u{1a7f}'
        | '\u{1ab0}'..='\u{1abe}'
        | '\u{1b00}'..='\u{1b03}' | '\u{1b34}' | '\u{1b36}'..='\u{1b3a}'
        | '\u{1b3c}' | '\u{1b42}'
        | '\u{1b6b}'..='\u{1b73}'
        | '\u{1b80}'..='\u{1b81}' | '\u{1ba2}'..='\u{1ba5}'
        | '\u{1ba8}'..='\u{1ba9}' | '\u{1bab}'
        | '\u{1be6}' | '\u{1be8}'..='\u{1be9}' | '\u{1bed}'
        | '\u{1bef}'..='\u{1bf1}'
        | '\u{1c2c}'..='\u{1c33}' | '\u{1c36}'..='\u{1c37}'
        | '\u{1cd0}'..='\u{1cd2}' | '\u{1cd4}'..='\u{1ce0}'
        | '\u{1ce2}'..='\u{1ce8}' | '\u{1ced}'
        | '\u{1cf4}' | '\u{1cf8}'..='\u{1cf9}'
        | '\u{1dc0}'..='\u{1df5}' | '\u{1dfc}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20f0}'
        | '\u{2cef}'..='\u{2cf1}' | '\u{2d7f}'
        | '\u{2de0}'..='\u{2dff}'
        | '\u{302a}'..='\u{302d}' | '\u{3099}'..='\u{309a}'
        | '\u{a66f}'..='\u{a672}' | '\u{a674}'..='\u{a67d}'
        | '\u{a69e}'..='\u{a69f}' | '\u{a6f0}'..='\u{a6f1}'
        | '\u{a802}' | '\u{a806}' | '\u{a80b}' | '\u{a825}'..='\u{a826}'
        | '\u{a8c4}' | '\u{a8e0}'..='\u{a8f1}'
        | '\u{a926}'..='\u{a92d}' | '\u{a947}'..='\u{a951}'
        | '\u{a980}'..='\u{a982}' | '\u{a9b3}' | '\u{a9b6}'..='\u{a9b9}'
        | '\u{a9bc}' | '\u{a9e5}'
        | '\u{aa29}'..='\u{aa2e}' | '\u{aa31}'..='\u{aa32}'
        | '\u{aa35}'..='\u{aa36}' | '\u{aa43}' | '\u{aa4c}'
        | '\u{aa7c}'
        | '\u{aab0}' | '\u{aab2}'..='\u{aab4}' | '\u{aab7}'..='\u{aab8}'
        | '\u{aabe}'..='\u{aabf}' | '\u{aac1}'
        | '\u{aaec}'..='\u{aaed}' | '\u{aaf6}'
        | '\u{abe5}' | '\u{abe8}' | '\u{abed}'
        | '\u{fb1e}'
        | '\u{fe00}'..='\u{fe0f}'   // variation selectors
        | '\u{fe20}'..='\u{fe2f}'
        | '\u{101fd}' | '\u{102e0}' | '\u{10376}'..='\u{1037a}'
        | '\u{10a01}'..='\u{10a03}' | '\u{10a05}'..='\u{10a06}'
        | '\u{10a0c}'..='\u{10a0f}' | '\u{10a38}'..='\u{10a3a}'
        | '\u{10a3f}' | '\u{10ae5}'..='\u{10ae6}'
        | '\u{11001}' | '\u{11038}'..='\u{11046}' | '\u{1107f}'..='\u{11081}'
        | '\u{110b3}'..='\u{110b6}' | '\u{110b9}'..='\u{110ba}'
        | '\u{11100}'..='\u{11102}' | '\u{11127}'..='\u{1112b}'
        | '\u{1112d}'..='\u{11134}'
        | '\u{11173}' | '\u{11180}'..='\u{11181}' | '\u{111b6}'..='\u{111be}'
        | '\u{111ca}'..='\u{111cc}'
        | '\u{1122f}'..='\u{11231}' | '\u{11234}'
        | '\u{112df}' | '\u{112e3}'..='\u{112ea}'
        | '\u{11300}'..='\u{11301}' | '\u{1133c}' | '\u{11340}'
        | '\u{11366}'..='\u{1136c}' | '\u{11370}'..='\u{11374}'
        | '\u{11438}'..='\u{1143f}' | '\u{11442}'..='\u{11444}'
        | '\u{11446}' | '\u{114b3}'..='\u{114b8}' | '\u{114ba}'
        | '\u{114bf}'..='\u{114c0}' | '\u{114c2}'..='\u{114c3}'
        | '\u{115b2}'..='\u{115b5}' | '\u{115bc}'..='\u{115bd}'
        | '\u{115bf}'..='\u{115c0}' | '\u{115dc}'..='\u{115dd}'
        | '\u{11633}'..='\u{1163a}' | '\u{1163d}'
        | '\u{1163f}'..='\u{11640}' | '\u{116ab}' | '\u{116ad}'
        | '\u{116b0}'..='\u{116b5}' | '\u{116b7}'
        | '\u{1171d}'..='\u{1171f}' | '\u{11722}'..='\u{11725}'
        | '\u{11727}'..='\u{1172b}'
        | '\u{11a01}'..='\u{11a0a}' | '\u{11a33}'..='\u{11a38}'
        | '\u{11a3b}'..='\u{11a3e}' | '\u{11a47}' | '\u{11a51}'..='\u{11a56}'
        | '\u{11a59}'..='\u{11a5b}' | '\u{11a8a}'..='\u{11a96}'
        | '\u{11a98}'..='\u{11a99}'
        | '\u{11c30}'..='\u{11c36}' | '\u{11c38}'..='\u{11c3d}'
        | '\u{11c3f}' | '\u{11c92}'..='\u{11ca7}' | '\u{11caa}'..='\u{11cb0}'
        | '\u{11cb2}'..='\u{11cb3}' | '\u{11cb5}'..='\u{11cb6}'
        | '\u{16af0}'..='\u{16af4}' | '\u{16b30}'..='\u{16b36}'
        | '\u{16f8f}'..='\u{16f92}'
        | '\u{1bc9d}'..='\u{1bc9e}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d167}'..='\u{1d169}' | '\u{1d173}'..='\u{1d182}'
        | '\u{1d185}'..='\u{1d18b}' | '\u{1d1aa}'..='\u{1d1ad}'
        | '\u{1d242}'..='\u{1d244}'
        | '\u{1da00}'..='\u{1da36}' | '\u{1da3b}'..='\u{1da6c}'
        | '\u{1da75}' | '\u{1da84}' | '\u{1da9b}'..='\u{1da9f}'
        | '\u{1daa1}'..='\u{1daaf}'
        | '\u{1e8d0}'..='\u{1e8d6}'
        // Emoji skin-tone modifiers and tag characters.
        | '\u{1f3fb}'..='\u{1f3ff}'
        | '\u{e0020}'..='\u{e007f}'
        // Variation selectors supplement.
        | '\u{e0100}'..='\u{e01ef}'
    )
}

const ZWJ: char = '\u{200d}';

fn is_regional_indicator(c: char) -> bool {
    ('\u{1f1e6}'..='\u{1f1ff}').contains(&c)
}

/// Start of the grapheme cluster ending at `offset` (byte
/// offset on a char boundary). Returns `offset` itself at 0.
pub fn prev_grapheme(text: &str, offset: usize) -> usize {
    // A stale offset inside a scalar snaps up to its end, so
    // stepping back returns that scalar's cluster start
    // instead of panicking on a non-boundary slice.
    let mut offset = offset.min(text.len());
    while offset < text.len() && !text.is_char_boundary(offset) {
        offset += 1;
    }
    if offset == 0 {
        return 0;
    }
    let before = &text[..offset];
    // Only the tail can belong to the last cluster; collect
    // just that tail (backwards) so one keypress is never
    // O(document) on a long line. If the walk reaches the
    // tail boundary while more text precedes it, the cluster
    // may continue past the tail (proof25: >512 extenders
    // split the cluster), so retry with a larger tail.
    let mut limit = 512usize;
    loop {
        let mut chars: Vec<(usize, char)> = before.char_indices().rev().take(limit).collect();
        chars.reverse();
        let truncated = chars.first().is_some_and(|&(at, _)| at > 0);
        let result = prev_in_tail(before, &chars);
        if !truncated || result > chars[0].0 {
            return result;
        }
        limit = limit.saturating_mul(4);
    }
}

fn prev_in_tail(before: &str, chars: &[(usize, char)]) -> usize {
    let mut i = chars.len();
    // CRLF is one cluster (in-memory text is LF, but pasted
    // text can carry CR).
    if i >= 2 && chars[i - 2].1 == '\r' && chars[i - 1].1 == '\n' {
        return chars[i - 2].0;
    }
    // Regional indicators pair up: an even run ending here
    // means the last two form one flag.
    if is_regional_indicator(chars[i - 1].1) {
        let mut run = 0;
        while run < i && is_regional_indicator(chars[i - 1 - run].1) {
            run += 1;
        }
        if run == i && chars[0].0 > 0 {
            // The run fills the tail: parity from the
            // truncated run is wrong when the real run is
            // longer (proof11). Count the full trailing run;
            // only its parity is needed, but counting is the
            // honest way to get it.
            run = before
                .chars()
                .rev()
                .take_while(|c| is_regional_indicator(*c))
                .count();
        }
        if run % 2 == 0 {
            return chars[i - 2].0;
        }
        return chars[i - 1].0;
    }
    // Walk back over extenders and ZWJ-joined bases.
    loop {
        // Skip extenders belonging to the base before them.
        // A trailing ZWJ joins the preceding base too
        // (next_grapheme already treats "a\u{200d}" as one
        // cluster; prev split it, proof14).
        while i > 0 && (is_extend(chars[i - 1].1) || chars[i - 1].1 == ZWJ) {
            i -= 1;
        }
        if i == 0 {
            return chars[0].0;
        }
        i -= 1; // the base char
                // ZWJ before this base joins the previous cluster.
        if i > 0 && chars[i - 1].1 == ZWJ {
            i -= 1; // consume ZWJ, loop for its base
            if i == 0 {
                return chars[0].0;
            }
            continue;
        }
        return chars[i].0;
    }
}

/// End of the grapheme cluster starting at `offset`.
pub fn next_grapheme(text: &str, offset: usize) -> usize {
    // Snap a stale mid-scalar offset down to the scalar start
    // so the returned end is that cluster's end, not a panic.
    let mut offset = offset.min(text.len());
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    if offset >= text.len() {
        return text.len();
    }
    let rest = &text[offset..];
    let mut it = rest.char_indices().peekable();
    let (_, first) = it.next().unwrap();
    if first == '\r' {
        if let Some(&(_, '\n')) = it.peek() {
            return offset + 2;
        }
        return offset + 1;
    }
    if is_regional_indicator(first) {
        let mut end = offset + first.len_utf8();
        if let Some(&(j, c)) = it.peek() {
            if is_regional_indicator(c) {
                end = offset + j + c.len_utf8();
            }
        }
        return end;
    }
    let mut end = offset + first.len_utf8();
    // No step cap (proof25): a cluster with >512 extenders
    // or ZWJ joins is still one cluster; capping split it.
    while let Some(&(j, c)) = it.peek() {
        if is_extend(c) {
            end = offset + j + c.len_utf8();
            it.next();
        } else if c == ZWJ {
            // ZWJ joins the next base (and its extenders).
            it.next();
            match it.next() {
                Some((j2, base)) => {
                    end = offset + j2 + base.len_utf8();
                }
                None => {
                    end = offset + j + c.len_utf8();
                    break;
                }
            }
        } else {
            break;
        }
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clusters(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < text.len() {
            let j = next_grapheme(text, i);
            assert!(j > i, "progress at {i}");
            out.push(&text[i..j]);
            i = j;
        }
        out
    }

    #[test]
    fn combining_marks_and_zwj() {
        // e + combining acute is one cluster.
        assert_eq!(clusters("e\u{301}x"), vec!["e\u{301}", "x"]);
        // Family ZWJ sequence is one cluster.
        let fam = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}";
        assert_eq!(clusters(&format!("a{fam}b")), vec!["a", fam, "b"]);
        // Skin tone + variation selector.
        assert_eq!(
            clusters("\u{1f44d}\u{1f3fd}\u{fe0f}!"),
            vec!["\u{1f44d}\u{1f3fd}\u{fe0f}", "!"]
        );
        // Keycap.
        assert_eq!(
            clusters("1\u{fe0f}\u{20e3}2"),
            vec!["1\u{fe0f}\u{20e3}", "2"]
        );
    }

    #[test]
    fn flags_crlf_and_prev() {
        let flag = "\u{1f1fa}\u{1f1f8}";
        assert_eq!(clusters(&format!("{flag}{flag}x")), vec![flag, flag, "x"]);
        assert_eq!(clusters("a\r\nb"), vec!["a", "\r\n", "b"]);
        let text = format!("xe\u{301}{flag}y");
        // prev from end steps y, flag, é, x.
        let mut i = text.len();
        let mut seen = Vec::new();
        while i > 0 {
            let j = prev_grapheme(&text, i);
            seen.push(&text[j..i]);
            i = j;
        }
        assert_eq!(seen, vec!["y", flag, "e\u{301}", "x"]);
        assert_eq!(prev_grapheme(&text, 0), 0);
        assert_eq!(next_grapheme(&text, text.len()), text.len());
    }
    #[test]
    fn proof4_non_boundary_offsets_do_not_panic() {
        // Stale caret inside a multibyte scalar (session/LSP offset).
        assert_eq!(next_grapheme("éx", 1), 2);
        assert_eq!(prev_grapheme("éx", 1), 0);
        assert_eq!(next_grapheme("a🦀b", 3), 5);
        assert_eq!(prev_grapheme("a🦀b", 3), 1);
    }
    #[test]
    fn proof9_zwnj_and_egyptian_format_extend_cluster() {
        assert_eq!(next_grapheme("a\u{200c}b", 0), 4);
        assert_eq!(next_grapheme("a\u{13430}b", 0), 5);
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_regional_indicator_parity_past_tail_cap() {
        let ri = "\u{1f1e6}";
        // 513 RIs = 256 pairs + 1 single; last cluster is the single RI.
        let text = ri.repeat(513);
        assert_eq!(prev_grapheme(&text, text.len()), text.len() - ri.len());
        // 512 RIs = 256 pairs; last cluster is a pair.
        let text = ri.repeat(512);
        assert_eq!(prev_grapheme(&text, text.len()), text.len() - 2 * ri.len());
        // Odd run after a base char, past the 512-char tail window.
        let text = format!("x{}", ri.repeat(513));
        assert_eq!(prev_grapheme(&text, text.len()), text.len() - ri.len());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_prev_grapheme_trailing_zwj_joins_base() {
        let text = "a\u{200d}";
        assert_eq!(next_grapheme(text, 0), text.len());
        assert_eq!(prev_grapheme(text, text.len()), 0);
    }
}
