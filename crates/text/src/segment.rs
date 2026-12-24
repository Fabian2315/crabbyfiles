//! Grapheme-cluster and word-boundary segmentation (std only).
//!
//! A basic subset of UAX #29 covering the cases that matter for editing
//! file names and UI text: combining marks, variation selectors, emoji
//! skin-tone modifiers, ZWJ sequences, regional-indicator flag pairs,
//! keycap sequences, tag characters, CRLF, and Hangul Jamo sequences.
//! Full Indic conjunct / extended-pictographic rules belong to the later
//! shaping layer.

/// True for combining marks (general categories Mn, Me, and spacing marks
/// Mc in the ranges below), variation selectors, and similar extenders.
pub fn is_combining_mark(c: char) -> bool {
    matches!(c as u32,
        0x0300..=0x036F   // Combining Diacritical Marks
        | 0x0483..=0x0489
        | 0x0591..=0x05BD | 0x05BF | 0x05C1..=0x05C2 | 0x05C4..=0x05C7
        | 0x0610..=0x061A | 0x064B..=0x065F | 0x0670 | 0x06D6..=0x06DC
        | 0x0E31 | 0x0E34..=0x0E3A | 0x0E47..=0x0E4E // Thai marks
        | 0x1AB0..=0x1AFF // Combining Diacritical Marks Extended
        | 0x1DC0..=0x1DFF // Combining Diacritical Marks Supplement
        | 0x20D0..=0x20F0 // Combining Marks for Symbols (incl. keycap 20E3)
        | 0x3099..=0x309A // combining kana
        | 0xFE00..=0xFE0F // Variation Selectors
        | 0xFE20..=0xFE2F // Combining Half Marks
        | 0x1F3FB..=0x1F3FF // Emoji skin-tone modifiers
        | 0xE0020..=0xE007F // Tag characters
        | 0xE0100..=0xE01EF // Variation Selectors Supplement
        | 0x200C // ZWNJ: GCB=Extend, attaches to previous cluster
        | 0x0EB1 | 0x0EB4..=0x0EB9 | 0x0EBB..=0x0EBC | 0x0EC8..=0x0ECD // Lao marks
        | 0x0F71..=0x0F84 | 0x0F86..=0x0F87 | 0x0F8D..=0x0F97 // Tibetan vowel signs
        | 0x0F99..=0x0FBC | 0x0FC6
        | 0x102D..=0x1030 | 0x1032..=0x1037 | 0x1039..=0x103A | 0x103D..=0x103E // Myanmar
        | 0x1058..=0x1059 | 0x105E..=0x1060 | 0x1071..=0x1074 | 0x1082
        | 0x1085..=0x1086 | 0x108D | 0x109D
        | 0x17B4..=0x17B5 | 0x17B7..=0x17BD | 0x17C6 | 0x17C9..=0x17D3 | 0x17DD // Khmer
        | 0x18A9 | 0x1920..=0x1922 | 0x1927..=0x1928 | 0x1932 | 0x1939..=0x193B // Limbu
        | 0x1A17..=0x1A18 | 0x1A1B | 0x1A56 | 0x1A58..=0x1A5E | 0x1A60 | 0x1A62
        | 0x1A65..=0x1A6C | 0x1A73..=0x1A7C | 0x1A7F
        | 0x1B00..=0x1B03 | 0x1B34 | 0x1B36..=0x1B3A | 0x1B3C | 0x1B42 // Balinese
        | 0x1B80..=0x1B81 | 0x1BA2..=0x1BA5 | 0x1BA8..=0x1BA9 | 0x1BAB
        | 0x1BE6 | 0x1BE8..=0x1BE9 | 0x1BED | 0x1BEF..=0x1BF1
        | 0x2CEF..=0x2CF1 | 0x2D7F | 0x2DE0..=0x2DFF | 0x302A..=0x302D
        | 0xA66F..=0xA672 | 0xA674..=0xA67D | 0xA69E..=0xA69F
        | 0xA6F0..=0xA6F1 | 0xA802 | 0xA806 | 0xA80B | 0xA825..=0xA826
        | 0xA8C4 | 0xA8E0..=0xA8F1 | 0xA926..=0xA92D | 0xA947..=0xA951
        | 0xA980..=0xA982 | 0xA9B3 | 0xA9B6..=0xA9B9 | 0xA9BC | 0xA9E5
        | 0xAA29..=0xAA2E | 0xAA31..=0xAA32 | 0xAA35..=0xAA36 | 0xAA43 | 0xAA4C
        | 0xAA7C | 0xAAB0 | 0xAAB2..=0xAAB4 | 0xAAB7..=0xAAB8 | 0xAABE..=0xAABF
        | 0xAAC1 | 0xAAEC..=0xAAED | 0xAAF6 | 0xABE5 | 0xABE8 | 0xABED
        | 0xFB1E | 0x101FD | 0x102E0
        | 0x10376..=0x1037A | 0x10A01..=0x10A03 | 0x10A05..=0x10A06 | 0x10A0C..=0x10A0F
        | 0x10A38..=0x10A3A | 0x10A3F | 0x10AE5..=0x10AE6 | 0x11001
        | 0x11038..=0x11046 | 0x11070 | 0x11073 | 0x1107F..=0x11081 | 0x110B3..=0x110B6
        | 0x110B9..=0x110BA | 0x11100..=0x11102 | 0x11127..=0x1112B | 0x1112D..=0x11134
        | 0x11173 | 0x11180..=0x11181 | 0x111B6..=0x111BE | 0x111CA..=0x111CC
        | 0x1122F..=0x11231 | 0x11234 | 0x11236..=0x11237 | 0x112DF
        | 0x112E3..=0x112EA | 0x11300..=0x11301 | 0x1133C | 0x11340
        | 0x11366..=0x1136C | 0x11370..=0x11374 | 0x11438..=0x1143F | 0x11442..=0x11444
        | 0x11446 | 0x114B3..=0x114B8 | 0x114BA | 0x114BF..=0x114C0 | 0x114C2..=0x114C3
        | 0x115B2..=0x115B5 | 0x115BC..=0x115BD | 0x115BF..=0x115C0 | 0x115DC..=0x115DD
        | 0x11633..=0x1163A | 0x1163D | 0x1163F..=0x11640 | 0x116AB | 0x116AD
        | 0x116B0..=0x116B5 | 0x116B7 | 0x1171D..=0x1171F | 0x11722..=0x11725
        | 0x11727..=0x1172B | 0x11C30..=0x11C36 | 0x11C38..=0x11C3D | 0x11C3F
        | 0x11C92..=0x11CA7 | 0x11CAA..=0x11CB0 | 0x11CB2..=0x11CB3 | 0x11CB5..=0x11CB6
        | 0x16AF0..=0x16AF4 | 0x16B30..=0x16B36 | 0x16F4F | 0x16F8F..=0x16F92
        | 0x16FE4 | 0x1BC9D..=0x1BC9E | 0x1D167..=0x1D169 | 0x1D173..=0x1D182
        | 0x1D185..=0x1D18B | 0x1D1AA..=0x1D1AD | 0x1D242..=0x1D244
    ) || is_indic_mark(c)
}

/// Common Indic vowel signs / virama etc. (spacing and non-spacing marks in
/// the main Indic blocks). Approximation: the mark subranges of Devanagari
/// through Malayalam.
fn is_indic_mark(c: char) -> bool {
    matches!(c as u32,
        0x0900..=0x0902 | 0x093A | 0x093C | 0x0941..=0x0948 | 0x094D
        | 0x0951..=0x0957 | 0x0962..=0x0963
        | 0x0981 | 0x09BC | 0x09C1..=0x09C4 | 0x09CD | 0x09E2..=0x09E3
        | 0x0A01..=0x0A02 | 0x0A3C | 0x0A41..=0x0A42 | 0x0A47..=0x0A48
        | 0x0A4B..=0x0A4D | 0x0A51 | 0x0A70..=0x0A71 | 0x0A75
        | 0x0A81..=0x0A82 | 0x0ABC | 0x0AC1..=0x0AC5 | 0x0AC7..=0x0AC8
        | 0x0ACD | 0x0AE2..=0x0AE3
        | 0x0B01 | 0x0B3C | 0x0B3F | 0x0B41..=0x0B44 | 0x0B4D | 0x0B56
        | 0x0B62..=0x0B63 | 0x0B82 | 0x0BC0 | 0x0BCD
        | 0x0C3E..=0x0C40 | 0x0C46..=0x0C48 | 0x0C4A..=0x0C4D
        | 0x0C55..=0x0C56 | 0x0C62..=0x0C63
        | 0x0C81 | 0x0CBC | 0x0CBF | 0x0CC6 | 0x0CCC..=0x0CCD
        | 0x0CE2..=0x0CE3
        | 0x0D01 | 0x0D41..=0x0D44 | 0x0D4D | 0x0D62..=0x0D63
    )
}

fn is_regional_indicator(c: char) -> bool {
    matches!(c as u32, 0x1F1E6..=0x1F1FF)
}

fn is_zwj(c: char) -> bool {
    c == '\u{200D}'
}

/// Hangul Jamo classes for GB6–GB8 (L, V, T, LV, LVT).
#[derive(PartialEq, Clone, Copy)]
enum Jamo {
    L,
    V,
    T,
    Lv,
    Lvt,
    Other,
}

fn jamo_class(c: char) -> Jamo {
    match c as u32 {
        0x1100..=0x115F | 0xA960..=0xA97C => Jamo::L,
        0x1160..=0x11FF if (c as u32) <= 0x11A7 => Jamo::V,
        0x11A8..=0x11FF | 0xD7FB..=0xD7FF => Jamo::T,
        0xD7B0..=0xD7C6 => Jamo::V,
        0xAC00..=0xD7A3 => {
            if (c as u32 - 0xAC00) % 28 == 0 {
                Jamo::Lv
            } else {
                Jamo::Lvt
            }
        }
        _ => Jamo::Other,
    }
}

/// Spacing marks (GCB=SpacingMark, GB9a): mostly Indic vowel signs
/// that occupy their own advance but stay in the cluster.
pub(crate) fn is_spacing_mark(c: char) -> bool {
    matches!(c as u32,
        0x0903 | 0x093B | 0x093E..=0x0940 | 0x0949..=0x094C | 0x094E..=0x094F
        | 0x0982..=0x0983 | 0x09BE..=0x09C0 | 0x09C7..=0x09C8 | 0x09CB..=0x09CC
        | 0x0A03 | 0x0A3E..=0x0A40 | 0x0A83 | 0x0ABE..=0x0AC0 | 0x0AC9
        | 0x0B02..=0x0B03 | 0x0B3E | 0x0B40 | 0x0B47..=0x0B48 | 0x0B4B..=0x0B4C
        | 0x0B57 | 0x0BBE..=0x0BBF | 0x0BC1..=0x0BC2 | 0x0BC6..=0x0BC8 | 0x0BCA..=0x0BCC
        | 0x0C01 | 0x0C3F | 0x0C41..=0x0C44 | 0x0C81 | 0x0CBE | 0x0CC0..=0x0CC4
        | 0x0CC7..=0x0CC8 | 0x0CCA..=0x0CCB | 0x0CD5..=0x0CD6
        | 0x0D02..=0x0D03 | 0x0D3E..=0x0D40 | 0x0D46..=0x0D48 | 0x0D4A..=0x0D4C | 0x0D57
        | 0x0DCA | 0x0DCF..=0x0DD4 | 0x0DD6 | 0x0DD8..=0x0DDF | 0x0DF2..=0x0DF3
        | 0x0E24 | 0x0E26 | 0x0E30..=0x0E33 | 0x0E40..=0x0E46
        | 0x0EB0 | 0x0EB2..=0x0EB3 | 0x0EBD | 0x0EC0..=0x0EC4 | 0x0EC6
        | 0x0F77 | 0x0F79 | 0x0F7A..=0x0F7D | 0x0F80 | 0x0F84
        | 0x102B..=0x102C | 0x1031 | 0x1038 | 0x103B..=0x103C | 0x1056..=0x1057
        | 0x1062..=0x1064 | 0x1067..=0x106D | 0x1083..=0x1084 | 0x108C | 0x109C..=0x109D
        | 0x17B6 | 0x17BE..=0x17C5 | 0x17C7..=0x17C8 | 0x1923..=0x1926 | 0x1929..=0x192B
        | 0x1930..=0x1931 | 0x1933..=0x1938 | 0x19B0..=0x19C0 | 0x19C8..=0x19C9
        | 0x1A19..=0x1A1A | 0x1A55 | 0x1A57 | 0x1A61 | 0x1A63..=0x1A64 | 0x1A6D..=0x1A72
        | 0x1B04 | 0x1B35 | 0x1B3B | 0x1B3D..=0x1B41 | 0x1B43..=0x1B44
        | 0x1B82 | 0x1BA1 | 0x1BA6..=0x1BA7 | 0x1BAA | 0x1BE7 | 0x1BEA..=0x1BEC
        | 0x1BEE | 0x1BF2..=0x1BF3 | 0xA788 | 0xA823..=0xA824 | 0xA827
        | 0xA880..=0xA881 | 0xA8B4..=0xA8C3 | 0xA952..=0xA953 | 0xA983
        | 0xA9B4..=0xA9B5 | 0xA9BA..=0xA9BB | 0xA9BD | 0xA9E6 | 0xAA2F..=0xAA30
        | 0xAA33..=0xAA34 | 0xAA40..=0xAA42 | 0xAA7B | 0xAAB1 | 0xAAB5..=0xAAB6
        | 0xAAB9..=0xAABD | 0xAAC0 | 0xAAC2 | 0xAAEB..=0xAAEC | 0xAAEE..=0xAAF0
        | 0xAAF5 | 0xABE3..=0xABE4 | 0xABE6..=0xABE7 | 0xABE9..=0xABEA | 0xABEC
        | 0x11000 | 0x11002 | 0x11038..=0x11046 | 0x1107F..=0x11081
        | 0x110B0..=0x110B2 | 0x110B7..=0x110B8 | 0x11103..=0x11126
        | 0x1112C | 0x11145..=0x11146 | 0x11182 | 0x111B3..=0x111B5 | 0x111BF..=0x111C0
        | 0x111C2..=0x111C5 | 0x111C9 | 0x111CC | 0x1122C..=0x1122E | 0x11232..=0x11233
        | 0x11235 | 0x112E0..=0x112E2 | 0x11302..=0x11303 | 0x1133E..=0x1133F
        | 0x11341..=0x11348 | 0x1134B..=0x1134C | 0x11357 | 0x1135D..=0x11361
        | 0x11435..=0x11437 | 0x11440..=0x11441 | 0x11445 | 0x114B1..=0x114B2
        | 0x114B9 | 0x114BB..=0x114BE | 0x114C1 | 0x115AF..=0x115B1 | 0x115B8..=0x115BB
        | 0x115BE | 0x11630..=0x11632 | 0x1163B..=0x1163C | 0x1163E | 0x11643
        | 0x116AC | 0x116AE..=0x116AF | 0x116B6 | 0x11700..=0x1171A | 0x11720..=0x11721
        | 0x11726 | 0x11A01..=0x11A0A | 0x11A33..=0x11A38 | 0x11A3B..=0x11A3E
        | 0x11A47 | 0x11A51..=0x11A56 | 0x11A59..=0x11A5B | 0x11A8A..=0x11A96
        | 0x11A98..=0x11A99 | 0x11C2C..=0x11C2E | 0x11C3E | 0x11C40..=0x11C45
        | 0x11C50..=0x11C6C | 0x11C71..=0x11C8F | 0x11C92..=0x11CA7
        | 0x16AF5 | 0x16B37..=0x16B3B | 0x16F51..=0x16F7E | 0x16F8F..=0x16F92
        | 0x16FE4 | 0x1BC9D..=0x1BC9E | 0x1D165..=0x1D166 | 0x1D16D..=0x1D172
    )
}

/// Prepend characters (GB9b): no break after them.
fn is_prepend(c: char) -> bool {
    matches!(c as u32,
        0x0600..=0x0605 | 0x06DD | 0x070F | 0x0890..=0x0891 | 0x08E2
        | 0x0D4E | 0x110BD | 0x110CD | 0x111C2..=0x111C5 | 0x111C9
        | 0x111CC | 0x111D0..=0x111D5 | 0x10A06..=0x10A0B | 0x10A15
        | 0x10A38..=0x10A3A | 0x10A3F | 0x10AE5..=0x10AE6 | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A | 0x1D17B..=0x1D182 | 0x1D185..=0x1D18B
        | 0x1D1AA..=0x1D1AD | 0x1D242..=0x1D244)
}

/// GCB Control / CR / LF (GB4/GB5 break around them).
fn is_control(c: char) -> bool {
    matches!(c as u32, 0x0000..=0x0009 | 0x000B..=0x000C | 0x000E..=0x001F
        | 0x007F..=0x009F | 0x00AD | 0x061C | 0x180E | 0x200B | 0x200E..=0x200F
        | 0x2028..=0x2029 | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
        | 0xFEFF | 0xFFF0..=0xFFFB | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A | 0xE0001)
        && c != '\u{200D}'
}

/// Extended_Pictographic (GB11), practical ranges.
pub fn is_extended_pictographic(c: char) -> bool {
    matches!(c as u32,
        0x00A9 | 0x00AE | 0x203C | 0x2049 | 0x2122 | 0x2139
        | 0x2194..=0x2199 | 0x21A9..=0x21AA | 0x231A..=0x231B | 0x2328
        | 0x2388 | 0x23CF | 0x23E9..=0x23F3 | 0x23F8..=0x23FA | 0x24C2
        | 0x25AA..=0x25AB | 0x25B6 | 0x25C0 | 0x25FB..=0x25FE
        | 0x2600..=0x2605 | 0x2607..=0x2612 | 0x2614..=0x2685 | 0x2692..=0x2705
        | 0x2708..=0x2712 | 0x2714 | 0x2716 | 0x271D | 0x2721 | 0x2728
        | 0x2733..=0x2734 | 0x2744 | 0x2747 | 0x274C | 0x274E
        | 0x2753..=0x2755 | 0x2757 | 0x2763..=0x2767 | 0x2795..=0x2797
        | 0x27A1 | 0x27B0 | 0x27BF | 0x2921..=0x2922 | 0x2934..=0x2935
        | 0x2B05..=0x2B07 | 0x2B1B..=0x2B1C | 0x2B50 | 0x2B55
        | 0x3030 | 0x303D | 0x3297 | 0x3299
        | 0x1F000..=0x1FAFF | 0xFFFD)
}

/// Indic virama/linker for GB9c (conjunct clusters stay together).
fn is_linker(c: char) -> bool {
    matches!(
        c as u32,
        0x094D
            | 0x09CD
            | 0x0A4D
            | 0x0ACD
            | 0x0B4D
            | 0x0BCD
            | 0x0C4D
            | 0x0CCD
            | 0x0D4D
            | 0x0DCA
            | 0x1039
            | 0x103A
            | 0x17D1
            ..=0x17D3
                | 0x1B45
                | 0xA98B
                | 0xA9C0
                | 0xAAF6
                | 0x11002
                | 0x110B9
                | 0x11133
                | 0x111C0
                | 0x11241
                | 0x11722
                | 0x11932
                | 0x11A47
                | 0x11C3F
                | 0x11D44
                | 0x11D97
                | 0x16AF5
                | 0x1BC9E
    )
}

fn is_indic(c: char) -> bool {
    matches!(c as u32, 0x0900..=0x0D7F)
}

/// Byte offsets of grapheme-cluster boundaries in `s`, including 0 and
/// `s.len()`.
pub fn grapheme_boundaries(s: &str) -> Vec<usize> {
    let mut bounds = vec![0];
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let mut ri_run = 0usize; // consecutive regional indicators ending at prev
    for i in 1..chars.len() {
        let (byte, c) = chars[i];
        let prev = chars[i - 1].1;
        if is_regional_indicator(prev) {
            ri_run += 1;
        } else {
            ri_run = 0;
        }
        let break_here = if prev == '\r' && c == '\n' {
            false // GB3: CRLF stays together
        } else if prev == '\r' || prev == '\n' || is_control(prev) {
            true // GB4: break after control/CR/LF
        } else if c == '\r' || c == '\n' || is_control(c) {
            true // GB5: break before control/CR/LF
        } else if is_combining_mark(c) || is_zwj(c) || is_spacing_mark(c) {
            false // GB9/GB9a: never break before extenders/spacing marks/ZWJ
        } else if is_prepend(prev) {
            false // GB9b
        } else if is_linker(prev)
            && chars[..i - 1]
                .iter()
                .rev()
                .find(|&&(_, p)| !is_combining_mark(p) && !is_spacing_mark(p))
                .map_or(false, |&(_, p)| {
                    is_indic(p) && matches!(p as u32 & 0x7F, 0x15..=0x39 | 0x58..=0x5F)
                })
            && c.is_alphabetic()
            && matches!(c as u32, 0x0900..=0x0D7F | 0x0F00..=0x0FFF
                | 0x1000..=0x109F | 0x1700..=0x17FF | 0x1A00..=0x1B7F
                | 0xA900..=0xA9FF | 0x11000..=0x11FFF)
        {
            false // GB9c: Indic conjunct (consonant+virama+consonant);
                  // a virama before a space/Latin letter still breaks
        } else if is_zwj(prev) {
            // GB11: ExtPic Extend* ZWJ x ExtPic only; "a ZWJ b"
            // breaks before b.
            !(is_extended_pictographic(c)
                && chars[..i - 1]
                    .iter()
                    .rev()
                    .find(|&&(_, p)| !is_combining_mark(p))
                    .map_or(false, |&(_, p)| is_extended_pictographic(p)))
        } else if is_regional_indicator(prev) && is_regional_indicator(c) {
            ri_run % 2 == 0 // GB12/13: flags are RI pairs
        } else {
            // GB6–GB8: Hangul Jamo sequences.
            !matches!(
                (jamo_class(prev), jamo_class(c)),
                (Jamo::L, Jamo::L | Jamo::V | Jamo::Lv | Jamo::Lvt)
                    | (Jamo::Lv | Jamo::V, Jamo::V | Jamo::T)
                    | (Jamo::Lvt | Jamo::T, Jamo::T)
            )
        };
        if break_here {
            bounds.push(byte);
        }
    }
    if !s.is_empty() {
        bounds.push(s.len());
    }
    bounds
}

/// Split `s` into grapheme clusters (user-perceived characters).
pub fn graphemes(s: &str) -> Vec<&str> {
    grapheme_boundaries(s)
        .windows(2)
        .map(|w| &s[w[0]..w[1]])
        .collect()
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Byte offsets of word boundaries: transitions between word characters
/// (alphanumeric + `_`, including attached combining marks) and everything
/// else. Includes 0 and `s.len()` for non-empty input. An apostrophe
/// between word characters does not split (`don't` is one word).
pub fn word_boundaries(s: &str) -> Vec<usize> {
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let mut bounds = Vec::new();
    if s.is_empty() {
        return bounds;
    }
    bounds.push(0);
    let word_at = |i: usize| -> bool {
        let c = chars[i].1;
        if is_word_char(c) || is_combining_mark(c) {
            return true;
        }
        // Internal apostrophe: don't / l'homme.
        if (c == '\'' || c == '\u{2019}' || c == '\u{05F3}') && i > 0 && i + 1 < chars.len() {
            return is_word_char(chars[i - 1].1) && is_word_char(chars[i + 1].1);
        }
        // Numeric separators inside numbers: 1.5, 1,000, 12:30, 1'000.
        if matches!(
            c,
            '.' | ','
                | ':'
                | '\u{00B7}'
                | '\u{0387}'
                | '\u{FE13}'
                | '\u{FE55}'
                | '\u{FF0C}'
                | '\u{FF0E}'
                | '\u{066B}'
                | '\u{066C}'
                | '\u{060C}'
        ) && i > 0
            && i + 1 < chars.len()
            && chars[i - 1].1.is_numeric()
            && chars[i + 1].1.is_numeric()
        {
            return true;
        }
        // MidLetter/MidNumLet between letters does not split
        // (example.com, a:b, e.g).
        if matches!(
            c,
            '.' | ':'
                | '\u{00B7}'
                | '\u{0387}'
                | '\u{FE13}'
                | '\u{FE55}'
                | '\u{FF1A}'
                | '\u{FF0E}'
                | '\u{05F4}'
        ) && i > 0
            && i + 1 < chars.len()
        {
            return chars[i - 1].1.is_alphabetic() && chars[i + 1].1.is_alphabetic();
        }
        // Katakana middle dot joins katakana runs.
        if (c == '\u{30FB}' || c == '\u{FF65}') && i > 0 && i + 1 < chars.len() {
            let kata =
                |c: char| matches!(c as u32, 0x30A0..=0x30FF | 0x31F0..=0x31FF | 0xFF66..=0xFF9D);
            return kata(chars[i - 1].1) && kata(chars[i + 1].1);
        }
        false
    };
    for i in 1..chars.len() {
        if word_at(i) != word_at(i - 1) {
            bounds.push(chars[i].0);
        }
    }
    bounds.push(s.len());
    bounds
}

/// The words in `s` (maximal runs of word characters), in order.
pub fn words(s: &str) -> Vec<&str> {
    word_boundaries(s)
        .windows(2)
        .map(|w| &s[w[0]..w[1]])
        .filter(|w| w.chars().any(|c| c.is_alphanumeric()))
        .collect()
}

/// Number of grapheme clusters (user-perceived characters).
pub fn grapheme_count(s: &str) -> usize {
    grapheme_boundaries(s).len().saturating_sub(1)
}

/// First `n` grapheme clusters of `s` (never splits a cluster).
pub fn truncate_graphemes(s: &str, n: usize) -> &str {
    let bounds = grapheme_boundaries(s);
    match bounds.get(n) {
        Some(&end) => &s[..end],
        None => s,
    }
}

/// Last `n` grapheme clusters of `s`.
pub fn tail_graphemes(s: &str, n: usize) -> &str {
    let bounds = grapheme_boundaries(s);
    let clusters = bounds.len().saturating_sub(1);
    if n >= clusters {
        return s;
    }
    &s[bounds[clusters - n]..]
}

/// Byte offset of the grapheme boundary at or before `byte`
/// (clamped into the string; safe cursor snapping for editors).
pub fn snap_to_grapheme_boundary(s: &str, byte: usize) -> usize {
    let byte = byte.min(s.len());
    grapheme_boundaries(s)
        .into_iter()
        .take_while(|&b| b <= byte)
        .last()
        .unwrap_or(0)
}

/// Reverse by grapheme cluster (flags/ZWJ emoji stay intact).
pub fn reverse_graphemes(s: &str) -> String {
    graphemes(s).into_iter().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uax29_rules() {
        // GB4/GB5 controls break around themselves.
        assert_eq!(graphemes("a\u{7}b"), vec!["a", "\u{7}", "b"]);
        assert_eq!(graphemes("a\nb"), vec!["a", "\n", "b"]);
        assert_eq!(graphemes("a\r\nb"), vec!["a", "\r\n", "b"]);
        // GB11: ZWJ joins emoji, not plain letters.
        assert_eq!(graphemes("a\u{200D}b").len(), 2);
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        assert_eq!(graphemes(family), vec![family]);
        // GB9c Indic conjunct is one cluster.
        assert_eq!(graphemes("\u{0915}\u{094D}\u{0937}").len(), 1);
        // Spacing mark (aa-matra) stays with consonant.
        assert_eq!(graphemes("\u{0915}\u{093E}").len(), 1);
        // ZWNJ attaches to previous.
        assert_eq!(graphemes("a\u{200C}b"), vec!["a\u{200C}", "b"]);
        // Three regional indicators: pair + single.
        assert_eq!(graphemes("\u{1F1E6}\u{1F1E7}\u{1F1E8}").len(), 2);
        assert_eq!(grapheme_count("hello"), 5);
        assert_eq!(truncate_graphemes("a\u{301}bc", 2), "a\u{301}b");
        assert_eq!(tail_graphemes("abcd", 2), "cd");
        assert_eq!(
            reverse_graphemes("ab\u{1F1E6}\u{1F1E7}"),
            "\u{1F1E6}\u{1F1E7}ba"
        );
        assert_eq!(snap_to_grapheme_boundary("a\u{301}b", 2), 0);
    }

    #[test]
    fn word_numbers() {
        assert_eq!(
            words("pi is 3.14, time 12:30, count 1,000"),
            vec!["pi", "is", "3.14", "time", "12:30", "count", "1,000"]
        );
        assert_eq!(words("end. Next"), vec!["end", "Next"]);
        // Leading combining mark does not swallow the word.
        assert_eq!(words("\u{301}abc def"), vec!["\u{301}abc", "def"]);
        // Virama before a space is not a conjunct cluster.
        assert_eq!(graphemes("\u{0915}\u{094D} x").len(), 3);
    }

    #[test]
    fn boundaries_always_partition() {
        // Deterministic pseudo-random Unicode soup: boundaries must
        // be sorted, in-range, and partition the string exactly.
        let mut state = 0x1234_5678u32;
        let mut next = move || {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            state
        };
        for _ in 0..200 {
            let s: String = (0..40)
                .filter_map(|_| char::from_u32(next() % 0x3000))
                .collect();
            let bounds = grapheme_boundaries(&s);
            assert_eq!(bounds.first(), Some(&0));
            if !s.is_empty() {
                assert_eq!(bounds.last(), Some(&s.len()));
            }
            assert!(bounds.windows(2).all(|w| w[0] < w[1]));
            assert_eq!(graphemes(&s).concat(), s);
            assert_eq!(
                word_boundaries(&s).last().copied(),
                if s.is_empty() { None } else { Some(s.len()) }
            );
        }
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_word_midletter_digits_underscore() {
        assert_eq!(
            words("example.com and e.g. this"),
            vec!["example.com", "and", "e.g", "this"]
        );
        assert_eq!(words("a:b a\u{00B7}b"), vec!["a:b", "a\u{00B7}b"]);
        assert_eq!(words("\u{0967}.\u{096B} x"), vec!["\u{0967}.\u{096B}", "x"]);
        assert_eq!(words("___ _foo bar_"), vec!["_foo", "bar_"]);
        assert_eq!(
            words("\u{30AB}\u{FF65}\u{30AB}"),
            vec!["\u{30AB}\u{FF65}\u{30AB}"]
        );
    }
    #[test]
    fn proof82_gb9c_requires_indic_consonant() {
        assert_eq!(graphemes("a\u{094D}\u{0915}").len(), 2);
        assert_eq!(graphemes("\u{0915}\u{094D}\u{0937}").len(), 1);
        assert_eq!(graphemes("\u{0915}\u{093C}\u{094D}\u{0937}").len(), 1);
    }
}

#[cfg(test)]
mod proof115_tests {
    use super::*;
    #[test]
    fn proof115_segment_egyptian_format_controls_are_gcb_control() {
        // GraphemeBreakProperty: 13430..1343F is Control, like the
        // already-listed FFF0..FFF8 specials: GB4/GB5 break around
        // it, so a following combining mark does not attach to it.
        for c in ['\u{13430}', '\u{1343f}', '\u{fff0}', '\u{fff8}'] {
            assert!(is_control(c), "{c:?}");
            assert!(!is_combining_mark(c), "{c:?}");
        }
        assert_eq!(
            graphemes("a\u{13430}\u{301}b"),
            vec!["a", "\u{13430}", "\u{301}", "b"]
        );
    }
    #[test]
    fn proof115_segment_noncharacters_are_gcb_other_pins() {
        // FDD0..FDEF and plane *FFFE/*FFFF are GCB Other, not
        // Extend/Control: they are not combining marks, and a
        // following combining mark attaches to them. Widening
        // is_combining_mark/is_control to the canonical refuse
        // set would break UAX #29 here.
        for c in [
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(!is_combining_mark(c), "{c:?}");
            assert!(!is_control(c), "{c:?}");
            assert!(!is_spacing_mark(c), "{c:?}");
            assert!(!is_prepend(c), "{c:?}");
        }
        assert_eq!(
            graphemes("a\u{fdd0}\u{301}b"),
            vec!["a", "\u{fdd0}\u{301}", "b"]
        );
        assert_eq!(
            graphemes("a\u{1fffe}\u{301}b"),
            vec!["a", "\u{1fffe}\u{301}", "b"]
        );
        // Contrast: variation-selector supplement is Extend.
        assert!(is_combining_mark('\u{e01ef}'));
    }
}
