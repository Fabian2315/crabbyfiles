//! Canonical spelling rules shared by every Paint surface
//! (proof round 9).
//!
//! Two families, one definition each, so surfaces cannot
//! drift apart again:
//!
//! - The invisible/format character set: characters that
//!   reorder, hide, or annotate text invisibly, plus
//!   noncharacters that must never be interchanged. Every
//!   name/text sanitizer strips (or refuses) exactly this
//!   set. ZWJ (U+200D) and ZWNJ (U+200C) are deliberately
//!   *not* in it — Persian/Arabic shaping and emoji
//!   sequences need them — and variation selectors stay
//!   legal in text content; both are still stripped from
//!   names via [`is_invisible_name_char`], where they only
//!   mint look-alike identities.
//! - Canonical numeric spelling for Paint's own persisted
//!   text formats: the spelling the encoders emit
//!   (`Display` for integers/floats, `{:08x}` for colours).
//!   Decoders refuse `+N`, `00N`, `-0`, `5.`/`.5`/`5e0`,
//!   trailing-zero fractions, non-`0`/`1` booleans and
//!   short/upper-case hex instead of silently
//!   reinterpreting a file no encoder could have written.
//!   External interchange formats keep their own grammars.

/// True for invisible/format characters and noncharacters:
/// soft hyphen, combining grapheme joiner, Arabic/Syriac
/// format signs, Khmer inherent vowels, Mongolian free
/// variation selectors, Arabic letter mark, Mongolian vowel
/// separator, zero-width space and directional marks, bidi
/// embeddings/overrides/isolates, word joiner and invisible
/// operators, deprecated format chars (U+206A..=U+206F),
/// BOM, interlinear annotation anchors, shorthand and
/// musical format controls, tag characters, Egyptian
/// format controls (U+13430..=U+1343F), specials
/// (U+FDD0..=U+FDEF noncharacters, U+FFF0..=U+FFF8), and
/// plane noncharacters (U+xFFFE / U+xFFFF on every plane).
pub fn is_format_control(c: char) -> bool {
    let cp = c as u32;
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180d}'
            | '\u{180f}'
            | '\u{180e}'
            | '\u{200b}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d182}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{fdd0}'..='\u{fdef}'
            | '\u{fff0}'..='\u{fff8}'
    ) || cp & 0xfffe == 0xfffe && cp >= 0xfffe
}

/// True for characters that must not appear in a *name*
/// (layer, preset, palette, family, pigment, title): the
/// format set plus variation selectors and Hangul fillers,
/// which are invisible payload carriers in a label even
/// though they are legitimate in text content.
pub fn is_invisible_name_char(c: char) -> bool {
    is_format_control(c)
        || matches!(
            c,
            '\u{200c}'
                | '\u{200d}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{e0100}'..='\u{e01ef}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{ffa0}'
        )
}

/// Canonical unsigned spelling: `0` or `[1-9][0-9]*`.
pub fn is_canonical_unsigned(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}

/// Canonical signed spelling: canonical unsigned, or `-`
/// followed by a non-zero canonical unsigned (`-0` is not
/// a spelling any encoder emits).
pub fn is_canonical_signed(s: &str) -> bool {
    match s.strip_prefix('-') {
        Some(rest) => rest != "0" && is_canonical_unsigned(rest),
        None => is_canonical_unsigned(s),
    }
}

/// Canonical float spelling, as `f32`'s `Display` emits for
/// the bounded values Paint persists: canonical signed
/// integer part, optionally `.` plus a fraction whose last
/// digit is non-zero. No sign-plus, exponent, bare `.5`/
/// `5.`, leading zeros, `-0`, or trailing-zero fraction.
pub fn is_canonical_float(s: &str) -> bool {
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    // "-0" alone is not a spelling Display emits, but
    // "-0.5" is: allow the signed-zero integer part only
    // when a non-zero fraction follows.
    if int_part == "-0" {
        return matches!(frac_part, Some(f) if is_canonical_fraction(f));
    }
    if !is_canonical_signed(int_part) {
        return false;
    }
    match frac_part {
        None => true,
        Some(f) => is_canonical_fraction(f),
    }
}

fn is_canonical_fraction(f: &str) -> bool {
    !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()) && !f.ends_with('0')
}

/// Parse a canonically-spelled `u64`; `None` for any other
/// spelling or an out-of-range value.
pub fn parse_canonical_u64(s: &str) -> Option<u64> {
    if is_canonical_unsigned(s) {
        s.parse().ok()
    } else {
        None
    }
}

/// Parse a canonically-spelled `i64`.
pub fn parse_canonical_i64(s: &str) -> Option<i64> {
    if is_canonical_signed(s) {
        s.parse().ok()
    } else {
        None
    }
}

/// Parse a canonically-spelled finite `f32`: the spelling
/// must be exactly what `Display` emits for the value
/// (proof round 12). Shape alone accepted `16777217`
/// (value 16777216) and a tiny negative that underflows
/// to the `-0` this module refuses.
pub fn parse_canonical_f32(s: &str) -> Option<f32> {
    if is_canonical_float(s) {
        s.parse::<f32>()
            .ok()
            .filter(|v| v.is_finite() && v.to_string() == s)
    } else {
        None
    }
}

/// Parse a canonically-spelled boolean flag: exactly `0`
/// or `1`, as the settings encoder writes.
pub fn parse_canonical_bool(s: &str) -> Option<bool> {
    match s {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Parse a canonically-spelled ARGB colour: exactly eight
/// lower-case hex digits, as `{:08x}` writes. Alpha-0 with
/// stored RGB is not canonical (`00000000` is the only
/// transparent spelling) and refuses (proof24).
pub fn parse_canonical_hex_color(s: &str) -> Option<u32> {
    if s.len() == 8
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        let v = u32::from_str_radix(s, 16).ok()?;
        if v >> 24 == 0 && v != 0 {
            None
        } else {
            Some(v)
        }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_set_boundaries() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_control(c), "U+{:04X}", c as u32);
        }
        // Neighbours that are real text stay real text.
        for c in [
            '\u{200c}',  // ZWNJ
            '\u{200d}',  // ZWJ
            '\u{fe0f}',  // variation selector (text-legal)
            '\u{1342f}', // egyptian hieroglyph, not format
            '\u{13440}',
            '\u{fdcf}',
            '\u{fff9}',
            '\u{fffd}', // replacement char is visible
            'A',
        ] {
            if c == '\u{fff9}' {
                assert!(is_format_control(c));
            } else {
                assert!(!is_format_control(c), "U+{:04X}", c as u32);
            }
        }
        assert!(is_invisible_name_char('\u{fe0f}'));
        assert!(is_invisible_name_char('\u{200d}'));
        assert!(is_invisible_name_char('\u{200c}'));
    }

    #[test]
    fn numeric_spelling_boundaries() {
        for s in ["0", "7", "64", "18446744073709551615"] {
            assert!(is_canonical_unsigned(s), "{s}");
        }
        for s in ["", "+7", "07", "00", "-7", " 7", "7 ", "7\n"] {
            assert!(!is_canonical_unsigned(s), "{s:?}");
        }
        for s in ["0", "-7", "7"] {
            assert!(is_canonical_signed(s), "{s}");
        }
        for s in ["-0", "+7", "-07", "--7", "-"] {
            assert!(!is_canonical_signed(s), "{s:?}");
        }
        for s in ["0", "-0.5", "0.5", "5", "-90", "0.05", "12.25"] {
            assert!(is_canonical_float(s), "{s}");
            assert!(parse_canonical_f32(s).is_some(), "{s}");
        }
        for s in [
            "-0", "+5", "05", "5.", ".5", "5e0", "5.0", "0.50", "NaN", "inf", "-inf", "1_000",
        ] {
            assert!(!is_canonical_float(s), "{s:?}");
            assert!(parse_canonical_f32(s).is_none(), "{s:?}");
        }
        assert_eq!(parse_canonical_bool("0"), Some(false));
        assert_eq!(parse_canonical_bool("1"), Some(true));
        for s in ["2", "+1", "01", "true", ""] {
            assert_eq!(parse_canonical_bool(s), None, "{s:?}");
        }
        assert_eq!(parse_canonical_hex_color("ffff0000"), Some(0xffff_0000));
        for s in ["FFFF0000", "ff0000", "+fff0000", "0xffff0000", "ffff000"] {
            assert_eq!(parse_canonical_hex_color(s), None, "{s:?}");
        }
    }
}
