//! Unicode Bidirectional Algorithm subset (UAX #9).
//!
//! Covers the classes that matter for Latin / Hebrew / Arabic mixed text:
//! L, R, AL, EN, AN, ES, ET, CS, NSM, WS, ON, B, S. Implements rules
//! P2/P3 (paragraph level), W1-W7 (weak), N1/N2 (neutral), I1/I2
//! (implicit levels) and L2 (visual reordering). Explicit embeddings /
//! overrides / isolates (X1-X10) are out of scope: their control chars are
//! treated as boundary neutrals (glued to the preceding run), so text
//! relying on isolate semantics will not reorder fully correctly.
//!
//! Levels are per `char` (not per grapheme); callers shaping runs should
//! group by level.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BidiClass {
    L,
    R,
    AL,
    EN,
    AN,
    ES,
    ET,
    CS,
    NSM,
    WS,
    ON,
    B,
    S,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseDirection {
    Ltr,
    Rtl,
    /// First strong character decides (rule P2/P3); default LTR.
    Auto,
}

/// Classify a character. Ranges are the practical subset of Bidi_Class.
pub fn bidi_class(ch: char) -> BidiClass {
    let cp = ch as u32;
    match cp {
        0x200E => BidiClass::L,          // LRM: strong L
        0x200F | 0x061C => BidiClass::R, // RLM / ALM: strong R
        // BN: joiners, soft hyphen, CGJ, variation selectors,
        // explicit formatting controls (embeddings/overrides/
        // isolates are not resolved by this subset; treating them
        // as BN keeps them glued to neighbours instead of acting
        // as neutrals that can flip surrounding runs).
        0x00AD
        | 0x034F
        | 0x180E
        | 0x200B..=0x200D
        | 0x2060
        | 0xFE00..=0xFE0F
        | 0xFEFF
        | 0x202A..=0x202E
        | 0x2066..=0x2069
        | 0x206A..=0x206F
        | 0xE0001
        | 0xE0020..=0xE007F
        | 0xE0100..=0xE01EF
        // BN noncharacters/reserved specials (proof115, canonical
        // set parity): FDD0..FDEF must precede the FB50..FDFF AL
        // arm below, which would otherwise swallow it.
        | 0xFDD0..=0xFDEF
        | 0xFFF0..=0xFFF8 => BidiClass::NSM,
        // Plane noncharacters *FFFE/*FFFF are BN too (same
        // (cp & 0xffff) >= 0xfffe form as fallback/font).
        _ if (cp & 0xffff) >= 0xfffe => BidiClass::NSM,
        // Egyptian hieroglyph format controls are Cf but their
        // Bidi_Class is L (strong), not BN (proof115).
        0x13430..=0x1343F => BidiClass::L,
        0x0009 | 0x000B | 0x001F => BidiClass::S,
        0x000A | 0x000D | 0x001C..=0x001E | 0x0085 | 0x2029 => BidiClass::B,
        0x0020 | 0x1680 | 0x2000..=0x200A | 0x205F | 0x3000 => BidiClass::WS,
        0x0030..=0x0039
        | 0xFF10..=0xFF19
        | 0x00B2
        | 0x00B3
        | 0x00B9
        | 0x2070
        | 0x2074..=0x2079
        | 0x2080..=0x2089 => BidiClass::EN,
        0x002B | 0x002D | 0x2212 | 0xFF0B | 0xFF0D => BidiClass::ES,
        0x0023
        | 0x0024
        | 0x0025
        | 0x00A2..=0x00A5
        | 0x00B0
        | 0x066A
        | 0x2030
        | 0x2031
        | 0x2032..=0x2034
        | 0x20A0..=0x20BF
        | 0x2103
        | 0x2109
        | 0xFF04
        | 0xFFE0..=0xFFE6 => BidiClass::ET,
        0x002C | 0x002E | 0x002F | 0x003A | 0x00A0 | 0x060C | 0x066B | 0x066C | 0x202F | 0x2044
        | 0x2215 | 0xFF0C | 0xFF0E | 0xFF0F | 0xFF1A => BidiClass::CS,
        // Hebrew block: letters R, points NSM.
        0x0591..=0x05BD | 0x05BF | 0x05C1..=0x05C2 | 0x05C4..=0x05C7 => BidiClass::NSM,
        0x0590..=0x05FF => BidiClass::R,
        // Arabic presentation forms + main block.
        0xFB50..=0xFDFF | 0xFE70..=0xFEFF => BidiClass::AL,
        0x0660..=0x0669 => BidiClass::AN, // Arabic-Indic digits
        0x06F0..=0x06F9 => BidiClass::EN, // Extended Arabic-Indic (EN per UCD)
        0x0610..=0x061A
        | 0x0640
        | 0x064B..=0x065F
        | 0x0670
        | 0x06D6..=0x06DC
        | 0x06DF..=0x06E4
        | 0x06E7..=0x06E8
        | 0x06EA..=0x06ED => BidiClass::NSM,
        0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0x0870..=0x089F => BidiClass::AL,
        // Other RTL scripts: Syriac, Samaritan, Mandaic, Thaana,
        // NKo, Imperial Aramaic, Palmyrene, Nabataean, Hatran,
        // Pahlavi, Psalter, Old Hungarian, Old Sogdian, Sogdian,
        // Elymaic, Chorasmian, Yezidi, Arabic Extended-B/C, Adlam.
        0x0700..=0x074F
        | 0x0780..=0x07BF
        | 0x07C0..=0x07FF
        | 0x0800..=0x085F
        | 0x0860..=0x086F
        | 0x10D00..=0x10D8F
        | 0x10E80..=0x10EBF
        | 0x10F00..=0x10F6F
        | 0x10F70..=0x10FAF
        | 0x10FB0..=0x10FDF
        | 0x10FE0..=0x10FFF
        | 0x1E800..=0x1E8DF
        | 0x1E900..=0x1E95F => BidiClass::R,
        // Combining marks (common blocks).
        0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F => {
            BidiClass::NSM
        }
        // Decimal digits of LTR scripts are strong L.
        0x0966..=0x096F
        | 0x09E6..=0x09EF
        | 0x0A66..=0x0A6F
        | 0x0AE6..=0x0AEF
        | 0x0B66..=0x0B6F
        | 0x0BE6..=0x0BEF
        | 0x0C66..=0x0C6F
        | 0x0CE6..=0x0CEF
        | 0x0D66..=0x0D6F
        | 0x0DE6..=0x0DEF
        | 0x0E50..=0x0E59
        | 0x0ED0..=0x0ED9
        | 0x0F20..=0x0F29
        | 0x1040..=0x1049
        | 0x17E0..=0x17E9
        | 0x1810..=0x1819
        | 0x1946..=0x194F
        | 0x19D0..=0x19D9
        | 0x1A80..=0x1A89
        | 0x1A90..=0x1A99
        | 0x1B50..=0x1B59
        | 0x1BB0..=0x1BB9
        | 0x1C40..=0x1C49
        | 0xA620..=0xA629
        | 0xA8D0..=0xA8D9
        | 0xA900..=0xA909
        | 0xA9D0..=0xA9D9
        | 0xA9F0..=0xA9F9
        | 0xAA50..=0xAA59
        | 0xABF0..=0xABF9 => BidiClass::L,
        _ if crate::segment::is_combining_mark(ch) || crate::segment::is_spacing_mark(ch) => {
            BidiClass::NSM
        }
        _ if ch.is_alphabetic() => BidiClass::L,
        _ => BidiClass::ON,
    }
}

fn is_strong(c: BidiClass) -> bool {
    matches!(c, BidiClass::L | BidiClass::R | BidiClass::AL)
}

fn paragraph_level(classes: &[BidiClass], base: BaseDirection) -> u8 {
    match base {
        BaseDirection::Ltr => 0,
        BaseDirection::Rtl => 1,
        BaseDirection::Auto => {
            for &c in classes {
                match c {
                    BidiClass::L => return 0,
                    BidiClass::R | BidiClass::AL => return 1,
                    _ => {}
                }
            }
            0
        }
    }
}

/// Resolve embedding levels for one paragraph (no B separators inside;
/// if present they reset to the paragraph level).
pub fn bidi_levels(text: &str, base: BaseDirection) -> Vec<u8> {
    // Split into paragraphs at B separators: Auto direction is
    // per-paragraph (P2/P3), and L1 resets trailing whitespace.
    let chars_all: Vec<char> = text.chars().collect();
    if chars_all.iter().any(|&c| bidi_class(c) == BidiClass::B) {
        let mut out = Vec::with_capacity(chars_all.len());
        let mut start = 0usize;
        for i in 0..=chars_all.len() {
            if i == chars_all.len() || bidi_class(chars_all[i]) == BidiClass::B {
                let para: String = chars_all[start..i].iter().collect();
                out.extend(bidi_levels(&para, base));
                if i < chars_all.len() {
                    // Separator itself sits at the paragraph level
                    // of the paragraph it terminates.
                    let para_level = match base {
                        BaseDirection::Ltr => 0,
                        BaseDirection::Rtl => 1,
                        BaseDirection::Auto => {
                            match para.chars().find(|&c| {
                                matches!(bidi_class(c), BidiClass::L | BidiClass::R | BidiClass::AL)
                            }) {
                                Some(c) if bidi_class(c) != BidiClass::L => 1,
                                _ => 0,
                            }
                        }
                    };
                    out.push(para_level);
                }
                start = i + 1;
            }
        }
        return out;
    }
    let chars = chars_all;
    let mut classes: Vec<BidiClass> = chars.iter().map(|&c| bidi_class(c)).collect();
    let para = paragraph_level(&classes, base);
    let embedding = if para % 2 == 0 {
        BidiClass::L
    } else {
        BidiClass::R
    };

    // W1: NSM takes the type of the previous character (embedding at start).
    let mut prev = embedding;
    for c in classes.iter_mut() {
        if *c == BidiClass::NSM {
            *c = prev;
        } else {
            prev = *c;
        }
    }
    // W2: EN -> AN when the last strong type seen is AL.
    let mut last_strong = embedding;
    for c in classes.iter_mut() {
        if is_strong(*c) {
            last_strong = *c;
        } else if *c == BidiClass::EN && last_strong == BidiClass::AL {
            *c = BidiClass::AN;
        }
    }
    // W3: AL -> R.
    for c in classes.iter_mut() {
        if *c == BidiClass::AL {
            *c = BidiClass::R;
        }
    }
    // W4: single ES between ENs -> EN; single CS between same-type numbers.
    for i in 1..classes.len().saturating_sub(1) {
        let (a, b, c) = (classes[i - 1], classes[i], classes[i + 1]);
        if b == BidiClass::ES && a == BidiClass::EN && c == BidiClass::EN {
            classes[i] = BidiClass::EN;
        } else if b == BidiClass::CS
            && ((a == BidiClass::EN && c == BidiClass::EN)
                || (a == BidiClass::AN && c == BidiClass::AN))
        {
            classes[i] = a;
        }
    }
    // W5: run of ET adjacent to EN -> EN.
    let mut i = 0;
    while i < classes.len() {
        if classes[i] == BidiClass::ET {
            let start = i;
            while i < classes.len() && classes[i] == BidiClass::ET {
                i += 1;
            }
            let before = if start > 0 {
                classes[start - 1]
            } else {
                embedding
            };
            let after = classes.get(i).copied().unwrap_or(embedding);
            if before == BidiClass::EN || after == BidiClass::EN {
                for c in &mut classes[start..i] {
                    *c = BidiClass::EN;
                }
            }
        } else {
            i += 1;
        }
    }
    // W6: remaining separators/terminators -> ON.
    for c in classes.iter_mut() {
        if matches!(c, BidiClass::ES | BidiClass::ET | BidiClass::CS) {
            *c = BidiClass::ON;
        }
    }
    // W7: EN -> L when the last strong type seen is L.
    let mut last_strong = embedding;
    for c in classes.iter_mut() {
        if is_strong(*c) {
            last_strong = *c;
        } else if *c == BidiClass::EN && last_strong == BidiClass::L {
            *c = BidiClass::L;
        }
    }
    // N1/N2: neutral runs take surrounding direction if both sides agree
    // (EN/AN count as R), else the embedding direction.
    let dir_of = |c: BidiClass| match c {
        BidiClass::L => Some(BidiClass::L),
        BidiClass::R | BidiClass::EN | BidiClass::AN => Some(BidiClass::R),
        _ => None,
    };
    let mut i = 0;
    while i < classes.len() {
        if dir_of(classes[i]).is_none() && classes[i] != BidiClass::B {
            let start = i;
            while i < classes.len() && dir_of(classes[i]).is_none() && classes[i] != BidiClass::B {
                i += 1;
            }
            let before = if start > 0 {
                dir_of(classes[start - 1]).unwrap_or(embedding)
            } else {
                embedding
            };
            let after = classes.get(i).and_then(|&c| dir_of(c)).unwrap_or(embedding);
            let resolved = if before == after { before } else { embedding };
            for c in &mut classes[start..i] {
                *c = resolved;
            }
        } else {
            i += 1;
        }
    }
    // I1/I2: implicit levels.
    let mut levels: Vec<u8> = classes
        .iter()
        .map(|&c| {
            if c == BidiClass::B {
                return para;
            }
            if para % 2 == 0 {
                match c {
                    BidiClass::L => para,
                    BidiClass::R => para + 1,
                    _ => para + 2, // EN/AN in LTR paragraph
                }
            } else {
                match c {
                    BidiClass::R => para,
                    _ => para + 1, // L/EN/AN in RTL paragraph
                }
            }
        })
        .collect();
    // L1: trailing whitespace / segment separators reset to the
    // paragraph level (they must not be reordered into an RTL run).
    let original: Vec<BidiClass> = chars.iter().map(|&c| bidi_class(c)).collect();
    let mut i = levels.len();
    while i > 0 && matches!(original[i - 1], BidiClass::WS | BidiClass::S) {
        levels[i - 1] = para;
        i -= 1;
    }
    levels
}

/// Visual order: indices into the char sequence in display order (rule L2).
/// Reordering is per paragraph: B separators stay in place and never
/// migrate across a paragraph boundary.
pub fn visual_order(text: &str, base: BaseDirection) -> Vec<usize> {
    let levels = bidi_levels(text, base);
    let chars: Vec<char> = text.chars().collect();
    let mut order: Vec<usize> = (0..levels.len()).collect();
    let mut seg_start = 0usize;
    for seg_end in 0..=levels.len() {
        if seg_end < levels.len() && bidi_class(chars[seg_end]) != BidiClass::B {
            continue;
        }
        // L2 within [seg_start, seg_end).
        let segment = &levels[seg_start..seg_end];
        if let Some(min_odd) = segment.iter().filter(|l| *l % 2 == 1).min().copied() {
            let max_level = *segment.iter().max().unwrap();
            for level in (min_odd..=max_level).rev() {
                let mut i = seg_start;
                while i < seg_end {
                    if levels[order[i]] >= level {
                        let start = i;
                        while i < seg_end && levels[order[i]] >= level {
                            i += 1;
                        }
                        order[start..i].reverse();
                    } else {
                        i += 1;
                    }
                }
            }
        }
        seg_start = seg_end + 1;
    }
    order
}

/// The string in visual (display) order.
pub fn reorder_visual(text: &str, base: BaseDirection) -> String {
    let chars: Vec<char> = text.chars().collect();
    visual_order(text, base)
        .into_iter()
        .map(|i| chars[i])
        .collect()
}

/// Detected base direction of the first paragraph (P2/P3).
pub fn base_direction(text: &str) -> BaseDirection {
    for c in text.chars() {
        match bidi_class(c) {
            BidiClass::L => return BaseDirection::Ltr,
            BidiClass::R | BidiClass::AL => return BaseDirection::Rtl,
            BidiClass::B => break,
            _ => {}
        }
    }
    BaseDirection::Ltr
}

/// Maximal runs of equal level as `(level, char_start, char_end)`,
/// in logical order — what a shaping/layout layer iterates.
pub fn level_runs(text: &str, base: BaseDirection) -> Vec<(u8, usize, usize)> {
    let levels = bidi_levels(text, base);
    let mut runs = Vec::new();
    let mut i = 0;
    while i < levels.len() {
        let start = i;
        while i < levels.len() && levels[i] == levels[start] {
            i += 1;
        }
        runs.push((levels[start], start, i));
    }
    runs
}

/// True when the text contains any strong RTL character.
pub fn contains_rtl(text: &str) -> bool {
    text.chars()
        .any(|c| matches!(bidi_class(c), BidiClass::R | BidiClass::AL))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert_eq!(bidi_class('a'), BidiClass::L);
        assert_eq!(bidi_class('א'), BidiClass::R); // Hebrew alef
        assert_eq!(bidi_class('ع'), BidiClass::AL); // Arabic ain
        assert_eq!(bidi_class('5'), BidiClass::EN);
        assert_eq!(bidi_class('٥'), BidiClass::AN); // Arabic-Indic five
        assert_eq!(bidi_class(' '), BidiClass::WS);
        assert_eq!(bidi_class('\u{0301}'), BidiClass::NSM);
    }

    #[test]
    fn ltr_with_hebrew_run() {
        // "abc אבג def": Hebrew at level 1, rest level 0.
        let text = "abc אבג def";
        let levels = bidi_levels(text, BaseDirection::Auto);
        assert_eq!(levels, vec![0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0]);
        // Visual: Hebrew run reversed in place.
        assert_eq!(reorder_visual(text, BaseDirection::Auto), "abc גבא def");
    }

    #[test]
    fn rtl_paragraph_with_latin_and_number() {
        // Hebrew paragraph containing Latin word and a number:
        // "אבג abc 123 אבג" -> para level 1; Latin/number level 2.
        let text = "אבג abc 123 אבג";
        let levels = bidi_levels(text, BaseDirection::Auto);
        assert_eq!(levels[0], 1);
        assert_eq!(levels[4], 2); // 'a'
        assert_eq!(levels[8], 2); // '1'
        let visual = reorder_visual(text, BaseDirection::Auto);
        // Whole line flips; embedded LTR runs keep internal order.
        assert!(visual.starts_with("גבא"), "visual: {visual}");
        assert!(visual.contains("abc"), "visual: {visual}");
        assert!(visual.contains("123"), "visual: {visual}");
    }

    #[test]
    fn arabic_number_becomes_an() {
        // European digits after Arabic strong -> AN (level 2 in RTL para).
        let text = "عدد 123";
        let levels = bidi_levels(text, BaseDirection::Auto);
        assert_eq!(levels[0], 1);
        assert_eq!(*levels.last().unwrap(), 2);
        // Digits keep LTR visual order inside the RTL line.
        assert!(reorder_visual(text, BaseDirection::Auto).contains("123"));
    }

    #[test]
    fn neutrals_between_same_direction() {
        // "abc - def": hyphen between L runs resolves L, all level 0.
        assert_eq!(bidi_levels("abc - def", BaseDirection::Auto), vec![0; 9]);
        // Pure LTR unchanged.
        assert_eq!(
            reorder_visual("hello world", BaseDirection::Auto),
            "hello world"
        );
        assert!(!contains_rtl("hello"));
        assert!(contains_rtl("hello אבג"));
    }

    #[test]
    fn explicit_base_direction() {
        // Forced RTL base: Latin at level 2... para=1, L -> 2.
        assert_eq!(bidi_levels("abc", BaseDirection::Rtl), vec![2, 2, 2]);
        assert_eq!(bidi_levels("אבג", BaseDirection::Ltr), vec![1, 1, 1]);
    }
    #[test]
    fn marks_controls_and_scripts() {
        assert_eq!(bidi_class('\u{200E}'), BidiClass::L);
        assert_eq!(bidi_class('\u{200F}'), BidiClass::R);
        assert_eq!(bidi_class('\u{0780}'), BidiClass::R); // Thaana
        assert_eq!(bidi_class('\u{07C0}'), BidiClass::R); // NKo
        assert_eq!(bidi_class('\u{0710}'), BidiClass::R); // Syriac
        assert!(contains_rtl("\u{0780}"));
        assert_eq!(base_direction("123 \u{05D0}"), BaseDirection::Rtl);
        assert_eq!(base_direction("123 abc"), BaseDirection::Ltr);
        assert_eq!(level_runs("abc", BaseDirection::Auto), vec![(0, 0, 3)]);
    }

    #[test]
    fn paragraphs_and_trailing_space() {
        // Second paragraph gets its own Auto direction.
        let levels = bidi_levels("abc\n\u{05D0}\u{05D1}", BaseDirection::Auto);
        assert_eq!(levels, vec![0, 0, 0, 0, 1, 1]);
        let levels = bidi_levels("\u{05D0}\u{05D1}\nabc", BaseDirection::Auto);
        assert_eq!(levels, vec![1, 1, 1, 0, 0, 0]);
        // L1: trailing space in RTL paragraph stays level 1, and in
        // LTR text with an RTL run the trailing space is level 0.
        assert_eq!(
            bidi_levels("abc \u{05D0} ", BaseDirection::Auto).last(),
            Some(&0)
        );
    }

    #[test]
    fn visual_order_keeps_paragraphs_separate() {
        // The newline must not be reversed into the RTL paragraph.
        assert_eq!(
            reorder_visual("\u{05D0}\u{05D1}\nabc", BaseDirection::Auto),
            "\u{05D1}\u{05D0}\nabc"
        );
        assert_eq!(visual_order("a\nb", BaseDirection::Auto), vec![0, 1, 2]);
    }

    #[test]
    fn visual_order_is_permutation() {
        let mut state = 99u32;
        let alphabet = ['a', ' ', '\u{05D0}', '\u{0627}', '1', '-', '\u{200D}', '\n'];
        for _ in 0..100 {
            let s: String = (0..30)
                .map(|_| {
                    state = state.wrapping_mul(1103515245).wrapping_add(12345);
                    alphabet[(state >> 16) as usize % alphabet.len()]
                })
                .collect();
            let mut order = visual_order(&s, BaseDirection::Auto);
            order.sort_unstable();
            assert_eq!(order, (0..s.chars().count()).collect::<Vec<_>>());
            assert_eq!(
                bidi_levels(&s, BaseDirection::Auto).len(),
                s.chars().count()
            );
        }
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_classification_depth() {
        assert_eq!(bidi_class('\u{0640}'), BidiClass::NSM);
        assert_eq!(bidi_class('\u{0610}'), BidiClass::NSM);
        assert_eq!(bidi_class('\u{00A0}'), BidiClass::CS);
        assert_eq!(bidi_class('\u{2003}'), BidiClass::WS);
        assert_eq!(bidi_class('\u{0085}'), BidiClass::B);
        assert_eq!(bidi_class('\u{FF15}'), BidiClass::EN);
        assert_eq!(bidi_class('\u{096B}'), BidiClass::L);
        assert_eq!(bidi_class('\u{093E}'), BidiClass::NSM);
        assert_eq!(base_direction("\u{0610}abc"), BaseDirection::Ltr);
        let levels = bidi_levels("\u{05D0} \u{0967}\u{0968} \u{05D0}", BaseDirection::Auto);
        assert_eq!(levels[2], 2);
    }
}

#[cfg(test)]
mod proof115_tests {
    use super::*;
    #[test]
    fn proof115_bidi_canonical_bn_noncharacters_and_specials() {
        // DerivedBidiClass: FDD0..FDEF, FFF0..FFF8 and every plane
        // *FFFE/*FFFF are BN. This subset maps BN to NSM (glued to
        // neighbours); FDD0..FDEF must not fall into the FB50..FDFF
        // AL arm, and the rest must not fall through to ON.
        for c in [
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{1ffff}',
            '\u{10fffe}',
            '\u{10ffff}',
        ] {
            assert_eq!(bidi_class(c), BidiClass::NSM, "{c:?}");
        }
        // BN glue: no RTL strength leaks from a noncharacter.
        assert!(!contains_rtl("\u{fdd0}\u{fff0}\u{1fffe}"));
    }
    #[test]
    fn proof115_bidi_egyptian_format_controls_are_strong_l() {
        // DerivedBidiClass: 13430..1343F is L, not BN/NSM, despite
        // being Cf format controls in the canonical refuse set.
        for c in ['\u{13430}', '\u{13437}', '\u{1343f}'] {
            assert_eq!(bidi_class(c), BidiClass::L, "{c:?}");
        }
        // Strong L in an RTL paragraph sits at level 2, unlike ON.
        assert_eq!(bidi_levels("\u{13430}", BaseDirection::Rtl), vec![2]);
    }
    #[test]
    fn proof115_bidi_correct_different_treatment_pins() {
        // Already-correct neighbours of the canonical set: VS
        // supplement is NSM, interlinear annotation / object
        // replacement are ON (not BN), LRM/RLM stay strong.
        assert_eq!(bidi_class('\u{e01ef}'), BidiClass::NSM);
        assert_eq!(bidi_class('\u{fff9}'), BidiClass::ON);
        assert_eq!(bidi_class('\u{fffc}'), BidiClass::ON);
        assert_eq!(bidi_class('\u{200e}'), BidiClass::L);
        assert_eq!(bidi_class('\u{200f}'), BidiClass::R);
    }
}
