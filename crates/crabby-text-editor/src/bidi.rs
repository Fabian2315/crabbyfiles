//! Bidirectional text layout (Leap-14): a bounded subset of
//! UAX #9 (the Unicode Bidirectional Algorithm) for rendering
//! mixed LTR/RTL lines in logical order — paragraph direction
//! detection (P2/P3), explicit embeddings/overrides/isolates
//! with the directional status stack (X1–X10 subset), weak
//! type resolution (W1–W7 subset), neutral resolution (N1/N2),
//! implicit levels (I1/I2), visual reordering (L2), and
//! mirroring of bracket pairs at odd levels (L4 subset).
//! `unicode_audit` flags bidi *hazards*; this module computes
//! the actual display order a renderer needs.
//!
//! Honest scope: character classes come from range tables for
//! the common blocks (Latin, Hebrew, Arabic + presentation
//! forms, digits incl. Arabic-Indic, common punctuation), not
//! the full UnicodeData. Unlisted codepoints default to `L`
//! (or `ON` for symbols/punctuation ranges), which is the safe
//! choice for a code editor: unknown text lays out LTR rather
//! than scrambling. Bracket-pair resolution (N0) is simplified
//! to treating brackets as neutrals; explicit formatting chars
//! are honoured but removed from the visual output (X9).
//!
//! Hostile-input rules: input capped, embedding depth capped
//! at the UAX #9 maximum (125) with overflow counted not
//! panicked on, all index math checked/saturating, output is
//! always a permutation of the non-formatting input chars.

/// Cap on chars laid out in one call (one paragraph/line).
pub const MAX_BIDI_CHARS: usize = 100_000;
/// UAX #9 maximum explicit embedding level.
pub const MAX_LEVEL: u8 = 125;

/// Bidi character class (subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BidiClass {
    L,
    R,
    AL,
    EN,
    ES,
    ET,
    AN,
    CS,
    NSM,
    BN,
    B,
    S,
    WS,
    ON,
    LRE,
    RLE,
    LRO,
    RLO,
    PDF,
    LRI,
    RLI,
    FSI,
    PDI,
}

impl BidiClass {
    pub fn name(self) -> &'static str {
        match self {
            BidiClass::L => "L",
            BidiClass::R => "R",
            BidiClass::AL => "AL",
            BidiClass::EN => "EN",
            BidiClass::ES => "ES",
            BidiClass::ET => "ET",
            BidiClass::AN => "AN",
            BidiClass::CS => "CS",
            BidiClass::NSM => "NSM",
            BidiClass::BN => "BN",
            BidiClass::B => "B",
            BidiClass::S => "S",
            BidiClass::WS => "WS",
            BidiClass::ON => "ON",
            BidiClass::LRE => "LRE",
            BidiClass::RLE => "RLE",
            BidiClass::LRO => "LRO",
            BidiClass::RLO => "RLO",
            BidiClass::PDF => "PDF",
            BidiClass::LRI => "LRI",
            BidiClass::RLI => "RLI",
            BidiClass::FSI => "FSI",
            BidiClass::PDI => "PDI",
        }
    }
    fn is_strong(self) -> bool {
        matches!(self, BidiClass::L | BidiClass::R | BidiClass::AL)
    }
    fn is_formatting(self) -> bool {
        matches!(
            self,
            BidiClass::LRE
                | BidiClass::RLE
                | BidiClass::LRO
                | BidiClass::RLO
                | BidiClass::PDF
                | BidiClass::BN
        )
    }
}

/// Classify one char (range-table subset; see module docs).
pub fn bidi_class(c: char) -> BidiClass {
    use BidiClass::*;
    match c {
        '\u{202a}' => LRE,
        '\u{202b}' => RLE,
        '\u{202c}' => PDF,
        '\u{202d}' => LRO,
        '\u{202e}' => RLO,
        '\u{2066}' => LRI,
        '\u{2067}' => RLI,
        '\u{2068}' => FSI,
        '\u{2069}' => PDI,
        '\u{200e}' => L,  // LRM is strong L
        '\u{200f}' => R,  // RLM is strong R
        '\u{061c}' => AL, // ALM
        '\n' | '\r' | '\u{2029}' => B,
        '\t' | '\u{000b}' | '\u{001f}' => S,
        ' '
        | '\u{00a0}'
        | '\u{1680}'
        | '\u{2000}'..='\u{200a}'
        | '\u{202f}'
        | '\u{205f}'
        | '\u{3000}' => WS,
        '0'..='9' | '\u{ff10}'..='\u{ff19}' => EN,
        // Arabic-Indic and extended Arabic-Indic digits.
        '\u{0660}'..='\u{0669}' | '\u{06f0}'..='\u{06f9}' => AN,
        '+' | '-' | '\u{2212}' => ES,
        '#' | '$' | '%' | '\u{00a2}'..='\u{00a5}' | '\u{20a0}'..='\u{20bf}' => ET,
        ',' | '.' | '/' | ':' | ';' | '\u{00b7}' | '\u{2024}' => CS,
        // Combining marks (common blocks) are NSM.
        '\u{0300}'..='\u{036f}'
        | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}'
        | '\u{05bf}'
        | '\u{05c1}'..='\u{05c2}'
        | '\u{05c4}'..='\u{05c7}'
        | '\u{0610}'..='\u{061a}'
        | '\u{064b}'..='\u{065f}'
        | '\u{0670}'
        | '\u{06d6}'..='\u{06dc}'
        | '\u{20d0}'..='\u{20f0}'
        | '\u{fe20}'..='\u{fe2f}' => NSM,
        // Canonical invisible-format set is BN (proof9):
        // deprecated formats, tags, Egyptian controls and
        // noncharacters defaulted to strong L and set the
        // paragraph direction. Before the script arms:
        // U+08E2 sits inside the Arabic block range below.
        _ if crate::unicode_audit::is_invisible_format(c)
            && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{061c}') =>
        {
            BN
        }
        // Hebrew letters and punctuation block.
        '\u{05d0}'..='\u{05ea}'
        | '\u{05f0}'..='\u{05f2}'
        | '\u{fb1d}'..='\u{fb36}'
        | '\u{fb38}'..='\u{fb3c}'
        | '\u{fb3e}'
        | '\u{fb40}'..='\u{fb41}'
        | '\u{fb43}'..='\u{fb44}'
        | '\u{fb46}'..='\u{fbb1}'
        | '\u{fbd3}'..='\u{fd3d}'
        | '\u{fd50}'..='\u{fd8f}'
        | '\u{fd92}'..='\u{fdc7}'
        | '\u{fdf0}'..='\u{fdfc}' => R,
        // Arabic letters (main + supplement + presentation).
        '\u{0627}'..='\u{064a}'
        | '\u{066e}'..='\u{06d3}'
        | '\u{06d5}'
        | '\u{06e5}'..='\u{06e6}'
        | '\u{06ee}'..='\u{06fc}'
        | '\u{06ff}'
        | '\u{0750}'..='\u{077f}'
        | '\u{08a0}'..='\u{08ff}'
        | '\u{fe70}'..='\u{fefc}' => AL,
        // ASCII + general punctuation/symbols: neutral ON.
        '!'..='/'
        | ':'..='@'
        | '['..='`'
        | '{'..='~'
        | '\u{00a1}'
        | '\u{00ab}'
        | '\u{00bb}'
        | '\u{00bf}'
        | '\u{2010}'..='\u{2027}'
        | '\u{2030}'..='\u{205e}'
        | '\u{2190}'..='\u{2bff}' => ON,
        _ => L,
    }
}

/// Paragraph base direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseDirection {
    Ltr,
    Rtl,
}

impl BaseDirection {
    pub fn level(self) -> u8 {
        match self {
            BaseDirection::Ltr => 0,
            BaseDirection::Rtl => 1,
        }
    }
}

/// P2/P3: first strong character decides; isolates' contents
/// are skipped (a strong char inside an isolate does not set
/// the paragraph direction). Defaults LTR.
pub fn paragraph_direction(text: &str) -> BaseDirection {
    let mut isolate_depth = 0usize;
    for c in text.chars().take(MAX_BIDI_CHARS) {
        match bidi_class(c) {
            BidiClass::LRI | BidiClass::RLI | BidiClass::FSI => {
                isolate_depth = isolate_depth.saturating_add(1)
            }
            BidiClass::PDI => isolate_depth = isolate_depth.saturating_sub(1),
            BidiClass::B => break,
            class if isolate_depth == 0 && class.is_strong() => {
                return if class == BidiClass::L {
                    BaseDirection::Ltr
                } else {
                    BaseDirection::Rtl
                };
            }
            _ => {}
        }
    }
    BaseDirection::Ltr
}

/// One laid-out character: logical index, resolved level, and
/// the glyph to display (mirrored at odd levels where paired).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VisualChar {
    pub logical: usize,
    pub ch: char,
    pub level: u8,
}

/// Counts-only summary (never text).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BidiReport {
    pub chars: usize,
    pub rtl_chars: usize,
    pub max_level: u8,
    pub runs: usize,
    pub formatting_removed: usize,
    pub overflow_embeddings: usize,
    pub base_rtl: bool,
    /// Input exceeded [`MAX_BIDI_CHARS`]; counts/layout cover
    /// only the capped prefix.
    pub truncated: bool,
}

impl BidiReport {
    pub fn summary(&self) -> String {
        format!(
            "{} chars, {} rtl, max level {}, {} runs, base {}",
            self.chars,
            self.rtl_chars,
            self.max_level,
            self.runs,
            if self.base_rtl { "rtl" } else { "ltr" }
        ) + if self.truncated { " (truncated)" } else { "" }
    }
}

/// Mirrored glyph for bracket pairs (L4 subset); identity else.
pub fn mirrored(c: char) -> char {
    match c {
        '(' => ')',
        ')' => '(',
        '[' => ']',
        ']' => '[',
        '{' => '}',
        '}' => '{',
        '<' => '>',
        '>' => '<',
        '\u{00ab}' => '\u{00bb}',
        '\u{00bb}' => '\u{00ab}',
        '\u{2039}' => '\u{203a}',
        '\u{203a}' => '\u{2039}',
        _ => c,
    }
}

#[derive(Clone, Copy)]
struct StackEntry {
    level: u8,
    override_class: Option<BidiClass>, // L or R
    isolate: bool,
}

/// Least level > `current` with the requested parity, if within
/// the UAX #9 cap.
fn next_level(current: u8, odd: bool) -> Option<u8> {
    let mut l = current.checked_add(1)?;
    if (l % 2 == 1) != odd {
        l = l.checked_add(1)?;
    }
    if l > MAX_LEVEL {
        None
    } else {
        Some(l)
    }
}

/// Resolve embedding levels for `text` (one paragraph; `B`
/// resets to base). Returns per-char `(class, level)` in
/// logical order, formatting chars included at their level.
/// `base: None` auto-detects via P2/P3.
pub fn resolve_levels(
    text: &str,
    base: Option<BaseDirection>,
) -> (Vec<(BidiClass, u8)>, BidiReport) {
    let mut chars: Vec<char> = text.chars().take(MAX_BIDI_CHARS + 1).collect();
    let truncated = chars.len() > MAX_BIDI_CHARS;
    chars.truncate(MAX_BIDI_CHARS);
    let base_dir = base.unwrap_or_else(|| paragraph_direction(text));
    let base_level = base_dir.level();
    let mut report = BidiReport {
        chars: chars.len(),
        base_rtl: base_dir == BaseDirection::Rtl,
        truncated,
        ..Default::default()
    };

    // X1-X10 subset: explicit levels + override, isolates.
    let mut classes: Vec<BidiClass> = chars.iter().map(|&c| bidi_class(c)).collect();
    // FSI direction (first strong inside the isolate, skipping
    // nested isolates) precomputed in O(n): a naive scan-ahead
    // per FSI is O(n^2) on a run of FSI chars (20k FSI took
    // ~7s). First match isolate initiators to their PDI with a
    // stack (`B` is a barrier, as in the scan), then one reverse
    // pass computes, for each position, the first strong class
    // at the current nesting level before an unmatched PDI/`B`.
    let fsi_rtl: Vec<bool> = {
        let mut matching_pdi: Vec<Option<usize>> = vec![None; chars.len()];
        let mut open: Vec<usize> = Vec::new();
        for (i, &class) in classes.iter().enumerate() {
            match class {
                BidiClass::LRI | BidiClass::RLI | BidiClass::FSI => open.push(i),
                BidiClass::PDI => {
                    if let Some(start) = open.pop() {
                        matching_pdi[start] = Some(i);
                    }
                }
                BidiClass::B => open.clear(),
                _ => {}
            }
        }
        // first_strong[i] = first strong at nesting level 0 when
        // scanning from i (nested isolate contents skipped).
        let mut first_strong: Vec<Option<BidiClass>> = vec![None; chars.len() + 1];
        for i in (0..chars.len()).rev() {
            first_strong[i] = match classes[i] {
                BidiClass::B | BidiClass::PDI => None,
                BidiClass::LRI | BidiClass::RLI | BidiClass::FSI => {
                    matching_pdi[i].map_or(None, |pdi| first_strong[pdi + 1])
                }
                class if class.is_strong() => Some(class),
                _ => first_strong[i + 1],
            };
        }
        (0..chars.len())
            .map(|i| {
                classes[i] == BidiClass::FSI
                    && first_strong[i + 1].is_some_and(|c| c != BidiClass::L)
            })
            .collect()
    };
    let mut levels = vec![base_level; chars.len()];
    let mut stack = vec![StackEntry {
        level: base_level,
        override_class: None,
        isolate: false,
    }];
    let mut overflow = 0usize; // overflow embeddings/isolates (X6a-ish)
    let mut overflow_isolate = 0usize;
    for i in 0..chars.len() {
        let top = *stack.last().unwrap_or(&StackEntry {
            level: base_level,
            override_class: None,
            isolate: false,
        });
        match classes[i] {
            BidiClass::RLE | BidiClass::LRE | BidiClass::RLO | BidiClass::LRO => {
                levels[i] = top.level;
                let odd = matches!(classes[i], BidiClass::RLE | BidiClass::RLO);
                match next_level(top.level, odd) {
                    Some(l) if overflow == 0 && overflow_isolate == 0 => {
                        stack.push(StackEntry {
                            level: l,
                            override_class: match classes[i] {
                                BidiClass::LRO => Some(BidiClass::L),
                                BidiClass::RLO => Some(BidiClass::R),
                                _ => None,
                            },
                            isolate: false,
                        });
                    }
                    _ => overflow = overflow.saturating_add(1),
                }
            }
            BidiClass::LRI | BidiClass::RLI | BidiClass::FSI => {
                // Isolate initiator takes the current level (X5a);
                // FSI direction = first strong inside, from the
                // O(n) precompute above.
                levels[i] = top.level;
                let odd = match classes[i] {
                    BidiClass::RLI => true,
                    BidiClass::LRI => false,
                    _ => fsi_rtl[i],
                };
                match next_level(top.level, odd) {
                    Some(l) if overflow_isolate == 0 => {
                        stack.push(StackEntry {
                            level: l,
                            override_class: None,
                            isolate: true,
                        });
                    }
                    _ => overflow_isolate = overflow_isolate.saturating_add(1),
                }
            }
            BidiClass::PDI => {
                if overflow_isolate > 0 {
                    overflow_isolate -= 1;
                    levels[i] = top.level;
                } else if stack.iter().any(|e| e.isolate) {
                    while stack.len() > 1 {
                        let e = stack.pop().unwrap_or(top);
                        if e.isolate {
                            break;
                        }
                    }
                    overflow = 0;
                    levels[i] = stack.last().map_or(base_level, |e| e.level);
                } else {
                    levels[i] = top.level;
                }
            }
            BidiClass::PDF => {
                levels[i] = top.level;
                if overflow > 0 {
                    overflow -= 1;
                } else if stack.len() > 1 && !top.isolate {
                    stack.pop();
                }
            }
            BidiClass::B => {
                levels[i] = base_level;
                stack.truncate(1);
                overflow = 0;
                overflow_isolate = 0;
            }
            _ => {
                levels[i] = top.level;
                if let Some(ov) = top.override_class {
                    classes[i] = ov;
                }
            }
        }
    }
    report.overflow_embeddings = overflow + overflow_isolate;

    // Weak resolution W1-W7 (single pass approximations in rule
    // order, over the whole paragraph; level runs are not split
    // — documented subset).
    // W1: NSM takes previous class (or sos = base direction).
    let sos = if base_level % 2 == 0 {
        BidiClass::L
    } else {
        BidiClass::R
    };
    let mut prev = sos;
    for class in classes.iter_mut() {
        if *class == BidiClass::NSM {
            *class = if prev.is_formatting() { sos } else { prev };
        }
        if !class.is_formatting() {
            prev = *class;
        }
    }
    // W2: EN after AL (searching back to last strong) becomes AN.
    let mut last_strong = sos;
    for class in classes.iter_mut() {
        if class.is_strong() {
            last_strong = *class;
        } else if *class == BidiClass::EN && last_strong == BidiClass::AL {
            *class = BidiClass::AN;
        }
    }
    // W3: AL becomes R.
    for class in classes.iter_mut() {
        if *class == BidiClass::AL {
            *class = BidiClass::R;
        }
    }
    // W4: single ES/CS between numbers of same type joins them.
    for i in 1..classes.len().saturating_sub(1) {
        let (a, b, c) = (classes[i - 1], classes[i], classes[i + 1]);
        if b == BidiClass::ES && a == BidiClass::EN && c == BidiClass::EN {
            classes[i] = BidiClass::EN;
        } else if b == BidiClass::CS && a == c && matches!(a, BidiClass::EN | BidiClass::AN) {
            classes[i] = a;
        }
    }
    // W5: run of ET adjacent to EN becomes EN.
    {
        let mut i = 0;
        while i < classes.len() {
            if classes[i] == BidiClass::ET {
                let start = i;
                while i < classes.len() && classes[i] == BidiClass::ET {
                    i += 1;
                }
                let before_en = start > 0 && classes[start - 1] == BidiClass::EN;
                let after_en = i < classes.len() && classes[i] == BidiClass::EN;
                if before_en || after_en {
                    for class in &mut classes[start..i] {
                        *class = BidiClass::EN;
                    }
                }
            } else {
                i += 1;
            }
        }
    }
    // W6: remaining ES/ET/CS become ON.
    for class in classes.iter_mut() {
        if matches!(class, BidiClass::ES | BidiClass::ET | BidiClass::CS) {
            *class = BidiClass::ON;
        }
    }
    // W7: EN after L (last strong) becomes L.
    last_strong = sos;
    for class in classes.iter_mut() {
        if class.is_strong() {
            last_strong = *class;
        } else if *class == BidiClass::EN && last_strong == BidiClass::L {
            *class = BidiClass::L;
        }
    }

    // N1/N2: neutral runs (ON/WS/S, isolate initiators/PDI as
    // ON) take surrounding strong direction if both sides agree
    // (EN/AN count as R), else the embedding direction.
    let neutral = |c: BidiClass| {
        matches!(
            c,
            BidiClass::ON
                | BidiClass::WS
                | BidiClass::S
                | BidiClass::LRI
                | BidiClass::RLI
                | BidiClass::FSI
                | BidiClass::PDI
        )
    };
    let strong_dir = |c: BidiClass| match c {
        BidiClass::L => Some(BidiClass::L),
        BidiClass::R | BidiClass::EN | BidiClass::AN => Some(BidiClass::R),
        _ => None,
    };
    // Nearest strong direction on each side in O(n) total;
    // searching per neutral run is O(n^2) when neutral runs are
    // separated by non-strong non-neutrals (e.g. ON/BN repeats).
    // `next_strong` is precomputed over unresolved classes;
    // the "before" direction is tracked as runs resolve (a
    // resolved run counts as strong context for the next run,
    // matching a backward search over the mutated classes).
    let mut next_strong: Vec<Option<BidiClass>> = vec![None; classes.len() + 1];
    for j in (0..classes.len()).rev() {
        next_strong[j] = strong_dir(classes[j]).or(next_strong[j + 1]);
    }
    let mut before_dir = sos;
    let mut i = 0;
    while i < classes.len() {
        if neutral(classes[i]) {
            let start = i;
            while i < classes.len() && neutral(classes[i]) {
                i += 1;
            }
            let before = before_dir;
            let after = next_strong[i].unwrap_or(sos);
            for j in start..i {
                classes[j] = if before == after {
                    before
                } else if levels[j] % 2 == 0 {
                    BidiClass::L
                } else {
                    BidiClass::R
                };
            }
            if let Some(dir) = strong_dir(classes[i - 1]) {
                before_dir = dir;
            }
        } else {
            if let Some(dir) = strong_dir(classes[i]) {
                before_dir = dir;
            }
            i += 1;
        }
    }

    // I1/I2: implicit levels.
    for (class, level) in classes.iter().zip(levels.iter_mut()) {
        if class.is_formatting() || *class == BidiClass::B {
            continue;
        }
        if *level % 2 == 0 {
            match class {
                BidiClass::R => *level = level.saturating_add(1),
                BidiClass::EN | BidiClass::AN => *level = level.saturating_add(2),
                _ => {}
            }
        } else if matches!(class, BidiClass::L | BidiClass::EN | BidiClass::AN) {
            *level = level.saturating_add(1);
        }
    }
    // L1 subset: trailing whitespace / segment separators reset
    // to base level.
    for (idx, c) in chars.iter().enumerate().rev() {
        if matches!(bidi_class(*c), BidiClass::WS | BidiClass::S | BidiClass::B) {
            levels[idx] = base_level;
        } else {
            break;
        }
    }

    report.max_level = levels.iter().copied().max().unwrap_or(base_level);
    report.rtl_chars = levels.iter().filter(|l| *l % 2 == 1).count();
    report.formatting_removed = chars
        .iter()
        .filter(|&&c| bidi_class(c).is_formatting())
        .count();
    report.runs = levels
        .windows(2)
        .filter(|w| (w[0] % 2) != (w[1] % 2))
        .count()
        + usize::from(!levels.is_empty());
    (classes.into_iter().zip(levels).collect(), report)
}

/// Full layout: visual-order chars (formatting removed per X9,
/// brackets mirrored at odd levels per L4) via L2 reversal of
/// contiguous runs from the highest level down.
pub fn visual_order(text: &str, base: Option<BaseDirection>) -> (Vec<VisualChar>, BidiReport) {
    let chars: Vec<char> = text.chars().take(MAX_BIDI_CHARS).collect();
    let (resolved, mut report) = resolve_levels(text, base);
    let mut items: Vec<VisualChar> = Vec::new();
    for (i, (&ch, &(_class, level))) in chars.iter().zip(resolved.iter()).enumerate() {
        // An override rewrites BN to L in resolved classes, so
        // requiring both let a word joiner survive while
        // formatting_removed counted it removed (proof13).
        if bidi_class(ch).is_formatting() {
            continue;
        }
        items.push(VisualChar {
            logical: i,
            ch: if level % 2 == 1 { mirrored(ch) } else { ch },
            level,
        });
    }
    if let Some(max) = items.iter().map(|v| v.level).max() {
        let min_odd = items
            .iter()
            .map(|v| v.level)
            .filter(|l| l % 2 == 1)
            .min()
            .unwrap_or(1);
        let mut level = max;
        while level >= min_odd && level > 0 {
            let mut i = 0;
            while i < items.len() {
                if items[i].level >= level {
                    let start = i;
                    while i < items.len() && items[i].level >= level {
                        i += 1;
                    }
                    items[start..i].reverse();
                } else {
                    i += 1;
                }
            }
            if level == min_odd {
                break;
            }
            level -= 1;
        }
    }
    report.runs = items
        .windows(2)
        .filter(|w| (w[0].level % 2) != (w[1].level % 2))
        .count()
        + usize::from(!items.is_empty());
    (items, report)
}

/// Convenience: the visual string for one line/paragraph.
pub fn visual_string(text: &str, base: Option<BaseDirection>) -> String {
    visual_order(text, base).0.iter().map(|v| v.ch).collect()
}

/// Counts-only report for a tab (agent facade).
pub fn bidi_report(text: &str) -> BidiReport {
    visual_order(text, None).1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_and_paragraph_direction() {
        assert_eq!(bidi_class('a'), BidiClass::L);
        assert_eq!(bidi_class('א'), BidiClass::R);
        assert_eq!(bidi_class('ع'), BidiClass::AL);
        assert_eq!(bidi_class('5'), BidiClass::EN);
        assert_eq!(bidi_class('٥'), BidiClass::AN);
        assert_eq!(paragraph_direction("hello"), BaseDirection::Ltr);
        assert_eq!(paragraph_direction("שלום"), BaseDirection::Rtl);
        assert_eq!(paragraph_direction("123 שלום"), BaseDirection::Rtl);
        // Strong inside isolate does not set paragraph direction.
        assert_eq!(
            paragraph_direction("\u{2067}שלום\u{2069} hello"),
            BaseDirection::Ltr
        );
        assert_eq!(paragraph_direction(""), BaseDirection::Ltr);
    }

    #[test]
    fn pure_ltr_and_rtl() {
        assert_eq!(visual_string("hello", None), "hello");
        // Hebrew logical order reverses visually.
        assert_eq!(visual_string("אבג", None), "גבא");
    }

    #[test]
    fn mixed_line_classic_example() {
        // UAX #9 style: "car is THE CAR" with Hebrew THE CAR.
        // Logical: abc + space + Hebrew(3) + space + def in LTR para.
        let text = "abc אבג def";
        assert_eq!(visual_string(text, None), "abc גבא def");
        // RTL paragraph: Hebrew, space, latin, space, hebrew.
        let text2 = "אבג abc דהו";
        assert_eq!(visual_string(text2, None), "והד abc גבא");
    }

    #[test]
    fn numbers_in_rtl_stay_ltr() {
        // Arabic text with European number: digits keep order.
        let text = "عربي 123 عربي";
        let visual = visual_string(text, None);
        assert!(visual.contains("123"), "{visual}");
        // Hebrew + number in LTR paragraph.
        let visual2 = visual_string("abc אבג 123 def", None);
        assert!(visual2.contains("123"), "{visual2}");
    }

    #[test]
    fn explicit_override_and_embedding() {
        // RLO forces reversal of "abc".
        assert_eq!(visual_string("\u{202e}abc\u{202c}", None), "cba");
        // LRE inside RTL keeps latin order.
        let v = visual_string("אבג \u{202a}abc\u{202c} דהו", None);
        assert!(v.contains("abc"), "{v}");
        // Formatting chars removed from output.
        assert!(!visual_string("\u{202a}abc\u{202c}", None).contains('\u{202a}'));
    }

    #[test]
    fn isolate_keeps_inner_order() {
        let v = visual_string("abc \u{2067}אבג 123\u{2069} def", None);
        assert!(v.starts_with("abc "), "{v}");
        assert!(v.contains("123"), "{v}");
    }

    #[test]
    fn mirroring_at_odd_level() {
        // Brackets around Hebrew in RTL paragraph mirror.
        let v = visual_string("(אבג)", Some(BaseDirection::Rtl));
        assert_eq!(v, "(גבא)");
        assert_eq!(mirrored('('), ')');
        assert_eq!(mirrored('x'), 'x');
    }

    #[test]
    fn hostile_input_no_panic_permutation() {
        let nasty = "\u{202e}".repeat(500) + "abc" + &"\u{202c}".repeat(500);
        let (items, report) = visual_order(&nasty, None);
        assert_eq!(items.len(), 3);
        assert!(report.max_level <= MAX_LEVEL + 2);
        let deep_isolates = "\u{2067}".repeat(300) + "אב" + &"\u{2069}".repeat(300);
        let (items2, _) = visual_order(&deep_isolates, None);
        assert_eq!(items2.len(), 2 + 600);
        // Unmatched PDI/PDF, NULs, lone marks.
        let (items3, _) = visual_order("\u{2069}\u{202c}\0\u{0301}א", None);
        assert_eq!(items3.len(), 4); // PDF removed (X9)
                                     // Output is a permutation of non-formatting logical ids.
        let text = "ab אבג 12 \u{202e}xy\u{202c} cd";
        let (items4, _) = visual_order(text, None);
        let mut ids: Vec<usize> = items4.iter().map(|v| v.logical).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), items4.len());
    }

    #[test]
    fn fsi_direction_from_first_strong_inside() {
        // FSI + Hebrew: isolate level is odd (RTL).
        let (resolved, _) = resolve_levels("\u{2068}אב\u{2069}", Some(BaseDirection::Ltr));
        assert_eq!(resolved[1].1 % 2, 1, "{resolved:?}");
        // FSI + Latin: isolate level is even (LTR).
        let (resolved, _) = resolve_levels("\u{2068}ab\u{2069}", Some(BaseDirection::Ltr));
        assert_eq!(resolved[1].1 % 2, 0, "{resolved:?}");
        // Strong inside a nested isolate does not decide the
        // outer FSI: Latin after the nested RLI decides (LTR).
        let (resolved, _) = resolve_levels(
            "\u{2068}\u{2067}אב\u{2069}ab\u{2069}",
            Some(BaseDirection::Ltr),
        );
        assert_eq!(resolved[5].1 % 2, 0, "{resolved:?}");
        // No strong inside: defaults LTR.
        let (resolved, _) = resolve_levels("\u{2068}123\u{2069}", Some(BaseDirection::Ltr));
        assert_eq!(resolved[1].1 % 2, 0, "{resolved:?}");
    }

    #[test]
    fn fsi_flood_is_not_quadratic() {
        // Regression: per-FSI scan-ahead made 20k FSI chars take
        // ~7s (extrapolating to minutes at the 100k cap). The
        // one-pass precompute resolves 50k FSI in milliseconds;
        // the generous bound only fails on a quadratic relapse.
        let text = "\u{2068}".repeat(50_000) + "א";
        let start = std::time::Instant::now();
        let (resolved, report) = resolve_levels(&text, Some(BaseDirection::Ltr));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "50k FSI took {:?}",
            start.elapsed()
        );
        assert_eq!(resolved.len(), 50_001);
        assert_eq!(report.chars, 50_001);
        assert!(report.max_level <= MAX_LEVEL + 2);
        // Alternating neutral/BN runs (the other per-run search)
        // also stay linear.
        let text = "!\u{200b}".repeat(50_000);
        let start = std::time::Instant::now();
        let (items, _) = visual_order(&text, None);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(items.len(), 50_000); // BN chars removed (X9)
    }

    #[test]
    fn report_counts() {
        let r = bidi_report("abc אבג");
        assert_eq!(r.chars, 7);
        assert!(r.rtl_chars >= 3);
        assert!(!r.base_rtl);
        assert!(r.summary().contains("chars"));
    }
    #[test]
    fn proof7_bidi_truncation_reported() {
        let text = "a".repeat(MAX_BIDI_CHARS + 10);
        let (_, report) = resolve_levels(&text, None);
        assert!(report.truncated);
        assert!(report.runs >= 1);
        let (_, report) = visual_order(&text, None);
        assert!(report.truncated);
        let (_, report) = resolve_levels("abc", None);
        assert!(!report.truncated);
    }
    #[test]
    fn proof9_format_chars_are_not_strong_l() {
        for c in [
            '\u{206a}',
            '\u{e0041}',
            '\u{13430}',
            '\u{fdd0}',
            '\u{2061}',
            '\u{fff9}',
        ] {
            assert_eq!(bidi_class(c), BidiClass::BN, "U+{:04X}", c as u32);
            let text = format!("{c}\u{5d0}");
            assert_eq!(
                paragraph_direction(&text),
                BaseDirection::Rtl,
                "U+{:04X}",
                c as u32
            );
        }
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_override_does_not_resurrect_word_joiner() {
        // LRO rewrites BN to L in resolved classes; the joiner was
        // retained while formatting_removed counted it as removed.
        let (items, report) = visual_order("\u{202d}\u{2060}a", None);
        assert_eq!(report.formatting_removed, 2);
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(visual_string("\u{202d}\u{2060}a", None), "a");
    }
}
