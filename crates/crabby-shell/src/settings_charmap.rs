//! Settings complete-OS depth: Character Map — Unicode
//! browse model.
//!
//! The classic Character Map browses glyphs by Unicode block,
//! searches by character name, and builds a copy string. This
//! module is the pure model: a block table, bounded paging
//! through a block, name search over an honest built-in symbol
//! table (not a pretend full Unicode database), codepoint
//! lookup, favorites/recents, and bounded text serialization.
//! It performs no I/O; rendering glyphs in a chosen font is
//! the UI's job, and characters the font lacks show as the
//! UI's missing-glyph box rather than being hidden here.

pub const MAX_FAVORITES: usize = 128;
pub const MAX_RECENTS: usize = 64;
pub const MAX_COPY_LEN: usize = 512;
pub const PAGE_SIZE: usize = 128;
pub const MAX_TEXT_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnicodeBlock {
    pub name: &'static str,
    pub start: u32,
    pub end: u32, // inclusive
}

/// The blocks a character map is actually used for. Ranges are
/// the real Unicode block boundaries.
pub const BLOCKS: &[UnicodeBlock] = &[
    UnicodeBlock {
        name: "Basic Latin",
        start: 0x0020,
        end: 0x007E,
    },
    UnicodeBlock {
        name: "Latin-1 Supplement",
        start: 0x00A0,
        end: 0x00FF,
    },
    UnicodeBlock {
        name: "Latin Extended-A",
        start: 0x0100,
        end: 0x017F,
    },
    UnicodeBlock {
        name: "Greek and Coptic",
        start: 0x0370,
        end: 0x03FF,
    },
    UnicodeBlock {
        name: "Cyrillic",
        start: 0x0400,
        end: 0x04FF,
    },
    UnicodeBlock {
        name: "Hebrew",
        start: 0x0590,
        end: 0x05FF,
    },
    UnicodeBlock {
        name: "Arabic",
        start: 0x0600,
        end: 0x06FF,
    },
    UnicodeBlock {
        name: "General Punctuation",
        start: 0x2000,
        end: 0x206F,
    },
    UnicodeBlock {
        name: "Currency Symbols",
        start: 0x20A0,
        end: 0x20BF,
    },
    UnicodeBlock {
        name: "Letterlike Symbols",
        start: 0x2100,
        end: 0x214F,
    },
    UnicodeBlock {
        name: "Arrows",
        start: 0x2190,
        end: 0x21FF,
    },
    UnicodeBlock {
        name: "Mathematical Operators",
        start: 0x2200,
        end: 0x22FF,
    },
    UnicodeBlock {
        name: "Miscellaneous Technical",
        start: 0x2300,
        end: 0x23FF,
    },
    UnicodeBlock {
        name: "Geometric Shapes",
        start: 0x25A0,
        end: 0x25FF,
    },
    UnicodeBlock {
        name: "Miscellaneous Symbols",
        start: 0x2600,
        end: 0x26FF,
    },
    UnicodeBlock {
        name: "Dingbats",
        start: 0x2700,
        end: 0x27BF,
    },
    UnicodeBlock {
        name: "CJK Unified Ideographs",
        start: 0x4E00,
        end: 0x9FFF,
    },
    UnicodeBlock {
        name: "Hiragana",
        start: 0x3040,
        end: 0x309F,
    },
    UnicodeBlock {
        name: "Katakana",
        start: 0x30A0,
        end: 0x30FF,
    },
    UnicodeBlock {
        name: "Hangul Syllables",
        start: 0xAC00,
        end: 0xD7AF,
    },
    UnicodeBlock {
        name: "Emoticons",
        start: 0x1F600,
        end: 0x1F64F,
    },
    UnicodeBlock {
        name: "Miscellaneous Symbols and Pictographs",
        start: 0x1F300,
        end: 0x1F5FF,
    },
];

pub fn block_named(name: &str) -> Option<&'static UnicodeBlock> {
    BLOCKS.iter().find(|b| b.name == name)
}

pub fn block_of(c: char) -> Option<&'static UnicodeBlock> {
    let cp = c as u32;
    BLOCKS.iter().find(|b| cp >= b.start && cp <= b.end)
}

/// Named symbols for search: the ones people actually look up.
/// Deliberately a curated table, labelled as such in the UI —
/// full Unicode name search needs the UCD, which is owed.
pub const NAMED_SYMBOLS: &[(char, &str)] = &[
    ('©', "copyright sign"),
    ('®', "registered sign"),
    ('™', "trade mark sign"),
    ('°', "degree sign"),
    ('±', "plus minus sign"),
    ('×', "multiplication sign"),
    ('÷', "division sign"),
    ('¼', "vulgar fraction one quarter"),
    ('½', "vulgar fraction one half"),
    ('¾', "vulgar fraction three quarters"),
    ('€', "euro sign"),
    ('£', "pound sign"),
    ('¥', "yen sign"),
    ('¢', "cent sign"),
    ('§', "section sign"),
    ('¶', "pilcrow sign paragraph"),
    ('†', "dagger"),
    ('‡', "double dagger"),
    ('•', "bullet"),
    ('…', "horizontal ellipsis"),
    ('–', "en dash"),
    ('—', "em dash"),
    ('‘', "left single quotation mark"),
    ('’', "right single quotation mark apostrophe"),
    ('“', "left double quotation mark"),
    ('”', "right double quotation mark"),
    ('←', "leftwards arrow"),
    ('→', "rightwards arrow"),
    ('↑', "upwards arrow"),
    ('↓', "downwards arrow"),
    ('↔', "left right arrow"),
    ('⇒', "rightwards double arrow implies"),
    ('∀', "for all"),
    ('∃', "there exists"),
    ('∈', "element of"),
    ('∑', "n-ary summation sigma"),
    ('√', "square root radical"),
    ('∞', "infinity"),
    ('≠', "not equal to"),
    ('≤', "less than or equal to"),
    ('≥', "greater than or equal to"),
    ('π', "greek small letter pi"),
    ('Ω', "greek capital letter omega ohm"),
    ('α', "greek small letter alpha"),
    ('β', "greek small letter beta"),
    ('λ', "greek small letter lambda"),
    ('µ', "micro sign"),
    ('⌘', "place of interest sign command"),
    ('⌥', "option key"),
    ('⇧', "upwards white arrow shift"),
    ('★', "black star"),
    ('☆', "white star"),
    ('♥', "black heart suit"),
    ('♠', "black spade suit"),
    ('♣', "black club suit"),
    ('♦', "black diamond suit"),
    ('✓', "check mark"),
    ('✗', "ballot x cross"),
    ('⚠', "warning sign"),
    ('☀', "black sun with rays"),
    ('☁', "cloud"),
    ('☂', "umbrella"),
    ('☃', "snowman"),
    ('♞', "black chess knight"),
    ('♟', "black chess pawn"),
];

pub fn symbol_name(c: char) -> Option<&'static str> {
    NAMED_SYMBOLS
        .iter()
        .find(|(ch, _)| *ch == c)
        .map(|(_, n)| *n)
}

/// Search the named-symbol table by substring, bounded.
pub fn search_symbols(query: &str, limit: usize) -> Vec<(char, &'static str)> {
    let q = query.to_lowercase();
    NAMED_SYMBOLS
        .iter()
        .filter(|(_, name)| name.contains(&q))
        .take(limit)
        .copied()
        .collect()
}

/// One page of characters from a block. Surrogate and
/// non-character codepoints are skipped; unassigned points in
/// the range are included (the UI shows them honestly as
/// empty cells, like the classic applet).
pub fn block_page(block: &UnicodeBlock, page: usize) -> Vec<char> {
    // Checked: a huge page is empty, never an overflow panic
    // or a wrapped first page. A forged end=u32::MAX must
    // not overflow the codepoint walk either.
    let Some(skip) = page.checked_mul(PAGE_SIZE) else {
        return Vec::new();
    };
    // Forged ranges clamp to the scalar space (proof25):
    // past U+10FFFF no codepoint is valid, so walking a
    // forged end=u32::MAX iterated billions of dead points.
    let end = block.end.min(0x10_FFFF);
    if block.start > end {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cp = block.start;
    let mut skipped = 0usize;
    loop {
        if cp > end || out.len() >= PAGE_SIZE {
            break;
        }
        if let Some(c) = char::from_u32(cp) {
            if skipped >= skip {
                out.push(c);
            } else {
                skipped += 1;
            }
        }
        if cp == end {
            break;
        }
        cp += 1;
    }
    out
}

pub fn block_page_count(block: &UnicodeBlock) -> usize {
    // Arithmetic, never a walk over a forged range (proof25).
    let end = block.end.min(0x10_FFFF);
    if block.start > end {
        return 0;
    }
    let mut count = (end - block.start + 1) as usize;
    let (surr_lo, surr_hi) = (0xD800u32, 0xDFFFu32);
    if block.start <= surr_hi && end >= surr_lo {
        let lo = block.start.max(surr_lo);
        let hi = end.min(surr_hi);
        count -= (hi - lo + 1) as usize;
    }
    count.div_ceil(PAGE_SIZE)
}

/// `U+2192` style codepoint label.
pub fn codepoint_label(c: char) -> String {
    format!("U+{:04X}", c as u32)
}

/// Control/bidi/format codepoints never enter favorites,
/// recents or the copy buffer (proof14).
fn clean_char(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{00ad}' | '\u{034f}'
                | '\u{180e}' | '\u{feff}' | '\u{fe00}'..='\u{fe0f}'
                // Proof16: arabic letter mark, tag chars,
                // interlinear anchors, fillers, supplementary
                // variation selectors.
                | '\u{061c}' | '\u{115f}' | '\u{1160}' | '\u{3164}'
                | '\u{ffa0}' | '\u{17b4}' | '\u{17b5}'
                | '\u{fff9}'..='\u{fffb}' | '\u{e0001}'
                | '\u{e0020}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}'
        )
}

/// Parse `U+2192`, `2192`, or a literal character. Hex forms
/// are canonical only: `+2192`, `u+2192` and leading-zero
/// padding past the 4-digit label form are refused.
pub fn parse_codepoint(text: &str) -> Option<char> {
    let text = text.trim();
    if text.chars().count() == 1 {
        return text.chars().next().filter(|c| clean_char(*c));
    }
    let hex = text.strip_prefix("U+").unwrap_or(text);
    if hex.is_empty()
        || hex.len() > 6
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        || (hex.len() > 4 && hex.starts_with('0'))
    {
        return None;
    }
    let cp = u32::from_str_radix(hex, 16).ok()?;
    char::from_u32(cp).filter(|c| clean_char(*c))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CharmapError {
    FavoritesFull,
    CopyTooLong,
    TextTooLong(usize),
}

impl std::fmt::Display for CharmapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CharmapError::FavoritesFull => write!(f, "favorites hold {MAX_FAVORITES} characters"),
            CharmapError::CopyTooLong => write!(f, "copy string exceeds {MAX_COPY_LEN} characters"),
            CharmapError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for CharmapError {}

/// Page state rendered as the Character Map rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharmapSettings {
    pub block: String,
    pub favorites: Vec<char>,
    /// Most-recent-first, deduplicated.
    pub recents: Vec<char>,
    /// String being built for copy.
    pub copy_buffer: String,
}

impl Default for CharmapSettings {
    fn default() -> Self {
        CharmapSettings {
            block: "Basic Latin".into(),
            favorites: Vec::new(),
            recents: Vec::new(),
            copy_buffer: String::new(),
        }
    }
}

impl CharmapSettings {
    pub fn select_block(&mut self, name: &str) -> bool {
        if block_named(name).is_some() {
            self.block = name.to_string();
            true
        } else {
            false
        }
    }

    pub fn toggle_favorite(&mut self, c: char) -> Result<bool, CharmapError> {
        if !clean_char(c) {
            return Err(CharmapError::CopyTooLong);
        }
        if let Some(i) = self.favorites.iter().position(|f| *f == c) {
            self.favorites.remove(i);
            return Ok(false);
        }
        if self.favorites.len() >= MAX_FAVORITES {
            return Err(CharmapError::FavoritesFull);
        }
        self.favorites.push(c);
        Ok(true)
    }

    /// Append to the copy buffer and record as recent.
    pub fn pick(&mut self, c: char) -> Result<(), CharmapError> {
        if !clean_char(c) {
            return Err(CharmapError::CopyTooLong);
        }
        if self.copy_buffer.chars().count() >= MAX_COPY_LEN {
            return Err(CharmapError::CopyTooLong);
        }
        self.copy_buffer.push(c);
        self.recents.retain(|r| *r != c);
        self.recents.insert(0, c);
        self.recents.truncate(MAX_RECENTS);
        Ok(())
    }

    pub fn clear_copy(&mut self) {
        self.copy_buffer.clear();
    }

    pub fn to_text(&self) -> String {
        let favs: Vec<String> = self.favorites.iter().map(|c| codepoint_label(*c)).collect();
        let recents: Vec<String> = self.recents.iter().map(|c| codepoint_label(*c)).collect();
        // Copy buffer persists as codepoints (like favorites)
        // so the backend clipboard seam can consume it; raw
        // text could contain '=' or newlines a user picked.
        let copy: Vec<String> = self.copy_buffer.chars().map(codepoint_label).collect();
        // A forged block must not inject lines (proof22):
        // emit only a known block name.
        let block = if block_named(&self.block).is_some() {
            self.block.as_str()
        } else {
            "Basic Latin"
        };
        format!(
            "charmap.block={}\ncharmap.favorites={}\ncharmap.recents={}\ncharmap.copy={}",
            block,
            favs.join(","),
            recents.join(","),
            copy.join(",")
        )
    }

    /// Counted parse for the backend boundary, same standard
    /// as the sibling applet parsers: oversize is an error
    /// (never silently defaults), and every dropped line or
    /// token is counted — malformed line, unknown key, unknown
    /// block, unparseable/empty codepoint token, duplicate
    /// favorite/recent (the model keeps both deduplicated),
    /// and tokens past the favorites/recents/copy caps. A
    /// corrupt `charmap.txt` therefore reports a non-zero
    /// skipped count instead of collapsing into clean state.
    pub fn from_text_counted(text: &str) -> Result<(CharmapSettings, usize), String> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(CharmapError::TextTooLong(text.len()).to_string());
        }
        fn parse_list(value: &str, cap: usize, dedupe: bool, skipped: &mut usize) -> Vec<char> {
            if value.is_empty() {
                return Vec::new();
            }
            let mut out: Vec<char> = Vec::new();
            for token in value.split(',') {
                match parse_codepoint(token) {
                    Some(c) if dedupe && out.contains(&c) => *skipped += 1,
                    Some(_) if out.len() >= cap => *skipped += 1,
                    Some(c) => out.push(c),
                    None => *skipped += 1,
                }
            }
            out
        }
        let mut s = CharmapSettings::default();
        let mut skipped = 0usize;
        // Duplicate keys: first wins, later copies counted
        // instead of silently replacing state (proof20).
        let mut seen: Vec<&str> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                skipped += 1;
                continue;
            };
            if matches!(
                key,
                "charmap.block" | "charmap.favorites" | "charmap.recents" | "charmap.copy"
            ) && seen.contains(&key)
            {
                skipped += 1;
                continue;
            }
            match key {
                "charmap.block" => {
                    if s.select_block(value) {
                        seen.push(key);
                    } else {
                        skipped += 1;
                    }
                }
                "charmap.favorites" => {
                    seen.push(key);
                    s.favorites = parse_list(value, MAX_FAVORITES, true, &mut skipped);
                }
                "charmap.recents" => {
                    seen.push(key);
                    s.recents = parse_list(value, MAX_RECENTS, true, &mut skipped);
                }
                "charmap.copy" => {
                    seen.push(key);
                    s.copy_buffer = parse_list(value, MAX_COPY_LEN, false, &mut skipped)
                        .into_iter()
                        .collect();
                }
                _ => skipped += 1,
            }
        }
        Ok((s, skipped))
    }

    /// Lossy convenience parse; backend uses counted. Oversize
    /// still errors rather than defaulting.
    pub fn from_text(text: &str) -> Result<CharmapSettings, CharmapError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(CharmapError::TextTooLong(text.len()));
        }
        Ok(Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_paging_and_lookup() {
        let arrows = block_named("Arrows").unwrap();
        assert_eq!(block_of('→').unwrap().name, "Arrows");
        assert!(block_page(arrows, 0).contains(&'→'));
        assert_eq!(block_page_count(block_named("Basic Latin").unwrap()), 1);
        assert!(block_page_count(block_named("CJK Unified Ideographs").unwrap()) > 100);
        assert_eq!(codepoint_label('→'), "U+2192");
        assert_eq!(parse_codepoint("U+2192"), Some('→'));
        assert_eq!(parse_codepoint("2192"), Some('→'));
        assert_eq!(parse_codepoint("→"), Some('→'));
        assert_eq!(parse_codepoint("U+D800"), None); // surrogate
        assert_eq!(symbol_name('©'), Some("copyright sign"));
        assert!(search_symbols("arrow", 5).len() <= 5);
        assert!(search_symbols("copyright", 5).contains(&('©', "copyright sign")));
    }

    #[test]
    fn favorites_recents_copy() {
        let mut s = CharmapSettings::default();
        assert!(s.toggle_favorite('★').unwrap());
        assert!(!s.toggle_favorite('★').unwrap());
        s.pick('a').unwrap();
        s.pick('★').unwrap();
        s.pick('a').unwrap();
        assert_eq!(s.copy_buffer, "a★a");
        assert_eq!(s.recents, vec!['a', '★']);
        s.clear_copy();
        assert!(s.copy_buffer.is_empty());
        assert!(!s.select_block("No Such Block"));
        assert!(s.select_block("Dingbats"));
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut s = CharmapSettings::default();
        s.select_block("Arrows");
        s.toggle_favorite('→').unwrap();
        s.pick('←').unwrap();
        let parsed = CharmapSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(parsed.block, "Arrows");
        assert_eq!(parsed.favorites, vec!['→']);
        assert_eq!(parsed.recents, vec!['←']);
        assert_eq!(parsed.copy_buffer, "←");
        assert!(CharmapSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }

    #[test]
    fn counted_parse_refuses_corrupt_with_counts() {
        // Clean round-trip counts zero.
        let mut s = CharmapSettings::default();
        s.select_block("Arrows");
        s.toggle_favorite('→').unwrap();
        s.pick('←').unwrap();
        let (back, skipped) = CharmapSettings::from_text_counted(&s.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(back, s);
        // Every corrupt element is counted, none silently
        // absorbed: unknown block, surrogate + garbage tokens,
        // duplicate favorite, unknown key, malformed line.
        let corrupt = "charmap.block=No Such Block\n\
                       charmap.favorites=U+2192,U+D800,banana,U+2192\n\
                       charmap.recents=U+2190,U+2190\n\
                       charmap.copy=U+0041,,U+110000\n\
                       charmap.bogus=1\n\
                       not a key value line\n";
        let (parsed, skipped) = CharmapSettings::from_text_counted(corrupt).unwrap();
        assert_eq!(skipped, 1 + 3 + 1 + 2 + 1 + 1);
        assert_eq!(parsed.block, "Basic Latin", "unknown block keeps default");
        assert_eq!(parsed.favorites, vec!['→']);
        assert_eq!(parsed.recents, vec!['←']);
        assert_eq!(parsed.copy_buffer, "A");
        // Over-cap tokens are counted, not truncated silently.
        let many = (0..MAX_FAVORITES + 3)
            .map(|i| codepoint_label(char::from_u32(0x100 + i as u32).unwrap()))
            .collect::<Vec<_>>()
            .join(",");
        let (parsed, skipped) =
            CharmapSettings::from_text_counted(&format!("charmap.favorites={many}")).unwrap();
        assert_eq!(parsed.favorites.len(), MAX_FAVORITES);
        assert_eq!(skipped, 3);
        // Oversize is corrupt (Err), never clean defaults.
        assert!(CharmapSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl CharmapSettings {
    /// Native Settings rows. The block id matches the serialized
    /// text key; favorites/recents/copy buffer are counts and
    /// content the user built, shown as-is.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::row_info;
        vec![
            row_info(
                "charmap.block",
                "Unicode block",
                "Block shown in the character map",
                self.block.clone(),
            ),
            row_info(
                "charmap.block_count",
                "Available blocks",
                "Unicode blocks the character map can page through",
                format!("{} blocks", BLOCKS.len()),
            ),
            row_info(
                "charmap.favorites",
                "Favorites",
                "Characters pinned for quick copy",
                format!("{} characters", self.favorites.len()),
            ),
            row_info(
                "charmap.recents",
                "Recently used",
                "Most recent first, deduplicated",
                format!("{} characters", self.recents.len()),
            ),
            row_info(
                "charmap.copy_buffer",
                "Copy buffer",
                "String being built for copying",
                if self.copy_buffer.is_empty() {
                    "Empty".into()
                } else {
                    self.copy_buffer.clone()
                },
            ),
        ]
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_key() {
        let rows = CharmapSettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "charmap.block"));
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_block_page_huge_page_no_overflow() {
        assert!(block_page(&BLOCKS[0], usize::MAX / PAGE_SIZE + 1).is_empty());
        assert!(block_page(&BLOCKS[0], usize::MAX).is_empty());
        assert!(!block_page(&BLOCKS[0], 0).is_empty());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_spoof_codepoints_and_noncanonical_spellings_refused() {
        for bad in [
            "U+202E",
            "U+0000",
            "U+FEFF",
            "U+200B",
            "+2192",
            "U+00002192",
            "u+2192",
        ] {
            assert_eq!(parse_codepoint(bad), None, "{bad} accepted");
        }
        let (s, skipped) = CharmapSettings::from_text_counted(
            "charmap.copy=U+202E,U+2192\ncharmap.favorites=U+0000\n",
        )
        .unwrap();
        assert_eq!(s.copy_buffer, "\u{2192}");
        assert!(
            s.favorites.is_empty() && skipped >= 2,
            "{s:?} skipped={skipped}"
        );
        let mut s = CharmapSettings::default();
        assert!(s.pick('\u{202e}').is_err() && s.toggle_favorite('\u{0}').is_err());
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_charmap_spoof_codepoints_refused() {
        for text in ["U+061C", "U+206A", "U+206F", "U+E0001", "U+FFF9", "U+115F"] {
            assert_eq!(parse_codepoint(text), None, "{text} accepted");
        }
        assert_eq!(parse_codepoint("U+2192"), Some('\u{2192}'));
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_charmap_duplicate_keys_first_wins_counted() {
        let (s, skipped) = CharmapSettings::from_text_counted(
            "charmap.block=Basic Latin\ncharmap.favorites=U+0041\ncharmap.copy=U+0043\ncharmap.block=Arrows\ncharmap.favorites=U+0042\ncharmap.copy=U+0044\n",
        ).unwrap();
        assert_eq!(s.block, "Basic Latin");
        assert_eq!(s.favorites, vec!['A']);
        assert_eq!(s.copy_buffer, "C");
        assert_eq!(skipped, 3, "duplicates not counted");
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_forged_block_cannot_inject_lines() {
        let s = CharmapSettings {
            block: "Basic Latin\ncharmap.favorites=U+0041".into(),
            favorites: vec!['B'],
            ..Default::default()
        };
        let (back, skipped) = CharmapSettings::from_text_counted(&s.to_text()).unwrap();
        assert_eq!(back.favorites, vec!['B']);
        assert_eq!(skipped, 0);
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_forged_block_range_is_bounded() {
        let forged = UnicodeBlock {
            name: "x",
            start: 0,
            end: u32::MAX,
        };
        // Valid scalar values only: 0x110000 - 0x800 surrogates.
        assert_eq!(block_page_count(&forged), (0x11_0000 - 0x800) / PAGE_SIZE);
        assert!(block_page(&forged, 100_000).is_empty());
        let last = block_page(&forged, block_page_count(&forged) - 1);
        assert_eq!(last.last(), Some(&'\u{10ffff}'));
        let inverted = UnicodeBlock {
            name: "x",
            start: 10,
            end: 5,
        };
        assert_eq!(block_page_count(&inverted), 0);
        assert!(block_page(&inverted, 0).is_empty());
        let beyond = UnicodeBlock {
            name: "x",
            start: 0x11_0000,
            end: 0x11_0100,
        };
        assert_eq!(block_page_count(&beyond), 0);
        assert!(block_page(&beyond, 0).is_empty());
    }
}
