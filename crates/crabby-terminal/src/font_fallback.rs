//! Font fallback chains, script runs, and grapheme presentation
//! classification (Leap-14).
//!
//! `width.rs` measures cells; it does not decide *which font*
//! draws a cluster. A terminal with one monospace font meets
//! CJK, emoji, Arabic, Devanagari, box-drawing and private-use
//! powerline glyphs in the same line, and the fallback decision
//! (primary → script font → emoji font → .notdef) determines
//! both legibility and whether the glyph even fits its cells.
//! Getting it wrong is the classic "tofu boxes / half-width CJK /
//! monochrome emoji" bug trio.
//!
//! This module is the pure planner:
//! - [`script_of`] classifies a scalar into a coarse script /
//!   block class from curated ranges (not full UAX #24).
//! - [`FontFace`] is a coverage model (range list + capabilities:
//!   colour emoji, powerline, ligature-safe); [`resolve_cluster`]
//!   walks a fallback chain and reports which face draws a
//!   cluster or that it is missing (.notdef) — never silently
//!   substituting a different character.
//! - [`classify_cluster`] names the grapheme shape (ZWJ sequence,
//!   flag, keycap, skin-tone, VS15 text presentation, VS16 emoji
//!   presentation, combining stack, …) because presentation
//!   selectors change which face must be chosen: U+2764 U+FE0F
//!   needs the colour emoji font, U+2764 U+FE0E must not get it.
//! - [`segment_runs`] splits a line into maximal runs sharing
//!   (face, script) so the renderer sets font once per run, with
//!   cell widths from `width.rs`.
//!
//! Caps everywhere; summaries are counts only (the text itself
//! may be a secret the user pasted).

use crate::width::{cluster_width, clusters, Ambiguous};

/// Max faces in a fallback chain.
pub const MAX_FACES: usize = 32;
/// Max coverage ranges per face.
pub const MAX_RANGES: usize = 512;
/// Max chars segmented in one call.
pub const MAX_SEGMENT_CHARS: usize = 100_000;
/// Max runs returned.
pub const MAX_RUNS: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Script {
    Latin,
    Greek,
    Cyrillic,
    Hebrew,
    Arabic,
    Devanagari,
    Bengali,
    Thai,
    Han,
    Hiragana,
    Katakana,
    Hangul,
    Emoji,
    Symbols,
    BoxDrawing,
    Powerline,
    Combining,
    Control,
    Unknown,
}

impl Script {
    pub fn name(self) -> &'static str {
        match self {
            Self::Latin => "latin",
            Self::Greek => "greek",
            Self::Cyrillic => "cyrillic",
            Self::Hebrew => "hebrew",
            Self::Arabic => "arabic",
            Self::Devanagari => "devanagari",
            Self::Bengali => "bengali",
            Self::Thai => "thai",
            Self::Han => "han",
            Self::Hiragana => "hiragana",
            Self::Katakana => "katakana",
            Self::Hangul => "hangul",
            Self::Emoji => "emoji",
            Self::Symbols => "symbols",
            Self::BoxDrawing => "box-drawing",
            Self::Powerline => "powerline",
            Self::Combining => "combining",
            Self::Control => "control",
            Self::Unknown => "unknown",
        }
    }
    /// Right-to-left scripts (for run direction hints; full bidi
    /// is `bidi_guard.rs`).
    pub fn is_rtl(self) -> bool {
        matches!(self, Self::Hebrew | Self::Arabic)
    }
    /// Scripts whose shaping (joining / reordering) a cell grid
    /// cannot do naively — flagged so the renderer can warn or
    /// use a shaping path instead of isolated glyphs.
    pub fn needs_shaping(self) -> bool {
        matches!(
            self,
            Self::Arabic | Self::Hebrew | Self::Devanagari | Self::Bengali | Self::Thai
        )
    }
}

/// Coarse script/block classification from curated ranges.
pub fn script_of(c: char) -> Script {
    let cp = c as u32;
    match cp {
        0x00..=0x1F | 0x7F..=0x9F => Script::Control,
        0x20..=0x7E | 0xA0..=0x24F | 0x1E00..=0x1EFF => Script::Latin,
        0x300..=0x36F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F => {
            Script::Combining
        }
        0x370..=0x3FF | 0x1F00..=0x1FFF => Script::Greek,
        0x400..=0x4FF | 0x500..=0x52F => Script::Cyrillic,
        0x590..=0x5FF => Script::Hebrew,
        0x600..=0x6FF | 0x750..=0x77F | 0x8A0..=0x8FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF => {
            Script::Arabic
        }
        0x900..=0x97F => Script::Devanagari,
        0x980..=0x9FF => Script::Bengali,
        0xE00..=0xE7F => Script::Thai,
        0x2500..=0x257F | 0x2580..=0x259F => Script::BoxDrawing,
        0xE0A0..=0xE0D7 => Script::Powerline,
        0x3040..=0x309F => Script::Hiragana,
        0x30A0..=0x30FF | 0x31F0..=0x31FF | 0xFF66..=0xFF9D => Script::Katakana,
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0x20000..=0x2FA1F => Script::Han,
        0xAC00..=0xD7AF | 0x1100..=0x11FF | 0x3130..=0x318F => Script::Hangul,
        0x1F000..=0x1FAFF | 0x2600..=0x26FF | 0x2700..=0x27BF => Script::Emoji,
        0x2000..=0x2BFF | 0xFF00..=0xFF65 => Script::Symbols,
        _ => Script::Unknown,
    }
}

/// Grapheme-cluster shape, for presentation/face decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClusterShape {
    Single,
    CombiningStack,
    /// Base + U+FE0F: must render as colour emoji if available.
    EmojiPresentation,
    /// Base + U+FE0E: must render as monochrome text.
    TextPresentation,
    /// Emoji + skin-tone modifier (U+1F3FB..U+1F3FF).
    SkinTone,
    /// ZWJ-joined sequence (family, profession, …): one glyph
    /// if the emoji font supports it, else components.
    ZwjSequence,
    /// Two regional indicators: flag.
    Flag,
    /// Digit/#/* + U+20E3 keycap.
    Keycap,
    /// Variation-selector sequence (non-presentation, e.g. CJK VS).
    VariationSelector,
}

pub fn classify_cluster(cluster: &str) -> ClusterShape {
    let chars: Vec<char> = cluster.chars().take(64).collect();
    if chars.len() <= 1 {
        return ClusterShape::Single;
    }
    let has = |pred: &dyn Fn(u32) -> bool| chars.iter().any(|c| pred(*c as u32));
    if has(&|cp| cp == 0x200D) {
        return ClusterShape::ZwjSequence;
    }
    if chars.len() == 2
        && chars
            .iter()
            .all(|c| (0x1F1E6..=0x1F1FF).contains(&(*c as u32)))
    {
        return ClusterShape::Flag;
    }
    if has(&|cp| cp == 0x20E3) {
        return ClusterShape::Keycap;
    }
    // U+FE0E is an explicit text-presentation request: it
    // wins over skin tone and over an earlier U+FE0F
    // (proof22, chief-call on precedence).
    if has(&|cp| cp == 0xFE0E) {
        return ClusterShape::TextPresentation;
    }
    if has(&|cp| (0x1F3FB..=0x1F3FF).contains(&cp)) {
        return ClusterShape::SkinTone;
    }
    if has(&|cp| cp == 0xFE0F) {
        return ClusterShape::EmojiPresentation;
    }
    if has(&|cp| (0xFE00..=0xFE0D).contains(&cp) || (0xE0100..=0xE01EF).contains(&cp)) {
        return ClusterShape::VariationSelector;
    }
    ClusterShape::CombiningStack
}

/// One font face in a fallback chain, as a coverage model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FontFace {
    pub name: String,
    /// Inclusive codepoint ranges, sorted, non-overlapping
    /// (normalised on construction).
    pub coverage: Vec<(u32, u32)>,
    pub colour_emoji: bool,
    /// Face designed at double cell width for CJK.
    pub double_width: bool,
}

impl FontFace {
    pub fn new(
        name: impl Into<String>,
        mut coverage: Vec<(u32, u32)>,
        colour_emoji: bool,
        double_width: bool,
    ) -> Self {
        // Normalise before truncating (proof22): taking
        // the first MAX_RANGES raw ranges dropped a low
        // range sitting after 512 high ones unseen.
        // Examined input stays bounded; after sorting,
        // the lowest ranges survive the cap. Chief-call.
        coverage.truncate(MAX_RANGES * 16);
        for range in &mut coverage {
            if range.0 > range.1 {
                std::mem::swap(&mut range.0, &mut range.1);
            }
            range.1 = range.1.min(0x10_FFFF);
        }
        // Ranges entirely past Unicode claim no coverage.
        coverage.retain(|&(lo, hi)| lo <= hi && lo <= 0x10_FFFF);
        coverage.sort_unstable();
        // Merge overlapping/adjacent ranges.
        let mut merged: Vec<(u32, u32)> = Vec::new();
        for (lo, hi) in coverage {
            match merged.last_mut() {
                Some(last) if lo <= last.1.saturating_add(1) => {
                    last.1 = last.1.max(hi);
                }
                _ => merged.push((lo, hi)),
            }
        }
        merged.truncate(MAX_RANGES);
        Self {
            name: name.into().chars().take(128).collect(),
            coverage: merged,
            colour_emoji,
            double_width,
        }
    }
    pub fn covers(&self, c: char) -> bool {
        let cp = c as u32;
        // Fields are public: a forged face may carry unsorted
        // or overlapping ranges the constructor would have
        // normalised. A bounded linear scan cannot be lied
        // to by ordering (proof 12).
        self.coverage
            .iter()
            .take(MAX_RANGES)
            .any(|&(lo, hi)| lo <= cp && cp <= hi)
    }
    /// A cluster is covered when every component scalar is
    /// covered; ZWJ / variation selectors / the keycap
    /// enclosing mark are presentation glue, but the second
    /// half of a ZWJ sequence, flag, or skin-tone pair is a
    /// real glyph that tofus when uncovered (proof 19:
    /// base-only coverage claimed whole sequences).
    pub fn covers_cluster(&self, cluster: &str) -> bool {
        // Examined bound, matching classify_cluster: a
        // hostile mega-cluster was scanned whole per face.
        // Past the cap coverage is unproven, so false
        // (proof 20).
        if cluster.chars().take(65).count() > 64 {
            return false;
        }
        let mut any = false;
        for c in cluster.chars() {
            // Tag sequences (subdivision flags) and
            // variation selectors are glue like ZWJ/FE0E:
            // the base glyph is what a face must cover
            // (proof22).
            let cp = c as u32;
            if matches!(c, '\u{200d}' | '\u{20e3}')
                || (0xFE00..=0xFE0F).contains(&cp)
                || (0xE0100..=0xE01EF).contains(&cp)
                || (0xE0020..=0xE007F).contains(&cp)
            {
                continue;
            }
            any = true;
            if !self.covers(c) {
                return false;
            }
        }
        any
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Index into the fallback chain.
    Face(usize),
    /// No face covers it: renderer draws .notdef (tofu) and the
    /// caller can count/log it. Never substitute another char.
    Missing,
}

/// Resolve one cluster against a fallback chain. Presentation
/// selectors constrain the choice: emoji presentation prefers a
/// colour face even if an earlier monochrome face covers the
/// base; text presentation skips colour faces.
pub fn resolve_cluster(cluster: &str, chain: &[FontFace]) -> Resolution {
    let chain = &chain[..chain.len().min(MAX_FACES)];
    let shape = classify_cluster(cluster);
    let first_covering = chain.iter().position(|f| f.covers_cluster(cluster));
    match shape {
        ClusterShape::EmojiPresentation
        | ClusterShape::ZwjSequence
        | ClusterShape::Flag
        | ClusterShape::SkinTone
        | ClusterShape::Keycap => {
            if let Some(i) = chain
                .iter()
                .position(|f| f.colour_emoji && f.covers_cluster(cluster))
            {
                return Resolution::Face(i);
            }
            // A ZWJ/flag sequence no colour face covers whole:
            // still better drawn by a covering monochrome face
            // than tofu, but the caller sees Face, not Missing.
            first_covering.map_or(Resolution::Missing, Resolution::Face)
        }
        ClusterShape::TextPresentation => chain
            .iter()
            .position(|f| !f.colour_emoji && f.covers_cluster(cluster))
            .map_or(Resolution::Missing, Resolution::Face),
        _ => first_covering.map_or(Resolution::Missing, Resolution::Face),
    }
}

/// One maximal run sharing face + script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FontRun {
    /// Byte range in the input.
    pub start: usize,
    pub end: usize,
    pub face: Resolution,
    pub script: Script,
    pub cells: usize,
    pub clusters: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SegmentReport {
    pub runs: Vec<FontRun>,
    pub total_cells: usize,
    pub missing_clusters: usize,
    pub emoji_clusters: usize,
    pub shaping_clusters: usize,
    pub truncated: bool,
}

/// Segment a line into font runs.
pub fn segment_runs(text: &str, chain: &[FontFace], amb: Ambiguous) -> SegmentReport {
    let mut report = SegmentReport::default();
    let capped: String = text.chars().take(MAX_SEGMENT_CHARS).collect();
    if capped.len() < text.len() {
        report.truncated = true;
    }
    for (start, end) in clusters(&capped) {
        let cluster = &capped[start..end];
        let base = cluster.chars().next().unwrap_or('\0');
        let script = script_of(base);
        let face = resolve_cluster(cluster, chain);
        let cells = cluster_width(cluster, amb);
        // Totals describe the returned runs: decide the run
        // cap before counting a cluster that would be
        // omitted by it (proof14 late audit).
        let extends = matches!(
            report.runs.last(),
            Some(run) if run.face == face && run.script == script && run.end == start
        );
        if !extends && report.runs.len() >= MAX_RUNS {
            report.truncated = true;
            break;
        }
        report.total_cells = report.total_cells.saturating_add(cells);
        if face == Resolution::Missing {
            report.missing_clusters += 1;
        }
        if script == Script::Emoji
            || matches!(
                classify_cluster(cluster),
                ClusterShape::EmojiPresentation | ClusterShape::ZwjSequence
            )
        {
            report.emoji_clusters += 1;
        }
        if script.needs_shaping() {
            report.shaping_clusters += 1;
        }
        match report.runs.last_mut() {
            Some(run) if run.face == face && run.script == script && run.end == start => {
                run.end = end;
                run.cells = run.cells.saturating_add(cells);
                run.clusters += 1;
            }
            _ => {
                report.runs.push(FontRun {
                    start,
                    end,
                    face,
                    script,
                    cells,
                    clusters: 1,
                });
            }
        }
    }
    report
}

/// A plausible default chain for planning/tests: primary mono,
/// CJK, colour emoji. Coverage is illustrative, not a font probe.
pub fn default_chain() -> Vec<FontFace> {
    vec![
        FontFace::new(
            "primary-mono",
            vec![
                (0x20, 0x7E),
                (0xA0, 0x24F),
                (0x2500, 0x259F),
                (0xE0A0, 0xE0D7),
            ],
            false,
            false,
        ),
        FontFace::new(
            "cjk",
            vec![
                (0x3000, 0x30FF),
                (0x3400, 0x9FFF),
                (0xAC00, 0xD7AF),
                (0xFF00, 0xFF65),
            ],
            false,
            true,
        ),
        FontFace::new(
            "emoji",
            vec![(0x2600, 0x27BF), (0x1F000, 0x1FAFF)],
            true,
            true,
        ),
    ]
}

/// Counts-only summary; never includes the segmented text.
pub fn summary(report: &SegmentReport) -> String {
    let faces_used = {
        let mut v: Vec<usize> = report
            .runs
            .iter()
            .filter_map(|r| match r.face {
                Resolution::Face(i) => Some(i),
                Resolution::Missing => None,
            })
            .collect();
        v.sort_unstable();
        v.dedup();
        v.len()
    };
    format!(
        "font runs: {} run(s), {} cell(s), {} face(s) used, {} missing cluster(s), {} emoji cluster(s), {} shaping cluster(s), truncated={}",
        report.runs.len(),
        report.total_cells,
        faces_used,
        report.missing_clusters,
        report.emoji_clusters,
        report.shaping_clusters,
        report.truncated
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_classification() {
        assert_eq!(script_of('a'), Script::Latin);
        assert_eq!(script_of('你'), Script::Han);
        assert_eq!(script_of('あ'), Script::Hiragana);
        assert_eq!(script_of('한'), Script::Hangul);
        assert_eq!(script_of('Ж'), Script::Cyrillic);
        assert_eq!(script_of('ع'), Script::Arabic);
        assert!(Script::Arabic.is_rtl() && Script::Arabic.needs_shaping());
        assert_eq!(script_of('\u{e0b0}'), Script::Powerline);
        assert_eq!(script_of('─'), Script::BoxDrawing);
    }

    #[test]
    fn cluster_shapes() {
        assert_eq!(classify_cluster("a"), ClusterShape::Single);
        assert_eq!(classify_cluster("e\u{301}"), ClusterShape::CombiningStack);
        assert_eq!(classify_cluster("❤️"), ClusterShape::EmojiPresentation);
        assert_eq!(classify_cluster("❤︎"), ClusterShape::TextPresentation);
        assert_eq!(classify_cluster("👍🏽"), ClusterShape::SkinTone);
        assert_eq!(classify_cluster("👨‍👩‍👧"), ClusterShape::ZwjSequence);
        assert_eq!(classify_cluster("🇬🇧"), ClusterShape::Flag);
        assert_eq!(classify_cluster("1️⃣"), ClusterShape::Keycap);
    }

    #[test]
    fn fallback_walks_chain_and_reports_missing() {
        let chain = default_chain();
        assert_eq!(resolve_cluster("a", &chain), Resolution::Face(0));
        assert_eq!(resolve_cluster("你", &chain), Resolution::Face(1));
        assert_eq!(resolve_cluster("😀", &chain), Resolution::Face(2));
        assert_eq!(resolve_cluster("Ж", &chain), Resolution::Missing);
        assert_eq!(resolve_cluster("a", &[]), Resolution::Missing);
    }

    #[test]
    fn presentation_selectors_constrain_face() {
        // Monochrome face covering hearts first, colour second.
        let chain = vec![
            FontFace::new("mono", vec![(0x20, 0x2FFF)], false, false),
            FontFace::new("colour", vec![(0x2600, 0x27BF)], true, true),
        ];
        assert_eq!(resolve_cluster("❤️", &chain), Resolution::Face(1));
        assert_eq!(resolve_cluster("❤︎", &chain), Resolution::Face(0));
        assert_eq!(resolve_cluster("❤", &chain), Resolution::Face(0));
    }

    #[test]
    fn coverage_ranges_normalise_and_search() {
        let face = FontFace::new(
            "x",
            vec![(0x7E, 0x20), (0x30, 0x40), (0x100, 0x110)],
            false,
            false,
        );
        assert_eq!(face.coverage, vec![(0x20, 0x7E), (0x100, 0x110)]);
        assert!(face.covers('A'));
        assert!(!face.covers('\u{200}'));
    }

    #[test]
    fn runs_segment_by_face_and_script() {
        let chain = default_chain();
        let report = segment_runs("ab你好cd😀", &chain, Ambiguous::Narrow);
        assert_eq!(report.runs.len(), 4);
        assert_eq!(report.runs[1].script, Script::Han);
        assert_eq!(report.runs[1].cells, 4);
        assert_eq!(report.total_cells, 2 + 4 + 2 + 2);
        assert_eq!(report.missing_clusters, 0);
        assert_eq!(report.emoji_clusters, 1);
        assert!(!summary(&report).contains('你'));
    }

    #[test]
    fn missing_and_shaping_counted_not_hidden() {
        let chain = default_chain();
        let report = segment_runs("ЖЖع", &chain, Ambiguous::Narrow);
        assert_eq!(report.missing_clusters, 3);
        assert_eq!(report.shaping_clusters, 1);
    }

    #[test]
    fn hostile_sizes_capped() {
        let chain = default_chain();
        let big = "a".repeat(MAX_SEGMENT_CHARS + 10);
        let report = segment_runs(&big, &chain, Ambiguous::Narrow);
        assert!(report.truncated);
        assert_eq!(report.runs.len(), 1);
        let many_faces: Vec<FontFace> = (0..100)
            .map(|i| FontFace::new(format!("f{i}"), vec![(0x20, 0x7E)], false, false))
            .collect();
        assert_eq!(resolve_cluster("a", &many_faces), Resolution::Face(0));
    }
}
