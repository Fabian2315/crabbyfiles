//! Text metrics & layout planning depth (Paint Leap-11).
//!
//! The text tool (`text_tool`) edits and rasterises a single
//! retained text object in one chosen face, and `pro_tools`
//! lays glyphs along a path — but nothing could plan a
//! *paragraph*: wrap words to a measure, choose breaks that
//! avoid ragged edges, justify, align, expand tabs, truncate
//! with an ellipsis, or hit-test a click back to a character
//! offset. This module is that planning layer. It is
//! deliberately metric-agnostic: the caller supplies an
//! advance-width function (`&dyn Fn(char) -> f32`, e.g. from
//! the font picker or a monospace estimate via
//! [`monospace_advance`]), and every function returns a plan
//! (line boxes, offsets, baselines) rather than pixels, so
//! the GUI, the agent API and exporters can share it.
//!
//! - **Measurement**: [`measure_text`], [`measure_word`].
//! - **Wrapping**: [`wrap_greedy`] (first-fit) and
//!   [`wrap_optimal`] (dynamic-programming minimisation of
//!   cubed slack — the simplified Knuth–Plass objective —
//!   which visibly evens out raggedness), both honouring
//!   explicit newlines and optionally splitting over-long
//!   words by character.
//! - **Block layout**: [`layout_block`] applies alignment,
//!   line height, letter/word spacing and a max-line cap,
//!   producing baselines and total size; [`justify_line`]
//!   computes per-gap stretch for justified text.
//! - **Editing support**: [`expand_tabs`],
//!   [`truncate_to_width`], [`hyphenation_points`] (a
//!   vowel-group heuristic, honestly labelled), and
//!   [`hit_test`] mapping a point in a laid-out block back
//!   to a character index.
//!
//! Hostile-input rules: text capped at [`MAX_LAYOUT_CHARS`]
//! chars per call, words at [`MAX_LAYOUT_WORDS`] for the
//! quadratic optimal wrapper, advances sanitised (non-finite
//! or negative advances count as 0, huge ones clamp), widths
//! and sizes clamped, no panics.

/// Most chars one layout call processes.
pub const MAX_LAYOUT_CHARS: usize = 100_000;
/// Most words [`wrap_optimal`] breaks (its DP is quadratic).
pub const MAX_LAYOUT_WORDS: usize = 4_096;
/// Most lines one layout returns.
pub const MAX_LAYOUT_LINES: usize = 10_000;
/// Largest measure / font size honoured, in pixels.
pub const MAX_LAYOUT_SIZE: f32 = 100_000.0;

fn advance_of(advance: &dyn Fn(char) -> f32, ch: char) -> f32 {
    // An invalid advance (non-finite, negative, past the
    // layout cap) measures infinite, never zero: zero made
    // hostile-metric text fit any measure (proof19).
    let a = advance(ch);
    if (0.0..=MAX_LAYOUT_SIZE).contains(&a) {
        a
    } else {
        f32::INFINITY
    }
}

/// Advance function for a monospace estimate: every char is
/// `0.6 * font_size` wide (the usual Courier-like ratio),
/// tabs handled by [`expand_tabs`] before measuring.
pub fn monospace_advance(font_size: f32) -> impl Fn(char) -> f32 {
    // Invalid font size measures zero, not a default 16px
    // metric reported as the caller's (proof18).
    let size = if (1.0..=1024.0).contains(&font_size) {
        font_size
    } else {
        0.0
    };
    move |_| size * 0.6
}

/// Width of `text` under `advance`, plus `letter_spacing`
/// between chars (not after the last). Newlines measure as
/// zero-width here; use the wrappers for multi-line text.
/// Invalid spacing, an invalid advance, or text past
/// [`MAX_LAYOUT_CHARS`] measures `f32::INFINITY` (it fits
/// no measure), never a truncated/zero width.
pub fn measure_text(text: &str, advance: &dyn Fn(char) -> f32, letter_spacing: f32) -> f32 {
    if !(-100.0..=1000.0).contains(&letter_spacing)
        || text.chars().take(MAX_LAYOUT_CHARS + 1).count() > MAX_LAYOUT_CHARS
    {
        return f32::INFINITY;
    }
    let spacing = letter_spacing;
    let mut width = 0f32;
    let mut count = 0usize;
    for ch in text.chars() {
        if ch == '\n' || ch == '\r' {
            continue;
        }
        width += advance_of(advance, ch);
        count += 1;
    }
    if count > 1 {
        width += spacing * (count - 1) as f32;
    }
    width.max(0.0)
}

/// Width of a single word (no spaces expected).
pub fn measure_word(word: &str, advance: &dyn Fn(char) -> f32) -> f32 {
    measure_text(word, advance, 0.0)
}

/// One laid-out line.
#[derive(Clone, Debug, PartialEq)]
pub struct LineBox {
    /// The line's text (no trailing space, no newline).
    pub text: String,
    /// Measured width under the caller's metric.
    pub width: f32,
    /// Char index of the line start in the source text.
    pub start_char: usize,
    /// True when this line ends a paragraph (explicit
    /// newline or end of text): justification must not
    /// stretch it.
    pub paragraph_end: bool,
    /// True when the line is a fragment of a split
    /// over-long word.
    pub split_fragment: bool,
}

/// Options shared by the wrappers.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WrapOptions {
    /// Measure to wrap to, in pixels.
    pub max_width: f32,
    /// Extra width per inter-word space beyond the metric's
    /// space advance.
    pub word_spacing: f32,
    pub letter_spacing: f32,
    /// Split words longer than the measure by character
    /// instead of letting them overflow.
    pub break_long_words: bool,
}

impl WrapOptions {
    pub fn new(max_width: f32) -> Self {
        // Stored as given: sanitising here hid the bad
        // request from entry-point validation, which then
        // laid out at a default measure (proof19).
        Self {
            max_width,
            word_spacing: 0.0,
            letter_spacing: 0.0,
            break_long_words: true,
        }
    }

    fn valid(self) -> bool {
        (1.0..=MAX_LAYOUT_SIZE).contains(&self.max_width)
            && (-100.0..=1000.0).contains(&self.word_spacing)
            && (-100.0..=1000.0).contains(&self.letter_spacing)
    }
}

struct Word {
    text: String,
    width: f32,
    start_char: usize,
    split: bool,
}

/// Split one paragraph into words with source offsets.
/// Runs of spaces collapse to one separator.
fn paragraph_words(
    paragraph: &str,
    base_char: usize,
    advance: &dyn Fn(char) -> f32,
    letter_spacing: f32,
) -> Vec<Word> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut current_start = base_char;
    for (i, ch) in paragraph.chars().enumerate() {
        if ch == ' ' || ch == '\t' {
            if !current.is_empty() {
                words.push(Word {
                    width: measure_text(&current, advance, letter_spacing),
                    text: std::mem::take(&mut current),
                    start_char: current_start,
                    split: false,
                });
            }
        } else {
            if current.is_empty() {
                current_start = base_char + i;
            }
            current.push(ch);
        }
    }
    if !current.is_empty() {
        words.push(Word {
            width: measure_text(&current, advance, letter_spacing),
            text: current,
            start_char: current_start,
            split: false,
        });
    }
    words
}

/// Split an over-long word into fragments that each fit
/// `max_width` (at least one char per fragment, so progress
/// is guaranteed even when a single glyph overflows).
fn split_word(
    word: &Word,
    max_width: f32,
    advance: &dyn Fn(char) -> f32,
    letter_spacing: f32,
) -> Vec<Word> {
    let mut fragments = Vec::new();
    let mut current = String::new();
    let mut current_width = 0f32;
    let mut start = word.start_char;
    for (i, ch) in word.text.chars().enumerate() {
        let w = advance_of(advance, ch)
            + if current.is_empty() {
                0.0
            } else {
                letter_spacing
            };
        if !current.is_empty() && current_width + w > max_width {
            fragments.push(Word {
                text: std::mem::take(&mut current),
                width: current_width,
                start_char: start,
                split: true,
            });
            start = word.start_char + i;
            current_width = 0.0;
        }
        if current.is_empty() {
            current_width = advance_of(advance, ch);
        } else {
            current_width += w;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        fragments.push(Word {
            text: current,
            width: current_width,
            start_char: start,
            split: true,
        });
    }
    fragments
}

fn prepare_words(
    text: &str,
    opts: &WrapOptions,
    advance: &dyn Fn(char) -> f32,
) -> Vec<(Vec<Word>, bool, usize)> {
    // (words, is_last_paragraph, base_char) per paragraph;
    // empty paragraphs yield an empty word list (a blank
    // line whose start_char is still its source offset).
    let capped: String = text.chars().take(MAX_LAYOUT_CHARS).collect();
    let mut paragraphs = Vec::new();
    let mut base = 0usize;
    let parts: Vec<&str> = capped.split('\n').collect();
    let last = parts.len() - 1;
    for (pi, raw_part) in parts.into_iter().enumerate() {
        let part = raw_part.strip_suffix('\r').unwrap_or(raw_part);
        let words = paragraph_words(part, base, advance, opts.letter_spacing);
        let mut expanded = Vec::new();
        for word in words {
            if opts.break_long_words && word.width > opts.max_width {
                expanded.extend(split_word(
                    &word,
                    opts.max_width,
                    advance,
                    opts.letter_spacing,
                ));
            } else {
                expanded.push(word);
            }
        }
        paragraphs.push((expanded, pi == last, base));
        // Advance past the unstripped part: CRLF is two chars.
        base += raw_part.chars().count() + 1;
    }
    paragraphs
}

fn space_width(opts: &WrapOptions, advance: &dyn Fn(char) -> f32) -> f32 {
    // measure_text charges letter-spacing on both sides of a
    // space; the wrap width must agree or lines overflow
    // their measure while reporting a smaller width.
    (advance_of(advance, ' ') + opts.word_spacing + 2.0 * opts.letter_spacing).max(0.0)
}

fn join_line(words: &[Word], opts: &WrapOptions, advance: &dyn Fn(char) -> f32) -> (String, f32) {
    let space = space_width(opts, advance);
    let mut text = String::new();
    let mut width = 0f32;
    for (i, word) in words.iter().enumerate() {
        if i > 0 {
            text.push(' ');
            width += space;
        }
        text.push_str(&word.text);
        width += word.width;
    }
    (text, width)
}

/// Greedy (first-fit) word wrap: each line takes as many
/// words as fit. Fast, and what most simple editors do;
/// compare [`wrap_optimal`] for evenness.
pub fn wrap_greedy(text: &str, opts: WrapOptions, advance: &dyn Fn(char) -> f32) -> Vec<LineBox> {
    // Invalid options / over-cap text / over-cap line count
    // refuse whole (empty) instead of wrapping at sanitised
    // defaults or returning a truncated prefix (proof18).
    if !opts.valid() || text.chars().take(MAX_LAYOUT_CHARS + 1).count() > MAX_LAYOUT_CHARS {
        return Vec::new();
    }
    let lines = wrap_greedy_limit(text, opts, advance, MAX_LAYOUT_LINES + 1);
    if lines.len() > MAX_LAYOUT_LINES || lines.iter().any(|l| !l.width.is_finite()) {
        // A hostile metric measures infinite; refuse whole
        // rather than returning lines that claim to fit.
        Vec::new()
    } else {
        lines
    }
}

fn wrap_greedy_limit(
    text: &str,
    opts: WrapOptions,
    advance: &dyn Fn(char) -> f32,
    limit: usize,
) -> Vec<LineBox> {
    let mut lines = Vec::new();
    for (words, _is_last, base) in prepare_words(text, &opts, advance) {
        if words.is_empty() {
            lines.push(LineBox {
                text: String::new(),
                width: 0.0,
                start_char: base,
                paragraph_end: true,
                split_fragment: false,
            });
            continue;
        }
        greedy_words(&words, &opts, advance, limit, &mut lines);
        if lines.len() >= limit {
            break;
        }
    }
    lines.truncate(limit);
    lines
}

/// Greedy-wrap one paragraph's prepared words, preserving
/// each word's source `start_char` and split flag. Shared
/// by [`wrap_greedy`] and the over-cap fallback in
/// [`wrap_optimal`]: re-joining the words into a fresh
/// string for the fallback restarted offsets at 0 and
/// invented spaces between split-word fragments.
fn greedy_words(
    words: &[Word],
    opts: &WrapOptions,
    advance: &dyn Fn(char) -> f32,
    limit: usize,
    lines: &mut Vec<LineBox>,
) {
    let space = space_width(opts, advance);
    let mut current: Vec<&Word> = Vec::new();
    let mut current_width = 0f32;
    let flush = |lines: &mut Vec<LineBox>, current: &mut Vec<&Word>, paragraph_end: bool| {
        if current.is_empty() {
            return;
        }
        let owned: Vec<Word> = current
            .iter()
            .map(|w| Word {
                text: w.text.clone(),
                width: w.width,
                start_char: w.start_char,
                split: w.split,
            })
            .collect();
        let (text, width) = join_line(&owned, opts, advance);
        lines.push(LineBox {
            text,
            width,
            start_char: owned[0].start_char,
            paragraph_end,
            split_fragment: owned.iter().any(|w| w.split),
        });
        current.clear();
    };
    for word in words {
        let added = if current.is_empty() {
            word.width
        } else {
            space + word.width
        };
        if !current.is_empty() && current_width + added > opts.max_width {
            flush(lines, &mut current, false);
            current_width = word.width;
        } else {
            current_width += added;
        }
        current.push(word);
        if lines.len() >= limit {
            return;
        }
    }
    flush(lines, &mut current, true);
}

/// Optimal word wrap: dynamic programming minimising the
/// sum of cubed slack over all but each paragraph's last
/// line (the simplified Knuth–Plass objective). Produces
/// visibly evener ragged edges than [`wrap_greedy`] at
/// quadratic cost in word count, hence the
/// [`MAX_LAYOUT_WORDS`] cap per paragraph (longer paragraphs
/// fall back to greedy for the overflow — documented, and
/// the cap is generous for a paint text block).
pub fn wrap_optimal(text: &str, opts: WrapOptions, advance: &dyn Fn(char) -> f32) -> Vec<LineBox> {
    if !opts.valid() || text.chars().take(MAX_LAYOUT_CHARS + 1).count() > MAX_LAYOUT_CHARS {
        return Vec::new();
    }
    let lines = wrap_optimal_limit(text, opts, advance, MAX_LAYOUT_LINES + 1);
    if lines.len() > MAX_LAYOUT_LINES || lines.iter().any(|l| !l.width.is_finite()) {
        Vec::new()
    } else {
        lines
    }
}

fn wrap_optimal_limit(
    text: &str,
    opts: WrapOptions,
    advance: &dyn Fn(char) -> f32,
    limit: usize,
) -> Vec<LineBox> {
    let space = space_width(&opts, advance);
    let mut lines = Vec::new();
    for (words, _is_last, base) in prepare_words(text, &opts, advance) {
        if words.is_empty() {
            lines.push(LineBox {
                text: String::new(),
                width: 0.0,
                start_char: base,
                paragraph_end: true,
                split_fragment: false,
            });
            continue;
        }
        if words.len() > MAX_LAYOUT_WORDS {
            // Greedy fallback for the whole paragraph, over
            // the prepared words so source offsets and
            // split fragments survive.
            greedy_words(&words, &opts, advance, limit, &mut lines);
            if lines.len() >= limit {
                break;
            }
            continue;
        }
        let n = words.len();
        // Prefix widths for O(1) line width queries.
        let mut prefix = vec![0f32; n + 1];
        for i in 0..n {
            prefix[i + 1] = prefix[i] + words[i].width;
        }
        let line_width = |from: usize, to: usize| -> f32 {
            // Words [from, to).
            prefix[to] - prefix[from] + space * (to - from - 1) as f32
        };
        // dp[i] = min cost to break words[i..]; next[i] = end
        // of the first line in that optimum.
        let mut dp = vec![f64::INFINITY; n + 1];
        let mut next = vec![n; n + 1];
        dp[n] = 0.0;
        for i in (0..n).rev() {
            let mut j = i + 1;
            while j <= n {
                let w = line_width(i, j);
                if w > opts.max_width && j > i + 1 {
                    break;
                }
                let slack = (opts.max_width - w).max(0.0) as f64;
                // Last line of the paragraph is free.
                let cost = if j == n {
                    0.0
                } else {
                    slack * slack * slack + dp[j]
                };
                if cost < dp[i] {
                    dp[i] = cost;
                    next[i] = j;
                }
                j += 1;
            }
            if dp[i].is_infinite() {
                // Single over-wide word (break_long_words off).
                dp[i] = 0.0;
                next[i] = i + 1;
            }
        }
        let mut i = 0usize;
        while i < n && lines.len() < limit {
            let j = next[i].max(i + 1).min(n);
            let (text, width) = join_line(&words[i..j], &opts, advance);
            lines.push(LineBox {
                text,
                width,
                start_char: words[i].start_char,
                paragraph_end: j == n,
                split_fragment: words[i..j].iter().any(|w| w.split),
            });
            i = j;
        }
        if lines.len() >= limit {
            break;
        }
    }
    lines.truncate(limit);
    lines
}

/// Raggedness score of a wrap: sum of cubed slack over
/// non-paragraph-end lines (lower = evener). The objective
/// [`wrap_optimal`] minimises, exposed so callers can
/// compare strategies.
pub fn raggedness(lines: &[LineBox], max_width: f32) -> f64 {
    // Forged line widths / invalid measure score infinity,
    // not a perfect 0 (f64::max swallowed NaN slack).
    if !(1.0..=MAX_LAYOUT_SIZE).contains(&max_width)
        || lines.len() > MAX_LAYOUT_LINES
        || lines.iter().any(|l| !l.width.is_finite() || l.width < 0.0)
    {
        return f64::INFINITY;
    }
    let max_width = max_width as f64;
    lines
        .iter()
        .filter(|l| !l.paragraph_end)
        .map(|l| {
            let slack = (max_width - l.width as f64).max(0.0);
            slack * slack * slack
        })
        .sum()
}

/// Horizontal alignment within the measure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextAlign {
    Left,
    Center,
    Right,
    Justify,
}

impl TextAlign {
    pub fn label(self) -> &'static str {
        match self {
            TextAlign::Left => "Left",
            TextAlign::Center => "Center",
            TextAlign::Right => "Right",
            TextAlign::Justify => "Justify",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        if name.len() > 16 {
            return None;
        }
        match name.trim().to_ascii_lowercase().as_str() {
            "left" => Some(TextAlign::Left),
            "center" | "centre" => Some(TextAlign::Center),
            "right" => Some(TextAlign::Right),
            "justify" | "justified" => Some(TextAlign::Justify),
            _ => None,
        }
    }
}

/// Per-gap stretch for justifying one line: distribute
/// `max_width - line.width` evenly over its inter-word
/// gaps. Returns `(gap_count, extra_per_gap)`; paragraph-end
/// lines and single-word lines get no stretch.
pub fn justify_line(line: &LineBox, max_width: f32) -> (usize, f32) {
    if !(1.0..=MAX_LAYOUT_SIZE).contains(&max_width)
        || !line.width.is_finite()
        || line.width < 0.0
        || line.text.chars().take(MAX_LAYOUT_CHARS + 1).count() > MAX_LAYOUT_CHARS
    {
        return (0, 0.0);
    }
    if line.paragraph_end {
        return (0, 0.0);
    }
    let gaps = line.text.matches(' ').count();
    if gaps == 0 || line.width >= max_width {
        return (gaps, 0.0);
    }
    (gaps, (max_width - line.width) / gaps as f32)
}

/// Full block layout specification.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BlockSpec {
    pub max_width: f32,
    pub font_size: f32,
    /// Line height as a multiple of font size.
    pub line_height_factor: f32,
    pub align: TextAlign,
    /// Use [`wrap_optimal`] instead of [`wrap_greedy`].
    pub optimal: bool,
    /// Cap on returned lines (0 = [`MAX_LAYOUT_LINES`]);
    /// excess sets `truncated` on the result.
    pub max_lines: usize,
}

impl BlockSpec {
    pub fn new(max_width: f32, font_size: f32) -> Self {
        // Stored as given; layout_block validates and
        // refuses an invalid spec as truncated-empty.
        Self {
            max_width,
            font_size,
            line_height_factor: 1.25,
            align: TextAlign::Left,
            optimal: false,
            max_lines: 0,
        }
    }
}

/// One line placed in a block.
#[derive(Clone, Debug, PartialEq)]
pub struct PlacedLine {
    pub line: LineBox,
    /// Left edge offset from the block origin.
    pub x_offset: f32,
    /// Baseline y from the block top.
    pub baseline_y: f32,
    /// Extra width per inter-word gap (justified lines).
    pub gap_stretch: f32,
}

/// A laid-out text block.
#[derive(Clone, Debug, PartialEq)]
pub struct BlockLayout {
    pub lines: Vec<PlacedLine>,
    /// Widest line width.
    pub width: f32,
    /// Total height (lines × line height).
    pub height: f32,
    pub line_height: f32,
    /// True when `max_lines` or the layout char cap cut
    /// the block short.
    pub truncated: bool,
}

/// Lay out `text` as a block: wrap, align, place baselines
/// (first baseline at 0.8 × font size, the usual ascent
/// approximation). Deterministic given the metric.
pub fn layout_block(text: &str, spec: BlockSpec, advance: &dyn Fn(char) -> f32) -> BlockLayout {
    // Invalid spec refuses as an empty, truncated layout
    // instead of laying out at sanitised defaults (proof18).
    if !(1.0..=MAX_LAYOUT_SIZE).contains(&spec.max_width)
        || !(1.0..=1024.0).contains(&spec.font_size)
        || !(0.5..=4.0).contains(&spec.line_height_factor)
        || spec.max_lines > MAX_LAYOUT_LINES
    {
        return BlockLayout {
            lines: Vec::new(),
            width: 0.0,
            height: 0.0,
            line_height: 0.0,
            truncated: true,
        };
    }
    let max_width = spec.max_width;
    let font_size = spec.font_size;
    let factor = spec.line_height_factor;
    let line_height = font_size * factor;
    let opts = WrapOptions::new(max_width);
    // Fetch one line past the cap as a sentinel: the public
    // wrappers truncate at MAX_LAYOUT_LINES themselves, so
    // without it `truncated` could never fire at that cap.
    let wrapped = if spec.optimal {
        wrap_optimal_limit(text, opts, advance, MAX_LAYOUT_LINES + 1)
    } else {
        wrap_greedy_limit(text, opts, advance, MAX_LAYOUT_LINES + 1)
    };
    if wrapped.iter().any(|l| !l.width.is_finite()) {
        return BlockLayout {
            lines: Vec::new(),
            width: 0.0,
            height: 0.0,
            line_height: 0.0,
            truncated: true,
        };
    }
    let cap = if spec.max_lines == 0 {
        MAX_LAYOUT_LINES
    } else {
        spec.max_lines.min(MAX_LAYOUT_LINES)
    };
    // The char cap in prepare_words drops text before
    // wrapping; that drop must set truncated too, or a
    // 120k-char block reported complete (proof 11).
    let truncated =
        wrapped.len() > cap || text.chars().take(MAX_LAYOUT_CHARS + 1).count() > MAX_LAYOUT_CHARS;
    let mut lines = Vec::new();
    let mut width = 0f32;
    for (i, line) in wrapped.into_iter().take(cap).enumerate() {
        width = width.max(line.width);
        let (x_offset, gap_stretch) = match spec.align {
            TextAlign::Left => (0.0, 0.0),
            TextAlign::Center => ((max_width - line.width).max(0.0) / 2.0, 0.0),
            TextAlign::Right => ((max_width - line.width).max(0.0), 0.0),
            TextAlign::Justify => (0.0, justify_line(&line, max_width).1),
        };
        lines.push(PlacedLine {
            line,
            x_offset,
            baseline_y: font_size * 0.8 + i as f32 * line_height,
            gap_stretch,
        });
    }
    let height = lines.len() as f32 * line_height;
    BlockLayout {
        lines,
        width,
        height,
        line_height,
        truncated,
    }
}

/// Expand tabs to spaces at `tab_width` column stops
/// (character columns, the monospace convention). Tab width
/// clamps to `1..=32`. Newlines reset the column.
pub fn expand_tabs(text: &str, tab_width: usize) -> String {
    if !(1..=32).contains(&tab_width)
        || text.chars().take(MAX_LAYOUT_CHARS + 1).count() > MAX_LAYOUT_CHARS
    {
        return String::new();
    }
    let mut out = String::new();
    let mut column = 0usize;
    for ch in text.chars() {
        match ch {
            '\t' => {
                let spaces = tab_width - (column % tab_width);
                for _ in 0..spaces {
                    out.push(' ');
                }
                column += spaces;
            }
            '\n' => {
                out.push('\n');
                column = 0;
            }
            _ => {
                out.push(ch);
                column += 1;
            }
        }
    }
    out
}

/// Truncate `text` to fit `max_width`, appending `ellipsis`
/// (counted in the width) when anything was cut. Returns
/// the original text unchanged when it already fits.
pub fn truncate_to_width(
    text: &str,
    max_width: f32,
    ellipsis: &str,
    advance: &dyn Fn(char) -> f32,
) -> String {
    if !(0.0..=MAX_LAYOUT_SIZE).contains(&max_width) || ellipsis.chars().count() > 16 {
        return String::new();
    }
    // Text past the char cap was dropped before the fits
    // check, so the truncation was invisible and carried
    // no ellipsis (proof18).
    let over_cap = text.chars().take(MAX_LAYOUT_CHARS + 1).count() > MAX_LAYOUT_CHARS;
    let capped: String = text.chars().take(MAX_LAYOUT_CHARS).collect();
    if !over_cap && measure_text(&capped, advance, 0.0) <= max_width {
        return capped;
    }
    let ellipsis: String = ellipsis.to_string();
    let ellipsis_width = measure_text(&ellipsis, advance, 0.0);
    if ellipsis_width > max_width {
        return String::new();
    }
    let mut out = String::new();
    let mut width = 0f32;
    for ch in capped.chars() {
        let w = advance_of(advance, ch);
        if width + w + ellipsis_width > max_width {
            break;
        }
        out.push(ch);
        width += w;
    }
    // Prefer not to leave a trailing space before the ellipsis.
    while out.ends_with(' ') {
        out.pop();
    }
    out.push_str(&ellipsis);
    out
}

/// Suggested hyphenation break positions (char indices into
/// `word` where a hyphen may be inserted) by a vowel-group
/// heuristic: break before a consonant that follows a vowel
/// group, keeping at least 2 chars on each side. This is a
/// planning hint, not a dictionary — honestly labelled;
/// real hyphenation needs language patterns. Non-alphabetic
/// words yield no points.
pub fn hyphenation_points(word: &str) -> Vec<usize> {
    if word.chars().take(65).count() > 64 {
        return Vec::new();
    }
    let chars: Vec<char> = word.chars().collect();
    if chars.len() < 5 || !chars.iter().all(|c| c.is_alphabetic()) {
        return Vec::new();
    }
    let is_vowel = |c: char| "aeiouyAEIOUY".contains(c);
    let mut points = Vec::new();
    for i in 2..chars.len().saturating_sub(2) {
        // Pattern: vowel, consonant | consonant+vowel or
        // vowel | consonant+vowel with a double consonant.
        let prev_vowel = is_vowel(chars[i - 1]);
        let here_cons = !is_vowel(chars[i]);
        let next_vowel = chars.get(i + 1).is_some_and(|&c| is_vowel(c));
        let double_cons = here_cons
            && chars.get(i + 1).is_some_and(|&c| !is_vowel(c))
            && chars.get(i + 2).is_some_and(|&c| is_vowel(c));
        if (prev_vowel && here_cons && next_vowel) || double_cons {
            if points.last().is_none_or(|&p: &usize| i - p >= 2) {
                points.push(i);
            }
        }
    }
    points
}

/// Map a point `(x, y)` in block coordinates (origin at the
/// block's top-left, as in [`layout_block`]) back to a
/// character index in the source text: pick the line by y,
/// then walk glyphs by advance (including justification
/// stretch) to the nearest caret position. Clicks past the
/// line end land at the line's end; an empty layout gives 0.
pub fn hit_test(layout: &BlockLayout, x: f32, y: f32, advance: &dyn Fn(char) -> f32) -> usize {
    // Forged layouts refuse (0, like an empty layout):
    // offsets/heights/widths must be producer-shaped and
    // text/line counts within the layout caps, instead of
    // mapping a click through invented geometry.
    let honest = !layout.lines.is_empty()
        && layout.lines.len() <= MAX_LAYOUT_LINES
        && layout.line_height.is_finite()
        && layout.line_height > 0.0
        && layout.line_height <= 4096.0
        && layout.width.is_finite()
        && layout.width >= 0.0
        && layout.height.is_finite()
        && layout.height >= 0.0
        && layout.lines.iter().all(|placed| {
            placed.x_offset.is_finite()
                && placed.x_offset >= 0.0
                && placed.baseline_y.is_finite()
                && placed.baseline_y >= 0.0
                && placed.gap_stretch.is_finite()
                && placed.gap_stretch >= 0.0
                && placed.line.width.is_finite()
                && placed.line.width >= 0.0
                && placed.line.start_char <= MAX_LAYOUT_CHARS
                && placed.line.text.chars().take(MAX_LAYOUT_CHARS + 1).count() <= MAX_LAYOUT_CHARS
        });
    if !honest || !x.is_finite() || !y.is_finite() {
        return 0;
    }
    let line_index = if y < 0.0 {
        0
    } else {
        ((y / layout.line_height).floor() as usize).min(layout.lines.len() - 1)
    };
    let placed = &layout.lines[line_index];
    let mut cursor = placed.x_offset;
    let mut index = placed.line.start_char;
    for ch in placed.line.text.chars() {
        let mut w = advance_of(advance, ch);
        if !w.is_finite() {
            return 0;
        }
        if ch == ' ' {
            w += placed.gap_stretch;
        }
        if x < cursor + w / 2.0 {
            return index;
        }
        cursor += w;
        index = index.saturating_add(1);
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mono() -> impl Fn(char) -> f32 {
        monospace_advance(10.0) // 6px per char
    }

    #[test]
    fn measure_and_truncate() {
        let adv = mono();
        assert_eq!(measure_text("hello", &adv, 0.0), 30.0);
        assert_eq!(measure_text("hello", &adv, 1.0), 34.0);
        assert_eq!(measure_text("a\nb", &adv, 0.0), 12.0);
        assert_eq!(
            truncate_to_width("hello world", 66.0, "…", &adv),
            "hello world"
        );
        let cut = truncate_to_width("hello world", 42.0, "…", &adv);
        assert!(cut.ends_with('…'));
        assert!(measure_text(&cut, &adv, 0.0) <= 42.0);
        assert_eq!(truncate_to_width("hello", 3.0, "…", &adv), "");
        // Hostile metric: NaN advances measure infinite
        // (proof19), never zero-width.
        let nan = |_| f32::NAN;
        assert_eq!(measure_text("abc", &nan, 0.0), f32::INFINITY);
    }

    #[test]
    fn greedy_wrap_respects_measure_and_paragraphs() {
        let adv = mono();
        let lines = wrap_greedy(
            "the quick brown fox jumps\nover the lazy dog",
            WrapOptions::new(66.0), // 11 chars
            &adv,
        );
        assert!(lines.len() >= 4);
        for line in &lines {
            assert!(line.width <= 66.0, "{line:?}");
        }
        assert!(lines.iter().any(|l| l.paragraph_end));
        // Empty text is one blank paragraph line.
        let empty = wrap_greedy("", WrapOptions::new(66.0), &adv);
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].text, "");
    }

    #[test]
    fn long_words_split_or_overflow_by_option() {
        let adv = mono();
        let mut opts = WrapOptions::new(30.0); // 5 chars
        let lines = wrap_greedy("abcdefghij kl", opts, &adv);
        assert!(lines.iter().all(|l| l.width <= 30.0));
        assert!(lines.len() >= 3);
        opts.break_long_words = false;
        let over = wrap_greedy("abcdefghij kl", opts, &adv);
        assert!(over.iter().any(|l| l.width > 30.0));
    }

    #[test]
    fn optimal_wrap_not_more_ragged_than_greedy() {
        let adv = mono();
        let text = "aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj kkkk";
        let opts = WrapOptions::new(90.0);
        let greedy = wrap_greedy(text, opts, &adv);
        let optimal = wrap_optimal(text, opts, &adv);
        assert!(raggedness(&optimal, 90.0) <= raggedness(&greedy, 90.0) + 0.001);
        for line in &optimal {
            assert!(line.width <= 90.0);
        }
        // Same words, same order.
        let joined = |ls: &[LineBox]| {
            ls.iter()
                .map(|l| l.text.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(joined(&greedy), joined(&optimal));
    }

    #[test]
    fn block_layout_alignment_and_justify() {
        let adv = mono();
        let mut spec = BlockSpec::new(120.0, 10.0);
        spec.align = TextAlign::Center;
        let layout = layout_block("hi there you", spec, &adv);
        assert_eq!(layout.lines.len(), 1);
        assert!(layout.lines[0].x_offset > 0.0);
        assert!((layout.height - 12.5).abs() < 0.01);
        spec.align = TextAlign::Justify;
        let justified = layout_block("one two three four five six seven", spec, &adv);
        assert!(justified.lines.len() >= 2);
        assert!(justified.lines[0].gap_stretch > 0.0);
        // Last line never stretches.
        let last = &justified.lines[justified.lines.len() - 1];
        assert_eq!(last.gap_stretch, 0.0);
        // Max lines truncates honestly.
        spec.max_lines = 1;
        let cut = layout_block("one two three four five six seven", spec, &adv);
        assert_eq!(cut.lines.len(), 1);
        assert!(cut.truncated);
        assert_eq!(TextAlign::from_name("centre"), Some(TextAlign::Center));
    }

    #[test]
    fn tabs_hyphenation_hit_test() {
        assert_eq!(expand_tabs("a\tb", 4), "a   b");
        assert_eq!(expand_tabs("abcd\tb", 4), "abcd    b");
        assert_eq!(expand_tabs("a\tb\nc\td", 4), "a   b\nc   d");
        let points = hyphenation_points("computer");
        assert!(!points.is_empty());
        assert!(points.iter().all(|&p| p >= 2 && p <= 6));
        assert!(hyphenation_points("cat").is_empty());
        assert!(hyphenation_points("hello-world").is_empty());
        let adv = mono();
        let layout = layout_block("hello world", BlockSpec::new(200.0, 10.0), &adv);
        assert_eq!(hit_test(&layout, 1.0, 1.0, &adv), 0);
        assert_eq!(hit_test(&layout, 33.0, 1.0, &adv), 6);
        assert_eq!(hit_test(&layout, 10_000.0, 1.0, &adv), 11);
        assert_eq!(hit_test(&layout, f32::NAN, 0.0, &adv), 0);
    }

    #[test]
    fn proportional_metric_and_spacing() {
        // 'i' narrow, 'm' wide.
        let adv = |c: char| match c {
            'i' | 'l' => 2.0,
            'm' | 'w' => 12.0,
            ' ' => 4.0,
            _ => 7.0,
        };
        assert!(measure_text("ill", &adv, 0.0) < measure_text("mmm", &adv, 0.0));
        let mut opts = WrapOptions::new(60.0);
        opts.word_spacing = 6.0;
        let spaced = wrap_greedy("aa bb cc dd", opts, &adv);
        opts.word_spacing = 0.0;
        let tight = wrap_greedy("aa bb cc dd", opts, &adv);
        assert!(spaced.len() >= tight.len());
    }
}
