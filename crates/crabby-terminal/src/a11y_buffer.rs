//! Screen-reader review buffer model (Leap-11).
//!
//! `announce.rs` (Leap-6) queues *events* for a live region.
//! What it does not model is the other half of terminal
//! accessibility: a **review cursor** a screen-reader user moves
//! through the scrollback/screen by line, word and character,
//! independent of the program's cursor — the model NVDA/JAWS
//! "review mode", VoiceOver's text navigation and Orca's flat
//! review all implement, and that a terminal must expose if its
//! scrollback is to be readable at all rather than only
//! announced as it flies past.
//!
//! [`ReviewBuffer`] is that pure model over a snapshot of lines
//! (oldest scrollback first, live screen last — the addressing
//! `search.rs`/`bookmarks.rs` already use):
//!
//! - Movement by character / word / line / paragraph-ish block /
//!   page, plus start/end of line and buffer, all clamped and
//!   reporting whether movement actually happened (so the UI
//!   can play the boundary earcon instead of re-reading).
//! - **Utterance shaping**: what to speak for the unit under the
//!   cursor at a verbosity level — characters spell punctuation
//!   names at high verbosity, words/lines speak as-is with
//!   controls/bidi stripped, blank lines say "blank" instead of
//!   silence (silence is indistinguishable from a hang).
//! - **Follow mode**: when new output arrives the review cursor
//!   either stays pinned to its absolute line (reading history
//!   while a build runs) or follows the tail; eviction of the
//!   line under the cursor moves it to the oldest live line and
//!   flags the jump so it can be announced.
//! - **Braille-window planning**: the slice of the current line
//!   a refreshable braille display of N cells should show, with
//!   the cursor cell position inside it — panning, not
//!   truncating, so the cursor is always on the display.
//! - **Spelling / phonetic** readout for the word under the
//!   cursor (NATO), for reading hashes, paths and flags aloud.
//!
//! Hostile-input discipline: snapshots are capped in lines and
//! characters, every stored line is sanitised (controls, bidi
//! overrides and zero-width format characters stripped) at
//! ingestion so no utterance can smuggle an escape or a
//! direction override into a speech/braille pipeline, and all
//! movement arithmetic is saturating. The buffer holds text the
//! user already sees; summaries are counts only.

/// Max lines in a review snapshot.
pub const MAX_REVIEW_LINES: usize = 100_000;
/// Max characters kept per line.
pub const MAX_REVIEW_LINE_CHARS: usize = 4_096;
/// Max characters in one utterance (speech synthesisers choke
/// on, and users cannot interrupt, megabyte utterances).
pub const MAX_UTTERANCE_CHARS: usize = 1_024;
/// Max characters retained across a whole snapshot (proof
/// 18: the line-count and per-line caps multiplied to
/// ~400M retained chars).
pub const MAX_REVIEW_TOTAL_CHARS: usize = 4 * 1024 * 1024;
/// Max characters examined from one input line while
/// sanitising / scanning for words (proof 18: an
/// all-stripped or all-space hostile line was scanned
/// whole, and sanitize recounted its output per char).
pub const MAX_EXAMINED_LINE_CHARS: usize = 16_384;
/// Lines per "page" movement when the caller does not say.
pub const DEFAULT_PAGE_LINES: usize = 24;

/// How much detail utterances carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verbosity {
    /// Just the text; punctuation unspoken by us (the synth
    /// decides), blank lines still announced.
    Low,
    /// Punctuation named when reading by character; line
    /// position announced on line moves.
    Medium,
    /// As Medium, plus character class ("capital A", "digit 3")
    /// and word spelling available inline.
    High,
}

/// Unit of movement / reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Character,
    Word,
    Line,
    /// Run of non-blank lines (a command block / paragraph).
    Block,
    Page,
}

/// Cursor position: absolute line id + character column.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReviewPos {
    pub line: u64,
    pub col: usize,
}

/// Result of a movement: where we landed, whether we moved,
/// and the utterance to speak.
#[derive(Clone, PartialEq, Eq)]
pub struct MoveOutcome {
    pub pos: ReviewPos,
    pub moved: bool,
    pub utterance: String,
}

// Debug carries position/lengths only: the utterance is
// screen content (proof 18).
impl std::fmt::Debug for MoveOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MoveOutcome")
            .field("pos", &self.pos)
            .field("moved", &self.moved)
            .field("utterance_len", &self.utterance.len())
            .finish()
    }
}

/// Strip controls, bidi overrides/isolates and zero-width
/// format characters; expand tabs to a single space (column
/// truth lives in the grid, speech needs words). Capped.
pub fn sanitize_line(line: &str) -> String {
    let mut out = String::new();
    let mut out_chars = 0usize;
    for c in line.chars().take(MAX_EXAMINED_LINE_CHARS) {
        if out_chars >= MAX_REVIEW_LINE_CHARS {
            break;
        }
        match c {
            '\t' => {
                out.push(' ');
                out_chars += 1;
            }
            // Shared spoof-format set (proof round 3): the
            // narrow copy kept U+061C, U+206A-206F, tag
            // characters etc., and stripped ZWJ/ZWNJ.
            c if c.is_control() || crate::proof3::is_spoof_format(c) => {}
            c => {
                out.push(c);
                out_chars += 1;
            }
        }
    }
    out
}

/// Spoken name for a punctuation/symbol character, if we have
/// one. Letters/digits return None (the synth knows them).
pub fn punctuation_name(c: char) -> Option<&'static str> {
    Some(match c {
        ' ' => "space",
        '.' => "dot",
        ',' => "comma",
        ':' => "colon",
        ';' => "semicolon",
        '-' => "dash",
        '_' => "underscore",
        '/' => "slash",
        '\\' => "backslash",
        '|' => "pipe",
        '(' => "left paren",
        ')' => "right paren",
        '[' => "left bracket",
        ']' => "right bracket",
        '{' => "left brace",
        '}' => "right brace",
        '<' => "less than",
        '>' => "greater than",
        '=' => "equals",
        '+' => "plus",
        '*' => "star",
        '#' => "hash",
        '@' => "at",
        '!' => "bang",
        '?' => "question",
        '\'' => "apostrophe",
        '"' => "quote",
        '`' => "backtick",
        '~' => "tilde",
        '$' => "dollar",
        '%' => "percent",
        '^' => "caret",
        '&' => "ampersand",
        _ => return None,
    })
}

/// NATO phonetic for a letter/digit.
pub fn phonetic(c: char) -> Option<&'static str> {
    Some(match c.to_ascii_lowercase() {
        'a' => "alfa",
        'b' => "bravo",
        'c' => "charlie",
        'd' => "delta",
        'e' => "echo",
        'f' => "foxtrot",
        'g' => "golf",
        'h' => "hotel",
        'i' => "india",
        'j' => "juliett",
        'k' => "kilo",
        'l' => "lima",
        'm' => "mike",
        'n' => "november",
        'o' => "oscar",
        'p' => "papa",
        'q' => "quebec",
        'r' => "romeo",
        's' => "sierra",
        't' => "tango",
        'u' => "uniform",
        'v' => "victor",
        'w' => "whiskey",
        'x' => "xray",
        'y' => "yankee",
        'z' => "zulu",
        '0' => "zero",
        '1' => "one",
        '2' => "two",
        '3' => "three",
        '4' => "four",
        '5' => "five",
        '6' => "six",
        '7' => "seven",
        '8' => "eight",
        '9' => "nine",
        _ => return None,
    })
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Word spans (char columns, end-exclusive) in a line.
pub fn word_spans(line: &str) -> Vec<(usize, usize)> {
    // Bounded scan (proof 13): spans past the cap are not
    // collected from a hostile megabyte line.
    const MAX_WORD_SPANS: usize = 8192;
    let mut spans = Vec::new();
    let mut start: Option<usize> = None;
    let mut examined = 0usize;
    for (i, c) in line.chars().take(MAX_EXAMINED_LINE_CHARS).enumerate() {
        examined = i + 1;
        if is_word_char(c) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            spans.push((s, i));
            if spans.len() >= MAX_WORD_SPANS {
                return spans;
            }
        }
    }
    if let Some(s) = start {
        spans.push((s, examined));
    }
    spans
}

/// The review buffer over a line snapshot.
#[derive(Clone)]
pub struct ReviewBuffer {
    lines: Vec<String>,
    /// Absolute id of `lines[0]`.
    first_id: u64,
    pos: ReviewPos,
    verbosity: Verbosity,
    follow_tail: bool,
    page_lines: usize,
    /// Set when eviction forced the cursor to jump; the caller
    /// announces and clears via [`Self::take_eviction_notice`].
    eviction_notice: bool,
    dropped_lines: usize,
}

// Debug carries counts/position only: stored lines are
// screen content (proof 18).
impl std::fmt::Debug for ReviewBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReviewBuffer")
            .field("lines", &self.lines.len())
            .field("first_id", &self.first_id)
            .field("pos", &self.pos)
            .field("follow_tail", &self.follow_tail)
            .field("dropped_lines", &self.dropped_lines)
            .finish_non_exhaustive()
    }
}

impl Default for ReviewBuffer {
    fn default() -> Self {
        ReviewBuffer::new(Vec::new(), 0)
    }
}

impl ReviewBuffer {
    pub fn new(lines: Vec<String>, first_id: u64) -> ReviewBuffer {
        let mut buf = ReviewBuffer {
            lines: Vec::new(),
            first_id,
            pos: ReviewPos {
                line: first_id,
                col: 0,
            },
            verbosity: Verbosity::Medium,
            follow_tail: true,
            page_lines: DEFAULT_PAGE_LINES,
            eviction_notice: false,
            dropped_lines: 0,
        };
        buf.replace_snapshot(lines, first_id);
        buf
    }

    /// Replace the snapshot (new output / scrollback change),
    /// preserving the cursor by absolute id when possible.
    pub fn replace_snapshot(&mut self, lines: Vec<String>, first_id: u64) {
        let total = lines.len();
        // Lines past the u64 id space have no addressable
        // id: they were counted but unreachable when
        // first_id sat near u64::MAX (proof 18). Those drop
        // from the end; the caps below drop from the head.
        let id_capacity = usize::try_from(u64::MAX - first_id)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let mut lines = lines;
        lines.truncate(id_capacity);
        let addressable = lines.len();
        // Keep the tail, not the head: follow-tail must
        // land on the newest line, and first_id shifts by
        // the dropped head count (proof 13). Collect from
        // the tail so the aggregate retained-char cap
        // (proof 18) stops before sanitising shed lines.
        let mut kept_rev: Vec<String> = Vec::new();
        let mut kept_chars = 0usize;
        for line in lines.into_iter().rev() {
            if kept_rev.len() >= MAX_REVIEW_LINES {
                break;
            }
            let sanitized = sanitize_line(&line);
            let chars = sanitized.chars().count();
            if !kept_rev.is_empty() && kept_chars.saturating_add(chars) > MAX_REVIEW_TOTAL_CHARS {
                break;
            }
            kept_chars = kept_chars.saturating_add(chars);
            kept_rev.push(sanitized);
        }
        kept_rev.reverse();
        let kept = kept_rev;
        self.dropped_lines = total - kept.len();
        let head_dropped = addressable - kept.len();
        self.lines = kept;
        let first_id = first_id.saturating_add(head_dropped as u64);
        self.first_id = first_id;
        if self.lines.is_empty() {
            self.pos = ReviewPos {
                line: first_id,
                col: 0,
            };
            return;
        }
        let last_id = first_id.saturating_add(self.lines.len() as u64 - 1);
        if self.follow_tail {
            self.pos = ReviewPos {
                line: last_id,
                col: 0,
            };
        } else if self.pos.line < first_id {
            // The line being read was evicted.
            self.pos = ReviewPos {
                line: first_id,
                col: 0,
            };
            self.eviction_notice = true;
        } else if self.pos.line > last_id {
            self.pos.line = last_id;
            self.pos.col = 0;
        }
        self.clamp_col();
    }

    pub fn set_verbosity(&mut self, v: Verbosity) {
        self.verbosity = v;
    }
    pub fn verbosity(&self) -> Verbosity {
        self.verbosity
    }
    pub fn set_follow_tail(&mut self, follow: bool) {
        self.follow_tail = follow;
    }
    pub fn follow_tail(&self) -> bool {
        self.follow_tail
    }
    /// Set the page size; out-of-domain values are refused
    /// and the previous setting kept, instead of silently
    /// clamping with no way to observe the effective value
    /// (proof 19). Returns whether it was accepted.
    pub fn set_page_lines(&mut self, n: usize) -> bool {
        if !(1..=10_000).contains(&n) {
            return false;
        }
        self.page_lines = n;
        true
    }
    pub fn page_lines(&self) -> usize {
        self.page_lines
    }
    pub fn pos(&self) -> ReviewPos {
        self.pos
    }
    pub fn line_count(&self) -> usize {
        self.lines.len()
    }
    pub fn first_id(&self) -> u64 {
        self.first_id
    }
    pub fn dropped_lines(&self) -> usize {
        self.dropped_lines
    }
    pub fn take_eviction_notice(&mut self) -> bool {
        std::mem::take(&mut self.eviction_notice)
    }

    fn index_of(&self, id: u64) -> Option<usize> {
        let idx = id.checked_sub(self.first_id)?;
        usize::try_from(idx).ok().filter(|&i| i < self.lines.len())
    }

    pub fn current_line(&self) -> Option<&str> {
        self.index_of(self.pos.line).map(|i| self.lines[i].as_str())
    }

    fn clamp_col(&mut self) {
        let len = self.current_line().map(|l| l.chars().count()).unwrap_or(0);
        if self.pos.col > len {
            self.pos.col = len;
        }
    }

    fn char_at(&self, col: usize) -> Option<char> {
        self.current_line()?.chars().nth(col)
    }

    /// Utterance for one character at the current verbosity.
    pub fn speak_char(&self, c: char) -> String {
        // Controls/spoof-format never reach speech raw
        // (proof23, same rule as speak_line proof18).
        if c.is_control() || crate::proof2::is_hidden_format(c) {
            return match c {
                '\x1b' => "escape".to_string(),
                '\t' => "tab".to_string(),
                '\r' => "carriage return".to_string(),
                '\n' => "newline".to_string(),
                _ => "control character".to_string(),
            };
        }
        match self.verbosity {
            Verbosity::Low => {
                if c == ' ' {
                    "space".to_string()
                } else {
                    c.to_string()
                }
            }
            Verbosity::Medium => punctuation_name(c)
                .map(|n| n.to_string())
                .unwrap_or_else(|| c.to_string()),
            Verbosity::High => {
                if let Some(name) = punctuation_name(c) {
                    name.to_string()
                } else if c.is_uppercase() {
                    format!("capital {c}")
                } else if c.is_ascii_digit() {
                    format!("digit {c}")
                } else {
                    c.to_string()
                }
            }
        }
    }

    /// Utterance for a whole line: trimmed, "blank" when empty,
    /// capped with an honest truncation marker.
    pub fn speak_line(&self, line: &str) -> String {
        // Pub entry point over arbitrary program text: it
        // returned ESC/bidi overrides verbatim and counted
        // the whole unbounded input (proof 18). Strip
        // sequences from a bounded prefix, then sanitise
        // like ingestion does.
        let mut end = line.len().min(8192);
        while end > 0 && !line.is_char_boundary(end) {
            end -= 1;
        }
        let stripped = crate::vt::strip_sequences(line[..end].as_bytes());
        let sanitized = sanitize_line(&stripped);
        let trimmed = sanitized.trim();
        if trimmed.is_empty() {
            return "blank".to_string();
        }
        let mut out: String = trimmed.chars().take(MAX_UTTERANCE_CHARS).collect();
        if trimmed.chars().take(MAX_UTTERANCE_CHARS + 1).count() > MAX_UTTERANCE_CHARS {
            out.push_str(" … truncated");
        }
        out
    }

    /// Utterance for the unit under the cursor, no movement.
    pub fn read_unit(&self, unit: Unit) -> String {
        let Some(line) = self.current_line() else {
            return "empty buffer".to_string();
        };
        match unit {
            Unit::Character => match self.char_at(self.pos.col) {
                Some(c) => self.speak_char(c),
                None => "end of line".to_string(),
            },
            Unit::Word => match self.word_at_cursor() {
                Some((s, e)) => {
                    // A 4096-char word was spoken whole, past
                    // the utterance cap with no marker
                    // (proof 18).
                    let truncated = e - s > MAX_UTTERANCE_CHARS;
                    let take = (e - s).min(MAX_UTTERANCE_CHARS);
                    let word: String = line.chars().skip(s).take(take).collect();
                    let mut out = if self.verbosity == Verbosity::High
                        && word.chars().any(|c| c.is_uppercase())
                    {
                        format!("{word}, capitalised")
                    } else {
                        word
                    };
                    if truncated {
                        out.push_str(" … truncated");
                    }
                    out
                }
                None => match self.char_at(self.pos.col) {
                    Some(c) => self.speak_char(c),
                    None => "end of line".to_string(),
                },
            },
            Unit::Line | Unit::Block | Unit::Page => {
                let base = self.speak_line(line);
                if self.verbosity == Verbosity::Low {
                    base
                } else {
                    let idx = self.index_of(self.pos.line).unwrap_or(0);
                    format!("{base} (line {} of {})", idx + 1, self.lines.len())
                }
            }
        }
    }

    pub fn word_at_cursor(&self) -> Option<(usize, usize)> {
        let line = self.current_line()?;
        word_spans(line)
            .into_iter()
            .find(|&(s, e)| self.pos.col >= s && self.pos.col < e)
    }

    /// Spell the word under the cursor phonetically, capped.
    pub fn spell_word(&self) -> String {
        let Some(line) = self.current_line() else {
            return "empty buffer".to_string();
        };
        let Some((s, e)) = self.word_at_cursor() else {
            return "no word".to_string();
        };
        let mut parts: Vec<String> = Vec::new();
        for c in line.chars().skip(s).take(e - s).take(64) {
            // (cap signalled below; proof 18)
            let name = phonetic(c)
                .map(|p| p.to_string())
                .or_else(|| punctuation_name(c).map(|p| p.to_string()))
                .unwrap_or_else(|| c.to_string());
            if c.is_uppercase() {
                parts.push(format!("capital {name}"));
            } else if c.is_ascii_digit() {
                parts.push(format!("digit {name}"));
            } else {
                parts.push(name);
            }
        }
        if e - s > 64 {
            parts.push("truncated".to_string());
        }
        parts.join(", ")
    }

    fn outcome(&self, before: ReviewPos, unit: Unit) -> MoveOutcome {
        MoveOutcome {
            pos: self.pos,
            moved: self.pos != before,
            utterance: self.read_unit(unit),
        }
    }

    /// Move by `delta` units (sign = direction). Character/word
    /// movement wraps across lines; line/block/page clamp.
    pub fn move_by(&mut self, unit: Unit, delta: i64) -> MoveOutcome {
        let before = self.pos;
        if self.lines.is_empty() || delta == 0 {
            return self.outcome(before, unit);
        }
        // Any explicit review movement pins the cursor: the
        // user is reading, new output must not yank them away.
        self.follow_tail = false;
        let steps = delta.unsigned_abs().min(100_000) as usize;
        let forward = delta > 0;
        for _ in 0..steps {
            let progressed = match unit {
                Unit::Character => self.step_char(forward),
                Unit::Word => self.step_word(forward),
                Unit::Line => self.step_line(forward, 1),
                Unit::Page => self.step_line(forward, self.page_lines),
                Unit::Block => self.step_block(forward),
            };
            if !progressed {
                break;
            }
        }
        self.clamp_col();
        self.outcome(before, unit)
    }

    fn step_char(&mut self, forward: bool) -> bool {
        let len = self.current_line().map(|l| l.chars().count()).unwrap_or(0);
        if forward {
            if self.pos.col < len {
                self.pos.col += 1;
                true
            } else if self.step_line(true, 1) {
                self.pos.col = 0;
                true
            } else {
                false
            }
        } else if self.pos.col > 0 {
            self.pos.col -= 1;
            true
        } else if self.step_line(false, 1) {
            self.pos.col = self.current_line().map(|l| l.chars().count()).unwrap_or(0);
            true
        } else {
            false
        }
    }

    fn step_word(&mut self, forward: bool) -> bool {
        // Scan line by line for the next word start (forward)
        // or previous word start (backward).
        loop {
            let Some(spans) = self.current_line().map(word_spans) else {
                return false;
            };
            if forward {
                if let Some(&(s, _)) = spans.iter().find(|&&(s, _)| s > self.pos.col) {
                    self.pos.col = s;
                    return true;
                }
                if !self.step_line(true, 1) {
                    return false;
                }
                self.pos.col = 0;
                // Re-check this line from col 0: a word starting
                // at 0 is > -1 but not > 0, handle explicitly.
                if let Some(&(s, _)) = self
                    .current_line()
                    .map(word_spans)
                    .as_deref()
                    .and_then(|s| s.first())
                {
                    self.pos.col = s;
                    return true;
                }
            } else {
                if let Some(&(s, _)) = spans.iter().rev().find(|&&(s, _)| s < self.pos.col) {
                    self.pos.col = s;
                    return true;
                }
                if !self.step_line(false, 1) {
                    return false;
                }
                self.pos.col = self.current_line().map(|l| l.chars().count()).unwrap_or(0);
                if let Some(&(s, _)) = self
                    .current_line()
                    .map(word_spans)
                    .as_deref()
                    .and_then(|s| s.last())
                {
                    self.pos.col = s;
                    return true;
                }
            }
        }
    }

    fn step_line(&mut self, forward: bool, n: usize) -> bool {
        let Some(idx) = self.index_of(self.pos.line) else {
            return false;
        };
        let new_idx = if forward {
            idx.saturating_add(n).min(self.lines.len() - 1)
        } else {
            idx.saturating_sub(n)
        };
        if new_idx == idx {
            return false;
        }
        self.pos.line = self.first_id.saturating_add(new_idx as u64);
        self.clamp_col();
        true
    }

    fn step_block(&mut self, forward: bool) -> bool {
        // Paragraph movement: skip the rest of the current
        // non-blank run and any blanks, land on the first line
        // of the next/previous run.
        let Some(mut idx) = self.index_of(self.pos.line) else {
            return false;
        };
        let blank = |i: usize, lines: &[String]| lines[i].trim().is_empty();
        if forward {
            while idx < self.lines.len() && !blank(idx, &self.lines) {
                idx += 1;
            }
            while idx < self.lines.len() && blank(idx, &self.lines) {
                idx += 1;
            }
            if idx >= self.lines.len() {
                return false;
            }
        } else {
            if idx == 0 {
                return false;
            }
            idx -= 1;
            while idx > 0 && blank(idx, &self.lines) {
                idx -= 1;
            }
            if blank(idx, &self.lines) {
                return false;
            }
            while idx > 0 && !blank(idx - 1, &self.lines) {
                idx -= 1;
            }
        }
        self.pos.line = self.first_id.saturating_add(idx as u64);
        self.pos.col = 0;
        true
    }

    pub fn move_to_line_start(&mut self) -> MoveOutcome {
        let before = self.pos;
        self.follow_tail = false;
        self.pos.col = 0;
        self.outcome(before, Unit::Line)
    }

    pub fn move_to_line_end(&mut self) -> MoveOutcome {
        let before = self.pos;
        self.follow_tail = false;
        self.pos.col = self.current_line().map(|l| l.chars().count()).unwrap_or(0);
        self.outcome(before, Unit::Character)
    }

    pub fn move_to_buffer_start(&mut self) -> MoveOutcome {
        let before = self.pos;
        self.follow_tail = false;
        if !self.lines.is_empty() {
            self.pos = ReviewPos {
                line: self.first_id,
                col: 0,
            };
        }
        self.outcome(before, Unit::Line)
    }

    pub fn move_to_buffer_end(&mut self) -> MoveOutcome {
        let before = self.pos;
        if !self.lines.is_empty() {
            let last = self.first_id.saturating_add(self.lines.len() as u64 - 1);
            self.pos = ReviewPos { line: last, col: 0 };
        }
        self.follow_tail = true;
        self.outcome(before, Unit::Line)
    }

    /// Jump to an absolute line id (bookmark / search hit),
    /// clamped into the snapshot. Reports whether the target
    /// was actually present.
    pub fn jump_to(&mut self, line_id: u64) -> (MoveOutcome, bool) {
        let before = self.pos;
        self.follow_tail = false;
        let present = self.index_of(line_id).is_some();
        if !self.lines.is_empty() {
            let last = self.first_id.saturating_add(self.lines.len() as u64 - 1);
            self.pos = ReviewPos {
                line: line_id.clamp(self.first_id, last),
                col: 0,
            };
        }
        (self.outcome(before, Unit::Line), present)
    }

    /// Braille window: `(text, cursor_cell)` for a display of
    /// `cells` cells showing the current line, panned so the
    /// cursor is visible. One char = one cell here; wide-char
    /// cell mapping is the renderer's job and is not claimed.
    pub fn braille_window(&self, cells: usize) -> (String, usize) {
        // 0 cells is an empty window, not one char; a wide
        // display is honoured up to the line cap instead of
        // silently clamping to 256 (proof 19).
        if cells == 0 {
            return (String::new(), 0);
        }
        let cells = cells.min(MAX_EXAMINED_LINE_CHARS);
        let Some(line) = self.current_line() else {
            return (String::new(), 0);
        };
        let chars: Vec<char> = line.chars().collect();
        if chars.len() <= cells {
            return (line.to_string(), self.pos.col.min(cells - 1));
        }
        // Pan in half-display steps (standard braille panning)
        // so context does not jump one cell at a time.
        let step = (cells / 2).max(1);
        let mut start = (self.pos.col / step) * step;
        if start + cells > chars.len() {
            start = chars.len() - cells;
        }
        if self.pos.col < start {
            start = self.pos.col;
        }
        if self.pos.col >= start + cells {
            start = self.pos.col + 1 - cells;
        }
        // Cursor may sit one past the last char (end of line);
        // never pan past the final full window.
        start = start.min(chars.len() - cells);
        let text: String = chars[start..start + cells].iter().collect();
        // End-of-line cursor sits one past the last char; the
        // display cell clamps to the final cell.
        (text, (self.pos.col - start).min(cells - 1))
    }

    /// Where the cursor sits as a percentage through the
    /// buffer, for a "position" announcement. 0 when empty.
    pub fn position_percent(&self) -> u32 {
        if self.lines.len() <= 1 {
            return if self.lines.is_empty() { 0 } else { 100 };
        }
        let idx = self.index_of(self.pos.line).unwrap_or(0) as u64;
        ((idx * 100) / (self.lines.len() as u64 - 1)) as u32
    }
}

/// Content-free summary.
pub fn summary(buf: &ReviewBuffer) -> String {
    format!(
        "review buffer: {} line(s) from id {}, cursor line {} col {}, \
         {}% through, follow_tail={}, dropped={}",
        buf.line_count(),
        buf.first_id(),
        buf.pos().line,
        buf.pos().col,
        buf.position_percent(),
        buf.follow_tail(),
        buf.dropped_lines()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ReviewBuffer {
        let mut b = ReviewBuffer::new(
            vec![
                "cargo build".into(),
                "error[E0308]: mismatched types".into(),
                "".into(),
                "warning: unused variable `x`".into(),
                "Finished in 1.23s".into(),
            ],
            100,
        );
        b.set_follow_tail(false);
        b.jump_to(100);
        b
    }

    #[test]
    fn line_movement_and_utterances() {
        let mut b = sample();
        let out = b.move_by(Unit::Line, 1);
        assert!(out.moved);
        assert_eq!(out.pos.line, 101);
        assert!(out.utterance.contains("mismatched"));
        assert!(out.utterance.contains("line 2 of 5"));
        let out = b.move_by(Unit::Line, 1);
        assert_eq!(out.utterance, "blank (line 3 of 5)");
        // Clamp at the end, moved=false there.
        b.move_by(Unit::Line, 99);
        let out = b.move_by(Unit::Line, 1);
        assert!(!out.moved);
        assert_eq!(out.pos.line, 104);
    }

    #[test]
    fn char_and_word_movement_wrap() {
        let mut b = sample();
        let out = b.move_by(Unit::Word, 1);
        assert_eq!(out.utterance, "build");
        let out = b.move_by(Unit::Word, 1);
        assert_eq!(out.pos.line, 101);
        assert_eq!(out.utterance, "error");
        let out = b.move_by(Unit::Word, -1);
        assert_eq!(out.utterance, "build");
        // Character at punctuation, medium verbosity.
        b.jump_to(101);
        b.move_by(Unit::Character, 5);
        assert_eq!(b.read_unit(Unit::Character), "left bracket");
        b.set_verbosity(Verbosity::High);
        b.jump_to(101);
        assert_eq!(b.read_unit(Unit::Character), "e");
        b.move_by(Unit::Character, 6);
        assert_eq!(b.read_unit(Unit::Character), "capital E");
    }

    #[test]
    fn block_and_page_movement() {
        let mut b = sample();
        b.set_page_lines(2);
        let out = b.move_by(Unit::Page, 1);
        assert_eq!(out.pos.line, 102);
        b.jump_to(100);
        // Block: lines 100-101 are one run, 103-104 the next.
        let out = b.move_by(Unit::Block, 1);
        assert_eq!(out.pos.line, 103);
        let out = b.move_by(Unit::Block, -1);
        assert_eq!(out.pos.line, 100);
    }

    #[test]
    fn follow_tail_and_eviction() {
        let mut b = ReviewBuffer::new(vec!["a".into(), "b".into()], 0);
        assert_eq!(b.pos().line, 1); // follows tail by default
        b.replace_snapshot(vec!["a".into(), "b".into(), "c".into()], 0);
        assert_eq!(b.pos().line, 2);
        // Pin to line 0, then evict it.
        b.jump_to(0);
        assert!(!b.follow_tail());
        b.replace_snapshot(vec!["b".into(), "c".into()], 1);
        assert_eq!(b.pos().line, 1);
        assert!(b.take_eviction_notice());
        assert!(!b.take_eviction_notice());
    }

    #[test]
    fn braille_window_pans() {
        let mut b = ReviewBuffer::new(vec!["0123456789abcdefghijklmnopqrstuvwxyz".into()], 0);
        b.jump_to(0);
        let (text, cell) = b.braille_window(10);
        assert_eq!(text, "0123456789");
        assert_eq!(cell, 0);
        b.move_by(Unit::Character, 15);
        let (text, cell) = b.braille_window(10);
        assert_eq!(text.len(), 10);
        assert!(cell < 10);
        assert_eq!(text.chars().nth(cell), Some('f'));
        b.move_to_line_end();
        let (text, cell) = b.braille_window(10);
        assert!(text.ends_with('z'));
        assert!(cell < 10);
    }

    #[test]
    fn spelling_and_sanitising() {
        let mut b = ReviewBuffer::new(vec!["hash Ab3 \u{202e}evil\u{1b}[31m".into()], 0);
        b.jump_to(0);
        b.move_by(Unit::Word, 1);
        assert_eq!(b.spell_word(), "capital alfa, bravo, digit three");
        // Bidi/escape stripped at ingestion.
        assert!(!b.current_line().unwrap().contains('\u{202e}'));
        assert!(!b.current_line().unwrap().contains('\u{1b}'));
        assert_eq!(sanitize_line("a\tb\u{200b}c"), "a bc");
    }

    #[test]
    fn empty_and_hostile_buffers() {
        let mut b = ReviewBuffer::default();
        assert_eq!(b.read_unit(Unit::Line), "empty buffer");
        assert!(!b.move_by(Unit::Line, 1).moved);
        assert_eq!(b.braille_window(20), (String::new(), 0));
        let long = "x".repeat(MAX_REVIEW_LINE_CHARS + 500);
        let mut b = ReviewBuffer::new(vec![long], 0);
        assert_eq!(
            b.current_line().unwrap().chars().count(),
            MAX_REVIEW_LINE_CHARS
        );
        let out = b.move_by(Unit::Character, i64::MAX);
        assert_eq!(out.pos.col, MAX_REVIEW_LINE_CHARS);
        assert!(summary(&b).contains("review buffer"));
    }

    #[test]
    fn jump_and_position() {
        let mut b = sample();
        let (out, present) = b.jump_to(103);
        assert!(present);
        assert_eq!(out.pos.line, 103);
        assert_eq!(b.position_percent(), 75);
        let (_, present) = b.jump_to(9999);
        assert!(!present);
        assert_eq!(b.pos().line, 104);
        b.move_to_buffer_start();
        assert_eq!(b.position_percent(), 0);
        b.move_to_buffer_end();
        assert_eq!(b.position_percent(), 100);
        assert!(b.follow_tail());
    }
}
