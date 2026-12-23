//! Input-method (IME) composition planning (Leap-11).
//!
//! `compose.rs` models dead keys and X11 compose sequences —
//! one keystroke in, at most one character out. A real IME
//! (Japanese kana→kanji, Chinese pinyin, Korean hangul jamo
//! assembly, Indic transliteration) is a different beast: an
//! in-progress **preedit** string with clause segmentation, a
//! candidate list the user pages through, commits that may
//! replace only part of the preedit, and a surrounding-text
//! protocol so the IME can reconvert what is already typed.
//! A terminal that forwards raw keys and hopes the host toolkit
//! handles all this breaks exactly where embedded/remote
//! sessions need it most, and a terminal that renders preedit
//! naively leaks it into the shell (preedit is *not* input
//! until committed — sending it early runs half-typed commands).
//!
//! [`ImeSession`] is the pure planning layer:
//!
//! - Preedit state: text, cursor (char column), clause
//!   segments with the focused clause, and validation of every
//!   update an IME sends (bounds, segment tiling, cursor inside
//!   the text) — hostile or buggy IMEs get a refusal, not a
//!   panic or a corrupted grid.
//! - Candidate list: paging geometry (page size, selected
//!   index, wrap/clamp policy), label generation (1-9, 0 or
//!   a-z styles), and the commit/cancel decision for a key.
//! - Commit planning: full commit, partial (clause) commit
//!   leaving the remainder as preedit, and cancel — each as an
//!   inspectable [`CommitPlan`] stating exactly what text would
//!   be sent to the PTY. Nothing here sends anything.
//! - Surrounding-text answers: given the shell's current input
//!   line and cursor, the bounded window an IME may see, with
//!   password-prompt suppression (surrounding text must never
//!   be handed out at a no-echo prompt).
//! - Rendering plan: where the preedit overlays the grid
//!   (anchor cell, cell width via `width.rs`, underline/clause
//!   emphasis spans, candidate-window placement that stays on
//!   screen), so the window paints instead of deciding.
//!
//! Caps are documented constants; every string an IME supplies
//! is length-capped and control/bidi-screened before it can
//! reach a plan, because preedit text is untrusted input that
//! will eventually be typed into a shell on commit.

use crate::width::{str_width, Ambiguous};

/// Max characters in a preedit string.
pub const MAX_PREEDIT_CHARS: usize = 256;
/// Max clause segments in one preedit.
pub const MAX_SEGMENTS: usize = 32;
/// Max candidates in one list.
pub const MAX_CANDIDATES: usize = 512;
/// Max characters in one candidate.
pub const MAX_CANDIDATE_CHARS: usize = 128;
/// Max characters of surrounding text handed to an IME.
pub const MAX_SURROUNDING_CHARS: usize = 256;
/// Default candidates per page.
pub const DEFAULT_PAGE_SIZE: usize = 9;

/// One clause of the preedit (bunsetsu / segment), char range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub start: usize,
    pub end: usize,
    /// The clause currently being converted (rendered with
    /// stronger emphasis).
    pub focused: bool,
}

/// Why an IME update was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImeError {
    PreeditTooLong { chars: usize },
    TooManySegments { count: usize },
    SegmentOutOfBounds { index: usize },
    SegmentsDoNotTile,
    CursorOutOfBounds { cursor: usize, chars: usize },
    TooManyCandidates { count: usize },
    CandidateTooLong { index: usize },
    EmptyCandidate { index: usize },
    SelectionOutOfBounds { selected: usize, count: usize },
    PageSizeOutOfRange { page_size: usize },
    ControlCharacters,
    NoComposition,
    NoCandidates,
}

impl std::fmt::Display for ImeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImeError::PreeditTooLong { chars } => {
                write!(
                    f,
                    "preedit too long: {chars} chars (cap {MAX_PREEDIT_CHARS})"
                )
            }
            ImeError::TooManySegments { count } => {
                write!(f, "too many segments: {count} (cap {MAX_SEGMENTS})")
            }
            ImeError::SegmentOutOfBounds { index } => {
                write!(f, "segment {index} out of bounds")
            }
            ImeError::SegmentsDoNotTile => {
                write!(f, "segments do not tile the preedit exactly")
            }
            ImeError::CursorOutOfBounds { cursor, chars } => {
                write!(f, "cursor {cursor} outside preedit of {chars} chars")
            }
            ImeError::TooManyCandidates { count } => {
                write!(f, "too many candidates: {count} (cap {MAX_CANDIDATES})")
            }
            ImeError::CandidateTooLong { index } => {
                write!(f, "candidate {index} too long (cap {MAX_CANDIDATE_CHARS})")
            }
            ImeError::EmptyCandidate { index } => {
                write!(f, "candidate {index} is empty")
            }
            ImeError::SelectionOutOfBounds { selected, count } => {
                write!(
                    f,
                    "selected candidate {selected} outside {count} candidates"
                )
            }
            ImeError::PageSizeOutOfRange { page_size } => {
                write!(f, "candidate page size {page_size} outside 1..=26")
            }
            ImeError::ControlCharacters => {
                write!(f, "text contains control/bidi characters")
            }
            ImeError::NoComposition => write!(f, "no composition in progress"),
            ImeError::NoCandidates => write!(f, "no candidate list"),
        }
    }
}

impl std::error::Error for ImeError {}

fn screen(text: &str) -> Result<(), ImeError> {
    // Shared spoof-format set: the narrow copy admitted tag
    // characters, U+061C and deprecated format controls into
    // preedit/candidates, and rejected legitimate ZWJ/ZWNJ
    // composition text.
    for c in text.chars() {
        if c.is_control() || crate::proof3::is_spoof_format(c) {
            return Err(ImeError::ControlCharacters);
        }
    }
    Ok(())
}

/// A validated preedit snapshot.
#[derive(Clone, PartialEq, Eq)]
pub struct Preedit {
    pub text: String,
    /// Cursor as a character column in `0..=chars`.
    pub cursor: usize,
    pub segments: Vec<Segment>,
}

// Debug carries lengths/counts only: preedit, candidates
// and commit text are what the user is typing, possibly a
// password (proof 17).
impl std::fmt::Debug for Preedit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Preedit")
            .field("text_len", &self.text.len())
            .field("cursor", &self.cursor)
            .field("segments", &self.segments.len())
            .finish()
    }
}

impl std::fmt::Debug for CandidateList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CandidateList")
            .field("items", &self.items.len())
            .field("selected", &self.selected)
            .field("page_size", &self.page_size)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for CommitPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitPlan")
            .field("send_len", &self.send.len())
            .field("has_remaining", &self.remaining_preedit.is_some())
            .field("ends_composition", &self.ends_composition)
            .finish()
    }
}

impl std::fmt::Debug for SurroundingText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SurroundingText")
            .field("text_len", &self.text.len())
            .field("cursor", &self.cursor)
            .field("anchor", &self.anchor)
            .finish()
    }
}

impl std::fmt::Debug for ImeSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImeSession")
            .field("composing", &self.is_composing())
            .field("has_candidates", &self.candidates.is_some())
            .field("commits", &self.commits)
            .field("cancels", &self.cancels)
            .field("refused_updates", &self.refused_updates)
            .finish()
    }
}

impl Preedit {
    pub fn validate(
        text: &str,
        cursor: usize,
        segments: Vec<Segment>,
    ) -> Result<Preedit, ImeError> {
        // Bound before scanning: screening a hostile
        // oversized string whole defeated the cap (proof 17).
        let chars = text.chars().take(MAX_PREEDIT_CHARS + 1).count();
        if chars > MAX_PREEDIT_CHARS {
            return Err(ImeError::PreeditTooLong { chars });
        }
        screen(text)?;
        if cursor > chars {
            return Err(ImeError::CursorOutOfBounds { cursor, chars });
        }
        if segments.len() > MAX_SEGMENTS {
            return Err(ImeError::TooManySegments {
                count: segments.len(),
            });
        }
        if !segments.is_empty() {
            // Segments must tile [0, chars) exactly, in order,
            // with at most one focused.
            let mut expect = 0usize;
            let mut focused = 0usize;
            for (i, seg) in segments.iter().enumerate() {
                // Zero-length segments tile vacuously and let
                // a partial commit send "" (proof 17).
                if seg.start >= seg.end || seg.end > chars {
                    return Err(ImeError::SegmentOutOfBounds { index: i });
                }
                if seg.start != expect {
                    return Err(ImeError::SegmentsDoNotTile);
                }
                expect = seg.end;
                if seg.focused {
                    focused += 1;
                }
            }
            if expect != chars || focused > 1 {
                return Err(ImeError::SegmentsDoNotTile);
            }
        }
        Ok(Preedit {
            text: text.to_string(),
            cursor,
            segments,
        })
    }

    pub fn char_count(&self) -> usize {
        self.text.chars().count()
    }

    /// Cell width of the whole preedit (CJK = 2, combining = 0).
    pub fn cell_width(&self) -> usize {
        str_width(&self.text, Ambiguous::Narrow)
    }

    /// Cell column of the cursor within the preedit.
    pub fn cursor_cells(&self) -> usize {
        let prefix: String = self.text.chars().take(self.cursor).collect();
        str_width(&prefix, Ambiguous::Narrow)
    }

    pub fn focused_segment(&self) -> Option<Segment> {
        self.segments.iter().copied().find(|s| s.focused)
    }

    /// Text of one segment, if in range.
    pub fn segment_text(&self, index: usize) -> Option<String> {
        let seg = self.segments.get(index)?;
        // Forged segment (public fields) with start > end
        // must not underflow.
        let len = seg.end.checked_sub(seg.start)?;
        Some(self.text.chars().skip(seg.start).take(len).collect())
    }
}

/// Candidate label style.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelStyle {
    /// 1..9, 0 (Japanese/Chinese IMEs).
    Digits,
    /// a..z (some Chinese IMEs).
    Letters,
}

/// A validated candidate list with paging state.
#[derive(Clone, PartialEq, Eq)]
pub struct CandidateList {
    pub items: Vec<String>,
    pub selected: usize,
    pub page_size: usize,
    pub labels: LabelStyle,
}

impl CandidateList {
    pub fn validate(
        items: Vec<String>,
        selected: usize,
        page_size: usize,
        labels: LabelStyle,
    ) -> Result<CandidateList, ImeError> {
        if items.len() > MAX_CANDIDATES {
            return Err(ImeError::TooManyCandidates { count: items.len() });
        }
        for (i, item) in items.iter().enumerate() {
            if item.is_empty() {
                return Err(ImeError::EmptyCandidate { index: i });
            }
            // Length (bounded count) before the screen scan.
            if item.chars().take(MAX_CANDIDATE_CHARS + 1).count() > MAX_CANDIDATE_CHARS {
                return Err(ImeError::CandidateTooLong { index: i });
            }
            screen(item)?;
        }
        // validate() refuses out-of-domain values; it does not
        // silently clamp selection/page size into different
        // ones the IME never asked for.
        // Digits labels cover ten slots; a wider page
        // strands candidates unlabelled (proof23).
        let max_page = match labels {
            LabelStyle::Digits => 10,
            LabelStyle::Letters => 26,
        };
        if !(1..=max_page).contains(&page_size) {
            return Err(ImeError::PageSizeOutOfRange { page_size });
        }
        if selected >= items.len() && !(items.is_empty() && selected == 0) {
            return Err(ImeError::SelectionOutOfBounds {
                selected,
                count: items.len(),
            });
        }
        Ok(CandidateList {
            items,
            selected,
            page_size,
            labels,
        })
    }

    /// Effective page size: `validate` clamps to 1..=26, but
    /// the fields are public, so a forged list (page_size 0
    /// or huge) must not divide by zero or overflow paging.
    fn eff_page_size(&self) -> usize {
        self.page_size.clamp(1, 26)
    }

    fn eff_selected(&self) -> usize {
        if self.items.is_empty() {
            0
        } else {
            self.selected.min(self.items.len() - 1)
        }
    }

    pub fn page_count(&self) -> usize {
        if self.items.is_empty() {
            0
        } else {
            self.items.len().div_ceil(self.eff_page_size())
        }
    }

    pub fn page(&self) -> usize {
        if self.items.is_empty() {
            0
        } else {
            self.eff_selected() / self.eff_page_size()
        }
    }

    /// `(index, label, text, is_selected)` for the current page.
    pub fn page_items(&self) -> Vec<(usize, String, &str, bool)> {
        let start = self.page() * self.eff_page_size();
        self.items
            .iter()
            .enumerate()
            .skip(start)
            .take(self.eff_page_size())
            .map(|(i, text)| {
                (
                    i,
                    self.label_for(i - start),
                    text.as_str(),
                    i == self.eff_selected(),
                )
            })
            .collect()
    }

    pub fn label_for(&self, slot: usize) -> String {
        match self.labels {
            LabelStyle::Digits => {
                if slot < 9 {
                    ((b'1' + slot as u8) as char).to_string()
                } else if slot == 9 {
                    "0".to_string()
                } else {
                    String::new()
                }
            }
            LabelStyle::Letters => {
                if slot < 26 {
                    ((b'a' + slot as u8) as char).to_string()
                } else {
                    String::new()
                }
            }
        }
    }

    /// Index a label key selects on the current page, if any.
    pub fn index_for_label(&self, key: char) -> Option<usize> {
        let slot = match self.labels {
            LabelStyle::Digits => match key {
                '1'..='9' => key as usize - '1' as usize,
                '0' => 9,
                _ => return None,
            },
            LabelStyle::Letters => match key {
                'a'..='z' => key as usize - 'a' as usize,
                _ => return None,
            },
        };
        // Only labels actually shown on the current page
        // select: '0' on a 9-per-page list previously jumped
        // to the first candidate of the next page.
        if slot >= self.eff_page_size() {
            return None;
        }
        let idx = self.page() * self.eff_page_size() + slot;
        (idx < self.items.len()).then_some(idx)
    }

    /// Move selection by `delta`, wrapping at both ends (the
    /// behaviour every major IME uses for arrow/space cycling).
    pub fn move_selection(&mut self, delta: i64) {
        if self.items.is_empty() {
            return;
        }
        let n = self.items.len() as i64;
        let cur = self.eff_selected() as i64;
        // Reduce the delta first: cur + i64::MAX overflows.
        self.selected = (cur + delta.rem_euclid(n)).rem_euclid(n) as usize;
    }

    /// Page forward/backward, clamping at the ends and keeping
    /// the selection slot where possible.
    pub fn move_page(&mut self, delta: i64) {
        if self.items.is_empty() {
            return;
        }
        let pages = self.page_count() as i64;
        let slot = self.eff_selected() % self.eff_page_size();
        let page = (self.page() as i64)
            .saturating_add(delta)
            .clamp(0, pages - 1);
        let idx = page as usize * self.eff_page_size() + slot;
        self.selected = idx.min(self.items.len() - 1);
    }

    pub fn selected_text(&self) -> Option<&str> {
        // Consistent with page_items' highlighted selection
        // even for a forged selected index.
        self.items.get(self.eff_selected()).map(|s| s.as_str())
    }
}

/// What a commit would do. Pure plan: `send` is the exact text
/// for the PTY, `remaining_preedit` what stays composing.
#[derive(Clone, PartialEq, Eq)]
pub struct CommitPlan {
    pub send: String,
    pub remaining_preedit: Option<Preedit>,
    /// True when this ends the composition entirely.
    pub ends_composition: bool,
}

/// Rendering plan for preedit + candidate window on a grid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderPlan {
    /// Anchor cell (col, row) where preedit starts.
    pub anchor_col: usize,
    pub anchor_row: usize,
    /// Preedit width in cells, and cursor cell offset in it.
    pub preedit_cells: usize,
    pub cursor_cell: usize,
    /// Emphasis spans in cells: (start, end, focused).
    pub spans: Vec<(usize, usize, bool)>,
    /// Candidate window top-left cell, if candidates show.
    pub candidate_origin: Option<(usize, usize)>,
    /// True when the preedit overflows the row and must wrap /
    /// scroll the anchor left.
    pub overflows_row: bool,
}

/// Surrounding-text answer for an IME reconversion request.
#[derive(Clone, PartialEq, Eq)]
pub struct SurroundingText {
    pub text: String,
    /// Cursor as char offset into `text`.
    pub cursor: usize,
    /// Selection anchor as char offset (== cursor if none).
    pub anchor: usize,
}

/// Plan the surrounding-text window. At a no-echo (password)
/// prompt the answer is always empty — an IME must never be
/// handed password text, however it asks.
pub fn plan_surrounding(line: &str, cursor_chars: usize, no_echo: bool) -> SurroundingText {
    if no_echo {
        return SurroundingText {
            text: String::new(),
            cursor: 0,
            anchor: 0,
        };
    }
    // Examined input is bounded (proof22): a cursor at
    // the end of a huge line decoded the whole prefix to
    // return 256 chars. Past the examined cap the honest
    // answer is no surrounding text, not a long scan.
    // Chief-call: fail empty rather than window from end.
    if line.chars().take(8193).count() > 8192 {
        return SurroundingText {
            text: String::new(),
            cursor: 0,
            anchor: 0,
        };
    }
    // Window without collecting the whole line: a hostile
    // 50MB line allocated a 4x Vec<char> before windowing
    // to 256 chars (proof 17). Only chars near the cursor
    // are materialised; the cursor is clamped by counting
    // at most cursor_chars + cap chars.
    let total = line.chars().take(cursor_chars.saturating_add(1)).count();
    let cursor = cursor_chars.min(total);
    let half = MAX_SURROUNDING_CHARS / 2;
    let mut start = cursor.saturating_sub(half);
    let window: Vec<char> = line
        .chars()
        .skip(start)
        .take(MAX_SURROUNDING_CHARS)
        .collect();
    if window.len() < MAX_SURROUNDING_CHARS {
        // Near the end: widen backwards so the window is
        // centred as before, still bounded.
        let extra = MAX_SURROUNDING_CHARS - window.len();
        let new_start = start.saturating_sub(extra);
        if new_start < start {
            let window: Vec<char> = line
                .chars()
                .skip(new_start)
                .take(MAX_SURROUNDING_CHARS)
                .collect();
            start = new_start;
            return surrounding_from_window(window, start, cursor);
        }
    }
    return surrounding_from_window(window, start, cursor);
}

fn surrounding_from_window(window: Vec<char>, start: usize, cursor: usize) -> SurroundingText {
    let text: String = window
        .iter()
        .copied()
        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
        .collect();
    let kept_before = window[..cursor.saturating_sub(start).min(window.len())]
        .iter()
        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(**c))
        .count();
    SurroundingText {
        text,
        cursor: kept_before,
        anchor: kept_before,
    }
}

/// One IME composition session for one pane.
#[derive(Clone, Default)]
pub struct ImeSession {
    preedit: Option<Preedit>,
    candidates: Option<CandidateList>,
    commits: u64,
    cancels: u64,
    refused_updates: u64,
}

impl ImeSession {
    pub fn new() -> ImeSession {
        ImeSession::default()
    }

    pub fn is_composing(&self) -> bool {
        self.preedit
            .as_ref()
            .map(|p| !p.text.is_empty())
            .unwrap_or(false)
    }

    pub fn preedit(&self) -> Option<&Preedit> {
        self.preedit.as_ref()
    }

    pub fn candidates(&self) -> Option<&CandidateList> {
        self.candidates.as_ref()
    }

    pub fn commits(&self) -> u64 {
        self.commits
    }
    pub fn cancels(&self) -> u64 {
        self.cancels
    }
    pub fn refused_updates(&self) -> u64 {
        self.refused_updates
    }

    /// Accept a preedit update from the IME. Empty text ends
    /// the composition (and clears candidates).
    pub fn update_preedit(
        &mut self,
        text: &str,
        cursor: usize,
        segments: Vec<Segment>,
    ) -> Result<(), ImeError> {
        match Preedit::validate(text, cursor, segments) {
            Ok(p) => {
                if p.text.is_empty() {
                    self.preedit = None;
                    self.candidates = None;
                } else {
                    // A new composition invalidates candidates
                    // from the previous one: plan_commit
                    // preferred the stale candidate over the
                    // actual preedit (proof 18).
                    // Segmentation/focus changes invalidate
                    // too: candidates supplied for one clause
                    // were applied to another (proof 20).
                    if self.preedit.as_ref().map(|old| (&old.text, &old.segments))
                        != Some((&p.text, &p.segments))
                    {
                        self.candidates = None;
                    }
                    self.preedit = Some(p);
                }
                Ok(())
            }
            Err(e) => {
                self.refused_updates = self.refused_updates.saturating_add(1);
                Err(e)
            }
        }
    }

    pub fn update_candidates(
        &mut self,
        items: Vec<String>,
        selected: usize,
        page_size: usize,
        labels: LabelStyle,
    ) -> Result<(), ImeError> {
        // Candidates belong to a composition: accepting them
        // with none let them commit into the next one
        // (proof 18).
        if !self.is_composing() {
            self.refused_updates = self.refused_updates.saturating_add(1);
            return Err(ImeError::NoComposition);
        }
        match CandidateList::validate(items, selected, page_size, labels) {
            Ok(list) => {
                self.candidates = if list.items.is_empty() {
                    None
                } else {
                    Some(list)
                };
                Ok(())
            }
            Err(e) => {
                self.refused_updates = self.refused_updates.saturating_add(1);
                Err(e)
            }
        }
    }

    /// Plan committing the selected candidate (or the raw
    /// preedit when no candidate list is showing). Does not
    /// mutate; call [`Self::apply_commit`] to enact.
    pub fn plan_commit(&self) -> Result<CommitPlan, ImeError> {
        let preedit = self.preedit.as_ref().ok_or(ImeError::NoComposition)?;
        let send = self
            .candidates
            .as_ref()
            .and_then(|c| c.selected_text())
            .unwrap_or(&preedit.text)
            .to_string();
        Ok(CommitPlan {
            send,
            remaining_preedit: None,
            ends_composition: true,
        })
    }

    /// Plan committing only the focused clause (partial
    /// commit): the clause text is sent, the rest stays as
    /// preedit with segments rebased. Without segments this is
    /// a full commit.
    pub fn plan_partial_commit(&self) -> Result<CommitPlan, ImeError> {
        let preedit = self.preedit.as_ref().ok_or(ImeError::NoComposition)?;
        let Some(focused) = preedit.focused_segment() else {
            return self.plan_commit();
        };
        let send: String = self
            .candidates
            .as_ref()
            .and_then(|c| c.selected_text())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                preedit
                    .text
                    .chars()
                    .skip(focused.start)
                    .take(focused.end.saturating_sub(focused.start))
                    .collect()
            });
        // Remaining = preedit with the focused clause removed.
        let remaining_text: String = preedit
            .text
            .chars()
            .enumerate()
            .filter(|(i, _)| *i < focused.start || *i >= focused.end)
            .map(|(_, c)| c)
            .collect();
        if remaining_text.is_empty() {
            return Ok(CommitPlan {
                send,
                remaining_preedit: None,
                ends_composition: true,
            });
        }
        let removed = focused.end.saturating_sub(focused.start);
        let mut segments: Vec<Segment> = Vec::new();
        let mut next_focus_assigned = false;
        for seg in &preedit.segments {
            if seg.end <= focused.start {
                segments.push(*seg);
            } else if seg.start >= focused.end {
                let focused_next = !next_focus_assigned;
                next_focus_assigned = true;
                segments.push(Segment {
                    start: seg.start - removed,
                    end: seg.end - removed,
                    focused: focused_next,
                });
            }
        }
        // If the focused clause was last, focus the new last.
        if !next_focus_assigned {
            if let Some(last) = segments.last_mut() {
                last.focused = true;
            }
        }
        let cursor = focused.start.min(remaining_text.chars().count());
        let remaining = Preedit::validate(&remaining_text, cursor, segments)?;
        Ok(CommitPlan {
            send,
            remaining_preedit: Some(remaining),
            ends_composition: false,
        })
    }

    /// Enact a previously planned commit. The plan is
    /// revalidated whole: a forged CommitPlan (pub fields)
    /// cannot inject escape/control text into the PTY, end a
    /// composition that does not exist, or install an invalid
    /// remaining preedit. Refused plans return "" and leave
    /// the composition untouched.
    pub fn apply_commit(&mut self, plan: CommitPlan) -> String {
        // Bound to the current composition (proof 17): the
        // plan must be exactly what plan_commit or
        // plan_partial_commit would produce *now*. Shape
        // revalidation alone let a forged/stale plan type
        // arbitrary clean text into the PTY and end or
        // replace the composition.
        let bound = self.plan_commit().is_ok_and(|expected| expected == plan)
            || self
                .plan_partial_commit()
                .is_ok_and(|expected| expected == plan);
        if self.preedit.is_none() || plan.send.is_empty() || !bound {
            self.refused_updates = self.refused_updates.saturating_add(1);
            return String::new();
        }
        self.commits = self.commits.saturating_add(1);
        self.candidates = None;
        self.preedit = plan.remaining_preedit;
        plan.send
    }

    /// Cancel composition: nothing is sent, ever. Returns the
    /// discarded preedit length (for diagnostics, not content).
    pub fn cancel(&mut self) -> usize {
        let discarded = self.preedit.as_ref().map(|p| p.char_count()).unwrap_or(0);
        if self.preedit.is_some() {
            self.cancels = self.cancels.saturating_add(1);
        }
        self.preedit = None;
        self.candidates = None;
        discarded
    }

    /// Key decision while composing: what a key means before
    /// the terminal forwards anything to the PTY.
    pub fn key_decision(&self, key: ImeKey) -> KeyDecision {
        if !self.is_composing() {
            return KeyDecision::ForwardToPty;
        }
        match key {
            ImeKey::Enter => KeyDecision::Commit,
            ImeKey::Escape => KeyDecision::Cancel,
            ImeKey::Space | ImeKey::Tab => {
                if self.candidates.is_some() {
                    KeyDecision::NextCandidate
                } else {
                    KeyDecision::Convert
                }
            }
            ImeKey::Up => KeyDecision::PreviousCandidate,
            ImeKey::Down => KeyDecision::NextCandidate,
            ImeKey::PageUp => KeyDecision::PreviousPage,
            ImeKey::PageDown => KeyDecision::NextPage,
            ImeKey::Label(c) => match &self.candidates {
                Some(list) => match list.index_for_label(c) {
                    Some(idx) => KeyDecision::SelectCandidate(idx),
                    None => KeyDecision::Swallow,
                },
                None => KeyDecision::Swallow,
            },
            ImeKey::Backspace | ImeKey::Delete | ImeKey::Left | ImeKey::Right => {
                KeyDecision::EditPreedit
            }
            ImeKey::Other => KeyDecision::Swallow,
        }
    }

    /// Where to paint preedit + candidates on a `cols`x`rows`
    /// grid anchored at the shell cursor cell.
    pub fn render_plan(
        &self,
        anchor_col: usize,
        anchor_row: usize,
        cols: usize,
        rows: usize,
    ) -> Option<RenderPlan> {
        let preedit = self.preedit.as_ref()?;
        let cols = cols.max(1);
        let rows = rows.max(1);
        let anchor_col = anchor_col.min(cols - 1);
        let anchor_row = anchor_row.min(rows - 1);
        let preedit_cells = preedit.cell_width();
        let overflows_row = anchor_col.saturating_add(preedit_cells) > cols;
        // Segment emphasis spans in cells.
        let mut spans = Vec::new();
        if preedit.segments.is_empty() {
            spans.push((0, preedit_cells, true));
        } else {
            for seg in &preedit.segments {
                let before: String = preedit.text.chars().take(seg.start).collect();
                let inside: String = preedit
                    .text
                    .chars()
                    .skip(seg.start)
                    .take(seg.end.saturating_sub(seg.start))
                    .collect();
                let start = str_width(&before, Ambiguous::Narrow);
                let end = start + str_width(&inside, Ambiguous::Narrow);
                spans.push((start, end, seg.focused));
            }
        }
        let candidate_origin = self.candidates.as_ref().map(|_| {
            // Below the anchor if there is room, else above;
            // clamped horizontally so the window stays on-grid.
            let row = if anchor_row + 1 < rows {
                anchor_row + 1
            } else {
                anchor_row.saturating_sub(1)
            };
            (anchor_col.min(cols.saturating_sub(1)), row)
        });
        Some(RenderPlan {
            anchor_col,
            anchor_row,
            preedit_cells,
            cursor_cell: preedit.cursor_cells(),
            spans,
            candidate_origin,
            overflows_row,
        })
    }
}

/// Keys the IME layer arbitrates while composing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImeKey {
    Enter,
    Escape,
    Space,
    Tab,
    Up,
    Down,
    PageUp,
    PageDown,
    Backspace,
    Delete,
    Left,
    Right,
    Label(char),
    Other,
}

/// What the terminal should do with a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyDecision {
    ForwardToPty,
    Commit,
    Cancel,
    Convert,
    NextCandidate,
    PreviousCandidate,
    NextPage,
    PreviousPage,
    SelectCandidate(usize),
    EditPreedit,
    /// Consumed by composition; nothing reaches the PTY.
    Swallow,
}

/// Content-free summary (lengths/counts only — preedit and
/// candidate text are user input, never log material).
pub fn summary(session: &ImeSession) -> String {
    let preedit_chars = session.preedit().map(|p| p.char_count()).unwrap_or(0);
    let segments = session.preedit().map(|p| p.segments.len()).unwrap_or(0);
    let candidates = session.candidates().map(|c| c.items.len()).unwrap_or(0);
    format!(
        "ime: composing={}, preedit {preedit_chars} char(s) in {segments} segment(s), \
         {candidates} candidate(s), {} commit(s), {} cancel(s), {} refused update(s)",
        session.is_composing(),
        session.commits(),
        session.cancels(),
        session.refused_updates()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn composing() -> ImeSession {
        let mut s = ImeSession::new();
        // かんじ with two clauses.
        s.update_preedit(
            "かんじ",
            3,
            vec![
                Segment {
                    start: 0,
                    end: 2,
                    focused: true,
                },
                Segment {
                    start: 2,
                    end: 3,
                    focused: false,
                },
            ],
        )
        .unwrap();
        s
    }

    #[test]
    fn preedit_validation() {
        assert!(Preedit::validate("abc", 3, vec![]).is_ok());
        assert_eq!(
            Preedit::validate("abc", 4, vec![]),
            Err(ImeError::CursorOutOfBounds {
                cursor: 4,
                chars: 3
            })
        );
        assert_eq!(
            Preedit::validate(
                "abc",
                0,
                vec![Segment {
                    start: 0,
                    end: 2,
                    focused: false
                }]
            ),
            Err(ImeError::SegmentsDoNotTile)
        );
        assert_eq!(
            Preedit::validate("a\u{202e}b", 0, vec![]),
            Err(ImeError::ControlCharacters)
        );
        let long = "x".repeat(MAX_PREEDIT_CHARS + 1);
        assert!(matches!(
            Preedit::validate(&long, 0, vec![]),
            Err(ImeError::PreeditTooLong { .. })
        ));
    }

    #[test]
    fn commit_and_partial_commit() {
        let mut s = composing();
        s.update_candidates(
            vec!["漢".into(), "感".into()],
            0,
            DEFAULT_PAGE_SIZE,
            LabelStyle::Digits,
        )
        .unwrap();
        let plan = s.plan_partial_commit().unwrap();
        assert_eq!(plan.send, "漢");
        assert!(!plan.ends_composition);
        let remaining = plan.remaining_preedit.clone().unwrap();
        assert_eq!(remaining.text, "じ");
        assert_eq!(remaining.segments.len(), 1);
        assert!(remaining.segments[0].focused);
        let sent = s.apply_commit(plan);
        assert_eq!(sent, "漢");
        assert!(s.is_composing());
        // Full commit sends the remaining preedit.
        let plan = s.plan_commit().unwrap();
        assert_eq!(plan.send, "じ");
        s.apply_commit(plan);
        assert!(!s.is_composing());
        assert_eq!(s.commits(), 2);
    }

    #[test]
    fn cancel_sends_nothing() {
        let mut s = composing();
        assert_eq!(s.cancel(), 3);
        assert!(!s.is_composing());
        assert_eq!(s.plan_commit(), Err(ImeError::NoComposition));
        assert_eq!(s.cancels(), 1);
    }

    #[test]
    fn candidate_paging_and_labels() {
        let items: Vec<String> = (0..20).map(|i| format!("cand{i}")).collect();
        let mut list = CandidateList::validate(items, 0, 9, LabelStyle::Digits).unwrap();
        assert_eq!(list.page_count(), 3);
        assert_eq!(list.label_for(0), "1");
        assert_eq!(list.label_for(9), "0");
        assert_eq!(list.index_for_label('3'), Some(2));
        list.move_page(1);
        assert_eq!(list.page(), 1);
        assert_eq!(list.index_for_label('1'), Some(9));
        list.move_page(99);
        assert_eq!(list.page(), 2);
        assert_eq!(list.selected, 18); // slot 0 of the last page
        list.move_selection(2); // wraps past the end
        assert_eq!(list.selected, 0);
        list.move_selection(-1);
        assert_eq!(list.selected, 19);
        let page = list.page_items();
        assert_eq!(page.len(), 2);
        assert!(page.iter().any(|(_, _, _, sel)| *sel));
    }

    #[test]
    fn key_decisions() {
        let mut s = ImeSession::new();
        assert_eq!(s.key_decision(ImeKey::Enter), KeyDecision::ForwardToPty);
        s = composing();
        assert_eq!(s.key_decision(ImeKey::Enter), KeyDecision::Commit);
        assert_eq!(s.key_decision(ImeKey::Escape), KeyDecision::Cancel);
        assert_eq!(s.key_decision(ImeKey::Space), KeyDecision::Convert);
        assert_eq!(s.key_decision(ImeKey::Backspace), KeyDecision::EditPreedit);
        s.update_candidates(vec!["漢字".into(), "幹事".into()], 0, 9, LabelStyle::Digits)
            .unwrap();
        assert_eq!(s.key_decision(ImeKey::Space), KeyDecision::NextCandidate);
        assert_eq!(
            s.key_decision(ImeKey::Label('2')),
            KeyDecision::SelectCandidate(1)
        );
        assert_eq!(s.key_decision(ImeKey::Label('9')), KeyDecision::Swallow);
    }

    #[test]
    fn surrounding_text_and_password_suppression() {
        let s = plan_surrounding("git commit -m fix", 3, false);
        assert_eq!(s.text, "git commit -m fix");
        assert_eq!(s.cursor, 3);
        let secret = plan_surrounding("hunter2", 7, true);
        assert_eq!(secret.text, "");
        assert_eq!(secret.cursor, 0);
        let long = "a".repeat(1000);
        let s = plan_surrounding(&long, 500, false);
        assert_eq!(s.text.chars().count(), MAX_SURROUNDING_CHARS);
        assert!(s.cursor <= MAX_SURROUNDING_CHARS);
    }

    #[test]
    fn render_plan_geometry() {
        let mut s = composing();
        let plan = s.render_plan(78, 23, 80, 24).unwrap();
        assert_eq!(plan.preedit_cells, 6); // 3 wide chars
        assert!(plan.overflows_row);
        assert_eq!(plan.spans.len(), 2);
        assert_eq!(plan.spans[0], (0, 4, true));
        assert_eq!(plan.candidate_origin, None);
        s.update_candidates(vec!["漢".into()], 0, 9, LabelStyle::Digits)
            .unwrap();
        let plan = s.render_plan(10, 23, 80, 24).unwrap();
        // No room below: candidate window goes above.
        assert_eq!(plan.candidate_origin, Some((10, 22)));
        assert!(!plan.overflows_row);
    }

    #[test]
    fn refused_updates_are_counted_not_applied() {
        let mut s = composing();
        let before = s.preedit().unwrap().text.clone();
        assert!(s.update_preedit("bad\u{1b}[31m", 0, vec![]).is_err());
        assert_eq!(s.preedit().unwrap().text, before);
        assert_eq!(s.refused_updates(), 1);
        assert!(summary(&s).contains("ime: composing=true"));
        // Empty preedit ends composition cleanly.
        s.update_preedit("", 0, vec![]).unwrap();
        assert!(!s.is_composing());
    }
}
