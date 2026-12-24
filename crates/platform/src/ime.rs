//! Input-method (IME) composition state, shared by every backend.
//!
//! Backends translate their native IME protocol into the unified
//! [`Event`] model:
//!
//! - X11: XIM preedit callbacks (`XOpenIM`/`XCreateIC`) when an input
//!   method is running, plus Xlib compose sequences
//!   (`XLookupString` + `XComposeStatus`) and dead keys otherwise.
//! - Wayland: `zwp_text_input_v3` preedit/commit/delete-surrounding
//!   with the protocol's double-buffered `done` serial semantics
//!   ([`TextInputV3State`]).
//! - Windows: IMM32 composition messages (`WM_IME_COMPOSITION`,
//!   `GCS_COMPSTR`/`GCS_RESULTSTR`, candidate list). TSF text
//!   services reach non-TSF apps through the CUAS bridge as these
//!   same IMM messages, so this covers modern Windows IMEs too.
//! - macOS: `NSTextInputClient` marked text
//!   (`setMarkedText:selectedRange:replacementRange:`).
//!
//! This module is the platform-independent core: the composition
//! (preedit) value the app renders underlined in the focused field,
//! the candidate list, the compose/dead-key table used where the OS
//! gives us raw dead keys, UTF-16↔UTF-8 offset conversion (Windows
//! and macOS report ranges in UTF-16 code units), the Windows
//! `CANDIDATELIST` parser, and the X11 `Xft.dpi` resource parser.
//! Everything here is pure and unit-tested on any OS.

/// Caps on IME-supplied text. An input method is another process;
/// composition/candidate/commit payloads are words, not documents.
pub const MAX_COMPOSITION_BYTES: usize = 64 * 1024;
pub const MAX_COMMIT_BYTES: usize = 64 * 1024;
pub const MAX_CANDIDATES: usize = 4096;
pub const MAX_CANDIDATE_BYTES: usize = 4096;
/// Largest `delete_surrounding_text` we honour per side. The app
/// clamps to the field anyway; this stops a hostile compositor
/// from asking for a 4 GiB deletion as a denial of service.
pub const MAX_DELETE_SURROUNDING: u32 = 1024 * 1024;

fn truncate_bytes(mut s: String, cap: usize) -> String {
    if s.len() > cap {
        let mut end = cap;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// In-progress composition text shown inline in the focused field,
/// underlined, before the IME commits it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Composition {
    /// The preedit/marked text.
    pub text: String,
    /// Caret position inside `text`, in bytes (char boundary).
    pub cursor: usize,
    /// Highlighted clause inside `text` (the part being converted,
    /// e.g. the current Japanese bunsetsu), byte range. Rendered
    /// with a thicker underline / selection background.
    pub selection: Option<(usize, usize)>,
}

impl Composition {
    pub fn new(text: impl Into<String>, cursor: usize) -> Self {
        let text = truncate_bytes(text.into(), MAX_COMPOSITION_BYTES);
        let cursor = snap_to_boundary(&text, cursor.min(text.len()));
        Self {
            text,
            cursor,
            selection: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Apply an XIM preedit-draw edit: replace
    /// `text[chg_first .. chg_first+chg_length]` (in *characters*,
    /// per the XIM spec) with `insert`, and move the caret to
    /// `caret` characters. Out-of-range values are clamped — IM
    /// servers in the wild are not always well-behaved.
    pub fn apply_xim_edit(&mut self, chg_first: i32, chg_length: i32, insert: &str, caret: i32) {
        // i64 arithmetic: `first + chg_length` overflowed (panic in
        // debug, wrap in release) for a hostile IM sending
        // chg_length = i32::MAX.
        let char_count = self.text.chars().count() as i64;
        let first = (chg_first as i64).clamp(0, char_count);
        let end = (first + (chg_length.max(0) as i64)).min(char_count);
        let byte_first = char_to_byte(&self.text, first as usize);
        let byte_end = char_to_byte(&self.text, end as usize);
        let room = MAX_COMPOSITION_BYTES.saturating_sub(self.text.len() - (byte_end - byte_first));
        let insert = &insert[..snap_to_boundary(insert, insert.len().min(room))];
        self.text.replace_range(byte_first..byte_end, insert);
        let caret_chars = (caret as i64).clamp(0, self.text.chars().count() as i64) as i32;
        self.cursor = char_to_byte(&self.text, caret_chars as usize);
        self.selection = None;
    }
}

/// Candidate list for the current composition (conversion choices).
/// The app renders it as a popup under the focused field when the
/// backend supplies one (Windows IMM); on Wayland/macOS/XIM the IME
/// usually draws its own candidate window and this stays empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Candidates {
    pub items: Vec<String>,
    /// Index into `items` of the highlighted candidate.
    pub selected: usize,
    /// Index of the first item of the current page.
    pub page_start: usize,
    /// Items per page (0 = all on one page).
    pub page_size: usize,
}

impl Candidates {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The visible page as `(index, text, is_selected)` rows.
    pub fn page(&self) -> Vec<(usize, &str, bool)> {
        let start = self.page_start.min(self.items.len());
        let size = if self.page_size == 0 {
            self.items.len() - start
        } else {
            self.page_size.min(self.items.len() - start)
        };
        (start..start + size)
            .map(|i| (i, self.items[i].as_str(), i == self.selected))
            .collect()
    }

    /// Move the highlight by `delta` (wrapping), keeping the page
    /// window containing the selection. Returns the new selection.
    /// Clamp every field into range (backends construct this from
    /// peer data; `selected`/`page_start` may be stale or hostile).
    pub fn normalized(mut self) -> Self {
        self.items.truncate(MAX_CANDIDATES);
        for item in &mut self.items {
            if item.len() > MAX_CANDIDATE_BYTES {
                *item = truncate_bytes(std::mem::take(item), MAX_CANDIDATE_BYTES);
            }
        }
        self.selected = self.selected.min(self.items.len().saturating_sub(1));
        self.page_start = self.page_start.min(self.items.len());
        self.page_size = self.page_size.min(MAX_CANDIDATES);
        self
    }

    pub fn move_selection(&mut self, delta: i32) -> Option<usize> {
        if self.items.is_empty() {
            return None;
        }
        // i64: selected/delta extremes cannot overflow.
        let n = self.items.len() as i64;
        let current = (self.selected.min(self.items.len() - 1)) as i64;
        let next = (current + delta as i64).rem_euclid(n);
        self.selected = next as usize;
        if self.page_size > 0 {
            let page_end = self.page_start.saturating_add(self.page_size);
            if self.selected < self.page_start || self.page_start >= self.items.len() {
                self.page_start = self.selected;
            } else if self.selected >= page_end {
                self.page_start = self.selected + 1 - self.page_size.min(self.selected + 1);
            }
        }
        Some(self.selected)
    }
}

/// Snap a byte offset down to a char boundary.
pub fn snap_to_boundary(s: &str, pos: usize) -> usize {
    let mut pos = pos.min(s.len());
    while pos > 0 && !s.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

/// Byte offset of the `n`th character (clamped to the end).
pub fn char_to_byte(s: &str, n: usize) -> usize {
    s.char_indices().nth(n).map(|(b, _)| b).unwrap_or(s.len())
}

/// UTF-16 code-unit offset → byte offset (Windows IMM cursor/clause
/// positions and macOS `NSRange` are UTF-16 based). Offsets landing
/// inside a surrogate pair snap to that character's start.
pub fn utf16_to_byte(s: &str, utf16_pos: usize) -> usize {
    let mut units = 0usize;
    for (byte, ch) in s.char_indices() {
        if units >= utf16_pos {
            return byte;
        }
        units += ch.len_utf16();
        if units > utf16_pos {
            return byte;
        }
    }
    s.len()
}

/// Byte offset → UTF-16 code-unit offset.
pub fn byte_to_utf16(s: &str, byte_pos: usize) -> usize {
    let byte_pos = snap_to_boundary(s, byte_pos);
    s[..byte_pos].chars().map(|c| c.len_utf16()).sum()
}

// ---------------------------------------------------------------------------
// Compose / dead-key handling
// ---------------------------------------------------------------------------

/// A dead key / compose leader: pressing it produces no text until
/// the next key decides the composed character (é from ´+e).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadKey {
    Acute,
    Grave,
    Circumflex,
    Tilde,
    Diaeresis,
    Cedilla,
    Ring,
    Macron,
    Breve,
    Ogonek,
    Caron,
    DoubleAcute,
    DotAbove,
    Stroke,
}

impl DeadKey {
    /// The accent character shown as preedit while composing.
    pub fn accent(self) -> char {
        match self {
            DeadKey::Acute => '´',
            DeadKey::Grave => '`',
            DeadKey::Circumflex => '^',
            DeadKey::Tilde => '~',
            DeadKey::Diaeresis => '¨',
            DeadKey::Cedilla => '¸',
            DeadKey::Ring => '˚',
            DeadKey::Macron => '¯',
            DeadKey::Breve => '˘',
            DeadKey::Ogonek => '˛',
            DeadKey::Caron => 'ˇ',
            DeadKey::DoubleAcute => '˝',
            DeadKey::DotAbove => '˙',
            DeadKey::Stroke => '/',
        }
    }

    /// X11 keysym (`dead_acute` = 0xfe51, …) → dead key.
    pub fn from_x11_keysym(sym: u64) -> Option<Self> {
        Some(match sym {
            0xfe50 => DeadKey::Grave,
            0xfe51 => DeadKey::Acute,
            0xfe52 => DeadKey::Circumflex,
            0xfe53 => DeadKey::Tilde,
            0xfe54 => DeadKey::Macron,
            0xfe55 => DeadKey::Breve,
            0xfe56 => DeadKey::DotAbove,
            0xfe57 => DeadKey::Diaeresis,
            0xfe58 => DeadKey::Ring,
            0xfe59 => DeadKey::DoubleAcute,
            0xfe5a => DeadKey::Caron,
            0xfe5b => DeadKey::Cedilla,
            0xfe5c => DeadKey::Ogonek,
            0xfe63 => DeadKey::Stroke,
            _ => return None,
        })
    }

    /// xkb keysym name (`dead_acute`, …) → dead key. Wayland keymaps
    /// name keysyms; this is how the Wayland backend spots them.
    pub fn from_keysym_name(name: &str) -> Option<Self> {
        Some(match name {
            "dead_grave" => DeadKey::Grave,
            "dead_acute" => DeadKey::Acute,
            "dead_circumflex" => DeadKey::Circumflex,
            "dead_tilde" => DeadKey::Tilde,
            "dead_macron" => DeadKey::Macron,
            "dead_breve" => DeadKey::Breve,
            "dead_abovedot" => DeadKey::DotAbove,
            "dead_diaeresis" => DeadKey::Diaeresis,
            "dead_abovering" => DeadKey::Ring,
            "dead_doubleacute" => DeadKey::DoubleAcute,
            "dead_caron" => DeadKey::Caron,
            "dead_cedilla" => DeadKey::Cedilla,
            "dead_ogonek" => DeadKey::Ogonek,
            "dead_stroke" => DeadKey::Stroke,
            _ => return None,
        })
    }

    /// Windows `WM_DEADCHAR` character → dead key.
    pub fn from_dead_char(c: char) -> Option<Self> {
        Some(match c {
            '´' | '\'' => DeadKey::Acute,
            '`' => DeadKey::Grave,
            '^' => DeadKey::Circumflex,
            '~' => DeadKey::Tilde,
            '¨' | '"' => DeadKey::Diaeresis,
            '¸' => DeadKey::Cedilla,
            '˚' => DeadKey::Ring,
            '¯' => DeadKey::Macron,
            '˘' => DeadKey::Breve,
            '˛' => DeadKey::Ogonek,
            'ˇ' => DeadKey::Caron,
            '˝' => DeadKey::DoubleAcute,
            '˙' => DeadKey::DotAbove,
            _ => return None,
        })
    }

    /// Compose with the following character. `None` when the pair has
    /// no composed form (caller then emits accent + char, matching
    /// Xlib compose behavior). Space yields the accent itself.
    pub fn compose(self, c: char) -> Option<char> {
        if c == ' ' {
            return Some(match self {
                DeadKey::Acute => '´',
                DeadKey::Grave => '`',
                DeadKey::Circumflex => '^',
                DeadKey::Tilde => '~',
                DeadKey::Diaeresis => '¨',
                DeadKey::Cedilla => '¸',
                DeadKey::Ring => '˚',
                DeadKey::Macron => '¯',
                DeadKey::Breve => '˘',
                DeadKey::Ogonek => '˛',
                DeadKey::Caron => 'ˇ',
                DeadKey::DoubleAcute => '˝',
                DeadKey::DotAbove => '˙',
                DeadKey::Stroke => '/',
            });
        }
        // (base, composed) tables per accent, Latin-1 + Latin Extended-A
        // coverage matching the X11 Compose file's common entries.
        let table: &[(char, char)] = match self {
            DeadKey::Acute => &[
                ('a', 'á'),
                ('e', 'é'),
                ('i', 'í'),
                ('o', 'ó'),
                ('u', 'ú'),
                ('y', 'ý'),
                ('c', 'ć'),
                ('l', 'ĺ'),
                ('n', 'ń'),
                ('r', 'ŕ'),
                ('s', 'ś'),
                ('z', 'ź'),
                ('g', 'ǵ'),
                ('A', 'Á'),
                ('E', 'É'),
                ('I', 'Í'),
                ('O', 'Ó'),
                ('U', 'Ú'),
                ('Y', 'Ý'),
                ('C', 'Ć'),
                ('L', 'Ĺ'),
                ('N', 'Ń'),
                ('R', 'Ŕ'),
                ('S', 'Ś'),
                ('Z', 'Ź'),
                ('G', 'Ǵ'),
            ],
            DeadKey::Grave => &[
                ('a', 'à'),
                ('e', 'è'),
                ('i', 'ì'),
                ('o', 'ò'),
                ('u', 'ù'),
                ('n', 'ǹ'),
                ('w', 'ẁ'),
                ('y', 'ỳ'),
                ('A', 'À'),
                ('E', 'È'),
                ('I', 'Ì'),
                ('O', 'Ò'),
                ('U', 'Ù'),
                ('N', 'Ǹ'),
                ('W', 'Ẁ'),
                ('Y', 'Ỳ'),
            ],
            DeadKey::Circumflex => &[
                ('a', 'â'),
                ('e', 'ê'),
                ('i', 'î'),
                ('o', 'ô'),
                ('u', 'û'),
                ('c', 'ĉ'),
                ('g', 'ĝ'),
                ('h', 'ĥ'),
                ('j', 'ĵ'),
                ('s', 'ŝ'),
                ('y', 'ŷ'),
                ('w', 'ŵ'),
                ('A', 'Â'),
                ('E', 'Ê'),
                ('I', 'Î'),
                ('O', 'Ô'),
                ('U', 'Û'),
                ('C', 'Ĉ'),
                ('G', 'Ĝ'),
                ('H', 'Ĥ'),
                ('J', 'Ĵ'),
                ('S', 'Ŝ'),
                ('Y', 'Ŷ'),
                ('W', 'Ŵ'),
            ],
            DeadKey::Tilde => &[
                ('a', 'ã'),
                ('e', 'ẽ'),
                ('i', 'ĩ'),
                ('o', 'õ'),
                ('u', 'ũ'),
                ('n', 'ñ'),
                ('y', 'ỹ'),
                ('A', 'Ã'),
                ('E', 'Ẽ'),
                ('I', 'Ĩ'),
                ('O', 'Õ'),
                ('U', 'Ũ'),
                ('N', 'Ñ'),
                ('Y', 'Ỹ'),
            ],
            DeadKey::Diaeresis => &[
                ('a', 'ä'),
                ('e', 'ë'),
                ('i', 'ï'),
                ('o', 'ö'),
                ('u', 'ü'),
                ('y', 'ÿ'),
                ('h', 'ḧ'),
                ('t', 'ẗ'),
                ('w', 'ẅ'),
                ('x', 'ẍ'),
                ('A', 'Ä'),
                ('E', 'Ë'),
                ('I', 'Ï'),
                ('O', 'Ö'),
                ('U', 'Ü'),
                ('Y', 'Ÿ'),
                ('H', 'Ḧ'),
                ('W', 'Ẅ'),
                ('X', 'Ẍ'),
            ],
            DeadKey::Cedilla => &[
                ('c', 'ç'),
                ('s', 'ş'),
                ('t', 'ţ'),
                ('g', 'ģ'),
                ('k', 'ķ'),
                ('l', 'ļ'),
                ('n', 'ņ'),
                ('r', 'ŗ'),
                ('C', 'Ç'),
                ('S', 'Ş'),
                ('T', 'Ţ'),
                ('G', 'Ģ'),
                ('K', 'Ķ'),
                ('L', 'Ļ'),
                ('N', 'Ņ'),
                ('R', 'Ŗ'),
            ],
            DeadKey::Ring => &[('a', 'å'), ('u', 'ů'), ('A', 'Å'), ('U', 'Ů')],
            DeadKey::Macron => &[
                ('a', 'ā'),
                ('e', 'ē'),
                ('i', 'ī'),
                ('o', 'ō'),
                ('u', 'ū'),
                ('y', 'ȳ'),
                ('A', 'Ā'),
                ('E', 'Ē'),
                ('I', 'Ī'),
                ('O', 'Ō'),
                ('U', 'Ū'),
                ('Y', 'Ȳ'),
            ],
            DeadKey::Breve => &[
                ('a', 'ă'),
                ('e', 'ĕ'),
                ('g', 'ğ'),
                ('i', 'ĭ'),
                ('o', 'ŏ'),
                ('u', 'ŭ'),
                ('A', 'Ă'),
                ('E', 'Ĕ'),
                ('G', 'Ğ'),
                ('I', 'Ĭ'),
                ('O', 'Ŏ'),
                ('U', 'Ŭ'),
            ],
            DeadKey::Ogonek => &[
                ('a', 'ą'),
                ('e', 'ę'),
                ('i', 'į'),
                ('o', 'ǫ'),
                ('u', 'ų'),
                ('A', 'Ą'),
                ('E', 'Ę'),
                ('I', 'Į'),
                ('O', 'Ǫ'),
                ('U', 'Ų'),
            ],
            DeadKey::Caron => &[
                ('c', 'č'),
                ('d', 'ď'),
                ('e', 'ě'),
                ('l', 'ľ'),
                ('n', 'ň'),
                ('r', 'ř'),
                ('s', 'š'),
                ('t', 'ť'),
                ('z', 'ž'),
                ('a', 'ǎ'),
                ('i', 'ǐ'),
                ('o', 'ǒ'),
                ('u', 'ǔ'),
                ('g', 'ǧ'),
                ('C', 'Č'),
                ('D', 'Ď'),
                ('E', 'Ě'),
                ('L', 'Ľ'),
                ('N', 'Ň'),
                ('R', 'Ř'),
                ('S', 'Š'),
                ('T', 'Ť'),
                ('Z', 'Ž'),
                ('A', 'Ǎ'),
                ('I', 'Ǐ'),
                ('O', 'Ǒ'),
                ('U', 'Ǔ'),
                ('G', 'Ǧ'),
            ],
            DeadKey::DoubleAcute => &[('o', 'ő'), ('u', 'ű'), ('O', 'Ő'), ('U', 'Ű')],
            DeadKey::DotAbove => &[
                ('c', 'ċ'),
                ('e', 'ė'),
                ('g', 'ġ'),
                ('i', 'i'),
                ('z', 'ż'),
                ('a', 'ȧ'),
                ('o', 'ȯ'),
                ('C', 'Ċ'),
                ('E', 'Ė'),
                ('G', 'Ġ'),
                ('I', 'İ'),
                ('Z', 'Ż'),
                ('A', 'Ȧ'),
                ('O', 'Ȯ'),
            ],
            DeadKey::Stroke => &[
                ('d', 'đ'),
                ('h', 'ħ'),
                ('l', 'ł'),
                ('o', 'ø'),
                ('t', 'ŧ'),
                ('D', 'Đ'),
                ('H', 'Ħ'),
                ('L', 'Ł'),
                ('O', 'Ø'),
                ('T', 'Ŧ'),
            ],
        };
        table
            .iter()
            .find(|(base, _)| *base == c)
            .map(|(_, out)| *out)
    }
}

/// Stateful compose handling for backends that receive raw dead keys
/// (Wayland without text-input, X11 without XIM/locale compose).
/// Feed keys; it tells the backend what to emit.
#[derive(Clone, Copy, Debug, Default)]
pub struct ComposeState {
    pending: Option<DeadKey>,
}

/// What a backend should do after feeding a character to
/// [`ComposeState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComposeOutcome {
    /// Nothing to emit; a dead key is pending (show `preedit`).
    Pending(Composition),
    /// Emit this committed text and clear any preedit.
    Commit(String),
    /// Not composing: emit the character as ordinary text.
    Pass(char),
}

impl ComposeState {
    pub fn is_composing(&self) -> bool {
        self.pending.is_some()
    }

    pub fn cancel(&mut self) {
        self.pending = None;
    }

    /// A dead key was pressed. If one was already pending, the first
    /// accent commits and the new one becomes pending (Xlib
    /// behavior for ´´ → ´ then composing again is IME-dependent;
    /// committing the accent is the least surprising).
    pub fn dead_key(&mut self, key: DeadKey) -> ComposeOutcome {
        match self.pending.replace(key) {
            Some(prev) => ComposeOutcome::Commit(prev.accent().to_string()),
            None => ComposeOutcome::Pending(Composition::new(
                key.accent().to_string(),
                key.accent().len_utf8(),
            )),
        }
    }

    /// A printable character was typed.
    pub fn character(&mut self, c: char) -> ComposeOutcome {
        match self.pending.take() {
            None => ComposeOutcome::Pass(c),
            Some(dead) => match dead.compose(c) {
                Some(composed) => ComposeOutcome::Commit(composed.to_string()),
                None => {
                    // No composed form: accent + char, like Xlib.
                    let mut s = String::new();
                    s.push(dead.accent());
                    s.push(c);
                    ComposeOutcome::Commit(s)
                }
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Wayland zwp_text_input_v3 double-buffered state
// ---------------------------------------------------------------------------

/// `zwp_text_input_v3` state machine. The compositor sends
/// `preedit_string` / `commit_string` / `delete_surrounding_text`
/// events followed by `done(serial)`; changes apply atomically on
/// `done`, and only when the serial matches the number of `commit`
/// requests we have sent (stale `done`s are ignored). This struct
/// implements that bookkeeping; the backend feeds it wire events and
/// applies the returned [`TextInputUpdate`].
#[derive(Clone, Debug, Default)]
pub struct TextInputV3State {
    /// Number of `commit` requests sent by us (the serial space).
    pub commits_sent: u32,
    pending_preedit: Option<Option<Composition>>,
    pending_commit: Option<String>,
    pending_delete: Option<(u32, u32)>,
    pub active: bool,
    pub preedit: Option<Composition>,
}

/// One atomic text-input update to apply to the focused field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextInputUpdate {
    /// Delete this many bytes before / after the cursor first.
    pub delete_before: u32,
    pub delete_after: u32,
    /// Committed text to insert (replaces the preedit).
    pub commit: Option<String>,
    /// New preedit to display (`None` inside = cleared). Outer
    /// `None` = unchanged.
    pub preedit: Option<Option<Composition>>,
}

impl TextInputV3State {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enter(&mut self) {
        self.active = true;
    }

    pub fn leave(&mut self) -> TextInputUpdate {
        self.active = false;
        self.preedit = None;
        self.pending_preedit = None;
        self.pending_commit = None;
        self.pending_delete = None;
        TextInputUpdate {
            preedit: Some(None),
            ..Default::default()
        }
    }

    /// We sent a `commit` request; returns its serial.
    pub fn note_commit_sent(&mut self) -> u32 {
        self.commits_sent = self.commits_sent.wrapping_add(1);
        self.commits_sent
    }

    pub fn preedit_string(&mut self, text: Option<String>, cursor_begin: i32, cursor_end: i32) {
        let comp = text.filter(|t| !t.is_empty()).map(|t| {
            // Cursor offsets are byte offsets into the preedit;
            // -1/-1 means "hide cursor" → park it at the end.
            let cursor = if cursor_begin < 0 {
                t.len()
            } else {
                snap_to_boundary(&t, (cursor_begin as usize).min(t.len()))
            };
            let mut c = Composition::new(t, cursor);
            if cursor_end > cursor_begin && cursor_begin >= 0 {
                let end = snap_to_boundary(&c.text, (cursor_end as usize).min(c.text.len()));
                if end > cursor {
                    c.selection = Some((cursor, end));
                }
            }
            c
        });
        self.pending_preedit = Some(comp);
    }

    pub fn commit_string(&mut self, text: Option<String>) {
        // Oversize commits are refused whole, never truncated into
        // a different document than the IME sent.
        self.pending_commit = text.filter(|t| !t.is_empty() && t.len() <= MAX_COMMIT_BYTES);
    }

    pub fn delete_surrounding(&mut self, before: u32, after: u32) {
        self.pending_delete = Some((
            before.min(MAX_DELETE_SURROUNDING),
            after.min(MAX_DELETE_SURROUNDING),
        ));
    }

    /// `done(serial)`: apply pending state if the serial is current.
    /// Per spec, a serial that doesn't match our commit count means
    /// the update answers a stale state and must be discarded.
    pub fn done(&mut self, serial: u32) -> Option<TextInputUpdate> {
        let preedit = self.pending_preedit.take();
        let commit = self.pending_commit.take();
        let delete = self.pending_delete.take();
        if serial != self.commits_sent {
            return None;
        }
        if let Some(p) = &preedit {
            self.preedit = p.clone();
        }
        let (delete_before, delete_after) = delete.unwrap_or((0, 0));
        Some(TextInputUpdate {
            delete_before,
            delete_after,
            commit,
            preedit,
        })
    }
}

// ---------------------------------------------------------------------------
// Windows CANDIDATELIST parsing
// ---------------------------------------------------------------------------

/// Parse a Windows `CANDIDATELIST` buffer (as returned by
/// `ImmGetCandidateListW`) into [`Candidates`]. Layout: six `DWORD`s
/// (size, style, count, selection, page start, page size) followed
/// by `count` `DWORD` offsets from the buffer start to NUL-terminated
/// UTF-16 strings. Pure, so it is tested on Linux with a synthetic
/// buffer even though the IMM calls themselves are Windows-only.
pub fn parse_candidate_list(bytes: &[u8]) -> Option<Candidates> {
    fn dword(bytes: &[u8], index: usize) -> Option<u32> {
        let off = index * 4;
        let slice = bytes.get(off..off + 4)?;
        Some(u32::from_le_bytes(slice.try_into().ok()?))
    }
    let size = dword(bytes, 0)? as usize;
    let _style = dword(bytes, 1)?;
    let count = dword(bytes, 2)? as usize;
    let selection = dword(bytes, 3)? as usize;
    let page_start = dword(bytes, 4)? as usize;
    let page_size = dword(bytes, 5)? as usize;
    if count > MAX_CANDIDATES {
        return None;
    }
    // Selection/page indices must name real candidates; clamping a
    // lying header would highlight a choice the IME never made.
    if count == 0 {
        if selection != 0 || page_start != 0 {
            return None;
        }
    } else if selection >= count || page_start >= count {
        return None;
    }
    // The declared size bounds the whole structure: it must cover
    // the header + offset table and fit inside the buffer we were
    // handed (a lying size previously let offsets point into the
    // header/offset table and read them as candidate text).
    let table_end = 24usize.checked_add(count.checked_mul(4)?)?;
    if size < table_end || size > bytes.len() {
        return None;
    }
    let bytes = &bytes[..size];
    let mut items = Vec::with_capacity(count);
    for i in 0..count {
        let offset = dword(bytes, 6 + i)? as usize;
        if offset < table_end || offset >= size || offset % 2 != 0 {
            return None;
        }
        let mut units = Vec::new();
        let mut pos = offset;
        loop {
            let unit = u16::from_le_bytes(bytes.get(pos..pos + 2)?.try_into().ok()?);
            if unit == 0 {
                break;
            }
            units.push(unit);
            pos += 2;
            if units.len() * 2 > MAX_CANDIDATE_BYTES {
                return None;
            }
        }
        // Strict identity: lone surrogates are not lossily
        // rewritten, and empty/control/format candidates are not
        // choices a user can pick.
        let text = String::from_utf16(&units).ok()?;
        if text.is_empty()
            || text
                .chars()
                .any(|c| c.is_control() || crate::dnd::is_format_char(c))
        {
            return None;
        }
        items.push(text);
    }
    Some(
        Candidates {
            selected: selection.min(count.saturating_sub(1)),
            page_start: page_start.min(count),
            page_size: page_size.min(MAX_CANDIDATES),
            items,
        }
        .normalized(),
    )
}

/// Windows IMM composition attributes (`GCS_COMPATTR` bytes): find
/// the byte range of the *target* clause (the part being converted,
/// `ATTR_TARGET_CONVERTED`=1 / `ATTR_TARGET_NOTCONVERTED`=3) inside
/// the composition string, for the highlighted underline.
pub fn imm_target_clause(comp: &str, attrs: &[u8]) -> Option<(usize, usize)> {
    // One attribute byte per UTF-16 code unit of the composition,
    // exactly: a short/long attr array describes a different
    // string than the one being highlighted.
    if attrs.len() != comp.encode_utf16().count() {
        return None;
    }
    let mut unit_index = 0usize;
    let mut start: Option<usize> = None;
    let mut end = 0usize;
    let mut closed = false;
    for (byte, ch) in comp.char_indices() {
        // Both units of a surrogate pair must agree on target-ness.
        let target = |u: usize| matches!(attrs[u], 1 | 3);
        let is_target = target(unit_index);
        if ch.len_utf16() == 2 && target(unit_index + 1) != is_target {
            return None;
        }
        if is_target {
            if closed {
                return None; // non-contiguous clauses, do not merge
            }
            if start.is_none() {
                start = Some(byte);
            }
            end = byte + ch.len_utf8();
        } else if start.is_some() {
            closed = true;
        }
        unit_index += ch.len_utf16();
    }
    start.map(|s| (s, end))
}

// ---------------------------------------------------------------------------
// X11 Xft.dpi resource parsing
// ---------------------------------------------------------------------------

/// Extract `Xft.dpi` from an X resource database string (the
/// `RESOURCE_MANAGER` root property). GNOME/KDE set this to
/// `96 * scale` (120 at 125%, 144 at 150%); it is the de-facto X11
/// fractional-scale signal. Returns the scale factor.
pub fn parse_xft_dpi(resources: &str) -> Option<f32> {
    // Exact ASCII grammar (proof149): split on LF only so a
    // CR stays in the value and fails canonical parsing, no
    // Unicode trim-repair of padded spellings, and only
    // space/tab may surround the colon.
    for line in resources.split('\n') {
        let Some(rest) = line.strip_prefix("Xft.dpi") else {
            continue;
        };
        let rest = rest.trim_start_matches([' ', '\t']);
        let Some(value) = rest.strip_prefix(':') else {
            continue; // a different resource (Xft.dpix etc.)
        };
        // First Xft.dpi declaration wins: an appended duplicate
        // must not override it, and a bogus first value is not
        // rescued by a later one. Canonical decimal only
        // (no sign, no exponent).
        let value = value.trim_matches([' ', '\t']);
        let canonical = !value.is_empty()
            && value.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && value.matches('.').count() <= 1
            && value.bytes().next().is_some_and(|b| b.is_ascii_digit())
            // No trailing-dot ("96.") or leading-zero ("096")
            // second spellings; "96.0" stays valid.
            && !value.ends_with('.')
            && !(value.len() > 1 && value.starts_with('0') && !value.starts_with("0."));
        if !canonical {
            return None;
        }
        let dpi: f32 = value.parse().ok()?;
        let scale = dpi / 96.0;
        return (dpi.is_finite() && (0.25..=8.0).contains(&scale)).then_some(scale);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composition_cursor_snaps() {
        let c = Composition::new("にほん", 4); // inside 2nd char
        assert_eq!(c.cursor, 3);
        let c = Composition::new("abc", 99);
        assert_eq!(c.cursor, 3);
    }

    #[test]
    fn xim_edit_replaces_char_range() {
        let mut c = Composition::new("にほ", 6);
        // Append ん at char 2.
        c.apply_xim_edit(2, 0, "ん", 3);
        assert_eq!(c.text, "にほん");
        assert_eq!(c.cursor, 9);
        // Replace chars 0..3 with kanji (conversion).
        c.apply_xim_edit(0, 3, "日本", 2);
        assert_eq!(c.text, "日本");
        assert_eq!(c.cursor, 6);
        // Out-of-range edits clamp instead of panicking.
        c.apply_xim_edit(-5, 99, "x", 99);
        assert_eq!(c.text, "x");
        assert_eq!(c.cursor, 1);
        // Delete everything.
        c.apply_xim_edit(0, 1, "", 0);
        assert!(c.is_empty());
    }

    #[test]
    fn candidates_paging_and_wrap() {
        let mut c = Candidates {
            items: (0..12).map(|i| format!("cand{i}")).collect(),
            selected: 0,
            page_start: 0,
            page_size: 5,
        };
        assert_eq!(c.page().len(), 5);
        assert_eq!(c.move_selection(1), Some(1));
        assert_eq!(c.move_selection(-2), Some(11)); // wraps
        assert_eq!(c.page_start, 7); // page follows selection
        assert_eq!(c.page()[4], (11, "cand11", true));
        assert_eq!(c.move_selection(1), Some(0));
        assert_eq!(c.page_start, 0);
        let mut empty = Candidates::default();
        assert_eq!(empty.move_selection(1), None);
        assert!(empty.page().is_empty());
    }

    #[test]
    fn utf16_offsets() {
        let s = "a😀b"; // a=1 unit, 😀=2 units/4 bytes, b
        assert_eq!(utf16_to_byte(s, 0), 0);
        assert_eq!(utf16_to_byte(s, 1), 1);
        assert_eq!(utf16_to_byte(s, 2), 1); // inside surrogate pair
        assert_eq!(utf16_to_byte(s, 3), 5);
        assert_eq!(utf16_to_byte(s, 99), s.len());
        assert_eq!(byte_to_utf16(s, 5), 3);
        assert_eq!(byte_to_utf16(s, 6), 4);
        assert_eq!(byte_to_utf16("にほん", 6), 2);
    }

    #[test]
    fn dead_key_compose_table() {
        assert_eq!(DeadKey::Acute.compose('e'), Some('é'));
        assert_eq!(DeadKey::Acute.compose('E'), Some('É'));
        assert_eq!(DeadKey::Diaeresis.compose('u'), Some('ü'));
        assert_eq!(DeadKey::Cedilla.compose('c'), Some('ç'));
        assert_eq!(DeadKey::Tilde.compose('n'), Some('ñ'));
        assert_eq!(DeadKey::Caron.compose('s'), Some('š'));
        assert_eq!(DeadKey::Acute.compose(' '), Some('´'));
        assert_eq!(DeadKey::Acute.compose('q'), None);
        assert_eq!(DeadKey::from_x11_keysym(0xfe51), Some(DeadKey::Acute));
        assert_eq!(
            DeadKey::from_keysym_name("dead_diaeresis"),
            Some(DeadKey::Diaeresis)
        );
        assert_eq!(DeadKey::from_dead_char('^'), Some(DeadKey::Circumflex));
    }

    #[test]
    fn compose_state_flow() {
        let mut cs = ComposeState::default();
        assert_eq!(cs.character('a'), ComposeOutcome::Pass('a'));
        match cs.dead_key(DeadKey::Acute) {
            ComposeOutcome::Pending(p) => assert_eq!(p.text, "´"),
            other => panic!("expected pending, got {other:?}"),
        }
        assert!(cs.is_composing());
        assert_eq!(cs.character('e'), ComposeOutcome::Commit("é".into()));
        assert!(!cs.is_composing());
        // Uncomposable pair falls back to accent + char.
        cs.dead_key(DeadKey::Acute);
        assert_eq!(cs.character('q'), ComposeOutcome::Commit("´q".into()));
        // Dead key after dead key commits the first accent.
        cs.dead_key(DeadKey::Grave);
        assert_eq!(
            cs.dead_key(DeadKey::Acute),
            ComposeOutcome::Commit("`".into())
        );
        assert!(cs.is_composing());
        cs.cancel();
        assert!(!cs.is_composing());
    }

    #[test]
    fn text_input_v3_atomic_done() {
        let mut ti = TextInputV3State::new();
        ti.enter();
        let serial = ti.note_commit_sent();
        ti.preedit_string(Some("にほ".into()), 6, 6);
        // Nothing applies before done.
        assert!(ti.preedit.is_none());
        let update = ti.done(serial).expect("current serial applies");
        assert_eq!(update.preedit.unwrap().unwrap().text, "にほ");
        assert_eq!(ti.preedit.as_ref().unwrap().cursor, 6);

        // Commit + clear preedit atomically.
        ti.commit_string(Some("日本".into()));
        ti.preedit_string(None, -1, -1);
        let update = ti.done(serial).unwrap();
        assert_eq!(update.commit.as_deref(), Some("日本"));
        assert_eq!(update.preedit, Some(None));

        // Stale serial: discarded entirely.
        ti.preedit_string(Some("x".into()), 1, 1);
        assert!(ti.done(serial + 5).is_none());
        assert!(ti.preedit.is_none());

        // Delete-surrounding rides along.
        ti.delete_surrounding(3, 0);
        let update = ti.done(serial).unwrap();
        assert_eq!((update.delete_before, update.delete_after), (3, 0));

        // Leave clears.
        ti.preedit_string(Some("y".into()), 1, 1);
        let _ = ti.done(serial);
        let update = ti.leave();
        assert_eq!(update.preedit, Some(None));
        assert!(!ti.active);
    }

    #[test]
    fn text_input_v3_preedit_cursor_selection() {
        let mut ti = TextInputV3State::new();
        ti.preedit_string(Some("かんじ".into()), 0, 6);
        let update = ti.done(0).unwrap();
        let comp = update.preedit.unwrap().unwrap();
        assert_eq!(comp.cursor, 0);
        assert_eq!(comp.selection, Some((0, 6)));
        // Hidden cursor (-1) parks at end.
        ti.preedit_string(Some("ab".into()), -1, -1);
        let comp = ti.done(0).unwrap().preedit.unwrap().unwrap();
        assert_eq!(comp.cursor, 2);
        assert_eq!(comp.selection, None);
    }

    #[test]
    fn candidate_list_parse() {
        // Build a synthetic CANDIDATELIST: 3 candidates.
        let strings: Vec<Vec<u16>> = ["日本", "二本", "にほん"]
            .iter()
            .map(|s| s.encode_utf16().chain([0]).collect())
            .collect();
        let header = 6 * 4 + 3 * 4;
        let mut offsets = Vec::new();
        let mut pos = header;
        for s in &strings {
            offsets.push(pos as u32);
            pos += s.len() * 2;
        }
        let mut bytes = Vec::new();
        for v in [pos as u32, 0, 3, 1, 0, 9] {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        for o in &offsets {
            bytes.extend_from_slice(&o.to_le_bytes());
        }
        for s in &strings {
            for u in s {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
        }
        let c = parse_candidate_list(&bytes).expect("parses");
        assert_eq!(c.items, vec!["日本", "二本", "にほん"]);
        assert_eq!(c.selected, 1);
        assert_eq!(c.page_size, 9);
        assert!(parse_candidate_list(&bytes[..10]).is_none());
        assert!(parse_candidate_list(&[]).is_none());
    }

    #[test]
    fn imm_target_clause_range() {
        // にほん with ほん targeted (attrs 0,1,1).
        assert_eq!(imm_target_clause("にほん", &[0, 1, 1]), Some((3, 9)));
        assert_eq!(imm_target_clause("abc", &[0, 0, 0]), None);
        assert_eq!(imm_target_clause("abc", &[3, 3, 0]), Some((0, 2)));
    }

    #[test]
    fn xft_dpi_parse() {
        assert_eq!(parse_xft_dpi("Xft.dpi:\t144\n"), Some(1.5));
        assert_eq!(
            parse_xft_dpi("Xft.antialias: 1\nXft.dpi: 120\n"),
            Some(1.25)
        );
        assert_eq!(parse_xft_dpi("Xft.dpi:96"), Some(1.0));
        assert_eq!(parse_xft_dpi(""), None);
        assert_eq!(parse_xft_dpi("Xft.dpi: banana\n"), None);
        // Not a prefix match on a longer key.
        assert_eq!(parse_xft_dpi("Xft.dpiScale: 144\n"), None);
    }

    #[test]
    fn hostile_ime_inputs_do_not_panic_or_overflow() {
        let mut comp = Composition::new("hello", 5);
        comp.apply_xim_edit(1, i32::MAX, "X", i32::MAX);
        comp.apply_xim_edit(i32::MIN, i32::MIN, "Y", i32::MIN);
        assert!(comp.text.len() <= MAX_COMPOSITION_BYTES);
        let big = Composition::new("x".repeat(MAX_COMPOSITION_BYTES * 2), usize::MAX);
        assert_eq!(big.text.len(), MAX_COMPOSITION_BYTES);
        assert!(big.cursor <= big.text.len());
        let mut cands = Candidates {
            items: vec!["a".into(), "b".into()],
            selected: usize::MAX,
            page_start: usize::MAX,
            page_size: usize::MAX,
        };
        assert_eq!(cands.move_selection(i32::MAX), Some(0));
        assert_eq!(cands.move_selection(i32::MIN), Some(0));
        let mut state = TextInputV3State::new();
        state.commit_string(Some("x".repeat(MAX_COMMIT_BYTES + 1)));
        state.delete_surrounding(u32::MAX, u32::MAX);
        let update = state.done(0).unwrap();
        assert_eq!(update.commit, None);
        assert_eq!(update.delete_before, MAX_DELETE_SURROUNDING);
        assert_eq!(parse_xft_dpi("Xft.dpi: 1e999"), None);
        assert_eq!(parse_xft_dpi("Xft.dpi: inf"), None);
        assert_eq!(parse_xft_dpi("Xft.dpi: 144"), Some(1.5));
        assert_eq!(parse_xft_dpi("Xft.dpi: 100000"), None);
    }

    #[test]
    fn candidate_list_size_and_offsets_validated() {
        // Minimal valid list: 1 candidate "a".
        let mut buf = vec![0u8; 24 + 4 + 4];
        let put = |buf: &mut [u8], idx: usize, v: u32| {
            buf[idx * 4..idx * 4 + 4].copy_from_slice(&v.to_le_bytes());
        };
        let buf_len = buf.len() as u32;
        put(&mut buf, 0, buf_len);
        put(&mut buf, 2, 1); // count
        put(&mut buf, 6, 28); // offset of string
        buf[28] = b'a';
        let parsed = parse_candidate_list(&buf).unwrap();
        assert_eq!(parsed.items, vec!["a".to_string()]);
        // Lying size (smaller than table) and offset into header.
        let mut bad = buf.clone();
        put(&mut bad, 0, 10);
        assert!(parse_candidate_list(&bad).is_none());
        let mut bad = buf.clone();
        put(&mut bad, 6, 0);
        assert!(parse_candidate_list(&bad).is_none());
        let mut bad = buf.clone();
        put(&mut bad, 0, u32::MAX);
        assert!(parse_candidate_list(&bad).is_none());
        // Truncations at every length never panic.
        for len in 0..buf.len() {
            let _ = parse_candidate_list(&buf[..len]);
        }
    }
}

#[cfg(test)]
mod proof40_tests {
    use super::*;
    #[test]
    fn proof40_xft_dpi_first_wins_and_canonical() {
        // Appended duplicate must not override the first declaration,
        // and a bogus first value is not rescued by a later one.
        assert_eq!(parse_xft_dpi("Xft.dpi: 96\nXft.dpi: 192\n"), Some(1.0));
        assert_eq!(parse_xft_dpi("Xft.dpi: bogus\nXft.dpi: 192\n"), None);
        assert_eq!(parse_xft_dpi("Xft.dpi: +96\n"), None);
        assert_eq!(parse_xft_dpi("Xft.dpi: 9.6e1\n"), None);
        assert_eq!(parse_xft_dpi("Xft.dpi: 120\n"), Some(1.25));
    }
}

#[cfg(test)]
mod proof52_tests {
    use super::*;
    fn candidate_buf(selection: u32, page_start: u32, units: &[u16]) -> Vec<u8> {
        // One candidate at offset 28.
        let size = 28 + (units.len() + 1) * 2;
        let mut buf = vec![0u8; size];
        let put = |buf: &mut [u8], idx: usize, v: u32| {
            buf[idx * 4..idx * 4 + 4].copy_from_slice(&v.to_le_bytes());
        };
        put(&mut buf, 0, size as u32);
        put(&mut buf, 2, 1);
        put(&mut buf, 3, selection);
        put(&mut buf, 4, page_start);
        put(&mut buf, 6, 28);
        for (i, u) in units.iter().enumerate() {
            buf[28 + i * 2..30 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        buf
    }
    #[test]
    fn proof52_candidate_list_strict_identity_and_indices() {
        assert!(parse_candidate_list(&candidate_buf(0, 0, &[0x61])).is_some());
        // Lone surrogate is lossily rewritten today; refuse instead.
        assert!(parse_candidate_list(&candidate_buf(0, 0, &[0xD800])).is_none());
        // Empty / control / format-char candidates are not choices.
        assert!(parse_candidate_list(&candidate_buf(0, 0, &[])).is_none());
        assert!(parse_candidate_list(&candidate_buf(0, 0, &[0x61, 0x0A])).is_none());
        assert!(parse_candidate_list(&candidate_buf(0, 0, &[0x202E, 0x61])).is_none());
        // Out-of-range selection/page are clamped into a false
        // highlight today; refuse the lying header.
        assert!(parse_candidate_list(&candidate_buf(1, 0, &[0x61])).is_none());
        assert!(parse_candidate_list(&candidate_buf(0, 1, &[0x61])).is_none());
        // Odd (unaligned) string offset.
        let mut buf = candidate_buf(0, 0, &[0x61]);
        buf[24..28].copy_from_slice(&29u32.to_le_bytes());
        assert!(parse_candidate_list(&buf).is_none());
    }
    #[test]
    fn proof52_imm_target_clause_exact_attrs() {
        // Attribute count must match UTF-16 length exactly.
        assert_eq!(imm_target_clause("abc", &[1, 1]), None);
        assert_eq!(imm_target_clause("abc", &[1, 1, 0, 0]), None);
        // Non-contiguous target clauses must not merge over the
        // non-target middle.
        assert_eq!(imm_target_clause("abc", &[1, 0, 1]), None);
        // Surrogate pair: both units must agree.
        assert_eq!(imm_target_clause("\u{1F600}a", &[1, 0, 0]), None);
        assert_eq!(imm_target_clause("\u{1F600}a", &[1, 1, 0]), Some((0, 4)));
        assert_eq!(imm_target_clause("abc", &[0, 1, 1]), Some((1, 3)));
    }
}

#[cfg(test)]
mod proof125_tests {
    use super::*;
    #[test]
    fn proof125_xft_dpi_canonical_decimal() {
        assert_eq!(parse_xft_dpi("Xft.dpi: 96.\n"), None);
        assert_eq!(parse_xft_dpi("Xft.dpi: 096\n"), None);
        assert_eq!(parse_xft_dpi("Xft.dpi: 96.0\n"), Some(1.0));
        assert_eq!(parse_xft_dpi("Xft.dpi: 144\n"), Some(1.5));
    }
}

#[cfg(test)]
mod proof149_tests {
    use super::*;
    #[test]
    fn proof149_xft_dpi_ascii_grammar_only() {
        // Pins: ASCII space/tab around the colon and value.
        assert_eq!(parse_xft_dpi("Xft.dpi:\t144\n"), Some(1.5));
        assert_eq!(parse_xft_dpi("Xft.dpi : 144\n"), Some(1.5));
        // Unicode padding / form-feed / CR are not X-resource
        // whitespace; trim-repairing them mints a scale from a
        // spelling xrdb never wrote.
        for res in [
            "\u{a0}Xft.dpi: 144\n",
            "Xft.dpi:\u{a0}144\n",
            "Xft.dpi: 144\u{a0}\n",
            "Xft.dpi:\u{c}144\n",
            "Xft.dpi: 144\r\n",
            " Xft.dpi: 144\n",
        ] {
            assert_eq!(parse_xft_dpi(res), None, "{res:?} must be refused");
        }
    }
}
