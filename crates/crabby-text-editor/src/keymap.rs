//! Modal keymap translation planner (Leap-9): Vim and Emacs
//! key sequences translated into neutral editor actions.
//!
//! The editor already has the *targets* of modal editing —
//! text objects (`textobjects.rs`), expand-selection, marks,
//! folding chords in the GUI — but no model of the key
//! languages themselves: a user (or an agent, or a settings
//! importer) could not ask "what would `3dw`, `ci"`, `C-x C-s`
//! or `M-%` do here?" without a modal GUI existing first.
//! This module is that translation layer as pure logic:
//!
//! - [`KeyStroke`] / [`KeySequence`]: parse and canonically
//!   format strokes in the notations people actually write
//!   (`Ctrl+Shift+P`, `C-x`, `M-x`, `<Esc>`, `<C-r>`, `S-Tab`),
//!   with prefix tests for chord handling.
//! - [`plan_vim`]: a Vim normal/visual/insert/command-line
//!   state machine over a typed sequence — counts, registers,
//!   operators (`d`/`y`/`c`/`>`/`<`) with motions and text
//!   objects, doubled operators (`dd`), find-char, marks,
//!   macro record/play keys, search and `:` commands. It
//!   returns a *plan* ([`PlannedAction`]s), never edits text.
//! - [`plan_emacs`]: the Emacs chord language — `C-`/`M-`
//!   movement, kill/yank, mark/region, the `C-x` prefix map,
//!   `M-x` command names, incremental-search entry.
//! - [`parse_bindings`] / [`analyze_bindings`]: a small
//!   binding-table format plus conflict analysis (exact
//!   duplicates and prefix shadowing, the two ways a custom
//!   keymap silently breaks), and [`default_bindings`] for
//!   the built-in profiles, which must analyse clean.
//!
//! Honest scope: this is a planner, not a Vim/Emacs emulator.
//! Motions and operators are named, not executed; ex commands
//! are carried as text for the host to interpret; unsupported
//! keys become [`PlannedAction::Unsupported`] with a reason
//! instead of being silently dropped, and an unfinished
//! sequence reports `complete: false` plus what it is waiting
//! for, so a GUI can show the pending state. Counts are
//! capped, sequences are capped, and hostile input (huge
//! counts, unterminated `<…`, control characters) cannot
//! panic or allocate without bound.

/// Most strokes in one parsed key sequence.
pub const MAX_SEQUENCE_STROKES: usize = 64;
/// Most bytes in one sequence / binding-table line input.
pub const MAX_SEQUENCE_BYTES: usize = 1024;
/// Largest repeat count a plan will carry (`9999dw` is the
/// cap; a larger typed count saturates here, it does not
/// wrap or error).
pub const MAX_COUNT: usize = 9_999;
/// Most bindings one table may declare.
pub const MAX_BINDINGS: usize = 512;
/// Most bytes in one binding table.
pub const MAX_BINDING_TABLE_BYTES: usize = 64 * 1024;

/// A non-character key, or a character key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Char(char),
    Enter,
    Escape,
    Tab,
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Space,
    /// Function key F1..=F24.
    F(u8),
}

impl Key {
    /// Canonical display name (`Enter`, `Esc`, `F5`, `a`, …).
    pub fn name(self) -> String {
        match self {
            Key::Char(c) => c.to_string(),
            Key::Enter => "Enter".into(),
            Key::Escape => "Esc".into(),
            Key::Tab => "Tab".into(),
            Key::Backspace => "Backspace".into(),
            Key::Delete => "Delete".into(),
            Key::Left => "Left".into(),
            Key::Right => "Right".into(),
            Key::Up => "Up".into(),
            Key::Down => "Down".into(),
            Key::Home => "Home".into(),
            Key::End => "End".into(),
            Key::PageUp => "PageUp".into(),
            Key::PageDown => "PageDown".into(),
            Key::Space => "Space".into(),
            Key::F(n) => format!("F{n}"),
        }
    }

    fn from_name(name: &str) -> Option<Key> {
        let lower = name.to_ascii_lowercase();
        Some(match lower.as_str() {
            "enter" | "return" | "cr" => Key::Enter,
            "esc" | "escape" => Key::Escape,
            "tab" => Key::Tab,
            "backspace" | "bs" => Key::Backspace,
            "delete" | "del" => Key::Delete,
            "left" => Key::Left,
            "right" => Key::Right,
            "up" => Key::Up,
            "down" => Key::Down,
            "home" => Key::Home,
            "end" => Key::End,
            "pageup" | "pgup" | "prior" => Key::PageUp,
            "pagedown" | "pgdn" | "next" => Key::PageDown,
            "space" | "spc" => Key::Space,
            _ => {
                if let Some(rest) = lower.strip_prefix('f') {
                    // Canonical digits only: `F+5`/`F05` are
                    // aliases Rust's parser accepts (proof9).
                    let canonical = !rest.is_empty()
                        && rest.bytes().all(|b| b.is_ascii_digit())
                        && (rest.len() == 1 || !rest.starts_with('0'));
                    if canonical {
                        if let Ok(n) = rest.parse::<u8>() {
                            if (1..=24).contains(&n) {
                                return Some(Key::F(n));
                            }
                        }
                    }
                }
                return None;
            }
        })
    }
}

/// One key press with modifiers. Normalised on construction:
/// an uppercase letter implies `shift`, and `shift` on a
/// lowercase letter uppercases it, so `A`, `Shift+a` and
/// `S-a` are the same stroke.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyStroke {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub meta: bool,
    pub key: Key,
}

impl KeyStroke {
    pub fn plain(key: Key) -> KeyStroke {
        KeyStroke::new(false, false, false, false, key)
    }

    pub fn new(ctrl: bool, alt: bool, shift: bool, meta: bool, key: Key) -> KeyStroke {
        let (shift, key) = match key {
            Key::Char(c) if c.is_ascii_uppercase() => (true, Key::Char(c)),
            Key::Char(c) if shift && c.is_ascii_lowercase() => {
                (true, Key::Char(c.to_ascii_uppercase()))
            }
            Key::Char(' ') => (shift, Key::Space),
            other => (shift, other),
        };
        KeyStroke {
            ctrl,
            alt,
            shift,
            meta,
            key,
        }
    }

    pub fn is_plain_char(self, c: char) -> bool {
        !self.ctrl && !self.alt && !self.meta && self.key == Key::Char(c)
    }

    /// Canonical form: `Ctrl+Shift+P`, `Alt+x`, `Esc`, `a`.
    pub fn format(self) -> String {
        let mut out = String::new();
        if self.ctrl {
            out.push_str("Ctrl+");
        }
        if self.alt {
            out.push_str("Alt+");
        }
        if self.meta {
            out.push_str("Meta+");
        }
        // Shift is only spelled out when it is not already
        // implied by an uppercase letter — but with Ctrl/Alt
        // held, `Ctrl+P` and `Ctrl+p` are different strokes,
        // so there the Shift must be explicit.
        let implied = !self.ctrl
            && !self.alt
            && !self.meta
            && matches!(self.key, Key::Char(c) if c.is_ascii_uppercase());
        if self.shift && !implied {
            out.push_str("Shift+");
        }
        out.push_str(&self.key.name());
        out
    }

    /// Emacs form: `C-x`, `M-x`, `C-M-%`, `RET`, `SPC`.
    pub fn format_emacs(self) -> String {
        let mut out = String::new();
        if self.ctrl {
            out.push_str("C-");
        }
        if self.alt || self.meta {
            out.push_str("M-");
        }
        match self.key {
            Key::Enter => out.push_str("RET"),
            Key::Escape => out.push_str("ESC"),
            Key::Tab => out.push_str("TAB"),
            Key::Space => out.push_str("SPC"),
            Key::Backspace => out.push_str("DEL"),
            other => out.push_str(&other.name()),
        }
        out
    }
}

/// Parse one stroke: `Ctrl+Shift+P`, `C-x`, `M-%`, `<C-r>`,
/// `<Esc>`, `S-Tab`, `F5`, `a`, `A`, `Space`, `C-Space`,
/// `C-@` (Emacs mark). Modifier words are case-insensitive;
/// `control`/`alt`/`option`/`shift`/`meta`/`super`/`cmd`
/// and the single letters `C`/`M`/`S`/`A` (in `C-` style)
/// are accepted. Errors name the problem, never echo more
/// than the offending token.
pub fn parse_stroke(text: &str) -> Result<KeyStroke, String> {
    let raw = text.trim();
    if raw.is_empty() {
        return Err("empty key stroke".into());
    }
    if raw.len() > 64 {
        return Err("key stroke too long".into());
    }
    // Vim angle notation: <C-r>, <Esc>, <CR>, <Space>.
    let inner = if raw.len() >= 3 && raw.starts_with('<') && raw.ends_with('>') {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };
    // Split modifiers from the key. `+` style and `-` style
    // (Emacs/Vim) both work; a trailing `+`/`-` is the key
    // itself (`Ctrl++`, `M--`).
    let (mut ctrl, mut alt, mut shift, mut meta) = (false, false, false, false);
    let mut rest = inner;
    loop {
        let Some(sep) = rest.find(['+', '-']) else {
            break;
        };
        if sep == 0 {
            break; // leading '-' is a literal key
        }
        let (word, tail) = rest.split_at(sep);
        let tail = &tail[1..];
        if tail.is_empty() {
            break; // `Ctrl+` means Ctrl plus the '+' key
        }
        match word.to_ascii_lowercase().as_str() {
            "ctrl" | "control" | "c" => ctrl = true,
            "alt" | "option" | "a" => alt = true,
            "shift" | "s" => shift = true,
            "meta" | "super" | "cmd" | "command" | "win" | "m" => meta = true,
            _ => break,
        }
        rest = tail;
    }
    let key = if rest.chars().count() == 1 {
        let c = rest.chars().next().unwrap();
        if crate::unicode_audit::is_display_hostile(c) {
            return Err("control/format character is not a key name".into());
        }
        // Emacs spellings of named keys as characters.
        match c {
            '@' if ctrl => Key::Space, // C-@ is C-Space
            _ => Key::Char(c),
        }
    } else if let Some(key) = Key::from_name(rest) {
        key
    } else {
        return Err(format!("unknown key name: {rest}"));
    };
    Ok(KeyStroke::new(ctrl, alt, shift, meta, key))
}

/// An ordered chord sequence (`C-x C-s`, `Ctrl+K Ctrl+C`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeySequence {
    pub strokes: Vec<KeyStroke>,
}

impl KeySequence {
    pub fn new(strokes: Vec<KeyStroke>) -> KeySequence {
        KeySequence { strokes }
    }

    pub fn is_empty(&self) -> bool {
        self.strokes.is_empty()
    }

    /// True when `self` is a proper prefix of `other` — the
    /// chord-ambiguity relation binding analysis reports.
    pub fn is_prefix_of(&self, other: &KeySequence) -> bool {
        // An empty (forged) sequence shadows nothing.
        !self.strokes.is_empty()
            && self.strokes.len() < other.strokes.len()
            && other.strokes.starts_with(&self.strokes)
    }

    pub fn format(&self) -> String {
        self.strokes
            .iter()
            .map(|s| s.format())
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn format_emacs(&self) -> String {
        self.strokes
            .iter()
            .map(|s| s.format_emacs())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Parse a whitespace-separated sequence (`C-x C-s`,
/// `Ctrl+Shift+P`). A compact Vim run (`dd`, `gg`) is *not*
/// a sequence here — use [`plan_vim`] for typed Vim keys, or
/// write `d d`.
pub fn parse_sequence(text: &str) -> Result<KeySequence, String> {
    if text.len() > MAX_SEQUENCE_BYTES {
        return Err(format!(
            "key sequence too long (max {MAX_SEQUENCE_BYTES} bytes)"
        ));
    }
    let mut strokes = Vec::new();
    for token in text.split_whitespace() {
        if strokes.len() >= MAX_SEQUENCE_STROKES {
            return Err(format!("too many strokes (max {MAX_SEQUENCE_STROKES})"));
        }
        strokes.push(parse_stroke(token)?);
    }
    if strokes.is_empty() {
        return Err("empty key sequence".into());
    }
    Ok(KeySequence { strokes })
}

/// Which key language a plan or binding belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeymapProfile {
    Vim,
    Emacs,
    /// The editor's own Ctrl-chord defaults.
    Default,
}

impl KeymapProfile {
    pub fn name(self) -> &'static str {
        match self {
            KeymapProfile::Vim => "vim",
            KeymapProfile::Emacs => "emacs",
            KeymapProfile::Default => "default",
        }
    }

    pub fn from_name(name: &str) -> Option<KeymapProfile> {
        match name.trim().to_ascii_lowercase().as_str() {
            "vim" | "vi" | "neovim" | "nvim" => Some(KeymapProfile::Vim),
            "emacs" => Some(KeymapProfile::Emacs),
            "default" | "cua" | "vscode" => Some(KeymapProfile::Default),
            _ => None,
        }
    }
}

/// A cursor motion a plan can name. The host maps these onto
/// its own movement primitives (word motions should reuse
/// the crate's word boundaries, text objects reuse
/// `textobjects.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motion {
    Left,
    Right,
    Up,
    Down,
    WordForward,
    WordBack,
    WordEnd,
    /// `0` / Emacs `C-a`: start of line.
    LineStart,
    /// `^`: first non-blank of line.
    FirstNonBlank,
    /// `$` / Emacs `C-e`: end of line.
    LineEnd,
    /// `gg` / `M-<`.
    FileStart,
    /// `G` / `M->`.
    FileEnd,
    /// `{` / `}` paragraph motion.
    ParagraphBack,
    ParagraphForward,
    /// `%`: matching bracket.
    MatchingBracket,
    /// `f`/`F`/`t`/`T` find-char on the line.
    FindChar {
        ch: char,
        forward: bool,
        till: bool,
    },
    /// `H`/`M`/`L` screen positions.
    ScreenTop,
    ScreenMiddle,
    ScreenBottom,
    HalfPageDown,
    HalfPageUp,
    PageDown,
    PageUp,
}

impl Motion {
    pub fn name(self) -> &'static str {
        match self {
            Motion::Left => "left",
            Motion::Right => "right",
            Motion::Up => "up",
            Motion::Down => "down",
            Motion::WordForward => "word-forward",
            Motion::WordBack => "word-back",
            Motion::WordEnd => "word-end",
            Motion::LineStart => "line-start",
            Motion::FirstNonBlank => "first-non-blank",
            Motion::LineEnd => "line-end",
            Motion::FileStart => "file-start",
            Motion::FileEnd => "file-end",
            Motion::ParagraphBack => "paragraph-back",
            Motion::ParagraphForward => "paragraph-forward",
            Motion::MatchingBracket => "matching-bracket",
            Motion::FindChar { .. } => "find-char",
            Motion::ScreenTop => "screen-top",
            Motion::ScreenMiddle => "screen-middle",
            Motion::ScreenBottom => "screen-bottom",
            Motion::HalfPageDown => "half-page-down",
            Motion::HalfPageUp => "half-page-up",
            Motion::PageDown => "page-down",
            Motion::PageUp => "page-up",
        }
    }

    /// Linewise motions make `d`/`y`/`c` act on whole lines.
    pub fn is_linewise(self) -> bool {
        matches!(
            self,
            Motion::Up
                | Motion::Down
                | Motion::FileStart
                | Motion::FileEnd
                | Motion::ParagraphBack
                | Motion::ParagraphForward
                | Motion::ScreenTop
                | Motion::ScreenMiddle
                | Motion::ScreenBottom
        )
    }
}

/// A Vim operator awaiting (or applied to) a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operator {
    Delete,
    Yank,
    Change,
    Indent,
    Outdent,
    /// `g~`, `gu`, `gU` case operators.
    ToggleCase,
    LowerCase,
    UpperCase,
}

impl Operator {
    pub fn name(self) -> &'static str {
        match self {
            Operator::Delete => "delete",
            Operator::Yank => "yank",
            Operator::Change => "change",
            Operator::Indent => "indent",
            Operator::Outdent => "outdent",
            Operator::ToggleCase => "toggle-case",
            Operator::LowerCase => "lowercase",
            Operator::UpperCase => "uppercase",
        }
    }
}

/// What an operator applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Motion(Motion),
    /// `iw`, `a"`, `i{`, `ap`, … — `kind` is the object key,
    /// resolved by `textobjects.rs` on the host side.
    TextObject {
        inner: bool,
        kind: char,
    },
    /// Doubled operator (`dd`) or `D`/`C`/`Y` line forms;
    /// `to_line_end` distinguishes `D` from `dd`.
    Line {
        to_line_end: bool,
    },
    /// The current visual selection.
    Selection,
}

/// Where insert mode begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertAt {
    /// `i`
    Cursor,
    /// `a`
    AfterCursor,
    /// `I`
    LineStart,
    /// `A`
    LineEnd,
    /// `o` / `O`
    NewLineBelow,
    NewLineAbove,
}

/// One neutral step of a keymap plan.
#[derive(Clone, Debug, PartialEq)]
pub enum PlannedAction {
    Move {
        motion: Motion,
        count: usize,
    },
    Operate {
        operator: Operator,
        target: Target,
        count: usize,
        register: Option<char>,
    },
    EnterInsert {
        at: InsertAt,
    },
    ExitToNormal,
    /// Typed text in insert mode (coalesced).
    InsertText(String),
    DeleteChar {
        count: usize,
        backward: bool,
    },
    /// `r{char}` replace under cursor.
    ReplaceChar {
        ch: char,
        count: usize,
    },
    Paste {
        register: Option<char>,
        before: bool,
        count: usize,
    },
    Undo,
    Redo,
    /// Vim `.` dot-repeat.
    RepeatLastChange,
    JoinLines {
        count: usize,
    },
    ToggleCaseChar {
        count: usize,
    },
    EnterVisual {
        line: bool,
    },
    SetMark(char),
    JumpToMark {
        mark: char,
        exact: bool,
    },
    StartMacroRecord {
        register: char,
    },
    StopMacroRecord,
    PlayMacro {
        register: char,
        count: usize,
    },
    Search {
        pattern: String,
        forward: bool,
    },
    SearchNext {
        forward: bool,
    },
    /// A `:` ex command, carried verbatim for the host.
    ExCommand(String),
    /// A named neutral command (`save`, `open-file`,
    /// `kill-line`, `yank`, `cancel`, …) — the Emacs and
    /// default profiles mostly plan to these.
    Command {
        name: &'static str,
        count: usize,
    },
    /// `M-x name` / command-palette entry by name.
    NamedCommand(String),
    /// A key the profile does not define here. Carried, with
    /// a reason, never silently dropped.
    Unsupported {
        input: String,
        reason: String,
    },
}

impl PlannedAction {
    /// Stable machine name for logs/catalogues.
    pub fn name(&self) -> &'static str {
        match self {
            PlannedAction::Move { .. } => "move",
            PlannedAction::Operate { .. } => "operate",
            PlannedAction::EnterInsert { .. } => "enter-insert",
            PlannedAction::ExitToNormal => "exit-to-normal",
            PlannedAction::InsertText(_) => "insert-text",
            PlannedAction::DeleteChar { .. } => "delete-char",
            PlannedAction::ReplaceChar { .. } => "replace-char",
            PlannedAction::Paste { .. } => "paste",
            PlannedAction::Undo => "undo",
            PlannedAction::Redo => "redo",
            PlannedAction::RepeatLastChange => "repeat-last-change",
            PlannedAction::JoinLines { .. } => "join-lines",
            PlannedAction::ToggleCaseChar { .. } => "toggle-case-char",
            PlannedAction::EnterVisual { .. } => "enter-visual",
            PlannedAction::SetMark(_) => "set-mark",
            PlannedAction::JumpToMark { .. } => "jump-to-mark",
            PlannedAction::StartMacroRecord { .. } => "start-macro-record",
            PlannedAction::StopMacroRecord => "stop-macro-record",
            PlannedAction::PlayMacro { .. } => "play-macro",
            PlannedAction::Search { .. } => "search",
            PlannedAction::SearchNext { .. } => "search-next",
            PlannedAction::ExCommand(_) => "ex-command",
            PlannedAction::Command { .. } => "command",
            PlannedAction::NamedCommand(_) => "named-command",
            PlannedAction::Unsupported { .. } => "unsupported",
        }
    }

    /// Human-readable one-liner (`delete word-forward ×3`).
    pub fn describe(&self) -> String {
        match self {
            PlannedAction::Move { motion, count } => {
                format!("move {} ×{count}", motion.name())
            }
            PlannedAction::Operate {
                operator,
                target,
                count,
                register,
            } => {
                let target = match target {
                    Target::Motion(m) => m.name().to_string(),
                    Target::TextObject { inner, kind } => {
                        format!(
                            "{}{kind} text object",
                            if *inner { "inner " } else { "around " }
                        )
                    }
                    Target::Line { to_line_end } => {
                        if *to_line_end {
                            "to line end".into()
                        } else {
                            "line".into()
                        }
                    }
                    Target::Selection => "selection".into(),
                };
                let reg = register
                    .map(|r| format!(" into register {r}"))
                    .unwrap_or_default();
                format!("{} {target} ×{count}{reg}", operator.name())
            }
            PlannedAction::EnterInsert { at } => format!("enter insert ({at:?})"),
            PlannedAction::ExitToNormal => "exit to normal mode".into(),
            PlannedAction::InsertText(t) => format!("insert {} chars", t.chars().count()),
            PlannedAction::DeleteChar { count, backward } => format!(
                "delete {} char ×{count}",
                if *backward { "backward" } else { "forward" }
            ),
            PlannedAction::ReplaceChar { ch, count } => {
                format!("replace with {ch:?} ×{count}")
            }
            PlannedAction::Paste {
                register,
                before,
                count,
            } => format!(
                "paste {} ×{count}{}",
                if *before { "before" } else { "after" },
                register
                    .map(|r| format!(" from register {r}"))
                    .unwrap_or_default()
            ),
            PlannedAction::Undo => "undo".into(),
            PlannedAction::Redo => "redo".into(),
            PlannedAction::RepeatLastChange => "repeat last change".into(),
            PlannedAction::JoinLines { count } => format!("join lines ×{count}"),
            PlannedAction::ToggleCaseChar { count } => format!("toggle case ×{count}"),
            PlannedAction::EnterVisual { line } => {
                if *line {
                    "enter visual-line".into()
                } else {
                    "enter visual".into()
                }
            }
            PlannedAction::SetMark(m) => format!("set mark {m}"),
            PlannedAction::JumpToMark { mark, exact } => format!(
                "jump to mark {mark}{}",
                if *exact { " (exact)" } else { "" }
            ),
            PlannedAction::StartMacroRecord { register } => {
                format!("start recording macro @{register}")
            }
            PlannedAction::StopMacroRecord => "stop recording macro".into(),
            PlannedAction::PlayMacro { register, count } => {
                format!("play macro @{register} ×{count}")
            }
            PlannedAction::Search { forward, .. } => {
                format!("search {}", if *forward { "forward" } else { "backward" })
            }
            PlannedAction::SearchNext { forward } => {
                format!(
                    "next match {}",
                    if *forward { "forward" } else { "backward" }
                )
            }
            PlannedAction::ExCommand(cmd) => format!("ex command :{cmd}"),
            PlannedAction::Command { name, count } => format!("{name} ×{count}"),
            PlannedAction::NamedCommand(name) => format!("run command {name}"),
            PlannedAction::Unsupported { input, reason } => {
                format!("unsupported {input}: {reason}")
            }
        }
    }
}

/// The result of translating one typed sequence.
#[derive(Clone, Debug, PartialEq)]
pub struct KeymapPlan {
    pub profile: KeymapProfile,
    pub actions: Vec<PlannedAction>,
    /// Mode the editor is in after the sequence (`normal`,
    /// `insert`, `visual`, `visual-line`, `command-line`,
    /// `search`, or `emacs`).
    pub mode_after: &'static str,
    /// False when the sequence ends mid-command (`d`, `C-x`,
    /// `f` awaiting its char, an unterminated `/search`).
    pub complete: bool,
    /// What an incomplete plan is waiting for.
    pub pending: Option<String>,
    pub warnings: Vec<String>,
}

impl KeymapPlan {
    pub fn unsupported_count(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| matches!(a, PlannedAction::Unsupported { .. }))
            .count()
    }
}

/// Vim modes the planner can start in / end in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VimMode {
    Normal,
    Insert,
    Visual,
    VisualLine,
}

impl VimMode {
    pub fn name(self) -> &'static str {
        match self {
            VimMode::Normal => "normal",
            VimMode::Insert => "insert",
            VimMode::Visual => "visual",
            VimMode::VisualLine => "visual-line",
        }
    }

    pub fn from_name(name: &str) -> Option<VimMode> {
        match name.trim().to_ascii_lowercase().as_str() {
            "normal" => Some(VimMode::Normal),
            "insert" => Some(VimMode::Insert),
            "visual" => Some(VimMode::Visual),
            "visual-line" | "visual_line" | "vline" => Some(VimMode::VisualLine),
            _ => None,
        }
    }
}

// ------------------------------------------------------------------
// Vim planner
// ------------------------------------------------------------------

/// One token of a typed Vim sequence: a plain character or a
/// `<…>` special key.
#[derive(Clone, Copy, Debug, PartialEq)]
enum VimToken {
    Char(char),
    Stroke(KeyStroke),
}

fn tokenize_vim(input: &str) -> Vec<VimToken> {
    let mut out = Vec::new();
    let mut chars = input.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '<' {
            if let Some(end) = input[i..].find('>') {
                let token = &input[i..=i + end];
                if token.len() <= 24 {
                    if let Ok(stroke) = parse_stroke(token) {
                        // Advance the iterator past the token.
                        for _ in 0..token.chars().count() - 1 {
                            chars.next();
                        }
                        out.push(VimToken::Stroke(stroke));
                        continue;
                    }
                }
            }
        }
        out.push(VimToken::Char(c));
    }
    out
}

fn motion_for(c: char) -> Option<Motion> {
    Some(match c {
        'h' => Motion::Left,
        'l' => Motion::Right,
        'j' => Motion::Down,
        'k' => Motion::Up,
        'w' => Motion::WordForward,
        'b' => Motion::WordBack,
        'e' => Motion::WordEnd,
        '0' => Motion::LineStart,
        '^' => Motion::FirstNonBlank,
        '$' => Motion::LineEnd,
        'G' => Motion::FileEnd,
        '{' => Motion::ParagraphBack,
        '}' => Motion::ParagraphForward,
        '%' => Motion::MatchingBracket,
        'H' => Motion::ScreenTop,
        'M' => Motion::ScreenMiddle,
        'L' => Motion::ScreenBottom,
        _ => return None,
    })
}

fn operator_for(c: char) -> Option<Operator> {
    Some(match c {
        'd' => Operator::Delete,
        'y' => Operator::Yank,
        'c' => Operator::Change,
        '>' => Operator::Indent,
        '<' => Operator::Outdent,
        _ => return None,
    })
}

fn is_text_object_kind(c: char) -> bool {
    matches!(
        c,
        'w' | 'W'
            | 's'
            | 'p'
            | '"'
            | '\''
            | '`'
            | '('
            | ')'
            | 'b'
            | '['
            | ']'
            | '{'
            | '}'
            | 'B'
            | '<'
            | '>'
            | 't'
    )
}

/// Translate a typed Vim sequence (`3dw`, `ci"`, `"ayy`,
/// `ihello<Esc>`, `:wq<CR>`, `/needle<CR>`) starting in
/// `start` mode into a plan. Never edits anything; an
/// unfinished sequence is `complete: false` with `pending`
/// naming what it waits for.
pub fn plan_vim(input: &str, start: VimMode) -> Result<KeymapPlan, String> {
    if input.len() > MAX_SEQUENCE_BYTES {
        return Err(format!(
            "vim sequence too long (max {MAX_SEQUENCE_BYTES} bytes)"
        ));
    }
    let tokens = tokenize_vim(input);
    if tokens.len() > MAX_SEQUENCE_STROKES * 4 {
        return Err("vim sequence has too many keys".into());
    }
    let mut plan = KeymapPlan {
        profile: KeymapProfile::Vim,
        actions: Vec::new(),
        mode_after: start.name(),
        complete: true,
        pending: None,
        warnings: Vec::new(),
    };
    let mut mode = start;
    let mut count: Option<usize> = None;
    let mut operator: Option<(Operator, usize, Option<char>)> = None;
    let mut register: Option<char> = None;
    let mut recording = false;
    let mut insert_text = String::new();
    // Count before an insert-entry key repeats the inserted
    // text (`3ihello<Esc>` inserts it three times, proof25).
    let mut insert_repeat = 1usize;
    let mut i = 0usize;

    let take_count = |count: &mut Option<usize>| count.take().unwrap_or(1).min(MAX_COUNT);
    let flush_insert = |plan: &mut KeymapPlan, buf: &mut String, repeat: &mut usize| {
        if !buf.is_empty() {
            let text = std::mem::take(buf);
            let repeats = (*repeat).min(1_048_576 / text.len().max(1));
            if repeats < *repeat {
                plan.warnings
                    .push("insert repeat truncated at size cap".into());
            }
            plan.actions
                .push(PlannedAction::InsertText(text.repeat(repeats.max(1))));
        }
        *repeat = 1;
    };

    while i < tokens.len() {
        let token = tokens[i];
        i += 1;

        // ---- insert mode: collect text until <Esc> ----
        if mode == VimMode::Insert {
            match token {
                VimToken::Stroke(s) if s.key == Key::Escape => {
                    flush_insert(&mut plan, &mut insert_text, &mut insert_repeat);
                    plan.actions.push(PlannedAction::ExitToNormal);
                    mode = VimMode::Normal;
                }
                VimToken::Stroke(s) if s.key == Key::Enter => insert_text.push('\n'),
                VimToken::Stroke(s) if s.key == Key::Tab => insert_text.push('\t'),
                VimToken::Stroke(s) if s.key == Key::Backspace => {
                    flush_insert(&mut plan, &mut insert_text, &mut insert_repeat);
                    plan.actions.push(PlannedAction::DeleteChar {
                        count: 1,
                        backward: true,
                    });
                }
                VimToken::Stroke(s) if s.ctrl && s.key == Key::Char('w') => {
                    flush_insert(&mut plan, &mut insert_text, &mut insert_repeat);
                    plan.actions.push(PlannedAction::Command {
                        name: "delete-word-backward",
                        count: 1,
                    });
                }
                VimToken::Char(c) => insert_text.push(c),
                VimToken::Stroke(s) => {
                    flush_insert(&mut plan, &mut insert_text, &mut insert_repeat);
                    plan.actions.push(PlannedAction::Unsupported {
                        input: s.format(),
                        reason: "special key in insert mode is host-defined".into(),
                    });
                }
            }
            continue;
        }

        // Normal / visual from here.
        let c = match token {
            VimToken::Char(c) => c,
            VimToken::Stroke(s) => {
                if s.key == Key::Escape {
                    operator = None;
                    count = None;
                    register = None;
                    if mode != VimMode::Normal {
                        plan.actions.push(PlannedAction::ExitToNormal);
                        mode = VimMode::Normal;
                    }
                    continue;
                }
                let n = take_count(&mut count);
                let motion = if s.ctrl && s.key == Key::Char('d') {
                    Some(Motion::HalfPageDown)
                } else if s.ctrl && s.key == Key::Char('u') {
                    Some(Motion::HalfPageUp)
                } else if s.ctrl && s.key == Key::Char('f') {
                    Some(Motion::PageDown)
                } else if s.ctrl && s.key == Key::Char('b') {
                    Some(Motion::PageUp)
                } else {
                    None
                };
                if let Some(motion) = motion {
                    push_motion(&mut plan, &mut operator, motion, n, &mut mode);
                } else if s.ctrl && s.key == Key::Char('r') {
                    plan.actions.push(PlannedAction::Redo);
                } else if s.key == Key::Enter {
                    push_motion(&mut plan, &mut operator, Motion::Down, n, &mut mode);
                } else if s.key == Key::Backspace {
                    push_motion(&mut plan, &mut operator, Motion::Left, n, &mut mode);
                } else {
                    plan.actions.push(PlannedAction::Unsupported {
                        input: s.format(),
                        reason: "not a mapped Vim normal-mode key".into(),
                    });
                }
                continue;
            }
        };

        // Counts: a leading digit run (but bare `0` is the
        // line-start motion).
        if c.is_ascii_digit() && !(c == '0' && count.is_none()) {
            let digit = c as usize - '0' as usize;
            count = Some(
                count
                    .unwrap_or(0)
                    .saturating_mul(10)
                    .saturating_add(digit)
                    .min(MAX_COUNT),
            );
            continue;
        }

        // Register prefix: "a
        if c == '"' && operator.is_none() {
            match tokens.get(i) {
                Some(VimToken::Char(r)) if r.is_ascii_alphanumeric() || "+*%#:/.".contains(*r) => {
                    register = Some(*r);
                    i += 1;
                }
                Some(_) => {
                    plan.warnings.push("invalid register name after \"".into());
                }
                None => {
                    plan.complete = false;
                    plan.pending = Some("register name after \"".into());
                }
            }
            continue;
        }

        // Case operators double with their own spelling:
        // guu / gUU / g~~ are linewise. Without this the
        // second key fell through to Undo / toggle-char /
        // unsupported (proof14).
        if let Some((pending_op, op_count, reg)) = operator.take() {
            let spelling = match pending_op {
                Operator::LowerCase => Some('u'),
                Operator::UpperCase => Some('U'),
                Operator::ToggleCase => Some('~'),
                _ => None,
            };
            if spelling == Some(c) {
                let n = op_count
                    .saturating_mul(take_count(&mut count))
                    .min(MAX_COUNT);
                plan.actions.push(PlannedAction::Operate {
                    operator: pending_op,
                    target: Target::Line { to_line_end: false },
                    count: n,
                    register: reg,
                });
                continue;
            }
            operator = Some((pending_op, op_count, reg));
        }

        // Operators.
        if let Some(op) = operator_for(c) {
            if mode == VimMode::Visual || mode == VimMode::VisualLine {
                let n = take_count(&mut count);
                plan.actions.push(PlannedAction::Operate {
                    operator: op,
                    target: Target::Selection,
                    count: n,
                    register: register.take(),
                });
                if op == Operator::Change {
                    mode = VimMode::Insert;
                } else {
                    mode = VimMode::Normal;
                }
                continue;
            }
            match operator {
                // Doubled operator: dd / yy / cc / >> / <<
                Some((pending_op, op_count, reg)) if pending_op == op => {
                    let n = op_count
                        .saturating_mul(take_count(&mut count))
                        .min(MAX_COUNT);
                    plan.actions.push(PlannedAction::Operate {
                        operator: op,
                        target: Target::Line { to_line_end: false },
                        count: n,
                        register: reg,
                    });
                    operator = None;
                    if op == Operator::Change {
                        mode = VimMode::Insert;
                    }
                }
                Some((pending_op, _, _)) => {
                    plan.actions.push(PlannedAction::Unsupported {
                        input: c.to_string(),
                        reason: format!(
                            "operator {} cannot follow {}",
                            op.name(),
                            pending_op.name()
                        ),
                    });
                    operator = None;
                    count = None;
                }
                None => {
                    let n = take_count(&mut count);
                    operator = Some((op, n, register.take()));
                }
            }
            continue;
        }

        // Text objects after an operator or in visual mode.
        if (c == 'i' || c == 'a') && (operator.is_some() || mode != VimMode::Normal) {
            match tokens.get(i) {
                Some(VimToken::Char(kind)) if is_text_object_kind(*kind) => {
                    let kind = *kind;
                    i += 1;
                    let n = take_count(&mut count);
                    if let Some((op, op_count, reg)) = operator.take() {
                        plan.actions.push(PlannedAction::Operate {
                            operator: op,
                            target: Target::TextObject {
                                inner: c == 'i',
                                kind,
                            },
                            count: op_count.saturating_mul(n).min(MAX_COUNT),
                            register: reg,
                        });
                        if op == Operator::Change {
                            mode = VimMode::Insert;
                        }
                    } else {
                        plan.actions.push(PlannedAction::Command {
                            name: "select-text-object",
                            count: n,
                        });
                        plan.warnings.push(format!(
                            "text object {c}{kind} selected; host resolves the range"
                        ));
                    }
                }
                Some(_) => plan
                    .warnings
                    .push(format!("{c} is not followed by a text object")),
                None => {
                    plan.complete = false;
                    plan.pending = Some(format!("text object after {c}"));
                }
            }
            continue;
        }

        // Find-char motions need their argument.
        if matches!(c, 'f' | 'F' | 't' | 'T') {
            match tokens.get(i) {
                Some(VimToken::Char(ch)) => {
                    let ch = *ch;
                    i += 1;
                    let n = take_count(&mut count);
                    push_motion(
                        &mut plan,
                        &mut operator,
                        Motion::FindChar {
                            ch,
                            forward: c == 'f' || c == 't',
                            till: c == 't' || c == 'T',
                        },
                        n,
                        &mut mode,
                    );
                }
                _ => {
                    plan.complete = false;
                    plan.pending = Some(format!("character after {c}"));
                }
            }
            continue;
        }

        // `g` prefix: gg, g~, gu, gU, gj/gk (display lines).
        if c == 'g' {
            match tokens.get(i) {
                Some(VimToken::Char('g')) => {
                    i += 1;
                    let n = take_count(&mut count);
                    push_motion(&mut plan, &mut operator, Motion::FileStart, n, &mut mode);
                }
                Some(VimToken::Char(k @ ('~' | 'u' | 'U'))) => {
                    let op = match k {
                        '~' => Operator::ToggleCase,
                        'u' => Operator::LowerCase,
                        _ => Operator::UpperCase,
                    };
                    i += 1;
                    if mode != VimMode::Normal {
                        let n = take_count(&mut count);
                        plan.actions.push(PlannedAction::Operate {
                            operator: op,
                            target: Target::Selection,
                            count: n,
                            register: register.take(),
                        });
                        mode = VimMode::Normal;
                    } else if operator.is_none() {
                        let n = take_count(&mut count);
                        operator = Some((op, n, register.take()));
                    }
                }
                Some(VimToken::Char('j')) | Some(VimToken::Char('k')) => {
                    let down = tokens[i] == VimToken::Char('j');
                    i += 1;
                    let n = take_count(&mut count);
                    push_motion(
                        &mut plan,
                        &mut operator,
                        if down { Motion::Down } else { Motion::Up },
                        n,
                        &mut mode,
                    );
                }
                Some(_) => {
                    plan.actions.push(PlannedAction::Unsupported {
                        input: "g".into(),
                        reason: "unknown g-prefixed command".into(),
                    });
                    count = None;
                }
                None => {
                    plan.complete = false;
                    plan.pending = Some("key after g".into());
                }
            }
            continue;
        }

        // Plain motions.
        if let Some(motion) = motion_for(c) {
            let n = take_count(&mut count);
            // `5G` goes to line 5; the count is the line, the
            // plan keeps it as the move count for the host.
            push_motion(&mut plan, &mut operator, motion, n, &mut mode);
            continue;
        }

        // A key that is not a motion/text-object/operator
        // cancels a pending operator and does not execute
        // (proof25: `dxw` deleted a char and then a word).
        if operator.is_some() {
            let (op, _, _) = operator.take().unwrap();
            plan.warnings.push(format!(
                "{c} is not a motion; {} operator cancelled",
                op.name()
            ));
            count = None;
            register = None;
            continue;
        }

        // Everything else, by key.
        let n = take_count(&mut count);
        match c {
            'i' | 'a' | 'I' | 'A' | 'o' | 'O' if operator.is_none() => {
                let at = match c {
                    'i' => InsertAt::Cursor,
                    'a' => InsertAt::AfterCursor,
                    'I' => InsertAt::LineStart,
                    'A' => InsertAt::LineEnd,
                    'o' => InsertAt::NewLineBelow,
                    _ => InsertAt::NewLineAbove,
                };
                plan.actions.push(PlannedAction::EnterInsert { at });
                insert_repeat = n;
                mode = VimMode::Insert;
            }
            'v' | 'V' => {
                let line = c == 'V';
                if (mode == VimMode::Visual && !line) || (mode == VimMode::VisualLine && line) {
                    plan.actions.push(PlannedAction::ExitToNormal);
                    mode = VimMode::Normal;
                } else {
                    plan.actions.push(PlannedAction::EnterVisual { line });
                    mode = if line {
                        VimMode::VisualLine
                    } else {
                        VimMode::Visual
                    };
                }
            }
            'x' => plan.actions.push(PlannedAction::DeleteChar {
                count: n,
                backward: false,
            }),
            'X' => plan.actions.push(PlannedAction::DeleteChar {
                count: n,
                backward: true,
            }),
            's' => {
                plan.actions.push(PlannedAction::DeleteChar {
                    count: n,
                    backward: false,
                });
                plan.actions.push(PlannedAction::EnterInsert {
                    at: InsertAt::Cursor,
                });
                mode = VimMode::Insert;
            }
            'S' => {
                plan.actions.push(PlannedAction::Operate {
                    operator: Operator::Change,
                    target: Target::Line { to_line_end: false },
                    count: n,
                    register: register.take(),
                });
                mode = VimMode::Insert;
            }
            'D' | 'C' | 'Y' => {
                let op = match c {
                    'D' => Operator::Delete,
                    'C' => Operator::Change,
                    _ => Operator::Yank,
                };
                plan.actions.push(PlannedAction::Operate {
                    operator: op,
                    target: Target::Line {
                        to_line_end: c != 'Y',
                    },
                    count: n,
                    register: register.take(),
                });
                if op == Operator::Change {
                    mode = VimMode::Insert;
                }
            }
            'p' | 'P' => plan.actions.push(PlannedAction::Paste {
                register: register.take(),
                before: c == 'P',
                count: n,
            }),
            'u' => plan.actions.push(PlannedAction::Undo),
            '.' => plan.actions.push(PlannedAction::RepeatLastChange),
            '~' => plan
                .actions
                .push(PlannedAction::ToggleCaseChar { count: n }),
            'J' => plan.actions.push(PlannedAction::JoinLines { count: n }),
            'r' => match tokens.get(i) {
                Some(VimToken::Char(ch)) => {
                    let ch = *ch;
                    i += 1;
                    plan.actions
                        .push(PlannedAction::ReplaceChar { ch, count: n });
                }
                _ => {
                    plan.complete = false;
                    plan.pending = Some("replacement character after r".into());
                }
            },
            'm' | '\'' | '`' => match tokens.get(i) {
                Some(VimToken::Char(mark)) if mark.is_ascii_alphanumeric() => {
                    let mark = *mark;
                    i += 1;
                    if c == 'm' {
                        plan.actions.push(PlannedAction::SetMark(mark));
                    } else {
                        plan.actions.push(PlannedAction::JumpToMark {
                            mark,
                            exact: c == '`',
                        });
                    }
                }
                _ => {
                    plan.complete = false;
                    plan.pending = Some(format!("mark name after {c}"));
                }
            },
            'q' => {
                if recording {
                    plan.actions.push(PlannedAction::StopMacroRecord);
                    recording = false;
                } else {
                    match tokens.get(i) {
                        Some(VimToken::Char(reg)) if reg.is_ascii_alphanumeric() => {
                            let reg = *reg;
                            i += 1;
                            plan.actions
                                .push(PlannedAction::StartMacroRecord { register: reg });
                            recording = true;
                        }
                        _ => {
                            plan.complete = false;
                            plan.pending = Some("macro register after q".into());
                        }
                    }
                }
            }
            '@' => match tokens.get(i) {
                Some(VimToken::Char(reg)) if reg.is_ascii_alphanumeric() || *reg == '@' => {
                    let reg = *reg;
                    i += 1;
                    plan.actions.push(PlannedAction::PlayMacro {
                        register: reg,
                        count: n,
                    });
                }
                _ => {
                    plan.complete = false;
                    plan.pending = Some("macro register after @".into());
                }
            },
            'n' => plan
                .actions
                .push(PlannedAction::SearchNext { forward: true }),
            'N' => plan
                .actions
                .push(PlannedAction::SearchNext { forward: false }),
            '*' | '#' => plan.actions.push(PlannedAction::Command {
                name: if c == '*' {
                    "search-word-forward"
                } else {
                    "search-word-backward"
                },
                count: n,
            }),
            ';' | ',' => plan.actions.push(PlannedAction::Command {
                name: if c == ';' {
                    "repeat-find-char"
                } else {
                    "repeat-find-char-reverse"
                },
                count: n,
            }),
            'Z' => match tokens.get(i) {
                Some(VimToken::Char('Z')) => {
                    i += 1;
                    plan.actions.push(PlannedAction::ExCommand("wq".into()));
                }
                Some(VimToken::Char('Q')) => {
                    i += 1;
                    plan.actions.push(PlannedAction::ExCommand("q!".into()));
                }
                _ => {
                    plan.complete = false;
                    plan.pending = Some("Z or Q after Z".into());
                }
            },
            ':' | '/' | '?' => {
                // The rest of the sequence is the command /
                // pattern, ended by <CR> (or <Esc> to cancel).
                let mut text = String::new();
                let mut terminated = false;
                let mut cancelled = false;
                while i < tokens.len() {
                    match tokens[i] {
                        VimToken::Stroke(s) if s.key == Key::Enter => {
                            terminated = true;
                            i += 1;
                            break;
                        }
                        VimToken::Stroke(s) if s.key == Key::Escape => {
                            cancelled = true;
                            i += 1;
                            break;
                        }
                        VimToken::Char(ch) => text.push(ch),
                        VimToken::Stroke(s) if s.key == Key::Space => text.push(' '),
                        VimToken::Stroke(s) if s.key == Key::Tab => text.push('\t'),
                        VimToken::Stroke(s) => text.push_str(&s.format()),
                    }
                    i += 1;
                }
                if cancelled {
                    plan.warnings.push("command line cancelled".into());
                } else if terminated {
                    if c == ':' {
                        plan.actions.push(PlannedAction::ExCommand(text));
                    } else {
                        plan.actions.push(PlannedAction::Search {
                            pattern: text,
                            forward: c == '/',
                        });
                    }
                } else {
                    plan.complete = false;
                    plan.pending = Some(if c == ':' {
                        "ex command (unterminated)".into()
                    } else {
                        "search pattern (unterminated)".into()
                    });
                    plan.mode_after = if c == ':' { "command-line" } else { "search" };
                    // The partial text is not an action yet.
                    return Ok(plan);
                }
            }
            _ => {
                plan.actions.push(PlannedAction::Unsupported {
                    input: c.to_string(),
                    reason: "not a mapped Vim key in this planner".into(),
                });
                operator = None;
                register = None;
            }
        }
    }

    flush_insert(&mut plan, &mut insert_text, &mut insert_repeat);
    if let Some((op, _, _)) = operator {
        plan.complete = false;
        plan.pending = Some(format!("motion or text object after {}", op.name()));
    } else if count.is_some() {
        plan.complete = false;
        plan.pending = Some("command after count".into());
    } else if register.is_some() {
        plan.complete = false;
        plan.pending = Some("command after register prefix".into());
    }
    plan.mode_after = mode.name();
    Ok(plan)
}

/// A motion either moves, extends a visual selection (same
/// action; the host knows the mode), or completes a pending
/// operator.
fn push_motion(
    plan: &mut KeymapPlan,
    operator: &mut Option<(Operator, usize, Option<char>)>,
    motion: Motion,
    count: usize,
    mode: &mut VimMode,
) {
    if let Some((op, op_count, reg)) = operator.take() {
        plan.actions.push(PlannedAction::Operate {
            operator: op,
            target: Target::Motion(motion),
            count: op_count.saturating_mul(count).min(MAX_COUNT),
            register: reg,
        });
        if op == Operator::Change {
            *mode = VimMode::Insert;
        }
    } else {
        plan.actions.push(PlannedAction::Move { motion, count });
    }
}

// ------------------------------------------------------------------
// Emacs planner
// ------------------------------------------------------------------

fn emacs_command(stroke: KeyStroke) -> Option<PlannedAction> {
    let cmd = |name: &'static str| Some(PlannedAction::Command { name, count: 1 });
    let mv = |motion: Motion| Some(PlannedAction::Move { motion, count: 1 });
    if stroke.ctrl && !stroke.alt && !stroke.meta {
        return match stroke.key {
            Key::Char('f') => mv(Motion::Right),
            Key::Char('b') => mv(Motion::Left),
            Key::Char('n') => mv(Motion::Down),
            Key::Char('p') => mv(Motion::Up),
            Key::Char('a') => mv(Motion::LineStart),
            Key::Char('e') => mv(Motion::LineEnd),
            Key::Char('v') => mv(Motion::PageDown),
            Key::Char('d') => Some(PlannedAction::DeleteChar {
                count: 1,
                backward: false,
            }),
            Key::Char('h') => cmd("help"),
            Key::Char('k') => cmd("kill-line"),
            Key::Char('y') => cmd("yank"),
            Key::Char('w') => cmd("kill-region"),
            Key::Char('t') => cmd("transpose-chars"),
            Key::Char('l') => cmd("recenter"),
            Key::Char('g') => cmd("cancel"),
            Key::Char('s') => cmd("search-forward"),
            Key::Char('r') => cmd("search-backward"),
            Key::Char('j') => cmd("newline-and-indent"),
            Key::Char('_') | Key::Char('/') => Some(PlannedAction::Undo),
            Key::Space => cmd("set-mark"),
            Key::Enter => cmd("newline"),
            _ => None,
        };
    }
    if (stroke.alt || stroke.meta) && !stroke.ctrl {
        return match stroke.key {
            Key::Char('f') => mv(Motion::WordForward),
            Key::Char('b') => mv(Motion::WordBack),
            Key::Char('v') => mv(Motion::PageUp),
            Key::Char('<') => mv(Motion::FileStart),
            Key::Char('>') => mv(Motion::FileEnd),
            Key::Char('d') => cmd("kill-word-forward"),
            Key::Backspace => cmd("kill-word-backward"),
            Key::Char('w') => cmd("copy-region"),
            Key::Char('y') => cmd("yank-pop"),
            Key::Char('t') => cmd("transpose-words"),
            Key::Char('u') => cmd("upcase-word"),
            Key::Char('l') => cmd("downcase-word"),
            Key::Char('c') => cmd("capitalize-word"),
            Key::Char('%') => cmd("query-replace"),
            Key::Char(';') => cmd("toggle-comment"),
            Key::Char('q') => cmd("fill-paragraph"),
            Key::Char('h') => cmd("mark-paragraph"),
            _ => None,
        };
    }
    if stroke.ctrl && (stroke.alt || stroke.meta) {
        return match stroke.key {
            Key::Char('f') => cmd("forward-sexp"),
            Key::Char('b') => cmd("backward-sexp"),
            Key::Char('k') => cmd("kill-sexp"),
            Key::Char('t') => cmd("transpose-sexps"),
            Key::Char('%') => cmd("query-replace-regexp"),
            _ => None,
        };
    }
    None
}

/// The second stroke of a `C-x` prefix.
fn emacs_cx_command(stroke: KeyStroke) -> Option<PlannedAction> {
    let cmd = |name: &'static str| Some(PlannedAction::Command { name, count: 1 });
    if stroke.ctrl {
        return match stroke.key {
            Key::Char('s') => cmd("save"),
            Key::Char('f') => cmd("open-file"),
            Key::Char('w') => cmd("save-as"),
            Key::Char('c') => cmd("quit"),
            Key::Char('b') => cmd("list-buffers"),
            Key::Char('x') => cmd("exchange-point-and-mark"),
            _ => None,
        };
    }
    match stroke.key {
        Key::Char('u') => Some(PlannedAction::Undo),
        Key::Char('b') => cmd("switch-buffer"),
        Key::Char('k') => cmd("kill-buffer"),
        Key::Char('h') => cmd("select-all"),
        Key::Char('o') => cmd("other-window"),
        Key::Char('0') => cmd("delete-window"),
        Key::Char('1') => cmd("delete-other-windows"),
        Key::Char('2') => cmd("split-window-below"),
        Key::Char('3') => cmd("split-window-right"),
        Key::Char('(') => cmd("start-macro-record"),
        Key::Char(')') => cmd("stop-macro-record"),
        Key::Char('e') => cmd("play-macro"),
        _ => None,
    }
}

/// Translate an Emacs key sequence (`C-f`, `C-x C-s`,
/// `M-x goto-line`, plain typed text) into a plan. Strokes
/// are whitespace-separated; after `M-x` the remaining plain
/// characters form the command name. A trailing `C-x` (or
/// `M-x` with no name) is an incomplete plan, not an error.
pub fn plan_emacs(input: &str) -> Result<KeymapPlan, String> {
    if input.len() > MAX_SEQUENCE_BYTES {
        return Err(format!(
            "emacs sequence too long (max {MAX_SEQUENCE_BYTES} bytes)"
        ));
    }
    let mut plan = KeymapPlan {
        profile: KeymapProfile::Emacs,
        actions: Vec::new(),
        mode_after: "emacs",
        complete: true,
        pending: None,
        warnings: Vec::new(),
    };
    let tokens: Vec<&str> = input.split_whitespace().collect();
    if tokens.len() > MAX_SEQUENCE_STROKES {
        return Err(format!("too many strokes (max {MAX_SEQUENCE_STROKES})"));
    }
    let mut typed = String::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let token = tokens[i];
        i += 1;
        // A bare word token is typed text (so `hello` plans
        // as one insert), unless it is a named key.
        let stroke = match parse_stroke(token) {
            Ok(s) => s,
            Err(_) if token.chars().count() > 1 => {
                typed.push_str(token);
                continue;
            }
            Err(e) => return Err(e),
        };
        if stroke.ctrl && stroke.key == Key::Char('x') {
            if !typed.is_empty() {
                plan.actions
                    .push(PlannedAction::InsertText(std::mem::take(&mut typed)));
            }
            match tokens.get(i) {
                None => {
                    plan.complete = false;
                    plan.pending = Some("key after C-x".into());
                }
                Some(next) => {
                    i += 1;
                    match parse_stroke(next).ok().and_then(emacs_cx_command) {
                        Some(action) => plan.actions.push(action),
                        None => plan.actions.push(PlannedAction::Unsupported {
                            input: format!("C-x {next}"),
                            reason: "not a mapped C-x command".into(),
                        }),
                    }
                }
            }
            continue;
        }
        if (stroke.alt || stroke.meta) && stroke.key == Key::Char('x') {
            if !typed.is_empty() {
                plan.actions
                    .push(PlannedAction::InsertText(std::mem::take(&mut typed)));
            }
            // The rest is the command name (hyphens kept).
            let name = tokens[i..].join(" ");
            i = tokens.len();
            if name.is_empty() {
                plan.complete = false;
                plan.pending = Some("command name after M-x".into());
            } else {
                plan.actions.push(PlannedAction::NamedCommand(name));
            }
            continue;
        }
        if !stroke.ctrl && !stroke.alt && !stroke.meta {
            match stroke.key {
                Key::Char(c) => {
                    typed.push(c);
                    continue;
                }
                Key::Space => {
                    typed.push(' ');
                    continue;
                }
                Key::Enter => {
                    typed.push('\n');
                    continue;
                }
                Key::Tab => {
                    if !typed.is_empty() {
                        plan.actions
                            .push(PlannedAction::InsertText(std::mem::take(&mut typed)));
                    }
                    plan.actions.push(PlannedAction::Command {
                        name: "indent-or-complete",
                        count: 1,
                    });
                    continue;
                }
                Key::Backspace => {
                    if !typed.is_empty() {
                        plan.actions
                            .push(PlannedAction::InsertText(std::mem::take(&mut typed)));
                    }
                    plan.actions.push(PlannedAction::DeleteChar {
                        count: 1,
                        backward: true,
                    });
                    continue;
                }
                _ => {}
            }
        }
        if !typed.is_empty() {
            plan.actions
                .push(PlannedAction::InsertText(std::mem::take(&mut typed)));
        }
        match emacs_command(stroke) {
            Some(action) => plan.actions.push(action),
            None => plan.actions.push(PlannedAction::Unsupported {
                input: stroke.format_emacs(),
                reason: "not a mapped Emacs key in this planner".into(),
            }),
        }
    }
    if !typed.is_empty() {
        plan.actions.push(PlannedAction::InsertText(typed));
    }
    Ok(plan)
}

/// Translate by profile name (`vim`, `emacs`). The default
/// profile is chord-based; planning it returns the parsed
/// sequence as named commands only for the few chords the
/// editor defines, and unsupported otherwise — use
/// [`default_bindings`] for its table.
pub fn plan_keymap(profile: &str, input: &str) -> Result<KeymapPlan, String> {
    match KeymapProfile::from_name(profile) {
        Some(KeymapProfile::Vim) => plan_vim(input, VimMode::Normal),
        Some(KeymapProfile::Emacs) => plan_emacs(input),
        Some(KeymapProfile::Default) => {
            let sequence = parse_sequence(input)?;
            let bindings = default_bindings(KeymapProfile::Default);
            let mut plan = KeymapPlan {
                profile: KeymapProfile::Default,
                actions: Vec::new(),
                mode_after: "default",
                complete: true,
                pending: None,
                warnings: Vec::new(),
            };
            match bindings.iter().find(|b| b.sequence == sequence) {
                Some(binding) => plan
                    .actions
                    .push(PlannedAction::NamedCommand(binding.command.clone())),
                None => {
                    // A proper prefix of a known chord is a
                    // pending chord, not an error.
                    if bindings.iter().any(|b| sequence.is_prefix_of(&b.sequence)) {
                        plan.complete = false;
                        plan.pending = Some("next chord key".into());
                    } else {
                        plan.actions.push(PlannedAction::Unsupported {
                            input: sequence.format(),
                            reason: "not a default-profile binding".into(),
                        });
                    }
                }
            }
            Ok(plan)
        }
        None => Err(format!("unknown keymap profile: {profile}")),
    }
}

// ------------------------------------------------------------------
// Binding tables + conflict analysis
// ------------------------------------------------------------------

/// One row of a binding table.
#[derive(Clone, Debug, PartialEq)]
pub struct Binding {
    pub profile: KeymapProfile,
    /// Mode the binding applies in (`normal`, `insert`,
    /// `visual`, `emacs`, `global`, …).
    pub mode: String,
    pub sequence: KeySequence,
    pub command: String,
}

/// Conflicts found in a binding table.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BindingReport {
    pub total: usize,
    /// Same profile+mode+sequence bound to two commands
    /// (the later one wins in most editors; the earlier is
    /// dead and almost certainly a mistake).
    pub duplicates: Vec<(String, String, String)>,
    /// Forged rows `parse_bindings` would have refused:
    /// empty/overlong sequence, empty/overlong command or
    /// mode. Counted so `is_clean` cannot bless them.
    pub invalid: usize,
    /// One binding is a proper prefix of another in the
    /// same profile+mode: the shorter one can only fire
    /// after a timeout, so the longer is shadowed.
    pub prefix_shadowed: Vec<(String, String)>,
    /// Input exceeded [`MAX_BINDINGS`]; only the first
    /// [`MAX_BINDINGS`] rows were analysed.
    pub truncated: bool,
}

impl BindingReport {
    pub fn is_clean(&self) -> bool {
        // Truncated analysis examined only part of the table;
        // calling it clean was false-ready (proof9).
        !self.truncated
            && self.invalid == 0
            && self.duplicates.is_empty()
            && self.prefix_shadowed.is_empty()
    }
}

/// Parse a binding table, one binding per line:
///
/// ```text
/// # comment
/// vim normal d d = delete-line
/// vim insert Ctrl+W = delete-word-backward
/// emacs emacs C-x C-s = save
/// default global Ctrl+Shift+P = command-palette
/// ```
///
/// A compact Vim sequence (`dd`) is accepted and read as
/// one stroke per character. Errors carry the line number.
pub fn parse_bindings(text: &str) -> Result<Vec<Binding>, String> {
    if text.len() > MAX_BINDING_TABLE_BYTES {
        return Err(format!(
            "binding table too long (max {MAX_BINDING_TABLE_BYTES} bytes)"
        ));
    }
    let mut out = Vec::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if out.len() >= MAX_BINDINGS {
            return Err(format!("too many bindings (max {MAX_BINDINGS})"));
        }
        let err = |msg: &str| format!("line {}: {msg}", lineno + 1);
        let (lhs, command) = line
            .split_once('=')
            .ok_or_else(|| err("expected `profile mode sequence = command`"))?;
        let command = command.trim();
        if command.is_empty()
            || command.len() > 128
            || !command
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
        {
            return Err(err("command must be a plain name"));
        }
        let mut parts = lhs.split_whitespace();
        let profile_name = parts.next().ok_or_else(|| err("missing profile"))?;
        let profile = KeymapProfile::from_name(profile_name)
            .ok_or_else(|| err("unknown profile (vim, emacs, default)"))?;
        let mode = parts.next().ok_or_else(|| err("missing mode"))?;
        if mode.len() > 32 || !mode.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(err("mode must be a plain name"));
        }
        let seq_text: Vec<&str> = parts.collect();
        if seq_text.is_empty() {
            return Err(err("missing key sequence"));
        }
        let sequence = if seq_text.len() == 1
            && profile == KeymapProfile::Vim
            && seq_text[0].chars().count() > 1
            && !seq_text[0].contains(['+', '-', '<'])
        {
            // Compact Vim run: dd, gg, ci" is not a binding
            // (it has an argument); dd/gg/yy are.
            let strokes: Vec<KeyStroke> = seq_text[0]
                .chars()
                .map(|c| KeyStroke::plain(Key::Char(c)))
                .collect();
            if strokes.len() > MAX_SEQUENCE_STROKES {
                return Err(err("sequence too long"));
            }
            KeySequence::new(strokes)
        } else {
            parse_sequence(&seq_text.join(" ")).map_err(|e| err(&e))?
        };
        out.push(Binding {
            profile,
            mode: mode.to_ascii_lowercase(),
            sequence,
            command: command.to_string(),
        });
    }
    Ok(out)
}

/// Find duplicate and prefix-shadowed bindings within each
/// profile+mode group. O(n²) over at most [`MAX_BINDINGS`]
/// rows: the cap is enforced here, not just in
/// `parse_bindings`, since `Binding` fields are public and a
/// forged slice otherwise makes the pair loop (and its
/// formatted report) quadratic-unbounded. Over-cap input
/// analyses the first [`MAX_BINDINGS`] rows and says so via
/// [`BindingReport::truncated`].
pub fn analyze_bindings(bindings: &[Binding]) -> BindingReport {
    let truncated = bindings.len() > MAX_BINDINGS;
    let total = bindings.len();
    let bindings = &bindings[..bindings.len().min(MAX_BINDINGS)];
    let mut report = BindingReport {
        total,
        truncated,
        ..BindingReport::default()
    };
    // Forged bindings bypass parse-time normalisation
    // (proof9): strokes are re-normalised and modes compared
    // case-insensitively, so `{shift:false, Char('A')}` vs
    // `{shift:true, Char('A')}` and `"Normal"` vs `"normal"`
    // cannot hide a duplicate.
    report.invalid = bindings
        .iter()
        .filter(|b| {
            b.sequence.strokes.is_empty()
                || b.sequence.strokes.len() > MAX_SEQUENCE_STROKES
                || b.command.is_empty()
                || b.command.len() > 128
                || !b
                    .command
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
                || b.mode.is_empty()
                || b.mode.len() > 32
                || !b
                    .mode
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        .count();
    let normalized: Vec<KeySequence> = bindings
        .iter()
        .map(|b| {
            KeySequence::new(
                b.sequence
                    .strokes
                    .iter()
                    .map(|s| KeyStroke::new(s.ctrl, s.alt, s.shift, s.meta, s.key))
                    .collect(),
            )
        })
        .collect();
    for (i, a) in bindings.iter().enumerate() {
        for (j, b) in bindings.iter().enumerate().skip(i + 1) {
            if a.profile != b.profile || !a.mode.eq_ignore_ascii_case(&b.mode) {
                continue;
            }
            let (a_seq, b_seq) = (&normalized[i], &normalized[j]);
            if a_seq == b_seq && !a_seq.strokes.is_empty() {
                // Exact duplicates (same command) are dead
                // rows too; reporting the table clean hid
                // them (proof11).
                report.duplicates.push((
                    format!("{} {} {}", a.profile.name(), a.mode, a.sequence.format()),
                    a.command.clone(),
                    b.command.clone(),
                ));
            } else if a_seq.is_prefix_of(b_seq) {
                report.prefix_shadowed.push((
                    format!("{} {} {}", a.profile.name(), a.mode, a_seq.format()),
                    format!("{} {} {}", b.profile.name(), b.mode, b_seq.format()),
                ));
            } else if b_seq.is_prefix_of(a_seq) {
                report.prefix_shadowed.push((
                    format!("{} {} {}", b.profile.name(), b.mode, b_seq.format()),
                    format!("{} {} {}", a.profile.name(), a.mode, a_seq.format()),
                ));
            }
        }
    }
    report
}

/// The built-in binding table for a profile. These are the
/// sequences the planners understand, in table form, so a
/// settings UI can list them and [`analyze_bindings`] can
/// prove the shipped table has no conflicts.
pub fn default_bindings(profile: KeymapProfile) -> Vec<Binding> {
    let rows: &[(&str, &str, &str)] = match profile {
        KeymapProfile::Vim => &[
            ("normal", "h", "move-left"),
            ("normal", "j", "move-down"),
            ("normal", "k", "move-up"),
            ("normal", "l", "move-right"),
            ("normal", "w", "word-forward"),
            ("normal", "b", "word-back"),
            ("normal", "e", "word-end"),
            ("normal", "g g", "file-start"),
            ("normal", "G", "file-end"),
            ("normal", "d d", "delete-line"),
            ("normal", "y y", "yank-line"),
            ("normal", "c c", "change-line"),
            ("normal", "x", "delete-char"),
            ("normal", "p", "paste-after"),
            ("normal", "P", "paste-before"),
            ("normal", "u", "undo"),
            ("normal", "Ctrl+r", "redo"),
            ("normal", "i", "enter-insert"),
            ("normal", "a", "enter-insert-after"),
            ("normal", "v", "enter-visual"),
            ("normal", "V", "enter-visual-line"),
            ("normal", ".", "repeat-last-change"),
            ("insert", "Esc", "exit-to-normal"),
            ("insert", "Ctrl+w", "delete-word-backward"),
            ("visual", "d", "delete-selection"),
            ("visual", "y", "yank-selection"),
            ("visual", "c", "change-selection"),
            ("visual", "Esc", "exit-to-normal"),
        ],
        KeymapProfile::Emacs => &[
            ("emacs", "C-f", "move-right"),
            ("emacs", "C-b", "move-left"),
            ("emacs", "C-n", "move-down"),
            ("emacs", "C-p", "move-up"),
            ("emacs", "C-a", "line-start"),
            ("emacs", "C-e", "line-end"),
            ("emacs", "M-f", "word-forward"),
            ("emacs", "M-b", "word-back"),
            ("emacs", "C-k", "kill-line"),
            ("emacs", "C-y", "yank"),
            ("emacs", "M-y", "yank-pop"),
            ("emacs", "C-w", "kill-region"),
            ("emacs", "M-w", "copy-region"),
            ("emacs", "C-Space", "set-mark"),
            ("emacs", "C-g", "cancel"),
            ("emacs", "C-s", "search-forward"),
            ("emacs", "C-r", "search-backward"),
            ("emacs", "C-x C-s", "save"),
            ("emacs", "C-x C-f", "open-file"),
            ("emacs", "C-x u", "undo"),
            ("emacs", "C-x b", "switch-buffer"),
            ("emacs", "C-x k", "kill-buffer"),
            ("emacs", "M-x", "named-command"),
            ("emacs", "M-%", "query-replace"),
        ],
        KeymapProfile::Default => &[
            ("global", "Ctrl+s", "save"),
            ("global", "Ctrl+o", "open-file"),
            ("global", "Ctrl+n", "new-tab"),
            ("global", "Ctrl+w", "close-tab"),
            ("global", "Ctrl+z", "undo"),
            ("global", "Ctrl+Shift+z", "redo"),
            ("global", "Ctrl+f", "find"),
            ("global", "Ctrl+h", "replace"),
            ("global", "Ctrl+Shift+p", "command-palette"),
            ("global", "Ctrl+Shift+o", "toggle-outline"),
            ("global", "Ctrl+g", "go-to-line"),
            ("global", "Ctrl+k Ctrl+0", "fold-all"),
            ("global", "Ctrl+k Ctrl+j", "unfold-all"),
            ("global", "Alt+z", "toggle-wrap"),
            ("global", "F2", "rename"),
        ],
    };
    rows.iter()
        .filter_map(|(mode, seq, command)| {
            parse_sequence(seq).ok().map(|sequence| Binding {
                profile,
                mode: mode.to_string(),
                sequence,
                command: command.to_string(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stroke_notations_agree() {
        assert_eq!(
            parse_stroke("Ctrl+Shift+P").unwrap().format(),
            "Ctrl+Shift+P"
        );
        assert_eq!(parse_stroke("C-x").unwrap().format(), "Ctrl+x");
        assert_eq!(parse_stroke("M-x").unwrap().format(), "Meta+x");
        assert_eq!(parse_stroke("<C-r>").unwrap().format(), "Ctrl+r");
        assert_eq!(parse_stroke("<Esc>").unwrap().key, Key::Escape);
        assert_eq!(parse_stroke("S-Tab").unwrap().format(), "Shift+Tab");
        assert_eq!(parse_stroke("A").unwrap(), parse_stroke("Shift+a").unwrap());
        assert_eq!(
            parse_stroke("C-@").unwrap(),
            parse_stroke("C-Space").unwrap()
        );
        assert_eq!(parse_stroke("F5").unwrap().key, Key::F(5));
        assert_eq!(parse_stroke("Ctrl++").unwrap().key, Key::Char('+'));
        assert_eq!(parse_stroke("C-x").unwrap().format_emacs(), "C-x");
        assert!(parse_stroke("").is_err());
        assert!(parse_stroke("Ctrl+Banana").is_err());
        assert!(parse_stroke("F99").is_err());
    }

    #[test]
    fn sequence_parse_and_prefix() {
        let cx = parse_sequence("C-x").unwrap();
        let cxs = parse_sequence("C-x C-s").unwrap();
        assert!(cx.is_prefix_of(&cxs));
        assert!(!cxs.is_prefix_of(&cx));
        assert_eq!(cxs.format(), "Ctrl+x Ctrl+s");
        assert_eq!(cxs.format_emacs(), "C-x C-s");
        assert!(parse_sequence("").is_err());
        assert!(parse_sequence(&"a ".repeat(100)).is_err());
    }

    #[test]
    fn vim_operator_motion_and_counts() {
        let plan = plan_vim("3dw", VimMode::Normal).unwrap();
        assert!(plan.complete);
        assert_eq!(
            plan.actions,
            vec![PlannedAction::Operate {
                operator: Operator::Delete,
                target: Target::Motion(Motion::WordForward),
                count: 3,
                register: None,
            }]
        );
        // Counts multiply: 2d3w deletes six words.
        let plan = plan_vim("2d3w", VimMode::Normal).unwrap();
        assert!(matches!(
            plan.actions[0],
            PlannedAction::Operate { count: 6, .. }
        ));
        // Huge counts saturate, never wrap.
        let plan = plan_vim("99999999dw", VimMode::Normal).unwrap();
        assert!(matches!(
            plan.actions[0],
            PlannedAction::Operate {
                count: MAX_COUNT,
                ..
            }
        ));
    }

    #[test]
    fn vim_doubled_operators_registers_text_objects() {
        let plan = plan_vim("\"ayy", VimMode::Normal).unwrap();
        assert_eq!(
            plan.actions,
            vec![PlannedAction::Operate {
                operator: Operator::Yank,
                target: Target::Line { to_line_end: false },
                count: 1,
                register: Some('a'),
            }]
        );
        let plan = plan_vim("ci\"", VimMode::Normal).unwrap();
        assert_eq!(
            plan.actions,
            vec![PlannedAction::Operate {
                operator: Operator::Change,
                target: Target::TextObject {
                    inner: true,
                    kind: '"'
                },
                count: 1,
                register: None,
            }]
        );
        assert_eq!(plan.mode_after, "insert");
        let plan = plan_vim("da(", VimMode::Normal).unwrap();
        assert!(matches!(
            plan.actions[0],
            PlannedAction::Operate {
                target: Target::TextObject {
                    inner: false,
                    kind: '('
                },
                ..
            }
        ));
        let plan = plan_vim(">>", VimMode::Normal).unwrap();
        assert!(matches!(
            plan.actions[0],
            PlannedAction::Operate {
                operator: Operator::Indent,
                target: Target::Line { .. },
                ..
            }
        ));
    }

    #[test]
    fn vim_insert_round_trip_and_motions() {
        let plan = plan_vim("ihello<Esc>w", VimMode::Normal).unwrap();
        assert_eq!(plan.actions.len(), 4);
        assert!(matches!(plan.actions[0], PlannedAction::EnterInsert { .. }));
        assert_eq!(plan.actions[1], PlannedAction::InsertText("hello".into()));
        assert_eq!(plan.actions[2], PlannedAction::ExitToNormal);
        assert_eq!(
            plan.actions[3],
            PlannedAction::Move {
                motion: Motion::WordForward,
                count: 1
            }
        );
        assert_eq!(plan.mode_after, "normal");
        // Bare 0 is line-start, not a count.
        let plan = plan_vim("0", VimMode::Normal).unwrap();
        assert_eq!(
            plan.actions[0],
            PlannedAction::Move {
                motion: Motion::LineStart,
                count: 1
            }
        );
        let plan = plan_vim("ggG", VimMode::Normal).unwrap();
        assert_eq!(plan.actions.len(), 2);
        let plan = plan_vim("fx", VimMode::Normal).unwrap();
        assert_eq!(
            plan.actions[0],
            PlannedAction::Move {
                motion: Motion::FindChar {
                    ch: 'x',
                    forward: true,
                    till: false
                },
                count: 1
            }
        );
    }

    #[test]
    fn vim_visual_search_ex_and_macros() {
        let plan = plan_vim("vwd", VimMode::Normal).unwrap();
        assert!(matches!(plan.actions[0], PlannedAction::EnterVisual { .. }));
        assert!(matches!(
            plan.actions[2],
            PlannedAction::Operate {
                target: Target::Selection,
                ..
            }
        ));
        assert_eq!(plan.mode_after, "normal");
        let plan = plan_vim("/needle<CR>n", VimMode::Normal).unwrap();
        assert_eq!(
            plan.actions[0],
            PlannedAction::Search {
                pattern: "needle".into(),
                forward: true
            }
        );
        assert_eq!(plan.actions[1], PlannedAction::SearchNext { forward: true });
        let plan = plan_vim(":wq<CR>", VimMode::Normal).unwrap();
        assert_eq!(plan.actions[0], PlannedAction::ExCommand("wq".into()));
        let plan = plan_vim("qa", VimMode::Normal).unwrap();
        assert_eq!(
            plan.actions[0],
            PlannedAction::StartMacroRecord { register: 'a' }
        );
        let plan = plan_vim("3@a", VimMode::Normal).unwrap();
        assert_eq!(
            plan.actions[0],
            PlannedAction::PlayMacro {
                register: 'a',
                count: 3
            }
        );
        let plan = plan_vim("ma'a", VimMode::Normal).unwrap();
        assert_eq!(plan.actions[0], PlannedAction::SetMark('a'));
        assert!(matches!(plan.actions[1], PlannedAction::JumpToMark { .. }));
    }

    #[test]
    fn vim_incomplete_and_unsupported_are_honest() {
        for (input, pending_part) in [
            ("d", "delete"),
            ("f", "character"),
            ("3", "count"),
            ("g", "g"),
            ("\"a", "register"),
            ("/needle", "search"),
            (":wq", "ex command"),
        ] {
            let plan = plan_vim(input, VimMode::Normal).unwrap();
            assert!(!plan.complete, "{input}");
            assert!(
                plan.pending.as_deref().unwrap_or("").contains(pending_part),
                "{input}: {:?}",
                plan.pending
            );
        }
        let plan = plan_vim("§", VimMode::Normal).unwrap();
        assert_eq!(plan.unsupported_count(), 1);
        // Unterminated angle bracket is literal text, no panic.
        let plan = plan_vim("i<Esc", VimMode::Normal).unwrap();
        assert_eq!(plan.mode_after, "insert");
        assert!(plan_vim(&"w".repeat(2000), VimMode::Normal).is_err());
    }

    #[test]
    fn emacs_chords_kill_yank_and_prefix() {
        let plan = plan_emacs("C-f C-n M-f").unwrap();
        assert_eq!(plan.actions.len(), 3);
        assert!(plan.complete);
        let plan = plan_emacs("C-x C-s").unwrap();
        assert_eq!(
            plan.actions,
            vec![PlannedAction::Command {
                name: "save",
                count: 1
            }]
        );
        let plan = plan_emacs("C-k C-y M-y").unwrap();
        let names: Vec<&str> = plan
            .actions
            .iter()
            .map(|a| match a {
                PlannedAction::Command { name, .. } => *name,
                _ => "?",
            })
            .collect();
        assert_eq!(names, ["kill-line", "yank", "yank-pop"]);
        let plan = plan_emacs("C-Space C-w").unwrap();
        assert_eq!(plan.actions.len(), 2);
        let plan = plan_emacs("C-x").unwrap();
        assert!(!plan.complete);
        assert!(plan.pending.unwrap().contains("C-x"));
        let plan = plan_emacs("M-x goto-line").unwrap();
        assert_eq!(
            plan.actions,
            vec![PlannedAction::NamedCommand("goto-line".into())]
        );
        let plan = plan_emacs("hello C-a").unwrap();
        assert_eq!(plan.actions[0], PlannedAction::InsertText("hello".into()));
        assert!(matches!(plan.actions[1], PlannedAction::Move { .. }));
        let plan = plan_emacs("C-z").unwrap();
        assert_eq!(plan.unsupported_count(), 1);
    }

    #[test]
    fn binding_tables_parse_and_conflicts_found() {
        let table = "\
# mine
vim normal dd = delete-line
vim normal d = delete-operator
emacs emacs C-x C-s = save
default global Ctrl+Shift+P = command-palette
";
        let bindings = parse_bindings(table).unwrap();
        assert_eq!(bindings.len(), 4);
        let report = analyze_bindings(&bindings);
        // `d` shadows `dd` in vim normal.
        assert_eq!(report.prefix_shadowed.len(), 1);
        assert!(report.duplicates.is_empty());

        let dup = parse_bindings("vim normal x = delete-char\nvim normal x = cut\n").unwrap();
        let report = analyze_bindings(&dup);
        assert_eq!(report.duplicates.len(), 1);
        // Same sequence in different modes is not a conflict.
        let ok = parse_bindings("vim normal x = a\nvim visual x = b\n").unwrap();
        assert!(analyze_bindings(&ok).is_clean());
        assert!(parse_bindings("vim normal x delete-char").is_err());
        assert!(parse_bindings("bogus normal x = y").is_err());
        assert!(parse_bindings("vim normal x = rm -rf").is_err());
    }

    #[test]
    fn default_binding_tables_are_clean() {
        for profile in [
            KeymapProfile::Vim,
            KeymapProfile::Emacs,
            KeymapProfile::Default,
        ] {
            let bindings = default_bindings(profile);
            assert!(!bindings.is_empty(), "{}", profile.name());
            let report = analyze_bindings(&bindings);
            assert!(report.is_clean(), "{}: {report:?}", profile.name());
        }
        let plan = plan_keymap("default", "Ctrl+Shift+P").unwrap();
        assert_eq!(
            plan.actions,
            vec![PlannedAction::NamedCommand("command-palette".into())]
        );
        let plan = plan_keymap("default", "Ctrl+k").unwrap();
        assert!(!plan.complete);
        assert!(plan_keymap("bogus", "x").is_err());
    }

    #[test]
    fn describe_is_human_readable() {
        let plan = plan_vim("3dw", VimMode::Normal).unwrap();
        assert_eq!(plan.actions[0].describe(), "delete word-forward ×3");
        assert_eq!(plan.actions[0].name(), "operate");
    }
    #[test]
    fn proof7_analyze_bindings_over_cap_truncated() {
        let seq = parse_sequence("g").unwrap();
        let bindings: Vec<Binding> = (0..5_000)
            .map(|i| Binding {
                profile: KeymapProfile::Vim,
                mode: "normal".into(),
                sequence: seq.clone(),
                command: format!("cmd{i}"),
            })
            .collect();
        let report = analyze_bindings(&bindings);
        assert!(report.truncated);
        assert_eq!(report.total, 5_000);
        assert!(report.duplicates.len() <= MAX_BINDINGS * MAX_BINDINGS);
    }
    #[test]
    fn proof9_is_clean_and_forged_strokes() {
        // Truncated analysis is not clean.
        let many: Vec<Binding> = (0..=MAX_BINDINGS)
            .map(|i| Binding {
                profile: KeymapProfile::Vim,
                mode: format!("m{i}"),
                sequence: KeySequence::new(vec![KeyStroke::plain(Key::Char('a'))]),
                command: "x".into(),
            })
            .collect();
        let report = analyze_bindings(&many);
        assert!(report.truncated);
        assert!(!report.is_clean());
        // Forged strokes that format identically are duplicates,
        // and mode case cannot hide a duplicate either.
        let forged = |shift: bool, mode: &str, command: &str| Binding {
            profile: KeymapProfile::Vim,
            mode: mode.into(),
            sequence: KeySequence::new(vec![KeyStroke {
                ctrl: false,
                alt: false,
                shift,
                meta: false,
                key: Key::Char('A'),
            }]),
            command: command.into(),
        };
        let report = analyze_bindings(&[
            forged(false, "Normal", "one"),
            forged(true, "normal", "two"),
        ]);
        assert_eq!(report.duplicates.len(), 1, "{report:?}");
        // Non-canonical F-key numbers and invisible keys refuse.
        assert!(parse_stroke("F+5").is_err());
        assert!(parse_stroke("F05").is_err());
        assert!(parse_stroke("\u{202e}").is_err());
        assert!(parse_stroke("\u{e0041}").is_err());
        assert!(parse_stroke("F5").is_ok());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_exact_duplicate_and_empty_sequence_not_clean() {
        let binding = |seq: Vec<KeyStroke>, cmd: &str| Binding {
            profile: KeymapProfile::Vim,
            mode: "normal".into(),
            sequence: KeySequence::new(seq),
            command: cmd.into(),
        };
        let d = || vec![KeyStroke::plain(Key::Char('d'))];
        // Exact duplicate (same command) is still a dead row: not clean.
        let report = analyze_bindings(&[binding(d(), "delete"), binding(d(), "delete")]);
        assert!(!report.is_clean(), "exact duplicate reported clean");
        assert_eq!(report.duplicates.len(), 1);
        // Forged empty sequence / empty command / overlong sequence.
        let report = analyze_bindings(&[binding(vec![], "delete")]);
        assert!(!report.is_clean(), "empty sequence reported clean");
        let report = analyze_bindings(&[binding(d(), "")]);
        assert!(!report.is_clean(), "empty command reported clean");
        let long: Vec<KeyStroke> = (0..MAX_SEQUENCE_STROKES + 1)
            .map(|_| KeyStroke::plain(Key::Char('d')))
            .collect();
        let report = analyze_bindings(&[binding(long, "delete")]);
        assert!(
            !report.is_clean(),
            "overlong forged sequence reported clean"
        );
        let report = analyze_bindings(&[binding(d(), "delete")]);
        assert!(report.is_clean());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_vim_case_operator_linewise_doubling() {
        for (input, op) in [
            ("guu", Operator::LowerCase),
            ("gUU", Operator::UpperCase),
            ("g~~", Operator::ToggleCase),
        ] {
            let plan = plan_vim(input, VimMode::Normal).unwrap();
            assert!(plan.complete, "{input}: {plan:?}");
            assert_eq!(
                plan.actions,
                vec![PlannedAction::Operate {
                    operator: op,
                    target: Target::Line { to_line_end: false },
                    count: 1,
                    register: None,
                }],
                "{input}"
            );
        }
        let plan = plan_vim("2guu", VimMode::Normal).unwrap();
        assert!(matches!(
            plan.actions[0],
            PlannedAction::Operate { count: 2, .. }
        ));
    }
}
