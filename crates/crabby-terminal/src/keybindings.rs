//! Keybinding profiles: parse, canonicalise, and conflict-check
//! the terminal's keyboard shortcuts.
//!
//! The shortcuts themselves live in `main.rs` (hard-coded match
//! arms, documented in the crate README). This module is the
//! data layer underneath them: a chord type with one canonical
//! spelling (`Ctrl+Shift+T`, never `shift+ctrl+t` or
//! `CTRL+SHIFT+t`), the default binding table mirroring the
//! documented keys, conflict detection (two actions on one
//! chord; a binding that shadows a shell control key like
//! Ctrl+C), and a parser for user override lines
//! (`action = chord`, one per line) that reports every bad line
//! instead of failing on the first. The event loop consults
//! [`load_overrides`] at startup (config file beside the
//! session file, or `CRABBY_TERMINAL_KEYBINDINGS`), and
//! [`default_bindings`] is pinned by
//! tests so the README, the help text, and this table cannot
//! drift apart silently.
//!
//! Parsing is bounded and total: hostile config text yields
//! errors with line numbers, never a panic or an unbounded
//! allocation.

/// Override lines parsed from one config text.
pub const MAX_BINDING_LINES: usize = 512;
/// Characters in one chord spelling.
pub const MAX_CHORD_CHARS: usize = 64;
/// Characters in one override line; longer lines are refused
/// whole rather than echoed into an error.
pub const MAX_BINDING_LINE_CHARS: usize = 256;

/// Format characters that render as nothing or reorder their
/// surroundings; never valid in a key, and never echoed into
/// an error message (config text is untrusted input to the
/// status bar / log).
fn is_hidden_format(c: char) -> bool {
    crate::proof2::is_hidden_format(c)
}

/// Untrusted text quoted in an error: controls and format
/// characters stripped, length capped, so a hostile config
/// cannot inject escape sequences or flood the status bar
/// through its own error messages.
fn echo(text: &str) -> String {
    let mut out: String = text
        .chars()
        .filter(|c| !c.is_control() && !is_hidden_format(*c))
        .take(48)
        .collect();
    if text.chars().count() > 48 {
        out.push('\u{2026}');
    }
    out
}

/// Modifier keys, as a set. `meta` is Cmd on macOS / Super
/// elsewhere; the terminal's own defaults do not use it, but
/// user bindings may.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Modifiers {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    pub meta: bool,
}

impl Modifiers {
    const fn new(ctrl: bool, shift: bool, alt: bool, meta: bool) -> Modifiers {
        Modifiers {
            ctrl,
            shift,
            alt,
            meta,
        }
    }
    pub const NONE: Modifiers = Modifiers::new(false, false, false, false);
    pub const CTRL: Modifiers = Modifiers::new(true, false, false, false);
    pub const CTRL_SHIFT: Modifiers = Modifiers::new(true, true, false, false);
    pub const ALT: Modifiers = Modifiers::new(false, false, true, false);
    pub const SHIFT: Modifiers = Modifiers::new(false, true, false, false);

    fn any(self) -> bool {
        self.ctrl || self.shift || self.alt || self.meta
    }
}

/// The non-modifier key of a chord. Character keys are stored
/// lowercase (`'t'`, never `'T'` — Shift is a modifier, so
/// `Ctrl+Shift+T` and `Ctrl+T` stay distinct chords).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Char(char),
    /// F1..=F24.
    F(u8),
    Tab,
    Enter,
    Escape,
    Space,
    Backspace,
    Delete,
    Insert,
    Home,
    End,
    PageUp,
    PageDown,
    Left,
    Right,
    Up,
    Down,
}

impl Key {
    /// Canonical spelling: uppercase letter for chars, the
    /// usual name otherwise (`PageUp`, `F3`, `=`).
    pub fn label(self) -> String {
        match self {
            // Glyphs that are chord syntax get word spellings
            // so the label always parses back to the same key:
            // '+' would read as a separator (and `Ctrl++` is
            // the '=' key), ' ' would be trimmed away.
            Key::Char('+') => "PlusKey".into(),
            // Char(' ') is non-canonical (Space is the
            // key); label it as the chord it means.
            Key::Char(' ') => "Space".into(),
            Key::Char(c) if c.is_control() || is_hidden_format(c) => {
                format!("U{:04X}", c as u32)
            }
            Key::Char(c) if c.is_alphabetic() => {
                let mut upper = c.to_uppercase();
                match (upper.next(), upper.next()) {
                    // Only use the uppercase spelling when it
                    // parses back to this key: 'ı' uppercases
                    // to 'I' (which parses as 'i') and 'ſ' to
                    // 'S' ('s'), so those take the Uxxxx form.
                    (Some(u), None) if u.to_lowercase().eq(std::iter::once(c)) => u.to_string(),
                    (Some(_), None) => format!("U{:04X}", c as u32),
                    _ => c.to_string(),
                }
            }
            Key::Char(c) => c.to_string(),
            Key::F(n) => format!("F{n}"),
            Key::Tab => "Tab".into(),
            Key::Enter => "Enter".into(),
            Key::Escape => "Esc".into(),
            Key::Space => "Space".into(),
            Key::Backspace => "Backspace".into(),
            Key::Delete => "Delete".into(),
            Key::Insert => "Insert".into(),
            Key::Home => "Home".into(),
            Key::End => "End".into(),
            Key::PageUp => "PageUp".into(),
            Key::PageDown => "PageDown".into(),
            Key::Left => "Left".into(),
            Key::Right => "Right".into(),
            Key::Up => "Up".into(),
            Key::Down => "Down".into(),
        }
    }

    fn parse(token: &str) -> Option<Key> {
        let lower = token.to_ascii_lowercase();
        Some(match lower.as_str() {
            "tab" => Key::Tab,
            "enter" | "return" => Key::Enter,
            "esc" | "escape" => Key::Escape,
            "space" => Key::Space,
            "backspace" | "bksp" => Key::Backspace,
            "delete" | "del" => Key::Delete,
            "insert" | "ins" => Key::Insert,
            "home" => Key::Home,
            "end" => Key::End,
            "pageup" | "pgup" | "prior" => Key::PageUp,
            "pagedown" | "pgdn" | "next" => Key::PageDown,
            "left" => Key::Left,
            "right" => Key::Right,
            "up" => Key::Up,
            "down" => Key::Down,
            // Punctuation aliases people actually type.
            "plus" => Key::Char('='),
            "minus" => Key::Char('-'),
            "comma" => Key::Char(','),
            "period" | "dot" => Key::Char('.'),
            "slash" => Key::Char('/'),
            "backslash" => Key::Char('\\'),
            "pluskey" => Key::Char('+'),
            // U0020 is Space under another spelling
            // (proof15): canonicalise, or Alt+U0020
            // validates yet can never fire for a real
            // Alt+Space event.
            "u0020" => Key::Space,
            _ if lower.len() > 1
                && lower.starts_with('u')
                && (4..=6).contains(&(lower.len() - 1))
                && lower[1..].bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                // Uxxxx spelling (the label form for keys
                // whose glyph is syntax or case-ambiguous).
                // Controls/format/whitespace stay unbindable
                // however they are spelled.
                let value = u32::from_str_radix(&lower[1..], 16).ok()?;
                let c = char::from_u32(value)?;
                if c.is_control() || c.is_whitespace() || is_hidden_format(c) {
                    return None;
                }
                let mut lower_chars = c.to_lowercase();
                match (lower_chars.next(), lower_chars.next()) {
                    (Some(l), None) => Key::Char(l),
                    _ => Key::Char(c),
                }
            }
            _ => {
                if let Some(rest) = lower.strip_prefix('f') {
                    // Canonical decimal only: F01 is not F1.
                    if !rest.is_empty()
                        && rest.len() <= 2
                        && rest.bytes().all(|b| b.is_ascii_digit())
                        && !(rest.len() > 1 && rest.starts_with('0'))
                    {
                        if let Ok(n) = rest.parse::<u8>() {
                            if (1..=24).contains(&n) {
                                return Some(Key::F(n));
                            }
                        }
                    }
                }
                let mut chars = token.chars();
                let c = chars.next()?;
                if chars.next().is_some()
                    || c.is_control()
                    || c.is_whitespace()
                    || is_hidden_format(c)
                {
                    return None;
                }
                // Canonicalise case beyond ASCII too (É -> é),
                // unless lowercasing expands to several chars.
                let mut lower_chars = c.to_lowercase();
                match (lower_chars.next(), lower_chars.next()) {
                    (Some(l), None) => Key::Char(l),
                    _ => Key::Char(c),
                }
            }
        })
    }
}

/// One keyboard chord: modifiers + key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Chord {
    pub modifiers: Modifiers,
    pub key: Key,
}

impl Chord {
    pub const fn new(modifiers: Modifiers, key: Key) -> Chord {
        Chord { modifiers, key }
    }

    /// Canonical spelling, modifiers in Ctrl, Shift, Alt, Meta
    /// order: `Ctrl+Shift+T`, `Alt+1`, `Shift+PageUp`, `F3`.
    pub fn label(self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if self.modifiers.ctrl {
            parts.push("Ctrl");
        }
        if self.modifiers.shift {
            parts.push("Shift");
        }
        if self.modifiers.alt {
            parts.push("Alt");
        }
        if self.modifiers.meta {
            parts.push("Meta");
        }
        if parts.is_empty() {
            self.key.label()
        } else {
            format!("{}+{}", parts.join("+"), self.key.label())
        }
    }

    /// Parse a chord spelling. Modifier order and case do not
    /// matter; aliases (`control`, `option`, `cmd`, `super`,
    /// `pgup`, `return`, …) are accepted. A bare key with no
    /// modifier parses too — whether it may be *bound* is
    /// [`validate_binding`]'s question, not the parser's.
    pub fn parse(text: &str) -> Result<Chord, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("empty chord".into());
        }
        if text.chars().count() > MAX_CHORD_CHARS {
            return Err(format!("chord longer than {MAX_CHORD_CHARS} characters"));
        }
        // `Ctrl++` means Ctrl plus the '+' key spelled '=' on
        // most layouts; treat a trailing "++" as the plus key.
        let (body, plus_key) = match text.strip_suffix("++") {
            Some(head) => (head, true),
            None => (text, false),
        };
        let mut modifiers = Modifiers::NONE;
        let mut key: Option<Key> = if plus_key { Some(Key::Char('=')) } else { None };
        for token in body.split('+') {
            let token = token.trim();
            if token.is_empty() {
                return Err(format!("empty component in chord '{}'", echo(text)));
            }
            let lower = token.to_ascii_lowercase();
            let slot = match lower.as_str() {
                "ctrl" | "control" | "ctl" => Some(&mut modifiers.ctrl),
                "shift" => Some(&mut modifiers.shift),
                "alt" | "option" | "opt" => Some(&mut modifiers.alt),
                "meta" | "cmd" | "command" | "super" | "win" => Some(&mut modifiers.meta),
                _ => None,
            };
            if let Some(slot) = slot {
                if *slot {
                    return Err(format!(
                        "duplicate modifier '{}' in chord '{}'",
                        echo(token),
                        echo(text)
                    ));
                }
                *slot = true;
                continue;
            }
            if key.is_some() {
                return Err(format!("more than one key in chord '{}'", echo(text)));
            }
            key = Some(Key::parse(token).ok_or_else(|| {
                format!("unknown key '{}' in chord '{}'", echo(token), echo(text))
            })?);
        }
        match key {
            Some(key) => Ok(Chord { modifiers, key }),
            None => Err(format!("chord '{}' has modifiers but no key", echo(text))),
        }
    }

    /// True for chords a shell program expects to receive:
    /// Ctrl+letter control codes (Ctrl+C interrupt, Ctrl+D
    /// EOF, Ctrl+Z suspend, …) and their punctuation kin
    /// (Ctrl+[ Esc, Ctrl+@ NUL, Ctrl+/ US, Ctrl+? DEL,
    /// and Ctrl+2..8, the digit spellings of the same
    /// control codes: NUL/ESC/FS/GS/RS/US/DEL, proof 20),
    /// unmodified keys (typing, editing, navigation, Escape —
    /// function keys excepted, terminals conventionally
    /// intercept those), and Shift-only typing keys
    /// (Shift+T is how a capital T is typed; Shift+Tab is
    /// backtab). Binding a terminal action to one of these
    /// steals it from every program in the pane, so defaults
    /// never do and overrides are flagged by
    /// [`validate_binding`]. Ctrl+Shift+letter is the
    /// conventional escape hatch and is not reserved.
    pub fn is_shell_reserved(self) -> bool {
        let m = self.modifiers;
        if !m.any() {
            return !matches!(self.key, Key::F(_));
        }
        if m.shift && !m.ctrl && !m.alt && !m.meta {
            return matches!(
                self.key,
                Key::Char(_) | Key::Tab | Key::Enter | Key::Space | Key::Backspace
            );
        }
        if m.ctrl && !m.shift && !m.alt && !m.meta {
            return match self.key {
                Key::Char(c) => {
                    c.is_ascii_alphabetic()
                        // Char(' ') is Ctrl+Space (NUL) under
                        // its U0020 spelling: reserved like
                        // Key::Space below, or an override
                        // could bind it dead-or-stealing.
                        || matches!(c, ' ' | '[' | '\\' | ']' | '^' | '_' | '@' | '/' | '?' | '2'..='8')
                }
                Key::Space | Key::Enter | Key::Backspace | Key::Escape => true,
                _ => false,
            };
        }
        false
    }
}

/// Terminal actions a chord can be bound to. Mirrors the
/// documented shortcuts; `name()` is the stable config-file
/// spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    NewTab,
    CloseTab,
    NextTab,
    PrevTab,
    JumpTab(u8), // Alt+1..9
    ReopenClosedTab,
    DuplicateTab,
    RenameTab,
    Find,
    CycleTheme,
    CopyLastCommandOutput,
    ExportTranscript,
    Copy,
    Paste,
    FontIncrease,
    FontDecrease,
    FontReset,
    Settings,
    ClosePane,
    PrevPrompt,
    NextPrompt,
    ScrollPageUp,
    ScrollPageDown,
    SplitRight,
    SplitDown,
    ToggleBookmark,
    NextBookmark,
    PrevBookmark,
}

impl Action {
    pub fn name(self) -> String {
        match self {
            Action::NewTab => "new-tab".into(),
            Action::CloseTab => "close-tab".into(),
            Action::NextTab => "next-tab".into(),
            Action::PrevTab => "prev-tab".into(),
            Action::JumpTab(n) => format!("jump-tab-{n}"),
            Action::ReopenClosedTab => "reopen-closed-tab".into(),
            Action::DuplicateTab => "duplicate-tab".into(),
            Action::RenameTab => "rename-tab".into(),
            Action::Find => "find".into(),
            Action::CycleTheme => "cycle-theme".into(),
            Action::CopyLastCommandOutput => "copy-last-command-output".into(),
            Action::ExportTranscript => "export-transcript".into(),
            Action::Copy => "copy".into(),
            Action::Paste => "paste".into(),
            Action::FontIncrease => "font-increase".into(),
            Action::FontDecrease => "font-decrease".into(),
            Action::FontReset => "font-reset".into(),
            Action::Settings => "settings".into(),
            Action::ClosePane => "close-pane".into(),
            Action::PrevPrompt => "prev-prompt".into(),
            Action::NextPrompt => "next-prompt".into(),
            Action::ScrollPageUp => "scroll-page-up".into(),
            Action::ScrollPageDown => "scroll-page-down".into(),
            Action::SplitRight => "split-right".into(),
            Action::SplitDown => "split-down".into(),
            Action::ToggleBookmark => "toggle-bookmark".into(),
            Action::NextBookmark => "next-bookmark".into(),
            Action::PrevBookmark => "prev-bookmark".into(),
        }
    }

    pub fn parse(name: &str) -> Option<Action> {
        // Bound before allocating the normalised copy: action
        // names are short, a megabyte "name" is not one.
        if name.len() > 64 {
            return None;
        }
        let name = name.trim().to_ascii_lowercase().replace('_', "-");
        if let Some(rest) = name.strip_prefix("jump-tab-") {
            // Canonical single digit: jump-tab-01 / +1 are not
            // alternate spellings of jump-tab-1.
            let mut chars = rest.chars();
            return match (chars.next(), chars.next()) {
                (Some(c @ '1'..='9'), None) => Some(Action::JumpTab(c as u8 - b'0')),
                _ => None,
            };
        }
        Some(match name.as_str() {
            "new-tab" => Action::NewTab,
            "close-tab" => Action::CloseTab,
            "next-tab" => Action::NextTab,
            "prev-tab" | "previous-tab" => Action::PrevTab,
            "reopen-closed-tab" | "reopen-tab" => Action::ReopenClosedTab,
            "duplicate-tab" => Action::DuplicateTab,
            "rename-tab" => Action::RenameTab,
            "find" => Action::Find,
            "cycle-theme" => Action::CycleTheme,
            "copy-last-command-output" => Action::CopyLastCommandOutput,
            "export-transcript" => Action::ExportTranscript,
            "copy" => Action::Copy,
            "paste" => Action::Paste,
            "font-increase" => Action::FontIncrease,
            "font-decrease" => Action::FontDecrease,
            "font-reset" => Action::FontReset,
            "settings" => Action::Settings,
            "close-pane" => Action::ClosePane,
            "prev-prompt" | "previous-prompt" => Action::PrevPrompt,
            "next-prompt" => Action::NextPrompt,
            "scroll-page-up" => Action::ScrollPageUp,
            "scroll-page-down" => Action::ScrollPageDown,
            "split-right" => Action::SplitRight,
            "split-down" => Action::SplitDown,
            "toggle-bookmark" => Action::ToggleBookmark,
            "next-bookmark" => Action::NextBookmark,
            "prev-bookmark" | "previous-bookmark" => Action::PrevBookmark,
            _ => return None,
        })
    }
}

/// One action bound to one chord. An action may appear more
/// than once (alternate chords); a chord may not serve two
/// actions (see [`conflicts`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub action: Action,
    pub chord: Chord,
}

/// The documented default shortcuts (README "Use" section).
/// Jump-tab is expanded to Alt+1..=Alt+9.
pub fn default_bindings() -> Vec<Binding> {
    use Action::*;
    use Key::*;
    let (cs, c) = (Modifiers::CTRL_SHIFT, Modifiers::CTRL);
    let b = |action, modifiers, key| Binding {
        action,
        chord: Chord::new(modifiers, key),
    };
    let mut out = vec![
        b(NewTab, cs, Char('t')),
        b(CloseTab, cs, Char('w')),
        b(NextTab, c, Tab),
        b(PrevTab, cs, Tab),
        b(ReopenClosedTab, cs, Char('u')),
        b(DuplicateTab, cs, Char('d')),
        b(RenameTab, cs, Char('r')),
        b(Find, cs, Char('f')),
        b(CycleTheme, cs, Char('l')),
        b(CopyLastCommandOutput, cs, Char('o')),
        b(ExportTranscript, cs, Char('e')),
        b(Copy, cs, Char('c')),
        b(Paste, cs, Char('v')),
        b(FontIncrease, c, Char('=')),
        b(FontDecrease, c, Char('-')),
        b(FontReset, c, Char('0')),
        b(Settings, c, Char(',')),
        b(ClosePane, cs, Char('x')),
        b(PrevPrompt, c, Up),
        b(NextPrompt, c, Down),
        b(ScrollPageUp, Modifiers::SHIFT, PageUp),
        b(ScrollPageDown, Modifiers::SHIFT, PageDown),
        b(
            SplitRight,
            Modifiers {
                alt: true,
                shift: true,
                ..Modifiers::NONE
            },
            Char('='),
        ),
        b(
            SplitDown,
            Modifiers {
                alt: true,
                shift: true,
                ..Modifiers::NONE
            },
            Char('-'),
        ),
        b(ToggleBookmark, cs, Char('b')),
        b(NextBookmark, cs, Char(']')),
        b(PrevBookmark, cs, Char('[')),
    ];
    for n in 1..=9u8 {
        out.push(b(JumpTab(n), Modifiers::ALT, Char((b'0' + n) as char)));
    }
    out
}

/// A problem in a binding table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Conflict {
    /// Two different actions claim the same chord; only one
    /// can win, so the table is ambiguous.
    DuplicateChord {
        chord: Chord,
        first: Action,
        second: Action,
    },
    /// The same action+chord pair listed twice (harmless, but
    /// almost certainly a config mistake).
    Redundant { action: Action, chord: Chord },
    /// The chord is one shell programs expect to receive
    /// (see [`Chord::is_shell_reserved`]).
    ShellReserved { action: Action, chord: Chord },
    /// More bindings than conflicts() examines: the tail
    /// was not checked, so the table must not read clean
    /// (proof22, chief-call: new variant).
    TooManyBindings { count: usize, examined: usize },
}

impl Conflict {
    pub fn describe(&self) -> String {
        match self {
            Conflict::DuplicateChord {
                chord,
                first,
                second,
            } => format!(
                "{} is bound to both {} and {}",
                chord.label(),
                first.name(),
                second.name()
            ),
            Conflict::Redundant { action, chord } => {
                format!("{} = {} is listed twice", action.name(), chord.label())
            }
            Conflict::ShellReserved { action, chord } => format!(
                "{} = {} steals a key shell programs expect",
                action.name(),
                chord.label()
            ),
            Conflict::TooManyBindings { count, examined } => {
                format!("{count} bindings exceed the {examined} examined for conflicts")
            }
        }
    }
}

/// Every conflict in `bindings`, in table order. The default
/// table has none (pinned by test).
pub fn conflicts(bindings: &[Binding]) -> Vec<Conflict> {
    // Examine a bounded prefix, but never report clean
    // past it (proof22: a shell-reserved binding at
    // index 1024 was ignored). Output is capped too; a
    // non-empty result already refuses false-ready.
    const EXAMINED: usize = 8192;
    let total = bindings.len();
    let bindings = &bindings[..total.min(EXAMINED)];
    let mut out = Vec::new();
    if total > EXAMINED {
        out.push(Conflict::TooManyBindings {
            count: total,
            examined: EXAMINED,
        });
    }
    let mut first_by_chord: std::collections::HashMap<Chord, Action> =
        std::collections::HashMap::new();
    for b in bindings {
        if out.len() >= 1024 {
            break;
        }
        if b.chord.is_shell_reserved() {
            out.push(Conflict::ShellReserved {
                action: b.action,
                chord: b.chord,
            });
        }
        match first_by_chord.get(&b.chord) {
            Some(&first) if first == b.action => out.push(Conflict::Redundant {
                action: b.action,
                chord: b.chord,
            }),
            Some(&first) => out.push(Conflict::DuplicateChord {
                chord: b.chord,
                first,
                second: b.action,
            }),
            None => {
                first_by_chord.insert(b.chord, b.action);
            }
        }
    }
    out
}

/// Validate one proposed binding in isolation (the table-level
/// checks are [`conflicts`]).
pub fn validate_binding(binding: Binding) -> Result<(), String> {
    // A hand-constructed chord must be in the domain the
    // parser produces: F0/F25 and control/format character
    // keys have labels that do not parse back and no key
    // event can ever match them.
    if let Action::JumpTab(n) = binding.action {
        if !(1..=9).contains(&n) {
            return Err(format!("jump-tab-{n} is outside jump-tab-1..=jump-tab-9"));
        }
    }
    match binding.chord.key {
        // Character keys are stored lowercase; an uppercase
        // char's label parses back to a different chord, so
        // the binding could never fire.
        Key::Char(c)
            if c.is_alphabetic()
                && c.to_lowercase().count() == 1
                && c.to_lowercase().next() != Some(c) =>
        {
            return Err(format!(
                "character key '{c}' is not in canonical lowercase form"
            ));
        }
        Key::F(n) if !(1..=24).contains(&n) => {
            return Err(format!("function key F{n} is outside F1..=F24"));
        }
        Key::Char(c) if c.is_control() || c.is_whitespace() || is_hidden_format(c) => {
            return Err(format!("character key U{:04X} cannot be bound", c as u32));
        }
        _ => {}
    }
    if binding.chord.is_shell_reserved() {
        return Err(Conflict::ShellReserved {
            action: binding.action,
            chord: binding.chord,
        }
        .describe());
    }
    Ok(())
}

/// Look up the action for a chord (first match wins; a table
/// with conflicts is the caller's bug, reported by
/// [`conflicts`] at load time).
pub fn lookup(bindings: &[Binding], chord: Chord) -> Option<Action> {
    bindings.iter().find(|b| b.chord == chord).map(|b| b.action)
}

/// Result of parsing user override text: the bindings that
/// parsed, plus one error per bad line (never fail-fast, so a
/// user fixing their config sees every problem at once).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedBindings {
    pub bindings: Vec<Binding>,
    pub errors: Vec<String>,
}

/// Parse override lines of the form `action = chord`.
/// Blank lines and `#` comments are skipped. This wrapper
/// drops the unbind list; callers that honour `action = none`
/// use [`parse_overrides`] directly.
pub fn parse_bindings(text: &str) -> ParsedBindings {
    let (parsed, _unbound) = parse_overrides(text);
    parsed
}

/// Strip a `#` comment from an override line. A `#` that is
/// the bound key itself (`Ctrl+#`, `Ctrl+Shift+# # comment`)
/// is not a comment: only a `#` at line start, or preceded
/// by whitespace after a complete `action = chord`, starts
/// one.
fn strip_binding_comment(raw: &str) -> &str {
    for (i, c) in raw.char_indices() {
        if c != '#' {
            continue;
        }
        if i == 0 {
            return &raw[..0];
        }
        let prev = raw[..i].chars().next_back().unwrap_or(' ');
        if !prev.is_whitespace() {
            continue;
        }
        let before = raw[..i].trim_end();
        if let Some((_, chord_part)) = before.split_once('=') {
            let chord_part = chord_part.trim();
            if chord_part.is_empty() || chord_part.ends_with('+') {
                continue; // the '#' is the key being bound
            }
        }
        return &raw[..i];
    }
    raw
}

/// Parse overrides, returning (bindings+errors, unbound
/// actions). Bounded at [`MAX_BINDING_LINES`] non-comment
/// lines and [`MAX_BINDING_LINE_CHARS`] per line; beyond
/// that, errors note the truncation.
pub fn parse_overrides(text: &str) -> (ParsedBindings, Vec<Action>) {
    let mut parsed = ParsedBindings::default();
    let mut unbound = Vec::new();
    let mut seen = 0usize;
    // Examined-input cap (proof23): comment/blank floods
    // must not scan unbounded before the content cap.
    let mut examined = 0usize;
    for (lineno, raw) in text.lines().enumerate() {
        examined += 1;
        if examined > MAX_BINDING_LINES * 4 {
            parsed.errors.push(format!(
                "line {}: more than {} examined lines; rest ignored",
                lineno + 1,
                MAX_BINDING_LINES * 4
            ));
            break;
        }
        if raw.chars().take(MAX_BINDING_LINE_CHARS + 1).count() > MAX_BINDING_LINE_CHARS {
            seen += 1;
            if seen > MAX_BINDING_LINES {
                parsed.errors.push(format!(
                    "line {}: more than {MAX_BINDING_LINES} binding lines; rest ignored",
                    lineno + 1
                ));
                break;
            }
            parsed.errors.push(format!(
                "line {}: longer than {MAX_BINDING_LINE_CHARS} characters; ignored",
                lineno + 1
            ));
            continue;
        }
        let line = strip_binding_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        seen += 1;
        if seen > MAX_BINDING_LINES {
            parsed.errors.push(format!(
                "line {}: more than {MAX_BINDING_LINES} binding lines; rest ignored",
                lineno + 1
            ));
            break;
        }
        let Some((name, chord_text)) = line.split_once('=') else {
            parsed.errors.push(format!(
                "line {}: expected 'action = chord', got '{}'",
                lineno + 1,
                echo(line)
            ));
            continue;
        };
        let Some(action) = Action::parse(name) else {
            parsed.errors.push(format!(
                "line {}: unknown action '{}'",
                lineno + 1,
                echo(name.trim())
            ));
            continue;
        };
        let chord_text = chord_text.trim();
        if chord_text.is_empty() {
            // A truncated line is not an unbind: only the
            // explicit `none` removes a default chord.
            parsed.errors.push(format!(
                "line {}: expected 'action = chord' (or 'action = none' to unbind)",
                lineno + 1
            ));
            continue;
        }
        if chord_text.eq_ignore_ascii_case("none") {
            unbound.push(action);
            continue;
        }
        match Chord::parse(chord_text) {
            Ok(chord) => parsed.bindings.push(Binding { action, chord }),
            Err(e) => parsed.errors.push(format!("line {}: {e}", lineno + 1)),
        }
    }
    (parsed, unbound)
}

/// Apply parsed overrides onto a base table: an override for
/// an action replaces *all* its base chords (so rebinding
/// `find` does not leave the old chord live), unbinds remove
/// the action entirely, and overrides for other actions are
/// appended. The result is not conflict-checked — call
/// [`conflicts`] on it and surface problems to the user.
pub fn apply_overrides(
    base: &[Binding],
    overrides: &[Binding],
    unbound: &[Action],
) -> Vec<Binding> {
    let replaced: std::collections::HashSet<Action> = overrides.iter().map(|b| b.action).collect();
    let unbound_set: std::collections::HashSet<Action> = unbound.iter().copied().collect();
    let mut out: Vec<Binding> = base
        .iter()
        .copied()
        .filter(|b| !replaced.contains(&b.action) && !unbound_set.contains(&b.action))
        .collect();
    out.extend(
        overrides
            .iter()
            .copied()
            .filter(|b| !unbound_set.contains(&b.action)),
    );
    out
}

/// Load a user override file's text into the live table:
/// defaults, with overrides applied and unbinds honoured.
/// An override that would steal a shell key or collide with
/// another action's chord is dropped (the default it tried
/// to replace is restored) and reported in the problems
/// list, so a bad config line can never leave the terminal
/// with an ambiguous or shell-breaking table. Parse errors
/// are reported the same way. Problems are capped so a
/// hostile file cannot flood the status bar.
pub fn load_overrides(text: &str) -> (Vec<Binding>, Vec<String>) {
    let (parsed, unbound) = parse_overrides(text);
    let mut problems: Vec<String> = parsed.errors;
    // Drop shell-reserved, redundant, and unbound-action
    // overrides up front (unbind + rebind of one action is a
    // config mistake worth naming; the unbind wins).
    let mut overrides: Vec<Binding> = Vec::new();
    for binding in parsed.bindings {
        if unbound.contains(&binding.action) {
            problems.push(format!(
                "{} = {} ignored: {} is also unbound",
                binding.action.name(),
                binding.chord.label(),
                binding.action.name()
            ));
        } else if binding.chord.is_shell_reserved() {
            problems.push(format!(
                "{} = {} steals a key shell programs expect; ignored",
                binding.action.name(),
                binding.chord.label()
            ));
        } else if overrides
            .iter()
            .any(|b: &Binding| b.action == binding.action && b.chord == binding.chord)
        {
            problems.push(format!(
                "{} = {} is listed twice; duplicate ignored",
                binding.action.name(),
                binding.chord.label()
            ));
        } else {
            overrides.push(binding);
        }
    }
    // Resolve chord collisions: an override colliding with a
    // *different* action (default or earlier override) is
    // dropped and that action keeps its default chords.
    // Restoring a default can itself collide with a later
    // override, so iterate — each pass drops exactly one
    // override and scans the table once (hash map), keeping
    // a pathological 512-line file linearithmic instead of
    // rescanning pairwise per dropped line.
    loop {
        let table = apply_overrides(&default_bindings(), &overrides, &unbound);
        let mut first_by_chord: std::collections::HashMap<Chord, Action> =
            std::collections::HashMap::new();
        let mut collision = None;
        for b in &table {
            match first_by_chord.get(&b.chord) {
                Some(&first) if first != b.action => {
                    collision = Some(b.chord);
                    break;
                }
                Some(_) => {}
                None => {
                    first_by_chord.insert(b.chord, b.action);
                }
            }
        }
        let Some(chord) = collision else {
            problems.truncate(8);
            return (table, problems);
        };
        // The later override claiming the chord loses; a
        // collision between two overrides drops the second.
        let Some(loser) = overrides.iter().rposition(|b| b.chord == chord) else {
            // Collision among defaults alone cannot happen
            // (pinned conflict-free); bail out with defaults
            // rather than loop forever if that ever changes.
            problems.truncate(8);
            return (default_bindings(), problems);
        };
        let dropped = overrides.remove(loser);
        problems.push(format!(
            "{} = {} collides with another action; ignored",
            dropped.action.name(),
            dropped.chord.label()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chord_canonicalisation() {
        for spelling in [
            "Ctrl+Shift+T",
            "shift+ctrl+t",
            "CONTROL+SHIFT+T",
            " ctrl + shift + t ",
        ] {
            let c = Chord::parse(spelling).unwrap();
            assert_eq!(c.label(), "Ctrl+Shift+T", "{spelling}");
        }
        assert_eq!(Chord::parse("alt+1").unwrap().label(), "Alt+1");
        assert_eq!(Chord::parse("option+pgup").unwrap().label(), "Alt+PageUp");
        assert_eq!(Chord::parse("cmd+k").unwrap().label(), "Meta+K");
        assert_eq!(Chord::parse("Ctrl++").unwrap().label(), "Ctrl+=");
        assert_eq!(Chord::parse("Ctrl+plus").unwrap().label(), "Ctrl+=");
        assert_eq!(Chord::parse("f3").unwrap().label(), "F3");
        assert_eq!(Chord::parse("Shift+Return").unwrap().label(), "Shift+Enter");
        // Round-trip every default.
        for b in default_bindings() {
            assert_eq!(Chord::parse(&b.chord.label()).unwrap(), b.chord);
        }
    }

    #[test]
    fn chord_parse_errors() {
        for bad in [
            "",
            "Ctrl+",
            "Ctrl+Shift",
            "Ctrl+Ctrl+T",
            "Ctrl+T+U",
            "Ctrl+banana",
            "Ctrl+F25",
            "Ctrl+F0",
            "+T",
        ] {
            assert!(Chord::parse(bad).is_err(), "{bad}");
        }
        assert!(Chord::parse(&"x".repeat(200)).is_err());
    }

    #[test]
    fn defaults_are_conflict_free_and_not_reserved() {
        let d = default_bindings();
        assert_eq!(conflicts(&d), Vec::new());
        // Spot-check the documented table.
        assert_eq!(
            lookup(&d, Chord::parse("Ctrl+Shift+F").unwrap()),
            Some(Action::Find)
        );
        assert_eq!(
            lookup(&d, Chord::parse("Alt+9").unwrap()),
            Some(Action::JumpTab(9))
        );
        assert_eq!(lookup(&d, Chord::parse("Ctrl+C").unwrap()), None);
    }

    #[test]
    fn shell_reserved_detection() {
        for reserved in ["Ctrl+C", "Ctrl+D", "Ctrl+Z", "Ctrl+[", "a", "Enter", "Tab"] {
            assert!(
                Chord::parse(reserved).unwrap().is_shell_reserved(),
                "{reserved}"
            );
        }
        for free in [
            "Ctrl+Shift+C",
            "Alt+C",
            "Ctrl+Tab",
            "F3",
            "Shift+PageUp",
            "Ctrl+1",
        ] {
            assert!(!Chord::parse(free).unwrap().is_shell_reserved(), "{free}");
        }
    }

    #[test]
    fn conflict_kinds() {
        let table = vec![
            Binding {
                action: Action::Find,
                chord: Chord::parse("Ctrl+Shift+F").unwrap(),
            },
            Binding {
                action: Action::NewTab,
                chord: Chord::parse("shift+ctrl+f").unwrap(),
            },
            Binding {
                action: Action::Find,
                chord: Chord::parse("Ctrl+Shift+F").unwrap(),
            },
            Binding {
                action: Action::Copy,
                chord: Chord::parse("Ctrl+C").unwrap(),
            },
        ];
        let c = conflicts(&table);
        assert!(c
            .iter()
            .any(|x| matches!(x, Conflict::DuplicateChord { .. })));
        assert!(c.iter().any(|x| matches!(x, Conflict::Redundant { .. })));
        assert!(c
            .iter()
            .any(|x| matches!(x, Conflict::ShellReserved { .. })));
        assert!(validate_binding(table[3]).is_err());
        assert!(validate_binding(table[0]).is_ok());
    }

    #[test]
    fn override_parsing_reports_every_bad_line() {
        let text = "\
# my bindings
find = Ctrl+Alt+F
bogus-action = Ctrl+T
new-tab Ctrl+T
copy = Ctrl+banana
paste = none
jump-tab-3 = Alt+3
";
        let (parsed, unbound) = parse_overrides(text);
        assert_eq!(parsed.bindings.len(), 2);
        assert_eq!(unbound, vec![Action::Paste]);
        assert_eq!(parsed.errors.len(), 3, "{:?}", parsed.errors);
        assert!(parsed.errors[0].contains("line 3"));
    }

    #[test]
    fn apply_overrides_replaces_and_unbinds() {
        let base = default_bindings();
        let (parsed, unbound) = parse_overrides("find = Ctrl+Alt+F\npaste = none\n");
        let table = apply_overrides(&base, &parsed.bindings, &unbound);
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Alt+F").unwrap()),
            Some(Action::Find)
        );
        // Old find chord and paste are gone.
        assert_eq!(lookup(&table, Chord::parse("Ctrl+Shift+F").unwrap()), None);
        assert_eq!(lookup(&table, Chord::parse("Ctrl+Shift+V").unwrap()), None);
        // Untouched defaults remain; result is conflict-free.
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Shift+T").unwrap()),
            Some(Action::NewTab)
        );
        assert_eq!(conflicts(&table), Vec::new());
    }

    #[test]
    fn action_names_round_trip() {
        for b in default_bindings() {
            assert_eq!(Action::parse(&b.action.name()), Some(b.action));
        }
        assert_eq!(Action::parse("jump-tab-0"), None);
        assert_eq!(Action::parse("jump-tab-10"), None);
        assert_eq!(Action::parse("NEW_TAB"), Some(Action::NewTab));
    }

    #[test]
    fn load_overrides_drops_bad_lines_and_keeps_defaults() {
        let (table, problems) = load_overrides(
            "find = Ctrl+Alt+F\ncopy = Ctrl+C\nnew-tab = Ctrl+Alt+F\npaste = none\nbogus = Ctrl+T\n",
        );
        // Good override applied, old chord gone.
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Alt+F").unwrap()),
            Some(Action::Find)
        );
        assert_eq!(lookup(&table, Chord::parse("Ctrl+Shift+F").unwrap()), None);
        // Shell-reserved copy override dropped, default kept.
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Shift+C").unwrap()),
            Some(Action::Copy)
        );
        assert_eq!(lookup(&table, Chord::parse("Ctrl+C").unwrap()), None);
        // Colliding new-tab override dropped, default kept.
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Shift+T").unwrap()),
            Some(Action::NewTab)
        );
        // Unbind honoured.
        assert_eq!(lookup(&table, Chord::parse("Ctrl+Shift+V").unwrap()), None);
        assert_eq!(conflicts(&table), Vec::new());
        assert!(problems.len() >= 3, "{problems:?}");
        // Empty config = defaults, no problems.
        let (table, problems) = load_overrides("");
        assert_eq!(table, default_bindings());
        assert!(problems.is_empty());
        // Bookmark/split defaults present and round-trip.
        for action in [
            Action::SplitRight,
            Action::SplitDown,
            Action::ToggleBookmark,
            Action::NextBookmark,
            Action::PrevBookmark,
        ] {
            assert_eq!(Action::parse(&action.name()), Some(action));
            assert!(default_bindings().iter().any(|b| b.action == action));
        }
    }

    #[test]
    fn hostile_config_is_bounded() {
        let text = "find = Ctrl+F\n".repeat(MAX_BINDING_LINES + 50);
        let (parsed, _) = parse_overrides(&text);
        assert_eq!(parsed.bindings.len(), MAX_BINDING_LINES);
        assert_eq!(parsed.errors.len(), 1);
        // NULs / multibyte do not panic.
        let _ = parse_overrides("find = Ctrl+\u{0}\n\u{1f980} = x\n");
    }

    // ---- proof round: seeded/hostile depth ----

    fn assert_error_clean(errors: &[String]) {
        for e in errors {
            assert!(e.chars().count() <= 192, "error too long: {e:?}");
            assert!(
                !e.chars().any(|c| c.is_control()
                    || matches!(c,
                        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}'
                        | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')),
                "error carries spoofing chars: {e:?}"
            );
        }
    }

    #[test]
    fn hash_key_is_bindable_and_comments_still_work() {
        let (parsed, _) = parse_overrides(
            "find = Ctrl+#\ncopy = Ctrl+Shift+# # comment\npaste = Ctrl+T # comment\n# full-line comment\n",
        );
        assert_eq!(parsed.errors, Vec::<String>::new(), "{:?}", parsed.errors);
        assert_eq!(parsed.bindings.len(), 3);
        assert_eq!(
            lookup(&parsed.bindings, Chord::parse("Ctrl+#").unwrap()),
            Some(Action::Find)
        );
        assert_eq!(
            lookup(&parsed.bindings, Chord::parse("Ctrl+Shift+#").unwrap()),
            Some(Action::Copy)
        );
        assert_eq!(
            lookup(&parsed.bindings, Chord::parse("Ctrl+T").unwrap()),
            Some(Action::Paste)
        );
    }

    #[test]
    fn error_echoes_are_sanitised_and_bounded() {
        // Hostile config text must not smuggle escape sequences
        // or bidi overrides into the status bar / log through
        // an error message, nor flood it with a megabyte line.
        let text = format!(
            "\u{1b}[31m\u{202e}bogus = Ctrl+T\n{} = Ctrl+T\nno-equals {}\nfind = Ctrl+\u{1b}[31m\n",
            "x".repeat(5_000),
            "y".repeat(5_000)
        );
        let (parsed, _) = parse_overrides(&text);
        assert_eq!(parsed.bindings.len(), 0);
        assert!(parsed.errors.len() >= 4, "{:?}", parsed.errors);
        assert_error_clean(&parsed.errors);
        let err = Chord::parse("Ctrl+\u{1b}[31m\u{202e}").unwrap_err();
        assert_error_clean(&[err]);
        let (_, problems) = load_overrides(&text);
        assert!(problems.len() <= 8);
        assert_error_clean(&problems);
    }

    #[test]
    fn canonical_numeric_and_unicode_keys() {
        // Non-canonical numeric spellings are refused, not
        // silently aliased to a different-looking binding.
        assert!(Chord::parse("Ctrl+F01").is_err());
        assert!(Chord::parse("Ctrl+F1").is_ok());
        assert_eq!(Action::parse("jump-tab-01"), None);
        assert_eq!(Action::parse("jump-tab-+1"), None);
        assert_eq!(Action::parse("jump-tab-1"), Some(Action::JumpTab(1)));
        assert_eq!(Action::parse(&"x".repeat(10_000)), None);
        // Non-ASCII letters canonicalise like ASCII ones.
        let c = Chord::parse("Ctrl+É").unwrap();
        assert_eq!(c.key, Key::Char('é'));
        assert_eq!(Chord::parse(&c.label()).unwrap(), c);
        // Hidden/format characters are not keys.
        for bad in [
            "Ctrl+\u{202e}",
            "Ctrl+\u{200b}",
            "Ctrl+\u{e0061}",
            "Ctrl+\u{fe0f}",
        ] {
            assert!(Chord::parse(bad).is_err(), "{bad:?}");
        }
        // Constructible char keys round-trip through labels,
        // including the ones whose glyph is syntax.
        // Char(' ') is non-canonical: Space is the key
        // (proof15), and its label parses back to Space.
        for key in [Key::Char('+'), Key::Space, Key::Char('#'), Key::Char('=')] {
            let chord = Chord::new(Modifiers::CTRL, key);
            assert_eq!(
                Chord::parse(&chord.label()).unwrap(),
                chord,
                "label {}",
                chord.label()
            );
        }
    }

    #[test]
    fn shell_reserved_covers_plain_and_shift_typing_keys() {
        for reserved in [
            "Escape",
            "Up",
            "Down",
            "Left",
            "Right",
            "Delete",
            "Insert",
            "Home",
            "End",
            "Shift+T",
            "Shift+Tab",
            "Shift+Enter",
            "Shift+Space",
            "Ctrl+@",
            "Ctrl+/",
            "Ctrl+Enter",
            "Ctrl+Backspace",
            "Ctrl+Escape",
            "Ctrl+?",
            "a",
            "Enter",
        ] {
            assert!(
                Chord::parse(reserved).unwrap().is_shell_reserved(),
                "{reserved} should be reserved"
            );
        }
        for free in [
            "F3",
            "Ctrl+Tab",
            "Ctrl+Shift+T",
            "Alt+1",
            "Shift+PageUp",
            "Shift+PageDown",
            "Ctrl+1",
            "Ctrl+Up",
        ] {
            assert!(
                !Chord::parse(free).unwrap().is_shell_reserved(),
                "{free} should be free"
            );
        }
        // Defaults stay clean under the widened definition.
        assert_eq!(conflicts(&default_bindings()), Vec::new());
        // And load_overrides refuses to steal plain Escape.
        let (table, problems) = load_overrides("find = Escape\n");
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Shift+F").unwrap()),
            Some(Action::Find)
        );
        assert!(!problems.is_empty());
    }

    #[test]
    fn load_overrides_swap_restore_and_unbind_collisions() {
        // Swapping two defaults between actions is legitimate:
        // neither override collides once both are replaced.
        let (table, problems) = load_overrides("find = Ctrl+Shift+T\nnew-tab = Ctrl+Shift+F\n");
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Shift+T").unwrap()),
            Some(Action::Find)
        );
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Shift+F").unwrap()),
            Some(Action::NewTab)
        );
        assert_eq!(conflicts(&table), Vec::new(), "{problems:?}");
        // find steals new-tab's chord (dropped, find's default
        // restored); copy then collides with the restored
        // default and is dropped too. Final table is defaults.
        let (table, problems) = load_overrides("find = Ctrl+Shift+T\ncopy = Ctrl+Shift+F\n");
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Shift+F").unwrap()),
            Some(Action::Find)
        );
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Shift+T").unwrap()),
            Some(Action::NewTab)
        );
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Shift+C").unwrap()),
            Some(Action::Copy)
        );
        assert_eq!(conflicts(&table), Vec::new());
        assert!(problems.len() >= 2, "{problems:?}");
        // One good + one colliding chord for the same action:
        // the good one applies, the default is not restored.
        let (table, _) = load_overrides("find = Ctrl+Alt+F\nfind = Ctrl+Shift+T\n");
        assert_eq!(
            lookup(&table, Chord::parse("Ctrl+Alt+F").unwrap()),
            Some(Action::Find)
        );
        assert_eq!(lookup(&table, Chord::parse("Ctrl+Shift+F").unwrap()), None);
        // Unbind + rebind of the same action is reported, and
        // the unbind wins (no silent resurrection).
        let (table, problems) = load_overrides("paste = none\npaste = Ctrl+Alt+V\n");
        assert_eq!(lookup(&table, Chord::parse("Ctrl+Alt+V").unwrap()), None);
        assert_eq!(lookup(&table, Chord::parse("Ctrl+Shift+V").unwrap()), None);
        assert!(problems.iter().any(|p| p.contains("paste")), "{problems:?}");
        // A pathological collision file still resolves to a
        // conflict-free table with capped problems.
        let actions = ["find", "copy", "paste", "new-tab", "close-tab", "settings"];
        let mut text = String::new();
        for i in 0..MAX_BINDING_LINES {
            text.push_str(&format!("{} = Ctrl+Alt+Q\n", actions[i % actions.len()]));
        }
        let (table, problems) = load_overrides(&text);
        assert_eq!(conflicts(&table), Vec::new());
        assert!(problems.len() <= 8);
        assert_error_clean(&problems);
    }

    #[test]
    fn seeded_chord_label_round_trip_corpus() {
        let keys = [
            Key::Char('a'),
            Key::Char('z'),
            Key::Char('0'),
            Key::Char('9'),
            Key::Char('#'),
            Key::Char('+'),
            Key::Char('='),
            Key::Char('-'),
            Key::Char('['),
            Key::Char(']'),
            Key::Char('é'),
            Key::Tab,
            Key::Enter,
            Key::Escape,
            Key::Space,
            Key::Backspace,
            Key::Delete,
            Key::Insert,
            Key::Home,
            Key::End,
            Key::PageUp,
            Key::PageDown,
            Key::Left,
            Key::Right,
            Key::Up,
            Key::Down,
        ];
        for bits in 0..16u8 {
            let modifiers = Modifiers {
                ctrl: bits & 1 != 0,
                shift: bits & 2 != 0,
                alt: bits & 4 != 0,
                meta: bits & 8 != 0,
            };
            for key in keys.iter().copied().chain((1..=24).map(Key::F)) {
                let chord = Chord::new(modifiers, key);
                assert_eq!(
                    Chord::parse(&chord.label()).unwrap(),
                    chord,
                    "label {}",
                    chord.label()
                );
            }
        }
    }

    #[test]
    fn seeded_hostile_config_never_breaks_the_table() {
        let tokens = [
            "find",
            "copy",
            "bogus",
            "=",
            "Ctrl+T",
            "Ctrl+C",
            "Escape",
            "none",
            "#",
            "Ctrl+#",
            "\u{1b}[31m",
            "\u{202e}",
            "jump-tab-3",
            "Alt+3",
            "Ctrl+Shift+F",
            "x".repeat(300).leak() as &str,
        ];
        let mut seed = 0x1234_5678_9abc_def1u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _round in 0..60 {
            let mut text = String::new();
            for _ in 0..80 {
                for _ in 0..(next() % 4 + 1) {
                    text.push_str(tokens[(next() as usize) % tokens.len()]);
                    text.push(' ');
                }
                text.push('\n');
            }
            let (parsed, _) = parse_overrides(&text);
            assert!(parsed.bindings.len() <= MAX_BINDING_LINES);
            assert_error_clean(&parsed.errors);
            let (table, problems) = load_overrides(&text);
            assert_eq!(conflicts(&table), Vec::new(), "text={text:?}");
            assert!(table.iter().all(|b| !b.chord.is_shell_reserved()));
            assert!(problems.len() <= 8);
            assert_error_clean(&problems);
        }
    }
    #[test]
    fn label_round_trip_case_ambiguous_keys() {
        for spelling in ["Ctrl+\u{131}", "Ctrl+\u{17f}", "Ctrl+\u{df}", "Ctrl+\u{e9}"] {
            let chord = Chord::parse(spelling).unwrap();
            assert_eq!(
                Chord::parse(&chord.label()).unwrap(),
                chord,
                "{spelling} via {}",
                chord.label()
            );
        }
        // Uxxxx cannot smuggle an unbindable key.
        for bad in ["Ctrl+U001B", "Ctrl+U0009", "Ctrl+U202E", "Ctrl+U0000"] {
            assert!(Chord::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            Chord::parse("Ctrl+U0041").unwrap(),
            Chord::parse("Ctrl+A").unwrap()
        );
    }

    #[test]
    fn validate_binding_rejects_out_of_domain_keys() {
        let binding = |key: Key| Binding {
            action: Action::Find,
            chord: Chord::new(Modifiers::CTRL_SHIFT, key),
        };
        assert!(validate_binding(binding(Key::F(0))).is_err());
        assert!(validate_binding(binding(Key::F(25))).is_err());
        assert!(validate_binding(binding(Key::F(24))).is_ok());
        assert!(validate_binding(binding(Key::Char('\u{1b}'))).is_err());
        assert!(validate_binding(binding(Key::Char('\u{202e}'))).is_err());
        assert!(validate_binding(binding(Key::Char('t'))).is_ok());
    }
}
