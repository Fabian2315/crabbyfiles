//! Keybinding macro definition validation and expansion
//! planning (Leap-8).
//!
//! `keybindings.rs` (Leap-3) binds one chord to one built-in
//! action and `snippets.rs` (Leap-7) stores reusable command
//! text, but a *macro* — a named, chord-triggered sequence of
//! typed text, keys, delays and actions — had no model. A
//! macro is the most dangerous user-config artefact in a
//! terminal: it types into a live shell, so a definition
//! that smuggles a secret, submits a command the user only
//! meant to stage, or loops a megabyte of text is a footgun
//! with a keyboard shortcut.
//!
//! This module is the pure validation/planning layer. A
//! definition is one line:
//!
//! ```text
//! rebuild on Ctrl+Alt+B: text "cargo build"; key Enter; delay 250ms; action scroll-page-down
//! ```
//!
//! Rules enforced before any plan exists:
//!
//! - Bounded everything: steps, total text bytes, per-step
//!   and total delay, name length, definition length.
//! - Secret-bearing text is refused outright (same marker
//!   discipline as `command_analytics`): a macro must never
//!   become a stored credential with a hotkey. The error
//!   never echoes the text.
//! - Text containing a newline *submits* a command; the plan
//!   flags it (`submits_command`) so the UI can require the
//!   same confirmation a paste-submit gets, and a macro
//!   whose trigger is a shell-reserved chord (Ctrl+C, plain
//!   letters…) is refused — it would steal keys from every
//!   program in the pane.
//! - Trigger conflicts against existing bindings and other
//!   macros are reported, not silently shadowed.
//!
//! Nothing here types anything; the session layer executes a
//! validated plan step by step. Honest limits: the grammar
//! is deliberately tiny (no variables, no conditionals, no
//! loops — a macro that needs those is a script), and delay
//! is a plan value, not a timer.

use crate::command_analytics::contains_secret_marker;
use crate::keybindings::{lookup, Action, Binding, Chord};

/// Longest macro definition line accepted.
pub const MAX_DEFINITION_CHARS: usize = 4096;
/// Most steps in one macro.
pub const MAX_STEPS: usize = 64;
/// Total typed-text bytes across one macro.
pub const MAX_TEXT_BYTES: usize = 4096;
/// Longest single delay step.
pub const MAX_DELAY_MS: u64 = 5_000;
/// Longest total delay across one macro.
pub const MAX_TOTAL_DELAY_MS: u64 = 10_000;
/// Longest macro name.
pub const MAX_NAME_CHARS: usize = 48;
/// Most macros in one validated set.
pub const MAX_MACROS: usize = 128;

/// One macro step.
#[derive(Clone, PartialEq, Eq)]
pub enum MacroStep {
    /// Type this text (never secret-bearing; may contain
    /// `\n`/`\t` via escapes, which the plan flags).
    Text(String),
    /// Send one key chord.
    Key(Chord),
    /// Wait this long between steps.
    DelayMs(u64),
    /// Run one built-in terminal action.
    Action(Action),
}

// Debug carries lengths/counts only: macro text and names
// are user content (proof 17).
impl std::fmt::Debug for MacroStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MacroStep::Text(text) => f.debug_struct("Text").field("len", &text.len()).finish(),
            MacroStep::Key(chord) => f.debug_tuple("Key").field(chord).finish(),
            MacroStep::DelayMs(ms) => f.debug_tuple("DelayMs").field(ms).finish(),
            MacroStep::Action(action) => f.debug_tuple("Action").field(action).finish(),
        }
    }
}

impl std::fmt::Debug for MacroPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacroPlan")
            .field("name_len", &self.name.len())
            .field("has_trigger", &self.trigger.is_some())
            .field("steps", &self.steps.len())
            .field("total_text_bytes", &self.total_text_bytes)
            .field("total_delay_ms", &self.total_delay_ms)
            .field("submits_command", &self.submits_command)
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

impl std::fmt::Debug for MacroError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacroError")
            .field("len", &self.0.len())
            .finish()
    }
}

impl std::fmt::Debug for MacroConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MacroConflict::DuplicateName(name) => f
                .debug_struct("DuplicateName")
                .field("name_len", &name.len())
                .finish(),
            MacroConflict::InvalidPlan { name, reason } => f
                .debug_struct("InvalidPlan")
                .field("name_len", &name.len())
                .field("reason", reason)
                .finish(),
            MacroConflict::DuplicateTrigger { chord, .. } => f
                .debug_struct("DuplicateTrigger")
                .field("chord", chord)
                .finish_non_exhaustive(),
            MacroConflict::ShadowsBinding { chord, action, .. } => f
                .debug_struct("ShadowsBinding")
                .field("chord", chord)
                .field("action", action)
                .finish_non_exhaustive(),
        }
    }
}

impl MacroStep {
    /// Short, content-free description for previews/audit:
    /// text steps report length only.
    pub fn describe(&self) -> String {
        match self {
            Self::Text(text) => format!("type {} char(s)", text.chars().count()),
            Self::Key(chord) => format!("key {}", chord.label()),
            Self::DelayMs(ms) => format!("delay {ms} ms"),
            Self::Action(action) => format!("action {}", action.name()),
        }
    }
}

/// A validated macro, ready to execute step by step.
#[derive(Clone, PartialEq, Eq)]
pub struct MacroPlan {
    pub name: String,
    pub trigger: Option<Chord>,
    pub steps: Vec<MacroStep>,
    pub total_text_bytes: usize,
    pub total_delay_ms: u64,
    /// True when any text step contains a newline or an
    /// Enter key step exists: running this macro submits a
    /// command to the shell.
    pub submits_command: bool,
    /// Non-fatal concerns for the UI (shell metacharacters
    /// in staged text, very long delay, …).
    pub warnings: Vec<String>,
}

impl MacroPlan {
    /// Content-free one-liner for lists/audit.
    pub fn summary(&self) -> String {
        let trigger = match self.trigger {
            Some(chord) => format!(" on {}", chord.label()),
            None => String::new(),
        };
        // Forged plans: name sanitised/bounded, totals
        // recomputed from capped steps instead of echoing
        // forged counters (proof16 supplement).
        let name = crate::host_osc::sanitize_host_text(&self.name, MAX_NAME_CHARS);
        let mut text_bytes = 0usize;
        let mut delay_ms = 0u64;
        for step in self.steps.iter().take(MAX_STEPS) {
            match step {
                MacroStep::Text(text) => {
                    text_bytes = text_bytes.saturating_add(text.len().min(MAX_TEXT_BYTES));
                }
                MacroStep::DelayMs(ms) => delay_ms = delay_ms.saturating_add(*ms),
                _ => {}
            }
        }
        format!(
            "macro '{}'{}: {} step(s), {} text byte(s), {} ms delay{}",
            name,
            trigger,
            self.steps.len().min(MAX_STEPS),
            text_bytes.min(MAX_TEXT_BYTES),
            delay_ms.min(MAX_TOTAL_DELAY_MS),
            // Derived from steps, never the forged flag
            // (proof22).
            if steps_submit(self.steps.iter().take(MAX_STEPS)) {
                ", submits a command"
            } else {
                ""
            }
        )
    }
}

/// Why a definition was refused. Messages never echo macro
/// text (it may be the secret we refused).
#[derive(Clone, PartialEq, Eq)]
pub struct MacroError(pub String);

impl std::fmt::Display for MacroError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for MacroError {}

fn err(message: impl Into<String>) -> MacroError {
    MacroError(message.into())
}

/// Validate a macro name: letters/digits/`-`/`_`, starting
/// with a letter, bounded.
pub fn validate_name(name: &str) -> Result<(), MacroError> {
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err(err(format!(
            "macro name must be 1..={MAX_NAME_CHARS} characters"
        )));
    }
    let mut chars = name.chars();
    if !chars.next().unwrap().is_ascii_alphabetic() {
        return Err(err("macro name must start with a letter"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(err(
            "macro name may contain only letters, digits, '-' and '_'",
        ));
    }
    Ok(())
}

/// Split a step list on `;` outside double quotes.
fn split_steps(body: &str) -> Result<Vec<String>, MacroError> {
    let mut steps = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for c in body.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quotes => {
                current.push(c);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            ';' if !in_quotes => {
                steps.push(current.trim().to_string());
                current = String::new();
            }
            _ => current.push(c),
        }
    }
    if in_quotes {
        return Err(err("unterminated quoted text in macro"));
    }
    steps.push(current.trim().to_string());
    // Empty steps (`;;`, trailing `;`) are malformed, not
    // silently dropped (proof 13).
    if steps.iter().any(|s| s.is_empty()) {
        return Err(err("macro has an empty step"));
    }
    Ok(steps)
}

/// Unquote a `text "..."` payload, resolving `\n`, `\t`,
/// `\"`, `\\`. Other escapes are refused rather than
/// guessed; raw control characters are refused.
fn unquote(raw: &str) -> Result<String, MacroError> {
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| err("text step must be: text \"...\""))?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                _ => {
                    return Err(err(
                        "unsupported escape in macro text (use \\n, \\t, \\\", \\\\)",
                    ))
                }
            },
            c if c.is_control() => {
                return Err(err("raw control character in macro text; use an escape"));
            }
            // Bidi/spoof-format text reads differently
            // from how it types (proof22).
            c if crate::proof3::is_spoof_format(c) => {
                return Err(err("spoof-format character in macro text"));
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

fn parse_delay(raw: &str) -> Result<u64, MacroError> {
    let raw = raw.trim();
    let (digits, multiplier) = if let Some(d) = raw.strip_suffix("ms") {
        (d, 1)
    } else if let Some(d) = raw.strip_suffix('s') {
        (d, 1000)
    } else {
        (raw, 1)
    };
    // Canonical decimal only: `+5`, `05`, `5 ms`, `5MS`
    // and a zero delay are not spellings the grammar
    // emits (proof 13).
    let canonical = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !(digits.len() > 1 && digits.starts_with('0'));
    let value: u64 = canonical
        .then(|| digits.parse().ok())
        .flatten()
        .filter(|v| *v > 0)
        .ok_or_else(|| err("bad delay (use e.g. 250ms or 1s)"))?;
    let ms = value.saturating_mul(multiplier);
    if ms > MAX_DELAY_MS {
        return Err(err(format!(
            "delay step {ms} ms exceeds the {MAX_DELAY_MS} ms cap"
        )));
    }
    Ok(ms)
}

fn parse_step(raw: &str) -> Result<MacroStep, MacroError> {
    let (verb, rest) = raw
        .split_once(char::is_whitespace)
        .ok_or_else(|| err("macro step needs a verb and a value"))?;
    let rest = rest.trim();
    match verb.to_ascii_lowercase().as_str() {
        "text" => {
            let text = unquote(rest)?;
            if text.is_empty() {
                return Err(err("text step is empty"));
            }
            if contains_secret_marker(&text) {
                // Never echo the text: it is the secret.
                return Err(err("macro text looks secret-bearing and was refused; \
                     macros must not store credentials"));
            }
            Ok(MacroStep::Text(text))
        }
        "key" => {
            let chord = Chord::parse(rest).map_err(err)?;
            Ok(MacroStep::Key(chord))
        }
        "delay" => Ok(MacroStep::DelayMs(parse_delay(rest)?)),
        "action" => {
            let action = Action::parse(rest).ok_or_else(|| err("unknown terminal action"))?;
            Ok(MacroStep::Action(action))
        }
        // Never echo the verb/rest/raw step (proof22):
        // the rejected text may be exactly the secret.
        _other => Err(err("unknown macro step verb (text, key, delay, action)")),
    }
}

/// Whether these steps submit a command, derived from
/// the steps themselves (proof22).
fn steps_submit<'a>(steps: impl Iterator<Item = &'a MacroStep>) -> bool {
    steps.into_iter().any(|step| match step {
        MacroStep::Text(text) => text.contains('\n') || text.contains('\r'),
        MacroStep::Key(chord) => {
            chord.key == crate::keybindings::Key::Enter
                || (chord.modifiers.ctrl
                    && matches!(
                        chord.key,
                        crate::keybindings::Key::Char('m' | 'M' | 'j' | 'J')
                    ))
        }
        MacroStep::Action(action) => *action == Action::Paste,
        MacroStep::DelayMs(_) => false,
    })
}

/// The exact warnings the parser emits for these steps
/// (proof22): validate_set compares a forged plan's
/// warnings against this, so omitting the destructive
/// warning — or inventing reassurance — is invalid.
fn expected_warnings(steps: &[MacroStep], total_delay_ms: u64, submits: bool) -> Vec<String> {
    let mut warnings: Vec<String> = Vec::new();
    for step in steps {
        match step {
            MacroStep::Text(text) => {
                if text.chars().any(|c| matches!(c, ';' | '|' | '&' | '$' | '`')) {
                    warnings.push(
                        "text contains shell metacharacters; it will be typed verbatim".into(),
                    );
                }
            }
            MacroStep::Key(chord) => {
                if chord.modifiers.ctrl
                    && matches!(
                        chord.key,
                        crate::keybindings::Key::Char(
                            'c' | 'C' | 'd' | 'D' | 'z' | 'Z' | 'u' | 'U' | 'w' | 'W' | 'k'
                                | 'K' | '\\'
                        )
                    )
                {
                    warnings.push(
                        "macro sends a shell control key (interrupt/EOF/suspend/erase); confirmation is advised"
                            .into(),
                    );
                }
            }
            MacroStep::Action(action) => match action {
                Action::Paste => warnings.push(
                    "macro pastes clipboard text, which may submit commands; confirmation is advised"
                        .into(),
                ),
                Action::CloseTab | Action::ClosePane => warnings.push(
                    "macro performs a destructive action (closes a tab/pane); confirmation is advised"
                        .into(),
                ),
                Action::NewTab
                | Action::DuplicateTab
                | Action::ReopenClosedTab
                | Action::SplitRight
                | Action::SplitDown
                | Action::ExportTranscript
                | Action::CopyLastCommandOutput
                | Action::Settings
                | Action::RenameTab => warnings.push(format!(
                    "macro runs the {} action; confirmation is advised",
                    action.name()
                )),
                _ => {}
            },
            MacroStep::DelayMs(_) => {}
        }
    }
    if total_delay_ms > 2_000 {
        warnings.push(format!(
            "macro waits {total_delay_ms} ms in total; the pane will feel stuck"
        ));
    }
    if submits {
        warnings.push("macro submits a command (newline/Enter); confirmation is advised".into());
    }
    let mut unique: Vec<String> = Vec::new();
    for warning in warnings {
        if !unique.contains(&warning) {
            unique.push(warning);
        }
    }
    // Cap at 8 without discarding the safety warnings
    // (proof24): submit/destructive/paste/control-key
    // warnings sort ahead of informational action
    // warnings, so truncation drops the least important.
    let safety = |w: &String| {
        w.contains("submits a command")
            || w.contains("destructive")
            || w.contains("pastes clipboard")
            || w.contains("shell control key")
    };
    unique.sort_by_key(|w| !safety(w));
    unique.truncate(8);
    unique
}

/// Does the effective typed stream ever contain a secret
/// marker? Editing keys are simulated (proof25):
/// Backspace/Delete/Ctrl+U/W/K/H/D and cursor movement
/// assemble a marker from fragments no single step
/// contains, and a marker assembled then erased was still
/// typed. Bounded: simulation stops growing past the text
/// cap (oversized forged steps are refused elsewhere).
fn typed_contains_secret(steps: &[MacroStep]) -> bool {
    use crate::keybindings::Key;
    let mut chars: Vec<char> = Vec::new();
    let mut cursor = 0usize;
    let mut insert = |chars: &mut Vec<char>, cursor: &mut usize, text: &str| {
        let room = MAX_TEXT_BYTES.saturating_sub(chars.len());
        let addition: Vec<char> = text.chars().take(room).collect();
        let added = addition.len();
        let tail = chars.split_off(*cursor);
        chars.extend(addition);
        *cursor = chars.len();
        chars.extend(tail);
        let _ = added;
    };
    for step in steps {
        match step {
            MacroStep::Text(text) => {
                if text.len() <= MAX_TEXT_BYTES {
                    insert(&mut chars, &mut cursor, text);
                }
            }
            MacroStep::Key(chord) => {
                let m = chord.modifiers;
                if m.ctrl && !m.alt && !m.meta {
                    match chord.key {
                        Key::Char('u' | 'U') => {
                            chars.drain(..cursor);
                            cursor = 0;
                        }
                        Key::Char('k' | 'K') => chars.truncate(cursor),
                        Key::Char('w' | 'W') => {
                            let mut end = cursor;
                            while end > 0 && chars[end - 1] == ' ' {
                                end -= 1;
                            }
                            while end > 0 && chars[end - 1] != ' ' {
                                end -= 1;
                            }
                            chars.drain(end..cursor);
                            cursor = end;
                        }
                        Key::Char('a' | 'A') => cursor = 0,
                        Key::Char('e' | 'E') => cursor = chars.len(),
                        Key::Char('h' | 'H') => {
                            if cursor > 0 {
                                cursor -= 1;
                                chars.remove(cursor);
                            }
                        }
                        Key::Char('d' | 'D') => {
                            if cursor < chars.len() {
                                chars.remove(cursor);
                            }
                        }
                        _ => {}
                    }
                } else if !m.ctrl && !m.alt && !m.meta {
                    match chord.key {
                        Key::Char(c) => insert(&mut chars, &mut cursor, &c.to_string()),
                        Key::Space => insert(&mut chars, &mut cursor, " "),
                        Key::Tab => insert(&mut chars, &mut cursor, "\t"),
                        Key::Enter => insert(&mut chars, &mut cursor, "\n"),
                        Key::Backspace => {
                            if cursor > 0 {
                                cursor -= 1;
                                chars.remove(cursor);
                            }
                        }
                        Key::Delete => {
                            if cursor < chars.len() {
                                chars.remove(cursor);
                            }
                        }
                        Key::Left => cursor = cursor.saturating_sub(1),
                        Key::Right => cursor = (cursor + 1).min(chars.len()),
                        Key::Home => cursor = 0,
                        Key::End => cursor = chars.len(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        let typed: String = chars.iter().collect();
        if contains_secret_marker(&typed) {
            return true;
        }
    }
    false
}

/// Parse and validate one macro definition line:
/// `name [on Chord]: step; step; …`.
pub fn parse_definition(line: &str) -> Result<MacroPlan, MacroError> {
    let line = line.trim();
    if line.is_empty() {
        return Err(err("empty macro definition"));
    }
    if line.chars().count() > MAX_DEFINITION_CHARS {
        return Err(err(format!(
            "macro definition longer than {MAX_DEFINITION_CHARS} characters"
        )));
    }
    let (header, body) = line
        .split_once(':')
        .ok_or_else(|| err("macro definition needs 'name [on Chord]: steps'"))?;
    let header = header.trim();
    let (name, trigger) = match header.split_once(" on ") {
        Some((name, chord_text)) => {
            let chord = Chord::parse(chord_text.trim()).map_err(err)?;
            if chord.is_shell_reserved() {
                return Err(err(format!(
                    "trigger {} is shell-reserved; a macro must not steal it from programs",
                    chord.label()
                )));
            }
            (name.trim(), Some(chord))
        }
        None => (header, None),
    };
    validate_name(name)?;

    let raw_steps = split_steps(body)?;
    if raw_steps.is_empty() {
        return Err(err("macro has no steps"));
    }
    if raw_steps.len() > MAX_STEPS {
        return Err(err(format!(
            "macro has {} steps, over the {MAX_STEPS} cap",
            raw_steps.len()
        )));
    }
    let mut steps = Vec::new();
    let mut total_text_bytes = 0usize;
    let mut total_delay_ms = 0u64;
    let mut submits_command = false;
    for raw in &raw_steps {
        let step = parse_step(raw)?;
        match &step {
            MacroStep::Text(text) => {
                total_text_bytes += text.len();
                if total_text_bytes > MAX_TEXT_BYTES {
                    return Err(err(format!(
                        "macro text exceeds the {MAX_TEXT_BYTES}-byte cap"
                    )));
                }
                if text.contains('\n') {
                    submits_command = true;
                }
            }
            MacroStep::Key(chord) => {
                // Ctrl+M / Ctrl+J type CR/LF: they submit
                // exactly like Enter (proof round 6).
                let ctrl_submit = chord.modifiers.ctrl
                    && matches!(
                        chord.key,
                        crate::keybindings::Key::Char('m' | 'M' | 'j' | 'J')
                    );
                if chord.key == crate::keybindings::Key::Enter || ctrl_submit {
                    submits_command = true;
                }
            }
            MacroStep::DelayMs(ms) => {
                total_delay_ms += ms;
                if total_delay_ms > MAX_TOTAL_DELAY_MS {
                    return Err(err(format!(
                        "macro delays exceed the {MAX_TOTAL_DELAY_MS} ms total cap"
                    )));
                }
            }
            MacroStep::Action(action) => {
                if *action == Action::Paste {
                    submits_command = true;
                }
            }
        }
        steps.push(step);
    }
    // A secret marker split across steps is still typed as
    // one string — including character key steps between text
    // steps (`text "API_"; key K; key E; key Y`) — so check
    // the effective typed stream (proof round 9).
    if typed_contains_secret(&steps) {
        return Err(err("macro text looks secret-bearing and was refused; \
             macros must not store credentials"));
    }
    // One warning computation, shared with validate_set
    // (proof22): parser and validator cannot drift.
    let warnings = expected_warnings(&steps, total_delay_ms, submits_command);
    Ok(MacroPlan {
        name: name.to_string(),
        trigger,
        steps,
        total_text_bytes,
        total_delay_ms,
        submits_command,
        warnings,
    })
}

/// A conflict found by [`validate_set`].
#[derive(Clone, PartialEq, Eq)]
pub enum MacroConflict {
    DuplicateName(String),
    /// A forged/mutated plan that `parse_definition` would
    /// never have produced (proof 13). Reason never echoes
    /// macro text.
    InvalidPlan {
        name: String,
        reason: &'static str,
    },
    DuplicateTrigger {
        chord: Chord,
        first: String,
        second: String,
    },
    ShadowsBinding {
        chord: Chord,
        macro_name: String,
        action: Action,
    },
}

impl MacroConflict {
    pub fn describe(&self) -> String {
        // Forged names are sanitised/bounded: this string
        // reaches UI/audit surfaces (proof 17).
        let clean = |name: &str| crate::host_osc::sanitize_host_text(name, MAX_NAME_CHARS);
        match self {
            Self::DuplicateName(name) => format!("duplicate macro name '{}'", clean(name)),
            Self::InvalidPlan { name, reason } => {
                format!("macro '{}' is not a valid plan: {reason}", clean(name))
            }
            Self::DuplicateTrigger {
                chord,
                first,
                second,
            } => format!(
                "macros '{}' and '{}' share trigger {}",
                clean(first),
                clean(second),
                chord.label()
            ),
            Self::ShadowsBinding {
                chord,
                macro_name,
                action,
            } => format!(
                "macro '{}' trigger {} shadows the {} binding",
                clean(macro_name),
                chord.label(),
                action.name()
            ),
        }
    }
}

/// A chord the parser could have produced: char keys are
/// lowercase, printable, non-format (Space/Tab/Enter are
/// their own keys), F-keys are 1..=24 (proof 17).
fn canonical_chord(chord: Chord) -> bool {
    match chord.key {
        crate::keybindings::Key::Char(c) => {
            !c.is_control()
                && !c.is_whitespace()
                && !crate::proof3::is_spoof_format(c)
                // Chord::parse canonicalizes É -> é too:
                // any alphabetic char that is not already
                // its single-char lowercase form is a dead
                // trigger (proof24, mirroring
                // keybindings::validate_binding).
                && (!c.is_alphabetic()
                    || (c.to_lowercase().count() == 1
                        && c.to_lowercase().next() == Some(c)))
        }
        crate::keybindings::Key::F(n) => (1..=24).contains(&n),
        _ => true,
    }
}

/// Validate a whole macro set against itself and the
/// existing keybindings. Returns every conflict found
/// (empty = clean). Oversized sets report a single
/// duplicate-name-style conflict naming the cap, so callers
/// have one channel for "this set is not usable".
pub fn validate_set(macros: &[MacroPlan], bindings: &[Binding]) -> Vec<MacroConflict> {
    let mut conflicts = Vec::new();
    if macros.len() > MAX_MACROS {
        conflicts.push(MacroConflict::DuplicateName(format!(
            "<set exceeds {MAX_MACROS} macros>"
        )));
    }
    // Only the first MAX_MACROS are examined: pairwise
    // enumeration over an unbounded forged slice is
    // quadratic in time *and* in the conflict list it
    // builds (proof round 6). The cap conflict above
    // already says the set is unusable.
    let macros = &macros[..macros.len().min(MAX_MACROS)];
    // Revalidate each plan: pub fields let a forged plan
    // carry a secret, an over-cap delay, a shell-reserved
    // trigger or a lying `submits_command` past the parser
    // (proof 13).
    for plan in macros {
        let invalid = |reason: &'static str| MacroConflict::InvalidPlan {
            name: plan.name.chars().take(48).collect(),
            reason,
        };
        if validate_name(&plan.name).is_err() {
            conflicts.push(invalid("invalid macro name"));
            continue;
        }
        if plan.trigger.is_some_and(|chord| chord.is_shell_reserved()) {
            conflicts.push(invalid("trigger is shell-reserved"));
            continue;
        }
        // A non-canonical trigger chord (uppercase/control
        // char key, F(0)) can never fire for a real key
        // event (proof 17).
        if plan.trigger.is_some_and(|chord| !canonical_chord(chord)) {
            conflicts.push(invalid("trigger chord is not canonical"));
            continue;
        }
        // Warnings are displayed by the UI; forged ones were
        // wholly unvalidated (proof 17). The parser emits at
        // most a few short static strings.
        if plan.warnings.len() > 8
            || plan.warnings.iter().any(|w| {
                w.chars().take(257).count() > 256
                    || w.chars()
                        .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
                    || contains_secret_marker(w)
            })
        {
            conflicts.push(invalid("warnings out of range"));
            continue;
        }
        if plan.steps.is_empty() || plan.steps.len() > MAX_STEPS {
            conflicts.push(invalid("step count out of range"));
            continue;
        }
        let mut text_bytes = 0usize;
        let mut delay_ms = 0u64;
        let mut submits = false;
        let mut bad: Option<&'static str> = None;
        for step in &plan.steps {
            match step {
                MacroStep::Text(text) => {
                    // Bound before scanning/copying: a forged
                    // oversized step was scanned whole and
                    // copied into `typed` (proof 17).
                    if text.len() > MAX_TEXT_BYTES {
                        bad = Some("text step too long");
                        text_bytes = text_bytes.saturating_add(text.len());
                        continue;
                    }
                    text_bytes = text_bytes.saturating_add(text.len());
                    if text.contains('\n') || text.contains('\r') {
                        submits = true;
                    }
                    if text.is_empty()
                        || text.chars().any(|c| {
                            (c.is_control() && !matches!(c, '\n' | '\t'))
                                || crate::proof3::is_spoof_format(c)
                        })
                    {
                        bad = Some("text step is empty or carries controls");
                    }
                }
                MacroStep::Key(chord) => {
                    // Forged key steps the parser could never
                    // produce: Char('\n') types a submit byte
                    // while submits_command claims false
                    // (proof 17).
                    if !canonical_chord(*chord) {
                        bad = Some("key step is not canonical");
                    }
                    let ctrl_submit = chord.modifiers.ctrl
                        && matches!(
                            chord.key,
                            crate::keybindings::Key::Char('m' | 'M' | 'j' | 'J')
                        );
                    if chord.key == crate::keybindings::Key::Enter || ctrl_submit {
                        submits = true;
                    }
                }
                MacroStep::DelayMs(ms) => {
                    if *ms == 0 || *ms > MAX_DELAY_MS {
                        bad = Some("delay step out of range");
                    }
                    delay_ms = delay_ms.saturating_add(*ms);
                }
                MacroStep::Action(action) => {
                    if matches!(action, Action::JumpTab(n) if !(1..=9).contains(n)) {
                        bad = Some("action step out of range");
                    }
                    if *action == Action::Paste {
                        submits = true;
                    }
                }
            }
        }
        if bad.is_none() && typed_contains_secret(&plan.steps) {
            bad = Some("macro text looks secret-bearing");
        }
        if bad.is_none()
            && (text_bytes > MAX_TEXT_BYTES
                || text_bytes != plan.total_text_bytes
                || delay_ms > MAX_TOTAL_DELAY_MS
                || delay_ms != plan.total_delay_ms
                || submits != plan.submits_command)
        {
            bad = Some("plan totals/flags do not match its steps");
        }
        if bad.is_none() && plan.warnings != expected_warnings(&plan.steps, delay_ms, submits) {
            bad = Some("plan warnings do not match its steps");
        }
        if let Some(reason) = bad {
            conflicts.push(invalid(reason));
        }
    }
    // One conflict per duplicated name / shared trigger, not
    // one per pair: 128 same-name macros otherwise build
    // ~8k identical conflicts.
    let mut dup_names: Vec<&str> = Vec::new();
    let mut dup_triggers: Vec<Chord> = Vec::new();
    for (i, a) in macros.iter().enumerate() {
        for b in &macros[i + 1..] {
            if a.name == b.name && !dup_names.contains(&a.name.as_str()) {
                dup_names.push(&a.name);
                conflicts.push(MacroConflict::DuplicateName(a.name.clone()));
            }
            if let (Some(ca), Some(cb)) = (a.trigger, b.trigger) {
                if ca == cb && !dup_triggers.contains(&ca) {
                    dup_triggers.push(ca);
                    conflicts.push(MacroConflict::DuplicateTrigger {
                        chord: ca,
                        first: a.name.clone(),
                        second: b.name.clone(),
                    });
                }
            }
        }
        if let Some(chord) = a.trigger {
            // Examine every binding (proof23): truncating
            // at 1024 silently validated a shadow past the
            // cap. Macros are capped at MAX_MACROS, and
            // lookup stops at the first match; bound total
            // work by the trigger count, not the table.
            if let Some(action) = lookup(bindings, chord) {
                conflicts.push(MacroConflict::ShadowsBinding {
                    chord,
                    macro_name: a.name.clone(),
                    action,
                });
            }
        }
    }
    conflicts
}

/// Parse a multi-line macro file: one definition per line,
/// `#` comments and blank lines ignored. Returns the plans
/// that parsed and one error per bad line (with its line
/// number), so a single typo does not lose the whole file.
pub fn parse_file(text: &str) -> (Vec<MacroPlan>, Vec<(usize, String)>) {
    let mut plans = Vec::new();
    let mut errors = Vec::new();
    if text.len() > 256 * 1024 {
        errors.push((0, "macro file too large".to_string()));
        return (plans, errors);
    }
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if plans.len() >= MAX_MACROS {
            errors.push((index + 1, format!("more than {MAX_MACROS} macros")));
            break;
        }
        match parse_definition(line) {
            Ok(plan) => plans.push(plan),
            // Retained errors capped with an omission
            // marker (proof24): one error string per bad
            // line was unbounded under the input cap.
            Err(e) => {
                if errors.len() < 64 {
                    errors.push((index + 1, e.0));
                } else if errors.len() == 64 {
                    errors.push((index + 1, "further errors truncated".to_string()));
                }
            }
        }
    }
    // Conflicting plans are not a clean file: duplicate
    // names/triggers are reported here (shadowing existing
    // keybindings remains `validate_set`'s job, as it needs
    // the caller's bindings).
    for conflict in validate_set(&plans, &[]) {
        errors.push((0, conflict.describe()));
    }
    (plans, errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keybindings::default_bindings;

    #[test]
    fn parses_a_full_definition() {
        let plan = parse_definition(
            "rebuild on Ctrl+Alt+B: text \"cargo build\"; key Enter; delay 250ms; action scroll-page-down",
        )
        .unwrap();
        assert_eq!(plan.name, "rebuild");
        assert_eq!(plan.trigger.unwrap().label(), "Ctrl+Alt+B");
        assert_eq!(plan.steps.len(), 4);
        assert_eq!(plan.total_text_bytes, "cargo build".len());
        assert_eq!(plan.total_delay_ms, 250);
        assert!(plan.submits_command, "Enter step submits");
        assert!(plan.summary().contains("rebuild"));
    }

    #[test]
    fn macro_without_trigger_or_submit() {
        let plan = parse_definition("stage: text \"git status\"").unwrap();
        assert_eq!(plan.trigger, None);
        assert!(!plan.submits_command);
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn newline_in_text_flags_submit() {
        let plan = parse_definition("go: text \"make test\\n\"").unwrap();
        assert!(plan.submits_command);
        assert!(plan.warnings.iter().any(|w| w.contains("submits")));
        match &plan.steps[0] {
            MacroStep::Text(text) => assert_eq!(text, "make test\n"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn semicolons_inside_quotes_do_not_split() {
        let plan = parse_definition("x: text \"a;b\"; delay 1s").unwrap();
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(plan.total_delay_ms, 1000);
        // Shell metachar warning fires.
        assert!(plan.warnings.iter().any(|w| w.contains("metacharacters")));
    }

    #[test]
    fn secret_text_is_refused_without_echo() {
        let error = parse_definition("leak: text \"export API_KEY=hunter2\\n\"").unwrap_err();
        assert!(!error.0.contains("hunter2"), "{}", error.0);
        assert!(!error.0.contains("API_KEY"), "{}", error.0);
        assert!(parse_definition("leak: text \"password123\"").is_err());
    }

    #[test]
    fn shell_reserved_trigger_refused() {
        // Ctrl+C belongs to programs, never to a macro.
        assert!(parse_definition("bad on Ctrl+C: text \"x\"").is_err());
        assert!(parse_definition("bad on T: text \"x\"").is_err());
        // Ctrl+Shift+T is the conventional escape hatch.
        assert!(parse_definition("ok on Ctrl+Shift+T: text \"x\"").is_ok());
    }

    #[test]
    fn caps_are_enforced() {
        let many_steps = format!("m: {}", vec!["delay 1ms"; MAX_STEPS + 1].join("; "));
        assert!(parse_definition(&many_steps).is_err());
        assert!(parse_definition("m: delay 6s").is_err(), "per-step cap");
        assert!(
            parse_definition("m: delay 5s; delay 5s; delay 1ms").is_err(),
            "total cap"
        );
        let long_text = format!("m: text \"{}\"", "x".repeat(MAX_TEXT_BYTES + 1));
        assert!(parse_definition(&long_text).is_err());
        let long_line = format!("m: text \"{}\"", "x".repeat(MAX_DEFINITION_CHARS));
        assert!(parse_definition(&long_line).is_err());
    }

    #[test]
    fn malformed_definitions_refused() {
        for bad in [
            "",
            "no-colon-here",
            "m:",
            "1bad: text \"x\"",
            "bad name!: text \"x\"",
            "m: frobnicate \"x\"",
            "m: text x",
            "m: text \"unterminated",
            "m: text \"bad \\q escape\"",
            "m: key Ctrl+NoSuchKey",
            "m: action no-such-action",
            "m: delay eventually",
            "m: delay -5ms",
        ] {
            assert!(parse_definition(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn name_validation() {
        assert!(validate_name("rebuild-2_now").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("9lives").is_err());
        assert!(validate_name(&"x".repeat(MAX_NAME_CHARS + 1)).is_err());
    }

    #[test]
    fn step_descriptions_are_content_free() {
        let plan = parse_definition("m: text \"git status\"; key Ctrl+Shift+T").unwrap();
        let descriptions: Vec<String> = plan.steps.iter().map(|s| s.describe()).collect();
        assert_eq!(descriptions[0], "type 10 char(s)");
        assert!(!descriptions.join(" ").contains("git"));
    }

    #[test]
    fn validate_set_finds_conflicts() {
        let a = parse_definition("one on Ctrl+Alt+B: text \"a\"").unwrap();
        let b = parse_definition("one on Ctrl+Alt+B: text \"b\"").unwrap();
        let conflicts = validate_set(&[a, b], &[]);
        assert_eq!(conflicts.len(), 2, "{conflicts:?}");
        assert!(conflicts
            .iter()
            .any(|c| matches!(c, MacroConflict::DuplicateName(_))));
        assert!(conflicts
            .iter()
            .any(|c| matches!(c, MacroConflict::DuplicateTrigger { .. })));
        for conflict in &conflicts {
            assert!(!conflict.describe().is_empty());
        }
    }

    #[test]
    fn validate_set_flags_shadowing_a_binding() {
        // Find a default binding chord and trigger a macro on it.
        let bindings = default_bindings();
        let first = bindings[0];
        let plan = MacroPlan {
            name: "shadow".into(),
            trigger: Some(first.chord),
            steps: vec![MacroStep::Text("x".into())],
            total_text_bytes: 1,
            total_delay_ms: 0,
            submits_command: false,
            warnings: Vec::new(),
        };
        let conflicts = validate_set(&[plan], &bindings);
        assert!(
            conflicts
                .iter()
                .any(|c| matches!(c, MacroConflict::ShadowsBinding { .. })),
            "{conflicts:?}"
        );
    }

    #[test]
    fn parse_file_collects_errors_per_line() {
        let text = "# comment\n\
                    good: text \"ls\"\n\
                    \n\
                    bad line without colon\n\
                    also-good on Ctrl+Alt+G: key Enter\n";
        let (plans, errors) = parse_file(text);
        assert_eq!(plans.len(), 2);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, 4, "line number reported");
    }

    #[test]
    fn delay_forms() {
        assert_eq!(parse_delay("250ms").unwrap(), 250);
        assert_eq!(parse_delay("1s").unwrap(), 1000);
        assert_eq!(parse_delay("500").unwrap(), 500);
        assert!(parse_delay("5m").is_err());
        assert!(parse_delay("").is_err());
    }
}
