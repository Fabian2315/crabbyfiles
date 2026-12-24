//! Macro recording/playback model, kill ring and registers
//! (Leap-9).
//!
//! The keymap planner (`keymap.rs`) can now *name* `qa`,
//! `@a`, `C-k` and `C-y`, but nothing behind those keys
//! existed: no recorder state machine, no macro storage
//! format, no playback expansion with recursion guards, no
//! kill ring for yank-pop to cycle, no register file. This
//! module is that layer as pure logic the GUI (or an agent)
//! can drive:
//!
//! - [`MacroRecorder`]: idle/recording state machine over
//!   [`MacroEvent`]s, coalescing typed text and repeated
//!   deletions the way a replay wants them, with hard caps
//!   so a forgotten recording cannot grow without bound.
//! - [`MacroLibrary`]: named macros with a small escaped
//!   text serialisation (`crabby-macro 1`) that round-trips
//!   and refuses malformed/hostile files with line numbers.
//! - [`expand_macro`]: playback planning — repeat counts,
//!   nested invocation, cycle detection, depth and total
//!   step caps. Expansion either yields the whole flat plan
//!   or an error; it never yields a silently truncated one.
//! - [`apply_events`]: a pure simulator applying a plan to
//!   `(text, caret)` for the events that are text-local
//!   (insert/delete/move); host commands are counted as
//!   skipped, never pretended to have run.
//! - [`KillRing`]: Emacs kill/yank with direction-aware
//!   coalescing and yank-pop cycling; [`Registers`]: the
//!   Vim register file (uppercase appends, read-only
//!   registers refuse writes); [`LastChange`]: dot-repeat.
//!
//! Hostile-input rules match the crate: every size is
//! capped, counts saturate or refuse, caret offsets snap to
//! char boundaries, and no input can panic these paths.

use std::collections::BTreeMap;

/// Most events one recorded macro may hold.
pub const MAX_MACRO_EVENTS: usize = 4_096;
/// Most inserted bytes one macro may carry.
pub const MAX_MACRO_INSERT_BYTES: usize = 256 * 1024;
/// Most macros in one library.
pub const MAX_MACROS: usize = 128;
/// Most bytes in one serialised library.
pub const MAX_LIBRARY_BYTES: usize = 1024 * 1024;
/// Deepest macro-invokes-macro nesting expansion allows.
pub const MAX_MACRO_DEPTH: usize = 8;
/// Most steps one playback plan may expand to.
pub const MAX_PLAYBACK_STEPS: usize = 100_000;
/// Most payload bytes (insert/key/command text) one playback
/// plan may clone into its steps. The step cap alone let
/// 90k steps of a 256KiB insert clone ~23GiB (proof14).
pub const MAX_PLAYBACK_BYTES: usize = 16 * 1024 * 1024;
/// Largest repeat count for one playback/invocation.
pub const MAX_REPEAT: usize = 1_000;
/// Most text [`apply_events`] will produce.
pub const MAX_APPLY_BYTES: usize = 4 * 1024 * 1024;
/// Most entries the kill ring retains.
pub const MAX_KILL_ENTRIES: usize = 60;
/// Largest single kill-ring / register entry.
pub const MAX_ENTRY_BYTES: usize = 256 * 1024;

/// Caret movements a macro can record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacroMove {
    Left,
    Right,
    Up,
    Down,
    WordLeft,
    WordRight,
    LineStart,
    LineEnd,
    DocStart,
    DocEnd,
}

impl MacroMove {
    pub fn name(self) -> &'static str {
        match self {
            MacroMove::Left => "left",
            MacroMove::Right => "right",
            MacroMove::Up => "up",
            MacroMove::Down => "down",
            MacroMove::WordLeft => "word-left",
            MacroMove::WordRight => "word-right",
            MacroMove::LineStart => "line-start",
            MacroMove::LineEnd => "line-end",
            MacroMove::DocStart => "doc-start",
            MacroMove::DocEnd => "doc-end",
        }
    }

    pub fn from_name(name: &str) -> Option<MacroMove> {
        Some(match name {
            "left" => MacroMove::Left,
            "right" => MacroMove::Right,
            "up" => MacroMove::Up,
            "down" => MacroMove::Down,
            "word-left" => MacroMove::WordLeft,
            "word-right" => MacroMove::WordRight,
            "line-start" => MacroMove::LineStart,
            "line-end" => MacroMove::LineEnd,
            "doc-start" => MacroMove::DocStart,
            "doc-end" => MacroMove::DocEnd,
            _ => return None,
        })
    }
}

/// One recorded step.
#[derive(Clone, Debug, PartialEq)]
pub enum MacroEvent {
    Insert(String),
    DeleteBackward(usize),
    DeleteForward(usize),
    Move {
        kind: MacroMove,
        count: usize,
    },
    /// A named editor command (`save`, `toggle-comment`, …).
    /// The simulator cannot run these; the host does.
    Command(String),
    /// Invoke another macro by name, `repeat` times.
    Invoke {
        name: String,
        repeat: usize,
    },
    /// A raw key sequence for the host's keymap layer.
    KeySequence(String),
}

impl MacroEvent {
    pub fn name(&self) -> &'static str {
        match self {
            MacroEvent::Insert(_) => "insert",
            MacroEvent::DeleteBackward(_) => "delete-backward",
            MacroEvent::DeleteForward(_) => "delete-forward",
            MacroEvent::Move { .. } => "move",
            MacroEvent::Command(_) => "command",
            MacroEvent::Invoke { .. } => "invoke",
            MacroEvent::KeySequence(_) => "keys",
        }
    }
}

/// A named macro: an ordered event list.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Macro {
    pub name: String,
    pub events: Vec<MacroEvent>,
}

impl Macro {
    pub fn new(name: &str) -> Macro {
        Macro {
            name: name.to_string(),
            events: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn insert_bytes(&self) -> usize {
        self.events
            .iter()
            .map(|e| match e {
                MacroEvent::Insert(t) => t.len(),
                _ => 0,
            })
            .sum()
    }

    /// Counts-only summary (`12 events, 40 insert bytes, 1
    /// command`) — safe for audit logs: no recorded text.
    pub fn summary(&self) -> String {
        let commands = self
            .events
            .iter()
            .filter(|e| matches!(e, MacroEvent::Command(_) | MacroEvent::KeySequence(_)))
            .count();
        let invokes = self
            .events
            .iter()
            .filter(|e| matches!(e, MacroEvent::Invoke { .. }))
            .count();
        format!(
            "{} events, {} insert bytes, {commands} commands, {invokes} invokes",
            self.events.len(),
            self.insert_bytes()
        )
    }
}

/// Macro names: `a`..`z` registers and longer plain names.
pub fn valid_macro_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Recorder state machine. Start on a register/name, feed
/// events as the user edits, stop to get the [`Macro`].
/// Consecutive inserts coalesce into one event and repeated
/// single deletions into one counted event, so playback is
/// one undo step per recorded burst, not per keystroke.
/// Event rules shared by recorder, text parser and library
/// insert, so a forged `Macro` cannot smuggle counts/names
/// the other paths refuse.
fn validate_event(event: &MacroEvent) -> Result<(), String> {
    let count_ok = |n: usize| (1..=MAX_REPEAT * 10).contains(&n);
    match event {
        MacroEvent::Insert(_) => Ok(()),
        MacroEvent::DeleteBackward(n) | MacroEvent::DeleteForward(n) if count_ok(*n) => Ok(()),
        MacroEvent::Move { count, .. } if count_ok(*count) => Ok(()),
        MacroEvent::Command(name)
            if !name.is_empty()
                && name.len() <= 128
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) =>
        {
            Ok(())
        }
        MacroEvent::Invoke { name, repeat }
            if valid_macro_name(name) && (1..=MAX_REPEAT).contains(repeat) =>
        {
            Ok(())
        }
        MacroEvent::KeySequence(keys) if keys.len() <= MAX_MACRO_INSERT_BYTES => Ok(()),
        _ => Err("invalid macro event".into()),
    }
}

#[derive(Clone, Debug, Default)]
pub struct MacroRecorder {
    recording: Option<Macro>,
    insert_bytes: usize,
}

impl MacroRecorder {
    pub fn new() -> MacroRecorder {
        MacroRecorder::default()
    }

    pub fn is_recording(&self) -> bool {
        self.recording.is_some()
    }

    pub fn recording_name(&self) -> Option<&str> {
        self.recording.as_ref().map(|m| m.name.as_str())
    }

    pub fn pending_events(&self) -> usize {
        self.recording.as_ref().map_or(0, |m| m.events.len())
    }

    pub fn start(&mut self, name: &str) -> Result<(), String> {
        if self.recording.is_some() {
            return Err("already recording a macro".into());
        }
        if !valid_macro_name(name) {
            return Err("invalid macro name".into());
        }
        self.recording = Some(Macro::new(name));
        self.insert_bytes = 0;
        Ok(())
    }

    /// Record one event. Returns `false` when not recording
    /// (the host feeds everything; idle feeding is a no-op,
    /// not an error). Errors only on cap overflow, which
    /// stops the recording and discards it — a truncated
    /// macro that silently replays half an edit is worse
    /// than none.
    pub fn record(&mut self, event: MacroEvent) -> Result<bool, String> {
        let Some(macro_) = self.recording.as_mut() else {
            return Ok(false);
        };
        // Coalesce with the previous event where replay
        // semantics are identical.
        match (&event, macro_.events.last_mut()) {
            (MacroEvent::Insert(text), Some(MacroEvent::Insert(prev))) => {
                if self.insert_bytes + text.len() > MAX_MACRO_INSERT_BYTES {
                    self.recording = None;
                    return Err("macro insert cap exceeded; recording discarded".into());
                }
                self.insert_bytes += text.len();
                prev.push_str(text);
                return Ok(true);
            }
            (MacroEvent::DeleteBackward(n), Some(MacroEvent::DeleteBackward(prev))) => {
                // Clamping silently changed what replay does
                // (proof11); overflow discards like the caps.
                match prev.checked_add(*n).filter(|v| *v <= MAX_REPEAT * 10) {
                    Some(v) => *prev = v,
                    None => {
                        self.recording = None;
                        return Err("macro count cap exceeded; recording discarded".into());
                    }
                }
                return Ok(true);
            }
            (MacroEvent::DeleteForward(n), Some(MacroEvent::DeleteForward(prev))) => {
                match prev.checked_add(*n).filter(|v| *v <= MAX_REPEAT * 10) {
                    Some(v) => *prev = v,
                    None => {
                        self.recording = None;
                        return Err("macro count cap exceeded; recording discarded".into());
                    }
                }
                return Ok(true);
            }
            (
                MacroEvent::Move { kind, count },
                Some(MacroEvent::Move {
                    kind: prev_kind,
                    count: prev_count,
                }),
            ) if kind == prev_kind => {
                match prev_count
                    .checked_add(*count)
                    .filter(|v| *v <= MAX_REPEAT * 10)
                {
                    Some(v) => *prev_count = v,
                    None => {
                        self.recording = None;
                        return Err("macro count cap exceeded; recording discarded".into());
                    }
                }
                return Ok(true);
            }
            _ => {}
        }
        if macro_.events.len() >= MAX_MACRO_EVENTS {
            self.recording = None;
            return Err("macro event cap exceeded; recording discarded".into());
        }
        if let MacroEvent::Insert(text) = &event {
            if self.insert_bytes + text.len() > MAX_MACRO_INSERT_BYTES {
                self.recording = None;
                return Err("macro insert cap exceeded; recording discarded".into());
            }
            self.insert_bytes += text.len();
        }
        validate_event(&event)?;
        macro_.events.push(event);
        Ok(true)
    }

    /// Stop and return the macro (possibly empty).
    pub fn stop(&mut self) -> Option<Macro> {
        self.insert_bytes = 0;
        self.recording.take()
    }

    /// Abandon the recording; returns its name if there was one.
    pub fn cancel(&mut self) -> Option<String> {
        self.insert_bytes = 0;
        self.recording.take().map(|m| m.name)
    }
}

/// A set of named macros.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MacroLibrary {
    macros: BTreeMap<String, Macro>,
}

/// Length of `escape(text)` without building it.
fn escaped_len(text: &str) -> usize {
    let mut len = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        len += match c {
            '\\' | '\n' | '\r' | '\t' => 2,
            ' ' if chars.peek().is_none_or(|&next| next == ' ') => 4,
            c if (c as u32) < 0x20 || c as u32 == 0x7f => 4,
            c => c.len_utf8(),
        };
    }
    len
}

/// Exact serialised size of one macro in `to_text` form.
fn serialized_len(macro_: &Macro) -> usize {
    let mut len = "macro ".len() + macro_.name.len() + 1 + "end\n".len();
    for event in &macro_.events {
        len += match event {
            MacroEvent::Insert(t) => "insert ".len() + escaped_len(t) + 1,
            MacroEvent::DeleteBackward(n) => "delete-backward ".len() + n.to_string().len() + 1,
            MacroEvent::DeleteForward(n) => "delete-forward ".len() + n.to_string().len() + 1,
            MacroEvent::Move { kind, count } => {
                "move ".len() + kind.name().len() + 1 + count.to_string().len() + 1
            }
            MacroEvent::Command(name) => "command ".len() + escaped_len(name) + 1,
            MacroEvent::Invoke { name, repeat } => {
                "invoke ".len() + name.len() + 1 + repeat.to_string().len() + 1
            }
            MacroEvent::KeySequence(keys) => "keys ".len() + escaped_len(keys) + 1,
        };
    }
    len
}

impl MacroLibrary {
    pub fn new() -> MacroLibrary {
        MacroLibrary::default()
    }

    pub fn len(&self) -> usize {
        self.macros.len()
    }

    pub fn is_empty(&self) -> bool {
        self.macros.is_empty()
    }

    pub fn names(&self) -> Vec<&str> {
        self.macros.keys().map(|k| k.as_str()).collect()
    }

    pub fn get(&self, name: &str) -> Option<&Macro> {
        self.macros.get(name)
    }

    pub fn remove(&mut self, name: &str) -> Option<Macro> {
        self.macros.remove(name)
    }

    /// Insert or replace. Refuses invalid names, oversized
    /// macros and a full library (replacing an existing
    /// name always works).
    pub fn insert(&mut self, macro_: Macro) -> Result<(), String> {
        if !valid_macro_name(&macro_.name) {
            return Err("invalid macro name".into());
        }
        if macro_.events.len() > MAX_MACRO_EVENTS || macro_.insert_bytes() > MAX_MACRO_INSERT_BYTES
        {
            return Err("macro exceeds size caps".into());
        }
        // Forged macros bypass recorder/parser validation;
        // hold them to the same event rules (proof11).
        for event in &macro_.events {
            validate_event(event)?;
        }
        if !self.macros.contains_key(&macro_.name) && self.macros.len() >= MAX_MACROS {
            return Err(format!("macro library full (max {MAX_MACROS})"));
        }
        // The whole library must round-trip through from_text,
        // which caps serialised size: KeySequence payloads
        // were not charged anywhere, so a validated library
        // could serialise past the cap it refuses to parse
        // (proof14).
        let total: usize = "crabby-macro 1\n".len()
            + self
                .macros
                .values()
                .filter(|m| m.name != macro_.name)
                .map(serialized_len)
                .sum::<usize>()
            + serialized_len(&macro_);
        if total > MAX_LIBRARY_BYTES {
            return Err(format!(
                "macro library exceeds serialised cap (max {MAX_LIBRARY_BYTES} bytes)"
            ));
        }
        self.macros.insert(macro_.name.clone(), macro_);
        Ok(())
    }

    /// Serialise to the `crabby-macro 1` text format.
    pub fn to_text(&self) -> String {
        let mut out = String::from("crabby-macro 1\n");
        for macro_ in self.macros.values() {
            out.push_str(&format!("macro {}\n", macro_.name));
            for event in &macro_.events {
                match event {
                    MacroEvent::Insert(t) => out.push_str(&format!("insert {}\n", escape(t))),
                    MacroEvent::DeleteBackward(n) => {
                        out.push_str(&format!("delete-backward {n}\n"))
                    }
                    MacroEvent::DeleteForward(n) => out.push_str(&format!("delete-forward {n}\n")),
                    MacroEvent::Move { kind, count } => {
                        out.push_str(&format!("move {} {count}\n", kind.name()))
                    }
                    MacroEvent::Command(name) => {
                        out.push_str(&format!("command {}\n", escape(name)))
                    }
                    MacroEvent::Invoke { name, repeat } => {
                        out.push_str(&format!("invoke {name} {repeat}\n"))
                    }
                    MacroEvent::KeySequence(keys) => {
                        out.push_str(&format!("keys {}\n", escape(keys)))
                    }
                }
            }
            out.push_str("end\n");
        }
        out
    }

    /// Parse the `crabby-macro 1` format. Strict: unknown
    /// directives, duplicate names, bad escapes and
    /// out-of-range counts are errors with line numbers.
    pub fn from_text(text: &str) -> Result<MacroLibrary, String> {
        if text.len() > MAX_LIBRARY_BYTES {
            return Err(format!(
                "macro library too large (max {MAX_LIBRARY_BYTES} bytes)"
            ));
        }
        let mut lines = text.lines().enumerate();
        match lines.next() {
            Some((_, "crabby-macro 1")) => {}
            _ => return Err("line 1: expected `crabby-macro 1`".into()),
        }
        let mut library = MacroLibrary::new();
        let mut current: Option<Macro> = None;
        for (lineno, raw) in lines {
            let line = raw.trim_end();
            let err = |msg: &str| format!("line {}: {msg}", lineno + 1);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (directive, arg) = match line.split_once(' ') {
                Some((d, a)) => (d, a),
                None => (line, ""),
            };
            match directive {
                "macro" => {
                    if current.is_some() {
                        return Err(err("macro started before previous `end`"));
                    }
                    if !valid_macro_name(arg) {
                        return Err(err("invalid macro name"));
                    }
                    if library.macros.contains_key(arg) {
                        return Err(err("duplicate macro name"));
                    }
                    current = Some(Macro::new(arg));
                }
                "end" => {
                    let macro_ = current.take().ok_or_else(|| err("`end` without `macro`"))?;
                    library.insert(macro_).map_err(|e| err(&e))?;
                }
                _ => {
                    let macro_ = current
                        .as_mut()
                        .ok_or_else(|| err("event outside a macro"))?;
                    if macro_.events.len() >= MAX_MACRO_EVENTS {
                        return Err(err("macro event cap exceeded"));
                    }
                    let event = match directive {
                        "insert" => MacroEvent::Insert(unescape(arg).map_err(|e| err(&e))?),
                        "delete-backward" => {
                            MacroEvent::DeleteBackward(parse_count(arg).map_err(|e| err(&e))?)
                        }
                        "delete-forward" => {
                            MacroEvent::DeleteForward(parse_count(arg).map_err(|e| err(&e))?)
                        }
                        "move" => {
                            let (kind, count) = arg
                                .rsplit_once(' ')
                                .ok_or_else(|| err("move needs kind and count"))?;
                            MacroEvent::Move {
                                kind: MacroMove::from_name(kind)
                                    .ok_or_else(|| err("unknown move kind"))?,
                                count: parse_count(count).map_err(|e| err(&e))?,
                            }
                        }
                        "command" => {
                            let name = unescape(arg).map_err(|e| err(&e))?;
                            if name.is_empty()
                                || name.len() > 128
                                || !name
                                    .chars()
                                    .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
                            {
                                return Err(err("command must be a plain name"));
                            }
                            MacroEvent::Command(name)
                        }
                        "invoke" => {
                            let (name, repeat) = arg
                                .rsplit_once(' ')
                                .ok_or_else(|| err("invoke needs name and repeat"))?;
                            if !valid_macro_name(name) {
                                return Err(err("invalid invoke name"));
                            }
                            let repeat = parse_count(repeat).map_err(|e| err(&e))?;
                            if repeat > MAX_REPEAT {
                                return Err(err("invoke repeat too large"));
                            }
                            MacroEvent::Invoke {
                                name: name.to_string(),
                                repeat,
                            }
                        }
                        "keys" => MacroEvent::KeySequence(unescape(arg).map_err(|e| err(&e))?),
                        _ => return Err(err("unknown directive")),
                    };
                    macro_.events.push(event);
                }
            }
        }
        if current.is_some() {
            return Err("macro without closing `end`".into());
        }
        Ok(library)
    }
}

fn parse_count(text: &str) -> Result<usize, String> {
    let n: usize = text
        .trim()
        .parse()
        .map_err(|_| "expected a count".to_string())?;
    if n == 0 || n > MAX_REPEAT * 10 {
        return Err("count out of range".into());
    }
    Ok(n)
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // A space at the end (or before another space)
            // would be eaten by the parser's trim_end:
            // escape it so Insert("foo ") round-trips
            // (proof13). Interior single spaces stay literal.
            ' ' if chars.peek().is_none_or(|&next| next == ' ') => {
                out.push_str("\\x20");
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

fn unescape(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('x') => {
                let hi = chars.next().and_then(|c| c.to_digit(16));
                let lo = chars.next().and_then(|c| c.to_digit(16));
                match (hi, lo) {
                    (Some(hi), Some(lo)) => {
                        let byte = (hi * 16 + lo) as u8;
                        // escape() only emits \x for controls;
                        // \x80..=\xff reinterpreted as Latin-1
                        // was silent corruption (proof11).
                        if byte >= 0x80 {
                            return Err("bad \\x escape".into());
                        }
                        out.push(byte as char);
                    }
                    _ => return Err("bad \\x escape".into()),
                }
            }
            _ => return Err("bad escape".into()),
        }
        if out.len() > MAX_MACRO_INSERT_BYTES {
            return Err("escaped text exceeds macro insert cap".into());
        }
    }
    Ok(out)
}

/// A fully expanded playback: no `Invoke` steps remain.
#[derive(Clone, Debug, PartialEq)]
pub struct PlaybackPlan {
    pub entry: String,
    pub repeat: usize,
    pub steps: Vec<MacroEvent>,
    /// Macros entered during expansion, entry first.
    pub macros_used: Vec<String>,
}

impl PlaybackPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} steps from {} macro(s), repeat {}",
            self.steps.len(),
            self.macros_used.len(),
            self.repeat
        )
    }
}

/// Expand `entry` (repeated `repeat` times) into a flat
/// plan. Nested invokes expand recursively; a cycle
/// (`a` invokes `b` invokes `a`), depth over
/// [`MAX_MACRO_DEPTH`], an unknown macro, or a plan over
/// [`MAX_PLAYBACK_STEPS`] is an error naming the problem —
/// expansion is all-or-nothing.
pub fn expand_macro(
    library: &MacroLibrary,
    entry: &str,
    repeat: usize,
) -> Result<PlaybackPlan, String> {
    if repeat == 0 || repeat > MAX_REPEAT {
        return Err(format!("repeat must be 1..={MAX_REPEAT}"));
    }
    if library.get(entry).is_none() {
        return Err(format!("unknown macro: {entry}"));
    }
    let mut plan = PlaybackPlan {
        entry: entry.to_string(),
        repeat,
        steps: Vec::new(),
        macros_used: Vec::new(),
    };
    let mut stack: Vec<String> = Vec::new();
    // Work budget shared across the whole expansion. The step
    // cap alone never charged empty macros, so nested invokes
    // of an empty macro multiplied unchecked (1000^depth
    // expansions pushing zero steps, never erroring).
    let mut budget = MAX_PLAYBACK_STEPS;
    let mut byte_budget = MAX_PLAYBACK_BYTES;
    for _ in 0..repeat {
        expand_into(
            library,
            entry,
            &mut stack,
            &mut plan,
            &mut budget,
            &mut byte_budget,
        )?;
    }
    Ok(plan)
}

fn expand_into(
    library: &MacroLibrary,
    name: &str,
    stack: &mut Vec<String>,
    plan: &mut PlaybackPlan,
    budget: &mut usize,
    byte_budget: &mut usize,
) -> Result<(), String> {
    // Every macro entry costs budget, empty or not.
    if *budget == 0 {
        return Err(format!(
            "macro expansion exceeds {MAX_PLAYBACK_STEPS} invocations/steps"
        ));
    }
    *budget -= 1;
    if stack.iter().any(|n| n == name) {
        let mut cycle = stack.clone();
        cycle.push(name.to_string());
        return Err(format!("macro recursion cycle: {}", cycle.join(" -> ")));
    }
    if stack.len() >= MAX_MACRO_DEPTH {
        return Err(format!("macro nesting deeper than {MAX_MACRO_DEPTH}"));
    }
    let macro_ = library
        .get(name)
        .ok_or_else(|| format!("unknown macro: {name}"))?;
    if !plan.macros_used.iter().any(|n| n == name) {
        plan.macros_used.push(name.to_string());
    }
    stack.push(name.to_string());
    for event in &macro_.events {
        match event {
            MacroEvent::Invoke {
                name: inner,
                repeat,
            } => {
                // Validate here too: programmatic macros bypass
                // the recorder/text-parser repeat checks, and
                // repeat=usize::MAX on an empty macro looped
                // forever.
                if *repeat == 0 || *repeat > MAX_REPEAT {
                    stack.pop();
                    return Err(format!("invoke repeat must be 1..={MAX_REPEAT}"));
                }
                for _ in 0..*repeat {
                    expand_into(library, inner, stack, plan, budget, byte_budget)?;
                }
            }
            other => {
                if plan.steps.len() >= MAX_PLAYBACK_STEPS {
                    stack.pop();
                    return Err(format!("playback plan exceeds {MAX_PLAYBACK_STEPS} steps"));
                }
                // Charge cloned payload bytes, not just steps.
                let payload = match other {
                    MacroEvent::Insert(t) | MacroEvent::KeySequence(t) => t.len(),
                    MacroEvent::Command(name) => name.len(),
                    _ => 0,
                };
                if payload > *byte_budget {
                    stack.pop();
                    return Err(format!(
                        "macro expansion exceeds {MAX_PLAYBACK_BYTES} payload bytes"
                    ));
                }
                *byte_budget -= payload;
                plan.steps.push(other.clone());
            }
        }
    }
    stack.pop();
    Ok(())
}

/// Result of simulating a plan on a buffer.
#[derive(Clone, Debug, PartialEq)]
pub struct ApplyOutcome {
    pub text: String,
    /// Byte caret, always on a char boundary.
    pub caret: usize,
    /// Steps that changed text or caret.
    pub applied: usize,
    /// Host steps (`Command`/`KeySequence`/unexpanded
    /// `Invoke`) the simulator counted but did not run.
    pub skipped_host_steps: usize,
}

fn snap_boundary(text: &str, mut offset: usize) -> usize {
    offset = offset.min(text.len());
    while offset > 0 && !text.is_char_boundary(offset) {
        offset -= 1;
    }
    offset
}

/// Work budget for one [`apply_events`] simulation: gap
/// travel, move scanning and buffer rebuilds are charged
/// per byte. The step/byte caps alone allowed ~100k edits
/// each shifting a 4MiB tail (~400GB of memmove).
pub const MAX_APPLY_WORK_BYTES: usize = 512 * 1024 * 1024;

/// Gap buffer for macro simulation: insert/delete at the
/// caret is O(edit size) instead of O(tail). The caret is
/// a logical offset separate from the gap, so pure moves
/// never travel the gap; only edits do, and travel is
/// charged to the work budget (alternating edits at
/// opposite ends of a huge document refuse honestly past
/// the budget instead of memmoving without bound).
struct GapBuf {
    buf: Vec<u8>,
    gap_start: usize,
    gap_end: usize,
    work: usize,
}

impl GapBuf {
    fn new(text: &str, caret: usize) -> GapBuf {
        let gap = 64 * 1024;
        let mut buf = Vec::with_capacity(text.len() + gap);
        buf.extend_from_slice(&text.as_bytes()[..caret]);
        buf.resize(caret + gap, 0);
        buf.extend_from_slice(&text.as_bytes()[caret..]);
        GapBuf {
            buf,
            gap_start: caret,
            gap_end: caret + gap,
            work: 0,
        }
    }

    fn len(&self) -> usize {
        self.buf.len() - (self.gap_end - self.gap_start)
    }

    fn charge(&mut self, bytes: usize) -> Result<(), String> {
        self.work = self.work.saturating_add(bytes);
        if self.work > MAX_APPLY_WORK_BYTES {
            return Err("macro simulation exceeds work budget".into());
        }
        Ok(())
    }

    fn byte_at(&self, pos: usize) -> u8 {
        if pos < self.gap_start {
            self.buf[pos]
        } else {
            self.buf[pos + (self.gap_end - self.gap_start)]
        }
    }

    fn char_at(&self, pos: usize) -> Option<char> {
        if pos >= self.len() {
            return None;
        }
        let mut bytes = [0u8; 4];
        let mut n = 0;
        while n < 4 && pos + n < self.len() {
            bytes[n] = self.byte_at(pos + n);
            n += 1;
            if let Ok(s) = std::str::from_utf8(&bytes[..n]) {
                return s.chars().next();
            }
        }
        None
    }

    fn char_before(&self, pos: usize) -> Option<char> {
        if pos == 0 {
            return None;
        }
        let mut start = pos - 1;
        while start > 0 && pos - start < 4 && (self.byte_at(start) & 0xC0) == 0x80 {
            start -= 1;
        }
        self.char_at(start)
    }

    fn find_newline(&mut self, from: usize) -> Result<Option<usize>, String> {
        let mut i = from;
        while i < self.len() {
            if self.byte_at(i) == b'\n' {
                self.charge(i - from)?;
                return Ok(Some(i));
            }
            i += 1;
        }
        self.charge(self.len() - from)?;
        Ok(None)
    }

    fn rfind_newline(&mut self, before: usize) -> Result<Option<usize>, String> {
        let mut i = before;
        while i > 0 {
            i -= 1;
            if self.byte_at(i) == b'\n' {
                self.charge(before - i)?;
                return Ok(Some(i));
            }
        }
        self.charge(before)?;
        Ok(None)
    }

    fn move_gap(&mut self, pos: usize) -> Result<(), String> {
        if pos < self.gap_start {
            let n = self.gap_start - pos;
            self.charge(n)?;
            self.buf.copy_within(pos..self.gap_start, self.gap_end - n);
            self.gap_start = pos;
            self.gap_end -= n;
        } else if pos > self.gap_start {
            let n = pos - self.gap_start;
            self.charge(n)?;
            self.buf
                .copy_within(self.gap_end..self.gap_end + n, self.gap_start);
            self.gap_start = pos;
            self.gap_end += n;
        }
        Ok(())
    }

    fn insert(&mut self, pos: usize, text: &str) -> Result<(), String> {
        self.move_gap(pos)?;
        if self.gap_end - self.gap_start < text.len() {
            // Grow the gap (doubling): rebuild copies are
            // charged, so growth stays amortised-linear.
            self.charge(self.len())?;
            let logical = self.to_string();
            let gap = (text.len() * 2).max(64 * 1024);
            let mut buf = Vec::with_capacity(logical.len() + gap);
            buf.extend_from_slice(&logical.as_bytes()[..pos]);
            buf.resize(pos + gap, 0);
            buf.extend_from_slice(&logical.as_bytes()[pos..]);
            self.buf = buf;
            self.gap_start = pos;
            self.gap_end = pos + gap;
        }
        self.buf[self.gap_start..self.gap_start + text.len()].copy_from_slice(text.as_bytes());
        self.gap_start += text.len();
        Ok(())
    }

    fn delete(&mut self, start: usize, end: usize) -> Result<(), String> {
        self.move_gap(start)?;
        self.gap_end += end - start;
        Ok(())
    }

    fn to_string(&self) -> String {
        let mut out = Vec::with_capacity(self.len());
        out.extend_from_slice(&self.buf[..self.gap_start]);
        out.extend_from_slice(&self.buf[self.gap_end..]);
        // Only valid UTF-8 ever enters (input text + inserts
        // on char boundaries); lossy is a panic-free fallback.
        String::from_utf8_lossy(&out).into_owned()
    }

    fn word_left(&mut self, caret: usize) -> Result<usize, String> {
        let mut i = caret;
        while i > 0 {
            let prev = self.char_before(i).unwrap_or(' ');
            if !prev.is_whitespace() {
                break;
            }
            i -= prev.len_utf8();
        }
        while i > 0 {
            let prev = self.char_before(i).unwrap_or(' ');
            if !(prev.is_alphanumeric() || prev == '_') {
                break;
            }
            i -= prev.len_utf8();
        }
        self.charge(caret - i)?;
        Ok(i)
    }

    fn word_right(&mut self, caret: usize) -> Result<usize, String> {
        let mut i = caret;
        while let Some(c) = self.char_at(i) {
            if c.is_alphanumeric() || c == '_' {
                i += c.len_utf8();
            } else {
                break;
            }
        }
        while let Some(c) = self.char_at(i) {
            if c.is_whitespace() {
                i += c.len_utf8();
            } else {
                break;
            }
        }
        self.charge(i - caret)?;
        Ok(i)
    }

    fn move_caret(&mut self, caret: usize, kind: MacroMove, count: usize) -> Result<usize, String> {
        let mut caret = caret.min(self.len());
        // Charge one work unit per move iteration, in bulk
        // up front: scanning moves (word/line/up/down) also
        // charge the bytes they scan, but Left/Right and
        // DocStart/DocEnd charged nothing, so e.g. 100k
        // steps of 10k no-progress Left moves at offset 0
        // looped 1e9 times inside the budget. Bulk charging
        // keeps the refusal itself O(1) per step instead of
        // iterating up to the budget before erroring.
        let iterations = count.min(MAX_REPEAT * 10);
        self.charge(iterations)?;
        for _ in 0..iterations {
            let before = caret;
            caret = match kind {
                MacroMove::Left => self.char_before(caret).map_or(0, |c| caret - c.len_utf8()),
                MacroMove::Right => self
                    .char_at(caret)
                    .map_or(self.len(), |c| caret + c.len_utf8()),
                MacroMove::Up | MacroMove::Down => {
                    // Keep the char column where possible.
                    let line_start = self.rfind_newline(caret)?.map_or(0, |p| p + 1);
                    self.charge(caret - line_start)?;
                    let col = (line_start..caret)
                        .filter(|&i| (self.byte_at(i) & 0xC0) != 0x80)
                        .count();
                    let target_start = if kind == MacroMove::Up {
                        if line_start == 0 {
                            caret
                        } else {
                            self.rfind_newline(line_start - 1)?.map_or(0, |p| p + 1)
                        }
                    } else {
                        match self.find_newline(caret)? {
                            Some(p) => p + 1,
                            None => caret,
                        }
                    };
                    if target_start == caret {
                        caret
                    } else {
                        let line_end = self.find_newline(target_start)?.unwrap_or(self.len());
                        let mut pos = target_start;
                        for _ in 0..col {
                            match self.char_at(pos) {
                                Some(c) if pos < line_end => pos += c.len_utf8(),
                                _ => break,
                            }
                        }
                        pos
                    }
                }
                MacroMove::WordLeft => self.word_left(caret)?,
                MacroMove::WordRight => self.word_right(caret)?,
                MacroMove::LineStart => self.rfind_newline(caret)?.map_or(0, |p| p + 1),
                MacroMove::LineEnd => self.find_newline(caret)?.unwrap_or(self.len()),
                MacroMove::DocStart => 0,
                MacroMove::DocEnd => self.len(),
            };
            // The text does not change during a move, so an
            // iteration that leaves the caret where it was
            // is a fixed point: every later iteration would
            // repeat it exactly. Break instead of spinning
            // (the iterations were already charged above).
            if caret == before {
                break;
            }
        }
        Ok(caret.min(self.len()))
    }
}

/// Simulate `steps` on `(text, caret)`. Insert/delete/move
/// steps apply; host steps are counted in
/// `skipped_host_steps`. Refuses (atomically — the input
/// text is untouched on error) when the result would
/// exceed [`MAX_APPLY_BYTES`] or the simulation work
/// (gap travel + move scanning) exceeds
/// [`MAX_APPLY_WORK_BYTES`].
pub fn apply_events(
    text: &str,
    caret: usize,
    steps: &[MacroEvent],
) -> Result<ApplyOutcome, String> {
    if text.len() > MAX_APPLY_BYTES {
        return Err(format!("text exceeds apply cap ({MAX_APPLY_BYTES} bytes)"));
    }
    if steps.len() > MAX_PLAYBACK_STEPS {
        return Err(format!("too many steps (max {MAX_PLAYBACK_STEPS})"));
    }
    let caret = snap_boundary(text, caret);
    let mut buf = GapBuf::new(text, caret);
    let mut caret = caret;
    let mut applied = 0usize;
    let mut skipped = 0usize;
    for step in steps {
        match step {
            MacroEvent::Insert(insert) => {
                if insert.is_empty() {
                    continue;
                }
                if buf.len() + insert.len() > MAX_APPLY_BYTES {
                    return Err("macro result exceeds apply cap".into());
                }
                buf.insert(caret, insert)?;
                caret += insert.len();
                applied += 1;
            }
            MacroEvent::DeleteBackward(n) => {
                // Forged counts refuse (proof20: silently
                // clamped); zero is a no-op, not applied.
                if *n > MAX_REPEAT * 10 {
                    return Err("macro delete count out of range".into());
                }
                if *n == 0 {
                    continue;
                }
                let mut start = caret;
                for _ in 0..*n {
                    match buf.char_before(start) {
                        Some(c) => start -= c.len_utf8(),
                        None => break,
                    }
                }
                if start != caret {
                    applied += 1;
                }
                buf.delete(start, caret)?;
                caret = start;
            }
            MacroEvent::DeleteForward(n) => {
                if *n > MAX_REPEAT * 10 {
                    return Err("macro delete count out of range".into());
                }
                if *n == 0 {
                    continue;
                }
                let mut end = caret;
                for _ in 0..*n {
                    match buf.char_at(end) {
                        Some(c) => end += c.len_utf8(),
                        None => break,
                    }
                }
                if end != caret {
                    applied += 1;
                }
                buf.delete(caret, end)?;
            }
            MacroEvent::Move { kind, count } => {
                if *count > MAX_REPEAT * 10 {
                    return Err("macro move count out of range".into());
                }
                if *count == 0 {
                    continue;
                }
                let before = caret;
                caret = buf.move_caret(caret, *kind, *count)?;
                if caret != before {
                    applied += 1;
                }
            }
            MacroEvent::Command(_) | MacroEvent::KeySequence(_) | MacroEvent::Invoke { .. } => {
                skipped += 1;
            }
        }
    }
    Ok(ApplyOutcome {
        text: buf.to_string(),
        caret,
        applied,
        skipped_host_steps: skipped,
    })
}

/// Dot-repeat: the last change's events, replayable.
#[derive(Clone, Debug, Default)]
pub struct LastChange {
    events: Vec<MacroEvent>,
}

impl LastChange {
    pub fn new() -> LastChange {
        LastChange::default()
    }

    pub fn record(&mut self, events: Vec<MacroEvent>) {
        if events.is_empty() {
            return;
        }
        // Oversize/invalid clears (proof20: silently
        // keeping the previous change made dot-repeat
        // replay a stale edit).
        let insert_bytes: usize = events
            .iter()
            .map(|e| match e {
                MacroEvent::Insert(text) => text.len(),
                _ => 0,
            })
            .fold(0usize, usize::saturating_add);
        if events.len() > MAX_MACRO_EVENTS
            || insert_bytes > MAX_MACRO_INSERT_BYTES
            || events.iter().any(|e| validate_event(e).is_err())
        {
            self.events.clear();
            return;
        }
        self.events = events;
    }

    pub fn record_one(&mut self, event: MacroEvent) {
        self.record(vec![event]);
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// The repeat plan, or `None` when nothing changed yet.
    pub fn repeat_plan(&self) -> Option<Vec<MacroEvent>> {
        if self.events.is_empty() {
            None
        } else {
            Some(self.events.clone())
        }
    }
}

/// Which way a kill extends when kills coalesce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillDirection {
    Forward,
    Backward,
}

/// Emacs kill ring: newest first, yank-pop cycles older
/// entries and wraps. Consecutive kills (no intervening
/// non-kill action — the host calls
/// [`KillRing::break_coalescing`]) merge into one entry,
/// forward kills appending and backward kills prepending,
/// exactly like Emacs.
#[derive(Clone, Debug, Default)]
pub struct KillRing {
    entries: Vec<String>,
    yank_index: usize,
    last_was_kill: bool,
    last_was_yank: bool,
}

impl KillRing {
    pub fn new() -> KillRing {
        KillRing::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    /// Push killed text. Empty kills are ignored; oversized
    /// kills refuse (`false`) rather than truncating —
    /// yanking back half a kill would corrupt text.
    pub fn kill(&mut self, text: &str, direction: KillDirection) -> bool {
        if text.is_empty() || text.len() > MAX_ENTRY_BYTES {
            return false;
        }
        if self.last_was_kill {
            if let Some(head) = self.entries.first_mut() {
                if head.len() + text.len() <= MAX_ENTRY_BYTES {
                    match direction {
                        KillDirection::Forward => head.push_str(text),
                        KillDirection::Backward => head.insert_str(0, text),
                    }
                    self.last_was_yank = false;
                    return true;
                }
            }
        }
        self.entries.insert(0, text.to_string());
        self.entries.truncate(MAX_KILL_ENTRIES);
        self.yank_index = 0;
        self.last_was_kill = true;
        self.last_was_yank = false;
        true
    }

    /// Any non-kill action breaks kill coalescing (and a
    /// non-yank action breaks the yank-pop chain).
    pub fn break_coalescing(&mut self) {
        self.last_was_kill = false;
        self.last_was_yank = false;
    }

    /// `C-y`: the newest entry; resets the pop cycle.
    pub fn yank(&mut self) -> Option<&str> {
        if self.entries.is_empty() {
            return None;
        }
        self.yank_index = 0;
        self.last_was_kill = false;
        self.last_was_yank = true;
        self.entries.first().map(|s| s.as_str())
    }

    /// `M-y`: cycle to the next older entry (wrapping).
    /// Only meaningful right after a yank/pop; otherwise it
    /// behaves like [`KillRing::yank`] rather than erroring,
    /// matching the forgiving host behaviour.
    pub fn yank_pop(&mut self) -> Option<&str> {
        if self.entries.is_empty() {
            return None;
        }
        if self.last_was_yank {
            self.yank_index = (self.yank_index + 1) % self.entries.len();
        } else {
            self.yank_index = 0;
        }
        self.last_was_kill = false;
        self.last_was_yank = true;
        self.entries.get(self.yank_index).map(|s| s.as_str())
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.yank_index = 0;
        self.last_was_kill = false;
        self.last_was_yank = false;
    }
}

/// Vim-style register file. `a`–`z`, `0`–`9`, `"` (unnamed),
/// `+`/`*` (clipboard, stored here as plain text for the
/// host to sync) are writable; uppercase `A`–`Z` appends to
/// the lowercase register; `%` (file name), `#` (alternate
/// file), `:` (last command) and `.` (last insert) are
/// read-only and refuse writes. The host sets read-only
/// values through [`Registers::set_readonly`].
#[derive(Clone, Debug, Default)]
pub struct Registers {
    values: BTreeMap<char, String>,
}

impl Registers {
    pub fn new() -> Registers {
        Registers::default()
    }

    fn writable(register: char) -> bool {
        register.is_ascii_alphanumeric() || matches!(register, '"' | '+' | '*')
    }

    pub fn is_readonly(register: char) -> bool {
        matches!(register, '%' | '#' | ':' | '.')
    }

    /// Write a register; uppercase appends. Returns false
    /// for read-only/unknown registers and oversized text.
    pub fn set(&mut self, register: char, text: &str) -> bool {
        if text.len() > MAX_ENTRY_BYTES || !Self::writable(register) {
            return false;
        }
        if register.is_ascii_uppercase() {
            let lower = register.to_ascii_lowercase();
            let entry = self.values.entry(lower).or_default();
            if entry.len() + text.len() > MAX_ENTRY_BYTES {
                return false;
            }
            entry.push_str(text);
            let mirrored = entry.clone();
            // The unnamed register mirrors the last yank.
            self.values.insert('"', mirrored);
            return true;
        }
        self.values.insert(register, text.to_string());
        if register != '"' {
            self.values.insert('"', text.to_string());
        }
        true
    }

    /// Host-only write for the read-only registers.
    pub fn set_readonly(&mut self, register: char, text: &str) -> bool {
        if !Self::is_readonly(register) || text.len() > MAX_ENTRY_BYTES {
            return false;
        }
        self.values.insert(register, text.to_string());
        true
    }

    pub fn get(&self, register: char) -> Option<&str> {
        let key = if register.is_ascii_uppercase() {
            register.to_ascii_lowercase()
        } else {
            register
        };
        self.values.get(&key).map(|s| s.as_str())
    }

    /// Registers currently holding text, sorted.
    pub fn filled(&self) -> Vec<char> {
        self.values
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, _)| *k)
            .collect()
    }

    pub fn clear(&mut self, register: char) {
        let key = if register.is_ascii_uppercase() {
            register.to_ascii_lowercase()
        } else {
            register
        };
        self.values.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn library_with(text: &str) -> MacroLibrary {
        MacroLibrary::from_text(text).unwrap()
    }

    #[test]
    fn recorder_coalesces_and_stops() {
        let mut rec = MacroRecorder::new();
        assert!(!rec.record(MacroEvent::Insert("x".into())).unwrap());
        rec.start("a").unwrap();
        assert!(rec.start("b").is_err());
        for ch in ["h", "e", "l", "l", "o"] {
            rec.record(MacroEvent::Insert(ch.into())).unwrap();
        }
        rec.record(MacroEvent::DeleteBackward(1)).unwrap();
        rec.record(MacroEvent::DeleteBackward(1)).unwrap();
        rec.record(MacroEvent::Move {
            kind: MacroMove::WordRight,
            count: 1,
        })
        .unwrap();
        rec.record(MacroEvent::Move {
            kind: MacroMove::WordRight,
            count: 2,
        })
        .unwrap();
        let macro_ = rec.stop().unwrap();
        assert_eq!(
            macro_.events,
            vec![
                MacroEvent::Insert("hello".into()),
                MacroEvent::DeleteBackward(2),
                MacroEvent::Move {
                    kind: MacroMove::WordRight,
                    count: 3
                },
            ]
        );
        assert!(!rec.is_recording());
        assert!(rec.stop().is_none());
        rec.start("b").unwrap();
        assert_eq!(rec.cancel().as_deref(), Some("b"));
        assert!(rec.start("bad name!").is_err());
    }

    #[test]
    fn library_text_round_trips() {
        let text = "crabby-macro 1\n\
                    macro greet\n\
                    insert hello\\nworld\\t\\\\\n\
                    move word-right 2\n\
                    delete-backward 1\n\
                    command toggle-comment\n\
                    keys C-x C-s\n\
                    end\n\
                    macro wrap\n\
                    invoke greet 3\n\
                    end\n";
        let library = library_with(text);
        assert_eq!(library.len(), 2);
        assert_eq!(library.names(), ["greet", "wrap"]);
        let again = MacroLibrary::from_text(&library.to_text()).unwrap();
        assert_eq!(library, again);
        let greet = library.get("greet").unwrap();
        assert_eq!(
            greet.events[0],
            MacroEvent::Insert("hello\nworld\t\\".into())
        );
        assert!(greet.summary().contains("5 events"));
    }

    #[test]
    fn library_parse_refuses_hostile_input() {
        for bad in [
            "",
            "macro a\nend\n",
            "crabby-macro 1\nmacro a\ninsert x\n",
            "crabby-macro 1\nmacro a\nbogus x\nend\n",
            "crabby-macro 1\nmacro a\nend\nmacro a\nend\n",
            "crabby-macro 1\nmacro a\ndelete-backward 0\nend\n",
            "crabby-macro 1\nmacro a\ndelete-backward 99999999999999999999\nend\n",
            "crabby-macro 1\nmacro a\ninsert bad\\q\nend\n",
            "crabby-macro 1\nmacro a\ninvoke b 0\nend\n",
            "crabby-macro 1\ninsert x\n",
            "crabby-macro 1\nmacro bad name\nend\n",
        ] {
            assert!(MacroLibrary::from_text(bad).is_err(), "{bad:?}");
        }
        let err = MacroLibrary::from_text("crabby-macro 1\nmacro a\nbogus x\nend\n").unwrap_err();
        assert!(err.contains("line 3"), "{err}");
    }

    #[test]
    fn expansion_repeats_nests_and_guards_cycles() {
        let library = library_with(
            "crabby-macro 1\n\
             macro inner\ninsert x\nend\n\
             macro outer\ninvoke inner 2\ninsert y\nend\n",
        );
        let plan = expand_macro(&library, "outer", 2).unwrap();
        assert_eq!(plan.steps.len(), 6);
        assert_eq!(plan.macros_used, ["outer", "inner"]);
        assert!(plan
            .steps
            .iter()
            .all(|s| !matches!(s, MacroEvent::Invoke { .. })));

        let cyclic = library_with(
            "crabby-macro 1\n\
             macro a\ninvoke b 1\nend\n\
             macro b\ninvoke a 1\nend\n",
        );
        let err = expand_macro(&cyclic, "a", 1).unwrap_err();
        assert!(err.contains("cycle"), "{err}");
        assert!(expand_macro(&library, "nope", 1).is_err());
        assert!(expand_macro(&library, "inner", 0).is_err());
        assert!(expand_macro(&library, "inner", MAX_REPEAT + 1).is_err());

        // Step cap: 1000 repeats of a 200-step macro refuse.
        let mut big = Macro::new("big");
        big.events = vec![MacroEvent::Insert("x".into()); 200];
        let mut lib = MacroLibrary::new();
        lib.insert(big).unwrap();
        assert!(expand_macro(&lib, "big", 1000).is_err());
        assert_eq!(expand_macro(&lib, "big", 10).unwrap().steps.len(), 2000);
    }

    #[test]
    fn apply_events_simulates_text_steps() {
        let steps = vec![
            MacroEvent::Insert("hello".into()),
            MacroEvent::Move {
                kind: MacroMove::WordLeft,
                count: 1,
            },
            MacroEvent::Insert(">> ".into()),
            MacroEvent::Move {
                kind: MacroMove::LineEnd,
                count: 1,
            },
            MacroEvent::Insert("!".into()),
            MacroEvent::Command("save".into()),
        ];
        let out = apply_events("world", 0, &steps).unwrap();
        assert_eq!(out.text, ">> helloworld!");
        assert_eq!(out.applied, 5);
        assert_eq!(out.skipped_host_steps, 1);

        // Multibyte carets snap to boundaries; deletes count chars.
        let out = apply_events("héllo", 2, &[MacroEvent::DeleteBackward(1)]).unwrap();
        assert_eq!(out.text, "éllo");
        let out = apply_events(
            "one two\nthree four",
            0,
            &[MacroEvent::Move {
                kind: MacroMove::Down,
                count: 1,
            }],
        )
        .unwrap();
        assert_eq!(out.caret, 8);
        // Hostile caret beyond the end clamps.
        let out = apply_events("ab", usize::MAX, &[MacroEvent::Insert("c".into())]).unwrap();
        assert_eq!(out.text, "abc");
    }

    #[test]
    fn kill_ring_coalesces_and_cycles() {
        let mut ring = KillRing::new();
        assert_eq!(ring.yank(), None);
        ring.kill("hello ", KillDirection::Forward);
        ring.kill("world", KillDirection::Forward);
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.yank(), Some("hello world"));
        ring.break_coalescing();
        ring.kill("older", KillDirection::Forward);
        // Backward kills prepend while coalescing.
        ring.kill(">> ", KillDirection::Backward);
        assert_eq!(ring.entries()[0], ">> older");
        assert_eq!(ring.yank(), Some(">> older"));
        assert_eq!(ring.yank_pop(), Some("hello world"));
        assert_eq!(ring.yank_pop(), Some(">> older")); // wraps
        assert!(!ring.kill("", KillDirection::Forward));
        assert!(!ring.kill(&"x".repeat(MAX_ENTRY_BYTES + 1), KillDirection::Forward));
    }

    #[test]
    fn registers_append_and_readonly() {
        let mut regs = Registers::new();
        assert!(regs.set('a', "one"));
        assert!(regs.set('A', " two"));
        assert_eq!(regs.get('a'), Some("one two"));
        assert_eq!(regs.get('"'), Some("one two"));
        assert!(!regs.set('%', "file.rs"));
        assert!(regs.set_readonly('%', "file.rs"));
        assert_eq!(regs.get('%'), Some("file.rs"));
        assert!(!regs.set('§', "x"));
        assert!(regs.filled().contains(&'a'));
        regs.clear('A');
        assert_eq!(regs.get('a'), None);
    }

    #[test]
    fn last_change_dot_repeat() {
        let mut last = LastChange::new();
        assert!(last.repeat_plan().is_none());
        last.record_one(MacroEvent::Insert("x".into()));
        assert_eq!(last.repeat_plan().unwrap().len(), 1);
        last.record(vec![]);
        assert_eq!(last.repeat_plan().unwrap().len(), 1);
    }
    #[test]
    fn proof3_empty_macro_invoke_bomb_refused() {
        // Empty macros push no steps, so the step cap never
        // charged nested invokes: 1000^5 expansions of nothing.
        let mut text = String::from("crabby-macro 1\n");
        for i in 0..5 {
            text.push_str(&format!("macro m{i}\ninvoke m{} 1000\nend\n", i + 1));
        }
        text.push_str("macro m5\nend\n");
        let library = library_with(&text);
        assert!(expand_macro(&library, "m0", 1).is_err());
        // A modest empty-invoke chain still expands fine.
        let library = library_with("crabby-macro 1\nmacro a\ninvoke b 3\nend\nmacro b\nend\n");
        assert_eq!(expand_macro(&library, "a", 1).unwrap().steps.len(), 0);
        // Programmatic invoke repeats are validated at
        // expansion, not only by the recorder / text parser.
        // proof11: library insert now refuses them up front.
        let mut library = MacroLibrary::new();
        assert!(library
            .insert(Macro {
                name: "a".into(),
                events: vec![MacroEvent::Invoke {
                    name: "b".into(),
                    repeat: usize::MAX,
                }],
            })
            .is_err());
        library
            .insert(Macro {
                name: "b".into(),
                events: vec![],
            })
            .unwrap();
        assert!(expand_macro(&library, "a", 1).is_err());
    }
    #[test]
    fn proof8_apply_events_insert_at_start_not_quadratic() {
        // Each Insert memmoved the whole tail: 20k inserts at
        // offset 0 of a ~2MiB buffer shifted ~40GB.
        let text = "a".repeat(3_900_000);
        let mut steps = Vec::new();
        for _ in 0..40_000 {
            steps.push(MacroEvent::Move {
                kind: MacroMove::DocStart,
                count: 1,
            });
            steps.push(MacroEvent::Insert("x".into()));
        }
        let out = apply_events(&text, 0, &steps).unwrap();
        assert_eq!(out.text.len(), 3_940_000);
        assert!(out.text.starts_with(&"x".repeat(40_000)));
        assert_eq!(out.caret, 1);
        // DeleteForward at offset 0 had the same tail shift.
        let steps: Vec<MacroEvent> = (0..40_000).map(|_| MacroEvent::DeleteForward(1)).collect();
        let out = apply_events(&text, 0, &steps).unwrap();
        assert_eq!(out.text.len(), 3_900_000 - 40_000);
        // Moves still see the edited text exactly.
        let steps = vec![
            MacroEvent::Insert("hello world".into()),
            MacroEvent::Move {
                kind: MacroMove::WordLeft,
                count: 1,
            },
            MacroEvent::Insert("big ".into()),
            MacroEvent::Move {
                kind: MacroMove::LineEnd,
                count: 1,
            },
            MacroEvent::Insert("!".into()),
        ];
        let out = apply_events("", 0, &steps).unwrap();
        assert_eq!(out.text, "hello big world!");
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_recorder_clamp_and_forged_events_refused() {
        // Coalescing must not silently clamp counts (replay would differ).
        let mut rec = MacroRecorder::new();
        rec.start("a").unwrap();
        rec.record(MacroEvent::DeleteBackward(MAX_REPEAT * 10))
            .unwrap();
        assert!(
            rec.record(MacroEvent::DeleteBackward(1)).is_err(),
            "coalesced count silently clamped"
        );
        // Zero / absurd single-event counts refused at record time.
        let mut rec = MacroRecorder::new();
        rec.start("a").unwrap();
        assert!(rec.record(MacroEvent::DeleteBackward(0)).is_err());
        assert!(rec
            .record(MacroEvent::Move {
                kind: MacroMove::Left,
                count: usize::MAX
            })
            .is_err());
        // Forged macro inserted into the library is validated like parsed text.
        let mut lib = MacroLibrary::new();
        let forged = Macro {
            name: "x".into(),
            events: vec![MacroEvent::Invoke {
                name: "bad name!".into(),
                repeat: 0,
            }],
        };
        assert!(
            lib.insert(forged).is_err(),
            "forged invoke accepted into library"
        );
        let forged = Macro {
            name: "x".into(),
            events: vec![MacroEvent::DeleteForward(usize::MAX)],
        };
        assert!(lib.insert(forged).is_err());
        let forged = Macro {
            name: "x".into(),
            events: vec![MacroEvent::Command("rm -rf".into())],
        };
        assert!(lib.insert(forged).is_err());
        // \x escapes above ASCII are not Latin-1 characters in disguise.
        let text = "crabby-macro 1\nmacro a\ninsert \\xff\nend\n";
        assert!(
            MacroLibrary::from_text(text).is_err(),
            "bad \\x escape silently reinterpreted"
        );
        let ok = Macro {
            name: "x".into(),
            events: vec![MacroEvent::Insert("hi".into())],
        };
        assert!(lib.insert(ok).is_ok());
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_macro_trailing_spaces_round_trip() {
        let mut library = MacroLibrary::new();
        let mut m = Macro::new("pad");
        m.events.push(MacroEvent::Insert("foo ".into()));
        m.events.push(MacroEvent::KeySequence("ctrl+k ".into()));
        library.insert(m).unwrap();
        let again = MacroLibrary::from_text(&library.to_text()).unwrap();
        assert_eq!(again, library);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_library_insert_respects_serialized_cap() {
        let mut m = Macro::new("a");
        m.events = vec![MacroEvent::KeySequence("x".repeat(256 * 1024)); 5];
        let mut lib = MacroLibrary::new();
        // A library built through validated APIs must always
        // round-trip through its own text format.
        if lib.insert(m).is_ok() {
            assert!(MacroLibrary::from_text(&lib.to_text()).is_ok());
        }
    }
    #[test]
    fn proof14_expand_macro_byte_budget() {
        let mut lib = MacroLibrary::new();
        let mut a = Macro::new("a");
        a.events = vec![MacroEvent::Insert("x".repeat(64 * 1024))];
        lib.insert(a).unwrap();
        let mut b = Macro::new("b");
        b.events = vec![MacroEvent::Invoke {
            name: "a".into(),
            repeat: 100,
        }];
        lib.insert(b).unwrap();
        let mut c = Macro::new("c");
        c.events = vec![MacroEvent::Invoke {
            name: "b".into(),
            repeat: 10,
        }];
        lib.insert(c).unwrap();
        // 1,000 steps is under the step cap but clones
        // 64 MiB of insert text into the plan.
        assert!(expand_macro(&lib, "c", 1).is_err());
    }
}
