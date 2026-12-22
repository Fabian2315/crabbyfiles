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
                *prev = prev.saturating_add(*n).min(MAX_REPEAT * 10);
                return Ok(true);
            }
            (MacroEvent::DeleteForward(n), Some(MacroEvent::DeleteForward(prev))) => {
                *prev = prev.saturating_add(*n).min(MAX_REPEAT * 10);
                return Ok(true);
            }
            (
                MacroEvent::Move { kind, count },
                Some(MacroEvent::Move {
                    kind: prev_kind,
                    count: prev_count,
                }),
            ) if kind == prev_kind => {
                *prev_count = prev_count.saturating_add(*count).min(MAX_REPEAT * 10);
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
        if let MacroEvent::Invoke { repeat, .. } = &event {
            if *repeat == 0 || *repeat > MAX_REPEAT {
                return Err(format!("invoke repeat must be 1..={MAX_REPEAT}"));
            }
        }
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
        if !self.macros.contains_key(&macro_.name) && self.macros.len() >= MAX_MACROS {
            return Err(format!("macro library full (max {MAX_MACROS})"));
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
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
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
    for _ in 0..repeat {
        expand_into(library, entry, &mut stack, &mut plan, &mut budget)?;
    }
    Ok(plan)
}

fn expand_into(
    library: &MacroLibrary,
    name: &str,
    stack: &mut Vec<String>,
    plan: &mut PlaybackPlan,
    budget: &mut usize,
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
                    expand_into(library, inner, stack, plan, budget)?;
                }
            }
            other => {
                if plan.steps.len() >= MAX_PLAYBACK_STEPS {
                    stack.pop();
                    return Err(format!("playback plan exceeds {MAX_PLAYBACK_STEPS} steps"));
                }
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

fn word_left(text: &str, caret: usize) -> usize {
    let mut i = caret;
    while i > 0 {
        let prev = text[..i].chars().next_back().unwrap();
        if !prev.is_whitespace() {
            break;
        }
        i -= prev.len_utf8();
    }
    while i > 0 {
        let prev = text[..i].chars().next_back().unwrap();
        if !(prev.is_alphanumeric() || prev == '_') {
            break;
        }
        i -= prev.len_utf8();
    }
    i
}

fn word_right(text: &str, caret: usize) -> usize {
    let mut i = caret;
    let mut chars = text[i..].chars();
    // Skip the current word, then whitespace: land on the
    // next word start (Vim `w` / Emacs `M-f` differ in the
    // whitespace landing; word-start is the useful plan
    // semantics and is documented as such).
    for c in chars.by_ref() {
        if c.is_alphanumeric() || c == '_' {
            i += c.len_utf8();
        } else {
            break;
        }
    }
    for c in text[i..].chars() {
        if c.is_whitespace() {
            i += c.len_utf8();
        } else {
            break;
        }
    }
    i
}

fn move_caret(text: &str, caret: usize, kind: MacroMove, count: usize) -> usize {
    let mut caret = snap_boundary(text, caret);
    for _ in 0..count.min(MAX_REPEAT * 10) {
        caret = match kind {
            MacroMove::Left => text[..caret]
                .chars()
                .next_back()
                .map_or(0, |c| caret - c.len_utf8()),
            MacroMove::Right => text[caret..]
                .chars()
                .next()
                .map_or(text.len(), |c| caret + c.len_utf8()),
            MacroMove::Up | MacroMove::Down => {
                // Keep the char column where possible.
                let line_start = text[..caret].rfind('\n').map_or(0, |p| p + 1);
                let col = text[line_start..caret].chars().count();
                let target_start = if kind == MacroMove::Up {
                    if line_start == 0 {
                        caret
                    } else {
                        text[..line_start - 1].rfind('\n').map_or(0, |p| p + 1)
                    }
                } else {
                    match text[caret..].find('\n') {
                        Some(p) => caret + p + 1,
                        None => caret,
                    }
                };
                // First line going up / last line going down:
                // the target is the caret itself; stay put.
                if target_start == caret {
                    caret
                } else {
                    let line_end = text[target_start..]
                        .find('\n')
                        .map_or(text.len(), |p| target_start + p);
                    let mut pos = target_start;
                    for _ in 0..col {
                        match text[pos..line_end].chars().next() {
                            Some(c) => pos += c.len_utf8(),
                            None => break,
                        }
                    }
                    pos
                }
            }
            MacroMove::WordLeft => word_left(text, caret),
            MacroMove::WordRight => word_right(text, caret),
            MacroMove::LineStart => text[..caret].rfind('\n').map_or(0, |p| p + 1),
            MacroMove::LineEnd => text[caret..].find('\n').map_or(text.len(), |p| caret + p),
            MacroMove::DocStart => 0,
            MacroMove::DocEnd => text.len(),
        };
    }
    snap_boundary(text, caret)
}

/// Simulate `steps` on `(text, caret)`. Insert/delete/move
/// steps apply; host steps are counted in
/// `skipped_host_steps`. Refuses (atomically — the input
/// text is untouched on error) when the result would
/// exceed [`MAX_APPLY_BYTES`].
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
    let mut buf = text.to_string();
    let mut caret = snap_boundary(&buf, caret);
    let mut applied = 0usize;
    let mut skipped = 0usize;
    for step in steps {
        match step {
            MacroEvent::Insert(insert) => {
                if buf.len() + insert.len() > MAX_APPLY_BYTES {
                    return Err("macro result exceeds apply cap".into());
                }
                buf.insert_str(caret, insert);
                caret += insert.len();
                applied += 1;
            }
            MacroEvent::DeleteBackward(n) => {
                let mut start = caret;
                for _ in 0..(*n).min(MAX_REPEAT * 10) {
                    match buf[..start].chars().next_back() {
                        Some(c) => start -= c.len_utf8(),
                        None => break,
                    }
                }
                buf.replace_range(start..caret, "");
                caret = start;
                applied += 1;
            }
            MacroEvent::DeleteForward(n) => {
                let mut end = caret;
                for _ in 0..(*n).min(MAX_REPEAT * 10) {
                    match buf[end..].chars().next() {
                        Some(c) => end += c.len_utf8(),
                        None => break,
                    }
                }
                buf.replace_range(caret..end, "");
                applied += 1;
            }
            MacroEvent::Move { kind, count } => {
                caret = move_caret(&buf, caret, *kind, *count);
                applied += 1;
            }
            MacroEvent::Command(_) | MacroEvent::KeySequence(_) | MacroEvent::Invoke { .. } => {
                skipped += 1;
            }
        }
    }
    Ok(ApplyOutcome {
        text: buf,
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
        if !events.is_empty() && events.len() <= MAX_MACRO_EVENTS {
            self.events = events;
        }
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
        // Programmatic invoke repeats are validated at expansion,
        // not only by the recorder / text parser.
        let mut library = MacroLibrary::new();
        library
            .insert(Macro {
                name: "a".into(),
                events: vec![MacroEvent::Invoke {
                    name: "b".into(),
                    repeat: usize::MAX,
                }],
            })
            .unwrap();
        library
            .insert(Macro {
                name: "b".into(),
                events: vec![],
            })
            .unwrap();
        assert!(expand_macro(&library, "a", 1).is_err());
    }
}
