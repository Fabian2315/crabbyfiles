//! tmux control-mode (`tmux -CC`) protocol model (Leap-12).
//!
//! `mux_layout.rs` models tmux *layouts* and `remote_session.rs`
//! plans ssh-into-tmux sessions, but the protocol a terminal
//! actually speaks to embed tmux — control mode — was missing.
//! In control mode tmux emits line-oriented notifications
//! (`%output %3 …`, `%window-add @1`, `%layout-change …`,
//! `%begin/%end/%error` command blocks) and accepts commands on
//! stdin. iTerm2, WezTerm and Kitty all implement a client for
//! it; getting it wrong means lost pane output, desynchronised
//! window lists, or — the dangerous one — treating pane output
//! as protocol because `%output` payloads are octal-escaped
//! precisely so they cannot forge a notification line.
//!
//! This module is the pure, hostile-input-safe model:
//!
//! - [`parse_line`]: one notification line → [`Notification`],
//!   with pane/window/session ids validated (`%N`, `@N`, `$N`),
//!   `%output` payloads octal-unescaped under a cap, and
//!   unknown `%…` lines preserved as [`Notification::Unknown`]
//!   (tmux adds notifications between releases; a client that
//!   errors on them breaks on upgrade).
//! - [`ControlState`]: the client-side tracker — command blocks
//!   matched by number (`%begin`/`%end`/`%error` with the flags
//!   field decoded), window/session sets, paused panes
//!   (`%pause`/`%continue` flow control), exit state. Protocol
//!   violations (an `%end` with no `%begin`, output for an
//!   unknown pane after it closed) are counted, not panicked on.
//! - Command *planning*: [`plan_command`] builds the exact line
//!   to write for the safe subset a terminal needs (list,
//!   capture-pane, resize, select, send-keys literal) with
//!   argument quoting, and refuses control characters / newline
//!   injection — a pane title or session name must never be able
//!   to inject a second command. Nothing here spawns tmux.
//!
//! Caps everywhere: line length, output payload, tracked
//! windows/panes, command-block output lines, argument count.

use std::collections::BTreeSet;

/// Longest control-mode line accepted.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
/// Largest unescaped `%output` payload retained.
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Most windows / panes tracked at once.
pub const MAX_TRACKED: usize = 1024;
/// Most lines retained from one command block.
pub const MAX_BLOCK_LINES: usize = 4096;
/// Longest name (session/window) retained.
pub const MAX_NAME_CHARS: usize = 256;
/// Most arguments in a planned command.
pub const MAX_ARGS: usize = 64;

/// A tmux object id: `%N` pane, `@N` window, `$N` session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Id {
    Pane(u32),
    Window(u32),
    Session(u32),
}

impl Id {
    pub fn parse(text: &str) -> Option<Self> {
        // Byte-wise: split_at(1) panicked on a multi-byte
        // first char from a hostile control line (proof4).
        let (kind, digits) = text.as_bytes().split_first()?;
        if digits.is_empty()
            || digits.len() > 10
            || !digits.iter().all(|b| b.is_ascii_digit())
            || (digits.len() > 1 && digits[0] == b'0')
        {
            return None;
        }
        let n: u32 = std::str::from_utf8(digits).ok()?.parse().ok()?;
        match kind {
            b'%' => Some(Id::Pane(n)),
            b'@' => Some(Id::Window(n)),
            b'$' => Some(Id::Session(n)),
            _ => None,
        }
    }
    pub fn render(self) -> String {
        match self {
            Id::Pane(n) => format!("%{n}"),
            Id::Window(n) => format!("@{n}"),
            Id::Session(n) => format!("${n}"),
        }
    }
}

/// One parsed control-mode line.
#[derive(Clone, PartialEq, Eq)]
pub enum Notification {
    /// `%begin <time> <number> <flags>` — flags bit 0: the
    /// command came from this client.
    Begin {
        time: i64,
        number: u64,
        from_client: bool,
    },
    End {
        time: i64,
        number: u64,
        from_client: bool,
    },
    Error {
        time: i64,
        number: u64,
        from_client: bool,
    },
    /// `%output %pane <octal-escaped bytes>`.
    Output {
        pane: Id,
        data: Vec<u8>,
        truncated: bool,
    },
    /// `%extended-output %pane <age> : <data>` (tmux ≥3.2 flow
    /// control); data unescaped like `%output`.
    ExtendedOutput {
        pane: Id,
        age_ms: u64,
        data: Vec<u8>,
        truncated: bool,
    },
    WindowAdd {
        window: Id,
    },
    WindowClose {
        window: Id,
    },
    WindowRenamed {
        window: Id,
        name: String,
    },
    UnlinkedWindowAdd {
        window: Id,
    },
    UnlinkedWindowClose {
        window: Id,
    },
    UnlinkedWindowRenamed {
        window: Id,
        name: String,
    },
    LayoutChange {
        window: Id,
        layout: String,
    },
    SessionChanged {
        session: Id,
        name: String,
    },
    SessionRenamed {
        name: String,
    },
    SessionsChanged,
    ClientSessionChanged {
        client: String,
        session: Id,
        name: String,
    },
    ClientDetached {
        client: String,
    },
    PaneModeChanged {
        pane: Id,
    },
    Pause {
        pane: Id,
    },
    Continue {
        pane: Id,
    },
    SubscriptionChanged {
        name: String,
    },
    Message {
        text: String,
    },
    Exit {
        reason: Option<String>,
    },
    /// A `%…` line this version does not know. Name only is
    /// retained for summaries; the raw line is capped.
    Unknown {
        name: String,
    },
    /// A line inside a command block (not a notification).
    BlockLine(String),
}

// Debug carries kinds/ids/lengths only: output data,
// block lines, messages and names are pane content
// (proof 17).
impl std::fmt::Debug for Notification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut dbg = f.debug_struct("Notification");
        dbg.field("kind", &self.name());
        match self {
            Notification::Output { pane, data, .. }
            | Notification::ExtendedOutput { pane, data, .. } => {
                dbg.field("pane", pane).field("data_len", &data.len());
            }
            Notification::BlockLine(text) | Notification::Message { text } => {
                dbg.field("text_len", &text.len());
            }
            Notification::WindowRenamed { window, name }
            | Notification::UnlinkedWindowRenamed { window, name } => {
                dbg.field("window", window).field("name_len", &name.len());
            }
            Notification::LayoutChange { window, layout } => {
                dbg.field("window", window)
                    .field("layout_len", &layout.len());
            }
            Notification::SessionChanged { session, name } => {
                dbg.field("session", session).field("name_len", &name.len());
            }
            Notification::Exit { reason } => {
                dbg.field("reason_len", &reason.as_ref().map(|r| r.len()));
            }
            _ => {}
        }
        dbg.finish_non_exhaustive()
    }
}

impl std::fmt::Debug for CommandBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandBlock")
            .field("number", &self.number)
            .field("from_client", &self.from_client)
            .field("ok", &self.ok)
            .field("lines", &self.lines.len())
            .field("dropped_lines", &self.dropped_lines)
            .field("truncated_lines", &self.truncated_lines)
            .finish()
    }
}

impl std::fmt::Debug for ControlState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlState")
            .field("windows", &self.windows.len())
            .field("paused_panes", &self.paused_panes.len())
            .field("has_session", &self.session.is_some())
            .field("exited", &self.exited)
            .field("in_block", &self.open_block.is_some())
            .field("completed_blocks", &self.completed_blocks)
            .field("failed_blocks", &self.failed_blocks)
            .field("violations", &self.violations)
            .finish_non_exhaustive()
    }
}

impl Notification {
    pub fn name(&self) -> &'static str {
        match self {
            Notification::Begin { .. } => "begin",
            Notification::End { .. } => "end",
            Notification::Error { .. } => "error",
            Notification::Output { .. } => "output",
            Notification::ExtendedOutput { .. } => "extended-output",
            Notification::WindowAdd { .. } => "window-add",
            Notification::WindowClose { .. } => "window-close",
            Notification::WindowRenamed { .. } => "window-renamed",
            Notification::UnlinkedWindowAdd { .. } => "unlinked-window-add",
            Notification::UnlinkedWindowClose { .. } => "unlinked-window-close",
            Notification::UnlinkedWindowRenamed { .. } => "unlinked-window-renamed",
            Notification::LayoutChange { .. } => "layout-change",
            Notification::SessionChanged { .. } => "session-changed",
            Notification::SessionRenamed { .. } => "session-renamed",
            Notification::SessionsChanged => "sessions-changed",
            Notification::ClientSessionChanged { .. } => "client-session-changed",
            Notification::ClientDetached { .. } => "client-detached",
            Notification::PaneModeChanged { .. } => "pane-mode-changed",
            Notification::Pause { .. } => "pause",
            Notification::Continue { .. } => "continue",
            Notification::SubscriptionChanged { .. } => "subscription-changed",
            Notification::Message { .. } => "message",
            Notification::Exit { .. } => "exit",
            Notification::Unknown { .. } => "unknown",
            Notification::BlockLine(_) => "block-line",
        }
    }
}

fn clean_name(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
        .take(MAX_NAME_CHARS)
        .collect()
}

/// Unescape a `%output` payload: `\ooo` octal for bytes tmux
/// cannot send raw (notably `\033` ESC and `\\`). A backslash
/// not followed by three octal digits is literal. Output is
/// capped; excess is reported via the returned flag and dropped.
pub fn unescape_output(payload: &str) -> (Vec<u8>, bool) {
    let bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(MAX_OUTPUT_BYTES));
    let mut truncated = false;
    let mut i = 0;
    while i < bytes.len() {
        let byte = if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\\') {
            // tmux doubles a literal backslash.
            i += 2;
            b'\\'
        } else if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let value = (u32::from(bytes[i + 1] - b'0') << 6)
                | (u32::from(bytes[i + 2] - b'0') << 3)
                | u32::from(bytes[i + 3] - b'0');
            if value > 0xFF {
                // Out-of-range octal is literal text, not a
                // wrapped control byte (proof22).
                i += 1;
                b'\\'
            } else {
                i += 4;
                value as u8
            }
        } else {
            let b = bytes[i];
            i += 1;
            b
        };
        if out.len() < MAX_OUTPUT_BYTES {
            out.push(byte);
        } else {
            truncated = true;
        }
    }
    (out, truncated)
}

/// Escape bytes for a `send-keys -H` / literal plan: hex pairs,
/// the injection-proof encoding tmux offers. Past
/// [`MAX_OUTPUT_BYTES`] this fails closed to empty rather
/// than silently dropping the tail of a paste/command
/// (proof 19; `plan_command` caps well below this).
pub fn escape_hex(data: &[u8]) -> String {
    if data.len() > MAX_OUTPUT_BYTES {
        return String::new();
    }
    let mut out = String::with_capacity(data.len().saturating_mul(3));
    for (i, b) in data.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Canonical unsigned decimal: digits only, no sign, no
/// leading zeros (tmux emits exactly one spelling).
fn parse_canonical_u64(raw: &str) -> Option<u64> {
    if raw.is_empty()
        || raw.len() > 19
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse().ok()
}

fn parse_block_header(parts: &[&str]) -> Option<(i64, u64, bool)> {
    if parts.len() != 4 {
        return None;
    }
    let time = i64::try_from(parse_canonical_u64(parts[1])?).ok()?;
    let number = parse_canonical_u64(parts[2])?;
    let flags = parse_canonical_u64(parts[3])?;
    if flags > 1 {
        return None;
    }
    Some((time, number, flags & 1 == 1))
}

/// Parse one line (without its trailing newline). Returns
/// `Err` only for lines that claim a known shape but are
/// malformed; unknown notifications and block lines parse fine.
pub fn parse_line(line: &str) -> Result<Notification, String> {
    if line.len() > MAX_LINE_BYTES {
        return Err(format!("control line exceeds {MAX_LINE_BYTES} bytes"));
    }
    let line = line.strip_suffix('\r').unwrap_or(line);
    if !line.starts_with('%') {
        // Cap+1 sentinel: apply() truncates to the cap and
        // counts the line in truncated_lines (proof 19).
        return Ok(Notification::BlockLine(
            line.chars().take(MAX_NAME_CHARS * 4 + 1).collect(),
        ));
    }
    let (head, rest) = match line.split_once(' ') {
        Some((head, rest)) => (head, rest),
        None => (line, ""),
    };
    let parts: Vec<&str> = rest.split(' ').filter(|p| !p.is_empty()).collect();
    // Fields are single-space separated: a doubled space in
    // the field zone shifts every payload boundary, so the
    // payload extraction below works on exact field splits
    // and refuses empty fields instead of filtering them.
    let exact_fields = |n: usize| -> Result<(Vec<&str>, &str), String> {
        let mut fields = Vec::new();
        let mut remaining = rest;
        for _ in 0..n {
            match remaining.split_once(' ') {
                Some((field, tail)) => {
                    if field.is_empty() {
                        return Err(format!("{head}: empty field"));
                    }
                    fields.push(field);
                    remaining = tail;
                }
                None => {
                    if remaining.is_empty() {
                        return Err(format!("{head}: missing field"));
                    }
                    fields.push(remaining);
                    remaining = "";
                }
            }
        }
        Ok((fields, remaining))
    };
    let need_id = |index: usize| -> Result<Id, String> {
        parts
            .get(index)
            .and_then(|p| Id::parse(p))
            .ok_or_else(|| format!("{head}: missing/invalid id"))
    };
    // The id kind is part of the grammar: `%output @3` names
    // a window where a pane belongs and must not be tracked
    // as either.
    let need_pane = |index: usize| -> Result<Id, String> {
        match need_id(index)? {
            id @ Id::Pane(_) => Ok(id),
            _ => Err(format!("{head}: expected pane id")),
        }
    };
    let need_window = |index: usize| -> Result<Id, String> {
        match need_id(index)? {
            id @ Id::Window(_) => Ok(id),
            _ => Err(format!("{head}: expected window id")),
        }
    };
    let need_session = |index: usize| -> Result<Id, String> {
        match need_id(index)? {
            id @ Id::Session(_) => Ok(id),
            _ => Err(format!("{head}: expected session id")),
        }
    };
    // Fixed-arity notifications refuse trailing fields and
    // missing name payloads (proof 18): extra junk was
    // silently ignored, a second spelling of the same
    // state change.
    let exact_parts = |n: usize| -> Result<(), String> {
        if parts.len() == n {
            Ok(())
        } else {
            Err(format!("{head}: expected {n} field(s)"))
        }
    };
    let name_rest = |fields: usize| -> Result<String, String> {
        let (_, tail) = exact_fields(fields)?;
        let name = clean_name(tail);
        if name.is_empty() {
            return Err(format!("{head}: missing name"));
        }
        Ok(name)
    };
    Ok(match head {
        "%begin" | "%end" | "%error" => {
            let all: Vec<&str> = std::iter::once(head).chain(parts.iter().copied()).collect();
            let (time, number, from_client) =
                parse_block_header(&all).ok_or_else(|| format!("{head}: bad header"))?;
            match head {
                "%begin" => Notification::Begin {
                    time,
                    number,
                    from_client,
                },
                "%end" => Notification::End {
                    time,
                    number,
                    from_client,
                },
                _ => Notification::Error {
                    time,
                    number,
                    from_client,
                },
            }
        }
        "%output" => {
            let pane = need_pane(0)?;
            let (_, payload) = exact_fields(1)?;
            let (data, truncated) = unescape_output(payload);
            Notification::Output {
                pane,
                data,
                truncated,
            }
        }
        "%extended-output" => {
            let pane = need_pane(0)?;
            let age_ms: u64 = parts
                .get(1)
                .and_then(|p| parse_canonical_u64(p))
                .ok_or("%extended-output: bad age")?;
            // Format: %extended-output %pane age : data — the
            // " : " separator is required; without it the
            // payload boundary is guesswork and data was
            // silently dropped as empty.
            let (_, tail) = exact_fields(2)?;
            let payload = tail
                .strip_prefix(": ")
                .ok_or("%extended-output: missing ' : ' separator")?;
            let (data, truncated) = unescape_output(payload);
            Notification::ExtendedOutput {
                pane,
                age_ms,
                data,
                truncated,
            }
        }
        "%window-add" => {
            exact_parts(1)?;
            Notification::WindowAdd {
                window: need_window(0)?,
            }
        }
        "%window-close" => {
            exact_parts(1)?;
            Notification::WindowClose {
                window: need_window(0)?,
            }
        }
        "%window-renamed" => Notification::WindowRenamed {
            window: need_window(0)?,
            name: name_rest(1)?,
        },
        "%unlinked-window-add" => {
            exact_parts(1)?;
            Notification::UnlinkedWindowAdd {
                window: need_window(0)?,
            }
        }
        "%unlinked-window-close" => {
            exact_parts(1)?;
            Notification::UnlinkedWindowClose {
                window: need_window(0)?,
            }
        }
        "%unlinked-window-renamed" => Notification::UnlinkedWindowRenamed {
            window: need_window(0)?,
            name: name_rest(1)?,
        },
        "%layout-change" => {
            let window = need_window(0)?;
            // Layout string is the next field; flags/panes
            // follow. Over the retained cap it was truncated
            // into a different layout, reported Ok.
            let layout = exact_fields(2)?.0[1];
            if layout.chars().take(4097).count() > 4096 {
                return Err("%layout-change: layout field too long".to_string());
            }
            // Layouts are checksums/geometry punctuation
            // only (proof22): raw ESC/bidi was retained.
            if layout.is_empty()
                || !layout
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, ',' | '{' | '}' | '[' | ']'))
            {
                return Err("%layout-change: malformed layout".to_string());
            }
            Notification::LayoutChange {
                window,
                layout: layout.to_string(),
            }
        }
        "%session-changed" => Notification::SessionChanged {
            session: need_session(0)?,
            name: name_rest(1)?,
        },
        "%session-renamed" => {
            let name = clean_name(rest);
            if name.is_empty() {
                return Err("%session-renamed: missing name".to_string());
            }
            Notification::SessionRenamed { name }
        }
        "%sessions-changed" => {
            exact_parts(0)?;
            Notification::SessionsChanged
        }
        "%client-session-changed" => Notification::ClientSessionChanged {
            client: clean_name(exact_fields(2)?.0[0]),
            session: need_session(1)?,
            name: name_rest(2)?,
        },
        "%client-detached" => {
            exact_parts(1)?;
            Notification::ClientDetached {
                client: clean_name(parts[0]),
            }
        }
        "%pane-mode-changed" => {
            exact_parts(1)?;
            Notification::PaneModeChanged {
                pane: need_pane(0)?,
            }
        }
        "%pause" => {
            exact_parts(1)?;
            Notification::Pause {
                pane: need_pane(0)?,
            }
        }
        "%continue" => {
            exact_parts(1)?;
            Notification::Continue {
                pane: need_pane(0)?,
            }
        }
        "%subscription-changed" => {
            exact_parts(1)?;
            Notification::SubscriptionChanged {
                name: clean_name(parts[0]),
            }
        }
        "%message" => {
            let text = clean_name(rest);
            if text.is_empty() {
                return Err("%message: missing text".to_string());
            }
            Notification::Message { text }
        }
        "%exit" => Notification::Exit {
            reason: (!rest.is_empty()).then(|| clean_name(rest)),
        },
        other => {
            // An unknown notification still has a name shape:
            // `%` alone and `%%evil` are malformed, not
            // unknowns with empty/stripped names.
            let name = &other[1..];
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            {
                return Err(format!(
                    "malformed notification name ({} bytes)",
                    other.len()
                ));
            }
            Notification::Unknown {
                name: name.chars().take(64).collect(),
            }
        }
    })
}

/// A completed command block.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandBlock {
    pub number: u64,
    pub from_client: bool,
    pub ok: bool,
    pub lines: Vec<String>,
    /// Lines past [`MAX_BLOCK_LINES`] that were dropped.
    pub dropped_lines: usize,
    /// Stored lines cut at the per-line char cap
    /// (proof 19: previously silent, block reported ok
    /// with a truncated line and no signal).
    pub truncated_lines: usize,
}

/// Client-side control-mode state tracker.
#[derive(Clone, Default)]
pub struct ControlState {
    pub windows: BTreeSet<Id>,
    pub paused_panes: BTreeSet<Id>,
    pub session: Option<(Id, String)>,
    pub exited: bool,
    pub exit_reason: Option<String>,
    open_block: Option<(u64, bool, Vec<String>, usize, usize)>,
    pub completed_blocks: u64,
    pub failed_blocks: u64,
    pub output_bytes: u64,
    pub output_events: u64,
    pub unknown_notifications: u64,
    /// Protocol violations observed (unmatched %end, nested
    /// %begin, output after %exit, …). Counted, never fatal.
    pub violations: u64,
}

impl ControlState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn in_block(&self) -> bool {
        self.open_block.is_some()
    }

    /// Feed one line. Returns a completed [`CommandBlock`] when
    /// an `%end`/`%error` closes one.
    pub fn feed_line(&mut self, line: &str) -> Result<Option<CommandBlock>, String> {
        if let Some((open_number, open_from_client, ..)) = self.open_block {
            // Inside a command block every line is command
            // output except the matching %end/%error: output
            // that merely looks like a notification (%exit,
            // %window-add, a nested %begin) must not dispatch.
            // Malformed notification-looking output is output
            // too, not a protocol error that desyncs the
            // caller (proof 17): only a well-formed
            // %end/%error is even parsed as a terminator.
            let notification = match parse_line(line) {
                Ok(n) => n,
                Err(_) => {
                    let text = line.strip_suffix('\r').unwrap_or(line);
                    return Ok(self.apply(Notification::BlockLine(
                        text.chars().take(MAX_NAME_CHARS * 4 + 1).collect(),
                    )));
                }
            };
            return Ok(match notification {
                // The from_client flag is part of the
                // terminator identity (proof22).
                Notification::End {
                    number,
                    from_client,
                    ..
                }
                | Notification::Error {
                    number,
                    from_client,
                    ..
                } if number == open_number && from_client == open_from_client => {
                    self.apply(notification)
                }
                Notification::End { .. } | Notification::Error { .. } => {
                    // Mismatched terminator: desync. Count it,
                    // keep the block open, never report ok.
                    self.violations = self.violations.saturating_add(1);
                    None
                }
                _ => {
                    let text = line.strip_suffix('\r').unwrap_or(line);
                    self.apply(Notification::BlockLine(
                        text.chars().take(MAX_NAME_CHARS * 4 + 1).collect(),
                    ))
                }
            });
        }
        let notification = parse_line(line)?;
        Ok(self.apply(notification))
    }

    pub fn apply(&mut self, notification: Notification) -> Option<CommandBlock> {
        if self.exited {
            // Post-exit notifications are violations, not
            // state changes (a second %exit included).
            self.violations = self.violations.saturating_add(1);
            return None;
        }
        if self.open_block.is_some()
            && !matches!(
                notification,
                Notification::End { .. } | Notification::Error { .. } | Notification::BlockLine(_)
            )
        {
            // Direct apply() of a live notification while a
            // block is open is the same desync feed_line
            // routes to block output; refuse to dispatch it.
            self.violations = self.violations.saturating_add(1);
            return None;
        }
        match notification {
            Notification::Begin {
                number,
                from_client,
                ..
            } => {
                // tmux does not nest blocks; the in-block guard
                // above already refused a nested %begin, so the
                // open block (and its lines) is never replaced.
                self.open_block = Some((number, from_client, Vec::new(), 0, 0));
                None
            }
            Notification::End {
                number,
                from_client,
                ..
            }
            | Notification::Error {
                number,
                from_client,
                ..
            } => {
                let ok = matches!(notification, Notification::End { .. });
                if let Some((open_number, open_from_client, ..)) = self.open_block {
                    if open_number != number || open_from_client != from_client {
                        // Mismatched terminator never completes
                        // (and never reports ok); block stays.
                        self.violations = self.violations.saturating_add(1);
                        return None;
                    }
                }
                match self.open_block.take() {
                    Some((_open_number, from_client, lines, dropped, truncated)) => {
                        self.completed_blocks = self.completed_blocks.saturating_add(1);
                        if !ok {
                            self.failed_blocks = self.failed_blocks.saturating_add(1);
                        }
                        Some(CommandBlock {
                            number,
                            from_client,
                            ok,
                            lines,
                            dropped_lines: dropped,
                            truncated_lines: truncated,
                        })
                    }
                    None => {
                        self.violations = self.violations.saturating_add(1);
                        None
                    }
                }
            }
            Notification::BlockLine(text) => {
                // Direct apply() revalidates like the
                // parser (proof15): a forged BlockLine is
                // capped to the same line bound feed_line
                // enforces, not stored whole.
                let was_truncated =
                    text.chars().take(MAX_NAME_CHARS * 4 + 1).count() > MAX_NAME_CHARS * 4;
                let text: String = text.chars().take(MAX_NAME_CHARS * 4).collect();
                match self.open_block.as_mut() {
                    Some((_, _, lines, dropped, truncated)) => {
                        if lines.len() < MAX_BLOCK_LINES {
                            if was_truncated {
                                *truncated = truncated.saturating_add(1);
                            }
                            lines.push(text);
                        } else {
                            *dropped = dropped.saturating_add(1);
                        }
                    }
                    None => {
                        // Output outside a block and not a
                        // notification: desync, count it.
                        self.violations = self.violations.saturating_add(1);
                    }
                }
                None
            }
            Notification::Output { pane, data, .. }
            | Notification::ExtendedOutput { pane, data, .. } => {
                // Forged output revalidates (proof15):
                // pane must be a pane id, and counted
                // bytes stay within the parser cap.
                // Wrong-kind output is a violation only: it
                // also counted as output events/bytes
                // (proof 18).
                if !matches!(pane, Id::Pane(_)) {
                    self.violations = self.violations.saturating_add(1);
                    return None;
                }
                if data.len() > MAX_OUTPUT_BYTES {
                    self.violations = self.violations.saturating_add(1);
                }
                self.output_events = self.output_events.saturating_add(1);
                self.output_bytes = self
                    .output_bytes
                    .saturating_add(data.len().min(MAX_OUTPUT_BYTES) as u64);
                None
            }
            Notification::WindowAdd { window } | Notification::UnlinkedWindowAdd { window } => {
                if !matches!(window, Id::Window(_)) {
                    self.violations = self.violations.saturating_add(1);
                } else if self.windows.len() < MAX_TRACKED || self.windows.contains(&window) {
                    self.windows.insert(window);
                } else {
                    // Past the tracking cap is a counted
                    // violation, not a silent drop.
                    self.violations = self.violations.saturating_add(1);
                }
                None
            }
            Notification::WindowClose { window } | Notification::UnlinkedWindowClose { window } => {
                if !matches!(window, Id::Window(_)) {
                    self.violations = self.violations.saturating_add(1);
                } else {
                    self.windows.remove(&window);
                }
                None
            }
            Notification::SessionChanged { session, name } => {
                // Wrong-kind ids do not mutate state, and the
                // name is re-cleaned like the parser does
                // (proof 17: both were stored as forged).
                if !matches!(session, Id::Session(_)) {
                    self.violations = self.violations.saturating_add(1);
                } else {
                    self.session = Some((session, clean_name(&name)));
                }
                None
            }
            Notification::Pause { pane } => {
                if !matches!(pane, Id::Pane(_)) {
                    self.violations = self.violations.saturating_add(1);
                } else if self.paused_panes.len() < MAX_TRACKED || self.paused_panes.contains(&pane)
                {
                    self.paused_panes.insert(pane);
                } else {
                    self.violations = self.violations.saturating_add(1);
                }
                None
            }
            Notification::Continue { pane } => {
                if !matches!(pane, Id::Pane(_)) {
                    self.violations = self.violations.saturating_add(1);
                } else {
                    self.paused_panes.remove(&pane);
                }
                None
            }
            Notification::Exit { reason } => {
                self.exited = true;
                self.exit_reason = reason.map(|r| clean_name(&r));
                None
            }
            Notification::Unknown { .. } => {
                self.unknown_notifications = self.unknown_notifications.saturating_add(1);
                None
            }
            // Wrong-kind forged notifications fell into the
            // ignore arm with no violation (proof 18).
            Notification::WindowRenamed { window, .. }
            | Notification::UnlinkedWindowRenamed { window, .. }
            | Notification::LayoutChange { window, .. } => {
                if !matches!(window, Id::Window(_)) {
                    self.violations = self.violations.saturating_add(1);
                }
                None
            }
            Notification::ClientSessionChanged { session, name, .. } => {
                if !matches!(session, Id::Session(_)) {
                    self.violations = self.violations.saturating_add(1);
                } else {
                    self.session = Some((session, clean_name(&name)));
                }
                None
            }
            Notification::SessionRenamed { name } => {
                match &mut self.session {
                    Some((_, current)) => *current = clean_name(&name),
                    None => {
                        self.violations = self.violations.saturating_add(1);
                    }
                }
                None
            }
            Notification::PaneModeChanged { pane } => {
                if !matches!(pane, Id::Pane(_)) {
                    self.violations = self.violations.saturating_add(1);
                }
                None
            }
            _ => None,
        }
    }
}

/// Commands a terminal client may plan. Deliberately a closed
/// set: arbitrary tmux commands (which include `run-shell`) are
/// not plannable through this surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlannedCommand {
    ListWindows,
    ListPanes,
    CapturePane,
    SelectWindow,
    SelectPane,
    ResizePane,
    SendKeysLiteral,
    RefreshClient,
    DetachClient,
}

impl PlannedCommand {
    pub fn parse(text: &str) -> Option<Self> {
        // Exact command names, not trimmed spellings.
        match text {
            "list-windows" => Some(PlannedCommand::ListWindows),
            "list-panes" => Some(PlannedCommand::ListPanes),
            "capture-pane" => Some(PlannedCommand::CapturePane),
            "select-window" => Some(PlannedCommand::SelectWindow),
            "select-pane" => Some(PlannedCommand::SelectPane),
            "resize-pane" => Some(PlannedCommand::ResizePane),
            "send-keys" => Some(PlannedCommand::SendKeysLiteral),
            "refresh-client" => Some(PlannedCommand::RefreshClient),
            "detach-client" => Some(PlannedCommand::DetachClient),
            _ => None,
        }
    }
    fn verb(self) -> &'static str {
        match self {
            PlannedCommand::ListWindows => "list-windows",
            PlannedCommand::ListPanes => "list-panes",
            PlannedCommand::CapturePane => "capture-pane -p -e -J",
            PlannedCommand::SelectWindow => "select-window",
            PlannedCommand::SelectPane => "select-pane",
            PlannedCommand::ResizePane => "resize-pane",
            PlannedCommand::SendKeysLiteral => "send-keys -H",
            PlannedCommand::RefreshClient => "refresh-client",
            PlannedCommand::DetachClient => "detach-client",
        }
    }
}

/// Quote one argument for a tmux command line. tmux command
/// parsing follows shell-like quoting; single quotes with the
/// `'\''` escape are the safe form. Control characters
/// (including newline, the command-injection vector) refuse.
/// Flag-shaped arguments (leading `-`) are always quoted, so
/// they cannot be mistaken for options at the quoting layer;
/// note quoting alone does not stop tmux's own option parser,
/// which is why [`plan_command`] refuses flag-shaped free
/// arguments outright rather than relying on this.
pub fn quote_arg(arg: &str) -> Result<String, String> {
    if arg.chars().count() > 4096 {
        return Err("argument too long".into());
    }
    if arg.chars().any(|c| c.is_control()) {
        return Err("argument contains control characters".into());
    }
    if !arg.is_empty()
        && !arg.starts_with('-')
        && arg.chars().all(|c| {
            // `$VAR`, `%pane`, `@win`, `a=b`, `a:b` are not
            // bare-safe: tmux expands formats/ids and parses
            // assignments in command position (proof 18).
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '+')
        })
    {
        return Ok(arg.to_string());
    }
    Ok(format!("'{}'", arg.replace('\'', "'\\''")))
}

/// Build the exact line to write to tmux's stdin for a planned
/// command. Target ids are validated as ids, sizes are bounded
/// numbers, literal keys are hex-encoded — no caller string
/// reaches the line unquoted.
pub fn plan_command(
    command: PlannedCommand,
    target: Option<Id>,
    args: &[&str],
) -> Result<String, String> {
    if args.len() > MAX_ARGS {
        return Err(format!("too many arguments (max {MAX_ARGS})"));
    }
    // Target kind is part of each command's grammar, and no
    // argument may be silently dropped or ignored: an extra
    // arg the planner does not render is a caller bug (or an
    // injection attempt) it must not paper over.
    let target_kind_ok = match command {
        PlannedCommand::CapturePane
        | PlannedCommand::SelectPane
        | PlannedCommand::ResizePane
        | PlannedCommand::SendKeysLiteral => matches!(target, Some(Id::Pane(_))),
        PlannedCommand::SelectWindow => matches!(target, Some(Id::Window(_))),
        PlannedCommand::ListWindows
        | PlannedCommand::ListPanes
        | PlannedCommand::RefreshClient
        | PlannedCommand::DetachClient => target.is_none(),
    };
    if !target_kind_ok {
        return Err("target id kind does not match command".into());
    }
    let args_ok = match command {
        PlannedCommand::ResizePane => args.len() == 2,
        PlannedCommand::SendKeysLiteral => args.len() == 1 && !args[0].is_empty(),
        PlannedCommand::RefreshClient => args.is_empty() || args.len() == 2,
        _ => args.is_empty(),
    };
    if !args_ok {
        return Err("arguments do not match command".into());
    }
    let mut line = command.verb().to_string();
    match command {
        PlannedCommand::CapturePane
        | PlannedCommand::SelectWindow
        | PlannedCommand::SelectPane
        | PlannedCommand::ResizePane
        | PlannedCommand::SendKeysLiteral => {
            let target = target.ok_or("command needs a target id")?;
            line.push_str(" -t ");
            line.push_str(&target.render());
        }
        _ => {}
    }
    match command {
        PlannedCommand::ResizePane => {
            // args: [width, height] as bounded numbers.
            if args.len() != 2 {
                return Err("resize-pane needs width and height".into());
            }
            for (flag, value) in [("-x", args[0]), ("-y", args[1])] {
                let n = parse_canonical_u64(value)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or("size is not a canonical number")?;
                if n == 0 || n > 4096 {
                    return Err("size out of range 1..=4096".into());
                }
                line.push_str(&format!(" {flag} {n}"));
            }
        }
        PlannedCommand::SendKeysLiteral => {
            // args[0] is the literal text; hex-encode its bytes
            // so no key name or separator can be smuggled.
            let text = args.first().ok_or("send-keys needs literal text")?;
            if text.len() > 8192 {
                return Err("literal text too long".into());
            }
            line.push(' ');
            line.push_str(&escape_hex(text.as_bytes()));
        }
        PlannedCommand::RefreshClient => {
            // args: [width, height] → -C width,height
            if args.len() == 2 {
                let w = parse_canonical_u64(args[0])
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or("width is not a canonical number")?;
                let h = parse_canonical_u64(args[1])
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or("height is not a canonical number")?;
                if w == 0 || h == 0 || w > 4096 || h > 4096 {
                    return Err("size out of range 1..=4096".into());
                }
                line.push_str(&format!(" -C {w},{h}"));
            } else if !args.is_empty() {
                return Err("refresh-client takes width and height or nothing".into());
            }
        }
        _ => {
            for arg in args {
                // Quoting does not stop tmux's option parser:
                // a free argument like `-t` would override the
                // target. Refuse flag-shaped args outright.
                if arg.starts_with('-') {
                    return Err(format!("flag-shaped argument refused: {arg}"));
                }
                line.push(' ');
                line.push_str(&quote_arg(arg)?);
            }
        }
    }
    Ok(line)
}

/// Counts-only summary, safe for agent/audit surfaces: no pane
/// output, no names.
pub fn summary(state: &ControlState) -> String {
    format!(
        "tmux control: {} window(s) tracked, {} paused pane(s), \
         {} output event(s) / {} byte(s), {} block(s) completed \
         ({} failed), {} unknown notification(s), {} violation(s){}",
        state.windows.len(),
        state.paused_panes.len(),
        state.output_events,
        state.output_bytes,
        state.completed_blocks,
        state.failed_blocks,
        state.unknown_notifications,
        state.violations,
        if state.exited { ", exited" } else { "" },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_octal_unescape() {
        // ESC [ 3 1 m + backslash + newline, as tmux sends them.
        let n = parse_line(r"%output %3 \033[31mred\\line\012").unwrap();
        match n {
            Notification::Output {
                pane,
                data,
                truncated,
            } => {
                assert_eq!(pane, Id::Pane(3));
                assert_eq!(data, b"\x1b[31mred\\line\n");
                assert!(!truncated);
            }
            other => panic!("{other:?}"),
        }
        // Pane output cannot forge a notification: the escape
        // for a leading % is data, not a new line.
        let (data, _) = unescape_output(r"\045output forged");
        assert_eq!(data, b"%output forged");
    }

    #[test]
    fn command_block_lifecycle() {
        let mut state = ControlState::new();
        assert!(state.feed_line("%begin 1700000000 42 1").unwrap().is_none());
        assert!(state.feed_line("@1: bash* (1 panes)").unwrap().is_none());
        let block = state
            .feed_line("%end 1700000000 42 1")
            .unwrap()
            .expect("block completes");
        assert!(block.ok && block.from_client);
        assert_eq!(block.lines.len(), 1);
        // Unmatched end is a counted violation, not a panic.
        assert!(state.feed_line("%end 1700000000 99 0").unwrap().is_none());
        assert_eq!(state.violations, 1);
        // Error block.
        state.feed_line("%begin 1700000000 43 1").unwrap();
        state.feed_line("no such window").unwrap();
        let block = state.feed_line("%error 1700000000 43 1").unwrap().unwrap();
        assert!(!block.ok);
        assert_eq!(state.failed_blocks, 1);
    }

    #[test]
    fn window_and_pause_tracking() {
        let mut state = ControlState::new();
        for line in [
            "%session-changed $0 main",
            "%window-add @1",
            "%window-add @2",
            "%window-renamed @2 editor",
            "%pause %5",
            "%window-close @1",
            "%continue %5",
            "%future-notification @9 whatever",
            "%exit",
        ] {
            state.feed_line(line).unwrap();
        }
        assert_eq!(state.windows.len(), 1);
        assert!(state.paused_panes.is_empty());
        assert_eq!(state.unknown_notifications, 1);
        assert!(state.exited);
        assert!(summary(&state).contains("exited"));
    }

    #[test]
    fn extended_output_and_layout() {
        let n = parse_line(r"%extended-output %2 15 : hello\012").unwrap();
        match n {
            Notification::ExtendedOutput {
                pane, age_ms, data, ..
            } => {
                assert_eq!(pane, Id::Pane(2));
                assert_eq!(age_ms, 15);
                assert_eq!(data, b"hello\n");
            }
            other => panic!("{other:?}"),
        }
        let n = parse_line("%layout-change @1 b25d,80x24,0,0,1 80x24,0,0,1 *").unwrap();
        match n {
            Notification::LayoutChange { window, layout } => {
                assert_eq!(window, Id::Window(1));
                assert_eq!(layout, "b25d,80x24,0,0,1");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn malformed_known_shapes_error_unknown_pass() {
        assert!(parse_line("%output notanid data").is_err());
        assert!(parse_line("%begin x y z").is_err());
        assert!(matches!(
            parse_line("%brand-new-thing a b").unwrap(),
            Notification::Unknown { .. }
        ));
    }

    #[test]
    fn planned_commands_are_injection_proof() {
        assert_eq!(
            plan_command(PlannedCommand::CapturePane, Some(Id::Pane(3)), &[]).unwrap(),
            "capture-pane -p -e -J -t %3"
        );
        assert_eq!(
            plan_command(
                PlannedCommand::ResizePane,
                Some(Id::Pane(1)),
                &["120", "40"]
            )
            .unwrap(),
            "resize-pane -t %1 -x 120 -y 40"
        );
        assert!(plan_command(PlannedCommand::ResizePane, Some(Id::Pane(1)), &["0", "40"]).is_err());
        // Literal keys are hex: a newline in the text is data.
        let line = plan_command(
            PlannedCommand::SendKeysLiteral,
            Some(Id::Pane(1)),
            &["rm -rf /\n"],
        )
        .unwrap();
        assert!(!line.contains('\n'));
        assert!(line.starts_with("send-keys -H -t %1 72 6d"));
        // Quoting refuses control characters outright.
        assert!(quote_arg("a\nkill-server").is_err());
        assert_eq!(quote_arg("it's").unwrap(), "'it'\\''s'");
        assert_eq!(quote_arg("plain-name_1").unwrap(), "plain-name_1");
        // Flag-shaped args are quoted, and refused as free
        // arguments to a planned command (target override).
        assert_eq!(quote_arg("-t").unwrap(), "'-t'");
        assert_eq!(quote_arg("--help").unwrap(), "'--help'");
        assert!(plan_command(PlannedCommand::ListWindows, None, &["-t", "%9"]).is_err());
        assert!(plan_command(PlannedCommand::ListPanes, None, &["-a"]).is_err());
        // run-shell is not plannable.
        assert!(PlannedCommand::parse("run-shell").is_none());
    }

    #[test]
    fn hostile_lines_bounded() {
        let huge = format!("%output %1 {}", "A".repeat(MAX_OUTPUT_BYTES + 100));
        match parse_line(&huge).unwrap() {
            Notification::Output {
                data, truncated, ..
            } => {
                assert_eq!(data.len(), MAX_OUTPUT_BYTES);
                assert!(truncated);
            }
            other => panic!("{other:?}"),
        }
        assert!(parse_line(&"x".repeat(MAX_LINE_BYTES + 1)).is_err());
        assert_eq!(Id::parse("%9999999999"), None);
        assert_eq!(Id::parse("x1"), None);
    }
}
