//! Shell integration marks (OSC 133, FinalTerm/WezTerm/Windows
//! Terminal protocol; OSC 633, the VS Code variant) + working
//! directory reporting (OSC 7, OSC 9;9 ConEmu/Windows Terminal,
//! OSC 1337;CurrentDir iTerm2, OSC 633;P;Cwd VS Code).
//!
//! A shell with integration emits:
//! - `OSC 133 ; A ST` prompt start (`;k=s|r|c` for secondary /
//!   right / continuation prompts in kitty-style integrations,
//!   or a preceding `OSC 133 ; P ; k=…` /
//!   `OSC 633 ; P ; PromptType=…` property)
//! - `OSC 133 ; B ST` prompt end / command input start
//! - `OSC 133 ; E ; <commandline> ; <nonce> ST` the command line
//!   about to run (VS Code; `;` and `\` are escaped in it)
//! - `OSC 133 ; C ST` command output start (command executed)
//! - `OSC 133 ; D ; <exit-code> ST` command finished
//! - `OSC 7 ; file://host/path ST` current working directory
//!
//! This module is the pure state machine: feed it OSC payloads
//! (after `ESC ]`, terminator stripped) tagged with the absolute
//! scrollback line the cursor was on, and it tracks command
//! blocks — prompt line, command line/text, output range, exit
//! code, duration — for jump-to-prompt navigation, gutter
//! success/failure dots and "copy command output". Honest scope:
//! marks are line-granular (the grid is line based); a shell
//! without integration simply produces no marks and every query
//! degrades to empty. Payloads are treated as hostile (any
//! program in the pane can emit them): sizes are capped, cwd
//! reports must be absolute and control-character free, and a
//! cwd reported for a different host is exposed as such so the
//! caller does not adopt a remote (SSH) directory locally.

/// Longest OSC payload considered; longer ones are not shell
/// integration as far as this module is concerned. Matches
/// the session scanner's cap (`MAX_OSC_PAYLOAD`): the two
/// used to disagree (16 KiB scanned, 8 KiB dispatched), so a
/// percent-encoded OSC 7 report for a long cwd was scanned
/// and then silently dropped here.
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// Longest accepted cwd report, in bytes.
pub const MAX_CWD_BYTES: usize = 4096;
/// Longest retained command line, in chars (truncated, not
/// refused, so a huge paste still identifies its block).
pub const MAX_COMMAND_CHARS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkKind {
    PromptStart,
    CommandStart,
    /// OSC 133/633;E — the command line about to run.
    CommandLine,
    OutputStart,
    CommandEnd,
    /// OSC 133/633;P — properties for the next prompt / cwd.
    Property,
}

/// Which prompt a PromptStart belongs to. Only `Primary`
/// prompts open command blocks; secondary (continuation) and
/// right prompts are part of the surrounding command's input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptKind {
    Primary,
    Secondary,
    Right,
    Continuation,
}

impl PromptKind {
    fn parse(value: &str) -> Option<PromptKind> {
        match value.trim().to_ascii_lowercase().as_str() {
            // kitty/FinalTerm `k=` values, plus VS Code
            // `PromptType=` values.
            "i" | "p" | "primary" | "prompt" => Some(PromptKind::Primary),
            "s" | "secondary" => Some(PromptKind::Secondary),
            "r" | "right" => Some(PromptKind::Right),
            "c" | "continuation" => Some(PromptKind::Continuation),
            _ => None,
        }
    }
}

/// Lifecycle of a command block, derived from the marks seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockState {
    /// Prompt shown, command input not started (no B yet).
    Prompt,
    /// Typing the command (B or E seen, no C yet).
    Input,
    /// Command executing (C seen, no D yet).
    Running,
    /// D seen, or closed by the next prompt.
    Finished,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CommandBlock {
    /// Absolute line of the prompt (OSC 133;A).
    pub prompt_line: usize,
    /// True when scrollback trimming removed the prompt line
    /// itself; `prompt_line` is then clamped to 0 and must not
    /// be used as a jump/gutter target.
    pub prompt_trimmed: bool,
    /// Absolute line where command input started (OSC 133;B).
    pub command_line: Option<usize>,
    /// Command text from OSC 133/633;E, when the shell reports
    /// it (capped at [`MAX_COMMAND_CHARS`] chars).
    pub command: Option<String>,
    /// Absolute line where output began (OSC 133;C), if seen.
    pub output_line: Option<usize>,
    /// Absolute line where the command finished (OSC 133;D).
    pub end_line: Option<usize>,
    /// Exit code from OSC 133;D;<code>; None while running or
    /// when the shell did not report one. Unsigned 32-bit codes
    /// (Windows NTSTATUS-style, e.g. 0xC0000005) are wrapped to
    /// their signed i32 form.
    pub exit_code: Option<i32>,
    /// Wall-clock milliseconds between C (or B, when the shell
    /// emits no C) and D, when the caller supplied timestamps.
    pub duration_ms: Option<u64>,
    started_ms: Option<u64>,
}

impl CommandBlock {
    fn new(prompt_line: usize) -> CommandBlock {
        CommandBlock {
            prompt_line,
            prompt_trimmed: false,
            command_line: None,
            command: None,
            output_line: None,
            end_line: None,
            exit_code: None,
            duration_ms: None,
            started_ms: None,
        }
    }

    pub fn state(&self) -> BlockState {
        if self.end_line.is_some() {
            BlockState::Finished
        } else if self.output_line.is_some() {
            BlockState::Running
        } else if self.command_line.is_some() || self.command.is_some() {
            BlockState::Input
        } else {
            BlockState::Prompt
        }
    }

    pub fn is_running(&self) -> bool {
        self.state() == BlockState::Running
    }
    pub fn succeeded(&self) -> Option<bool> {
        self.exit_code.map(|c| c == 0)
    }
    /// Output line range (start..=end) for copy-output, when the
    /// command has finished.
    pub fn output_range(&self) -> Option<(usize, usize)> {
        match (self.output_line, self.end_line) {
            (Some(s), Some(e)) if e >= s => Some((s, e)),
            _ => None,
        }
    }
}

/// Parsed OSC 133/633 payload.
#[derive(Clone, PartialEq, Eq)]
pub struct ShellMark {
    pub kind: MarkKind,
    pub exit_code: Option<i32>,
    /// Prompt kind from `A;k=…` / `P;k=…` / `P;PromptType=…`,
    /// when stated.
    pub prompt_kind: Option<PromptKind>,
    /// Command text from `E;…`, unescaped and capped.
    pub command: Option<String>,
    /// Cwd from `P;Cwd=…`, validated like other cwd reports.
    pub cwd: Option<String>,
}

// Debug carries line numbers / presence / lengths only:
// command text and cwd never reach logs (proof16
// supplement).
impl std::fmt::Debug for CommandBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandBlock")
            .field("prompt_line", &self.prompt_line)
            .field("prompt_trimmed", &self.prompt_trimmed)
            .field("command_line", &self.command_line)
            .field(
                "command_chars",
                &self.command.as_ref().map(|c| c.chars().take(4097).count()),
            )
            .field("output_line", &self.output_line)
            .field("end_line", &self.end_line)
            .field("exit_code", &self.exit_code)
            .field("duration_ms", &self.duration_ms)
            .finish()
    }
}

impl std::fmt::Debug for ShellMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellMark")
            .field("kind", &self.kind)
            .field("exit_code", &self.exit_code)
            .field("prompt_kind", &self.prompt_kind)
            .field(
                "command_chars",
                &self.command.as_ref().map(|c| c.chars().take(4097).count()),
            )
            .field("has_cwd", &self.cwd.is_some())
            .finish()
    }
}

impl ShellMark {
    fn bare(kind: MarkKind) -> ShellMark {
        ShellMark {
            kind,
            exit_code: None,
            prompt_kind: None,
            command: None,
            cwd: None,
        }
    }
}

/// Parse an exit-code parameter. Shells report small signed
/// codes; Windows integrations may report the raw unsigned
/// 32-bit process code, which wraps to i32.
fn parse_exit_code(param: &str) -> Option<i32> {
    let value: i64 = param.trim().parse().ok()?;
    if let Ok(code) = i32::try_from(value) {
        Some(code)
    } else if (0..=u32::MAX as i64).contains(&value) {
        Some(value as u32 as i32)
    } else {
        None
    }
}

/// Unescape a VS Code `E` command line: `\\` is a literal
/// backslash and `\x3b` a literal semicolon (the separator).
/// Other backslashes are left as typed. Control characters
/// (other than tab) refuse the whole command text — it is
/// stored for display/copy, never executed, but there is no
/// legitimate reason for escapes inside it.
fn unescape_command(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.peek() {
                Some('\\') => {
                    chars.next();
                    out.push('\\');
                }
                Some('x') => {
                    let mut look = chars.clone();
                    look.next();
                    let hex: String = look.by_ref().take(2).collect();
                    if hex.eq_ignore_ascii_case("3b") {
                        chars = look;
                        out.push(';');
                    } else {
                        out.push('\\');
                    }
                }
                _ => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    if out
        .chars()
        .any(|c| (c.is_control() && c != '\t') || crate::proof3::is_spoof_format(c))
    {
        return None;
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(MAX_COMMAND_CHARS).collect())
}

fn parse_mark(payload: &str, command: u32) -> Option<ShellMark> {
    // Direct parsers enforce the same payload cap as
    // on_osc (proof15): oversized payloads refuse whole
    // instead of unescaping/cloning before truncation.
    if payload.len() > MAX_PAYLOAD_BYTES {
        return None;
    }
    // Shared OSC grammar: `0133;A` is the mark the classifiers
    // say it is, not a spelling this parser drops.
    let (value, rest) = crate::proof2::split_osc_command(payload)?;
    if value != command {
        return None;
    }
    let (letter, params) = match rest.split_once(';') {
        Some((letter, params)) => (letter, Some(params)),
        None => (rest, None),
    };
    let kind = match letter {
        "A" => MarkKind::PromptStart,
        "B" => MarkKind::CommandStart,
        "C" => MarkKind::OutputStart,
        "D" => MarkKind::CommandEnd,
        "E" => MarkKind::CommandLine,
        "P" => MarkKind::Property,
        _ => return None,
    };
    let mut mark = ShellMark::bare(kind);
    let Some(params) = params else {
        return Some(mark);
    };
    match kind {
        MarkKind::CommandEnd => {
            // D;<code>[;aid=…] — extra parameters are ignored.
            mark.exit_code = params.split(';').next().and_then(parse_exit_code);
        }
        MarkKind::CommandLine => {
            // E;<commandline>;<nonce>. The command line escapes
            // its own semicolons, so the last separator starts
            // the nonce when what follows looks like one.
            let raw = match params.rsplit_once(';') {
                Some((command, nonce))
                    if !command.is_empty()
                        && !nonce.is_empty()
                        && nonce.len() <= 64
                        && nonce
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') =>
                {
                    command
                }
                _ => params,
            };
            mark.command = unescape_command(raw);
        }
        MarkKind::PromptStart | MarkKind::Property => {
            // A;k=s / P;k=r / P;PromptType=continuation /
            // P;Cwd=/path. Cwd is taken as the raw remainder
            // (paths may contain ';' and '='); other properties
            // are single key=value parameters.
            if let Some(idx) = params.find("Cwd=") {
                if idx == 0 || params.as_bytes()[idx - 1] == b';' {
                    let cwd = &params[idx + 4..];
                    if validate_cwd(cwd) {
                        mark.cwd = Some(cwd.to_string());
                    }
                }
            }
            for param in params.split(';') {
                if let Some((key, value)) = param.split_once('=') {
                    if key == "k" || key.eq_ignore_ascii_case("PromptType") {
                        // An invalid later k= must not erase
                        // a valid earlier kind (proof24):
                        // on_osc defaults None to primary.
                        if let Some(kind) = PromptKind::parse(value) {
                            mark.prompt_kind = Some(kind);
                        }
                    }
                }
            }
        }
        // B/C parameters (aid=…, cl=…) carry nothing we track.
        MarkKind::CommandStart | MarkKind::OutputStart => {}
    }
    Some(mark)
}

/// Parse `133;A` / `133;B` / `133;C` / `133;D[;<code>]` /
/// `133;E;<command>;<nonce>` / `133;P;<properties>` payloads.
/// Extra `;key=value` parameters (WezTerm sends some) are
/// ignored beyond the ones documented on [`ShellMark`].
pub fn parse_osc133(payload: &str) -> Option<ShellMark> {
    parse_mark(payload, 133)
}

/// Parse the VS Code `633;…` variant of the same protocol.
pub fn parse_osc633(payload: &str) -> Option<ShellMark> {
    parse_mark(payload, 633)
}

/// A validated cwd report is absolute (POSIX, UNC, or Windows
/// drive form), bounded, and free of control characters — it
/// ends up in the status bar, session restore, and new-tab
/// spawn directories, so escapes/newlines must not ride along.
fn validate_cwd(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_CWD_BYTES {
        return false;
    }
    if path
        .chars()
        .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
    {
        return false;
    }
    let b = path.as_bytes();
    path.starts_with('/')
        || path.starts_with("\\\\")
        // Drive-absolute only: `C:relative` and bare `C:` are
        // drive-relative, not the absolute cwd this validates.
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'/' || b[2] == b'\\'))
}

/// Parsed OSC 7 report: the path plus the host that reported
/// it, when the URI named one.
#[derive(Clone, PartialEq, Eq)]
pub struct Osc7 {
    pub host: Option<String>,
    pub path: String,
}

// Debug carries lengths only: cwd/host are user paths
// (proof25; CommandBlock/ShellMark already do this).
impl std::fmt::Debug for Osc7 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Osc7")
            .field("host_chars", &self.host.as_ref().map(|h| h.chars().count()))
            .field("path_chars", &self.path.chars().count())
            .finish()
    }
}

/// Parse `7;file://host/path` keeping the host. Percent-decoding
/// is applied strictly (invalid UTF-8 after decoding refuses
/// the report instead of inventing replacement characters).
/// Windows drive paths (`file:///C:/Users/…`, legacy
/// `file:///C|/Users/…`) lose the leading slash before the
/// drive letter.
pub fn parse_osc7_full(payload: &str) -> Option<Osc7> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return None;
    }
    let (command, uri) = crate::proof2::split_osc_command(payload)?;
    if command != 7 {
        return None;
    }
    // URI schemes are case-insensitive; `FILE://` is the
    // same report, not a different (dropped) one.
    let rest = uri
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("file://"))
        .map(|_| &uri[7..])?;
    // rest = host/path or /path
    let idx = rest.find('/')?;
    let (host_raw, path_raw) = rest.split_at(idx);
    let host = if host_raw.is_empty() {
        None
    } else {
        let host = percent_decode(host_raw)?;
        if host.len() > 255
            || !host.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']')
            })
        {
            return None;
        }
        Some(host)
    };
    // Query/fragment are not path (proof24, aligning with
    // drop_quote::file_uri_to_path): file:///tmp/a?b
    // adopted "?b" as part of the cwd. Percent-encoded
    // %3F/%23 remain legitimate filename bytes.
    if path_raw.contains('?') || path_raw.contains('#') {
        return None;
    }
    let decoded = percent_decode(path_raw)?;
    let b = decoded.as_bytes();
    let path = if b.len() > 2 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' {
        decoded[1..].to_string()
    } else if b.len() > 2 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b'|' {
        format!("{}:{}", &decoded[1..2], &decoded[3..])
    } else {
        decoded
    };
    if !validate_cwd(&path) {
        return None;
    }
    Some(Osc7 { host, path })
}

/// Parse `7;file://host/path` into a local path. Prefer
/// [`parse_osc7_full`] when the reporting host matters (it
/// does before adopting the cwd locally).
pub fn parse_osc7(payload: &str) -> Option<String> {
    parse_osc7_full(payload).map(|o| o.path)
}

/// Parse `9;9;<path>` (ConEmu / Windows Terminal cwd report;
/// the path is usually double-quoted). Other OSC 9 payloads
/// (notifications, progress) are not cwd reports.
pub fn parse_osc9_cwd(payload: &str) -> Option<String> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return None;
    }
    // `09;09;<path>` is the same report; `9;99;<text>` is a
    // notification, not a cwd, and stays refused here.
    let (command, rest) = crate::proof2::split_osc_command(payload)?;
    if command != 9 {
        return None;
    }
    let (sub, path) = crate::proof2::split_osc_command(rest)?;
    if sub != 9 {
        return None;
    }
    let raw = path.trim();
    let path = raw
        .strip_prefix('"')
        .and_then(|p| p.strip_suffix('"'))
        .unwrap_or(raw);
    validate_cwd(path).then(|| path.to_string())
}

/// Percent-decode strictly: every `%` must introduce two hex
/// digits and the result must be valid UTF-8. A malformed
/// escape (`%zz`, trailing `%`) refuses instead of passing
/// through literally into an adopted cwd.
fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !(bytes[i + 1] as char).is_ascii_hexdigit()
                || !(bytes[i + 2] as char).is_ascii_hexdigit()
            {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Whether a cwd reported by `host` may be adopted as a local
/// directory. No host, `localhost`, and loopback always may.
/// When the local hostname is unknown we cannot prove the
/// report remote, so it may (shells commonly emit their own
/// hostname). Otherwise the names must match
/// case-insensitively, allowing short/FQDN and `.local`
/// forms of the same name — never a lookalike FQDN that
/// merely shares the first label.
pub fn host_is_local(host: Option<&str>, local_hostname: Option<&str>) -> bool {
    let Some(host) = host.map(|h| h.trim().trim_end_matches('.')) else {
        return true;
    };
    if host.is_empty() {
        // An empty host is no evidence of locality (parse
        // never produces one; a forged cwd_host can).
        return false;
    }
    if host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host == "[::1]"
        || host == "127.0.0.1"
    {
        return true;
    }
    let Some(local) = local_hostname.map(|h| h.trim().trim_end_matches('.')) else {
        return true;
    };
    if local.is_empty() {
        return true;
    }
    // Short/FQDN equivalence only in the shapes shells
    // actually emit: the same name, the short form of the
    // local FQDN, or the local short name under `.local`
    // (mDNS). A lookalike FQDN that merely shares the first
    // label (`myhost.evil.example` for local `myhost`) is a
    // different machine and must not adopt its cwd locally.
    let host_l = host.to_ascii_lowercase();
    let local_l = local.to_ascii_lowercase();
    host_l == local_l
        || host_l == local_l.split('.').next().unwrap_or(&local_l)
        || host_l
            .strip_suffix(".local")
            .is_some_and(|short| short == local_l.split('.').next().unwrap_or(&local_l))
}

/// Tracks command blocks for one pane.
#[derive(Clone)]
pub struct ShellIntegration {
    blocks: Vec<CommandBlock>,
    /// Latest cwd reported by the shell.
    pub cwd: Option<String>,
    /// Host that reported `cwd`, when it named one (OSC 7 host
    /// or iTerm2 RemoteHost). Check [`Self::cwd_is_local`]
    /// before adopting `cwd` as a local directory.
    pub cwd_host: Option<String>,
    /// Cap on retained blocks (oldest dropped, like scrollback).
    /// Zero disables block tracking (cwd still tracked).
    pub max_blocks: usize,
    /// Prompt kind announced by a `P` property, consumed by
    /// the next prompt start.
    pending_prompt_kind: Option<PromptKind>,
    /// `cwd_host` came from a `RemoteHost` report and pairs
    /// with the next `CurrentDir` only (proof round 11: a
    /// stale host attribution must not adopt a later
    /// unattributed cwd as local/remote).
    remote_host_pending: bool,
}

impl std::fmt::Debug for ShellIntegration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellIntegration")
            .field("blocks", &self.blocks.len())
            .field("cwd_chars", &self.cwd.as_ref().map(|c| c.chars().count()))
            .field(
                "cwd_host_chars",
                &self.cwd_host.as_ref().map(|h| h.chars().count()),
            )
            .field("max_blocks", &self.max_blocks)
            .finish_non_exhaustive()
    }
}

impl Default for ShellIntegration {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellIntegration {
    pub fn new() -> ShellIntegration {
        ShellIntegration {
            blocks: Vec::new(),
            cwd: None,
            cwd_host: None,
            max_blocks: 500,
            pending_prompt_kind: None,
            remote_host_pending: false,
        }
    }

    pub fn blocks(&self) -> &[CommandBlock] {
        &self.blocks
    }

    pub fn has_marks(&self) -> bool {
        !self.blocks.is_empty()
    }

    /// Whether the reported cwd may be adopted locally, given
    /// the local hostname when the caller knows it.
    pub fn cwd_is_local(&self, local_hostname: Option<&str>) -> bool {
        // A UNC-shaped cwd names its host in the path
        // (proof23): //evil/share or \\evil\share is
        // remote however the report was attributed.
        if let Some(cwd) = &self.cwd {
            let rest = cwd
                .strip_prefix("//")
                .or_else(|| cwd.strip_prefix("\\\\"))
                .or_else(|| cwd.strip_prefix("/\\"))
                .or_else(|| cwd.strip_prefix("\\/"));
            if let Some(rest) = rest {
                let host = rest.split(['/', '\\']).next().unwrap_or("");
                return !host.is_empty() && host_is_local(Some(host), local_hostname);
            }
        }
        host_is_local(self.cwd_host.as_deref(), local_hostname)
    }

    /// Push a block, enforcing the retention cap on every
    /// creation path. Returns false when tracking is disabled
    /// (`max_blocks == 0`).
    fn push_block(&mut self, block: CommandBlock) -> bool {
        if self.max_blocks == 0 {
            return false;
        }
        self.blocks.push(block);
        if self.blocks.len() > self.max_blocks {
            let excess = self.blocks.len() - self.max_blocks;
            self.blocks.drain(..excess);
        }
        true
    }

    /// The still-open block marks apply to, if any.
    fn open_block(&mut self) -> Option<&mut CommandBlock> {
        self.blocks.last_mut().filter(|b| b.end_line.is_none())
    }

    /// Feed one OSC payload observed at absolute `line`, at
    /// `now_ms` (monotonic; only used for durations). Returns true
    /// when the payload was a shell-integration sequence.
    pub fn on_osc(&mut self, payload: &str, line: usize, now_ms: u64) -> bool {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return false;
        }
        if let Some(report) = parse_osc7_full(payload) {
            self.cwd = Some(report.path);
            self.cwd_host = report.host;
            self.remote_host_pending = false;
            return true;
        }
        if let Some(cwd) = parse_osc9_cwd(payload) {
            self.cwd = Some(cwd);
            self.cwd_host = None;
            self.remote_host_pending = false;
            return true;
        }
        if let Some(rest) = crate::proof2::split_osc_command(payload)
            .filter(|(command, _)| *command == 1337)
            .map(|(_, rest)| rest)
        {
            // iTerm2: CurrentDir=<path>, RemoteHost=<user@host>.
            // (1337;File=… images are the grid's business.)
            if let Some(path) = rest.strip_prefix("CurrentDir=") {
                if validate_cwd(path) {
                    self.cwd = Some(path.to_string());
                    if self.remote_host_pending {
                        // The RemoteHost immediately before
                        // this CurrentDir attributes it.
                        self.remote_host_pending = false;
                    } else if self.cwd_host.is_some() {
                        // Stale attribution from an earlier
                        // report: this cwd is unattributed.
                        // Empty host is "unknown", which
                        // host_is_local refuses (unlike None,
                        // the never-reported local default).
                        self.cwd_host = Some(String::new());
                    }
                    return true;
                }
                return false;
            }
            if let Some(remote) = rest.strip_prefix("RemoteHost=") {
                let host = remote.rsplit('@').next().unwrap_or(remote).trim();
                if !host.is_empty()
                    && host.len() <= 255
                    && host.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']')
                    })
                {
                    self.cwd_host = Some(host.to_string());
                    self.remote_host_pending = true;
                    return true;
                }
                return false;
            }
            return false;
        }
        let Some(mark) = parse_osc133(payload).or_else(|| parse_osc633(payload)) else {
            return false;
        };
        match mark.kind {
            MarkKind::PromptStart => {
                // A pending kind pairs with the next prompt
                // only: take it unconditionally so a prompt
                // carrying its own kind does not leave a
                // stale kind to swallow the following prompt
                // (proof 14).
                let pending = self.pending_prompt_kind.take();
                let kind = mark.prompt_kind.or(pending).unwrap_or(PromptKind::Primary);
                if kind != PromptKind::Primary {
                    // Continuation/right prompt: part of the
                    // current command's input, not a new block,
                    // and it must not close a running command.
                    return true;
                }
                // A fresh prompt closes any block left dangling
                // (shell killed mid-command, missing D).
                if let Some(last) = self.blocks.last_mut() {
                    if last.end_line.is_none() {
                        if let Some(output) = last.output_line {
                            last.end_line = Some(line.saturating_sub(1).max(output));
                            last.duration_ms = last.started_ms.map(|s| now_ms.saturating_sub(s));
                        } else if last.command_line.is_some() || last.command.is_some() {
                            // proof21: B/E seen but no C
                            // (Ctrl-C at prompt): close the
                            // dangling block instead of leaving
                            // it open forever.
                            let floor = last
                                .command_line
                                .unwrap_or(last.prompt_line)
                                .max(last.prompt_line);
                            last.end_line = Some(line.saturating_sub(1).max(floor));
                            last.duration_ms = last.started_ms.map(|s| now_ms.saturating_sub(s));
                        } else if last.command_line.is_none() && last.command.is_none() {
                            // Pure prompt redraw (resize, Ctrl+L):
                            // move the pending prompt instead of
                            // stacking duplicate blocks.
                            last.prompt_line = line;
                            last.prompt_trimmed = false;
                            return true;
                        }
                    }
                }
                self.push_block(CommandBlock::new(line));
            }
            MarkKind::CommandStart => {
                // Prompt rendered; command input starts here. If
                // B arrives without A (some shells), start the
                // block here.
                match self.open_block() {
                    Some(block) => {
                        if block.command_line.is_none() {
                            block.command_line = Some(line.max(block.prompt_line));
                        }
                        if block.started_ms.is_none() {
                            block.started_ms = Some(now_ms);
                        }
                    }
                    None => {
                        let mut block = CommandBlock::new(line);
                        block.command_line = Some(line);
                        block.started_ms = Some(now_ms);
                        self.push_block(block);
                    }
                }
            }
            MarkKind::CommandLine => {
                match self.open_block() {
                    Some(block) => {
                        // E is emitted just before execution; a
                        // late E must not rewrite a running
                        // block's identity.
                        if block.output_line.is_none() && mark.command.is_some() {
                            block.command = mark.command;
                        }
                        if block.command_line.is_none() {
                            block.command_line = Some(line.max(block.prompt_line));
                        }
                    }
                    None => {
                        let mut block = CommandBlock::new(line);
                        block.command_line = Some(line);
                        block.command = mark.command;
                        self.push_block(block);
                    }
                }
            }
            MarkKind::OutputStart => {
                match self.open_block() {
                    Some(block) => {
                        if block.output_line.is_none() {
                            block.output_line = Some(line.max(block.prompt_line));
                            // Duration measures execution, so C
                            // replaces the B fallback timestamp.
                            block.started_ms = Some(now_ms);
                        }
                    }
                    None => {
                        // C/D-only integration: still track the
                        // command so exit/duration are recorded.
                        let mut block = CommandBlock::new(line);
                        block.output_line = Some(line);
                        block.started_ms = Some(now_ms);
                        self.push_block(block);
                    }
                }
            }
            MarkKind::CommandEnd => {
                if let Some(block) = self.open_block() {
                    let floor = block.output_line.unwrap_or(block.prompt_line);
                    block.end_line = Some(line.max(floor));
                    block.exit_code = mark.exit_code;
                    block.duration_ms = block.started_ms.map(|start| now_ms.saturating_sub(start));
                }
                // A stray D (the precmd before the first prompt,
                // or a duplicate) has no block to finish.
            }
            MarkKind::Property => {
                if mark.prompt_kind.is_some() {
                    self.pending_prompt_kind = mark.prompt_kind;
                }
                if let Some(cwd) = mark.cwd {
                    self.cwd = Some(cwd);
                    // OSC 633 carries no host: a previous
                    // report's attribution does not transfer
                    // (the shell may have ssh'd since).
                    if self.cwd_host.is_some() {
                        self.cwd_host = Some(String::new());
                    }
                    self.remote_host_pending = false;
                }
            }
        }
        true
    }

    /// Prompt line strictly above `line` (Ctrl+Up jump-to-prompt).
    pub fn prev_prompt(&self, line: usize) -> Option<usize> {
        self.blocks
            .iter()
            .filter(|b| !b.prompt_trimmed)
            .map(|b| b.prompt_line)
            .filter(|&p| p < line)
            .max()
    }

    /// Prompt line strictly below `line` (Ctrl+Down).
    pub fn next_prompt(&self, line: usize) -> Option<usize> {
        self.blocks
            .iter()
            .filter(|b| !b.prompt_trimmed)
            .map(|b| b.prompt_line)
            .filter(|&p| p > line)
            .min()
    }

    /// Nearest failed command's prompt strictly above `line`
    /// (jump-to-previous-failure).
    pub fn prev_failed_prompt(&self, line: usize) -> Option<usize> {
        self.blocks
            .iter()
            .filter(|b| !b.prompt_trimmed && b.succeeded() == Some(false))
            .map(|b| b.prompt_line)
            .filter(|&p| p < line)
            .max()
    }

    /// Nearest failed command's prompt strictly below `line`.
    pub fn next_failed_prompt(&self, line: usize) -> Option<usize> {
        self.blocks
            .iter()
            .filter(|b| !b.prompt_trimmed && b.succeeded() == Some(false))
            .map(|b| b.prompt_line)
            .filter(|&p| p > line)
            .min()
    }

    /// Block governing `line` (latest prompt at or above it;
    /// robust to marks arriving slightly out of line order).
    pub fn block_at(&self, line: usize) -> Option<&CommandBlock> {
        self.blocks
            .iter()
            .enumerate()
            .filter(|(_, b)| b.prompt_line <= line)
            .max_by_key(|(i, b)| (b.prompt_line, *i))
            .map(|(_, b)| b)
    }

    /// The currently executing block, if any.
    pub fn running_block(&self) -> Option<&CommandBlock> {
        self.blocks.iter().rev().find(|b| b.is_running())
    }

    /// Most recent finished block, if any.
    pub fn last_finished(&self) -> Option<&CommandBlock> {
        self.blocks
            .iter()
            .rev()
            .find(|b| b.state() == BlockState::Finished)
    }

    /// Most recent finished command's exit code, for the status bar.
    pub fn last_exit_code(&self) -> Option<i32> {
        self.blocks.iter().rev().find_map(|b| b.exit_code)
    }

    /// Shift all recorded lines after scrollback trimming removed
    /// `dropped` lines from the top. Finished blocks entirely
    /// above the cut and pending prompts above the cut are
    /// discarded; a running (or partly visible finished) block
    /// is kept with its prompt flagged trimmed so navigation
    /// does not jump to a line that no longer holds it.
    pub fn on_scrollback_trim(&mut self, dropped: usize) {
        if dropped == 0 {
            return;
        }
        self.blocks.retain_mut(|b| {
            if b.end_line.is_some_and(|e| e < dropped) {
                return false;
            }
            if b.end_line.is_none() && b.output_line.is_none() && b.prompt_line < dropped {
                return false;
            }
            if b.prompt_line < dropped {
                b.prompt_trimmed = true;
            }
            b.prompt_line = b.prompt_line.saturating_sub(dropped);
            b.command_line = b.command_line.map(|l| l.saturating_sub(dropped));
            b.output_line = b.output_line.map(|l| l.saturating_sub(dropped));
            b.end_line = b.end_line.map(|l| l.saturating_sub(dropped));
            true
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_marks_and_osc7() {
        assert_eq!(parse_osc133("133;A").unwrap().kind, MarkKind::PromptStart);
        assert_eq!(parse_osc133("133;D;0").unwrap().exit_code, Some(0));
        assert_eq!(parse_osc133("133;D;127").unwrap().exit_code, Some(127));
        assert_eq!(parse_osc133("133;D").unwrap().exit_code, None);
        assert_eq!(parse_osc133("133;D;0;aid=42").unwrap().exit_code, Some(0));
        assert!(parse_osc133("133;Z").is_none());
        assert!(parse_osc133("0;title").is_none());

        assert_eq!(
            parse_osc7("7;file://host/home/roshan/my%20dir").as_deref(),
            Some("/home/roshan/my dir")
        );
        assert_eq!(
            parse_osc7("7;file:///C:/Users/roshan").as_deref(),
            Some("C:/Users/roshan")
        );
        assert!(parse_osc7("7;https://example.com").is_none());
    }

    #[test]
    fn command_lifecycle_and_navigation() {
        let mut si = ShellIntegration::new();
        assert!(!si.on_osc("0;title", 0, 0));
        assert!(si.on_osc("7;file://h/home/roshan", 0, 0));
        assert_eq!(si.cwd.as_deref(), Some("/home/roshan"));

        si.on_osc("133;A", 0, 100);
        si.on_osc("133;B", 0, 100);
        si.on_osc("133;C", 1, 200);
        assert!(si.blocks()[0].is_running());
        si.on_osc("133;D;0", 5, 1450);
        let b = &si.blocks()[0];
        assert_eq!(b.exit_code, Some(0));
        assert_eq!(b.succeeded(), Some(true));
        assert_eq!(b.duration_ms, Some(1250));
        assert_eq!(b.output_range(), Some((1, 5)));

        si.on_osc("133;A", 6, 2000);
        si.on_osc("133;C", 7, 2100);
        si.on_osc("133;D;1", 8, 2200);
        assert_eq!(si.last_exit_code(), Some(1));
        assert_eq!(si.prev_prompt(6), Some(0));
        assert_eq!(si.next_prompt(0), Some(6));
        assert_eq!(si.next_prompt(6), None);
        assert_eq!(si.block_at(7).unwrap().prompt_line, 6);
    }

    #[test]
    fn missing_end_mark_closed_by_next_prompt_and_trim() {
        let mut si = ShellIntegration::new();
        si.on_osc("133;A", 10, 0);
        si.on_osc("133;C", 11, 0);
        // No D (Ctrl+C in some shells): next prompt closes it.
        si.on_osc("133;A", 20, 0);
        assert_eq!(si.blocks()[0].end_line, Some(19));
        assert_eq!(si.blocks()[0].exit_code, None);

        si.on_scrollback_trim(15);
        // First block ended at 19 (>= 15) so it survives, shifted,
        // with its prompt flagged as trimmed away.
        assert_eq!(si.blocks()[0].prompt_line, 0);
        assert!(si.blocks()[0].prompt_trimmed);
        assert_eq!(si.blocks()[1].prompt_line, 5);
        // Trimmed prompts are not navigation targets.
        assert_eq!(si.prev_prompt(5), None);
        si.on_scrollback_trim(100);
        assert!(si.blocks().is_empty());
    }

    #[test]
    fn block_cap_enforced() {
        let mut si = ShellIntegration::new();
        si.max_blocks = 3;
        for i in 0..10 {
            si.on_osc("133;A", i * 2, 0);
            si.on_osc("133;D;0", i * 2 + 1, 0);
        }
        assert_eq!(si.blocks().len(), 3);
        assert_eq!(si.blocks()[0].prompt_line, 14);
    }

    #[test]
    fn cap_enforced_on_every_creation_path_and_zero_disables() {
        // B/D alternation used to bypass the cap entirely.
        let mut si = ShellIntegration::new();
        si.max_blocks = 3;
        for i in 0..10 {
            si.on_osc("133;B", i * 2, 0);
            si.on_osc("133;D;0", i * 2 + 1, 0);
        }
        assert_eq!(si.blocks().len(), 3);

        let mut off = ShellIntegration::new();
        off.max_blocks = 0;
        assert!(off.on_osc("133;A", 0, 0));
        assert!(off.on_osc("133;C", 1, 0));
        assert!(off.blocks().is_empty());
        assert!(off.on_osc("7;file:///tmp", 1, 0));
        assert_eq!(off.cwd.as_deref(), Some("/tmp"));
    }

    #[test]
    fn vscode_633_command_line_and_properties() {
        let mut si = ShellIntegration::new();
        si.on_osc("633;A", 0, 0);
        si.on_osc("633;B", 0, 0);
        // Escaped semicolon and backslash, then the nonce.
        si.on_osc(r"633;E;echo a\x3b b \\ done;nonce-1", 0, 10);
        assert_eq!(si.blocks()[0].command.as_deref(), Some(r"echo a; b \ done"));
        assert_eq!(si.blocks()[0].state(), BlockState::Input);
        si.on_osc("633;C", 1, 20);
        // A late E cannot rewrite a running block.
        si.on_osc("633;E;rm -rf /;nonce-2", 1, 30);
        assert_eq!(si.blocks()[0].command.as_deref(), Some(r"echo a; b \ done"));
        si.on_osc("633;D;2", 3, 120);
        assert_eq!(si.blocks()[0].duration_ms, Some(100));

        // P;Cwd= carries a path containing ';' and '=' intact.
        assert!(si.on_osc("633;P;Cwd=/home/roshan/a;b=c", 4, 200));
        assert_eq!(si.cwd.as_deref(), Some("/home/roshan/a;b=c"));

        // Command text is capped and control characters refuse it.
        let long = format!("633;E;{};n", "x".repeat(5000));
        si.on_osc("633;A", 5, 300);
        si.on_osc(&long, 5, 300);
        assert_eq!(
            si.blocks()
                .last()
                .unwrap()
                .command
                .as_ref()
                .unwrap()
                .chars()
                .count(),
            MAX_COMMAND_CHARS
        );
        assert_eq!(
            parse_osc633("633;E;echo \u{1b}[31m;n").unwrap().command,
            None
        );
    }

    #[test]
    fn secondary_and_right_prompts_open_no_block() {
        let mut si = ShellIntegration::new();
        si.on_osc("133;A", 0, 0);
        si.on_osc("133;B", 0, 0);
        // Continuation prompt while typing a multi-line command.
        si.on_osc("133;A;k=s", 1, 0);
        si.on_osc("633;P;PromptType=continuation", 2, 0);
        si.on_osc("633;A", 2, 0);
        assert_eq!(si.blocks().len(), 1);
        si.on_osc("133;C", 3, 0);
        // A right prompt must not close the running command.
        si.on_osc("133;P;k=r", 3, 0);
        si.on_osc("133;A", 3, 0);
        assert!(si.blocks()[0].is_running());
        si.on_osc("133;D;0", 4, 0);
        // The pending kind was consumed; the next A is primary.
        si.on_osc("133;A", 5, 0);
        assert_eq!(si.blocks().len(), 2);
        assert_eq!(si.blocks()[1].prompt_line, 5);
    }

    #[test]
    fn prompt_redraw_coalesces_but_typed_prompt_does_not() {
        let mut si = ShellIntegration::new();
        si.on_osc("133;A", 0, 0);
        si.on_osc("133;A", 0, 0); // redraw at same line
        si.on_osc("133;A", 4, 0); // Ctrl+L redraw lower down
        assert_eq!(si.blocks().len(), 1);
        assert_eq!(si.blocks()[0].prompt_line, 4);
        // Once input started, a new prompt is a new (cancelled)
        // command, not a redraw.
        si.on_osc("133;B", 4, 0);
        si.on_osc("133;A", 5, 0);
        assert_eq!(si.blocks().len(), 2);
    }

    #[test]
    fn stray_and_partial_mark_sequences() {
        let mut si = ShellIntegration::new();
        // Precmd D before the first prompt: nothing to finish.
        si.on_osc("133;D;0", 0, 0);
        assert!(si.blocks().is_empty());
        // C/D-only integration still records exit and duration.
        si.on_osc("133;C", 1, 100);
        si.on_osc("133;D;3", 2, 400);
        assert_eq!(si.last_exit_code(), Some(3));
        assert_eq!(si.blocks()[0].duration_ms, Some(300));
        // Duplicate D is ignored; the next C is a new command,
        // not output appended to the finished block.
        si.on_osc("133;D;0", 2, 500);
        assert_eq!(si.last_exit_code(), Some(3));
        si.on_osc("133;C", 3, 600);
        assert_eq!(si.blocks().len(), 2);
        assert_eq!(si.blocks()[0].output_range(), Some((1, 2)));
        assert!(si.running_block().is_some());
        // No C: duration falls back to B..D, end clamps to prompt.
        let mut si2 = ShellIntegration::new();
        si2.on_osc("133;A", 10, 0);
        si2.on_osc("133;B", 10, 1000);
        si2.on_osc("133;D;0", 9, 1600);
        assert_eq!(si2.blocks()[0].duration_ms, Some(600));
        assert_eq!(si2.blocks()[0].end_line, Some(10));
        assert_eq!(si2.last_finished().unwrap().exit_code, Some(0));
    }

    #[test]
    fn exit_code_wraps_unsigned_windows_codes() {
        // 0xC0000005 as an unsigned 32-bit process code.
        assert_eq!(
            parse_osc133("133;D;3221225477").unwrap().exit_code,
            Some(-1073741819)
        );
        assert_eq!(parse_osc133("133;D;-1").unwrap().exit_code, Some(-1));
        assert_eq!(
            parse_osc133("133;D;99999999999999999").unwrap().exit_code,
            None
        );
        assert_eq!(parse_osc133("133;D;").unwrap().exit_code, None);
        assert_eq!(parse_osc133("133;D; 42 ").unwrap().exit_code, Some(42));
    }

    #[test]
    fn cwd_reports_validated_and_host_tracked() {
        let mut si = ShellIntegration::new();
        si.on_osc("7;file://remote-box/home/roshan", 0, 0);
        assert_eq!(si.cwd.as_deref(), Some("/home/roshan"));
        assert_eq!(si.cwd_host.as_deref(), Some("remote-box"));
        assert!(!si.cwd_is_local(Some("myhost")));
        assert!(si.cwd_is_local(Some("remote-box.local")));
        assert!(si.cwd_is_local(None)); // unknown local: cannot prove remote

        // Hostile cwd payloads are refused, previous cwd kept.
        for payload in [
            "7;file:///tmp/%1b%5b31mred", // decoded ESC
            "7;file:///tmp/a%0ab",        // decoded newline
            "7;file:///tmp/%ff%fe",       // invalid UTF-8 after decode
            "7;file://ho st/tmp",         // invalid host
            "9;9;relative\\path",         // not absolute
            "1337;CurrentDir=relative/path",
            "633;P;Cwd=/tmp/\u{7}bell",
        ] {
            assert!(
                !si.on_osc(payload, 0, 0) || si.cwd.as_deref() == Some("/home/roshan"),
                "{payload}"
            );
            assert_eq!(si.cwd.as_deref(), Some("/home/roshan"), "{payload}");
        }

        // Legacy drive form and the other cwd protocols.
        assert_eq!(
            parse_osc7("7;file:///C|/Users/roshan").as_deref(),
            Some("C:/Users/roshan")
        );
        assert!(si.on_osc("9;9;\"C:\\Users\\roshan\\dev\"", 0, 0));
        assert_eq!(si.cwd.as_deref(), Some("C:\\Users\\roshan\\dev"));
        assert_eq!(si.cwd_host, None);
        assert!(!si.on_osc("9;4;1;50", 0, 0)); // progress, not cwd
        assert!(!si.on_osc("9;Build finished", 0, 0)); // notification
        assert!(si.on_osc("1337;RemoteHost=roshan@ssh-box", 0, 0));
        assert!(si.on_osc("1337;CurrentDir=/srv/app", 0, 0));
        assert_eq!(si.cwd.as_deref(), Some("/srv/app"));
        assert!(!si.cwd_is_local(Some("myhost")));
        assert!(!si.on_osc("1337;File=inline=1:AAAA", 0, 0)); // grid's business

        assert!(host_is_local(Some("LOCALHOST"), Some("myhost")));
        assert!(host_is_local(Some("[::1]"), Some("myhost")));
        assert!(host_is_local(None, Some("myhost")));
        assert!(!host_is_local(Some("other"), Some("myhost")));
    }

    #[test]
    fn failed_navigation_and_payload_cap() {
        let mut si = ShellIntegration::new();
        for (i, code) in [(0usize, 0), (10, 1), (20, 0), (30, 2)] {
            si.on_osc("133;A", i, 0);
            si.on_osc("133;C", i + 1, 0);
            si.on_osc(&format!("133;D;{code}"), i + 2, 0);
        }
        assert_eq!(si.prev_failed_prompt(30), Some(10));
        assert_eq!(si.next_failed_prompt(10), Some(30));
        assert_eq!(si.next_failed_prompt(30), None);

        let huge = format!("133;E;{};n", "x".repeat(MAX_PAYLOAD_BYTES));
        assert!(!si.on_osc(&huge, 40, 0));
        // A percent-encoded OSC 7 cwd whose payload is past
        // the old 8 KiB dispatch cap but within the scanner
        // cap is adopted (decoded path within MAX_CWD_BYTES).
        let encoded = "%20".repeat(3000);
        let payload = format!("7;file://host/tmp/{encoded}");
        assert!(payload.len() > 8192 && payload.len() <= MAX_PAYLOAD_BYTES);
        assert!(si.on_osc(&payload, 41, 0));
        assert!(si.cwd.as_deref().unwrap().starts_with("/tmp/"));
    }

    #[test]
    fn trim_discards_pending_keeps_running() {
        let mut si = ShellIntegration::new();
        si.on_osc("133;A", 0, 0);
        si.on_osc("133;C", 1, 0);
        si.on_scrollback_trim(5);
        // Running block survives its prompt/output scrolling off,
        // so its D still lands on the right block.
        assert_eq!(si.blocks().len(), 1);
        assert!(si.blocks()[0].prompt_trimmed);
        si.on_osc("133;D;7", 2, 0);
        assert_eq!(si.last_exit_code(), Some(7));

        let mut si2 = ShellIntegration::new();
        si2.on_osc("133;A", 0, 0);
        si2.on_osc("133;B", 0, 0);
        si2.on_scrollback_trim(5);
        assert!(si2.blocks().is_empty());
    }
}
