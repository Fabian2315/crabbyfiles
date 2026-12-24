//! Startup apps: the Task Manager "Startup" tab backend.
//!
//! On Linux this reads the freedesktop autostart directories
//! (`$XDG_CONFIG_HOME/autostart`, default `~/.config/autostart`,
//! shadowing each `$XDG_CONFIG_DIRS/autostart`, default
//! `/etc/xdg/autostart`) exactly the way desktop environments
//! resolve them: a user file with the same name as a system file
//! wins, and `Hidden=true` in the winning file means the app does
//! not start. Enable/disable therefore never edits a system file:
//! it writes (or rewrites) the user override, preserving every
//! other line of the file it touches, atomically (temp + rename).
//!
//! On macOS this reads the LaunchAgents directories
//! (`~/Library/LaunchAgents`, `/Library/LaunchAgents`,
//! `/System/Library/LaunchAgents`): XML and binary
//! (`bplist00`) plists parsed by the pure parsers below and
//! in [`crate::startup_binary`], `Disabled=true` is the off
//! switch, and
//! the trigger keys (`RunAtLoad`, `KeepAlive`, intervals,
//! calendar, watch paths) are reported as written — an agent
//! with no trigger is labelled on-demand, not "runs at login".
//! Only the user's own agents can be toggled (the `Disabled`
//! key is rewritten in place, atomically); system agents are
//! read-only here because editing them needs administrator
//! rights and copying one into the user folder would duplicate
//! its label. LaunchDaemons (`/Library/LaunchDaemons`,
//! `/System/Library/LaunchDaemons` — boot-time, root unless
//! the plist names a `UserName`) are listed beside the agents
//! with their kind labelled, read-only: changing one needs
//! administrator rights and a launchd reload, neither of
//! which this tab claims. Login Items (managed by macOS, no
//! plist) are not shown. Malformed
//! plists (either format) are counted as skipped in the scan
//! note, never guessed at; toggling a binary plist rewrites
//! it in binary form, preserving every modelled value.
//!
//! On Windows this reads the per-user and common (all-users)
//! Startup folders plus the registry Run/RunOnce keys
//! (HKCU, HKLM, and the 32-bit HKLM WOW6432Node view), with
//! the `StartupApproved` state Windows Task Manager writes
//! (`Run` / `Run32` / `StartupFolder` under
//! `HKCU\...\Explorer\StartupApproved`) applied to both:
//! an app Windows has suppressed there shows Disabled here,
//! with the disable date when the value carries one, and an
//! unrecognised approval marker is labelled unknown, never
//! upgraded to enabled or disabled. Folder files directly in
//! a folder run at login, and files under a `Disabled`
//! subfolder are listed as disabled. That subfolder is this
//! tab's own convention, not a Windows mechanism — Windows
//! does not launch files from Startup subfolders, so moving
//! a user file there stops it starting while keeping it
//! recoverable, but other tools will not see a "disabled"
//! state for it. Only user-folder entries can be toggled (by
//! that move, never overwriting; re-enabling one Windows
//! suppressed also rewrites its `StartupApproved` value);
//! common-folder entries are read-only because changing them
//! affects every user and needs administrator rights. Of the
//! registry entries only HKCU Run toggles, by writing
//! `StartupApproved\Run` exactly as Task Manager does (the
//! Run value itself is never touched); HKLM and RunOnce
//! entries are read-only with the reason stated on the row.
//!
//! Honest limits: legacy registry `RunServices` /
//! `RunServicesOnce` keys are not shown. `.lnk` shortcut
//! targets are resolved for
//! display by the MS-SHLLINK parser in
//! [`crate::startup_binary`] (LinkInfo local/network target,
//! environment-block target verbatim, relative path); a
//! shortcut whose target cannot be read stays listed with
//! that said, never with a guessed target, and the target
//! rides in the command-line field so the agent surface
//! withholds it without the cmdline grant. This backend has
//! never run on real Windows; it is
//! pure path/file logic tested on Linux with temp directories.
//! No startup-impact
//! figure is shown: impact would need measured boot timings we
//! do not collect, and an invented Low/Medium/High would be a
//! guess dressed as data. `OnlyShowIn`/`NotShowIn` are reported
//! as written; whether the current desktop matches is the
//! desktop's call, so an entry restricted to another desktop is
//! labelled, not silently dropped or called enabled-for-here.
//!
//! Parsing/dedupe policy (#853): a startup command is only ever
//! *parsed for display* — never executed, never shell-expanded,
//! and environment variables / field codes are kept verbatim
//! (flagged, not expanded). Malformed-but-identifiable entries
//! (unterminated quote, invalid boolean, missing executable,
//! empty command) stay listed with the problem named, so the
//! user can still disable/remove them; entries with nothing
//! identifiable (no `[Desktop Entry]` group, non-Application
//! type, no name and no command, blank Run value name) are
//! refused. `TryExec` is surfaced but its existence is not
//! checked: whether the desktop finds it depends on that
//! session's `PATH`, so claiming "missing" from here would be
//! a guess. Dedupe is deterministic regardless of input order:
//! XDG shadowing is user > earlier system dir > later system
//! dir with a total-order tie-break, and Windows Run records
//! dedupe per (scope, case-insensitive value name) — the same
//! name in the per-user and machine keys both run on Windows,
//! so both stay listed. Registry values are decoded by the
//! pure bounded decoders below (`REG_SZ`/`REG_EXPAND_SZ`
//! UTF-16LE; any other type is counted and skipped, never
//! guessed) from raw values the Windows FFI reader enumerates
//! with caps; a missing key is empty, and read errors ride in
//! the scan note instead of silently shrinking the list.

use std::path::{Path, PathBuf};

/// Where the winning `.desktop` file lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupSource {
    /// `$XDG_CONFIG_HOME/autostart` — the user's own file (or an
    /// override this tab wrote to shadow a system entry).
    User,
    /// A system autostart directory (`/etc/xdg/autostart` …).
    System,
    /// The Windows common (all-users) Startup folder.
    Common,
    /// A machine-wide Windows registry key (HKLM Run/RunOnce,
    /// including the 32-bit WOW6432Node view).
    Machine,
}

impl StartupSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::System => "System",
            Self::Common => "Common",
            Self::Machine => "Machine",
        }
    }
}

/// Whether the entry will run at login, per the winning file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupStatus {
    Enabled,
    /// `Hidden=true` (the autostart spec's off switch), the
    /// GNOME extension `X-GNOME-Autostart-enabled=false`, a
    /// LaunchAgent `Disabled=true`, a Windows Startup file
    /// parked in the `Disabled` subfolder, or a Windows entry
    /// suppressed in `StartupApproved`.
    Disabled,
}

impl StartupStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
        }
    }
    pub fn is_enabled(self) -> bool {
        self == Self::Enabled
    }
}

/// Which login-persistence mechanism an entry came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StartupKind {
    /// Linux freedesktop `.desktop` autostart file.
    #[default]
    XdgDesktop,
    /// macOS launchd LaunchAgent `.plist`.
    LaunchAgent,
    /// macOS launchd LaunchDaemon `.plist` (boot-time, root
    /// unless `UserName` says otherwise; always read-only).
    LaunchDaemon,
    /// Windows Startup-folder file (shortcut, executable, …).
    WindowsStartupFolder,
    /// Windows registry Run/RunOnce value (HKCU/HKLM, incl.
    /// the 32-bit WOW6432Node view).
    WindowsRegistryRun,
}

impl StartupKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::XdgDesktop => "XDG autostart",
            Self::LaunchAgent => "LaunchAgent",
            Self::LaunchDaemon => "LaunchDaemon",
            Self::WindowsStartupFolder => "Windows Startup folder",
            Self::WindowsRegistryRun => "Windows registry Run",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupEntry {
    /// File name (`foo.desktop`); the shadowing key.
    pub id: String,
    pub name: String,
    pub comment: String,
    /// `Exec=` as written (field codes like `%U` kept verbatim).
    pub exec: String,
    pub icon: String,
    /// The winning file's path.
    pub path: PathBuf,
    pub source: StartupSource,
    pub kind: StartupKind,
    pub status: StartupStatus,
    /// True when a user file shadows a system file of the same
    /// name (the usual result of disabling a system entry here).
    /// For LaunchAgents: a user agent whose label also exists in
    /// a system directory (both are listed; launchd duplicate-
    /// label resolution is not claimed).
    pub overrides_system: bool,
    /// `OnlyShowIn=` desktops, empty when unrestricted.
    pub only_show_in: Vec<String>,
    /// `NotShowIn=` desktops, empty when unrestricted.
    pub not_show_in: Vec<String>,
}

impl StartupEntry {
    /// One-line restriction note, when the entry only applies to
    /// (or never to) named desktops.
    /// Whether Enable/Disable can act on this entry: XDG entries
    /// always (via the user override); LaunchAgents and Windows
    /// Startup files only when they are the user's own; Windows
    /// registry entries only for HKCU Run (the scope encoded in
    /// the id, re-validated by the toggle itself); LaunchDaemons
    /// never (boot-time, administrator-owned).
    pub fn can_toggle(&self) -> bool {
        match self.kind {
            StartupKind::XdgDesktop => true,
            StartupKind::LaunchAgent | StartupKind::WindowsStartupFolder => {
                self.source == StartupSource::User
            }
            StartupKind::WindowsRegistryRun => {
                self.source == StartupSource::User && self.id.starts_with("registry:hkcu-run:")
            }
            StartupKind::LaunchDaemon => false,
        }
    }

    pub fn restriction_label(&self) -> Option<String> {
        if !self.only_show_in.is_empty() {
            Some(format!("only on {}", self.only_show_in.join(", ")))
        } else if !self.not_show_in.is_empty() {
            Some(format!("not on {}", self.not_show_in.join(", ")))
        } else {
            None
        }
    }
}

/// One scan of the autostart directories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupScan {
    pub entries: Vec<StartupEntry>,
    pub kind: StartupKind,
    /// Directory enable/disable writes overrides into.
    pub user_dir: PathBuf,
    pub system_dirs: Vec<PathBuf>,
    /// macOS LaunchDaemon directories included in this scan
    /// (empty on other platforms / agent-only scans).
    pub daemon_dirs: Vec<PathBuf>,
    /// False when the platform has no backend (or its folders
    /// cannot be located): entries empty, `note` says why.
    /// When supported, `note`
    /// may still carry a caveat (e.g. skipped binary plists).
    pub supported: bool,
    pub note: Option<String>,
}

impl StartupScan {
    pub fn enabled_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status.is_enabled())
            .count()
    }

    pub fn summary_label(&self) -> String {
        if !self.supported {
            return self
                .note
                .clone()
                .unwrap_or_else(|| "Startup apps are not available on this platform".into());
        }
        let base = format!(
            "{} startup apps · {} enabled",
            self.entries.len(),
            self.enabled_count()
        );
        match &self.note {
            Some(note) => format!("{base} · {note}"),
            None => base,
        }
    }

    /// Why the list is empty, for the UI — never a bare blank.
    pub fn empty_message(&self) -> String {
        if !self.supported {
            return self.summary_label();
        }
        let mut dirs = vec![self.user_dir.display().to_string()];
        dirs.extend(self.system_dirs.iter().map(|d| d.display().to_string()));
        match self.kind {
            StartupKind::XdgDesktop => format!(
                "No autostart entries found in {}. Apps that start at login put a .desktop file there.",
                dirs.join(" or ")
            ),
            StartupKind::LaunchAgent => {
                if self.daemon_dirs.is_empty() {
                    format!(
                        "No LaunchAgents found in {}. Apps that start at login put a .plist there. Login Items are not shown.",
                        dirs.join(" or ")
                    )
                } else {
                    let mut all = dirs;
                    all.extend(self.daemon_dirs.iter().map(|d| d.display().to_string()));
                    format!(
                        "No LaunchAgents or LaunchDaemons found in {}. Apps that start at login or boot put a .plist there. Login Items are not shown.",
                        all.join(" or ")
                    )
                }
            }
            StartupKind::LaunchDaemon => format!(
                "No LaunchDaemons found in {}. Services that start at boot put a .plist there. Login Items are not shown.",
                dirs.join(" or ")
            ),
            StartupKind::WindowsStartupFolder | StartupKind::WindowsRegistryRun => format!(
                "No Startup folder or registry Run/RunOnce entries found in {} or the Run keys. Apps that start at login put a shortcut there or a value in a Run key.",
                dirs.join(" or ")
            ),
        }
    }
}

/// Control / invisible-format / bidi code points that must
/// never ride in a displayed startup field: a planted entry
/// named with an ESC sequence or a right-to-left override
/// could spoof the row (or an agent reading it) into looking
/// like a different program. Replaced with U+FFFD, visibly.
fn is_hostile_display_char(c: char) -> bool {
    let u = c as u32;
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(u,
            0x00AD | 0x061C | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E
            | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF0..=0xFFFF
            | 0xFDD0..=0xFDEF)
        || (u & 0xFFFE) == 0xFFFE
}

/// Display field that must stay one line (names, labels):
/// escaped newlines/tabs become spaces so a planted entry
/// cannot fake a second row.
fn sanitize_single_line(value: &str) -> String {
    sanitize_display(value)
        .chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .collect()
}

fn sanitize_display(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if is_hostile_display_char(c) {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

/// A way a startup command is malformed or ambiguous. The
/// entry is still shown with the issue named (never executed,
/// never panicking); see the module policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupCommandIssue {
    /// No program at all (blank, or `""`).
    Empty,
    /// A double quote was never closed.
    UnterminatedQuote,
    /// The command ends in a lone escape backslash.
    TrailingBackslash,
    /// Control/bidi characters were present (shown as U+FFFD).
    ControlCharacter,
    /// Windows only: an unquoted program path containing
    /// spaces, so where the program ends is a heuristic guess
    /// (the classic unquoted-service-path ambiguity).
    AmbiguousUnquotedPath,
    /// Input/argument caps cut the command (shown truncated).
    Truncated,
}

impl StartupCommandIssue {
    pub fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty command",
            Self::UnterminatedQuote => "unterminated quote",
            Self::TrailingBackslash => "trailing backslash",
            Self::ControlCharacter => "control characters",
            Self::AmbiguousUnquotedPath => "unquoted path with spaces (ambiguous)",
            Self::Truncated => "command truncated",
        }
    }
}

/// One startup command parsed for display: program + arguments
/// with quoting/escaping resolved, credential-shaped argument
/// values redacted, everything bounded. Parsing never
/// executes, expands environment variables, or resolves a
/// `.lnk` target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedStartupCommand {
    pub program: String,
    pub args: Vec<String>,
    /// The program token was (partly) double-quoted.
    pub quoted_program: bool,
    /// Program ends in `.lnk`: a shortcut whose target is
    /// deliberately not resolved or guessed.
    pub program_is_shortcut: bool,
    /// `%VAR%` / `$VAR` present, kept verbatim (not expanded).
    pub has_env_vars: bool,
    /// XDG field codes (`%U`, `%f`, …) present, kept verbatim;
    /// `%%` collapses to a literal `%` per the desktop spec.
    pub has_field_codes: bool,
    pub issues: Vec<StartupCommandIssue>,
}

impl ParsedStartupCommand {
    pub fn is_well_formed(&self) -> bool {
        self.issues.is_empty() && !self.program.is_empty()
    }

    /// One-line issue summary for a row comment, when malformed.
    pub fn issue_label(&self) -> Option<String> {
        if self.issues.is_empty() {
            None
        } else {
            Some(
                self.issues
                    .iter()
                    .map(|i| i.label())
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        }
    }
}

const MAX_COMMAND_CHARS: usize = 16_384;

fn finish_command(
    tokens: Vec<String>,
    quoted_program: bool,
    mut issues: Vec<StartupCommandIssue>,
    xdg: bool,
) -> ParsedStartupCommand {
    let mut tokens = tokens.into_iter();
    let raw_program = tokens.next().unwrap_or_default();
    if raw_program.is_empty() && !issues.contains(&StartupCommandIssue::Empty) {
        issues.push(StartupCommandIssue::Empty);
    }
    let mut args: Vec<String> = Vec::new();
    let mut prev = raw_program.clone();
    for arg in tokens {
        if args.len() >= crate::bounded::MAX_ARGS {
            if !issues.contains(&StartupCommandIssue::Truncated) {
                issues.push(StartupCommandIssue::Truncated);
            }
            break;
        }
        // Redact credential-shaped values, including the
        // `--token value` two-token shape. A quoted secret
        // containing spaces is one token here, so mask the
        // whole token: the space-joined redactor alone would
        // mask only its first word and leak the rest.
        let prev_is_secret_flag = (prev.starts_with('-') || prev.ends_with(':'))
            && !prev.contains('=')
            && crate::bounded::redact_cmdline(&format!("{prev} probe")) != format!("{prev} probe");
        let masked = if prev_is_secret_flag {
            "\u{2022}\u{2022}\u{2022}".to_string()
        } else if arg.contains('=') && crate::bounded::redact_cmdline(&arg).contains('\u{2022}') {
            let key = arg.split('=').next().unwrap_or_default();
            format!("{key}=\u{2022}\u{2022}\u{2022}")
        } else {
            let pair = crate::bounded::redact_cmdline(&format!("{prev} {arg}"));
            pair.strip_prefix(&prev)
                .and_then(|rest| rest.strip_prefix(' '))
                .map(str::to_string)
                .unwrap_or_else(|| crate::bounded::redact_cmdline(&arg))
        };
        prev = arg;
        args.push(crate::bounded::truncate_chars(
            &masked,
            crate::bounded::MAX_ARG_CHARS,
        ));
    }
    // Redact a credential-shaped program token (`--token=x`
    // in program position) without letting the cmdline
    // redactor's whitespace handling eat a quoted/escaped
    // space that is part of the program path.
    let program = crate::bounded::truncate_chars(
        &if raw_program.contains('=')
            && crate::bounded::redact_cmdline(&raw_program).contains('\u{2022}')
        {
            let key = raw_program.split('=').next().unwrap_or_default();
            format!("{key}=\u{2022}\u{2022}\u{2022}")
        } else {
            raw_program.clone()
        },
        crate::bounded::MAX_ARG_CHARS,
    );
    let all: Vec<&str> = std::iter::once(raw_program.as_str())
        .chain(args.iter().map(String::as_str))
        .collect();
    let has_env_vars = all.iter().any(|t| {
        // %VAR% (Windows) or $VAR / ${VAR} (XDG/shell-shaped).
        let bytes: Vec<char> = t.chars().collect();
        bytes.windows(3).any(|w| {
            (w[0] == '%'
                && (w[1].is_ascii_alphanumeric() || w[1] == '_')
                && t.matches('%').count() >= 2)
                || (w[0] == '$' && (w[1].is_ascii_alphabetic() || w[1] == '_' || w[1] == '{'))
        })
    });
    let has_field_codes = xdg
        && all.iter().any(|t| {
            t.chars()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|w| w[0] == '%' && "fFuUdDnNickvm".contains(w[1]))
        });
    ParsedStartupCommand {
        program_is_shortcut: program.to_ascii_lowercase().ends_with(".lnk"),
        program,
        args,
        quoted_program,
        has_env_vars,
        has_field_codes,
        issues,
    }
}

fn bounded_command_input(command: &str, issues: &mut Vec<StartupCommandIssue>) -> Vec<char> {
    let mut chars: Vec<char> = command.chars().take(MAX_COMMAND_CHARS + 1).collect();
    if chars.len() > MAX_COMMAND_CHARS {
        chars.truncate(MAX_COMMAND_CHARS);
        issues.push(StartupCommandIssue::Truncated);
    }
    if chars.iter().any(|c| is_hostile_display_char(*c)) {
        issues.push(StartupCommandIssue::ControlCharacter);
        for c in &mut chars {
            if is_hostile_display_char(*c) {
                *c = '\u{FFFD}';
            }
        }
    }
    chars
}

/// Parse an XDG `Exec=` value as written in the file.
/// Double-quoted sections may be part of a token; inside
/// quotes a backslash escapes `"`, `` ` ``, `$` and `\` (any
/// other backslash is kept); outside quotes a backslash
/// escapes the next character (so an escaped space stays in
/// the token). Shell metacharacters (`;`, `|`, `&`, `$(…)`)
/// are literal argument text — desktop entries are not shell
/// commands and nothing here runs them.
pub fn parse_xdg_exec_command(exec: &str) -> ParsedStartupCommand {
    let mut issues = Vec::new();
    let chars = bounded_command_input(exec, &mut issues);
    let mut tokens: Vec<String> = Vec::new();
    let mut token = String::new();
    let mut started = false;
    let mut in_quotes = false;
    let mut quoted_program = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if in_quotes {
            match c {
                '"' => in_quotes = false,
                '\\' => match chars.get(i) {
                    Some(next @ ('"' | '`' | '$' | '\\')) => {
                        token.push(*next);
                        i += 1;
                    }
                    Some(next) => {
                        token.push('\\');
                        token.push(*next);
                        i += 1;
                    }
                    None => issues.push(StartupCommandIssue::TrailingBackslash),
                },
                _ => token.push(c),
            }
            continue;
        }
        match c {
            ' ' | '\t' => {
                if started {
                    tokens.push(std::mem::take(&mut token));
                    started = false;
                }
            }
            '"' => {
                in_quotes = true;
                started = true;
                if tokens.is_empty() {
                    quoted_program = true;
                }
            }
            '\\' => {
                started = true;
                match chars.get(i) {
                    Some(next) => {
                        token.push(*next);
                        i += 1;
                    }
                    None => issues.push(StartupCommandIssue::TrailingBackslash),
                }
            }
            _ => {
                started = true;
                token.push(c);
            }
        }
    }
    if in_quotes {
        issues.push(StartupCommandIssue::UnterminatedQuote);
    }
    if started {
        tokens.push(token);
    }
    // `%%` is a literal percent; other field codes stay
    // verbatim (flagged in finish_command before collapsing
    // would hide them, so detect on the raw tokens there by
    // passing xdg=true and collapsing after).
    let raw_tokens = tokens.clone();
    for token in &mut tokens {
        *token = token.replace("%%", "%");
    }
    let mut parsed = finish_command(tokens, quoted_program, issues, false);
    // Field codes on the raw tokens, with `%%` skipped as the
    // literal percent it is (`%%U` is text, not a field code).
    parsed.has_field_codes = raw_tokens.iter().any(|t| {
        let chars: Vec<char> = t.chars().collect();
        let mut i = 0;
        while i + 1 < chars.len() {
            if chars[i] == '%' && chars[i + 1] == '%' {
                i += 2;
                continue;
            }
            if chars[i] == '%' && "fFuUdDnNickvm".contains(chars[i + 1]) {
                return true;
            }
            i += 1;
        }
        false
    });
    parsed
}

/// Tokenize Windows arguments (CommandLineToArgvW rules):
/// quotes toggle mid-token, a run of backslashes before a
/// quote halves (odd run leaves a literal quote), other
/// backslashes are literal path separators, single quotes
/// are ordinary characters.
fn windows_args(chars: &[char], issues: &mut Vec<StartupCommandIssue>) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut token = String::new();
    let mut started = false;
    let mut in_quotes = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            let run = chars[i..].iter().take_while(|c| **c == '\\').count();
            if chars.get(i + run) == Some(&'"') {
                token.extend(std::iter::repeat_n('\\', run / 2));
                if run % 2 == 1 {
                    token.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
                started = true;
                i += run + 1;
            } else {
                token.extend(std::iter::repeat_n('\\', run));
                started = true;
                i += run;
            }
            continue;
        }
        i += 1;
        match c {
            '"' => {
                in_quotes = !in_quotes;
                started = true;
            }
            ' ' | '\t' if !in_quotes => {
                if started {
                    tokens.push(std::mem::take(&mut token));
                    started = false;
                }
            }
            _ => {
                started = true;
                token.push(c);
            }
        }
    }
    if in_quotes {
        issues.push(StartupCommandIssue::UnterminatedQuote);
    }
    if started {
        tokens.push(token);
    }
    tokens
}

const WINDOWS_PROGRAM_EXTENSIONS: &[&str] = &[
    ".exe", ".bat", ".cmd", ".com", ".lnk", ".msi", ".ps1", ".vbs", ".js",
];
const WINDOWS_LAUNCHERS: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
    "mshta",
    "mshta.exe",
    "rundll32",
    "rundll32.exe",
    "regsvr32",
    "regsvr32.exe",
    "explorer",
    "explorer.exe",
    "conhost",
    "conhost.exe",
    "wt",
    "wt.exe",
];

/// Parse a Windows Run-key style command line as written.
/// A quoted program is exact. An unquoted program path with
/// spaces is ambiguous (Windows itself probes progressively
/// longer prefixes against the filesystem, which a display
/// parser must not do): the program is taken up to the first
/// known program extension followed by space/end and flagged
/// [`StartupCommandIssue::AmbiguousUnquotedPath`]. Known
/// launcher programs (`rundll32`, `cmd`, …) take the first
/// token as the program. `%VAR%` is kept verbatim, `&`/`|`/`;`
/// are literal (Run values are not shell commands), and a
/// `.lnk` program is flagged, its target never resolved.
pub fn parse_windows_run_command(command: &str) -> ParsedStartupCommand {
    let mut issues = Vec::new();
    let chars = bounded_command_input(command, &mut issues);
    let start = chars
        .iter()
        .position(|c| *c != ' ' && *c != '\t')
        .unwrap_or(chars.len());
    let chars = &chars[start..];
    if chars.is_empty() {
        issues.push(StartupCommandIssue::Empty);
        return finish_command(Vec::new(), false, issues, false);
    }
    if chars[0] == '"' {
        // Quoted program: backslash-quote rules apply, the
        // closing quote ends the program token.
        let mut program = String::new();
        let mut i = 1;
        let mut closed = false;
        while i < chars.len() {
            if chars[i] == '\\' {
                let run = chars[i..].iter().take_while(|c| **c == '\\').count();
                if chars.get(i + run) == Some(&'"') {
                    program.extend(std::iter::repeat_n('\\', run / 2));
                    if run % 2 == 1 {
                        program.push('"');
                        i += run + 1;
                        continue;
                    }
                    closed = true;
                    i += run + 1;
                    break;
                }
                program.extend(std::iter::repeat_n('\\', run));
                i += run;
                continue;
            }
            if chars[i] == '"' {
                closed = true;
                i += 1;
                break;
            }
            program.push(chars[i]);
            i += 1;
        }
        if !closed {
            issues.push(StartupCommandIssue::UnterminatedQuote);
        }
        let mut tokens = vec![program];
        tokens.extend(windows_args(&chars[i..], &mut issues));
        return finish_command(tokens, true, issues, false);
    }
    let text: String = chars.iter().collect();
    let first_token_end = text.find([' ', '\t']).unwrap_or(text.len());
    let first_token = &text[..first_token_end];
    let first_base = first_token
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(first_token)
        .to_ascii_lowercase();
    let first_is_program = WINDOWS_LAUNCHERS.contains(&first_base.as_str())
        || WINDOWS_PROGRAM_EXTENSIONS
            .iter()
            .any(|ext| first_base.ends_with(ext));
    if !first_is_program && first_token_end < text.len() {
        // Ambiguous unquoted path with spaces?
        let lower = text.to_ascii_lowercase();
        let mut boundary: Option<usize> = None;
        for ext in WINDOWS_PROGRAM_EXTENSIONS {
            let mut from = 0;
            while let Some(at) = lower[from..].find(ext) {
                let end = from + at + ext.len();
                let after_ok = end == text.len() || matches!(text.as_bytes()[end], b' ' | b'\t');
                let prefix = &text[..end];
                if after_ok && prefix.contains([' ', '\t']) && prefix.contains(['\\', '/']) {
                    boundary = Some(match boundary {
                        Some(prev) => prev.min(end),
                        None => end,
                    });
                    break;
                }
                from = end;
            }
        }
        if let Some(end) = boundary {
            issues.push(StartupCommandIssue::AmbiguousUnquotedPath);
            let rest: Vec<char> = text[end..].chars().collect();
            let mut tokens = vec![text[..end].to_string()];
            tokens.extend(windows_args(&rest, &mut issues));
            return finish_command(tokens, false, issues, false);
        }
    }
    let tokens = windows_args(chars, &mut issues);
    finish_command(tokens, false, issues, false)
}

/// Which Windows Run key a record came from. The same value
/// name in different scopes both run at login.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WindowsRunScope {
    CurrentUser,
    LocalMachine,
    CurrentUserOnce,
    LocalMachineOnce,
    /// HKLM `SOFTWARE\WOW6432Node\...\Run` (32-bit view).
    LocalMachine32,
    /// HKLM `SOFTWARE\WOW6432Node\...\RunOnce` (32-bit).
    LocalMachineOnce32,
}

impl WindowsRunScope {
    pub fn label(self) -> &'static str {
        match self {
            Self::CurrentUser => "HKCU Run",
            Self::LocalMachine => "HKLM Run",
            Self::CurrentUserOnce => "HKCU RunOnce",
            Self::LocalMachineOnce => "HKLM RunOnce",
            Self::LocalMachine32 => "HKLM (32-bit) Run",
            Self::LocalMachineOnce32 => "HKLM (32-bit) RunOnce",
        }
    }

    /// Stable tag encoded in a registry entry's id; the toggle
    /// re-derives the scope from it and re-validates.
    pub fn id_tag(self) -> &'static str {
        match self {
            Self::CurrentUser => "hkcu-run",
            Self::LocalMachine => "hklm-run",
            Self::CurrentUserOnce => "hkcu-runonce",
            Self::LocalMachineOnce => "hklm-runonce",
            Self::LocalMachine32 => "hklm32-run",
            Self::LocalMachineOnce32 => "hklm32-runonce",
        }
    }

    pub fn from_id_tag(tag: &str) -> Option<Self> {
        [
            Self::CurrentUser,
            Self::LocalMachine,
            Self::CurrentUserOnce,
            Self::LocalMachineOnce,
            Self::LocalMachine32,
            Self::LocalMachineOnce32,
        ]
        .into_iter()
        .find(|scope| scope.id_tag() == tag)
    }

    /// Full registry path of the key, for display.
    pub fn registry_path(self) -> &'static str {
        match self {
            Self::CurrentUser => "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            Self::LocalMachine => "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            Self::CurrentUserOnce => "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            Self::LocalMachineOnce => "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            Self::LocalMachine32 => {
                "HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"
            }
            Self::LocalMachineOnce32 => {
                "HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
            }
        }
    }

    /// Subkey under `...\Explorer\StartupApproved` holding
    /// this scope's approval state, as Task Manager writes it:
    /// 64-bit Run entries share `Run`, the 32-bit view uses
    /// `Run32`, and RunOnce has no approval state (it runs
    /// once and Windows removes it).
    pub fn startup_approved_leaf(self) -> Option<&'static str> {
        match self {
            Self::CurrentUser | Self::LocalMachine => Some("Run"),
            Self::LocalMachine32 => Some("Run32"),
            Self::CurrentUserOnce | Self::LocalMachineOnce | Self::LocalMachineOnce32 => None,
        }
    }

    pub fn is_run_once(self) -> bool {
        matches!(
            self,
            Self::CurrentUserOnce | Self::LocalMachineOnce | Self::LocalMachineOnce32
        )
    }

    pub fn is_machine(self) -> bool {
        matches!(
            self,
            Self::LocalMachine
                | Self::LocalMachineOnce
                | Self::LocalMachine32
                | Self::LocalMachineOnce32
        )
    }

    pub fn source(self) -> StartupSource {
        if self.is_machine() {
            StartupSource::Machine
        } else {
            StartupSource::User
        }
    }

    /// Why this scope does not toggle here (`None` for HKCU
    /// Run, the one toggleable scope).
    pub fn read_only_reason(self) -> Option<&'static str> {
        match self {
            Self::CurrentUser => None,
            Self::LocalMachine | Self::LocalMachine32 => Some(
                "machine-wide Run entries are read-only here; this tab only \
                 toggles your own HKCU Run entries",
            ),
            Self::CurrentUserOnce | Self::LocalMachineOnce | Self::LocalMachineOnce32 => Some(
                "RunOnce entries run once at next logon and Windows then \
                 removes them; read-only here so a one-time setup step is \
                 not silently suppressed",
            ),
        }
    }
}

/// One Windows Run-key record as a pure model. `disabled` is
/// the caller's `StartupApproved` verdict, supplied, never
/// guessed here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsRunRecord {
    pub name: String,
    pub scope: WindowsRunScope,
    pub command: ParsedStartupCommand,
    pub status: StartupStatus,
}

/// Build a Run record from a value name + command line.
/// `None` only when the name is blank/hostile-only (nothing
/// identifiable); a malformed or empty command stays listed
/// with its issues named.
pub fn parse_windows_run_record(
    name: &str,
    scope: WindowsRunScope,
    command_line: &str,
    disabled: bool,
) -> Option<WindowsRunRecord> {
    let name = crate::bounded::truncate_chars(
        sanitize_single_line(name.trim()).trim(),
        crate::bounded::MAX_NAME_CHARS,
    );
    if name.is_empty() || name.chars().all(|c| c == '\u{FFFD}') {
        return None;
    }
    Some(WindowsRunRecord {
        name,
        scope,
        command: parse_windows_run_command(command_line),
        status: if disabled {
            StartupStatus::Disabled
        } else {
            StartupStatus::Enabled
        },
    })
}

/// De-duplicate Run records deterministically, regardless of
/// input order: one winner per (scope, case-insensitive name)
/// — Windows value names are case-insensitive, and the same
/// name in another scope is a different entry that also runs.
/// Conflicting duplicates (impossible in a real registry,
/// possible in merged/hostile records) resolve fail-safe:
/// Disabled beats Enabled (never claim a suppressed entry
/// runs), then a total lexical order over command/name.
/// Output is sorted by (name, scope, name-as-written).
pub fn dedupe_windows_run_records(records: Vec<WindowsRunRecord>) -> Vec<WindowsRunRecord> {
    let mut records = records;
    records.sort_by(|a, b| {
        (a.scope, a.name.to_lowercase())
            .cmp(&(b.scope, b.name.to_lowercase()))
            .then_with(|| {
                // Disabled (false) sorts before Enabled.
                a.status.is_enabled().cmp(&b.status.is_enabled())
            })
            .then_with(|| a.command.program.cmp(&b.command.program))
            .then_with(|| a.command.args.cmp(&b.command.args))
            .then_with(|| a.name.cmp(&b.name))
    });
    records.dedup_by(|next, kept| {
        next.scope == kept.scope && next.name.eq_ignore_ascii_case(&kept.name)
    });
    records.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.scope.cmp(&b.scope))
            .then_with(|| a.name.cmp(&b.name))
    });
    records
}

/// Registry value types this tab decodes. Anything else in a
/// Run key (DWORD, binary, multi-string, …) is counted and
/// skipped: Windows would not run it as a command line, and
/// guessing a rendering would invent one.
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;

/// Cap on one registry value's bytes (a Run command line or a
/// `StartupApproved` blob). Oversized values are counted and
/// skipped, never truncated into a plausible-looking command.
pub const MAX_REGISTRY_VALUE_BYTES: usize = 64 * 1024;
/// Cap on values enumerated from one registry key.
pub const MAX_REGISTRY_VALUES_PER_KEY: usize = 1024;

/// One raw registry value as enumerated (name, type, bytes),
/// before any decoding. `oversized` marks a value whose data
/// exceeded [`MAX_REGISTRY_VALUE_BYTES`] and was therefore
/// not read into memory; `data` is empty then.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsRegistryValue {
    pub name: String,
    pub value_type: u32,
    pub data: Vec<u8>,
    pub oversized: bool,
}

impl WindowsRegistryValue {
    pub fn new(name: &str, value_type: u32, data: Vec<u8>) -> Self {
        Self {
            name: name.to_string(),
            value_type,
            data,
            oversized: false,
        }
    }
}

/// Why a registry value could not be decoded as a command
/// line. Named, never guessed past.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryValueIssue {
    UnsupportedType(u32),
    OddByteLength,
    Oversized,
    InvalidUtf16,
}

impl RegistryValueIssue {
    pub fn label(self) -> String {
        match self {
            Self::UnsupportedType(ty) => format!("unsupported registry type {ty}"),
            Self::OddByteLength => "odd byte length for UTF-16".into(),
            Self::Oversized => "value exceeds the size cap".into(),
            Self::InvalidUtf16 => "invalid UTF-16".into(),
        }
    }
}

/// Decode a `REG_SZ`/`REG_EXPAND_SZ` value: bounded UTF-16LE,
/// stopping at the first NUL (as Windows does), environment
/// variables kept verbatim (never expanded — expansion would
/// need the logon session's environment, and the row must
/// show what is actually registered).
pub fn decode_registry_string(value: &WindowsRegistryValue) -> Result<String, RegistryValueIssue> {
    if value.oversized || value.data.len() > MAX_REGISTRY_VALUE_BYTES {
        return Err(RegistryValueIssue::Oversized);
    }
    if value.value_type != REG_SZ && value.value_type != REG_EXPAND_SZ {
        return Err(RegistryValueIssue::UnsupportedType(value.value_type));
    }
    if value.data.len() % 2 != 0 {
        return Err(RegistryValueIssue::OddByteLength);
    }
    let units: Vec<u16> = value
        .data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16(&units).map_err(|_| RegistryValueIssue::InvalidUtf16)
}

/// The `StartupApproved` verdict for one entry, decoded from
/// the 12-byte binary value Task Manager writes: a marker
/// DWORD (`2` = enabled, `3` = disabled) followed, when
/// disabled, by the FILETIME of the disable. Any other
/// marker — or a non-binary/oversized value — is `Unknown`:
/// labelled as such and never upgraded to a verdict, so the
/// entry keeps the status its own registration implies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupApprovedState {
    Enabled,
    Disabled { disabled_at_filetime: Option<u64> },
    Unknown { marker: Option<u8> },
}

impl StartupApprovedState {
    pub fn is_disabled(self) -> bool {
        matches!(self, Self::Disabled { .. })
    }

    pub fn label(self) -> String {
        match self {
            Self::Enabled => "enabled in StartupApproved".into(),
            Self::Disabled {
                disabled_at_filetime: Some(ft),
            } => match filetime_to_unix(ft) {
                Some(unix) => format!(
                    "disabled in StartupApproved since {} UTC",
                    format_unix_utc(unix)
                ),
                None => "disabled in StartupApproved".into(),
            },
            Self::Disabled {
                disabled_at_filetime: None,
            } => "disabled in StartupApproved".into(),
            Self::Unknown { marker: Some(m) } => {
                format!("StartupApproved marker {m} not recognised; state unknown")
            }
            Self::Unknown { marker: None } => {
                "StartupApproved value unreadable; state unknown".into()
            }
        }
    }

    /// Encode exactly as Task Manager writes it: 12 bytes,
    /// marker DWORD then (when disabling) the disable
    /// FILETIME, zeroes when enabling.
    pub fn encode(enabled: bool, now_filetime: u64) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0] = if enabled { 2 } else { 3 };
        if !enabled {
            out[4..12].copy_from_slice(&now_filetime.to_le_bytes());
        }
        out
    }
}

/// Decode one `StartupApproved` value. Only `REG_BINARY`
/// within the cap decodes; anything else is `Unknown`.
pub fn decode_startup_approved(value: &WindowsRegistryValue) -> StartupApprovedState {
    if value.oversized
        || value.value_type != REG_BINARY
        || value.data.is_empty()
        || value.data.len() > MAX_REGISTRY_VALUE_BYTES
    {
        return StartupApprovedState::Unknown { marker: None };
    }
    match value.data[0] {
        2 => StartupApprovedState::Enabled,
        3 => {
            let ft = if value.data.len() >= 12 {
                let bytes: [u8; 8] = value.data[4..12].try_into().unwrap_or([0; 8]);
                let raw = u64::from_le_bytes(bytes);
                (raw != 0).then_some(raw)
            } else {
                None
            };
            StartupApprovedState::Disabled {
                disabled_at_filetime: ft,
            }
        }
        marker => StartupApprovedState::Unknown {
            marker: Some(marker),
        },
    }
}

/// FILETIME (100 ns ticks since 1601-01-01) to Unix seconds;
/// `None` when it predates the Unix epoch or overflows.
pub fn filetime_to_unix(filetime: u64) -> Option<i64> {
    const EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    let ticks = filetime.checked_sub(EPOCH_TICKS)?;
    i64::try_from(ticks / 10_000_000).ok()
}

/// Unix time to FILETIME, saturating (for the disable stamp).
pub fn filetime_from_unix(unix_secs: i64, nanos: u32) -> u64 {
    const EPOCH_SECS: i64 = 11_644_473_600;
    let secs = unix_secs.saturating_add(EPOCH_SECS).max(0) as u64;
    secs.saturating_mul(10_000_000)
        .saturating_add((nanos / 100) as u64)
}

/// `YYYY-MM-DD HH:MM` in UTC for a Unix timestamp (civil-date
/// conversion, no timezone database claimed).
fn format_unix_utc(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        secs / 3_600,
        (secs % 3_600) / 60
    )
}

/// Raw values of one Run/RunOnce key, as enumerated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsRegistryKeyData {
    pub scope: WindowsRunScope,
    pub values: Vec<WindowsRegistryValue>,
}

impl Default for WindowsRunScope {
    fn default() -> Self {
        Self::CurrentUser
    }
}

/// What building registry entries had to leave out, so the
/// scan note can say it instead of silently shrinking.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsRegistryScanStats {
    /// Values skipped (unsupported type, oversized, invalid
    /// UTF-16, blank/hostile-only name).
    pub skipped: usize,
    /// Entries whose `StartupApproved` marker was not
    /// recognised (labelled unknown on the row).
    pub unknown_approved: usize,
}

fn approved_lookup<'a>(
    approved: &'a [WindowsRegistryValue],
    name: &str,
) -> Option<StartupApprovedState> {
    // Value names are case-insensitive on Windows. On a
    // (hostile/merged) duplicate, Disabled wins over Enabled
    // and Unknown over Enabled: never claim a possibly
    // suppressed entry runs.
    let mut found: Option<StartupApprovedState> = None;
    for value in approved {
        if !value.name.eq_ignore_ascii_case(name) {
            continue;
        }
        let state = decode_startup_approved(value);
        found = Some(match (found, state) {
            (Some(prev @ StartupApprovedState::Disabled { .. }), _) => prev,
            (_, next @ StartupApprovedState::Disabled { .. }) => next,
            (Some(prev @ StartupApprovedState::Unknown { .. }), _) => prev,
            (_, next) => next,
        });
    }
    found
}

/// Build Startup entries from raw Run/RunOnce key values plus
/// the `StartupApproved\Run` and `\Run32` values. Pure and
/// deterministic regardless of input order (dedupe per scope
/// + case-insensitive name, fail-safe Disabled-first, then a
/// total sort). Undecodable values are counted in the stats,
/// never guessed into rows.
pub fn build_windows_registry_entries(
    keys: &[WindowsRegistryKeyData],
    approved_run: &[WindowsRegistryValue],
    approved_run32: &[WindowsRegistryValue],
) -> (Vec<StartupEntry>, WindowsRegistryScanStats) {
    let mut stats = WindowsRegistryScanStats::default();
    // (scope, lower-name) -> candidate rows; dedupe below.
    let mut rows: Vec<StartupEntry> = Vec::new();
    for key in keys {
        let approved = match key.scope.startup_approved_leaf() {
            Some("Run") => approved_run,
            Some("Run32") => approved_run32,
            _ => &[],
        };
        for value in &key.values {
            let command_line = match decode_registry_string(value) {
                Ok(text) => text,
                Err(_) => {
                    stats.skipped += 1;
                    continue;
                }
            };
            let state = approved_lookup(approved, &value.name);
            let disabled = state.is_some_and(|s| s.is_disabled());
            let Some(record) =
                parse_windows_run_record(&value.name, key.scope, &command_line, disabled)
            else {
                stats.skipped += 1;
                continue;
            };
            if matches!(state, Some(StartupApprovedState::Unknown { .. })) {
                stats.unknown_approved += 1;
            }
            let mut comment = key.scope.label().to_string();
            if let Some(state) = state {
                comment.push_str(" · ");
                comment.push_str(&state.label());
            }
            if !record.command.is_well_formed() {
                if let Some(issue) = record.command.issue_label() {
                    comment.push_str(" · ");
                    comment.push_str(&issue);
                }
            }
            if let Some(reason) = key.scope.read_only_reason() {
                comment.push_str(" · read-only: ");
                comment.push_str(reason);
            }
            rows.push(StartupEntry {
                id: format!("registry:{}:{}", key.scope.id_tag(), record.name),
                name: record.name.clone(),
                comment: crate::bounded::truncate_chars(
                    &sanitize_single_line(&comment),
                    crate::bounded::MAX_NAME_CHARS,
                ),
                exec: crate::bounded::truncate_chars(
                    &crate::bounded::redact_cmdline(&sanitize_display(&command_line)),
                    crate::bounded::MAX_CMDLINE_CHARS,
                ),
                icon: String::new(),
                path: PathBuf::from(format!("{}\\{}", key.scope.registry_path(), record.name)),
                source: key.scope.source(),
                kind: StartupKind::WindowsRegistryRun,
                status: record.status,
                overrides_system: false,
                only_show_in: Vec::new(),
                not_show_in: Vec::new(),
            });
        }
    }
    // Deterministic dedupe per (scope tag, case-insensitive
    // name): Disabled beats Enabled, then lexical order.
    rows.sort_by(|a, b| {
        a.id.to_lowercase()
            .cmp(&b.id.to_lowercase())
            .then_with(|| a.status.is_enabled().cmp(&b.status.is_enabled()))
            .then_with(|| a.exec.cmp(&b.exec))
            .then_with(|| a.id.cmp(&b.id))
    });
    rows.dedup_by(|next, kept| next.id.eq_ignore_ascii_case(&kept.id));
    rows.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    (rows, stats)
}

/// The scope a registry entry came from, re-derived from its
/// id (`None` for non-registry or malformed ids).
pub fn windows_registry_scope_of(entry: &StartupEntry) -> Option<WindowsRunScope> {
    let rest = entry.id.strip_prefix("registry:")?;
    let (tag, name) = rest.split_once(':')?;
    if name.is_empty() {
        return None;
    }
    WindowsRunScope::from_id_tag(tag)
}

/// The fields of one `.desktop` file this tab needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedDesktop {
    pub name: String,
    pub comment: String,
    pub exec: String,
    /// `Exec=` parsed for display (quoted program/args,
    /// issues named); `None` when there is no `Exec=`.
    pub command: Option<ParsedStartupCommand>,
    /// `TryExec=` as written; existence is not checked (the
    /// desktop session's `PATH` decides, not this tab).
    pub try_exec: String,
    pub icon: String,
    pub hidden: bool,
    pub gnome_autostart_enabled: Option<bool>,
    pub only_show_in: Vec<String>,
    pub not_show_in: Vec<String>,
    /// Malformed keys that were shown, not refused, with the
    /// fallback applied (e.g. an invalid `Hidden=` value is
    /// treated as not-hidden, matching a desktop ignoring it).
    pub malformed: Vec<String>,
}

/// Unescape a desktop-entry string value (`\s \n \t \r \\`).
fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('s') => out.push(' '),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn parse_bool(value: &str) -> Option<bool> {
    // The spec spells these lowercase; real-world files and
    // tools also write `True`/`TRUE`, and a desktop that
    // honours those must not read as enabled here. Anything
    // else is malformed (reported by the caller), not guessed.
    let value = value.trim();
    if value.eq_ignore_ascii_case("true") {
        Some(true)
    } else if value.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn parse_list(value: &str) -> Vec<String> {
    // Bounded during collection, not after: a hostile value
    // of `a;a;a;…` must not materialise 100k items first.
    // Duplicates collapse to their first occurrence, so
    // `GNOME;KDE;GNOME` reports each desktop once.
    let mut out: Vec<String> = Vec::new();
    for item in value.split(';').map(|s| unescape(s.trim())) {
        let item = crate::bounded::truncate_chars(&item, crate::bounded::MAX_NAME_CHARS);
        if item.is_empty() || out.contains(&item) {
            continue;
        }
        out.push(item);
        if out.len() >= 64 {
            break;
        }
    }
    out
}

/// Parse the `[Desktop Entry]` group of a `.desktop` file.
/// Returns `None` when there is no such group, when `Type=` is
/// present and not `Application` (links/directories never
/// autostart), or when neither `Name=` nor `Exec=` is present
/// (nothing identifiable to show). Localized keys (`Name[de]=`)
/// are ignored; the unlocalized value is what every desktop
/// falls back to. Later duplicate keys win, matching how
/// desktop parsers read the file.
pub fn parse_desktop_entry(text: &str) -> Option<ParsedDesktop> {
    // A UTF-8 BOM (Windows editors add one) must not hide the
    // group header on the first line.
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut parsed = ParsedDesktop::default();
    let mut in_group = false;
    let mut saw_group = false;
    let mut type_ok = true;
    let malformed = |parsed: &mut ParsedDesktop, note: String| {
        if parsed.malformed.len() < 8 && !parsed.malformed.contains(&note) {
            parsed.malformed.push(crate::bounded::truncate_chars(
                &sanitize_display(&note),
                crate::bounded::MAX_NAME_CHARS,
            ));
        }
    };
    for raw in text.lines().take(8_192) {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_group = line == "[Desktop Entry]";
            saw_group |= in_group;
            continue;
        }
        if !in_group {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "Type" => type_ok = value == "Application",
            "Name" => parsed.name = unescape(value),
            "Comment" => parsed.comment = unescape(value),
            "Exec" => parsed.exec = value.to_string(),
            "TryExec" => parsed.try_exec = unescape(value),
            "Icon" => parsed.icon = unescape(value),
            "Hidden" => match parse_bool(value) {
                Some(v) => {
                    parsed.hidden = v;
                    parsed
                        .malformed
                        .retain(|m| !m.starts_with("malformed Hidden"));
                }
                None => {
                    parsed.hidden = false;
                    malformed(
                        &mut parsed,
                        "malformed Hidden value treated as not hidden".into(),
                    );
                }
            },
            "X-GNOME-Autostart-enabled" => match parse_bool(value) {
                Some(v) => {
                    parsed.gnome_autostart_enabled = Some(v);
                    parsed
                        .malformed
                        .retain(|m| !m.starts_with("malformed X-GNOME"));
                }
                None => {
                    parsed.gnome_autostart_enabled = None;
                    malformed(
                        &mut parsed,
                        "malformed X-GNOME-Autostart-enabled value ignored".into(),
                    );
                }
            },
            "OnlyShowIn" => parsed.only_show_in = parse_list(value),
            "NotShowIn" => parsed.not_show_in = parse_list(value),
            _ => {}
        }
    }
    if !saw_group || !type_ok || (parsed.name.is_empty() && parsed.exec.is_empty()) {
        return None;
    }
    // Parse the command before redaction so quoted arguments
    // tokenize correctly; the stored tokens are redacted and
    // bounded by the command parser itself.
    if !parsed.exec.is_empty() {
        parsed.command = Some(parse_xdg_exec_command(&parsed.exec));
    }
    // Field bounds: the file is size-capped, but one field
    // could still be the whole 256 KiB. Exec is redacted as
    // well as truncated — it is a command line, and this
    // parsed form feeds display and the agent surface. (The
    // toggle rewrite re-reads the file itself, so redaction
    // here cannot corrupt a written override.) Display fields
    // are sanitized so control/bidi characters in a planted
    // entry cannot spoof its row.
    parsed.name = crate::bounded::truncate_chars(
        &sanitize_single_line(&parsed.name),
        crate::bounded::MAX_NAME_CHARS,
    );
    parsed.comment = crate::bounded::truncate_chars(
        &sanitize_display(&parsed.comment),
        crate::bounded::MAX_NAME_CHARS,
    );
    parsed.icon = crate::bounded::truncate_chars(
        &sanitize_single_line(&parsed.icon),
        crate::bounded::MAX_NAME_CHARS,
    );
    parsed.try_exec = crate::bounded::truncate_chars(
        &sanitize_single_line(&parsed.try_exec),
        crate::bounded::MAX_CMDLINE_CHARS,
    );
    parsed.exec = crate::bounded::truncate_chars(
        &crate::bounded::redact_cmdline(&sanitize_display(&parsed.exec)),
        crate::bounded::MAX_CMDLINE_CHARS,
    );
    parsed.only_show_in = parsed
        .only_show_in
        .iter()
        .map(|s| sanitize_single_line(s))
        .collect();
    parsed.not_show_in = parsed
        .not_show_in
        .iter()
        .map(|s| sanitize_single_line(s))
        .collect();
    parsed.only_show_in.truncate(64);
    parsed.not_show_in.truncate(64);
    Some(parsed)
}

/// Set `key=value` inside the `[Desktop Entry]` group, preserving
/// every other line byte-for-byte. An existing key line in the
/// group is replaced (first occurrence; later duplicates in the
/// group are dropped so the value read back is unambiguous);
/// otherwise the key is inserted right after the group header.
/// A file with no `[Desktop Entry]` group gets one prepended.
pub fn set_desktop_key(text: &str, key: &str, value: &str) -> String {
    let new_line = format!("{key}={value}");
    // First pass: does the group already carry the key? If not,
    // the new line goes right after the group header so a human
    // opening the override sees the state change first.
    let mut in_group = false;
    let mut key_exists = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_group = line == "[Desktop Entry]";
            continue;
        }
        if in_group {
            if let Some((k, _)) = line.split_once('=') {
                key_exists |= k.trim() == key;
            }
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut in_group = false;
    let mut saw_group = false;
    let mut written = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_group = line == "[Desktop Entry]";
            saw_group |= in_group;
            out.push(raw.to_string());
            if in_group && !key_exists && !written {
                out.push(new_line.clone());
                written = true;
            }
            continue;
        }
        if in_group {
            if let Some((k, _)) = line.split_once('=') {
                if k.trim() == key {
                    if !written {
                        out.push(new_line.clone());
                        written = true;
                    }
                    continue; // drop duplicates of the key we set
                }
            }
        }
        out.push(raw.to_string());
    }
    if !saw_group {
        let mut head = vec!["[Desktop Entry]".to_string(), new_line];
        head.extend(out);
        out = head;
    }
    let mut joined = out.join("\n");
    joined.push('\n');
    joined
}

/// Autostart directories from an environment lookup, so tests
/// inject values instead of mutating the process environment.
/// Returns `(user_dir, system_dirs)`; relative XDG values are
/// ignored per the basedir spec (they must be absolute).
pub fn autostart_dirs_from_env(get: impl Fn(&str) -> Option<String>) -> (PathBuf, Vec<PathBuf>) {
    let absolute = |v: Option<String>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    let config_home = absolute(get("XDG_CONFIG_HOME")).or_else(|| {
        get("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| PathBuf::from(h).join(".config"))
    });
    let user_dir = config_home
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join("autostart");
    let system_dirs = match get("XDG_CONFIG_DIRS") {
        Some(dirs) if !dirs.trim().is_empty() => dirs
            .split(':')
            .take(32)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("autostart"))
            .collect(),
        _ => vec![PathBuf::from("/etc/xdg/autostart")],
    };
    (user_dir, system_dirs)
}

/// Scan bounds: a hostile or corrupted autostart directory
/// (planted files, a bind-mount loop, a sync folder gone wrong)
/// must not make the Startup tab materialise unbounded entries
/// or file contents. Real autostart folders hold tens of files;
/// these caps are generous headroom, and hitting one is
/// reported in the scan note, never silent.
pub const MAX_STARTUP_ENTRIES_PER_DIR: usize = 1024;
/// Directory items examined per folder before giving up, so a
/// folder with millions of non-entry files cannot stall a scan.
pub const MAX_STARTUP_DIR_ITEMS: usize = 8192;
/// Largest `.desktop` file read (real ones are a few KiB).
pub const MAX_DESKTOP_BYTES: u64 = 256 * 1024;
/// Largest LaunchAgent plist read (real ones are a few KiB).
pub const MAX_PLIST_BYTES: u64 = 1024 * 1024;
/// Largest `.lnk` shortcut read for target resolution (real
/// ones are a few KiB; property-store-heavy ones stay well
/// under this).
pub const MAX_LNK_BYTES: u64 = 4 * 1024 * 1024;

/// Read at most `cap` bytes of a regular file. Non-regular
/// files (FIFOs, devices, sockets — opening one could block
/// forever) are refused before opening; the `take(cap + 1)`
/// bound holds even if the file grows after the metadata
/// check, and oversize is an error, never a silent truncation
/// that a later rewrite would bake in.
fn read_bounded_bytes(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    // Race-safe capped read (crate::bounded): O_NONBLOCK +
    // fstat on the opened handle, so a FIFO/device swapped
    // in after the directory scan cannot block or be
    // materialised, and oversize is an error, never a silent
    // truncation a later rewrite would bake in.
    crate::bounded::read_capped(path, cap)
}

fn read_bounded_text(path: &Path, cap: u64) -> Result<String, String> {
    let bytes = read_bounded_bytes(path, cap)?;
    String::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8 text", path.display()))
}

/// Canonical parent of `path` must be one of `expected`
/// (canonicalised the same way, so symlinked config/home
/// directories still match). Used before toggle writes: an
/// entry whose path was tampered with to point outside the
/// scanned startup folders is refused, not edited/moved.
fn canonical_parent_in(path: &Path, expected: &[&Path]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("no parent directory for {}", path.display()))?;
    let parent = parent
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", parent.display()))?;
    for dir in expected {
        if let Ok(dir) = dir.canonicalize() {
            if parent == dir {
                return Ok(());
            }
        }
    }
    Err(format!(
        "{} is not in an expected startup folder; refusing to modify it",
        path.display()
    ))
}

fn read_dir_entries(dir: &Path, source: StartupSource) -> (Vec<StartupEntry>, bool) {
    let mut entries = Vec::new();
    let mut truncated = false;
    let Ok(read) = std::fs::read_dir(dir) else {
        return (entries, truncated);
    };
    for (examined, item) in read.flatten().enumerate() {
        if examined >= MAX_STARTUP_DIR_ITEMS || entries.len() >= MAX_STARTUP_ENTRIES_PER_DIR {
            truncated = true;
            break;
        }
        let path = item.path();
        if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
            continue;
        }
        let Some(id) = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        // Bounded: an oversized/non-regular .desktop file is
        // skipped, never materialised whole.
        let Ok(text) = read_bounded_text(&path, MAX_DESKTOP_BYTES) else {
            continue;
        };
        let Some(parsed) = parse_desktop_entry(&text) else {
            continue;
        };
        let disabled = parsed.hidden || parsed.gnome_autostart_enabled == Some(false);
        // Malformed-but-identifiable entries stay listed with
        // the problem named (module policy), and TryExec is
        // surfaced without claiming it is missing: the desktop
        // session's PATH decides that, not this scan.
        let mut notes: Vec<String> = Vec::new();
        if !parsed.try_exec.is_empty() {
            notes.push(format!(
                "TryExec {} (existence not checked)",
                parsed.try_exec
            ));
        }
        if let Some(issues) = parsed.command.as_ref().and_then(|c| c.issue_label()) {
            notes.push(format!("Exec: {issues}"));
        }
        notes.extend(parsed.malformed.iter().cloned());
        let comment = if notes.is_empty() {
            parsed.comment.clone()
        } else if parsed.comment.is_empty() {
            notes.join("; ")
        } else {
            format!("{} \u{00B7} {}", parsed.comment, notes.join("; "))
        };
        entries.push(StartupEntry {
            name: if parsed.name.is_empty() {
                sanitize_display(id.trim_end_matches(".desktop"))
            } else {
                parsed.name.clone()
            },
            id,
            comment: crate::bounded::truncate_chars(&comment, 512),
            exec: parsed.exec,
            icon: parsed.icon,
            path,
            source,
            kind: StartupKind::XdgDesktop,
            status: if disabled {
                StartupStatus::Disabled
            } else {
                StartupStatus::Enabled
            },
            overrides_system: false,
            only_show_in: parsed.only_show_in,
            not_show_in: parsed.not_show_in,
        });
    }
    (entries, truncated)
}

/// Scan explicit directories (the testable core): system dirs in
/// order (earlier wins among themselves, per the basedir spec),
/// then the user dir shadowing any same-named system entry.
/// Sorted by name, case-insensitively, then id.
pub fn scan_startup_in(user_dir: &Path, system_dirs: &[PathBuf]) -> StartupScan {
    // Precedence ranks: user highest, earlier system dirs
    // above later ones (basedir spec). The dedupe winner is
    // chosen by rank with a total-order tie-break, so the
    // result never depends on directory-listing order.
    let mut ranked: Vec<(usize, StartupEntry)> = Vec::new();
    let mut truncated = false;
    for (index, dir) in system_dirs.iter().enumerate() {
        let (found, cut) = read_dir_entries(dir, StartupSource::System);
        truncated |= cut;
        let rank = system_dirs.len() - index;
        ranked.extend(found.into_iter().map(|entry| (rank, entry)));
    }
    let (user_entries, cut) = read_dir_entries(user_dir, StartupSource::User);
    truncated |= cut;
    let user_rank = system_dirs.len() + 1;
    ranked.extend(user_entries.into_iter().map(|entry| (user_rank, entry)));
    let entries = dedupe_xdg_entries(ranked);
    StartupScan {
        entries,
        kind: StartupKind::XdgDesktop,
        user_dir: user_dir.to_path_buf(),
        system_dirs: system_dirs.to_vec(),
        daemon_dirs: Vec::new(),
        supported: true,
        note: truncated.then(|| {
            format!(
                "scan truncated at {MAX_STARTUP_ENTRIES_PER_DIR} entries per folder                  (oversized .desktop files are skipped)"
            )
        }),
    }
}

/// De-duplicate XDG entries by file name (`id`), one winner
/// per id: highest precedence rank wins, ties break by a
/// total order (disabled first — never claim a suppressed
/// copy runs — then path, name, exec, comment), so any input
/// permutation yields the same output. A user winner that
/// shadowed a system entry is flagged `overrides_system`.
/// Output sorted by name (case-insensitive), then id.
fn dedupe_xdg_entries(ranked: Vec<(usize, StartupEntry)>) -> Vec<StartupEntry> {
    let system_ids: std::collections::HashSet<String> = ranked
        .iter()
        .filter(|(_, e)| e.source == StartupSource::System)
        .map(|(_, e)| e.id.clone())
        .collect();
    let mut ranked = ranked;
    ranked.sort_by(|(rank_a, a), (rank_b, b)| {
        a.id.cmp(&b.id)
            .then_with(|| rank_b.cmp(rank_a))
            .then_with(|| a.status.is_enabled().cmp(&b.status.is_enabled()))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.exec.cmp(&b.exec))
            .then_with(|| a.comment.cmp(&b.comment))
    });
    ranked.dedup_by(|next, kept| next.1.id == kept.1.id);
    let mut entries: Vec<StartupEntry> = ranked.into_iter().map(|(_, e)| e).collect();
    for entry in &mut entries {
        entry.overrides_system =
            entry.source == StartupSource::User && system_ids.contains(&entry.id);
    }
    entries.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    entries
}

/// Scan this machine's startup entries. Linux reads XDG
/// autostart, macOS reads LaunchAgents, Windows reads the
/// Startup folders; elsewhere there is no backend yet and the
/// scan says so instead of pretending nothing starts.
pub fn scan_startup() -> StartupScan {
    #[cfg(target_os = "linux")]
    {
        let (user_dir, system_dirs) = autostart_dirs_from_env(|k| std::env::var(k).ok());
        scan_startup_in(&user_dir, &system_dirs)
    }
    #[cfg(target_os = "macos")]
    {
        // Daemon folders are absolute, so they scan even when
        // HOME (and therefore the user LaunchAgents folder)
        // cannot be located; the note says what is missing.
        match launch_agent_dirs_from_env(std::env::var("HOME").ok().as_deref()) {
            Some((user_dir, system_dirs)) => {
                scan_macos_launchd_in(&user_dir, &system_dirs, &launch_daemon_dirs())
            }
            None => {
                let mut scan = scan_launch_daemons_in(&launch_daemon_dirs());
                scan.kind = StartupKind::LaunchAgent;
                scan.note = Some(match scan.note {
                    Some(note) => format!(
                        "HOME is not set, so LaunchAgents cannot be located; LaunchDaemons only. {note}"
                    ),
                    None => {
                        "HOME is not set, so LaunchAgents cannot be located; LaunchDaemons only."
                            .into()
                    }
                });
                scan
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        // The registry half scans even when APPDATA/ProgramData
        // cannot locate the Startup folders; the note says so.
        let (user_dir, common_dir) = windows_startup_dirs_from_env(|k| std::env::var(k).ok());
        scan_windows_startup(&user_dir, &common_dir)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        StartupScan {
            supported: false,
            note: Some(
                "Startup apps are not available on this platform yet \
                 (Linux XDG autostart, macOS LaunchAgents/LaunchDaemons and the \
                 Windows Startup folders and registry Run keys are supported)."
                    .into(),
            ),
            ..Default::default()
        }
    }
}

/// One value from a property list (XML or binary). Only the
/// shapes a LaunchAgent uses are modelled. XML `data`/`date`
/// keep their raw text in `Other` so nothing is silently
/// reinterpreted; the binary parser produces the typed
/// `Data`/`Date`/`Uid`/`Null` forms so a binary toggle
/// rewrite can preserve them exactly.
#[derive(Clone, Debug, PartialEq)]
pub enum PlistValue {
    String(String),
    Bool(bool),
    Integer(i64),
    Real(f64),
    Array(Vec<PlistValue>),
    Dict(Vec<(String, PlistValue)>),
    Data(Vec<u8>),
    /// Seconds since 2001-01-01 (CoreFoundation epoch).
    Date(f64),
    Uid(u64),
    Null,
    Other(String),
}

impl PlistValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }
}

/// Look up `key` in a parsed plist dict. Later duplicate keys
/// win, matching how the desktop-entry parser above reads.
pub fn plist_get<'a>(dict: &'a [(String, PlistValue)], key: &str) -> Option<&'a PlistValue> {
    dict.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Decode XML entities in plist text (`&amp;` etc. and numeric
/// character references). Unknown entities are kept verbatim
/// rather than failing the whole file.
fn decode_xml_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let Some(end) = tail.find(';').filter(|e| *e <= 12) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let entity = &tail[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Minimal strict XML-plist parser: enough for launchd plists,
/// with depth/element caps so a hostile or corrupt file fails
/// closed (`None`) instead of looping or ballooning. Binary
/// plists (`bplist00`) are parsed by
/// [`crate::startup_binary::parse_binary_plist_dict`] under
/// the same budgets.
struct PlistParser<'a> {
    text: &'a str,
    pos: usize,
    elements: usize,
}

impl<'a> PlistParser<'a> {
    const MAX_DEPTH: usize = 32;
    const MAX_ELEMENTS: usize = 10_000;

    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    /// Skip whitespace, comments, processing instructions and
    /// the DOCTYPE (whose internal subset may contain `>`).
    fn skip_misc(&mut self) -> Option<()> {
        loop {
            let rest = self.rest();
            let trimmed = rest.trim_start();
            self.pos += rest.len() - trimmed.len();
            let rest = self.rest();
            if let Some(tail) = rest.strip_prefix("<!--") {
                self.pos += rest.len() - tail.len() + tail.find("-->")? + 3;
            } else if let Some(tail) = rest.strip_prefix("<?") {
                self.pos += rest.len() - tail.len() + tail.find("?>")? + 2;
            } else if rest.starts_with("<!DOCTYPE") {
                // Scan to the closing '>' outside any [ ] subset.
                let mut depth = 0i32;
                let mut end = None;
                for (i, c) in rest.char_indices() {
                    match c {
                        '[' => depth += 1,
                        ']' => depth -= 1,
                        '>' if depth <= 0 => {
                            end = Some(i + 1);
                            break;
                        }
                        _ => {}
                    }
                }
                self.pos += end?;
            } else {
                return Some(());
            }
        }
    }

    /// Read one tag: returns (name, is_close, is_self_closing).
    fn tag(&mut self) -> Option<(&'a str, bool, bool)> {
        let rest = self.rest();
        if !rest.starts_with('<') {
            return None;
        }
        let end = rest.find('>')?;
        let inner = &rest[1..end];
        self.pos += end + 1;
        let (inner, close) = match inner.strip_prefix('/') {
            Some(t) => (t, true),
            None => (inner, false),
        };
        let (inner, self_closing) = match inner.strip_suffix('/') {
            Some(t) => (t, true),
            None => (inner, false),
        };
        let name = inner.split_whitespace().next()?;
        if name.is_empty() || name.starts_with('!') || name.starts_with('?') {
            return None;
        }
        Some((name, close, self_closing))
    }

    /// Text up to the matching close tag of a scalar element,
    /// with CDATA sections unwrapped and entities decoded.
    fn scalar_text(&mut self, name: &str) -> Option<String> {
        let close = format!("</{name}>");
        let mut out = String::new();
        loop {
            let rest = self.rest();
            if let Some(tail) = rest.strip_prefix("<![CDATA[") {
                let end = tail.find("]]>")?;
                out.push_str(&tail[..end]);
                self.pos += rest.len() - tail.len() + end + 3;
            } else if rest.starts_with(&close) {
                self.pos += close.len();
                return Some(decode_xml_entities(&out));
            } else {
                let lt = rest.find('<')?;
                out.push_str(&rest[..lt]);
                self.pos += lt;
                if !self.rest().starts_with("<![CDATA[") && !self.rest().starts_with(&close) {
                    return None; // nested tag inside a scalar
                }
            }
        }
    }

    fn value(&mut self, depth: usize) -> Option<PlistValue> {
        if depth > Self::MAX_DEPTH {
            return None;
        }
        self.elements += 1;
        if self.elements > Self::MAX_ELEMENTS {
            return None;
        }
        self.skip_misc()?;
        let (name, close, self_closing) = self.tag()?;
        if close {
            return None;
        }
        match name {
            "dict" => {
                let mut pairs = Vec::new();
                if self_closing {
                    return Some(PlistValue::Dict(pairs));
                }
                loop {
                    self.skip_misc()?;
                    if self.rest().starts_with("</dict>") {
                        self.pos += "</dict>".len();
                        return Some(PlistValue::Dict(pairs));
                    }
                    let (kname, kclose, kself) = self.tag()?;
                    if kname != "key" || kclose {
                        return None;
                    }
                    let key = if kself {
                        String::new()
                    } else {
                        self.scalar_text("key")?
                    };
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                }
            }
            "array" => {
                let mut items = Vec::new();
                if self_closing {
                    return Some(PlistValue::Array(items));
                }
                loop {
                    self.skip_misc()?;
                    if self.rest().starts_with("</array>") {
                        self.pos += "</array>".len();
                        return Some(PlistValue::Array(items));
                    }
                    items.push(self.value(depth + 1)?);
                }
            }
            "string" => Some(PlistValue::String(if self_closing {
                String::new()
            } else {
                self.scalar_text("string")?
            })),
            "true" | "false" => {
                if !self_closing {
                    // Tolerate <true></true> spelling.
                    let _ = self.scalar_text(name)?;
                }
                Some(PlistValue::Bool(name == "true"))
            }
            "integer" => {
                let t = if self_closing {
                    String::new()
                } else {
                    self.scalar_text("integer")?
                };
                Some(PlistValue::Integer(t.trim().parse().ok()?))
            }
            "real" => {
                let t = if self_closing {
                    String::new()
                } else {
                    self.scalar_text("real")?
                };
                Some(PlistValue::Real(t.trim().parse().ok()?))
            }
            "data" | "date" => Some(PlistValue::Other(if self_closing {
                String::new()
            } else {
                self.scalar_text(name)?.trim().to_string()
            })),
            _ => None,
        }
    }
}

/// Parse an XML plist whose root is a dict (every LaunchAgent).
/// `None` on anything malformed, a non-dict root, or trailing
/// content after `</plist>`.
pub fn parse_plist_dict(text: &str) -> Option<Vec<(String, PlistValue)>> {
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut parser = PlistParser {
        text,
        pos: 0,
        elements: 0,
    };
    parser.skip_misc()?;
    let (name, close, self_closing) = parser.tag()?;
    if name != "plist" || close || self_closing {
        return None;
    }
    let root = parser.value(0)?;
    parser.skip_misc()?;
    if !parser.rest().starts_with("</plist>") {
        return None;
    }
    parser.pos += "</plist>".len();
    parser.skip_misc()?;
    if !parser.rest().trim().is_empty() {
        return None;
    }
    match root {
        PlistValue::Dict(pairs) => Some(pairs),
        _ => None,
    }
}

/// The fields of one LaunchAgent plist this tab needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedLaunchAgent {
    pub label: String,
    /// ProgramArguments joined for display (arguments containing
    /// whitespace are double-quoted), or `Program` as written.
    pub exec: String,
    pub disabled: bool,
    pub run_at_load: bool,
    /// `UserName` as written (LaunchDaemons only; launchd
    /// ignores it for agents, so it is `None` there).
    pub user_name: Option<String>,
    /// Human trigger summary, e.g. "runs at login · kept alive";
    /// "on demand — does not run at login" when nothing starts
    /// the job by itself.
    pub comment: String,
}

fn format_interval(seconds: i64) -> String {
    if seconds > 0 && seconds % 3600 == 0 {
        format!("every {}h", seconds / 3600)
    } else if seconds > 0 && seconds % 60 == 0 {
        format!("every {}m", seconds / 60)
    } else {
        format!("every {seconds}s")
    }
}

fn quote_arg(arg: &str) -> String {
    if arg.is_empty() || arg.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

/// Parse one LaunchAgent plist (XML text). `None` when the
/// plist is malformed or carries no `Label` (launchd
/// requires one; without it there is nothing identifiable
/// to show).
pub fn parse_launch_agent(text: &str) -> Option<ParsedLaunchAgent> {
    parse_launchd_dict(&parse_plist_dict(text)?, false)
}

/// Parse one LaunchDaemon plist (XML text). Same shape as a
/// LaunchAgent; trigger wording is boot-time and `UserName`
/// is reported (absent means launchd runs it as root).
pub fn parse_launch_daemon(text: &str) -> Option<ParsedLaunchAgent> {
    parse_launchd_dict(&parse_plist_dict(text)?, true)
}

/// Parse one LaunchAgent plist from raw bytes: binary
/// (`bplist00`) or XML, by content. Same `None` policy as
/// [`parse_launch_agent`].
pub fn parse_launch_agent_bytes(bytes: &[u8]) -> Option<ParsedLaunchAgent> {
    parse_launchd_bytes(bytes, false)
}

/// Parse one LaunchDaemon plist from raw bytes: binary
/// (`bplist00`) or XML, by content.
pub fn parse_launch_daemon_bytes(bytes: &[u8]) -> Option<ParsedLaunchAgent> {
    parse_launchd_bytes(bytes, true)
}

fn parse_launchd_bytes(bytes: &[u8], daemon: bool) -> Option<ParsedLaunchAgent> {
    if bytes.starts_with(b"bplist00") {
        parse_launchd_dict(
            &crate::startup_binary::parse_binary_plist_dict(bytes)?,
            daemon,
        )
    } else if daemon {
        parse_launch_daemon(std::str::from_utf8(bytes).ok()?)
    } else {
        parse_launch_agent(std::str::from_utf8(bytes).ok()?)
    }
}

fn parse_launchd_dict(dict: &[(String, PlistValue)], daemon: bool) -> Option<ParsedLaunchAgent> {
    let get = |k: &str| plist_get(dict, k);
    let label = get("Label")?.as_str()?.trim().to_string();
    if label.is_empty() {
        return None;
    }
    let exec = match get("ProgramArguments").and_then(|v| v.as_array()) {
        Some(args) if !args.is_empty() => args
            .iter()
            .take(crate::bounded::MAX_ARGS)
            .filter_map(|a| a.as_str())
            .map(|a| {
                quote_arg(&crate::bounded::truncate_chars(
                    a,
                    crate::bounded::MAX_ARG_CHARS,
                ))
            })
            .collect::<Vec<_>>()
            .join(" "),
        _ => get("Program")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
    };
    let run_at_load = get("RunAtLoad").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut triggers: Vec<String> = Vec::new();
    if run_at_load {
        triggers.push(if daemon {
            "runs at boot".into()
        } else {
            "runs at login".into()
        });
    }
    // Daemons run as root unless the plist names a user;
    // agents run as the logged-in user and launchd ignores
    // UserName for them, so it is only reported for daemons.
    let user_name = if daemon {
        match get("UserName").and_then(|v| v.as_str()) {
            Some(name) if !name.trim().is_empty() => Some(crate::bounded::truncate_chars(
                &sanitize_single_line(name.trim()),
                crate::bounded::MAX_NAME_CHARS,
            )),
            _ => None,
        }
    } else {
        None
    };
    if daemon {
        triggers.push(match &user_name {
            Some(name) => format!("as user {name}"),
            None => "as root".into(),
        });
    }
    match get("KeepAlive") {
        Some(PlistValue::Bool(true)) => triggers.push("kept alive".into()),
        Some(PlistValue::Dict(_)) => triggers.push("kept alive (conditional)".into()),
        _ => {}
    }
    if let Some(PlistValue::Integer(n)) = get("StartInterval") {
        triggers.push(format_interval(*n));
    }
    if get("StartCalendarInterval").is_some() {
        triggers.push("on a calendar schedule".into());
    }
    if get("WatchPaths").is_some() {
        triggers.push("watches paths".into());
    }
    if get("QueueDirectories").is_some() {
        triggers.push("watches a folder queue".into());
    }
    if get("StartOnMount").and_then(|v| v.as_bool()) == Some(true) {
        triggers.push("when a volume mounts".into());
    }
    match get("LimitLoadToSessionType") {
        Some(PlistValue::String(s)) => triggers.push(format!(
            "session: {}",
            crate::bounded::truncate_chars(s, crate::bounded::MAX_NAME_CHARS)
        )),
        Some(PlistValue::Array(items)) => {
            let names: Vec<String> = items
                .iter()
                .take(16)
                .filter_map(|i| i.as_str())
                .map(|n| crate::bounded::truncate_chars(n, crate::bounded::MAX_NAME_CHARS))
                .collect();
            if !names.is_empty() {
                triggers.push(format!("sessions: {}", names.join(", ")));
            }
        }
        _ => {}
    }
    let comment = if triggers.is_empty() {
        "on demand — does not run at login".to_string()
    } else if daemon && !run_at_load && triggers.len() == 1 {
        // Only the run-as identity: nothing starts it at boot.
        format!("on demand — does not run at boot · {}", triggers[0])
    } else {
        triggers.join(" · ")
    };
    // Same field bounds as the desktop parser: the plist is
    // size-capped, but one field could still be most of it,
    // and exec is a command line — redact before display,
    // search or the agent surface. (The toggle rewrite
    // re-reads the file itself, so this cannot corrupt it.)
    Some(ParsedLaunchAgent {
        label: crate::bounded::truncate_chars(
            &sanitize_single_line(&label),
            crate::bounded::MAX_NAME_CHARS,
        ),
        exec: crate::bounded::truncate_chars(
            &crate::bounded::redact_cmdline(&sanitize_display(&exec)),
            crate::bounded::MAX_CMDLINE_CHARS,
        ),
        disabled: get("Disabled").and_then(|v| v.as_bool()).unwrap_or(false),
        run_at_load,
        user_name,
        comment: crate::bounded::truncate_chars(
            &sanitize_display(&comment),
            crate::bounded::MAX_NAME_CHARS,
        ),
    })
}

/// LaunchAgents directories for a home directory:
/// `(user_dir, system_dirs)`. `None` without a usable HOME.
pub fn launch_agent_dirs_from_env(home: Option<&str>) -> Option<(PathBuf, Vec<PathBuf>)> {
    let home = home.filter(|h| !h.trim().is_empty())?;
    Some((
        PathBuf::from(home).join("Library/LaunchAgents"),
        vec![
            PathBuf::from("/Library/LaunchAgents"),
            PathBuf::from("/System/Library/LaunchAgents"),
        ],
    ))
}

/// Read one launchd directory (agents or daemons) into
/// `entries`, counting malformed/oversized/unreadable plists
/// in `skipped` and cap hits in `truncated`. Bounded exactly
/// like every other startup scan.
fn read_launchd_dir(
    dir: &Path,
    source: StartupSource,
    kind: StartupKind,
    entries: &mut Vec<StartupEntry>,
    skipped: &mut usize,
    truncated: &mut bool,
) {
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    let mut in_dir = 0usize;
    for (examined, item) in read.flatten().enumerate() {
        if examined >= MAX_STARTUP_DIR_ITEMS || in_dir >= MAX_STARTUP_ENTRIES_PER_DIR {
            *truncated = true;
            break;
        }
        let path = item.path();
        if path.extension().and_then(|e| e.to_str()) != Some("plist") {
            continue;
        }
        // Bounded read: a launchd plist is small; a huge
        // (or non-regular) file is not one, whatever its name
        // says, and is never materialised whole.
        let Ok(bytes) = read_bounded_bytes(&path, MAX_PLIST_BYTES) else {
            *skipped += 1;
            continue;
        };
        in_dir += 1;
        let parsed = if kind == StartupKind::LaunchDaemon {
            parse_launch_daemon_bytes(&bytes)
        } else {
            parse_launch_agent_bytes(&bytes)
        };
        let Some(parsed) = parsed else {
            *skipped += 1;
            continue;
        };
        entries.push(StartupEntry {
            // Path is the unique key: labels can repeat across
            // directories and both copies stay listed.
            id: path.display().to_string(),
            name: parsed.label,
            comment: parsed.comment,
            exec: parsed.exec,
            icon: String::new(),
            path,
            source,
            kind,
            status: if parsed.disabled {
                StartupStatus::Disabled
            } else {
                StartupStatus::Enabled
            },
            overrides_system: false,
            only_show_in: Vec::new(),
            not_show_in: Vec::new(),
        });
    }
}

fn launchd_scan_note(skipped: usize, truncated: bool) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if skipped > 0 {
        parts.push(format!(
            "{skipped} plist{} skipped (malformed, oversized or unreadable)",
            if skipped == 1 { "" } else { "s" }
        ));
    }
    if truncated {
        parts.push(format!(
            "scan truncated at {MAX_STARTUP_ENTRIES_PER_DIR} entries per folder"
        ));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

fn sort_startup_entries(entries: &mut [StartupEntry]) {
    entries.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.path.cmp(&b.path))
    });
}

/// Scan explicit LaunchAgents directories (the testable core).
/// Unlike XDG there is no shadowing rule to apply: a user agent
/// and a system agent with the same label are both listed (the
/// user one flagged), because which one launchd honours is not
/// something this tab can claim. Malformed plists (XML or
/// binary) are counted in the scan note, never silently
/// dropped.
pub fn scan_launch_agents_in(user_dir: &Path, system_dirs: &[PathBuf]) -> StartupScan {
    let mut entries: Vec<StartupEntry> = Vec::new();
    let mut skipped = 0usize;
    let mut truncated = false;
    for dir in system_dirs {
        read_launchd_dir(
            dir,
            StartupSource::System,
            StartupKind::LaunchAgent,
            &mut entries,
            &mut skipped,
            &mut truncated,
        );
    }
    let system_labels: std::collections::HashSet<String> =
        entries.iter().map(|e| e.name.clone()).collect();
    let before = entries.len();
    read_launchd_dir(
        user_dir,
        StartupSource::User,
        StartupKind::LaunchAgent,
        &mut entries,
        &mut skipped,
        &mut truncated,
    );
    for entry in &mut entries[before..] {
        entry.overrides_system = system_labels.contains(&entry.name);
    }
    sort_startup_entries(&mut entries);
    StartupScan {
        entries,
        kind: StartupKind::LaunchAgent,
        user_dir: user_dir.to_path_buf(),
        system_dirs: system_dirs.to_vec(),
        daemon_dirs: Vec::new(),
        supported: true,
        note: launchd_scan_note(skipped, truncated),
    }
}

/// The macOS LaunchDaemon directories (boot-time services).
pub fn launch_daemon_dirs() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/Library/LaunchDaemons"),
        PathBuf::from("/System/Library/LaunchDaemons"),
    ]
}

/// Scan explicit LaunchDaemon directories (the testable
/// core). Daemons are administrator-owned and run at boot
/// (as root unless `UserName` says otherwise), so every
/// entry is read-only here; duplicate labels across the two
/// folders both stay listed, as with agents.
pub fn scan_launch_daemons_in(daemon_dirs: &[PathBuf]) -> StartupScan {
    let mut entries: Vec<StartupEntry> = Vec::new();
    let mut skipped = 0usize;
    let mut truncated = false;
    for dir in daemon_dirs {
        read_launchd_dir(
            dir,
            StartupSource::System,
            StartupKind::LaunchDaemon,
            &mut entries,
            &mut skipped,
            &mut truncated,
        );
    }
    sort_startup_entries(&mut entries);
    StartupScan {
        entries,
        kind: StartupKind::LaunchDaemon,
        user_dir: PathBuf::new(),
        system_dirs: daemon_dirs.to_vec(),
        daemon_dirs: daemon_dirs.to_vec(),
        supported: true,
        note: launchd_scan_note(skipped, truncated),
    }
}

/// The full macOS launchd scan: LaunchAgents plus
/// LaunchDaemons in one list, kind labelled per entry.
/// A label that exists as both an agent and a daemon stays
/// listed twice (they are different launchd domains); the
/// user-agent same-label flag still only compares against
/// system agents, exactly as the agent-only scan did.
pub fn scan_macos_launchd_in(
    user_dir: &Path,
    system_dirs: &[PathBuf],
    daemon_dirs: &[PathBuf],
) -> StartupScan {
    let agents = scan_launch_agents_in(user_dir, system_dirs);
    let daemons = scan_launch_daemons_in(daemon_dirs);
    let mut entries = agents.entries;
    entries.extend(daemons.entries);
    sort_startup_entries(&mut entries);
    let note = match (agents.note, daemons.note) {
        (Some(a), Some(d)) => Some(format!("{a}; daemons: {d}")),
        (Some(a), None) => Some(a),
        (None, Some(d)) => Some(format!("daemons: {d}")),
        (None, None) => None,
    };
    StartupScan {
        entries,
        kind: StartupKind::LaunchAgent,
        user_dir: user_dir.to_path_buf(),
        system_dirs: system_dirs.to_vec(),
        daemon_dirs: daemon_dirs.to_vec(),
        supported: true,
        note,
    }
}

/// Windows Startup folders from an environment lookup, so tests
/// inject values instead of mutating the process environment.
/// Returns `(user_dir, common_dir)`:
/// `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`
/// and the `%ProgramData%` equivalent. A missing/blank variable
/// yields an empty path for that scope (the scan then simply
/// finds nothing there); relative values are rejected the same
/// way, since a Startup folder is never relative to wherever
/// this process happens to run. Path segments are joined one by
/// one so the separators are the host's — this logic is tested
/// on Linux, where the same joins produce `/`-separated paths.
pub fn windows_startup_dirs_from_env(get: impl Fn(&str) -> Option<String>) -> (PathBuf, PathBuf) {
    let startup_under = |base: Option<String>| match base {
        Some(base) if !base.trim().is_empty() && Path::new(&base).is_absolute() => {
            PathBuf::from(base)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
        }
        _ => PathBuf::new(),
    };
    (
        startup_under(get("APPDATA")),
        startup_under(get("ProgramData")),
    )
}

/// Names never listed from a Windows Startup folder: Explorer's
/// own bookkeeping (`desktop.ini`, thumbnail caches) and
/// dotfiles, which on Windows are hidden/system-ish by
/// convention rather than login programs someone placed there.
/// Compared case-insensitively, as Windows file names are.
fn is_skipped_windows_startup_name(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.starts_with('.')
        || matches!(
            lower.as_str(),
            "desktop.ini" | "thumbs.db" | "ehthumbs.db" | "ehthumbs_vista.db"
        )
}

fn read_windows_startup_dir(
    dir: &Path,
    source: StartupSource,
    scope: &str,
    entries: &mut Vec<StartupEntry>,
) -> bool {
    let mut truncated = false;
    // Enabled files sit directly in the folder; disabled ones
    // are parked in its `Disabled` subfolder (this tab's
    // convention — see the module docs). Only that one
    // subfolder is looked into; other subfolders and their
    // contents are not startup entries.
    for (folder, status) in [
        (dir.to_path_buf(), StartupStatus::Enabled),
        (dir.join("Disabled"), StartupStatus::Disabled),
    ] {
        let Ok(read) = std::fs::read_dir(&folder) else {
            continue;
        };
        let mut in_folder = 0usize;
        for (examined, item) in read.flatten().enumerate() {
            if examined >= MAX_STARTUP_DIR_ITEMS || in_folder >= MAX_STARTUP_ENTRIES_PER_DIR {
                truncated = true;
                break;
            }
            let path = item.path();
            if !path.is_file() {
                continue;
            }
            in_folder += 1;
            let Some(file_name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            if is_skipped_windows_startup_name(&file_name) {
                continue;
            }
            let is_shortcut = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
            let name = path
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| file_name.clone());
            let name = crate::bounded::truncate_chars(
                &sanitize_single_line(&name),
                crate::bounded::MAX_NAME_CHARS,
            );
            // A .lnk's target is resolved for display (never
            // executed or expanded). The target and arguments
            // ride in `exec` — the command-line field the
            // agent surface withholds without its grant — so
            // `comment` stays free of paths. A shortcut whose
            // target cannot be read stays listed, labelled,
            // with the shortcut file itself as the command.
            let (comment, exec, icon) = if is_shortcut {
                match read_bounded_bytes(&path, MAX_LNK_BYTES)
                    .map_err(|_| ())
                    .and_then(|bytes| {
                        crate::startup_binary::parse_windows_shortcut(&bytes).map_err(|_| ())
                    }) {
                    Ok(shortcut) => {
                        // Windows-style quoting for display: wrap
                        // a spaced target in quotes, backslashes
                        // stay single (they are path separators,
                        // not escapes, in a Windows command line).
                        let mut command = if shortcut
                            .target
                            .chars()
                            .any(|c| c.is_whitespace() || c == '"')
                        {
                            format!("\"{}\"", shortcut.target.replace('"', "\\\""))
                        } else {
                            shortcut.target.clone()
                        };
                        if let Some(args) = &shortcut.arguments {
                            command.push(' ');
                            command.push_str(args);
                        }
                        let comment = shortcut
                            .comment
                            .as_deref()
                            .map(|c| {
                                crate::bounded::truncate_chars(
                                    &sanitize_single_line(c),
                                    crate::bounded::MAX_NAME_CHARS,
                                )
                            })
                            .filter(|c| !c.trim().is_empty())
                            .unwrap_or_else(|| "Shortcut (.lnk)".into());
                        let icon = shortcut
                            .icon_location
                            .as_deref()
                            .map(|i| {
                                crate::bounded::truncate_chars(
                                    &sanitize_single_line(i),
                                    crate::bounded::MAX_NAME_CHARS,
                                )
                            })
                            .unwrap_or_default();
                        (
                            comment,
                            crate::bounded::truncate_chars(
                                &crate::bounded::redact_cmdline(&sanitize_display(&command)),
                                crate::bounded::MAX_CMDLINE_CHARS,
                            ),
                            icon,
                        )
                    }
                    Err(()) => (
                        "Shortcut (.lnk) — target could not be read".into(),
                        crate::bounded::truncate_chars(
                            &path.display().to_string(),
                            crate::bounded::MAX_CMDLINE_CHARS,
                        ),
                        String::new(),
                    ),
                }
            } else {
                (
                    format!(
                        "File in the {} Startup folder",
                        source.label().to_ascii_lowercase()
                    ),
                    crate::bounded::truncate_chars(
                        &path.display().to_string(),
                        crate::bounded::MAX_CMDLINE_CHARS,
                    ),
                    String::new(),
                )
            };
            entries.push(StartupEntry {
                // Scope + state + file name: the same file name
                // can exist enabled and disabled, and in both
                // scopes, and every copy stays listed.
                id: format!(
                    "{scope}:{}:{file_name}",
                    if status.is_enabled() {
                        "enabled"
                    } else {
                        "disabled"
                    }
                ),
                name,
                comment,
                exec,
                icon,
                path,
                source,
                kind: StartupKind::WindowsStartupFolder,
                status,
                // Windows runs both scopes; neither shadows the
                // other, so this is never an override.
                overrides_system: false,
                only_show_in: Vec::new(),
                not_show_in: Vec::new(),
            });
        }
    }
    truncated
}

/// Scan explicit Windows Startup folders (the testable core):
/// the per-user folder and the common (all-users) folder, each
/// with its `Disabled` subfolder listed as disabled. Missing
/// folders scan as empty. Sorted by name, case-insensitively,
/// then id. The note carries the backend's limits so the UI
/// summary states them instead of implying full coverage.
pub fn scan_windows_startup_dirs(user_dir: &Path, common_dir: &Path) -> StartupScan {
    let mut entries = Vec::new();
    let truncated = read_windows_startup_dir(user_dir, StartupSource::User, "user", &mut entries)
        | read_windows_startup_dir(common_dir, StartupSource::Common, "common", &mut entries);
    entries.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    StartupScan {
        entries,
        kind: StartupKind::WindowsStartupFolder,
        user_dir: user_dir.to_path_buf(),
        system_dirs: if common_dir.as_os_str().is_empty() {
            Vec::new()
        } else {
            vec![common_dir.to_path_buf()]
        },
        daemon_dirs: Vec::new(),
        supported: true,
        // Folder-only core: the merged Windows scan composes
        // the full note (registry stats/errors) over this.
        note: truncated.then(|| {
            format!(
                "Startup folder scan truncated at \
                 {MAX_STARTUP_ENTRIES_PER_DIR} entries per folder"
            )
        }),
    }
}

/// Merge raw registry data into a Startup-folder scan: apply
/// `StartupApproved\StartupFolder` to folder entries (matched
/// by file name, case-insensitively, as Task Manager keys
/// them — a Windows-suppressed folder app stops showing
/// enabled), append the Run/RunOnce registry entries, sort
/// the whole list deterministically (name, then id), and
/// compose the scan note from folder truncation, registry
/// skips/unknown markers, and any registry read errors the
/// caller collected. Pure: the Windows FFI reader supplies
/// the raw values, tests supply fixtures.
pub fn merge_windows_registry_into_scan(
    mut scan: StartupScan,
    keys: &[WindowsRegistryKeyData],
    approved_run: &[WindowsRegistryValue],
    approved_run32: &[WindowsRegistryValue],
    approved_folder: &[WindowsRegistryValue],
    registry_notes: &[String],
) -> StartupScan {
    let mut unknown_folder = 0usize;
    for entry in &mut scan.entries {
        if entry.kind != StartupKind::WindowsStartupFolder {
            continue;
        }
        let Some(file_name) = entry
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
        else {
            continue;
        };
        let Some(state) = approved_lookup(approved_folder, &file_name) else {
            continue;
        };
        match state {
            StartupApprovedState::Disabled { .. } => {
                entry.status = StartupStatus::Disabled;
                entry.comment = crate::bounded::truncate_chars(
                    &format!("{} · {}", entry.comment, state.label()),
                    crate::bounded::MAX_NAME_CHARS,
                );
            }
            StartupApprovedState::Unknown { .. } => {
                unknown_folder += 1;
                entry.comment = crate::bounded::truncate_chars(
                    &format!("{} · {}", entry.comment, state.label()),
                    crate::bounded::MAX_NAME_CHARS,
                );
            }
            StartupApprovedState::Enabled => {}
        }
    }
    let (registry_entries, stats) =
        build_windows_registry_entries(keys, approved_run, approved_run32);
    scan.entries.extend(registry_entries);
    scan.entries.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut parts: Vec<String> = Vec::new();
    if let Some(note) = scan.note.take() {
        parts.push(note);
    }
    if stats.skipped > 0 {
        parts.push(format!(
            "{} registry value(s) skipped (unsupported type, oversized or undecodable)",
            stats.skipped
        ));
    }
    let unknown = stats.unknown_approved + unknown_folder;
    if unknown > 0 {
        parts.push(format!(
            "{unknown} StartupApproved marker(s) not recognised; state unknown"
        ));
    }
    parts.extend(registry_notes.iter().cloned());
    scan.note = if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    };
    scan
}

/// The full Windows Startup scan: Startup folders merged with
/// the registry Run/RunOnce keys and `StartupApproved` state.
/// On Windows the raw registry values come from the FFI reader
/// below (missing key = empty, errors in the scan note); on
/// other platforms the registry half is honestly absent and
/// the note says so (this entry point is only wired live on
/// Windows; elsewhere it exists for tests/hosts).
pub fn scan_windows_startup(user_dir: &Path, common_dir: &Path) -> StartupScan {
    let scan = scan_windows_startup_dirs(user_dir, common_dir);
    let mut notes: Vec<String> = Vec::new();
    if user_dir.as_os_str().is_empty() && common_dir.as_os_str().is_empty() {
        notes.push(
            "APPDATA and ProgramData are not set, so the Startup folders \
             cannot be located; registry entries only"
                .into(),
        );
    }
    #[cfg(windows)]
    {
        let (keys, run, run32, folder, mut read_notes) = windows_registry::read_all();
        notes.append(&mut read_notes);
        merge_windows_registry_into_scan(scan, &keys, &run, &run32, &folder, &notes)
    }
    #[cfg(not(windows))]
    {
        notes.push("registry Run keys are only read on Windows".into());
        merge_windows_registry_into_scan(scan, &[], &[], &[], &[], &notes)
    }
}

/// Write one `StartupApproved` value exactly as Task Manager
/// does (12-byte binary under
/// `HKCU\...\Explorer\StartupApproved\<leaf>`), leaving the
/// Run value / Startup file itself untouched.
fn write_startup_approved(leaf: &str, name: &str, enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_registry::write_approved(leaf, name, enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = (leaf, name, enabled);
        Err(
            "StartupApproved can only be written on Windows; this build is \
             not running there"
                .into(),
        )
    }
}

/// Real Windows registry reader/writer: direct `advapi32`
/// FFI, no new dependency. Enumeration is capped (values per
/// key, bytes per value), handles close via RAII, a missing
/// key reads as empty, and every other failure is returned
/// as a note for the scan instead of silently shrinking it.
/// Never run on real Windows yet — compile-checked for
/// `x86_64-pc-windows-gnu`, pure decoders tested on Linux.
#[cfg(windows)]
mod windows_registry {
    use super::{
        filetime_from_unix, StartupApprovedState, WindowsRegistryKeyData, WindowsRegistryValue,
        WindowsRunScope, MAX_REGISTRY_VALUES_PER_KEY, MAX_REGISTRY_VALUE_BYTES, REG_BINARY,
    };

    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const KEY_SET_VALUE: u32 = 0x0002;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_MORE_DATA: i32 = 234;
    const ERROR_NO_MORE_ITEMS: i32 = 259;
    /// Longest registry value name (16,383 chars) plus NUL.
    const MAX_VALUE_NAME_CHARS: usize = 16_384;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            sub_key: *const u16,
            options: u32,
            desired: u32,
            result: *mut isize,
        ) -> i32;
        fn RegCreateKeyExW(
            hkey: isize,
            sub_key: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            desired: u32,
            security: *mut core::ffi::c_void,
            result: *mut isize,
            disposition: *mut u32,
        ) -> i32;
        fn RegEnumValueW(
            hkey: isize,
            index: u32,
            value_name: *mut u16,
            name_len: *mut u32,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            hkey: isize,
            value_name: *const u16,
            reserved: u32,
            value_type: u32,
            data: *const u8,
            data_len: u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    struct RegKey(isize);
    impl Drop for RegKey {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    fn hive_and_subkey(scope: WindowsRunScope) -> (isize, &'static str) {
        let run = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        let run_once = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
        let run32 = "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run";
        let run_once32 = "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
        match scope {
            WindowsRunScope::CurrentUser => (HKEY_CURRENT_USER, run),
            WindowsRunScope::CurrentUserOnce => (HKEY_CURRENT_USER, run_once),
            WindowsRunScope::LocalMachine => (HKEY_LOCAL_MACHINE, run),
            WindowsRunScope::LocalMachineOnce => (HKEY_LOCAL_MACHINE, run_once),
            WindowsRunScope::LocalMachine32 => (HKEY_LOCAL_MACHINE, run32),
            WindowsRunScope::LocalMachineOnce32 => (HKEY_LOCAL_MACHINE, run_once32),
        }
    }

    /// Enumerate one key's values with caps. Missing key =
    /// empty, no note; any other failure = note naming the
    /// key and the Windows error code.
    fn read_key(
        hive: isize,
        sub_key: &str,
        label: &str,
    ) -> (Vec<WindowsRegistryValue>, Option<String>) {
        let sub = wide(sub_key);
        let mut handle: isize = 0;
        let rc = unsafe { RegOpenKeyExW(hive, sub.as_ptr(), 0, KEY_QUERY_VALUE, &mut handle) };
        if rc == ERROR_FILE_NOT_FOUND {
            return (Vec::new(), None);
        }
        if rc != 0 {
            return (
                Vec::new(),
                Some(format!("{label} could not be read: Windows error {rc}")),
            );
        }
        let key = RegKey(handle);
        let mut values = Vec::new();
        let mut note = None;
        let mut name_buf = vec![0u16; MAX_VALUE_NAME_CHARS];
        for index in 0..MAX_REGISTRY_VALUES_PER_KEY as u32 {
            // Probe first (no data buffer) to learn type/size.
            let mut name_len = MAX_VALUE_NAME_CHARS as u32;
            let mut value_type: u32 = 0;
            let mut data_len: u32 = 0;
            let rc = unsafe {
                RegEnumValueW(
                    key.0,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    core::ptr::null_mut(),
                    &mut value_type,
                    core::ptr::null_mut(),
                    &mut data_len,
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                return (values, note);
            }
            if rc != 0 && rc != ERROR_MORE_DATA {
                note = Some(format!(
                    "{label} enumeration stopped at value {index}: Windows error {rc}"
                ));
                return (values, note);
            }
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if data_len as usize > MAX_REGISTRY_VALUE_BYTES {
                values.push(WindowsRegistryValue {
                    name,
                    value_type,
                    data: Vec::new(),
                    oversized: true,
                });
                continue;
            }
            // Re-read with a data buffer sized from the probe.
            // A value that grew in between reports MORE_DATA;
            // record it oversized rather than guessing.
            let mut data = vec![0u8; data_len as usize];
            let mut name_len2 = MAX_VALUE_NAME_CHARS as u32;
            let mut type2: u32 = 0;
            let mut data_len2 = data_len;
            let rc = unsafe {
                RegEnumValueW(
                    key.0,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len2,
                    core::ptr::null_mut(),
                    &mut type2,
                    data.as_mut_ptr(),
                    &mut data_len2,
                )
            };
            if rc != 0 {
                values.push(WindowsRegistryValue {
                    name,
                    value_type,
                    data: Vec::new(),
                    oversized: true,
                });
                continue;
            }
            data.truncate(data_len2 as usize);
            values.push(WindowsRegistryValue {
                name: String::from_utf16_lossy(&name_buf[..name_len2 as usize]),
                value_type: type2,
                data,
                oversized: false,
            });
        }
        note = Some(format!(
            "{label} scan truncated at {MAX_REGISTRY_VALUES_PER_KEY} values"
        ));
        (values, note)
    }

    /// All Run/RunOnce scopes plus the three StartupApproved
    /// leaves, with read notes for anything that failed.
    pub fn read_all() -> (
        Vec<WindowsRegistryKeyData>,
        Vec<WindowsRegistryValue>,
        Vec<WindowsRegistryValue>,
        Vec<WindowsRegistryValue>,
        Vec<String>,
    ) {
        let mut notes = Vec::new();
        let mut keys = Vec::new();
        for scope in [
            WindowsRunScope::CurrentUser,
            WindowsRunScope::LocalMachine,
            WindowsRunScope::CurrentUserOnce,
            WindowsRunScope::LocalMachineOnce,
            WindowsRunScope::LocalMachine32,
            WindowsRunScope::LocalMachineOnce32,
        ] {
            let (hive, sub_key) = hive_and_subkey(scope);
            let (values, note) = read_key(hive, sub_key, scope.label());
            if let Some(note) = note {
                notes.push(note);
            }
            keys.push(WindowsRegistryKeyData { scope, values });
        }
        let mut approved = Vec::new();
        for leaf in ["Run", "Run32", "StartupFolder"] {
            let sub_key = format!(
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\{leaf}"
            );
            let (values, note) = read_key(
                HKEY_CURRENT_USER,
                &sub_key,
                &format!("StartupApproved\\{leaf}"),
            );
            if let Some(note) = note {
                notes.push(note);
            }
            approved.push(values);
        }
        let mut iter = approved.into_iter();
        (
            keys,
            iter.next().unwrap_or_default(),
            iter.next().unwrap_or_default(),
            iter.next().unwrap_or_default(),
            notes,
        )
    }

    pub fn write_approved(leaf: &str, name: &str, enabled: bool) -> Result<(), String> {
        let sub_key = format!(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\{leaf}"
        );
        let sub = wide(&sub_key);
        let mut handle: isize = 0;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                0,
                core::ptr::null(),
                0,
                KEY_SET_VALUE,
                core::ptr::null_mut(),
                &mut handle,
                core::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(format!(
                "could not open StartupApproved\\{leaf} for writing: Windows error {rc}"
            ));
        }
        let key = RegKey(handle);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let data = StartupApprovedState::encode(
            enabled,
            filetime_from_unix(now.as_secs() as i64, now.subsec_nanos()),
        );
        let value_name = wide(name);
        let rc = unsafe {
            RegSetValueExW(
                key.0,
                value_name.as_ptr(),
                0,
                REG_BINARY,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        if rc != 0 {
            return Err(format!(
                "could not write StartupApproved\\{leaf} value {name:?}: Windows error {rc}"
            ));
        }
        Ok(())
    }
}

fn set_windows_startup_enabled(
    entry: &StartupEntry,
    enabled: bool,
    user_dir: &Path,
) -> Result<String, String> {
    if entry.source != StartupSource::User {
        return Err(format!(
            "{} is in the common (all-users) Startup folder ({}); moving it \
             would change what starts for every user and needs administrator \
             rights, so it stays read-only here.",
            entry.name,
            entry.path.display()
        ));
    }
    // Path traversal guard, as for XDG ids: only a plain file
    // name from a directory listing may be moved.
    let Some(file_name) = entry
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
    else {
        return Err(format!(
            "refusing startup entry with no file name: {}",
            entry.path.display()
        ));
    };
    if file_name.contains('/')
        || file_name.contains('\\')
        || is_skipped_windows_startup_name(&file_name)
        || !entry.id.starts_with("user:")
        || !entry.id.ends_with(&format!(":{file_name}"))
    {
        return Err(format!("refusing suspicious startup id {:?}", entry.id));
    }
    if !entry.path.is_file() {
        return Err(format!(
            "{} no longer exists; refresh the list.",
            entry.path.display()
        ));
    }
    let parent = entry
        .path
        .parent()
        .ok_or_else(|| format!("no parent directory for {}", entry.path.display()))?;
    let in_disabled = parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("Disabled"));
    // The Startup root this entry belongs to, whichever side of
    // the Disabled subfolder it currently sits on.
    let root = if in_disabled {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    // Canonical compare (when both resolve) so a symlinked
    // Startup folder still matches, while a root elsewhere —
    // however it is spelled — is refused.
    let root_matches = if user_dir.as_os_str().is_empty() {
        true
    } else {
        match (root.canonicalize(), user_dir.canonicalize()) {
            (Ok(r), Ok(u)) => r == u,
            _ => root == user_dir,
        }
    };
    if !root_matches {
        return Err(format!(
            "{} is not in the user Startup folder ({}); refusing to move it.",
            entry.path.display(),
            user_dir.display()
        ));
    }
    let dest_dir = if enabled {
        root.to_path_buf()
    } else {
        root.join("Disabled")
    };
    let dest = dest_dir.join(&file_name);
    if dest == entry.path {
        if enabled && !entry.status.is_enabled() && !in_disabled {
            // In the Startup root yet listed Disabled: Windows
            // suppressed it in StartupApproved. Enabling means
            // rewriting that value, as Task Manager does; the
            // file itself does not move.
            write_startup_approved("StartupFolder", &file_name, true).map_err(|e| {
                format!(
                    "{} is disabled in StartupApproved and could not be \
                     re-enabled: {e}",
                    entry.name
                )
            })?;
            return Ok(format!(
                "{} enabled — rewrote its StartupApproved\\StartupFolder \
                 value (file untouched; takes effect at next login).",
                entry.name
            ));
        }
        return Ok(format!(
            "{} is already {}.",
            entry.name,
            if enabled { "enabled" } else { "disabled" }
        ));
    }
    // Never overwrite: an enabled and a disabled copy of the
    // same file name can both exist, and clobbering either
    // would destroy a program the user placed there.
    if dest.symlink_metadata().is_ok() {
        return Err(format!(
            "cannot {} {}: {} already exists, and moving would overwrite it. \
             Remove or rename one of the two files first.",
            if enabled { "enable" } else { "disable" },
            entry.name,
            dest.display()
        ));
    }
    // A planted symlink named `Disabled` must not redirect
    // the move outside the user Startup folder.
    if let Ok(meta) = dest_dir.symlink_metadata() {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to move {}: {} is a symlink, not a folder.",
                entry.name,
                dest_dir.display()
            ));
        }
    }
    std::fs::create_dir_all(&dest_dir)
        .map_err(|e| format!("cannot create {}: {e}", dest_dir.display()))?;
    // Re-check after creating the folder, immediately before
    // the rename (which would otherwise replace on Unix).
    if dest.symlink_metadata().is_ok() {
        return Err(format!(
            "cannot {} {}: {} already exists, and moving would overwrite it.",
            if enabled { "enable" } else { "disable" },
            entry.name,
            dest.display()
        ));
    }
    std::fs::rename(&entry.path, &dest).map_err(|e| {
        format!(
            "cannot move {} to {}: {e}",
            entry.path.display(),
            dest.display()
        )
    })?;
    let message = format!(
        "{} {} — moved {} to {} (takes effect at next login; the Disabled \
         subfolder is this tab's convention, not a Windows setting).",
        entry.name,
        if enabled { "enabled" } else { "disabled" },
        entry.path.display(),
        dest.display()
    );
    // A file Windows also suppressed in StartupApproved would
    // stay suppressed after the move; clear that too, and say
    // plainly if the write failed (the move already landed).
    #[cfg(windows)]
    let message = if enabled {
        let mut message = message;
        match write_startup_approved("StartupFolder", &file_name, true) {
            Ok(()) => message.push_str(" StartupApproved value set enabled."),
            Err(e) => message.push_str(&format!(
                " Warning: StartupApproved could not be updated ({e}); \
                 Windows may still suppress it."
            )),
        }
        message
    } else {
        message
    };
    Ok(message)
}

/// Set the top-level `Disabled` key of a LaunchAgent plist,
/// preserving every other byte. An existing top-level key has
/// its `<true/>`/`<false/>` flipped (duplicate top-level keys
/// are removed so the value read back is unambiguous); a
/// missing key is inserted before the root `</dict>`. Refuses
/// text that does not parse as a LaunchAgent, and a `Disabled`
/// value that is not a boolean.
pub fn set_plist_disabled(text: &str, disabled: bool) -> Result<String, String> {
    if parse_launch_agent(text).is_none() {
        return Err("not a parseable LaunchAgent plist; refusing to edit it".into());
    }
    // The parsed view is authoritative for the value type: a
    // `Disabled` key spelled with entities/CDATA still counts,
    // and a non-boolean value is refused even if the byte
    // scanner below would not recognise the key spelling.
    if let Some(dict) = parse_plist_dict(text) {
        if let Some(v) = plist_get(&dict, "Disabled") {
            if v.as_bool().is_none() {
                return Err("the Disabled key does not hold a boolean; refusing to edit it".into());
            }
        }
    }
    let want = if disabled { "<true/>" } else { "<false/>" };
    // Locate top-level <key>Disabled</key> occurrences: dict
    // depth 1 (inside the root dict, not a nested one).
    // Comments, CDATA, processing instructions and the DOCTYPE
    // are skipped as units — a `<dict>` or `</dict>` spelled
    // inside one is text, not structure, and must not move the
    // depth or become the insertion point. Tags may carry
    // attributes (`<dict …>`), as the parser allows.
    let mut occurrences: Vec<(usize, usize)> = Vec::new(); // (key start, value end)
    let mut depth = 0i32;
    let mut root_close: Option<usize> = None;
    let mut pos = 0usize;
    while pos < text.len() {
        let Some(rel) = text[pos..].find('<') else {
            break;
        };
        let at = pos + rel;
        let rest = &text[at..];
        // Skip non-element markup as a unit.
        let skip_to = if rest.starts_with("<!--") {
            rest.find("-->").map(|e| at + e + 3)
        } else if rest.starts_with("<![CDATA[") {
            rest.find("]]>").map(|e| at + e + 3)
        } else if rest.starts_with("<?") {
            rest.find("?>").map(|e| at + e + 2)
        } else if rest.starts_with("<!DOCTYPE") {
            // Closing '>' outside any [ ] internal subset.
            let mut subset = 0i32;
            let mut end = None;
            for (i, c) in rest.char_indices() {
                match c {
                    '[' => subset += 1,
                    ']' => subset -= 1,
                    '>' if subset <= 0 => {
                        end = Some(at + i + 1);
                        break;
                    }
                    _ => {}
                }
            }
            end
        } else {
            None
        };
        if let Some(next) = skip_to {
            pos = next;
            continue;
        }
        let Some(end_rel) = rest.find('>') else {
            break;
        };
        let inner = &rest[1..end_rel];
        let (inner, close) = match inner.strip_prefix('/') {
            Some(t) => (t, true),
            None => (inner, false),
        };
        let self_closing = inner.trim_end().ends_with('/');
        let name = inner.split_whitespace().next().unwrap_or("");
        let name = name.strip_suffix('/').unwrap_or(name);
        match (name, close, self_closing) {
            ("dict", false, false) => depth += 1,
            ("dict", true, _) => {
                if depth == 1 && root_close.is_none() {
                    root_close = Some(at);
                }
                depth -= 1;
            }
            ("key", false, false) if depth == 1 && rest.starts_with("<key>Disabled</key>") => {
                let after = at + "<key>Disabled</key>".len();
                let tail = text[after..].trim_start();
                let value_start = text.len() - tail.len();
                let mut value_end = None;
                for spelling in ["<true/>", "<false/>", "<true></true>", "<false></false>"] {
                    if tail.starts_with(spelling) {
                        value_end = Some(value_start + spelling.len());
                        break;
                    }
                }
                let Some(value_end) = value_end else {
                    return Err(
                        "the Disabled key does not hold a boolean; refusing to edit it".into(),
                    );
                };
                occurrences.push((at, value_end));
            }
            _ => {}
        }
        pos = at + end_rel + 1;
    }
    if occurrences.is_empty() {
        // Insert before the root dict's own close tag (found
        // structurally above), never before a `</dict>`
        // spelled inside a trailing comment/CDATA.
        let Some(root_close) = root_close else {
            return Err("plist has no root </dict>; refusing to edit it".into());
        };
        let mut out = String::with_capacity(text.len() + 48);
        out.push_str(&text[..root_close]);
        out.push_str(&format!("\t<key>Disabled</key>\n\t{want}\n"));
        out.push_str(&text[root_close..]);
        return Ok(out);
    }
    // Rewrite back to front so earlier offsets stay valid:
    // first occurrence gets the new value, duplicates are cut.
    let mut out = text.to_string();
    for (i, (key_start, value_end)) in occurrences.iter().enumerate().rev() {
        if i == 0 {
            let key_end = key_start + "<key>Disabled</key>".len();
            let between = &text[key_end..*value_end];
            let ws_len = between.len() - between.trim_start().len();
            out.replace_range(
                *key_start..*value_end,
                &format!("<key>Disabled</key>{}{want}", &between[..ws_len]),
            );
        } else {
            out.replace_range(*key_start..*value_end, "");
        }
    }
    // Verify the edit landed as intended before reporting
    // success: a spelling the scanner could not rewrite must
    // be an honest error, not a claimed toggle.
    match parse_launch_agent(&out) {
        Some(p) if p.disabled == disabled => Ok(out),
        _ => Err("could not rewrite the Disabled key unambiguously; refusing to edit it".into()),
    }
}

/// Case-insensitive substring filter over name, comment, exec
/// and id — the same fields the tab shows.
pub fn filter_startup<'a>(entries: &'a [StartupEntry], query: &str) -> Vec<&'a StartupEntry> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return entries.iter().collect();
    }
    entries
        .iter()
        .filter(|e| {
            e.name.to_ascii_lowercase().contains(&q)
                || e.comment.to_ascii_lowercase().contains(&q)
                || e.exec.to_ascii_lowercase().contains(&q)
                || e.id.to_ascii_lowercase().contains(&q)
                || e.kind.label().to_ascii_lowercase().contains(&q)
        })
        .collect()
}

/// Atomically replace `path` with `text`: unique temp file in
/// the same directory created with `create_new` (a planted
/// symlink at a predictable temp name is never followed — the
/// name is unguessable and creation fails rather than opening
/// an existing file), fsync, rename over the destination
/// (rename replaces a destination symlink itself, never its
/// target), fsync the directory. Permissions: an existing
/// regular file's mode is preserved; a new file (or a replaced
/// symlink) is owner-only `0600` on Unix, since autostart
/// overrides/plists can carry sensitive Exec/environment data.
pub(crate) fn write_atomic(path: &Path, text: &str) -> Result<(), String> {
    write_atomic_bytes(path, text.as_bytes())
}

/// [`write_atomic`] for binary content (a rewritten binary
/// plist); identical temp/rename/permission discipline.
pub(crate) fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        // Bare file name: the temp file lives beside it in cwd.
        Some(_) => Path::new("."),
        None => return Err(format!("no parent directory for {}", path.display())),
    };
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    // Preserve an existing regular file's Unix mode; anything
    // else (new file, symlink, dangling link) gets 0600.
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        match path.symlink_metadata() {
            Ok(meta) if meta.file_type().is_file() => meta.permissions().mode() & 0o777,
            _ => 0o600,
        }
    };
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut last_err = String::new();
    for _ in 0..64 {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!(
            ".{}.crabby-tmp-{}-{nanos}-{n}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("entry"),
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut file = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = e.to_string();
                continue;
            }
            Err(e) => return Err(format!("cannot create {}: {e}", tmp.display())),
        };
        // OpenOptions mode is masked by umask; set the exact
        // mode on the temp file so preserved permissions and
        // the 0600 default are what actually lands.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(mode)) {
                drop(file);
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("cannot set permissions on {}: {e}", tmp.display()));
            }
        }
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("cannot write {}: {e}", tmp.display()));
        }
        return std::fs::rename(&tmp, path)
            .map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                format!("cannot replace {}: {e}", path.display())
            })
            .and_then(|()| {
                // Durability of the rename itself (Unix; a
                // directory handle cannot be synced this way on
                // Windows, where rename is still atomic).
                #[cfg(unix)]
                {
                    if let Ok(dir_file) = std::fs::File::open(dir) {
                        let _ = dir_file.sync_all();
                    }
                }
                Ok(())
            });
    }
    Err(format!(
        "could not create a unique temp file in {}: {last_err}",
        dir.display()
    ))
}

fn set_launch_agent_enabled(
    entry: &StartupEntry,
    enabled: bool,
    user_dir: &Path,
) -> Result<String, String> {
    if entry.source != StartupSource::User {
        return Err(format!(
            "{} is a system LaunchAgent ({}); editing it needs administrator \
             rights, and copying it into your LaunchAgents folder would \
             duplicate its label, so it stays read-only here.",
            entry.name,
            entry.path.display()
        ));
    }
    // The entry must still live directly in the user's
    // LaunchAgents folder (canonicalised, so a symlinked home
    // still matches) and be a plain .plist file — a tampered
    // path outside the scanned folders is never edited.
    canonical_parent_in(&entry.path, &[user_dir])?;
    if entry.path.extension().and_then(|e| e.to_str()) != Some("plist") {
        return Err(format!(
            "refusing non-plist LaunchAgent path {}",
            entry.path.display()
        ));
    }
    if entry
        .path
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "{} is a symlink; refusing to rewrite it in place",
            entry.path.display()
        ));
    }
    let bytes = read_bounded_bytes(&entry.path, MAX_PLIST_BYTES)?;
    if bytes.starts_with(b"bplist00") {
        // Binary form is preserved: the rewrite re-encodes
        // every modelled value and verifies the result
        // parses back before it lands (startup_binary).
        let next = crate::startup_binary::set_binary_plist_disabled(&bytes, !enabled)?;
        write_atomic_bytes(&entry.path, &next)?;
    } else {
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            format!(
                "{} is not UTF-8 XML; refusing to edit it.",
                entry.path.display()
            )
        })?;
        let next = set_plist_disabled(text, !enabled)?;
        write_atomic(&entry.path, &next)?;
    }
    Ok(format!(
        "{} {} — set Disabled={} in {} (takes effect at next login).",
        entry.name,
        if enabled { "enabled" } else { "disabled" },
        !enabled,
        entry.path.display()
    ))
}

/// Toggle one registry Run entry. Only HKCU Run toggles, by
/// writing `StartupApproved\Run` exactly as Task Manager
/// does — the Run value itself is never edited or deleted, so
/// re-enabling restores the original command byte for byte.
/// HKLM (incl. 32-bit) and RunOnce entries refuse with the
/// reason. The scope and value name are re-derived from the
/// entry id and re-validated; nothing in the row is trusted.
fn set_windows_registry_enabled(entry: &StartupEntry, enabled: bool) -> Result<String, String> {
    let Some(scope) = windows_registry_scope_of(entry) else {
        return Err(format!("refusing suspicious startup id {:?}", entry.id));
    };
    if let Some(reason) = scope.read_only_reason() {
        return Err(format!(
            "{} is a {} entry; {}.",
            entry.name,
            scope.label(),
            reason
        ));
    }
    let name = entry
        .id
        .strip_prefix("registry:hkcu-run:")
        .unwrap_or_default();
    if name.is_empty()
        || name.contains('\0')
        || name.chars().count() > crate::bounded::MAX_NAME_CHARS
    {
        return Err(format!("refusing suspicious startup id {:?}", entry.id));
    }
    write_startup_approved("Run", name, enabled).map_err(|e| {
        format!(
            "could not {} {}: {e}",
            if enabled { "enable" } else { "disable" },
            entry.name
        )
    })?;
    Ok(format!(
        "{} {} — wrote StartupApproved\\Run value {name:?} (the Run value \
         itself is untouched; takes effect at next login).",
        entry.name,
        if enabled { "enabled" } else { "disabled" }
    ))
}

/// Enable or disable one entry. XDG entries write the user
/// override — never edit a system file; the override starts
/// from the winning file's current contents (so Name/Exec/Icon
/// and any vendor keys survive) with `Hidden` (and the GNOME
/// key, when present in the file) flipped. LaunchAgents flip
/// the `Disabled` key in the user's own plist; system agents
/// and LaunchDaemons refuse honestly. Windows Startup files move into or out of
/// the user folder's `Disabled` subfolder, never overwriting;
/// common-folder entries refuse honestly. Registry entries
/// toggle only for HKCU Run, via `StartupApproved`; HKLM and
/// RunOnce refuse with the reason. Returns a human
/// summary of exactly what was written or moved where.
pub fn set_startup_enabled(
    entry: &StartupEntry,
    enabled: bool,
    user_dir: &Path,
) -> Result<String, String> {
    if entry.kind == StartupKind::LaunchDaemon {
        return Err(format!(
            "{} is a LaunchDaemon ({}); it runs at boot under administrator \
             ownership, and changing it needs administrator rights and a \
             launchd reload, so it stays read-only here.",
            entry.name,
            entry.path.display()
        ));
    }
    if entry.status.is_enabled() == enabled {
        return Ok(format!(
            "{} is already {}.",
            entry.name,
            entry.status.label().to_ascii_lowercase()
        ));
    }
    if entry.kind == StartupKind::LaunchAgent {
        return set_launch_agent_enabled(entry, enabled, user_dir);
    }
    if entry.kind == StartupKind::WindowsStartupFolder {
        return set_windows_startup_enabled(entry, enabled, user_dir);
    }
    if entry.kind == StartupKind::WindowsRegistryRun {
        return set_windows_registry_enabled(entry, enabled);
    }
    // Path traversal guard: the id comes from a directory listing,
    // but refuse anything that is not a plain .desktop file name
    // before joining it onto the user dir.
    if entry.id.contains('/')
        || entry.id.contains('\\')
        || !entry.id.ends_with(".desktop")
        || entry.id.starts_with('.')
    {
        return Err(format!("refusing suspicious startup id {:?}", entry.id));
    }
    // The winning file's name must be the id being toggled,
    // and a user entry must still live directly in the user
    // autostart folder (canonicalised). A system entry's
    // directory is not known here, so for those the basename
    // match plus the bounded read are the guard; the write
    // itself only ever lands in `user_dir` under the plain id.
    if entry.path.file_name().and_then(|n| n.to_str()) != Some(entry.id.as_str()) {
        return Err(format!(
            "startup entry path {} does not match its id {:?}; refusing",
            entry.path.display(),
            entry.id
        ));
    }
    if entry.source == StartupSource::User {
        canonical_parent_in(&entry.path, &[user_dir])?;
    }
    let text = read_bounded_text(&entry.path, MAX_DESKTOP_BYTES)?;
    let mut next = set_desktop_key(&text, "Hidden", if enabled { "false" } else { "true" });
    if text.contains("X-GNOME-Autostart-enabled") {
        next = set_desktop_key(
            &next,
            "X-GNOME-Autostart-enabled",
            if enabled { "true" } else { "false" },
        );
    }
    let target = user_dir.join(&entry.id);
    // No-clobber: when the winning entry is a system file, a
    // regular file already sitting at the user-override path
    // is one the scan could not use (corrupt, oversized,
    // non-UTF-8, not a desktop entry) or one created since
    // the scan. Overwriting it would silently destroy it;
    // refuse and let the user move it aside. A symlink there
    // is replaced itself by the atomic rename (its target is
    // never written), and a user entry's own file is the
    // intended rewrite. Non-regular targets (FIFO, directory)
    // are never rename-replaced either.
    if let Ok(meta) = target.symlink_metadata() {
        let ft = meta.file_type();
        if !ft.is_file() && !ft.is_symlink() {
            return Err(format!(
                "not overwriting {}: it is not a regular file",
                target.display()
            ));
        }
        if ft.is_file() && entry.source != StartupSource::User {
            return Err(format!(
                "not overwriting {}: a user override already exists but was not \
                 readable as a startup entry (corrupt or oversized?); move it \
                 aside first",
                target.display()
            ));
        }
    }
    write_atomic(&target, &next)?;
    Ok(format!(
        "{} {} — wrote {} (takes effect at next login).",
        entry.name,
        if enabled { "enabled" } else { "disabled" },
        target.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-tm-startup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &Path, name: &str, text: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(name), text).unwrap();
    }

    const APP: &str = "[Desktop Entry]\nType=Application\nName=Sync Thing\n\
                       Comment=Keeps files in sync\nExec=sync-thing --daemon %U\n\
                       Icon=sync-thing\n";

    #[test]
    fn parses_desktop_entry_fields_and_escapes() {
        let p = parse_desktop_entry(
            "# comment\n[Desktop Entry]\nType=Application\n\
             Name[de]=Synchronisieren\nName=Sync\\sThing\n\
             Comment=Line\\none\nExec=sync --flag\nHidden=false\n\
             OnlyShowIn=GNOME;KDE;\n[X-Custom]\nName=Wrong Group\n",
        )
        .unwrap();
        assert_eq!(p.name, "Sync Thing");
        assert_eq!(p.comment, "Line\none");
        assert_eq!(p.exec, "sync --flag");
        assert!(!p.hidden);
        assert_eq!(p.only_show_in, vec!["GNOME", "KDE"]);
    }

    #[test]
    fn rejects_non_applications_and_empty_files() {
        assert!(
            parse_desktop_entry("[Desktop Entry]\nType=Link\nName=X\nURL=http://e\n").is_none()
        );
        assert!(parse_desktop_entry("[Other]\nName=X\nExec=y\n").is_none());
        assert!(parse_desktop_entry("[Desktop Entry]\nType=Application\n").is_none());
        assert!(parse_desktop_entry("").is_none());
        // Exec alone is identifiable enough (name falls back to id).
        assert!(parse_desktop_entry("[Desktop Entry]\nExec=thing\n").is_some());
    }

    #[test]
    fn set_desktop_key_preserves_other_lines_and_groups() {
        let text = "[Desktop Entry]\nType=Application\nName=Sync\nHidden=false\n\
                    Hidden=false\n[Desktop Action open]\nExec=sync open\nHidden=true\n";
        let out = set_desktop_key(text, "Hidden", "true");
        assert!(out.contains("Name=Sync\nHidden=true\n[Desktop Action open]"));
        // The action group's Hidden is untouched, duplicates gone.
        assert_eq!(out.matches("Hidden=true").count(), 2);
        assert!(!out.contains("Hidden=false"));
        // Missing key is inserted into the group, not appended to EOF.
        let out = set_desktop_key(APP, "Hidden", "true");
        let hidden_at = out.find("Hidden=true").unwrap();
        assert!(hidden_at < out.find("Exec=").unwrap());
        assert!(out.contains("Exec=sync-thing --daemon %U"));
        // No group at all: one is created.
        let out = set_desktop_key("Name=X\n", "Hidden", "true");
        assert!(out.starts_with("[Desktop Entry]\nHidden=true\n"));
    }

    // XDG autostart is the Linux/Unix backend (`scan_startup`
    // only calls this there); its colon-separated, Unix-rooted
    // values are not host paths on Windows, where the Startup
    // folder test below covers the equivalent logic.
    #[cfg(unix)]
    #[test]
    fn dirs_honour_xdg_and_ignore_relative_values() {
        let env = |k: &str| match k {
            "XDG_CONFIG_HOME" => Some("/home/u/.cfg".into()),
            "XDG_CONFIG_DIRS" => Some("/etc/xdg:/opt/xdg".into()),
            "HOME" => Some("/home/u".into()),
            _ => None,
        };
        let (user, system) = autostart_dirs_from_env(env);
        assert_eq!(user, PathBuf::from("/home/u/.cfg/autostart"));
        assert_eq!(
            system,
            vec![
                PathBuf::from("/etc/xdg/autostart"),
                PathBuf::from("/opt/xdg/autostart")
            ]
        );
        let env = |k: &str| match k {
            "XDG_CONFIG_HOME" => Some("relative/cfg".into()),
            "HOME" => Some("/home/u".into()),
            _ => None,
        };
        let (user, system) = autostart_dirs_from_env(env);
        assert_eq!(user, PathBuf::from("/home/u/.config/autostart"));
        assert_eq!(system, vec![PathBuf::from("/etc/xdg/autostart")]);
    }

    #[test]
    fn scan_applies_user_shadowing_and_status() {
        let base = temp_dir("scan");
        let (user, sys) = (base.join("user"), base.join("sys"));
        write(&sys, "sync.desktop", APP);
        write(
            &sys,
            "chat.desktop",
            "[Desktop Entry]\nType=Application\nName=Chat\nExec=chat\n",
        );
        // User override disables the system sync entry.
        write(
            &user,
            "sync.desktop",
            "[Desktop Entry]\nType=Application\nName=Sync Thing\nExec=sync-thing\nHidden=true\n",
        );
        write(
            &user,
            "mine.desktop",
            "[Desktop Entry]\nType=Application\nName=My Script\nExec=/home/u/script.sh\nX-GNOME-Autostart-enabled=false\n",
        );
        write(&user, "notes.txt", "not a desktop file");
        write(&sys, "broken.desktop", "garbage");
        let scan = scan_startup_in(&user, std::slice::from_ref(&sys));
        assert!(scan.supported);
        assert_eq!(scan.entries.len(), 3);
        // Sorted by name: Chat, My Script, Sync Thing.
        assert_eq!(scan.entries[0].name, "Chat");
        assert_eq!(scan.entries[0].status, StartupStatus::Enabled);
        assert_eq!(scan.entries[0].source, StartupSource::System);
        assert_eq!(scan.entries[1].status, StartupStatus::Disabled);
        let sync = &scan.entries[2];
        assert_eq!(sync.status, StartupStatus::Disabled);
        assert_eq!(sync.source, StartupSource::User);
        assert!(sync.overrides_system);
        assert_eq!(scan.enabled_count(), 1);
        assert_eq!(scan.summary_label(), "3 startup apps · 1 enabled");
        assert_eq!(filter_startup(&scan.entries, "sync").len(), 1);
        assert_eq!(filter_startup(&scan.entries, "CHAT").len(), 1);
        assert_eq!(filter_startup(&scan.entries, "").len(), 3);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn disable_system_entry_writes_user_override_then_enable_flips_it() {
        let base = temp_dir("toggle");
        let (user, sys) = (base.join("user"), base.join("sys"));
        write(&sys, "sync.desktop", APP);
        let scan = scan_startup_in(&user, std::slice::from_ref(&sys));
        let entry = scan.entries[0].clone();
        let msg = set_startup_enabled(&entry, false, &user).unwrap();
        assert!(msg.contains("disabled"), "{msg}");
        // System file untouched; override carries the original keys.
        assert_eq!(
            std::fs::read_to_string(sys.join("sync.desktop")).unwrap(),
            APP
        );
        let over = std::fs::read_to_string(user.join("sync.desktop")).unwrap();
        assert!(over.contains("Hidden=true"));
        assert!(over.contains("Exec=sync-thing --daemon %U"));
        assert!(over.contains("Icon=sync-thing"));
        let scan = scan_startup_in(&user, std::slice::from_ref(&sys));
        assert_eq!(scan.entries[0].status, StartupStatus::Disabled);
        // Enabling flips the same override back.
        let msg = set_startup_enabled(&scan.entries[0], true, &user).unwrap();
        assert!(msg.contains("enabled"), "{msg}");
        let scan = scan_startup_in(&user, std::slice::from_ref(&sys));
        assert_eq!(scan.entries[0].status, StartupStatus::Enabled);
        // No-op when already in the requested state.
        let msg = set_startup_enabled(&scan.entries[0], true, &user).unwrap();
        assert!(msg.contains("already enabled"), "{msg}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn toggle_refuses_suspicious_ids() {
        let entry = StartupEntry {
            id: "../evil.desktop".into(),
            name: "Evil".into(),
            comment: String::new(),
            exec: "evil".into(),
            icon: String::new(),
            path: PathBuf::from("/nonexistent/evil.desktop"),
            source: StartupSource::System,
            kind: StartupKind::XdgDesktop,
            status: StartupStatus::Enabled,
            overrides_system: false,
            only_show_in: Vec::new(),
            not_show_in: Vec::new(),
        };
        let err = set_startup_enabled(&entry, false, Path::new("/tmp")).unwrap_err();
        assert!(err.contains("refusing"), "{err}");
    }

    #[test]
    fn empty_and_unsupported_scans_explain_themselves() {
        let base = temp_dir("empty");
        let scan = scan_startup_in(&base.join("user"), &[base.join("sys")]);
        assert!(scan.entries.is_empty());
        assert!(scan.empty_message().contains("No autostart entries"));
        assert!(scan.empty_message().contains("autostart"));
        let unsupported = StartupScan {
            supported: false,
            note: Some("no backend".into()),
            ..Default::default()
        };
        assert_eq!(unsupported.summary_label(), "no backend");
        assert_eq!(unsupported.empty_message(), "no backend");
        let _ = std::fs::remove_dir_all(&base);
    }
    const AGENT: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
        <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
        \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
        <plist version=\"1.0\">\n<dict>\n\
        \t<key>Label</key>\n\t<string>com.example.CloudSync</string>\n\
        \t<key>ProgramArguments</key>\n\t<array>\n\
        \t\t<string>/Applications/Cloud Sync.app/Contents/MacOS/sync</string>\n\
        \t\t<string>--daemon</string>\n\t</array>\n\
        \t<key>RunAtLoad</key>\n\t<true/>\n\
        \t<key>KeepAlive</key>\n\t<dict><key>NetworkState</key><true/></dict>\n\
        </dict>\n</plist>\n";

    #[test]
    fn parses_launch_agent_label_exec_and_triggers() {
        let p = parse_launch_agent(AGENT).unwrap();
        assert_eq!(p.label, "com.example.CloudSync");
        assert_eq!(
            p.exec,
            "\"/Applications/Cloud Sync.app/Contents/MacOS/sync\" --daemon"
        );
        assert!(p.run_at_load);
        assert!(!p.disabled);
        assert_eq!(p.comment, "runs at login · kept alive (conditional)");
        // Program-only, interval + calendar + session, entities.
        let p = parse_launch_agent(
            "<plist><dict><key>Label</key><string>com.example.T&amp;T</string>\
             <key>Program</key><string>/usr/local/bin/tt</string>\
             <key>StartInterval</key><integer>3600</integer>\
             <key>Disabled</key><true/>\
             <key>LimitLoadToSessionType</key><string>Aqua</string>\
             </dict></plist>",
        )
        .unwrap();
        assert_eq!(p.label, "com.example.T&T");
        assert_eq!(p.exec, "/usr/local/bin/tt");
        assert!(p.disabled);
        assert_eq!(p.comment, "every 1h · session: Aqua");
        // No trigger at all is on-demand, never "runs at login".
        let p = parse_launch_agent(
            "<plist><dict><key>Label</key><string>com.example.Idle</string>\
             <key>Program</key><string>/bin/idle</string></dict></plist>",
        )
        .unwrap();
        assert_eq!(p.comment, "on demand — does not run at login");
        // No Label / malformed / non-dict root / trailing junk.
        assert!(parse_launch_agent(
            "<plist><dict><key>Program</key>\
            <string>/bin/x</string></dict></plist>"
        )
        .is_none());
        assert!(parse_launch_agent("<plist><dict><key>Label</key>").is_none());
        assert!(parse_launch_agent("<plist><array/></plist>").is_none());
        assert!(parse_launch_agent(&format!("{AGENT}junk")).is_none());
        assert!(parse_launch_agent("bplist00 garbage").is_none());
    }

    #[test]
    fn leap5_launch_agent_exec_redacted_and_fields_bounded() {
        // ProgramArguments is a command line: credential values
        // must not reach display/search/agent, exactly like the
        // desktop Exec path already guaranteed.
        let long_label = "x".repeat(5000);
        let text = format!(
            "<plist><dict><key>Label</key><string>{long_label}</string>\
             <key>ProgramArguments</key><array>\
             <string>/usr/local/bin/sync</string>\
             <string>--token</string><string>secret-token-xyz</string>\
             <string>--password=hunter2</string></array>\
             </dict></plist>"
        );
        let p = parse_launch_agent(&text).unwrap();
        assert!(!p.exec.contains("secret-token-xyz"), "{}", p.exec);
        assert!(!p.exec.contains("hunter2"), "{}", p.exec);
        assert!(
            p.exec.contains("--token \u{2022}\u{2022}\u{2022}"),
            "{}",
            p.exec
        );
        assert!(p.label.chars().count() <= crate::bounded::MAX_NAME_CHARS + 1);
        assert!(p.exec.chars().count() <= crate::bounded::MAX_CMDLINE_CHARS + 1);
        assert!(p.comment.chars().count() <= crate::bounded::MAX_NAME_CHARS + 1);
    }

    #[test]
    fn plist_parser_caps_depth_and_rejects_mismatched_tags() {
        let mut deep = String::from("<plist>");
        for _ in 0..64 {
            deep.push_str("<array>");
        }
        assert!(parse_plist_dict(&deep).is_none());
        assert!(
            parse_plist_dict("<plist><dict><key>A</key><string>x</array></dict></plist>").is_none()
        );
        // CDATA and numeric entities decode.
        let dict = parse_plist_dict(
            "<plist><dict><key>Label</key>\
             <string><![CDATA[com.example.A&B]]></string>\
             <key>Note</key><string>&#65;&#x42;</string></dict></plist>",
        )
        .unwrap();
        assert_eq!(
            plist_get(&dict, "Label").and_then(|v| v.as_str()),
            Some("com.example.A&B")
        );
        assert_eq!(
            plist_get(&dict, "Note").and_then(|v| v.as_str()),
            Some("AB")
        );
    }

    #[test]
    fn scan_launch_agents_lists_both_copies_and_counts_skips() {
        let base = temp_dir("agents");
        let (user, sys) = (base.join("user"), base.join("sys"));
        write(&user, "com.example.CloudSync.plist", AGENT);
        write(
            &sys,
            "com.example.CloudSync.plist",
            "<plist><dict><key>Label</key><string>com.example.CloudSync</string>\
             <key>Program</key><string>/usr/local/bin/sync</string>\
             <key>RunAtLoad</key><true/></dict></plist>",
        );
        write(
            &sys,
            "com.apple.thing.plist",
            "<plist><dict><key>Label</key><string>com.apple.thing</string>\
             <key>Program</key><string>/usr/libexec/thing</string>\
             <key>Disabled</key><true/></dict></plist>",
        );
        write(&user, "binary.plist", "bplist00\u{0}\u{1}binary");
        write(&user, "broken.plist", "<plist><dict>");
        write(&user, "notes.txt", "not a plist");
        let scan = scan_launch_agents_in(&user, std::slice::from_ref(&sys));
        assert!(scan.supported);
        assert_eq!(scan.kind, StartupKind::LaunchAgent);
        // Both CloudSync copies stay listed; nothing is shadowed away.
        assert_eq!(scan.entries.len(), 3);
        assert_eq!(scan.enabled_count(), 2);
        let user_sync = scan
            .entries
            .iter()
            .find(|e| e.source == StartupSource::User)
            .unwrap();
        assert!(user_sync.overrides_system);
        assert!(user_sync.can_toggle());
        let apple = scan
            .entries
            .iter()
            .find(|e| e.name == "com.apple.thing")
            .unwrap();
        assert_eq!(apple.status, StartupStatus::Disabled);
        assert!(!apple.can_toggle());
        // Binary + broken counted in the note and the summary.
        let note = scan.note.clone().unwrap();
        assert!(note.contains("2 plists skipped"), "{note}");
        assert!(scan.summary_label().contains("2 plists skipped"));
        assert_eq!(filter_startup(&scan.entries, "cloudsync").len(), 2);
        // Empty scan explains itself; Login Items stay unshown.
        let empty = scan_launch_agents_in(&base.join("none"), &[]);
        assert!(empty.empty_message().contains("No LaunchAgents"));
        assert!(empty.empty_message().contains("Login Items are not shown"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn parse_launch_daemon_reports_boot_and_run_as() {
        let root = parse_launch_daemon(
            "<plist><dict><key>Label</key><string>com.example.helper</string>\
             <key>Program</key><string>/Library/PrivilegedHelperTools/helper</string>\
             <key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>",
        )
        .unwrap();
        assert_eq!(root.user_name, None);
        assert!(root.comment.contains("runs at boot"), "{}", root.comment);
        assert!(root.comment.contains("as root"), "{}", root.comment);
        assert!(!root.comment.contains("login"), "{}", root.comment);
        let named = parse_launch_daemon(
            "<plist><dict><key>Label</key><string>com.example.backup</string>\
             <key>Program</key><string>/usr/local/libexec/backup</string>\
             <key>UserName</key><string>_backup</string>\
             <key>StartCalendarInterval</key><dict><key>Hour</key><integer>3</integer></dict>\
             </dict></plist>",
        )
        .unwrap();
        assert_eq!(named.user_name.as_deref(), Some("_backup"));
        assert!(
            named.comment.contains("as user _backup"),
            "{}",
            named.comment
        );
        // No trigger at all: on demand at boot, identity still named.
        let idle = parse_launch_daemon(
            "<plist><dict><key>Label</key><string>com.example.idle</string>\
             <key>Program</key><string>/usr/local/libexec/idle</string></dict></plist>",
        )
        .unwrap();
        assert_eq!(idle.comment, "on demand — does not run at boot · as root");
        // Agents keep login wording and ignore UserName.
        let agent = parse_launch_agent(
            "<plist><dict><key>Label</key><string>com.example.agent</string>\
             <key>Program</key><string>/bin/agent</string>\
             <key>UserName</key><string>someone</string>\
             <key>RunAtLoad</key><true/></dict></plist>",
        )
        .unwrap();
        assert_eq!(agent.user_name, None);
        assert_eq!(agent.comment, "runs at login");
        // Hostile UserName is sanitised like every display field.
        let hostile = parse_launch_daemon(
            "<plist><dict><key>Label</key><string>com.example.x</string>\
             <key>Program</key><string>/bin/x</string>\
             <key>UserName</key><string>root\u{202e}evil</string></dict></plist>",
        )
        .unwrap();
        assert!(!hostile.comment.contains('\u{202e}'), "{}", hostile.comment);
    }

    #[test]
    fn scan_launch_daemons_and_merged_macos_scan() {
        let base = temp_dir("daemons");
        let (user, sys, daemons, sys_daemons) = (
            base.join("user"),
            base.join("sys"),
            base.join("daemons"),
            base.join("sys-daemons"),
        );
        write(&user, "com.example.CloudSync.plist", AGENT);
        write(
            &daemons,
            "com.example.CloudSync.plist",
            "<plist><dict><key>Label</key><string>com.example.CloudSync</string>\
             <key>Program</key><string>/Library/PrivilegedHelperTools/sync</string>\
             <key>RunAtLoad</key><true/></dict></plist>",
        );
        write(
            &daemons,
            "com.example.vpn.plist",
            "<plist><dict><key>Label</key><string>com.example.vpn</string>\
             <key>Program</key><string>/usr/local/libexec/vpn</string>\
             <key>Disabled</key><true/></dict></plist>",
        );
        write(&sys_daemons, "broken.plist", "<plist><dict>");
        write(&daemons, "notes.txt", "not a plist");

        let scan = scan_launch_daemons_in(&[daemons.clone(), sys_daemons.clone()]);
        assert_eq!(scan.kind, StartupKind::LaunchDaemon);
        assert_eq!(scan.entries.len(), 2);
        assert_eq!(scan.enabled_count(), 1);
        assert!(scan.entries.iter().all(|e| !e.can_toggle()));
        assert!(scan
            .entries
            .iter()
            .all(|e| e.kind == StartupKind::LaunchDaemon));
        let note = scan.note.clone().unwrap();
        assert!(note.contains("1 plist skipped"), "{note}");
        assert_eq!(filter_startup(&scan.entries, "launchdaemon").len(), 2);
        let empty = scan_launch_daemons_in(&[base.join("none")]);
        assert!(empty.empty_message().contains("No LaunchDaemons"));
        assert!(empty.empty_message().contains("Login Items are not shown"));

        // Merged: same label as agent and daemon both listed,
        // kinds distinct, daemon never flagged as an override.
        let merged = scan_macos_launchd_in(
            &user,
            std::slice::from_ref(&sys),
            &[daemons.clone(), sys_daemons.clone()],
        );
        assert_eq!(merged.entries.len(), 3);
        assert_eq!(merged.daemon_dirs.len(), 2);
        let sync: Vec<_> = merged
            .entries
            .iter()
            .filter(|e| e.name == "com.example.CloudSync")
            .collect();
        assert_eq!(sync.len(), 2);
        assert!(sync.iter().any(|e| e.kind == StartupKind::LaunchAgent));
        let daemon = sync
            .iter()
            .find(|e| e.kind == StartupKind::LaunchDaemon)
            .unwrap();
        assert!(!daemon.overrides_system);
        assert!(
            daemon.comment.contains("runs at boot"),
            "{}",
            daemon.comment
        );
        let note = merged.note.clone().unwrap();
        assert!(note.contains("daemons: 1 plist skipped"), "{note}");
        // Empty merged scan names every folder it looked in.
        let empty = scan_macos_launchd_in(&base.join("u2"), &[], &[base.join("d2")]);
        let msg = empty.empty_message();
        assert!(msg.contains("No LaunchAgents or LaunchDaemons"), "{msg}");
        assert!(msg.contains("Login Items are not shown"), "{msg}");
        assert_eq!(
            launch_daemon_dirs(),
            vec![
                PathBuf::from("/Library/LaunchDaemons"),
                PathBuf::from("/System/Library/LaunchDaemons")
            ]
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn toggle_launch_daemon_refuses_and_file_untouched() {
        let base = temp_dir("daemon-toggle");
        let daemons = base.join("daemons");
        write(
            &daemons,
            "com.example.helper.plist",
            "<plist><dict><key>Label</key><string>com.example.helper</string>\
             <key>Program</key><string>/Library/PrivilegedHelperTools/helper</string>\
             <key>RunAtLoad</key><true/></dict></plist>",
        );
        let scan = scan_launch_daemons_in(std::slice::from_ref(&daemons));
        let entry = scan.entries[0].clone();
        let before = std::fs::read_to_string(daemons.join("com.example.helper.plist")).unwrap();
        for enabled in [false, true] {
            let err = set_startup_enabled(&entry, enabled, &base).unwrap_err();
            assert!(err.contains("LaunchDaemon"), "{err}");
            assert!(err.contains("read-only"), "{err}");
        }
        assert_eq!(
            std::fs::read_to_string(daemons.join("com.example.helper.plist")).unwrap(),
            before
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn toggle_user_launch_agent_flips_disabled_and_system_refuses() {
        let base = temp_dir("agent-toggle");
        let (user, sys) = (base.join("user"), base.join("sys"));
        write(&user, "com.example.CloudSync.plist", AGENT);
        write(
            &sys,
            "com.apple.thing.plist",
            "<plist><dict><key>Label</key><string>com.apple.thing</string>\
             <key>Program</key><string>/usr/libexec/thing</string></dict></plist>",
        );
        let scan = scan_launch_agents_in(&user, std::slice::from_ref(&sys));
        let mine = scan
            .entries
            .iter()
            .find(|e| e.source == StartupSource::User)
            .unwrap()
            .clone();
        let msg = set_startup_enabled(&mine, false, &user).unwrap();
        assert!(msg.contains("Disabled=true"), "{msg}");
        let text = std::fs::read_to_string(user.join("com.example.CloudSync.plist")).unwrap();
        // Everything else preserved byte-for-byte.
        assert!(text.contains("<key>RunAtLoad</key>\n\t<true/>"));
        assert!(text.contains("com.example.CloudSync"));
        let scan = scan_launch_agents_in(&user, std::slice::from_ref(&sys));
        let mine = scan
            .entries
            .iter()
            .find(|e| e.source == StartupSource::User)
            .unwrap()
            .clone();
        assert_eq!(mine.status, StartupStatus::Disabled);
        let msg = set_startup_enabled(&mine, true, &user).unwrap();
        assert!(msg.contains("Disabled=false"), "{msg}");
        // System agent refuses and its file is untouched.
        let before = std::fs::read_to_string(sys.join("com.apple.thing.plist")).unwrap();
        let apple = scan
            .entries
            .iter()
            .find(|e| e.source == StartupSource::System)
            .unwrap()
            .clone();
        let err = set_startup_enabled(&apple, false, &user).unwrap_err();
        assert!(err.contains("read-only"), "{err}");
        assert_eq!(
            std::fs::read_to_string(sys.join("com.apple.thing.plist")).unwrap(),
            before
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn binary_launch_agent_scans_and_toggles_in_binary_form() {
        let base = temp_dir("agent-binary");
        let (user, sys) = (base.join("user"), base.join("sys"));
        std::fs::create_dir_all(&user).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        let dict = vec![
            (
                "Label".into(),
                PlistValue::String("com.example.BinarySync".into()),
            ),
            (
                "ProgramArguments".into(),
                PlistValue::Array(vec![
                    PlistValue::String("/usr/local/bin/binary-sync".into()),
                    PlistValue::String("--token=secret".into()),
                ]),
            ),
            ("RunAtLoad".into(), PlistValue::Bool(true)),
            ("Blob".into(), PlistValue::Data(vec![9, 8, 7])),
        ];
        let bytes = crate::startup_binary::write_binary_plist_dict(&dict).unwrap();
        std::fs::write(user.join("com.example.BinarySync.plist"), &bytes).unwrap();
        let scan = scan_launch_agents_in(&user, std::slice::from_ref(&sys));
        assert_eq!(scan.entries.len(), 1, "{:?}", scan.note);
        let entry = scan.entries[0].clone();
        assert_eq!(entry.name, "com.example.BinarySync");
        assert_eq!(entry.status, StartupStatus::Enabled);
        assert!(entry.comment.contains("runs at login"), "{}", entry.comment);
        // Exec is redacted like the XML path.
        assert!(entry.exec.contains("binary-sync"), "{}", entry.exec);
        assert!(!entry.exec.contains("secret"), "{}", entry.exec);
        // Toggle: still binary, Disabled flipped, Blob kept.
        let msg = set_startup_enabled(&entry, false, &user).unwrap();
        assert!(msg.contains("Disabled=true"), "{msg}");
        let after = std::fs::read(user.join("com.example.BinarySync.plist")).unwrap();
        assert!(after.starts_with(b"bplist00"));
        let parsed = crate::startup_binary::parse_binary_plist_dict(&after).unwrap();
        assert_eq!(
            parsed.iter().find(|(k, _)| k == "Blob").map(|(_, v)| v),
            Some(&PlistValue::Data(vec![9, 8, 7]))
        );
        let scan = scan_launch_agents_in(&user, std::slice::from_ref(&sys));
        assert_eq!(scan.entries[0].status, StartupStatus::Disabled);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_scan_resolves_lnk_target_into_exec_not_comment() {
        // Minimal MS-SHLLINK file: LinkInfo Unicode local
        // base + suffix, StringData name/arguments.
        fn push_u16(out: &mut Vec<u8>, v: u16) {
            out.extend_from_slice(&v.to_le_bytes());
        }
        fn push_u32(out: &mut Vec<u8>, v: u32) {
            out.extend_from_slice(&v.to_le_bytes());
        }
        fn utf16z(s: &str) -> Vec<u8> {
            let mut out = Vec::new();
            for unit in s.encode_utf16().chain(std::iter::once(0)) {
                push_u16(&mut out, unit);
            }
            out
        }
        let base_u = utf16z(r"C:\Program Files\Sync");
        let suffix_u = utf16z("sync.exe");
        let header = 0x24usize;
        let base_off = header + 1;
        let suffix_off = base_off + base_u.len();
        let link_info_size = suffix_off + suffix_u.len();
        let mut bytes = Vec::new();
        push_u32(&mut bytes, 76);
        bytes.extend_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46,
        ]);
        // HasLinkInfo | HasName | HasArguments | IsUnicode.
        push_u32(&mut bytes, 0x02 | 0x04 | 0x20 | 0x80);
        push_u32(&mut bytes, 0);
        bytes.extend_from_slice(&[0u8; 24]);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 1);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, link_info_size as u32);
        push_u32(&mut bytes, header as u32);
        push_u32(&mut bytes, 0b01);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, header as u32);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, header as u32);
        push_u32(&mut bytes, base_off as u32);
        push_u32(&mut bytes, suffix_off as u32);
        bytes.push(0);
        bytes.extend_from_slice(&base_u);
        bytes.extend_from_slice(&suffix_u);
        for value in ["Sync Thing", "--daemon --token=secret"] {
            let units: Vec<u16> = value.encode_utf16().collect();
            push_u16(&mut bytes, units.len() as u16);
            for unit in units {
                push_u16(&mut bytes, unit);
            }
        }
        push_u32(&mut bytes, 0);

        let base = temp_dir("win-lnk");
        let (user, common) = (base.join("user"), base.join("common"));
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(user.join("Sync Thing.lnk"), &bytes).unwrap();
        let scan = scan_windows_startup_dirs(&user, &common);
        assert_eq!(scan.entries.len(), 1);
        let entry = &scan.entries[0];
        assert_eq!(entry.comment, "Sync Thing");
        assert!(
            entry.exec.contains(r"C:\Program Files\Sync\sync.exe"),
            "{}",
            entry.exec
        );
        assert!(entry.exec.contains("--daemon"), "{}", entry.exec);
        // Arguments are redacted, and no path rides in the
        // comment the agent surface shows without a grant.
        assert!(!entry.exec.contains("secret"), "{}", entry.exec);
        assert!(
            !entry.comment.contains("Program Files"),
            "{}",
            entry.comment
        );
        // Folder-only core: no caveat note when nothing was
        // truncated (the merged scan composes registry notes).
        assert_eq!(scan.note, None);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn set_plist_disabled_handles_nested_and_duplicate_keys() {
        // A nested Disabled (inside KeepAlive) is not the switch.
        let text = "<plist><dict><key>Label</key><string>com.example.X</string>\
                    <key>KeepAlive</key><dict><key>Disabled</key><false/></dict>\
                    </dict></plist>";
        let out = set_plist_disabled(text, true).unwrap();
        assert!(parse_launch_agent(&out).unwrap().disabled);
        assert!(out.contains("<dict><key>Disabled</key><false/></dict>"));
        // Duplicate top-level keys collapse to one unambiguous value.
        let text = "<plist><dict><key>Label</key><string>com.example.X</string>\
                    <key>Disabled</key><true/><key>Disabled</key><false/>\
                    </dict></plist>";
        let out = set_plist_disabled(text, true).unwrap();
        assert_eq!(out.matches("<key>Disabled</key>").count(), 1);
        assert!(parse_launch_agent(&out).unwrap().disabled);
        // Non-boolean Disabled and unparseable text refuse.
        let text = "<plist><dict><key>Label</key><string>com.example.X</string>\
                    <key>Disabled</key><string>yes</string></dict></plist>";
        assert!(set_plist_disabled(text, true).is_err());
        assert!(set_plist_disabled("not a plist", true).is_err());
    }

    #[test]
    fn launch_agent_dirs_need_a_home() {
        let (user, system) = launch_agent_dirs_from_env(Some("/Users/u")).unwrap();
        assert_eq!(user, PathBuf::from("/Users/u/Library/LaunchAgents"));
        assert_eq!(
            system,
            vec![
                PathBuf::from("/Library/LaunchAgents"),
                PathBuf::from("/System/Library/LaunchAgents")
            ]
        );
        assert!(launch_agent_dirs_from_env(None).is_none());
        assert!(launch_agent_dirs_from_env(Some("  ")).is_none());
    }

    #[test]
    fn leap5_toggle_refuses_to_clobber_corrupt_user_override() {
        let base = temp_dir("corrupt-override");
        let (user, sys) = (base.join("user"), base.join("sys"));
        write(
            &sys,
            "sync.desktop",
            "[Desktop Entry]\nType=Application\nName=Sync\nExec=sync\n",
        );
        // A user override the scan cannot parse: the system
        // entry wins the listing, but toggling must not
        // silently destroy the unreadable override.
        write(&user, "sync.desktop", "not a desktop file at all");
        let scan = scan_startup_in(&user, std::slice::from_ref(&sys));
        assert_eq!(scan.entries.len(), 1);
        assert_eq!(scan.entries[0].source, StartupSource::System);
        let err = set_startup_enabled(&scan.entries[0], false, &user).unwrap_err();
        assert!(err.contains("not overwriting"), "{err}");
        assert_eq!(
            std::fs::read_to_string(user.join("sync.desktop")).unwrap(),
            "not a desktop file at all"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn leap5_set_plist_disabled_ignores_markup_in_comments_and_cdata() {
        // `</dict>`/`Disabled` spelled inside comments and
        // CDATA are text, not structure: insertion must land
        // in the root dict and read back disabled.
        let text = "<plist><dict>\
            <key>Label</key><string>com.example.X</string>\
            <key>Note</key><string><![CDATA[</dict><key>Disabled</key><false/>]]></string>\
            <!-- </dict> <key>Disabled</key><false/> -->\
            </dict></plist><!-- </dict> -->";
        let out = set_plist_disabled(text, true).unwrap();
        assert!(parse_launch_agent(&out).unwrap().disabled, "{out}");
        // Nested dict with attributes must not be mistaken
        // for the root: its Disabled is not the top-level key.
        let text = "<plist><dict><key>Label</key><string>com.example.X</string>\
            <key>KeepAlive</key><dict data-x=\"1\"><key>Disabled</key><false/></dict>\
            </dict></plist>";
        let out = set_plist_disabled(text, true).unwrap();
        assert!(parse_launch_agent(&out).unwrap().disabled, "{out}");
        assert!(
            out.contains("<dict data-x=\"1\"><key>Disabled</key><false/></dict>"),
            "{out}"
        );
        // Entity-spelled key with a non-boolean value refuses.
        let text = "<plist><dict><key>Label</key><string>com.example.X</string>\
            <key>Dis&#97;bled</key><string>yes</string></dict></plist>";
        assert!(set_plist_disabled(text, true).is_err());
    }

    #[test]
    fn scan_windows_startup_dirs_lists_scopes_and_disabled() {
        let base = temp_dir("win-scan");
        let (user, common) = (base.join("user"), base.join("common"));
        write(&user, "Sync Thing.lnk", "fake shortcut bytes");
        write(&user, "helper.bat", "@echo off\n");
        write(&user.join("Disabled"), "Old App.lnk", "fake shortcut bytes");
        write(&common, "Company Agent.exe", "fake exe");
        write(
            &common.join("Disabled"),
            "Retired.lnk",
            "fake shortcut bytes",
        );
        // Explorer bookkeeping and dotfiles are not entries.
        write(&user, "desktop.ini", "[.ShellClassInfo]\n");
        write(&common, "Desktop.INI", "[.ShellClassInfo]\n");
        write(&user, "Thumbs.db", "cache");
        write(&user, ".hidden", "hidden");
        // Other subfolders are not looked into.
        write(&user.join("Stuff"), "Nested.lnk", "fake shortcut bytes");
        let scan = scan_windows_startup_dirs(&user, &common);
        assert!(scan.supported);
        assert_eq!(scan.kind, StartupKind::WindowsStartupFolder);
        assert_eq!(scan.user_dir, user);
        assert_eq!(scan.system_dirs, vec![common.clone()]);
        assert_eq!(scan.entries.len(), 5, "{:?}", scan.entries);
        assert_eq!(scan.enabled_count(), 3);
        let by_id = |id: &str| scan.entries.iter().find(|e| e.id == id).unwrap();
        let sync = by_id("user:enabled:Sync Thing.lnk");
        assert_eq!(sync.name, "Sync Thing");
        assert_eq!(sync.source, StartupSource::User);
        assert_eq!(sync.source.label(), "User");
        assert_eq!(sync.status, StartupStatus::Enabled);
        assert!(sync.can_toggle());
        // These are not real .lnk bytes: the entry stays
        // listed, labelled unreadable, with the shortcut
        // file itself as the command — no invented target.
        assert_eq!(sync.exec, user.join("Sync Thing.lnk").display().to_string());
        assert!(
            sync.comment.contains("target could not be read"),
            "{}",
            sync.comment
        );
        let old = by_id("user:disabled:Old App.lnk");
        assert_eq!(old.status, StartupStatus::Disabled);
        assert_eq!(old.path, user.join("Disabled").join("Old App.lnk"));
        let agent = by_id("common:enabled:Company Agent.exe");
        assert_eq!(agent.source, StartupSource::Common);
        assert_eq!(agent.source.label(), "Common");
        assert!(!agent.can_toggle());
        assert_eq!(
            by_id("common:disabled:Retired.lnk").status,
            StartupStatus::Disabled
        );
        assert!(!scan.entries.iter().any(|e| e.name.contains("desktop")));
        assert_eq!(scan.note, None, "folder-only scan, nothing truncated");
        assert!(scan.summary_label().contains("5 startup apps · 3 enabled"));
        // Missing folders scan as empty and explain themselves.
        let empty = scan_windows_startup_dirs(&base.join("no-user"), &base.join("no-common"));
        assert!(empty.entries.is_empty());
        assert!(empty
            .empty_message()
            .contains("No Startup folder or registry Run/RunOnce entries"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_startup_dirs_come_from_appdata_and_programdata() {
        // Host-absolute roots: `/Users/u` is not absolute on
        // Windows (no drive), so it is rightly rejected there.
        #[cfg(windows)]
        let (appdata, program_data) = (r"C:\Users\u\AppData\Roaming", r"C:\ProgramData");
        #[cfg(not(windows))]
        let (appdata, program_data) = ("/Users/u/AppData/Roaming", "/ProgramData");
        let env = |k: &str| match k {
            "APPDATA" => Some(appdata.into()),
            "ProgramData" => Some(program_data.into()),
            _ => None,
        };
        let startup_under = |base: &str| {
            PathBuf::from(base)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
        };
        let (user, common) = windows_startup_dirs_from_env(env);
        assert_eq!(user, startup_under(appdata));
        assert_eq!(common, startup_under(program_data));
        // Missing or relative values locate nothing for that scope.
        let (user, common) = windows_startup_dirs_from_env(|_| None);
        assert!(user.as_os_str().is_empty() && common.as_os_str().is_empty());
        let env = |k: &str| match k {
            "APPDATA" => Some("relative/Roaming".into()),
            _ => None,
        };
        assert!(windows_startup_dirs_from_env(env).0.as_os_str().is_empty());
    }

    #[test]
    fn toggle_windows_user_entry_moves_into_and_out_of_disabled() {
        let base = temp_dir("win-toggle");
        let (user, common) = (base.join("user"), base.join("common"));
        write(&user, "Sync Thing.lnk", "shortcut-bytes");
        let scan = scan_windows_startup_dirs(&user, &common);
        let entry = scan.entries[0].clone();
        // Disable creates Disabled/ and moves the file there.
        let msg = set_startup_enabled(&entry, false, &user).unwrap();
        assert!(msg.contains("disabled"), "{msg}");
        assert!(!user.join("Sync Thing.lnk").exists());
        assert_eq!(
            std::fs::read_to_string(user.join("Disabled").join("Sync Thing.lnk")).unwrap(),
            "shortcut-bytes"
        );
        let scan = scan_windows_startup_dirs(&user, &common);
        assert_eq!(scan.entries[0].status, StartupStatus::Disabled);
        assert_eq!(scan.entries[0].id, "user:disabled:Sync Thing.lnk");
        // Enable moves it back; round-trip is lossless.
        let msg = set_startup_enabled(&scan.entries[0], true, &user).unwrap();
        assert!(msg.contains("enabled"), "{msg}");
        assert_eq!(
            std::fs::read_to_string(user.join("Sync Thing.lnk")).unwrap(),
            "shortcut-bytes"
        );
        let scan = scan_windows_startup_dirs(&user, &common);
        assert_eq!(scan.entries[0].status, StartupStatus::Enabled);
        // No-op when already in the requested state.
        let msg = set_startup_enabled(&scan.entries[0], true, &user).unwrap();
        assert!(msg.contains("already enabled"), "{msg}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn toggle_windows_refuses_symlinked_disabled_dir() {
        let base = temp_dir("win-symlink");
        let (user, common) = (base.join("user"), base.join("common"));
        let elsewhere = base.join("elsewhere");
        write(&user, "App.lnk", "bytes");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, user.join("Disabled")).unwrap();
        let scan = scan_windows_startup_dirs(&user, &common);
        let entry = scan.entries[0].clone();
        let err = set_startup_enabled(&entry, false, &user).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(user.join("App.lnk").exists());
        assert!(!elsewhere.join("App.lnk").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn toggle_windows_refuses_overwrite_and_common_scope() {
        let base = temp_dir("win-refuse");
        let (user, common) = (base.join("user"), base.join("common"));
        // Same file name on both sides: disabling must not
        // clobber the parked copy, and vice versa.
        write(&user, "App.lnk", "enabled-copy");
        write(&user.join("Disabled"), "App.lnk", "disabled-copy");
        write(&common, "Company Agent.exe", "fake exe");
        let scan = scan_windows_startup_dirs(&user, &common);
        assert_eq!(scan.entries.len(), 3);
        let enabled = scan
            .entries
            .iter()
            .find(|e| e.id == "user:enabled:App.lnk")
            .unwrap()
            .clone();
        let err = set_startup_enabled(&enabled, false, &user).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert!(err.contains("overwrite"), "{err}");
        let disabled = scan
            .entries
            .iter()
            .find(|e| e.id == "user:disabled:App.lnk")
            .unwrap()
            .clone();
        let err = set_startup_enabled(&disabled, true, &user).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        // Both copies untouched by the refusals.
        assert_eq!(
            std::fs::read_to_string(user.join("App.lnk")).unwrap(),
            "enabled-copy"
        );
        assert_eq!(
            std::fs::read_to_string(user.join("Disabled").join("App.lnk")).unwrap(),
            "disabled-copy"
        );
        // Common-scope entries are read-only, file untouched.
        let agent = scan
            .entries
            .iter()
            .find(|e| e.source == StartupSource::Common)
            .unwrap()
            .clone();
        let err = set_startup_enabled(&agent, false, &user).unwrap_err();
        assert!(err.contains("read-only"), "{err}");
        assert!(err.contains("every user"), "{err}");
        assert!(common.join("Company Agent.exe").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_skips_oversized_entries_and_caps_count() {
        let base = temp_dir("bounds");
        let (user, sys) = (base.join("user"), base.join("sys"));
        write(&user, "ok.desktop", APP);
        // Oversized .desktop: skipped, not materialised/parsed.
        let big = format!(
            "[Desktop Entry]\nType=Application\nName=Big\nExec=big\n#{}",
            "x".repeat((MAX_DESKTOP_BYTES + 1) as usize)
        );
        write(&user, "big.desktop", &big);
        let scan = scan_startup_in(&user, std::slice::from_ref(&sys));
        assert_eq!(scan.entries.len(), 1);
        assert_eq!(scan.entries[0].id, "ok.desktop");
        // Oversized plist: skipped and counted in the note.
        let agents = base.join("agents");
        write(
            &agents,
            "com.example.Big.plist",
            &"x".repeat((MAX_PLIST_BYTES + 1) as usize),
        );
        let scan = scan_launch_agents_in(&agents, &[]);
        assert!(scan.entries.is_empty());
        assert!(
            scan.note
                .as_deref()
                .unwrap_or("")
                .contains("1 plist skipped"),
            "{:?}",
            scan.note
        );
        // Entry-count cap: truncated, and the note says so.
        let many = base.join("many");
        std::fs::create_dir_all(&many).unwrap();
        for i in 0..(MAX_STARTUP_ENTRIES_PER_DIR + 5) {
            std::fs::write(
                many.join(format!("app{i:04}.desktop")),
                "[Desktop Entry]\nType=Application\nName=App\nExec=app\n",
            )
            .unwrap();
        }
        let scan = scan_startup_in(&many, &[]);
        assert_eq!(scan.entries.len(), MAX_STARTUP_ENTRIES_PER_DIR);
        assert!(
            scan.note.as_deref().unwrap_or("").contains("truncated"),
            "{:?}",
            scan.note
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn toggle_never_follows_planted_temp_or_dest_symlinks() {
        let base = temp_dir("symlinks");
        let (user, sys) = (base.join("user"), base.join("sys"));
        write(&sys, "sync.desktop", APP);
        std::fs::create_dir_all(&user).unwrap();
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "keep me\n").unwrap();
        // Old predictable temp name, planted as a symlink.
        let planted = user.join(format!(".sync.desktop.crabby-tmp-{}", std::process::id()));
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        // Destination override itself is a symlink to the victim.
        std::os::unix::fs::symlink(&victim, user.join("sync.desktop")).unwrap();
        let scan = scan_startup_in(&user, std::slice::from_ref(&sys));
        // The symlinked override shadows in the scan (its target
        // is not a desktop file, so the system entry wins the
        // listing only if the override does not parse).
        let entry = scan
            .entries
            .iter()
            .find(|e| e.id == "sync.desktop")
            .unwrap()
            .clone();
        set_startup_enabled(&entry, false, &user).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me\n");
        let over = user.join("sync.desktop");
        assert!(!over.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(std::fs::read_to_string(&over)
            .unwrap()
            .contains("Hidden=true"));
        // New override file is owner-only.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&over).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn toggle_refuses_entries_outside_expected_dirs() {
        let base = temp_dir("outside");
        let (user, elsewhere) = (base.join("user"), base.join("elsewhere"));
        std::fs::create_dir_all(&user).unwrap();
        // XDG user entry whose path is outside the user dir.
        write(&elsewhere, "sync.desktop", APP);
        let entry = StartupEntry {
            id: "sync.desktop".into(),
            name: "Sync Thing".into(),
            comment: String::new(),
            exec: "sync-thing".into(),
            icon: String::new(),
            path: elsewhere.join("sync.desktop"),
            source: StartupSource::User,
            kind: StartupKind::XdgDesktop,
            status: StartupStatus::Enabled,
            overrides_system: false,
            only_show_in: Vec::new(),
            not_show_in: Vec::new(),
        };
        let err = set_startup_enabled(&entry, false, &user).unwrap_err();
        assert!(err.contains("expected startup folder"), "{err}");
        assert!(!user.join("sync.desktop").exists());
        // LaunchAgent outside the user LaunchAgents dir.
        let plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>com.example.Sync</string>\n\t<key>RunAtLoad</key>\n\t<true/>\n</dict>\n</plist>\n";
        write(&elsewhere, "com.example.Sync.plist", plist);
        let entry = StartupEntry {
            id: elsewhere
                .join("com.example.Sync.plist")
                .display()
                .to_string(),
            name: "com.example.Sync".into(),
            comment: String::new(),
            exec: String::new(),
            icon: String::new(),
            path: elsewhere.join("com.example.Sync.plist"),
            source: StartupSource::User,
            kind: StartupKind::LaunchAgent,
            status: StartupStatus::Enabled,
            overrides_system: false,
            only_show_in: Vec::new(),
            not_show_in: Vec::new(),
        };
        let err = set_startup_enabled(&entry, false, &user).unwrap_err();
        assert!(err.contains("expected startup folder"), "{err}");
        assert_eq!(
            std::fs::read_to_string(elsewhere.join("com.example.Sync.plist")).unwrap(),
            plist
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    // ---- #853: startup-entry parsing, hostile entries, dedupe ----

    #[test]
    fn xdg_exec_quoting_and_hostile_corpus() {
        // (input, program, args) — quoting/escaping exactly as
        // documented on parse_xdg_exec_command.
        let cases: &[(&str, &str, &[&str])] = &[
            ("sync-thing --daemon %U", "sync-thing", &["--daemon", "%U"]),
            (
                "\"/opt/My App/run\" --flag \"a b\"",
                "/opt/My App/run",
                &["--flag", "a b"],
            ),
            ("/opt/my\\ app/run --x\\ y", "/opt/my app/run", &["--x y"]),
            (
                "prog \"a\\\"b\" \"c\\\\d\" \"e\\$f\" \"g\\`h\" \"i\\zj\"",
                "prog",
                &["a\"b", "c\\d", "e$f", "g`h", "i\\zj"],
            ),
            // Single quotes are literal in desktop entries.
            ("prog 'a b'", "prog", &["'a", "b'"]),
            ("env FOO=bar prog %f", "env", &["FOO=bar", "prog", "%f"]),
            ("prog %% %U 100%", "prog", &["%", "%U", "100%"]),
            ("prog %%U", "prog", &["%U"]),
            ("prog $HOME/x ${HOME}", "prog", &["$HOME/x", "${HOME}"]),
            // Shell metacharacters are literal argument text.
            ("prog; rm -rf /", "prog;", &["rm", "-rf", "/"]),
            ("prog $(touch /tmp/x)", "prog", &["$(touch", "/tmp/x)"]),
            ("prog a|b c&d e>f", "prog", &["a|b", "c&d", "e>f"]),
            ("prog\\ ", "prog ", &[]),
            ("/opt/\"my app\"/run", "/opt/my app/run", &[]),
            ("prog \"a\"b\"c\"", "prog", &["abc"]),
            ("prog --token secret123", "prog", &["--token", "•••"]),
            ("prog --token \"a b\"", "prog", &["--token", "•••"]),
            ("prog --token=secret123", "prog", &["--token=•••"]),
            (
                "\"/opt/应用/run\" --名前 \"値 ✓\"",
                "/opt/应用/run",
                &["--名前", "値 ✓"],
            ),
            ("prog\t--tab\tseparated", "prog", &["--tab", "separated"]),
            ("prog %i %c %k %v", "prog", &["%i", "%c", "%k", "%v"]),
            ("  prog   --spaced  ", "prog", &["--spaced"]),
        ];
        assert!(cases.len() >= 20);
        for (input, program, args) in cases {
            let parsed = parse_xdg_exec_command(input);
            assert_eq!(&parsed.program, program, "input {input:?}");
            assert_eq!(parsed.args, *args, "input {input:?}");
            assert!(parsed.is_well_formed(), "input {input:?}: {parsed:?}");
        }
        // Flags, not expansion.
        let p = parse_xdg_exec_command("prog %U $HOME/x");
        assert!(p.has_field_codes && p.has_env_vars);
        assert!(!parse_xdg_exec_command("prog %%U").has_field_codes);
        assert!(parse_xdg_exec_command("\"/opt/My App/run\"").quoted_program);
        // Malformed: shown with issues, never panic.
        for (input, issue) in [
            ("", StartupCommandIssue::Empty),
            ("   ", StartupCommandIssue::Empty),
            ("\"\" --flag", StartupCommandIssue::Empty),
            ("\"unterminated", StartupCommandIssue::UnterminatedQuote),
            (
                "prog \"unterminated arg",
                StartupCommandIssue::UnterminatedQuote,
            ),
            ("prog trail\\", StartupCommandIssue::TrailingBackslash),
            (
                "prog \u{1b}[31mred\u{202e}evil",
                StartupCommandIssue::ControlCharacter,
            ),
        ] {
            let parsed = parse_xdg_exec_command(input);
            assert!(
                parsed.issues.contains(&issue),
                "input {input:?}: {parsed:?}"
            );
            assert!(!parsed.program.contains('\u{1b}'));
            assert!(parsed.args.iter().all(|a| !a.contains('\u{202e}')));
        }
        // Empty program still keeps its arguments visible.
        assert_eq!(parse_xdg_exec_command("\"\" --flag").args, ["--flag"]);
    }

    #[test]
    fn windows_run_command_corpus() {
        let cases: &[(&str, &str, &[&str])] = &[
            (
                "\"C:\\Program Files\\Vendor\\app.exe\" /background",
                "C:\\Program Files\\Vendor\\app.exe",
                &["/background"],
            ),
            (
                "C:\\Program Files\\Vendor\\app.exe /background",
                "C:\\Program Files\\Vendor\\app.exe",
                &["/background"],
            ),
            (
                "C:\\Tools\\app.exe -flag \"a b\"",
                "C:\\Tools\\app.exe",
                &["-flag", "a b"],
            ),
            ("app.exe /flag", "app.exe", &["/flag"]),
            (
                "rundll32 shell32.dll,Control_RunDLL desk.cpl",
                "rundll32",
                &["shell32.dll,Control_RunDLL", "desk.cpl"],
            ),
            (
                "regsvr32 /s \"C:\\My Dir\\x.dll\"",
                "regsvr32",
                &["/s", "C:\\My Dir\\x.dll"],
            ),
            (
                "wscript \"C:\\My Scripts\\a.vbs\" //B",
                "wscript",
                &["C:\\My Scripts\\a.vbs", "//B"],
            ),
            (
                "cmd /c \"C:\\My App\\a.bat\"",
                "cmd",
                &["/c", "C:\\My App\\a.bat"],
            ),
            (
                "%ProgramFiles%\\Vendor\\app.exe",
                "%ProgramFiles%\\Vendor\\app.exe",
                &[],
            ),
            (
                "\"%LOCALAPPDATA%\\My App\\app.exe\"",
                "%LOCALAPPDATA%\\My App\\app.exe",
                &[],
            ),
            (
                "\"\\\\server\\share\\My App\\app.exe\" /x",
                "\\\\server\\share\\My App\\app.exe",
                &["/x"],
            ),
            (
                "\\\\server\\share\\My App\\app.exe /x",
                "\\\\server\\share\\My App\\app.exe",
                &["/x"],
            ),
            ("C:\\Tools\\sync.lnk", "C:\\Tools\\sync.lnk", &[]),
            (
                "\"C:\\Tools\\app.exe\" \"arg \\\"quoted\\\" end\"",
                "C:\\Tools\\app.exe",
                &["arg \"quoted\" end"],
            ),
            (
                "\"C:\\Tools\\app.exe\" C:\\dir\\",
                "C:\\Tools\\app.exe",
                &["C:\\dir\\"],
            ),
            (
                "\"C:\\Tools\\app.exe\" \"C:\\dir\\\\\"",
                "C:\\Tools\\app.exe",
                &["C:\\dir\\"],
            ),
            (
                "C:\\Tools\\app.exe & calc.exe",
                "C:\\Tools\\app.exe",
                &["&", "calc.exe"],
            ),
            (
                "mshta https://example.invalid/x",
                "mshta",
                &["https://example.invalid/x"],
            ),
            (
                "Tools\\My App\\app.exe /x",
                "Tools\\My App\\app.exe",
                &["/x"],
            ),
            ("C:app.exe /x", "C:app.exe", &["/x"]),
            (
                "\"C:\\应用\\同步.exe\" --名前 \"値 ✓\"",
                "C:\\应用\\同步.exe",
                &["--名前", "値 ✓"],
            ),
            (
                "powershell.exe -WindowStyle Hidden -Command \"Start-Thing\"",
                "powershell.exe",
                &["-WindowStyle", "Hidden", "-Command", "Start-Thing"],
            ),
            (
                "C:\\My Dir\\setup.exe.msi /quiet",
                "C:\\My Dir\\setup.exe.msi",
                &["/quiet"],
            ),
            (
                "C:\\Tools\\app.exe --token secret123",
                "C:\\Tools\\app.exe",
                &["--token", "•••"],
            ),
        ];
        assert!(cases.len() >= 20);
        for (input, program, args) in cases {
            let parsed = parse_windows_run_command(input);
            assert_eq!(&parsed.program, program, "input {input:?}");
            assert_eq!(parsed.args, *args, "input {input:?}");
        }
        // Ambiguity is flagged only for the unquoted-with-spaces form.
        assert!(
            parse_windows_run_command("C:\\Program Files\\Vendor\\app.exe /b")
                .issues
                .contains(&StartupCommandIssue::AmbiguousUnquotedPath)
        );
        assert!(
            parse_windows_run_command("\"C:\\Program Files\\Vendor\\app.exe\" /b").is_well_formed()
        );
        assert!(parse_windows_run_command("cmd /c \"C:\\My App\\a.bat\"").is_well_formed());
        // .lnk flagged, target never resolved; env vars verbatim.
        assert!(parse_windows_run_command("C:\\Tools\\sync.lnk").program_is_shortcut);
        assert!(parse_windows_run_command("%ProgramFiles%\\Vendor\\app.exe").has_env_vars);
        // Single quotes are not Windows quoting.
        let p = parse_windows_run_command("'C:\\My App\\app.exe'");
        assert_eq!(p.program, "'C:\\My");
        assert_eq!(p.args, ["App\\app.exe'"]);
        // Malformed: shown with issues, never panic.
        for (input, issue) in [
            ("", StartupCommandIssue::Empty),
            ("\"\" /flag", StartupCommandIssue::Empty),
            (
                "\"C:\\Tools\\app.exe",
                StartupCommandIssue::UnterminatedQuote,
            ),
            (
                "C:\\Tools\\app.exe \u{202e}evil",
                StartupCommandIssue::ControlCharacter,
            ),
        ] {
            let parsed = parse_windows_run_command(input);
            assert!(
                parsed.issues.contains(&issue),
                "input {input:?}: {parsed:?}"
            );
        }
    }

    #[test]
    fn windows_run_records_dedupe_deterministically() {
        let rec = |name: &str, scope, cmd: &str, disabled: bool| {
            parse_windows_run_record(name, scope, cmd, disabled).unwrap()
        };
        use WindowsRunScope::*;
        let records = vec![
            rec("Sync", CurrentUser, "\"C:\\Sync\\sync.exe\"", false),
            // Same name, machine scope: both run, both listed.
            rec("Sync", LocalMachine, "\"C:\\Sync\\sync.exe\"", false),
            // Case-variant duplicate in the same scope, disabled:
            // fail-safe winner, regardless of order.
            rec("SYNC", CurrentUser, "\"C:\\Other\\sync.exe\"", true),
            rec("Updater", CurrentUser, "C:\\Tools\\up.exe", false),
            // Same command under another name is a second entry.
            rec("UpdaterCopy", CurrentUser, "C:\\Tools\\up.exe", false),
            rec("OnceThing", CurrentUserOnce, "C:\\Tools\\once.exe", false),
        ];
        let expected = dedupe_windows_run_records(records.clone());
        assert_eq!(expected.len(), 5);
        let sync_user = expected
            .iter()
            .find(|r| r.scope == CurrentUser && r.name.eq_ignore_ascii_case("sync"))
            .unwrap();
        assert_eq!(sync_user.status, StartupStatus::Disabled);
        assert!(expected
            .iter()
            .any(|r| r.scope == LocalMachine && r.name == "Sync"));
        // Every rotation and the reverse give the same output.
        for shift in 0..records.len() {
            let mut permuted = records.clone();
            permuted.rotate_left(shift);
            assert_eq!(dedupe_windows_run_records(permuted), expected);
        }
        let mut reversed = records;
        reversed.reverse();
        assert_eq!(dedupe_windows_run_records(reversed), expected);
        // Blank/hostile-only names refused; empty command shown.
        assert!(parse_windows_run_record("  ", CurrentUser, "app.exe", false).is_none());
        assert!(parse_windows_run_record("\u{202e}", CurrentUser, "app.exe", false).is_none());
        let empty = parse_windows_run_record("Broken", CurrentUser, "", true).unwrap();
        assert_eq!(empty.status, StartupStatus::Disabled);
        assert!(empty.command.issues.contains(&StartupCommandIssue::Empty));
    }

    fn xdg_entry(
        id: &str,
        name: &str,
        source: StartupSource,
        status: StartupStatus,
    ) -> StartupEntry {
        StartupEntry {
            id: id.into(),
            name: name.into(),
            comment: String::new(),
            exec: format!("{name}-bin"),
            icon: String::new(),
            path: PathBuf::from(format!("/{}/{id}", source.label().to_lowercase())),
            source,
            kind: StartupKind::XdgDesktop,
            status,
            overrides_system: false,
            only_show_in: Vec::new(),
            not_show_in: Vec::new(),
        }
    }

    #[test]
    fn xdg_dedupe_is_stable_regardless_of_input_order() {
        // Ranks as scan_startup_in assigns: user 3, first system
        // dir 2, second system dir 1.
        let ranked = vec![
            (
                1,
                xdg_entry(
                    "sync.desktop",
                    "SyncSys2",
                    StartupSource::System,
                    StartupStatus::Enabled,
                ),
            ),
            (
                3,
                xdg_entry(
                    "sync.desktop",
                    "SyncUser",
                    StartupSource::User,
                    StartupStatus::Disabled,
                ),
            ),
            (
                2,
                xdg_entry(
                    "sync.desktop",
                    "SyncSys1",
                    StartupSource::System,
                    StartupStatus::Enabled,
                ),
            ),
            (
                2,
                xdg_entry(
                    "only.desktop",
                    "OnlySys1",
                    StartupSource::System,
                    StartupStatus::Enabled,
                ),
            ),
            (
                1,
                xdg_entry(
                    "only.desktop",
                    "OnlySys2",
                    StartupSource::System,
                    StartupStatus::Enabled,
                ),
            ),
            (
                3,
                xdg_entry(
                    "mine.desktop",
                    "Mine",
                    StartupSource::User,
                    StartupStatus::Enabled,
                ),
            ),
        ];
        let expected = dedupe_xdg_entries(ranked.clone());
        assert_eq!(expected.len(), 3);
        let sync = expected.iter().find(|e| e.id == "sync.desktop").unwrap();
        assert_eq!(sync.name, "SyncUser");
        assert_eq!(sync.status, StartupStatus::Disabled);
        assert!(sync.overrides_system);
        let only = expected.iter().find(|e| e.id == "only.desktop").unwrap();
        assert_eq!(only.name, "OnlySys1", "earlier system dir wins");
        assert!(!only.overrides_system);
        for shift in 0..ranked.len() {
            let mut permuted = ranked.clone();
            permuted.rotate_left(shift);
            assert_eq!(dedupe_xdg_entries(permuted), expected);
        }
        let mut reversed = ranked;
        reversed.reverse();
        assert_eq!(dedupe_xdg_entries(reversed), expected);
        // Scan-level: two system dirs, earlier wins; user shadows.
        let base = temp_dir("dedupe-scan");
        let (user, sys1, sys2) = (base.join("user"), base.join("sys1"), base.join("sys2"));
        let entry =
            |name: &str| format!("[Desktop Entry]\nType=Application\nName={name}\nExec={name}\n");
        write(&sys2, "sync.desktop", &entry("Sys2"));
        write(&sys1, "sync.desktop", &entry("Sys1"));
        write(&sys1, "only.desktop", &entry("Only1"));
        write(&sys2, "only.desktop", &entry("Only2"));
        let scan = scan_startup_in(&user, &[sys1.clone(), sys2.clone()]);
        assert_eq!(scan.entries.len(), 2);
        assert_eq!(
            scan.entries
                .iter()
                .find(|e| e.id == "sync.desktop")
                .unwrap()
                .name,
            "Sys1"
        );
        write(&user, "sync.desktop", &entry("User"));
        let scan = scan_startup_in(&user, &[sys1, sys2]);
        let sync = scan
            .entries
            .iter()
            .find(|e| e.id == "sync.desktop")
            .unwrap();
        assert_eq!(sync.name, "User");
        assert!(sync.overrides_system);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn desktop_entry_hostile_corpus() {
        let parse = |text: &str| parse_desktop_entry(text);
        // BOM + CRLF (Windows-edited file) still parses.
        let p = parse("\u{FEFF}[Desktop Entry]\r\nType=Application\r\nName=Sync\r\nExec=sync\r\n")
            .unwrap();
        assert_eq!(p.name, "Sync");
        // Boolean spellings: case-insensitive honoured, invalid
        // shown as malformed with the documented fallback.
        for (value, hidden, malformed) in [
            ("true", true, false),
            ("TRUE", true, false),
            ("True", true, false),
            ("false", false, false),
            ("maybe", false, true),
            ("1", false, true),
            ("", false, true),
        ] {
            let p = parse(&format!(
                "[Desktop Entry]\nName=X\nExec=x\nHidden={value}\n"
            ))
            .unwrap();
            assert_eq!(p.hidden, hidden, "Hidden={value:?}");
            assert_eq!(!p.malformed.is_empty(), malformed, "Hidden={value:?}");
        }
        let p =
            parse("[Desktop Entry]\nName=X\nExec=x\nX-GNOME-Autostart-enabled=maybe\n").unwrap();
        assert_eq!(p.gnome_autostart_enabled, None);
        assert_eq!(p.malformed.len(), 1);
        // Control/bidi in display fields is visibly replaced;
        // a legitimate escaped newline in Comment survives.
        let p =
            parse("[Desktop Entry]\nName=Ev\u{1b}[31mil\u{202e}Sync\nComment=Line\\none\nExec=x\n")
                .unwrap();
        assert!(!p.name.contains('\u{1b}') && !p.name.contains('\u{202e}'));
        assert!(p.name.contains('\u{FFFD}'));
        assert_eq!(p.comment, "Line\none");
        // An escaped newline in Name cannot fake a second row.
        let p = parse("[Desktop Entry]\nName=Sync\\nFake Row\nExec=x\n").unwrap();
        assert_eq!(p.name, "Sync Fake Row");
        // A later valid duplicate clears the malformed note.
        let p = parse("[Desktop Entry]\nName=X\nExec=x\nHidden=maybe\nHidden=true\n").unwrap();
        assert!(p.hidden && p.malformed.is_empty());
        // Duplicate keys and duplicate groups: later wins.
        let p = parse("[Desktop Entry]\nName=First\nExec=first\n[Desktop Entry]\nName=Second\n")
            .unwrap();
        assert_eq!(p.name, "Second");
        assert_eq!(p.exec, "first");
        // Localized-only name: Exec keeps the entry identifiable.
        let p = parse("[Desktop Entry]\nName[de]=Sync\nExec=sync\n").unwrap();
        assert!(p.name.is_empty());
        // Type is exact; a missing Type with Name/Exec is shown.
        assert!(parse("[Desktop Entry]\nType=application\nName=X\nExec=x\n").is_none());
        assert!(parse("[Desktop Entry]\nName=X\nExec=x\n").is_some());
        // Group header must be exact; key spacing is tolerated.
        assert!(parse("[Desktop Entry] extra\nName=X\nExec=x\n").is_none());
        assert_eq!(
            parse("[Desktop Entry]\nName = X\nExec = x\n").unwrap().name,
            "X"
        );
        // Name without Exec: listed, no command. Neither: refused.
        let p = parse("[Desktop Entry]\nName=NoExec\n").unwrap();
        assert!(p.command.is_none());
        assert!(parse("[Desktop Entry]\nComment=only\n").is_none());
        // OnlyShowIn duplicates collapse; list is capped.
        let p = parse("[Desktop Entry]\nName=X\nExec=x\nOnlyShowIn=GNOME;KDE;GNOME;;\n").unwrap();
        assert_eq!(p.only_show_in, ["GNOME", "KDE"]);
        let many = (0..200)
            .map(|i| format!("D{i}"))
            .collect::<Vec<_>>()
            .join(";");
        let p = parse(&format!(
            "[Desktop Entry]\nName=X\nExec=x\nOnlyShowIn={many}\n"
        ))
        .unwrap();
        assert_eq!(p.only_show_in.len(), 64);
        // Quoted Exec with a secret: command tokens and the raw
        // Exec display are both redacted.
        let p = parse("[Desktop Entry]\nName=X\nExec=\"/opt/My App/run\" --token secret123 %U\n")
            .unwrap();
        let command = p.command.unwrap();
        assert_eq!(command.program, "/opt/My App/run");
        assert_eq!(command.args, ["--token", "•••", "%U"]);
        assert!(!p.exec.contains("secret123"), "{}", p.exec);
        // TryExec is surfaced; a missing executable (TryExec or
        // Exec) stays listed, existence honestly not checked.
        let base = temp_dir("tryexec");
        let (user, sys) = (base.join("user"), base.join("sys"));
        write(
            &user,
            "gone.desktop",
            "[Desktop Entry]\nType=Application\nName=Gone\n\
             Exec=/nonexistent/crabby-gone --daemon\n\
             TryExec=/nonexistent/crabby-gone\n",
        );
        let scan = scan_startup_in(&user, std::slice::from_ref(&sys));
        assert_eq!(scan.entries.len(), 1);
        assert_eq!(scan.entries[0].status, StartupStatus::Enabled);
        assert!(
            scan.entries[0]
                .comment
                .contains("TryExec /nonexistent/crabby-gone"),
            "{}",
            scan.entries[0].comment
        );
        assert!(scan.entries[0].comment.contains("existence not checked"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn startup_parsing_never_executes_and_never_panics_on_mutation() {
        // A command that would create a marker if anything ran
        // it: parsing (all three shapes) must not.
        let base = temp_dir("no-exec");
        let marker = base.join("pwned");
        let marker_s = marker.display().to_string();
        let _ = parse_xdg_exec_command(&format!("touch {marker_s}"));
        let _ = parse_windows_run_command(&format!("cmd /c echo x > {marker_s}"));
        let _ = parse_desktop_entry(&format!("[Desktop Entry]\nName=X\nExec=touch {marker_s}\n"));
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(&base);
        // Seeded mutation fuzz: deterministic, bounded output.
        let seeds: &[&str] = &[
            "[Desktop Entry]\nType=Application\nName=Sync\nExec=\"/opt/My App/run\" --token x %U\nHidden=true\nOnlyShowIn=GNOME;KDE;\n",
            "\"C:\\Program Files\\Vendor\\app.exe\" /background %VAR%",
            "<plist><dict><key>Label</key><string>com.example.Sync</string></dict></plist>",
        ];
        let mut state: u64 = 0x8530_2026_1222;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..512 {
            let seed = seeds[(next() % seeds.len() as u64) as usize];
            let mut chars: Vec<char> = seed.chars().collect();
            for _ in 0..(next() % 8 + 1) {
                if chars.is_empty() {
                    break;
                }
                let at = (next() % chars.len() as u64) as usize;
                match next() % 3 {
                    0 => chars[at] = char::from_u32((next() % 0x3000) as u32).unwrap_or('?'),
                    1 => {
                        chars.remove(at);
                    }
                    _ => chars.insert(
                        at,
                        ['"', '\\', '%', ';', '=', '[', ']'][(next() % 7) as usize],
                    ),
                }
            }
            let text: String = chars.into_iter().collect();
            if let Some(p) = parse_desktop_entry(&text) {
                assert!(p.name.chars().count() <= crate::bounded::MAX_NAME_CHARS + 1);
                if let Some(c) = p.command {
                    assert!(c.args.len() <= crate::bounded::MAX_ARGS);
                }
            }
            for parsed in [
                parse_xdg_exec_command(&text),
                parse_windows_run_command(&text),
            ] {
                assert!(parsed.args.len() <= crate::bounded::MAX_ARGS);
                assert!(parsed.program.chars().count() <= crate::bounded::MAX_ARG_CHARS + 1);
            }
            let _ = parse_launch_agent(&text);
            let _ = parse_windows_run_record(&text, WindowsRunScope::CurrentUser, &text, false);
        }
    }

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(|u| u.to_le_bytes())
            .collect()
    }

    fn reg_value(name: &str, value_type: u32, data: Vec<u8>) -> WindowsRegistryValue {
        WindowsRegistryValue::new(name, value_type, data)
    }

    fn approved_value(name: &str, data: [u8; 12]) -> WindowsRegistryValue {
        reg_value(name, REG_BINARY, data.to_vec())
    }

    #[test]
    fn registry_string_decoding_is_bounded_and_never_guessed() {
        let sz = reg_value("A", REG_SZ, utf16le("\"C:\\Tools\\a.exe\" /bg"));
        assert_eq!(
            decode_registry_string(&sz).unwrap(),
            "\"C:\\Tools\\a.exe\" /bg"
        );
        // REG_EXPAND_SZ kept verbatim, never expanded.
        let expand = reg_value("B", REG_EXPAND_SZ, utf16le("%ProgramFiles%\\b.exe"));
        assert_eq!(
            decode_registry_string(&expand).unwrap(),
            "%ProgramFiles%\\b.exe"
        );
        // Interior NUL terminates, as Windows reads it.
        let mut data = utf16le("a.exe");
        data.extend(utf16le("ignored.exe"));
        assert_eq!(
            decode_registry_string(&reg_value("C", REG_SZ, data)).unwrap(),
            "a.exe"
        );
        // Other types, odd length, lone surrogate, oversized:
        // refused by name, never rendered as a command.
        assert_eq!(
            decode_registry_string(&reg_value("D", 4, vec![1, 0, 0, 0])),
            Err(RegistryValueIssue::UnsupportedType(4))
        );
        assert_eq!(
            decode_registry_string(&reg_value("E", REG_SZ, vec![0x61])),
            Err(RegistryValueIssue::OddByteLength)
        );
        assert_eq!(
            decode_registry_string(&reg_value("F", REG_SZ, vec![0x00, 0xD8, 0, 0])),
            Err(RegistryValueIssue::InvalidUtf16)
        );
        let mut big = reg_value("G", REG_SZ, vec![0; MAX_REGISTRY_VALUE_BYTES + 2]);
        assert_eq!(
            decode_registry_string(&big),
            Err(RegistryValueIssue::Oversized)
        );
        big.data.clear();
        big.oversized = true;
        assert_eq!(
            decode_registry_string(&big),
            Err(RegistryValueIssue::Oversized)
        );
    }

    #[test]
    fn startup_approved_decodes_markers_and_disable_time() {
        let ft = filetime_from_unix(1_767_225_600, 0); // 2026-01-01 00:00 UTC
        assert_eq!(filetime_to_unix(ft), Some(1_767_225_600));
        assert_eq!(filetime_to_unix(0), None);
        let enabled = StartupApprovedState::encode(true, ft);
        assert_eq!(enabled, [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            decode_startup_approved(&approved_value("A", enabled)),
            StartupApprovedState::Enabled
        );
        let disabled = StartupApprovedState::encode(false, ft);
        assert_eq!(disabled[0], 3);
        let state = decode_startup_approved(&approved_value("A", disabled));
        assert_eq!(
            state,
            StartupApprovedState::Disabled {
                disabled_at_filetime: Some(ft)
            }
        );
        assert!(
            state.label().contains("2026-01-01 00:00"),
            "{}",
            state.label()
        );
        // Unknown marker: labelled, never upgraded.
        let mut unknown = [0u8; 12];
        unknown[0] = 6;
        let state = decode_startup_approved(&approved_value("A", unknown));
        assert_eq!(state, StartupApprovedState::Unknown { marker: Some(6) });
        assert!(!state.is_disabled());
        assert!(state.label().contains("not recognised"));
        // Non-binary / empty / oversized: unknown, not a verdict.
        for value in [
            reg_value("A", REG_SZ, utf16le("x")),
            reg_value("A", REG_BINARY, Vec::new()),
            WindowsRegistryValue {
                name: "A".into(),
                value_type: REG_BINARY,
                data: Vec::new(),
                oversized: true,
            },
        ] {
            assert_eq!(
                decode_startup_approved(&value),
                StartupApprovedState::Unknown { marker: None }
            );
        }
        // Short disabled value without a timestamp still reads disabled.
        assert_eq!(
            decode_startup_approved(&reg_value("A", REG_BINARY, vec![3, 0, 0, 0])),
            StartupApprovedState::Disabled {
                disabled_at_filetime: None
            }
        );
    }

    #[test]
    fn registry_entries_cover_scopes_approved_and_skips() {
        use WindowsRunScope::*;
        let ft = filetime_from_unix(1_767_225_600, 0);
        let keys = vec![
            WindowsRegistryKeyData {
                scope: CurrentUser,
                values: vec![
                    reg_value("Sync", REG_SZ, utf16le("\"C:\\Sync\\sync.exe\"")),
                    reg_value("DwordThing", 4, vec![1, 0, 0, 0]),
                    reg_value("  ", REG_SZ, utf16le("C:\\x.exe")),
                ],
            },
            WindowsRegistryKeyData {
                scope: LocalMachine,
                values: vec![reg_value(
                    "Sync",
                    REG_EXPAND_SZ,
                    utf16le("%ProgramFiles%\\sync.exe"),
                )],
            },
            WindowsRegistryKeyData {
                scope: LocalMachine32,
                values: vec![reg_value(
                    "Legacy",
                    REG_SZ,
                    utf16le("C:\\Legacy\\legacy.exe"),
                )],
            },
            WindowsRegistryKeyData {
                scope: CurrentUserOnce,
                values: vec![reg_value("Sync", REG_SZ, utf16le("C:\\Setup\\finish.exe"))],
            },
            WindowsRegistryKeyData {
                scope: LocalMachineOnce32,
                values: vec![reg_value(
                    "Once32",
                    REG_SZ,
                    utf16le("C:\\Setup\\once32.exe"),
                )],
            },
        ];
        // Run approval disables both Run scopes named Sync
        // (case-insensitive) but not the RunOnce of that name;
        // Run32 approval is a separate leaf.
        let approved_run = vec![approved_value(
            "sync",
            StartupApprovedState::encode(false, ft),
        )];
        let approved_run32 = vec![approved_value(
            "Legacy",
            StartupApprovedState::encode(true, 0),
        )];
        let (entries, stats) =
            build_windows_registry_entries(&keys, &approved_run, &approved_run32);
        assert_eq!(stats.skipped, 2, "DWORD + blank name counted");
        assert_eq!(entries.len(), 5);
        let by_id = |id: &str| entries.iter().find(|e| e.id == id).unwrap();
        let hkcu = by_id("registry:hkcu-run:Sync");
        assert_eq!(hkcu.kind, StartupKind::WindowsRegistryRun);
        assert_eq!(hkcu.kind.label(), "Windows registry Run");
        assert_eq!(hkcu.status, StartupStatus::Disabled);
        assert!(hkcu
            .comment
            .contains("disabled in StartupApproved since 2026-01-01"));
        assert!(hkcu.can_toggle(), "HKCU Run is the toggleable scope");
        let hklm = by_id("registry:hklm-run:Sync");
        assert_eq!(hklm.source, StartupSource::Machine);
        assert_eq!(hklm.status, StartupStatus::Disabled);
        assert!(!hklm.can_toggle());
        assert!(hklm.comment.contains("read-only: machine-wide"));
        let legacy = by_id("registry:hklm32-run:Legacy");
        assert_eq!(legacy.status, StartupStatus::Enabled);
        assert!(legacy.comment.contains("HKLM (32-bit) Run"));
        let once = by_id("registry:hkcu-runonce:Sync");
        assert_eq!(
            once.status,
            StartupStatus::Enabled,
            "RunOnce has no approval state"
        );
        assert!(!once.can_toggle());
        assert!(once.comment.contains("read-only: RunOnce"));
        assert!(!by_id("registry:hklm32-runonce:Once32").can_toggle());
        // Deterministic regardless of key/value order.
        let mut reversed = keys.clone();
        reversed.reverse();
        for key in &mut reversed {
            key.values.reverse();
        }
        let (again, _) = build_windows_registry_entries(&reversed, &approved_run, &approved_run32);
        assert_eq!(again, entries);
        // Unknown approval marker: row stays enabled, labelled.
        let mut marker = [0u8; 12];
        marker[0] = 9;
        let (entries, stats) =
            build_windows_registry_entries(&keys[..1], &[approved_value("Sync", marker)], &[]);
        assert_eq!(stats.unknown_approved, 1);
        let sync = entries.iter().find(|e| e.name == "Sync").unwrap();
        assert_eq!(sync.status, StartupStatus::Enabled);
        assert!(sync.comment.contains("marker 9 not recognised"));
    }

    #[test]
    fn merge_applies_startup_folder_approval_and_notes() {
        let base =
            std::env::temp_dir().join(format!("crabby-tm-registry-merge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (user, common) = (base.join("user"), base.join("common"));
        std::fs::create_dir_all(&user).unwrap();
        std::fs::create_dir_all(&common).unwrap();
        std::fs::write(user.join("Chat.lnk"), b"not a real shortcut").unwrap();
        std::fs::write(user.join("Sync.lnk"), b"not a real shortcut").unwrap();
        let folder = scan_windows_startup_dirs(&user, &common);
        assert_eq!(folder.entries.len(), 2);
        let ft = filetime_from_unix(1_767_225_600, 0);
        let keys = vec![WindowsRegistryKeyData {
            scope: WindowsRunScope::CurrentUser,
            values: vec![
                reg_value("Agent", REG_SZ, utf16le("C:\\Agent\\agent.exe")),
                reg_value("Bad", 7, vec![0; 4]),
            ],
        }];
        let scan = merge_windows_registry_into_scan(
            folder,
            &keys,
            &[],
            &[],
            &[approved_value(
                "chat.LNK",
                StartupApprovedState::encode(false, ft),
            )],
            &["HKLM Run could not be read: Windows error 5".to_string()],
        );
        // Sorted by name across folder + registry rows.
        let names: Vec<&str> = scan.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Agent", "Chat", "Sync"]);
        let chat = scan.entries.iter().find(|e| e.name == "Chat").unwrap();
        assert_eq!(
            chat.status,
            StartupStatus::Disabled,
            "Windows-suppressed folder app must not show enabled"
        );
        assert!(chat.comment.contains("disabled in StartupApproved"));
        assert_eq!(scan.enabled_count(), 2);
        let note = scan.note.clone().unwrap();
        assert!(note.contains("1 registry value(s) skipped"), "{note}");
        assert!(note.contains("Windows error 5"), "{note}");
        // Re-enabling the suppressed folder entry off Windows
        // refuses honestly (the write needs the registry).
        #[cfg(not(windows))]
        {
            let err = set_startup_enabled(chat, true, &user).unwrap_err();
            assert!(err.contains("StartupApproved"), "{err}");
            assert!(user.join("Chat.lnk").exists(), "file must not move");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn registry_toggle_refuses_read_only_scopes() {
        let mk = |id: &str, source: StartupSource| StartupEntry {
            id: id.into(),
            name: "Thing".into(),
            comment: String::new(),
            exec: "C:\\Thing\\thing.exe".into(),
            icon: String::new(),
            path: PathBuf::from("HKCU\\Run\\Thing"),
            source,
            kind: StartupKind::WindowsRegistryRun,
            status: StartupStatus::Enabled,
            overrides_system: false,
            only_show_in: Vec::new(),
            not_show_in: Vec::new(),
        };
        let dir = Path::new("");
        let err = set_startup_enabled(
            &mk("registry:hklm-run:Thing", StartupSource::Machine),
            false,
            dir,
        )
        .unwrap_err();
        assert!(err.contains("machine-wide"), "{err}");
        let err = set_startup_enabled(
            &mk("registry:hkcu-runonce:Thing", StartupSource::User),
            false,
            dir,
        )
        .unwrap_err();
        assert!(err.contains("RunOnce"), "{err}");
        let err = set_startup_enabled(&mk("registry:bogus:Thing", StartupSource::User), false, dir)
            .unwrap_err();
        assert!(err.contains("suspicious"), "{err}");
        // HKCU Run is the toggleable scope; off Windows the
        // write itself refuses honestly instead of faking it.
        #[cfg(not(windows))]
        {
            let err = set_startup_enabled(
                &mk("registry:hkcu-run:Thing", StartupSource::User),
                false,
                dir,
            )
            .unwrap_err();
            assert!(err.contains("only be written on Windows"), "{err}");
        }
    }

    #[test]
    fn registry_decoders_never_panic_on_mutation() {
        let mut seed: u64 = 0x5eed_1234;
        let mut next = move || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 33) as u32
        };
        for _ in 0..512 {
            let len = (next() % 64) as usize;
            let data: Vec<u8> = (0..len).map(|_| (next() % 256) as u8).collect();
            let value = reg_value("X", next() % 8, data);
            let _ = decode_registry_string(&value);
            let _ = decode_startup_approved(&value);
            let _ = build_windows_registry_entries(
                &[WindowsRegistryKeyData {
                    scope: WindowsRunScope::CurrentUser,
                    values: vec![value],
                }],
                &[],
                &[],
            );
        }
    }
}
