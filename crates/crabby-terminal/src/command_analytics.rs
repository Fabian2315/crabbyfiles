//! Command-block analytics over OSC 133 marks (Leap-8).
//!
//! `shell_integration.rs` tracks command blocks (prompt,
//! command text, output range, exit code, duration) for
//! navigation and copy-output, and `history_analytics.rs`
//! analyses shell *history files*. Nothing answered the
//! session-level questions a user actually asks after an
//! hour in a pane: how many commands ran, how many failed,
//! am I in a failure streak, what is slow, what do I run
//! most — without re-reading the scrollback.
//!
//! This module is that pure aggregation over block records.
//! Privacy discipline is the design centre, because command
//! text is the most sensitive string in a terminal:
//!
//! - Only the *program name* (basename of the first token,
//!   after skipping `VAR=value` prefixes and `sudo`-style
//!   wrappers) is ever retained. Arguments are never stored,
//!   counted by value, or echoed — `curl https://…?token=…`
//!   contributes `curl` and nothing else.
//! - A command containing a secret marker (`password`,
//!   `token`, `api_key`, `bearer`, private-key headers, …)
//!   anywhere contributes `<redacted>` even as a program
//!   name: `export API_KEY=…` must not surface the variable
//!   name either.
//! - Exit-code and duration statistics are counts/quantiles
//!   only. The summary string is safe to show an agent.
//!
//! Input is capped ([`MAX_BLOCKS`]) and every statistic is
//! computed without allocating proportionally to anything
//! but the capped input. Honest limits: durations are only
//! as good as the caller's C→D timestamps; a block with no
//! exit code counts as unknown, never as success.

use crate::shell_integration::CommandBlock;
use std::collections::BTreeMap;

/// Most blocks analysed in one call (the most recent ones
/// win when the caller hands over more).
pub const MAX_BLOCKS: usize = 10_000;
/// Program names retained in the top-programs table.
pub const MAX_TOP_PROGRAMS: usize = 20;
/// Exit codes retained in the histogram (rest fold into
/// `other_exit_codes`).
pub const MAX_EXIT_CODES: usize = 32;
/// Default "slow command" threshold for [`analyse`].
pub const DEFAULT_SLOW_MS: u64 = 5_000;

/// One command block, reduced to what analytics may see.
/// Construct directly or via [`BlockRecord::from_block`].
/// `Debug` carries counts/lengths only, never command
/// text (proof 16).
#[derive(Clone, PartialEq, Eq)]
pub struct BlockRecord {
    pub prompt_line: usize,
    /// Command text as reported by OSC 133;E. Consumed for
    /// program-name extraction only; never retained in the
    /// report.
    pub command: Option<String>,
    /// Output lines produced, when known.
    pub output_lines: Option<usize>,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<u64>,
    /// True once OSC 133;D (or the next prompt) closed it.
    pub finished: bool,
}

impl std::fmt::Debug for BlockRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockRecord")
            .field("prompt_line", &self.prompt_line)
            .field(
                "command_chars",
                &self.command.as_ref().map(|c| c.chars().count()),
            )
            .field("output_lines", &self.output_lines)
            .field("exit_code", &self.exit_code)
            .field("duration_ms", &self.duration_ms)
            .field("finished", &self.finished)
            .finish()
    }
}

impl BlockRecord {
    pub fn from_block(block: &CommandBlock) -> Self {
        Self {
            prompt_line: block.prompt_line,
            command: block.command.clone(),
            output_lines: block
                .output_range()
                .map(|(start, end)| end.saturating_sub(start) + 1),
            exit_code: block.exit_code,
            duration_ms: block.duration_ms,
            finished: block.end_line.is_some(),
        }
    }
}

/// Duration statistics over the blocks that reported one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurationStats {
    pub count: usize,
    pub total_ms: u64,
    pub min_ms: u64,
    pub max_ms: u64,
    pub mean_ms: u64,
    pub median_ms: u64,
    pub p90_ms: u64,
}

/// The full analytics report. Contains no command text and
/// no arguments — only program basenames and counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandReport {
    pub total: usize,
    pub finished: usize,
    pub running_or_input: usize,
    pub succeeded: usize,
    pub failed: usize,
    /// Finished but no exit code reported.
    pub unknown_exit: usize,
    /// Success share of blocks with a known exit code, in
    /// permille (0–1000); `None` when nothing reported one.
    pub success_permille: Option<u32>,
    /// `(exit_code, count)`, most frequent first, capped.
    pub exit_codes: Vec<(i32, usize)>,
    pub other_exit_codes: usize,
    pub durations: Option<DurationStats>,
    /// Indexes (into the caller's slice, even when input
    /// truncation kept only the most recent blocks) of
    /// blocks at or past the slow threshold, slowest first.
    pub slow_blocks: Vec<usize>,
    /// Longest run of consecutive failures (unknown/running
    /// blocks break a streak: they are not failures).
    pub longest_failure_streak: usize,
    /// Failure streak ending at the most recent block.
    pub current_failure_streak: usize,
    pub total_output_lines: usize,
    pub max_output_lines: usize,
    /// `(program, count)`, most frequent first, capped.
    /// Secret-bearing commands count as `<redacted>`.
    pub top_programs: Vec<(String, usize)>,
    /// Commands whose text carried a secret marker.
    pub redacted_commands: usize,
    /// Input past [`MAX_BLOCKS`] was dropped; the report
    /// covers only the most recent blocks (proof 16:
    /// previously silent).
    pub truncated_input: bool,
}

impl CommandReport {
    /// One-line, agent-safe summary: counts only. Forged
    /// counts are clamped to the report's own total and
    /// the permille to 1000 (proof 16).
    pub fn summary(&self) -> String {
        // proof21: counts were clamped to total independently
        // (their sum could exceed it) and the forged permille
        // / durations echoed verbatim, so a report could read
        // "0 succeeded, 10 failed (100.0% success)". Clamp
        // sequentially, derive the permille from the clamped
        // counts, and bound durations by max_ms.
        let succeeded = self.succeeded.min(self.total);
        let failed = self.failed.min(self.total - succeeded);
        let unknown = self.unknown_exit.min(self.total - succeeded - failed);
        let known = succeeded + failed;
        let success = if known > 0 {
            let p = (succeeded as u64 * 1000 / known as u64) as u32;
            format!("{}.{}% success", p / 10, p % 10)
        } else {
            "no exit codes reported".into()
        };
        let duration = match &self.durations {
            Some(d) => {
                let median = d.median_ms.min(d.max_ms);
                let p90 = d.p90_ms.clamp(median, d.max_ms.max(median));
                format!(
                    ", median {} ms, p90 {} ms, {} slow",
                    median,
                    p90,
                    self.slow_blocks.len().min(self.total).min(d.count)
                )
            }
            None => String::new(),
        };
        let mut text = format!(
            "{} command(s): {} succeeded, {} failed, {} unknown exit ({}){}; \
             longest failure streak {}, current {}",
            self.total,
            succeeded,
            failed,
            unknown,
            success,
            duration,
            self.longest_failure_streak.min(self.total),
            self.current_failure_streak.min(self.total)
        );
        if self.truncated_input {
            text.push_str("; input truncated to most recent blocks");
        }
        text
    }
}

/// Secret markers: if any appears (case-insensitively) in a
/// command, the whole command is redacted from analytics.
const SECRET_MARKERS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "auth_token",
    "token",
    "bearer ",
    "authorization",
    "private_key",
    "private-key",
    "-----begin",
    "aws_secret",
    "client_secret",
    "credential",
    "cookie",
    "session_id",
    "sessionid",
    // Aligned with redact's keyword set (proof 19: these
    // displayed verbatim through sanitize_command).
    "passphrase",
    "passcode",
    "database_url",
    "signing_key",
    "access_key",
    "auth_key",
    "session_key",
    "encryption_key",
    "privatekey",
    "accountkey",
    "signature",
    "basic ",
    "x-auth",
    "auth:",
];

/// Command prefix examined by analytics extractors. Past
/// this, extraction refuses / redacts instead of scanning
/// (and lowercasing) an unbounded string (proof14 late
/// audit).
pub const MAX_ANALYSED_COMMAND_CHARS: usize = 8192;

/// True when a command carries a secret marker. The check
/// is substring-based and deliberately over-broad: a false
/// redaction costs a program count, a false negative leaks.
/// Bounded and allocation-free; a command past the examined
/// cap is treated as secret-bearing (fail closed).
pub fn contains_secret_marker(command: &str) -> bool {
    let mut end = command.len();
    for (i, (idx, _)) in command.char_indices().enumerate() {
        if i == MAX_ANALYSED_COMMAND_CHARS {
            end = idx;
            break;
        }
    }
    if end < command.len() {
        return true;
    }
    // Normalise before scanning (proof 16 supplement):
    // a hidden-format/control character inside the
    // marker (`pass\u{200b}word=`) evaded the raw scan,
    // then display sanitising removed it and showed the
    // secret cleaned.
    // Unicode whitespace normalises to ASCII space too
    // (proof23): Bearer<NBSP> evaded "bearer ", then
    // display sanitising collapsed it to a space.
    let normalised: String = command
        .chars()
        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect();
    let hay = normalised.as_bytes();
    if SECRET_MARKERS.iter().any(|marker| {
        let needle = marker.as_bytes();
        hay.windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    }) {
        return true;
    }
    credential_shape(&normalised)
}

/// Credential shapes carrying no marker word: URL
/// userinfo with a password, `sshpass -p…`, and
/// `-u user:pass` / `--user=user:pass` (proof 16
/// supplement). Deliberately narrow: a bare `-u admin`
/// or `ssh -p 22` is not a credential.
fn credential_shape(command: &str) -> bool {
    // Every URL in the command, not just the first
    // (proof 19: a credentialed second URL leaked).
    let mut rest = command;
    while let Some((_, after)) = rest.split_once("://") {
        let authority = after.split('/').next().unwrap_or(after);
        if let Some((userinfo, _)) = authority.rsplit_once('@') {
            if userinfo.contains(':') {
                return true;
            }
        }
        rest = after;
    }
    let tokens: Vec<&str> = command.split_whitespace().collect();
    for (i, token) in tokens.iter().enumerate() {
        // Basename, not exact token: /usr/bin/sshpass is
        // the same credential shape (proof 19).
        if token.rsplit(['/', '\\']).next() == Some("sshpass")
            && tokens[i + 1..]
                .iter()
                .any(|t| *t == "-p" || (t.starts_with("-p") && t.len() > 2))
        {
            return true;
        }
        if *token == "-u" || *token == "--user" {
            if tokens.get(i + 1).is_some_and(|t| t.contains(':')) {
                return true;
            }
        }
        if let Some(value) = token
            .strip_prefix("--user=")
            .or_else(|| token.strip_prefix("-u").filter(|v| !v.is_empty()))
        {
            if value.contains(':') {
                return true;
            }
        }
    }
    false
}

/// Wrappers skipped to find the real program (`sudo make`
/// counts as `make`). Kept small and explicit.
const WRAPPERS: &[&str] = &[
    "sudo", "doas", "env", "command", "builtin", "exec", "nice", "time", "nohup", "stdbuf",
];

fn is_env_assignment(token: &str) -> bool {
    match token.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
        }
        None => false,
    }
}

/// (boolean short flags, value-taking short flags,
/// boolean long flags, value-taking long flags) per wrapper.
/// Unknown wrapper flags refuse extraction rather than
/// guessing the next token is the program.
fn wrapper_flags(
    wrapper: &str,
) -> (
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
) {
    match wrapper {
        "sudo" => (
            "ABbEHKnSsv",
            "CcDghpRTtUu",
            &[
                "askpass",
                "background",
                "bell",
                "preserve-env",
                "set-home",
                "non-interactive",
                "stdin",
                "shell",
                "validate",
                "remove-timestamp",
                "reset-timestamp",
                "list",
            ],
            &[
                "close-from",
                "chdir",
                "group",
                "host",
                "prompt",
                "chroot",
                "command-timeout",
                "type",
                "other-user",
                "user",
            ],
        ),
        "doas" => ("Lns", "Cu", &[], &[]),
        "env" => (
            "i0",
            "uCS",
            &["ignore-environment", "null"],
            &["unset", "chdir", "split-string"],
        ),
        "command" => ("pvV", "", &[], &[]),
        "exec" => ("cl", "a", &[], &[]),
        "nice" => ("", "n", &[], &["adjustment"]),
        "time" => ("pv", "fo", &["portable", "verbose"], &["format", "output"]),
        "stdbuf" => ("", "ioe", &[], &["input", "output", "error"]),
        _ => ("", "", &[], &[]),
    }
}

/// Shared program extractor for both analytics modules.
/// Skips leading `NAME=value` assignments and wrappers
/// (consuming known wrapper flag values), strips directory
/// prefixes, and refuses assignment-shaped secrets, leading
/// dashes, controls/spoof-format, shell metacharacters, and
/// overlong names instead of truncating them.
pub(crate) fn extract_program(command: &str) -> Option<String> {
    // Bounded examined prefix; a token cut by the cap is
    // incomplete and must not be guessed at.
    let mut prefix_end = command.len();
    for (i, (idx, _)) in command.char_indices().enumerate() {
        if i == MAX_ANALYSED_COMMAND_CHARS {
            prefix_end = idx;
            break;
        }
    }
    let prefix = &command[..prefix_end];
    let truncated = prefix_end < command.len();
    let tokens: Vec<&str> = prefix.split_whitespace().collect();
    let mut i = 0usize;
    let mut steps = 0usize;
    while i < tokens.len() {
        steps += 1;
        if steps > 64 {
            return None;
        }
        if truncated && i + 1 == tokens.len() && !prefix.ends_with(char::is_whitespace) {
            return None;
        }
        let raw_token = tokens[i];
        let token = raw_token.trim_matches(|c| c == '"' || c == '\'');
        i += 1;
        if token.is_empty() {
            continue;
        }
        // An assignment whose quoted value does not close
        // within the token (`FOO="a b" prog`) must not
        // invent a program from inside the value
        // (proof 16 supplement).
        if let Some((_, value)) = raw_token.split_once('=') {
            let opens = value.starts_with('"') || value.starts_with('\'');
            let quote = value.chars().next().unwrap_or(' ');
            if opens && !(value.len() > 1 && value.ends_with(quote)) {
                return None;
            }
        }
        if is_env_assignment(token) {
            continue;
        }
        if token.contains('=') || token.starts_with('-') {
            return None;
        }
        let base = token
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(token)
            .trim_matches(|c| c == '"' || c == '\'');
        let base = base.strip_suffix(".exe").unwrap_or(base);
        if base.is_empty() {
            return None;
        }
        let wrapper = base.to_ascii_lowercase();
        if WRAPPERS.contains(&wrapper.as_str()) {
            let (bool_short, value_short, bool_long, value_long) = wrapper_flags(&wrapper);
            // Consume wrapper options / assignments.
            loop {
                let Some(&raw) = tokens.get(i) else {
                    return None;
                };
                if truncated && i + 1 == tokens.len() && !prefix.ends_with(char::is_whitespace) {
                    return None;
                }
                let next = raw.trim_matches(|c| c == '"' || c == '\'');
                if next == "--" {
                    i += 1;
                    break;
                }
                if is_env_assignment(next) {
                    i += 1;
                    continue;
                }
                if let Some(long) = next.strip_prefix("--") {
                    let (name, attached) = match long.split_once('=') {
                        Some((name, value)) => (name, Some(value)),
                        None => (long, None),
                    };
                    if bool_long.contains(&name) && attached.is_none() {
                        i += 1;
                    } else if value_long.contains(&name) {
                        i += 1;
                        if attached.is_none() {
                            if i >= tokens.len() {
                                return None;
                            }
                            i += 1;
                        }
                    } else {
                        return None;
                    }
                    continue;
                }
                if next.starts_with('-') && next.len() > 1 {
                    let cluster: Vec<char> = next[1..].chars().collect();
                    let mut consumed_value = false;
                    let mut valid = true;
                    for (j, flag) in cluster.iter().enumerate() {
                        if bool_short.contains(*flag) {
                            continue;
                        }
                        if value_short.contains(*flag) {
                            if j + 1 == cluster.len() {
                                // Value is the next token.
                                if i + 1 >= tokens.len() {
                                    return None;
                                }
                                consumed_value = true;
                            }
                            break;
                        }
                        valid = false;
                        break;
                    }
                    if !valid {
                        return None;
                    }
                    i += 1;
                    if consumed_value {
                        i += 1;
                    }
                    continue;
                }
                break;
            }
            continue;
        }
        if base.chars().any(|c| {
            c.is_control()
                || crate::proof3::is_spoof_format(c)
                || matches!(
                    c,
                    ';' | '|'
                        | '&'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '$'
                        | '`'
                        | '{'
                        | '}'
                        | '*'
                        | '?'
                        | '~'
                        | '#'
                        | '='
                        | '"'
                        | '\''
                )
        }) {
            return None;
        }
        if base.chars().count() > 64 {
            return None;
        }
        return Some(base.to_string());
    }
    None
}

/// Extract the program basename from a command line, or
/// `None` when there is no usable token. Secret-marker
/// commands refuse wholesale; arguments are never returned.
pub fn program_name(command: &str) -> Option<String> {
    if contains_secret_marker(command) {
        return None;
    }
    extract_program(command)
}

/// Analyse blocks with the default slow threshold.
pub fn analyse(blocks: &[BlockRecord]) -> CommandReport {
    analyse_with(blocks, DEFAULT_SLOW_MS)
}

/// Analyse blocks; `slow_ms` is the slow-block threshold.
/// Input past [`MAX_BLOCKS`] keeps the most recent blocks.
pub fn analyse_with(blocks: &[BlockRecord], slow_ms: u64) -> CommandReport {
    let truncated_input = blocks.len() > MAX_BLOCKS;
    // slow_blocks indexes must name blocks in the caller's
    // slice, not the truncated tail (proof 20).
    let index_offset = blocks.len().saturating_sub(MAX_BLOCKS);
    let blocks = if truncated_input {
        &blocks[index_offset..]
    } else {
        blocks
    };
    let mut report = CommandReport {
        total: blocks.len(),
        finished: 0,
        running_or_input: 0,
        succeeded: 0,
        failed: 0,
        unknown_exit: 0,
        success_permille: None,
        exit_codes: Vec::new(),
        other_exit_codes: 0,
        durations: None,
        slow_blocks: Vec::new(),
        longest_failure_streak: 0,
        current_failure_streak: 0,
        total_output_lines: 0,
        max_output_lines: 0,
        top_programs: Vec::new(),
        redacted_commands: 0,
        truncated_input,
    };
    let mut exit_counts: BTreeMap<i32, usize> = BTreeMap::new();
    let mut program_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut durations: Vec<u64> = Vec::new();
    let mut streak = 0usize;

    for (index, block) in blocks.iter().enumerate() {
        if block.finished {
            report.finished += 1;
        } else {
            report.running_or_input += 1;
        }
        // A running block's forged exit code/duration is
        // not a result (proof 19).
        match if block.finished {
            block.exit_code
        } else {
            None
        } {
            Some(0) => {
                report.succeeded += 1;
                streak = 0;
            }
            Some(code) => {
                report.failed += 1;
                *exit_counts.entry(code).or_insert(0) += 1;
                streak += 1;
                report.longest_failure_streak = report.longest_failure_streak.max(streak);
            }
            None => {
                if block.finished {
                    report.unknown_exit += 1;
                }
                streak = 0;
            }
        }
        if let Some(ms) = block.duration_ms.filter(|_| block.finished) {
            durations.push(ms);
            if ms >= slow_ms {
                report.slow_blocks.push(index + index_offset);
            }
        }
        if let Some(lines) = block.output_lines {
            report.total_output_lines = report.total_output_lines.saturating_add(lines);
            report.max_output_lines = report.max_output_lines.max(lines);
        }
        if let Some(command) = &block.command {
            if contains_secret_marker(command) {
                report.redacted_commands += 1;
                *program_counts.entry("<redacted>".into()).or_insert(0) += 1;
            } else if let Some(program) = program_name(command) {
                *program_counts.entry(program).or_insert(0) += 1;
            }
        }
    }
    report.current_failure_streak = streak;

    let known = report.succeeded + report.failed;
    if known > 0 {
        report.success_permille = Some((report.succeeded as u64 * 1000 / known as u64) as u32);
    }

    // Exit-code histogram, most frequent first (ties by code
    // for determinism), capped with the tail folded.
    let mut codes: Vec<(i32, usize)> = exit_counts.into_iter().collect();
    codes.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    if codes.len() > MAX_EXIT_CODES {
        report.other_exit_codes = codes[MAX_EXIT_CODES..]
            .iter()
            .fold(0usize, |a, (_, n)| a.saturating_add(*n));
        codes.truncate(MAX_EXIT_CODES);
    }
    report.exit_codes = codes;

    if !durations.is_empty() {
        durations.sort_unstable();
        let count = durations.len();
        let total: u64 = durations.iter().fold(0u64, |a, &d| a.saturating_add(d));
        let quantile = |permille: usize| -> u64 {
            // Nearest-rank, clamped into range.
            let rank = (permille * count).div_ceil(1000).max(1).min(count);
            durations[rank - 1]
        };
        report.durations = Some(DurationStats {
            count,
            total_ms: total,
            min_ms: durations[0],
            max_ms: durations[count - 1],
            // u128 mean (proof24): saturating total halved
            // the mean of maximal durations.
            mean_ms: (durations.iter().map(|&d| u128::from(d)).sum::<u128>() / count as u128)
                as u64,
            median_ms: quantile(500),
            p90_ms: quantile(900),
        });
    }

    // Slow blocks slowest-first (ties by index).
    report.slow_blocks.sort_by(|&a, &b| {
        blocks[b - index_offset]
            .duration_ms
            .cmp(&blocks[a - index_offset].duration_ms)
            .then(a.cmp(&b))
    });

    let mut programs: Vec<(String, usize)> = program_counts.into_iter().collect();
    programs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    programs.truncate(MAX_TOP_PROGRAMS);
    report.top_programs = programs;

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(command: &str, exit: Option<i32>, ms: Option<u64>) -> BlockRecord {
        BlockRecord {
            prompt_line: 0,
            command: Some(command.into()),
            output_lines: Some(3),
            exit_code: exit,
            duration_ms: ms,
            finished: exit.is_some(),
        }
    }

    #[test]
    fn counts_success_failure_unknown() {
        let blocks = vec![
            block("git status", Some(0), Some(100)),
            block("git push", Some(1), Some(200)),
            block("make", Some(2), Some(300)),
            BlockRecord {
                finished: true,
                ..block("ls", None, None)
            },
            block("sleep 9", None, None), // still running
        ];
        let report = analyse(&blocks);
        assert_eq!(report.total, 5);
        assert_eq!(report.succeeded, 1);
        assert_eq!(report.failed, 2);
        assert_eq!(report.unknown_exit, 1);
        assert_eq!(report.running_or_input, 1);
        assert_eq!(report.success_permille, Some(333));
    }

    #[test]
    fn empty_input_is_a_valid_report() {
        let report = analyse(&[]);
        assert_eq!(report.total, 0);
        assert_eq!(report.success_permille, None);
        assert_eq!(report.durations, None);
        assert!(report.summary().contains("0 command"));
    }

    #[test]
    fn exit_code_histogram_sorted_and_capped() {
        let mut blocks = Vec::new();
        for _ in 0..5 {
            blocks.push(block("false", Some(1), None));
        }
        for code in 2..60 {
            blocks.push(block("x", Some(code), None));
        }
        let report = analyse(&blocks);
        assert_eq!(report.exit_codes[0], (1, 5));
        assert_eq!(report.exit_codes.len(), MAX_EXIT_CODES);
        assert!(report.other_exit_codes > 0);
        let counted: usize = report.exit_codes.iter().map(|(_, n)| n).sum();
        assert_eq!(counted + report.other_exit_codes, report.failed);
    }

    #[test]
    fn duration_stats_quantiles() {
        let blocks: Vec<BlockRecord> = (1..=10)
            .map(|i| block("x", Some(0), Some(i * 100)))
            .collect();
        let report = analyse_with(&blocks, 950);
        let d = report.durations.unwrap();
        assert_eq!(d.count, 10);
        assert_eq!(d.min_ms, 100);
        assert_eq!(d.max_ms, 1000);
        assert_eq!(d.mean_ms, 550);
        assert_eq!(d.median_ms, 500);
        assert_eq!(d.p90_ms, 900);
        assert_eq!(report.slow_blocks, vec![9], "only 1000ms >= 950");
    }

    #[test]
    fn slow_blocks_slowest_first() {
        let blocks = vec![
            block("a", Some(0), Some(6000)),
            block("b", Some(0), Some(9000)),
            block("c", Some(0), Some(100)),
            block("d", Some(0), Some(7000)),
        ];
        let report = analyse(&blocks);
        assert_eq!(report.slow_blocks, vec![1, 3, 0]);
    }

    #[test]
    fn failure_streaks() {
        let blocks = vec![
            block("a", Some(1), None),
            block("b", Some(1), None),
            block("c", Some(0), None),
            block("d", Some(1), None),
            block("e", Some(1), None),
            block("f", Some(1), None),
        ];
        let report = analyse(&blocks);
        assert_eq!(report.longest_failure_streak, 3);
        assert_eq!(report.current_failure_streak, 3);
        // A running block breaks the current streak.
        let mut blocks = blocks;
        blocks.push(block("g", None, None));
        let report = analyse(&blocks);
        assert_eq!(report.longest_failure_streak, 3);
        assert_eq!(report.current_failure_streak, 0);
    }

    #[test]
    fn program_name_extraction() {
        assert_eq!(program_name("git status --short").as_deref(), Some("git"));
        assert_eq!(program_name("/usr/bin/git log").as_deref(), Some("git"));
        assert_eq!(program_name("sudo make install").as_deref(), Some("make"));
        assert_eq!(
            program_name("FOO=bar BAZ=qux cargo test").as_deref(),
            Some("cargo")
        );
        assert_eq!(
            program_name("env RUST_LOG=debug cargo run").as_deref(),
            Some("cargo")
        );
        assert_eq!(
            program_name(".\\build.ps1 -Release").as_deref(),
            Some("build.ps1")
        );
        assert_eq!(program_name(""), None);
        assert_eq!(program_name("   "), None);
        assert_eq!(program_name("FOO=bar"), None, "assignment only");
        assert_eq!(program_name("$(evil) x"), None);
        assert_eq!(program_name("a;b"), None);
    }

    #[test]
    fn secret_commands_are_redacted_wholesale() {
        // Even the program/variable name must not surface.
        assert_eq!(program_name("export API_KEY=hunter2"), None);
        assert_eq!(program_name("curl -H 'Authorization: Bearer abc' x"), None);
        assert!(contains_secret_marker("mysql --password=x"));
        assert!(!contains_secret_marker("git status"));

        let blocks = vec![
            block("export API_KEY=hunter2", Some(0), None),
            block("git status", Some(0), None),
        ];
        let report = analyse(&blocks);
        assert_eq!(report.redacted_commands, 1);
        assert!(report
            .top_programs
            .iter()
            .any(|(name, n)| name == "<redacted>" && *n == 1));
        let rendered = format!("{:?} {}", report.top_programs, report.summary());
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(!rendered.contains("API_KEY"), "{rendered}");
    }

    #[test]
    fn arguments_never_retained() {
        let blocks = vec![block(
            "curl https://example.test/private/path?x=1",
            Some(0),
            None,
        )];
        let report = analyse(&blocks);
        assert_eq!(report.top_programs, vec![("curl".to_string(), 1)]);
        assert!(!format!("{report:?}").contains("example.test"));
    }

    #[test]
    fn top_programs_sorted_and_capped() {
        let mut blocks = Vec::new();
        for i in 0..30 {
            blocks.push(block(&format!("prog{i} run"), Some(0), None));
        }
        for _ in 0..3 {
            blocks.push(block("git status", Some(0), None));
        }
        let report = analyse(&blocks);
        assert_eq!(report.top_programs[0], ("git".to_string(), 3));
        assert_eq!(report.top_programs.len(), MAX_TOP_PROGRAMS);
    }

    #[test]
    fn output_line_totals() {
        let mut a = block("a", Some(0), None);
        a.output_lines = Some(10);
        let mut b = block("b", Some(0), None);
        b.output_lines = Some(250);
        let mut c = block("c", Some(0), None);
        c.output_lines = None;
        let report = analyse(&[a, b, c]);
        assert_eq!(report.total_output_lines, 260);
        assert_eq!(report.max_output_lines, 250);
    }

    #[test]
    fn input_cap_keeps_most_recent() {
        let blocks: Vec<BlockRecord> = (0..MAX_BLOCKS + 5)
            .map(|i| block("x", Some(if i < 5 { 1 } else { 0 }), None))
            .collect();
        let report = analyse(&blocks);
        assert_eq!(report.total, MAX_BLOCKS);
        assert_eq!(report.failed, 0, "oldest failures dropped by cap");
    }

    #[test]
    fn summary_is_counts_only() {
        let blocks = vec![
            block("git status", Some(0), Some(120)),
            block("make", Some(1), Some(9000)),
        ];
        let text = analyse(&blocks).summary();
        assert!(text.contains("2 command(s)"), "{text}");
        assert!(text.contains("50.0% success"), "{text}");
        assert!(!text.contains("git"), "{text}");
    }
}
