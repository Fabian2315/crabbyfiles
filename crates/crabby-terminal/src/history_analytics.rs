//! Command-history analytics over shell-integration blocks.
//!
//! Shell integration already records each command's text, exit
//! code, and duration ([`crate::shell_integration::CommandBlock`]);
//! nothing summarized them. This module turns a block list into
//! the answers a terminal UI or an agent review actually wants:
//! success rate, duration percentiles, slowest commands, most
//! used programs and their failure counts, exit-code histogram,
//! and failure streaks.
//!
//! Privacy discipline: command text can contain paths, tokens,
//! and secrets, so analytics never invent new exposure —
//! program names are basenames with arguments dropped, and the
//! slowest-command list carries sanitized, length-capped text
//! the caller already had. Callers that must not surface
//! command text at all can use the aggregate fields only.
//! Everything is bounded: input records are capped, top-N lists
//! are capped, arithmetic saturates.

use crate::shell_integration::CommandBlock;
use std::collections::BTreeMap;

/// Records analyzed in one call; older ones are ignored.
pub const MAX_RECORDS: usize = 10_000;
/// Entries in top-N lists (programs, slowest, exit codes).
pub const MAX_TOP: usize = 20;
/// Characters kept in a displayed command.
pub const MAX_DISPLAY_CHARS: usize = 80;

/// One finished-or-running command, distilled from a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandRecord {
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<u64>,
}

impl From<&CommandBlock> for CommandRecord {
    fn from(block: &CommandBlock) -> Self {
        CommandRecord {
            command: block.command.clone(),
            exit_code: block.exit_code,
            duration_ms: block.duration_ms,
        }
    }
}

pub fn records_from_blocks(blocks: &[CommandBlock]) -> Vec<CommandRecord> {
    blocks.iter().map(CommandRecord::from).collect()
}

/// Sanitize a command for display: strip controls and bidi /
/// zero-width marks (a command must read the way it renders),
/// collapse whitespace, cap length with an ellipsis.
pub fn sanitize_command(command: &str) -> String {
    let mut out = String::new();
    let mut last_space = true;
    for c in command.chars() {
        let hidden = c.is_control() || crate::proof3::is_spoof_format(c);
        if hidden {
            continue;
        }
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if out.chars().count() >= MAX_DISPLAY_CHARS {
            out.push('…');
            break;
        }
        out.push(c);
        last_space = false;
    }
    out.trim_end().to_string()
}

/// Extract the program a command line ran, for frequency
/// counting. Skips leading `NAME=value` environment
/// assignments and common wrappers (`sudo`, `doas`, `env`,
/// `command`, `builtin`, `exec`, `time`, `nice`, `nohup`,
/// `xargs` is *not* skipped — it is the program), strips
/// directory prefixes and quotes, and drops all arguments.
/// Returns `None` for empty or assignment-only lines.
pub fn program_of(command: &str) -> Option<String> {
    let mut tokens = command.split_whitespace().peekable();
    // Bound the scan: a pathological line must not loop here.
    for _ in 0..16 {
        let token = tokens.next()?;
        let token = token.trim_matches(|c| c == '"' || c == '\'');
        if token.is_empty() {
            continue;
        }
        if is_env_assignment(token) {
            continue;
        }
        let base = basename(token);
        match base {
            "sudo" | "doas" | "env" | "command" | "builtin" | "exec" | "time" | "nice"
            | "nohup" | "stdbuf" => {
                // Skip wrapper flags (and flag values for the
                // common `-u user` / `-n 10` shapes is beyond
                // scope; a following non-flag token that is a
                // bare number is treated as a flag value).
                while let Some(next) = tokens.peek() {
                    let next = next.trim_matches(|c| c == '"' || c == '\'');
                    if next.starts_with('-') && next.len() > 1 {
                        tokens.next();
                    } else if is_env_assignment(next) {
                        tokens.next();
                    } else {
                        break;
                    }
                }
                continue;
            }
            _ => {
                if base.is_empty() {
                    return None;
                }
                return Some(base.chars().take(64).collect());
            }
        }
    }
    None
}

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

fn basename(token: &str) -> &str {
    token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(token)
        .trim_end_matches(".exe")
}

/// Per-program rollup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramStats {
    pub program: String,
    pub count: usize,
    pub failures: usize,
    pub total_duration_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct HistoryStats {
    /// Records considered (after the cap).
    pub total: usize,
    /// Records with an exit code.
    pub finished: usize,
    pub succeeded: usize,
    pub failed: usize,
    /// Success share of finished commands, per mille (0–1000);
    /// `None` when nothing finished.
    pub success_rate_permille: Option<u32>,
    pub total_duration_ms: u64,
    pub mean_duration_ms: Option<u64>,
    pub median_duration_ms: Option<u64>,
    pub p90_duration_ms: Option<u64>,
    pub p99_duration_ms: Option<u64>,
    pub distinct_programs: usize,
    /// Most-run programs, count desc then name asc.
    pub top_programs: Vec<ProgramStats>,
    /// Slowest commands (sanitized text, duration), desc.
    pub slowest: Vec<(String, u64)>,
    /// `(exit code, count)`, count desc then code asc.
    pub exit_codes: Vec<(i32, usize)>,
    /// Longest run of consecutive failures anywhere.
    pub longest_failure_streak: usize,
    /// Failures at the tail (most recent commands).
    pub current_failure_streak: usize,
}

/// Percentile of a sorted slice, nearest-rank, `p` in 1..=100.
fn percentile(sorted: &[u64], p: usize) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (p * sorted.len()).div_ceil(100).clamp(1, sorted.len());
    Some(sorted[rank - 1])
}

/// Analyze records (oldest first, as blocks are stored).
/// `top_n` is clamped to [`MAX_TOP`].
pub fn analyze(records: &[CommandRecord], top_n: usize) -> HistoryStats {
    let top_n = top_n.min(MAX_TOP);
    let records = if records.len() > MAX_RECORDS {
        &records[records.len() - MAX_RECORDS..]
    } else {
        records
    };
    let mut stats = HistoryStats {
        total: records.len(),
        ..HistoryStats::default()
    };
    let mut durations: Vec<u64> = Vec::new();
    let mut programs: BTreeMap<String, ProgramStats> = BTreeMap::new();
    let mut exit_codes: BTreeMap<i32, usize> = BTreeMap::new();
    let mut slowest: Vec<(String, u64)> = Vec::new();
    let mut streak = 0usize;

    for record in records {
        match record.exit_code {
            Some(0) => {
                stats.finished += 1;
                stats.succeeded += 1;
                streak = 0;
                *exit_codes.entry(0).or_default() += 1;
            }
            Some(code) => {
                stats.finished += 1;
                stats.failed += 1;
                streak += 1;
                stats.longest_failure_streak = stats.longest_failure_streak.max(streak);
                *exit_codes.entry(code).or_default() += 1;
            }
            None => {
                // Running / unknown: breaks neither streak
                // count nor success math.
            }
        }
        if let Some(duration) = record.duration_ms {
            durations.push(duration);
            stats.total_duration_ms = stats.total_duration_ms.saturating_add(duration);
            if let Some(command) = &record.command {
                slowest.push((sanitize_command(command), duration));
            }
        }
        if let Some(program) = record.command.as_deref().and_then(program_of) {
            let entry = programs.entry(program.clone()).or_insert(ProgramStats {
                program,
                count: 0,
                failures: 0,
                total_duration_ms: 0,
            });
            entry.count += 1;
            if matches!(record.exit_code, Some(code) if code != 0) {
                entry.failures += 1;
            }
            if let Some(duration) = record.duration_ms {
                entry.total_duration_ms = entry.total_duration_ms.saturating_add(duration);
            }
        }
    }
    stats.current_failure_streak = streak;
    if stats.finished > 0 {
        stats.success_rate_permille = Some((stats.succeeded * 1000 / stats.finished) as u32);
    }
    durations.sort_unstable();
    if !durations.is_empty() {
        stats.mean_duration_ms = Some(stats.total_duration_ms / durations.len() as u64);
        stats.median_duration_ms = percentile(&durations, 50);
        stats.p90_duration_ms = percentile(&durations, 90);
        stats.p99_duration_ms = percentile(&durations, 99);
    }
    stats.distinct_programs = programs.len();
    let mut top: Vec<ProgramStats> = programs.into_values().collect();
    top.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.program.cmp(&b.program))
    });
    top.truncate(top_n);
    stats.top_programs = top;

    slowest.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    slowest.truncate(top_n);
    stats.slowest = slowest;

    let mut codes: Vec<(i32, usize)> = exit_codes.into_iter().collect();
    codes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    codes.truncate(top_n);
    stats.exit_codes = codes;
    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(command: &str, exit: Option<i32>, duration: Option<u64>) -> CommandRecord {
        CommandRecord {
            command: Some(command.into()),
            exit_code: exit,
            duration_ms: duration,
        }
    }

    #[test]
    fn program_extraction() {
        assert_eq!(program_of("ls -la").as_deref(), Some("ls"));
        assert_eq!(program_of("/usr/bin/git status").as_deref(), Some("git"));
        assert_eq!(
            program_of("FOO=bar BAZ=1 make test").as_deref(),
            Some("make")
        );
        assert_eq!(
            program_of("sudo systemctl restart x").as_deref(),
            Some("systemctl")
        );
        assert_eq!(
            program_of("sudo -E env FOO=1 cargo build").as_deref(),
            Some("cargo")
        );
        assert_eq!(program_of("time ./run.sh").as_deref(), Some("run.sh"));
        assert_eq!(program_of("\"my prog\" --flag").as_deref(), Some("my"));
        assert_eq!(program_of("FOO=bar"), None);
        assert_eq!(program_of(""), None);
        assert_eq!(program_of("   "), None);
        assert_eq!(
            program_of("C:\\tools\\build.exe x").as_deref(),
            Some("build")
        );
        // Assignment-looking argument after program is irrelevant.
        assert_eq!(program_of("echo A=1").as_deref(), Some("echo"));
        // Pathological wrapper chain terminates.
        assert_eq!(program_of(&"sudo ".repeat(100)), None);
    }

    #[test]
    fn sanitize_strips_controls_and_caps() {
        assert_eq!(sanitize_command("ls\u{1b}[31m -la"), "ls[31m -la");
        assert_eq!(sanitize_command("a\u{202e}b"), "ab");
        assert_eq!(sanitize_command("  echo   hi  "), "echo hi");
        let long = sanitize_command(&"x".repeat(200));
        assert_eq!(long.chars().count(), MAX_DISPLAY_CHARS + 1);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn analyze_basic_stats() {
        let records = vec![
            rec("ls", Some(0), Some(10)),
            rec("git status", Some(0), Some(100)),
            rec("cargo test", Some(101), Some(5000)),
            rec("cargo build", Some(0), Some(3000)),
            rec("cargo test", Some(101), Some(4000)),
            rec("vim notes", None, None), // still running
        ];
        let stats = analyze(&records, 10);
        assert_eq!(stats.total, 6);
        assert_eq!(stats.finished, 5);
        assert_eq!(stats.succeeded, 3);
        assert_eq!(stats.failed, 2);
        assert_eq!(stats.success_rate_permille, Some(600));
        assert_eq!(stats.total_duration_ms, 12_110);
        assert_eq!(stats.median_duration_ms, Some(3000));
        assert_eq!(stats.p90_duration_ms, Some(5000));
        assert_eq!(stats.distinct_programs, 4);
        assert_eq!(stats.top_programs[0].program, "cargo");
        assert_eq!(stats.top_programs[0].count, 3);
        assert_eq!(stats.top_programs[0].failures, 2);
        assert_eq!(stats.slowest[0], ("cargo test".into(), 5000));
        assert_eq!(stats.exit_codes, vec![(0, 3), (101, 2)]);
        assert_eq!(stats.longest_failure_streak, 1);
        // Running tail does not reset the streak.
        assert_eq!(stats.current_failure_streak, 1);
    }

    #[test]
    fn failure_streaks() {
        let records = vec![
            rec("a", Some(1), None),
            rec("b", Some(1), None),
            rec("c", Some(0), None),
            rec("d", Some(2), None),
            rec("e", Some(2), None),
            rec("f", Some(2), None),
        ];
        let stats = analyze(&records, 5);
        assert_eq!(stats.longest_failure_streak, 3);
        assert_eq!(stats.current_failure_streak, 3);
        assert_eq!(stats.success_rate_permille, Some(166));
        assert_eq!(stats.median_duration_ms, None);
    }

    #[test]
    fn empty_and_caps() {
        let stats = analyze(&[], 10);
        assert_eq!(stats.total, 0);
        assert_eq!(stats.success_rate_permille, None);
        assert!(stats.top_programs.is_empty());
        // top_n clamped.
        let records: Vec<_> = (0..50)
            .map(|i| rec(&format!("prog{i}"), Some(0), Some(i)))
            .collect();
        let stats = analyze(&records, 1000);
        assert_eq!(stats.top_programs.len(), MAX_TOP);
        assert_eq!(stats.slowest.len(), MAX_TOP);
        // Record cap keeps the most recent.
        let many: Vec<_> = (0..MAX_RECORDS + 5)
            .map(|_| rec("ls", Some(0), Some(1)))
            .collect();
        assert_eq!(analyze(&many, 1).total, MAX_RECORDS);
    }

    #[test]
    fn percentile_nearest_rank() {
        let sorted: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&sorted, 50), Some(50));
        assert_eq!(percentile(&sorted, 90), Some(90));
        assert_eq!(percentile(&sorted, 99), Some(99));
        assert_eq!(percentile(&sorted, 100), Some(100));
        assert_eq!(percentile(&[7], 50), Some(7));
        assert_eq!(percentile(&[], 50), None);
    }
}
