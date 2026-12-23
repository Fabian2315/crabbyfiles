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
/// `Debug` carries counts/lengths only, never command
/// text (proof 16).
#[derive(Clone, PartialEq, Eq)]
pub struct CommandRecord {
    pub command: Option<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<u64>,
}

impl std::fmt::Debug for CommandRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandRecord")
            .field(
                "command_chars",
                &self.command.as_ref().map(|c| c.chars().count()),
            )
            .field("exit_code", &self.exit_code)
            .field("duration_ms", &self.duration_ms)
            .finish()
    }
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
    // Cap before cloning: only the most recent MAX_RECORDS
    // blocks are ever analysed (proof14 late audit).
    let blocks = if blocks.len() > MAX_RECORDS {
        &blocks[blocks.len() - MAX_RECORDS..]
    } else {
        blocks
    };
    blocks.iter().map(CommandRecord::from).collect()
}

/// Sanitize a command for display: strip controls and bidi /
/// zero-width marks (a command must read the way it renders),
/// collapse whitespace, cap length with an ellipsis.
/// Examined input is bounded: a long hidden prefix is not
/// scanned whole to find visible text past the cap.
pub fn sanitize_command(command: &str) -> String {
    // Secret-bearing commands redact wholesale: this is
    // the "safe display" helper, so it must not clean a
    // secret into readable form (proof 16 supplement).
    if crate::command_analytics::contains_secret_marker(command) {
        return "<redacted>".to_string();
    }
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut pending_space = false;
    for c in command.chars().take(4096) {
        let hidden = c.is_control() || crate::proof3::is_spoof_format(c);
        if hidden {
            continue;
        }
        if c.is_whitespace() {
            pending_space = out_chars > 0;
            continue;
        }
        let need = usize::from(pending_space) + 1;
        if out_chars + need > MAX_DISPLAY_CHARS {
            out.push('…');
            return out;
        }
        if pending_space {
            out.push(' ');
            out_chars += 1;
            pending_space = false;
        }
        out.push(c);
        out_chars += 1;
    }
    // Examined-cap truncation is signalled, not silent
    // (proof 19: a whitespace/hidden prefix consumed the
    // cap and the visible tail vanished with no ellipsis).
    if command.chars().nth(4096).is_some() && !out.ends_with('…') {
        out.push('…');
    }
    out
}

/// Extract the program a command line ran, for frequency
/// counting. Shared with `command_analytics` so both
/// modules refuse assignment-shaped secrets, unknown
/// wrapper flags, and overlong names identically instead
/// of diverging (proof14 late audit).
pub fn program_of(command: &str) -> Option<String> {
    // Same privacy rule as command_analytics::program_name
    // (proof 16 supplement: this path bypassed the
    // secret-marker check and counted secret-bearing
    // programs by name).
    if crate::command_analytics::contains_secret_marker(command) {
        return None;
    }
    crate::command_analytics::extract_program(command)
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
    /// Input past [`MAX_RECORDS`] was dropped; the stats
    /// cover only the most recent records (proof 16:
    /// previously silent).
    pub truncated_input: bool,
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
    let truncated_input = records.len() > MAX_RECORDS;
    let records = if truncated_input {
        &records[records.len() - MAX_RECORDS..]
    } else {
        records
    };
    let mut stats = HistoryStats {
        total: records.len(),
        truncated_input,
        ..HistoryStats::default()
    };
    let mut durations: Vec<u64> = Vec::new();
    let mut programs: BTreeMap<String, ProgramStats> = BTreeMap::new();
    let mut exit_codes: BTreeMap<i32, usize> = BTreeMap::new();
    let mut slowest_refs: Vec<(&str, u64)> = Vec::new();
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
                // Running / unknown breaks the streak, as
                // in command_analytics (proof 19: the two
                // modules disagreed on the same history).
                streak = 0;
            }
        }
        if let Some(duration) = record.duration_ms {
            durations.push(duration);
            stats.total_duration_ms = stats.total_duration_ms.saturating_add(duration);
            if let Some(command) = &record.command {
                slowest_refs.push((command.as_str(), duration));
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
        // u128 accumulation (proof24): the saturating u64
        // total halved the mean of two u64::MAX durations.
        let sum: u128 = durations.iter().map(|&d| u128::from(d)).sum();
        stats.mean_duration_ms = Some((sum / durations.len() as u128) as u64);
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

    // Only the surviving top-N are sanitised; secret-marker
    // commands are redacted wholesale, never echoed with
    // the secret intact (proof14 late audit).
    // Tie-break on a bounded prefix only (proof22):
    // comparing whole commands made equal-duration sorts
    // memcmp huge shared prefixes. Stable sort keeps
    // input order past the prefix. Chief-call.
    slowest_refs.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.chars().take(64).cmp(b.0.chars().take(64)))
    });
    slowest_refs.truncate(top_n);
    stats.slowest = slowest_refs
        .into_iter()
        .map(|(command, duration)| {
            let shown = if crate::command_analytics::contains_secret_marker(command) {
                "<redacted>".to_string()
            } else {
                sanitize_command(command)
            };
            (shown, duration)
        })
        .collect();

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
        // Proof 19: a running record breaks the streak,
        // matching command_analytics.
        assert_eq!(stats.current_failure_streak, 0);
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
