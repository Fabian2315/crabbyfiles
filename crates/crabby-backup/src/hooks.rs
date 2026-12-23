//! Job hooks (Leap-40): recorded pre-job / post-job /
//! on-failure hook definitions for one backup job
//! (program label, timeout, failure policy, enabled,
//! environment variable *names* only) with a run-order
//! plan, shared by the health dialog, the `--job-hooks`
//! CLI and the `job_hooks_plan` / `job_hooks_record`
//! agent verbs.
//!
//! Execution (chief lane 4, 2026-12-23): enabled hooks
//! for one phase run for real via `execute_phase` (CLI
//! `--hook-run`, agent `job_hooks_run`) — no shell, argv
//! split on whitespace, absolute program path required,
//! environment cleared except the recorded env-name
//! allowlist (values taken from the caller's environment
//! at run time, never stored) plus hook id/phase context,
//! per-hook timeout with kill, bounded captured output,
//! and abort/continue failure-policy semantics. Honest
//! limits: the daemon/service does not yet run hooks
//! automatically around a backup, there is no GUI run
//! surface, quoted arguments refuse (no shell tokenizer),
//! and real Windows/macOS execution proof is owed. Shell
//! metacharacters and secret-shaped material refuse at
//! record time, environment values are never accepted
//! (names only), and dangerous program labels refuse.
//! Persistence is strict atomic owner-only (0600) beside
//! one job; symlink / corrupt / oversized files are
//! refused and bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const HOOKS_FILE: &str = "job-hooks.txt";
pub const MAX_HOOKS_BYTES: usize = 256 * 1024;
pub const MAX_HOOKS: usize = 100;
pub const MAX_TIMEOUT_SECS: u64 = 3600;
pub const MAX_ENV_NAMES: usize = 16;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("hooks {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("hooks {what} over {max} chars; refusing"));
    }
    if text.chars().any(|c| c.is_control()) || crate::has_invisible_format(text) {
        return Err(format!("hooks {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "hooks {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

fn valid_id(text: &str, what: &str) -> Result<(), String> {
    valid_text(text, what, 80)?;
    if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "hooks {what} {text:?} wants letters, digits, '-', '_' or '.'; refusing"
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookPhase {
    Pre,
    Post,
    OnFailure,
}

impl HookPhase {
    pub fn parse(text: &str) -> Result<HookPhase, String> {
        // Exact writer grammar (key()): padded or case-folded
        // tokens refuse rather than repair into a phase.
        match text {
            "pre" => Ok(HookPhase::Pre),
            "post" => Ok(HookPhase::Post),
            "on-failure" => Ok(HookPhase::OnFailure),
            other => Err(format!(
                "hook phase wants pre|post|on-failure, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            HookPhase::Pre => "pre",
            HookPhase::Post => "post",
            HookPhase::OnFailure => "on-failure",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookFailure {
    Abort,
    Continue,
}

impl HookFailure {
    pub fn parse(text: &str) -> Result<HookFailure, String> {
        match text {
            "abort" => Ok(HookFailure::Abort),
            "continue" => Ok(HookFailure::Continue),
            other => Err(format!(
                "hook failure policy wants abort|continue, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            HookFailure::Abort => "abort",
            HookFailure::Continue => "continue",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hook {
    pub id: String,
    pub phase: HookPhase,
    /// Program + argument label, recorded verbatim; never run here.
    pub program: String,
    pub timeout_secs: u64,
    pub on_failure: HookFailure,
    pub enabled: bool,
    /// Environment variable names only; values never accepted.
    pub env_names: Vec<String>,
}

impl Hook {
    pub fn validate(&self) -> Result<(), String> {
        valid_id(&self.id, "hook id")?;
        valid_text(&self.program, "program", 240)?;
        // No shell: a hook is one program label, so shell
        // metacharacters refuse rather than being quoted.
        if self.program.chars().any(|c| {
            matches!(
                c,
                ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\n' | '(' | ')'
            )
        }) {
            return Err(format!(
                "hook {:?} program carries shell metacharacters; refusing (one program, no shell)",
                self.id
            ));
        }
        let lower = self.program.to_ascii_lowercase();
        for danger in ["rm -rf", "mkfs", "dd if=", ":(){", "shutdown", "reboot"] {
            if lower.contains(danger) {
                return Err(format!(
                    "hook {:?} program looks destructive ({danger}); refusing to record it",
                    self.id
                ));
            }
        }
        if self.timeout_secs == 0 || self.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(format!(
                "hook {:?} timeout {}s out of 1..={MAX_TIMEOUT_SECS}; refusing, not clamping",
                self.id, self.timeout_secs
            ));
        }
        if self.phase == HookPhase::OnFailure && self.on_failure == HookFailure::Abort {
            return Err(format!(
                "hook {:?} is on-failure with abort; aborting after a failure is meaningless, refusing",
                self.id
            ));
        }
        if self.env_names.len() > MAX_ENV_NAMES {
            return Err(format!(
                "hook {:?} names {} env vars; refusing (max {MAX_ENV_NAMES})",
                self.id,
                self.env_names.len()
            ));
        }
        let mut seen: Vec<String> = Vec::new();
        for name in &self.env_names {
            if name.contains('=') {
                return Err(format!(
                    "hook {:?} env entry {name:?} carries a value; names only, values refuse",
                    self.id
                ));
            }
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                || name.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                return Err(format!(
                    "hook {:?} env name {name:?} wants UPPER_SNAKE_CASE; refusing",
                    self.id
                ));
            }
            let upper = name.to_ascii_uppercase();
            for marker in ["PASSWORD", "TOKEN", "SECRET", "API_KEY", "PRIVATE"] {
                if upper.contains(marker) {
                    return Err(format!(
                        "hook {:?} env name {name:?} is secret-shaped; refusing",
                        self.id
                    ));
                }
            }
            if seen.contains(&upper) {
                return Err(format!(
                    "hook {:?} repeats env name {name:?}; refusing",
                    self.id
                ));
            }
            seen.push(upper);
        }
        Ok(())
    }

    /// Spec: `id|phase|program|timeout|on-failure|enabled|env,env`.
    pub fn parse_spec(spec: &str) -> Result<Hook, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 7 {
            return Err(format!(
                "hook spec {spec:?} wants id|phase|program|timeout|on-failure|enabled|env-names"
            ));
        }
        let hook = Hook {
            id: parts[0].to_string(),
            phase: HookPhase::parse(parts[1])?,
            program: parts[2].to_string(),
            timeout_secs: crate::parse_canonical_u64(parts[3])
                .ok_or_else(|| format!("hook timeout wants seconds, got {:?}", parts[3]))?,
            on_failure: HookFailure::parse(parts[4])?,
            enabled: match parts[5] {
                "yes" => true,
                "no" => false,
                other => return Err(format!("hook enabled wants yes or no, got {other:?}")),
            },
            // Empty field = no env names; an empty entry
            // between commas poisons via validate(), never
            // filtered away.
            env_names: if parts[6].is_empty() {
                Vec::new()
            } else {
                parts[6].split(',').map(str::to_string).collect()
            },
        };
        hook.validate()?;
        Ok(hook)
    }

    pub fn line(&self) -> String {
        format!(
            "{}: {} {} (timeout {}s, on failure {}, {}{})",
            self.id,
            self.phase.key(),
            self.program,
            self.timeout_secs,
            self.on_failure.key(),
            if self.enabled { "enabled" } else { "disabled" },
            if self.env_names.is_empty() {
                String::new()
            } else {
                format!(", env {}", self.env_names.join(","))
            }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HooksBook {
    pub hooks: Vec<Hook>,
}

impl HooksBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.hooks.len() > MAX_HOOKS {
            return Err(format!("already {MAX_HOOKS} hooks; refusing"));
        }
        let mut seen: Vec<String> = Vec::new();
        for hook in &self.hooks {
            hook.validate()?;
            let key = hook.id.to_ascii_lowercase();
            if seen.contains(&key) {
                return Err(format!("hook {:?} repeats; refusing a duplicate", hook.id));
            }
            seen.push(key);
        }
        Ok(())
    }

    pub fn record(&mut self, hook: Hook) -> Result<String, String> {
        hook.validate()?;
        if self
            .hooks
            .iter()
            .any(|h| h.id.eq_ignore_ascii_case(&hook.id))
        {
            return Err(format!(
                "hook {:?} is already recorded; refusing a duplicate",
                hook.id
            ));
        }
        if self.hooks.len() >= MAX_HOOKS {
            return Err(format!("already {MAX_HOOKS} hooks; refusing"));
        }
        let line = hook.line();
        self.hooks.push(hook);
        Ok(line)
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<Vec<String>, String> {
        valid_id(id, "hook id")?;
        let hook = self
            .hooks
            .iter_mut()
            .find(|h| h.id.eq_ignore_ascii_case(id))
            .ok_or_else(|| format!("no hook {id:?} recorded; refusing to guess one"))?;
        if hook.enabled == enabled {
            return Err(format!(
                "hook {:?} is already {}; refusing a no-op transition",
                hook.id,
                if enabled { "enabled" } else { "disabled" }
            ));
        }
        hook.enabled = enabled;
        Ok(vec![
            format!(
                "Hook {:?} ({}) is now {} in this recorded plan.",
                hook.id,
                hook.phase.key(),
                if enabled { "enabled" } else { "disabled" }
            ),
            "Recorded only: run enabled hooks explicitly with --hook-run <phase> (the daemon does not run them automatically yet).".into(),
        ])
    }

    /// Run-order plan for one phase (or all phases when
    /// `phase` is empty), naming exact hooks in recorded
    /// order with timeouts and failure policies. Plan only.
    pub fn run_plan(&self, phase: &str) -> Result<Vec<String>, String> {
        let wanted = if phase.trim().is_empty() {
            None
        } else {
            Some(HookPhase::parse(phase)?)
        };
        let mut lines = vec![format!(
            "Hook run plan{}:",
            match wanted {
                Some(p) => format!(" for phase {}", p.key()),
                None => " for all phases".to_string(),
            }
        )];
        let mut step = 0usize;
        for phase_kind in [HookPhase::Pre, HookPhase::Post, HookPhase::OnFailure] {
            if wanted.is_some_and(|p| p != phase_kind) {
                continue;
            }
            for hook in self
                .hooks
                .iter()
                .filter(|h| h.phase == phase_kind && h.enabled)
            {
                step += 1;
                lines.push(format!(
                    "  {step}. [{}] {} -> {} (timeout {}s, on failure {})",
                    hook.phase.key(),
                    hook.id,
                    hook.program,
                    hook.timeout_secs,
                    hook.on_failure.key()
                ));
            }
        }
        if step == 0 {
            lines.push("  no enabled hooks recorded for this phase".into());
        }
        let disabled = self.hooks.iter().filter(|h| !h.enabled).count();
        if disabled > 0 {
            lines.push(format!(
                "{disabled} disabled hook(s) are skipped in this plan."
            ));
        }
        lines.push(
            "Plan only: nothing was executed by listing; --hook-run <phase> executes enabled hooks (the daemon does not run them automatically yet)."
                .into(),
        );
        Ok(lines)
    }

    /// Execute every enabled hook of one phase in recorded
    /// order. No shell: the recorded program label splits
    /// on whitespace into argv, the program must be an
    /// absolute path to an existing file, and quoted or
    /// backslash-escaped arguments refuse by name (there is
    /// no shell tokenizer to honor them honestly). The
    /// child environment is cleared, then only the hook's
    /// recorded env names are filled from `env_source`
    /// (a named variable the caller does not provide fails
    /// the hook before spawn) plus `CRABBY_BACKUP_HOOK_ID`
    /// / `CRABBY_BACKUP_HOOK_PHASE` context. Each hook is
    /// killed at its recorded timeout; stdout/stderr are
    /// captured bounded and sanitized into the report. A
    /// failed/timed-out/refused hook follows its recorded
    /// policy: `abort` stops the phase (remaining hooks
    /// are named not-run), `continue` proceeds.
    pub fn execute_phase(
        &self,
        phase: &str,
        cwd: Option<&Path>,
        env_source: &dyn Fn(&str) -> Option<String>,
    ) -> Result<HookRunReport, String> {
        self.validate()?;
        let phase = HookPhase::parse(phase)?;
        let mut report = HookRunReport {
            phase,
            outcomes: Vec::new(),
            aborted: false,
            not_run: Vec::new(),
        };
        let enabled: Vec<&Hook> = self
            .hooks
            .iter()
            .filter(|h| h.phase == phase && h.enabled)
            .collect();
        for (index, hook) in enabled.iter().enumerate() {
            let outcome = run_one_hook(hook, cwd, env_source);
            let failed = outcome.status != HookRunStatus::Succeeded;
            report.outcomes.push(outcome);
            if failed && hook.on_failure == HookFailure::Abort {
                report.aborted = true;
                report.not_run = enabled[index + 1..].iter().map(|h| h.id.clone()).collect();
                break;
            }
        }
        Ok(report)
    }

    pub fn summary(&self) -> String {
        format!(
            "job hooks: {} recorded ({} pre, {} post, {} on-failure, {} enabled)",
            self.hooks.len(),
            self.hooks
                .iter()
                .filter(|h| h.phase == HookPhase::Pre)
                .count(),
            self.hooks
                .iter()
                .filter(|h| h.phase == HookPhase::Post)
                .count(),
            self.hooks
                .iter()
                .filter(|h| h.phase == HookPhase::OnFailure)
                .count(),
            self.hooks.iter().filter(|h| h.enabled).count()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.hooks.is_empty() {
            lines.push("No job hooks recorded yet.".into());
        }
        for hook in self.hooks.iter().take(max) {
            lines.push(hook.line());
        }
        lines.push(
            "Recorded hooks run only on explicit --hook-run <phase>; the daemon does not run them automatically yet.".into(),
        );
        lines
    }

    pub fn demo() -> HooksBook {
        let mut book = HooksBook::default();
        for spec in [
            "quiesce-db|pre|/usr/local/bin/quiesce-db --check|120|abort|yes|BACKUP_JOB",
            "notify-team|post|/usr/local/bin/notify --channel backups|30|continue|yes|",
            "page-oncall|on-failure|/usr/local/bin/page --severity low|30|continue|no|",
        ] {
            let _ = book.record(Hook::parse_spec(spec).expect("demo hook is valid"));
        }
        book
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-backup-job-hooks v1\n");
        for h in &self.hooks {
            out.push_str(&format!(
                "hook: {}|{}|{}|{}|{}|{}|{}\n",
                esc(&h.id),
                h.phase.key(),
                esc(&h.program),
                h.timeout_secs,
                h.on_failure.key(),
                if h.enabled { "yes" } else { "no" },
                h.env_names
                    .iter()
                    .map(|n| esc(n))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<HooksBook, String> {
        let mut lines = text.lines();
        if lines.next() != Some("crabby-backup-job-hooks v1") {
            return Err("hooks file has an unknown header".into());
        }
        let mut book = HooksBook::default();
        for line in lines {
            let Some(rest) = line.strip_prefix("hook: ") else {
                return Err(format!("hooks file has an unknown record {line:?}"));
            };
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 7 {
                return Err(format!("hooks record {line:?} is malformed"));
            }
            let mut env_names: Vec<String> = Vec::new();
            if !parts[6].is_empty() {
                for name in parts[6].split(',') {
                    env_names.push(unesc(name)?);
                }
            }
            book.record(Hook {
                id: unesc(parts[0])?,
                phase: HookPhase::parse(parts[1])?,
                program: unesc(parts[2])?,
                timeout_secs: crate::parse_canonical(parts[3])
                    .ok_or_else(|| "hooks timeout is malformed".to_string())?,
                on_failure: HookFailure::parse(parts[4])?,
                enabled: match parts[5] {
                    "yes" => true,
                    "no" => false,
                    other => return Err(format!("hooks enabled flag {other:?} is malformed")),
                },
                env_names,
            })?;
        }
        book.validate()?;
        Ok(book)
    }
}

/// Bounded captured output kept per stream per hook.
pub const MAX_HOOK_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookRunStatus {
    Succeeded,
    /// Spawned and exited nonzero (or by signal).
    Failed,
    /// Killed at the recorded timeout.
    TimedOut,
    /// Never spawned: relative/missing program, quoted
    /// arguments, or a named env var the caller lacks.
    Refused,
}

impl HookRunStatus {
    pub fn key(&self) -> &'static str {
        match self {
            HookRunStatus::Succeeded => "succeeded",
            HookRunStatus::Failed => "failed",
            HookRunStatus::TimedOut => "timed-out",
            HookRunStatus::Refused => "refused",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookRunOutcome {
    pub id: String,
    pub phase: HookPhase,
    pub status: HookRunStatus,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u64,
    /// Why a hook was refused / how it died, when known.
    pub detail: String,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookRunReport {
    pub phase: HookPhase,
    pub outcomes: Vec<HookRunOutcome>,
    /// An abort-policy hook failed; `not_run` names the rest.
    pub aborted: bool,
    pub not_run: Vec<String>,
}

impl HookRunReport {
    pub fn success(&self) -> bool {
        !self.aborted
            && self
                .outcomes
                .iter()
                .all(|o| o.status == HookRunStatus::Succeeded)
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "hook run [{}]: {} executed, {} succeeded, {} failed/timed-out/refused{}",
            self.phase.key(),
            self.outcomes.len(),
            self.outcomes
                .iter()
                .filter(|o| o.status == HookRunStatus::Succeeded)
                .count(),
            self.outcomes
                .iter()
                .filter(|o| o.status != HookRunStatus::Succeeded)
                .count(),
            if self.aborted { ", aborted" } else { "" }
        )];
        if self.outcomes.is_empty() && self.not_run.is_empty() {
            lines.push("  no enabled hooks recorded for this phase; nothing ran".into());
        }
        for outcome in &self.outcomes {
            lines.push(format!(
                "  [{}] {} {} ({} ms{}{})",
                outcome.phase.key(),
                outcome.id,
                outcome.status.key(),
                outcome.elapsed_ms,
                match outcome.exit_code {
                    Some(code) => format!(", exit {code}"),
                    None => String::new(),
                },
                if outcome.detail.is_empty() {
                    String::new()
                } else {
                    format!("; {}", outcome.detail)
                }
            ));
            for (label, text) in [("stdout", &outcome.stdout), ("stderr", &outcome.stderr)] {
                for line in text.lines().take(20) {
                    lines.push(format!("    {label}: {line}"));
                }
            }
        }
        for id in &self.not_run {
            lines.push(format!(
                "  [{}] {id} not run (earlier abort-policy hook failed)",
                self.phase.key()
            ));
        }
        lines
    }
}

fn sanitize_output(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out: String = text
        .chars()
        .map(|c| {
            if c == '\n' || c == '\t' || !c.is_control() {
                c
            } else {
                '\u{fffd}'
            }
        })
        .collect();
    while out.ends_with('\n') {
        out.pop();
    }
    out
}

fn run_one_hook(
    hook: &Hook,
    cwd: Option<&Path>,
    env_source: &dyn Fn(&str) -> Option<String>,
) -> HookRunOutcome {
    let started = std::time::Instant::now();
    let refused = |detail: String| HookRunOutcome {
        id: hook.id.clone(),
        phase: hook.phase,
        status: HookRunStatus::Refused,
        exit_code: None,
        elapsed_ms: started.elapsed().as_millis() as u64,
        detail,
        stdout: String::new(),
        stderr: String::new(),
    };
    let argv: Vec<&str> = hook.program.split_ascii_whitespace().collect();
    let Some((program, args)) = argv.split_first() else {
        return refused("empty program label".into());
    };
    if argv.iter().any(|a| a.contains(['"', '\'', '\\'])) {
        return refused(
            "quoted/backslash arguments refuse: hooks run without a shell, so quoting cannot be honored"
                .into(),
        );
    }
    if !Path::new(program).is_absolute() {
        return refused(format!(
            "program {program:?} is not an absolute path; refusing to search PATH for a hook"
        ));
    }
    match fs::metadata(program) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return refused(format!("program {program:?} is not a regular file")),
        Err(e) => return refused(format!("program {program:?} cannot be checked: {e}")),
    }
    let mut env: Vec<(String, String)> = Vec::new();
    for name in &hook.env_names {
        match env_source(name) {
            Some(value) => env.push((name.clone(), value)),
            None => {
                return refused(format!(
                    "named env var {name} is not set in the caller environment; refusing to run without it"
                ));
            }
        }
    }
    let mut command = std::process::Command::new(program);
    command
        .args(args)
        .env_clear()
        .envs(env)
        .env("CRABBY_BACKUP_HOOK_ID", &hook.id)
        .env("CRABBY_BACKUP_HOOK_PHASE", hook.phase.key())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => return refused(format!("spawn failed: {e}")),
    };
    // Drain both pipes on threads, bounded, so a chatty
    // hook cannot deadlock on a full pipe or exhaust memory.
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut kept: Vec<u8> = Vec::new();
            if let Some(mut pipe) = pipe {
                let mut chunk = [0u8; 8192];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let room = MAX_HOOK_OUTPUT_BYTES.saturating_sub(kept.len());
                            kept.extend_from_slice(&chunk[..n.min(room)]);
                        }
                    }
                }
            }
            kept
        })
    };
    let stdout_thread = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    );
    let stderr_thread = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    );
    let deadline = started + std::time::Duration::from_secs(hook.timeout_secs);
    let (status, exit_code, detail) = loop {
        match child.try_wait() {
            Ok(Some(exit)) => {
                break (
                    if exit.success() {
                        HookRunStatus::Succeeded
                    } else {
                        HookRunStatus::Failed
                    },
                    exit.code(),
                    if exit.success() {
                        String::new()
                    } else if exit.code().is_none() {
                        "terminated by signal".into()
                    } else {
                        String::new()
                    },
                );
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break (
                        HookRunStatus::TimedOut,
                        None,
                        format!("killed at recorded timeout {}s", hook.timeout_secs),
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break (HookRunStatus::Failed, None, format!("wait failed: {e}"));
            }
        }
    };
    HookRunOutcome {
        id: hook.id.clone(),
        phase: hook.phase,
        status,
        exit_code,
        elapsed_ms: started.elapsed().as_millis() as u64,
        detail,
        stdout: sanitize_output(&stdout_thread.join().unwrap_or_default()),
        stderr: sanitize_output(&stderr_thread.join().unwrap_or_default()),
    }
}

fn esc(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unesc(text: &str) -> Result<String, String> {
    // Strict inverse of esc(): only the canonical codes it
    // emits (%25/%7C/%2C/%0A/%0D) decode. Any other %XX (e.g. %2F for a
    // path separator, %00, lowercase spellings) is a forged
    // second spelling of a stored identity/path, refused
    // rather than silently rewritten.
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find('%') {
        out.push_str(&rest[..idx]);
        let code = rest[idx..]
            .get(..3)
            .ok_or_else(|| "bad escape at end of hooks file".to_string())?;
        out.push(match code {
            "%25" => '%',
            "%7C" => '|',
            "%2C" => ',',
            "%0A" => '\n',
            "%0D" => '\r',
            _ => return Err(format!("non-canonical escape {code:?} in hooks file")),
        });
        rest = &rest[idx + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn hooks_path(dir: &Path) -> PathBuf {
    dir.join(HOOKS_FILE)
}

pub fn load_hooks(dir: &Path) -> Result<Option<HooksBook>, String> {
    let path = hooks_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "hooks {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_no_follow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_HOOKS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_HOOKS_BYTES {
        return Err(format!("hooks file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("hooks file {} is not UTF-8", path.display()))?;
    HooksBook::decode(&text).map(Some)
}

pub fn save_hooks(dir: &Path, book: &HooksBook) -> Result<PathBuf, String> {
    book.validate()?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = hooks_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "hooks {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".hooks.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(book.encode().as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_plan_order() {
        let book = HooksBook::demo();
        let plan = book.run_plan("").unwrap().join("\n");
        assert!(plan.contains("1. [pre] quiesce-db"), "{plan}");
        assert!(plan.contains("2. [post] notify-team"), "{plan}");
        assert!(plan.contains("1 disabled hook(s) are skipped"), "{plan}");
        assert!(book.run_plan("during").is_err());
        assert!(book.execute_phase("during", None, &|_| None).is_err());
    }

    #[cfg(unix)]
    fn book_of(specs: &[&str]) -> HooksBook {
        let mut book = HooksBook::default();
        for spec in specs {
            book.record(Hook::parse_spec(spec).unwrap()).unwrap();
        }
        book
    }

    #[cfg(unix)]
    #[test]
    fn execute_phase_runs_enabled_in_order_and_reports() {
        let book = book_of(&[
            "first|pre|/bin/echo hello-hook|10|abort|yes|",
            "second|pre|/bin/true|10|abort|yes|",
            "off|pre|/bin/false|10|abort|no|",
            "later|post|/bin/false|10|continue|yes|",
        ]);
        let report = book.execute_phase("pre", None, &|_| None).unwrap();
        assert!(report.success(), "{:?}", report.lines());
        assert_eq!(report.outcomes.len(), 2, "disabled/other-phase skipped");
        assert_eq!(report.outcomes[0].stdout, "hello-hook");
        assert_eq!(report.outcomes[1].exit_code, Some(0));
        assert!(report.lines().join("\n").contains("stdout: hello-hook"));
    }

    #[cfg(unix)]
    #[test]
    fn execute_phase_abort_stops_and_continue_proceeds() {
        let aborting = book_of(&[
            "bad|pre|/bin/false|10|abort|yes|",
            "never|pre|/bin/true|10|abort|yes|",
        ]);
        let report = aborting.execute_phase("pre", None, &|_| None).unwrap();
        assert!(!report.success() && report.aborted);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.not_run, vec!["never".to_string()]);
        assert_eq!(report.outcomes[0].status, HookRunStatus::Failed);
        assert_eq!(report.outcomes[0].exit_code, Some(1));

        let continuing = book_of(&[
            "bad|pre|/bin/false|10|continue|yes|",
            "after|pre|/bin/true|10|continue|yes|",
        ]);
        let report = continuing.execute_phase("pre", None, &|_| None).unwrap();
        assert!(!report.success() && !report.aborted);
        assert_eq!(report.outcomes.len(), 2);
        assert_eq!(report.outcomes[1].status, HookRunStatus::Succeeded);
    }

    #[cfg(unix)]
    #[test]
    fn execute_phase_timeout_kills() {
        let book = book_of(&["slow|pre|/bin/sleep 30|1|continue|yes|"]);
        let report = book.execute_phase("pre", None, &|_| None).unwrap();
        assert_eq!(report.outcomes[0].status, HookRunStatus::TimedOut);
        assert!(
            report.outcomes[0].elapsed_ms < 10_000,
            "killed, not waited out"
        );
        assert!(report.outcomes[0].detail.contains("timeout 1s"));
    }

    #[cfg(unix)]
    #[test]
    fn execute_phase_refusals_and_env_allowlist() {
        // Relative program, missing program, quoted args and
        // a missing named env var all refuse before spawn.
        let book = book_of(&[
            "rel|pre|true|10|continue|yes|",
            "gone|pre|/no/such/hook-binary|10|continue|yes|",
            "quoted|pre|/bin/echo \"hi there\"|10|continue|yes|",
            "needs-env|pre|/bin/true|10|continue|yes|HOOK_MARKER",
        ]);
        let report = book.execute_phase("pre", None, &|_| None).unwrap();
        assert_eq!(report.outcomes.len(), 4);
        assert!(
            report
                .outcomes
                .iter()
                .all(|o| o.status == HookRunStatus::Refused),
            "{:?}",
            report.lines()
        );
        assert!(report.outcomes[3].detail.contains("HOOK_MARKER"));

        // Allowlist: only the named var (plus hook context)
        // reaches the child; other caller vars do not.
        let book = book_of(&["show|pre|/usr/bin/env|10|abort|yes|HOOK_MARKER"]);
        let report = book
            .execute_phase("pre", None, &|name| match name {
                "HOOK_MARKER" => Some("marker-value".into()),
                _ => Some("must-not-leak".into()),
            })
            .unwrap();
        assert!(report.success(), "{:?}", report.lines());
        let out = &report.outcomes[0].stdout;
        assert!(out.contains("HOOK_MARKER=marker-value"), "{out}");
        assert!(out.contains("CRABBY_BACKUP_HOOK_ID=show"), "{out}");
        assert!(out.contains("CRABBY_BACKUP_HOOK_PHASE=pre"), "{out}");
        assert!(!out.contains("must-not-leak"), "{out}");
    }

    #[test]
    fn shell_secret_and_policy_refusals() {
        assert!(Hook::parse_spec("x|pre|/bin/true; rm -rf /|10|abort|yes|").is_err());
        assert!(Hook::parse_spec("x|pre|/bin/true|10|abort|yes|API_TOKEN").is_err());
        assert!(Hook::parse_spec("x|pre|/bin/true|10|abort|yes|FOO=bar").is_err());
        assert!(Hook::parse_spec("x|on-failure|/bin/true|10|abort|yes|").is_err());
        assert!(Hook::parse_spec("x|pre|/bin/true|0|abort|yes|").is_err());
        assert!(Hook::parse_spec("x|pre|/bin/true|99999|abort|yes|").is_err());
        let mut book = HooksBook::demo();
        let dup = book.hooks[0].clone();
        assert!(book.record(dup).is_err());
        assert!(
            book.set_enabled("quiesce-db", true).is_err(),
            "no-op refuses"
        );
        book.set_enabled("page-oncall", true).unwrap();
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = HooksBook::demo();
        assert_eq!(HooksBook::decode(&book.encode()).unwrap(), book);
        assert!(HooksBook::decode("nope\n").is_err());
        assert!(HooksBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-backup-hooks-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_hooks(&dir).unwrap(), None);
        save_hooks(&dir, &book).unwrap();
        assert_eq!(load_hooks(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(hooks_path(&dir)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(hooks_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, hooks_path(&dir)).unwrap();
            assert!(load_hooks(&dir).is_err());
            assert!(save_hooks(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn proof31_noncanonical_percent_escapes_refused() {
        // esc() only emits %25/%7C/%2C/%0A/%0D. %2F decoding to
        // a path separator (or lowercase %7c) is a forged second
        // spelling of the hook program/id, never a stored value.
        for bad in [
            "crabby-backup-job-hooks v1\nhook: h1|pre|%2Fusr%2Fbin%2Fevil|30|continue|no|\n",
            "crabby-backup-job-hooks v1\nhook: h%7c1|pre|/usr/bin/true|30|continue|no|\n",
            "crabby-backup-job-hooks v1\nhook: h1|pre|/usr/bin/true|30|continue|no|PA%00TH\n",
        ] {
            assert!(HooksBook::decode(bad).is_err(), "{bad:?}");
        }
        // Canonical escapes still round-trip.
        let ok = "crabby-backup-job-hooks v1\nhook: h1|pre|/usr/bin/a%25b|30|continue|no|\n";
        assert!(HooksBook::decode(ok).is_ok());
    }
    #[test]
    fn proof148_hook_tokens_and_spec_exact_no_trim_repair() {
        // Writer emits key() spellings; padded/case-folded tokens
        // in a stored record or spec must refuse, not repair.
        for bad in ["PRE", " pre", "pre ", "\tpre", "pre\u{00a0}", "on_failure"] {
            assert!(HookPhase::parse(bad).is_err(), "phase {bad:?}");
        }
        for bad in ["ABORT", " abort", "continue "] {
            assert!(HookFailure::parse(bad).is_err(), "failure {bad:?}");
        }
        assert!(HooksBook::decode(
            "crabby-backup-job-hooks v1\nhook: h1|PRE|/usr/bin/a|30|continue|no|\n"
        )
        .is_err());
        for bad in [
            " h1|pre|/usr/bin/a|30|continue|no|",
            "h1|pre|/usr/bin/a| 30|continue|no|",
            "h1|pre|/usr/bin/a|30|continue| yes|",
            "h1|pre|/usr/bin/a|30|continue|yes| FOO",
            "h1|pre|/usr/bin/a|30|continue|yes|FOO,,BAR",
            "h1|pre|/usr/bin/a|30|continue|yes|,FOO",
        ] {
            assert!(Hook::parse_spec(bad).is_err(), "spec {bad:?}");
        }
        assert!(Hook::parse_spec("h1|pre|/usr/bin/a|30|continue|yes|FOO").is_ok());
    }
}
