//! Recovery boot-mode detection from the kernel command line
//! (Leap 6 distro wiring).
//!
//! The distro boot menu (0910 hook) derives a prototype recovery
//! entry carrying `crabby.recovery=1` and explicitly no persistence
//! parameters, and the first-boot hook skips recovery boots. This
//! module is the read-only consumer of that flag: it classifies the
//! current boot, states the safe plan a recovery session would
//! follow, and lists what is refused. It never mounts, writes, or
//! executes anything; restore/reset execution stays disabled and
//! helper-gated exactly as in the rest of this crate.
//!
//! The parser treats the command line as hostile input: it is
//! length-capped, token-capped, quote-aware, and never panics on
//! malformed, duplicated, or contradictory parameters. Ambiguity is
//! reported as `Inconsistent`, never silently resolved in favour of
//! the more powerful mode.

use crate::{escape_json, sanitize_text};

/// Hard cap on command-line bytes considered. Real kernel command
/// lines are far smaller; anything beyond this is truncated and the
/// truncation itself is reported as a finding.
pub const MAX_CMDLINE_BYTES: usize = 16_384;
/// Hard cap on tokens considered.
pub const MAX_CMDLINE_TOKENS: usize = 512;

/// Read a command-line file for [`boot_status_from_cmdline`]
/// without loading it whole. The parser considers at most
/// `MAX_CMDLINE_BYTES` chars and reports truncation beyond
/// `MAX_CMDLINE_BYTES` bytes, so reading `4 * MAX_CMDLINE_BYTES + 1`
/// bytes (the widest UTF-8 encoding of the considered chars, plus
/// one byte proving there was more) preserves its verdict and
/// findings exactly. A non-regular file (fifo, device) is refused
/// instead of blocking; `/proc/cmdline` reports as a regular file.
/// A symlink to a regular file is followed, as with a plain read.
pub fn read_cmdline_file(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    // Stat before opening: opening a fifo for reading blocks until
    // a writer appears, so the regular-file check must come first.
    // O_NONBLOCK then closes the stat-then-open swap window (it is
    // harmless on a regular file); the fstat re-check refuses a
    // non-regular file swapped in after the stat.
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(target_os = "linux")]
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(not(target_os = "linux"))]
        const O_NONBLOCK: i32 = 0x0004;
        opts.custom_flags(O_NONBLOCK);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(4 * MAX_CMDLINE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootMode {
    /// No recovery flag: an ordinary (live or installed) boot.
    Normal,
    /// `crabby.recovery=1`, consistent with the recovery entry.
    Recovery,
    /// Contradictory or ambiguous parameters; fail closed.
    Inconsistent,
    /// Command line could not be read at all.
    Unknown,
}

impl BootMode {
    pub fn id(self) -> &'static str {
        match self {
            BootMode::Normal => "normal",
            BootMode::Recovery => "recovery",
            BootMode::Inconsistent => "inconsistent",
            BootMode::Unknown => "unknown",
        }
    }
    /// Process exit code for `--boot-status`: 0 for a consistent
    /// classification, 3 when the boot cannot be trusted as either
    /// normal or recovery (mirrors crabby-update-check's incomplete).
    pub fn exit_code(self) -> i32 {
        match self {
            BootMode::Normal | BootMode::Recovery => 0,
            BootMode::Inconsistent | BootMode::Unknown => 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootStatus {
    pub mode: BootMode,
    /// `boot=live` present (live session rather than installed).
    pub live: bool,
    /// Any live-boot persistence parameter present.
    pub persistence: bool,
    /// `crabby.smoke=1` present (boot-smoke harness boot).
    pub smoke: bool,
    /// Every `crabby.recovery` value seen, in order ("" = bare flag).
    pub recovery_values: Vec<String>,
    /// `root=` value if present (first one wins for display; a
    /// second, different value is an inconsistency finding).
    pub root: Option<String>,
    pub findings: Vec<String>,
    /// What a recovery session would do, in order. Plan only.
    pub plan: Vec<String>,
    /// What is refused in this build, always.
    pub refusals: Vec<String>,
}

fn refusals() -> Vec<String> {
    vec![
        "restore/reset/recovery-drive execution: disabled in this build (privileged helper does not exist yet)".into(),
        "mounting or mutating the persistence volume from a recovery boot: refused".into(),
        "consuming the first-boot done marker from a recovery boot: refused".into(),
    ]
}

fn recovery_plan() -> Vec<String> {
    vec![
        "land on a plain desktop; skip the first-boot wizard without consuming its marker".into(),
        "do not mount persistent storage (recovery entry carries no persistence parameters)".into(),
        "scan restore-point providers read-only and report what is verifiable".into(),
        "present gated restore/reset plans for review; execute nothing".into(),
    ]
}

/// Detailed tokenization result: ambiguity (truncation or an
/// unterminated quote) is reported, never silently resolved.
struct ParsedCmdline {
    params: Vec<(String, Option<String>)>,
    truncated_bytes: bool,
    truncated_tokens: bool,
    unterminated_quote: bool,
    /// A quote appeared in a token's key (or a bare token):
    /// the kernel never strips those, so the flag it seems
    /// to spell is not evidence the kernel saw it.
    quoted_key: bool,
}

fn parse_cmdline_detailed(input: &str) -> ParsedCmdline {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_cur = false;
    let mut truncated_tokens = false;
    let mut stopped = false;
    let mut quoted_key = false;
    for c in input.chars().take(MAX_CMDLINE_BYTES) {
        if in_quotes {
            if c == '"' {
                in_quotes = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '"' => {
                if !cur.contains('=') {
                    quoted_key = true;
                }
                in_quotes = true;
                has_cur = true;
            }
            // Kernel splits on ASCII whitespace only; a Unicode
            // space inside a token must not invent a flag the
            // kernel never saw.
            c if matches!(c, ' ' | '\t' | '\r' | '\n' | '\0') => {
                if has_cur {
                    let tok = std::mem::take(&mut cur);
                    has_cur = false;
                    // `--` ends kernel parameters: everything after
                    // it is init arguments, never boot flags.
                    if tok == "--" {
                        stopped = true;
                        break;
                    }
                    if tokens.len() >= MAX_CMDLINE_TOKENS {
                        truncated_tokens = true;
                        break;
                    }
                    tokens.push(tok);
                }
            }
            c => {
                cur.push(c);
                has_cur = true;
            }
        }
    }
    if !stopped && has_cur {
        if cur == "--" {
            // Trailing `--`: nothing after it to classify.
        } else if tokens.len() >= MAX_CMDLINE_TOKENS {
            truncated_tokens = true;
        } else {
            tokens.push(cur);
        }
    }
    ParsedCmdline {
        params: tokens
            .into_iter()
            .map(|t| match t.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (t, None),
            })
            .collect(),
        truncated_bytes: input.chars().nth(MAX_CMDLINE_BYTES).is_some(),
        truncated_tokens,
        unterminated_quote: in_quotes && !stopped,
        quoted_key,
    }
}

/// Tokenize a kernel command line into `(key, Option<value>)` pairs.
/// Whitespace separates tokens; double quotes group a value
/// containing spaces (`key="a b"`) and are stripped. Tokenizing
/// stops at a bare `--` (init arguments follow). Never panics;
/// caps are applied by the caller-visible constants above.
pub fn parse_cmdline(input: &str) -> Vec<(String, Option<String>)> {
    parse_cmdline_detailed(input).params
}

/// Classify a boot from its kernel command line text.
pub fn boot_status_from_cmdline(input: &str) -> BootStatus {
    let mut findings: Vec<String> = Vec::new();
    // Fail closed on ambiguity: a truncated or quote-unterminated
    // command line might hide a recovery/persistence flag beyond
    // the cut, so it is Inconsistent, never assumed Normal.
    let mut inconsistent = false;
    let parsed = parse_cmdline_detailed(input);
    if parsed.truncated_bytes {
        inconsistent = true;
        findings.push(format!(
            "command line truncated at {MAX_CMDLINE_BYTES} chars for classification"
        ));
    }
    if parsed.truncated_tokens {
        inconsistent = true;
        findings.push(format!(
            "command line has more than {MAX_CMDLINE_TOKENS} tokens; extras ignored"
        ));
    }
    if parsed.unterminated_quote {
        inconsistent = true;
        findings
            .push("command line has an unterminated quote; refusing to guess the boot mode".into());
    }
    if parsed.quoted_key {
        inconsistent = true;
        findings.push(
            "command line quotes a parameter name or bare flag; refusing to guess the boot mode"
                .into(),
        );
    }
    let params = parsed.params;

    let mut live = false;
    let mut boot_values: Vec<String> = Vec::new();
    let mut persistence = false;
    let mut no_persistence = false;
    let mut smoke_values: Vec<String> = Vec::new();
    let mut recovery_values: Vec<String> = Vec::new();
    let mut roots: Vec<String> = Vec::new();
    let mut persistence_options: Vec<(&str, String)> = Vec::new();
    for (key, value) in &params {
        match key.as_str() {
            "boot" => {
                if value.as_deref() == Some("live") {
                    live = true;
                }
                boot_values.push(value.clone().unwrap_or_default());
            }
            // persistence/nopersistence/persistence-read-only
            // are bare flags; the other persistence-* options
            // take a value. The opposite spelling (a valued
            // bare flag, an empty/missing option value) is
            // undefined evidence: fail closed, never guess
            // whether persistence was meant on or off.
            "persistence" | "persistence-read-only" => {
                persistence = true;
                if value.is_some() {
                    inconsistent = true;
                    findings.push(format!(
                        "{key} is a bare flag but carries a value; refusing to guess the boot mode"
                    ));
                }
            }
            "persistence-encryption"
            | "persistence-media"
            | "persistence-path"
            | "persistence-label" => {
                persistence = true;
                if value.as_deref().map(|v| v.is_empty()).unwrap_or(true) {
                    inconsistent = true;
                    findings.push(format!(
                        "{key} needs a non-empty value; refusing to guess the boot mode"
                    ));
                }
                if key == "persistence-encryption"
                    && !matches!(value.as_deref(), Some("none" | "luks"))
                {
                    inconsistent = true;
                    findings.push(
                        "persistence-encryption is neither none nor luks; refusing to guess the boot mode"
                            .into(),
                    );
                }
                if let Some(v) = value {
                    if persistence_options
                        .iter()
                        .any(|(k, prev)| *k == key.as_str() && prev != v)
                    {
                        inconsistent = true;
                        findings.push(format!(
                            "multiple different {key}= values; refusing to guess the boot mode"
                        ));
                    }
                    persistence_options.push((
                        match key.as_str() {
                            "persistence-encryption" => "persistence-encryption",
                            "persistence-media" => "persistence-media",
                            "persistence-path" => "persistence-path",
                            _ => "persistence-label",
                        },
                        v.clone(),
                    ));
                }
            }
            "nopersistence" => {
                no_persistence = true;
                if value.is_some() {
                    inconsistent = true;
                    findings.push(
                        "nopersistence is a bare flag but carries a value; refusing to guess the boot mode"
                            .into(),
                    );
                }
            }
            "crabby.smoke" => smoke_values.push(value.clone().unwrap_or_default()),
            "crabby.recovery" => recovery_values.push(value.clone().unwrap_or_default()),
            "root" => roots.push(value.clone().unwrap_or_default()),
            _ => {}
        }
    }
    let smoke = smoke_values.iter().any(|v| v == "1");
    if smoke_values.iter().any(|v| v != "1" && v != "0") {
        inconsistent = true;
        findings.push(format!(
            "crabby.smoke has unrecognized value(s) {smoke_values:?}; only =1 or =0 are defined"
        ));
    }
    if smoke && smoke_values.iter().any(|v| v == "0") {
        inconsistent = true;
        findings
            .push("crabby.smoke appears as both =1 and =0; refusing to guess the boot mode".into());
    }

    let recovery_on = recovery_values.iter().any(|v| v == "1");
    let recovery_off = recovery_values.iter().any(|v| v == "0");
    let recovery_ambiguous: Vec<&String> = recovery_values
        .iter()
        .filter(|v| v.as_str() != "1" && v.as_str() != "0")
        .collect();
    if !recovery_ambiguous.is_empty() {
        inconsistent = true;
        findings.push(format!(
            "crabby.recovery has unrecognized value(s) {recovery_ambiguous:?}; only =1 or =0 are defined"
        ));
    }
    if recovery_on && recovery_off {
        inconsistent = true;
        findings.push(
            "crabby.recovery appears as both =1 and =0; refusing to guess the boot mode".into(),
        );
    }
    if recovery_on && persistence {
        inconsistent = true;
        findings.push(
            "recovery boot carries persistence parameters; the recovery entry must never mount persistent storage".into(),
        );
    }
    if recovery_on && smoke {
        inconsistent = true;
        findings.push(
            "crabby.recovery=1 and crabby.smoke=1 together; a smoke boot is not a recovery session"
                .into(),
        );
    }
    if boot_values.len() > 1 && boot_values.iter().any(|v| Some(v) != boot_values.first()) {
        inconsistent = true;
        findings.push(format!(
            "multiple different boot= values {boot_values:?}; refusing to guess the boot mode"
        ));
    }
    if persistence && no_persistence {
        inconsistent = true;
        findings
            .push("persistence and nopersistence together; refusing to guess the boot mode".into());
    }
    if roots.iter().any(|r| r.is_empty()) {
        inconsistent = true;
        findings.push("root= with an empty value; refusing to guess the root device".into());
    }
    let root = roots.first().cloned();
    if roots.len() > 1 && roots.iter().any(|r| Some(r) != root.as_ref()) {
        inconsistent = true;
        findings.push(format!(
            "multiple different root= values {roots:?}; refusing to guess the root device"
        ));
    }

    let mode = if inconsistent {
        BootMode::Inconsistent
    } else if recovery_on {
        BootMode::Recovery
    } else {
        BootMode::Normal
    };
    match mode {
        BootMode::Recovery => findings
            .push("crabby.recovery=1: recovery boot (prototype entry, no persistence)".into()),
        BootMode::Normal => findings.push(if recovery_off {
            "crabby.recovery=0: normal boot".into()
        } else {
            "no crabby.recovery flag: normal boot".into()
        }),
        _ => {}
    }
    if live {
        findings.push("boot=live: live session".into());
    }
    if persistence {
        findings.push("persistence parameters present".into());
    }

    BootStatus {
        mode,
        live,
        persistence,
        smoke,
        recovery_values,
        root,
        findings,
        plan: if mode == BootMode::Recovery {
            recovery_plan()
        } else {
            Vec::new()
        },
        refusals: refusals(),
    }
}

/// Status when the command line cannot be read: honest unknown,
/// never assumed normal.
pub fn boot_status_unknown(reason: &str) -> BootStatus {
    BootStatus {
        mode: BootMode::Unknown,
        live: false,
        persistence: false,
        smoke: false,
        recovery_values: Vec::new(),
        root: None,
        findings: vec![format!("boot mode unknown: {reason}")],
        plan: Vec::new(),
        refusals: refusals(),
    }
}

impl BootStatus {
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("boot mode: {}\n", self.mode.id()));
        out.push_str(&format!(
            "live session: {}; persistence parameters: {}; smoke boot: {}\n",
            yes_no(self.live),
            yes_no(self.persistence),
            yes_no(self.smoke)
        ));
        if let Some(root) = &self.root {
            out.push_str(&format!("root=: {}\n", sanitize_text(root)));
        }
        for f in &self.findings {
            out.push_str(&format!("finding: {}\n", sanitize_text(f)));
        }
        if !self.plan.is_empty() {
            out.push_str("recovery plan (plan only, nothing executed):\n");
            for (i, step) in self.plan.iter().enumerate() {
                out.push_str(&format!("  {}. {}\n", i + 1, sanitize_text(step)));
            }
        }
        out.push_str("refused in this build:\n");
        for r in &self.refusals {
            out.push_str(&format!("  - {}\n", sanitize_text(r)));
        }
        out
    }

    pub fn render_json(&self) -> String {
        let list = |items: &[String]| -> String {
            items
                .iter()
                .map(|s| format!("\"{}\"", escape_json(s)))
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "{{\"mode\":\"{}\",\"live\":{},\"persistence\":{},\"smoke\":{},\"recovery_values\":[{}],\"root\":{},\"findings\":[{}],\"plan\":[{}],\"refusals\":[{}]}}\n",
            self.mode.id(),
            self.live,
            self.persistence,
            self.smoke,
            list(&self.recovery_values),
            match &self.root {
                Some(r) => format!("\"{}\"", escape_json(r)),
                None => "null".to_string(),
            },
            list(&self.findings),
            list(&self.plan),
            list(&self.refusals),
        )
    }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_live_boot() {
        let s = boot_status_from_cmdline("boot=live quiet splash");
        assert_eq!(s.mode, BootMode::Normal);
        assert!(s.live);
        assert!(!s.persistence);
        assert!(s.plan.is_empty());
        assert_eq!(s.mode.exit_code(), 0);
    }

    #[test]
    fn recovery_boot_has_plan_and_refusals() {
        let s = boot_status_from_cmdline("boot=live crabby.recovery=1 quiet");
        assert_eq!(s.mode, BootMode::Recovery);
        assert_eq!(s.plan.len(), 4);
        assert_eq!(s.refusals.len(), 3);
        assert!(s.render_text().contains("boot mode: recovery"));
        assert!(s.render_json().contains("\"mode\":\"recovery\""));
    }

    #[test]
    fn recovery_with_persistence_is_inconsistent() {
        let s = boot_status_from_cmdline(
            "boot=live persistence persistence-encryption=luks crabby.recovery=1",
        );
        assert_eq!(s.mode, BootMode::Inconsistent);
        assert_eq!(s.mode.exit_code(), 3);
        assert!(s.plan.is_empty(), "no plan for an untrusted boot");
    }

    #[test]
    fn conflicting_and_ambiguous_values_fail_closed() {
        for cmdline in [
            "crabby.recovery=1 crabby.recovery=0",
            "crabby.recovery=0 crabby.recovery=1",
            "crabby.recovery",
            "crabby.recovery=true",
            "crabby.recovery=2",
            "crabby.recovery=",
            "crabby.recovery=1 crabby.smoke=1",
            "root=UUID=a root=UUID=b crabby.recovery=1",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        // Repeated identical values are consistent.
        assert_eq!(
            boot_status_from_cmdline("crabby.recovery=1 crabby.recovery=1 root=UUID=a root=UUID=a")
                .mode,
            BootMode::Recovery
        );
        assert_eq!(
            boot_status_from_cmdline("crabby.recovery=0").mode,
            BootMode::Normal
        );
    }

    #[test]
    fn hostile_input_never_panics() {
        let huge = "x=".repeat(100_000);
        let s = boot_status_from_cmdline(&huge);
        // Truncation fails closed: a flag could hide past the cut.
        assert_eq!(s.mode, BootMode::Inconsistent);
        assert!(s.findings.iter().any(|f| f.contains("truncated")));
        for cmdline in [
            "",
            "\0\0\0",
            "\"unterminated crabby.recovery=1",
            "crabby.recovery=\"1\"",
            "====",
            "crabby.recovery=1\0persistence",
            "ключ=значение crabby.recovery=1",
        ] {
            let s = boot_status_from_cmdline(cmdline);
            let _ = s.render_text();
            let _ = s.render_json();
        }
        // Quoted value still parses as the flag.
        assert_eq!(
            boot_status_from_cmdline("crabby.recovery=\"1\"").mode,
            BootMode::Recovery
        );
        // A flag hidden inside another quoted value is not a flag.
        assert_eq!(
            boot_status_from_cmdline("label=\"crabby.recovery=1\"").mode,
            BootMode::Normal
        );
    }

    #[test]
    fn ambiguity_fails_closed_and_dashdash_stops() {
        for cmdline in [
            "crabby.smoke=2",
            "crabby.smoke",
            "crabby.smoke=1 crabby.smoke=0",
            "label=\"unterminated crabby.recovery=1",
            "quiet \"unterminated",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        // Token-cap overflow is inconsistent, exactly at cap is not.
        let at_cap = "quiet ".repeat(MAX_CMDLINE_TOKENS);
        assert_eq!(boot_status_from_cmdline(&at_cap).mode, BootMode::Normal);
        let over_cap = "quiet ".repeat(MAX_CMDLINE_TOKENS + 1);
        assert_eq!(
            boot_status_from_cmdline(&over_cap).mode,
            BootMode::Inconsistent
        );
        // After `--` tokens are init arguments, not boot flags.
        let s = boot_status_from_cmdline("boot=live -- crabby.recovery=1 persistence");
        assert_eq!(s.mode, BootMode::Normal);
        assert!(s.live && !s.persistence && s.recovery_values.is_empty());
        assert_eq!(
            boot_status_from_cmdline("crabby.recovery=1 -- persistence").mode,
            BootMode::Recovery
        );
        // Quoted recovery value is the flag (first-boot parity).
        assert_eq!(
            boot_status_from_cmdline("crabby.recovery=\"1\"").mode,
            BootMode::Recovery
        );
    }

    #[test]
    fn render_text_sanitizes_control_chars() {
        let s = boot_status_from_cmdline("root=UUID=\u{1b}[31mred crabby.recovery=1");
        let text = s.render_text();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(text.contains("\\u{1b}"), "{text:?}");
    }

    #[test]
    fn unknown_is_honest_and_exits_3() {
        let s = boot_status_unknown("/proc/cmdline unreadable");
        assert_eq!(s.mode, BootMode::Unknown);
        assert_eq!(s.mode.exit_code(), 3);
        assert!(s.render_json().contains("\"root\":null"));
    }

    #[test]
    fn json_escapes_hostile_root() {
        let s = boot_status_from_cmdline("root=UUID=\"a\\\"b\" crabby.recovery=1");
        let json = s.render_json();
        assert!(!json.contains("a\"b\""), "{json}");
    }

    #[test]
    fn read_cmdline_file_is_bounded_and_preserves_verdict() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-recovery-cmdline-read-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let small = dir.join("cmdline");
        std::fs::write(&small, "boot=live crabby.recovery=1").unwrap();
        let bytes = read_cmdline_file(&small).unwrap();
        assert_eq!(
            boot_status_from_cmdline(&String::from_utf8_lossy(&bytes)).mode,
            BootMode::Recovery
        );
        // Oversized: read is capped, truncation finding preserved.
        let big = dir.join("big-cmdline");
        let mut content = "boot=live crabby.recovery=1 ".to_string();
        content.push_str(&"x".repeat(MAX_CMDLINE_BYTES * 8));
        std::fs::write(&big, &content).unwrap();
        let bytes = read_cmdline_file(&big).unwrap();
        assert_eq!(bytes.len(), 4 * MAX_CMDLINE_BYTES + 1);
        let status = boot_status_from_cmdline(&String::from_utf8_lossy(&bytes));
        assert_eq!(status.mode, BootMode::Inconsistent);
        assert!(
            status.findings.iter().any(|f| f.contains("truncated")),
            "{:?}",
            status.findings
        );
        // A directory is refused, never read.
        assert!(read_cmdline_file(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod hostile_audit_tests {
    use super::*;

    #[test]
    fn unicode_space_and_conflicts_fail_closed() {
        // NBSP is not a kernel separator: no recovery flag seen.
        let st = boot_status_from_cmdline("x\u{a0}crabby.recovery=1");
        assert_eq!(st.mode, BootMode::Normal);
        assert_eq!(
            boot_status_from_cmdline("boot=live boot=install crabby.recovery=1").mode,
            BootMode::Inconsistent
        );
        assert_eq!(
            boot_status_from_cmdline("persistence nopersistence crabby.recovery=1").mode,
            BootMode::Inconsistent
        );
        assert_eq!(
            boot_status_from_cmdline("root= crabby.recovery=1").mode,
            BootMode::Inconsistent
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_valued_bare_persistence_flags_fail_closed() {
        // persistence/nopersistence are bare live-boot flags and
        // the persistence-* options take values; the opposite
        // spelling is undefined evidence, not a guessed mode.
        for cmdline in [
            "persistence=0",
            "persistence=1 crabby.recovery=1",
            "nopersistence=0 crabby.recovery=1",
            "persistence-label= crabby.recovery=1",
            "persistence-encryption crabby.recovery=1",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        // Canonical forms keep classifying.
        assert_eq!(
            boot_status_from_cmdline("boot=live persistence persistence-label=usb").mode,
            BootMode::Normal
        );
        assert_eq!(
            boot_status_from_cmdline("boot=live nopersistence crabby.recovery=1").mode,
            BootMode::Recovery
        );
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_boot_quoted_keys_and_persistence_values() {
        for cmdline in [
            "crabby.\"recovery\"=1",
            "\"persistence\" crabby.recovery=1",
            "\"--\" crabby.recovery=1",
            "boot=live persistence persistence-encryption=rot13",
            "boot=live persistence persistence-label=a persistence-label=b",
            "boot=live persistence persistence-encryption=none persistence-encryption=luks",
        ] {
            assert_eq!(
                boot_status_from_cmdline(cmdline).mode,
                BootMode::Inconsistent,
                "{cmdline}"
            );
        }
        assert_eq!(
            boot_status_from_cmdline("root=\"UUID=abc def\" crabby.recovery=1").mode,
            BootMode::Recovery
        );
        assert_eq!(
            boot_status_from_cmdline("boot=live persistence persistence-encryption=luks").mode,
            BootMode::Normal
        );
    }
}
