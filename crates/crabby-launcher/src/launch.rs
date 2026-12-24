//! Launch plans: an app entry plus optional extra arguments,
//! validated into an argv vector that is spawned directly with
//! `std::process::Command`. There is no shell anywhere in the
//! path, so shell metacharacters in names or arguments are inert
//! data, and a plan can be shown to the user (or an agent's
//! caller) for confirmation before anything runs.

use crate::registry::AppEntry;

/// A validated, ready-to-spawn launch.
#[derive(Clone, Debug, PartialEq)]
pub struct LaunchPlan {
    pub app_id: String,
    pub app_name: String,
    pub program: String,
    pub args: Vec<String>,
    /// Working directory to start in (from a parsed `.lnk`),
    /// applied with `Command::current_dir`; `None` inherits.
    pub working_dir: Option<String>,
    /// App asked for a terminal (freedesktop `Terminal=true`).
    /// The executor wraps it in `$TERMINAL -e` when set; without
    /// a known terminal it spawns directly and says so.
    pub needs_terminal: bool,
}

impl LaunchPlan {
    /// Display form (quoted where needed). Never re-parsed.
    pub fn display(&self) -> String {
        let mut parts = vec![quote(&self.program)];
        parts.extend(self.args.iter().map(|a| quote(a)));
        let mut out = parts.join(" ");
        if let Some(dir) = &self.working_dir {
            out.push_str(&format!(" (working directory {})", quote(dir)));
        }
        out
    }

    /// Full argv including the program.
    pub fn argv(&self) -> Vec<String> {
        let mut v = vec![self.program.clone()];
        v.extend(self.args.iter().cloned());
        v
    }
}

/// Display quoting that cannot spoof a second line or hide a
/// trailing backslash: control and bidi-format characters are
/// escaped, never emitted raw. Display only, never re-parsed.
fn format_char(c: char) -> bool {
    crate::is_format_spoof(c)
}

pub(crate) fn quote(s: &str) -> String {
    let needs = s.is_empty()
        || s.chars()
            .any(|c| c.is_whitespace() || c == '"' || c.is_control() || format_char(c));
    if !needs {
        return s.to_string();
    }
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || format_char(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Normalised program basename for shell detection: Windows
/// strips trailing spaces and dots from a path component, so
/// `cmd.exe. ` is still cmd and must be recognised as one.
fn shell_basename(program: &str) -> String {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .trim()
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    base.strip_suffix(".exe")
        .unwrap_or(&base)
        .trim_end_matches(['.', ' '])
        .to_string()
}

const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "mksh",
    "ash",
    "csh",
    "tcsh",
    "cmd",
    "command",
    "powershell",
    "pwsh",
    "su",
];

fn is_shell_program(program: &str) -> bool {
    SHELLS.contains(&shell_basename(program).as_str())
}

/// True when `args` carry a command-string payload for the
/// shell named by `program`, including combined short flags
/// (`bash -lc`), `cmd /k`, and PowerShell's abbreviated
/// `-Command` / `-EncodedCommand` parameter forms.
fn has_shell_payload(program: &str, args: &[String]) -> bool {
    let shell = shell_basename(program);
    for arg in args {
        if arg == "--" {
            break; // everything after is a positional operand
        }
        let a = arg.to_ascii_lowercase();
        let hit = match shell.as_str() {
            "cmd" | "command" => a.starts_with("/c") || a.starts_with("/k"),
            "powershell" | "pwsh" => {
                let name = a.trim_start_matches(['-', '/']);
                !name.is_empty()
                    && a.starts_with('-')
                    && ("command".starts_with(name)
                        || "encodedcommand".starts_with(name)
                        || name.starts_with("command")
                        || name.starts_with("encodedcommand"))
            }
            "fish" => a == "-c" || a == "-C" || a == "--command" || a.starts_with("--command="),
            _ => {
                // POSIX-style combined short flags: -lc, -ic, -cl.
                a.len() >= 2
                    && a.starts_with('-')
                    && !a.starts_with("--")
                    && a[1..].chars().all(|c| c.is_ascii_alphabetic())
                    && a[1..].contains('c')
            }
        };
        if hit {
            return true;
        }
    }
    false
}

/// Wrapper programs that run another program named in their
/// arguments (`env sh -c ...`, `busybox sh -c ...`). A shell
/// payload smuggled through one is still a shell payload, and
/// `env -S` parses a command string outright.
fn wrapper_shell_payload(program: &str, args: &[String]) -> bool {
    let base = shell_basename(program);
    if !matches!(
        base.as_str(),
        "env"
            | "busybox"
            | "xargs"
            | "nice"
            | "nohup"
            | "timeout"
            | "stdbuf"
            | "setsid"
            | "sudo"
            | "doas"
            | "pkexec"
            | "runuser"
            | "command"
            | "systemd-run"
    ) {
        return false;
    }
    if base == "env"
        && args.iter().any(|a| {
            // Glued form too: `env -Ssh -c id` splits the same
            // command string as `env -S 'sh -c id'`.
            a.starts_with("-S") || a.starts_with("--split-string")
        })
    {
        return true;
    }
    for (i, arg) in args.iter().enumerate() {
        if is_shell_program(arg) && has_shell_payload(arg, &args[i + 1..]) {
            return true;
        }
        if interpreter_payload(arg, &args[i + 1..]) {
            return true;
        }
    }
    false
}

/// Interpreters carrying an inline-code flag (`python3 -c`,
/// `perl -e`, `node --eval`, ...): a command string by another
/// name, refused on the same terms as a shell payload. A named
/// script file stays a plain plan.
fn interpreter_payload(program: &str, args: &[String]) -> bool {
    let base = shell_basename(program);
    let family = if base.starts_with("python") {
        "python"
    } else {
        base.as_str()
    };
    let cluster_flags: &[char] = match family {
        "python" => &['c'],
        // perl -E is -e with feature bundle enabled.
        "perl" => &['e', 'E'],
        "ruby" | "lua" | "awk" | "gawk" | "mawk" => &['e'],
        "php" => &['r'],
        "node" | "nodejs" | "bun" | "deno" => &['e'],
        _ => return false,
    };
    // Subcommand inline-code form: `deno eval <code>`.
    if family == "deno" && args.first().is_some_and(|a| a == "eval") {
        return true;
    }
    for arg in args {
        if arg == "--" {
            break;
        }
        let a = arg.to_ascii_lowercase();
        if matches!(a.as_str(), "--eval" | "--execute" | "--run")
            || a.starts_with("--eval=")
            || a.starts_with("--run=")
            || (a.len() >= 2
                && a.starts_with('-')
                && !a.starts_with("--")
                && arg[1..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .any(|c| cluster_flags.contains(&c)))
        {
            return true;
        }
        // First non-flag operand is the script; flags after it
        // belong to the script, not the interpreter.
        if !a.starts_with('-') {
            break;
        }
    }
    false
}

fn is_windows_drive_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn has_scheme(s: &str) -> bool {
    if is_windows_drive_absolute(s) {
        return false;
    }
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    for c in chars {
        if c == ':' {
            return true;
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
            return false;
        }
    }
    false
}

fn is_unc(s: &str) -> bool {
    s.starts_with("\\\\") || s.starts_with("//")
}

/// Largest argv a plan will carry; a discovered entry or agent
/// caller asking for more is refused, not spawned unboundedly.
pub const MAX_PLAN_ARGS: usize = 256;
pub const MAX_PLAN_ARG_CHARS: usize = 32_768;

/// Build a launch plan for an entry, appending `extra_args`.
/// Refuses, with a human-readable reason:
/// - entries marked not launchable (unparsed `.lnk`, a parsed
///   `.lnk` whose target needs the OS handler / elevation, URL
///   shortcuts),
/// - empty argv / empty, control-bearing or padded program,
/// - URL/scheme, network (UNC) and relative-path programs
///   (a bare program name is a PATH lookup; `./evil` or
///   `sub/evil` would depend on the launcher's cwd),
/// - NUL-bearing arguments and oversize argv,
/// - shell programs (or wrappers around one) carrying a
///   command payload,
/// - relative, network or control-bearing working directories.
pub fn plan_for(app: &AppEntry, extra_args: &[String]) -> Result<LaunchPlan, String> {
    if !app.launchable {
        return Err(if app.note.is_empty() {
            format!("{} is not launchable from the launcher", app.name)
        } else {
            format!("{}: {}", app.name, app.note)
        });
    }
    let Some(program) = app.argv.first() else {
        return Err(format!("{} has no program to launch", app.name));
    };
    if program.trim().is_empty()
        || program.trim() != program.as_str()
        || program.chars().any(|c| c.is_control() || format_char(c))
    {
        return Err(format!("{} has an invalid program", app.name));
    }
    if is_unc(program) {
        return Err(format!(
            "{} is on a network share; the launcher does not spawn network programs",
            app.name
        ));
    }
    if has_scheme(program) {
        return Err(format!(
            "{} is a protocol/URL target; it opens through the OS handler",
            app.name
        ));
    }
    if program.contains(['/', '\\'])
        && !program.starts_with('/')
        && !is_windows_drive_absolute(program)
    {
        return Err(format!(
            "{} has a relative program path; only absolute paths and bare program names launch",
            app.name
        ));
    }
    let mut args: Vec<String> = app.argv[1..].to_vec();
    args.extend(extra_args.iter().cloned());
    if args.len() > MAX_PLAN_ARGS
        || args
            .iter()
            .any(|a| a.contains('\0') || a.chars().count() > MAX_PLAN_ARG_CHARS)
    {
        return Err(format!("{} has invalid or oversize arguments", app.name));
    }
    if (is_shell_program(program) && has_shell_payload(program, &args))
        || interpreter_payload(program, &args)
        || wrapper_shell_payload(program, &args)
    {
        return Err(format!(
            "refusing to launch {}: shell command payloads are not spawned by the launcher",
            app.name
        ));
    }
    let working_dir = match &app.working_dir {
        Some(dir)
            if dir.trim().is_empty()
                || dir.trim() != dir.as_str()
                || dir.chars().any(|c| c.is_control() || format_char(c))
                || is_unc(dir)
                || has_scheme(dir)
                || !(dir.starts_with('/') || is_windows_drive_absolute(dir)) =>
        {
            return Err(format!("{} has an invalid working directory", app.name));
        }
        other => other.clone(),
    };
    Ok(LaunchPlan {
        app_id: app.id.clone(),
        app_name: app.name.clone(),
        program: program.clone(),
        args,
        working_dir,
        needs_terminal: app.terminal,
    })
}

/// Outcome of executing a plan.
#[derive(Clone, Debug, PartialEq)]
pub struct LaunchOutcome {
    pub pid: Option<u32>,
    /// How it was spawned (direct, or wrapped in a terminal).
    pub how: String,
}

/// Spawn a plan directly (no shell). Terminal apps are wrapped
/// in `$TERMINAL -e <argv>` when `TERMINAL` is set; otherwise
/// they spawn directly, which the outcome states honestly.
pub fn execute(plan: &LaunchPlan) -> Result<LaunchOutcome, String> {
    if plan.needs_terminal {
        if let Ok(term) = std::env::var("TERMINAL") {
            if !term.trim().is_empty() {
                let mut cmd = std::process::Command::new(&term);
                cmd.arg("-e").arg(&plan.program).args(&plan.args);
                if let Some(dir) = &plan.working_dir {
                    cmd.current_dir(dir);
                }
                let child = cmd
                    .spawn()
                    .map_err(|e| format!("could not launch {} in {term}: {e}", plan.app_name))?;
                return Ok(LaunchOutcome {
                    pid: Some(child.id()),
                    how: format!("spawned in terminal {term}"),
                });
            }
        }
    }
    let mut cmd = std::process::Command::new(&plan.program);
    cmd.args(&plan.args);
    if let Some(dir) = &plan.working_dir {
        cmd.current_dir(dir);
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("could not launch {} ({}): {e}", plan.app_name, plan.program))?;
    Ok(LaunchOutcome {
        pid: Some(child.id()),
        how: match (&plan.working_dir, plan.needs_terminal) {
            (Some(dir), true) => {
                format!("spawned directly in {dir} (no TERMINAL set for this terminal app)")
            }
            (Some(dir), false) => format!("spawned directly in {dir}, no shell"),
            (None, true) => "spawned directly (no TERMINAL set for this terminal app)".into(),
            (None, false) => "spawned directly, no shell".into(),
        },
    })
}

/// Program basename used for running-process matching: path and
/// `.exe` stripped, lower-cased. Linux `comm` truncates to 15
/// chars, so matching also accepts that truncation.
pub fn program_basename(program: &str) -> String {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

/// Which registry apps are running, given live process names
/// (basenames). Pure, so it is testable on every platform; the
/// caller supplies names from `/proc` on Linux. An app matches
/// when a process name equals its program basename (or its
/// 15-char `comm` truncation). URL/empty argv never matches.
pub fn running_ids_from_process_names<'a>(
    entries: impl IntoIterator<Item = &'a AppEntry>,
    process_names: &[String],
) -> std::collections::HashSet<String> {
    let names: std::collections::HashSet<String> = process_names
        .iter()
        .map(|n| program_basename(n))
        .filter(|n| !n.is_empty())
        .collect();
    entries
        .into_iter()
        .filter(|e| match e.program() {
            Some(prog) if !prog.contains("://") && !program_basename(prog).is_empty() => {
                let base = program_basename(prog);
                // Linux comm truncates to 15 *bytes*; slice on a
                // char boundary so a multibyte basename cannot
                // panic here.
                let truncated = if base.len() > 15 {
                    let mut end = 15;
                    while !base.is_char_boundary(end) {
                        end -= 1;
                    }
                    Some(&base[..end])
                } else {
                    None
                };
                names.contains(&base) || truncated.map(|t| names.contains(t)).unwrap_or(false)
            }
            _ => false,
        })
        .map(|e| e.id.clone())
        .collect()
}

/// Live process basenames on Linux via `/proc/<pid>/comm`.
/// Other platforms return empty: there the running indicator
/// reflects apps launched from this launcher session only
/// (stated in the launcher help/status, not hidden).
pub fn live_process_names() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                let name = e.file_name();
                let Some(name) = name.to_str() else { continue };
                if !name.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                if let Ok(comm) = std::fs::read_to_string(e.path().join("comm")) {
                    let comm = comm.trim();
                    if !comm.is_empty() {
                        out.push(comm.to_string());
                    }
                }
            }
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{AppSource, Category, IconGlyph, Registry};

    fn entry(argv: Vec<&str>, launchable: bool) -> AppEntry {
        AppEntry {
            id: "desktop:test".into(),
            name: "Test App".into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: argv.into_iter().map(|s| s.to_string()).collect(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable,
            note: String::new(),
        }
    }

    #[test]
    fn plan_argv_no_shell() {
        let reg = Registry::with_suite();
        let files = reg.get("suite:files").unwrap();
        let plan = plan_for(files, &["/tmp/my folder".to_string()]).unwrap();
        assert_eq!(plan.program, "crabbyfiles");
        assert_eq!(plan.args, vec!["/tmp/my folder"]);
        assert_eq!(plan.display(), "crabbyfiles \"/tmp/my folder\"");
        // Metacharacters stay inert argv data.
        let plan = plan_for(files, &["; rm -rf /".to_string()]).unwrap();
        assert_eq!(plan.args, vec!["; rm -rf /"]);
    }

    #[test]
    fn running_match_by_basename_and_comm_truncation() {
        let reg = Registry::with_suite();
        let names = vec![
            "crabbyfiles".to_string(),
            "/usr/bin/crabby-terminal".to_string(),
            "firefox".to_string(),
        ];
        let running = running_ids_from_process_names(reg.apps.iter(), &names);
        assert!(running.contains("suite:files"));
        assert!(running.contains("suite:terminal"));
        assert!(!running.contains("suite:browser"));
        assert_eq!(program_basename("C:\\Apps\\CrabbyFiles.EXE"), "crabbyfiles");
        // 15-char comm truncation of a longer program name.
        let long = entry(vec!["crabby-notifications"], true);
        let names = vec!["crabby-notifica".to_string()];
        assert!(running_ids_from_process_names([&long], &names).contains("desktop:test"));
        // Multibyte basename longer than 15 bytes: no panic,
        // boundary-truncated comm name still matches.
        let multi = entry(
            vec!["\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"],
            true,
        );
        let names = vec!["\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}".to_string()];
        assert!(running_ids_from_process_names([&multi], &names).contains("desktop:test"));
        // Settings and Shell share the crabby-shell binary: both
        // light up, which is honest (same process).
        let names = vec!["crabby-shell".to_string()];
        let running = running_ids_from_process_names(reg.apps.iter(), &names);
        assert!(running.contains("suite:shell") && running.contains("suite:settings"));
    }

    #[test]
    fn plan_carries_working_directory() {
        let mut e = entry(vec!["C:\\Apps\\tool.exe", "--safe"], true);
        e.working_dir = Some("C:\\Apps".into());
        let plan = plan_for(&e, &[]).unwrap();
        assert_eq!(plan.working_dir.as_deref(), Some("C:\\Apps"));
        assert!(plan.display().contains("working directory"));
        // Blank working directory is refused, not silently ignored.
        e.working_dir = Some("  ".into());
        assert!(plan_for(&e, &[]).is_err());
    }

    #[test]
    fn plan_refusals() {
        assert!(plan_for(&entry(vec![], false), &[]).is_err());
        assert!(plan_for(&entry(vec!["https://example.com"], true), &[]).is_err());
        assert!(plan_for(&entry(vec!["/bin/sh", "-c", "echo hi"], true), &[]).is_err());
        assert!(plan_for(&entry(vec!["cmd.exe", "/c", "dir"], true), &[]).is_err());
        // Interactive shell without payload is allowed.
        assert!(plan_for(&entry(vec!["/bin/bash"], true), &[]).is_ok());
        // Extra args cannot smuggle a shell payload either.
        assert!(plan_for(
            &entry(vec!["bash"], true),
            &["-c".to_string(), "id".to_string()]
        )
        .is_err());
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;
    use crate::registry::{AppSource, Category, IconGlyph};

    fn entry(argv: Vec<&str>) -> AppEntry {
        AppEntry {
            id: "desktop:test".into(),
            name: "Test App".into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: argv.into_iter().map(str::to_string).collect(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        }
    }

    #[test]
    fn proof61_shell_bypasses_and_false_ready_plans_refused() {
        for argv in [
            vec!["/bin/bash", "-lc", "id"],
            vec!["/bin/sh", "-ic", "id"],
            vec!["cmd.exe", "/k", "dir"],
            vec!["powershell.exe", "-enc", "aQBlAHgA"],
            vec!["pwsh", "-e", "aQBlAHgA"],
            vec!["C:\\Windows\\System32\\cmd.exe. ", "/c", "dir"],
            vec!["./evil"],
            vec!["sub/evil"],
            vec!["\\\\server\\share\\evil.exe"],
            vec!["file:///tmp/evil"],
            vec!["javascript:alert(1)"],
            vec!["C:evil.exe"],
            vec!["prog\0name"],
            vec!["env", "sh", "-c", "id"],
            vec!["busybox", "sh", "-c", "id"],
            vec!["env", "-S", "sh -c id"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_err(), "{argv:?}");
        }
        assert!(plan_for(&entry(vec!["bash"]), &["-lc".into(), "id".into()]).is_err());
        assert!(plan_for(&entry(vec!["prog"]), &["a\0b".into()]).is_err());
        let mut rel_wd = entry(vec!["/usr/bin/prog"]);
        rel_wd.working_dir = Some("relative/dir".into());
        assert!(plan_for(&rel_wd, &[]).is_err());
        let mut unc_wd = entry(vec!["/usr/bin/prog"]);
        unc_wd.working_dir = Some("\\\\server\\share".into());
        assert!(plan_for(&unc_wd, &[]).is_err());
        // Legitimate forms still plan.
        for argv in [
            vec!["/bin/bash", "-l"],
            vec!["powershell.exe", "-File", "script.ps1"],
            vec!["/usr/bin/prog", "--flag"],
            vec!["C:\\Apps\\tool.exe"],
            vec!["bare-prog"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_ok(), "{argv:?}");
        }
        // Display cannot be spoofed by a newline or trailing
        // backslash in an argument shown for confirmation.
        let plan = plan_for(
            &entry(vec!["prog"]),
            &["a\nFAKE".into(), "my folder\\".into()],
        )
        .unwrap();
        let shown = plan.display();
        assert!(!shown.contains('\n'), "{shown:?}");
        assert!(shown.contains("\\n"), "{shown:?}");
        assert!(shown.contains("\"my folder\\\\\""), "{shown:?}");
        // Empty basename never counts as a running process.
        let root = entry(vec!["/"]);
        let names = vec![String::new(), ".exe".into(), "/".into()];
        assert!(running_ids_from_process_names([&root], &names).is_empty());
    }
}

#[cfg(test)]
mod proof73_tests {
    use super::*;
    use crate::registry::{AppSource, Category, IconGlyph};

    fn entry(argv: Vec<&str>) -> AppEntry {
        AppEntry {
            id: "desktop:test".into(),
            name: "Test App".into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: argv.into_iter().map(str::to_string).collect(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        }
    }

    #[test]
    fn proof73_privilege_and_interpreter_payloads_refused() {
        for argv in [
            vec!["sudo", "sh", "-c", "id"],
            vec!["doas", "bash", "-c", "id"],
            vec!["pkexec", "sh", "-c", "id"],
            vec!["command", "sh", "-c", "id"],
            vec!["python3", "-c", "import os; os.system('id')"],
            vec!["perl", "-e", "system('id')"],
            vec!["node", "-e", "process.exit()"],
            vec!["ruby", "-e", "system('id')"],
            vec!["cmd.exe", "/cecho hi"],
            vec!["cmd.exe", "/k:echo hi"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_err(), "{argv:?}");
        }
        // Plain interpreter / sudo of a named program stays a plan.
        assert!(plan_for(&entry(vec!["python3", "/opt/tool.py"]), &[]).is_ok());
        assert!(plan_for(&entry(vec!["sudo", "/usr/bin/tool"]), &[]).is_ok());
    }

    #[test]
    fn proof73_display_quote_escapes_extended_format_set() {
        for arg in ["a\u{e0041}b", "a\u{3164}b", "a\u{206a}b", "a\u{200b}b"] {
            let plan = plan_for(&entry(vec!["tool", arg]), &[]).unwrap();
            assert!(
                !plan.display().contains(arg),
                "display leaked raw format chars: {:?}",
                plan.display()
            );
        }
    }
}

#[cfg(test)]
mod proof135_tests {
    use super::*;
    use crate::registry::{AppSource, Category, IconGlyph};

    fn entry(argv: Vec<&str>) -> AppEntry {
        AppEntry {
            id: "desktop:test".into(),
            name: "Test App".into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: argv.into_iter().map(str::to_string).collect(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        }
    }

    #[test]
    fn proof135_shell_payload_glued_and_case_forms_refused() {
        for argv in [
            // fish -C runs commands before interactive shell;
            // case must survive the lowercase comparison.
            vec!["fish", "-C", "id"],
            vec!["fish", "--command=id"],
            // env -S with the command string glued to the flag.
            vec!["env", "-Ssh -c id"],
            vec!["env", "--split-string=sh -c id"],
            // Interpreter inline-code forms beyond -e/-c.
            vec!["deno", "eval", "Deno.exit()"],
            vec!["perl", "-E", "say 1"],
            vec!["php", "--run", "echo 1;"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_err(), "{argv:?}");
        }
        // Named scripts / plain programs stay plans.
        for argv in [
            vec!["fish", "-l"],
            vec!["deno", "run", "/opt/tool.ts"],
            vec!["perl", "/opt/tool.pl"],
            vec!["env", "FOO=1", "/usr/bin/tool"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_ok(), "{argv:?}");
        }
    }
}
