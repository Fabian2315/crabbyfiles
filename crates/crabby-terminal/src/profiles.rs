//! Shell profiles: PowerShell and bash on every OS.
//!
//! Resolution is pure (platform + an `exists` probe are injected) so
//! the Windows candidate order is unit-tested on Linux CI and vice
//! versa. A profile that is not installed resolves to `None`; the UI
//! shows that honestly instead of silently substituting another
//! shell (the embedded CrabbyFiles pane keeps its own fallback).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProfileKind {
    PowerShell,
    Bash,
}

impl ProfileKind {
    pub fn label(self) -> &'static str {
        match self {
            ProfileKind::PowerShell => "PowerShell",
            ProfileKind::Bash => "bash",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "powershell" | "pwsh" | "ps" | "powershell.exe" | "pwsh.exe" => {
                Some(ProfileKind::PowerShell)
            }
            "bash" | "sh" | "bash.exe" => Some(ProfileKind::Bash),
            _ => None,
        }
    }
    /// Native-first default: PowerShell on Windows, bash elsewhere.
    pub fn default_for(os: Os) -> Self {
        match os {
            Os::Windows => ProfileKind::PowerShell,
            Os::Unix => ProfileKind::Bash,
        }
    }
    pub fn all() -> [ProfileKind; 2] {
        [ProfileKind::PowerShell, ProfileKind::Bash]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Os {
    Windows,
    Unix,
}

impl Os {
    pub fn current() -> Self {
        if cfg!(windows) {
            Os::Windows
        } else {
            Os::Unix
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResolvedProfile {
    pub kind: ProfileKind,
    pub program: String,
    pub args: Vec<String>,
}

impl ResolvedProfile {
    /// Display form for status/a11y surfaces. Fields are
    /// public, so a forged profile must not echo raw
    /// controls/spoof-format or unbounded text, and argv
    /// boundaries are quoted so the display cannot
    /// misrepresent what will spawn (proof14 late audit).
    pub fn display(&self) -> String {
        fn component(raw: &str) -> String {
            // Controls/spoof format become a visible marker,
            // not a silent join of the fragments (proof 20),
            // and shell metacharacters force quoting so the
            // display cannot read as a different command.
            let cleaned: String = raw
                .chars()
                .take(4096)
                .map(|c| {
                    if c.is_control() || crate::proof3::is_spoof_format(c) {
                        '\u{fffd}'
                    } else {
                        c
                    }
                })
                .collect();
            if cleaned.is_empty()
                || cleaned.chars().any(|c| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '"' | '\\'
                                | '\''
                                | '$'
                                | '`'
                                | ';'
                                | '|'
                                | '&'
                                | '<'
                                | '>'
                                | '('
                                | ')'
                                | '{'
                                | '}'
                                | '*'
                                | '?'
                                | '~'
                                | '#'
                                | '!'
                                | '\u{fffd}'
                        )
                })
            {
                let mut out = String::from("\"");
                for c in cleaned.chars() {
                    if c == '"' || c == '\\' {
                        out.push('\\');
                    }
                    out.push(c);
                }
                out.push('"');
                out
            } else {
                cleaned
            }
        }
        let mut parts = vec![component(&self.program)];
        parts.extend(self.args.iter().take(16).map(|a| component(a)));
        if self.args.len() > 16 {
            // Omitted args are named, not silently dropped
            // (proof 20).
            parts.push(format!("… (+{} args)", self.args.len() - 16));
        }
        let joined = parts.join(" ");
        if joined.chars().count() > 200 {
            let mut out: String = joined.chars().take(199).collect();
            out.push('…');
            out
        } else {
            joined
        }
    }
}

/// Ordered `(program, args)` candidates for a profile on an OS.
/// PowerShell 7 (`pwsh`) beats Windows PowerShell; Git Bash beats
/// the WSL `bash.exe`/`wsl.exe` launchers so a bash tab is a real
/// local bash when one is installed.
pub fn candidates(kind: ProfileKind, os: Os) -> Vec<(&'static str, &'static [&'static str])> {
    match (kind, os) {
        (ProfileKind::PowerShell, Os::Windows) => vec![
            ("pwsh.exe", &["-NoLogo"][..]),
            ("powershell.exe", &["-NoLogo"][..]),
        ],
        (ProfileKind::PowerShell, Os::Unix) => {
            vec![("pwsh", &["-NoLogo"][..]), ("powershell", &["-NoLogo"][..])]
        }
        (ProfileKind::Bash, Os::Windows) => vec![
            (r"C:\Program Files\Git\bin\bash.exe", &["--login", "-i"][..]),
            (
                r"C:\Program Files (x86)\Git\bin\bash.exe",
                &["--login", "-i"][..],
            ),
            ("bash.exe", &["-i"][..]),
            ("wsl.exe", &[][..]),
        ],
        (ProfileKind::Bash, Os::Unix) => vec![
            ("/bin/bash", &["-i"][..]),
            ("/usr/bin/bash", &["-i"][..]),
            ("bash", &["-i"][..]),
        ],
    }
}

pub fn resolve(
    kind: ProfileKind,
    os: Os,
    exists: impl Fn(&str) -> bool,
) -> Option<ResolvedProfile> {
    candidates(kind, os)
        .into_iter()
        .find(|(program, _)| exists(program))
        .map(|(program, args)| ResolvedProfile {
            kind,
            program: program.to_string(),
            args: args.iter().map(|a| a.to_string()).collect(),
        })
}

/// Real probe: paths must be executable files; bare names are
/// searched in the absolute entries of `PATH` only (with
/// `.exe` already in the candidate on Windows). Empty or
/// relative PATH entries are skipped: they would let the
/// current directory choose the shell binary. The spawn path
/// applies the same rule, so probe and exec cannot disagree
/// about which binary a bare name means.
pub fn program_exists(program: &str) -> bool {
    fn executable(path: &std::path::Path) -> bool {
        if !path.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(path)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        }
        #[cfg(not(unix))]
        {
            true
        }
    }
    let path = std::path::Path::new(program);
    if path.is_absolute() || program.contains(['/', '\\']) {
        return executable(path);
    }
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths)
                .filter(|d| d.is_absolute())
                .any(|d| executable(&d.join(program)))
        })
        .unwrap_or(false)
}

pub fn resolve_current(kind: ProfileKind) -> Option<ResolvedProfile> {
    resolve(kind, Os::current(), program_exists)
}

/// Windows `CreateProcessW` command line: quote program/args that
/// contain spaces, NUL-terminated. Pure; tested on every OS.
pub fn command_line_wide(program: &str, args: &[String]) -> Vec<u16> {
    // Refuse, never repair (proof 20): an embedded NUL was
    // stripped, silently rewriting argv, and the line grew
    // past the CreateProcessW limit. A NUL-only line is
    // rejected by the spawn instead of running a different
    // command. Caps are checked before quoting allocates.
    const MAX_COMMAND_LINE_UNITS: usize = 32_767;
    // Worst-case quoted length, not raw length + 3
    // (proof24): quoting doubles every quote/backslash,
    // so a quote-heavy arg passed the old estimate and
    // produced a line past the limit. Each UTF-16 unit
    // expands to at most 2, plus quotes/space.
    let worst = |s: &str| s.encode_utf16().count().saturating_mul(2).saturating_add(3);
    if program.contains('\0')
        || args.iter().any(|a| a.contains('\0'))
        || args.len() > 1024
        || worst(program).saturating_add(args.iter().map(|a| worst(a)).sum::<usize>())
            > MAX_COMMAND_LINE_UNITS.saturating_mul(2)
    {
        return vec![0];
    }
    // MSVC/CreateProcessW quoting: quote when empty or containing
    // whitespace/quote; backslashes before a quote (or at the end
    // of a quoted token) are doubled, quotes are backslash-escaped.
    fn quoted(s: &str) -> String {
        // CommandLineToArgvW splits on any whitespace, not
        // just space/tab: an unquoted newline in an argument
        // was argument injection on the ConPTY spawn path.
        // Embedded NUL refuses the whole line above
        // (proof 20; it was stripped in proof round 7).
        if !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c == '"') {
            return s.to_string();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0usize;
        for c in s.chars() {
            match c {
                '\\' => backslashes += 1,
                '"' => {
                    out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    out.push('"');
                    backslashes = 0;
                }
                c => {
                    out.extend(std::iter::repeat_n('\\', backslashes));
                    backslashes = 0;
                    out.push(c);
                }
            }
        }
        out.extend(std::iter::repeat_n('\\', backslashes * 2));
        out.push('"');
        out
    }
    let mut line = quoted(program);
    for arg in args {
        line.push(' ');
        line.push_str(&quoted(arg));
    }
    // Exact quoted length decides (proof24): the estimate
    // above only bounds allocation before quoting.
    if line.encode_utf16().count() > MAX_COMMAND_LINE_UNITS {
        return vec![0];
    }
    line.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_powershell_prefers_pwsh() {
        let r = resolve(ProfileKind::PowerShell, Os::Windows, |_| true).unwrap();
        assert_eq!(r.program, "pwsh.exe");
        let r = resolve(ProfileKind::PowerShell, Os::Windows, |n| {
            n == "powershell.exe"
        })
        .unwrap();
        assert_eq!(r.program, "powershell.exe");
        assert!(resolve(ProfileKind::PowerShell, Os::Windows, |_| false).is_none());
    }

    #[test]
    fn windows_bash_prefers_git_bash_over_wsl() {
        let r = resolve(ProfileKind::Bash, Os::Windows, |_| true).unwrap();
        assert!(r.program.contains("Git"), "{}", r.program);
        let r = resolve(ProfileKind::Bash, Os::Windows, |n| n == "wsl.exe").unwrap();
        assert_eq!(r.program, "wsl.exe");
    }

    #[test]
    fn unix_profiles_and_defaults() {
        assert_eq!(
            ProfileKind::default_for(Os::Windows),
            ProfileKind::PowerShell
        );
        assert_eq!(ProfileKind::default_for(Os::Unix), ProfileKind::Bash);
        let r = resolve(ProfileKind::Bash, Os::Unix, |n| n == "/bin/bash").unwrap();
        assert_eq!(r.args, vec!["-i"]);
        let r = resolve(ProfileKind::PowerShell, Os::Unix, |n| n == "pwsh").unwrap();
        assert_eq!(r.program, "pwsh");
        assert!(resolve(ProfileKind::PowerShell, Os::Unix, |_| false).is_none());
    }

    #[test]
    fn parse_and_command_line() {
        assert_eq!(
            ProfileKind::parse("PowerShell"),
            Some(ProfileKind::PowerShell)
        );
        assert_eq!(ProfileKind::parse("bash"), Some(ProfileKind::Bash));
        assert_eq!(ProfileKind::parse("zsh"), None);
        let wide = command_line_wide(
            r"C:\Program Files\Git\bin\bash.exe",
            &["--login".into(), "-i".into()],
        );
        let text = String::from_utf16(&wide[..wide.len() - 1]).unwrap();
        assert_eq!(text, r#""C:\Program Files\Git\bin\bash.exe" --login -i"#);
        assert_eq!(*wide.last().unwrap(), 0);
    }
    #[test]
    fn parse_aliases_and_windows_quoting_edges() {
        assert_eq!(
            ProfileKind::parse(" pwsh.exe "),
            Some(ProfileKind::PowerShell)
        );
        assert_eq!(ProfileKind::parse("BASH.EXE"), Some(ProfileKind::Bash));
        let wide = command_line_wide(
            "prog",
            &[
                "".into(),
                "a b\\".into(),
                "say \"hi\"".into(),
                "plain".into(),
            ],
        );
        let text = String::from_utf16(&wide[..wide.len() - 1]).unwrap();
        assert_eq!(text, r#"prog "" "a b\\" "say \"hi\"" plain"#);
    }
}
