//! Settings complete-OS depth: Advanced System Settings —
//! environment variables editor model.
//!
//! The classic `sysdm.cpl (Advanced)` applet edits two scopes of
//! environment variables: per-user and system-wide, user values
//! shadowing system values of the same name. Crabby keeps
//! environment in plain local config files; this module is the
//! pure model an editor UI drives — validation, shadowing,
//! `$VAR` expansion preview, PATH-list editing, and bounded
//! text serialization. It performs no I/O and never mutates the
//! process environment: applying a set is the integrator's job,
//! through the normal confirmation-gated settings path, and a
//! changed variable only takes effect for newly started
//! processes (the model says so in its row descriptions).

pub const MAX_VARS_PER_SCOPE: usize = 512;
pub const MAX_NAME_LEN: usize = 128;
pub const MAX_VALUE_LEN: usize = 4096;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
pub const MAX_EXPAND_DEPTH: usize = 8;
/// Hard cap on expanded output bytes. Depth alone does not
/// bound output: a chain of doubling variables (`A=$B$B`,
/// `B=$C$C`, ...) expands exponentially within the depth cap.
pub const MAX_EXPAND_OUTPUT_BYTES: usize = 64 * 1024;
/// Hard cap on total input bytes processed across the whole
/// expansion recursion (the work budget). Exhausting either
/// budget truncates and flags [`Expansion::truncated`].
pub const MAX_EXPAND_WORK_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    User,
    System,
}

impl Scope {
    pub fn slug(self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::System => "system",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Scope::User => "User variables",
            Scope::System => "System variables",
        }
    }
    pub fn from_slug(s: &str) -> Option<Scope> {
        match s {
            "user" => Some(Scope::User),
            "system" => Some(Scope::System),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvVar {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvError {
    InvalidName(String),
    ValueTooLong { name: String, len: usize },
    ValueHasControl { name: String },
    ScopeFull(Scope),
    NotFound { scope: Scope, name: String },
}

impl std::fmt::Display for EnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnvError::InvalidName(n) => write!(f, "invalid variable name: {n:?}"),
            EnvError::ValueTooLong { name, len } => {
                write!(f, "value for {name} is {len} bytes (max {MAX_VALUE_LEN})")
            }
            EnvError::ValueHasControl { name } => {
                write!(f, "value for {name} contains control characters")
            }
            EnvError::ScopeFull(s) => {
                write!(
                    f,
                    "{} scope already holds {MAX_VARS_PER_SCOPE} variables",
                    s.slug()
                )
            }
            EnvError::NotFound { scope, name } => {
                write!(f, "no {} variable named {name}", scope.slug())
            }
        }
    }
}
impl std::error::Error for EnvError {}

/// Portable variable name: `[A-Za-z_][A-Za-z0-9_]*`, bounded.
/// Names are case-sensitive (POSIX semantics); the editor shows
/// both scopes verbatim rather than folding case like Windows.
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    name.len() <= MAX_NAME_LEN && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn validate(name: &str, value: &str) -> Result<(), EnvError> {
    if !valid_name(name) {
        return Err(EnvError::InvalidName(name.to_string()));
    }
    if value.len() > MAX_VALUE_LEN {
        return Err(EnvError::ValueTooLong {
            name: name.to_string(),
            len: value.len(),
        });
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(EnvError::ValueHasControl {
            name: name.to_string(),
        });
    }
    Ok(())
}

/// The two scopes. Each scope keeps insertion order for display;
/// lookups are exact-name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvSet {
    pub user: Vec<EnvVar>,
    pub system: Vec<EnvVar>,
}

impl EnvSet {
    fn scope_vars(&self, scope: Scope) -> &Vec<EnvVar> {
        match scope {
            Scope::User => &self.user,
            Scope::System => &self.system,
        }
    }
    fn scope_vars_mut(&mut self, scope: Scope) -> &mut Vec<EnvVar> {
        match scope {
            Scope::User => &mut self.user,
            Scope::System => &mut self.system,
        }
    }

    pub fn get_in(&self, scope: Scope, name: &str) -> Option<&str> {
        self.scope_vars(scope)
            .iter()
            .find(|v| v.name == name)
            .map(|v| v.value.as_str())
    }

    /// Effective value: user scope shadows system scope.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.get_in(Scope::User, name)
            .or_else(|| self.get_in(Scope::System, name))
    }

    /// Which scope supplies the effective value, if any.
    pub fn effective_scope(&self, name: &str) -> Option<Scope> {
        if self.get_in(Scope::User, name).is_some() {
            Some(Scope::User)
        } else if self.get_in(Scope::System, name).is_some() {
            Some(Scope::System)
        } else {
            None
        }
    }

    pub fn set(&mut self, scope: Scope, name: &str, value: &str) -> Result<(), EnvError> {
        validate(name, value)?;
        let vars = self.scope_vars_mut(scope);
        if let Some(pos) = vars.iter().position(|v| v.name == name) {
            vars[pos].value = value.to_string();
            // Consume forged twins (proof24): success must
            // leave exactly one entry for the name.
            let mut seen_match = false;
            vars.retain(|v| {
                if v.name == name {
                    if seen_match {
                        return false;
                    }
                    seen_match = true;
                }
                true
            });
            return Ok(());
        }
        if vars.len() >= MAX_VARS_PER_SCOPE {
            return Err(EnvError::ScopeFull(scope));
        }
        vars.push(EnvVar {
            name: name.to_string(),
            value: value.to_string(),
        });
        Ok(())
    }

    pub fn remove(&mut self, scope: Scope, name: &str) -> Result<EnvVar, EnvError> {
        let vars = self.scope_vars_mut(scope);
        match vars.iter().position(|v| v.name == name) {
            Some(i) => {
                let removed = vars.remove(i);
                // Twins go too (proof24).
                vars.retain(|v| v.name != name);
                Ok(removed)
            }
            None => Err(EnvError::NotFound {
                scope,
                name: name.to_string(),
            }),
        }
    }

    /// Merged effective view, sorted by name, with the supplying
    /// scope — what a newly started process would inherit.
    pub fn effective(&self) -> Vec<(String, String, Scope)> {
        let mut names: Vec<&str> = self
            .system
            .iter()
            .chain(self.user.iter())
            .map(|v| v.name.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        names
            .into_iter()
            .map(|n| {
                let scope = self.effective_scope(n).expect("name came from a scope");
                (
                    n.to_string(),
                    self.get(n).unwrap_or_default().to_string(),
                    scope,
                )
            })
            .collect()
    }

    /// Expand `$VAR` and `${VAR}` against the effective view.
    /// Unknown names expand to empty (shell semantics) and are
    /// reported so the editor can warn instead of silently
    /// blanking. `$$` is a literal dollar. Recursion is depth-
    /// capped; a self-referential variable stops expanding at
    /// the cap and is reported as unresolved.
    pub fn expand(&self, value: &str) -> Expansion {
        let mut unresolved = Vec::new();
        let mut budget = ExpandBudget {
            output_left: MAX_EXPAND_OUTPUT_BYTES,
            work_left: MAX_EXPAND_WORK_BYTES,
            truncated: false,
        };
        let text = self.expand_inner(value, 0, &mut unresolved, &mut budget);
        unresolved.sort();
        unresolved.dedup();
        Expansion {
            text,
            unresolved,
            truncated: budget.truncated,
        }
    }

    fn expand_inner(
        &self,
        value: &str,
        depth: usize,
        unresolved: &mut Vec<String>,
        budget: &mut ExpandBudget,
    ) -> String {
        // Charge this level's input against the work budget;
        // an over-budget input is processed only up to the
        // budget (on a char boundary) and flagged truncated.
        let value = if value.len() > budget.work_left {
            budget.truncated = true;
            let mut end = budget.work_left.min(value.len());
            while end > 0 && !value.is_char_boundary(end) {
                end -= 1;
            }
            budget.work_left = 0;
            &value[..end]
        } else {
            budget.work_left -= value.len();
            value
        };
        let mut out = String::new();
        let bytes = value.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if budget.output_left == 0 {
                budget.truncated = true;
                break;
            }
            if bytes[i] != b'$' {
                // Copy one UTF-8 char verbatim.
                let ch_len = utf8_len(bytes[i]).min(bytes.len() - i);
                budget.push(&mut out, &value[i..i + ch_len]);
                i += ch_len;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                budget.push(&mut out, "$");
                i += 2;
                continue;
            }
            let (name, next) = if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                match value[i + 2..].find('}') {
                    Some(end) => (&value[i + 2..i + 2 + end], i + 2 + end + 1),
                    None => {
                        budget.push(&mut out, "$");
                        i += 1;
                        continue;
                    }
                }
            } else {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end == start {
                    budget.push(&mut out, "$");
                    i += 1;
                    continue;
                }
                (&value[start..end], end)
            };
            if !valid_name(name) || depth >= MAX_EXPAND_DEPTH {
                unresolved.push(name.to_string());
            } else {
                match self.get(name) {
                    Some(v) => {
                        let v = v.to_string();
                        let expanded = self.expand_inner(&v, depth + 1, unresolved, budget);
                        // Already charged to the output budget
                        // at the leaves that produced it.
                        out.push_str(&expanded);
                    }
                    None => unresolved.push(name.to_string()),
                }
            }
            i = next;
        }
        out
    }

    // -------------------------------------------------- PATH lists

    /// Entries of a colon-separated list variable (PATH shape).
    /// Empty entries are kept and flagged by [`Self::path_issues`]
    /// because an empty entry means "current directory".
    pub fn path_entries(&self, name: &str) -> Vec<String> {
        match self.get(name) {
            Some(v) if !v.is_empty() => v.split(':').map(str::to_string).collect(),
            _ => Vec::new(),
        }
    }

    pub fn path_issues(&self, name: &str) -> Vec<PathIssue> {
        let entries = self.path_entries(name);
        let mut issues = Vec::new();
        for (i, e) in entries.iter().enumerate() {
            if e.is_empty() {
                issues.push(PathIssue::EmptyEntry { index: i });
            } else if !e.starts_with('/') && !e.starts_with('$') {
                issues.push(PathIssue::RelativeEntry {
                    index: i,
                    entry: e.clone(),
                });
            }
            if entries[..i].contains(e) && !e.is_empty() {
                issues.push(PathIssue::DuplicateEntry {
                    index: i,
                    entry: e.clone(),
                });
            }
        }
        issues
    }

    /// Rewrite a list variable in one scope with duplicates and
    /// empty entries removed, order preserved.
    pub fn dedupe_path(&mut self, scope: Scope, name: &str) -> Result<usize, EnvError> {
        let current = self
            .get_in(scope, name)
            .ok_or_else(|| EnvError::NotFound {
                scope,
                name: name.to_string(),
            })?
            .to_string();
        let mut kept: Vec<&str> = Vec::new();
        for e in current.split(':') {
            if !e.is_empty() && !kept.contains(&e) {
                kept.push(e);
            }
        }
        let removed = current.split(':').count() - kept.len();
        self.set(scope, name, &kept.join(":"))?;
        Ok(removed)
    }

    // -------------------------------------------------- text form

    /// `user.NAME=value` / `system.NAME=value` lines, `%`-escaped
    /// so values survive round-trip byte-exact.
    pub fn to_text(&self) -> String {
        // Canonical export (proof24): only valid entries,
        // first twin wins, per-scope cap; a forged name can
        // never inject another scope's line.
        let mut lines = Vec::new();
        for (scope, vars) in [(Scope::User, &self.user), (Scope::System, &self.system)] {
            let mut seen: Vec<&str> = Vec::new();
            for v in vars {
                if seen.len() >= MAX_VARS_PER_SCOPE
                    || seen.contains(&v.name.as_str())
                    || validate(&v.name, &v.value).is_err()
                {
                    continue;
                }
                seen.push(&v.name);
                lines.push(format!("{}.{}={}", scope.slug(), v.name, esc(&v.value)));
            }
        }
        lines.join("\n")
    }

    /// Bounded parse: oversize text is refused whole (never a
    /// truncated prefix silently dropping variables); corrupt
    /// lines are skipped and counted.
    pub fn from_text(text: &str) -> Result<ParsedEnv, EnvError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(EnvError::ValueTooLong {
                name: "<env text>".into(),
                len: text.len(),
            });
        }
        let mut set = EnvSet::default();
        let mut skipped = 0usize;
        let mut seen: Vec<(Scope, String)> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parsed = (|| {
                let (key, value) = line.split_once('=')?;
                let (scope, name) = key.split_once('.')?;
                let scope = Scope::from_slug(scope)?;
                Some((scope, name.to_string(), unesc(value)))
            })();
            match parsed {
                // First valid occurrence wins (proof16):
                // a duplicate line must not silently
                // replace the earlier value.
                Some((scope, name, value))
                    if !seen.contains(&(scope, name.clone()))
                        && set.set(scope, &name, &value).is_ok() =>
                {
                    seen.push((scope, name));
                }
                _ => skipped += 1,
            }
        }
        Ok(ParsedEnv { set, skipped })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expansion {
    pub text: String,
    pub unresolved: Vec<String>,
    /// True when the output/work budget cut the expansion
    /// short; `text` is then a prefix, never silently whole.
    pub truncated: bool,
}

/// Shared output/work budget threaded through expansion
/// recursion so nested expansions cannot each spend the cap.
struct ExpandBudget {
    output_left: usize,
    work_left: usize,
    truncated: bool,
}

impl ExpandBudget {
    fn push(&mut self, out: &mut String, s: &str) {
        if s.len() <= self.output_left {
            self.output_left -= s.len();
            out.push_str(s);
            return;
        }
        self.truncated = true;
        let mut end = self.output_left.min(s.len());
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&s[..end]);
        self.output_left = 0;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathIssue {
    EmptyEntry { index: usize },
    RelativeEntry { index: usize, entry: String },
    DuplicateEntry { index: usize, entry: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedEnv {
    pub set: EnvSet,
    pub skipped: usize,
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('\t', "%09")
}

fn unesc(s: &str) -> String {
    s.replace("%09", "\t")
        .replace("%0D", "\r")
        .replace("%0A", "\n")
        .replace("%25", "%")
}

/// Editor preferences rendered as the Advanced page rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvSettings {
    pub set: EnvSet,
    /// Show the expanded value under each variable in the editor.
    pub expand_preview: bool,
    /// Show the system scope (admin-gated to edit).
    pub show_system: bool,
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

impl Default for EnvSettings {
    fn default() -> Self {
        EnvSettings {
            set: EnvSet::default(),
            expand_preview: true,
            show_system: true,
        }
    }
}

impl EnvSettings {
    pub fn to_text(&self) -> String {
        let mut lines = vec![
            format!("env.expand_preview={}", self.expand_preview),
            format!("env.show_system={}", self.show_system),
        ];
        let vars = self.set.to_text();
        if !vars.is_empty() {
            lines.push(vars);
        }
        lines.join("\n")
    }

    /// Counted parse for the backend boundary: oversize text
    /// is an error (never silently defaults), an invalid
    /// boolean is skipped-and-counted (never silently false),
    /// and corrupt variable lines add to the count.
    pub fn from_text_counted(text: &str) -> Result<(EnvSettings, usize), String> {
        // Wrapper allowance over the variable-text cap for the
        // two preference lines.
        if text.len() > MAX_TEXT_BYTES + 4096 {
            return Err(format!(
                "env settings text is {} bytes (max {})",
                text.len(),
                MAX_TEXT_BYTES + 4096
            ));
        }
        let mut s = EnvSettings::default();
        let mut skipped = 0usize;
        let mut var_lines = Vec::new();
        let (mut seen_expand, mut seen_system) = (false, false);
        for line in text.lines() {
            match line.trim().split_once('=') {
                Some(("env.expand_preview", v)) => match parse_bool(v.trim()) {
                    Some(b) if !seen_expand => {
                        seen_expand = true;
                        s.expand_preview = b;
                    }
                    _ => skipped += 1,
                },
                Some(("env.show_system", v)) => match parse_bool(v.trim()) {
                    Some(b) if !seen_system => {
                        seen_system = true;
                        s.show_system = b;
                    }
                    _ => skipped += 1,
                },
                _ => var_lines.push(line),
            }
        }
        let parsed = EnvSet::from_text(&var_lines.join("\n")).map_err(|e| e.to_string())?;
        s.set = parsed.set;
        skipped += parsed.skipped;
        Ok((s, skipped))
    }

    /// Lossy convenience parse (defaults on oversize); the
    /// backend boundary uses [`Self::from_text_counted`].
    pub fn from_text(text: &str) -> EnvSettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------
// Host executor round 2: Environment variables -> host
// ---------------------------------------------------------------------
// User scope only. Linux: `systemctl --user set-environment`
// (session manager environment; new user services inherit it).
// Windows: HKCU\Environment values (new processes inherit them;
// already-running Explorer needs a settings-change broadcast this
// layer cannot send, and the outcome says session scope only).
// macOS: `launchctl setenv` (GUI session only, not persisted).
// System scope is admin on every OS and is refused. Names/values
// are validated before entering any argv; a value is data in one
// argv element, never a shell string.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn apply_env_host_with(runner: &dyn CommandRunner, os: OsKind, s: &EnvSettings) -> HostOutcome {
    let mut a = HostApply::new();
    if os == OsKind::Other {
        a.leg_refused(
            "environment variables",
            "no host environment backend known for this OS",
        );
        return a.finish("Environment");
    }
    // Forged pub vectors: dedupe first-wins (matching
    // `get()`/`effective()`; sequential apply was
    // last-wins), cap the count, and refuse loader/startup
    // injection variables outright.
    const REFUSED_VARS: &[&str] = &[
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "PYTHONSTARTUP",
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
        // Interpreter/tool code-loading variables (proof20):
        // same session-wide injection class as LD_PRELOAD.
        "NODE_OPTIONS",
        "PYTHONPATH",
        "PYTHONHOME",
        "RUBYOPT",
        "RUBYLIB",
        "PERL5OPT",
        "PERL5LIB",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "GIT_SSH_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        // Git config/command injection (proof21):
        // GIT_CONFIG_* sets arbitrary config (core.sshCommand,
        // credential.helper, fsmonitor...) for every later git
        // run; askpass/editor/exec-path run code directly.
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_SSH",
        "PAGER",
        "LESSOPEN",
        "OPENSSL_CONF",
        "SSLKEYLOGFILE",
    ];
    let mut applied_names = std::collections::HashSet::new();
    for var in s.set.user.iter().take(MAX_VARS_PER_SCOPE) {
        if !applied_names.insert(var.name.as_str()) {
            a.leg_refused(
                &format!("variable {}", var.name),
                "duplicate variable; first value wins",
            );
            continue;
        }
        if REFUSED_VARS.contains(&var.name.as_str())
            || var.name.starts_with("GIT_CONFIG_")
            || var.name.starts_with("GIT_CONFIG_KEY_")
            || var.name.starts_with("GIT_CONFIG_VALUE_")
        {
            a.leg_refused(
                &format!("variable {}", var.name),
                "loader/startup injection variable refused",
            );
            continue;
        }
        if !valid_env_name(&var.name) {
            a.leg_refused(
                &format!("variable {}", var.name),
                "not a valid environment variable name",
            );
            continue;
        }
        if var.value.chars().any(|c| c.is_control()) || var.value.len() > 8192 {
            a.leg_refused(
                &format!("variable {}", var.name),
                "value has control characters or is too long",
            );
            continue;
        }
        match os {
            OsKind::Linux => {
                let assignment = format!("{}={}", var.name, var.value);
                a.command(
                    runner,
                    &format!("variable {} (user session)", var.name),
                    &["systemctl", "--user", "set-environment", &assignment],
                );
            }
            OsKind::Windows => {
                a.reg_string(
                    runner,
                    &format!("variable {} (HKCU Environment)", var.name),
                    r"HKCU\Environment",
                    &var.name,
                    &var.value,
                );
            }
            OsKind::MacOs => {
                a.command(
                    runner,
                    &format!("variable {} (GUI session)", var.name),
                    &["launchctl", "setenv", &var.name, &var.value],
                );
            }
            OsKind::Other => unreachable!(),
        }
    }
    if s.set.user.is_empty() {
        a.leg_refused("user variables", "no user variables to apply");
    }
    if !s.set.system.is_empty() {
        a.leg_refused(
            "system variables",
            "system-scope environment is administrator-owned on every OS; refused, not elevated",
        );
    }
    a.leg_refused("already-running processes",
        "host environment writes affect new processes/session services only; running apps keep their environment");
    a.finish("Environment")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    fn settings() -> EnvSettings {
        let mut s = EnvSettings::default();
        s.set.user.push(EnvVar {
            name: "CRABBY_DEMO".into(),
            value: "a b;c".into(),
        });
        s.set.user.push(EnvVar {
            name: "BAD-NAME".into(),
            value: "x".into(),
        });
        s.set.system.push(EnvVar {
            name: "SYSTEM_ONLY".into(),
            value: "x".into(),
        });
        s
    }

    #[test]
    fn env_user_scope_all_oses_system_refused() {
        let s = settings();
        let mock = MockRunner::new().on(
            &[
                "systemctl",
                "--user",
                "set-environment",
                "CRABBY_DEMO=a b;c",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_env_host_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.applied_legs, 1, "{}", out.message);
        assert!(out.message.contains("system variables"), "{}", out.message);
        assert!(out.message.contains("BAD-NAME"), "{}", out.message);
        let out = apply_env_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        let out = apply_env_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "launchctl"));
        let out = apply_env_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(valid_env_name("_A1") && !valid_env_name("1A") && !valid_env_name("A-B"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> EnvSet {
        let mut s = EnvSet::default();
        s.set(Scope::System, "PATH", "/usr/bin:/bin").unwrap();
        s.set(Scope::System, "HOME", "/home/user").unwrap();
        s.set(Scope::User, "PATH", "/home/user/bin:$PATH").unwrap();
        s.set(Scope::User, "EDITOR", "crabby-editor").unwrap();
        s
    }

    #[test]
    fn user_scope_shadows_system() {
        let s = fixture();
        assert_eq!(s.get("PATH"), Some("/home/user/bin:$PATH"));
        assert_eq!(s.effective_scope("PATH"), Some(Scope::User));
        assert_eq!(s.effective_scope("HOME"), Some(Scope::System));
        assert_eq!(s.effective_scope("NOPE"), None);
        let eff = s.effective();
        assert_eq!(eff.len(), 3);
        assert_eq!(eff[0].0, "EDITOR");
    }

    #[test]
    fn validation_refuses_bad_names_and_values() {
        let mut s = EnvSet::default();
        assert!(matches!(
            s.set(Scope::User, "1BAD", "x"),
            Err(EnvError::InvalidName(_))
        ));
        assert!(matches!(
            s.set(Scope::User, "HAS-DASH", "x"),
            Err(EnvError::InvalidName(_))
        ));
        assert!(matches!(
            s.set(Scope::User, "OK", "a\nb"),
            Err(EnvError::ValueHasControl { .. })
        ));
        assert!(matches!(
            s.set(Scope::User, "OK", &"x".repeat(MAX_VALUE_LEN + 1)),
            Err(EnvError::ValueTooLong { .. })
        ));
        assert!(s.set(Scope::User, "_OK_1", "tab\tfine").is_ok());
    }

    #[test]
    fn expansion_resolves_shadowing_and_reports_unknown() {
        let s = fixture();
        let e = s.expand("$HOME/bin:${EDITOR} $$ $MISSING");
        assert_eq!(e.text, "/home/user/bin:crabby-editor $ ");
        assert_eq!(e.unresolved, vec!["MISSING".to_string()]);
        // Self-reference stops at the depth cap, reported.
        let mut s2 = EnvSet::default();
        s2.set(Scope::User, "LOOP", "$LOOP").unwrap();
        let e2 = s2.expand("$LOOP");
        assert_eq!(e2.unresolved, vec!["LOOP".to_string()]);
    }

    #[test]
    fn path_issues_and_dedupe() {
        let mut s = EnvSet::default();
        s.set(Scope::User, "PATH", "/usr/bin::relative:/usr/bin:$HOME/bin")
            .unwrap();
        let issues = s.path_issues("PATH");
        assert!(issues.contains(&PathIssue::EmptyEntry { index: 1 }));
        assert!(issues
            .iter()
            .any(|i| matches!(i, PathIssue::RelativeEntry { .. })));
        assert!(issues
            .iter()
            .any(|i| matches!(i, PathIssue::DuplicateEntry { .. })));
        assert_eq!(s.dedupe_path(Scope::User, "PATH").unwrap(), 2);
        assert_eq!(s.get("PATH"), Some("/usr/bin:relative:$HOME/bin"));
    }

    #[test]
    fn text_round_trip_and_bounded_parse() {
        let s = fixture();
        let parsed = EnvSet::from_text(&s.to_text()).unwrap();
        assert_eq!(parsed.set, s);
        assert_eq!(parsed.skipped, 0);
        let messy = EnvSet::from_text("user.OK=1\ngarbage\nfoo.BAR=2\nuser.1BAD=3\n").unwrap();
        assert_eq!(messy.skipped, 3);
        assert_eq!(messy.set.get("OK"), Some("1"));
        assert!(EnvSet::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }

    #[test]
    fn settings_text_round_trip() {
        let mut s = EnvSettings::default();
        s.set = fixture();
        s.expand_preview = false;
        assert_eq!(EnvSettings::from_text(&s.to_text()), s);
        assert!(!EnvSettings::default().to_text().is_empty());
    }
}

// ------------------------------------------------------------ native rows

impl EnvSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys so stored overrides keep applying; variable
    /// values are never shown (they can hold secrets) — counts
    /// and shadow state only.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let shadowed = self
            .set
            .system
            .iter()
            .filter(|v| self.set.user.iter().any(|u| u.name == v.name))
            .count();
        vec![
            row_info(
                "env.user_count",
                "User variables",
                "Per-user environment variables; values are not shown here",
                format!("{} set", self.set.user.len()),
            ),
            row_info(
                "env.system_count",
                "System variables",
                "System-wide variables; editing them asks for admin",
                format!(
                    "{} set, {shadowed} shadowed by user values",
                    self.set.system.len()
                ),
            ),
            row_toggle(
                "env.expand_preview",
                "Expand preview",
                "Show the expanded value under each variable in the editor; stored preference",
                self.expand_preview,
            ),
            row_toggle(
                "env.show_system",
                "Show system variables",
                "Show the system scope in the editor; stored preference",
                self.show_system,
            ),
            row_info(
                "env.apply_note",
                "When changes apply",
                "Environment changes take effect for newly started processes only",
                "New processes".into(),
            ),
        ]
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_keys_and_hide_values() {
        let mut s = EnvSettings::default();
        s.set.user.push(EnvVar {
            name: "TOKEN".into(),
            value: "secret".into(),
        });
        let rows = s.rows();
        assert!(rows.iter().any(|r| r.id == "env.expand_preview"));
        assert!(rows.iter().any(|r| r.id == "env.show_system"));
        assert!(!format!("{rows:?}").contains("secret"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn counted_parse_garbage_bool_and_oversize() {
        let (s, skipped) = EnvSettings::from_text_counted(
            "env.expand_preview=banana\nenv.show_system=false\nuser.OK=1\n",
        )
        .unwrap();
        assert_eq!(skipped, 1);
        assert!(s.expand_preview, "garbage bool keeps default, not false");
        assert!(!s.show_system);
        assert_eq!(s.set.get("OK"), Some("1"));
        assert!(EnvSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 4097)).is_err());
    }

    #[test]
    fn expansion_output_and_work_capped() {
        // Doubling chain: depth cap alone allows 2^6 leaves
        // of a 4 KiB value.
        let mut s = EnvSet::default();
        s.set(Scope::User, "L0", &"x".repeat(4096)).unwrap();
        for i in 1..=6 {
            s.set(
                Scope::User,
                &format!("L{i}"),
                &format!("$L{} $L{}", i - 1, i - 1),
            )
            .unwrap();
        }
        let e = s.expand("$L6");
        assert!(e.text.len() <= MAX_EXPAND_OUTPUT_BYTES, "{}", e.text.len());
        assert!(e.truncated);
        // Huge literal input is work-capped and flagged.
        let e2 = s.expand(&"y".repeat(MAX_EXPAND_WORK_BYTES + 1000));
        assert!(e2.truncated);
        assert!(e2.text.len() <= MAX_EXPAND_OUTPUT_BYTES);
        // Ordinary expansion is not truncated.
        let e3 = s.expand("hi $L0");
        assert!(!e3.truncated);
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};
    #[test]
    fn proof7_apply_env_duplicates_first_wins_and_loader_vars_refused() {
        let mut s = EnvSettings::default();
        for (name, value) in [
            ("CRABBY_DEMO", "first"),
            ("CRABBY_DEMO", "second"),
            ("LD_PRELOAD", "/tmp/evil.so"),
        ] {
            s.set.user.push(EnvVar {
                name: name.into(),
                value: value.into(),
            });
        }
        assert_eq!(s.set.get("CRABBY_DEMO"), Some("first"));
        let mock = MockRunner::new().on(
            &[
                "systemctl",
                "--user",
                "set-environment",
                "CRABBY_DEMO=first",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_env_host_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.applied_legs, 1, "{}", out.message);
        assert!(out.message.contains("LD_PRELOAD"), "{}", out.message);
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_env_text_duplicate_first_wins_and_counted() {
        let parsed = EnvSet::from_text("user.PATH=/safe\nuser.PATH=/evil\n").unwrap();
        assert_eq!(parsed.set.get("PATH"), Some("/safe"), "duplicate last-won");
        assert_eq!(parsed.skipped, 1, "duplicate not counted");
        let (s, skipped) = EnvSettings::from_text_counted(
            "env.expand_preview=false\nenv.expand_preview=true\n\
             env.show_system=false\nenv.show_system=true\n",
        )
        .unwrap();
        assert!(
            !s.expand_preview && !s.show_system,
            "duplicate pref last-won"
        );
        assert_eq!(skipped, 2, "duplicate prefs not counted");
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    use crate::settings_backends::MockRunner;
    #[test]
    fn proof20_env_interpreter_injection_vars_refused() {
        let mut s = EnvSettings::default();
        for (name, value) in [
            ("NODE_OPTIONS", "--require=/tmp/evil.js"),
            ("PYTHONPATH", "/tmp/evil"),
            ("RUBYOPT", "-r/tmp/evil"),
            ("PERL5OPT", "-Mevil"),
            ("JAVA_TOOL_OPTIONS", "-javaagent:/tmp/evil.jar"),
            ("GIT_SSH_COMMAND", "/tmp/evil"),
        ] {
            s.set.user.push(EnvVar {
                name: name.into(),
                value: value.into(),
            });
        }
        let out = apply_env_host_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(
            out.attempted.is_empty(),
            "injection vars applied: {:?}",
            out.attempted
        );
        assert!(out.message.contains("NODE_OPTIONS"), "{}", out.message);
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    use crate::settings_backends::MockRunner;
    #[test]
    fn proof21_env_git_config_injection_vars_refused() {
        let mut s = EnvSettings::default();
        for (name, value) in [
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "core.sshCommand"),
            ("GIT_CONFIG_VALUE_0", "/tmp/evil"),
            ("GIT_CONFIG_GLOBAL", "/tmp/evil-gitconfig"),
            ("GIT_ASKPASS", "/tmp/evil"),
            ("GIT_EDITOR", "/tmp/evil"),
            ("GIT_EXEC_PATH", "/tmp/evil"),
        ] {
            s.set.user.push(EnvVar {
                name: name.into(),
                value: value.into(),
            });
        }
        let out = apply_env_host_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(
            out.attempted.is_empty(),
            "git config injection vars applied: {:?}",
            out.attempted
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_to_text_no_injection_and_twins_consumed() {
        let set = EnvSet {
            user: vec![
                EnvVar {
                    name: "A\nsystem.PATH".into(),
                    value: "/evil".into(),
                },
                EnvVar {
                    name: "GOOD".into(),
                    value: "x".into(),
                },
                EnvVar {
                    name: "GOOD".into(),
                    value: "y".into(),
                },
            ],
            system: vec![],
        };
        let text = set.to_text();
        assert!(
            !text.contains("system.PATH"),
            "injected system line: {text:?}"
        );
        let back = EnvSet::from_text(&text).unwrap();
        assert_eq!(back.set.get("PATH"), None);
        assert_eq!(
            back.set.get("GOOD"),
            Some("x"),
            "duplicate emitted last-wins"
        );
        // set/remove consume forged twins.
        let mut set = EnvSet {
            user: vec![
                EnvVar {
                    name: "PATH".into(),
                    value: "old".into(),
                },
                EnvVar {
                    name: "PATH".into(),
                    value: "stale".into(),
                },
            ],
            system: vec![],
        };
        set.set(Scope::User, "PATH", "new").unwrap();
        assert_eq!(set.user.iter().filter(|v| v.name == "PATH").count(), 1);
        assert_eq!(set.get("PATH"), Some("new"));
        set.user.push(EnvVar {
            name: "PATH".into(),
            value: "stale".into(),
        });
        set.remove(Scope::User, "PATH").unwrap();
        assert_eq!(set.get("PATH"), None, "stale twin survived remove");
    }
}
