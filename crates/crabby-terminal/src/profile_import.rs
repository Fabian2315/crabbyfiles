//! Import profiles from other terminals' config files:
//! Windows Terminal `settings.json` (JSONC: comments + trailing
//! commas), VS Code `settings.json`
//! (`terminal.integrated.profiles.*`), Alacritty `alacritty.toml`,
//! and kitty `kitty.conf`. [`import_any`] detects the format from
//! the file name and content instead of guessing from the
//! extension alone, and every report is normalised/validated
//! (trimmed names, no empty/control-character commands, empty
//! cwd dropped, duplicate names renamed with a note).
//!
//! Pure text-in / profiles-out, no dependencies: a small JSON
//! parser (objects/arrays/strings/numbers/bools/null — enough for
//! settings files), a line scanner for the TOML keys we need, and
//! kitty's `key value` lines. Honest scope: only the fields that
//! map onto a Crabby profile (name, command + args, starting
//! directory) are imported; colours/fonts/keybindings are read
//! where trivially available and otherwise left behind — the
//! import report says how many profiles were found vs skipped
//! (hidden profiles, WSL/source-generated entries without a
//! command line, etc.) instead of silently dropping them.

/// Strip control/spoof-format characters and cap length
/// for text echoed into a skipped-note: notes are printed
/// to a terminal, so a hostile profile name must not carry
/// escapes or bidi overrides into the report (proof round
/// 6; `validate_report` already did this for its own note).
fn note_safe(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
        .take(128)
        .collect()
}

/// Import bounds. The config file is untrusted input (synced,
/// downloaded, hand-edited): cap the input, the profile count
/// and every field so a hostile file cannot exhaust memory or
/// the stack, and refuse rather than truncate a command.
pub const MAX_IMPORT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PROFILES: usize = 256;
pub const MAX_NAME_CHARS: usize = 128;
pub const MAX_COMMAND_TOKENS: usize = 64;
pub const MAX_FIELD_BYTES: usize = 4096;
const MAX_JSON_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedProfile {
    pub name: String,
    /// Program + arguments (command line already split).
    pub command: Vec<String>,
    pub cwd: Option<String>,
    /// Which file format it came from ("windows-terminal", …).
    pub source: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub profiles: Vec<ImportedProfile>,
    /// Entries seen but not importable, with the reason.
    pub skipped: Vec<String>,
    /// Name of the source's default profile, when declared.
    pub default_profile: Option<String>,
}

/// Split a command line the way Windows does (double quotes group,
/// backslash escapes a quote) — also a reasonable approximation
/// for POSIX shell strings without expansions. No variable or
/// glob expansion is performed (documented; `%USERPROFILE%` in a
/// starting directory is expanded by [`expand_env`]).
pub fn split_command_line(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut in_single = false;
    let mut chars = cmd.chars().peekable();
    let mut has_token = false;
    while let Some(c) = chars.next() {
        match c {
            c if in_single => {
                if c == '\'' {
                    in_single = false;
                } else {
                    cur.push(c);
                }
                has_token = true;
            }
            '\'' if !in_quotes => {
                in_single = true;
                has_token = true;
            }
            '\\' if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
                has_token = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

/// Expand `%VAR%` (Windows) and `$VAR` / `${VAR}` (POSIX) using
/// `lookup`. Unknown variables are left as-is.
pub fn expand_env(s: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '%' => {
                if let Some(end) = chars[i + 1..].iter().position(|&c| c == '%') {
                    let name: String = chars[i + 1..i + 1 + end].iter().collect();
                    if !name.is_empty() {
                        if let Some(v) = lookup(&name) {
                            out.push_str(&v);
                            i += end + 2;
                            continue;
                        }
                    }
                }
                out.push('%');
                i += 1;
            }
            '$' => {
                let (name, next) = if chars.get(i + 1) == Some(&'{') {
                    match chars[i + 2..].iter().position(|&c| c == '}') {
                        Some(end) => (
                            chars[i + 2..i + 2 + end].iter().collect::<String>(),
                            i + 2 + end + 1,
                        ),
                        None => (String::new(), i + 1),
                    }
                } else {
                    let mut j = i + 1;
                    while chars
                        .get(j)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                    {
                        j += 1;
                    }
                    (chars[i + 1..j].iter().collect::<String>(), j)
                };
                if !name.is_empty() {
                    if let Some(v) = lookup(&name) {
                        out.push_str(&v);
                        i = next;
                        continue;
                    }
                }
                out.push('$');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

// ------------------------------------------------------------------
// Minimal JSON (for settings.json)
// ------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// Strip `//` and `/* */` comments outside strings (JSONC).
fn strip_json_comments(src: &str) -> String {
    let b: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_str = false;
    while i < b.len() {
        if in_str {
            out.push(b[i]);
            if b[i] == '\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 2;
                continue;
            }
            if b[i] == '"' {
                in_str = false;
            }
            i += 1;
        } else if b[i] == '"' {
            in_str = true;
            out.push(b[i]);
            i += 1;
        } else if b[i] == '/' && b.get(i + 1) == Some(&'/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if b[i] == '/' && b.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                i += 1;
            }
            i += 2;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

struct JsonParser {
    chars: Vec<char>,
    pos: usize,
}

impl JsonParser {
    fn ws(&mut self) {
        while self.chars.get(self.pos).is_some_and(|c| c.is_whitespace()) {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<char> {
        self.ws();
        self.chars.get(self.pos).copied()
    }
    fn value(&mut self) -> Option<Json> {
        self.value_at(0)
    }
    fn value_at(&mut self, depth: usize) -> Option<Json> {
        // Hostile nesting ([[[[...]]]]) must not overflow the
        // stack; real settings files nest a handful of levels.
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        match self.peek()? {
            '{' => {
                self.pos += 1;
                let mut pairs = Vec::new();
                loop {
                    match self.peek()? {
                        '}' => {
                            self.pos += 1;
                            return Some(Json::Obj(pairs));
                        }
                        ',' => self.pos += 1, // also absorbs trailing commas
                        '"' => {
                            let key = self.string()?;
                            if self.peek()? != ':' {
                                return None;
                            }
                            self.pos += 1;
                            let val = self.value_at(depth + 1)?;
                            pairs.push((key, val));
                        }
                        _ => return None,
                    }
                }
            }
            '[' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    match self.peek()? {
                        ']' => {
                            self.pos += 1;
                            return Some(Json::Arr(items));
                        }
                        ',' => self.pos += 1,
                        _ => items.push(self.value_at(depth + 1)?),
                    }
                }
            }
            '"' => Some(Json::Str(self.string()?)),
            't' => self.literal("true", Json::Bool(true)),
            'f' => self.literal("false", Json::Bool(false)),
            'n' => self.literal("null", Json::Null),
            _ => {
                let start = self.pos;
                while self
                    .chars
                    .get(self.pos)
                    .is_some_and(|c| c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E'))
                {
                    self.pos += 1;
                }
                let s: String = self.chars[start..self.pos].iter().collect();
                s.parse::<f64>().ok().map(Json::Num)
            }
        }
    }
    fn literal(&mut self, word: &str, val: Json) -> Option<Json> {
        let s: String = self.chars
            [self.pos..self.pos + word.len().min(self.chars.len() - self.pos)]
            .iter()
            .collect();
        if s == word {
            self.pos += word.len();
            Some(val)
        } else {
            None
        }
    }
    fn string(&mut self) -> Option<String> {
        if self.peek()? != '"' {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = *self.chars.get(self.pos)?;
            self.pos += 1;
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = *self.chars.get(self.pos)?;
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let hex: String = self.chars
                                [self.pos..self.pos + 4.min(self.chars.len() - self.pos)]
                                .iter()
                                .collect();
                            self.pos += hex.len();
                            let mut code = u32::from_str_radix(&hex, 16).ok()?;
                            // Surrogate pair.
                            if (0xD800..0xDC00).contains(&code)
                                && self.chars.get(self.pos) == Some(&'\\')
                                && self.chars.get(self.pos + 1) == Some(&'u')
                            {
                                let hex2: String = self.chars
                                    [self.pos + 2..self.pos + 6.min(self.chars.len() - self.pos)]
                                    .iter()
                                    .collect();
                                if let Ok(low) = u32::from_str_radix(&hex2, 16) {
                                    if (0xDC00..0xE000).contains(&low) {
                                        code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                        self.pos += 6;
                                    }
                                }
                            }
                            out.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                        }
                        _ => return None,
                    }
                }
                c => out.push(c),
            }
        }
    }
}

fn parse_json(src: &str) -> Option<Json> {
    let stripped = strip_json_comments(src);
    let mut p = JsonParser {
        chars: stripped.chars().collect(),
        pos: 0,
    };
    p.value()
}

// ------------------------------------------------------------------
// Windows Terminal settings.json
// ------------------------------------------------------------------

/// Import `profiles.list` from Windows Terminal settings.
/// `profiles.defaults.startingDirectory` is honoured as fallback;
/// `defaultProfile` (a GUID) is resolved to the profile name.
pub fn import_windows_terminal(settings_json: &str) -> ImportReport {
    let mut report = ImportReport::default();
    if settings_json.len() > MAX_IMPORT_BYTES {
        report.skipped.push(format!(
            "settings.json is larger than {MAX_IMPORT_BYTES} bytes; refusing to import"
        ));
        return report;
    }
    let Some(root) = parse_json(settings_json) else {
        report
            .skipped
            .push("settings.json did not parse".to_string());
        return report;
    };
    let profiles = root.get("profiles");
    let default_cmdline = profiles
        .and_then(|p| p.get("defaults"))
        .and_then(|d| d.get("commandline"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let default_cwd = profiles
        .and_then(|p| p.get("defaults"))
        .and_then(|d| d.get("startingDirectory"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let default_guid = root
        .get("defaultProfile")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    // profiles may be an object with list, or (old schema) an array.
    let list: Vec<Json> = match profiles {
        Some(p) => match p.get("list").and_then(|l| l.as_arr()) {
            Some(arr) => arr.to_vec(),
            None => p.as_arr().map(|a| a.to_vec()).unwrap_or_default(),
        },
        None => Vec::new(),
    };
    for entry in &list {
        let name = entry
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("(unnamed)")
            .to_string();
        if entry.get("hidden").and_then(|v| v.as_bool()) == Some(true) {
            report
                .skipped
                .push(format!("{}: hidden profile", note_safe(&name)));
            continue;
        }
        let mut cmdline_owned = String::new();
        let Some(cmdline) = entry
            .get("commandline")
            .and_then(|v| v.as_str())
            .or_else(|| {
                cmdline_owned = default_cmdline.clone()?;
                Some(cmdline_owned.as_str())
            })
        else {
            report.skipped.push(format!(
                "{}: no commandline (generated/WSL profile)",
                note_safe(&name)
            ));
            continue;
        };
        let command = split_command_line(cmdline);
        if command.is_empty() {
            report
                .skipped
                .push(format!("{}: empty commandline", note_safe(&name)));
            continue;
        }
        let cwd = entry
            .get("startingDirectory")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| default_cwd.clone());
        if let (Some(guid), Some(entry_guid)) =
            (&default_guid, entry.get("guid").and_then(|v| v.as_str()))
        {
            if guid.eq_ignore_ascii_case(entry_guid) {
                report.default_profile = Some(name.clone());
            }
        }
        report.profiles.push(ImportedProfile {
            name,
            command,
            cwd,
            source: "windows-terminal",
        });
    }
    validate_report(report)
}

// ------------------------------------------------------------------
// Alacritty alacritty.toml / kitty kitty.conf
// ------------------------------------------------------------------

/// Import the single shell profile from an Alacritty config:
/// `[shell] program/args` (or legacy `shell = { program = … }`),
/// `working_directory`. Returns an empty report when no shell is
/// configured (Alacritty then uses the login shell — nothing to
/// import, and we say so in `skipped`).
pub fn import_alacritty(toml: &str) -> ImportReport {
    let mut report = ImportReport::default();
    if toml.len() > MAX_IMPORT_BYTES {
        report.skipped.push(format!(
            "alacritty.toml is larger than {MAX_IMPORT_BYTES} bytes; refusing to import"
        ));
        return report;
    }
    let mut section = String::new();
    let mut program: Option<String> = None;
    let mut args: Vec<String> = Vec::new();
    let mut cwd: Option<String> = None;
    let mut lines = toml.lines().peekable();
    while let Some(raw) = lines.next() {
        // Join a multi-line array value (`args = [` ... `]`).
        let mut owned;
        let mut line = raw.trim();
        if line.contains('[') && !line.contains(']') && line.contains('=') {
            owned = line.to_string();
            for next in lines.by_ref() {
                owned.push(' ');
                owned.push_str(next.trim());
                if next.contains(']') {
                    break;
                }
            }
            line = &owned;
        }
        let line = line;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match (section.as_str(), key) {
            ("shell", "program") | ("terminal.shell", "program") => program = toml_string(value),
            ("shell", "args") | ("terminal.shell", "args") => args = toml_string_array(value),
            ("", "shell.program") | ("", "terminal.shell.program") => program = toml_string(value),
            ("", "shell.args") | ("", "terminal.shell.args") => args = toml_string_array(value),
            ("", "working_directory") | ("general", "working_directory") => {
                cwd = toml_string(value)
            }
            ("", "shell") | ("", "terminal.shell") | ("terminal", "shell") => {
                // Inline table: shell = { program = "pwsh", args = ["-l"] }
                if let Some(p) = inline_value(value, "program") {
                    program = toml_string(&p);
                }
                if let Some(a) = inline_value(value, "args") {
                    args = toml_string_array(&a);
                }
            }
            _ => {}
        }
    }
    match program {
        Some(p) => {
            let mut command = vec![p];
            command.extend(args);
            report.profiles.push(ImportedProfile {
                name: "Alacritty shell".to_string(),
                command,
                cwd,
                source: "alacritty",
            });
        }
        None => report
            .skipped
            .push("alacritty: no [shell] program configured (login shell)".to_string()),
    }
    validate_report(report)
}

fn toml_string(value: &str) -> Option<String> {
    let v = value.trim().trim_end_matches(',');
    let quote = v.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    // First quoted string wins; a trailing `# comment` is ignored.
    let mut inner = String::new();
    let mut chars = v[1..].chars();
    while let Some(c) = chars.next() {
        if quote == '"' && c == '\\' {
            match chars.next()? {
                '"' => inner.push('"'),
                '\\' => inner.push('\\'),
                'n' => inner.push('\n'),
                't' => inner.push('\t'),
                other => {
                    inner.push('\\');
                    inner.push(other);
                }
            }
        } else if c == quote {
            return Some(inner);
        } else {
            inner.push(c);
        }
    }
    None
}

fn toml_string_array(value: &str) -> Vec<String> {
    let v = value.trim();
    let Some(inner) = v.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Vec::new();
    };
    // Split on commas outside quotes (args rarely contain commas).
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    for c in inner.chars() {
        match c {
            '"' => {
                in_str = !in_str;
                cur.push(c);
            }
            ',' if !in_str => {
                if let Some(s) = toml_string(&cur) {
                    out.push(s);
                }
                cur.clear();
            }
            c => cur.push(c),
        }
    }
    if let Some(s) = toml_string(&cur) {
        out.push(s);
    }
    out
}

fn inline_value(table: &str, key: &str) -> Option<String> {
    let inner = table.trim().strip_prefix('{')?.strip_suffix('}')?;
    // Find `key =` then take until the next top-level comma.
    let needle = format!("{key}");
    let mut search_from = 0;
    while let Some(rel) = inner[search_from..].find(&needle) {
        let at = search_from + rel;
        let after = inner[at + needle.len()..].trim_start();
        if let Some(rest) = after.strip_prefix('=') {
            let rest = rest.trim_start();
            if rest.starts_with('[') {
                let end = rest.find(']')?;
                return Some(rest[..=end].to_string());
            }
            if rest.starts_with('"') {
                let end = rest[1..].find('"')? + 2;
                return Some(rest[..end].to_string());
            }
            return None;
        }
        search_from = at + needle.len();
    }
    None
}

/// Import kitty's `shell` (and `cwd` via `working_directory` is not
/// a kitty option — kitty uses the shell's cwd; only `shell` and
/// the `env` line are read, env is reported as skipped detail).
pub fn import_kitty(conf: &str) -> ImportReport {
    let mut report = ImportReport::default();
    if conf.len() > MAX_IMPORT_BYTES {
        report.skipped.push(format!(
            "kitty.conf is larger than {MAX_IMPORT_BYTES} bytes; refusing to import"
        ));
        return report;
    }
    let mut shell: Option<String> = None;
    for raw in conf.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let (Some(key), Some(value)) = (parts.next(), parts.next()) else {
            continue;
        };
        if key == "shell" {
            shell = Some(value.trim().to_string());
        } else if key == "include" {
            report.skipped.push(format!(
                "kitty: include {} not followed",
                note_safe(value.trim())
            ));
        }
    }
    match shell {
        Some(cmd) if cmd != "." => {
            let command = split_command_line(&cmd);
            if command.is_empty() {
                report.skipped.push("kitty: empty shell".to_string());
            } else {
                report.profiles.push(ImportedProfile {
                    name: "kitty shell".to_string(),
                    command,
                    cwd: None,
                    source: "kitty",
                });
            }
        }
        _ => report
            .skipped
            .push("kitty: shell is default (.) or unset".to_string()),
    }
    validate_report(report)
}

// ------------------------------------------------------------------
// VS Code settings.json, format detection, validation, merging
// ------------------------------------------------------------------

/// Import VS Code `terminal.integrated.profiles.{windows,linux,osx}`
/// from a `settings.json` (JSONC). A profile is
/// `{ "path": "...", "args": [...], "cwd": "..." }`; `path` may be
/// an array of candidate paths (first wins, matching VS Code's
/// fallback order). Profiles declared only by `source` (e.g.
/// `"source": "PowerShell"`) have no concrete command and are
/// reported skipped. `terminal.integrated.defaultProfile.*` names
/// the default.
pub fn import_vscode(settings_json: &str) -> ImportReport {
    let mut report = ImportReport::default();
    if settings_json.len() > MAX_IMPORT_BYTES {
        report.skipped.push(format!(
            "settings.json is larger than {MAX_IMPORT_BYTES} bytes; refusing to import"
        ));
        return report;
    }
    let Some(root) = parse_json(settings_json) else {
        report
            .skipped
            .push("settings.json did not parse".to_string());
        return report;
    };
    for os in ["windows", "linux", "osx"] {
        if let Some(d) = root
            .get(&format!("terminal.integrated.defaultProfile.{os}"))
            .and_then(|v| v.as_str())
        {
            report.default_profile = Some(d.to_string());
        }
        let Some(Json::Obj(entries)) = root.get(&format!("terminal.integrated.profiles.{os}"))
        else {
            continue;
        };
        for (name, entry) in entries {
            if entry.as_bool() == Some(false) || entry == &Json::Null {
                report
                    .skipped
                    .push(format!("{}: profile disabled/removed", note_safe(name)));
                continue;
            }
            let path = match entry.get("path") {
                Some(Json::Str(p)) => Some(p.clone()),
                Some(Json::Arr(candidates)) => candidates
                    .iter()
                    .find_map(|c| c.as_str().map(|s| s.to_string())),
                _ => None,
            };
            let Some(path) = path.filter(|p| !p.trim().is_empty()) else {
                let why = match entry.get("source").and_then(|v| v.as_str()) {
                    Some(src) => format!(
                        "{}: source-only profile ({}), no path",
                        note_safe(name),
                        note_safe(src)
                    ),
                    None => format!("{}: no path", note_safe(name)),
                };
                report.skipped.push(why);
                continue;
            };
            let mut command = vec![path];
            if let Some(args) = entry.get("args").and_then(|v| v.as_arr()) {
                command.extend(
                    args.iter()
                        .filter_map(|a| a.as_str().map(|s| s.to_string())),
                );
            }
            report.profiles.push(ImportedProfile {
                name: name.clone(),
                command,
                cwd: entry
                    .get("cwd")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                source: "vscode",
            });
        }
    }
    if report.profiles.is_empty() && report.skipped.is_empty() {
        report
            .skipped
            .push("vscode: no terminal.integrated.profiles.* entries".to_string());
    }
    validate_report(report)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileFormat {
    WindowsTerminal,
    VsCode,
    Alacritty,
    Kitty,
}

/// Detect the config format from the file name and, for the two
/// `settings.json` flavours, the content keys. `None` when nothing
/// recognisable is present — callers must say so rather than
/// guessing (the CLI used to treat every unknown file as kitty).
pub fn detect_format(path_hint: &str, content: &str) -> Option<ProfileFormat> {
    let lower = path_hint.to_ascii_lowercase();
    let name = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    if name.contains("alacritty") || lower.ends_with(".toml") {
        return Some(ProfileFormat::Alacritty);
    }
    if name.contains("kitty") || lower.ends_with(".conf") {
        return Some(ProfileFormat::Kitty);
    }
    if lower.ends_with(".json") || content.trim_start().starts_with('{') {
        if content.contains("terminal.integrated.profiles")
            || content.contains("terminal.integrated.defaultProfile")
        {
            return Some(ProfileFormat::VsCode);
        }
        if content.contains("\"profiles\"") || content.contains("defaultProfile") {
            return Some(ProfileFormat::WindowsTerminal);
        }
        // A bare settings.json with neither key set: still JSON,
        // let the Windows Terminal importer report it honestly.
        if lower.ends_with(".json") {
            return Some(ProfileFormat::WindowsTerminal);
        }
        return None;
    }
    if content.contains("[shell]") || content.contains("[terminal.shell]") {
        return Some(ProfileFormat::Alacritty);
    }
    if content
        .lines()
        .any(|l| l.trim_start().starts_with("shell "))
    {
        return Some(ProfileFormat::Kitty);
    }
    None
}

/// Import from any supported config, detecting the format.
/// Unrecognised input yields an empty report whose `skipped`
/// explains that, instead of a wrong-format parse.
pub fn import_any(path_hint: &str, content: &str) -> ImportReport {
    if content.len() > MAX_IMPORT_BYTES {
        return ImportReport {
            profiles: Vec::new(),
            skipped: vec![format!(
                "{}: file is larger than {MAX_IMPORT_BYTES} bytes; refusing to import",
                note_safe(path_hint)
            )],
            default_profile: None,
        };
    }
    match detect_format(path_hint, content) {
        Some(ProfileFormat::WindowsTerminal) => import_windows_terminal(content),
        Some(ProfileFormat::VsCode) => import_vscode(content),
        Some(ProfileFormat::Alacritty) => import_alacritty(content),
        Some(ProfileFormat::Kitty) => import_kitty(content),
        None => ImportReport {
            profiles: Vec::new(),
            skipped: vec![format!(
                "{}: unrecognised profile config format (expected Windows Terminal/VS Code settings.json, alacritty.toml or kitty.conf)",
                note_safe(path_hint)
            )],
            default_profile: None,
        },
    }
}

/// Normalise and validate a report: trim names, drop empty
/// command tokens and empty cwd, reject entries with control
/// characters (including NUL — they can never be spawned safely)
/// or no command, and rename duplicate names (case-insensitive)
/// with a `skipped` note so importing several files never
/// silently shadows a profile.
pub fn validate_report(mut report: ImportReport) -> ImportReport {
    let mut seen: Vec<String> = Vec::new();
    let mut kept = Vec::new();
    // Bound total work: a forged report with a million
    // invalid profiles must not produce a million skipped
    // notes. Past a generous multiple of the profile cap,
    // the rest are refused with one note.
    if report.profiles.len() > MAX_PROFILES * 4 {
        report.profiles.truncate(MAX_PROFILES * 4);
        report
            .skipped
            .push("profile list far over the import cap; excess profiles not examined".to_string());
    }
    for mut p in report.profiles {
        if kept.len() >= MAX_PROFILES {
            report.skipped.push(format!(
                "profile limit reached ({MAX_PROFILES}); remaining profiles not imported"
            ));
            break;
        }
        p.name = p.name.trim().to_string();
        p.command.retain(|t| !t.trim().is_empty());
        if let Some(cwd) = &p.cwd {
            if cwd.trim().is_empty() {
                p.cwd = None;
            }
        }
        let has_control = p
            .name
            .chars()
            .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
            || p.command.iter().any(|t| {
                t.chars()
                    .any(|c| c.is_control() || crate::proof3::is_spoof_format(c))
            })
            || p.cwd.as_deref().is_some_and(|c| {
                c.chars()
                    .any(|ch| ch.is_control() || crate::proof3::is_spoof_format(ch))
            });
        let over_cap = p.name.chars().count() > MAX_NAME_CHARS
            || p.command.len() > MAX_COMMAND_TOKENS
            || p.command.iter().any(|t| t.len() > MAX_FIELD_BYTES)
            || p.cwd.as_deref().is_some_and(|c| c.len() > MAX_FIELD_BYTES);
        if p.name.is_empty() || p.command.is_empty() || has_control || over_cap {
            report.skipped.push(format!(
                "{}: invalid profile (empty name/command, control characters, or over size caps)",
                // The skipped note is printed to a terminal;
                // never echo the hostile name verbatim.
                if p.name.is_empty() {
                    "(unnamed)".to_string()
                } else {
                    p.name
                        .chars()
                        .filter(|c| !c.is_control() && !crate::proof3::is_spoof_format(*c))
                        .collect()
                }
            ));
            continue;
        }
        if seen.iter().any(|n| n.eq_ignore_ascii_case(&p.name)) {
            let base = p.name.clone();
            let mut n = 2;
            while seen
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&format!("{base} ({n})")))
            {
                n += 1;
            }
            p.name = format!("{base} ({n})");
            report
                .skipped
                .push(format!("{base}: duplicate name renamed to {}", p.name));
        }
        seen.push(p.name.clone());
        kept.push(p);
    }
    report.profiles = kept;
    report
}

/// Merge reports from several files, re-validating so duplicate
/// names across files are renamed, and keeping the first
/// declared default profile.
pub fn merge_reports(reports: Vec<ImportReport>) -> ImportReport {
    let mut merged = ImportReport::default();
    for r in reports {
        merged.profiles.extend(r.profiles);
        merged.skipped.extend(r.skipped);
        if merged.default_profile.is_none() {
            merged.default_profile = r.default_profile;
        }
    }
    validate_report(merged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_expand() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoLogo"#),
            vec![r"C:\Program Files\PowerShell\7\pwsh.exe", "-NoLogo"]
        );
        assert_eq!(split_command_line("bash -l"), vec!["bash", "-l"]);
        assert_eq!(
            expand_env(r"%USERPROFILE%\dev $HOME/x ${HOME}/y $NOPE", |n| match n {
                "USERPROFILE" => Some(r"C:\Users\r".into()),
                "HOME" => Some("/home/r".into()),
                _ => None,
            }),
            r"C:\Users\r\dev /home/r/x /home/r/y $NOPE"
        );
    }

    #[test]
    fn hostile_input_is_bounded() {
        // Deep nesting refuses instead of overflowing the stack.
        let deep = "[".repeat(100_000);
        assert!(import_windows_terminal(&deep).profiles.is_empty());
        // Oversized input refuses in import_any.
        let huge = "x".repeat(MAX_IMPORT_BYTES + 1);
        let report = import_any("kitty.conf", &huge);
        assert!(report.profiles.is_empty());
        assert!(report.skipped[0].contains("larger"), "{:?}", report.skipped);
        // Profile/field caps in validate_report.
        let many = ImportReport {
            profiles: (0..MAX_PROFILES + 10)
                .map(|i| ImportedProfile {
                    name: format!("p{i}"),
                    command: vec!["bash".into()],
                    cwd: None,
                    source: "test",
                })
                .collect(),
            skipped: Vec::new(),
            default_profile: None,
        };
        let report = validate_report(many);
        assert_eq!(report.profiles.len(), MAX_PROFILES);
        let over = ImportReport {
            profiles: vec![
                ImportedProfile {
                    name: "x".repeat(MAX_NAME_CHARS + 1),
                    command: vec!["bash".into()],
                    cwd: None,
                    source: "test",
                },
                ImportedProfile {
                    name: "ok".into(),
                    command: vec!["bash".into(); MAX_COMMAND_TOKENS + 1],
                    cwd: None,
                    source: "test",
                },
            ],
            skipped: Vec::new(),
            default_profile: None,
        };
        assert!(validate_report(over).profiles.is_empty());
    }

    #[test]
    fn windows_terminal_jsonc() {
        let settings = r#"{
            // user settings
            "defaultProfile": "{guid-pwsh}",
            "profiles": {
                "defaults": { "startingDirectory": "%USERPROFILE%" },
                "list": [
                    { "name": "PowerShell", "guid": "{guid-pwsh}",
                      "commandline": "pwsh.exe -NoLogo", },
                    { "name": "Command Prompt", "guid": "{guid-cmd}",
                      "commandline": "%SystemRoot%\\System32\\cmd.exe",
                      "startingDirectory": "C:\\dev" },
                    { "name": "Ubuntu", "source": "Windows.Terminal.Wsl" },
                    { "name": "Hidden", "commandline": "x.exe", "hidden": true },
                ]
            }
        }"#;
        let report = import_windows_terminal(settings);
        assert_eq!(report.profiles.len(), 2);
        assert_eq!(report.default_profile.as_deref(), Some("PowerShell"));
        assert_eq!(report.profiles[0].command, vec!["pwsh.exe", "-NoLogo"]);
        assert_eq!(report.profiles[0].cwd.as_deref(), Some("%USERPROFILE%"));
        assert_eq!(
            report.profiles[1].command[0],
            r"%SystemRoot%\System32\cmd.exe"
        );
        assert_eq!(report.profiles[1].cwd.as_deref(), Some(r"C:\dev"));
        assert_eq!(report.skipped.len(), 2);
        assert!(import_windows_terminal("not json").profiles.is_empty());
    }

    #[test]
    fn alacritty_and_kitty() {
        let report = import_alacritty(
            "working_directory = \"/home/roshan/dev\"\n\n[shell]\nprogram = \"pwsh\"\nargs = [\"-NoLogo\", \"-Command\", \"echo hi\"]\n",
        );
        assert_eq!(report.profiles.len(), 1);
        assert_eq!(
            report.profiles[0].command,
            vec!["pwsh", "-NoLogo", "-Command", "echo hi"]
        );
        assert_eq!(report.profiles[0].cwd.as_deref(), Some("/home/roshan/dev"));

        let inline = import_alacritty("shell = { program = \"bash\", args = [\"-l\"] }\n");
        assert_eq!(inline.profiles[0].command, vec!["bash", "-l"]);

        let none = import_alacritty("[window]\nopacity = 0.9\n");
        assert!(none.profiles.is_empty());
        assert_eq!(none.skipped.len(), 1);

        let kitty = import_kitty("# comment\nfont_size 12\nshell /bin/zsh -l\n");
        assert_eq!(kitty.profiles[0].command, vec!["/bin/zsh", "-l"]);
        assert!(import_kitty("shell .\n").profiles.is_empty());
    }
    #[test]
    fn vscode_profiles_and_detection() {
        let settings = r#"{
            // VS Code
            "terminal.integrated.defaultProfile.linux": "zsh",
            "terminal.integrated.profiles.linux": {
                "zsh": { "path": "/bin/zsh", "args": ["-l"], "cwd": "/home/r" },
                "fallback": { "path": ["/opt/fish", "/bin/fish"] },
                "PowerShell": { "source": "PowerShell" },
                "gone": null,
            },
            "terminal.integrated.profiles.windows": {
                "Git Bash": { "path": "C:\\Program Files\\Git\\bin\\bash.exe" }
            }
        }"#;
        let report = import_any("settings.json", settings);
        assert_eq!(report.default_profile.as_deref(), Some("zsh"));
        assert_eq!(report.profiles.len(), 3);
        // windows entries are read first, then linux, then osx
        assert_eq!(report.profiles[0].name, "Git Bash");
        assert_eq!(report.profiles[1].command, vec!["/bin/zsh", "-l"]);
        assert_eq!(report.profiles[1].cwd.as_deref(), Some("/home/r"));
        assert_eq!(report.profiles[2].command, vec!["/opt/fish"]);
        assert!(report.skipped.iter().any(|s| s.contains("source-only")));
        assert!(report.skipped.iter().any(|s| s.contains("disabled")));
        assert_eq!(detect_format("x.toml", ""), Some(ProfileFormat::Alacritty));
        assert_eq!(detect_format("kitty.conf", ""), Some(ProfileFormat::Kitty));
        assert_eq!(detect_format("notes.txt", "hello"), None);
        let unknown = import_any("notes.txt", "hello");
        assert!(unknown.profiles.is_empty());
        assert!(unknown.skipped[0].contains("unrecognised"));
    }

    #[test]
    fn validation_dedupes_and_rejects_control_chars() {
        let report = merge_reports(vec![
            import_kitty("shell /bin/bash\n"),
            import_alacritty(
                "[terminal.shell]\nprogram = \"pwsh\" # comment\nargs = [\n  \"-NoLogo\",\n]\n",
            ),
            ImportReport {
                profiles: vec![
                    ImportedProfile {
                        name: "kitty shell".into(),
                        command: vec!["/bin/zsh".into()],
                        cwd: Some("  ".into()),
                        source: "kitty",
                    },
                    ImportedProfile {
                        name: "bad".into(),
                        command: vec!["evil\u{0}cmd".into()],
                        cwd: None,
                        source: "kitty",
                    },
                ],
                skipped: vec![],
                default_profile: None,
            },
        ]);
        let names: Vec<&str> = report.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["kitty shell", "Alacritty shell", "kitty shell (2)"]
        );
        assert_eq!(report.profiles[1].command, vec!["pwsh", "-NoLogo"]);
        assert_eq!(report.profiles[2].cwd, None);
        assert!(report.skipped.iter().any(|s| s.contains("renamed")));
        assert!(report.skipped.iter().any(|s| s.contains("invalid profile")));
    }

    #[test]
    fn wt_defaults_commandline_and_single_quotes() {
        let settings = r#"{
            "defaultProfile": "{ABC}",
            "profiles": {
                "defaults": { "commandline": "pwsh.exe -NoLogo" },
                "list": [
                    { "name": "Inherited", "guid": "{abc}" },
                    { "name": "Inherited", "commandline": "cmd.exe" }
                ]
            }
        }"#;
        let report = import_windows_terminal(settings);
        assert_eq!(report.profiles[0].command, vec!["pwsh.exe", "-NoLogo"]);
        assert_eq!(report.default_profile.as_deref(), Some("Inherited"));
        assert_eq!(report.profiles[1].name, "Inherited (2)");
        assert_eq!(
            split_command_line("bash -c 'echo hi there'"),
            vec!["bash", "-c", "echo hi there"]
        );
        let kitty = import_kitty("include other.conf\nshell /bin/zsh\n");
        assert!(kitty.skipped.iter().any(|s| s.contains("not followed")));
    }
}
