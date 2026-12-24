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
    // Bounded examined input (proof16 supplement): a
    // flood of control chars was fully scanned and the
    // visible tail still echoed.
    text.chars()
        .take(4096)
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
/// Most keys in one JSON object. Duplicate-key refusal
/// with a hash set is linear, but an object past this is
/// not a settings object this importer may half-read
/// (proof 16; the old linear duplicate check was
/// quadratic in keys per object).
pub const MAX_JSON_KEYS_PER_OBJECT: usize = 8192;
/// Most JSON values in one document: a 4 MiB file of
/// minimal values otherwise builds ~10^6 nodes (and
/// per-entry skipped notes) before the profile cap.
pub const MAX_JSON_NODES: usize = 262_144;

#[derive(Clone, PartialEq, Eq)]
pub struct ImportedProfile {
    pub name: String,
    /// Program + arguments (command line already split).
    pub command: Vec<String>,
    pub cwd: Option<String>,
    /// Which file format it came from ("windows-terminal", …).
    pub source: &'static str,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub profiles: Vec<ImportedProfile>,
    /// Entries seen but not importable, with the reason.
    pub skipped: Vec<String>,
    /// Name of the source's default profile, when declared.
    pub default_profile: Option<String>,
}

/// Debug carries counts/presence only: argv is
/// secret-bearing (`bash -c "export K=…"`) and cwd/skipped
/// notes carry paths and hostile names (proof16 supp.).
impl std::fmt::Debug for ImportedProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedProfile")
            .field("source", &self.source)
            .field("command_tokens", &self.command.len())
            .field("cwd", &self.cwd.is_some())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ImportReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportReport")
            .field("profiles", &self.profiles.len())
            .field("skipped", &self.skipped.len())
            .field("default_profile", &self.default_profile.is_some())
            .finish_non_exhaustive()
    }
}

/// Split a command line the way Windows does (double quotes group,
/// backslash escapes a quote) — also a reasonable approximation
/// for POSIX shell strings without expansions. No variable or
/// glob expansion is performed (documented; `%USERPROFILE%` in a
/// starting directory is expanded by [`expand_env`]).
///
/// Fail-closed (proof 16): an unterminated quote, more than
/// [`MAX_COMMAND_TOKENS`] tokens, or a token past
/// [`MAX_FIELD_BYTES`] yields no tokens at all — the caps
/// `validate_report` enforces, applied during the split
/// instead of after an unbounded allocation, and never a
/// silently-closed quote importing a different command
/// than the one written.
pub fn split_command_line(cmd: &str) -> Vec<String> {
    if cmd.len() > MAX_COMMAND_TOKENS * (MAX_FIELD_BYTES + 1) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut in_single = false;
    let mut chars = cmd.chars().peekable();
    let mut has_token = false;
    while let Some(c) = chars.next() {
        if cur.len() > MAX_FIELD_BYTES {
            return Vec::new();
        }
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
                    if out.len() >= MAX_COMMAND_TOKENS {
                        return Vec::new();
                    }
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
    if in_quotes || in_single || cur.len() > MAX_FIELD_BYTES {
        return Vec::new();
    }
    if has_token {
        if out.len() >= MAX_COMMAND_TOKENS {
            return Vec::new();
        }
        out.push(cur);
    }
    out
}

/// Largest output [`expand_env`] will produce. Expansion
/// is an amplifier (a short template naming a long value
/// many times); past the cap the expansion fails closed
/// (empty) rather than truncating to a plausible-looking
/// path that may name a different directory (proof 16).
pub const MAX_EXPANDED_BYTES: usize = 8192;

/// Expand `%VAR%` (Windows) and `$VAR` / `${VAR}` (POSIX) using
/// `lookup`. Unknown variables are left as-is. Names must
/// match `[A-Za-z_][A-Za-z0-9_]*`; anything else is literal
/// text, never a lookup. Output is capped at
/// [`MAX_EXPANDED_BYTES`]: an expansion that would cross
/// the cap, or a template past the examined-input cap,
/// returns empty instead of a silently truncated result
/// (proof 16). An exact-cap result with nothing left to
/// expand is returned whole.
pub fn expand_env(s: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    fn valid_name(name: &str) -> bool {
        let mut chars = name.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    }
    fn push_capped(out: &mut String, text: &str) -> bool {
        // False when the text does not fit whole: no
        // partial copy is left behind to be mistaken for
        // a complete expansion.
        if text.len() <= MAX_EXPANDED_BYTES.saturating_sub(out.len()) {
            out.push_str(text);
            true
        } else {
            false
        }
    }
    let mut out = String::new();
    let chars: Vec<char> = s.chars().take(MAX_EXPANDED_BYTES * 2 + 1).collect();
    if chars.len() > MAX_EXPANDED_BYTES * 2 {
        // Examined-input cap: the tail was previously
        // dropped silently, even mid-token.
        return String::new();
    }
    let mut i = 0;
    while i < chars.len() {
        if out.len() >= MAX_EXPANDED_BYTES {
            // At the cap with input unprocessed: the full
            // expansion is not the string built so far.
            return String::new();
        }
        match chars[i] {
            '%' => {
                // Name runs to the next '%'; a non-name or a
                // missing closer is literal. The search is
                // bounded by the name cap so a run of '%'
                // cannot rescan quadratically.
                let limit = (i + 1 + 128).min(chars.len());
                let end = chars[i + 1..limit].iter().position(|&c| c == '%');
                let mut expanded = false;
                if let Some(end) = end {
                    let name: String = chars[i + 1..i + 1 + end].iter().collect();
                    if valid_name(&name) {
                        if let Some(v) = lookup(&name) {
                            expanded = true;
                            i += end + 2;
                            if !push_capped(&mut out, &v) {
                                return String::new();
                            }
                        }
                    }
                }
                if !expanded {
                    if !push_capped(&mut out, "%") {
                        return String::new();
                    }
                    i += 1;
                }
            }
            '$' => {
                let (name, next) = if chars.get(i + 1) == Some(&'{') {
                    let limit = (i + 2 + 128).min(chars.len());
                    match chars[i + 2..limit].iter().position(|&c| c == '}') {
                        Some(end) => (
                            chars[i + 2..i + 2 + end].iter().collect::<String>(),
                            i + 2 + end + 1,
                        ),
                        // Unclosed `${`: literal, and no
                        // rescanning for a closer that the
                        // bounded search already ruled out
                        // nearby.
                        None => (String::new(), i + 1),
                    }
                } else {
                    // Same 128-char name cap as %VAR%/${VAR}:
                    // an overlong bare name is literal text,
                    // never a lookup of its truncated prefix.
                    let mut j = i + 1;
                    while j - i - 1 < 128
                        && chars
                            .get(j)
                            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                    {
                        j += 1;
                    }
                    if chars
                        .get(j)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                    {
                        (String::new(), i + 1)
                    } else {
                        (chars[i + 1..j].iter().collect::<String>(), j)
                    }
                };
                if valid_name(&name) {
                    if let Some(v) = lookup(&name) {
                        i = next;
                        if !push_capped(&mut out, &v) {
                            return String::new();
                        }
                        continue;
                    }
                }
                if !push_capped(&mut out, "$") {
                    return String::new();
                }
                i += 1;
            }
            c => {
                let mut buf = [0u8; 4];
                if !push_capped(&mut out, c.encode_utf8(&mut buf)) {
                    return String::new();
                }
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
    nodes: usize,
}

impl JsonParser {
    fn ws(&mut self) {
        // JSON whitespace only: space/tab/CR/LF. Rust's
        // `is_whitespace` also admits NBSP and U+2028/29,
        // which no JSON reader accepts between tokens.
        while self
            .chars
            .get(self.pos)
            .is_some_and(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
        {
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
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return None;
        }
        match self.peek()? {
            '{' => {
                self.pos += 1;
                let mut pairs: Vec<(String, Json)> = Vec::new();
                let mut seen_keys: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                // JSONC trailing comma: one comma after the
                // last pair, never a leading/doubled comma.
                let mut after_comma = false;
                loop {
                    match self.peek()? {
                        '}' => {
                            self.pos += 1;
                            return Some(Json::Obj(pairs));
                        }
                        ',' if !pairs.is_empty() && !after_comma => {
                            self.pos += 1;
                            after_comma = true;
                        }
                        '"' => {
                            let key = self.string()?;
                            // Duplicate keys are refused, not
                            // last-wins: a second
                            // `commandline`/`hidden` must not
                            // replace the value a reviewer read
                            // first (proof round 9). Hash set,
                            // not a linear scan: the scan was
                            // quadratic in keys per object
                            // (proof 16).
                            if pairs.len() >= MAX_JSON_KEYS_PER_OBJECT
                                || !seen_keys.insert(key.clone())
                            {
                                return None;
                            }
                            if self.peek()? != ':' {
                                return None;
                            }
                            self.pos += 1;
                            let val = self.value_at(depth + 1)?;
                            pairs.push((key, val));
                            after_comma = false;
                        }
                        _ => return None,
                    }
                }
            }
            '[' => {
                self.pos += 1;
                let mut items = Vec::new();
                let mut after_comma = false;
                loop {
                    match self.peek()? {
                        ']' => {
                            self.pos += 1;
                            return Some(Json::Arr(items));
                        }
                        ',' if !items.is_empty() && !after_comma => {
                            self.pos += 1;
                            after_comma = true;
                        }
                        _ if items.is_empty() || after_comma => {
                            items.push(self.value_at(depth + 1)?);
                            after_comma = false;
                        }
                        _ => return None,
                    }
                }
            }
            '"' => Some(Json::Str(self.string()?)),
            't' => self.literal("true", Json::Bool(true)),
            'f' => self.literal("false", Json::Bool(false)),
            'n' => self.literal("null", Json::Null),
            '-' | '0'..='9' => self.number(),
            _ => None,
        }
    }
    /// Strict JSON number grammar: `-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?`,
    /// finite. Rust's f64 parser also accepts `+1`, `01`,
    /// `1.`, `.5` and overflow-to-inf `1e999`; none of those
    /// is a number a settings file may carry.
    fn number(&mut self) -> Option<Json> {
        let start = self.pos;
        if self.chars.get(self.pos) == Some(&'-') {
            self.pos += 1;
        }
        match self.chars.get(self.pos) {
            Some('0') => self.pos += 1,
            Some('1'..='9') => {
                while self.chars.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.chars.get(self.pos) == Some(&'.') {
            self.pos += 1;
            if !self.chars.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                return None;
            }
            while self.chars.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.chars.get(self.pos), Some('e' | 'E')) {
            self.pos += 1;
            if matches!(self.chars.get(self.pos), Some('+' | '-')) {
                self.pos += 1;
            }
            if !self.chars.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                return None;
            }
            while self.chars.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        s.parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .map(Json::Num)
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
                // Raw control characters are not JSON string
                // content; they must be escaped.
                c if (c as u32) < 0x20 => return None,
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
                            // Exactly four hex digits:
                            // `from_str_radix` alone also
                            // accepts a leading `+`.
                            let hex: String = self.chars
                                [self.pos..self.pos + 4.min(self.chars.len() - self.pos)]
                                .iter()
                                .collect();
                            if hex.len() != 4 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                                return None;
                            }
                            self.pos += 4;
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
                                if hex2.len() == 4 && hex2.chars().all(|c| c.is_ascii_hexdigit()) {
                                    if let Ok(low) = u32::from_str_radix(&hex2, 16) {
                                        if (0xDC00..0xE000).contains(&low) {
                                            code =
                                                0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                            self.pos += 6;
                                        }
                                    }
                                }
                            }
                            // A lone surrogate is malformed
                            // JSON, not U+FFFD: substituting
                            // it imports a different command
                            // from the one written (proof25;
                            // recording's parser already
                            // refuses lone surrogates).
                            if (0xD800..0xE000).contains(&code) {
                                return None;
                            }
                            out.push(char::from_u32(code)?);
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
        nodes: 0,
    };
    let value = p.value()?;
    // Nothing but whitespace may follow the root value: a
    // second document appended to the first is not a
    // settings file this importer may half-read.
    p.ws();
    (p.pos == p.chars.len()).then_some(value)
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
    // profiles may be an object with list, or (old schema)
    // an array. Iterate by reference, bounded: cloning the
    // whole list and minting a note per entry scaled with
    // a hostile file, not the profile cap.
    let empty: &[Json] = &[];
    // Wrong-typed containers are noted, never a silently
    // empty report (proof 19).
    let list: &[Json] = match profiles {
        Some(p) => {
            if let Some(arr) = p.as_arr() {
                arr
            } else if matches!(p, Json::Obj(_)) {
                match p.get("list") {
                    Some(l) => match l.as_arr() {
                        Some(arr) => arr,
                        None => {
                            report.skipped.push(
                                "profiles.list is not an array; refusing to import".to_string(),
                            );
                            empty
                        }
                    },
                    None => empty,
                }
            } else {
                report
                    .skipped
                    .push("profiles is not an object or array; refusing to import".to_string());
                empty
            }
        }
        None => empty,
    };
    let mut seen_names: Vec<String> = Vec::new();
    let mut notes_truncated = false;
    for entry in list.iter() {
        // The cap applies to kept profiles (proof 19):
        // hidden/invalid entries no longer starve a valid
        // profile past an examined-prefix bound. Notes are
        // bounded during the scan.
        if report.profiles.len() >= MAX_PROFILES {
            report
                .skipped
                .push("profile limit reached; excess profiles not examined".to_string());
            break;
        }
        if report.skipped.len() > 512 {
            report.skipped.truncate(512);
            notes_truncated = true;
        }
        // Non-object entries are not unnamed profiles
        // inheriting the defaults command (proof 19).
        if !matches!(entry, Json::Obj(_)) {
            report
                .skipped
                .push("(unnamed): profile entry is not an object; refusing entry".to_string());
            continue;
        }
        // Present-but-wrong-type fields refuse the entry:
        // `"hidden": "true"` imported a hidden profile and
        // `"commandline": 42` inherited a default command
        // the entry never declared (proof16 supplement).
        let wrong_type = ["name", "commandline", "startingDirectory", "guid"]
            .iter()
            .any(|k| entry.get(k).is_some_and(|v| v.as_str().is_none()))
            || entry.get("hidden").is_some_and(|v| v.as_bool().is_none());
        let name = entry
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("(unnamed)")
            .to_string();
        if wrong_type {
            report.skipped.push(format!(
                "{}: field has the wrong type; refusing entry",
                note_safe(&name)
            ));
            continue;
        }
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
        // Duplicate names disambiguated here, where GUID
        // identity is known: validate_report alone cannot
        // tell which duplicate a default meant and drops
        // ambiguous defaults (proof16 supplement).
        let mut final_name = name.trim().to_string();
        if seen_names
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&final_name))
        {
            let mut n = 2usize;
            loop {
                let candidate = format!("{} ({n})", final_name);
                if !seen_names
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(&candidate))
                {
                    final_name = candidate;
                    break;
                }
                n += 1;
            }
            report.skipped.push(format!(
                "{}: duplicate profile name; renamed to {}",
                note_safe(&name),
                note_safe(&final_name)
            ));
        }
        seen_names.push(final_name.clone());
        if let (Some(guid), Some(entry_guid)) =
            (&default_guid, entry.get("guid").and_then(|v| v.as_str()))
        {
            if guid.eq_ignore_ascii_case(entry_guid) {
                report.default_profile = Some(final_name.clone());
            }
        }
        report.profiles.push(ImportedProfile {
            name: final_name,
            command,
            cwd,
            source: "windows-terminal",
        });
    }
    if notes_truncated {
        report
            .skipped
            .push("further skipped notes omitted".to_string());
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
    let mut seen_program = false;
    let mut seen_args = false;
    let mut seen_cwd = false;
    let mut duplicate = false;
    let mut invalid = false;
    let mut lines = toml.lines().peekable();
    while let Some(raw) = lines.next() {
        // Join a multi-line array value (`args = [` ... `]`).
        let mut owned;
        let mut line = raw.trim();
        // A comment mentioning an array does not start a
        // multi-line join eating the next section (proof 19).
        if !line.starts_with('#') && line.contains('[') && !line.contains(']') && line.contains('=')
        {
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
        if line.starts_with('[') {
            // Section header, optionally with a trailing
            // comment (proof 19: `[shell] # mine` was not
            // recognised and imported nothing silently).
            if let Some(close) = line.find(']') {
                let rest = line[close + 1..].trim();
                if rest.is_empty() || rest.starts_with('#') {
                    section = line[1..close].trim().to_string();
                    continue;
                }
            }
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        // Duplicate keys are a TOML error, not last-wins: an
        // invalid duplicate must not erase a valid program,
        // nor a valid one launder an invalid first line.
        let slot = match (section.as_str(), key) {
            ("shell", "program") | ("terminal.shell", "program") => Some("program"),
            ("shell", "args") | ("terminal.shell", "args") => Some("args"),
            ("", "shell.program") | ("", "terminal.shell.program") => Some("program"),
            ("", "shell.args") | ("", "terminal.shell.args") => Some("args"),
            ("", "working_directory") | ("general", "working_directory") => Some("cwd"),
            _ => None,
        };
        if let Some(slot) = slot {
            let seen = match slot {
                "program" => &mut seen_program,
                "args" => &mut seen_args,
                _ => &mut seen_cwd,
            };
            if *seen {
                duplicate = true;
                report.skipped.push(format!(
                    "alacritty: duplicate {slot} key; refusing to import"
                ));
                program = None;
                continue;
            }
            *seen = true;
            // Present-but-invalid fields refuse the whole
            // import: dropping args/cwd imported a different
            // command than written (proof16 supplement).
            match slot {
                "program" => {
                    program = toml_string(value);
                    if program.is_none() {
                        invalid = true;
                        report.skipped.push(
                            "alacritty: shell program is not a string; refusing to import"
                                .to_string(),
                        );
                    }
                }
                "args" => match toml_string_array(value) {
                    Some(parsed) => args = parsed,
                    None => {
                        invalid = true;
                        report.skipped.push(
                            "alacritty: shell args is not a string array (malformed); refusing to import"
                                .to_string(),
                        );
                    }
                },
                _ => {
                    cwd = toml_string(value);
                    if cwd.is_none() {
                        invalid = true;
                        report.skipped.push(
                            "alacritty: working_directory is not a string; refusing to import"
                                .to_string(),
                        );
                    }
                }
            }
            continue;
        }
        match (section.as_str(), key) {
            ("", "shell") | ("", "terminal.shell") | ("terminal", "shell") => {
                // Inline table: shell = { program = "pwsh", args = ["-l"] }
                if seen_program || seen_args {
                    duplicate = true;
                    report
                        .skipped
                        .push("alacritty: duplicate shell key; refusing to import".to_string());
                    program = None;
                    continue;
                }
                seen_program = true;
                seen_args = true;
                // Duplicate/malformed inline keys refuse
                // with an honest note instead of reading as
                // absent (proof 19).
                match inline_value(value, "program") {
                    Ok(Some(p)) => {
                        program = toml_string(&p);
                        if program.is_none() {
                            invalid = true;
                            report.skipped.push(
                                "alacritty: shell program is not a string; refusing to import"
                                    .to_string(),
                            );
                        }
                    }
                    Ok(None) => {}
                    Err(kind) => {
                        invalid = true;
                        report.skipped.push(format!(
                            "alacritty: {kind} inline shell key; refusing to import"
                        ));
                    }
                }
                match inline_value(value, "args") {
                    Ok(Some(a)) => match toml_string_array(&a) {
                        Some(parsed) => args = parsed,
                        None => {
                            invalid = true;
                            report.skipped.push(
                                "alacritty: shell args is not a string array (malformed); refusing to import"
                                    .to_string(),
                            );
                        }
                    },
                    Ok(None) => {}
                    Err(kind) => {
                        invalid = true;
                        report.skipped.push(format!(
                            "alacritty: {kind} inline shell key; refusing to import"
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    match program {
        Some(p) if !invalid => {
            let mut command = vec![p];
            command.extend(args);
            report.profiles.push(ImportedProfile {
                name: "Alacritty shell".to_string(),
                command,
                cwd,
                source: "alacritty",
            });
        }
        None if !duplicate && !invalid => report
            .skipped
            .push("alacritty: no [shell] program configured (login shell)".to_string()),
        _ => {}
    }
    validate_report(report)
}

fn toml_string(value: &str) -> Option<String> {
    let v = value.trim();
    let quote = v.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let mut inner = String::new();
    let mut chars = v[1..].char_indices();
    while let Some((at, c)) = chars.next() {
        if quote == '"' && c == '\\' {
            match chars.next()?.1 {
                '"' => inner.push('"'),
                '\\' => inner.push('\\'),
                'n' => inner.push('\n'),
                't' => inner.push('\t'),
                'r' => inner.push('\r'),
                other => {
                    inner.push('\\');
                    inner.push(other);
                }
            }
        } else if c == quote {
            // Only a comment may follow the closing quote.
            // Trailing garbage (`"bash" evil`, `"bash",`) was
            // silently truncated to the first string, so the
            // imported command was not the written one
            // (proof round 9).
            let rest = v[1 + at + c.len_utf8()..].trim();
            if rest.is_empty() || rest.starts_with('#') {
                return Some(inner);
            }
            return None;
        } else if (c as u32) < 0x20 && c != '\t' {
            return None;
        } else {
            inner.push(c);
        }
    }
    None
}

fn toml_string_array(value: &str) -> Option<Vec<String>> {
    let v = value.trim();
    // Find the closing bracket outside strings; only a comment
    // may follow it (`args = ["-l"] # login` used to import
    // with the args silently emptied).
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut close = None;
    for (at, c) in v.char_indices() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if q == '"' && c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                ']' => {
                    close = Some(at);
                    break;
                }
                _ => {}
            },
        }
    }
    let close = close?;
    let tail = v[close + 1..].trim();
    if !tail.is_empty() && !tail.starts_with('#') {
        return None;
    }
    let inner = v.strip_prefix('[').map(|s| &s[..close - 1])?;
    // Split on commas outside quotes (args rarely contain commas).
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in inner.chars() {
        match c {
            '"' | '\'' if !escaped && quote.is_none_or(|q| q == c) => {
                quote = if quote.is_some() { None } else { Some(c) };
                cur.push(c);
            }
            '\\' if quote == Some('"') => {
                escaped = !escaped;
                cur.push(c);
            }
            ',' if quote.is_none() => {
                // An empty slot is malformed TOML, not a
                // hole to skip (proof 19). A trailing comma
                // leaves cur empty after the last element
                // and stays legal.
                if cur.trim().is_empty() {
                    return None;
                }
                out.push(toml_string(&cur)?);
                cur.clear();
            }
            c => {
                escaped = false;
                cur.push(c);
            }
        }
    }
    if !cur.trim().is_empty() {
        out.push(toml_string(&cur)?);
    }
    Some(out)
}

/// Value of `key` in an inline table `{ k = v, … }`, matched
/// by whole key at entry boundaries. The previous substring
/// search matched `xprogram =` and a `program =` spelled
/// inside a string value, importing a command the table did
/// not declare (proof round 9). Duplicate keys refuse.
fn inline_value(table: &str, key: &str) -> Result<Option<String>, &'static str> {
    let inner = table
        .trim()
        .strip_prefix('{')
        .and_then(|t| t.strip_suffix('}'))
        .ok_or("malformed")?;
    // Split entries on top-level commas (outside strings and
    // nested arrays/tables).
    let mut entries: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in inner.chars() {
        match quote {
            Some(q) => {
                cur.push(c);
                if escaped {
                    escaped = false;
                } else if q == '"' && c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    cur.push(c);
                }
                '[' | '{' => {
                    depth += 1;
                    cur.push(c);
                }
                ']' | '}' => {
                    depth -= 1;
                    cur.push(c);
                }
                ',' if depth == 0 => {
                    entries.push(std::mem::take(&mut cur));
                }
                c => cur.push(c),
            },
        }
    }
    if quote.is_some() || depth != 0 {
        return Err("malformed");
    }
    entries.push(cur);
    let mut found: Option<String> = None;
    for entry in entries {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (raw_key, value) = entry.split_once('=').ok_or("malformed")?;
        // Bare or quoted key, exactly this key.
        let raw_key = raw_key.trim();
        let entry_key = raw_key
            .strip_prefix('"')
            .and_then(|k| k.strip_suffix('"'))
            .or_else(|| {
                raw_key
                    .strip_prefix('\'')
                    .and_then(|k| k.strip_suffix('\''))
            })
            .unwrap_or(raw_key);
        if entry_key != key {
            continue;
        }
        if found.is_some() {
            return Err("duplicate");
        }
        found = Some(value.trim().to_string());
    }
    Ok(found)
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
    let mut seen_shell = false;
    let mut duplicate_shell = false;
    let mut include_notes = 0usize;
    let mut env_notes = 0usize;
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
            // Duplicate `shell` is refused, not silent
            // last-wins (the JSON/TOML rule, proof 16): a
            // second line a reviewer did not read must not
            // replace the first.
            if seen_shell {
                if !duplicate_shell {
                    report
                        .skipped
                        .push("kitty: duplicate shell key; refusing to import".to_string());
                }
                duplicate_shell = true;
                shell = None;
            } else {
                seen_shell = true;
                shell = Some(value.trim().to_string());
            }
        } else if key == "env" {
            // Reported as skipped detail, bounded like
            // include notes; the value (possibly a secret)
            // is never echoed (proof16 supplement).
            env_notes += 1;
            if env_notes <= 32 {
                report
                    .skipped
                    .push("kitty: env line not imported".to_string());
            } else if env_notes == 33 {
                report
                    .skipped
                    .push("kitty: further env lines omitted".to_string());
            }
        } else if key == "include" {
            // Bound notes during the scan, not after a
            // hostile file minted one per line (proof 16).
            include_notes += 1;
            if include_notes <= 32 {
                report.skipped.push(format!(
                    "kitty: include {} not followed",
                    note_safe(value.trim())
                ));
            } else if include_notes == 33 {
                report
                    .skipped
                    .push("kitty: further include lines omitted".to_string());
            }
        }
    }
    match shell {
        _ if duplicate_shell => {}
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
            // Present-but-wrong-type cwd/path refuse the
            // entry instead of silently dropping the field
            // or skipping a non-string candidate (proof16
            // supplement).
            if entry.get("cwd").is_some_and(|v| v.as_str().is_none()) {
                report.skipped.push(format!(
                    "{}: cwd is not a string; refusing entry",
                    note_safe(name)
                ));
                continue;
            }
            let path = match entry.get("path") {
                Some(Json::Str(p)) => Some(p.clone()),
                // First *usable* candidate: an empty first entry
                // must not block a later real path. A
                // non-string candidate is a malformed entry,
                // not a candidate to skip.
                Some(Json::Arr(candidates)) if candidates.iter().all(|c| c.as_str().is_some()) => {
                    candidates.iter().find_map(|c| {
                        c.as_str()
                            .filter(|s| !s.trim().is_empty())
                            .map(|s| s.to_string())
                    })
                }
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
            match entry.get("args") {
                None => {}
                Some(Json::Arr(args)) => {
                    // A non-string arg means the written command
                    // is not the imported one: refuse, don't drop.
                    if args.iter().any(|a| a.as_str().is_none()) {
                        report.skipped.push(format!(
                            "{}: args contains a non-string entry",
                            note_safe(name)
                        ));
                        continue;
                    }
                    command.extend(args.iter().filter_map(|a| a.as_str().map(str::to_string)));
                }
                Some(_) => {
                    report
                        .skipped
                        .push(format!("{}: args is not an array", note_safe(name)));
                    continue;
                }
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
    // Content past the import cap is not scanned for keys;
    // the path hint alone decides (proof16 supplement).
    let content = if content.len() > MAX_IMPORT_BYTES {
        ""
    } else {
        content
    };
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
    // Incoming skipped notes are untrusted too (a forged
    // report, or a file with thousands of entries): they are
    // printed to a terminal, so sanitise and cap each, and
    // bound the list itself (proof round 9).
    const MAX_SKIPPED_NOTES: usize = 256;
    let skipped_over = report.skipped.len() > MAX_SKIPPED_NOTES;
    report.skipped.truncate(MAX_SKIPPED_NOTES);
    for note in &mut report.skipped {
        *note = note_safe(note);
    }
    if skipped_over {
        if let Some(last) = report.skipped.last_mut() {
            *last = "further skipped notes omitted".to_string();
        }
    }
    let mut seen: Vec<String> = Vec::new();
    let mut kept = Vec::new();
    let mut kept_original_names: Vec<String> = Vec::new();
    // Examine every profile until the kept cap fills
    // (proof 20): truncating the examined prefix starved
    // valid profiles behind invalid ones. Per-entry work
    // is bounded by the caps below, and skipped notes are
    // capped as they are generated, so a forged report
    // with a million invalid profiles produces neither a
    // million notes nor unbounded per-entry scans.
    let mut suppressed_notes = 0usize;
    for mut p in report.profiles {
        if kept.len() >= MAX_PROFILES {
            if report.skipped.len() < MAX_SKIPPED_NOTES {
                report.skipped.push(format!(
                    "profile limit reached ({MAX_PROFILES}); remaining profiles not imported"
                ));
            }
            break;
        }
        if p.name.len() <= MAX_FIELD_BYTES {
            let trimmed = p.name.trim();
            if trimmed.len() != p.name.len() {
                p.name = trimmed.to_string();
            }
        }
        // Empty/whitespace arguments are meaningful argv
        // (`bash -c ""`); dropping them rewrites the
        // command. Only an empty program token refuses
        // (checked below, proof16 supplement).
        if let Some(cwd) = &p.cwd {
            if cwd.trim().is_empty() {
                p.cwd = None;
            }
        }
        // Caps before content scans: a forged mega-field
        // was fully walked for controls before its length
        // was checked (proof16 supplement).
        let over_cap = p.name.len() > MAX_FIELD_BYTES
            || p.name.chars().take(MAX_NAME_CHARS + 1).count() > MAX_NAME_CHARS
            || p.command.len() > MAX_COMMAND_TOKENS
            || p.command.iter().any(|t| t.len() > MAX_FIELD_BYTES)
            || p.cwd.as_deref().is_some_and(|c| c.len() > MAX_FIELD_BYTES);
        let has_control = !over_cap
            && (p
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
                }));
        if p.name.is_empty()
            || p.command.first().is_none_or(|t| t.trim().is_empty())
            || has_control
            || over_cap
        {
            if report.skipped.len() >= MAX_SKIPPED_NOTES {
                suppressed_notes += 1;
                continue;
            }
            report.skipped.push(format!(
                "{}: invalid profile (empty name/command, control characters, or over size caps)",
                // The skipped note is printed to a terminal;
                // never echo the hostile name verbatim.
                if p.name.is_empty() {
                    "(unnamed)".to_string()
                } else {
                    note_safe(&p.name)
                }
            ));
            continue;
        }
        let base_name = p.name.clone();
        if seen.iter().any(|n| n.eq_ignore_ascii_case(&p.name)) {
            let base = p.name.clone();
            let mut n = 2;
            // The renamed name must stay within the cap
            // this same function enforces (proof15): a
            // 128-char duplicate previously renamed to
            // 132 chars, which re-import would reject.
            // Truncate the base to fit the suffix.
            let renamed = loop {
                let suffix = format!(" ({n})");
                let keep = MAX_NAME_CHARS.saturating_sub(suffix.chars().count());
                let candidate: String = base.chars().take(keep).collect::<String>() + &suffix;
                if !seen.iter().any(|s| s.eq_ignore_ascii_case(&candidate)) {
                    break candidate;
                }
                n += 1;
            };
            p.name = renamed;
            if report.skipped.len() < MAX_SKIPPED_NOTES {
                report
                    .skipped
                    .push(format!("{base}: duplicate name renamed to {}", p.name));
            } else {
                suppressed_notes += 1;
            }
        }
        // Source provenance is validated (proof 20): the pub
        // field was trusted verbatim, escape text and all.
        if !matches!(
            p.source,
            "windows-terminal" | "vscode" | "alacritty" | "kitty"
        ) {
            p.source = "unknown";
        }
        seen.push(p.name.clone());
        kept_original_names.push(base_name);
        kept.push(p);
    }
    report.profiles = kept;
    if suppressed_notes > 0 {
        if let Some(last) = report.skipped.last_mut() {
            *last = "further skipped notes omitted".to_string();
        }
    }
    // Notes generated above are bounded the same way.
    if report.skipped.len() > MAX_SKIPPED_NOTES {
        report.skipped.truncate(MAX_SKIPPED_NOTES);
        if let Some(last) = report.skipped.last_mut() {
            *last = "further skipped notes omitted".to_string();
        }
    }
    // `default_profile` is echoed and acted on as a kept
    // profile's name; a declared default that names no kept
    // profile (or carries escapes) is not a default this
    // report may claim (proof round 9).
    report.default_profile = report.default_profile.and_then(|d| {
        let d = d.trim().to_string();
        // A default naming a duplicated original name is
        // ambiguous: renaming makes the name point at the
        // first profile whichever one the source meant.
        // Fail closed (proof16 supplement).
        if kept_original_names
            .iter()
            .filter(|n| n.eq_ignore_ascii_case(&d))
            .count()
            > 1
        {
            return None;
        }
        // Duplicate renaming is case-insensitive, so the
        // default match is too, canonicalised to the kept
        // profile's spelling instead of silently dropped
        // (proof 16).
        report
            .profiles
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(&d))
            .map(|p| p.name.clone())
    });
    report
}

/// Merge reports from several files, re-validating so duplicate
/// names across files are renamed, and keeping the first
/// declared default profile.
pub fn merge_reports(reports: Vec<ImportReport>) -> ImportReport {
    let mut merged = ImportReport::default();
    let report_count = reports.len();
    for (index, r) in reports.into_iter().enumerate() {
        // Validate each report before applying merge caps
        // (proof 19): filling the examined room with
        // invalid profiles starved valid ones behind them,
        // and a default naming a dropped profile blocked
        // the next report's surviving default. Caps now
        // apply to kept profiles.
        let r = validate_report(r);
        let room = MAX_PROFILES.saturating_sub(merged.profiles.len());
        // proof21: reserve one skipped-note slot per later
        // report, so an early report's note flood cannot
        // silently starve later reports' notes (validate
        // saw exactly 256 and added no omission marker).
        let reserve = report_count - index - 1;
        let note_room = |merged: &ImportReport| {
            256usize
                .saturating_sub(merged.skipped.len())
                .saturating_sub(reserve)
        };
        if r.profiles.len() > room && note_room(&merged) > 0 {
            merged
                .skipped
                .push("profile limit reached; excess merged profiles not imported".to_string());
        }
        let kept_names: Vec<String> = r
            .profiles
            .iter()
            .take(room)
            .map(|p| p.name.to_lowercase())
            .collect();
        merged.profiles.extend(r.profiles.into_iter().take(room));
        let room = note_room(&merged);
        let dropped_notes = r.skipped.len() > room;
        merged.skipped.extend(r.skipped.into_iter().take(room));
        if dropped_notes
            && merged.skipped.len() < 256
            && !merged
                .skipped
                .iter()
                .any(|s| s == "further skipped notes omitted")
        {
            // Only when a slot is actually free (the reserve
            // for later reports is not ours to spend); the
            // final validate adds its own marker past 256.
            if merged.skipped.len() + reserve < 256 {
                merged
                    .skipped
                    .push("further skipped notes omitted".to_string());
            }
        }
        // proof21: a default naming a profile dropped by the
        // merge cap must not block a later surviving default.
        if merged.default_profile.is_none() {
            if let Some(default) = r.default_profile {
                let in_kept = kept_names.contains(&default.to_lowercase())
                    || merged
                        .profiles
                        .iter()
                        .any(|p| p.name.eq_ignore_ascii_case(&default));
                if in_kept {
                    merged.default_profile = Some(default);
                }
            }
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
