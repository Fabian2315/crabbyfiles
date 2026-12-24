//! Board persistence as JSON, with a small hand-written
//! serializer and a strict recursive-descent parser (no serde:
//! zero new dependencies, per the suite dependency policy).
//!
//! Format (v1):
//! ```json
//! {
//!   "format": "crabby-widgets-board",
//!   "version": 1,
//!   "next_id": 9,
//!   "widgets": [
//!     {"id": 1, "kind": "clock", "size": "large",
//!      "config": {"title": "", "hour12": true,
//!                 "show_seconds": true, "location": "",
//!                 "units_celsius": true, "note": "",
//!                 "todos": [{"text": "Ship it", "done": false}]}}
//!   ]
//! }
//! ```
//! Unknown fields are ignored (forward compatibility), missing
//! config fields default, but structural problems — wrong
//! format tag, unknown kind/size, duplicate ids, trailing
//! garbage — are hard errors: a corrupt store must never
//! silently become a different board. Saves are atomic
//! (unique temp file in the same directory, fsync, rename,
//! directory fsync on Unix) and private (0600 file, 0700 for
//! a directory we create). Loads are size-capped and refuse
//! symlinks/non-regular files. A corrupt store is quarantined
//! aside by [`load_board_or_recover`] — never overwritten in
//! place — and the board restarts from the starter layout
//! with the recovery named in the status line.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::model::{
    Board, TodoItem, WidgetConfig, WidgetInstance, WidgetKind, WidgetSize, MAX_WIDGETS,
    MAX_WIDGET_ID,
};

pub const FORMAT_TAG: &str = "crabby-widgets-board";
pub const FORMAT_VERSION: u64 = 1;
/// A board file is at most 24 widgets of capped config text;
/// anything near this size is not a board. Refuse to read it
/// into memory rather than trusting the file.
pub const MAX_STORE_BYTES: u64 = 1_048_576;

/// Where the board lives when no `--store` is given, so the
/// shell desktop, the launcher and a bare `crabby-widgets`
/// all open the same board: `$XDG_CONFIG_HOME/crabby/` or
/// `~/.config/crabby/` on Linux, `~/Library/Application
/// Support/Crabby/` on macOS, `%APPDATA%\Crabby\` on
/// Windows. `None` when no home/config base is known (the
/// board then stays session-only and says so).
pub fn default_store_path() -> Option<PathBuf> {
    default_store_path_from(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::var_os("APPDATA").map(PathBuf::from),
        std::env::consts::OS,
    )
}

/// Pure core of [`default_store_path`] (testable without
/// touching the process environment). Empty bases are ignored;
/// relative XDG/APPDATA bases are ignored too (freedesktop
/// says a relative XDG_CONFIG_HOME is invalid).
pub fn default_store_path_from(
    xdg_config_home: Option<PathBuf>,
    home: Option<PathBuf>,
    appdata: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    // Absolute-ness is judged for the target OS, not the
    // host running the test (a Windows APPDATA path is not
    // absolute by Unix rules and vice versa).
    let usable = |p: &PathBuf| {
        let text = p.to_string_lossy();
        // Hostile env base (proof176): control/format payload,
        // dot segments, doubled separators and root-only bases
        // are not a config home to create directories under.
        if text.is_empty()
            || text.chars().any(|c| {
                c.is_control()
                    || (c as u32 & 0xffff) >= 0xfffe
                    || matches!(c, '\u{00ad}' | '\u{061c}' | '\u{180b}'..='\u{180f}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{ffa0}')
            })
        {
            return false;
        }
        let trimmed = text
            .strip_suffix('/')
            .or_else(|| text.strip_suffix('\\'))
            .unwrap_or(&text);
        if os == "windows" {
            if trimmed.starts_with("\\\\?\\") || trimmed.starts_with("\\\\.\\") {
                return false; // device namespace, not a profile dir
            }
            let b = trimmed.as_bytes();
            let drive = b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/');
            let unc = trimmed.starts_with("\\\\");
            if !drive && !unc {
                return false;
            }
            let parts: Vec<&str> = trimmed
                .split(['/', '\\'])
                .filter(|part| !part.is_empty())
                .collect();
            // Drive root alone (C:\\) or UNC server without a
            // share names no profile directory.
            parts.len() >= 2
                && !parts.iter().any(|part| matches!(*part, "." | ".."))
                && !trimmed.contains("//")
                && !trimmed[2..].contains("\\\\")
        } else {
            trimmed.starts_with('/')
                && trimmed.len() > 1
                && !trimmed.contains("//")
                && !trimmed.split('/').any(|part| matches!(part, "." | ".."))
        }
    };
    let dir = match os {
        "windows" => appdata.filter(|p| usable(p))?.join("Crabby"),
        "macos" => home
            .filter(|p| usable(p))?
            .join("Library/Application Support/Crabby"),
        _ => match xdg_config_home.filter(|p| usable(p)) {
            Some(x) => x.join("crabby"),
            None => home.filter(|p| usable(p))?.join(".config/crabby"),
        },
    };
    Some(dir.join("widgets-board.json"))
}

// ---------- serializer ----------

fn escape_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn serialize_board(board: &Board) -> String {
    // Canonicalise forged boards (proof24): the serializer
    // must never emit a store its own loader rejects or
    // silently changes. First id wins, out-of-range ids and
    // over-cap widgets drop, configs sanitise, next_id is
    // brought back into range ahead of every live id.
    let mut seen: Vec<u64> = Vec::new();
    let mut widgets: Vec<WidgetInstance> = Vec::new();
    for w in &board.widgets {
        if widgets.len() >= MAX_WIDGETS || w.id == 0 || w.id > MAX_WIDGET_ID || seen.contains(&w.id)
        {
            continue;
        }
        seen.push(w.id);
        let mut w = w.clone();
        w.config = w.config.sanitised_for_kind(w.kind);
        widgets.push(w);
    }
    let max_id = widgets.iter().map(|w| w.id).max().unwrap_or(0);
    let next_id = if board.next_id > max_id && board.next_id <= MAX_WIDGET_ID + 1 {
        board.next_id
    } else {
        max_id + 1
    };
    let board = &Board { widgets, next_id };
    let mut out = String::new();
    out.push_str("{\n  \"format\": ");
    escape_json_string(FORMAT_TAG, &mut out);
    out.push_str(&format!(
        ",\n  \"version\": {FORMAT_VERSION},\n  \"next_id\": {},\n  \"widgets\": [",
        board.next_id
    ));
    for (i, w) in board.widgets.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!("\n    {{\"id\": {}, \"kind\": ", w.id));
        escape_json_string(w.kind.id(), &mut out);
        out.push_str(", \"size\": ");
        escape_json_string(w.size.id(), &mut out);
        out.push_str(", \"config\": {\"title\": ");
        escape_json_string(&w.config.title, &mut out);
        out.push_str(&format!(
            ", \"hour12\": {}, \"show_seconds\": {}, \"location\": ",
            w.config.hour12, w.config.show_seconds
        ));
        escape_json_string(&w.config.location, &mut out);
        out.push_str(&format!(
            ", \"units_celsius\": {}, \"note\": ",
            w.config.units_celsius
        ));
        escape_json_string(&w.config.note, &mut out);
        out.push_str(", \"todos\": [");
        for (j, t) in w.config.todos.iter().enumerate() {
            if j > 0 {
                out.push_str(", ");
            }
            out.push_str("{\"text\": ");
            escape_json_string(&t.text, &mut out);
            out.push_str(&format!(", \"done\": {}}}", t.done));
        }
        out.push_str("]}}");
    }
    if !board.widgets.is_empty() {
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    out
}

// ---------- parser ----------

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    /// Integer-spelled numbers only (`1`, not `1.0`/`1e0`):
    /// version/id fields must not accept float spellings
    /// other JSON readers type differently (proof12).
    Int(i64),
    /// Value plus whether the token was a canonical integer
    /// (no fraction/exponent/-0), as integer fields require.
    Num(f64, bool),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            // Only exactly-representable integers: a hostile
            // 9007199254740993 must not silently round to a
            // different id than the file claims.
            Json::Int(n) if *n >= 0 && *n as u64 <= crate::model::MAX_WIDGET_ID + 1 => {
                Some(*n as u64)
            }
            Json::Num(n, true)
                if *n >= 0.0
                    && n.fract() == 0.0
                    && *n <= (crate::model::MAX_WIDGET_ID + 1) as f64 =>
            {
                Some(*n as u64)
            }
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

/// Nesting cap so a hostile/corrupt file cannot overflow the
/// stack through `[[[[...`.
const MAX_DEPTH: usize = 64;

/// Keys per object cap. A board object has at most a handful
/// of known keys (root 4, widget 4, config 7, to-do 2);
/// unknown keys stay tolerated for forward compatibility,
/// but an object flooded with hundreds of them is not a
/// board. The cap also bounds the duplicate-key scan, which
/// is quadratic in the key count.
const MAX_OBJECT_KEYS: usize = 128;

impl<'a> Parser<'a> {
    fn error(&self, what: &str) -> String {
        format!("invalid JSON at byte {}: {what}", self.pos)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Result<u8, String> {
        self.skip_ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| self.error("unexpected end of input"))
    }

    fn expect(&mut self, b: u8) -> Result<(), String> {
        if self.peek()? == b {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.error(&format!("expected {:?}", b as char)))
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.error("bad literal"))
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| self.error("unterminated string"))?;
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| self.error("unterminated escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xd800..0xdc00).contains(&hi) {
                                // High surrogate: a low one must follow.
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    let lo = self.hex4()?;
                                    if (0xdc00..0xe000).contains(&lo) {
                                        let cp = 0x1_0000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
                                        out.push(
                                            char::from_u32(cp)
                                                .ok_or_else(|| self.error("bad surrogate pair"))?,
                                        );
                                    } else {
                                        return Err(self.error("bad low surrogate"));
                                    }
                                } else {
                                    return Err(self.error("lone high surrogate"));
                                }
                            } else if (0xdc00..0xe000).contains(&hi) {
                                return Err(self.error("lone low surrogate"));
                            } else {
                                out.push(
                                    char::from_u32(hi)
                                        .ok_or_else(|| self.error("bad unicode escape"))?,
                                );
                            }
                        }
                        _ => return Err(self.error("unknown escape")),
                    }
                }
                0x00..=0x1f => return Err(self.error("control character in string")),
                _ => {
                    // Copy one UTF-8 scalar. Input is &str, so
                    // sequences are valid; decode the lead byte
                    // to find its length.
                    let len = if b < 0x80 {
                        1
                    } else if b >= 0xf0 {
                        4
                    } else if b >= 0xe0 {
                        3
                    } else {
                        2
                    };
                    let end = (self.pos + len).min(self.bytes.len());
                    match std::str::from_utf8(&self.bytes[self.pos..end]) {
                        Ok(s) => {
                            out.push_str(s);
                            self.pos = end;
                        }
                        Err(_) => return Err(self.error("invalid UTF-8 in string")),
                    }
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.error("short unicode escape"))?;
        // from_str_radix accepts a leading '+': `\u+041` is
        // not a JSON escape. Hex digits only.
        if !slice.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(self.error("bad unicode escape"));
        }
        let text = std::str::from_utf8(slice).map_err(|_| self.error("bad unicode escape"))?;
        let value = u32::from_str_radix(text, 16).map_err(|_| self.error("bad unicode escape"))?;
        self.pos += 4;
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, String> {
        // Strict JSON number grammar: -?(0|[1-9][0-9]*)
        // (.[0-9]+)?([eE][+-]?[0-9]+)? — the old scanner
        // accepted "01", "1.", "1e" and friends, which other
        // JSON readers reject, so a file could parse here and
        // nowhere else (or vice versa).
        self.skip_ws();
        let start = self.pos;
        let digit = |p: &Parser, at: usize| p.bytes.get(at).is_some_and(|b| b.is_ascii_digit());
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while digit(self, self.pos) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.error("bad number")),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !digit(self, self.pos) {
                return Err(self.error("bad number: fraction needs digits"));
            }
            while digit(self, self.pos) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !digit(self, self.pos) {
                return Err(self.error("bad number: exponent needs digits"));
            }
            while digit(self, self.pos) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.error("bad number"))?;
        if !text.contains(['.', 'e', 'E']) && text != "-0" {
            if let Ok(value) = text.parse::<i64>() {
                return Ok(Json::Int(value));
            }
        }
        let value: f64 = text.parse().map_err(|_| self.error("bad number"))?;
        if !value.is_finite() {
            return Err(self.error("number out of range"));
        }
        let canonical_int = !text.contains(['.', 'e', 'E']) && text != "-0";
        Ok(Json::Num(value, canonical_int))
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_DEPTH {
            return Err(self.error("nesting too deep"));
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut pairs = Vec::new();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                loop {
                    if pairs.len() >= MAX_OBJECT_KEYS {
                        return Err(self.error("too many keys in one object"));
                    }
                    let key = self.string()?;
                    self.expect(b':')?;
                    let value = self.value(depth + 1)?;
                    // Duplicate keys are ambiguous (readers
                    // disagree on first-vs-last wins); a board
                    // file must not mean two boards at once.
                    if pairs.iter().any(|(k, _)| *k == key) {
                        return Err(self.error(&format!("duplicate key {key:?}")));
                    }
                    pairs.push((key, value));
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(pairs));
                        }
                        _ => return Err(self.error("expected ',' or '}'")),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err(self.error("expected ',' or ']'")),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(self.error("unexpected character")),
        }
    }
}

fn parse_json(text: &str) -> Result<Json, String> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let value = parser.value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.error("trailing data after JSON value"));
    }
    Ok(value)
}

// ---------- board mapping ----------

fn config_from_json(json: Option<&Json>, kind: WidgetKind) -> Result<WidgetConfig, String> {
    let mut cfg = WidgetConfig::for_kind(kind);
    let Some(json) = json else { return Ok(cfg) };
    if !matches!(json, Json::Obj(_)) {
        return Err("widget config is not an object".into());
    }
    // Known fields with the wrong type are corruption, not a
    // cue to silently substitute defaults: the loaded board
    // would differ from the file with no signal. Unknown
    // fields stay ignored for forward compatibility.
    let text_field = |cfg_value: &mut String, key: &str| -> Result<(), String> {
        match json.get(key) {
            None => Ok(()),
            Some(v) => match v.as_str() {
                Some(text) => {
                    *cfg_value = text.to_string();
                    Ok(())
                }
                None => Err(format!("config field {key:?} is not a string")),
            },
        }
    };
    let bool_field = |cfg_value: &mut bool, key: &str| -> Result<(), String> {
        match json.get(key) {
            None => Ok(()),
            Some(v) => match v.as_bool() {
                Some(b) => {
                    *cfg_value = b;
                    Ok(())
                }
                None => Err(format!("config field {key:?} is not a boolean")),
            },
        }
    };
    text_field(&mut cfg.title, "title")?;
    bool_field(&mut cfg.hour12, "hour12")?;
    bool_field(&mut cfg.show_seconds, "show_seconds")?;
    text_field(&mut cfg.location, "location")?;
    bool_field(&mut cfg.units_celsius, "units_celsius")?;
    text_field(&mut cfg.note, "note")?;
    match json.get("todos") {
        None => {}
        Some(v) => {
            let todos = v.as_arr().ok_or("config field \"todos\" is not an array")?;
            // Over-cap todos are corruption, not a cue to load a
            // silently truncated board (proof176); the writer
            // never emits more than MAX_TODOS.
            if todos.len() > crate::model::MAX_TODOS {
                return Err(format!(
                    "config field \"todos\" has {} items, over the {} cap",
                    todos.len(),
                    crate::model::MAX_TODOS
                ));
            }
            let mut parsed = Vec::new();
            for t in todos.iter() {
                let text = t
                    .get("text")
                    .and_then(Json::as_str)
                    .ok_or("to-do entry has no string text")?;
                let done = match t.get("done") {
                    None => false,
                    Some(d) => d.as_bool().ok_or("to-do \"done\" is not a boolean")?,
                };
                let text = crate::model::sanitised_todo_text(text);
                if !text.is_empty() && parsed.len() < crate::model::MAX_TODOS {
                    parsed.push(TodoItem { text, done });
                }
            }
            cfg.todos = parsed;
        }
    }
    Ok(cfg.sanitised_for_kind(kind))
}

pub fn deserialize_board(text: &str) -> Result<Board, String> {
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "board text is {} bytes, over the {MAX_STORE_BYTES}-byte cap",
            text.len()
        ));
    }
    let root = parse_json(text)?;
    if !matches!(root, Json::Obj(_)) {
        return Err("board file root is not an object".into());
    }
    match root.get("format").and_then(Json::as_str) {
        Some(tag) if tag == FORMAT_TAG => {}
        _ => return Err("not a crabby-widgets board file (bad format tag)".into()),
    }
    match root.get("version").and_then(Json::as_u64) {
        Some(v) if v == FORMAT_VERSION => {}
        Some(v) => return Err(format!("unsupported board format version {v}")),
        None => return Err("board file has no version".into()),
    }
    let widgets_json = root
        .get("widgets")
        .and_then(Json::as_arr)
        .ok_or("board file has no widgets array")?;
    if widgets_json.len() > crate::model::MAX_WIDGETS {
        return Err(format!(
            "board file has {} widgets, over the {} cap",
            widgets_json.len(),
            crate::model::MAX_WIDGETS
        ));
    }
    let mut widgets = Vec::with_capacity(widgets_json.len());
    let mut seen_ids = std::collections::HashSet::new();
    let mut max_id = 0u64;
    for (i, w) in widgets_json.iter().enumerate() {
        let id = w
            .get("id")
            .and_then(Json::as_u64)
            .filter(|id| *id > 0)
            .ok_or_else(|| format!("widget {i}: missing or invalid id"))?;
        if !seen_ids.insert(id) {
            return Err(format!("widget {i}: duplicate id {id}"));
        }
        max_id = max_id.max(id);
        let kind_id = w
            .get("kind")
            .and_then(Json::as_str)
            .ok_or_else(|| format!("widget {i}: missing kind"))?;
        let kind = WidgetKind::from_id(kind_id)
            .ok_or_else(|| format!("widget {i}: unknown kind {kind_id:?}"))?;
        // Present-but-wrong-typed size refuses; only a
        // missing size defaults.
        let size = match w.get("size") {
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| format!("widget {i}: size is not a string"))?;
                WidgetSize::from_id(s).ok_or_else(|| format!("widget {i}: unknown size {s:?}"))?
            }
            None => kind.default_size(),
        };
        widgets.push(WidgetInstance {
            id,
            kind,
            size,
            config: config_from_json(w.get("config"), kind)
                .map_err(|e| format!("widget {i}: {e}"))?,
        });
    }
    // next_id from the file, but never at or below an existing
    // id (a hand-edited file must not cause id reuse), and
    // never past the exactly-representable id ceiling.
    let floor = max_id + 1; // max_id <= MAX_WIDGET_ID, checked per widget
    let next_id = match root.get("next_id") {
        None => floor,
        Some(v) => {
            let claimed = v
                .as_u64()
                .filter(|n| *n <= crate::model::MAX_WIDGET_ID + 1)
                .ok_or("board file next_id is out of range")?;
            claimed.max(floor)
        }
    };
    let board = Board { widgets, next_id };
    board.validate()?;
    Ok(board)
}

/// Refuse when any existing ancestor component is a
/// symlink: checking only the final component lets a
/// planted `linkdir -> /victim` redirect save/load.
fn refuse_symlinked_parent(path: &Path, what: &str) -> Result<(), String> {
    let mut cur = PathBuf::new();
    let comps: Vec<_> = path.components().collect();
    for comp in comps.iter().take(comps.len().saturating_sub(1)) {
        if *comp == std::path::Component::ParentDir {
            return Err(format!(
                "refusing to {what} {}: parent-directory component",
                path.display()
            ));
        }
        cur.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to {what} {}: parent {} is a symlink",
                    path.display(),
                    cur.display()
                ));
            }
        }
    }
    Ok(())
}

fn refuse_symlink(path: &Path, what: &str) -> Result<(), String> {
    refuse_symlinked_parent(path, what)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "refusing to {what} {}: it is a symlink",
            path.display()
        )),
        Ok(meta) if !meta.is_file() => Err(format!(
            "refusing to {what} {}: not a regular file",
            path.display()
        )),
        _ => Ok(()),
    }
}

/// Unpredictable suffix for a save temp file: OS randomness
/// where available, mixed with pid, a process counter and
/// the clock (splitmix64) so retries and concurrent saves
/// still diverge when `/dev/urandom` is unavailable. A
/// predictable name would let a planted file at the guessed
/// path be deleted by save cleanup.
fn unpredictable_temp_suffix(counter: u64) -> u64 {
    let mut seed = [0u8; 8];
    #[cfg(unix)]
    let random = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map(|_| u64::from_le_bytes(seed))
        .unwrap_or(0);
    #[cfg(not(unix))]
    let random = 0u64;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut z = random
        ^ nanos
        ^ (std::process::id() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ counter.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

pub fn save_board(board: &Board, path: &Path) -> Result<(), String> {
    // Never write a store our own loader would reject.
    board.validate()?;
    if path.file_name().is_none() {
        return Err(format!("{} has no file name", path.display()));
    }
    // A symlinked store would be silently replaced by the
    // rename (breaking the link) or, if followed, written
    // through to an unexpected target. Refuse either way.
    refuse_symlink(path, "save over")?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        let existed = parent.exists();
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        if !existed {
            // Only tighten a directory we created; never
            // chmod a directory the user already had.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    // Unique, unpredictable temp name in the same directory:
    // two boards can never collide, the rename stays on one
    // filesystem, and a pre-planted file at a guessed temp
    // name is neither written through nor deleted — on
    // collision we retry under a fresh name, and cleanup
    // only ever removes a temp file this call created.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let file_name = path
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_else(|| "widgets-board.json".into());
    let mut created: Option<(PathBuf, std::fs::File)> = None;
    let mut last_collision = String::new();
    for _attempt in 0..100 {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_file_name(format!(
            ".{file_name}.tmp-{}-{:016x}",
            std::process::id(),
            unpredictable_temp_suffix(n)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(f) => {
                created = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Not our file: leave it exactly as found and
                // try another name.
                last_collision = format!("cannot write {}: {e}", tmp.display());
                continue;
            }
            Err(e) => return Err(format!("cannot write {}: {e}", tmp.display())),
        }
    }
    let Some((tmp, mut f)) = created else {
        return Err(format!(
            "cannot create a unique temp file beside {}: {last_collision}",
            path.display()
        ));
    };
    let write_result = f
        .write_all(serialize_board(board).as_bytes())
        .and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_result {
        // Our own temp file: safe to clean up.
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write {}: {e}", tmp.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot rename to {}: {e}", path.display()));
    }
    // Make the rename itself durable.
    #[cfg(unix)]
    if let Some(parent) = parent {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

pub fn load_board(path: &Path) -> Result<Board, String> {
    refuse_symlink(path, "load")?;
    let meta =
        std::fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if meta.len() > MAX_STORE_BYTES {
        return Err(format!(
            "{} is {} bytes, over the {MAX_STORE_BYTES}-byte board cap",
            path.display(),
            meta.len()
        ));
    }
    // Read through a capped reader, not just the metadata
    // check above: the file could grow between stat and read.
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut text = String::new();
    file.take(MAX_STORE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(format!(
            "{} is over the {MAX_STORE_BYTES}-byte board cap",
            path.display()
        ));
    }
    deserialize_board(&text)
}

/// Outcome of opening a board store at startup.
#[derive(Clone, Debug, PartialEq)]
pub enum BoardLoad {
    /// Existing store parsed cleanly.
    Loaded(Board),
    /// No store file yet; starter board, first save creates it.
    Fresh(Board),
    /// Store existed but did not parse (or was oversized /
    /// not a regular file). The original bytes were moved
    /// aside untouched — never overwritten — and the board
    /// restarted from the starter layout.
    Recovered {
        board: Board,
        /// Where the corrupt file was quarantined, when the
        /// rename succeeded.
        quarantined_to: Option<PathBuf>,
        /// Why the store was rejected.
        error: String,
    },
}

/// Load a board, recovering from a corrupt store by
/// quarantining it to `<name>.corrupt-<unix>` beside the
/// original (first free suffix) instead of the old behaviour
/// of treating any load error as "no store yet" and then
/// overwriting the corrupt file on the first save.
pub fn load_board_or_recover(path: &Path, now_unix: i64) -> BoardLoad {
    match std::fs::symlink_metadata(path) {
        Err(_) => return BoardLoad::Fresh(Board::starter()),
        Ok(_) => {}
    }
    match load_board(path) {
        Ok(board) => BoardLoad::Loaded(board),
        Err(error) => {
            let mut quarantined_to = None;
            for attempt in 0..100u32 {
                let suffix = if attempt == 0 {
                    format!("corrupt-{now_unix}")
                } else {
                    format!("corrupt-{now_unix}-{attempt}")
                };
                let candidate = path.with_extension(suffix);
                if std::fs::symlink_metadata(&candidate).is_err()
                    && std::fs::rename(path, &candidate).is_ok()
                {
                    quarantined_to = Some(candidate);
                    break;
                }
            }
            BoardLoad::Recovered {
                board: Board::starter(),
                quarantined_to,
                error,
            }
        }
    }
}

#[cfg(test)]
mod tests {

    #[cfg(unix)]
    #[test]
    fn proof8_board_store_refuses_symlinked_parent() {
        let base =
            std::env::temp_dir().join(format!("crabby-widgets-link8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("victim.json"), "sentinel").unwrap();
        std::os::unix::fs::symlink(&real, base.join("linkdir")).unwrap();
        let board = Board::starter();
        assert!(save_board(&board, &base.join("linkdir/victim.json")).is_err());
        assert_eq!(
            std::fs::read_to_string(real.join("victim.json")).unwrap(),
            "sentinel"
        );
        assert!(load_board(&base.join("linkdir/victim.json")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
    use super::*;
    use crate::model::Board;

    #[test]
    fn roundtrip_starter_and_rich_config() {
        let board = Board::starter();
        let text = serialize_board(&board);
        assert_eq!(deserialize_board(&text).unwrap(), board);

        let mut board = Board::new();
        let notes = board.add(WidgetKind::Notes).unwrap();
        let weather = board.add(WidgetKind::Weather).unwrap();
        board
            .configure(
                notes,
                WidgetConfig {
                    title: "Quotes \"and\" \\ slashes".into(),
                    note: "Line one\nLine two\ttabbed — café — naïve".into(),
                    todos: vec![
                        TodoItem {
                            text: "Ship \"widgets\"".into(),
                            done: true,
                        },
                        TodoItem {
                            text: "Review".into(),
                            done: false,
                        },
                    ],
                    ..WidgetConfig::default()
                },
            )
            .unwrap();
        board
            .configure(
                weather,
                WidgetConfig {
                    location: "Bethlehem, PA".into(),
                    units_celsius: false,
                    ..WidgetConfig::default()
                },
            )
            .unwrap();
        board.resize(weather, WidgetSize::Wide).unwrap();
        let back = deserialize_board(&serialize_board(&board)).unwrap();
        assert_eq!(back, board);
    }

    #[test]
    fn rejects_corrupt_files() {
        assert!(deserialize_board("nope").is_err());
        assert!(deserialize_board("{}").is_err());
        assert!(
            deserialize_board(r#"{"format":"crabby-widgets-board","version":2,"widgets":[]}"#)
                .is_err()
        );
        assert!(deserialize_board(
            r#"{"format":"crabby-widgets-board","version":1,"widgets":[{"id":1,"kind":"nope"}]}"#
        )
        .is_err());
        assert!(deserialize_board(
            r#"{"format":"crabby-widgets-board","version":1,"widgets":[{"id":1,"kind":"clock","size":"huge"}]}"#
        )
        .is_err());
        // Duplicate ids.
        assert!(deserialize_board(
            r#"{"format":"crabby-widgets-board","version":1,"widgets":[{"id":1,"kind":"clock"},{"id":1,"kind":"notes"}]}"#
        )
        .is_err());
        // Trailing garbage and deep nesting.
        assert!(deserialize_board(
            r#"{"format":"crabby-widgets-board","version":1,"widgets":[]} extra"#
        )
        .is_err());
        let deep = "[".repeat(200);
        assert!(deserialize_board(&deep).is_err());
        // Bad escapes / surrogates.
        assert!(deserialize_board(r#"{"x":"\q"}"#).is_err());
        assert!(deserialize_board(r#"{"x":"\ud800"}"#).is_err());
    }

    #[test]
    fn tolerant_of_unknown_and_missing_fields() {
        let board = deserialize_board(
            r#"{"format":"crabby-widgets-board","version":1,"future":true,
                "widgets":[{"id":7,"kind":"clock","extra":[1,2]}]}"#,
        )
        .unwrap();
        assert_eq!(board.widgets.len(), 1);
        assert_eq!(board.widgets[0].size, WidgetSize::Large);
        assert!(board.widgets[0].config.show_seconds);
        // next_id repaired above the max existing id.
        assert_eq!(board.next_id, 8);
        // Unicode escapes including surrogate pairs.
        let board = deserialize_board(
            "{\"format\":\"crabby-widgets-board\",\"version\":1,\"widgets\":[{\"id\":1,\"kind\":\"notes\",\"config\":{\"note\":\"caf\\u00e9 \\ud834\\udd1e\"}}]}",
        )
        .unwrap();
        assert_eq!(board.widgets[0].config.note, "café 𝄞");
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-widgets-persist-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn save_load_roundtrip_is_private_and_leaves_no_temp() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("nested/board.json");
        let board = Board::starter();
        save_board(&board, &path).unwrap();
        assert_eq!(load_board(&path).unwrap(), board);
        // No temp litter beside the store.
        let names: Vec<String> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["board.json"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "board file must be private");
            let dmode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700, "created store dir must be private");
        }
        // Re-saving over a world-readable file tightens it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            save_board(&board, &path).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_store_is_quarantined_never_overwritten() {
        let dir = temp_dir("corrupt");
        let path = dir.join("board.json");
        std::fs::write(&path, "{not json").unwrap();
        match load_board_or_recover(&path, 1_797_372_330) {
            BoardLoad::Recovered {
                board,
                quarantined_to,
                error,
            } => {
                assert_eq!(board, Board::starter());
                assert!(!error.is_empty());
                let q = quarantined_to.expect("quarantine path");
                assert_eq!(std::fs::read_to_string(&q).unwrap(), "{not json");
                assert!(!path.exists(), "original moved aside, not overwritten");
                // A fresh save now works and the corrupt copy survives.
                save_board(&board, &path).unwrap();
                assert_eq!(load_board(&path).unwrap(), board);
                assert_eq!(std::fs::read_to_string(&q).unwrap(), "{not json");
            }
            other => panic!("expected recovery, got {other:?}"),
        }
        // Missing store is Fresh, valid store is Loaded.
        let missing = dir.join("nope.json");
        assert!(matches!(
            load_board_or_recover(&missing, 0),
            BoardLoad::Fresh(_)
        ));
        assert!(matches!(
            load_board_or_recover(&path, 0),
            BoardLoad::Loaded(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_and_symlinked_stores_are_refused() {
        let dir = temp_dir("refuse");
        let big = dir.join("big.json");
        std::fs::write(&big, "x".repeat((MAX_STORE_BYTES + 1) as usize)).unwrap();
        assert!(load_board(&big).unwrap_err().contains("cap"));
        #[cfg(unix)]
        {
            let real = dir.join("real.json");
            save_board(&Board::starter(), &real).unwrap();
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(load_board(&link).unwrap_err().contains("symlink"));
            assert!(save_board(&Board::starter(), &link)
                .unwrap_err()
                .contains("symlink"));
            // The link target was not touched.
            assert_eq!(load_board(&real).unwrap(), Board::starter());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_store_path_per_platform() {
        let home = Some(PathBuf::from("/home/tester"));
        assert_eq!(
            default_store_path_from(None, home.clone(), None, "linux"),
            Some(PathBuf::from(
                "/home/tester/.config/crabby/widgets-board.json"
            ))
        );
        assert_eq!(
            default_store_path_from(Some(PathBuf::from("/xdg")), home.clone(), None, "linux"),
            Some(PathBuf::from("/xdg/crabby/widgets-board.json"))
        );
        // Relative XDG is invalid per freedesktop: fall back.
        assert_eq!(
            default_store_path_from(Some(PathBuf::from("relative")), home.clone(), None, "linux"),
            Some(PathBuf::from(
                "/home/tester/.config/crabby/widgets-board.json"
            ))
        );
        assert_eq!(
            default_store_path_from(None, home.clone(), None, "macos"),
            Some(PathBuf::from(
                "/home/tester/Library/Application Support/Crabby/widgets-board.json"
            ))
        );
        assert_eq!(
            default_store_path_from(
                None,
                None,
                Some(PathBuf::from(r"C:\Users\t\AppData\Roaming")),
                "windows"
            ),
            // PathBuf joining is host-shaped; on a Unix test
            // host the backslashes stay literal, so only the
            // tail is asserted there.
            Some(
                PathBuf::from(r"C:\Users\t\AppData\Roaming")
                    .join("Crabby")
                    .join("widgets-board.json")
            )
        );
        assert_eq!(default_store_path_from(None, None, None, "linux"), None);
    }
    #[test]
    fn hostile_files_are_rejected_not_reinterpreted() {
        let wrap = |inner: &str| {
            format!("{{\"format\":\"crabby-widgets-board\",\"version\":1,\"widgets\":[{inner}]}}")
        };
        // Duplicate keys (first-vs-last ambiguity).
        assert!(deserialize_board(
            r#"{"format":"crabby-widgets-board","format":"x","version":1,"widgets":[]}"#
        )
        .is_err());
        // Non-strict JSON numbers other readers reject.
        for bad in ["01", "1.", "1e", "1e+", "-", "1e999"] {
            let text =
                format!("{{\"format\":\"crabby-widgets-board\",\"version\":{bad},\"widgets\":[]}}");
            assert!(deserialize_board(&text).is_err(), "number {bad} accepted");
        }
        // Id beyond exact-integer range must not round.
        assert!(deserialize_board(&wrap(r#"{"id":9007199254740993,"kind":"clock"}"#)).is_err());
        assert!(deserialize_board(&wrap(r#"{"id":1.5,"kind":"clock"}"#)).is_err());
        assert!(deserialize_board(&wrap(r#"{"id":0,"kind":"clock"}"#)).is_err());
        // Known config fields with wrong types are corruption.
        assert!(
            deserialize_board(&wrap(r#"{"id":1,"kind":"notes","config":{"title":42}}"#)).is_err()
        );
        assert!(deserialize_board(&wrap(
            r#"{"id":1,"kind":"notes","config":{"todos":"nope"}}"#
        ))
        .is_err());
        assert!(deserialize_board(&wrap(
            r#"{"id":1,"kind":"notes","config":{"todos":[{"done":true}]}}"#
        ))
        .is_err());
        assert!(deserialize_board(&wrap(r#"{"id":1,"kind":"notes","config":[]}"#)).is_err());
        // Root / next_id shape.
        assert!(deserialize_board("[]").is_err());
        assert!(deserialize_board(
            r#"{"format":"crabby-widgets-board","version":1,"next_id":"9","widgets":[]}"#
        )
        .is_err());
        // Oversized text rejected before parsing.
        assert!(deserialize_board(&" ".repeat((MAX_STORE_BYTES + 1) as usize)).is_err());
        // Control characters in stored text are cleaned on load.
        let board = deserialize_board(&wrap(
            "{\"id\":1,\"kind\":\"notes\",\"config\":{\"title\":\"a\\u001bb\"}}",
        ))
        .unwrap();
        assert!(!board.widgets[0].config.title.contains('\u{1b}'));
    }

    #[test]
    fn save_refuses_a_board_the_loader_would_reject() {
        let dir = temp_dir("validate-save");
        let path = dir.join("board.json");
        let mut board = Board::starter();
        board.widgets[1].id = board.widgets[0].id; // duplicate id
        assert!(save_board(&board, &path).is_err());
        assert!(!path.exists(), "nothing written for an invalid board");
        assert!(save_board(&Board::starter(), Path::new("..")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof135_tests {
    use super::*;

    #[test]
    fn proof135_board_integer_fields_canonical() {
        // Integer fields as the writer emits them: no fraction,
        // exponent or negative-zero forms that other JSON
        // readers may round/reject differently.
        for text in [
            r#"{"format":"crabby-widgets-board","version":1.0,"widgets":[]}"#,
            r#"{"format":"crabby-widgets-board","version":1e0,"widgets":[]}"#,
            r#"{"format":"crabby-widgets-board","version":1,"next_id":2.0,"widgets":[]}"#,
            r#"{"format":"crabby-widgets-board","version":1,"widgets":[{"id":1e1,"kind":"clock"}]}"#,
            r#"{"format":"crabby-widgets-board","version":1,"widgets":[{"id":1.0,"kind":"clock"}]}"#,
        ] {
            assert!(deserialize_board(text).is_err(), "{text}");
        }
        // Canonical integers and a float in an unknown
        // (forward-compat) field still load.
        assert!(deserialize_board(
            r#"{"format":"crabby-widgets-board","version":1,"next_id":2,"future":1.5,"widgets":[{"id":1,"kind":"clock"}]}"#
        )
        .is_ok());
    }
}

#[cfg(test)]
mod proof176_tests {
    use super::*;

    #[test]
    fn proof176_todos_over_cap_and_hostile_store_base() {
        // Writer caps todos at MAX_TODOS; a store claiming more
        // must not silently load as a truncated different board.
        let todos: Vec<String> = (0..crate::model::MAX_TODOS + 1)
            .map(|i| format!(r#"{{"text":"t{i}","done":false}}"#))
            .collect();
        let text = format!(
            r#"{{"format":"crabby-widgets-board","version":1,"widgets":[{{"id":1,"kind":"notes","config":{{"todos":[{}]}}}}]}}"#,
            todos.join(",")
        );
        assert!(deserialize_board(&text).is_err(), "todos over cap");
        // Hostile env bases: control/format chars, dot segments
        // and root-only bases are not a config home.
        let home = Some(PathBuf::from("/home/u"));
        for bad in [
            "/home/u/../etc",
            "/home/./u",
            "/",
            "/home/u\n",
            "/home/\u{202e}u",
            "//home/u",
        ] {
            assert_eq!(
                default_store_path_from(Some(PathBuf::from(bad)), home.clone(), None, "linux"),
                Some(PathBuf::from("/home/u/.config/crabby/widgets-board.json")),
                "xdg {bad:?} ignored, home fallback"
            );
            assert_eq!(
                default_store_path_from(None, Some(PathBuf::from(bad)), None, "linux"),
                None,
                "home {bad:?}"
            );
        }
        for bad in [r"C:\", r"\\?\C:\Users\u", r"C:\Users\..\u", "C:/Users/u\n"] {
            assert_eq!(
                default_store_path_from(None, None, Some(PathBuf::from(bad)), "windows"),
                None,
                "appdata {bad:?}"
            );
        }
        assert!(default_store_path_from(
            None,
            None,
            Some(PathBuf::from(r"C:\Users\u\AppData\Roaming")),
            "windows"
        )
        .is_some());
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "crabby-widgets-proof5-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    #[test]
    fn proof5_empty_board_next_id_out_of_range_refused() {
        let board = Board {
            widgets: Vec::new(),
            next_id: crate::model::MAX_WIDGET_ID + 2,
        };
        assert!(board.validate().is_err());
        let d = dir("nextid");
        assert!(save_board(&board, &d.join("board.json")).is_err());
        assert!(!d.join("board.json").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn proof5_oversized_config_not_saved_as_loader_would_change_it() {
        let mut board = Board::starter();
        board.widgets[0].config.title = "x".repeat(10_000);
        board.widgets[0].config.note = "y".repeat(100_000);
        assert!(
            board.validate().is_err(),
            "unsanitised config must not validate"
        );
        let d = dir("config");
        assert!(save_board(&board, &d.join("board.json")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn proof5_preplanted_temp_file_is_not_deleted() {
        let d = dir("temp");
        let path = d.join("board.json");
        // Predictable temp names for this process (the counter
        // is process-global, so plant a range it must hit).
        for n in 0..2000 {
            std::fs::write(
                d.join(format!(".board.json.tmp-{}-{n}", std::process::id())),
                "keep me",
            )
            .unwrap();
        }
        save_board(&Board::starter(), &path).unwrap();
        for n in 0..2000 {
            let tmp = d.join(format!(".board.json.tmp-{}-{n}", std::process::id()));
            assert_eq!(
                std::fs::read_to_string(&tmp).unwrap(),
                "keep me",
                "save must not delete a temp file it did not create"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn proof5_object_key_flood_rejected_not_quadratic() {
        let mut text = String::from(
            "{\"format\":\"crabby-widgets-board\",\"version\":1,\"widgets\":[],\"junk\":{",
        );
        for i in 0..600 {
            if i > 0 {
                text.push(',');
            }
            text.push_str(&format!("\"k{i}\":0"));
        }
        text.push_str("}}");
        assert!(
            deserialize_board(&text).is_err(),
            "600 unknown keys in one object must be refused by a cap"
        );
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_board_json_noncanonical_numbers_and_size_refused() {
        for text in [
            r#"{"format":"crabby-widgets-board","version":1.0,"widgets":[]}"#,
            r#"{"format":"crabby-widgets-board","version":1,"widgets":[{"id":1e0,"kind":"clock"}]}"#,
            r#"{"format":"crabby-widgets-board","version":1,"widgets":[{"id":1,"kind":"clock","size":123}]}"#,
            "{\"format\":\"crabby-widgets-board\",\"version\":1,\"widgets\":[{\"id\":1,\"kind\":\"notes\",\"config\":{\"note\":\"\\u+041\"}}]}",
        ] {
            assert!(deserialize_board(text).is_err(), "accepted: {text}");
        }
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_spoof_todos_do_not_crowd_out_real_todo() {
        // Landing union: main (proof176) refuses an over-cap
        // todos list whole as corruption, which supersedes
        // proof17's filter-before-cap for over-cap lists; the
        // proof17 crowd-out guard now applies within the cap
        // (23 spoof-only to-dos before a real one at the cap).
        let spoof = "{\"text\":\"\\u200b\"}";
        let mut todos: Vec<&str> = vec![spoof; 96];
        todos.push("{\"text\":\"real\"}");
        let over_cap = format!(
            "{{\"format\":\"crabby-widgets-board\",\"version\":1,\"widgets\":[{{\"id\":1,\"kind\":\"notes\",\"config\":{{\"todos\":[{}]}}}}]}}",
            todos.join(",")
        );
        assert!(
            deserialize_board(&over_cap).is_err(),
            "over-cap spoof todos must refuse whole, not truncate"
        );
        let mut todos: Vec<&str> = vec![spoof; crate::model::MAX_TODOS - 1];
        todos.push("{\"text\":\"real\"}");
        let text = format!(
            "{{\"format\":\"crabby-widgets-board\",\"version\":1,\"widgets\":[{{\"id\":1,\"kind\":\"notes\",\"config\":{{\"todos\":[{}]}}}}]}}",
            todos.join(",")
        );
        let board = deserialize_board(&text).expect("board");
        let texts: Vec<&str> = board.widgets[0]
            .config
            .todos
            .iter()
            .map(|t| t.text.as_str())
            .collect();
        assert_eq!(texts, ["real"], "real to-do crowded out by spoof junk");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_serialize_board_canonicalises_forged_board() {
        let mut board = Board::starter();
        board.widgets[1].id = board.widgets[0].id;
        board.next_id = u64::MAX;
        board.widgets[0].config.title = "Hi\u{202e}\u{7f}there".into();
        let text = serialize_board(&board);
        let back = deserialize_board(&text).expect("serialized board rejected by own loader");
        let mut ids: Vec<u64> = back.widgets.iter().map(|w| w.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(
            ids.len(),
            back.widgets.len(),
            "duplicate ids survived serialize"
        );
        assert!(
            back.widgets
                .iter()
                .all(|w| !w.config.title.contains('\u{202e}')),
            "spoof title survived serialize"
        );
        assert!(back.next_id <= crate::model::MAX_WIDGET_ID + 1);
    }
}
