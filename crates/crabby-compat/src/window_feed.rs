//! Windows-feed producer (Leap 8): turn a real guest window
//! enumerator's output into the feed file the guest-agent
//! daemon's windows seam consumes
//! ([`crate::guest_agent_daemon::parse_windows_feed`]).
//!
//! The daemon honestly offers the windows cap only when an
//! operator maintains a feed file; until now nothing in-tree
//! produced that file, so the seam was hand-written text.
//! This module parses the three enumerators a Linux guest
//! plausibly has — `wmctrl -l` (X11), `swaymsg -t get_tree`
//! (Sway/i3 JSON tree), and `hyprctl clients -j` (Hyprland
//! JSON) — into validated [`GuestWindow`] lists and formats
//! them back into feed text that round-trips through the
//! daemon parser. It runs no enumerator itself: the operator
//! (or a guest service unit) pipes enumerator output in, so
//! there is no spawn surface here and fixture text is exact
//! evidence for the parsers.
//!
//! Honesty rules:
//! - Focus is reported only where the enumerator reports it.
//!   `wmctrl -l` has no focus field, so its windows are never
//!   marked focused; the host sees focus-clear, not invented
//!   focus.
//! - Hidden windows are skipped where the enumerator marks
//!   them (Hyprland `hidden`/unmapped, Sway scratchpad), not
//!   announced as open.
//! - Titles are sanitized for the tab-separated feed (control
//!   characters become spaces) and truncated on a char
//!   boundary to the protocol title cap instead of refusing
//!   the whole feed for one long title.
//! - Window ids must fit the protocol `u32`. Sway ids that do
//!   not fit refuse; Hyprland 64-bit addresses fold
//!   (`hi ^ lo`) deterministically, and a fold collision is a
//!   duplicate-id refusal, never a silent merge.

use crate::guest_agent::{MAX_TITLE_BYTES, MAX_WINDOWS};
use crate::guest_agent_daemon::GuestWindow;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Cap on enumerator output accepted. A Sway tree for a busy
/// desktop is well under this; anything larger is not a
/// window list we can trust line-by-line.
pub const MAX_ENUMERATOR_BYTES: usize = 4 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 64;
const MAX_JSON_NODES: usize = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedSource {
    Wmctrl,
    Sway,
    Hyprland,
}

impl FeedSource {
    pub fn parse(label: &str) -> Option<Self> {
        match label {
            "wmctrl" => Some(Self::Wmctrl),
            "sway" => Some(Self::Sway),
            "hyprland" => Some(Self::Hyprland),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Wmctrl => "wmctrl",
            Self::Sway => "sway",
            Self::Hyprland => "hyprland",
        }
    }
    /// The enumerator command whose output this source parses.
    /// Printed for operators; never spawned by this module.
    pub fn command(self) -> &'static str {
        match self {
            Self::Wmctrl => "wmctrl -l",
            Self::Sway => "swaymsg -t get_tree",
            Self::Hyprland => "hyprctl clients -j",
        }
    }
}

/// Parse enumerator output into validated windows.
pub fn produce_windows(source: FeedSource, text: &str) -> Result<Vec<GuestWindow>, String> {
    if text.len() > MAX_ENUMERATOR_BYTES {
        return Err(format!(
            "{} output is {} bytes, over the {MAX_ENUMERATOR_BYTES}-byte cap",
            source.label(),
            text.len()
        ));
    }
    let windows = match source {
        FeedSource::Wmctrl => parse_wmctrl(text)?,
        FeedSource::Sway => parse_sway(text)?,
        FeedSource::Hyprland => parse_hyprland(text)?,
    };
    validate_windows(windows)
}

/// Format windows as feed text. Validates first, so the
/// output always round-trips through `parse_windows_feed`.
pub fn format_windows_feed(windows: &[GuestWindow]) -> Result<String, String> {
    let windows = validate_windows(windows.to_vec())?;
    let mut out = String::new();
    for w in &windows {
        out.push_str(&w.id.to_string());
        out.push('\t');
        out.push_str(&w.title);
        if w.focused {
            out.push_str("\tfocused");
        }
        out.push('\n');
    }
    Ok(out)
}

pub(crate) fn validate_windows(windows: Vec<GuestWindow>) -> Result<Vec<GuestWindow>, String> {
    if windows.len() > MAX_WINDOWS {
        return Err(format!(
            "enumerator lists {} windows, over the {MAX_WINDOWS} cap",
            windows.len()
        ));
    }
    let mut focused = 0usize;
    for (i, w) in windows.iter().enumerate() {
        if w.id == 0 {
            return Err("window id 0 is not a real window".into());
        }
        if w.title.is_empty() || w.title.len() > MAX_TITLE_BYTES {
            return Err(format!(
                "window {} title is {} bytes (want 1..={MAX_TITLE_BYTES})",
                w.id,
                w.title.len()
            ));
        }
        if w.title.trim().is_empty() {
            return Err(format!("window {} title is blank", w.id));
        }
        if w.title
            .chars()
            .any(|c| c.is_control() || crate::textfmt::is_format_char(c))
        {
            return Err(format!(
                "window {} title contains control or bidi/format characters",
                w.id
            ));
        }
        if windows[..i].iter().any(|o| o.id == w.id) {
            return Err(format!("duplicate window id {}", w.id));
        }
        if w.focused {
            focused += 1;
        }
    }
    if focused > 1 {
        return Err(format!("enumerator reports {focused} focused windows"));
    }
    Ok(windows)
}

/// Feed-safe title: control characters (including tab and
/// newline) become spaces, runs collapse, ends trim, and the
/// result truncates on a char boundary to the protocol cap.
/// `None` when nothing printable remains.
pub(crate) fn sanitize_title(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut last_space = true; // also trims the left edge
    for c in raw.chars() {
        if c.is_control() || crate::textfmt::is_format_char(c) || c == ' ' {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(c);
            last_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    if out.is_empty() {
        return None;
    }
    if out.len() > MAX_TITLE_BYTES {
        let mut cut = MAX_TITLE_BYTES;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        while out.ends_with(' ') {
            out.pop();
        }
        if out.is_empty() {
            return None;
        }
    }
    Some(out)
}

fn push_window(
    windows: &mut Vec<GuestWindow>,
    id: u32,
    raw_title: &str,
    focused: bool,
) -> Result<(), String> {
    // Untitled windows cannot be announced (the protocol
    // requires a title); skipping is honest, inventing one
    // is not.
    if let Some(title) = sanitize_title(raw_title) {
        windows.push(GuestWindow { id, title, focused });
        if windows.len() > MAX_WINDOWS {
            return Err(format!(
                "enumerator lists over the {MAX_WINDOWS} window cap"
            ));
        }
    }
    Ok(())
}

/// `wmctrl -l`: `0x03e00003  0 hostname Window title...`
/// (desktop `-1` = sticky/all desktops, still a real window).
/// No focus information exists in this output.
fn parse_wmctrl(text: &str) -> Result<Vec<GuestWindow>, String> {
    let mut windows = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        // Walk the first three whitespace-separated tokens;
        // the remainder is the title (spaces included).
        let mut tokens: Vec<&str> = Vec::new();
        let mut rest = line;
        for _ in 0..3 {
            rest = rest.trim_start_matches([' ', '\t']);
            let end = rest.find([' ', '\t']).unwrap_or(rest.len());
            tokens.push(&rest[..end]);
            rest = &rest[end..];
        }
        let title = rest.trim_start_matches([' ', '\t']);
        let (id_part, desktop, _host) = (tokens[0], tokens[1], tokens[2]);
        let id = parse_hex_u32(id_part)
            .ok_or_else(|| format!("wmctrl line {}: bad window id {id_part:?}", index + 1))?;
        if desktop.parse::<i64>().is_err() {
            return Err(format!(
                "wmctrl line {}: bad desktop number {desktop:?}",
                index + 1
            ));
        }
        if title.is_empty() {
            return Err(format!("wmctrl line {}: missing title", index + 1));
        }
        push_window(&mut windows, id, title, false)?;
    }
    Ok(windows)
}

fn parse_hex_u32(text: &str) -> Option<u32> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    if digits.is_empty() || digits.len() > 8 {
        return None;
    }
    u32::from_str_radix(digits, 16).ok().filter(|id| *id != 0)
}

pub(crate) fn parse_hex_u64(text: &str) -> Option<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    if digits.is_empty() || digits.len() > 16 {
        return None;
    }
    u64::from_str_radix(digits, 16).ok().filter(|id| *id != 0)
}

/// Sway/i3 tree: walk `nodes` + `floating_nodes` recursively.
/// A window is a `con`/`floating_con` leaf carrying `app_id`
/// (Wayland) or `window_properties` (XWayland). The
/// scratchpad workspace (`__i3_scratch`) holds hidden
/// windows and is not descended into.
fn parse_sway(text: &str) -> Result<Vec<GuestWindow>, String> {
    let root = parse_json(text)?;
    let mut windows = Vec::new();
    walk_sway(&root, &mut windows)?;
    Ok(windows)
}

fn walk_sway(node: &Json, windows: &mut Vec<GuestWindow>) -> Result<(), String> {
    if node.get("type").and_then(Json::as_str) == Some("workspace")
        && node.get("name").and_then(Json::as_str) == Some("__i3_scratch")
    {
        return Ok(());
    }
    let kind = node.get("type").and_then(Json::as_str).unwrap_or("");
    let is_window = (kind == "con" || kind == "floating_con")
        && (node.get("app_id").is_some_and(|v| v.as_str().is_some())
            || node
                .get("window_properties")
                .is_some_and(|v| matches!(v, Json::Object(_))));
    if is_window {
        let id64 = node
            .get("id")
            .and_then(Json::as_u64)
            .ok_or("sway window node without a numeric id")?;
        let id = u32::try_from(id64)
            .ok()
            .filter(|id| *id != 0)
            .ok_or_else(|| format!("sway window id {id64} does not fit the protocol u32"))?;
        let title = node.get("name").and_then(Json::as_str).unwrap_or("");
        let focused = node.get("focused").and_then(Json::as_bool).unwrap_or(false);
        push_window(windows, id, title, focused)?;
    }
    for key in ["nodes", "floating_nodes"] {
        if let Some(Json::Array(children)) = node.get(key) {
            for child in children {
                walk_sway(child, windows)?;
            }
        }
    }
    Ok(())
}

/// Hyprland `clients -j`: array of client objects. Unmapped
/// and hidden clients are skipped; `focusHistoryID == 0` is
/// the focused client. The 64-bit address folds to the
/// protocol id (`hi ^ lo`); collisions refuse as duplicates.
fn parse_hyprland(text: &str) -> Result<Vec<GuestWindow>, String> {
    let root = parse_json(text)?;
    let Json::Array(clients) = &root else {
        return Err("hyprland clients output is not a JSON array".into());
    };
    let mut windows = Vec::new();
    for client in clients {
        if client.get("mapped").and_then(Json::as_bool) == Some(false)
            || client.get("hidden").and_then(Json::as_bool) == Some(true)
        {
            continue;
        }
        let address = client
            .get("address")
            .and_then(Json::as_str)
            .ok_or("hyprland client without an address")?;
        let addr = parse_hex_u64(address)
            .ok_or_else(|| format!("hyprland client address {address:?} is not hex"))?;
        let id = ((addr >> 32) as u32) ^ (addr as u32);
        if id == 0 {
            return Err(format!(
                "hyprland client address {address:?} folds to window id 0"
            ));
        }
        let title = ["title", "initialTitle", "class"]
            .iter()
            .find_map(|key| {
                client
                    .get(key)
                    .and_then(Json::as_str)
                    .filter(|t| !t.trim().is_empty())
            })
            .unwrap_or("");
        let focused = client.get("focusHistoryID").and_then(Json::as_u64) == Some(0);
        push_window(&mut windows, id, title, focused)?;
    }
    Ok(windows)
}

/// Read enumerator output from a regular file (bounded,
/// fifo/symlink-safe via the crate's store reader) or, when
/// `path` is `None`, from stdin under the same byte cap.
pub fn read_enumerator_input(path: Option<&Path>) -> Result<String, String> {
    let mut bytes = Vec::new();
    match path {
        Some(path) => {
            let mut file = crate::textfmt::open_store_file(path, "enumerator input")
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            file.by_ref()
                .take(MAX_ENUMERATOR_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        }
        None => {
            std::io::stdin()
                .lock()
                .take(MAX_ENUMERATOR_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("cannot read enumerator output from stdin: {e}"))?;
        }
    }
    if bytes.len() > MAX_ENUMERATOR_BYTES {
        return Err(format!(
            "enumerator output is over the {MAX_ENUMERATOR_BYTES}-byte cap"
        ));
    }
    String::from_utf8(bytes).map_err(|_| "enumerator output is not valid UTF-8".to_string())
}

/// Atomically replace the feed file: unique temp file in the
/// same directory, 0600 on Unix, rename over. A symlinked
/// parent component or a symlinked feed file itself is
/// refused, matching the daemon seam writers.
pub fn write_windows_feed(path: &Path, windows: &[GuestWindow]) -> Result<(), String> {
    let text = format_windows_feed(windows)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write windows feed through symlink {}",
                path.display()
            ));
        }
        if !meta.is_file() {
            return Err(format!("{} exists and is not a file", path.display()));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    crate::detection::refuse_symlinked_dir_components(parent, "windows feed parent directory")?;
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("{} has no file name", path.display()))?
        .to_string_lossy()
        .into_owned();
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_collision = String::new();
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(
            ".{file_name}.crabby-tmp-{}-{nanos}-{seq}",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = match opts.open(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_collision = format!("cannot create {}: {e}", tmp.display());
                continue;
            }
            Err(e) => return Err(format!("cannot create {}: {e}", tmp.display())),
        };
        use std::io::Write;
        let written = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", tmp.display()));
        drop(file);
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        return std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("cannot replace {}: {e}", path.display())
        });
    }
    Err(format!(
        "cannot create a unique feed temp file next to {}: {last_collision}",
        path.display()
    ))
}

// ------------------------------------------------------------ JSON
// Minimal bounded JSON for enumerator output. The QMP parser
// caps at 64 KiB (one monitor line); a Sway tree is larger,
// so this parser carries its own caps: total nodes, depth,
// duplicate keys refused, strings bounded by the input cap.

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub(crate) fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => n.parse().ok(),
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

pub(crate) fn parse_json(text: &str) -> Result<Json, String> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    let value = parser.value(0)?;
    parser.ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing bytes after JSON value".into());
    }
    Ok(value)
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Result<u8, String> {
        self.ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nested too deeply".into());
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(format!("JSON has over {MAX_JSON_NODES} values"));
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut pairs: Vec<(String, Json)> = Vec::new();
                // Duplicate-key check via a set: scanning
                // `pairs` per key is O(n^2) on wide objects.
                let mut seen_keys: BTreeSet<String> = BTreeSet::new();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Object(pairs));
                }
                loop {
                    let key = match self.value(depth + 1)? {
                        Json::String(s) => s,
                        _ => return Err("object key is not a string".into()),
                    };
                    if !seen_keys.insert(key.clone()) {
                        return Err(format!("duplicate object key {key:?}"));
                    }
                    if self.peek()? != b':' {
                        return Err("expected ':' in JSON object".into());
                    }
                    self.pos += 1;
                    let value = self.value(depth + 1)?;
                    pairs.push((key, value));
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Object(pairs));
                        }
                        _ => return Err("expected ',' or '}' in JSON object".into()),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Array(items));
                        }
                        _ => return Err("expected ',' or ']' in JSON array".into()),
                    }
                }
            }
            b'"' => Ok(Json::String(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            other => Err(format!("unexpected JSON byte {other:#04x}")),
        }
    }
    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("invalid JSON literal, want {word}"))
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let mut digits = 0usize;
        while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
            self.pos += 1;
            digits += 1;
        }
        if digits == 0 {
            return Err("invalid JSON number".into());
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            // Enumerator ids/counts are integers; a float where
            // we read numbers would fail as_u64 anyway, but
            // keep the raw text so unrelated float fields in
            // the tree (geometry) still parse.
            while matches!(
                self.bytes.get(self.pos),
                Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
            ) {
                self.pos += 1;
            }
        }
        Ok(Json::Number(
            String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned(),
        ))
    }
    fn string(&mut self) -> Result<String, String> {
        // Caller peeked the opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = *self.bytes.get(self.pos).ok_or("unterminated JSON string")?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = *self.bytes.get(self.pos).ok_or("unterminated JSON escape")?;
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
                                // High surrogate: require the low half.
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    let lo = self.hex4()?;
                                    if !(0xdc00..0xe000).contains(&lo) {
                                        return Err("invalid JSON surrogate pair".into());
                                    }
                                    let scalar = 0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
                                    out.push(
                                        char::from_u32(scalar)
                                            .ok_or("invalid JSON surrogate pair")?,
                                    );
                                } else {
                                    return Err("lone JSON high surrogate".into());
                                }
                            } else if (0xdc00..0xe000).contains(&hi) {
                                return Err("lone JSON low surrogate".into());
                            } else {
                                out.push(char::from_u32(hi).ok_or("invalid JSON unicode escape")?);
                            }
                        }
                        _ => return Err("invalid JSON string escape".into()),
                    }
                }
                0x00..=0x1f => return Err("raw control character in JSON string".into()),
                _ => {
                    // Decode one char from a bounded slice:
                    // validating `&self.bytes[self.pos..]` per
                    // char re-scans the rest of the input and
                    // makes long strings O(n^2). The lead byte
                    // gives the exact char length (the input is
                    // a `&str`, so a well-formed char follows).
                    let len = match byte {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf7 => 4,
                        _ => return Err("invalid UTF-8 in JSON string".into()),
                    };
                    let slice = self
                        .bytes
                        .get(self.pos..self.pos + len)
                        .ok_or("unterminated JSON string")?;
                    let c = std::str::from_utf8(slice)
                        .map_err(|_| "invalid UTF-8 in JSON string")?
                        .chars()
                        .next()
                        .ok_or("unterminated JSON string")?;
                    out.push(c);
                    self.pos += len;
                }
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let digits = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("short JSON unicode escape")?;
        let text = std::str::from_utf8(digits).map_err(|_| "invalid JSON unicode escape")?;
        let value = u32::from_str_radix(text, 16).map_err(|_| "invalid JSON unicode escape")?;
        self.pos += 4;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_agent_daemon::parse_windows_feed;

    #[test]
    fn wmctrl_parses_without_inventing_focus() {
        let text = "0x03e00003  0 guesthost Editor — notes.txt\n\
                    0x03e00007 -1 guesthost Terminal\n\
                    \n";
        let windows = produce_windows(FeedSource::Wmctrl, text).unwrap();
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].id, 0x03e00003);
        assert_eq!(windows[0].title, "Editor — notes.txt");
        assert!(windows.iter().all(|w| !w.focused));
        let feed = format_windows_feed(&windows).unwrap();
        assert_eq!(parse_windows_feed(&feed).unwrap(), windows);
    }

    #[test]
    fn wmctrl_refuses_malformed_lines() {
        for bad in [
            "nothex 0 host Title\n",
            "0x0 0 host Title\n",
            "0x123456789 0 host Title\n",
            "0x10 x host Title\n",
            "0x10 0 host\n",
            "0x10 0 host A\n0x10 0 host B\n",
        ] {
            assert!(
                produce_windows(FeedSource::Wmctrl, bad).is_err(),
                "must refuse {bad:?}"
            );
        }
    }

    #[test]
    fn sway_tree_walks_windows_and_skips_scratchpad() {
        let text = r#"{"id":1,"type":"root","name":"root","nodes":[
          {"id":2,"type":"output","name":"Virtual-1","nodes":[
            {"id":3,"type":"workspace","name":"1","nodes":[
              {"id":10,"type":"con","name":"Editor","app_id":"crabby-editor","focused":true,"nodes":[]},
              {"id":11,"type":"con","name":null,"app_id":null,"nodes":[
                {"id":12,"type":"con","name":"XTerm","app_id":null,
                 "window_properties":{"class":"XTerm"},"focused":false,"nodes":[]}
              ]}
            ],"floating_nodes":[
              {"id":13,"type":"floating_con","name":"Dialog\twith\ttabs","app_id":"app","focused":false,"nodes":[]}
            ]},
            {"id":4,"type":"workspace","name":"__i3_scratch","nodes":[
              {"id":14,"type":"con","name":"Hidden","app_id":"app","focused":false,"nodes":[]}
            ],"floating_nodes":[]}
          ],"floating_nodes":[]}
        ],"floating_nodes":[]}"#;
        let windows = produce_windows(FeedSource::Sway, text).unwrap();
        assert_eq!(
            windows.iter().map(|w| w.id).collect::<Vec<_>>(),
            vec![10, 12, 13]
        );
        assert!(windows[0].focused);
        assert_eq!(windows[2].title, "Dialog with tabs");
        let feed = format_windows_feed(&windows).unwrap();
        assert_eq!(parse_windows_feed(&feed).unwrap(), windows);
    }

    #[test]
    fn sway_refuses_bad_ids_and_multiple_focus() {
        let big = r#"{"type":"con","id":4294967296,"name":"A","app_id":"a","focused":false}"#;
        assert!(produce_windows(FeedSource::Sway, big).is_err());
        let two_focused = r#"{"type":"root","nodes":[
          {"type":"con","id":1,"name":"A","app_id":"a","focused":true},
          {"type":"con","id":2,"name":"B","app_id":"b","focused":true}]}"#;
        assert!(produce_windows(FeedSource::Sway, two_focused).is_err());
        assert!(produce_windows(FeedSource::Sway, "{not json").is_err());
        assert!(produce_windows(FeedSource::Sway, r#"{"a":1,"a":2}"#).is_err());
    }

    #[test]
    fn hyprland_clients_skip_hidden_and_fold_addresses() {
        let text = r#"[
          {"address":"0x55a3b2c00010","title":"Editor","class":"editor",
           "mapped":true,"hidden":false,"focusHistoryID":0},
          {"address":"0x55a3b2c00020","title":"","initialTitle":"Terminal",
           "mapped":true,"hidden":false,"focusHistoryID":1},
          {"address":"0x55a3b2c00030","title":"Hidden","mapped":true,
           "hidden":true,"focusHistoryID":2},
          {"address":"0x55a3b2c00040","title":"Unmapped","mapped":false,
           "hidden":false,"focusHistoryID":3}
        ]"#;
        let windows = produce_windows(FeedSource::Hyprland, text).unwrap();
        assert_eq!(windows.len(), 2);
        assert!(windows[0].focused);
        assert_eq!(windows[1].title, "Terminal");
        assert_ne!(windows[0].id, windows[1].id);
        let feed = format_windows_feed(&windows).unwrap();
        assert_eq!(parse_windows_feed(&feed).unwrap(), windows);
        // Fold collision: hi/lo swapped addresses fold equal.
        let collide = r#"[
          {"address":"0x0000000100000002","title":"A","mapped":true,"hidden":false,"focusHistoryID":0},
          {"address":"0x0000000200000001","title":"B","mapped":true,"hidden":false,"focusHistoryID":1}]"#;
        assert!(produce_windows(FeedSource::Hyprland, collide).is_err());
        assert!(produce_windows(FeedSource::Hyprland, "{}").is_err());
    }

    #[test]
    fn titles_sanitize_truncate_and_skip_empty() {
        assert_eq!(sanitize_title("  a\t\tb\n c  ").as_deref(), Some("a b c"));
        assert_eq!(sanitize_title("\t\n"), None);
        let long = "é".repeat(400); // 800 bytes
        let cut = sanitize_title(&long).unwrap();
        assert!(cut.len() <= MAX_TITLE_BYTES);
        assert!(cut.chars().all(|c| c == 'é'));
        let windows = produce_windows(FeedSource::Wmctrl, "0x10 0 host \n0x11 0 host Real\n");
        // Empty title after host is a malformed wmctrl line.
        assert!(windows.is_err());
    }

    #[test]
    fn json_parser_bounds_and_escapes() {
        let ok = parse_json(r#"{"a":"é\ud83d\ude00","b":[1,-2.5e3,true,null]}"#).unwrap();
        assert_eq!(ok.get("a").and_then(Json::as_str), Some("é😀"));
        assert!(parse_json(&"[".repeat(MAX_JSON_DEPTH + 2)).is_err());
        assert!(parse_json(r#"{"a":1} trailing"#).is_err());
        assert!(parse_json(r#""\ud800""#).is_err());
        assert!(parse_json("\"\u{0001}\"").is_err());
    }

    #[test]
    fn json_long_strings_and_wide_objects_parse() {
        // Regression for the O(n^2) string decode and
        // duplicate-key scan: a long multibyte string and a
        // wide object must parse exactly (and duplicates in
        // a wide object still refuse).
        let long = "é😀a".repeat(20_000);
        let text = format!("{{\"title\":\"{long}\"}}");
        let parsed = parse_json(&text).unwrap();
        assert_eq!(
            parsed.get("title").and_then(Json::as_str),
            Some(long.as_str())
        );
        let mut wide = String::from("{");
        for i in 0..5_000 {
            if i > 0 {
                wide.push(',');
            }
            wide.push_str(&format!("\"k{i}\":{i}"));
        }
        wide.push('}');
        let parsed = parse_json(&wide).unwrap();
        assert_eq!(parsed.get("k4999").and_then(Json::as_u64), Some(4999));
        let dup = wide.replace("\"k4999\":4999", "\"k0\":4999");
        assert!(parse_json(&dup)
            .unwrap_err()
            .contains("duplicate object key"));
    }

    #[test]
    fn feed_write_is_atomic_and_refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-feed-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let feed = dir.join("windows.feed");
        let windows = vec![GuestWindow {
            id: 7,
            title: "Editor".into(),
            focused: true,
        }];
        write_windows_feed(&feed, &windows).unwrap();
        let text = std::fs::read_to_string(&feed).unwrap();
        assert_eq!(parse_windows_feed(&text).unwrap(), windows);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&feed).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let link = dir.join("link.feed");
            std::os::unix::fs::symlink(&feed, &link).unwrap();
            assert!(write_windows_feed(&link, &windows).is_err());
        }
        // No temp litter left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("crabby-tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof89_tests {
    use super::*;
    #[test]
    fn proof89_feed_format_and_sanitize_format_chars() {
        let evil = vec![GuestWindow {
            id: 1,
            title: "Evil\u{1b}[2K\u{202e}".into(),
            focused: false,
        }];
        assert!(format_windows_feed(&evil).is_err());
        let out = produce_windows(
            FeedSource::Wmctrl,
            "0x03e00003  0 host Evil\u{202e}\u{2060}Title\n",
        )
        .unwrap();
        assert_eq!(out.len(), 1);
        assert!(
            !out[0].title.contains('\u{202e}') && !out[0].title.contains('\u{2060}'),
            "sanitized title kept format chars: {:?}",
            out[0].title
        );
    }
}
