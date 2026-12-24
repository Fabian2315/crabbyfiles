//! Language Server Protocol client (LSP 3.17 subset), pure Rust.
//!
//! The editor previously had no language-server support at all:
//! highlighting/outline are lexical. This module is a real client
//! for an external server process the user opts into
//! (`CRABBY_EDIT_LSP=<command...>` in the binary; nothing is
//! spawned by default and no server is bundled or downloaded).
//!
//! Implemented honestly:
//! - JSON-RPC 2.0 over `Content-Length` framing (own bounded JSON
//!   parser/serializer, no new dependencies), incremental decode.
//! - `initialize`/`initialized` handshake advertising only what
//!   this client actually does: document sync (see below),
//!   `didSave`,
//!   publish-diagnostics, hover (plaintext/markdown), completion
//!   (no snippet support claimed), definition with link support,
//!   find-all-references, rename (with prepareRename), document
//!   + range formatting, code actions (quick fix / refactor /
//!   source, inline edits only — no resolve), semantic tokens
//!   (full document, standard legend), execute-command for a
//!   user-picked code action, `workspace/configuration` (answered
//!   with nulls: we have no settings to give), UTF-16 positions.
//! - `textDocument/didOpen|didChange|didClose|didSave` with
//!   per-document version tracking; unchanged text is not resent.
//!   Sync follows the server's declared `textDocumentSync`
//!   kind (static capability or a dynamic
//!   `textDocument/didChange` registration's `syncKind`):
//!   incremental (`change: 2`) sends one range edit computed by
//!   common-prefix/suffix diff at char boundaries with UTF-16
//!   positions, full (`change: 1`, or undeclared) sends the
//!   whole document, and none (`change: 0`) sends no
//!   `didChange` at all. A change with no common prefix or
//!   suffix falls back to a full-text change event, which is
//!   valid in incremental mode too. (Sync kind is declared by
//!   the server, not advertised by the client; there is no
//!   client `change` capability field to set.)
//! - `textDocument/publishDiagnostics` stored per URI.
//! - `textDocument/hover`, `textDocument/completion`,
//!   `textDocument/definition` requests with a caller timeout
//!   (`$/cancelRequest` on expiry) and tolerant result parsing
//!   (MarkupContent/MarkedString/array hovers, CompletionList or
//!   bare arrays, Location/LocationLink/array definitions).
//! - `textDocument/references` (Shift+F12 in the binary): the
//!   declaration is included, results are sorted by file/line and
//!   de-duplicated (servers may return either in any order, with
//!   repeats), and capped at [`MAX_REFERENCE_LOCATIONS`] with the
//!   truncation reported to the caller instead of hidden. Gated
//!   on the server actually offering references (static
//!   `referencesProvider` or a dynamic registration), like
//!   formatting — a server that never offered it is not asked.
//! - `textDocument/formatting` / `textDocument/rangeFormatting`
//!   (Shift+Alt+F in the binary: selection formats the range, no
//!   selection the document). Returned `TextEdit[]` is applied
//!   atomically by [`apply_text_edits`]: every range is validated
//!   strictly against the current text (in-bounds, not inside a
//!   surrogate pair, non-overlapping) before anything changes, so
//!   a malformed edit set mutates nothing; CRLF/CR in `newText`
//!   normalises to the document's LF model. Whether the server
//!   offers formatting is read from its static capabilities or a
//!   dynamic `client/registerCapability` registration (tracked,
//!   and dropped on unregister) — the request is not sent to a
//!   server that never offered it.
//! - `textDocument/prepareRename` + `textDocument/rename`
//!   (F2 in the binary): gated on the server offering rename
//!   (static `renameProvider` or dynamic registration);
//!   prepareRename is only asked when the server says it
//!   supports it (`prepareProvider`), and its range/placeholder
//!   seed the prompt. A null prepare result means "not
//!   renameable here" and no prompt opens. The returned
//!   `WorkspaceEdit` is parsed strictly by
//!   [`parse_workspace_edit`]: both `changes` and
//!   `documentChanges` text edits (annotated edits included;
//!   annotations themselves are not honoured — the rename is
//!   user-initiated and every edit is shown as a dirty tab),
//!   merged per URI and capped; `documentChanges` document
//!   versions are captured (conflicting or malformed versions
//!   refuse the whole edit) so the binary can refuse an edit
//!   computed against a stale document version. Resource
//!   operations
//!   (create/rename/delete file) are refused by name, never
//!   half-applied: no `resourceOperations` are advertised, so
//!   a server sending them is out of contract. The binary
//!   validates the whole edit against every affected file
//!   before mutating any tab (all-or-nothing), opens closed
//!   files as tabs instead of writing them silently, and
//!   leaves every touched tab dirty for the user to save —
//!   rename never writes to disk by itself.
//! - Server-to-client requests: `workspace/configuration`,
//!   `window/workDoneProgress/create` and capability
//!   register/unregister are acknowledged; `workspace/applyEdit`
//!   is refused with `applied: false` (edits are not applied
//!   silently); anything else gets MethodNotFound.
//! - UTF-16 code-unit position <-> byte offset conversion and
//!   `file://` URI percent-encoding/decoding.
//!
//! - `textDocument/codeAction` (Ctrl+. in the binary): bare
//!   commands and code-action literals, diagnostics in the
//!   requested range sent as context, disabled/preferred
//!   honoured, titles sanitised and the list capped with
//!   skipped/truncated counts reported. The chosen action's
//!   edit goes through the same all-or-nothing tab validation
//!   as rename (dirty tabs, never written silently), then its
//!   command, if any, runs via `workspace/executeCommand` —
//!   only for an action the user explicitly picked, and only
//!   when the server offered execute-command.
//! - `textDocument/semanticTokens/full`: the server legend
//!   (static provider options or a dynamic registration) is
//!   remapped onto the standard token types/modifiers;
//!   non-standard types are dropped with delta positions kept
//!   exact, and the binary paints the tokens over the lexical
//!   highlighting, refreshed debounced after edits.
//!
//! Not implemented (not advertised): code-action resolve,
//! semantic-token range/delta requests, server-initiated
//! workspace edits
//! (`workspace/applyEdit` is still refused; only edits the user
//! asked for — formatting, rename, a picked code action —
//! are applied, in memory),
//! resource operations in rename edits, watched-files, snippet
//! completion items, on-type formatting.
//! Requests are synchronous-with-timeout from the caller's point
//! of view; diagnostics/notifications are drained non-blockingly
//! via [`LspClient::poll`].

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::Language;

/// Largest single JSON-RPC message accepted from a server.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// Deepest JSON nesting accepted from a server.
const MAX_JSON_DEPTH: usize = 128;

// ------------------------------------------------------------------ JSON

/// Minimal JSON value: enough for JSON-RPC, bounded on parse.
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

// Iterative Clone/PartialEq/Drop and depth-guarded Debug:
// the enum is public, so a host-built deep value must not
// overflow the stack when cloned, compared, formatted, or
// dropped (server-parsed values are depth-capped).
impl Clone for Json {
    fn clone(&self) -> Json {
        let mut stack: Vec<(&Json, bool)> = vec![(self, false)];
        let mut done: Vec<Json> = Vec::new();
        while let Some((value, visited)) = stack.pop() {
            match value {
                Json::Null => done.push(Json::Null),
                Json::Bool(b) => done.push(Json::Bool(*b)),
                Json::Num(n) => done.push(Json::Num(*n)),
                Json::Str(s) => done.push(Json::Str(s.clone())),
                Json::Array(items) => {
                    if visited {
                        let children = done.split_off(done.len() - items.len());
                        done.push(Json::Array(children));
                    } else {
                        stack.push((value, true));
                        for item in items.iter().rev() {
                            stack.push((item, false));
                        }
                    }
                }
                Json::Object(entries) => {
                    if visited {
                        let values = done.split_off(done.len() - entries.len());
                        let cloned = entries.iter().map(|(k, _)| k.clone()).zip(values).collect();
                        done.push(Json::Object(cloned));
                    } else {
                        stack.push((value, true));
                        for (_, item) in entries.iter().rev() {
                            stack.push((item, false));
                        }
                    }
                }
            }
        }
        done.pop().unwrap_or(Json::Null)
    }
}
impl PartialEq for Json {
    fn eq(&self, other: &Json) -> bool {
        let mut stack: Vec<(&Json, &Json)> = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            match (a, b) {
                (Json::Null, Json::Null) => {}
                (Json::Bool(x), Json::Bool(y)) if x == y => {}
                (Json::Num(x), Json::Num(y)) if x == y => {}
                (Json::Str(x), Json::Str(y)) if x == y => {}
                (Json::Array(xs), Json::Array(ys)) if xs.len() == ys.len() => {
                    stack.extend(xs.iter().zip(ys.iter()));
                }
                (Json::Object(xs), Json::Object(ys)) if xs.len() == ys.len() => {
                    for ((kx, vx), (ky, vy)) in xs.iter().zip(ys.iter()) {
                        if kx != ky {
                            return false;
                        }
                        stack.push((vx, vy));
                    }
                }
                _ => return false,
            }
        }
        true
    }
}
impl std::fmt::Debug for Json {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        thread_local! {
            static DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        }
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
            }
        }
        let depth = DEPTH.with(|d| {
            let depth = d.get();
            d.set(depth + 1);
            depth
        });
        let _guard = Guard;
        if depth >= 64 {
            return f.write_str("\u{2026}");
        }
        match self {
            Json::Null => f.write_str("Null"),
            Json::Bool(b) => f.debug_tuple("Bool").field(b).finish(),
            Json::Num(n) => f.debug_tuple("Num").field(n).finish(),
            Json::Str(s) => f.debug_tuple("Str").field(s).finish(),
            Json::Array(items) => f.debug_tuple("Array").field(items).finish(),
            Json::Object(entries) => f.debug_tuple("Object").field(entries).finish(),
        }
    }
}
impl Drop for Json {
    fn drop(&mut self) {
        let mut stack: Vec<Json> = Vec::new();
        match self {
            Json::Array(items) => stack.append(items),
            Json::Object(entries) => stack.extend(entries.drain(..).map(|(_, v)| v)),
            _ => {}
        }
        while let Some(mut value) = stack.pop() {
            match &mut value {
                Json::Array(items) => stack.append(items),
                Json::Object(entries) => stack.extend(entries.drain(..).map(|(_, v)| v)),
                _ => {}
            }
        }
    }
}

impl Json {
    pub fn obj(fields: Vec<(&str, Json)>) -> Json {
        Json::Object(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        // Strict: fractional or out-of-range numbers are not
        // integers; truncating them (id 1.5 -> 1, severity
        // 2.9 -> 2) would act on a value the server never sent.
        match self {
            Json::Num(n)
                if n.is_finite()
                    && n.fract() == 0.0
                    && *n >= i64::MIN as f64
                    // Exclusive upper bound is exactly 2^63:
                    // admitting it would saturate to i64::MAX, a
                    // value the server never sent.
                    && *n < -(i64::MIN as f64) =>
            {
                Some(*n as i64)
            }
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }

    pub fn parse(text: &str) -> Result<Json, String> {
        let bytes = text.as_bytes();
        let mut pos = 0usize;
        let value = parse_value(bytes, &mut pos, 0)?;
        skip_ws(bytes, &mut pos);
        if pos != bytes.len() {
            return Err(format!("trailing data at byte {pos}"));
        }
        Ok(value)
    }

    pub fn to_string_compact(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        // Iterative: forged deep values must not overflow.
        enum Work<'a> {
            Value(&'a Json),
            Close(char),
            Comma,
            Key(&'a str),
        }
        let mut stack: Vec<Work> = vec![Work::Value(self)];
        while let Some(work) = stack.pop() {
            match work {
                Work::Comma => out.push(','),
                Work::Close(ch) => out.push(ch),
                Work::Key(k) => {
                    write_json_string(k, out);
                    out.push(':');
                }
                Work::Value(value) => match value {
                    Json::Null => out.push_str("null"),
                    Json::Bool(true) => out.push_str("true"),
                    Json::Bool(false) => out.push_str("false"),
                    Json::Num(n) => {
                        if !n.is_finite() {
                            // Never emit `inf`/`NaN`: that is not
                            // JSON and would corrupt the frame.
                            out.push_str("null");
                        } else if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                            out.push_str(&format!("{}", *n as i64));
                        } else {
                            out.push_str(&format!("{n}"));
                        }
                    }
                    Json::Str(s) => write_json_string(s, out),
                    Json::Array(items) => {
                        out.push('[');
                        stack.push(Work::Close(']'));
                        for (i, item) in items.iter().enumerate().rev() {
                            stack.push(Work::Value(item));
                            if i > 0 {
                                stack.push(Work::Comma);
                            }
                        }
                    }
                    Json::Object(fields) => {
                        out.push('{');
                        stack.push(Work::Close('}'));
                        for (i, (k, v)) in fields.iter().enumerate().rev() {
                            stack.push(Work::Value(v));
                            stack.push(Work::Key(k));
                            if i > 0 {
                                stack.push(Work::Comma);
                            }
                        }
                    }
                },
            }
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn parse_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<Json, String> {
    if depth > MAX_JSON_DEPTH {
        return Err("JSON nested too deeply".into());
    }
    skip_ws(bytes, pos);
    let Some(&b) = bytes.get(*pos) else {
        return Err("unexpected end of JSON".into());
    };
    match b {
        b'{' => {
            *pos += 1;
            let mut fields = Vec::new();
            skip_ws(bytes, pos);
            if bytes.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(Json::Object(fields));
            }
            loop {
                skip_ws(bytes, pos);
                let key = match &mut parse_value(bytes, pos, depth + 1)? {
                    Json::Str(s) => std::mem::take(s),
                    _ => return Err("object key is not a string".into()),
                };
                skip_ws(bytes, pos);
                if bytes.get(*pos) != Some(&b':') {
                    return Err("expected ':' in object".into());
                }
                *pos += 1;
                let value = parse_value(bytes, pos, depth + 1)?;
                fields.push((key, value));
                skip_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        return Ok(Json::Object(fields));
                    }
                    _ => return Err("expected ',' or '}' in object".into()),
                }
            }
        }
        b'[' => {
            *pos += 1;
            let mut items = Vec::new();
            skip_ws(bytes, pos);
            if bytes.get(*pos) == Some(&b']') {
                *pos += 1;
                return Ok(Json::Array(items));
            }
            loop {
                items.push(parse_value(bytes, pos, depth + 1)?);
                skip_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => {
                        *pos += 1;
                        return Ok(Json::Array(items));
                    }
                    _ => return Err("expected ',' or ']' in array".into()),
                }
            }
        }
        b'"' => Ok(Json::Str(parse_json_string(bytes, pos)?)),
        b't' => parse_literal(bytes, pos, "true", Json::Bool(true)),
        b'f' => parse_literal(bytes, pos, "false", Json::Bool(false)),
        b'n' => parse_literal(bytes, pos, "null", Json::Null),
        b'-' | b'0'..=b'9' => parse_number(bytes, pos),
        _ => Err(format!("unexpected byte {b:#x} in JSON")),
    }
}

fn parse_literal(bytes: &[u8], pos: &mut usize, lit: &str, value: Json) -> Result<Json, String> {
    if bytes[*pos..].starts_with(lit.as_bytes()) {
        *pos += lit.len();
        Ok(value)
    } else {
        Err(format!("invalid literal, expected {lit}"))
    }
}

fn parse_number(bytes: &[u8], pos: &mut usize) -> Result<Json, String> {
    // Strict JSON number grammar: `-?(0|[1-9][0-9]*)(\.[0-9]+)?
    // ([eE][+-]?[0-9]+)?`. The lax scan this replaces accepted
    // `01`, `1.`, `-.5` and overflowed `1e999` to infinity,
    // which then poisoned positions and re-serialization.
    let start = *pos;
    let digit = |bytes: &[u8], pos: &usize| matches!(bytes.get(*pos), Some(b'0'..=b'9'));
    if bytes.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    match bytes.get(*pos) {
        Some(b'0') => *pos += 1,
        Some(b'1'..=b'9') => {
            while digit(bytes, pos) {
                *pos += 1;
            }
        }
        _ => return Err("bad number".into()),
    }
    if bytes.get(*pos) == Some(&b'.') {
        *pos += 1;
        if !digit(bytes, pos) {
            return Err("bad number: fraction needs digits".into());
        }
        while digit(bytes, pos) {
            *pos += 1;
        }
    }
    if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
        *pos += 1;
        if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        if !digit(bytes, pos) {
            return Err("bad number: exponent needs digits".into());
        }
        while digit(bytes, pos) {
            *pos += 1;
        }
    }
    let text = std::str::from_utf8(&bytes[start..*pos]).map_err(|_| "bad number")?;
    let value: f64 = text.parse().map_err(|_| format!("bad number {text:?}"))?;
    if !value.is_finite() {
        return Err(format!("number {text:?} is out of range"));
    }
    Ok(Json::Num(value))
}

fn parse_hex4(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > bytes.len() {
        return Err("truncated \\u escape".into());
    }
    let text = std::str::from_utf8(&bytes[*pos..*pos + 4]).map_err(|_| "bad \\u escape")?;
    let value = u32::from_str_radix(text, 16).map_err(|_| "bad \\u escape")?;
    *pos += 4;
    Ok(value)
}

fn parse_json_string(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    // Caller checked the opening quote.
    *pos += 1;
    let mut out = String::new();
    loop {
        let Some(&b) = bytes.get(*pos) else {
            return Err("unterminated string".into());
        };
        match b {
            b'"' => {
                *pos += 1;
                return Ok(out);
            }
            b'\\' => {
                *pos += 1;
                let esc = *bytes.get(*pos).ok_or("unterminated escape")?;
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let unit = parse_hex4(bytes, pos)?;
                        if (0xD800..0xDC00).contains(&unit) {
                            // High surrogate: a low one must
                            // follow immediately. An unpaired
                            // surrogate is malformed JSON for
                            // our purposes (proof24): degrading
                            // it to U+FFFD inserted a character
                            // the server never validly sent.
                            if !bytes[*pos..].starts_with(b"\\u") {
                                return Err("unpaired high surrogate in string".into());
                            }
                            *pos += 2;
                            let low = parse_hex4(bytes, pos)?;
                            if !(0xDC00..0xE000).contains(&low) {
                                return Err("unpaired high surrogate in string".into());
                            }
                            let cp = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                            out.push(char::from_u32(cp).ok_or("bad surrogate pair")?);
                        } else if (0xDC00..0xE000).contains(&unit) {
                            return Err("unpaired low surrogate in string".into());
                        } else {
                            out.push(char::from_u32(unit).ok_or("bad \\u escape")?);
                        }
                    }
                    _ => return Err("invalid string escape".into()),
                }
            }
            _ => {
                // Copy one UTF-8 scalar, validating only its
                // own bytes (lead-byte length, at most 4):
                // validating the whole remaining input per
                // character made long strings quadratic and
                // stalled the reader thread.
                let width = match b {
                    0x00..=0x7F => 1,
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF4 => 4,
                    _ => return Err("bad UTF-8".into()),
                };
                let end = (*pos + width).min(bytes.len());
                let rest = std::str::from_utf8(&bytes[*pos..end]).map_err(|_| "bad UTF-8")?;
                let ch = rest.chars().next().ok_or("unterminated string")?;
                if ch.len_utf8() != width {
                    return Err("bad UTF-8".into());
                }
                if (ch as u32) < 0x20 {
                    return Err("raw control character in string".into());
                }
                out.push(ch);
                *pos += ch.len_utf8();
            }
        }
    }
}

// ---------------------------------------------------------------- framing

/// Encode one JSON-RPC message with LSP `Content-Length` framing.
pub fn encode_frame(message: &Json) -> Vec<u8> {
    let body = message.to_string_compact();
    let mut out = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

/// Incremental decoder for the server's framed byte stream.
/// Partial headers/bodies are buffered across `push` calls.
#[derive(Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    /// Resume offset for the header-terminator search in
    /// the current partial frame (proof22: rescanning the
    /// partial header from byte 0 on every chunk made a
    /// trickled header quadratic).
    scan: usize,
    /// Parsed `(body_start, content_length)` for the
    /// current frame once its header is complete, so a
    /// trickled body does not re-parse the header either.
    header: Option<(usize, usize)>,
}

impl FrameDecoder {
    pub fn new() -> FrameDecoder {
        FrameDecoder::default()
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Json>, String> {
        self.buf.extend_from_slice(chunk);
        let mut messages = Vec::new();
        // Consume through a cursor and drain once at the end:
        // draining per frame memmoves the remaining tail every
        // time, which is quadratic on a chunk of many small
        // frames. On error the stream is desynchronised, so
        // the buffer is dropped rather than re-reported.
        let mut offset = 0usize;
        let mut outcome: Result<(), String> = Ok(());
        'frames: loop {
            let available_len = self.buf.len() - offset;
            if available_len == 0 {
                self.scan = 0;
                self.header = None;
                break;
            }
            let (body_start, len) = match (offset, self.header) {
                (0, Some(cached)) => cached,
                _ => {
                    // Only the first 64 KiB can be a header; do
                    // not rescan a whole buffered body per chunk,
                    // and resume where the last search stopped
                    // (minus the 3 bytes a terminator could
                    // span).
                    let search_start = if offset == 0 {
                        self.scan.min(available_len)
                    } else {
                        0
                    };
                    let search_end = available_len.min(64 * 1024 + 4);
                    let found = if search_start < search_end {
                        find_header_end(&self.buf[offset + search_start..offset + search_end])
                            .map(|i| search_start + i)
                    } else {
                        None
                    };
                    let Some(header_end) = found else {
                        if available_len > 64 * 1024 {
                            outcome = Err("LSP header exceeds 64 KiB without terminator".into());
                        } else {
                            self.scan = available_len.saturating_sub(3);
                            self.header = None;
                        }
                        break 'frames;
                    };
                    let header = match std::str::from_utf8(&self.buf[offset..offset + header_end]) {
                        Ok(header) => header.to_string(),
                        Err(_) => {
                            outcome = Err("LSP header is not UTF-8".into());
                            break 'frames;
                        }
                    };
                    let mut content_length: Option<usize> = None;
                    let mut malformed: Option<String> = None;
                    for line in header.split("\r\n") {
                        if line.is_empty() {
                            continue;
                        }
                        let Some((name, value)) = line.split_once(':') else {
                            malformed = Some("malformed LSP header line".into());
                            break;
                        };
                        if name.trim().eq_ignore_ascii_case("content-length") {
                            if content_length.is_some() {
                                malformed = Some("duplicate Content-Length header".into());
                                break;
                            }
                            let value = value.trim();
                            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                                malformed = Some("bad Content-Length header".into());
                                break;
                            }
                            match value.parse::<usize>() {
                                Ok(parsed) => content_length = Some(parsed),
                                Err(_) => {
                                    malformed = Some("bad Content-Length header".into());
                                    break;
                                }
                            }
                        }
                        // Content-Type and anything else: ignored per spec.
                    }
                    if let Some(e) = malformed {
                        outcome = Err(e);
                        break 'frames;
                    }
                    let Some(len) = content_length else {
                        outcome = Err("missing Content-Length header".into());
                        break 'frames;
                    };
                    if len > MAX_MESSAGE_BYTES {
                        outcome = Err(format!("LSP message of {len} bytes exceeds cap"));
                        break 'frames;
                    }
                    (header_end + 4, len)
                }
            };
            if available_len < body_start + len {
                // Wait for the rest of the body; cache the
                // parsed header for the next chunk. The
                // values are frame-relative, so they stay
                // correct after the drain below.
                self.header = Some((body_start, len));
                self.scan = 0;
                break;
            }
            let body = match std::str::from_utf8(
                &self.buf[offset + body_start..offset + body_start + len],
            ) {
                Ok(body) => body.to_string(),
                Err(_) => {
                    outcome = Err("LSP message body is not UTF-8".into());
                    break;
                }
            };
            match Json::parse(&body) {
                Ok(message) => messages.push(message),
                Err(e) => {
                    outcome = Err(e);
                    break;
                }
            }
            offset += body_start + len;
            self.header = None;
            self.scan = 0;
        }
        match outcome {
            Ok(()) => {
                self.buf.drain(..offset);
                Ok(messages)
            }
            Err(e) => {
                self.buf.clear();
                self.scan = 0;
                self.header = None;
                Err(e)
            }
        }
    }
}
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

// ------------------------------------------------------------------ types

/// LSP position: zero-based line, zero-based UTF-16 code-unit column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    pub line: u32,
    pub character: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub start: Position,
    pub end: Position,
}

impl Position {
    fn to_json(self) -> Json {
        Json::obj(vec![
            ("line", Json::Num(self.line as f64)),
            ("character", Json::Num(self.character as f64)),
        ])
    }
    fn from_json(value: &Json) -> Option<Position> {
        // Strict: negative, fractional or >u32::MAX positions
        // are malformed, not coerced — coercing would apply a
        // server edit at a wrong offset instead of refusing
        // the edit set.
        fn field(value: &Json, key: &str) -> Option<u32> {
            match value.get(key)? {
                Json::Num(n)
                    if n.is_finite() && n.fract() == 0.0 && *n >= 0.0 && *n <= u32::MAX as f64 =>
                {
                    Some(*n as u32)
                }
                _ => None,
            }
        }
        Some(Position {
            line: field(value, "line")?,
            character: field(value, "character")?,
        })
    }
}

impl Range {
    fn to_json(self) -> Json {
        Json::obj(vec![
            ("start", self.start.to_json()),
            ("end", self.end.to_json()),
        ])
    }
    fn from_json(value: &Json) -> Option<Range> {
        Some(Range {
            start: Position::from_json(value.get("start")?)?,
            end: Position::from_json(value.get("end")?)?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Error = 1,
    Warning = 2,
    Information = 3,
    Hint = 4,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Error => "Error",
            Severity::Warning => "Warning",
            Severity::Information => "Info",
            Severity::Hint => "Hint",
        }
    }
    fn from_i64(n: i64) -> Severity {
        match n {
            2 => Severity::Warning,
            3 => Severity::Information,
            4 => Severity::Hint,
            // Spec: omitted severity reads as Error; unknown values
            // are treated the same rather than dropped.
            _ => Severity::Error,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Diagnostic {
    pub range: Range,
    pub severity: Severity,
    pub code: Option<String>,
    pub source: Option<String>,
    pub message: String,
}

/// Characters that must never reach the UI from a server:
/// controls, bidi overrides/isolates and marks, zero-width
/// and word-joiner/format characters, and the BOM. A hostile
/// or compromised server must not be able to spoof labels,
/// reorder displayed text, or hide characters in it.
fn is_display_hostile(c: char) -> bool {
    // The crate-wide canonical set (proof9): the local copy
    // missed soft hyphen, deprecated formats, tag chars,
    // Egyptian format controls, specials and noncharacters.
    crate::unicode_audit::is_display_hostile(c)
}

/// Single-line server display text, capped in chars.
fn sanitize_display(text: &str, cap: usize) -> String {
    text.chars()
        .map(|c| if is_display_hostile(c) { ' ' } else { c })
        .take(cap)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Multi-line server display text (hover, diagnostic
/// messages): newlines/tabs survive, hostile format
/// characters do not; capped in chars.
fn sanitize_multiline(text: &str, cap: usize) -> String {
    text.chars()
        .map(|c| {
            if c == '\n' || c == '\t' {
                c
            } else if is_display_hostile(c) {
                ' '
            } else {
                c
            }
        })
        .take(cap)
        .collect()
}

impl Diagnostic {
    fn from_json(value: &Json) -> Option<Diagnostic> {
        let range = Range::from_json(value.get("range")?)?;
        if range.end < range.start {
            return None;
        }
        // Capped/sanitised: diagnostics are painted and the
        // overlapping ones are sent back as code-action
        // context, so an unbounded message is both a display
        // and an amplification problem.
        let message = sanitize_multiline(value.get("message")?.as_str()?, 4096);
        let severity = value
            .get("severity")
            .and_then(Json::as_i64)
            .map(Severity::from_i64)
            .unwrap_or(Severity::Error);
        let code = match value.get("code") {
            Some(Json::Str(s)) => Some(sanitize_display(s, 256)),
            Some(Json::Num(_)) => value
                .get("code")
                .and_then(Json::as_i64)
                .map(|n| n.to_string()),
            _ => None,
        }
        .filter(|c| !c.is_empty());
        Some(Diagnostic {
            range,
            severity,
            code,
            source: value
                .get("source")
                .and_then(Json::as_str)
                .map(|s| sanitize_display(s, 256))
                .filter(|s| !s.is_empty()),
            message,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Hover {
    pub text: String,
    pub range: Option<Range>,
}

/// Parse a `textDocument/hover` result (null, MarkupContent,
/// MarkedString, or an array of MarkedStrings).
pub fn parse_hover(result: &Json) -> Option<Hover> {
    if result.is_null() {
        return None;
    }
    let contents = result.get("contents")?;
    // Capped in total: a hover is a tooltip, not a document;
    // joining an unbounded array of unbounded strings cloned
    // the whole response a second time.
    const MAX_HOVER_CHARS: usize = 65_536;
    let text = match contents {
        Json::Str(s) => sanitize_multiline(s, MAX_HOVER_CHARS),
        Json::Array(items) => {
            let mut out = String::new();
            let mut out_chars = 0usize;
            for item in items {
                let part = match item {
                    Json::Str(s) => Some(s.as_str()),
                    other => other.get("value").and_then(Json::as_str),
                };
                let Some(part) = part else { continue };
                if !out.is_empty() {
                    out.push_str("\n\n");
                    out_chars += 2;
                }
                let remaining = MAX_HOVER_CHARS.saturating_sub(out_chars);
                if remaining == 0 {
                    break;
                }
                let cleaned = sanitize_multiline(part, remaining);
                out_chars += cleaned.chars().count();
                out.push_str(&cleaned);
            }
            out
        }
        other => sanitize_multiline(other.get("value")?.as_str()?, MAX_HOVER_CHARS),
    };
    if text.trim().is_empty() {
        return None;
    }
    Some(Hover {
        text,
        range: result.get("range").and_then(Range::from_json),
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct CompletionItem {
    pub label: String,
    pub detail: Option<String>,
    /// Text to insert: `textEdit.newText`, else `insertText`,
    /// else the label. Snippet syntax is not advertised, so this
    /// is plain text.
    pub insert_text: String,
    pub kind: Option<i64>,
    /// Range `insert_text` replaces, from `textEdit`: the
    /// plain `range`, or an InsertReplaceEdit's `replace`
    /// range. `None` when the item carried no `textEdit`
    /// (accept then replaces the current word). Carried
    /// rather than discarded (proof24): items differing
    /// only by range are different edits.
    pub edit_range: Option<Range>,
    /// An InsertReplaceEdit's `insert` range, when present
    /// (`edit_range` then holds its `replace` range).
    pub insert_range: Option<Range>,
}

/// Most completion items kept from one response.
pub const MAX_COMPLETION_ITEMS: usize = 4096;

/// Most diagnostics retained across all URIs combined.
pub const MAX_TOTAL_DIAGNOSTICS: usize = 16_384;

/// Parse a `textDocument/completion` result: bare array or
/// CompletionList. Returns items plus the `isIncomplete` flag.
/// Capped: labels/details are display text (sanitised and
/// length-capped), and an item whose insert text is absurdly
/// large is skipped whole rather than truncated into
/// different code.
pub fn parse_completion(result: &Json) -> (Vec<CompletionItem>, bool) {
    let (items, incomplete) = match result {
        Json::Array(items) => (items.as_slice(), false),
        Json::Object(_) => (
            result.get("items").and_then(Json::as_array).unwrap_or(&[]),
            matches!(result.get("isIncomplete"), Some(Json::Bool(true))),
        ),
        _ => return (Vec::new(), false),
    };
    let mut parsed = Vec::new();
    for item in items {
        if parsed.len() >= MAX_COMPLETION_ITEMS {
            break;
        }
        let Some(raw_label) = item.get("label").and_then(Json::as_str) else {
            continue;
        };
        let label = sanitize_display(raw_label, 512);
        if label.is_empty() {
            continue;
        }
        // Unhonourable items are skipped whole (proof15):
        // snippet format (2, or anything malformed — plain
        // text is 1/absent) would insert literal `$1`
        // placeholders, and additionalTextEdits would be
        // silently dropped (the import never lands). The
        // client does not advertise either capability.
        if let Some(format) = item.get("insertTextFormat") {
            if format.as_i64() != Some(1) {
                continue;
            }
        }
        if let Some(edits) = item.get("additionalTextEdits") {
            match edits.as_array() {
                Some(edits) if edits.is_empty() => {}
                _ => continue,
            }
        }
        // Likewise (proof24): a `command` would never run
        // (the auto-import half of accepting the item), and
        // insertTextMode 2 (adjustIndentation) is not
        // honoured — mode 1/absent (asIs) only. Empty/absent
        // command carries nothing to drop.
        if let Some(command) = item.get("command") {
            let empty = match command {
                Json::Null => true,
                Json::Str(s) => s.is_empty(),
                Json::Array(items) => items.is_empty(),
                Json::Object(fields) => fields.is_empty(),
                _ => false,
            };
            if !empty {
                continue;
            }
        }
        if let Some(mode) = item.get("insertTextMode") {
            if mode.as_i64() != Some(1) {
                continue;
            }
        }
        // textEdit is validated whole and its range(s)
        // carried: a malformed edit (non-object, missing
        // newText, missing/reversed range) presented as a
        // plain insert would replace the wrong span.
        let mut edit_range: Option<Range> = None;
        let mut insert_range: Option<Range> = None;
        let mut text_edit_text: Option<&str> = None;
        if let Some(edit) = item.get("textEdit") {
            if !matches!(edit, Json::Object(_)) {
                continue;
            }
            let Some(new_text) = edit.get("newText").and_then(Json::as_str) else {
                continue;
            };
            text_edit_text = Some(new_text);
            let valid_range = |value: Option<&Json>| -> Option<Range> {
                let range = Range::from_json(value?)?;
                (range.end >= range.start).then_some(range)
            };
            match (edit.get("range"), edit.get("insert"), edit.get("replace")) {
                (Some(range), None, None) => {
                    let Some(range) = valid_range(Some(range)) else {
                        continue;
                    };
                    edit_range = Some(range);
                }
                (None, Some(insert), Some(replace)) => {
                    let (Some(insert), Some(replace)) =
                        (valid_range(Some(insert)), valid_range(Some(replace)))
                    else {
                        continue;
                    };
                    insert_range = Some(insert);
                    edit_range = Some(replace);
                }
                _ => continue,
            }
        }
        // Fallback is the sanitised label: inserting the raw
        // label put exactly the bidi/format characters the
        // display hid into the document.
        let insert_text: &str = text_edit_text
            .or_else(|| item.get("insertText").and_then(Json::as_str))
            .unwrap_or(&label);
        if insert_text.len() > 65_536 {
            continue;
        }
        let insert_text = insert_text.to_string();
        parsed.push(CompletionItem {
            label,
            detail: item
                .get("detail")
                .and_then(Json::as_str)
                .map(|d| sanitize_display(d, 1024))
                .filter(|d| !d.is_empty()),
            insert_text,
            kind: item.get("kind").and_then(Json::as_i64),
            edit_range,
            insert_range,
        });
    }
    (parsed, incomplete)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Location {
    pub uri: String,
    pub range: Range,
}

/// Parse a `textDocument/definition` result: null, one Location,
/// a LocationLink, or an array mixing both.
pub fn parse_locations(result: &Json) -> Vec<Location> {
    fn one(value: &Json) -> Option<Location> {
        let (uri, range) = if let (Some(uri), Some(range)) = (
            value.get("uri").and_then(Json::as_str),
            value.get("range").and_then(Range::from_json),
        ) {
            (uri, range)
        } else {
            let uri = value.get("targetUri")?.as_str()?;
            let range = value
                .get("targetSelectionRange")
                .and_then(Range::from_json)
                .or_else(|| value.get("targetRange").and_then(Range::from_json))?;
            (uri, range)
        };
        // Reversed ranges and absurd URIs are malformed, not
        // locations to jump to.
        if uri.is_empty() || uri.len() > 8192 || range.end < range.start {
            return None;
        }
        Some(Location {
            uri: uri.to_string(),
            range,
        })
    }
    // Capped at parse time so a huge result is not cloned and
    // sorted whole before the caller's truncation; callers
    // that report truncation look at the raw array length.
    match result {
        Json::Array(items) => items
            .iter()
            .filter_map(one)
            .take(MAX_REFERENCE_LOCATIONS)
            .collect(),
        Json::Null => Vec::new(),
        other => one(other).into_iter().collect(),
    }
}

/// Most reference locations kept from one response; a symbol used
/// more often than this is reported as truncated, not silently
/// trimmed (the panel would otherwise claim completeness).
pub const MAX_REFERENCE_LOCATIONS: usize = 10_000;

/// Sort locations by file, then position, and drop exact
/// duplicates. Reference results arrive in server order, which
/// is often discovery order with repeats; a stable file/line
/// order is what a reader scanning the list expects.
pub fn normalize_locations(locations: &mut Vec<Location>) {
    locations.sort_by(|a, b| {
        a.uri
            .cmp(&b.uri)
            .then(a.range.start.line.cmp(&b.range.start.line))
            .then(a.range.start.character.cmp(&b.range.start.character))
            .then(a.range.end.line.cmp(&b.range.end.line))
            .then(a.range.end.character.cmp(&b.range.end.character))
    });
    locations.dedup();
}

/// One LSP `TextEdit`: replace `range` with `new_text`.
#[derive(Clone, Debug, PartialEq)]
pub struct TextEdit {
    pub range: Range,
    pub new_text: String,
}

/// Most edits accepted from one formatting response; a server
/// returning more than this is treated as broken, not obeyed.
pub const MAX_TEXT_EDITS: usize = 100_000;
/// Most replacement text (bytes) accepted in one edit set.
/// The edit count alone allowed 100k multi-megabyte
/// replacements to be cloned and then built into a result
/// string without bound.
pub const MAX_TEXT_EDIT_BYTES: usize = 16 * 1024 * 1024;

/// Parse a formatting result: `null` (no changes) or `TextEdit[]`.
/// Unlike the read-only result parsers above this is strict — one
/// malformed entry fails the whole set, because applying a subset
/// of a formatter's edits would corrupt the document.
pub fn parse_text_edits(result: &Json) -> Result<Vec<TextEdit>, String> {
    if result.is_null() {
        return Ok(Vec::new());
    }
    let items = result
        .as_array()
        .ok_or("formatting result is not an array of text edits")?;
    if items.len() > MAX_TEXT_EDITS {
        return Err(format!(
            "formatting returned {} edits, over the {MAX_TEXT_EDITS} cap",
            items.len()
        ));
    }
    parse_text_edit_items(items)
}

/// Strict `TextEdit[]` items (shared by formatting and rename).
fn parse_text_edit_items(items: &[Json]) -> Result<Vec<TextEdit>, String> {
    if items.len() > MAX_TEXT_EDITS {
        return Err(format!(
            "{} text edits, over the {MAX_TEXT_EDITS} cap",
            items.len()
        ));
    }
    let mut total_bytes = 0usize;
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let range = item
            .get("range")
            .and_then(Range::from_json)
            .ok_or_else(|| format!("text edit {i} has no valid range"))?;
        if range.end < range.start {
            return Err(format!("text edit {i} ends before it starts"));
        }
        let new_text = item
            .get("newText")
            .and_then(Json::as_str)
            .ok_or_else(|| format!("text edit {i} has no newText"))?;
        total_bytes = total_bytes
            .checked_add(new_text.len())
            .filter(|total| *total <= MAX_TEXT_EDIT_BYTES)
            .ok_or_else(|| {
                format!("text edits exceed the {MAX_TEXT_EDIT_BYTES} byte replacement cap")
            })?;
        out.push(TextEdit {
            range,
            new_text: new_text.to_string(),
        });
    }
    Ok(out)
}

/// A parsed rename `WorkspaceEdit`: text edits grouped by
/// document URI, sorted by URI, duplicates merged. Resource
/// operations never appear here — they are refused at parse.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WorkspaceEdit {
    pub changes: Vec<(String, Vec<TextEdit>)>,
    /// Document version the edits for each URI were computed
    /// against, per URI (sorted like `changes`). `None` means
    /// unknown: null/absent version, unversioned `changes`
    /// edits, or a mix — unknown always wins over a known
    /// version, so a version is only reported when *every*
    /// edit for the URI was computed against it.
    pub versions: Vec<(String, Option<i64>)>,
}

impl WorkspaceEdit {
    pub fn edit_count(&self) -> usize {
        self.changes.iter().map(|(_, edits)| edits.len()).sum()
    }
    /// Total replacement bytes across all files.
    pub fn edit_bytes(&self) -> usize {
        self.changes
            .iter()
            .flat_map(|(_, edits)| edits.iter())
            .map(|e| e.new_text.len())
            .sum()
    }
    pub fn is_empty(&self) -> bool {
        self.edit_count() == 0
    }
    /// Version recorded for `uri`: outer `None` = no edits for
    /// it, inner `None` = version unknown (see `versions`).
    pub fn version_for(&self, uri: &str) -> Option<Option<i64>> {
        self.versions
            .iter()
            .find(|(u, _)| u == uri)
            .map(|(_, version)| *version)
    }
}

/// Most files one rename may touch; more is treated as a broken
/// server, not obeyed (the binary would open that many tabs).
pub const MAX_RENAME_FILES: usize = 512;

/// Parse a rename result: `null` (server declined — an error the
/// caller reports, not a silent no-op) or a `WorkspaceEdit` with
/// `changes` and/or `documentChanges`. Strict like formatting:
/// one malformed entry fails the whole edit, because applying a
/// subset of a rename leaves the code broken. `documentChanges`
/// resource operations (`kind: create|rename|delete`) are
/// refused by name; annotated text edits are accepted with the
/// annotation ignored (not advertised as honoured).
pub fn parse_workspace_edit(result: &Json) -> Result<WorkspaceEdit, String> {
    parse_workspace_edit_named(result, "rename")
}

/// [`parse_workspace_edit`] with the caller's noun in error
/// messages (`"rename"`, `"code action"`), so a refused code
/// action does not report itself as a rename.
pub fn parse_workspace_edit_named(result: &Json, what: &str) -> Result<WorkspaceEdit, String> {
    if result.is_null() {
        return Err(format!("server returned no {what} edit"));
    }
    if !matches!(result, Json::Object(_)) {
        return Err(format!("{what} workspace edit is not an object"));
    }
    let mut by_uri: Vec<(String, Vec<TextEdit>)> = Vec::new();
    let mut versions: Vec<(String, Option<i64>)> = Vec::new();
    // URIs with edits from the unversioned `changes` map:
    // their version is unknown no matter what a
    // documentChanges entry claims.
    let mut unversioned: Vec<String> = Vec::new();
    let mut total = 0usize;
    let mut total_bytes = 0usize;
    let mut add = |by_uri: &mut Vec<(String, Vec<TextEdit>)>,
                   uri: &str,
                   edits: Vec<TextEdit>|
     -> Result<(), String> {
        if uri.len() > 8192 {
            return Err(format!("{what} has an over-long URI"));
        }
        total += edits.len();
        if total > MAX_TEXT_EDITS {
            return Err(format!(
                "{what} returned over the {MAX_TEXT_EDITS} edit cap"
            ));
        }
        total_bytes += edits.iter().map(|e| e.new_text.len()).sum::<usize>();
        if total_bytes > MAX_TEXT_EDIT_BYTES {
            return Err(format!(
                "{what} exceeds the {MAX_TEXT_EDIT_BYTES} byte replacement cap"
            ));
        }
        match by_uri.iter_mut().find(|(u, _)| u == uri) {
            Some((_, existing)) => existing.extend(edits),
            None => {
                if by_uri.len() >= MAX_RENAME_FILES {
                    return Err(format!(
                        "{what} touches over {MAX_RENAME_FILES} files; refused"
                    ));
                }
                by_uri.push((uri.to_string(), edits));
            }
        }
        Ok(())
    };
    if let Some(changes) = result.get("changes") {
        let Json::Object(entries) = changes else {
            return Err(format!("{what} changes is not an object"));
        };
        for (uri, edits) in entries {
            if uri.is_empty() {
                return Err(format!("{what} changes has an empty URI"));
            }
            let items = edits
                .as_array()
                .ok_or_else(|| format!("{what} edits for {uri} are not an array"))?;
            let parsed = parse_text_edit_items(items)?;
            if !parsed.is_empty() && !unversioned.iter().any(|u| u == uri) {
                unversioned.push(uri.to_string());
            }
            add(&mut by_uri, uri, parsed)?;
        }
    }
    if let Some(document_changes) = result.get("documentChanges") {
        let items = document_changes
            .as_array()
            .ok_or_else(|| format!("{what} documentChanges is not an array"))?;
        for item in items {
            // A `kind` field marks a resource operation; a
            // non-string kind is a disguised/malformed one and
            // is refused too, not treated as a text edit.
            match item.get("kind") {
                None | Some(Json::Null) => {}
                Some(Json::Str(kind)) => {
                    return Err(format!(
                        "{what} wants a file {} operation, which is not supported; nothing applied",
                        sanitize_display(kind, 64)
                    ));
                }
                Some(_) => {
                    return Err(format!(
                        "{what} has a malformed resource-operation kind; nothing applied"
                    ));
                }
            }
            let uri = item
                .get("textDocument")
                .and_then(|doc| doc.get("uri"))
                .and_then(Json::as_str)
                .filter(|uri| !uri.is_empty())
                .ok_or_else(|| format!("{what} document change has no textDocument uri"))?;
            // VersionedTextDocumentIdentifier: null/absent means
            // "unknown"; anything else must be a non-negative
            // integer, and two entries for one URI must agree —
            // a disagreement means the edit mixes snapshots.
            let version = match item.get("textDocument").and_then(|doc| doc.get("version")) {
                None | Some(Json::Null) => None,
                Some(Json::Num(n))
                    if n.is_finite() && n.fract() == 0.0 && (0.0..=1e15).contains(n) =>
                {
                    Some(*n as i64)
                }
                Some(_) => {
                    return Err(format!(
                        "{what} document change for {uri} has a malformed version"
                    ))
                }
            };
            let edits = item
                .get("edits")
                .and_then(Json::as_array)
                .ok_or_else(|| format!("{what} edits for {uri} are not an array"))?;
            let parsed = parse_text_edit_items(edits)?;
            // An entry with no edits must not supply (or
            // downgrade) a version for other edits. Unknown
            // wins over known; two different known versions
            // still refuse as mixed snapshots.
            if !parsed.is_empty() {
                match versions.iter_mut().find(|(u, _)| u == uri) {
                    Some((_, existing)) => match (*existing, version) {
                        (Some(a), Some(b)) if a != b => {
                            return Err(format!(
                                "{what} edits {uri} at two document versions ({a} and {b}); refused"
                            ))
                        }
                        (Some(_), None) => *existing = None,
                        _ => {}
                    },
                    None => versions.push((uri.to_string(), version)),
                }
            }
            add(&mut by_uri, uri, parsed)?;
        }
    }
    by_uri.retain(|(_, edits)| !edits.is_empty());
    by_uri.sort_by(|a, b| a.0.cmp(&b.0));
    versions.retain(|(uri, _)| by_uri.iter().any(|(u, _)| u == uri));
    for uri in &unversioned {
        if by_uri.iter().any(|(u, _)| u == uri) {
            match versions.iter_mut().find(|(u, _)| u == uri) {
                Some((_, existing)) => *existing = None,
                None => versions.push((uri.clone(), None)),
            }
        }
    }
    versions.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(WorkspaceEdit {
        changes: by_uri,
        versions,
    })
}

/// `textDocument/prepareRename` result: the range that would be
/// renamed and the placeholder name to seed the prompt with.
/// `range: None` is the `{defaultBehavior: true}` form (server
/// accepts the client's word-at-caret behaviour).
#[derive(Clone, Debug, PartialEq)]
pub struct PrepareRename {
    pub range: Option<Range>,
    pub placeholder: Option<String>,
}

/// Parse a prepareRename result: `null` = not renameable here
/// (Ok(None)); a bare `Range`; `{range, placeholder}`; or
/// `{defaultBehavior: true}`. Anything else is an error.
pub fn parse_prepare_rename(result: &Json) -> Result<Option<PrepareRename>, String> {
    if result.is_null() {
        return Ok(None);
    }
    if let Some(range) = Range::from_json(result) {
        if range.end < range.start {
            return Err("prepareRename range ends before it starts".into());
        }
        return Ok(Some(PrepareRename {
            range: Some(range),
            placeholder: None,
        }));
    }
    if matches!(result.get("defaultBehavior"), Some(Json::Bool(true))) {
        return Ok(Some(PrepareRename {
            range: None,
            placeholder: None,
        }));
    }
    if let Some(range) = result.get("range").and_then(Range::from_json) {
        if range.end < range.start {
            return Err("prepareRename range ends before it starts".into());
        }
        let placeholder = match result.get("placeholder") {
            None | Some(Json::Null) => None,
            // Displayed in the rename prompt: single-line,
            // sanitised, capped.
            Some(Json::Str(text)) => {
                let cleaned = sanitize_display(text, 256);
                if cleaned.is_empty() {
                    None
                } else {
                    Some(cleaned)
                }
            }
            Some(_) => return Err("prepareRename placeholder is not a string".into()),
        };
        return Ok(Some(PrepareRename {
            range: Some(range),
            placeholder,
        }));
    }
    Err("prepareRename result is not a range or placeholder object".into())
}

/// One LSP `Command`: a server command the user explicitly
/// picks (as a bare code action, or attached to one).
/// `arguments` are passed back to the server verbatim.
#[derive(Clone, Debug, PartialEq)]
pub struct LspCommand {
    pub title: String,
    pub command: String,
    pub arguments: Vec<Json>,
}

/// One code action (`textDocument/codeAction`): a quick fix,
/// refactoring or source action. Applying it is the caller's
/// job: `edit` first (validated like a rename edit, tabs left
/// dirty), then `command` via `workspace/executeCommand` —
/// the order the spec prescribes. A `disabled_reason` action
/// is shown but must not run. Resolve is not advertised, so a
/// compliant server returns the edit/command inline; an
/// action with neither is reported by the caller, not run.
#[derive(Clone, Debug, PartialEq)]
pub struct CodeAction {
    pub title: String,
    pub kind: Option<String>,
    pub edit: Option<WorkspaceEdit>,
    pub command: Option<LspCommand>,
    pub disabled_reason: Option<String>,
    pub is_preferred: bool,
}

/// Parsed code-action result. Malformed entries are skipped
/// and counted (one broken action must not hide the rest —
/// unlike an edit set, a list can safely lose an entry), and
/// the list is capped with the truncation reported.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CodeActions {
    pub actions: Vec<CodeAction>,
    pub skipped: usize,
    pub truncated: bool,
}

/// Most code actions kept from one response.
pub const MAX_CODE_ACTIONS: usize = 512;

/// Server-supplied display text (action titles, disabled
/// reasons): control/bidi characters neutralised and length
/// capped, so a hostile server cannot paint over the UI or
/// flood it. The text is never executed.
fn sanitize_server_text(text: &str) -> String {
    sanitize_display(text, 256)
}

/// Approximate serialized size of a JSON value, stopping
/// early past `cap` (iterative, so deep values cannot blow
/// the stack here; parse already caps depth).
fn json_size_capped(value: &Json, cap: usize) -> usize {
    let mut total = 0usize;
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        total += match value {
            Json::Null | Json::Bool(_) | Json::Num(_) => 8,
            Json::Str(s) => s.len() + 2,
            Json::Array(items) => {
                stack.extend(items.iter());
                2
            }
            Json::Object(fields) => {
                for (k, v) in fields {
                    total += k.len() + 3;
                    stack.push(v);
                }
                2
            }
        };
        if total > cap {
            return total;
        }
    }
    total
}

/// Most arguments kept on one server command, and most
/// serialized argument bytes: arguments are cloned at parse
/// and echoed back on execute, so they are budgeted.
pub const MAX_COMMAND_ARGUMENTS: usize = 1024;
pub const MAX_COMMAND_ARGUMENT_BYTES: usize = 1024 * 1024;

fn parse_lsp_command(value: &Json) -> Option<LspCommand> {
    let command = value.get("command")?.as_str()?;
    // Command ids are identifiers: no whitespace/controls.
    if command.is_empty()
        || command.len() > 512
        || command.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let arguments = match value.get("arguments") {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(items)) => {
            if items.len() > MAX_COMMAND_ARGUMENTS {
                return None;
            }
            let bytes: usize = items
                .iter()
                .map(|item| json_size_capped(item, MAX_COMMAND_ARGUMENT_BYTES))
                .sum();
            if bytes > MAX_COMMAND_ARGUMENT_BYTES {
                return None;
            }
            items.clone()
        }
        // Present but not an array is malformed, not "no
        // arguments": executing without them would run a
        // different command than the server described.
        Some(_) => return None,
    };
    Some(LspCommand {
        title: sanitize_server_text(value.get("title").and_then(Json::as_str).unwrap_or("")),
        command: command.to_string(),
        arguments,
    })
}

/// Parse a `textDocument/codeAction` result: `null` (none) or
/// an array mixing bare `Command`s and `CodeAction` literals.
/// An action whose `edit` fails strict parsing is skipped and
/// counted, never half-applied.
pub fn parse_code_actions(result: &Json) -> Result<CodeActions, String> {
    if result.is_null() {
        return Ok(CodeActions::default());
    }
    let items = result
        .as_array()
        .ok_or("code action result is not an array")?;
    let mut out = CodeActions {
        truncated: items.len() > MAX_CODE_ACTIONS,
        ..CodeActions::default()
    };
    // Aggregate budget across the retained list: the per-action
    // caps alone allowed 512 actions each carrying a maximal
    // edit set to be cloned and held.
    let mut total_edits = 0usize;
    let mut total_edit_bytes = 0usize;
    for item in items.iter().take(MAX_CODE_ACTIONS) {
        // Bare Command: `command` is a string and there is no
        // edit. An item with both an edit and a string command
        // is a malformed CodeAction literal (its command must
        // be an object), not a bare command whose edit can be
        // silently ignored.
        if matches!(item.get("command"), Some(Json::Str(_)))
            && matches!(item.get("edit"), None | Some(Json::Null))
        {
            // A `disabled` field on the bare-Command shape
            // still disables it (proof23 batch 2: only the
            // literal branch examined it, so a
            // server-disabled action became runnable).
            let disabled_reason = match item.get("disabled") {
                None | Some(Json::Null) => None,
                Some(disabled) => Some(
                    disabled
                        .get("reason")
                        .and_then(Json::as_str)
                        .map(sanitize_server_text)
                        .filter(|r| !r.is_empty())
                        .unwrap_or_else(|| "disabled by the language server".to_string()),
                ),
            };
            match parse_lsp_command(item) {
                Some(command) if !command.title.is_empty() => out.actions.push(CodeAction {
                    title: command.title.clone(),
                    kind: None,
                    edit: None,
                    command: Some(command),
                    disabled_reason,
                    is_preferred: false,
                }),
                _ => out.skipped += 1,
            }
            continue;
        }
        let Some(title) = item
            .get("title")
            .and_then(Json::as_str)
            .map(sanitize_server_text)
            .filter(|t| !t.is_empty())
        else {
            out.skipped += 1;
            continue;
        };
        let edit = match item.get("edit") {
            None | Some(Json::Null) => None,
            Some(edit) => match parse_workspace_edit_named(edit, "code action") {
                Ok(edit) => {
                    let (edits, bytes) = (edit.edit_count(), edit.edit_bytes());
                    if total_edits + edits > MAX_TEXT_EDITS
                        || total_edit_bytes + bytes > MAX_TEXT_EDIT_BYTES
                    {
                        out.skipped += 1;
                        continue;
                    }
                    total_edits += edits;
                    total_edit_bytes += bytes;
                    Some(edit)
                }
                Err(_) => {
                    out.skipped += 1;
                    continue;
                }
            },
        };
        // A present-but-malformed command skips the whole
        // action: applying only its edit would be a partial
        // execution (spec order is edit, then command).
        let command = match item.get("command") {
            None | Some(Json::Null) => None,
            Some(value) => match parse_lsp_command(value) {
                Some(command) => Some(command),
                None => {
                    out.skipped += 1;
                    continue;
                }
            },
        };
        // Any non-null `disabled` means disabled, even when
        // the reason is missing/malformed/empty: a reason we
        // cannot read must not make the action runnable.
        let disabled_reason = match item.get("disabled") {
            None | Some(Json::Null) => None,
            Some(disabled) => {
                let reason = disabled
                    .get("reason")
                    .and_then(Json::as_str)
                    .map(sanitize_server_text)
                    .filter(|r| !r.is_empty())
                    .unwrap_or_else(|| "disabled by the language server".to_string());
                Some(reason)
            }
        };
        out.actions.push(CodeAction {
            title,
            kind: item
                .get("kind")
                .and_then(Json::as_str)
                .map(sanitize_server_text)
                .filter(|k| !k.is_empty()),
            edit,
            command,
            disabled_reason,
            is_preferred: matches!(item.get("isPreferred"), Some(Json::Bool(true))),
        });
    }
    Ok(out)
}

/// Parse a `textDocument/semanticTokens/full` result against
/// the server's legend, remapping type indices and modifier
/// bits onto this crate's standard legend
/// (`semantic_tokens::TOKEN_TYPES` / `TOKEN_MODIFIERS`).
/// Tokens whose type is not a standard type are dropped (the
/// delta position still advances, so later tokens stay
/// correct); unknown modifier bits are dropped. Malformed
/// wire data (non-multiple-of-5, non-integer or overflowing
/// deltas) is an error, never a silently-wrong position.
pub fn parse_semantic_tokens(
    result: &Json,
    legend_types: &[String],
    legend_modifiers: &[String],
) -> Result<Vec<crate::semantic_tokens::SemanticToken>, String> {
    use crate::semantic_tokens::{modifier_bit, type_index, SemanticToken, MAX_LEGEND, MAX_TOKENS};
    if result.is_null() {
        return Ok(Vec::new());
    }
    if legend_types.len() > MAX_LEGEND || legend_modifiers.len() > MAX_LEGEND {
        return Err("semantic token legend exceeds the cap".into());
    }
    let data = result
        .get("data")
        .and_then(Json::as_array)
        .ok_or("semantic tokens result has no data array")?;
    if data.len() % 5 != 0 {
        return Err(format!(
            "semantic token data length {} is not a multiple of 5",
            data.len()
        ));
    }
    if data.len() / 5 > MAX_TOKENS {
        return Err("too many semantic tokens".into());
    }
    let field = |value: &Json| -> Result<u32, String> {
        match value {
            Json::Num(n)
                if n.is_finite() && n.fract() == 0.0 && *n >= 0.0 && *n <= u32::MAX as f64 =>
            {
                Ok(*n as u32)
            }
            _ => Err("semantic token field is not an unsigned integer".into()),
        }
    };
    let mut out: Vec<SemanticToken> = Vec::new();
    let (mut line, mut col) = (0u32, 0u32);
    // End of the previous wire token (including dropped
    // non-standard ones): tokens must not overlap, and
    // col+len must not overflow (a saturating end column
    // hid exactly that overlap from painters).
    let mut prev_end: Option<(u32, u32)> = None;
    for chunk in data.chunks_exact(5) {
        let (dl, dc, len, ty, mods) = (
            field(&chunk[0])?,
            field(&chunk[1])?,
            field(&chunk[2])?,
            field(&chunk[3])?,
            field(&chunk[4])?,
        );
        line = line.checked_add(dl).ok_or("semantic token line overflow")?;
        col = if dl == 0 {
            col.checked_add(dc)
                .ok_or("semantic token column overflow")?
        } else {
            dc
        };
        let end = col
            .checked_add(len)
            .ok_or("semantic token end column overflow")?;
        if let Some((prev_line, prev_end_col)) = prev_end {
            if line == prev_line && col < prev_end_col {
                return Err("semantic tokens overlap".into());
            }
        }
        if len > 0 {
            prev_end = Some((line, end));
        }
        if len == 0 {
            continue;
        }
        let Some(token_type) = legend_types
            .get(ty as usize)
            .and_then(|name| type_index(name))
        else {
            continue; // non-standard type: dropped, position kept
        };
        let mut modifiers = 0u32;
        for (bit, name) in legend_modifiers.iter().enumerate().take(32) {
            if mods & (1u32 << bit) != 0 {
                if let Some(standard) = modifier_bit(name) {
                    modifiers |= standard;
                }
            }
        }
        out.push(SemanticToken {
            line,
            col,
            len,
            token_type,
            modifiers,
            byte_start: 0,
        });
    }
    Ok(out)
}

/// Extract a semantic-tokens legend (`tokenTypes` /
/// `tokenModifiers` string arrays) from a provider options
/// object. Both must be present and bounded.
fn semantic_legend(options: &Json) -> Option<(Vec<String>, Vec<String>)> {
    let legend = options.get("legend")?;
    let names = |key: &str| -> Option<Vec<String>> {
        let items = legend.get(key)?.as_array()?;
        if items.len() > crate::semantic_tokens::MAX_LEGEND {
            return None;
        }
        items
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|name| !name.is_empty() && name.len() <= 64)
                    .map(str::to_string)
            })
            .collect()
    };
    Some((names("tokenTypes")?, names("tokenModifiers")?))
}

impl Diagnostic {
    /// Wire form, for the code-action context (the server
    /// matches quick fixes to the diagnostics we send back).
    fn to_json(&self) -> Json {
        let mut fields = vec![
            ("range", self.range.to_json()),
            ("severity", Json::Num(self.severity as u8 as f64)),
            ("message", Json::Str(self.message.clone())),
        ];
        if let Some(code) = &self.code {
            fields.push(("code", Json::Str(code.clone())));
        }
        if let Some(source) = &self.source {
            fields.push(("source", Json::Str(source.clone())));
        }
        Json::obj(fields)
    }
}

/// Validate `edits` against `text` and resolve them to sorted
/// byte ranges: (start, end, server index, normalised
/// replacement). Shared by [`apply_text_edits`] and
/// [`map_offset_through_edits`] so both see the same edit set.
///
/// Strict position rules: unlike [`position_to_offset`]
/// (navigation: clamp and snap), an out-of-document
/// line/column or a column inside a surrogate pair is an
/// error — the edit set was computed against some other
/// text and must not be applied to this one. Endpoints are
/// resolved in one sorted pass per line: resolving each
/// endpoint by rescanning its line from the start was
/// quadratic for many edits on one long line.
fn resolve_text_edits(
    text: &str,
    edits: &[TextEdit],
) -> Result<Vec<(usize, usize, usize, String)>, String> {
    if edits.len() > MAX_TEXT_EDITS {
        return Err(format!(
            "{} text edits, over the {MAX_TEXT_EDITS} cap",
            edits.len()
        ));
    }
    let mut total_bytes = 0usize;
    for edit in edits {
        total_bytes = total_bytes
            .checked_add(edit.new_text.len())
            .filter(|total| *total <= MAX_TEXT_EDIT_BYTES)
            .ok_or_else(|| {
                format!("text edits exceed the {MAX_TEXT_EDIT_BYTES} byte replacement cap")
            })?;
    }
    let mut line_starts = vec![0usize];
    line_starts.extend(
        text.bytes()
            .enumerate()
            .filter(|(_, b)| *b == b'\n')
            .map(|(i, _)| i + 1),
    );
    // (line, character, edit index, is_end)
    let mut endpoints: Vec<(u32, u32, usize, bool)> = Vec::with_capacity(edits.len() * 2);
    for (i, edit) in edits.iter().enumerate() {
        endpoints.push((edit.range.start.line, edit.range.start.character, i, false));
        endpoints.push((edit.range.end.line, edit.range.end.character, i, true));
    }
    endpoints.sort_by_key(|&(line, character, i, is_end)| (line, character, i, is_end));
    let mut offsets: Vec<(usize, usize)> = vec![(0, 0); edits.len()];
    let mut idx = 0usize;
    while idx < endpoints.len() {
        let line = endpoints[idx].0;
        let group_start = idx;
        while idx < endpoints.len() && endpoints[idx].0 == line {
            idx += 1;
        }
        let group = &endpoints[group_start..idx];
        let Some(&line_start) = line_starts.get(line as usize) else {
            return Err(format!(
                "text edit {}: edit line {} is past the end of the document",
                group[0].2,
                u64::from(line) + 1
            ));
        };
        let line_end = line_starts
            .get(line as usize + 1)
            .map(|next| next - 1)
            .unwrap_or(text.len());
        let mut next = 0usize;
        let mut units = 0u32;
        let assign =
            |offsets: &mut Vec<(usize, usize)>, ep: (u32, u32, usize, bool), off: usize| {
                if ep.3 {
                    offsets[ep.2].1 = off;
                } else {
                    offsets[ep.2].0 = off;
                }
            };
        for (i, ch) in text[line_start..line_end].char_indices() {
            while next < group.len() && group[next].1 == units {
                assign(&mut offsets, group[next], line_start + i);
                next += 1;
            }
            let width = ch.len_utf16() as u32;
            if next < group.len() && group[next].1 < units + width {
                return Err(format!(
                    "text edit {}: edit column {} on line {} lands inside a surrogate pair",
                    group[next].2,
                    u64::from(group[next].1) + 1,
                    u64::from(line) + 1
                ));
            }
            units += width;
        }
        while next < group.len() && group[next].1 == units {
            assign(&mut offsets, group[next], line_end);
            next += 1;
        }
        if next < group.len() {
            return Err(format!(
                "text edit {}: edit column {} on line {} is past the end of the line",
                group[next].2,
                u64::from(group[next].1) + 1,
                u64::from(line) + 1
            ));
        }
    }
    let mut resolved: Vec<(usize, usize, usize, String)> = Vec::with_capacity(edits.len());
    for (i, edit) in edits.iter().enumerate() {
        let (start, end) = offsets[i];
        if end < start {
            return Err(format!("text edit {i} ends before it starts"));
        }
        let replacement = edit.new_text.replace("\r\n", "\n").replace('\r', "\n");
        resolved.push((start, end, i, replacement));
    }
    resolved.sort_by_key(|&(start, end, i, _)| (start, end, i));
    for pair in resolved.windows(2) {
        if pair[1].0 < pair[0].1 {
            return Err(format!(
                "text edits {} and {} overlap",
                pair[0].2, pair[1].2
            ));
        }
    }
    Ok(resolved)
}

pub fn apply_text_edits(text: &str, edits: &[TextEdit]) -> Result<String, String> {
    let resolved = resolve_text_edits(text, edits)?;
    let replacement_bytes: usize = resolved.iter().map(|(_, _, _, r)| r.len()).sum();
    let mut out = String::with_capacity(text.len().saturating_add(replacement_bytes));
    let mut cursor = 0usize;
    for (start, end, _, replacement) in &resolved {
        out.push_str(&text[cursor..*start]);
        out.push_str(replacement);
        cursor = *end;
    }
    out.push_str(&text[cursor..]);
    Ok(out)
}

/// Map a byte offset in `text` to the corresponding offset in
/// `apply_text_edits(text, edits)`, so the caret/selection stay
/// on the same text across formatting. Offsets before an edit
/// shift by the accumulated size delta; an offset exactly at a
/// replacement's start stays before it, but a pure insert at the
/// offset (e.g. formatter indent before the caret's line) shifts
/// the offset with the following text; an offset inside (or at
/// the end of) a replaced range lands at the end of the
/// replacement. Same validation as [`apply_text_edits`].
pub fn map_offset_through_edits(
    text: &str,
    edits: &[TextEdit],
    offset: usize,
) -> Result<usize, String> {
    let resolved = resolve_text_edits(text, edits)?;
    let offset = offset.min(text.len());
    let mut delta: isize = 0;
    for (start, end, _, replacement) in &resolved {
        if offset < *start {
            break;
        }
        if offset == *start && start == end {
            // Pure insert at the offset: stay with the text that
            // followed it (right gravity).
            delta += replacement.len() as isize;
            continue;
        }
        if offset == *start {
            return Ok((*start as isize + delta) as usize);
        }
        if offset <= *end {
            return Ok((*start as isize + delta) as usize + replacement.len());
        }
        delta += replacement.len() as isize - (end - start) as isize;
    }
    Ok((offset as isize + delta) as usize)
}

/// LSP `FormattingOptions`. The editor's indent model is fixed
/// (4 spaces), so the binary sends exactly that; `properties`
/// (server-specific extras) are not invented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormattingOptions {
    pub tab_size: u32,
    pub insert_spaces: bool,
}

impl FormattingOptions {
    fn to_json(self) -> Json {
        Json::obj(vec![
            ("tabSize", Json::Num(self.tab_size as f64)),
            ("insertSpaces", Json::Bool(self.insert_spaces)),
        ])
    }
}

// ------------------------------------------------------- position mapping

/// Byte offset in `text` -> LSP position (UTF-16 code units).
pub fn offset_to_position(text: &str, offset: usize) -> Position {
    let offset = offset.min(text.len());
    let offset = (0..=offset)
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(0);
    let mut line = 0u32;
    let mut character = 0u32;
    for ch in text[..offset].chars() {
        if ch == '\n' {
            line += 1;
            character = 0;
        } else {
            character += ch.len_utf16() as u32;
        }
    }
    Position { line, character }
}

/// LSP position -> byte offset in `text`, clamped to the document.
/// A column landing inside a surrogate pair snaps to that
/// character's start; a column past the line end clamps to it.
pub fn position_to_offset(text: &str, position: Position) -> usize {
    let mut line_start = 0usize;
    for _ in 0..position.line {
        match text[line_start..].find('\n') {
            Some(nl) => line_start += nl + 1,
            None => return text.len(),
        }
    }
    let line_end = text[line_start..]
        .find('\n')
        .map(|nl| line_start + nl)
        .unwrap_or(text.len());
    let mut units = 0u32;
    for (i, ch) in text[line_start..line_end].char_indices() {
        if units >= position.character {
            return line_start + i;
        }
        let width = ch.len_utf16() as u32;
        if units + width > position.character {
            return line_start + i; // inside a surrogate pair
        }
        units += width;
    }
    line_end
}

// ------------------------------------------------------------ text sync

/// How the server asked document changes to be synced
/// (`TextDocumentSyncKind`, declared by the server in its
/// `textDocumentSync` capability or a dynamic
/// `textDocument/didChange` registration).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncKind {
    /// `change: 0` — do not send `didChange`.
    None,
    /// `change: 1` — send the whole document each change.
    Full,
    /// `change: 2` — send range edits.
    Incremental,
}

impl SyncKind {
    fn from_i64(n: i64) -> Option<SyncKind> {
        match n {
            0 => Some(SyncKind::None),
            1 => Some(SyncKind::Full),
            2 => Some(SyncKind::Incremental),
            _ => None,
        }
    }

    /// From a server capabilities object. `textDocumentSync`
    /// may be a bare kind number or an options object with a
    /// `change` field. Undeclared or unrecognised means
    /// [`SyncKind::Full`]: that is what this client sent before
    /// incremental sync existed, and a full-text change event
    /// is accepted in incremental mode as well.
    fn from_capabilities(capabilities: &Json) -> SyncKind {
        match capabilities.get("textDocumentSync") {
            Some(Json::Num(_)) => capabilities
                .get("textDocumentSync")
                .and_then(Json::as_i64)
                .and_then(SyncKind::from_i64)
                .unwrap_or(SyncKind::Full),
            Some(options @ Json::Object(_)) => options
                .get("change")
                .and_then(Json::as_i64)
                .and_then(SyncKind::from_i64)
                .unwrap_or(SyncKind::Full),
            _ => SyncKind::Full,
        }
    }
}

/// One `contentChanges` entry: a range edit when `range` is
/// set, otherwise a full-document replacement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentChange {
    pub range: Option<Range>,
    /// UTF-16 code-unit length of the replaced range, when a
    /// range is set (the optional `rangeLength` field).
    pub range_length: Option<u32>,
    pub text: String,
}

impl ContentChange {
    fn full(text: &str) -> ContentChange {
        ContentChange {
            range: None,
            range_length: None,
            text: text.to_string(),
        }
    }

    fn to_json(&self) -> Json {
        let mut fields = Vec::new();
        if let Some(range) = self.range {
            fields.push(("range", range.to_json()));
        }
        if let Some(range_length) = self.range_length {
            fields.push(("rangeLength", Json::Num(range_length as f64)));
        }
        fields.push(("text", Json::Str(self.text.clone())));
        Json::obj(fields)
    }
}

/// The single range edit turning `old` into `new`, by common
/// prefix/suffix diff. `None` when the texts are equal.
/// Prefix and suffix are trimmed at char boundaries in both
/// texts (a shared leading byte of two different multi-byte
/// characters is not a shared prefix), and positions are
/// UTF-16 code units via [`offset_to_position`], so the edit
/// is exact for emoji and other astral characters. Applying
/// the edit to `old` always yields `new`.
pub fn compute_content_change(old: &str, new: &str) -> Option<ContentChange> {
    if old == new {
        return None;
    }
    let (old_bytes, new_bytes) = (old.as_bytes(), new.as_bytes());
    let mut prefix = old_bytes
        .iter()
        .zip(new_bytes.iter())
        .take_while(|(a, b)| a == b)
        .count();
    while prefix > 0 && !(old.is_char_boundary(prefix) && new.is_char_boundary(prefix)) {
        prefix -= 1;
    }
    let max_suffix = (old.len() - prefix).min(new.len() - prefix);
    let mut suffix = (0..max_suffix)
        .take_while(|&i| old_bytes[old.len() - 1 - i] == new_bytes[new.len() - 1 - i])
        .count();
    while suffix > 0
        && !(old.is_char_boundary(old.len() - suffix) && new.is_char_boundary(new.len() - suffix))
    {
        suffix -= 1;
    }
    let old_end = old.len() - suffix;
    let new_end = new.len() - suffix;
    Some(ContentChange {
        range: Some(Range {
            start: offset_to_position(old, prefix),
            end: offset_to_position(old, old_end),
        }),
        range_length: Some(
            old[prefix..old_end]
                .chars()
                .map(|ch| ch.len_utf16() as u32)
                .sum(),
        ),
        text: new[prefix..new_end].to_string(),
    })
}

// ------------------------------------------------------------------- URIs

/// LSP `languageId` for a document language.
pub fn language_id(language: Language) -> &'static str {
    match language {
        Language::Plain => "plaintext",
        Language::Rust => "rust",
        Language::Python => "python",
        Language::JavaScript => "javascript",
        Language::TypeScript => "typescript",
        Language::Json => "json",
        Language::Toml => "toml",
        Language::Markdown => "markdown",
        Language::Shell => "shellscript",
        Language::C => "c",
        Language::Cpp => "cpp",
        Language::Go => "go",
        Language::Html => "html",
        Language::Css => "css",
        Language::Yaml => "yaml",
    }
}

/// `file://` URI for a path (relative paths resolve against the
/// current directory). Non-ASCII and reserved bytes are
/// percent-encoded; Windows drive paths become `file:///C:/...`.
/// On Unix a backslash is a filename character and a colon is
/// ordinary, so both percent-encode instead of being rewritten
/// into a different path; non-UTF-8 names encode byte-wise
/// rather than lossy-replacing (proof14).
pub fn uri_for_path(path: &Path) -> String {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    #[cfg(unix)]
    let raw: Vec<u8> = {
        use std::os::unix::ffi::OsStrExt;
        absolute.as_os_str().as_bytes().to_vec()
    };
    #[cfg(not(unix))]
    let raw: Vec<u8> = absolute.to_string_lossy().replace('\\', "/").into_bytes();
    let mut uri = String::from("file://");
    if !raw.starts_with(b"/") {
        uri.push('/');
    }
    for (i, &byte) in raw.iter().enumerate() {
        // A drive colon (C:) stays literal so the URI is the
        // canonical file:///C:/... form; any other colon
        // encodes, so a Unix /c:/tmp cannot be mistaken for
        // a drive path on the way back.
        let drive_colon = byte == b':'
            && i == 2
            && raw[0] == b'/'
            && raw[1].is_ascii_alphabetic()
            && cfg!(not(unix));
        let drive_colon = drive_colon
            || (byte == b':' && i == 1 && raw[0].is_ascii_alphabetic() && cfg!(not(unix)));
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'.' | b'_' | b'~' => {
                uri.push(byte as char)
            }
            b':' if drive_colon => uri.push(':'),
            _ => uri.push_str(&format!("%{byte:02X}")),
        }
    }
    uri
}

/// Inverse of [`uri_for_path`]; `None` for non-file URIs.
pub fn path_for_uri(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    // Authority must be empty or exactly "localhost":
    // "file://evil/path" and "file://localhostevil/path"
    // otherwise strip to a relative path inside the cwd.
    let rest = if rest.starts_with("localhost/") {
        &rest["localhost".len()..]
    } else if rest.starts_with('/') {
        rest
    } else {
        return None;
    };
    // A literal /C:/ prefix is a Windows drive URI; an
    // encoded /c%3A/ is a Unix path whose first component
    // contains a colon. Decide on the encoded form, before
    // decoding erases the distinction (proof14).
    let drive_uri =
        rest.len() > 2 && rest.as_bytes()[1].is_ascii_alphabetic() && rest.as_bytes()[2] == b':';
    let mut bytes = Vec::with_capacity(rest.len());
    let raw = rest.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' {
            // A bare/truncated % is malformed, not literal.
            let hex = std::str::from_utf8(raw.get(i + 1..i + 3)?).ok()?;
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            bytes.push(raw[i]);
            i += 1;
        }
    }
    if drive_uri && bytes.first() == Some(&b'/') {
        bytes.remove(0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        Some(PathBuf::from(String::from_utf8(bytes).ok()?))
    }
}

// ----------------------------------------------------------------- client

#[derive(Clone, Debug, PartialEq)]
pub enum LspEvent {
    /// Diagnostics for this URI were replaced (possibly cleared).
    Diagnostics { uri: String },
    /// `window/logMessage` / `window/showMessage` from the server.
    Message { severity: Severity, text: String },
    /// The transport died (EOF, framing error, process exit).
    Died { reason: String },
}

struct OpenDoc {
    version: i64,
    text: String,
}

pub struct LspClient {
    writer: Box<dyn Write + Send>,
    rx: Receiver<Result<Json, String>>,
    next_id: i64,
    pending: HashMap<i64, String>,
    responses: HashMap<i64, Result<Json, String>>,
    diagnostics: HashMap<String, Vec<Diagnostic>>,
    open: HashMap<String, OpenDoc>,
    pub server_name: Option<String>,
    pub server_version: Option<String>,
    capabilities: Json,
    /// Methods the server registered dynamically
    /// (`client/registerCapability`), by method name.
    registered: HashSet<String>,
    /// Sync kind from the server's static `textDocumentSync`
    /// capability; [`SyncKind::Full`] until `initialize`
    /// completes.
    sync_kind: SyncKind,
    /// Sync kind from a dynamic `textDocument/didChange`
    /// registration (`registerOptions.syncKind`); overrides
    /// the static kind while registered.
    dynamic_sync_kind: Option<SyncKind>,
    /// Legend from a dynamic `textDocument/semanticTokens/full`
    /// registration's options; cleared on unregister.
    dynamic_semantic_legend: Option<(Vec<String>, Vec<String>)>,
    /// Commands from a dynamic `workspace/executeCommand`
    /// registration's options, when it declared a list.
    dynamic_execute_commands: Option<HashSet<String>>,
    initialized: bool,
    dead: Option<String>,
    child: Option<Child>,
}

impl LspClient {
    /// Client over an arbitrary transport: `writer` receives framed
    /// messages, `rx` delivers decoded server messages (or a fatal
    /// transport error). Used by [`LspClient::spawn`] and tests.
    pub fn from_transport(
        writer: Box<dyn Write + Send>,
        rx: Receiver<Result<Json, String>>,
    ) -> LspClient {
        LspClient {
            writer,
            rx,
            next_id: 1,
            pending: HashMap::new(),
            responses: HashMap::new(),
            diagnostics: HashMap::new(),
            open: HashMap::new(),
            server_name: None,
            server_version: None,
            capabilities: Json::Null,
            registered: HashSet::new(),
            sync_kind: SyncKind::Full,
            dynamic_sync_kind: None,
            dynamic_semantic_legend: None,
            dynamic_execute_commands: None,
            initialized: false,
            dead: None,
            child: None,
        }
    }

    /// Spawn a language server process and talk to its stdio.
    /// The server's stderr is inherited so its own errors stay
    /// visible in the launching terminal; stdout is protocol-only.
    pub fn spawn(program: &str, args: &[String]) -> std::io::Result<LspClient> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = child.stdout.take().expect("piped stdout");
        // Bounded: a flooding server blocks its reader thread
        // (backpressure) instead of queueing messages without
        // bound while the UI is not polling.
        let (tx, rx) = sync_channel::<Result<Json, String>>(64);
        std::thread::spawn(move || {
            let mut decoder = FrameDecoder::new();
            let mut buf = [0u8; 8192];
            loop {
                match stdout.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx.send(Err("language server closed its output".into()));
                        return;
                    }
                    Ok(n) => match decoder.push(&buf[..n]) {
                        Ok(messages) => {
                            for message in messages {
                                if tx.send(Ok(message)).is_err() {
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                            return;
                        }
                    },
                    Err(e) => {
                        let _ = tx.send(Err(format!("reading from language server: {e}")));
                        return;
                    }
                }
            }
        });
        let mut client = LspClient::from_transport(Box::new(stdin), rx);
        client.child = Some(child);
        Ok(client)
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized && self.dead.is_none()
    }
    pub fn dead_reason(&self) -> Option<&str> {
        self.dead.as_deref()
    }
    /// Raw server capabilities from the initialize result.
    pub fn capabilities(&self) -> &Json {
        &self.capabilities
    }
    /// The sync kind currently in force: a dynamic
    /// `textDocument/didChange` registration wins over the
    /// static `textDocumentSync` capability.
    pub fn sync_kind(&self) -> SyncKind {
        self.dynamic_sync_kind.unwrap_or(self.sync_kind)
    }
    pub fn diagnostics_for(&self, uri: &str) -> &[Diagnostic] {
        self.diagnostics.get(uri).map(Vec::as_slice).unwrap_or(&[])
    }
    /// (errors, warnings) across every URI the server reported on.
    pub fn diagnostic_counts(&self) -> (usize, usize) {
        let mut errors = 0;
        let mut warnings = 0;
        for diags in self.diagnostics.values() {
            for diag in diags {
                match diag.severity {
                    Severity::Error => errors += 1,
                    Severity::Warning => warnings += 1,
                    _ => {}
                }
            }
        }
        (errors, warnings)
    }

    fn send(&mut self, message: &Json) -> Result<(), String> {
        if let Some(reason) = &self.dead {
            return Err(format!("language server unavailable: {reason}"));
        }
        let frame = encode_frame(message);
        self.writer
            .write_all(&frame)
            .and_then(|()| self.writer.flush())
            .map_err(|e| format!("writing to language server: {e}"))
    }

    fn notify(&mut self, method: &str, params: Json) -> Result<(), String> {
        self.send(&Json::obj(vec![
            ("jsonrpc", Json::Str("2.0".into())),
            ("method", Json::Str(method.into())),
            ("params", params),
        ]))
    }

    fn request(&mut self, method: &str, params: Json) -> Result<i64, String> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or("language server request id exhausted")?;
        self.pending.insert(id, method.to_string());
        let sent = self.send(&Json::obj(vec![
            ("jsonrpc", Json::Str("2.0".into())),
            ("id", Json::Num(id as f64)),
            ("method", Json::Str(method.into())),
            ("params", params),
        ]));
        if sent.is_err() {
            self.pending.remove(&id);
        }
        sent.map(|()| id)
    }

    /// Drain queued server messages without blocking. Diagnostics
    /// are stored; notable notifications come back as events.
    pub fn poll(&mut self) -> Vec<LspEvent> {
        let mut events = Vec::new();
        if self.dead.is_none() {
            if let Some(child) = &mut self.child {
                if let Ok(Some(status)) = child.try_wait() {
                    self.dead = Some(format!("language server exited ({status})"));
                    events.push(LspEvent::Died {
                        reason: self.dead.clone().unwrap(),
                    });
                }
            }
        }
        // Bounded batch: a flooding server must not keep the
        // UI thread in poll() forever or grow `events`
        // without bound; the rest is handled next poll.
        for _ in 0..1024 {
            match self.rx.try_recv() {
                Ok(Ok(message)) => {
                    if let Some(event) = self.handle(message) {
                        events.push(event);
                    }
                }
                Ok(Err(reason)) => {
                    if self.dead.is_none() {
                        self.dead = Some(reason.clone());
                        events.push(LspEvent::Died { reason });
                    }
                    break;
                }
                Err(_) => break,
            }
        }
        events
    }

    fn handle(&mut self, message: Json) -> Option<LspEvent> {
        let numeric_id = message.get("id").and_then(Json::as_i64);
        // String ids are spec-legal for server-to-client
        // requests (proof22): classifying them as
        // notifications left the request unanswered and
        // hung the server. Our own requests use numeric
        // ids, so responses stay numeric-only.
        let request_id = match message.get("id") {
            Some(id @ Json::Str(_)) => Some(id.clone()),
            Some(_) => numeric_id.map(|id| Json::Num(id as f64)),
            None => None,
        };
        let method = message
            .get("method")
            .and_then(Json::as_str)
            .map(str::to_string);
        match (numeric_id, request_id, method) {
            // Response to one of our requests. Unsolicited or
            // duplicate responses are dropped, not stored
            // forever keyed by an id the server invented.
            (Some(id), _, None) => {
                if self.pending.remove(&id).is_none() {
                    return None;
                }
                let result = match message.get("error") {
                    None | Some(Json::Null) => match message.get("result") {
                        Some(result) => Ok(result.clone()),
                        // Neither result nor error (proof22):
                        // malformed replies resolved as
                        // Ok(Null) and reported success.
                        None => {
                            Err("language server response has neither result nor error".to_string())
                        }
                    },
                    Some(error) => {
                        let text = error
                            .get("message")
                            .and_then(Json::as_str)
                            .map(|t| sanitize_display(t, 1024))
                            .filter(|t| !t.is_empty())
                            .unwrap_or_else(|| "unknown server error".to_string());
                        let code = error.get("code").and_then(Json::as_i64).unwrap_or(0);
                        Err(format!("server error {code}: {text}"))
                    }
                };
                self.responses.insert(id, result);
                None
            }
            // Server-to-client request: must be answered,
            // echoing its id (string or numeric) verbatim.
            (_, Some(id), Some(method)) => {
                let params = message.get("params").cloned().unwrap_or(Json::Null);
                self.answer_server_request(id, &method, &params);
                None
            }
            // Notification.
            (_, None, Some(method)) => {
                let params = message.get("params").cloned().unwrap_or(Json::Null);
                self.handle_notification(&method, &params)
            }
            _ => None,
        }
    }

    fn answer_server_request(&mut self, id: Json, method: &str, params: &Json) {
        let reply = |client: &mut LspClient, mut body: Json| {
            let mut fields = vec![
                ("jsonrpc".to_string(), Json::Str("2.0".into())),
                ("id".to_string(), id.clone()),
            ];
            if let Json::Object(extra) = &mut body {
                fields.append(extra);
            }
            let _ = client.send(&Json::Object(fields));
        };
        match method {
            "workspace/configuration" => {
                // We keep no server settings; one null per item,
                // exactly as the spec prescribes for that case.
                // The item count is capped so the reply cannot
                // be amplified without bound.
                let count = params
                    .get("items")
                    .and_then(Json::as_array)
                    .map(<[Json]>::len)
                    .unwrap_or(0);
                if count > 1024 {
                    reply(
                        self,
                        Json::obj(vec![(
                            "error",
                            Json::obj(vec![
                                ("code", Json::Num(-32602.0)),
                                ("message", Json::Str("too many configuration items".into())),
                            ]),
                        )]),
                    );
                } else {
                    reply(
                        self,
                        Json::obj(vec![("result", Json::Array(vec![Json::Null; count]))]),
                    );
                }
            }
            "window/workDoneProgress/create" => {
                reply(self, Json::obj(vec![("result", Json::Null)]));
            }
            "client/registerCapability" | "client/unregisterCapability" => {
                // Track dynamic registrations by method so feature
                // checks (formatting) see providers that were not
                // in the static capabilities. Registration options
                // (document selectors etc.) are not modelled: a
                // registered method counts as offered. The one
                // option that changes client behaviour is
                // `textDocument/didChange`'s `syncKind`, which
                // overrides the static sync kind while registered.
                let key = if method == "client/registerCapability" {
                    "registrations"
                } else {
                    "unregistrations"
                };
                if let Some(items) = params.get(key).and_then(Json::as_array) {
                    for item in items.iter().take(1024) {
                        if let Some(name) = item.get("method").and_then(Json::as_str) {
                            if name.len() > 256 {
                                continue;
                            }
                            if key == "registrations" {
                                if self.registered.len() >= 256 && !self.registered.contains(name) {
                                    continue;
                                }
                                self.registered.insert(name.to_string());
                                if name == "workspace/executeCommand" {
                                    // Registration without a
                                    // commands list declares an
                                    // empty set, not allow-all.
                                    self.dynamic_execute_commands = Some(
                                        item.get("registerOptions")
                                            .and_then(|o| o.get("commands"))
                                            .and_then(Json::as_array)
                                            .map(|commands| {
                                                commands
                                                    .iter()
                                                    .filter_map(Json::as_str)
                                                    .filter(|c| c.len() <= 512)
                                                    .take(1024)
                                                    .map(str::to_string)
                                                    .collect()
                                            })
                                            .unwrap_or_default(),
                                    );
                                }
                                if name == "textDocument/didChange" {
                                    if let Some(kind) = item
                                        .get("registerOptions")
                                        .and_then(|options| options.get("syncKind"))
                                        .and_then(Json::as_i64)
                                        .and_then(SyncKind::from_i64)
                                    {
                                        self.dynamic_sync_kind = Some(kind);
                                    }
                                }
                                if name == "textDocument/semanticTokens/full" {
                                    if let Some(legend) =
                                        item.get("registerOptions").and_then(semantic_legend)
                                    {
                                        self.dynamic_semantic_legend = Some(legend);
                                    }
                                }
                            } else {
                                self.registered.remove(name);
                                if name == "textDocument/didChange" {
                                    self.dynamic_sync_kind = None;
                                }
                                if name == "textDocument/semanticTokens/full" {
                                    self.dynamic_semantic_legend = None;
                                }
                                if name == "workspace/executeCommand" {
                                    self.dynamic_execute_commands = None;
                                }
                            }
                        }
                    }
                }
                reply(self, Json::obj(vec![("result", Json::Null)]));
            }
            "workspace/applyEdit" => {
                // Never mutate the user's buffers on a server's say
                // so; refuse honestly so the server can fall back.
                reply(
                    self,
                    Json::obj(vec![(
                        "result",
                        Json::obj(vec![
                            ("applied", Json::Bool(false)),
                            (
                                "failureReason",
                                Json::Str(
                                    "Crabby Text Editor does not apply server workspace edits"
                                        .into(),
                                ),
                            ),
                        ]),
                    )]),
                );
            }
            _ => {
                reply(
                    self,
                    Json::obj(vec![(
                        "error",
                        Json::obj(vec![
                            ("code", Json::Num(-32601.0)),
                            (
                                "message",
                                Json::Str(format!("method not supported by client: {method}")),
                            ),
                        ]),
                    )]),
                );
            }
        }
    }

    fn handle_notification(&mut self, method: &str, params: &Json) -> Option<LspEvent> {
        match method {
            "textDocument/publishDiagnostics" => {
                let uri = params.get("uri")?.as_str()?;
                if uri.is_empty() || uri.len() > 8192 {
                    return None;
                }
                if !self.diagnostics.contains_key(uri) && self.diagnostics.len() >= 512 {
                    return None;
                }
                // Malformed publish (proof22): a missing or
                // non-array diagnostics field cleared stored
                // diagnostics, a false all-clear. Only an
                // explicit array (possibly empty) replaces.
                let Some(items) = params.get("diagnostics").and_then(Json::as_array) else {
                    return None;
                };
                let items: Vec<Json> = items.to_vec();
                let uri = uri.to_string();
                // Aggregate budgets across all URIs: per-URI
                // caps alone (512 URIs x 4096 diagnostics x
                // ~4k-char messages) retained gigabytes.
                const MAX_DIAGNOSTIC_BYTES: usize = 8 * 1024 * 1024;
                let diag_bytes = |d: &Diagnostic| {
                    d.message.len()
                        + d.code.as_ref().map_or(0, String::len)
                        + d.source.as_ref().map_or(0, String::len)
                };
                let (mut total_count, mut total_bytes) = (0usize, 0usize);
                for (other_uri, diags) in &self.diagnostics {
                    if other_uri != &uri {
                        total_count += diags.len();
                        total_bytes += diags.iter().map(diag_bytes).sum::<usize>();
                    }
                }
                let mut diags: Vec<Diagnostic> = Vec::new();
                {
                    for diag in items.iter().filter_map(Diagnostic::from_json) {
                        if diags.len() >= 4096
                            || total_count + diags.len() >= MAX_TOTAL_DIAGNOSTICS
                            || total_bytes + diag_bytes(&diag) > MAX_DIAGNOSTIC_BYTES
                        {
                            break;
                        }
                        total_bytes += diag_bytes(&diag);
                        diags.push(diag);
                    }
                }
                // All-malformed array (proof23): replacing
                // with the empty parse result is the same
                // false all-clear as a missing array. Only
                // an explicit empty array (or one with at
                // least one well-formed entry) replaces.
                if !items.is_empty() && diags.is_empty() {
                    return None;
                }
                self.diagnostics.insert(uri.clone(), diags);
                Some(LspEvent::Diagnostics { uri })
            }
            "window/logMessage" | "window/showMessage" => {
                let text = sanitize_multiline(params.get("message")?.as_str()?, 4096);
                let severity = params
                    .get("type")
                    .and_then(Json::as_i64)
                    .map(Severity::from_i64)
                    .unwrap_or(Severity::Information);
                Some(LspEvent::Message { severity, text })
            }
            // $/progress, telemetry/event, cancel notifications and
            // anything unknown: deliberately ignored.
            _ => None,
        }
    }

    fn wait_response(&mut self, id: i64, timeout: Duration) -> Result<Json, String> {
        // checked: a huge caller timeout must not panic on
        // Instant overflow.
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
        loop {
            if let Some(result) = self.responses.remove(&id) {
                return result;
            }
            if let Some(reason) = &self.dead {
                return Err(format!("language server unavailable: {reason}"));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = self.notify(
                    "$/cancelRequest",
                    Json::obj(vec![("id", Json::Num(id as f64))]),
                );
                self.pending.remove(&id);
                return Err(format!(
                    "language server did not answer within {} ms",
                    timeout.as_millis()
                ));
            }
            match self.rx.recv_timeout(remaining) {
                Ok(Ok(message)) => {
                    let _ = self.handle(message);
                }
                Ok(Err(reason)) => {
                    self.dead = Some(reason.clone());
                    return Err(format!("language server unavailable: {reason}"));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    self.dead = Some("language server connection closed".into());
                    return Err("language server connection closed".into());
                }
            }
        }
    }

    fn call(&mut self, method: &str, params: Json, timeout: Duration) -> Result<Json, String> {
        let id = self.request(method, params)?;
        self.wait_response(id, timeout)
    }

    /// `initialize` handshake + `initialized` notification.
    /// Advertises only capabilities this client really implements.
    pub fn initialize(&mut self, root_uri: Option<&str>, timeout: Duration) -> Result<(), String> {
        if self.initialized {
            return Err("language server already initialized".into());
        }
        let text_document = Json::obj(vec![
            (
                "synchronization",
                Json::obj(vec![
                    // Dynamic sync registration is handled: a
                    // `textDocument/didChange` registration's
                    // `syncKind` overrides the static kind.
                    ("dynamicRegistration", Json::Bool(true)),
                    ("willSave", Json::Bool(false)),
                    ("willSaveWaitUntil", Json::Bool(false)),
                    ("didSave", Json::Bool(true)),
                ]),
            ),
            (
                "publishDiagnostics",
                Json::obj(vec![("relatedInformation", Json::Bool(false))]),
            ),
            (
                "hover",
                Json::obj(vec![(
                    "contentFormat",
                    Json::Array(vec![
                        Json::Str("plaintext".into()),
                        Json::Str("markdown".into()),
                    ]),
                )]),
            ),
            (
                "completion",
                Json::obj(vec![(
                    "completionItem",
                    Json::obj(vec![("snippetSupport", Json::Bool(false))]),
                )]),
            ),
            (
                "definition",
                Json::obj(vec![("linkSupport", Json::Bool(true))]),
            ),
            (
                "references",
                Json::obj(vec![("dynamicRegistration", Json::Bool(true))]),
            ),
            (
                "formatting",
                Json::obj(vec![("dynamicRegistration", Json::Bool(true))]),
            ),
            (
                "rangeFormatting",
                Json::obj(vec![("dynamicRegistration", Json::Bool(true))]),
            ),
            (
                "rename",
                Json::obj(vec![
                    ("dynamicRegistration", Json::Bool(true)),
                    ("prepareSupport", Json::Bool(true)),
                    // 1 = Identifier: on a prepareRename error we
                    // still let the user type a name.
                    ("prepareSupportDefaultBehavior", Json::Num(1.0)),
                    ("honorsChangeAnnotations", Json::Bool(false)),
                ]),
            ),
            (
                "codeAction",
                Json::obj(vec![
                    ("dynamicRegistration", Json::Bool(true)),
                    (
                        "codeActionLiteralSupport",
                        Json::obj(vec![(
                            "codeActionKind",
                            Json::obj(vec![(
                                "valueSet",
                                Json::Array(
                                    [
                                        "",
                                        "quickfix",
                                        "refactor",
                                        "refactor.extract",
                                        "refactor.inline",
                                        "refactor.rewrite",
                                        "source",
                                        "source.organizeImports",
                                        "source.fixAll",
                                    ]
                                    .iter()
                                    .map(|k| Json::Str(k.to_string()))
                                    .collect(),
                                ),
                            )]),
                        )]),
                    ),
                    ("isPreferredSupport", Json::Bool(true)),
                    ("disabledSupport", Json::Bool(true)),
                    // No resolveSupport: edits/commands must
                    // come back inline, and `data` is not kept.
                    ("dataSupport", Json::Bool(false)),
                    ("honorsChangeAnnotations", Json::Bool(false)),
                ]),
            ),
            (
                "semanticTokens",
                Json::obj(vec![
                    ("dynamicRegistration", Json::Bool(true)),
                    (
                        "requests",
                        Json::obj(vec![
                            ("full", Json::obj(vec![("delta", Json::Bool(false))])),
                            ("range", Json::Bool(false)),
                        ]),
                    ),
                    (
                        "tokenTypes",
                        Json::Array(
                            crate::semantic_tokens::TOKEN_TYPES
                                .iter()
                                .map(|t| Json::Str(t.to_string()))
                                .collect(),
                        ),
                    ),
                    (
                        "tokenModifiers",
                        Json::Array(
                            crate::semantic_tokens::TOKEN_MODIFIERS
                                .iter()
                                .map(|t| Json::Str(t.to_string()))
                                .collect(),
                        ),
                    ),
                    ("formats", Json::Array(vec![Json::Str("relative".into())])),
                    ("overlappingTokenSupport", Json::Bool(false)),
                    ("multilineTokenSupport", Json::Bool(false)),
                    ("serverCancelSupport", Json::Bool(false)),
                    ("augmentsSyntaxTokens", Json::Bool(true)),
                ]),
            ),
        ]);
        let params = Json::obj(vec![
            ("processId", Json::Num(std::process::id() as f64)),
            (
                "rootUri",
                root_uri.map(|u| Json::Str(u.into())).unwrap_or(Json::Null),
            ),
            (
                "capabilities",
                Json::obj(vec![
                    ("textDocument", text_document),
                    (
                        "workspace",
                        Json::obj(vec![
                            ("configuration", Json::Bool(true)),
                            (
                                "executeCommand",
                                Json::obj(vec![("dynamicRegistration", Json::Bool(true))]),
                            ),
                            (
                                "workspaceEdit",
                                Json::obj(vec![
                                    ("documentChanges", Json::Bool(true)),
                                    // No resourceOperations: file
                                    // create/rename/delete in an
                                    // edit is refused, not done.
                                    ("failureHandling", Json::Str("abort".into())),
                                    ("normalizesLineEndings", Json::Bool(true)),
                                ]),
                            ),
                        ]),
                    ),
                    (
                        "general",
                        Json::obj(vec![(
                            "positionEncodings",
                            Json::Array(vec![Json::Str("utf-16".into())]),
                        )]),
                    ),
                ]),
            ),
            (
                "clientInfo",
                Json::obj(vec![
                    ("name", Json::Str("Crabby Text Editor".into())),
                    ("version", Json::Str(env!("CARGO_PKG_VERSION").into())),
                ]),
            ),
        ]);
        let result = self.call("initialize", params, timeout)?;
        // A non-object result (or one without a capabilities
        // object) is a broken server, not a successful
        // initialize with null capabilities.
        let Some(capabilities) = result.get("capabilities") else {
            return Err("initialize result has no capabilities object".into());
        };
        if !matches!(capabilities, Json::Object(_)) {
            return Err("initialize capabilities is not an object".into());
        }
        // We offer only utf-16. A server selecting another
        // encoding would interpret every position differently
        // from how we compute it; refuse rather than silently
        // landing edits at wrong offsets on non-ASCII lines.
        if let Some(encoding) = capabilities.get("positionEncoding") {
            if encoding.as_str() != Some("utf-16") {
                return Err(format!(
                    "language server selected unsupported positionEncoding {}; only utf-16 was offered",
                    sanitize_display(&format!("{encoding:?}"), 64)
                ));
            }
        }
        self.capabilities = capabilities.clone();
        self.sync_kind = SyncKind::from_capabilities(&self.capabilities);
        if let Some(info) = result.get("serverInfo") {
            // Server-controlled strings: cap and strip control
            // characters before they reach UI/logs.
            let clean = |v: Option<&Json>| {
                v.and_then(Json::as_str).map(|s| {
                    s.chars()
                        .filter(|c| !crate::unicode_audit::is_display_hostile(*c))
                        .take(256)
                        .collect::<String>()
                })
            };
            self.server_name = clean(info.get("name"));
            self.server_version = clean(info.get("version"));
        }
        self.notify("initialized", Json::obj(vec![]))?;
        self.initialized = true;
        Ok(())
    }

    /// Orderly `shutdown` + `exit`; kills the child if it lingers.
    pub fn shutdown(&mut self, timeout: Duration) {
        if self.initialized && self.dead.is_none() {
            let _ = self.call("shutdown", Json::Null, timeout);
            let _ = self.notify("exit", Json::Null);
        }
        self.initialized = false;
        if let Some(mut child) = self.child.take() {
            for _ in 0..20 {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    _ => std::thread::sleep(Duration::from_millis(25)),
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn did_open(&mut self, uri: &str, language: Language, text: &str) -> Result<(), String> {
        self.require_initialized()?;
        if self.open.contains_key(uri) {
            return self.did_change(uri, text).map(|_| ());
        }
        self.notify(
            "textDocument/didOpen",
            Json::obj(vec![(
                "textDocument",
                Json::obj(vec![
                    ("uri", Json::Str(uri.into())),
                    ("languageId", Json::Str(language_id(language).into())),
                    ("version", Json::Num(1.0)),
                    ("text", Json::Str(text.into())),
                ]),
            )]),
        )?;
        self.open.insert(
            uri.to_string(),
            OpenDoc {
                version: 1,
                text: text.to_string(),
            },
        );
        Ok(())
    }

    /// Document change, synced the way the server declared
    /// (see [`SyncKind`]): one range edit under incremental
    /// sync, the whole document under full sync, and nothing
    /// under none (the local copy and version still advance,
    /// so a later dynamic registration diffs against current
    /// text). A change sharing no prefix or suffix with the
    /// previous text falls back to a full-text change event
    /// even under incremental sync. Returns false (sends
    /// nothing) when the text is unchanged, the document was
    /// never opened, or the server declared sync none.
    pub fn did_change(&mut self, uri: &str, text: &str) -> Result<bool, String> {
        if self.open.contains_key(uri) {
            self.require_initialized()?;
        }
        let sync_kind = self.sync_kind();
        let Some(doc) = self.open.get(uri) else {
            return Ok(false);
        };
        if doc.text == text {
            return Ok(false);
        }
        let change = match sync_kind {
            SyncKind::None => None,
            SyncKind::Full => Some(ContentChange::full(text)),
            SyncKind::Incremental => Some(match compute_content_change(&doc.text, text) {
                // No common prefix or suffix (the edit text is
                // the whole new document): send it as a
                // full-text change instead of a range edit.
                Some(edit) if !doc.text.is_empty() && edit.text == text => {
                    ContentChange::full(text)
                }
                Some(edit) => edit,
                // Unreachable (texts differ), but never send an
                // empty change list.
                None => ContentChange::full(text),
            }),
        };
        let version = doc.version + 1;
        // Notify before mutating local state: mutating first
        // meant a failed write left local text/version ahead
        // of the server, and a retry reported "unchanged"
        // and never sent the change (silent desync).
        if let Some(change) = change {
            self.notify(
                "textDocument/didChange",
                Json::obj(vec![
                    (
                        "textDocument",
                        Json::obj(vec![
                            ("uri", Json::Str(uri.into())),
                            ("version", Json::Num(version as f64)),
                        ]),
                    ),
                    ("contentChanges", Json::Array(vec![change.to_json()])),
                ]),
            )?;
        }
        if let Some(doc) = self.open.get_mut(uri) {
            doc.version = version;
            doc.text = text.to_string();
        }
        Ok(sync_kind != SyncKind::None)
    }

    /// Version last sent to the server for an open document, if
    /// it is open. Rename edits carrying a document version are
    /// checked against this before anything is applied.
    pub fn document_version(&self, uri: &str) -> Option<i64> {
        self.open.get(uri).map(|doc| doc.version)
    }

    pub fn did_save(&mut self, uri: &str, text: Option<&str>) -> Result<(), String> {
        if !self.open.contains_key(uri) {
            return Ok(());
        }
        self.require_initialized()?;
        let mut fields = vec![(
            "textDocument",
            Json::obj(vec![("uri", Json::Str(uri.into()))]),
        )];
        if let Some(text) = text {
            fields.push(("text", Json::Str(text.into())));
        }
        self.notify("textDocument/didSave", Json::obj(fields))
    }

    pub fn did_close(&mut self, uri: &str) -> Result<(), String> {
        if !self.open.contains_key(uri) {
            return Ok(());
        }
        self.require_initialized()?;
        // Notify before dropping local state, so a failed
        // write can be retried instead of becoming a
        // false-success no-op.
        self.notify(
            "textDocument/didClose",
            Json::obj(vec![(
                "textDocument",
                Json::obj(vec![("uri", Json::Str(uri.into()))]),
            )]),
        )?;
        self.open.remove(uri);
        self.diagnostics.remove(uri);
        Ok(())
    }

    pub fn is_open(&self, uri: &str) -> bool {
        self.open.contains_key(uri)
    }

    fn position_params(uri: &str, position: Position) -> Json {
        Json::obj(vec![
            (
                "textDocument",
                Json::obj(vec![("uri", Json::Str(uri.into()))]),
            ),
            ("position", position.to_json()),
        ])
    }

    pub fn hover(
        &mut self,
        uri: &str,
        position: Position,
        timeout: Duration,
    ) -> Result<Option<Hover>, String> {
        self.require_offered("hoverProvider", "textDocument/hover")?;
        let result = self.call(
            "textDocument/hover",
            Self::position_params(uri, position),
            timeout,
        )?;
        Ok(parse_hover(&result))
    }

    pub fn completion(
        &mut self,
        uri: &str,
        position: Position,
        timeout: Duration,
    ) -> Result<(Vec<CompletionItem>, bool), String> {
        self.require_offered("completionProvider", "textDocument/completion")?;
        let result = self.call(
            "textDocument/completion",
            Self::position_params(uri, position),
            timeout,
        )?;
        Ok(parse_completion(&result))
    }

    pub fn definition(
        &mut self,
        uri: &str,
        position: Position,
        timeout: Duration,
    ) -> Result<Vec<Location>, String> {
        self.require_offered("definitionProvider", "textDocument/definition")?;
        let result = self.call(
            "textDocument/definition",
            Self::position_params(uri, position),
            timeout,
        )?;
        Ok(parse_locations(&result))
    }

    /// Does the server offer `method`, via its static
    /// `capability_key` provider entry (bool or options object)
    /// or a dynamic registration?
    fn server_offers(&self, capability_key: &str, method: &str) -> bool {
        if self.registered.contains(method) {
            return true;
        }
        match self.capabilities.get(capability_key) {
            Some(Json::Bool(offered)) => *offered,
            Some(Json::Object(_)) => true,
            _ => false,
        }
    }

    /// Gate for request methods: initialized, alive, and the
    /// capability actually offered (static or dynamic). The
    /// supports_* predicates alone relied on caller convention;
    /// a server that never offered a method must not be asked,
    /// and nothing goes out before initialize / after shutdown.
    fn require_offered(&self, capability_key: &str, method: &str) -> Result<(), String> {
        if !self.initialized {
            return Err("language server not initialized".into());
        }
        if let Some(reason) = &self.dead {
            return Err(format!("language server unavailable: {reason}"));
        }
        if !self.server_offers(capability_key, method) {
            return Err(format!(
                "language server does not offer {method}; not requested"
            ));
        }
        Ok(())
    }

    fn require_initialized(&self) -> Result<(), String> {
        if !self.initialized {
            return Err("language server not initialized".into());
        }
        if let Some(reason) = &self.dead {
            return Err(format!("language server unavailable: {reason}"));
        }
        Ok(())
    }

    pub fn supports_hover(&self) -> bool {
        self.initialized
            && self.dead.is_none()
            && self.server_offers("hoverProvider", "textDocument/hover")
    }

    pub fn supports_completion(&self) -> bool {
        self.initialized
            && self.dead.is_none()
            && self.server_offers("completionProvider", "textDocument/completion")
    }

    pub fn supports_definition(&self) -> bool {
        self.initialized
            && self.dead.is_none()
            && self.server_offers("definitionProvider", "textDocument/definition")
    }

    pub fn supports_references(&self) -> bool {
        if !self.initialized || self.dead.is_some() {
            return false;
        }
        self.server_offers("referencesProvider", "textDocument/references")
    }

    /// `textDocument/references`: every use of the symbol at
    /// `position` (the declaration included when
    /// `include_declaration`), sorted by file/line with exact
    /// duplicates removed. The bool is true when the server
    /// returned more than [`MAX_REFERENCE_LOCATIONS`] and the
    /// list was truncated — callers must not present it as
    /// complete in that case.
    pub fn references(
        &mut self,
        uri: &str,
        position: Position,
        include_declaration: bool,
        timeout: Duration,
    ) -> Result<(Vec<Location>, bool), String> {
        self.require_offered("referencesProvider", "textDocument/references")?;
        let mut params = Self::position_params(uri, position);
        if let Json::Object(fields) = &mut params {
            fields.push((
                "context".into(),
                Json::obj(vec![(
                    "includeDeclaration",
                    Json::Bool(include_declaration),
                )]),
            ));
        }
        let result = self.call("textDocument/references", params, timeout)?;
        let raw_count = result.as_array().map(<[Json]>::len).unwrap_or(0);
        let mut locations = parse_locations(&result);
        normalize_locations(&mut locations);
        let truncated = raw_count > MAX_REFERENCE_LOCATIONS;
        locations.truncate(MAX_REFERENCE_LOCATIONS);
        Ok((locations, truncated))
    }

    pub fn supports_rename(&self) -> bool {
        if !self.initialized || self.dead.is_some() {
            return false;
        }
        self.server_offers("renameProvider", "textDocument/rename")
    }

    /// Does the server support `textDocument/prepareRename`?
    /// Only when its rename options say `prepareProvider: true`
    /// (or it dynamically registered prepareRename) — servers
    /// without it must not be asked.
    pub fn supports_prepare_rename(&self) -> bool {
        if !self.initialized || self.dead.is_some() {
            return false;
        }
        if self.registered.contains("textDocument/prepareRename") {
            return true;
        }
        matches!(
            self.capabilities
                .get("renameProvider")
                .and_then(|provider| provider.get("prepareProvider")),
            Some(Json::Bool(true))
        )
    }

    /// `textDocument/prepareRename`: Ok(None) = the server says
    /// this position cannot be renamed.
    pub fn prepare_rename(
        &mut self,
        uri: &str,
        position: Position,
        timeout: Duration,
    ) -> Result<Option<PrepareRename>, String> {
        if !self.supports_prepare_rename() {
            return Err(
                "language server does not offer textDocument/prepareRename; not requested".into(),
            );
        }
        let result = self.call(
            "textDocument/prepareRename",
            Self::position_params(uri, position),
            timeout,
        )?;
        parse_prepare_rename(&result)
    }

    /// `textDocument/rename`: the workspace edit for renaming
    /// the symbol at `position` to `new_name`, strictly parsed
    /// (resource operations refused). Applying it is the
    /// caller's job; nothing is written to disk here.
    pub fn rename(
        &mut self,
        uri: &str,
        position: Position,
        new_name: &str,
        timeout: Duration,
    ) -> Result<WorkspaceEdit, String> {
        self.require_offered("renameProvider", "textDocument/rename")?;
        let mut params = Self::position_params(uri, position);
        if let Json::Object(fields) = &mut params {
            fields.push(("newName".into(), Json::Str(new_name.into())));
        }
        let result = self.call("textDocument/rename", params, timeout)?;
        parse_workspace_edit(&result)
    }

    pub fn supports_formatting(&self) -> bool {
        if !self.initialized || self.dead.is_some() {
            return false;
        }
        self.server_offers("documentFormattingProvider", "textDocument/formatting")
    }

    pub fn supports_range_formatting(&self) -> bool {
        if !self.initialized || self.dead.is_some() {
            return false;
        }
        self.server_offers(
            "documentRangeFormattingProvider",
            "textDocument/rangeFormatting",
        )
    }

    /// `textDocument/formatting`: edits for the whole document
    /// (empty = already formatted / no changes).
    pub fn formatting(
        &mut self,
        uri: &str,
        options: FormattingOptions,
        timeout: Duration,
    ) -> Result<Vec<TextEdit>, String> {
        self.require_offered("documentFormattingProvider", "textDocument/formatting")?;
        let params = Json::obj(vec![
            (
                "textDocument",
                Json::obj(vec![("uri", Json::Str(uri.into()))]),
            ),
            ("options", options.to_json()),
        ]);
        let result = self.call("textDocument/formatting", params, timeout)?;
        parse_text_edits(&result)
    }

    /// `textDocument/rangeFormatting`: edits for `range` only
    /// (servers typically expand it to whole lines).
    pub fn range_formatting(
        &mut self,
        uri: &str,
        range: Range,
        options: FormattingOptions,
        timeout: Duration,
    ) -> Result<Vec<TextEdit>, String> {
        self.require_offered(
            "documentRangeFormattingProvider",
            "textDocument/rangeFormatting",
        )?;
        let params = Json::obj(vec![
            (
                "textDocument",
                Json::obj(vec![("uri", Json::Str(uri.into()))]),
            ),
            ("range", range.to_json()),
            ("options", options.to_json()),
        ]);
        let result = self.call("textDocument/rangeFormatting", params, timeout)?;
        parse_text_edits(&result)
    }
    pub fn supports_code_actions(&self) -> bool {
        if !self.initialized || self.dead.is_some() {
            return false;
        }
        self.server_offers("codeActionProvider", "textDocument/codeAction")
    }

    /// `textDocument/codeAction` for `range`, with the
    /// diagnostics overlapping it as context (quick fixes are
    /// matched to them server-side). Only kinds this client
    /// advertised are requested.
    pub fn code_actions(
        &mut self,
        uri: &str,
        range: Range,
        diagnostics: &[Diagnostic],
        timeout: Duration,
    ) -> Result<CodeActions, String> {
        self.require_offered("codeActionProvider", "textDocument/codeAction")?;
        let context_diags: Vec<Json> = diagnostics
            .iter()
            .filter(|d| d.range.start <= range.end && range.start <= d.range.end)
            .take(256)
            .map(Diagnostic::to_json)
            .collect();
        let params = Json::obj(vec![
            (
                "textDocument",
                Json::obj(vec![("uri", Json::Str(uri.into()))]),
            ),
            ("range", range.to_json()),
            (
                "context",
                Json::obj(vec![
                    ("diagnostics", Json::Array(context_diags)),
                    (
                        "only",
                        Json::Array(
                            [
                                "quickfix",
                                "refactor",
                                "refactor.extract",
                                "refactor.inline",
                                "refactor.rewrite",
                                "source",
                                "source.organizeImports",
                                "source.fixAll",
                            ]
                            .iter()
                            .map(|k| Json::Str(k.to_string()))
                            .collect(),
                        ),
                    ),
                    // 1 = Invoked (the user asked, Ctrl+.).
                    ("triggerKind", Json::Num(1.0)),
                ]),
            ),
        ]);
        let result = self.call("textDocument/codeAction", params, timeout)?;
        parse_code_actions(&result)
    }

    pub fn supports_execute_command(&self) -> bool {
        if !self.initialized || self.dead.is_some() {
            return false;
        }
        self.server_offers("executeCommandProvider", "workspace/executeCommand")
    }

    /// `workspace/executeCommand`: run a server command the
    /// user explicitly picked from the code-action list. The
    /// result is discarded; a server that answers by asking
    /// `workspace/applyEdit` still gets the honest refusal
    /// (edits are never applied silently).
    pub fn execute_command(
        &mut self,
        command: &LspCommand,
        timeout: Duration,
    ) -> Result<(), String> {
        self.require_initialized()?;
        // Only commands the server declared (static provider
        // options or a dynamic registration) may run. No
        // declaration at all — absent provider, provider
        // without a commands list, malformed commands — is
        // not allow-all: absence was treated as permission
        // and any command could be executed.
        let declared: Option<HashSet<String>> =
            if let Some(commands) = &self.dynamic_execute_commands {
                Some(commands.clone())
            } else if let Some(commands) = self
                .capabilities
                .get("executeCommandProvider")
                .and_then(|provider| provider.get("commands"))
                .and_then(Json::as_array)
            {
                Some(
                    commands
                        .iter()
                        .filter_map(Json::as_str)
                        .take(1024)
                        .map(str::to_string)
                        .collect(),
                )
            } else {
                None
            };
        match declared {
            Some(declared) if declared.contains(&command.command) => {}
            _ => {
                return Err(format!(
                    "language server did not declare command {:?}; not executed",
                    sanitize_display(&command.command, 128)
                ));
            }
        }
        let params = Json::obj(vec![
            ("command", Json::Str(command.command.clone())),
            ("arguments", Json::Array(command.arguments.clone())),
        ]);
        self.call("workspace/executeCommand", params, timeout)?;
        Ok(())
    }

    /// The server's semantic-tokens legend, when it offers
    /// full-document tokens: static provider options (which
    /// must declare `full`), or a dynamic registration.
    fn semantic_tokens_legend(&self) -> Option<(Vec<String>, Vec<String>)> {
        if let Some(legend) = &self.dynamic_semantic_legend {
            if self.registered.contains("textDocument/semanticTokens/full") {
                return Some(legend.clone());
            }
        }
        let provider = self.capabilities.get("semanticTokensProvider")?;
        // `full` is `true` or an options object (`{delta}`):
        // false/null/a string/0 do not offer full tokens.
        match provider.get("full")? {
            Json::Bool(true) | Json::Object(_) => {}
            _ => return None,
        }
        semantic_legend(provider)
    }

    pub fn supports_semantic_tokens(&self) -> bool {
        if !self.initialized || self.dead.is_some() {
            return false;
        }
        self.semantic_tokens_legend().is_some()
    }

    /// `textDocument/semanticTokens/full`: the server's
    /// tokens for the document, remapped onto the standard
    /// legend (see [`parse_semantic_tokens`]).
    pub fn semantic_tokens(
        &mut self,
        uri: &str,
        timeout: Duration,
    ) -> Result<Vec<crate::semantic_tokens::SemanticToken>, String> {
        self.require_initialized()?;
        let (types, modifiers) = self
            .semantic_tokens_legend()
            .ok_or("language server does not offer semantic tokens")?;
        let params = Json::obj(vec![(
            "textDocument",
            Json::obj(vec![("uri", Json::Str(uri.into()))]),
        )]);
        let result = self.call("textDocument/semanticTokens/full", params, timeout)?;
        parse_semantic_tokens(&result, &types, &modifiers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use std::sync::{Arc, Mutex};

    #[test]
    fn json_round_trip_and_escapes() {
        let value = Json::parse(r#"{"a":[1,-2.5e2,true,null,"x\né😀"],"b":{"c":"d"}}"#).unwrap();
        assert_eq!(value.get("a").unwrap().as_array().unwrap().len(), 5);
        let text = value.to_string_compact();
        assert_eq!(Json::parse(&text).unwrap(), value);
        // Surrogate pair escape decodes to the astral character.
        assert_eq!(
            Json::parse(r#""\ud83e\udd80""#).unwrap(),
            Json::Str("🦀".into())
        );
        // Lone surrogate is rejected (proof24), not degraded
        // to a replacement char the server never sent.
        assert!(Json::parse(r#""\ud83e x""#).is_err());
        for bad in ["{", "[1,]", "\"unterminated", "tru", "{\"a\":}", "01x", ""] {
            assert!(Json::parse(bad).is_err(), "should reject {bad:?}");
        }
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert!(Json::parse(&deep).is_err(), "depth cap");
    }

    #[test]
    fn long_string_parses_and_positions_are_strict() {
        // Regression: per-character whole-rest UTF-8
        // validation made long strings quadratic.
        let body = "é".repeat(128 * 1024);
        let parsed = Json::parse(&format!("\"{body}\"")).unwrap();
        assert_eq!(parsed, Json::Str(body));
        // Malformed positions are refused, not coerced to a
        // wrong edit offset.
        for bad in [
            r#"{"line":-1,"character":0}"#,
            r#"{"line":0,"character":1.5}"#,
            r#"{"line":4294967296,"character":0}"#,
            r#"{"line":"0","character":0}"#,
        ] {
            assert!(
                Position::from_json(&Json::parse(bad).unwrap()).is_none(),
                "{bad}"
            );
        }
        let ok = Position::from_json(&Json::parse(r#"{"line":3,"character":7}"#).unwrap());
        assert_eq!(
            ok,
            Some(Position {
                line: 3,
                character: 7
            })
        );
    }

    #[test]
    fn framing_incremental_and_headers() {
        let msg = Json::obj(vec![("jsonrpc", Json::Str("2.0".into()))]);
        let frame = encode_frame(&msg);
        let mut decoder = FrameDecoder::new();
        let mut got = Vec::new();
        for chunk in frame.chunks(3) {
            got.extend(decoder.push(chunk).unwrap());
        }
        assert_eq!(got, vec![msg.clone()]);
        // Content-Type header + two frames in one chunk.
        let body = msg.to_string_compact();
        let raw = format!(
            "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut both = raw.into_bytes();
        both.extend_from_slice(&encode_frame(&msg));
        let mut decoder = FrameDecoder::new();
        assert_eq!(decoder.push(&both).unwrap().len(), 2);
        // Missing / bogus length and oversize are hard errors.
        let mut decoder = FrameDecoder::new();
        assert!(decoder.push(b"X-Test: 1\r\n\r\n{}").is_err());
        let mut decoder = FrameDecoder::new();
        assert!(decoder.push(b"Content-Length: nope\r\n\r\n{}").is_err());
        let mut decoder = FrameDecoder::new();
        let huge = format!("Content-Length: {}\r\n\r\n", MAX_MESSAGE_BYTES + 1);
        assert!(decoder.push(huge.as_bytes()).is_err());
    }

    #[test]
    fn utf16_position_mapping() {
        let text = "aé🦀b\nsecond\n";
        // 'a'(1) 'é'(1) '🦀'(2) -> b at unit 4, byte 1+2+4=7.
        assert_eq!(
            offset_to_position(text, 7),
            Position {
                line: 0,
                character: 4
            }
        );
        assert_eq!(
            position_to_offset(
                text,
                Position {
                    line: 0,
                    character: 4
                }
            ),
            7
        );
        // Inside the crab's surrogate pair snaps to its start.
        assert_eq!(
            position_to_offset(
                text,
                Position {
                    line: 0,
                    character: 3
                }
            ),
            3
        );
        // Clamps: past line end, past document end.
        assert_eq!(
            position_to_offset(
                text,
                Position {
                    line: 0,
                    character: 99
                }
            ),
            8
        );
        assert_eq!(
            position_to_offset(
                text,
                Position {
                    line: 99,
                    character: 0
                }
            ),
            text.len()
        );
        assert_eq!(
            offset_to_position(text, 9),
            Position {
                line: 1,
                character: 0
            }
        );
    }

    /// Apply a range edit the way a server would, via the
    /// UTF-16 position mapping.
    fn apply_change(old: &str, change: &ContentChange) -> String {
        let Some(range) = change.range else {
            return change.text.clone();
        };
        let start = position_to_offset(old, range.start);
        let end = position_to_offset(old, range.end);
        let mut out = String::with_capacity(old.len() + change.text.len());
        out.push_str(&old[..start]);
        out.push_str(&change.text);
        out.push_str(&old[end..]);
        out
    }

    #[test]
    fn content_change_diff_cases() {
        // (old, new, expected start, expected end, expected text)
        let cases: &[(&str, &str, (u32, u32), (u32, u32), &str)] = &[
            // Insert / delete / replace on one line.
            ("hello", "hello world", (0, 5), (0, 5), " world"),
            ("hello world", "hello", (0, 5), (0, 11), ""),
            ("hello world", "hello crab", (0, 6), (0, 11), "crab"),
            ("abc", "aXbc", (0, 1), (0, 1), "X"),
            // Multiline insert and delete spanning lines.
            ("one\ntwo\n", "one\nTWO\ntwo\n", (1, 0), (1, 0), "TWO\n"),
            // "two"/"three" share the 't', so the diff starts
            // one column in; applying it is still exact.
            ("one\ntwo\nthree\n", "one\nthree\n", (1, 1), (2, 1), ""),
            ("one\ntwo\n", "one\n2\n", (1, 0), (1, 3), "2"),
            // Empty document and delete-everything.
            ("", "fn main() {}", (0, 0), (0, 0), "fn main() {}"),
            ("fn main() {}", "", (0, 0), (0, 12), ""),
            // Full replacement: whole range, whole text.
            ("abc", "xyz", (0, 0), (0, 3), "xyz"),
            // Unicode: é is one UTF-16 unit, the crab is two.
            ("café", "cafés", (0, 4), (0, 4), "s"),
            ("a🦀b", "a🦀🦀b", (0, 3), (0, 3), "🦀"),
            ("a🦀b", "ab", (0, 1), (0, 3), ""),
            ("🦀\n🦀", "🦀\n🦀🦀", (1, 2), (1, 2), "🦀"),
            // Shared leading byte, different character: é/è must
            // not split at the common 0xC3 byte.
            ("é", "è", (0, 0), (0, 1), "è"),
            ("xéy", "xèy", (0, 1), (0, 2), "è"),
            // Repeated text: prefix wins, suffix does not
            // over-consume (inserting into "aaa").
            ("aaa", "aaaa", (0, 3), (0, 3), "a"),
            ("aaaa", "aaa", (0, 3), (0, 4), ""),
        ];
        for (old, new, start, end, text) in cases {
            let change = compute_content_change(old, new)
                .unwrap_or_else(|| panic!("no change for {old:?} -> {new:?}"));
            assert_eq!(
                change.range,
                Some(Range {
                    start: Position {
                        line: start.0,
                        character: start.1
                    },
                    end: Position {
                        line: end.0,
                        character: end.1
                    },
                }),
                "{old:?} -> {new:?}"
            );
            assert_eq!(change.text, *text, "{old:?} -> {new:?}");
            assert_eq!(apply_change(old, &change), *new, "{old:?} -> {new:?}");
        }
        // rangeLength counts UTF-16 units of the replaced text.
        let change = compute_content_change("a🦀b", "ab").unwrap();
        assert_eq!(change.range_length, Some(2));
        let change = compute_content_change("hello", "hello!").unwrap();
        assert_eq!(change.range_length, Some(0));
        // Equal texts: no change.
        assert_eq!(compute_content_change("same", "same"), None);
        assert_eq!(compute_content_change("", ""), None);
    }

    #[test]
    fn sync_kind_parsing() {
        let parse = |s: &str| SyncKind::from_capabilities(&Json::parse(s).unwrap());
        assert_eq!(parse(r#"{"textDocumentSync":2}"#), SyncKind::Incremental);
        assert_eq!(parse(r#"{"textDocumentSync":1}"#), SyncKind::Full);
        assert_eq!(parse(r#"{"textDocumentSync":0}"#), SyncKind::None);
        assert_eq!(
            parse(r#"{"textDocumentSync":{"openClose":true,"change":2}}"#),
            SyncKind::Incremental
        );
        assert_eq!(
            parse(r#"{"textDocumentSync":{"openClose":true,"change":0}}"#),
            SyncKind::None
        );
        // Undeclared / options without change / bogus: full,
        // the pre-incremental behaviour.
        assert_eq!(parse(r#"{}"#), SyncKind::Full);
        assert_eq!(
            parse(r#"{"textDocumentSync":{"openClose":true}}"#),
            SyncKind::Full
        );
        assert_eq!(parse(r#"{"textDocumentSync":7}"#), SyncKind::Full);
        assert_eq!(
            parse(r#"{"textDocumentSync":"incremental"}"#),
            SyncKind::Full
        );
    }

    #[test]
    fn uri_round_trip() {
        let uri = uri_for_path(Path::new("/home/u/my file #1.rs"));
        // On Windows a rooted path gains the current drive letter.
        #[cfg(not(windows))]
        assert_eq!(uri, "file:///home/u/my%20file%20%231.rs");
        #[cfg(windows)]
        assert!(uri.ends_with(":/home/u/my%20file%20%231.rs"), "{uri}");
        #[cfg(not(windows))]
        assert_eq!(
            path_for_uri(&uri),
            Some(PathBuf::from("/home/u/my file #1.rs"))
        );
        assert_eq!(
            path_for_uri("file:///C:/Users/u/a%20b.rs"),
            Some(PathBuf::from("C:/Users/u/a b.rs"))
        );
        assert_eq!(path_for_uri("untitled:Untitled-1"), None);
        assert_eq!(language_id(Language::Rust), "rust");
        assert_eq!(language_id(Language::Shell), "shellscript");
    }

    #[test]
    fn result_parsers() {
        let hover = Json::parse(
            r#"{"contents":{"kind":"markdown","value":"fn open()"},"range":{"start":{"line":1,"character":2},"end":{"line":1,"character":6}}}"#,
        )
        .unwrap();
        let parsed = parse_hover(&hover).unwrap();
        assert_eq!(parsed.text, "fn open()");
        assert_eq!(parsed.range.unwrap().start.line, 1);
        let legacy =
            Json::parse(r#"{"contents":[{"language":"rust","value":"let x"},"docs"]}"#).unwrap();
        assert_eq!(parse_hover(&legacy).unwrap().text, "let x\n\ndocs");
        assert!(parse_hover(&Json::Null).is_none());

        let list = Json::parse(
            r#"{"isIncomplete":true,"items":[{"label":"open","detail":"fn","textEdit":{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":2}},"newText":"open()"}},{"label":"close","insertText":"close()"},{"label":"plain"}]}"#,
        )
        .unwrap();
        let (items, incomplete) = parse_completion(&list);
        assert!(incomplete);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].insert_text, "open()");
        assert_eq!(items[1].insert_text, "close()");
        assert_eq!(items[2].insert_text, "plain");
        let (items, incomplete) = parse_completion(&Json::parse(r#"[{"label":"a"}]"#).unwrap());
        assert_eq!(items.len(), 1);
        assert!(!incomplete);

        let defs = Json::parse(
            r#"[{"uri":"file:///a.rs","range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}}},{"targetUri":"file:///b.rs","targetRange":{"start":{"line":2,"character":0},"end":{"line":9,"character":0}},"targetSelectionRange":{"start":{"line":2,"character":3},"end":{"line":2,"character":7}}}]"#,
        )
        .unwrap();
        let locations = parse_locations(&defs);
        assert_eq!(locations.len(), 2);
        assert_eq!(locations[1].uri, "file:///b.rs");
        assert_eq!(locations[1].range.start.character, 3);
        assert!(parse_locations(&Json::Null).is_empty());
    }

    /// In-memory transport: written frames collect in a shared
    /// buffer; the test injects server messages through the channel.
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    type TestTransport = (
        LspClient,
        Arc<Mutex<Vec<u8>>>,
        std::sync::mpsc::Sender<Result<Json, String>>,
    );

    fn test_client() -> TestTransport {
        let written = Arc::new(Mutex::new(Vec::new()));
        let (tx, rx) = channel();
        let client = LspClient::from_transport(Box::new(SharedWriter(written.clone())), rx);
        (client, written, tx)
    }

    fn written_messages(written: &Arc<Mutex<Vec<u8>>>) -> Vec<Json> {
        let bytes = written.lock().unwrap().clone();
        FrameDecoder::new().push(&bytes).unwrap()
    }

    /// Spawn a fake server thread that answers each request with
    /// `responder(method)` and records notifications.
    fn fake_server(
        written: Arc<Mutex<Vec<u8>>>,
        tx: std::sync::mpsc::Sender<Result<Json, String>>,
        responder: impl Fn(&str) -> Json + Send + 'static,
    ) -> Arc<Mutex<Vec<Json>>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_thread = seen.clone();
        std::thread::spawn(move || {
            let mut decoder = FrameDecoder::new();
            let mut consumed = 0usize;
            for _ in 0..20000 {
                let bytes = written.lock().unwrap().clone();
                if bytes.len() > consumed {
                    let fresh = bytes[consumed..].to_vec();
                    consumed = bytes.len();
                    if let Ok(messages) = decoder.push(&fresh) {
                        for message in messages {
                            seen_thread.lock().unwrap().push(message.clone());
                            if let (Some(id), Some(method)) = (
                                message.get("id").and_then(Json::as_i64),
                                message.get("method").and_then(Json::as_str),
                            ) {
                                let reply = Json::obj(vec![
                                    ("jsonrpc", Json::Str("2.0".into())),
                                    ("id", Json::Num(id as f64)),
                                    ("result", responder(method)),
                                ]);
                                if tx.send(Ok(reply)).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        seen
    }

    #[test]
    fn initialize_did_open_change_close_flow() {
        let (mut client, written, tx) = test_client();
        let seen = fake_server(written.clone(), tx, |method| {
            match method {
            "initialize" => Json::parse(
                r#"{"capabilities":{"hoverProvider":true},"serverInfo":{"name":"fake-ls","version":"1.2"}}"#,
            )
            .unwrap(),
            _ => Json::Null,
        }
        });
        client
            .initialize(Some("file:///home/u"), Duration::from_secs(5))
            .unwrap();
        assert!(client.is_initialized());
        assert_eq!(client.server_name.as_deref(), Some("fake-ls"));
        assert_eq!(
            client.capabilities().get("hoverProvider"),
            Some(&Json::Bool(true))
        );
        // The initialize params advertise only real capabilities.
        let init = seen.lock().unwrap()[0].clone();
        let caps = init.get("params").unwrap().get("capabilities").unwrap();
        assert_eq!(
            caps.get("textDocument")
                .unwrap()
                .get("completion")
                .unwrap()
                .get("completionItem")
                .unwrap()
                .get("snippetSupport"),
            Some(&Json::Bool(false))
        );

        let uri = "file:///home/u/main.rs";
        client
            .did_open(uri, Language::Rust, "fn main() {}")
            .unwrap();
        // Unchanged text sends nothing; changed text bumps version.
        assert!(!client.did_change(uri, "fn main() {}").unwrap());
        assert!(client.did_change(uri, "fn main() { }").unwrap());
        client.did_save(uri, Some("fn main() { }")).unwrap();
        client.did_close(uri).unwrap();
        assert!(!client.is_open(uri));
        std::thread::sleep(Duration::from_millis(30));
        let methods: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(|m| m.get("method").and_then(Json::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            methods,
            vec![
                "initialize",
                "initialized",
                "textDocument/didOpen",
                "textDocument/didChange",
                "textDocument/didSave",
                "textDocument/didClose",
            ]
        );
        let change = seen
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.get("method").and_then(Json::as_str) == Some("textDocument/didChange"))
            .unwrap()
            .clone();
        assert_eq!(
            change
                .get("params")
                .unwrap()
                .get("textDocument")
                .unwrap()
                .get("version"),
            Some(&Json::Num(2.0))
        );
    }

    fn did_change_params(seen: &Arc<Mutex<Vec<Json>>>) -> Vec<Json> {
        std::thread::sleep(Duration::from_millis(30));
        seen.lock()
            .unwrap()
            .iter()
            .filter(|m| m.get("method").and_then(Json::as_str) == Some("textDocument/didChange"))
            .map(|m| m.get("params").unwrap().clone())
            .collect()
    }

    fn change_entry(params: &Json) -> Json {
        params
            .get("contentChanges")
            .and_then(Json::as_array)
            .unwrap()[0]
            .clone()
    }

    #[test]
    fn incremental_sync_sends_range_edits() {
        let (mut client, written, tx) = test_client();
        let seen = fake_server(written.clone(), tx, |method| {
            match method {
            "initialize" => Json::parse(
                r#"{"capabilities":{"textDocumentSync":{"openClose":true,"change":2}},"serverInfo":{"name":"fake-incr"}}"#,
            )
            .unwrap(),
            _ => Json::Null,
        }
        });
        client.initialize(None, Duration::from_secs(5)).unwrap();
        assert_eq!(client.sync_kind(), SyncKind::Incremental);
        let uri = "file:///home/u/main.rs";
        client
            .did_open(uri, Language::Rust, "fn main() {\n    let x = 1;\n}\n")
            .unwrap();
        // Small insert: one range edit, version 2.
        assert!(client
            .did_change(uri, "fn main() {\n    let x = 12;\n}\n")
            .unwrap());
        // Emoji insert at line start: UTF-16 range, version 3.
        assert!(client
            .did_change(uri, "🦀fn main() {\n    let x = 12;\n}\n")
            .unwrap());
        // No common prefix/suffix: full-text fallback, version 4.
        assert!(client.did_change(uri, "completely different").unwrap());
        // Unchanged: nothing sent.
        assert!(!client.did_change(uri, "completely different").unwrap());

        let changes = did_change_params(&seen);
        assert_eq!(changes.len(), 3);
        let versions: Vec<Option<&Json>> = changes
            .iter()
            .map(|p| p.get("textDocument").unwrap().get("version"))
            .collect();
        assert_eq!(
            versions,
            vec![
                Some(&Json::Num(2.0)),
                Some(&Json::Num(3.0)),
                Some(&Json::Num(4.0))
            ]
        );
        let first = change_entry(&changes[0]);
        assert_eq!(
            first.get("range"),
            Some(
                &Json::parse(
                    r#"{"start":{"line":1,"character":13},"end":{"line":1,"character":13}}"#
                )
                .unwrap()
            )
        );
        assert_eq!(first.get("rangeLength"), Some(&Json::Num(0.0)));
        assert_eq!(first.get("text"), Some(&Json::Str("2".into())));
        let second = change_entry(&changes[1]);
        assert_eq!(
            second.get("range"),
            Some(
                &Json::parse(
                    r#"{"start":{"line":0,"character":0},"end":{"line":0,"character":0}}"#
                )
                .unwrap()
            )
        );
        assert_eq!(second.get("text"), Some(&Json::Str("🦀".into())));
        // Fallback carries no range at all.
        let third = change_entry(&changes[2]);
        assert_eq!(third.get("range"), None);
        assert_eq!(third.get("rangeLength"), None);
        assert_eq!(
            third.get("text"),
            Some(&Json::Str("completely different".into()))
        );
    }

    #[test]
    fn full_and_none_sync_kinds() {
        // Full (bare number): whole document, no range.
        let (mut client, written, tx) = test_client();
        let seen = fake_server(written.clone(), tx, |method| match method {
            "initialize" => Json::parse(r#"{"capabilities":{"textDocumentSync":1}}"#).unwrap(),
            _ => Json::Null,
        });
        client.initialize(None, Duration::from_secs(5)).unwrap();
        assert_eq!(client.sync_kind(), SyncKind::Full);
        let uri = "file:///a.rs";
        client.did_open(uri, Language::Rust, "abc").unwrap();
        assert!(client.did_change(uri, "abcd").unwrap());
        let changes = did_change_params(&seen);
        assert_eq!(changes.len(), 1);
        let entry = change_entry(&changes[0]);
        assert_eq!(entry.get("range"), None);
        assert_eq!(entry.get("text"), Some(&Json::Str("abcd".into())));

        // None: no didChange is sent, but the local copy
        // advances (a later edit diffs against current text,
        // and unchanged text still sends nothing).
        let (mut client, written, tx) = test_client();
        let seen = fake_server(written.clone(), tx, |method| match method {
            "initialize" => Json::parse(r#"{"capabilities":{"textDocumentSync":0}}"#).unwrap(),
            _ => Json::Null,
        });
        client.initialize(None, Duration::from_secs(5)).unwrap();
        assert_eq!(client.sync_kind(), SyncKind::None);
        client.did_open(uri, Language::Rust, "abc").unwrap();
        assert!(!client.did_change(uri, "abcd").unwrap());
        assert!(!client.did_change(uri, "abcd").unwrap());
        assert!(did_change_params(&seen).is_empty());
    }

    #[test]
    fn dynamic_sync_registration_overrides_static() {
        let (mut client, written, tx) = test_client();
        let seen = fake_server(written.clone(), tx.clone(), |method| match method {
            "initialize" => Json::parse(r#"{"capabilities":{"textDocumentSync":1}}"#).unwrap(),
            _ => Json::Null,
        });
        client.initialize(None, Duration::from_secs(5)).unwrap();
        let uri = "file:///a.rs";
        client.did_open(uri, Language::Rust, "abc").unwrap();
        // Server dynamically registers incremental didChange.
        tx.send(Ok(Json::parse(
            r#"{"jsonrpc":"2.0","id":7,"method":"client/registerCapability","params":{"registrations":[{"id":"sync","method":"textDocument/didChange","registerOptions":{"syncKind":2}}]}}"#,
        )
        .unwrap()))
        .unwrap();
        client.poll();
        assert_eq!(client.sync_kind(), SyncKind::Incremental);
        assert!(client.did_change(uri, "abcd").unwrap());
        // Unregistering restores the static full kind.
        tx.send(Ok(Json::parse(
            r#"{"jsonrpc":"2.0","id":8,"method":"client/unregisterCapability","params":{"unregistrations":[{"id":"sync","method":"textDocument/didChange"}]}}"#,
        )
        .unwrap()))
        .unwrap();
        client.poll();
        assert_eq!(client.sync_kind(), SyncKind::Full);
        assert!(client.did_change(uri, "abcde").unwrap());

        let changes = did_change_params(&seen);
        assert_eq!(changes.len(), 2);
        let first = change_entry(&changes[0]);
        assert_eq!(
            first.get("range"),
            Some(
                &Json::parse(
                    r#"{"start":{"line":0,"character":3},"end":{"line":0,"character":3}}"#
                )
                .unwrap()
            )
        );
        assert_eq!(first.get("text"), Some(&Json::Str("d".into())));
        let second = change_entry(&changes[1]);
        assert_eq!(second.get("range"), None);
        assert_eq!(second.get("text"), Some(&Json::Str("abcde".into())));
    }

    #[test]
    fn diagnostics_and_server_requests() {
        let (mut client, written, tx) = test_client();
        let uri = "file:///home/u/main.rs";
        tx.send(Ok(Json::parse(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{{"uri":"{uri}","diagnostics":[{{"range":{{"start":{{"line":0,"character":3}},"end":{{"line":0,"character":7}}}},"severity":1,"code":"E0308","source":"rustc","message":"mismatched types"}},{{"range":{{"start":{{"line":1,"character":0}},"end":{{"line":1,"character":1}}}},"severity":2,"message":"unused"}}]}}}}"#
        ))
        .unwrap()))
        .unwrap();
        tx.send(Ok(Json::parse(
            r#"{"jsonrpc":"2.0","id":99,"method":"workspace/configuration","params":{"items":[{"section":"a"},{"section":"b"}]}}"#,
        )
        .unwrap()))
        .unwrap();
        tx.send(Ok(Json::parse(
            r#"{"jsonrpc":"2.0","id":100,"method":"workspace/applyEdit","params":{"edit":{}}}"#,
        )
        .unwrap()))
            .unwrap();
        tx.send(Ok(Json::parse(
            r#"{"jsonrpc":"2.0","id":101,"method":"workspace/symbol","params":{}}"#,
        )
        .unwrap()))
            .unwrap();
        let events = client.poll();
        assert_eq!(
            events,
            vec![LspEvent::Diagnostics {
                uri: uri.to_string()
            }]
        );
        let diags = client.diagnostics_for(uri);
        assert_eq!(diags.len(), 2);
        assert_eq!(diags[0].severity, Severity::Error);
        assert_eq!(diags[0].code.as_deref(), Some("E0308"));
        assert_eq!(client.diagnostic_counts(), (1, 1));
        let replies = written_messages(&written);
        assert_eq!(replies.len(), 3);
        assert_eq!(
            replies[0].get("result"),
            Some(&Json::Array(vec![Json::Null, Json::Null]))
        );
        assert_eq!(
            replies[1].get("result").unwrap().get("applied"),
            Some(&Json::Bool(false))
        );
        assert_eq!(
            replies[2].get("error").unwrap().get("code"),
            Some(&Json::Num(-32601.0))
        );
    }

    #[test]
    fn hover_completion_definition_requests_and_timeout() {
        let (mut client, written, tx) = test_client();
        let _seen = fake_server(written, tx, |method| {
            match method {
            "initialize" => Json::parse(
                r#"{"capabilities":{"hoverProvider":true,"completionProvider":{},"definitionProvider":true}}"#,
            )
            .unwrap(),
            "textDocument/hover" => {
                Json::parse(r#"{"contents":{"kind":"plaintext","value":"fn open()"}}"#).unwrap()
            }
            "textDocument/completion" => {
                Json::parse(r#"[{"label":"open","detail":"fn"}]"#).unwrap()
            }
            "textDocument/definition" => Json::parse(
                r#"{"uri":"file:///a.rs","range":{"start":{"line":4,"character":1},"end":{"line":4,"character":5}}}"#,
            )
            .unwrap(),
            _ => Json::Null,
        }
        });
        client.initialize(None, Duration::from_secs(5)).unwrap();
        let pos = Position {
            line: 0,
            character: 3,
        };
        let hover = client
            .hover("file:///a.rs", pos, Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(hover.text, "fn open()");
        let (items, _) = client
            .completion("file:///a.rs", pos, Duration::from_secs(5))
            .unwrap();
        assert_eq!(items[0].label, "open");
        let defs = client
            .definition("file:///a.rs", pos, Duration::from_secs(5))
            .unwrap();
        assert_eq!(defs[0].range.start.line, 4);

        // A server that never answers times out and gets cancelled.
        let (mut silent, written, _tx) = test_client();
        silent.initialized = true;
        silent.capabilities = Json::parse(r#"{"hoverProvider":true}"#).unwrap();
        let err = silent
            .hover("file:///a.rs", pos, Duration::from_millis(60))
            .unwrap_err();
        assert!(err.contains("did not answer"), "{err}");
        let sent = written_messages(&written);
        assert_eq!(
            sent.last().unwrap().get("method").and_then(Json::as_str),
            Some("$/cancelRequest")
        );
    }

    fn edit(sl: u32, sc: u32, el: u32, ec: u32, new_text: &str) -> TextEdit {
        TextEdit {
            range: Range {
                start: Position {
                    line: sl,
                    character: sc,
                },
                end: Position {
                    line: el,
                    character: ec,
                },
            },
            new_text: new_text.to_string(),
        }
    }

    #[test]
    fn text_edits_parse_strictly() {
        assert_eq!(parse_text_edits(&Json::Null).unwrap(), vec![]);
        let ok = Json::parse(
            r#"[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":2}},"newText":"fn"}]"#,
        )
        .unwrap();
        assert_eq!(parse_text_edits(&ok).unwrap(), vec![edit(0, 0, 0, 2, "fn")]);
        for bad in [
            r#"{}"#,
            r#"[{"newText":"x"}]"#,
            r#"[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}}}]"#,
            // Ends before it starts.
            r#"[{"range":{"start":{"line":1,"character":0},"end":{"line":0,"character":0}},"newText":"x"}]"#,
        ] {
            assert!(
                parse_text_edits(&Json::parse(bad).unwrap()).is_err(),
                "should reject {bad}"
            );
        }
    }

    #[test]
    fn apply_text_edits_atomic_and_validated() {
        let text = "fn  main( ) {\nprintln!(\"é🦀\");\n}\n";
        // Unsorted, multi-line, CRLF in newText, insert at EOF
        // (start of the empty final line).
        let edits = vec![
            edit(1, 0, 1, 0, "    "),
            edit(0, 2, 0, 11, " main()"),
            edit(3, 0, 3, 0, "// done\r\n"),
        ];
        assert_eq!(
            apply_text_edits(text, &edits).unwrap(),
            "fn main() {\n    println!(\"é🦀\");\n}\n// done\n"
        );
        // Adjacent edits and same-offset inserts keep server order.
        assert_eq!(
            apply_text_edits("ab", &[edit(0, 0, 0, 1, "x"), edit(0, 1, 0, 2, "y")]).unwrap(),
            "xy"
        );
        assert_eq!(
            apply_text_edits("ab", &[edit(0, 1, 0, 1, "X"), edit(0, 1, 0, 1, "Y")]).unwrap(),
            "aXYb"
        );
        // UTF-16 columns: the crab occupies units 11..13 on line 1
        // (println!(" = 10 units, é = 1, then the crab).
        assert_eq!(
            apply_text_edits(text, &[edit(1, 11, 1, 13, "crab")]).unwrap(),
            "fn  main( ) {\nprintln!(\"écrab\");\n}\n"
        );
        // Every invalid set errors (caller keeps the original).
        for (why, edits) in [
            (
                "overlap",
                vec![edit(0, 0, 0, 5, "x"), edit(0, 3, 0, 6, "y")],
            ),
            ("line past end", vec![edit(9, 0, 9, 0, "x")]),
            ("column past line end", vec![edit(0, 99, 0, 99, "x")]),
            ("inside surrogate pair", vec![edit(1, 12, 1, 12, "x")]),
            ("reversed", vec![edit(0, 5, 0, 2, "x")]),
        ] {
            assert!(apply_text_edits(text, &edits).is_err(), "{why}");
        }
        // No edits = identical text.
        assert_eq!(apply_text_edits(text, &[]).unwrap(), text);

        // Caret mapping through the same edits: before an edit
        // shifts by earlier deltas only, at an edit start stays
        // before the replacement, inside lands at its end.
        let edits = vec![edit(0, 2, 0, 4, " "), edit(1, 0, 1, 0, "    ")];
        let formatted = apply_text_edits(text, &edits).unwrap();
        assert_eq!(formatted, "fn main( ) {\n    println!(\"é🦀\");\n}\n");
        // Offset 0 (before everything) and 2 (edit start) stay.
        assert_eq!(map_offset_through_edits(text, &edits, 0).unwrap(), 0);
        assert_eq!(map_offset_through_edits(text, &edits, 2).unwrap(), 2);
        // Inside the collapsed spaces: end of the replacement.
        assert_eq!(map_offset_through_edits(text, &edits, 3).unwrap(), 3);
        // On `println` (line 1 start in the old text): after the
        // inserted indent in the new text.
        let old_caret = text.find("println").unwrap();
        let mapped = map_offset_through_edits(text, &edits, old_caret).unwrap();
        assert_eq!(&formatted[mapped..mapped + 7], "println");
        // EOF maps to EOF; invalid edit sets error like apply.
        assert_eq!(
            map_offset_through_edits(text, &edits, text.len()).unwrap(),
            formatted.len()
        );
        assert!(map_offset_through_edits(text, &[edit(9, 0, 9, 0, "x")], 0).is_err());
    }

    #[test]
    fn formatting_requests_and_capability_gating() {
        let (mut client, written, tx) = test_client();
        let seen = fake_server(written.clone(), tx.clone(), |method| {
            match method {
            "initialize" => Json::parse(
                r#"{"capabilities":{"documentFormattingProvider":true,"documentRangeFormattingProvider":{"workDoneProgress":true}},"serverInfo":{"name":"fake-fmt"}}"#,
            )
            .unwrap(),
            "textDocument/formatting" => Json::parse(
                r#"[{"range":{"start":{"line":0,"character":2},"end":{"line":0,"character":4}},"newText":" "}]"#,
            )
            .unwrap(),
            "textDocument/rangeFormatting" => Json::Null,
            _ => Json::Null,
        }
        });
        client.initialize(None, Duration::from_secs(5)).unwrap();
        assert!(client.supports_formatting());
        assert!(client.supports_range_formatting());
        // Client advertises formatting (dynamic registration ok).
        let init = seen.lock().unwrap()[0].clone();
        let td = init
            .get("params")
            .unwrap()
            .get("capabilities")
            .unwrap()
            .get("textDocument")
            .unwrap()
            .clone();
        assert_eq!(
            td.get("formatting").unwrap().get("dynamicRegistration"),
            Some(&Json::Bool(true))
        );
        assert!(td.get("rangeFormatting").is_some());

        let options = FormattingOptions {
            tab_size: 4,
            insert_spaces: true,
        };
        let edits = client
            .formatting("file:///a.rs", options, Duration::from_secs(5))
            .unwrap();
        assert_eq!(edits, vec![edit(0, 2, 0, 4, " ")]);
        let none = client
            .range_formatting(
                "file:///a.rs",
                Range {
                    start: Position {
                        line: 1,
                        character: 0,
                    },
                    end: Position {
                        line: 2,
                        character: 3,
                    },
                },
                options,
                Duration::from_secs(5),
            )
            .unwrap();
        assert!(none.is_empty(), "null result = no edits");
        // Request params carry uri, range and options verbatim.
        std::thread::sleep(Duration::from_millis(30));
        let sent = seen.lock().unwrap().clone();
        let range_req = sent
            .iter()
            .find(|m| {
                m.get("method").and_then(Json::as_str) == Some("textDocument/rangeFormatting")
            })
            .unwrap();
        let params = range_req.get("params").unwrap();
        assert_eq!(
            params
                .get("range")
                .unwrap()
                .get("end")
                .unwrap()
                .get("character"),
            Some(&Json::Num(3.0))
        );
        assert_eq!(
            params.get("options").unwrap().get("tabSize"),
            Some(&Json::Num(4.0))
        );
        assert_eq!(
            params.get("options").unwrap().get("insertSpaces"),
            Some(&Json::Bool(true))
        );

        // No static provider: dynamic registration offers it,
        // unregister withdraws it again.
        let (mut dyn_client, _written, dyn_tx) = test_client();
        dyn_client.initialized = true;
        assert!(!dyn_client.supports_formatting());
        dyn_tx
            .send(Ok(Json::parse(
                r#"{"jsonrpc":"2.0","id":7,"method":"client/registerCapability","params":{"registrations":[{"id":"fmt","method":"textDocument/formatting"}]}}"#,
            )
            .unwrap()))
            .unwrap();
        dyn_client.poll();
        assert!(dyn_client.supports_formatting());
        assert!(!dyn_client.supports_range_formatting());
        dyn_tx
            .send(Ok(Json::parse(
                r#"{"jsonrpc":"2.0","id":8,"method":"client/unregisterCapability","params":{"unregistrations":[{"id":"fmt","method":"textDocument/formatting"}]}}"#,
            )
            .unwrap()))
            .unwrap();
        dyn_client.poll();
        assert!(!dyn_client.supports_formatting());
    }

    #[test]
    fn references_request_sorting_dedupe_and_gating() {
        // Unsorted, with an exact duplicate and a second file:
        // the client returns file/line order, de-duplicated.
        let (mut client, written, tx) = test_client();
        let seen = fake_server(written.clone(), tx.clone(), |method| {
            match method {
            "initialize" => Json::parse(
                r#"{"capabilities":{"referencesProvider":true},"serverInfo":{"name":"fake-refs"}}"#,
            )
            .unwrap(),
            "textDocument/references" => Json::parse(
                r#"[
                  {"uri":"file:///b.rs","range":{"start":{"line":4,"character":2},"end":{"line":4,"character":6}}},
                  {"uri":"file:///a.rs","range":{"start":{"line":9,"character":0},"end":{"line":9,"character":4}}},
                  {"uri":"file:///a.rs","range":{"start":{"line":1,"character":3},"end":{"line":1,"character":7}}},
                  {"uri":"file:///a.rs","range":{"start":{"line":9,"character":0},"end":{"line":9,"character":4}}},
                  {"uri":"file:///a.rs"}
                ]"#,
            )
            .unwrap(),
            _ => Json::Null,
        }
        });
        client.initialize(None, Duration::from_secs(5)).unwrap();
        assert!(client.supports_references());
        // Client advertises references (dynamic registration ok).
        let init = seen.lock().unwrap()[0].clone();
        let td = init
            .get("params")
            .unwrap()
            .get("capabilities")
            .unwrap()
            .get("textDocument")
            .unwrap()
            .clone();
        assert_eq!(
            td.get("references").unwrap().get("dynamicRegistration"),
            Some(&Json::Bool(true))
        );

        let (locations, truncated) = client
            .references(
                "file:///a.rs",
                Position {
                    line: 1,
                    character: 4,
                },
                true,
                Duration::from_secs(5),
            )
            .unwrap();
        assert!(!truncated);
        let summary: Vec<(&str, u32, u32)> = locations
            .iter()
            .map(|l| (l.uri.as_str(), l.range.start.line, l.range.start.character))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("file:///a.rs", 1, 3),
                ("file:///a.rs", 9, 0),
                ("file:///b.rs", 4, 2),
            ],
            "sorted by file/line, duplicate and malformed dropped"
        );
        // Request params carry the position and the declaration flag.
        std::thread::sleep(Duration::from_millis(30));
        let sent = seen.lock().unwrap().clone();
        let req = sent
            .iter()
            .find(|m| m.get("method").and_then(Json::as_str) == Some("textDocument/references"))
            .unwrap();
        let params = req.get("params").unwrap();
        assert_eq!(
            params.get("context").unwrap().get("includeDeclaration"),
            Some(&Json::Bool(true))
        );
        assert_eq!(
            params.get("position").unwrap().get("line"),
            Some(&Json::Num(1.0))
        );

        // Null result = no references, not an error.
        let (mut empty_client, empty_written, empty_tx) = test_client();
        let _seen = fake_server(empty_written, empty_tx, |method| match method {
            "initialize" => Json::parse(r#"{"capabilities":{"referencesProvider":{}}}"#).unwrap(),
            _ => Json::Null,
        });
        empty_client
            .initialize(None, Duration::from_secs(5))
            .unwrap();
        assert!(
            empty_client.supports_references(),
            "options-object provider counts as offered"
        );
        let (none, truncated) = empty_client
            .references(
                "file:///a.rs",
                Position {
                    line: 0,
                    character: 0,
                },
                false,
                Duration::from_secs(5),
            )
            .unwrap();
        assert!(none.is_empty() && !truncated);

        // No static provider: dynamic registration offers it,
        // unregister withdraws it again.
        let (mut dyn_client, _written, dyn_tx) = test_client();
        dyn_client.initialized = true;
        assert!(!dyn_client.supports_references());
        dyn_tx
            .send(Ok(Json::parse(
                r#"{"jsonrpc":"2.0","id":7,"method":"client/registerCapability","params":{"registrations":[{"id":"refs","method":"textDocument/references"}]}}"#,
            )
            .unwrap()))
            .unwrap();
        dyn_client.poll();
        assert!(dyn_client.supports_references());
        dyn_tx
            .send(Ok(Json::parse(
                r#"{"jsonrpc":"2.0","id":8,"method":"client/unregisterCapability","params":{"unregistrations":[{"id":"refs","method":"textDocument/references"}]}}"#,
            )
            .unwrap()))
            .unwrap();
        dyn_client.poll();
        assert!(!dyn_client.supports_references());
    }

    #[test]
    fn workspace_edit_parsing_strict_and_merged() {
        // changes + documentChanges (incl. annotated edit) merge
        // per URI, sorted; empty file entries drop out.
        let result = Json::parse(
            r#"{"changes":{
                 "file:///b.rs":[{"range":{"start":{"line":0,"character":3},"end":{"line":0,"character":7}},"newText":"close"}],
                 "file:///empty.rs":[]},
               "documentChanges":[
                 {"textDocument":{"uri":"file:///a.rs","version":2},
                  "edits":[{"range":{"start":{"line":1,"character":0},"end":{"line":1,"character":4}},"newText":"close","annotationId":"x"}]},
                 {"textDocument":{"uri":"file:///b.rs"},
                  "edits":[{"range":{"start":{"line":5,"character":0},"end":{"line":5,"character":4}},"newText":"close"}]}]}"#,
        )
        .unwrap();
        let edit = parse_workspace_edit(&result).unwrap();
        assert_eq!(edit.edit_count(), 3);
        assert_eq!(edit.changes.len(), 2);
        assert_eq!(edit.changes[0].0, "file:///a.rs");
        assert_eq!(edit.changes[1].1.len(), 2, "b.rs merged from both forms");
        assert!(!edit.is_empty());
        // Versions captured: a.rs pinned at 2, b.rs unknown (its
        // documentChanges entry carried none), empty.rs dropped.
        assert_eq!(edit.version_for("file:///a.rs"), Some(Some(2)));
        assert_eq!(edit.version_for("file:///b.rs"), Some(None));
        assert_eq!(edit.version_for("file:///empty.rs"), None);
        // Applied through the same atomic path as formatting.
        assert_eq!(
            apply_text_edits("fn open() {}\nopen();", &edit.changes[1].1[..1]).unwrap(),
            "fn close() {}\nopen();"
        );
        // Null / malformed / resource ops refuse whole.
        assert!(parse_workspace_edit(&Json::Null).is_err());
        for bad in [
            r#"{"changes":{"file:///a.rs":[{"newText":"x"}]}}"#,
            r#"{"changes":[]}"#,
            r#"{"documentChanges":[{"kind":"rename","oldUri":"file:///a.rs","newUri":"file:///b.rs"}]}"#,
            r#"{"documentChanges":[{"kind":"create","uri":"file:///b.rs"}]}"#,
            r#"{"documentChanges":[{"edits":[]}]}"#,
            // Malformed / conflicting document versions refuse.
            r#"{"documentChanges":[{"textDocument":{"uri":"file:///a.rs","version":-1},"edits":[]}]}"#,
            r#"{"documentChanges":[{"textDocument":{"uri":"file:///a.rs","version":1.5},"edits":[]}]}"#,
            r#"{"documentChanges":[{"textDocument":{"uri":"file:///a.rs","version":"2"},"edits":[]}]}"#,
            r#"{"documentChanges":[
                 {"textDocument":{"uri":"file:///a.rs","version":2},
                  "edits":[{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}},"newText":"x"}]},
                 {"textDocument":{"uri":"file:///a.rs","version":3},
                  "edits":[{"range":{"start":{"line":0,"character":2},"end":{"line":0,"character":3}},"newText":"y"}]}]}"#,
        ] {
            let parsed = parse_workspace_edit(&Json::parse(bad).unwrap());
            assert!(parsed.is_err(), "should refuse {bad}");
        }
        let err = parse_workspace_edit(
            &Json::parse(r#"{"documentChanges":[{"kind":"delete","uri":"file:///a.rs"}]}"#)
                .unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("delete"), "{err}");
        // Empty edit object parses empty (caller reports no-op).
        assert!(parse_workspace_edit(&Json::parse("{}").unwrap())
            .unwrap()
            .is_empty());
        // Non-object results and empty URIs are refused, not
        // treated as an empty edit (ported from the #104 library
        // layer's stricter parser).
        assert!(parse_workspace_edit(&Json::parse("[]").unwrap()).is_err());
        assert!(parse_workspace_edit(&Json::parse(r#"{"changes":{"":[]}}"#).unwrap()).is_err());
        assert!(parse_workspace_edit(
            &Json::parse(r#"{"documentChanges":[{"textDocument":{"uri":""},"edits":[]}]}"#)
                .unwrap()
        )
        .is_err());
    }

    #[test]
    fn prepare_rename_result_forms() {
        assert_eq!(parse_prepare_rename(&Json::Null).unwrap(), None);
        let bare = parse_prepare_rename(
            &Json::parse(r#"{"start":{"line":1,"character":3},"end":{"line":1,"character":7}}"#)
                .unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(bare.range.unwrap().start.character, 3);
        assert_eq!(bare.placeholder, None);
        let named = parse_prepare_rename(
            &Json::parse(
                r#"{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":4}},"placeholder":"open"}"#,
            )
            .unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(named.placeholder.as_deref(), Some("open"));
        let default = parse_prepare_rename(&Json::parse(r#"{"defaultBehavior":true}"#).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(default.range, None);
        assert!(parse_prepare_rename(&Json::parse(r#"{"nope":1}"#).unwrap()).is_err());
        // Reversed ranges and non-string placeholders are refused
        // (ported from the #104 library layer's stricter parser).
        assert!(parse_prepare_rename(
            &Json::parse(r#"{"start":{"line":1,"character":7},"end":{"line":1,"character":3}}"#)
                .unwrap()
        )
        .is_err());
        assert!(parse_prepare_rename(
            &Json::parse(
                r#"{"range":{"start":{"line":0,"character":4},"end":{"line":0,"character":0}},"placeholder":"open"}"#
            )
            .unwrap()
        )
        .is_err());
        assert!(parse_prepare_rename(
            &Json::parse(
                r#"{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":4}},"placeholder":7}"#
            )
            .unwrap()
        )
        .is_err());
    }

    #[test]
    fn rename_prepare_flow_and_gating() {
        let (mut client, written, tx) = test_client();
        let seen = fake_server(written.clone(), tx.clone(), |method| {
            match method {
            "initialize" => Json::parse(
                r#"{"capabilities":{"renameProvider":{"prepareProvider":true}},"serverInfo":{"name":"fake-rename"}}"#,
            )
            .unwrap(),
            "textDocument/prepareRename" => Json::parse(
                r#"{"range":{"start":{"line":0,"character":3},"end":{"line":0,"character":7}},"placeholder":"open"}"#,
            )
            .unwrap(),
            "textDocument/rename" => Json::parse(
                r#"{"changes":{"file:///a.rs":[{"range":{"start":{"line":0,"character":3},"end":{"line":0,"character":7}},"newText":"close"}]}}"#,
            )
            .unwrap(),
            _ => Json::Null,
        }
        });
        client.initialize(None, Duration::from_secs(5)).unwrap();
        assert!(client.supports_rename());
        assert!(client.supports_prepare_rename());
        // Client advertises rename + prepare, no resource ops.
        let init = seen.lock().unwrap()[0].clone();
        let caps = init
            .get("params")
            .unwrap()
            .get("capabilities")
            .unwrap()
            .clone();
        let td = caps.get("textDocument").unwrap();
        assert_eq!(
            td.get("rename").unwrap().get("prepareSupport"),
            Some(&Json::Bool(true))
        );
        let we = caps.get("workspace").unwrap().get("workspaceEdit").unwrap();
        assert_eq!(we.get("documentChanges"), Some(&Json::Bool(true)));
        assert!(we.get("resourceOperations").is_none());

        let pos = Position {
            line: 0,
            character: 4,
        };
        let prepared = client
            .prepare_rename("file:///a.rs", pos, Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(prepared.placeholder.as_deref(), Some("open"));
        let edit = client
            .rename("file:///a.rs", pos, "close", Duration::from_secs(5))
            .unwrap();
        assert_eq!(edit.edit_count(), 1);
        std::thread::sleep(Duration::from_millis(30));
        let sent = seen.lock().unwrap().clone();
        let req = sent
            .iter()
            .find(|m| m.get("method").and_then(Json::as_str) == Some("textDocument/rename"))
            .unwrap();
        assert_eq!(
            req.get("params").unwrap().get("newName"),
            Some(&Json::Str("close".into()))
        );

        // Bool provider: rename offered, prepare not.
        let (mut bool_client, bool_written, bool_tx) = test_client();
        let _seen = fake_server(bool_written, bool_tx, |method| match method {
            "initialize" => Json::parse(r#"{"capabilities":{"renameProvider":true}}"#).unwrap(),
            _ => Json::Null,
        });
        bool_client
            .initialize(None, Duration::from_secs(5))
            .unwrap();
        assert!(bool_client.supports_rename());
        assert!(!bool_client.supports_prepare_rename());

        // Dynamic registration offers rename, unregister withdraws.
        let (mut dyn_client, _w, dyn_tx) = test_client();
        dyn_client.initialized = true;
        assert!(!dyn_client.supports_rename());
        dyn_tx
            .send(Ok(Json::parse(
                r#"{"jsonrpc":"2.0","id":7,"method":"client/registerCapability","params":{"registrations":[{"id":"rn","method":"textDocument/rename"}]}}"#,
            )
            .unwrap()))
            .unwrap();
        dyn_client.poll();
        assert!(dyn_client.supports_rename());
        dyn_tx
            .send(Ok(Json::parse(
                r#"{"jsonrpc":"2.0","id":8,"method":"client/unregisterCapability","params":{"unregistrations":[{"id":"rn","method":"textDocument/rename"}]}}"#,
            )
            .unwrap()))
            .unwrap();
        dyn_client.poll();
        assert!(!dyn_client.supports_rename());
    }

    #[test]
    fn transport_death_is_reported_once() {
        let (mut client, _written, tx) = test_client();
        tx.send(Err("language server closed its output".into()))
            .unwrap();
        let events = client.poll();
        assert_eq!(events.len(), 1);
        assert!(matches!(events[0], LspEvent::Died { .. }));
        assert!(client.poll().is_empty());
        assert!(client
            .hover(
                "file:///a.rs",
                Position {
                    line: 0,
                    character: 0
                },
                Duration::from_millis(10)
            )
            .is_err());
    }

    #[test]
    fn code_actions_parse_mixed_forms_and_skip_broken() {
        let result = Json::parse(
            r#"[
              {"title":"Fix it","kind":"quickfix","isPreferred":true,
               "edit":{"changes":{"file:///a.rs":[
                 {"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}},
                  "newText":"x"}]}}},
              {"title":"Organize imports","command":"rust-analyzer.organizeImports",
               "arguments":[1,"two"]},
              {"title":"Refactor","kind":"refactor.extract",
               "command":{"title":"Extract","command":"extract","arguments":[]},
               "disabled":{"reason":"selection is not an expression"}},
              {"kind":"quickfix"},
              {"title":"Broken edit","edit":{"changes":{"file:///a.rs":[{"range":null}]}}},
              {"title":"evil\u0007title\u202eevil","kind":"quickfix"}
            ]"#,
        )
        .unwrap();
        let parsed = parse_code_actions(&result).unwrap();
        assert_eq!(parsed.actions.len(), 4);
        assert_eq!(parsed.skipped, 2);
        assert!(!parsed.truncated);
        assert!(parsed.actions[0].is_preferred);
        assert_eq!(parsed.actions[0].edit.as_ref().unwrap().edit_count(), 1);
        // Bare command form.
        assert_eq!(
            parsed.actions[1].command.as_ref().unwrap().command,
            "rust-analyzer.organizeImports"
        );
        assert_eq!(
            parsed.actions[1].command.as_ref().unwrap().arguments.len(),
            2
        );
        // Disabled reason kept; command object parsed.
        assert_eq!(
            parsed.actions[2].disabled_reason.as_deref(),
            Some("selection is not an expression")
        );
        assert!(parsed.actions[2].command.is_some());
        // Control/bidi characters in titles are neutralised.
        assert!(!parsed.actions[3].title.contains('\u{7}'));
        assert!(!parsed.actions[3].title.contains('\u{202e}'));
        // Null = none; non-array is an error.
        assert_eq!(
            parse_code_actions(&Json::Null).unwrap(),
            CodeActions::default()
        );
        assert!(parse_code_actions(&Json::parse("{}").unwrap()).is_err());
    }

    #[test]
    fn semantic_tokens_remap_legend_and_drop_unknown_types() {
        // Server legend order differs from the standard one and
        // includes a non-standard type.
        let types: Vec<String> = ["keyword", "myCustomType", "variable"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let modifiers: Vec<String> = ["readonly", "myMod", "declaration"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // Tokens: (0,0,len3,keyword,decl), (0,4,len2,custom,-),
        // (1,2,len1,variable,readonly|myMod).
        let result = Json::parse(r#"{"data":[0,0,3,0,4, 0,4,2,1,0, 1,2,1,2,3]}"#).unwrap();
        let tokens = parse_semantic_tokens(&result, &types, &modifiers).unwrap();
        assert_eq!(tokens.len(), 2, "custom type dropped, positions kept");
        assert_eq!(tokens[0].type_name(), "keyword");
        assert_eq!(
            tokens[0].modifiers,
            crate::semantic_tokens::modifier_bit("declaration").unwrap()
        );
        assert_eq!((tokens[1].line, tokens[1].col, tokens[1].len), (1, 2, 1));
        assert_eq!(tokens[1].type_name(), "variable");
        assert_eq!(
            tokens[1].modifiers,
            crate::semantic_tokens::modifier_bit("readonly").unwrap()
        );
        // Malformed wire data errors, never panics.
        for bad in [
            r#"{"data":[0,0,3]}"#,
            r#"{"data":[0,0,-1,0,0]}"#,
            r#"{"data":[0,0,1.5,0,0]}"#,
            r#"{"data":"nope"}"#,
            r#"{}"#,
        ] {
            assert!(
                parse_semantic_tokens(&Json::parse(bad).unwrap(), &types, &modifiers).is_err(),
                "{bad}"
            );
        }
        assert!(parse_semantic_tokens(&Json::Null, &types, &modifiers)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn code_action_and_semantic_token_requests() {
        let (mut client, written, tx) = test_client();
        let seen = fake_server(written.clone(), tx, |method| match method {
            "initialize" => Json::parse(
                r#"{"capabilities":{
                     "codeActionProvider":{"codeActionKinds":["quickfix"]},
                     "executeCommandProvider":{"commands":["fix.all"]},
                     "semanticTokensProvider":{
                       "legend":{"tokenTypes":["keyword","variable"],
                                 "tokenModifiers":["declaration"]},
                       "full":true}},
                   "serverInfo":{"name":"fake-actions"}}"#,
            )
            .unwrap(),
            "textDocument/codeAction" => Json::parse(
                r#"[{"title":"Fix all","kind":"source.fixAll",
                     "command":{"title":"Fix all","command":"fix.all","arguments":[]}}]"#,
            )
            .unwrap(),
            "textDocument/semanticTokens/full" => Json::parse(r#"{"data":[0,0,2,0,1]}"#).unwrap(),
            _ => Json::Null,
        });
        client.initialize(None, Duration::from_secs(5)).unwrap();
        assert!(client.supports_code_actions());
        assert!(client.supports_execute_command());
        assert!(client.supports_semantic_tokens());
        // Advertised honestly: code actions + semantic tokens
        // claimed, resolve not claimed.
        let init = seen.lock().unwrap()[0].clone();
        let text_doc = init
            .get("params")
            .unwrap()
            .get("capabilities")
            .unwrap()
            .get("textDocument")
            .unwrap()
            .clone();
        assert!(text_doc.get("codeAction").is_some());
        assert!(text_doc.get("semanticTokens").is_some());
        assert_eq!(
            text_doc.get("codeAction").unwrap().get("resolveSupport"),
            None
        );

        let uri = "file:///a.rs";
        let diag = Diagnostic {
            range: Range {
                start: Position {
                    line: 0,
                    character: 0,
                },
                end: Position {
                    line: 0,
                    character: 2,
                },
            },
            severity: Severity::Warning,
            code: Some("unused".into()),
            source: Some("fake".into()),
            message: "unused variable".into(),
        };
        let far = Diagnostic {
            range: Range {
                start: Position {
                    line: 9,
                    character: 0,
                },
                end: Position {
                    line: 9,
                    character: 1,
                },
            },
            ..diag.clone()
        };
        let actions = client
            .code_actions(uri, diag.range, &[diag, far], Duration::from_secs(5))
            .unwrap();
        assert_eq!(actions.actions.len(), 1);
        // Only the overlapping diagnostic went as context.
        std::thread::sleep(Duration::from_millis(30));
        let request = seen
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.get("method").and_then(Json::as_str) == Some("textDocument/codeAction"))
            .unwrap()
            .clone();
        let context = request
            .get("params")
            .unwrap()
            .get("context")
            .unwrap()
            .clone();
        assert_eq!(
            context
                .get("diagnostics")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // Execute the picked command.
        let command = actions.actions[0].command.clone().unwrap();
        client
            .execute_command(&command, Duration::from_secs(5))
            .unwrap();
        // Semantic tokens decode through the server legend.
        let tokens = client.semantic_tokens(uri, Duration::from_secs(5)).unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].type_name(), "keyword");
    }
    #[test]
    fn proof8_execute_command_requires_declared_commands() {
        // A server that never declared executeCommandProvider
        // (or declared it without a commands list) could still
        // get any command executed: absence of a declaration
        // was treated as allow-all.
        for caps in [
            r#"{}"#,
            r#"{"executeCommandProvider":{}}"#,
            r#"{"executeCommandProvider":true}"#,
            r#"{"executeCommandProvider":{"commands":"fix.all"}}"#,
        ] {
            let (mut client, written, tx) = test_client();
            let caps = caps.to_string();
            let caps_reply = caps.clone();
            let seen = fake_server(written.clone(), tx, move |method| match method {
                "initialize" => {
                    Json::parse(&format!(r#"{{"capabilities":{caps_reply}}}"#)).unwrap()
                }
                _ => Json::Null,
            });
            client.initialize(None, Duration::from_secs(5)).unwrap();
            let command = LspCommand {
                title: "Fix".into(),
                command: "fix.all".into(),
                arguments: Vec::new(),
            };
            assert!(
                client
                    .execute_command(&command, Duration::from_secs(5))
                    .is_err(),
                "caps {caps} must not execute"
            );
            std::thread::sleep(Duration::from_millis(30));
            assert!(
                !seen.lock().unwrap().iter().any(|m| {
                    m.get("method").and_then(Json::as_str) == Some("workspace/executeCommand")
                }),
                "caps {caps}: command was sent to the server"
            );
        }
        // Dynamic registration without a commands list is not
        // a declaration either.
        let (mut client, written, tx) = test_client();
        let seen = fake_server(written.clone(), tx.clone(), |method| match method {
            "initialize" => Json::parse(r#"{"capabilities":{}}"#).unwrap(),
            _ => Json::Null,
        });
        client.initialize(None, Duration::from_secs(5)).unwrap();
        tx.send(Ok(Json::parse(
            r#"{"jsonrpc":"2.0","id":99,"method":"client/registerCapability",
                "params":{"registrations":[{"id":"1",
                  "method":"workspace/executeCommand",
                  "registerOptions":{}}]}}"#,
        )
        .unwrap()))
            .unwrap();
        std::thread::sleep(Duration::from_millis(30));
        client.poll();
        let command = LspCommand {
            title: "Fix".into(),
            command: "fix.all".into(),
            arguments: Vec::new(),
        };
        assert!(client
            .execute_command(&command, Duration::from_secs(5))
            .is_err());
        std::thread::sleep(Duration::from_millis(30));
        assert!(!seen.lock().unwrap().iter().any(|m| {
            m.get("method").and_then(Json::as_str) == Some("workspace/executeCommand")
        }));
    }

    #[test]
    fn proof8_workspace_edit_version_mixing_and_did_change_retry() {
        // Unversioned `changes` merged with a versioned
        // documentChanges entry reported the version as if it
        // covered every edit.
        let edit = Json::parse(
            r#"{"changes":{"file:///a.rs":[{"range":{"start":{"line":0,"character":0},
              "end":{"line":0,"character":1}},"newText":"x"}]},
              "documentChanges":[{"textDocument":{"uri":"file:///a.rs","version":999},
              "edits":[]}]}"#,
        )
        .unwrap();
        let edit = parse_workspace_edit(&edit).unwrap();
        assert_eq!(edit.version_for("file:///a.rs"), Some(None));
        // Versioned + unversioned documentChanges for one URI:
        // unknown wins, never upgrades to the known version.
        let edit = Json::parse(
            r#"{"documentChanges":[
              {"textDocument":{"uri":"file:///a.rs","version":null},
               "edits":[{"range":{"start":{"line":0,"character":0},
                 "end":{"line":0,"character":1}},"newText":"x"}]},
              {"textDocument":{"uri":"file:///a.rs","version":999},
               "edits":[{"range":{"start":{"line":0,"character":0},
                 "end":{"line":0,"character":1}},"newText":"y"}]}]}"#,
        )
        .unwrap();
        let edit = parse_workspace_edit(&edit).unwrap();
        assert_eq!(edit.version_for("file:///a.rs"), Some(None));
        // did_change mutated local text/version before notify:
        // a failed write then a retry reported "unchanged" and
        // the change was never sent. did_close likewise.
        struct ToggleWriter(std::sync::Arc<std::sync::Mutex<bool>>);
        impl Write for ToggleWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if *self.0.lock().unwrap() {
                    Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "down"))
                } else {
                    Ok(buf.len())
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let failing = std::sync::Arc::new(std::sync::Mutex::new(false));
        let (_tx, rx) = channel();
        let mut client = LspClient::from_transport(Box::new(ToggleWriter(failing.clone())), rx);
        client.initialized = true;
        let uri = "file:///a.rs";
        client.did_open(uri, Language::Rust, "one").unwrap();
        *failing.lock().unwrap() = true;
        assert!(client.did_change(uri, "two").is_err());
        assert_eq!(client.document_version(uri), Some(1));
        *failing.lock().unwrap() = false;
        assert_eq!(client.did_change(uri, "two"), Ok(true));
        assert_eq!(client.document_version(uri), Some(2));
        *failing.lock().unwrap() = true;
        assert!(client.did_close(uri).is_err());
        assert!(client.is_open(uri));
        *failing.lock().unwrap() = false;
        client.did_close(uri).unwrap();
        assert!(!client.is_open(uri));
    }
    #[test]
    fn proof10_diagnostics_aggregate_cap() {
        // Caps were per-URI count x URI count x message size
        // with no aggregate: 512 URIs x 4096 diagnostics of
        // ~4k chars retained gigabytes from one server.
        let (mut client, _written, _tx) = test_client();
        let diag = Json::parse(
            r#"{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}},"severity":1,"message":"m"}"#,
        )
        .unwrap();
        for u in 0..64 {
            let params = Json::obj(vec![
                ("uri", Json::Str(format!("file:///f{u}.rs"))),
                ("diagnostics", Json::Array(vec![diag.clone(); 4096])),
            ]);
            client.handle_notification("textDocument/publishDiagnostics", &params);
        }
        let total: usize = client.diagnostics.values().map(Vec::len).sum();
        assert!(
            total <= MAX_TOTAL_DIAGNOSTICS,
            "retained {total} diagnostics"
        );
    }

    #[test]
    fn proof10_position_encoding_and_capability_gates() {
        // A server selecting an encoding we never offered
        // (utf-8) was accepted, after which every position was
        // computed in UTF-16 against a UTF-8 server.
        let (mut client, written, tx) = test_client();
        let _seen = fake_server(written.clone(), tx, |method| match method {
            "initialize" => {
                Json::parse(r#"{"capabilities":{"positionEncoding":"utf-8","hoverProvider":true}}"#)
                    .unwrap()
            }
            _ => Json::Null,
        });
        assert!(
            client.initialize(None, Duration::from_secs(5)).is_err(),
            "utf-8 positionEncoding accepted"
        );
        assert!(!client.is_initialized());

        // Requests for capabilities the server never offered
        // (and any request before initialize) must not be sent.
        let (mut client2, written2, tx2) = test_client();
        let pos = Position {
            line: 0,
            character: 0,
        };
        assert!(client2
            .hover("file:///a.rs", pos, Duration::from_millis(50))
            .is_err());
        assert!(written2.lock().unwrap().is_empty());
        let _seen2 = fake_server(written2.clone(), tx2, |method| match method {
            "initialize" => Json::parse(r#"{"capabilities":{"hoverProvider":true}}"#).unwrap(),
            _ => Json::Null,
        });
        client2.initialize(None, Duration::from_secs(5)).unwrap();
        let before = written2.lock().unwrap().len();
        assert!(client2
            .rename("file:///a.rs", pos, "x", Duration::from_millis(50))
            .is_err());
        assert!(client2
            .formatting(
                "file:///a.rs",
                FormattingOptions {
                    tab_size: 4,
                    insert_spaces: true,
                },
                Duration::from_millis(50)
            )
            .is_err());
        assert_eq!(
            written2.lock().unwrap().len(),
            before,
            "unoffered request was sent"
        );
        // Second initialize is a protocol error, not a
        // capability overwrite.
        assert!(client2.initialize(None, Duration::from_secs(5)).is_err());
    }

    #[test]
    fn proof10_completion_insert_fallback_matches_display() {
        // The label was sanitised for display but the insert
        // fallback used the raw label, so a bidi/format-spoofed
        // label inserted exactly the characters the UI hid.
        let result = Json::parse(r#"[{"label":"safe\u202eevil\ue0041"}]"#).unwrap();
        let (items, _) = parse_completion(&result);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].insert_text, items[0].label);
        assert!(!items[0]
            .insert_text
            .chars()
            .any(crate::unicode_audit::is_display_hostile));
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;
    use std::sync::mpsc::channel;

    fn parse(s: &str) -> Json {
        Json::parse(s).unwrap()
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            // xorshift64*: deterministic seeded corpus.
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }

    #[test]
    fn proof_disabled_action_without_reason_stays_disabled() {
        // A server-disabled action must never become runnable
        // just because its reason is missing/malformed/empty.
        for disabled in [
            r#"{}"#,
            r#"{"reason":123}"#,
            r#"{"reason":""}"#,
            r#"{"reason":"\u0001\u202e"}"#,
            r#""yes""#,
            "true",
            "[]",
        ] {
            let result = parse(&format!(
                r#"[{{"title":"Fix","disabled":{disabled},"edit":{{"changes":{{}}}}}}]"#
            ));
            let actions = parse_code_actions(&result).unwrap();
            assert_eq!(actions.actions.len(), 1, "{disabled}");
            let reason = actions.actions[0]
                .disabled_reason
                .as_deref()
                .unwrap_or_else(|| panic!("disabled={disabled} became runnable"));
            assert!(!reason.trim().is_empty(), "{disabled}");
        }
        // Explicit null / absent is not disabled.
        for extra in [r#","disabled":null"#, ""] {
            let result = parse(&format!(r#"[{{"title":"Fix"{extra}}}]"#));
            let actions = parse_code_actions(&result).unwrap();
            assert_eq!(actions.actions[0].disabled_reason, None);
        }
    }

    #[test]
    fn proof_malformed_command_is_not_silently_dropped() {
        // Edit+command is one action: dropping a malformed
        // command and applying only the edit is a partial
        // execution the server never asked for.
        let many_args = vec!["0"; 2000].join(",");
        for command in [
            r#"{"title":"x","command":""}"#.to_string(),
            r#"{"title":"x"}"#.to_string(),
            r#"{"title":"x","command":"run\nrm"}"#.to_string(),
            r#"{"title":"x","command":"run","arguments":{"a":1}}"#.to_string(),
            format!(r#"{{"title":"x","command":"run","arguments":[{many_args}]}}"#),
            r#""run""#.to_string(),
            "42".to_string(),
        ] {
            let result = parse(&format!(
                r#"[{{"title":"Fix","edit":{{"changes":{{}}}},"command":{command}}}]"#
            ));
            let actions = parse_code_actions(&result).unwrap();
            assert!(actions.actions.is_empty(), "command {command} kept");
            assert_eq!(actions.skipped, 1);
        }
        // A well-formed command still parses, arguments intact.
        let result = parse(
            r#"[{"title":"Fix","command":{"title":"x","command":"run","arguments":[1,"é"]}}]"#,
        );
        let actions = parse_code_actions(&result).unwrap();
        assert_eq!(actions.actions[0].command.as_ref().unwrap().command, "run");
    }

    #[test]
    fn proof_code_action_aggregate_edit_budget() {
        // Each action is under the per-edit cap, but retaining
        // all of them multiplies allocation without bound.
        let big = "x".repeat(9 * 1024 * 1024);
        let action = |big: &str| {
            Json::obj(vec![
                ("title", Json::Str("Fix".into())),
                (
                    "edit",
                    Json::obj(vec![(
                        "changes",
                        Json::Object(vec![(
                            "file:///a.rs".into(),
                            Json::Array(vec![Json::obj(vec![
                                (
                                    "range",
                                    Json::obj(vec![
                                        (
                                            "start",
                                            Json::obj(vec![
                                                ("line", Json::Num(0.0)),
                                                ("character", Json::Num(0.0)),
                                            ]),
                                        ),
                                        (
                                            "end",
                                            Json::obj(vec![
                                                ("line", Json::Num(0.0)),
                                                ("character", Json::Num(0.0)),
                                            ]),
                                        ),
                                    ]),
                                ),
                                ("newText", Json::Str(big.to_string())),
                            ])]),
                        )]),
                    )]),
                ),
            ])
        };
        let result = Json::Array(vec![action(&big), action(&big), action(&big)]);
        let actions = parse_code_actions(&result).unwrap();
        assert_eq!(actions.actions.len(), 1);
        assert_eq!(actions.skipped, 2);
    }

    #[test]
    fn proof_semantic_tokens_reject_overlap_and_overflow() {
        let types = vec!["keyword".to_string()];
        let mods: Vec<String> = Vec::new();
        let data = |vals: &[u32]| {
            Json::obj(vec![(
                "data",
                Json::Array(vals.iter().map(|v| Json::Num(*v as f64)).collect()),
            )])
        };
        // Second token starts inside the first.
        assert!(
            parse_semantic_tokens(&data(&[0, 0, 5, 0, 0, 0, 3, 1, 0, 0]), &types, &mods).is_err()
        );
        // col + len overflows u32 (end_col saturating hid it).
        assert!(parse_semantic_tokens(&data(&[0, u32::MAX - 1, 10, 0, 0]), &types, &mods).is_err());
        // Adjacent tokens are fine.
        let ok =
            parse_semantic_tokens(&data(&[0, 0, 5, 0, 0, 0, 5, 1, 0, 0]), &types, &mods).unwrap();
        assert_eq!(ok.len(), 2);
        // Oversize legend is refused, not scanned per token.
        let big_legend: Vec<String> = (0..65).map(|i| format!("t{i}")).collect();
        assert!(parse_semantic_tokens(&data(&[0, 0, 1, 0, 0]), &big_legend, &mods).is_err());
        assert!(parse_semantic_tokens(&data(&[0, 0, 1, 0, 0]), &types, &big_legend).is_err());
    }

    #[test]
    fn proof_apply_edits_caps_and_many_lines() {
        // Replacement total is capped even when the caller
        // bypasses the JSON parsers.
        let edit = TextEdit {
            range: Range {
                start: Position {
                    line: 0,
                    character: 0,
                },
                end: Position {
                    line: 0,
                    character: 0,
                },
            },
            new_text: "x".repeat(17 * 1024 * 1024),
        };
        assert!(apply_text_edits("a", &[edit]).is_err());
        let many: Vec<TextEdit> = (0..100_001)
            .map(|_| TextEdit {
                range: Range {
                    start: Position {
                        line: 0,
                        character: 0,
                    },
                    end: Position {
                        line: 0,
                        character: 0,
                    },
                },
                new_text: String::new(),
            })
            .collect();
        assert!(apply_text_edits("a", &many).is_err());
        // Many edits across many lines resolve correctly
        // (line-indexed, not a rescan per edit).
        let text: String = (0..2000).map(|i| format!("line{i} é🦀\n")).collect();
        let edits: Vec<TextEdit> = (0..2000)
            .map(|i| TextEdit {
                range: Range {
                    start: Position {
                        line: i,
                        character: 0,
                    },
                    end: Position {
                        line: i,
                        character: 4,
                    },
                },
                new_text: "LINE".into(),
            })
            .collect();
        let out = apply_text_edits(&text, &edits).unwrap();
        assert!(out.starts_with("LINE0 é🦀\nLINE1 é🦀\n"));
        assert!(out.ends_with("LINE1999 é🦀\n"));
        assert_eq!(out.matches("LINE").count(), 2000);
    }

    #[test]
    fn proof_framing_rejects_ambiguous_headers() {
        // Duplicate/conflicting Content-Length is a smuggling
        // shape; garbage header lines are not ignored.
        for raw in [
            &b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}"[..],
            b"Content-Length: 2\r\nContent-Length: 99\r\n\r\n{}",
            b"garbage-line\r\nContent-Length: 2\r\n\r\n{}",
            b"Content-Length: +2\r\n\r\n{}",
            b"Content-Length: 2x\r\n\r\n{}",
            b"Content-Length:\r\n\r\n{}",
        ] {
            let mut decoder = FrameDecoder::new();
            assert!(
                decoder.push(raw).is_err(),
                "{:?}",
                String::from_utf8_lossy(raw)
            );
        }
        // Many small frames in one chunk all decode (and the
        // decoder does not memmove the tail per frame).
        let msg = Json::obj(vec![("id", Json::Num(1.0))]);
        let frame = encode_frame(&msg);
        let mut chunk = Vec::new();
        for _ in 0..2000 {
            chunk.extend_from_slice(&frame);
        }
        let mut decoder = FrameDecoder::new();
        assert_eq!(decoder.push(&chunk).unwrap().len(), 2000);
    }

    #[test]
    fn proof_json_number_grammar_and_nonfinite() {
        for bad in [
            "01", "-01", "1.", "-.5", ".5", "+1", "1e", "1e+", "1e999", "-1e999", "00", "-", "1.e3",
        ] {
            assert!(Json::parse(bad).is_err(), "{bad} accepted");
            assert!(
                Json::parse(&format!("[{bad}]")).is_err(),
                "[{bad}] accepted"
            );
        }
        for good in [
            "0",
            "-0",
            "1e308",
            "1.5e-3",
            "-12.25E+2",
            "9007199254740991",
        ] {
            assert!(Json::parse(good).is_ok(), "{good} rejected");
        }
        // Serializing a non-finite number must stay valid JSON
        // (arguments are echoed back to the server verbatim).
        assert_eq!(Json::Num(f64::INFINITY).to_string_compact(), "null");
        assert_eq!(Json::Num(f64::NAN).to_string_compact(), "null");
        // as_i64 does not truncate fractions or overflow.
        assert_eq!(Json::Num(1.5).as_i64(), None);
        assert_eq!(Json::Num(9.3e18).as_i64(), None);
        assert_eq!(Json::Num(-3.0).as_i64(), Some(-3));
        // Exactly 2^63 is out of range (it would saturate to
        // i64::MAX); the largest f64 below it still converts.
        assert_eq!(Json::Num(-(i64::MIN as f64)).as_i64(), None);
        assert_eq!(
            Json::Num(-(i64::MIN as f64) - 1024.0).as_i64(),
            Some(i64::MAX - 1023)
        );
        assert_eq!(Json::Num(i64::MIN as f64).as_i64(), Some(i64::MIN));
    }

    #[test]
    fn proof_server_text_sanitisation_covers_bidi_and_zero_width() {
        let title = "Fix\u{202e}evil\u{200b}\u{2060}\u{feff}\u{061c}\u{200e}\u{2066}x";
        let result = Json::Array(vec![Json::obj(vec![("title", Json::Str(title.into()))])]);
        let actions = parse_code_actions(&result).unwrap();
        let shown = &actions.actions[0].title;
        for c in [
            '\u{202e}', '\u{200b}', '\u{2060}', '\u{feff}', '\u{061c}', '\u{200e}', '\u{2066}',
        ] {
            assert!(!shown.contains(c), "{c:?} survived in {shown:?}");
        }
    }

    #[test]
    fn proof_completion_location_hover_caps() {
        let items: Vec<Json> = (0..5000)
            .map(|i| {
                Json::obj(vec![
                    ("label", Json::Str(format!("item{i}"))),
                    ("insertText", Json::Str("x".into())),
                ])
            })
            .collect();
        let (parsed, _) = parse_completion(&Json::Array(items));
        assert!(parsed.len() <= 4096, "{}", parsed.len());
        // Oversize insert text skips the item rather than
        // truncating into different code; labels are capped.
        let result = Json::Array(vec![
            Json::obj(vec![
                ("label", Json::Str("big".into())),
                ("insertText", Json::Str("x".repeat(100_000))),
            ]),
            Json::obj(vec![("label", Json::Str("y".repeat(5000)))]),
        ]);
        let (parsed, _) = parse_completion(&result);
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].label.chars().count() <= 512);

        let locations: Vec<Json> = (0..20_000)
            .map(|i| {
                parse(&format!(
                    r#"{{"uri":"file:///a.rs","range":{{"start":{{"line":{i},"character":0}},"end":{{"line":{i},"character":1}}}}}}"#
                ))
            })
            .collect();
        assert!(parse_locations(&Json::Array(locations)).len() <= MAX_REFERENCE_LOCATIONS);
        // Reversed ranges and absurd URIs are dropped.
        let bad = parse(
            r#"[{"uri":"file:///a.rs","range":{"start":{"line":2,"character":0},"end":{"line":1,"character":0}}}]"#,
        );
        assert!(parse_locations(&bad).is_empty());

        let hover = Json::obj(vec![(
            "contents",
            Json::Str(format!("a\u{1b}[31m\u{202e}b\n{}", "x".repeat(200_000))),
        )]);
        let hover = parse_hover(&hover).unwrap();
        assert!(hover.text.len() <= 70_000, "{}", hover.text.len());
        assert!(!hover.text.contains('\u{1b}'));
        assert!(!hover.text.contains('\u{202e}'));
        assert!(hover.text.contains('\n'));

        let prep = parse_prepare_rename(&Json::obj(vec![
            (
                "range",
                parse(r#"{"start":{"line":0,"character":0},"end":{"line":0,"character":1}}"#),
            ),
            ("placeholder", Json::Str("z\n".repeat(5000))),
        ]))
        .unwrap()
        .unwrap();
        let placeholder = prep.placeholder.unwrap();
        assert!(placeholder.chars().count() <= 256);
        assert!(!placeholder.contains('\n'));
    }

    #[test]
    fn proof_diagnostic_fields_capped() {
        let diag = Diagnostic::from_json(&Json::obj(vec![
            (
                "range",
                parse(r#"{"start":{"line":0,"character":0},"end":{"line":0,"character":1}}"#),
            ),
            (
                "message",
                Json::Str(format!("\u{202e}{}", "m".repeat(100_000))),
            ),
            ("code", Json::Str("c".repeat(5000))),
            ("source", Json::Str("s".repeat(5000))),
        ]))
        .unwrap();
        assert!(diag.message.chars().count() <= 4096);
        assert!(!diag.message.contains('\u{202e}'));
        assert!(diag.code.unwrap().chars().count() <= 256);
        assert!(diag.source.unwrap().chars().count() <= 256);
    }

    #[test]
    fn proof_unsolicited_responses_and_poll_flood() {
        let (_tx, rx) = channel();
        let mut client = LspClient::from_transport(Box::new(Vec::new()), rx);
        // Unsolicited / duplicate / fractional-id responses are
        // not stored forever.
        for raw in [
            r#"{"jsonrpc":"2.0","id":999,"result":{"x":1}}"#,
            r#"{"jsonrpc":"2.0","id":1.5,"result":1}"#,
            r#"{"jsonrpc":"2.0","id":7,"error":null,"result":2}"#,
        ] {
            client.handle(parse(raw));
        }
        assert!(client.responses.is_empty(), "{:?}", client.responses);
        // A flood of notifications yields bounded poll batches.
        let (tx, rx) = channel();
        let mut client = LspClient::from_transport(Box::new(Vec::new()), rx);
        for i in 0..5000 {
            tx.send(Ok(parse(&format!(
                r#"{{"jsonrpc":"2.0","method":"window/logMessage","params":{{"type":3,"message":"m{i}"}}}}"#
            ))))
            .unwrap();
        }
        let first = client.poll();
        assert!(first.len() <= 1024, "{}", first.len());
        assert!(!client.poll().is_empty());
    }

    #[test]
    fn proof_configuration_items_capped() {
        use std::sync::{Arc, Mutex};
        #[derive(Clone)]
        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Shared {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = Arc::new(Mutex::new(Vec::new()));
        let (_tx, rx) = channel();
        let mut client = LspClient::from_transport(Box::new(Shared(sink.clone())), rx);
        let items = Json::Array(vec![Json::Null; 5000]);
        client.answer_server_request(
            Json::Num(3.0),
            "workspace/configuration",
            &Json::obj(vec![("items", items)]),
        );
        let sent = sink.lock().unwrap().clone();
        assert!(sent.len() < 1000, "reply was {} bytes", sent.len());
        assert!(String::from_utf8_lossy(&sent).contains("error"));
    }

    #[test]
    fn proof_seeded_json_mutations_never_panic_and_round_trip() {
        let seeds = [
            r#"{"jsonrpc":"2.0","id":1,"result":[{"title":"Fix é🦀","edit":{"changes":{"file:///a.rs":[{"range":{"start":{"line":0,"character":1},"end":{"line":0,"character":2}},"newText":"x\ny"}]}}}]}"#,
            r#"{"data":[0,0,5,15,0,1,2,3,8,1]}"#,
            r#"[1,-2.5e2,true,null,"x\né😀",{"a":[[]]}]"#,
        ];
        let mut rng = Rng(0xC0FF_EE12_3456_789A);
        for seed in seeds {
            for _ in 0..600 {
                let mut bytes = seed.as_bytes().to_vec();
                for _ in 0..1 + rng.below(6) {
                    let at = rng.below(bytes.len());
                    match rng.below(3) {
                        0 => bytes[at] = b"{}[]\",:0123456789.eE+-truefalsn\\ \t"[rng.below(32)],
                        1 => bytes.insert(at, b'9'),
                        _ => {
                            bytes.remove(at);
                        }
                    }
                }
                let Ok(text) = std::str::from_utf8(&bytes) else {
                    continue;
                };
                if let Ok(value) = Json::parse(text) {
                    // Whatever parsed must serialize to valid
                    // JSON that parses again to an equal value.
                    let again = Json::parse(&value.to_string_compact()).unwrap();
                    assert_eq!(again, value);
                    // Parsers over arbitrary shapes never panic.
                    let _ = parse_code_actions(&value);
                    let _ = parse_completion(&value);
                    let _ = parse_locations(&value);
                    let _ = parse_hover(&value);
                    let _ = parse_workspace_edit(&value);
                    let _ = parse_semantic_tokens(
                        &value,
                        &["keyword".to_string()],
                        &["declaration".to_string()],
                    );
                }
            }
        }
    }

    #[test]
    fn proof_seeded_semantic_wire_invariants() {
        let types: Vec<String> = ["keyword", "variable", "customThing", "string"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mods: Vec<String> = ["declaration", "bogus", "readonly"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut rng = Rng(0x5EED_0001);
        for _ in 0..300 {
            let n = rng.below(40);
            let mut vals = Vec::new();
            for _ in 0..n * 5 {
                vals.push(match rng.below(8) {
                    0 => u32::MAX,
                    1 => 0,
                    _ => rng.below(20) as u32,
                });
            }
            let result = Json::obj(vec![(
                "data",
                Json::Array(vals.iter().map(|v| Json::Num(*v as f64)).collect()),
            )]);
            if let Ok(tokens) = parse_semantic_tokens(&result, &types, &mods) {
                for pair in tokens.windows(2) {
                    assert!(
                        pair[1].line > pair[0].line || pair[1].col >= pair[0].col + pair[0].len,
                        "overlap {pair:?}"
                    );
                }
                for t in &tokens {
                    assert!(t.len > 0);
                    assert!(t.col.checked_add(t.len).is_some());
                    assert_ne!(t.type_name(), "unknown");
                }
            }
        }
    }
    #[test]
    fn proof7b_uri_authority_and_edit_extremes() {
        assert_eq!(path_for_uri("file://evil/path"), None);
        assert_eq!(path_for_uri("file://localhostevil/path"), None);
        assert_eq!(
            path_for_uri("file://localhost/home/u").unwrap(),
            PathBuf::from("/home/u")
        );
        assert_eq!(
            path_for_uri("file:///home/u").unwrap(),
            PathBuf::from("/home/u")
        );
        let bad = TextEdit {
            range: Range {
                start: Position {
                    line: 0,
                    character: u32::MAX,
                },
                end: Position {
                    line: 0,
                    character: u32::MAX,
                },
            },
            new_text: "x".into(),
        };
        assert!(apply_text_edits("abc", &[bad]).is_err());
        // Many inserts on one long line resolve in one pass.
        let text = "a".repeat(50_000);
        let edits: Vec<TextEdit> = (0..50_000u32)
            .map(|c| TextEdit {
                range: Range {
                    start: Position {
                        line: 0,
                        character: c,
                    },
                    end: Position {
                        line: 0,
                        character: c,
                    },
                },
                new_text: "b".into(),
            })
            .collect();
        let out = apply_text_edits(&text, &edits).unwrap();
        assert_eq!(out.len(), 100_000);
        assert!(out.starts_with("babab"));
    }

    #[test]
    fn proof7b_deep_json_traits() {
        let mut v = Json::Null;
        for _ in 0..100_000 {
            v = Json::Array(vec![v]);
        }
        let cloned = v.clone();
        assert!(cloned == v);
        assert!(format!("{v:?}").contains('\u{2026}'));
        assert!(v.to_string_compact().starts_with("[[["));
        drop(cloned);
        drop(v);
    }
    #[test]
    fn proof9_display_sanitizer_canonical_format_set() {
        let title = "Fix\u{e0041}\u{206a}\u{13430}\u{00ad}\u{180e}\u{fff9}\u{fdd0}\u{2065}x";
        let shown = sanitize_display(title, 100);
        assert!(
            shown.starts_with("Fix") && shown.ends_with('x'),
            "{shown:?}"
        );
        assert!(
            !shown.chars().any(crate::unicode_audit::is_display_hostile),
            "{shown:?}"
        );
        assert_eq!(sanitize_multiline("a\u{e0080}b\nc", 100), "a b\nc");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn proof14_file_uri_roundtrips_unix_paths() {
        use std::os::unix::ffi::OsStrExt;
        for path in [
            PathBuf::from("/tmp/a\\b"),
            PathBuf::from("/c:/tmp"),
            PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/bad\xff.txt")),
        ] {
            let uri = uri_for_path(&path);
            assert_eq!(path_for_uri(&uri), Some(path), "uri {uri}");
        }
        // A literal Windows drive URI still strips the slash.
        assert_eq!(
            path_for_uri("file:///C:/Users/u/a%20b.rs"),
            Some(PathBuf::from("C:/Users/u/a b.rs"))
        );
    }
}
