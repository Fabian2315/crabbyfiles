//! Minimal bounded JSON value, parser, and serializer (std only).
//!
//! The suite is pure Rust with an audited-dependency policy
//! (ADR 0002); the agent bus needs JSON for MCP/IPC framing but
//! not a general-purpose serde stack, so it carries this small
//! implementation instead. Bounds are part of the security
//! surface: input size and nesting depth are capped so a hostile
//! or buggy client cannot exhaust memory/stack with one frame.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Display-forgery characters: controls, bidi/format/invisible
/// codepoints, variation selectors, tag chars, and non-ASCII
/// spaces. Identity/display fields on this bus refuse or strip
/// them so a hostile string cannot visually impersonate another.
pub(crate) fn is_display_forgery(c: char) -> bool {
    // Aligned with the canonical invisible-format list in
    // crabby-agent-types (grapheme joiner, Hangul/Khmer and
    // Mongolian fillers, Egyptian/shorthand/musical format
    // controls, noncharacters, specials, object replacement,
    // tag plane), plus non-ASCII spaces. A hand-copied subset
    // here let the rest ride raw into ids, methods, client
    // info and audit reflections.
    let u = c as u32;
    c.is_control()
        || (u & 0xffff) >= 0xfffe
        || matches!(u,
            0x00ad | 0x034f | 0x061c | 0x115f..=0x1160
            | 0x17b4..=0x17b5 | 0x180b..=0x180f | 0x13430..=0x1343f
            | 0xfdd0..=0xfdef | 0xfff0..=0xfff8
            | 0x200b..=0x200f | 0x2028..=0x202e
            | 0x2060..=0x206f | 0xfeff | 0xfff9..=0xfffb | 0xfffc
            | 0x3164 | 0xffa0 | 0x2800 | 0xfe00..=0xfe0f
            | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a
            | 0xe0000..=0xe007f | 0xe0100..=0xe01ef
            | 0x00a0 | 0x1680 | 0x2000..=0x200a | 0x202f
            | 0x205f | 0x3000)
}

/// Bounded, forgery-free rendering of a hostile string for
/// error/audit reflection.
pub(crate) fn sanitized_reflection(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !is_display_forgery(*c))
        .take(max_chars)
        .collect()
}

/// Canonical confirmation token: `ct_` + 64 lowercase hex
/// (the only shape the host issues).
pub(crate) fn is_canonical_confirmation_token(s: &str) -> bool {
    s.strip_prefix("ct_").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Largest accepted JSON document (one MCP/IPC frame).
pub const MAX_JSON_BYTES: usize = 1 << 20;
/// Deepest accepted nesting.
pub const MAX_JSON_DEPTH: usize = 64;
/// Largest accepted node count: a 1 MiB frame of `0,0,0,...`
/// would otherwise amplify into ~500k heap nodes.
pub const MAX_JSON_NODES: usize = 262_144;

/// Clone, Debug, PartialEq and Drop are hand-written iterative
/// below: the parser caps nesting at [`MAX_JSON_DEPTH`], but
/// `Json` is a public enum and a programmatically built value
/// can nest arbitrarily deep (plan/audit paths clone, compare,
/// Debug-format and drop such values). Derived impls recursed
/// and stack-overflowed (abort) on deep values.
pub enum Json {
    Null,
    Bool(bool),
    /// Numbers are f64; integers up to 2^53 round-trip exactly,
    /// which covers every id/size this bus exchanges.
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Clone for Json {
    fn clone(&self) -> Json {
        enum Task<'a> {
            Visit(&'a Json),
            Arr(usize),
            Obj(Vec<String>),
        }
        let mut tasks = vec![Task::Visit(self)];
        let mut done: Vec<Json> = Vec::new();
        while let Some(task) = tasks.pop() {
            match task {
                Task::Visit(Json::Null) => done.push(Json::Null),
                Task::Visit(Json::Bool(b)) => done.push(Json::Bool(*b)),
                Task::Visit(Json::Num(n)) => done.push(Json::Num(*n)),
                Task::Visit(Json::Str(s)) => done.push(Json::Str(s.clone())),
                Task::Visit(Json::Arr(items)) => {
                    tasks.push(Task::Arr(items.len()));
                    tasks.extend(items.iter().rev().map(Task::Visit));
                }
                Task::Visit(Json::Obj(map)) => {
                    tasks.push(Task::Obj(map.keys().cloned().collect()));
                    tasks.extend(map.values().rev().map(Task::Visit));
                }
                Task::Arr(n) => {
                    let items = done.split_off(done.len() - n);
                    done.push(Json::Arr(items));
                }
                Task::Obj(keys) => {
                    let values = done.split_off(done.len() - keys.len());
                    done.push(Json::Obj(keys.into_iter().zip(values).collect()));
                }
            }
        }
        done.pop().unwrap_or(Json::Null)
    }
}

impl PartialEq for Json {
    fn eq(&self, other: &Json) -> bool {
        let mut pairs: Vec<(&Json, &Json)> = vec![(self, other)];
        while let Some((a, b)) = pairs.pop() {
            match (a, b) {
                (Json::Null, Json::Null) => {}
                (Json::Bool(x), Json::Bool(y)) if x == y => {}
                // -0 serializes distinctly; equality must too,
                // or plan-hash/eq disagree on the same value.
                (Json::Num(x), Json::Num(y)) if x.to_bits() == y.to_bits() => {}
                (Json::Str(x), Json::Str(y)) if x == y => {}
                (Json::Arr(x), Json::Arr(y)) if x.len() == y.len() => {
                    pairs.extend(x.iter().zip(y.iter()));
                }
                (Json::Obj(x), Json::Obj(y)) if x.len() == y.len() => {
                    for (k, v) in x {
                        match y.get(k) {
                            Some(w) => pairs.push((v, w)),
                            None => return false,
                        }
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
        // Same rendering as the derived impl (compact form;
        // alternate/pretty also renders compact rather than
        // recursing), produced with an explicit stack.
        enum Act<'a> {
            Val(&'a Json),
            Key(&'a str),
            Text(&'static str),
        }
        let mut stack = vec![Act::Val(self)];
        while let Some(act) = stack.pop() {
            match act {
                Act::Text(t) => f.write_str(t)?,
                Act::Key(k) => {
                    write!(f, "{k:?}: ")?;
                }
                Act::Val(Json::Null) => f.write_str("Null")?,
                Act::Val(Json::Bool(b)) => write!(f, "Bool({b})")?,
                Act::Val(Json::Num(n)) => write!(f, "Num({n:?})")?,
                Act::Val(Json::Str(s)) => write!(f, "Str({s:?})")?,
                Act::Val(Json::Arr(items)) => {
                    f.write_str("Arr([")?;
                    stack.push(Act::Text("])"));
                    for (i, item) in items.iter().enumerate().rev() {
                        stack.push(Act::Val(item));
                        if i > 0 {
                            stack.push(Act::Text(", "));
                        }
                    }
                }
                Act::Val(Json::Obj(map)) => {
                    f.write_str("Obj({")?;
                    stack.push(Act::Text("})"));
                    for (i, (k, v)) in map.iter().enumerate().collect::<Vec<_>>().into_iter().rev()
                    {
                        stack.push(Act::Val(v));
                        stack.push(Act::Key(k));
                        if i > 0 {
                            stack.push(Act::Text(", "));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl Drop for Json {
    fn drop(&mut self) {
        // Drain children into a worklist so dropping a deep
        // value is a loop, not recursion: each popped value has
        // its own children extracted before it drops, so its
        // container is empty and its drop is shallow.
        fn take_children(value: &mut Json, work: &mut Vec<Json>) {
            match value {
                Json::Arr(items) => work.append(&mut std::mem::take(items)),
                Json::Obj(map) => work.extend(std::mem::take(map).into_values()),
                _ => {}
            }
        }
        let mut work: Vec<Json> = Vec::new();
        take_children(self, &mut work);
        while let Some(mut value) = work.pop() {
            take_children(&mut value, &mut work);
        }
    }
}

impl Json {
    pub fn obj(pairs: Vec<(&str, Json)>) -> Json {
        Json::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
    pub fn s(v: impl Into<String>) -> Json {
        Json::Str(v.into())
    }
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.get(key),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        // A programmatically built NaN/inf is not a JSON number;
        // handing it to a verb as if requested is false-ready.
        match self {
            Json::Num(n) if n.is_finite() => Some(*n),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        // Beyond 2^53 an f64 cannot name an exact integer;
        // refuse rather than let `as` saturate to i64::MAX,
        // a value a verb would then act on as if requested.
        self.as_f64()
            .filter(|n| n.is_finite() && n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0)
            .map(|n| n as i64)
    }
    pub fn as_u64(&self) -> Option<u64> {
        self.as_f64()
            .filter(|n| {
                n.is_finite() && *n >= 0.0 && n.fract() == 0.0 && *n < 9_007_199_254_740_992.0
            })
            .map(|n| n as u64)
    }
    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }
    /// Consume into the object map, if this is an object.
    /// (Json implements Drop for iterative deep-drop, so
    /// callers cannot move fields out by pattern matching;
    /// these are the sanctioned extractions.)
    pub fn into_obj(mut self) -> Option<BTreeMap<String, Json>> {
        match &mut self {
            Json::Obj(map) => Some(std::mem::take(map)),
            _ => None,
        }
    }
    pub fn into_arr(mut self) -> Option<Vec<Json>> {
        match &mut self {
            Json::Arr(items) => Some(std::mem::take(items)),
            _ => None,
        }
    }
    pub fn into_string(mut self) -> Option<String> {
        match &mut self {
            Json::Str(s) => Some(std::mem::take(s)),
            _ => None,
        }
    }

    pub fn parse(input: &str) -> Result<Json, String> {
        if input.len() > MAX_JSON_BYTES {
            return Err(format!("json frame exceeds {MAX_JSON_BYTES} bytes"));
        }
        let bytes = input.as_bytes();
        let mut p = Parser {
            bytes,
            pos: 0,
            nodes: 0,
        };
        p.ws();
        let v = p.value(0)?;
        p.ws();
        if p.pos != bytes.len() {
            return Err(format!("trailing bytes at offset {}", p.pos));
        }
        Ok(v)
    }

    pub fn to_string_compact(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        // Iterative: parsed values are depth-capped, but a
        // programmatically constructed Json is not, and the
        // serializer (plan hashing / audit rendering) must not
        // stack-overflow on it. (Clone/Debug/PartialEq/Drop are
        // likewise iterative; see the impls above.)
        enum Act<'a> {
            Val(&'a Json),
            Key(&'a str),
            Text(&'static str),
        }
        let mut stack = vec![Act::Val(self)];
        while let Some(act) = stack.pop() {
            match act {
                Act::Text(t) => out.push_str(t),
                Act::Key(k) => {
                    write_escaped(out, k);
                    out.push(':');
                }
                Act::Val(Json::Null) => out.push_str("null"),
                Act::Val(Json::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
                Act::Val(Json::Num(n)) => {
                    if !n.is_finite() {
                        out.push_str("null");
                    } else if *n == 0.0 && n.is_sign_negative() {
                        out.push_str("-0");
                    } else if n.fract() == 0.0 && n.abs() < 9.007_199_254_740_992e15 {
                        let _ = write!(out, "{}", *n as i64);
                    } else {
                        let _ = write!(out, "{n:?}");
                    }
                }
                Act::Val(Json::Str(s)) => write_escaped(out, s),
                Act::Val(Json::Arr(items)) => {
                    out.push('[');
                    stack.push(Act::Text("]"));
                    for (i, item) in items.iter().enumerate().rev() {
                        stack.push(Act::Val(item));
                        if i > 0 {
                            stack.push(Act::Text(","));
                        }
                    }
                }
                Act::Val(Json::Obj(map)) => {
                    out.push('{');
                    stack.push(Act::Text("}"));
                    for (i, (k, v)) in map.iter().enumerate().collect::<Vec<_>>().into_iter().rev()
                    {
                        stack.push(Act::Val(v));
                        stack.push(Act::Key(k));
                        if i > 0 {
                            stack.push(Act::Text(","));
                        }
                    }
                }
            }
        }
    }
}

/// Trim a transport frame for parsing: JSON whitespace only
/// (space/tab/CR/LF). Unicode `str::trim` also strips NBSP,
/// ideographic space and friends, which would trim-repair a
/// frame padded with non-JSON whitespace into an executed
/// request instead of the parse error it is.
pub(crate) fn frame_trim(line: &str) -> &str {
    line.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

/// Read one newline-delimited frame into `line`, bounded at
/// [`MAX_JSON_BYTES`] + terminator. Returns `false` only at
/// EOF with no data. An oversized line is truncated to the
/// cap (so [`Json::parse`] refuses it) and its remainder is
/// drained in fixed chunks without allocating, so a hostile
/// peer streaming one endless line cannot grow memory, and
/// the next frame still starts at a line boundary. Mirrors
/// the IPC transport's bounded read.
pub(crate) fn read_frame_line<R: std::io::BufRead>(
    input: &mut R,
    line: &mut String,
) -> std::io::Result<bool> {
    line.clear();
    // Byte-based, not read_line: invalid UTF-8 is a malformed
    // frame the caller answers with a parse error, not an I/O
    // error that kills the session -- and never lossy-decoded,
    // which would silently rewrite argument strings.
    let mut bytes: Vec<u8> = Vec::new();
    let read = {
        let mut limited = std::io::Read::take(&mut *input, (MAX_JSON_BYTES + 2) as u64);
        std::io::BufRead::read_until(&mut limited, b'\n', &mut bytes)?
    };
    if read == 0 {
        return Ok(false);
    }
    if !bytes.ends_with(b"\n") && bytes.len() > MAX_JSON_BYTES {
        // Oversized frame: drain to the newline (or EOF)
        // chunk-wise; the truncated prefix stays for the
        // parse error.
        loop {
            let buf = input.fill_buf()?;
            if buf.is_empty() {
                break;
            }
            match buf.iter().position(|b| *b == b'\n') {
                Some(i) => {
                    input.consume(i + 1);
                    break;
                }
                None => {
                    let n = buf.len();
                    input.consume(n);
                }
            }
        }
    }
    match String::from_utf8(bytes) {
        Ok(text) => *line = text,
        // Unparseable sentinel (control char): Json::parse
        // refuses it, the session continues at the next line.
        Err(_) => line.push('\u{0}'),
    }
    Ok(true)
}

fn write_escaped(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Result<u8, String> {
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of json".to_string())
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        if self.peek()? == b {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {:?} at offset {}", b as char, self.pos))
        }
    }
    fn literal(&mut self, lit: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err("json node count too large".into());
        }
        if depth > MAX_JSON_DEPTH {
            return Err("json nesting too deep".into());
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.ws();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(map));
                }
                loop {
                    self.ws();
                    let key = match self.value(depth + 1)?.into_string() {
                        Some(s) => s,
                        None => return Err("object key must be a string".into()),
                    };
                    self.ws();
                    self.expect(b':')?;
                    self.ws();
                    let val = self.value(depth + 1)?;
                    // Duplicate keys: last-wins would let one
                    // frame carry two tokens / _dry_run values
                    // for different readers. Refuse outright.
                    if map.insert(key, val).is_some() {
                        return Err("duplicate object key".into());
                    }
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(map));
                        }
                        c => return Err(format!("expected , or }} got {:?}", c as char)),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        c => return Err(format!("expected , or ] got {:?}", c as char)),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            _ => self.number(),
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let s = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated \\u escape")?;
        let text = std::str::from_utf8(s).map_err(|_| "bad \\u escape")?;
        // from_str_radix accepts a leading '+': "\\u+123" is
        // not a JSON escape and must not decode to U+0123.
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("bad \\u escape".into());
        }
        let v = u32::from_str_radix(text, 16).map_err(|_| "bad \\u escape")?;
        self.pos += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = self.peek()?;
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek()?;
                    self.pos += 1;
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
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                // Surrogate pair; an unpaired
                                // surrogate must not silently
                                // rewrite the string (U+FFFD
                                // substitution would change the
                                // argument the host acts on).
                                if self.bytes.get(self.pos) == Some(&b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err("unpaired surrogate in string".into());
                                    }
                                    let c = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                    out.push(
                                        char::from_u32(c).ok_or("unpaired surrogate in string")?,
                                    );
                                } else {
                                    return Err("unpaired surrogate in string".into());
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err("unpaired surrogate in string".into());
                            } else {
                                out.push(char::from_u32(hi).ok_or("invalid \\u escape")?);
                            }
                        }
                        _ => return Err("invalid string escape".into()),
                    }
                }
                _ => {
                    // Copy one UTF-8 char verbatim. Decode only
                    // that char: validating the whole remaining
                    // input per char made a long string O(n^2)
                    // (a 1 MiB frame could pin the parser).
                    let len = match b {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    let slice = self
                        .bytes
                        .get(self.pos..self.pos + len)
                        .ok_or("unexpected end")?;
                    let text = std::str::from_utf8(slice)
                        .map_err(|_| "invalid utf-8 in string".to_string())?;
                    let c = text.chars().next().ok_or("unexpected end")?;
                    if (c as u32) < 0x20 {
                        return Err("control character in string".into());
                    }
                    out.push(c);
                    self.pos += c.len_utf8();
                }
            }
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        // Strict JSON grammar: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
        // The previous consume-anything-then-parse accepted
        // non-JSON forms (01, 1., 1.e3) that other readers in
        // the chain reject or read differently.
        let start = self.pos;
        let err = |start: usize| format!("invalid number at offset {start}");
        if self.peek()? == b'-' {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(err(start)),
        }
        let int_end = self.pos;
        let mut is_integer_form = true;
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_integer_form = false;
            self.pos += 1;
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(err(start));
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_integer_form = false;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err(err(start));
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        if is_integer_form {
            // An integer literal beyond 2^53 cannot be named
            // exactly by the f64 storage: 9007199254740993
            // would silently become ...992 and collide in
            // plan hashes / arguments. Refuse, do not round.
            let digits = &text[text.starts_with('-') as usize..];
            if digits.len() > 16 || (digits.len() == 16 && digits > "9007199254740992") {
                return Err(format!(
                    "integer literal beyond exact range at offset {start}"
                ));
            }
            let _ = int_end;
        }
        match text.parse::<f64>() {
            Ok(n) if n.is_finite() => {
                // Nonzero mantissa underflowing to 0 (1e-999)
                // silently changes the value; refuse.
                // Subnormal results lose mantissa bits silently
                // (1e-320 is not the value written); refuse like
                // underflow-to-zero rather than act on a rounded
                // argument.
                if n != 0.0 && n.abs() < f64::MIN_POSITIVE {
                    return Err(format!("number underflows to subnormal at offset {start}"));
                }
                // Integer-valued results at/above 2^53 (but
                // below 1e17, where exact decimal comparison
                // is meaningful): a non-integer form like
                // 9007199254740993.0 or 9.007199254740993e15
                // rounds to a neighbouring integer and would
                // collide with a different argument. Refuse
                // unless the literal denotes exactly the f64
                // value. (Scientific magnitudes like 1e30 are
                // approximate by convention and exempt.)
                if n.abs() >= 9_007_199_254_740_992.0 && n.abs() < 1e17 {
                    let exact = format!("{:.0}", n.abs());
                    let body = text.strip_prefix('-').unwrap_or(text);
                    let (mantissa, exp) = match body.split_once(['e', 'E']) {
                        Some((m, e)) => (m, e.parse::<i64>().unwrap_or(0)),
                        None => (body, 0),
                    };
                    let (int_part, frac_part) = match mantissa.split_once('.') {
                        Some((i, f)) => (i, f),
                        None => (mantissa, ""),
                    };
                    let digits = format!("{int_part}{frac_part}");
                    let digits = digits.trim_start_matches('0');
                    let shift = exp - frac_part.len() as i64;
                    let literal = if digits.is_empty() {
                        "0".to_string()
                    } else if shift >= 0 {
                        format!("{digits}{}", "0".repeat(shift as usize))
                    } else {
                        let cut = digits.len() as i64 + shift;
                        if cut <= 0 {
                            String::new() // fractional: never exact here
                        } else {
                            let (head, tail) = digits.split_at(cut as usize);
                            if tail.bytes().all(|b| b == b'0') {
                                head.to_string()
                            } else {
                                String::new()
                            }
                        }
                    };
                    if literal != exact {
                        return Err(format!(
                            "number beyond exact integer range at offset {start}"
                        ));
                    }
                }
                if n == 0.0 && text.bytes().any(|b| (b'1'..=b'9').contains(&b)) {
                    // ...but only if a nonzero digit is in the
                    // mantissa, not merely the exponent (0e999).
                    let mantissa = text.split(['e', 'E']).next().unwrap_or(text);
                    if mantissa.bytes().any(|b| (b'1'..=b'9').contains(&b)) {
                        return Err(format!("number underflows to zero at offset {start}"));
                    }
                }
                Ok(Json::Num(n))
            }
            _ => Err(format!(
                "invalid number at offset {start} ({} bytes)",
                text.len()
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let src = r#"{"a":[1,-2.5,true,null,"x\né😀"],"b":{"c":"d"}}"#;
        let v = Json::parse(src).unwrap();
        assert_eq!(v.get("a").unwrap().as_arr().unwrap().len(), 5);
        let out = v.to_string_compact();
        assert_eq!(Json::parse(&out).unwrap(), v);
    }

    #[test]
    fn rejects_non_finite_and_saturating_numbers() {
        // 1e999 overflows f64 to infinity: not a JSON number
        // this bus can represent, and must not become Num(inf)
        // (which serializes back as null, a silent type change).
        assert!(Json::parse("1e999").is_err());
        assert!(Json::parse("-1e999").is_err());
        // Beyond 2^53 an f64 cannot name an exact integer;
        // as_u64/as_i64 must refuse instead of saturating to
        // u64::MAX / i64::MAX, which verbs would act on.
        assert_eq!(Json::Num(1e30).as_u64(), None);
        assert_eq!(Json::Num(-1e30).as_i64(), None);
        assert_eq!(Json::Num(f64::INFINITY).as_u64(), None);
        assert_eq!(Json::Num(42.0).as_u64(), Some(42));
        assert_eq!(Json::Num(-42.0).as_i64(), Some(-42));
    }

    #[test]
    fn frame_line_read_is_bounded_and_resyncs() {
        // One endless/oversized line must not be buffered
        // whole, and must not swallow the following frame.
        let mut input = std::io::Cursor::new(
            format!("{}\n{{\"a\":1}}\n", "x".repeat(MAX_JSON_BYTES + 100)).into_bytes(),
        );
        let mut line = String::new();
        assert!(read_frame_line(&mut input, &mut line).unwrap());
        assert!(line.len() <= MAX_JSON_BYTES + 2, "{}", line.len());
        assert!(Json::parse(line.trim()).is_err());
        assert!(read_frame_line(&mut input, &mut line).unwrap());
        assert_eq!(line.trim(), "{\"a\":1}");
        assert!(!read_frame_line(&mut input, &mut line).unwrap());
    }

    #[test]
    fn rejects_garbage_and_deep_nesting() {
        assert!(Json::parse("{").is_err());
        assert!(Json::parse("{} extra").is_err());
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert!(Json::parse(&deep).is_err());
    }

    #[test]
    fn large_integral_numbers_serialize_without_saturating() {
        // 1e30 as i64 saturates to i64::MAX: two distinct
        // argument values would serialize (and plan-hash)
        // identically, and the value would silently change.
        let a = Json::parse("1e30").unwrap();
        let b = Json::parse("2e30").unwrap();
        assert_ne!(a.to_string_compact(), b.to_string_compact());
        assert_eq!(Json::parse(&a.to_string_compact()).unwrap(), a);
        assert_eq!(Json::Num(42.0).to_string_compact(), "42");
    }

    #[test]
    fn duplicate_keys_and_unpaired_surrogates_are_refused() {
        // Last-wins duplicate keys let one frame carry two
        // different tokens / _dry_run values for different
        // readers; unpaired surrogates silently rewrite the
        // argument string the host acts on.
        assert!(Json::parse(r#"{"a":1,"a":2}"#).is_err());
        assert!(Json::parse(r#""\ud800""#).is_err());
        assert!(Json::parse(r#""\udc00""#).is_err());
        assert!(Json::parse(r#""\ud800\u0041""#).is_err());
        assert_eq!(
            Json::parse(r#""\ud83d\ude00""#).unwrap(),
            Json::s("\u{1f600}")
        );
    }

    #[test]
    fn proof69_subnormal_and_nonfinite_are_not_false_ready() {
        assert!(Json::parse("1e-320").is_err(), "subnormal precision loss");
        assert!(Json::parse("5e-324").is_err());
        assert!(Json::parse("2.2250738585072014e-308").is_ok());
        assert_eq!(Json::Num(f64::NAN).as_f64(), None);
        assert_eq!(Json::Num(f64::INFINITY).as_f64(), None);
        assert_ne!(Json::Num(-0.0), Json::Num(0.0));
    }

    #[test]
    fn proof88_canonical_escapes_numbers_and_forgery_set() {
        // from_str_radix accepts a leading '+': "\u+123" is not
        // a JSON escape and must not decode to U+0123.
        assert!(Json::parse(r#""\u+123""#).is_err());
        assert!(Json::parse(r#""\u 123""#).is_err());
        // Integer-valued non-integer forms beyond 2^53 round
        // silently (9007199254740993.0 -> ...992), colliding
        // with a different argument in plan hashes.
        assert!(Json::parse("9007199254740993.0").is_err());
        assert!(Json::parse("-9007199254740993.0").is_err());
        assert!(Json::parse("9.007199254740993e15").is_err());
        assert!(Json::parse("9007199254740992.0").is_ok());
        assert!(Json::parse("1e30").is_ok());
        // Forgery set must match the canonical invisible-format
        // list (agent-types): grapheme joiner, Hangul fillers,
        // Mongolian VS, Egyptian format controls, noncharacters,
        // specials, object replacement, shorthand/musical format.
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{13430}',
            '\u{fdd0}',
            '\u{fff0}',
            '\u{fffc}',
            '\u{fffe}',
            '\u{1fffe}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0000}',
        ] {
            assert!(is_display_forgery(c), "U+{:04X}", c as u32);
            assert!(!sanitized_reflection(&format!("a{c}b"), 8).contains(c));
        }
    }

    #[test]
    fn frame_line_invalid_utf8_is_a_parse_error_not_eof_or_lossy() {
        let mut input = std::io::Cursor::new(vec![b'\"', 0xff, b'\"', b'\n', b'{', b'}', b'\n']);
        let mut line = String::new();
        assert!(read_frame_line(&mut input, &mut line).unwrap());
        assert!(Json::parse(line.trim()).is_err(), "{line:?}");
        assert!(read_frame_line(&mut input, &mut line).unwrap());
        assert_eq!(line.trim(), "{}");
    }
}
